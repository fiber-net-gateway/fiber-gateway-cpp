#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>
#include <vector>

#include "quic/QuicCrypto.h"
#include "quic/QuicTransportCodec.h"

#include "QuicTestLoop.h"

namespace {

int hex_value(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

std::vector<std::uint8_t> hex(std::string_view value) {
    std::vector<std::uint8_t> out;
    out.reserve(value.size() / 2);

    int high = -1;
    for (char c: value) {
        const int v = hex_value(c);
        if (v < 0) {
            continue;
        }
        if (high < 0) {
            high = v;
        } else {
            out.push_back(static_cast<std::uint8_t>((high << 4U) | v));
            high = -1;
        }
    }
    EXPECT_LT(high, 0);
    return out;
}

fiber::quic::QuicConnectionId cid_from_hex(std::string_view value) {
    auto bytes = hex(value);
    auto cid = fiber::quic::QuicConnectionId::from_bytes(bytes.data(), bytes.size());
    EXPECT_TRUE(cid.has_value());
    return cid.value_or(fiber::quic::QuicConnectionId{});
}

template<std::size_t N>
std::vector<std::uint8_t> vec_from_array(const std::array<std::uint8_t, N> &value) {
    return {value.begin(), value.end()};
}

std::vector<std::uint8_t> vec_from_bytes(const std::uint8_t *data, std::size_t len) { return {data, data + len}; }

void build_initial_datagram(std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> &datagram,
                            fiber::quic::QuicPacketHeader &packet, std::uint8_t **packet_number_pos,
                            std::size_t plaintext_len) {
    packet.long_header = true;
    packet.type = fiber::quic::QuicPacketType::Initial;
    packet.level = fiber::quic::QuicEncryptionLevel::Initial;
    packet.flags =
            fiber::quic::kPacketFlagLong | fiber::quic::kPacketFlagFixed | fiber::quic::kLongPacketTypeInitial | 0x03;
    packet.version = fiber::quic::kQuicVersion1;
    packet.dcid = cid_from_hex("8394c8f03e515708");
    packet.scid = cid_from_hex("11223344");
    packet.length = 4 + plaintext_len + fiber::quic::kAeadTagLength;
    packet.pn_len = 4;
    packet.packet_number = 2;
    packet.truncated_pn = 2;

    fiber::quic::QuicWriteCursor out(datagram.data(), datagram.size());
    auto header_len = fiber::quic::quic_create_packet_header(out, packet, packet_number_pos);

    ASSERT_TRUE(header_len.has_value());
    ASSERT_NE(*packet_number_pos, nullptr);
    packet.packet_data = datagram.data();
    packet.packet_len = *header_len + plaintext_len + fiber::quic::kAeadTagLength;
    packet.protected_pn = *packet_number_pos;
    packet.ciphertext = *packet_number_pos + packet.pn_len;
    packet.ciphertext_len = plaintext_len + fiber::quic::kAeadTagLength;
}

} // namespace

TEST(QuicCryptoTest, DerivesRfc9001InitialSecrets) {
    auto dcid = cid_from_hex("8394c8f03e515708");

    auto secrets = fiber::quic::quic_derive_initial_secrets(fiber::quic::kQuicV1Spec, dcid);

    ASSERT_TRUE(secrets.has_value());
    EXPECT_EQ(vec_from_array(secrets->initial),
              hex("7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"));
    EXPECT_EQ(vec_from_array(secrets->client), hex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"));
    EXPECT_EQ(vec_from_array(secrets->server), hex("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"));
}

TEST(QuicCryptoTest, InitializesInitialPacketProtectionKeysForServerRole) {
    auto dcid = cid_from_hex("8394c8f03e515708");
    fiber::quic::QuicCryptoState state{};

    auto initialized = fiber::quic::quic_init_initial_crypto(state, fiber::quic::QuicConnectionRole::Server, dcid,
                                                             fiber::quic::kQuicV1Spec);

    ASSERT_TRUE(initialized.has_value());
    ASSERT_TRUE(state.initial_ready());
    ASSERT_TRUE(state.initial_read().ready());
    ASSERT_TRUE(state.initial_write().ready());
    EXPECT_EQ(vec_from_array(state.initial_read().packet->iv), hex("fa044b2f42a3fd3b46fb255c"));
    EXPECT_EQ(vec_from_array(state.initial_write().packet->iv), hex("0ac1493ca1905853b0bba03e"));
    const auto verify_aes_hp = [](fiber::quic::QuicPacketProtectionKeyView keys,
                                  const std::vector<std::uint8_t> &hp_key) {
        const std::array<std::uint8_t, fiber::quic::kQuicHeaderProtectionSampleLength> sample{
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
        std::uint8_t actual[fiber::quic::kQuicHeaderProtectionMaskLength]{};
        ASSERT_TRUE(fiber::quic::quic_header_protection_mask(keys, sample.data(), sample.size(), actual).has_value());
        AES_KEY expected_key{};
        ASSERT_EQ(AES_set_encrypt_key(hp_key.data(), static_cast<unsigned>(hp_key.size() * 8U), &expected_key), 0);
        std::uint8_t expected_block[AES_BLOCK_SIZE]{};
        AES_encrypt(sample.data(), expected_block, &expected_key);
        EXPECT_EQ(vec_from_bytes(actual, sizeof(actual)),
                  vec_from_bytes(expected_block, fiber::quic::kQuicHeaderProtectionMaskLength));
    };
    verify_aes_hp(state.initial_read(), hex("9f50449e04a0e810283a1e9933adedd2"));
    verify_aes_hp(state.initial_write(), hex("c206b8d9b9f0f37644430b490eeaa314"));
}

TEST(QuicCryptoTest, AppliesAndRemovesInitialHeaderProtection) {
    auto dcid = cid_from_hex("8394c8f03e515708");
    fiber::quic::QuicCryptoState state{};
    ASSERT_TRUE(fiber::quic::quic_init_initial_crypto(state, fiber::quic::QuicConnectionRole::Server, dcid,
                                                      fiber::quic::kQuicV1Spec));

    std::array<std::uint8_t, 64> datagram{};
    datagram[0] =
            fiber::quic::kPacketFlagLong | fiber::quic::kPacketFlagFixed | fiber::quic::kLongPacketTypeInitial | 0x03;
    for (std::size_t i = 1; i < datagram.size(); ++i) {
        datagram[i] = static_cast<std::uint8_t>(i);
    }

    constexpr std::size_t pn_offset = 18;
    const std::uint8_t original_flags = datagram[0];
    const std::array<std::uint8_t, 4> original_pn{
            datagram[pn_offset],
            datagram[pn_offset + 1],
            datagram[pn_offset + 2],
            datagram[pn_offset + 3],
    };

    fiber::quic::QuicPacketHeader packet{};
    packet.packet_data = datagram.data();
    packet.packet_len = datagram.size();
    packet.flags = original_flags;
    packet.long_header = true;
    packet.pn_len = 4;
    packet.protected_pn = datagram.data() + pn_offset;

    auto applied =
            fiber::quic::quic_apply_header_protection(packet, state.initial_read(), datagram.data(), datagram.size());
    ASSERT_TRUE(applied.has_value());
    EXPECT_NE(datagram[0], original_flags);

    auto removed =
            fiber::quic::quic_remove_header_protection(packet, state.initial_read(), datagram.data(), datagram.size());
    ASSERT_TRUE(removed.has_value());
    EXPECT_EQ(datagram[0], original_flags);
    EXPECT_EQ(datagram[pn_offset], original_pn[0]);
    EXPECT_EQ(datagram[pn_offset + 1], original_pn[1]);
    EXPECT_EQ(datagram[pn_offset + 2], original_pn[2]);
    EXPECT_EQ(datagram[pn_offset + 3], original_pn[3]);
}

TEST(QuicCryptoTest, DecryptsInitialPacketAndUpdatesOnlyInitialPacketNumberSpace) {
    fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
    options.role = fiber::quic::QuicConnectionRole::Server;
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), options);
    auto dcid = cid_from_hex("8394c8f03e515708");
    ASSERT_TRUE(connection.init_initial_crypto(dcid));

    constexpr std::array<std::uint8_t, 5> plaintext{'h', 'e', 'l', 'l', 'o'};
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    fiber::quic::QuicPacketHeader packet{};
    std::uint8_t *pn = nullptr;
    build_initial_datagram(datagram, packet, &pn, plaintext.size());
    const std::size_t ciphertext_offset = static_cast<std::size_t>(pn + packet.pn_len - datagram.data());

    auto sealed = fiber::quic::quic_encrypt_packet_payload(packet, connection.crypto().initial_read(), plaintext.data(),
                                                           plaintext.size(), pn + packet.pn_len,
                                                           datagram.size() - ciphertext_offset);
    ASSERT_TRUE(sealed.has_value());
    packet.packet_len = static_cast<std::size_t>(pn + packet.pn_len - datagram.data()) + *sealed;

    auto protected_header = fiber::quic::quic_apply_header_protection(packet, connection.crypto().initial_read(),
                                                                      datagram.data(), packet.packet_len);
    ASSERT_TRUE(protected_header.has_value());

    auto parsed = fiber::quic::quic_parse_packet_header(datagram.data(), datagram.size(), 0);
    ASSERT_TRUE(parsed.has_value());

    std::array<std::uint8_t, 64> decrypted{};
    auto opened = fiber::quic::quic_decrypt_initial_packet(connection, *parsed, datagram.data(), packet.packet_len,
                                                           decrypted.data(), decrypted.size());

    ASSERT_TRUE(opened.has_value());
    ASSERT_EQ(opened->len, plaintext.size());
    EXPECT_TRUE(std::equal(plaintext.begin(), plaintext.end(), opened->data));
    EXPECT_EQ(connection.packet_number_space(fiber::quic::QuicEncryptionLevel::Initial).largest_received_packet_number,
              2U);
    EXPECT_EQ(
            connection.packet_number_space(fiber::quic::QuicEncryptionLevel::Handshake).largest_received_packet_number,
            fiber::quic::kUnsetPacketNumber);
    EXPECT_EQ(connection.packet_number_space(fiber::quic::QuicEncryptionLevel::Application)
                      .largest_received_packet_number,
              fiber::quic::kUnsetPacketNumber);
}

TEST(QuicCryptoTest, FailedInitialDecryptDoesNotUpdatePacketNumberSpace) {
    fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
    options.role = fiber::quic::QuicConnectionRole::Server;
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), options);
    auto dcid = cid_from_hex("8394c8f03e515708");
    ASSERT_TRUE(connection.init_initial_crypto(dcid));

    constexpr std::array<std::uint8_t, 5> plaintext{'h', 'e', 'l', 'l', 'o'};
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    fiber::quic::QuicPacketHeader packet{};
    std::uint8_t *pn = nullptr;
    build_initial_datagram(datagram, packet, &pn, plaintext.size());
    const std::size_t ciphertext_offset = static_cast<std::size_t>(pn + packet.pn_len - datagram.data());

    auto sealed = fiber::quic::quic_encrypt_packet_payload(packet, connection.crypto().initial_read(), plaintext.data(),
                                                           plaintext.size(), pn + packet.pn_len,
                                                           datagram.size() - ciphertext_offset);
    ASSERT_TRUE(sealed.has_value());
    packet.packet_len = static_cast<std::size_t>(pn + packet.pn_len - datagram.data()) + *sealed;
    ASSERT_TRUE(fiber::quic::quic_apply_header_protection(packet, connection.crypto().initial_read(), datagram.data(),
                                                          packet.packet_len));
    datagram[packet.packet_len - 1] ^= 0x40;

    auto parsed = fiber::quic::quic_parse_packet_header(datagram.data(), datagram.size(), 0);
    ASSERT_TRUE(parsed.has_value());

    std::array<std::uint8_t, 64> decrypted{};
    auto opened = fiber::quic::quic_decrypt_initial_packet(connection, *parsed, datagram.data(), packet.packet_len,
                                                           decrypted.data(), decrypted.size());

    EXPECT_FALSE(opened.has_value());
    EXPECT_EQ(connection.packet_number_space(fiber::quic::QuicEncryptionLevel::Initial).largest_received_packet_number,
              fiber::quic::kUnsetPacketNumber);
}

TEST(QuicCryptoTest, DerivesNextKeyPair) {
    // Set up application_read and application_write with a well-known AES-128-GCM
    // secret (32 bytes, which is the TLS 1.3 SHA-256 secret length for AES-128-GCM).
    const std::string ku_hex = "9ac72ae2655b796a2e76aeee5ac549a70bc028b7b5ee39ed6add81c59e5a5f06";
    auto secret = hex(ku_hex);
    ASSERT_EQ(secret.size(), 32U);

    fiber::quic::QuicCryptoState state{};
    auto set_read = fiber::quic::quic_set_encryption_secret(state, fiber::quic::QuicEncryptionLevel::Application, false,
                                                            fiber::quic::QuicCryptoSuite::Aes128GcmSha256,
                                                            secret.data(), secret.size(), fiber::quic::kQuicV1Spec);
    ASSERT_TRUE(set_read.has_value());
    auto set_write = fiber::quic::quic_set_encryption_secret(state, fiber::quic::QuicEncryptionLevel::Application, true,
                                                             fiber::quic::QuicCryptoSuite::Aes128GcmSha256,
                                                             secret.data(), secret.size(), fiber::quic::kQuicV1Spec);
    ASSERT_TRUE(set_write.has_value());

    // Capture the original HP mask so we can verify it carries forward.
    const std::array<std::uint8_t, fiber::quic::kQuicHeaderProtectionSampleLength> sample{
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
    std::uint8_t original_hp_mask[fiber::quic::kQuicHeaderProtectionMaskLength]{};
    ASSERT_TRUE(fiber::quic::quic_header_protection_mask(state.application_read(), sample.data(), sample.size(),
                                                         original_hp_mask)
                        .has_value());

    // Pre-derive the next-generation read key (write keys rotate on promote).
    auto derived = fiber::quic::quic_derive_next_read_key(state, fiber::quic::kQuicV1Spec);
    ASSERT_TRUE(derived.has_value());
    EXPECT_TRUE(state.next_application_keys_ready());
    EXPECT_TRUE(state.next_application_read().ready());
    EXPECT_FALSE(state.has_previous_application_read_storage());

    // Verify that the next read secret differs from the current secret.
    const auto next_read_secret_span = state.next_application_read_secret();
    auto next_secret_read = vec_from_bytes(next_read_secret_span.data(), next_read_secret_span.size());
    EXPECT_NE(next_secret_read, secret);

    // Verify that HP material is carried forward (RFC 9001 §5.4.3).
    std::uint8_t next_hp_mask[fiber::quic::kQuicHeaderProtectionMaskLength]{};
    ASSERT_TRUE(fiber::quic::quic_header_protection_mask(state.next_application_read(), sample.data(), sample.size(),
                                                         next_hp_mask)
                        .has_value());
    EXPECT_EQ(vec_from_bytes(next_hp_mask, sizeof(next_hp_mask)),
              vec_from_bytes(original_hp_mask, sizeof(original_hp_mask)));

    // Verify that the derived key/iv material differs from the current generation
    // (a sanity check that HKDF was actually applied).
    EXPECT_NE(vec_from_array(state.application_read().packet->iv),
              vec_from_array(state.next_application_read().packet->iv));
}

TEST(QuicCryptoTest, KeyPromotionRotatesApplicationKeys) {
    // Set up current keys with one secret and pre-derive next read key.
    const auto secret_a = hex("9ac72ae2655b796a2e76aeee5ac549a70bc028b7b5ee39ed6add81c59e5a5f06");
    ASSERT_EQ(secret_a.size(), 32U);

    fiber::quic::QuicCryptoState state{};
    ASSERT_TRUE(fiber::quic::quic_set_encryption_secret(state, fiber::quic::QuicEncryptionLevel::Application, false,
                                                        fiber::quic::QuicCryptoSuite::Aes128GcmSha256, secret_a.data(),
                                                        secret_a.size(), fiber::quic::kQuicV1Spec));
    ASSERT_TRUE(fiber::quic::quic_set_encryption_secret(state, fiber::quic::QuicEncryptionLevel::Application, true,
                                                        fiber::quic::QuicCryptoSuite::Aes128GcmSha256, secret_a.data(),
                                                        secret_a.size(), fiber::quic::kQuicV1Spec));
    ASSERT_TRUE(fiber::quic::quic_derive_next_read_key(state, fiber::quic::kQuicV1Spec));
    EXPECT_FALSE(state.has_previous_application_read_storage());

    // Snapshot the next-generation read key material and current read IV.
    const auto current_read_iv_before = state.application_read().packet->iv;
    const auto next_secret_span = state.next_application_read_secret();
    const auto next_secret_before = vec_from_bytes(next_secret_span.data(), next_secret_span.size());
    const auto next_iv_before = state.next_application_read().packet->iv;

    // Promote current ← next (write key rotates on the fly from write_secret).
    ASSERT_TRUE(state.promote_application_keys(fiber::quic::kQuicV1Spec).has_value());
    EXPECT_EQ(vec_from_bytes(state.application_read_secret().data(), state.application_read_secret().size()),
              next_secret_before);
    EXPECT_EQ(vec_from_bytes(state.application_write_secret().data(), state.application_write_secret().size()),
              next_secret_before);
    EXPECT_EQ(state.application_read().packet->iv, next_iv_before);
    EXPECT_EQ(state.application_write().packet->iv, next_iv_before);
    EXPECT_TRUE(state.application_read().ready());
    EXPECT_TRUE(state.application_write().ready());
    EXPECT_TRUE(state.has_previous_application_read_storage());
    EXPECT_TRUE(state.previous_application_keys_ready());
    EXPECT_EQ(state.previous_application_read().packet->iv, current_read_iv_before);

    // Discarding previous read keys frees the on-demand storage.
    state.discard_previous_application_read();
    EXPECT_FALSE(state.previous_application_keys_ready());
    EXPECT_FALSE(state.has_previous_application_read_storage());
}

TEST(QuicCryptoTest, CryptoBlockPoolReusesReleasedStages) {
    const auto dcid = cid_from_hex("8394c8f03e515708");
    const auto secret = hex("9ac72ae2655b796a2e76aeee5ac549a70bc028b7b5ee39ed6add81c59e5a5f06");
    fiber::quic::QuicCryptoBlockPool pool{};

    {
        fiber::quic::QuicCryptoState state{};
        state.set_block_pool(&pool);
        ASSERT_TRUE(fiber::quic::quic_init_initial_crypto(state, fiber::quic::QuicConnectionRole::Server, dcid,
                                                          fiber::quic::kQuicV1Spec));
        ASSERT_TRUE(fiber::quic::quic_set_encryption_secret(state, fiber::quic::QuicEncryptionLevel::Application, false,
                                                            fiber::quic::QuicCryptoSuite::Aes128GcmSha256,
                                                            secret.data(), secret.size(), fiber::quic::kQuicV1Spec));
        // Only the transient (Initial/Handshake/0-RTT) block uses the pool;
        // 1-RTT application crypto lives inline inside QuicCryptoState.
        EXPECT_EQ(pool.active_blocks(), 1U);
        EXPECT_EQ(pool.allocation_misses(), 1U);

        state.discard_level(fiber::quic::QuicEncryptionLevel::Initial);
        EXPECT_EQ(pool.active_blocks(), 0U);
        EXPECT_EQ(pool.cached_blocks(), 1U);
        EXPECT_TRUE(state.application_read().ready());
        state.reset();
        EXPECT_EQ(pool.active_blocks(), 0U);
        EXPECT_EQ(pool.cached_blocks(), 1U);
    }

    {
        fiber::quic::QuicCryptoState state{};
        state.set_block_pool(&pool);
        ASSERT_TRUE(fiber::quic::quic_init_initial_crypto(state, fiber::quic::QuicConnectionRole::Client, dcid,
                                                          fiber::quic::kQuicV1Spec));
        EXPECT_EQ(pool.active_blocks(), 1U);
        EXPECT_EQ(pool.cached_blocks(), 0U);
        EXPECT_EQ(pool.allocation_misses(), 1U);
    }
    EXPECT_EQ(pool.active_blocks(), 0U);
    EXPECT_EQ(pool.cached_blocks(), 1U);
}

TEST(QuicCryptoTest, DiscardedInitialKeysCannotReplaceApplicationState) {
    const auto dcid = cid_from_hex("8394c8f03e515708");
    const auto secret = hex("9ac72ae2655b796a2e76aeee5ac549a70bc028b7b5ee39ed6add81c59e5a5f06");
    fiber::quic::QuicCryptoState state{};
    ASSERT_TRUE(fiber::quic::quic_init_initial_crypto(state, fiber::quic::QuicConnectionRole::Server, dcid,
                                                      fiber::quic::kQuicV1Spec));
    ASSERT_TRUE(fiber::quic::quic_set_encryption_secret(state, fiber::quic::QuicEncryptionLevel::Application, false,
                                                        fiber::quic::QuicCryptoSuite::Aes128GcmSha256, secret.data(),
                                                        secret.size(), fiber::quic::kQuicV1Spec));

    state.discard_level(fiber::quic::QuicEncryptionLevel::Initial);
    EXPECT_TRUE(state.initial_discarded());
    EXPECT_FALSE(fiber::quic::quic_init_initial_crypto(state, fiber::quic::QuicConnectionRole::Server, dcid,
                                                       fiber::quic::kQuicV1Spec));
    EXPECT_TRUE(state.application_read().ready());
}

TEST(QuicCryptoTest, ConnectionKeepsTransientCryptoOutOfLineAndApplicationInline) {
    EXPECT_LT(sizeof(fiber::quic::QuicCryptoState), 2600U);
    EXPECT_LT(sizeof(fiber::quic::QuicConnection), 13U * 1024U);
    EXPECT_LE(sizeof(fiber::quic::QuicHeaderProtectionKeys), 256U);
    EXPECT_LE(sizeof(fiber::quic::QuicPacketProtectionKeys), 600U);
}

TEST(QuicCryptoTest, ProactivelyUpdatesApplicationKeysNearConfidentialityLimit) {
    const auto secret = hex("9ac72ae2655b796a2e76aeee5ac549a70bc028b7b5ee39ed6add81c59e5a5f06");
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    ASSERT_TRUE(fiber::quic::quic_set_encryption_secret(
            connection.crypto(), fiber::quic::QuicEncryptionLevel::Application, false,
            fiber::quic::QuicCryptoSuite::Aes128GcmSha256, secret.data(), secret.size(), fiber::quic::kQuicV1Spec));
    ASSERT_TRUE(fiber::quic::quic_set_encryption_secret(
            connection.crypto(), fiber::quic::QuicEncryptionLevel::Application, true,
            fiber::quic::QuicCryptoSuite::Aes128GcmSha256, secret.data(), secret.size(), fiber::quic::kQuicV1Spec));
    ASSERT_TRUE(fiber::quic::quic_derive_next_read_key(connection.crypto(), fiber::quic::kQuicV1Spec));

    connection.on_application_packet_encrypted(7);
    connection.on_application_packet_acked(7, std::chrono::steady_clock::now());
    auto &epoch = connection.crypto().epoch();
    EXPECT_TRUE(epoch.current_write_acked);
    EXPECT_NE(epoch.next_update_not_before, std::chrono::steady_clock::time_point{});
    epoch.encrypted_packets =
            fiber::quic::quic_confidentiality_limit(fiber::quic::QuicCryptoSuite::Aes128GcmSha256) - 1024;
    ASSERT_TRUE(connection.prepare_application_packet_encryption());
    EXPECT_EQ(epoch.generation, 0U);
    EXPECT_FALSE(epoch.phase);

    connection.confirm_handshake();
    ASSERT_TRUE(connection.prepare_application_packet_encryption());
    EXPECT_EQ(epoch.generation, 0U);
    epoch.next_update_not_before = {};
    ASSERT_TRUE(connection.prepare_application_packet_encryption());
    EXPECT_EQ(epoch.generation, 1U);
    EXPECT_TRUE(epoch.phase);
    EXPECT_EQ(epoch.encrypted_packets, 0U);
    EXPECT_TRUE(connection.crypto().previous_application_keys_ready());
    EXPECT_TRUE(connection.crypto().next_application_keys_ready());
}

TEST(QuicCryptoTest, EnforcesCipherDependentAeadLimits) {
    EXPECT_EQ(fiber::quic::quic_confidentiality_limit(fiber::quic::QuicCryptoSuite::Aes128GcmSha256), 1ULL << 23U);
    EXPECT_EQ(fiber::quic::quic_confidentiality_limit(fiber::quic::QuicCryptoSuite::ChaCha20Poly1305Sha256),
              1ULL << 62U);
    EXPECT_EQ(fiber::quic::quic_integrity_limit(fiber::quic::QuicCryptoSuite::Aes256GcmSha384), 1ULL << 52U);
    EXPECT_EQ(fiber::quic::quic_integrity_limit(fiber::quic::QuicCryptoSuite::ChaCha20Poly1305Sha256), 1ULL << 36U);
}

TEST(QuicCryptoTest, ClosesWhenAeadUsageCannotBeUpdated) {
    const auto secret = hex("9ac72ae2655b796a2e76aeee5ac549a70bc028b7b5ee39ed6add81c59e5a5f06");
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    ASSERT_TRUE(fiber::quic::quic_set_encryption_secret(
            connection.crypto(), fiber::quic::QuicEncryptionLevel::Application, false,
            fiber::quic::QuicCryptoSuite::Aes128GcmSha256, secret.data(), secret.size(), fiber::quic::kQuicV1Spec));
    ASSERT_TRUE(fiber::quic::quic_set_encryption_secret(
            connection.crypto(), fiber::quic::QuicEncryptionLevel::Application, true,
            fiber::quic::QuicCryptoSuite::Aes128GcmSha256, secret.data(), secret.size(), fiber::quic::kQuicV1Spec));
    connection.crypto().epoch().encrypted_packets =
            fiber::quic::quic_confidentiality_limit(fiber::quic::QuicCryptoSuite::Aes128GcmSha256);

    EXPECT_FALSE(connection.prepare_application_packet_encryption());
    EXPECT_EQ(connection.close_error(), fiber::quic::QuicErrorCode::AeadLimitReached);
}

TEST(QuicCryptoTest, ClosesAtConnectionLifetimeAuthenticationFailureLimit) {
    const auto secret = hex("9ac72ae2655b796a2e76aeee5ac549a70bc028b7b5ee39ed6add81c59e5a5f06");
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    ASSERT_TRUE(fiber::quic::quic_set_encryption_secret(
            connection.crypto(), fiber::quic::QuicEncryptionLevel::Application, false,
            fiber::quic::QuicCryptoSuite::Aes128GcmSha256, secret.data(), secret.size(), fiber::quic::kQuicV1Spec));
    connection.crypto().epoch().authentication_failures =
            fiber::quic::quic_integrity_limit(fiber::quic::QuicCryptoSuite::Aes128GcmSha256) - 1;

    EXPECT_FALSE(connection.record_application_authentication_failure());
    EXPECT_EQ(connection.close_error(), fiber::quic::QuicErrorCode::AeadLimitReached);
}

// ---------------------------------------------------------------------------
// QUIC v2 (RFC 9369 Appendix A) known-answer vectors. Every constant these
// derive from is independently reproducible: feature/quic_v2_kat.py recomputes
// salt, retry statics and all secrets from the RFC's derivation strings.

TEST(QuicCryptoTest, DerivesRfc9369V2InitialSecrets) {
    auto dcid = cid_from_hex("8394c8f03e515708");

    auto secrets = fiber::quic::quic_derive_initial_secrets(fiber::quic::kQuicV2Spec, dcid);

    ASSERT_TRUE(secrets.has_value());
    // RFC 9369 Appendix A.1.
    EXPECT_EQ(vec_from_array(secrets->initial),
              hex("2062e8b3cd8d52092614b8071d0aa1fb7c2e3ac193f78b280e72d8f5751f6aba"));
    EXPECT_EQ(vec_from_array(secrets->client), hex("14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b"));
    EXPECT_EQ(vec_from_array(secrets->server), hex("0263db1782731bf4588e7e4d93b7463907cb8cd8200b5da55a8bd488eafc37c1"));
}

TEST(QuicCryptoTest, InitializesV2InitialPacketProtectionKeysForServerRole) {
    auto dcid = cid_from_hex("8394c8f03e515708");
    fiber::quic::QuicCryptoState state{};

    auto initialized = fiber::quic::quic_init_initial_crypto(state, fiber::quic::QuicConnectionRole::Server, dcid,
                                                             fiber::quic::kQuicV2Spec);

    ASSERT_TRUE(initialized.has_value());
    ASSERT_TRUE(state.initial_ready());
    // Server reads with the client secret, writes with the server secret
    // (RFC 9369 Appendix A.1): IV via "quicv2 iv", HP via "quicv2 hp".
    EXPECT_EQ(vec_from_array(state.initial_read().packet->iv), hex("91f73e2351d8fa91660e909f"));
    EXPECT_EQ(vec_from_array(state.initial_write().packet->iv), hex("dd13c276499c0249d3310652"));
    const auto verify_aes_hp = [](fiber::quic::QuicPacketProtectionKeyView keys,
                                  const std::vector<std::uint8_t> &hp_key) {
        const std::array<std::uint8_t, fiber::quic::kQuicHeaderProtectionSampleLength> sample{
                0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f};
        std::uint8_t actual[fiber::quic::kQuicHeaderProtectionMaskLength]{};
        ASSERT_TRUE(fiber::quic::quic_header_protection_mask(keys, sample.data(), sample.size(), actual).has_value());
        AES_KEY expected_key{};
        ASSERT_EQ(AES_set_encrypt_key(hp_key.data(), static_cast<unsigned>(hp_key.size() * 8U), &expected_key), 0);
        std::uint8_t expected_block[AES_BLOCK_SIZE]{};
        AES_encrypt(sample.data(), expected_block, &expected_key);
        EXPECT_EQ(vec_from_bytes(actual, sizeof(actual)),
                  vec_from_bytes(expected_block, fiber::quic::kQuicHeaderProtectionMaskLength));
    };
    verify_aes_hp(state.initial_read(), hex("45b95e15235d6f45a6b19cbcb0294ba9"));
    verify_aes_hp(state.initial_write(), hex("edf6d05c83121201b436e16877593c3a"));
}

TEST(QuicCryptoTest, ValidatesRfc9369V2RetryIntegrityTag) {
    // RFC 9369 Appendix A.4: a complete v2 Retry packet for ODCID
    // 0x8394c8f03e515708. The v1 statics must not validate it.
    const auto packet = hex("cf6b3343cf0008f067a5502a4262b5746f6b656ec8646ce8bfe33952d9555436"
                            "65dcc7b6");
    ASSERT_GE(packet.size(), fiber::quic::kAeadTagLength);
    auto odcid = cid_from_hex("8394c8f03e515708");

    auto valid = fiber::quic::quic_validate_retry_integrity_tag(fiber::quic::kQuicV2Spec, odcid, packet.data(),
                                                                packet.size());
    ASSERT_TRUE(valid.has_value());
    EXPECT_TRUE(*valid);

    auto as_v1 = fiber::quic::quic_validate_retry_integrity_tag(fiber::quic::kQuicV1Spec, odcid, packet.data(),
                                                                packet.size());
    ASSERT_TRUE(as_v1.has_value());
    EXPECT_FALSE(*as_v1);

    std::vector<std::uint8_t> tampered = packet;
    tampered[tampered.size() - 1] ^= 0x01U;
    auto invalid = fiber::quic::quic_validate_retry_integrity_tag(fiber::quic::kQuicV2Spec, odcid, tampered.data(),
                                                                  tampered.size());
    ASSERT_TRUE(invalid.has_value());
    EXPECT_FALSE(*invalid);
}

TEST(QuicCryptoTest, V2LabelsApplyToTrafficSecretsAndKeyUpdate) {
    // RFC 9369 Appendix A.5: a 1-RTT secret expanded through the quicv2
    // key/iv/hp/ku labels (ChaCha20-Poly1305 shape, 32-byte key material).
    const auto secret = hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
    ASSERT_EQ(secret.size(), 32U);

    fiber::quic::QuicCryptoState state{};
    ASSERT_TRUE(fiber::quic::quic_set_encryption_secret(state, fiber::quic::QuicEncryptionLevel::Application, false,
                                                        fiber::quic::QuicCryptoSuite::ChaCha20Poly1305Sha256,
                                                        secret.data(), secret.size(), fiber::quic::kQuicV2Spec));
    ASSERT_TRUE(fiber::quic::quic_set_encryption_secret(state, fiber::quic::QuicEncryptionLevel::Application, true,
                                                        fiber::quic::QuicCryptoSuite::ChaCha20Poly1305Sha256,
                                                        secret.data(), secret.size(), fiber::quic::kQuicV2Spec));
    EXPECT_EQ(vec_from_array(state.application_write().packet->iv), hex("a6b5bc6ab7dafce30ffff5dd"));
    EXPECT_EQ(vec_from_array(state.application_write().header->storage_.chacha_key),
              hex("d659760d2ba434a226fd37b35c69e2da8211d10c4f12538787d65645d5d1b8e2"));

    // The next-generation secret comes from "quicv2 ku".
    auto derived = fiber::quic::quic_derive_next_read_key(state, fiber::quic::kQuicV2Spec);
    ASSERT_TRUE(derived.has_value());
    EXPECT_EQ(vec_from_bytes(state.next_application_read_secret().data(), state.next_application_read_secret().size()),
              hex("c69374c49e3d2a9466fa689e49d476db5d0dfbc87d32ceeaa6343fd0ae4c7d88"));
    ASSERT_TRUE(state.promote_application_keys(fiber::quic::kQuicV2Spec).has_value());
    EXPECT_EQ(vec_from_bytes(state.application_write_secret().data(), state.application_write_secret().size()),
              hex("c69374c49e3d2a9466fa689e49d476db5d0dfbc87d32ceeaa6343fd0ae4c7d88"));
}
