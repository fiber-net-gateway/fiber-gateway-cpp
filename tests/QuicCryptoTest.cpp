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
#include "quic/QuicPacketCodec.h"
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
    fiber::quic::QuicHandshakeCrypto crypto{};

    auto initialized = fiber::quic::quic_init_initial_crypto(crypto, fiber::quic::QuicConnectionRole::Server, dcid,
                                                             fiber::quic::kQuicV1Spec);

    ASSERT_TRUE(initialized.has_value());
    ASSERT_TRUE(crypto.initial_ready());
    ASSERT_TRUE(crypto.initial_read_keys().ready());
    ASSERT_TRUE(crypto.initial_write_keys().ready());
    EXPECT_EQ(vec_from_array(crypto.initial_read_keys().packet->iv), hex("fa044b2f42a3fd3b46fb255c"));
    EXPECT_EQ(vec_from_array(crypto.initial_write_keys().packet->iv), hex("0ac1493ca1905853b0bba03e"));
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
    verify_aes_hp(crypto.initial_read_keys(), hex("9f50449e04a0e810283a1e9933adedd2"));
    verify_aes_hp(crypto.initial_write_keys(), hex("c206b8d9b9f0f37644430b490eeaa314"));
}

TEST(QuicCryptoTest, AppliesAndRemovesInitialHeaderProtection) {
    auto dcid = cid_from_hex("8394c8f03e515708");
    fiber::quic::QuicHandshakeCrypto crypto{};
    ASSERT_TRUE(fiber::quic::quic_init_initial_crypto(crypto, fiber::quic::QuicConnectionRole::Server, dcid,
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

    auto applied = fiber::quic::quic_apply_header_protection(packet, crypto.initial_read_keys(), datagram.data(),
                                                             datagram.size());
    ASSERT_TRUE(applied.has_value());
    EXPECT_NE(datagram[0], original_flags);

    auto removed = fiber::quic::quic_remove_header_protection(packet, crypto.initial_read_keys(), datagram.data(),
                                                              datagram.size());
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

    const auto initial_read = connection.packet_keys(fiber::quic::QuicEncryptionLevel::Initial, false);
    auto sealed = fiber::quic::quic_encrypt_packet_payload(packet, initial_read, plaintext.data(), plaintext.size(),
                                                           pn + packet.pn_len, datagram.size() - ciphertext_offset);
    ASSERT_TRUE(sealed.has_value());
    packet.packet_len = static_cast<std::size_t>(pn + packet.pn_len - datagram.data()) + *sealed;

    auto protected_header =
            fiber::quic::quic_apply_header_protection(packet, initial_read, datagram.data(), packet.packet_len);
    ASSERT_TRUE(protected_header.has_value());

    auto parsed = fiber::quic::quic_parse_packet_header(datagram.data(), datagram.size(), 0);
    ASSERT_TRUE(parsed.has_value());

    std::array<std::uint8_t, 64> decrypted{};
    auto opened = fiber::quic::quic_decrypt_initial_packet(connection, *parsed, datagram.data(), packet.packet_len,
                                                           decrypted.data(), decrypted.size());

    ASSERT_TRUE(opened.has_value());
    ASSERT_EQ(opened->len, plaintext.size());
    EXPECT_TRUE(std::equal(plaintext.begin(), plaintext.end(), opened->data));
    const auto *initial_space = connection.find_packet_number_space(fiber::quic::QuicEncryptionLevel::Initial);
    const auto *handshake_space = connection.find_packet_number_space(fiber::quic::QuicEncryptionLevel::Handshake);
    ASSERT_NE(initial_space, nullptr);
    ASSERT_NE(handshake_space, nullptr);
    EXPECT_EQ(initial_space->largest_received_packet_number, 2U);
    EXPECT_EQ(handshake_space->largest_received_packet_number, fiber::quic::kUnsetPacketNumber);
    EXPECT_EQ(connection.application_space().largest_received_packet_number, fiber::quic::kUnsetPacketNumber);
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

    const auto initial_read = connection.packet_keys(fiber::quic::QuicEncryptionLevel::Initial, false);
    auto sealed = fiber::quic::quic_encrypt_packet_payload(packet, initial_read, plaintext.data(), plaintext.size(),
                                                           pn + packet.pn_len, datagram.size() - ciphertext_offset);
    ASSERT_TRUE(sealed.has_value());
    packet.packet_len = static_cast<std::size_t>(pn + packet.pn_len - datagram.data()) + *sealed;
    ASSERT_TRUE(fiber::quic::quic_apply_header_protection(packet, initial_read, datagram.data(), packet.packet_len));
    datagram[packet.packet_len - 1] ^= 0x40;

    auto parsed = fiber::quic::quic_parse_packet_header(datagram.data(), datagram.size(), 0);
    ASSERT_TRUE(parsed.has_value());

    std::array<std::uint8_t, 64> decrypted{};
    auto opened = fiber::quic::quic_decrypt_initial_packet(connection, *parsed, datagram.data(), packet.packet_len,
                                                           decrypted.data(), decrypted.size());

    EXPECT_FALSE(opened.has_value());
    const auto *initial_space = connection.find_packet_number_space(fiber::quic::QuicEncryptionLevel::Initial);
    ASSERT_NE(initial_space, nullptr);
    EXPECT_EQ(initial_space->largest_received_packet_number, fiber::quic::kUnsetPacketNumber);
}

TEST(QuicCryptoTest, DerivesNextKeyPair) {
    // Set up application_read and application_write with a well-known AES-128-GCM
    // secret (32 bytes, which is the TLS 1.3 SHA-256 secret length for AES-128-GCM).
    const std::string ku_hex = "9ac72ae2655b796a2e76aeee5ac549a70bc028b7b5ee39ed6add81c59e5a5f06";
    auto secret = hex(ku_hex);
    ASSERT_EQ(secret.size(), 32U);

    fiber::quic::QuicApplicationCrypto crypto{};
    auto set_read =
            fiber::quic::quic_set_application_secret(crypto, false, fiber::quic::QuicCryptoSuite::Aes128GcmSha256,
                                                     secret.data(), secret.size(), fiber::quic::kQuicV1Spec);
    ASSERT_TRUE(set_read.has_value());
    auto set_write =
            fiber::quic::quic_set_application_secret(crypto, true, fiber::quic::QuicCryptoSuite::Aes128GcmSha256,
                                                     secret.data(), secret.size(), fiber::quic::kQuicV1Spec);
    ASSERT_TRUE(set_write.has_value());

    // Capture the original HP mask so we can verify it carries forward.
    const std::array<std::uint8_t, fiber::quic::kQuicHeaderProtectionSampleLength> sample{
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
    std::uint8_t original_hp_mask[fiber::quic::kQuicHeaderProtectionMaskLength]{};
    ASSERT_TRUE(fiber::quic::quic_header_protection_mask(crypto.read(), sample.data(), sample.size(), original_hp_mask)
                        .has_value());

    // Pre-derive the next-generation read key (write keys rotate on promote).
    auto derived = fiber::quic::quic_derive_next_read_key(crypto, fiber::quic::kQuicV1Spec);
    ASSERT_TRUE(derived.has_value());
    EXPECT_TRUE(crypto.next_keys_ready());
    EXPECT_TRUE(crypto.next_read().ready());
    EXPECT_FALSE(crypto.has_previous_read_storage());

    // Forward secrecy: read_secret() is updated in place to the next secret.
    const auto next_read_secret_span = crypto.read_secret();
    auto next_secret_read = vec_from_bytes(next_read_secret_span.data(), next_read_secret_span.size());
    EXPECT_NE(next_secret_read, secret);

    // Verify that HP material is carried forward (RFC 9001 §5.4.3).
    std::uint8_t next_hp_mask[fiber::quic::kQuicHeaderProtectionMaskLength]{};
    ASSERT_TRUE(fiber::quic::quic_header_protection_mask(crypto.next_read(), sample.data(), sample.size(), next_hp_mask)
                        .has_value());
    EXPECT_EQ(vec_from_bytes(next_hp_mask, sizeof(next_hp_mask)),
              vec_from_bytes(original_hp_mask, sizeof(original_hp_mask)));

    // Verify that the derived key/iv material differs from the current generation
    // (a sanity check that HKDF was actually applied).
    EXPECT_NE(vec_from_array(crypto.read().packet->iv), vec_from_array(crypto.next_read().packet->iv));
}

TEST(QuicCryptoTest, KeyPromotionRotatesApplicationKeys) {
    // Set up current keys with one secret and pre-derive next read key.
    const auto secret_a = hex("9ac72ae2655b796a2e76aeee5ac549a70bc028b7b5ee39ed6add81c59e5a5f06");
    ASSERT_EQ(secret_a.size(), 32U);

    fiber::quic::QuicApplicationCrypto crypto{};
    ASSERT_TRUE(fiber::quic::quic_set_application_secret(crypto, false, fiber::quic::QuicCryptoSuite::Aes128GcmSha256,
                                                         secret_a.data(), secret_a.size(), fiber::quic::kQuicV1Spec));
    ASSERT_TRUE(fiber::quic::quic_set_application_secret(crypto, true, fiber::quic::QuicCryptoSuite::Aes128GcmSha256,
                                                         secret_a.data(), secret_a.size(), fiber::quic::kQuicV1Spec));
    ASSERT_TRUE(fiber::quic::quic_derive_next_read_key(crypto, fiber::quic::kQuicV1Spec));
    EXPECT_FALSE(crypto.has_previous_read_storage());

    // Snapshot the next-generation read key material and current read IV.
    const auto current_read_iv_before = crypto.read().packet->iv;
    const auto next_secret_span = crypto.read_secret();
    const auto next_secret_before = vec_from_bytes(next_secret_span.data(), next_secret_span.size());
    const auto next_iv_before = crypto.next_read().packet->iv;

    // Promote current ← next (write key rotates on the fly from write_secret).
    ASSERT_TRUE(crypto.promote_keys(fiber::quic::kQuicV1Spec).has_value());
    EXPECT_EQ(vec_from_bytes(crypto.read_secret().data(), crypto.read_secret().size()), next_secret_before);
    EXPECT_EQ(vec_from_bytes(crypto.write_secret().data(), crypto.write_secret().size()), next_secret_before);
    EXPECT_EQ(crypto.read().packet->iv, next_iv_before);
    EXPECT_EQ(crypto.write().packet->iv, next_iv_before);
    EXPECT_TRUE(crypto.read().ready());
    EXPECT_TRUE(crypto.write().ready());
    EXPECT_TRUE(crypto.has_previous_read_storage());
    EXPECT_TRUE(crypto.previous_keys_ready());
    EXPECT_EQ(crypto.previous_read().packet->iv, current_read_iv_before);

    // Discarding previous read keys frees the on-demand storage.
    crypto.discard_previous_read();
    EXPECT_FALSE(crypto.previous_keys_ready());
    EXPECT_FALSE(crypto.has_previous_read_storage());
}

TEST(QuicCryptoTest, HandshakeStateReleasesOnceSpacesAndKeysDiscard) {
    const auto dcid = cid_from_hex("8394c8f03e515708");
    const auto secret = hex("9ac72ae2655b796a2e76aeee5ac549a70bc028b7b5ee39ed6add81c59e5a5f06");
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());

    EXPECT_FALSE(connection.has_handshake_state());
    ASSERT_TRUE(connection.init_initial_crypto(dcid));
    ASSERT_TRUE(connection.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Handshake, false,
                                                     fiber::quic::QuicCryptoSuite::Aes128GcmSha256, secret.data(),
                                                     secret.size()));
    ASSERT_TRUE(connection.install_encryption_secret(fiber::quic::QuicEncryptionLevel::EarlyData, false,
                                                     fiber::quic::QuicCryptoSuite::Aes128GcmSha256, secret.data(),
                                                     secret.size()));
    ASSERT_TRUE(connection.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, false,
                                                     fiber::quic::QuicCryptoSuite::Aes128GcmSha256, secret.data(),
                                                     secret.size()));
    EXPECT_TRUE(connection.has_handshake_state());
    EXPECT_TRUE(connection.early_read_ready());
    EXPECT_FALSE(connection.early_write_ready());

    connection.mark_packet_number_space_discarded(fiber::quic::QuicEncryptionLevel::Initial);
    connection.discard_encryption_level(fiber::quic::QuicEncryptionLevel::Initial);
    connection.maybe_release_handshake_state();
    EXPECT_TRUE(connection.has_handshake_state());

    connection.mark_packet_number_space_discarded(fiber::quic::QuicEncryptionLevel::Handshake);
    connection.discard_encryption_level(fiber::quic::QuicEncryptionLevel::Handshake);
    connection.maybe_release_handshake_state();
    // Server 0-RTT read key still live keeps handshake state alive until discarded.
    EXPECT_TRUE(connection.has_handshake_state());
    EXPECT_EQ(connection.find_packet_number_space(fiber::quic::QuicEncryptionLevel::Initial), nullptr);
    EXPECT_EQ(connection.find_packet_number_space(fiber::quic::QuicEncryptionLevel::Handshake), nullptr);

    connection.discard_encryption_level(fiber::quic::QuicEncryptionLevel::EarlyData);
    connection.maybe_release_handshake_state();
    EXPECT_FALSE(connection.has_handshake_state());
    EXPECT_TRUE(connection.app_crypto().read_ready());
}

TEST(QuicCryptoTest, DiscardedInitialKeysCannotReplaceApplicationState) {
    const auto dcid = cid_from_hex("8394c8f03e515708");
    const auto secret = hex("9ac72ae2655b796a2e76aeee5ac549a70bc028b7b5ee39ed6add81c59e5a5f06");
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    ASSERT_TRUE(connection.init_initial_crypto(dcid));
    ASSERT_TRUE(connection.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, false,
                                                     fiber::quic::QuicCryptoSuite::Aes128GcmSha256, secret.data(),
                                                     secret.size()));

    connection.mark_packet_number_space_discarded(fiber::quic::QuicEncryptionLevel::Initial);
    connection.discard_encryption_level(fiber::quic::QuicEncryptionLevel::Initial);
    EXPECT_TRUE(connection.initial_discarded());
    EXPECT_FALSE(connection.init_initial_crypto(dcid));
    EXPECT_TRUE(connection.app_crypto().read_ready());
}

TEST(QuicCryptoTest, ConnectionKeepsHandshakeStateOutOfLineAndApplicationInline) {
    EXPECT_LT(sizeof(fiber::quic::QuicApplicationCrypto), 1920U);
    EXPECT_LT(sizeof(fiber::quic::QuicConnection), 6200U);
    EXPECT_LE(sizeof(fiber::quic::QuicHeaderProtectionKeys), 256U);
    EXPECT_LE(sizeof(fiber::quic::QuicPacketProtectionKeys), 600U);
}

TEST(QuicCryptoTest, ProactivelyUpdatesApplicationKeysNearConfidentialityLimit) {
    const auto secret = hex("9ac72ae2655b796a2e76aeee5ac549a70bc028b7b5ee39ed6add81c59e5a5f06");
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    ASSERT_TRUE(connection.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, false,
                                                     fiber::quic::QuicCryptoSuite::Aes128GcmSha256, secret.data(),
                                                     secret.size()));
    ASSERT_TRUE(connection.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, true,
                                                     fiber::quic::QuicCryptoSuite::Aes128GcmSha256, secret.data(),
                                                     secret.size()));
    ASSERT_TRUE(fiber::quic::quic_derive_next_read_key(connection.app_crypto(), fiber::quic::kQuicV1Spec));

    connection.on_application_packet_encrypted(7);
    connection.on_application_packet_acked(7, std::chrono::steady_clock::now());
    auto &epoch = connection.app_crypto().epoch();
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
    EXPECT_TRUE(connection.app_crypto().previous_keys_ready());
    EXPECT_TRUE(connection.app_crypto().next_keys_ready());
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
    ASSERT_TRUE(connection.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, false,
                                                     fiber::quic::QuicCryptoSuite::Aes128GcmSha256, secret.data(),
                                                     secret.size()));
    ASSERT_TRUE(connection.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, true,
                                                     fiber::quic::QuicCryptoSuite::Aes128GcmSha256, secret.data(),
                                                     secret.size()));
    connection.app_crypto().epoch().encrypted_packets =
            fiber::quic::quic_confidentiality_limit(fiber::quic::QuicCryptoSuite::Aes128GcmSha256);

    EXPECT_FALSE(connection.prepare_application_packet_encryption());
    EXPECT_EQ(connection.close_error(), fiber::quic::QuicErrorCode::AeadLimitReached);
}

TEST(QuicCryptoTest, ClosesAtConnectionLifetimeAuthenticationFailureLimit) {
    const auto secret = hex("9ac72ae2655b796a2e76aeee5ac549a70bc028b7b5ee39ed6add81c59e5a5f06");
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    ASSERT_TRUE(connection.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, false,
                                                     fiber::quic::QuicCryptoSuite::Aes128GcmSha256, secret.data(),
                                                     secret.size()));
    connection.app_crypto().epoch().authentication_failures =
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
    fiber::quic::QuicHandshakeCrypto crypto{};

    auto initialized = fiber::quic::quic_init_initial_crypto(crypto, fiber::quic::QuicConnectionRole::Server, dcid,
                                                             fiber::quic::kQuicV2Spec);

    ASSERT_TRUE(initialized.has_value());
    ASSERT_TRUE(crypto.initial_ready());
    // Server reads with the client secret, writes with the server secret
    // (RFC 9369 Appendix A.1): IV via "quicv2 iv", HP via "quicv2 hp".
    EXPECT_EQ(vec_from_array(crypto.initial_read_keys().packet->iv), hex("91f73e2351d8fa91660e909f"));
    EXPECT_EQ(vec_from_array(crypto.initial_write_keys().packet->iv), hex("dd13c276499c0249d3310652"));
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
    verify_aes_hp(crypto.initial_read_keys(), hex("45b95e15235d6f45a6b19cbcb0294ba9"));
    verify_aes_hp(crypto.initial_write_keys(), hex("edf6d05c83121201b436e16877593c3a"));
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

    fiber::quic::QuicApplicationCrypto crypto{};
    ASSERT_TRUE(fiber::quic::quic_set_application_secret(crypto, false,
                                                         fiber::quic::QuicCryptoSuite::ChaCha20Poly1305Sha256,
                                                         secret.data(), secret.size(), fiber::quic::kQuicV2Spec));
    ASSERT_TRUE(fiber::quic::quic_set_application_secret(crypto, true,
                                                         fiber::quic::QuicCryptoSuite::ChaCha20Poly1305Sha256,
                                                         secret.data(), secret.size(), fiber::quic::kQuicV2Spec));
    EXPECT_EQ(vec_from_array(crypto.write().packet->iv), hex("a6b5bc6ab7dafce30ffff5dd"));
    EXPECT_EQ(vec_from_array(crypto.write().header->storage_.chacha_key),
              hex("d659760d2ba434a226fd37b35c69e2da8211d10c4f12538787d65645d5d1b8e2"));

    // The next-generation secret comes from "quicv2 ku".
    auto derived = fiber::quic::quic_derive_next_read_key(crypto, fiber::quic::kQuicV2Spec);
    ASSERT_TRUE(derived.has_value());
    EXPECT_EQ(vec_from_bytes(crypto.read_secret().data(), crypto.read_secret().size()),
              hex("c69374c49e3d2a9466fa689e49d476db5d0dfbc87d32ceeaa6343fd0ae4c7d88"));
    ASSERT_TRUE(crypto.promote_keys(fiber::quic::kQuicV2Spec).has_value());
    EXPECT_EQ(vec_from_bytes(crypto.write_secret().data(), crypto.write_secret().size()),
              hex("c69374c49e3d2a9466fa689e49d476db5d0dfbc87d32ceeaa6343fd0ae4c7d88"));
}

TEST(QuicCryptoTest, AdvanceNextReadSecretPreservesForwardSecrecyWithoutAllocatingNextKey) {
    const auto secret = hex("9ac72ae2655b796a2e76aeee5ac549a70bc028b7b5ee39ed6add81c59e5a5f06");
    ASSERT_EQ(secret.size(), 32U);

    fiber::quic::QuicApplicationCrypto crypto{};
    ASSERT_TRUE(fiber::quic::quic_set_application_secret(crypto, false, fiber::quic::QuicCryptoSuite::Aes128GcmSha256,
                                                         secret.data(), secret.size(), fiber::quic::kQuicV1Spec));
    ASSERT_TRUE(fiber::quic::quic_set_application_secret(crypto, true, fiber::quic::QuicCryptoSuite::Aes128GcmSha256,
                                                         secret.data(), secret.size(), fiber::quic::kQuicV1Spec));

    // Advance read secret eagerly for RFC 9001 §6.5 forward secrecy without
    // allocating the 592 B next-epoch AEAD key slot.
    ASSERT_TRUE(fiber::quic::quic_advance_next_read_secret(crypto, fiber::quic::kQuicV1Spec));
    EXPECT_TRUE(crypto.next_read_secret_ready());
    EXPECT_TRUE(crypto.next_keys_ready());
    EXPECT_FALSE(crypto.has_next_read_storage());
    EXPECT_FALSE(crypto.next_read().ready());
    EXPECT_NE(vec_from_bytes(crypto.read_secret().data(), crypto.read_secret().size()), secret);

    const auto next_secret = vec_from_bytes(crypto.read_secret().data(), crypto.read_secret().size());
    const auto old_read_iv = crypto.read().packet->iv;

    // Local TX-initiated key promotion derives the new read key on the stack
    // without allocating next_read_key_.
    ASSERT_TRUE(crypto.promote_keys(fiber::quic::kQuicV1Spec));
    EXPECT_FALSE(crypto.has_next_read_storage());
    EXPECT_FALSE(crypto.next_read_secret_ready());
    EXPECT_TRUE(crypto.has_previous_read_storage());
    EXPECT_EQ(crypto.previous_read().packet->iv, old_read_iv);
    EXPECT_EQ(vec_from_bytes(crypto.write_secret().data(), crypto.write_secret().size()), next_secret);
    EXPECT_EQ(crypto.read().packet->iv, crypto.write().packet->iv);
    EXPECT_NE(crypto.read().packet->iv, old_read_iv);
}

TEST(QuicCryptoTest, LazyNextReadKeyGatedByHandshakeConfirmedAndCachedPerGeneration) {
    const auto secret = hex("9ac72ae2655b796a2e76aeee5ac549a70bc028b7b5ee39ed6add81c59e5a5f06");
    ASSERT_EQ(secret.size(), 32U);

    // Sender and receiver start with identical Application keys.
    fiber::quic::QuicConnection sender(fiber::test::quic_endpoint(), fiber::test::quic_options());
    fiber::quic::QuicConnection receiver(fiber::test::quic_endpoint(), fiber::test::quic_options());
    for (auto *conn: {&sender, &receiver}) {
        ASSERT_TRUE(conn->install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, false,
                                                    fiber::quic::QuicCryptoSuite::Aes128GcmSha256, secret.data(),
                                                    secret.size()));
        ASSERT_TRUE(conn->install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, true,
                                                    fiber::quic::QuicCryptoSuite::Aes128GcmSha256, secret.data(),
                                                    secret.size()));
        ASSERT_TRUE(fiber::quic::quic_advance_next_read_secret(conn->app_crypto(), fiber::quic::kQuicV1Spec));
    }

    // Build a forged short-header packet whose protected header flips key_phase
    // (encode with sender after key promotion, then corrupt the AEAD tag).
    ASSERT_TRUE(sender.app_crypto().promote_keys(fiber::quic::kQuicV1Spec));
    sender.app_crypto().epoch().phase = true;

    const auto dcid = cid_from_hex("8394c8f03e515708");
    const std::array<std::uint8_t, 1> ping_payload{0x01};
    auto encode_flipped_packet = [&](std::array<std::uint8_t, 128> &wire, bool corrupt_tag) -> std::size_t {
        std::array<std::uint8_t, 64> pt{};
        fiber::quic::QuicPacketEncodeSpec spec{};
        spec.level = fiber::quic::QuicEncryptionLevel::Application;
        spec.dcid = dcid;
        spec.payload = ping_payload.data();
        spec.payload_len = ping_payload.size();
        spec.payload_frame_count = 1;
        spec.payload_ack_eliciting = true;
        // Keep the AEAD tag beyond the 16-byte header-protection sample so
        // corrupting the trailing tag byte does not disturb header unprotection.
        spec.min_packet_len = 64;
        auto encoded = fiber::quic::quic_encode_packet(sender, spec, {.data = pt.data(), .capacity = pt.size()},
                                                       wire.data(), wire.size());
        EXPECT_TRUE(encoded.has_value());
        if (!encoded) {
            return 0;
        }
        if (corrupt_tag) {
            wire[encoded->packet_len - 1] ^= 0x80U;
        }
        return encoded->packet_len;
    };

    // 1. Before confirm_handshake(): forged key_phase flip is rejected without
    // allocating next_read_key_.
    std::array<std::uint8_t, 128> pkt1{};
    const std::size_t pkt1_len = encode_flipped_packet(pkt1, /*corrupt_tag=*/true);
    ASSERT_GT(pkt1_len, 0U);
    EXPECT_FALSE(receiver.handshake_confirmed());
    EXPECT_FALSE(receiver.app_crypto().has_next_read_storage());
    auto dec1 = fiber::quic::quic_decode_packet(receiver, pkt1.data(), pkt1_len, dcid.size());
    EXPECT_FALSE(dec1.has_value());
    EXPECT_FALSE(receiver.app_crypto().has_next_read_storage());

    // 2. After confirm_handshake(): first forged key_phase flip materializes
    // next_read_key_ lazily and caches it; a second forged packet reuses the
    // exact same cached slot without re-deriving or re-allocating.
    receiver.confirm_handshake();
    std::array<std::uint8_t, 128> pkt2{};
    const std::size_t pkt2_len = encode_flipped_packet(pkt2, /*corrupt_tag=*/true);
    ASSERT_GT(pkt2_len, 0U);
    auto dec2 = fiber::quic::quic_decode_packet(receiver, pkt2.data(), pkt2_len, dcid.size());
    EXPECT_FALSE(dec2.has_value());
    EXPECT_TRUE(receiver.app_crypto().has_next_read_storage());
    EXPECT_TRUE(receiver.app_crypto().next_read().ready());
    const auto *cached_ptr = receiver.app_crypto().next_read().packet;
    ASSERT_NE(cached_ptr, nullptr);

    std::array<std::uint8_t, 128> pkt3{};
    const std::size_t pkt3_len = encode_flipped_packet(pkt3, /*corrupt_tag=*/true);
    ASSERT_GT(pkt3_len, 0U);
    auto dec3 = fiber::quic::quic_decode_packet(receiver, pkt3.data(), pkt3_len, dcid.size());
    EXPECT_FALSE(dec3.has_value());
    EXPECT_EQ(receiver.app_crypto().next_read().packet, cached_ptr);

    // 3. A valid peer key-update packet decrypts with the cached next_read_key_,
    // and promotion consumes and frees next_read_key_.
    std::array<std::uint8_t, 128> pkt4{};
    const std::size_t pkt4_len = encode_flipped_packet(pkt4, /*corrupt_tag=*/false);
    ASSERT_GT(pkt4_len, 0U);
    auto dec4 = fiber::quic::quic_decode_packet(receiver, pkt4.data(), pkt4_len, dcid.size());
    ASSERT_TRUE(dec4.has_value());
    EXPECT_EQ(dec4->read_epoch, fiber::quic::QuicReadKeyEpoch::Next);
    ASSERT_TRUE(receiver.app_crypto().promote_keys(fiber::quic::kQuicV1Spec));
    EXPECT_FALSE(receiver.app_crypto().has_next_read_storage());
}
