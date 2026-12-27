#include "quic/QuicCrypto.h"

#include <algorithm>
#include <cstring>

#include <openssl/aead.h>
#include <openssl/chacha.h>
#include <openssl/evp.h>
#include <openssl/hkdf.h>
#include <openssl/mem.h>

#include "quic/QuicTransportCodec.h"

namespace fiber::quic {

namespace {

constexpr char kTls13LabelPrefix[] = "tls13 ";
// Version-invariant (RFC 9369 swaps only the salt, not the initial-secret
// labels); the version-specific constants live in QuicVersion.h.
constexpr char kClientInitialLabel[] = "client in";
constexpr char kServerInitialLabel[] = "server in";

struct SuiteSpec {
    const EVP_AEAD *aead = nullptr;
    const EVP_MD *digest = nullptr;
    std::size_t key_len = 0;
    std::size_t secret_len = 0;
    std::size_t hp_len = 0;
    bool hp_chacha20 = false;
};

[[nodiscard]] SuiteSpec suite_spec(QuicCryptoSuite suite) noexcept {
    switch (suite) {
        case QuicCryptoSuite::InitialAes128GcmSha256:
        case QuicCryptoSuite::Aes128GcmSha256:
            return {.aead = EVP_aead_aes_128_gcm(),
                    .digest = EVP_sha256(),
                    .key_len = 16,
                    .secret_len = 32,
                    .hp_len = 16,
                    .hp_chacha20 = false};
        case QuicCryptoSuite::Aes256GcmSha384:
            return {.aead = EVP_aead_aes_256_gcm(),
                    .digest = EVP_sha384(),
                    .key_len = 32,
                    .secret_len = 48,
                    .hp_len = 32,
                    .hp_chacha20 = false};
        case QuicCryptoSuite::ChaCha20Poly1305Sha256:
            return {.aead = EVP_aead_chacha20_poly1305(),
                    .digest = EVP_sha256(),
                    .key_len = 32,
                    .secret_len = 32,
                    .hp_len = 32,
                    .hp_chacha20 = true};
    }
    return {};
}

[[nodiscard]] common::IoResult<void> hkdf_expand_label(const EVP_MD *digest, std::uint8_t *out, std::size_t out_len,
                                                       const std::uint8_t *secret, std::size_t secret_len,
                                                       const char *label, const std::uint8_t *context,
                                                       std::size_t context_len) noexcept {
    if ((out == nullptr && out_len != 0) || (secret == nullptr && secret_len != 0) || label == nullptr ||
        (context == nullptr && context_len != 0) || out_len > 0xffffU || context_len > 0xffU) {
        return std::unexpected(common::IoErr::Invalid);
    }

    const std::size_t label_len = std::strlen(label);
    constexpr std::size_t prefix_len = sizeof(kTls13LabelPrefix) - 1;
    // info carries fixed label/context rooms below; enforcing their capacity
    // here is what makes the fixed-size stack buffer sound.
    constexpr std::size_t kMaxLabelLen = 32;
    constexpr std::size_t kMaxContextLen = 32;
    if (prefix_len + label_len > 0xffU || label_len > kMaxLabelLen || context_len > kMaxContextLen) {
        return std::unexpected(common::IoErr::Invalid);
    }

    std::uint8_t info[2 + 1 + prefix_len + kMaxLabelLen + 1 + kMaxContextLen]{};
    std::size_t offset = 0;
    info[offset++] = static_cast<std::uint8_t>((out_len >> 8U) & 0xffU);
    info[offset++] = static_cast<std::uint8_t>(out_len & 0xffU);
    info[offset++] = static_cast<std::uint8_t>(prefix_len + label_len);
    std::memcpy(info + offset, kTls13LabelPrefix, prefix_len);
    offset += prefix_len;
    // The HKDF info structure length-prefixes label and context; neither
    // copy is meant to be null-terminated.
    // NOLINTNEXTLINE(bugprone-not-null-terminated-result)
    std::memcpy(info + offset, label, label_len);
    offset += label_len;
    info[offset++] = static_cast<std::uint8_t>(context_len);
    if (context_len != 0) {
        // NOLINTNEXTLINE(bugprone-not-null-terminated-result)
        std::memcpy(info + offset, context, context_len);
        offset += context_len;
    }

    if (!HKDF_expand(out, out_len, digest, secret, secret_len, info, offset)) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return {};
}

[[nodiscard]] common::IoResult<void>
derive_packet_protection_keys(QuicPacketProtectionKeyView keys,
                              const std::array<std::uint8_t, kQuicInitialSecretLength> &secret,
                              const QuicVersionSpec &version) noexcept {
    return quic_set_packet_protection_secret(keys, QuicCryptoSuite::InitialAes128GcmSha256, secret.data(),
                                             secret.size(), version);
}

[[nodiscard]] common::IoResult<void>
derive_packet_protection_keys_from_secret(QuicPacketProtectionKeyView keys, QuicCryptoSuite suite,
                                          const std::uint8_t *secret, std::size_t secret_len,
                                          const QuicVersionSpec &version) noexcept {
    const SuiteSpec spec = suite_spec(suite);
    if (!keys || spec.aead == nullptr || spec.digest == nullptr || secret == nullptr || secret_len != spec.secret_len) {
        return std::unexpected(common::IoErr::Invalid);
    }

    keys.packet->reset();
    keys.header->reset();
    keys.packet->suite = suite;
    keys.header->chacha20 = spec.hp_chacha20;

    std::array<std::uint8_t, kQuicMaxKeyLength> packet_key{};
    std::array<std::uint8_t, kQuicMaxHeaderProtectionKeyLength> hp_key{};
    auto cleanup_temp = [&]() noexcept {
        OPENSSL_cleanse(packet_key.data(), packet_key.size());
        OPENSSL_cleanse(hp_key.data(), hp_key.size());
    };

    auto derived = hkdf_expand_label(spec.digest, packet_key.data(), spec.key_len, secret, secret_len,
                                     version.key_label, nullptr, 0);
    if (!derived) {
        cleanup_temp();
        keys.packet->reset();
        keys.header->reset();
        return std::unexpected(derived.error());
    }
    derived = hkdf_expand_label(spec.digest, keys.packet->iv.data(), keys.packet->iv.size(), secret, secret_len,
                                version.iv_label, nullptr, 0);
    if (!derived) {
        cleanup_temp();
        keys.packet->reset();
        keys.header->reset();
        return std::unexpected(derived.error());
    }
    derived = hkdf_expand_label(spec.digest, hp_key.data(), spec.hp_len, secret, secret_len, version.hp_label, nullptr,
                                0);
    if (!derived) {
        cleanup_temp();
        keys.packet->reset();
        keys.header->reset();
        return std::unexpected(derived.error());
    }

    if (!EVP_AEAD_CTX_init(&keys.packet->aead, spec.aead, packet_key.data(), spec.key_len, EVP_AEAD_DEFAULT_TAG_LENGTH,
                           nullptr)) {
        cleanup_temp();
        keys.packet->reset();
        keys.header->reset();
        return std::unexpected(common::IoErr::Invalid);
    }
    keys.packet->aead_initialized = true;

    if (keys.header->chacha20) {
        std::memcpy(keys.header->storage_.chacha_key.data(), hp_key.data(), spec.hp_len);
    } else if (AES_set_encrypt_key(hp_key.data(), static_cast<unsigned>(spec.hp_len * 8U),
                                   &keys.header->storage_.aes_key) != 0) {
        cleanup_temp();
        keys.packet->reset();
        keys.header->reset();
        return std::unexpected(common::IoErr::Invalid);
    }
    cleanup_temp();

    keys.header->ready = true;
    keys.packet->ready = true;
    return {};
}

[[nodiscard]] common::IoResult<std::size_t>
packet_number_offset(const QuicPacketHeader &packet, const std::uint8_t *datagram, std::size_t datagram_len) noexcept {
    if (datagram == nullptr || packet.packet_data == nullptr || packet.protected_pn == nullptr ||
        packet.packet_data != datagram || packet.protected_pn < packet.packet_data) {
        return std::unexpected(common::IoErr::Invalid);
    }

    const std::size_t offset = static_cast<std::size_t>(packet.protected_pn - packet.packet_data);
    if (offset >= datagram_len) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return offset;
}

[[nodiscard]] common::IoResult<void> make_packet_nonce(const QuicPacketProtectionKeys &keys,
                                                       std::uint64_t packet_number,
                                                       std::uint8_t (&nonce)[kQuicInitialIvLength]) noexcept {
    if (!keys.ready) {
        return std::unexpected(common::IoErr::Invalid);
    }

    std::memcpy(nonce, keys.iv.data(), keys.iv.size());
    for (std::size_t i = 0; i < 8; ++i) {
        nonce[kQuicIvLength - 1 - i] ^=
                static_cast<std::uint8_t>((packet_number >> static_cast<unsigned>(i * 8U)) & 0xffU);
    }
    return {};
}

[[nodiscard]] common::IoResult<std::size_t> aead_header_len(const QuicPacketHeader &packet) noexcept {
    if (packet.packet_data == nullptr || packet.protected_pn == nullptr || packet.pn_len == 0 || packet.pn_len > 4 ||
        packet.protected_pn < packet.packet_data) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return static_cast<std::size_t>(packet.protected_pn - packet.packet_data) + packet.pn_len;
}

struct CachedRetryAead {
    EVP_AEAD_CTX ctx{};
    bool ready = false;

    explicit CachedRetryAead(const QuicVersionSpec &spec) noexcept {
        EVP_AEAD_CTX_zero(&ctx);
        ready = EVP_AEAD_CTX_init(&ctx, EVP_aead_aes_128_gcm(), spec.retry_key.data(), spec.retry_key.size(),
                                  EVP_AEAD_DEFAULT_TAG_LENGTH, nullptr) != 0;
    }

    ~CachedRetryAead() {
        if (ready) {
            EVP_AEAD_CTX_cleanup(&ctx);
        }
    }
};

[[nodiscard]] const EVP_AEAD_CTX *cached_retry_aead_ctx(const QuicVersionSpec &version) noexcept {
    if (version.version == kQuicVersion1 && version.retry_key.data() == kQuicV1Spec.retry_key.data() &&
        version.retry_key.size() == kQuicV1Spec.retry_key.size()) {
        static const CachedRetryAead kV1(kQuicV1Spec);
        return kV1.ready ? &kV1.ctx : nullptr;
    }
    if (version.version == kQuicVersion2 && version.retry_key.data() == kQuicV2Spec.retry_key.data() &&
        version.retry_key.size() == kQuicV2Spec.retry_key.size()) {
        static const CachedRetryAead kV2(kQuicV2Spec);
        return kV2.ready ? &kV2.ctx : nullptr;
    }
    return nullptr;
}

} // namespace

common::IoResult<QuicInitialSecrets> quic_derive_initial_secrets(const QuicVersionSpec &version,
                                                                 const QuicConnectionId &original_dcid) noexcept {
    QuicInitialSecrets secrets{};
    std::size_t secret_len = 0;
    if (!HKDF_extract(secrets.initial.data(), &secret_len, EVP_sha256(), original_dcid.data(), original_dcid.size(),
                      version.initial_salt.data(), version.initial_salt.size()) ||
        secret_len != secrets.initial.size()) {
        return std::unexpected(common::IoErr::Invalid);
    }

    auto expanded = hkdf_expand_label(EVP_sha256(), secrets.client.data(), secrets.client.size(),
                                      secrets.initial.data(), secrets.initial.size(), kClientInitialLabel, nullptr, 0);
    if (!expanded) {
        return std::unexpected(expanded.error());
    }
    expanded = hkdf_expand_label(EVP_sha256(), secrets.server.data(), secrets.server.size(), secrets.initial.data(),
                                 secrets.initial.size(), kServerInitialLabel, nullptr, 0);
    if (!expanded) {
        return std::unexpected(expanded.error());
    }
    return secrets;
}

common::IoResult<void>
quic_derive_initial_key_from_secret(const QuicVersionSpec &version,
                                    const std::array<std::uint8_t, kQuicInitialSecretLength> &initial_secret,
                                    bool server_secret, QuicProtectionKeySlot &out) noexcept {
    std::array<std::uint8_t, kQuicInitialSecretLength> directional_secret{};
    const char *label = server_secret ? kServerInitialLabel : kClientInitialLabel;
    auto expanded = hkdf_expand_label(EVP_sha256(), directional_secret.data(), directional_secret.size(),
                                      initial_secret.data(), initial_secret.size(), label, nullptr, 0);
    if (!expanded) {
        OPENSSL_cleanse(directional_secret.data(), directional_secret.size());
        out.reset();
        return std::unexpected(expanded.error());
    }
    auto derived = derive_packet_protection_keys(out.view(), directional_secret, version);
    OPENSSL_cleanse(directional_secret.data(), directional_secret.size());
    if (!derived) {
        out.reset();
        return std::unexpected(derived.error());
    }
    return {};
}

common::IoResult<void>
quic_derive_initial_key_slot(const QuicVersionSpec &version, const QuicConnectionId &destination_cid,
                             bool server_secret, QuicProtectionKeySlot &out,
                             std::array<std::uint8_t, kQuicInitialSecretLength> *initial_secret_out) noexcept {
    if (destination_cid.empty()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    std::array<std::uint8_t, kQuicInitialSecretLength> initial_secret{};
    std::size_t secret_len = 0;
    if (!HKDF_extract(initial_secret.data(), &secret_len, EVP_sha256(), destination_cid.data(), destination_cid.size(),
                      version.initial_salt.data(), version.initial_salt.size()) ||
        secret_len != initial_secret.size()) {
        OPENSSL_cleanse(initial_secret.data(), initial_secret.size());
        return std::unexpected(common::IoErr::Invalid);
    }

    auto derived = quic_derive_initial_key_from_secret(version, initial_secret, server_secret, out);
    if (derived && initial_secret_out != nullptr) {
        *initial_secret_out = initial_secret;
    }
    OPENSSL_cleanse(initial_secret.data(), initial_secret.size());
    return derived;
}

common::IoResult<void> quic_init_initial_crypto(QuicHandshakeCrypto &crypto, QuicConnectionRole role,
                                                const QuicConnectionId &original_dcid,
                                                const QuicVersionSpec &version) noexcept {
    if (crypto.initial_discarded) {
        return std::unexpected(common::IoErr::NotFound);
    }
    crypto.reset();
    return quic_reinit_initial_crypto(crypto, role, original_dcid, version);
}

common::IoResult<void> quic_reinit_initial_crypto(QuicHandshakeCrypto &crypto, QuicConnectionRole role,
                                                  const QuicConnectionId &destination_cid,
                                                  const QuicVersionSpec &version) noexcept {
    if (destination_cid.empty()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    auto secrets = quic_derive_initial_secrets(version, destination_cid);
    if (!secrets) {
        return std::unexpected(secrets.error());
    }

    crypto.reset_initial_keys();
    auto derived = derive_packet_protection_keys(crypto.initial_read_keys(),
                                                 role == QuicConnectionRole::Server ? secrets->client : secrets->server,
                                                 version);
    if (!derived) {
        crypto.reset_initial_keys();
        return std::unexpected(derived.error());
    }
    derived = derive_packet_protection_keys(crypto.initial_write_keys(),
                                            role == QuicConnectionRole::Server ? secrets->server : secrets->client,
                                            version);
    if (!derived) {
        crypto.reset_initial_keys();
        return std::unexpected(derived.error());
    }
    return {};
}

common::IoResult<void> quic_create_retry_integrity_tag(const QuicVersionSpec &version,
                                                       const QuicConnectionId &original_dcid,
                                                       const std::uint8_t *retry_packet, std::size_t retry_packet_len,
                                                       std::uint8_t *tag_out, std::size_t tag_len) noexcept {
    if ((retry_packet == nullptr && retry_packet_len != 0) || tag_out == nullptr || tag_len != kAeadTagLength ||
        original_dcid.size() > kMaxConnectionIdLength) {
        return std::unexpected(common::IoErr::Invalid);
    }

    std::uint8_t pseudo_packet[1 + kMaxConnectionIdLength + 1500];
    if (retry_packet_len > sizeof(pseudo_packet) - 1 - original_dcid.size()) {
        return std::unexpected(common::IoErr::MessageTooLarge);
    }
    std::size_t offset = 0;
    pseudo_packet[offset++] = original_dcid.size();
    if (!original_dcid.empty()) {
        std::memcpy(pseudo_packet + offset, original_dcid.data(), original_dcid.size());
        offset += original_dcid.size();
    }
    if (retry_packet_len != 0) {
        std::memcpy(pseudo_packet + offset, retry_packet, retry_packet_len);
        offset += retry_packet_len;
    }

    std::size_t out_len = tag_len;
    int ok = 0;
    if (const EVP_AEAD_CTX *cached = cached_retry_aead_ctx(version); cached != nullptr) {
        ok = EVP_AEAD_CTX_seal(cached, tag_out, &out_len, tag_len, version.retry_nonce.data(),
                               version.retry_nonce.size(), nullptr, 0, pseudo_packet, offset);
    } else {
        EVP_AEAD_CTX ctx;
        EVP_AEAD_CTX_zero(&ctx);
        if (!EVP_AEAD_CTX_init(&ctx, EVP_aead_aes_128_gcm(), version.retry_key.data(), version.retry_key.size(),
                               EVP_AEAD_DEFAULT_TAG_LENGTH, nullptr)) {
            return std::unexpected(common::IoErr::Invalid);
        }
        ok = EVP_AEAD_CTX_seal(&ctx, tag_out, &out_len, tag_len, version.retry_nonce.data(), version.retry_nonce.size(),
                               nullptr, 0, pseudo_packet, offset);
        EVP_AEAD_CTX_cleanup(&ctx);
    }
    if (!ok || out_len != tag_len) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return {};
}

common::IoResult<bool> quic_validate_retry_integrity_tag(const QuicVersionSpec &version,
                                                         const QuicConnectionId &original_dcid,
                                                         const std::uint8_t *retry_packet,
                                                         std::size_t retry_packet_len) noexcept {
    if (retry_packet == nullptr || retry_packet_len < kAeadTagLength) {
        return std::unexpected(common::IoErr::Invalid);
    }
    std::uint8_t expected[kAeadTagLength]{};
    auto created = quic_create_retry_integrity_tag(version, original_dcid, retry_packet,
                                                   retry_packet_len - kAeadTagLength, expected, sizeof(expected));
    if (!created) {
        return std::unexpected(created.error());
    }
    return CRYPTO_memcmp(expected, retry_packet + retry_packet_len - kAeadTagLength, sizeof(expected)) == 0;
}

common::IoResult<void> quic_set_packet_protection_secret(QuicPacketProtectionKeyView keys, QuicCryptoSuite suite,
                                                         const std::uint8_t *secret, std::size_t secret_len,
                                                         const QuicVersionSpec &version) noexcept {
    return derive_packet_protection_keys_from_secret(keys, suite, secret, secret_len, version);
}

common::IoResult<void> quic_set_handshake_secret(QuicHandshakeCrypto &crypto, QuicEncryptionLevel level,
                                                 bool write_secret, QuicCryptoSuite suite, const std::uint8_t *secret,
                                                 std::size_t secret_len, const QuicVersionSpec &version) noexcept {
    QuicPacketProtectionKeyView keys{};
    switch (level) {
        case QuicEncryptionLevel::EarlyData:
            keys = crypto.install_early_slot(write_secret);
            break;
        case QuicEncryptionLevel::Handshake:
            keys = write_secret ? crypto.handshake_write_keys() : crypto.handshake_read_keys();
            break;
        case QuicEncryptionLevel::Initial:
        case QuicEncryptionLevel::Application:
            return std::unexpected(common::IoErr::Invalid);
    }
    if (!keys) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return quic_set_packet_protection_secret(keys, suite, secret, secret_len, version);
}

common::IoResult<void> quic_set_application_secret(QuicApplicationCrypto &crypto, bool write_secret,
                                                   QuicCryptoSuite suite, const std::uint8_t *secret,
                                                   std::size_t secret_len, const QuicVersionSpec &version) noexcept {
    auto keys = write_secret ? crypto.write() : crypto.read();
    if (!keys) {
        return std::unexpected(common::IoErr::Invalid);
    }
    auto installed = quic_set_packet_protection_secret(keys, suite, secret, secret_len, version);
    if (!installed) {
        return std::unexpected(installed.error());
    }
    if (write_secret) {
        crypto.set_write_secret(secret, secret_len);
    } else {
        crypto.set_read_secret(secret, secret_len);
    }
    return {};
}

namespace {

[[nodiscard]] common::IoResult<void> derive_aead_key_from_secret(QuicCryptoSuite suite,
                                                                 std::span<const std::uint8_t> secret,
                                                                 QuicPacketProtectionKeys &out,
                                                                 const QuicVersionSpec &version) noexcept {
    const SuiteSpec spec = suite_spec(suite);
    if (spec.aead == nullptr || spec.digest == nullptr || secret.size() != spec.secret_len) {
        return std::unexpected(common::IoErr::Invalid);
    }

    out.reset();
    out.suite = suite;

    std::array<std::uint8_t, kQuicMaxKeyLength> packet_key{};
    auto derived = hkdf_expand_label(spec.digest, packet_key.data(), spec.key_len, secret.data(), secret.size(),
                                     version.key_label, nullptr, 0);
    if (!derived) {
        OPENSSL_cleanse(packet_key.data(), packet_key.size());
        out.reset();
        return std::unexpected(derived.error());
    }
    derived = hkdf_expand_label(spec.digest, out.iv.data(), out.iv.size(), secret.data(), secret.size(),
                                version.iv_label, nullptr, 0);
    if (!derived) {
        OPENSSL_cleanse(packet_key.data(), packet_key.size());
        out.reset();
        return std::unexpected(derived.error());
    }

    if (!EVP_AEAD_CTX_init(&out.aead, spec.aead, packet_key.data(), spec.key_len, EVP_AEAD_DEFAULT_TAG_LENGTH,
                           nullptr)) {
        OPENSSL_cleanse(packet_key.data(), packet_key.size());
        out.reset();
        return std::unexpected(common::IoErr::Invalid);
    }
    OPENSSL_cleanse(packet_key.data(), packet_key.size());
    out.aead_initialized = true;
    out.ready = true;
    return {};
}

[[nodiscard]] common::IoResult<void>
derive_next_aead_key(QuicCryptoSuite suite, std::span<const std::uint8_t> current_secret,
                     QuicPacketProtectionKeys &next, std::array<std::uint8_t, kQuicMaxSecretLength> &next_secret,
                     std::size_t &next_secret_len, const QuicVersionSpec &version) noexcept {
    const SuiteSpec spec = suite_spec(suite);
    if (spec.aead == nullptr || spec.digest == nullptr || current_secret.size() != spec.secret_len) {
        return std::unexpected(common::IoErr::Invalid);
    }

    next.reset();
    next_secret_len = 0;

    auto derived = hkdf_expand_label(spec.digest, next_secret.data(), spec.secret_len, current_secret.data(),
                                     current_secret.size(), version.ku_label, nullptr, 0);
    if (!derived) {
        OPENSSL_cleanse(next_secret.data(), next_secret.size());
        return std::unexpected(derived.error());
    }
    auto key_ready = derive_aead_key_from_secret(suite, {next_secret.data(), spec.secret_len}, next, version);
    if (!key_ready) {
        OPENSSL_cleanse(next_secret.data(), next_secret.size());
        return std::unexpected(key_ready.error());
    }
    next_secret_len = spec.secret_len;
    return {};
}

} // namespace

common::IoResult<void> quic_advance_next_read_secret(QuicApplicationCrypto &crypto,
                                                     const QuicVersionSpec &version) noexcept {
    if (crypto.next_read_secret_ready()) {
        return {};
    }
    auto current_read = crypto.read();
    const auto read_secret = crypto.read_secret();
    if (!current_read.ready() || read_secret.empty()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    const SuiteSpec spec = suite_spec(current_read.packet->suite);
    if (spec.digest == nullptr || read_secret.size() != spec.secret_len) {
        return std::unexpected(common::IoErr::Invalid);
    }

    std::array<std::uint8_t, kQuicMaxSecretLength> next_secret{};
    auto derived = hkdf_expand_label(spec.digest, next_secret.data(), spec.secret_len, read_secret.data(),
                                     read_secret.size(), version.ku_label, nullptr, 0);
    if (!derived) {
        OPENSSL_cleanse(next_secret.data(), next_secret.size());
        return std::unexpected(derived.error());
    }
    crypto.set_next_read_secret(next_secret.data(), spec.secret_len);
    OPENSSL_cleanse(next_secret.data(), next_secret.size());
    return {};
}

common::IoResult<void> quic_ensure_next_read_key(QuicApplicationCrypto &crypto,
                                                 const QuicVersionSpec &version) noexcept {
    if (crypto.next_read().ready()) {
        return {};
    }
    auto current_read = crypto.read();
    if (!current_read.ready() || !crypto.next_read_secret_ready()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    QuicPacketProtectionKeys *slot = crypto.ensure_next_read_storage();
    if (slot == nullptr) {
        return std::unexpected(common::IoErr::NoMem);
    }
    auto derived = derive_aead_key_from_secret(current_read.packet->suite, crypto.read_secret(), *slot, version);
    if (!derived) {
        crypto.discard_next_read();
        return std::unexpected(derived.error());
    }
    return {};
}

common::IoResult<void> quic_derive_next_read_key(QuicApplicationCrypto &crypto,
                                                 const QuicVersionSpec &version) noexcept {
    auto advanced = quic_advance_next_read_secret(crypto, version);
    if (!advanced) {
        return std::unexpected(advanced.error());
    }
    return quic_ensure_next_read_key(crypto, version);
}

common::IoResult<void> quic_promote_application_keys(QuicApplicationCrypto &crypto,
                                                     const QuicVersionSpec &version) noexcept {
    auto current_read = crypto.read();
    auto current_write = crypto.write();
    const auto write_secret = crypto.write_secret();
    if (!current_read.ready() || !current_write.ready() || !crypto.next_keys_ready() || write_secret.empty()) {
        return std::unexpected(common::IoErr::Invalid);
    }

    QuicPacketProtectionKeys new_write_key{};
    std::array<std::uint8_t, kQuicMaxSecretLength> new_write_secret{};
    std::size_t new_write_secret_len = 0;
    auto derived = derive_next_aead_key(current_write.packet->suite, write_secret, new_write_key, new_write_secret,
                                        new_write_secret_len, version);
    if (!derived) {
        return std::unexpected(derived.error());
    }

    QuicPacketProtectionKeys new_read_key{};
    if (auto next_read = crypto.next_read(); next_read.ready()) {
        new_read_key = std::move(*next_read.packet);
    } else {
        auto read_derived =
                derive_aead_key_from_secret(current_read.packet->suite, crypto.read_secret(), new_read_key, version);
        if (!read_derived) {
            OPENSSL_cleanse(new_write_secret.data(), new_write_secret.size());
            return std::unexpected(read_derived.error());
        }
    }

    auto committed = crypto.commit_promotion(std::move(new_read_key), std::move(new_write_key), new_write_secret.data(),
                                             new_write_secret_len);
    OPENSSL_cleanse(new_write_secret.data(), new_write_secret.size());
    return committed;
}

QuicPacketProtectionKeyView quic_handshake_packet_keys(QuicHandshakeCrypto &crypto, QuicEncryptionLevel level,
                                                       bool write_keys) noexcept {
    switch (level) {
        case QuicEncryptionLevel::Initial:
            return write_keys ? crypto.initial_write_keys() : crypto.initial_read_keys();
        case QuicEncryptionLevel::EarlyData:
            return write_keys ? crypto.early_write_keys() : crypto.early_read_keys();
        case QuicEncryptionLevel::Handshake:
            return write_keys ? crypto.handshake_write_keys() : crypto.handshake_read_keys();
        case QuicEncryptionLevel::Application:
            return {};
    }
    return {};
}

common::IoResult<void> quic_header_protection_mask(QuicPacketProtectionKeyView keys, const std::uint8_t *sample,
                                                   std::size_t sample_len,
                                                   std::uint8_t (&mask)[kQuicHeaderProtectionMaskLength]) noexcept {
    if (!keys || !keys.header->ready || sample == nullptr || sample_len < kQuicHeaderProtectionSampleLength) {
        return std::unexpected(common::IoErr::Invalid);
    }

    if (keys.header->chacha20) {
        std::uint32_t counter = 0;
        std::memcpy(&counter, sample, sizeof(counter));
        static constexpr std::uint8_t kZeros[kQuicHeaderProtectionMaskLength]{};
        CRYPTO_chacha_20(mask, kZeros, kQuicHeaderProtectionMaskLength, keys.header->storage_.chacha_key.data(),
                         sample + 4, counter);
        return {};
    }

    std::uint8_t encrypted[AES_BLOCK_SIZE]{};
    AES_encrypt(sample, encrypted, &keys.header->storage_.aes_key);
    std::memcpy(mask, encrypted, kQuicHeaderProtectionMaskLength);
    return {};
}

common::IoResult<void> quic_apply_header_protection(QuicPacketHeader &packet, QuicPacketProtectionKeyView keys,
                                                    std::uint8_t *datagram, std::size_t datagram_len) noexcept {
    auto pn_offset = packet_number_offset(packet, datagram, datagram_len);
    if (!pn_offset) {
        return std::unexpected(pn_offset.error());
    }
    const std::size_t sample_offset = *pn_offset + 4;
    if (sample_offset > datagram_len || datagram_len - sample_offset < kQuicHeaderProtectionSampleLength ||
        packet.pn_len == 0 || packet.pn_len > 4 || datagram_len - *pn_offset < packet.pn_len) {
        return std::unexpected(common::IoErr::Invalid);
    }

    std::uint8_t mask[kQuicHeaderProtectionMaskLength]{};
    auto masked = quic_header_protection_mask(keys, datagram + sample_offset, datagram_len - sample_offset, mask);
    if (!masked) {
        return std::unexpected(masked.error());
    }

    const std::uint8_t flag_mask = packet.long_header ? 0x0fU : 0x1fU;
    datagram[0] ^= static_cast<std::uint8_t>(mask[0] & flag_mask);
    for (std::uint8_t i = 0; i < packet.pn_len; ++i) {
        datagram[*pn_offset + i] ^= mask[1 + i];
    }
    packet.protected_flags = datagram[0];
    packet.flags = datagram[0];
    return {};
}

common::IoResult<void> quic_remove_header_protection(QuicPacketHeader &packet, QuicPacketProtectionKeyView keys,
                                                     std::uint8_t *datagram, std::size_t datagram_len) noexcept {
    auto pn_offset = packet_number_offset(packet, datagram, datagram_len);
    if (!pn_offset) {
        return std::unexpected(pn_offset.error());
    }
    const std::size_t sample_offset = *pn_offset + 4;
    if (sample_offset > datagram_len || datagram_len - sample_offset < kQuicHeaderProtectionSampleLength) {
        return std::unexpected(common::IoErr::Invalid);
    }

    std::uint8_t mask[kQuicHeaderProtectionMaskLength]{};
    auto masked = quic_header_protection_mask(keys, datagram + sample_offset, datagram_len - sample_offset, mask);
    if (!masked) {
        return std::unexpected(masked.error());
    }

    packet.protected_flags = datagram[0];
    const std::uint8_t flag_mask = packet.long_header ? 0x0fU : 0x1fU;
    datagram[0] ^= static_cast<std::uint8_t>(mask[0] & flag_mask);
    packet.flags = datagram[0];
    const std::uint8_t pn_len = static_cast<std::uint8_t>((packet.flags & kPacketFlagPnLengthMask) + 1);
    if (datagram_len - *pn_offset < pn_len) {
        return std::unexpected(common::IoErr::Invalid);
    }
    for (std::uint8_t i = 0; i < pn_len; ++i) {
        datagram[*pn_offset + i] ^= mask[1 + i];
    }
    return {};
}

common::IoResult<std::size_t> quic_encrypt_packet_payload(const QuicPacketHeader &packet,
                                                          QuicPacketProtectionKeyView keys,
                                                          const std::uint8_t *plaintext, std::size_t plaintext_len,
                                                          std::uint8_t *out, std::size_t out_cap) noexcept {
    if (!keys || !keys.packet->ready || (plaintext == nullptr && plaintext_len != 0) || out == nullptr) {
        return std::unexpected(common::IoErr::Invalid);
    }

    auto header_len = aead_header_len(packet);
    if (!header_len) {
        return std::unexpected(header_len.error());
    }
    std::uint8_t nonce[kQuicInitialIvLength]{};
    auto made_nonce = make_packet_nonce(*keys.packet, packet.packet_number, nonce);
    if (!made_nonce) {
        return std::unexpected(made_nonce.error());
    }

    std::size_t out_len = 0;
    if (!EVP_AEAD_CTX_seal(&keys.packet->aead, out, &out_len, out_cap, nonce, sizeof(nonce), plaintext, plaintext_len,
                           packet.packet_data, *header_len)) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return out_len;
}

common::IoResult<QuicSlice> quic_decrypt_aead_payload(const QuicPacketHeader &packet, QuicPacketProtectionKeyView keys,
                                                      std::uint8_t *plaintext, std::size_t plaintext_cap) noexcept {
    if (!keys || !keys.packet->ready || plaintext == nullptr || packet.packet_data == nullptr ||
        packet.ciphertext == nullptr) {
        return std::unexpected(common::IoErr::Invalid);
    }

    auto header_len = aead_header_len(packet);
    if (!header_len) {
        return std::unexpected(header_len.error());
    }

    std::uint8_t nonce[kQuicInitialIvLength]{};
    auto made_nonce = make_packet_nonce(*keys.packet, packet.packet_number, nonce);
    if (!made_nonce) {
        return std::unexpected(made_nonce.error());
    }

    std::size_t plaintext_len = 0;
    if (!EVP_AEAD_CTX_open(&keys.packet->aead, plaintext, &plaintext_len, plaintext_cap, nonce, sizeof(nonce),
                           packet.ciphertext, packet.ciphertext_len, packet.packet_data, *header_len)) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return QuicSlice{.data = plaintext, .len = plaintext_len};
}

std::uint64_t quic_confidentiality_limit(QuicCryptoSuite suite) noexcept {
    switch (suite) {
        case QuicCryptoSuite::InitialAes128GcmSha256:
        case QuicCryptoSuite::Aes128GcmSha256:
        case QuicCryptoSuite::Aes256GcmSha384:
            return std::uint64_t{1} << 23U;
        case QuicCryptoSuite::ChaCha20Poly1305Sha256:
            return std::uint64_t{1} << 62U;
    }
    return 0;
}

std::uint64_t quic_integrity_limit(QuicCryptoSuite suite) noexcept {
    switch (suite) {
        case QuicCryptoSuite::InitialAes128GcmSha256:
        case QuicCryptoSuite::Aes128GcmSha256:
        case QuicCryptoSuite::Aes256GcmSha384:
            return std::uint64_t{1} << 52U;
        case QuicCryptoSuite::ChaCha20Poly1305Sha256:
            return std::uint64_t{1} << 36U;
    }
    return 0;
}

common::IoResult<QuicSlice> quic_decrypt_packet_payload(QuicPacketHeader &packet, QuicPacketNumberSpace &space,
                                                        QuicPacketProtectionKeyView keys, std::uint8_t *datagram,
                                                        std::size_t datagram_len, std::uint8_t *plaintext,
                                                        std::size_t plaintext_cap) noexcept {
    if (!keys.ready() || plaintext == nullptr) {
        return std::unexpected(common::IoErr::Invalid);
    }

    auto unprotected = quic_remove_header_protection(packet, keys, datagram, datagram_len);
    if (!unprotected) {
        return std::unexpected(unprotected.error());
    }
    auto read_pn = quic_read_packet_number(packet, space);
    if (!read_pn) {
        return std::unexpected(read_pn.error());
    }

    auto header_len = aead_header_len(packet);
    if (!header_len || *header_len > datagram_len || packet.ciphertext == nullptr) {
        return std::unexpected(common::IoErr::Invalid);
    }

    auto opened = quic_decrypt_aead_payload(packet, keys, plaintext, plaintext_cap);
    if (!opened) {
        return std::unexpected(opened.error());
    }

    space.record_received_packet_number(packet.packet_number);
    return *opened;
}

common::IoResult<QuicSlice> quic_decrypt_initial_packet(QuicConnection &connection, QuicPacketHeader &packet,
                                                        std::uint8_t *datagram, std::size_t datagram_len,
                                                        std::uint8_t *plaintext, std::size_t plaintext_cap) noexcept {
    if (packet.level != QuicEncryptionLevel::Initial || !connection.initial_keys_ready()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    QuicPacketNumberSpace *space = connection.find_packet_number_space(packet.level);
    if (space == nullptr) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return quic_decrypt_packet_payload(packet, *space, connection.packet_keys(QuicEncryptionLevel::Initial, false),
                                       datagram, datagram_len, plaintext, plaintext_cap);
}

} // namespace fiber::quic
