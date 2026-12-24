#include <fiber/tls/crypto/Tls13KeySchedule.h>

#include <array>
#include <cstring>
#include <string_view>

#include <fiber/common/Assert.h>

#include "TlsCryptoPrimitives.h"

namespace fiber::tls {

// ---------------------------------------------------------------------------
// 1.3 internals: HKDF-Expand-Label and the derivation tree
// ---------------------------------------------------------------------------

namespace {

constexpr std::string_view kTls13LabelPrefix = "tls13 "; // same constant as QUIC's

constexpr std::string_view kLabelDerived = "derived";
constexpr std::string_view kLabelExternalBinder = "ext binder";
constexpr std::string_view kLabelResumptionBinder = "res binder";
constexpr std::string_view kLabelClientEarly = "c e traffic";
constexpr std::string_view kLabelClientHs = "c hs traffic";
constexpr std::string_view kLabelServerHs = "s hs traffic";
constexpr std::string_view kLabelClientApp = "c ap traffic";
constexpr std::string_view kLabelServerApp = "s ap traffic";
constexpr std::string_view kLabelResumptionMaster = "res master";
constexpr std::string_view kLabelResumptionPsk = "resumption";
constexpr std::string_view kLabelTrafficUpdate = "traffic upd";
constexpr std::string_view kLabelFinished = "finished";
constexpr std::string_view kLabelKey = "key";
constexpr std::string_view kLabelIv = "iv";

// HkdfLabel = BE16(length) || u8(label_len) || "tls13 " || label ||
//             u8(context_len) || context  (RFC 8446 §7.1)
[[nodiscard]] bool expand_label(std::span<std::uint8_t> out, TlsHashAlgorithm hash,
                                std::span<const std::uint8_t> secret, std::string_view label,
                                std::span<const std::uint8_t> context) noexcept {
    constexpr std::size_t kMaxHkdfLabelLen = 2 + 1 + 255 + 1 + 255;
    FIBER_ASSERT(!out.empty() && out.size() <= 0xFFFF);
    FIBER_ASSERT(kTls13LabelPrefix.size() + label.size() <= 255);
    FIBER_ASSERT(context.size() <= 255);
    FIBER_ASSERT(2 + 1 + kTls13LabelPrefix.size() + label.size() + 1 + context.size() <= kMaxHkdfLabelLen);

    std::uint8_t info[kMaxHkdfLabelLen];
    std::size_t n = 0;
    info[n++] = static_cast<std::uint8_t>(out.size() >> 8);
    info[n++] = static_cast<std::uint8_t>(out.size());
    info[n++] = static_cast<std::uint8_t>(kTls13LabelPrefix.size() + label.size());
    std::memcpy(info + n, kTls13LabelPrefix.data(), kTls13LabelPrefix.size());
    n += kTls13LabelPrefix.size();
    std::memcpy(info + n, label.data(), label.size());
    n += label.size();
    info[n++] = static_cast<std::uint8_t>(context.size());
    if (!context.empty()) { // an empty context may be a null span: memcpy(_, nullptr, 0) is UB
        std::memcpy(info + n, context.data(), context.size());
    }
    n += context.size();
    return tls_hkdf_expand(out, hash, secret, {info, n});
}

// Derive-Secret(secret, label, transcript_hash) — context = the hash bytes.
[[nodiscard]] common::IoResult<TlsSecret> derive_secret(const TlsSecret &secret, std::string_view label,
                                                        std::span<const std::uint8_t> transcript_hash,
                                                        TlsHashAlgorithm hash, std::uint8_t hash_len) noexcept {
    std::array<std::uint8_t, TlsSecret::kMaxLen> buf{};
    if (!expand_label({buf.data(), hash_len}, hash, secret.bytes(), label, transcript_hash)) {
        tls_secure_wipe(buf.data(), buf.size());
        return std::unexpected(common::IoErr::Unknown);
    }
    TlsSecret out = TlsSecret::from_bytes({buf.data(), hash_len});
    tls_secure_wipe(buf.data(), buf.size());
    return out;
}

// Derive-Secret(secret, label, "") — the "" is the empty message SEQUENCE, so
// the context is Transcript-Hash("") = Hash(nothing): a full-length digest
// (SHA-256 e3 b0 c4 42 ...), never a zero-length span. Pinned by RFC 8448
// §3/§4 ("tls13 derived", "res binder"); contrast "finished"/"key"/"iv"/
// "traffic upd", whose empty context is a literal zero-length span.
[[nodiscard]] common::IoResult<TlsSecret> derive_secret_empty_transcript(const TlsSecret &secret,
                                                                         std::string_view label, TlsHashAlgorithm hash,
                                                                         std::uint8_t hash_len) noexcept {
    return derive_secret(secret, label, tls_empty_hash(hash), hash, hash_len);
}

// Precomputed no-PSK Early Secret = HKDF-Extract(zeros(hash_len), zeros(hash_len))
// for SHA-256 (RFC 8448 §3) and SHA-384. Avoids a runtime HKDF-Extract on every
// TlsKeySchedule13 construction (including PSK flows that overwrite it next).
constexpr std::array<std::uint8_t, 32> kNoPskEarlySecretSha256 = {
        0x33, 0xAD, 0x0A, 0x1C, 0x60, 0x7E, 0xC0, 0x3B, 0x09, 0xE6, 0xCD, 0x98, 0x93, 0x68, 0x0C, 0xE2,
        0x10, 0xAD, 0xF3, 0x00, 0xAA, 0x1F, 0x26, 0x60, 0xE1, 0xB2, 0x2E, 0x10, 0xF1, 0x70, 0xF9, 0x2A};
constexpr std::array<std::uint8_t, 48> kNoPskEarlySecretSha384 = {
        0x7E, 0xE8, 0x20, 0x6F, 0x55, 0x70, 0x02, 0x3E, 0x6D, 0xC7, 0x51, 0x9E, 0xB1, 0x07, 0x3B, 0xC4,
        0xE7, 0x91, 0xAD, 0x37, 0xB5, 0xC3, 0x82, 0xAA, 0x10, 0xBA, 0x18, 0xE2, 0x35, 0x7E, 0x71, 0x69,
        0x71, 0xF9, 0x36, 0x2F, 0x2C, 0x2F, 0xE2, 0xA7, 0x6B, 0xFD, 0x78, 0xDF, 0xEC, 0x4E, 0xA9, 0xB5};

// HKDF-Extract(salt, ikm) into a TlsSecret-sized buffer. The scratch is
// EVP_MAX_MD_SIZE (64) per the adapter contract, even though only hash_len
// bytes are meaningful.
[[nodiscard]] common::IoResult<TlsSecret> extract_secret(std::span<const std::uint8_t> salt,
                                                         std::span<const std::uint8_t> ikm, TlsHashAlgorithm hash,
                                                         std::uint8_t hash_len) noexcept {
    std::array<std::uint8_t, 64> buf{};
    if (!tls_hkdf_extract(buf, hash, ikm, salt)) {
        tls_secure_wipe(buf.data(), buf.size());
        return std::unexpected(common::IoErr::Unknown);
    }
    TlsSecret out = TlsSecret::from_bytes({buf.data(), hash_len});
    tls_secure_wipe(buf.data(), buf.size());
    return out;
}

[[nodiscard]] const TlsSuiteInfo &suite_info_or_assert(TlsCipherSuiteId suite, bool want_tls13) noexcept {
    const TlsSuiteInfo *info = tls_suite_info(suite);
    FIBER_ASSERT(info != nullptr && info->is_tls13 == want_tls13);
    return *info;
}

} // namespace

// ---------------------------------------------------------------------------
// TlsKeySchedule13
// ---------------------------------------------------------------------------

TlsKeySchedule13::TlsKeySchedule13(TlsCipherSuiteId suite) noexcept :
    suite_(suite), hash_(suite_info_or_assert(suite, true).hash),
    hash_len_(static_cast<std::uint8_t>(tls_hash_len(hash_))),
    current_secret_(TlsSecret::from_bytes(hash_ == TlsHashAlgorithm::Sha256
                                                  ? std::span<const std::uint8_t>{kNoPskEarlySecretSha256}
                                                  : std::span<const std::uint8_t>{kNoPskEarlySecretSha384})) {}

TlsKeySchedule13::~TlsKeySchedule13() { current_secret_.wipe(); }

common::IoResult<void> TlsKeySchedule13::set_psk(std::span<const std::uint8_t> psk) noexcept {
    FIBER_ASSERT(stage_ == Stage::Early && !binder_done_ && !early_done_ && !psk_set_);
    psk_set_ = true;

    // An empty PSK normalizes to zeros(hash_len): same Early Secret as the
    // no-PSK construction, so set_psk({}) == the constructor default.
    if (psk.empty()) {
        return {};
    }
    static constexpr std::array<std::uint8_t, TlsSecret::kMaxLen> kZeroSalt{};
    std::array<std::uint8_t, 64> buf{};
    if (!tls_hkdf_extract(buf, hash_, psk, {kZeroSalt.data(), hash_len_})) {
        tls_secure_wipe(buf.data(), buf.size());
        return std::unexpected(common::IoErr::Unknown);
    }
    current_secret_.wipe();
    current_secret_ = TlsSecret::from_bytes({buf.data(), hash_len_});
    tls_secure_wipe(buf.data(), buf.size());
    return {};
}

common::IoResult<TlsSecret> TlsKeySchedule13::binder_key(TlsPskBinderKind kind) noexcept {
    FIBER_ASSERT(stage_ == Stage::Early && !binder_done_ && psk_set_);
    binder_done_ = true;
    return derive_secret_empty_transcript(
            current_secret_, kind == TlsPskBinderKind::External ? kLabelExternalBinder : kLabelResumptionBinder, hash_,
            hash_len_);
}

common::IoResult<TlsSecret>
TlsKeySchedule13::client_early_traffic_secret(std::span<const std::uint8_t> hash_client_hello) noexcept {
    FIBER_ASSERT(stage_ == Stage::Early && !early_done_);
    FIBER_ASSERT(hash_client_hello.size() == hash_len_);
    early_done_ = true;
    return derive_secret(current_secret_, kLabelClientEarly, hash_client_hello, hash_, hash_len_);
}

common::IoResult<void> TlsKeySchedule13::handshake_secrets(std::span<const std::uint8_t> z,
                                                           std::span<const std::uint8_t> hash_ch_sh,
                                                           TlsSecret &client_hs, TlsSecret &server_hs) noexcept {
    FIBER_ASSERT(stage_ == Stage::Early && (z.size() == 32 || z.size() == 48) && hash_ch_sh.size() == hash_len_);

    common::IoResult<TlsSecret> derived =
            derive_secret_empty_transcript(current_secret_, kLabelDerived, hash_, hash_len_);
    if (!derived.has_value()) {
        return std::unexpected(derived.error());
    }
    common::IoResult<TlsSecret> handshake = extract_secret(derived->bytes(), z, hash_, hash_len_);
    derived->wipe();
    if (!handshake.has_value()) {
        return std::unexpected(handshake.error());
    }

    common::IoResult<TlsSecret> client = derive_secret(*handshake, kLabelClientHs, hash_ch_sh, hash_, hash_len_);
    if (!client.has_value()) {
        handshake->wipe();
        return std::unexpected(client.error());
    }
    common::IoResult<TlsSecret> server = derive_secret(*handshake, kLabelServerHs, hash_ch_sh, hash_, hash_len_);
    if (!server.has_value()) {
        client->wipe();
        handshake->wipe();
        return std::unexpected(server.error());
    }
    current_secret_.wipe();
    current_secret_ = std::move(*handshake);
    client_hs = std::move(*client);
    server_hs = std::move(*server);
    stage_ = Stage::Handshake;
    return {};
}

common::IoResult<void> TlsKeySchedule13::application_secrets(std::span<const std::uint8_t> hash_ch_server_fin,
                                                             TlsSecret &client_app0, TlsSecret &server_app0) noexcept {
    FIBER_ASSERT(stage_ == Stage::Handshake && hash_ch_server_fin.size() == hash_len_);

    common::IoResult<TlsSecret> derived =
            derive_secret_empty_transcript(current_secret_, kLabelDerived, hash_, hash_len_);
    if (!derived.has_value()) {
        return std::unexpected(derived.error());
    }
    // Master Secret: HKDF-Extract(derived, zeros(hash_len)) — like the Early
    // Secret's no-PSK input, the "" IKM is zeros(hash_len), not empty (RFC
    // 8448 §3 line ~327: IKM = 32 zero octets).
    static constexpr std::array<std::uint8_t, TlsSecret::kMaxLen> kZeroIkm{};
    common::IoResult<TlsSecret> master =
            extract_secret(derived->bytes(), {kZeroIkm.data(), hash_len_}, hash_, hash_len_);
    derived->wipe();
    if (!master.has_value()) {
        return std::unexpected(master.error());
    }

    common::IoResult<TlsSecret> client = derive_secret(*master, kLabelClientApp, hash_ch_server_fin, hash_, hash_len_);
    if (!client.has_value()) {
        master->wipe();
        return std::unexpected(client.error());
    }
    common::IoResult<TlsSecret> server = derive_secret(*master, kLabelServerApp, hash_ch_server_fin, hash_, hash_len_);
    if (!server.has_value()) {
        client->wipe();
        master->wipe();
        return std::unexpected(server.error());
    }
    current_secret_.wipe();
    current_secret_ = std::move(*master);
    client_app0 = std::move(*client);
    server_app0 = std::move(*server);
    stage_ = Stage::Application;
    return {};
}

common::IoResult<TlsSecret>
TlsKeySchedule13::resumption_master_secret(std::span<const std::uint8_t> hash_ch_client_fin) noexcept {
    FIBER_ASSERT(stage_ == Stage::Application && !resumption_done_ && hash_ch_client_fin.size() == hash_len_);
    resumption_done_ = true;
    return derive_secret(current_secret_, kLabelResumptionMaster, hash_ch_client_fin, hash_, hash_len_);
}

// ---------------------------------------------------------------------------
// free functions
// ---------------------------------------------------------------------------

common::IoResult<TlsTrafficKeys> tls13_traffic_keys(const TlsSecret &secret, TlsCipherSuiteId suite) noexcept {
    const TlsSuiteInfo &info = suite_info_or_assert(suite, true);
    FIBER_ASSERT(secret.len() == tls_hash_len(info.hash));

    TlsTrafficKeys keys;
    keys.key_len = info.key_len;
    keys.iv_len = 12;
    if (!expand_label({keys.key.data(), info.key_len}, info.hash, secret.bytes(), kLabelKey, {}) ||
        !expand_label(keys.iv, info.hash, secret.bytes(), kLabelIv, {})) {
        keys.wipe();
        return std::unexpected(common::IoErr::Unknown);
    }
    return keys;
}

common::IoResult<TlsSecret> tls13_key_update(const TlsSecret &current) noexcept {
    FIBER_ASSERT(current.len() == 32 || current.len() == 48);
    const TlsHashAlgorithm hash = current.len() == 32 ? TlsHashAlgorithm::Sha256 : TlsHashAlgorithm::Sha384;
    return derive_secret(current, kLabelTrafficUpdate, {}, hash, current.len());
}

common::IoResult<TlsSecret> tls13_resumption_psk(const TlsSecret &resumption_master,
                                                 std::span<const std::uint8_t> nonce) noexcept {
    FIBER_ASSERT(resumption_master.len() == 32 || resumption_master.len() == 48);
    FIBER_ASSERT(nonce.size() <= 255);
    const TlsHashAlgorithm hash = resumption_master.len() == 32 ? TlsHashAlgorithm::Sha256 : TlsHashAlgorithm::Sha384;
    // Expand-Label(secret, label, context): here the nonce IS the context —
    // unlike "finished"/"key"/"iv" whose empty context is a literal empty span.
    return derive_secret(resumption_master, kLabelResumptionPsk, nonce, hash, resumption_master.len());
}

common::IoResult<void> tls13_finished_mac(const TlsSecret &traffic_secret,
                                          std::span<const std::uint8_t> transcript_hash,
                                          std::span<std::uint8_t> out_mac) noexcept {
    FIBER_ASSERT(out_mac.size() >= traffic_secret.len());
    FIBER_ASSERT(transcript_hash.size() == traffic_secret.len());

    const TlsHashAlgorithm hash = traffic_secret.len() == 32 ? TlsHashAlgorithm::Sha256 : TlsHashAlgorithm::Sha384;
    std::array<std::uint8_t, TlsSecret::kMaxLen> buf{};
    if (!expand_label({buf.data(), traffic_secret.len()}, hash, traffic_secret.bytes(), kLabelFinished, {})) {
        tls_secure_wipe(buf.data(), buf.size());
        return std::unexpected(common::IoErr::Unknown);
    }
    TlsSecret finished_key = TlsSecret::from_bytes({buf.data(), traffic_secret.len()});
    tls_secure_wipe(buf.data(), buf.size());

    TlsHmac hmac;
    bool ok = hmac.init(hash, finished_key.bytes()) && hmac.update(transcript_hash) &&
              hmac.final({out_mac.data(), traffic_secret.len()});
    finished_key.wipe();
    if (!ok) {
        return std::unexpected(common::IoErr::Unknown);
    }
    return {};
}

common::IoResult<void> tls13_psk_binder_mac(const TlsSecret &binder_key,
                                            std::span<const std::uint8_t> truncated_ch_hash,
                                            std::span<std::uint8_t> out_mac) noexcept {
    FIBER_ASSERT(out_mac.size() >= binder_key.len());

    // The binder uses the FINISHED construction (RFC 8446 §4.2.11.2, "is
    // computed in the same way as the Finished message"): the binder_key is
    // first expanded into a finished key, then MACed — not used as an HMAC
    // key directly. Pinned by RFC 8448 §4 (binder = 3a dd 4f b2 ...).
    const TlsHashAlgorithm hash = binder_key.len() == 32 ? TlsHashAlgorithm::Sha256 : TlsHashAlgorithm::Sha384;
    std::array<std::uint8_t, TlsSecret::kMaxLen> buf{};
    if (!expand_label({buf.data(), binder_key.len()}, hash, binder_key.bytes(), kLabelFinished, {})) {
        tls_secure_wipe(buf.data(), buf.size());
        return std::unexpected(common::IoErr::Unknown);
    }
    TlsSecret finished_key = TlsSecret::from_bytes({buf.data(), binder_key.len()});
    tls_secure_wipe(buf.data(), buf.size());

    TlsHmac hmac;
    bool ok = hmac.init(hash, finished_key.bytes()) && hmac.update(truncated_ch_hash) &&
              hmac.final({out_mac.data(), binder_key.len()});
    finished_key.wipe();
    if (!ok) {
        return std::unexpected(common::IoErr::Unknown);
    }
    return {};
}

} // namespace fiber::tls
