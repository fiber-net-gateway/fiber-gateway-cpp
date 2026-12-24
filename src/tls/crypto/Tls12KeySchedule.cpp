#include <fiber/tls/crypto/Tls12KeySchedule.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <string_view>

#include <fiber/common/Assert.h>

#include "TlsCryptoPrimitives.h"

namespace fiber::tls {

// ---------------------------------------------------------------------------
// TLS 1.2 PRF (RFC 5246 §5)
// ---------------------------------------------------------------------------

namespace {

[[nodiscard]] const TlsSuiteInfo &suite_info_or_assert(TlsCipherSuiteId suite, bool want_tls13) noexcept {
    const TlsSuiteInfo *info = tls_suite_info(suite);
    FIBER_ASSERT(info != nullptr && info->is_tls13 == want_tls13);
    return *info;
}

// P_hash: A(0) = seed', A(i) = HMAC(secret, A(i-1)),
// T(i) = HMAC(secret, A(i) || seed'), output = T(1) || T(2) || ...
// seed' = label || seed1 || seed2, streamed incrementally into a single
// key-reused TlsHmac (one HMAC_Init_ex per prf(), zero seed copies).
constexpr std::string_view kPrfLabelMaster = "master secret";
constexpr std::string_view kPrfLabelExtendedMaster = "extended master secret";
constexpr std::string_view kPrfLabelKeyExpansion = "key expansion";
constexpr std::string_view kPrfLabelClientFinished = "client finished";
constexpr std::string_view kPrfLabelServerFinished = "server finished";

[[nodiscard]] bool prf(TlsHashAlgorithm hash, std::span<const std::uint8_t> secret, std::string_view label,
                       std::span<const std::uint8_t> seed1, std::span<const std::uint8_t> seed2,
                       std::span<std::uint8_t> out) noexcept {
    const std::size_t hash_len = tls_hash_len(hash);
    FIBER_ASSERT(!out.empty() && out.size() <= 128); // largest consumer: key_block = 88
    FIBER_ASSERT(label.size() <= kPrfLabelExtendedMaster.size()); // longest label we use (22)

    const std::span<const std::uint8_t> label_bytes{reinterpret_cast<const std::uint8_t *>(label.data()), label.size()};

    TlsHmac hmac;
    std::array<std::uint8_t, TlsSecret::kMaxLen> a{};
    std::array<std::uint8_t, TlsSecret::kMaxLen> t{};
    bool ok = hmac.init(hash, secret) && hmac.update(label_bytes) && hmac.update(seed1) && hmac.update(seed2) &&
              hmac.final({a.data(), hash_len});
    for (std::size_t done = 0; ok && done < out.size(); done += hash_len) {
        ok = hmac.reset() && hmac.update({a.data(), hash_len}) && hmac.update(label_bytes) && hmac.update(seed1) &&
             hmac.update(seed2) && hmac.final({t.data(), hash_len});
        if (!ok) {
            break;
        }
        const std::size_t take = std::min(hash_len, out.size() - done);
        std::memcpy(out.data() + done, t.data(), take);
        if (done + hash_len < out.size()) {
            // A(i+1) = HMAC(secret, A(i)) — a chain SEPARATE from the T
            // outputs (RFC 5246 §5). `a` is fully absorbed by update() before
            // final() overwrites it in place.
            ok = hmac.reset() && hmac.update({a.data(), hash_len}) && hmac.final({a.data(), hash_len});
        }
    }
    tls_secure_wipe(a.data(), a.size());
    tls_secure_wipe(t.data(), t.size());
    return ok;
}

} // namespace

common::IoResult<TlsSecret> tls12_master_secret(TlsCipherSuiteId suite, std::span<const std::uint8_t> z,
                                                std::span<const std::uint8_t> client_random,
                                                std::span<const std::uint8_t> server_random) noexcept {
    const TlsSuiteInfo &info = suite_info_or_assert(suite, false);
    FIBER_ASSERT((z.size() == 32 || z.size() == 48) && client_random.size() == 32 && server_random.size() == 32);

    std::array<std::uint8_t, 48> out{};
    if (!prf(info.hash, z, kPrfLabelMaster, client_random, server_random, out)) {
        tls_secure_wipe(out.data(), out.size());
        return std::unexpected(common::IoErr::Unknown);
    }
    TlsSecret secret = TlsSecret::from_bytes(out);
    tls_secure_wipe(out.data(), out.size());
    return secret;
}

common::IoResult<TlsSecret> tls12_extended_master_secret(TlsCipherSuiteId suite, std::span<const std::uint8_t> z,
                                                         std::span<const std::uint8_t> session_hash) noexcept {
    const TlsSuiteInfo &info = suite_info_or_assert(suite, false);
    FIBER_ASSERT(z.size() == 32 || z.size() == 48); // premaster: X25519/P-256 or P-384
    FIBER_ASSERT(session_hash.size() == tls_hash_len(info.hash));

    std::array<std::uint8_t, 48> out{};
    if (!prf(info.hash, z, kPrfLabelExtendedMaster, session_hash, {}, out)) {
        tls_secure_wipe(out.data(), out.size());
        return std::unexpected(common::IoErr::Unknown);
    }
    TlsSecret secret = TlsSecret::from_bytes(out);
    tls_secure_wipe(out.data(), out.size());
    return secret;
}

common::IoResult<Tls12WriteKeys> tls12_key_block(TlsCipherSuiteId suite, const TlsSecret &master,
                                                 std::span<const std::uint8_t> client_random,
                                                 std::span<const std::uint8_t> server_random) noexcept {
    const TlsSuiteInfo &info = suite_info_or_assert(suite, false);
    FIBER_ASSERT(master.len() == 48); // RFC 5246 §6.3: always 48, both PRFs
    FIBER_ASSERT(client_random.size() == 32 && server_random.size() == 32);

    // MAC keys are empty for AEAD suites: key_block = c_key || s_key ||
    // c_iv || s_iv. The fixed IV length is suite-shaped: 4 for RFC 5288 GCM
    // (the other 8 nonce bytes ride the wire), 12 for RFC 7905 ChaCha20 (the
    // whole nonce is implicit). Seed order is server_random || client_random.
    const std::size_t iv_len = info.aead == TlsAeadAlgorithm::Chacha20Poly1305 ? 12 : 4;
    const std::size_t block_len = (static_cast<std::size_t>(2 * info.key_len)) + (2 * iv_len);
    std::array<std::uint8_t, 88> block{}; // largest: 2*32 key + 2*12 iv (chacha)
    if (!prf(info.hash, master.bytes(), kPrfLabelKeyExpansion, server_random, client_random,
             {block.data(), block_len})) {
        tls_secure_wipe(block.data(), block.size());
        return std::unexpected(common::IoErr::Unknown);
    }

    Tls12WriteKeys keys;
    keys.client.key_len = info.key_len;
    keys.client.iv_len = static_cast<std::uint8_t>(iv_len);
    keys.server.key_len = info.key_len;
    keys.server.iv_len = static_cast<std::uint8_t>(iv_len);
    std::memcpy(keys.client.key.data(), block.data(), info.key_len);
    std::memcpy(keys.server.key.data(), block.data() + info.key_len, info.key_len);
    std::memcpy(keys.client.iv.data(), block.data() + (static_cast<ptrdiff_t>(2 * info.key_len)), iv_len);
    std::memcpy(keys.server.iv.data(), block.data() + (static_cast<ptrdiff_t>(2 * info.key_len)) + iv_len, iv_len);
    tls_secure_wipe(block.data(), block.size());
    return keys;
}

common::IoResult<std::array<std::uint8_t, 12>>
tls12_verify_data(TlsCipherSuiteId suite, const TlsSecret &master, bool client,
                  std::span<const std::uint8_t> handshake_hash) noexcept {
    const TlsSuiteInfo &info = suite_info_or_assert(suite, false);
    FIBER_ASSERT(master.len() == 48); // RFC 5246 §6.3: always 48, both PRFs
    FIBER_ASSERT(handshake_hash.size() == tls_hash_len(info.hash));

    std::array<std::uint8_t, 12> out{};
    if (!prf(info.hash, master.bytes(), client ? kPrfLabelClientFinished : kPrfLabelServerFinished, handshake_hash, {},
             out)) {
        tls_secure_wipe(out.data(), out.size());
        return std::unexpected(common::IoErr::Unknown);
    }
    return out;
}

} // namespace fiber::tls
