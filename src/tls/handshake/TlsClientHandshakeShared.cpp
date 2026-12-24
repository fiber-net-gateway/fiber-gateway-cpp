#include "TlsClientHandshakeShared.h"

#include <array>
#include <utility>

#include "../crypto/TlsCryptoPrimitives.h"
#include "TlsTranscript.h"

#include <fiber/tls/handshake/TlsHandshakeCodec.h>

namespace fiber::tls {

common::IoResult<TlsKeyExchange> tls_client_kx_offer(TlsNamedGroup group) noexcept {
    TlsKeyExchange kx = TlsKeyExchange::create(group);
    auto generated = kx.generate();
    if (!generated.has_value()) {
        return std::unexpected(generated.error());
    }
    return kx;
}

bool tls_client_hello_build(TlsClientHelloState &hello, const TlsClientConfig &cfg, const TlsSessionOffer *session,
                            bool psk_offered, bool early_data_ext, bool second, std::uint16_t share_group,
                            std::span<const std::uint8_t> cookie, std::span<std::uint8_t> dst,
                            std::size_t &out_len) noexcept {
    if (!second) {
        // CH1 draws fresh entropy; CH2 keeps CH1's random and session_id
        // (RFC 8446 §4.1.4 — only key_share/cookie change). QUIC sends an
        // empty legacy_session_id (RFC 9001 §8.4), so skip drawing unused
        // entropy for it.
        if (!tls_random_bytes(hello.client_random) || (cfg.quic == nullptr && !tls_random_bytes(hello.session_id))) {
            return false;
        }
    }

    // supported_versions narrows to the config bounds (09 §4.2); the domain
    // is {1.2, 1.3} with 1.3 the ceiling, so the list is 0-2 entries,
    // descending. An empty window (min > max) fails the encode below.
    std::array<std::uint16_t, 2> versions{};
    std::size_t version_count = 0;
    const bool offers_tls13 = cfg.max_version >= kTlsVersionTls13 && cfg.min_version <= kTlsVersionTls13;
    if (offers_tls13) {
        versions[version_count++] = kTlsVersionTls13;
    }
    if (cfg.max_version >= kTlsVersionTls12 && cfg.min_version <= kTlsVersionTls12) {
        versions[version_count++] = kTlsVersionTls12;
    }
    if (version_count == 0) {
        return false; // empty window (min > max): no offer to send
    }

    TlsClientHelloInput in{};
    // Only generate an upfront key_share pair when TLS 1.3 is offered; a
    // TLS 1.2-only client generates its ephemeral keypair on the server's SKE
    // curve and omits the 1.3-only key_share extension.
    if (offers_tls13) {
        auto kx = tls_client_kx_offer(static_cast<TlsNamedGroup>(share_group));
        if (!kx.has_value()) {
            return false;
        }
        hello.kx = std::move(*kx);
        hello.kx_group = static_cast<TlsNamedGroup>(share_group);
        in.key_share_group = share_group;
        in.key_share = hello.kx.public_value().bytes();
    } else {
        hello.kx.reset();
    }

    in.random = hello.client_random;
    // Middlebox compat mode is TLS-over-TCP only — QUIC clients send an
    // EMPTY legacy_session_id (RFC 9001 §8.4; BoringSSL servers reject a
    // non-empty one with illegal_parameter).
    in.session_id =
            cfg.quic != nullptr ? std::span<const std::uint8_t>{} : std::span<const std::uint8_t>{hello.session_id};
    // Suite offer: the config override wins when set. Every entry must be a
    // registry TLS 1.3 suite — an unknown or 1.2-only id fails the build
    // rather than silently shrinking the offer.
    if (cfg.cipher_suites.empty()) {
        hello.offered_suites = tls_effective_suite_order();
    } else {
        for (const std::uint16_t raw: cfg.cipher_suites) {
            const TlsSuiteInfo *info = tls_suite_info(static_cast<TlsCipherSuiteId>(raw));
            if (info == nullptr || !info->is_tls13) {
                return false;
            }
        }
        hello.offered_suites = cfg.cipher_suites;
    }
    in.cipher_suites = hello.offered_suites;
    in.supported_groups = kOfferedGroups;
    in.signature_algorithms = kOfferedSigalgs;
    in.offered_versions = {versions.data(), version_count};
    in.cookie = cookie;
    if (cfg.verify_ip.empty()) {
        in.sni_host = cfg.sni_host;
    }
    in.alpn = cfg.alpn;
    // 0x39 rides both CH1 and the HRR rebuild (10 §5): QUIC-only, presence
    // driven by the config staging.
    if (cfg.quic != nullptr) {
        in.quic_transport_params = cfg.quic_transport_params;
    }
    if (psk_offered) {
        const TlsSuiteInfo *psk_info = tls_suite_info(session->suite);
        if (psk_info == nullptr || !psk_info->is_tls13) {
            return false;
        }
        in.has_psk = true;
        in.psk_identity = session->identity;
        in.psk_obfuscated_ticket_age = session->obfuscated_ticket_age;
        in.psk_binder_len = static_cast<std::uint8_t>(tls_hash_len(psk_info->hash));
        in.early_data = early_data_ext && !second; // HRR kills 0-RTT (06 §2.2)
    }

    const auto encoded = tls_encode_client_hello(in, dst);
    if (!encoded.has_value()) {
        return false;
    }
    out_len = encoded->len;
    hello.binder_off = in.has_psk ? encoded->binder_block_offset : 0;
    return true;
}

bool tls_client_backfill_psk_binder(TlsKeySchedule13 &sched, std::span<std::uint8_t> ch_bytes, std::size_t binder_off,
                                    const TlsTranscript13 *base, std::span<std::uint8_t> out_ch_hash) noexcept {
    if (binder_off == 0) {
        return true;
    }
    auto binder_key = sched.binder_key(TlsPskBinderKind::Resumption);
    if (!binder_key.has_value()) {
        return false;
    }
    struct SecretWipeGuard {
        TlsSecret &secret;
        ~SecretWipeGuard() noexcept { secret.wipe(); }
    } binder_key_guard{*binder_key};
    const std::size_t mac_len = binder_key->len();
    std::array<std::uint8_t, 64> digest{};
    TlsHash ch1_prefix;
    if (base != nullptr) {
        FIBER_ASSERT(out_ch_hash.empty());
        TlsTranscript13 truncated = base->fork();
        if (!truncated.update({ch_bytes.data(), binder_off}) || !truncated.snapshot_digest({digest.data(), mac_len})) {
            return false;
        }
    } else {
        if (!ch1_prefix.init(sched.hash()) || !ch1_prefix.update({ch_bytes.data(), binder_off})) {
            return false;
        }
        if (!out_ch_hash.empty()) {
            // Fork the running SHA state so Hash(CH1) can continue over only
            // the backfilled binder tail instead of hashing CH1 a second time.
            TlsHash truncated = ch1_prefix;
            if (!truncated.final(digest)) {
                return false;
            }
        } else if (!ch1_prefix.final(digest)) {
            return false;
        }
    }
    // Binder bytes start 3 past the binders-length prefix: be16(1+len),
    // u8(len), then the MAC.
    if (!tls13_psk_binder_mac(*binder_key, {digest.data(), mac_len}, {ch_bytes.data() + binder_off + 3, mac_len})
                 .has_value()) {
        return false;
    }
    if (!out_ch_hash.empty()) {
        FIBER_ASSERT(base == nullptr && out_ch_hash.size() == mac_len);
        if (!ch1_prefix.update({ch_bytes.data() + binder_off, ch_bytes.size() - binder_off}) ||
            !ch1_prefix.final(out_ch_hash)) {
            return false;
        }
    }
    return true;
}

bool tls_client_init_early_write(const TlsSessionOffer &session, const TlsSecret &early_secret,
                                 TlsRecordCipher &write) noexcept {
    TlsRecordCipher fresh;
    auto derived = tls13_traffic_keys(early_secret, session.suite);
    if (!derived.has_value()) {
        return false;
    }
    TlsTrafficKeys &keys = *derived;
    const bool ok = fresh.init(session.suite, TlsRecordProtectionKind::Tls13, {keys.key.data(), keys.key_len},
                               {keys.iv.data(), keys.iv_len})
                            .has_value();
    keys.wipe();
    if (!ok) {
        return false;
    }
    write = std::move(fresh);
    return true;
}

} // namespace fiber::tls
