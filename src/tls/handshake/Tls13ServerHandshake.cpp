#include "Tls13ServerHandshake.h"

#include <algorithm>
#include <cstring>
#include <utility>

#include "../crypto/TlsCryptoPrimitives.h"

#include <fiber/tls/TlsVersion.h>
#include <fiber/tls/crypto/TlsCertificate.h>
#include <fiber/tls/crypto/TlsSignature.h>
#include <fiber/tls/handshake/TlsExtensionCodec.h>
#include <fiber/tls/record/TlsRecord.h>

namespace fiber::tls {

namespace {

constexpr std::size_t kServerCvCtxLen = sizeof("TLS 1.3, server CertificateVerify") - 1;
constexpr std::size_t kClientCvCtxLen = sizeof("TLS 1.3, client CertificateVerify") - 1;
constexpr std::size_t kCvContentMax = 64 + kClientCvCtxLen + 1 + 48; // 64 spaces + ctx + NUL + SHA-384

// CertificateVerify content (RFC 8446 §4.4.3) — the mirror of the client's
// file-local builder: 64×0x20, the context string, a zero byte, then the
// transcript snapshot.
void build_cert_verify_content(std::span<std::uint8_t> out, std::span<const char> context,
                               std::span<const std::uint8_t> transcript_hash) noexcept {
    FIBER_ASSERT(out.size() == 64 + context.size() + 1 + transcript_hash.size());
    std::memset(out.data(), 0x20, 64);
    std::memcpy(out.data() + 64, context.data(), context.size());
    out[64 + context.size()] = 0x00;
    std::memcpy(out.data() + 64 + context.size() + 1, transcript_hash.data(), transcript_hash.size());
}

[[nodiscard]] bool span_equal(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b) noexcept {
    return a.size() == b.size() && (a.empty() || std::memcmp(a.data(), b.data(), a.size()) == 0);
}

} // namespace

Tls13ServerHandshake::Tls13ServerHandshake(const Mount &mount) noexcept :
    ctx_(mount.ctx), cfg_(mount.cfg), resumption_(mount.resumption), minter_(mount.minter), hello_(mount.hello),
    early_(mount.early), out_(mount.out) {}

Tls13ServerHandshake::~Tls13ServerHandshake() {
    // Explicit wipes at the handoff points the 02 contract names; the
    // schedule and key exchange wipe themselves. Secrets already moved into
    // state_ arrive here moved-from (pre-wiped).
    client_hs_.wipe();
    server_hs_.wipe();
    client_app0_.wipe();
    server_app0_.wipe();
    resumption_master_.wipe();
    client_early_.wipe();
    resumed_binder_key_.wipe();
}

// =====================================================================
// Entry: ClientHello → parameter selection → the whole server flight
// =====================================================================

void Tls13ServerHandshake::start(const TlsClientHello &ch, std::span<const std::uint8_t> body) noexcept {
    // The shell already rejected a non-null compression method and version
    // mismatches at the fork; what remains 1.3-specific here: the mandatory
    // offers (RFC 8446 §4.2: signature_algorithms, supported_groups,
    // key_share in a full handshake).
    if (!ch.has_signature_algorithms || !ch.has_supported_groups || !ch.has_key_share) {
        fail(TlsAlertDesc::MissingExtension);
        return;
    }

    // The NST mint gate rides the MODES extension alone (RFC 8446 §4.2.9:
    // servers must not send tickets unless psk_dhe_ke was offered — a
    // standing extension every resumable client sends, PSK offer or not).
    psk_dhe_ke_offered_ =
            ch.has_psk_key_exchange_modes && tls_psk_modes_contains(ch.psk_key_exchange_modes, kTlsPskModePskDheKe);

    // ---- PSK cascade (§2.4) — before preference selection: an accepted
    // ticket FIXES the suite (the binder binds it). Structure violations are
    // fatal; every gate miss (miss/age/suite/no-dhe-mode) merely drops the
    // ticket onto the full-handshake path. ----
    if (ch.has_pre_shared_key) {
        TlsAlertDesc alert = TlsAlertDesc::InternalError;
        const PskOutcome psk = try_accept_psk(ch, body, nullptr, alert);
        if (psk == PskOutcome::Fatal) {
            fail(alert);
            return;
        }
    }

    // ---- negotiation (server preference order, §10.2; resumed = ticket suite) ----
    if (!psk_accepted_ && !tls_server_suite_select(ch, true, suite_)) {
        fail(TlsAlertDesc::HandshakeFailure);
        return;
    }
    TlsNamedGroup group = TlsNamedGroup::X25519;
    if (!tls_server_group_select(ch, group)) {
        fail(TlsAlertDesc::HandshakeFailure); // no shared group at all — HRR cannot help
        return;
    }

    // ---- transcript starts over the ClientHello (the suite fixes the hash) ----
    if (!t13_.init(suite_info()->hash)) {
        fail(TlsAlertDesc::InternalError);
        return;
    }
    feed13(TlsHandshakeType::ClientHello, body);

    TlsKeyShareView share;
    const auto found = tls_find_client_key_share(ch.key_share_entries, group, share);
    if (!found.has_value()) {
        fail(TlsAlertDesc::DecodeError);
        return;
    }
    if (!found.value()) {
        // The client supports our preferred group but sent no share for it
        // (RFC 8446 §4.2.8): one HelloRetryRequest asking for it.
        hrr_group_ = group;
        send_hello_retry(ch);
        return;
    }

    // ---- key exchange: stack local; destroyed right after SH encode ----
    TlsKeyExchange kx = TlsKeyExchange::create(group);
    TlsKxShared z = kx.encap(share.key_exchange);
    struct KxWipeGuard {
        TlsKxShared &shared;
        ~KxWipeGuard() noexcept { shared.wipe(); }
    } z_guard{z};
    switch (z.status) {
        case TlsKxStatus::Ok:
            break;
        case TlsKxStatus::BadPeerData:
            fail(TlsAlertDesc::IllegalParameter); // invalid client point
            return;
        case TlsKxStatus::PrimitiveFail:
        default:
            fail(TlsAlertDesc::InternalError);
            return;
    }

    if (!tls_random_bytes(hello_.server_random)) {
        fail(TlsAlertDesc::InternalError);
        return;
    }
    // No HRR on this path: the saved binder key is no longer needed.
    resumed_binder_key_.wipe();
    if (!sched_.has_value()) {
        sched_.emplace(suite_);
    }
    if (psk_accepted_) {
        // The early read secret must leave the schedule while it is still in
        // its Early stage — send_server_flight's handshake_secrets() advances
        // past it long before the 0-RTT read swap runs. Only derive it when
        // 0-RTT could be accepted or a keylog callback wants the secret.
        const bool need_early_secret =
                (cfg_.enable_early_data && ch.has_early_data && resumed_max_early_ > 0) || cfg_.keylog != nullptr;
        if (need_early_secret) {
            snapshot13();
            auto early = sched_->client_early_traffic_secret({hash_buf_.data(), hash_len()});
            if (!early.has_value()) {
                fail(TlsAlertDesc::InternalError);
                return;
            }
            client_early_ = std::move(early).value();
            keylog_secret(kTlsKeylogLabelClientEarlyTraffic, client_early_);
        }
    }
    send_server_flight(ch, group, kx.public_value().bytes(), z.bytes(), false);
}

// =====================================================================
// PSK cascade (§2.4) and binder verification
// =====================================================================

Tls13ServerHandshake::PskOutcome Tls13ServerHandshake::try_accept_psk(const TlsClientHello &ch,
                                                                      std::span<const std::uint8_t> body,
                                                                      const TlsTranscript13 *base,
                                                                      TlsAlertDesc &alert) noexcept {
    alert = TlsAlertDesc::InternalError;
    if (!ch.has_psk_key_exchange_modes) {
        // pre_shared_key without psk_key_exchange_modes (RFC 8446 §4.2.9).
        alert = TlsAlertDesc::MissingExtension;
        return PskOutcome::Fatal;
    }
    psk_dhe_ke_offered_ = tls_psk_modes_contains(ch.psk_key_exchange_modes, kTlsPskModePskDheKe);

    // pre_shared_key must be the CH's LAST extension and every identity must
    // carry a binder (RFC 8446 §4.2.11). The decoder walks the extension body
    // exactly, so "last" reduces to: the binders vector runs to the body end.
    if (ch.psk_binder_block_offset + 2 + ch.psk_binders.size() != body.size() ||
        ch.psk_identity_count != ch.psk_binder_count) {
        alert = TlsAlertDesc::IllegalParameter;
        return PskOutcome::Fatal;
    }
    if (!psk_dhe_ke_offered_) {
        return PskOutcome::Reject; // psk_ke-only offer: the ticket is ignored, full handshake
    }
    // mTLS parity with TLS 1.2 (Tls12ServerHandshake::try_resume_12): tickets
    // do not bind a client certificate chain, so a server requesting client
    // certificates must fall back to a full handshake instead of bypassing
    // CertificateRequest via PSK resumption.
    if (cfg_.client_trust != nullptr) {
        return PskOutcome::Reject;
    }

    // ---- identity[0] (§2.4: v1 consults exactly the first offer) ----
    TlsPskIdentityView id{};
    const auto has_id = tls_psk_identity_at(ch.psk_identities, 0, id);
    if (!has_id.has_value()) {
        alert = TlsAlertDesc::DecodeError;
        return PskOutcome::Fatal;
    }
    if (!has_id.value() || id.identity.empty() || id.identity.size() > kMaxPskIdentityLen) {
        return PskOutcome::Reject; // no/oversized identity — drop the ticket
    }

    // ---- lookup (hook owns the returned bytes; miss = full handshake). The
    // CH's SNI rides along so the stateless open can check the ticket's AAD
    // name binding, and now_unix_ms is the same clock snapshot the age gate
    // below uses — the lookup's expiry and the gate can never disagree. The
    // server's current early-data context rides with them: the implementer's
    // mint-time comparison is the 0-RTT consistency gate (10 §6.1). ----
    TlsResumedSession resumed{};
    if (resumption_ == nullptr || resumption_->lookup == nullptr ||
        !resumption_->lookup(resumption_->ctx, id.identity, ch.server_name, cfg_.now_unix_ms,
                             cfg_.quic_early_data_context, resumed)) {
        return PskOutcome::Reject;
    }

    // ---- version gate: the lookup is version-blind, so a 1.2 ticket offered
    // in a 1.3 CH (never legitimate, always possible) is a plain miss. ----
    if (resumed.version != TlsProtocolVersion::Tls13) {
        return PskOutcome::Reject;
    }

    // ---- face gate (BoringSSL ssl_session_is_resumable parity): a ticket
    // minted on the other face — QUIC offered to TCP or TCP offered to QUIC —
    // is a plain miss, not a fatal error. ----
    if (resumed.quic != (cfg_.quic != nullptr)) {
        return PskOutcome::Reject;
    }

    // ---- suite gate: the ticket's suite must be a 1.3 suite the CH offered ----
    const TlsSuiteInfo *info = tls_suite_info(resumed.suite);
    if (info == nullptr || !info->is_tls13 ||
        !tls_server_list_contains(ch.cipher_suites, static_cast<std::uint16_t>(resumed.suite))) {
        return PskOutcome::Reject;
    }

    // ---- age gate: |client_age − server_age| ≤ 60 s (§10.4). obfuscated_age
    // = age + ticket_age_add mod 2^32; ticket lifetimes sit far below the
    // wrap horizon, so plain int64 arithmetic suffices. ----
    const std::uint32_t client_age = id.obfuscated_ticket_age - resumed.ticket_age_add;
    const std::uint64_t server_age = cfg_.now_unix_ms > resumed.ticket_issued_ms
                                             ? static_cast<std::uint64_t>(cfg_.now_unix_ms - resumed.ticket_issued_ms)
                                             : 0;
    const std::int64_t delta = static_cast<std::int64_t>(client_age) -
                               static_cast<std::int64_t>(std::min<std::uint64_t>(server_age, 0xFFFFFFFFU));
    const std::int64_t skew = delta < 0 ? -delta : delta;
    if (std::cmp_greater(skew, kMaxTicketAgeSkewMs)) {
        return PskOutcome::Reject;
    }

    // Validate ALPN/PSK bounds and binder framing before running HKDF-Extract.
    if (resumed.alpn.size() > resumed_alpn_.size()) {
        return PskOutcome::Reject;
    }
    if (resumed.psk.empty() || resumed.psk.size() > TlsSecret::kMaxLen) {
        alert = TlsAlertDesc::InternalError;
        return PskOutcome::Fatal;
    }
    std::span<const std::uint8_t> binder{};
    const auto has_binder = tls_psk_binder_at(ch.psk_binders, 0, binder);
    if (!has_binder.has_value()) {
        alert = TlsAlertDesc::DecodeError;
        return PskOutcome::Fatal;
    }
    if (!has_binder.value()) {
        alert = TlsAlertDesc::IllegalParameter;
        return PskOutcome::Fatal;
    }
    if (binder.size() != tls_hash_len(info->hash)) {
        alert = TlsAlertDesc::DecryptError;
        return PskOutcome::Fatal;
    }

    // Seed the connection schedule once (reused for CH1/HRR/SH — single
    // HKDF-Extract) and derive the resumption binder key from it.
    sched_.emplace(resumed.suite);
    if (!sched_->set_psk(resumed.psk).has_value()) {
        sched_.reset();
        alert = TlsAlertDesc::InternalError;
        return PskOutcome::Fatal;
    }
    auto binder_key = sched_->binder_key(TlsPskBinderKind::Resumption);
    if (!binder_key.has_value()) {
        sched_.reset();
        alert = TlsAlertDesc::InternalError;
        return PskOutcome::Fatal;
    }

    // ---- binder[0]: any mismatch is fatal decrypt_error ----
    if (!verify_psk_binder(resumed.suite, *binder_key, ch, body, base, alert)) {
        binder_key->wipe();
        sched_.reset();
        return PskOutcome::Fatal;
    }

    // Accept: retain only the binder key (for CH2 re-verify if HRR occurs) and
    // copy the borrowed ALPN immediately — the lookup's staging cell may be
    // overwritten by another connection on the same thread before CH2 arrives.
    resumed_binder_key_ = std::move(*binder_key);
    if (!resumed.alpn.empty()) {
        std::memcpy(resumed_alpn_.data(), resumed.alpn.data(), resumed.alpn.size());
    }
    resumed_alpn_len_ = static_cast<std::uint8_t>(resumed.alpn.size());
    resumed_max_early_ = resumed.max_early_data;
    suite_ = resumed.suite;
    psk_accepted_ = true;
    return PskOutcome::Accept;
}

bool Tls13ServerHandshake::verify_psk_binder(TlsCipherSuiteId suite, const TlsSecret &binder_key,
                                             const TlsClientHello &ch, std::span<const std::uint8_t> body,
                                             const TlsTranscript13 *base, TlsAlertDesc &alert) noexcept {
    alert = TlsAlertDesc::InternalError;
    std::span<const std::uint8_t> binder{};
    const auto has_binder = tls_psk_binder_at(ch.psk_binders, 0, binder);
    if (!has_binder.has_value()) {
        alert = TlsAlertDesc::DecodeError;
        return false;
    }
    if (!has_binder.value()) {
        alert = TlsAlertDesc::IllegalParameter;
        return false;
    }
    if (binder.size() != binder_key.len()) {
        alert = TlsAlertDesc::DecryptError; // binder not hash-length
        return false;
    }
    const TlsHashAlgorithm hash = tls_suite_info(suite)->hash;
    const std::size_t hlen = tls_hash_len(hash);

    // Truncated ClientHello hash: the reconstructed 4-byte header plus the
    // body through the binders vector's length prefix (the block offset),
    // riding the pre-CH transcript base when one exists (CH2).
    TlsTranscript13 truncated = base != nullptr ? base->fork() : TlsTranscript13{};
    if (base == nullptr && !truncated.init(hash)) {
        return false;
    }
    if (body.size() > 0xFFFFFFU) {
        return false;
    }
    const std::array<std::uint8_t, 4> header{
            static_cast<std::uint8_t>(TlsHandshakeType::ClientHello), static_cast<std::uint8_t>(body.size() >> 16),
            static_cast<std::uint8_t>(body.size() >> 8), static_cast<std::uint8_t>(body.size())};
    if (!truncated.update(header) || !truncated.update({body.data(), ch.psk_binder_block_offset})) {
        return false;
    }
    std::array<std::uint8_t, 64> digest{};
    if (!truncated.snapshot_digest({digest.data(), hlen})) {
        return false;
    }
    std::array<std::uint8_t, 48> expected{};
    if (!tls13_psk_binder_mac(binder_key, {digest.data(), hlen}, {expected.data(), hlen}).has_value()) {
        return false;
    }
    if (!tls_constant_time_equal({expected.data(), hlen}, binder)) {
        alert = TlsAlertDesc::DecryptError;
        return false;
    }
    return true;
}

// The HRR wire form: an SH shell with the sentinel random and exactly the
// supported_versions + key_share(selected_group, empty) extensions (no
// cookie — no state to carry). Transcript restarts over MessageHash(Hash(
// CH1)) ‖ HRR ‖ CH2 (RFC 8446 §4.1.4/§4.4.1); a compat CCS follows the HRR.
void Tls13ServerHandshake::send_hello_retry(const TlsClientHello &ch) noexcept {
    if (!t13_.restart_message_hash()) {
        fail(TlsAlertDesc::InternalError);
        return;
    }
    // Retain only the CH1 echo-check fields needed by handle_client_hello2()
    // (freed immediately once CH2 is validated).
    const std::size_t echo_len = ch.session_id.size() + ch.cipher_suites.size() + ch.compression_methods.size();
    FIBER_ASSERT(ch.session_id.size() <= 0xFFU && ch.cipher_suites.size() <= 0xFFFFU &&
                 ch.compression_methods.size() <= 0xFFU);
    if (echo_len > 0) {
        hrr_ch1_echo_ = mem::IoBuf::allocate(echo_len);
        if (!hrr_ch1_echo_.valid()) {
            fail(TlsAlertDesc::InternalError);
            return;
        }
        std::uint8_t *dst = hrr_ch1_echo_.writable_data();
        if (!ch.session_id.empty()) {
            std::memcpy(dst, ch.session_id.data(), ch.session_id.size());
            dst += ch.session_id.size();
        }
        if (!ch.cipher_suites.empty()) {
            std::memcpy(dst, ch.cipher_suites.data(), ch.cipher_suites.size());
            dst += ch.cipher_suites.size();
        }
        if (!ch.compression_methods.empty()) {
            std::memcpy(dst, ch.compression_methods.data(), ch.compression_methods.size());
        }
        hrr_ch1_echo_.commit(echo_len);
    }
    hrr_legacy_version_ = ch.legacy_version;
    hrr_sid_len_ = static_cast<std::uint8_t>(ch.session_id.size());
    hrr_cs_len_ = static_cast<std::uint16_t>(ch.cipher_suites.size());
    hrr_comp_len_ = static_cast<std::uint8_t>(ch.compression_methods.size());
    hrr_ch1_has_psk_ = ch.has_pre_shared_key;

    TlsServerHelloInput hrr{};
    hrr.random = kTlsHelloRetryRandom;
    hrr.session_id = ch.session_id;
    hrr.cipher_suite = static_cast<std::uint16_t>(suite_);
    hrr.tls13 = true;
    hrr.key_share_group = static_cast<std::uint16_t>(hrr_group_);
    hrr.key_share = {}; // empty => the HRR selected_group form
    const std::span<std::uint8_t> scratch = tls_handshake_flight_scratch();
    const auto hrr_len = tls_encode_server_hello(hrr, scratch);
    if (!hrr_len.has_value() || !t13_.update({scratch.data(), hrr_len.value()}) ||
        !emit_message({scratch.data(), hrr_len.value()})) {
        fail(TlsAlertDesc::InternalError);
        return;
    }
    if (!ctx_.send_ccs().has_value()) {
        fail(TlsAlertDesc::InternalError);
        return;
    }
    ccs_sent_ = true;
    ctx_.settle_tls13(); // an HRR fixes 1.3: warnings are terminal from here
    if (ch.has_early_data) {
        // CH1 offered 0-RTT: its early records are in flight and no key of
        // ours can open them — discard outer application_data by type while
        // CH2 is owed (RFC 8446 §4.2.10); 0-RTT after HRR is dead anyway.
        ctx_.arm_early_data_skip(kMaxEarlyDataSkipped);
    }
    st_ = St::WaitClientHello2;
}

// The second ClientHello (RFC 8446 §4.1.2): the echo fields must equal CH1's
// (compared against hello_.client_random and hrr_ch1_echo_), the 1.3 offers
// must survive, and the requested share must now be present. The whole
// continuation (SH flight) rides this handler; CH2 bytes are never retained.
void Tls13ServerHandshake::handle_client_hello2(std::span<const std::uint8_t> body) noexcept {
    TlsClientHello ch2;
    if (!tls_decode_client_hello(body.data(), body.size(), ch2).has_value()) {
        fail(TlsAlertDesc::DecodeError);
        return;
    }

    if (cfg_.quic != nullptr) {
        // 0x39 (10 §5): RFC 9001 §7.4.1 — the extension must appear in every
        // ClientHello, so CH2 re-carries it; the QUIC layer overwrites its
        // CH1 copy (the span borrows the inbound stream — the callback
        // copies).
        std::span<const std::uint8_t> params{};
        if (tls_find_extension_payload(ch2.extensions_block, TlsExtensionType::QuicTransportParameters, params)) {
            cfg_.quic->on_peer_transport_params(cfg_.quic->ctx, params);
        }
    }

    // ---- echo-field equality (RFC 8446 §4.1.2: illegal_parameter on any) ----
    const std::uint8_t *echo_base = hrr_ch1_echo_.valid() ? hrr_ch1_echo_.readable_data() : nullptr;
    const std::span<const std::uint8_t> ch1_sid =
            hrr_sid_len_ > 0 ? std::span<const std::uint8_t>{echo_base, hrr_sid_len_} : std::span<const std::uint8_t>{};
    const std::span<const std::uint8_t> ch1_cs =
            hrr_cs_len_ > 0 ? std::span<const std::uint8_t>{echo_base + hrr_sid_len_, hrr_cs_len_}
                            : std::span<const std::uint8_t>{};
    const std::span<const std::uint8_t> ch1_comp =
            hrr_comp_len_ > 0 ? std::span<const std::uint8_t>{echo_base + hrr_sid_len_ + hrr_cs_len_, hrr_comp_len_}
                              : std::span<const std::uint8_t>{};
    const bool echoes = ch2.legacy_version == hrr_legacy_version_ && ch2.random.size() == 32 &&
                        0 == std::memcmp(ch2.random.data(), hello_.client_random.data(), 32) &&
                        span_equal(ch2.session_id, ch1_sid) && span_equal(ch2.cipher_suites, ch1_cs) &&
                        span_equal(ch2.compression_methods, ch1_comp);
    hrr_ch1_echo_ = mem::IoBuf{};
    if (!echoes) {
        fail(TlsAlertDesc::IllegalParameter);
        return;
    }

    // ---- 1.3 shape: version still offered, early_data withdrawn, PSK
    // re-offered when CH1 offered it, no cookie echo (we sent none; the
    // decoder does not surface cookie, so scan the raw extension block) ----
    bool ch2_has_cookie = false;
    {
        std::size_t off = 0;
        const std::span<const std::uint8_t> ext = ch2.extensions_block;
        while (off + 4 <= ext.size()) {
            const std::uint16_t type =
                    static_cast<std::uint16_t>((static_cast<std::uint16_t>(ext[off]) << 8) | ext[off + 1]);
            const std::uint16_t len =
                    static_cast<std::uint16_t>((static_cast<std::uint16_t>(ext[off + 2]) << 8) | ext[off + 3]);
            if (off + 4 + len > ext.size()) {
                break;
            }
            if (type == 44) { // cookie (RFC 8446 §4.2.2)
                ch2_has_cookie = true;
                break;
            }
            off += 4 + len;
        }
    }
    if (!ch2.has_supported_versions || !tls_server_list_contains(ch2.supported_versions, kTlsVersionTls13) ||
        ch2.has_early_data || ch2_has_cookie || !ch2.has_key_share || !ch2.has_signature_algorithms ||
        (hrr_ch1_has_psk_ && !ch2.has_pre_shared_key)) {
        fail(TlsAlertDesc::IllegalParameter);
        return;
    }
    if (ch2.has_pre_shared_key && !ch2.has_psk_key_exchange_modes) {
        fail(TlsAlertDesc::MissingExtension); // RFC 8446 §4.1.2/§4.2.9
        return;
    }
    // The mint gate re-reads CH2's modes (RFC 8446 §4.1.2: a CH2 drops
    // extensions CH1 lacked, so the final offer is what counts).
    psk_dhe_ke_offered_ =
            ch2.has_psk_key_exchange_modes && tls_psk_modes_contains(ch2.psk_key_exchange_modes, kTlsPskModePskDheKe);
    if (psk_accepted_) {
        // The PSK decision from CH1 is immutable; CH2 owes a fresh binder[0]
        // over the restarted transcript (message_hash‖HRR prefix) — forked
        // off t13_ BEFORE CH2 itself is fed. Reuse the saved binder key and
        // already-seeded sched_ without a second HKDF-Extract.
        TlsAlertDesc alert = TlsAlertDesc::InternalError;
        const TlsTranscript13 base = t13_.fork();
        const bool binder_ok = verify_psk_binder(suite_, resumed_binder_key_, ch2, body, &base, alert);
        resumed_binder_key_.wipe();
        if (!binder_ok) {
            fail(alert);
            return;
        }
    }

    // ---- the requested share must now exist; a second miss is final ----
    TlsKeyShareView share;
    const auto found = tls_find_client_key_share(ch2.key_share_entries, hrr_group_, share);
    if (!found.has_value()) {
        fail(TlsAlertDesc::DecodeError);
        return;
    }
    if (!found.value()) {
        fail(TlsAlertDesc::UnexpectedMessage); // RFC 8446 §4.2.8: no second HRR
        return;
    }

    feed13(TlsHandshakeType::ClientHello, body);

    TlsKeyExchange kx = TlsKeyExchange::create(hrr_group_);
    TlsKxShared z = kx.encap(share.key_exchange);
    struct KxWipeGuard {
        TlsKxShared &shared;
        ~KxWipeGuard() noexcept { shared.wipe(); }
    } z_guard{z};
    switch (z.status) {
        case TlsKxStatus::Ok:
            break;
        case TlsKxStatus::BadPeerData:
            fail(TlsAlertDesc::IllegalParameter);
            return;
        case TlsKxStatus::PrimitiveFail:
        default:
            fail(TlsAlertDesc::InternalError);
            return;
    }

    if (!tls_random_bytes(hello_.server_random)) {
        fail(TlsAlertDesc::InternalError);
        return;
    }
    if (!sched_.has_value()) {
        sched_.emplace(suite_);
    }
    send_server_flight(ch2, hrr_group_, kx.public_value().bytes(), z.bytes(), true);
}

// SH + compat CCS + EE + [Cert/CV] + Fin — everything up to (and including)
// the inbound-mode setup (07 §4.2 SendServerHello/SendFlight rows). `z` is
// the (EC)DHE shared secret from start()'s encap. A resumed flight (PSK
// accepted) drops CertificateRequest/Certificate/CertificateVerify — the PSK
// IS the authentication (RFC 8446 §4.2) — and echoes pre_shared_key in the
// SH; `after_hrr` marks the CH2 entry, where 0-RTT is dead by definition.
void Tls13ServerHandshake::send_server_flight(const TlsClientHello &ch, TlsNamedGroup kx_group,
                                              std::span<const std::uint8_t> server_share,
                                              std::span<const std::uint8_t> z, bool after_hrr) noexcept {
    if (ctx_.has_unconsumed_record_bytes()) {
        // RFC 8446 §5.1: ClientHello immediately precedes the read key change
        // (client_early_ or client_hs_) and must align with a record boundary.
        fail(TlsAlertDesc::UnexpectedMessage);
        return;
    }
    // ---- ServerHello (plaintext record; session_id echoed) ----
    TlsServerHelloInput sh{};
    sh.random = hello_.server_random;
    sh.session_id = ch.session_id;
    sh.cipher_suite = static_cast<std::uint16_t>(suite_);
    sh.tls13 = true;
    sh.key_share_group = static_cast<std::uint16_t>(kx_group);
    sh.key_share = server_share;
    sh.selected_identity = psk_accepted_; // pre_shared_key echo, always identity 0, LAST extension
    const std::span<std::uint8_t> scratch = tls_handshake_flight_scratch();
    const auto sh_len = tls_encode_server_hello(sh, scratch);
    if (!sh_len.has_value() || !t13_.update({scratch.data(), sh_len.value()}) ||
        !emit_message({scratch.data(), sh_len.value()})) {
        fail(TlsAlertDesc::InternalError);
        return;
    }

    // ---- handshake secrets over Hash(CH..SH); the write cipher goes live
    // (the flight below is sealed); the read swap waits until the end — its
    // direction depends on the 0-RTT decision, which needs the ALPN result ----
    snapshot13();
    // The 1.3 flow constructs the schedule before first use; the state machine guarantees it here.
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access)
    if (!sched_->handshake_secrets(z, {hash_buf_.data(), hash_len()}, client_hs_, server_hs_)) {
        fail(TlsAlertDesc::InternalError);
        return;
    }
    keylog_secret(kTlsKeylogLabelServerHandshakeTraffic, server_hs_);
    keylog_secret(kTlsKeylogLabelClientHandshakeTraffic, client_hs_);
    if (cfg_.quic != nullptr) {
        // QUIC (10 §4): both handshake secrets export at SH construction
        // (BoringSSL parity); the outbound CRYPTO level leaves Initial only
        // AFTER the SH — the SH itself rides Initial CRYPTO, matching every
        // real stack (BoringSSL's tls_set_write_state flushes pending
        // messages at the OLD level before advancing; quic-go and ngtcp2
        // read the SH from their Initial crypto streams). The HRR, if any,
        // went out at Initial for the same reason.
        if (!quic_secret(TlsQuicLevel::Handshake, true, server_hs_) ||
            !quic_secret(TlsQuicLevel::Handshake, false, client_hs_)) {
            fail(TlsAlertDesc::InternalError);
            return;
        }
        ctx_.set_quic_level(TlsQuicLevel::Handshake);
    } else if (!swap_cipher(ctx_.write_cipher(), server_hs_)) {
        fail(TlsAlertDesc::InternalError);
        return;
    }
    ctx_.set_inbound_mode(TlsInboundMode::Sealed13);

    // Compat CCS (RFC 8446 D.4): plaintext, between the SH and the sealed
    // flight; not transcript-fed. The server sends exactly one per
    // handshake — the HRR path already spent it.
    if (!ccs_sent_ && !ctx_.send_ccs().has_value()) {
        fail(TlsAlertDesc::InternalError);
        return;
    }
    ccs_sent_ = true;

    // ---- ALPN + the 0-RTT accept decision (§2.4): the master switch ∧ PSK
    // accepted ∧ CH offered early_data ∧ the ticket allows it ∧ no HRR ∧ the
    // negotiated protocol equals the ticket's early_alpn ----
    std::string_view alpn{};
    const TlsServerAlpnResult alpn_result = tls_server_alpn_select(cfg_, ch, alpn);
    if (alpn_result == TlsServerAlpnResult::Failed) {
        fail(TlsAlertDesc::NoApplicationProtocol);
        return;
    }
    if (alpn_result == TlsServerAlpnResult::None && cfg_.quic != nullptr) {
        // QUIC requires ALPN (RFC 9001 §8.1) — no offer (or none configured)
        // is fatal there, where TCP proceeds ALPN-less.
        fail(TlsAlertDesc::NoApplicationProtocol);
        return;
    }
    const std::string_view negotiated = alpn_result == TlsServerAlpnResult::Matched ? alpn : std::string_view{};
    const std::string_view resumed_alpn{resumed_alpn_.data(), resumed_alpn_len_};
    early_accepted_ = cfg_.enable_early_data && psk_accepted_ && ch.has_early_data && resumed_max_early_ > 0 &&
                      !after_hrr && negotiated == resumed_alpn;

    // ---- Coalesced server handshake flight (EE + [CR] + Cert + CV + Fin) ----
    // All messages fly under server_hs_ (TCP) / Handshake CRYPTO (QUIC), so
    // stage them into one contiguous flight buffer and flush once before the
    // application-key transition.
    TlsHandshakeFlightBuffer flight(ctx_);

    // ---- EncryptedExtensions ----
    TlsEncryptedExtensionsInput ee{};
    ee.acknowledge_server_name = ch.has_server_name;
    ee.alpn = negotiated;
    ee.early_data = early_accepted_;
    if (cfg_.quic != nullptr) {
        ee.quic_transport_params = cfg_.quic_transport_params; // 0x39 (10 §5)
    }
    if (alpn_result == TlsServerAlpnResult::Matched) {
        record_alpn(ee.alpn);
    }
    const auto ee_msg = flight.append(
            [&](std::span<std::uint8_t> dst) noexcept { return tls_encode_encrypted_extensions(ee, dst); });
    if (!ee_msg.has_value() || !t13_.update(*ee_msg)) {
        fail(TlsAlertDesc::InternalError);
        return;
    }

    if (!psk_accepted_) {
        // ---- full-handshake authentication flight ----
        // [CertificateRequest]: mTLS only (client_trust non-null = request)
        if (cfg_.client_trust != nullptr) {
            const auto cr_msg = flight.append([](std::span<std::uint8_t> dst) noexcept {
                return tls_encode_certificate_request_13(kServerCrSigalgs, dst);
            });
            if (!cr_msg.has_value() || !t13_.update(*cr_msg)) {
                fail(TlsAlertDesc::InternalError);
                return;
            }
        }

        // ---- Certificate: the chain's DERs, zero-copy re-send ----
        const TlsCertificateChain &chain = *cfg_.chain;
        std::array<std::span<const std::uint8_t>, TlsCertificateChain::kMaxCerts> ders{};
        ders[0] = chain.leaf().der();
        for (std::size_t i = 0; i < chain.intermediates().size(); ++i) {
            ders[i + 1] = chain.intermediates()[i].der();
        }
        const auto cert_msg = flight.append([&](std::span<std::uint8_t> dst) noexcept {
            return tls_encode_certificate_13({}, {ders.data(), chain.size()}, dst);
        });
        if (!cert_msg.has_value() || !t13_.update(*cert_msg)) {
            fail(TlsAlertDesc::InternalError);
            return;
        }

        // ---- CertificateVerify over the transcript through Cert ----
        snapshot13();
        TlsSignatureScheme scheme = TlsSignatureScheme::RsaPssRsaeSha256;
        if (!tls_server_cv_scheme_select(*cfg_.key, ch, TlsProtocolVersion::Tls13, scheme)) {
            fail(TlsAlertDesc::HandshakeFailure); // no scheme both sides accept for this key
            return;
        }
        std::array<std::uint8_t, kCvContentMax> content{};
        const std::size_t content_len = 64 + kServerCvCtxLen + 1 + hash_len();
        build_cert_verify_content({content.data(), content_len}, {"TLS 1.3, server CertificateVerify", kServerCvCtxLen},
                                  {hash_buf_.data(), hash_len()});
        std::array<std::uint8_t, kServerMaxSigLen> sig{};
        FIBER_ASSERT(cfg_.key->max_signature_len() <= sig.size());
        const auto sig_len = cfg_.key->sign(scheme, TlsProtocolVersion::Tls13, {content.data(), content_len}, sig);
        if (!sig_len.has_value()) {
            fail(TlsAlertDesc::InternalError);
            return;
        }
        const auto cv_msg = flight.append([&](std::span<std::uint8_t> dst) noexcept {
            return tls_encode_certificate_verify(static_cast<std::uint16_t>(scheme), {sig.data(), sig_len.value()},
                                                 dst);
        });
        if (!cv_msg.has_value() || !t13_.update(*cv_msg)) {
            fail(TlsAlertDesc::InternalError);
            return;
        }
    }

    // ---- Finished over the transcript through CV (full) or EE (resumed) ----
    snapshot13();
    std::array<std::uint8_t, 48> verify_data{};
    if (!tls13_finished_mac(server_hs_, {hash_buf_.data(), hash_len()}, {verify_data.data(), hash_len()}).has_value()) {
        fail(TlsAlertDesc::InternalError);
        return;
    }
    const auto fin_msg = flight.append([&](std::span<std::uint8_t> dst) noexcept {
        return tls_encode_finished({verify_data.data(), hash_len()}, dst);
    });
    if (!fin_msg.has_value() || !t13_.update(*fin_msg) || !flight.flush().has_value()) {
        fail(TlsAlertDesc::InternalError);
        return;
    }

    // ---- application secrets over Hash(CH..server Fin); server_app0 write ----
    snapshot13();
    if (!sched_->application_secrets({hash_buf_.data(), hash_len()}, client_app0_, server_app0_)) {
        fail(TlsAlertDesc::InternalError);
        return;
    }
    keylog_secret(kTlsKeylogLabelServerTraffic0, server_app0_);
    keylog_secret(kTlsKeylogLabelClientTraffic0, client_app0_);
    if (cfg_.quic != nullptr) {
        // QUIC (10 §4): both application secrets export at the flight tail;
        // the outbound level advances so the post-handshake NST rides
        // Application CRYPTO.
        if (!quic_secret(TlsQuicLevel::Application, true, server_app0_) ||
            !quic_secret(TlsQuicLevel::Application, false, client_app0_)) {
            fail(TlsAlertDesc::InternalError);
            return;
        }
        ctx_.set_quic_level(TlsQuicLevel::Application);
    } else if (!swap_cipher(ctx_.write_cipher(), server_app0_)) {
        fail(TlsAlertDesc::InternalError);
        return;
    }

    // ---- read side: the client flight arrives sealed under either the
    // early keys (0-RTT accepted — EndOfEarlyData swaps in client_hs_) or
    // client_hs_ from the start ----
    if (early_accepted_) {
        if (cfg_.quic != nullptr) {
            // QUIC: 0-RTT packets are the QUIC layer's — only the secret
            // exports (10 §4); the sink arm below is inert without records.
            // RFC 9001 §8.3 also removed EndOfEarlyData: nothing closes an
            // early window server-side, so the client's Fin is the next
            // (and only) Handshake-stream message owed.
            if (!quic_secret(TlsQuicLevel::EarlyData, false, client_early_)) {
                fail(TlsAlertDesc::InternalError);
                return;
            }
            st_ = St::WaitClientFin;
            return;
        }
        if (!swap_cipher(ctx_.read_cipher(), client_early_)) {
            fail(TlsAlertDesc::InternalError);
            return;
        }
        ctx_.arm_early_data_sink(early_, kMaxEarlyDataAccepted);
        st_ = St::WaitEndOfEarlyData;
        return;
    }
    client_early_.wipe();
    if (cfg_.quic == nullptr && !swap_cipher(ctx_.read_cipher(), client_hs_)) {
        fail(TlsAlertDesc::InternalError);
        return;
    }
    if (ch.has_early_data) {
        // 0-RTT was offered but not accepted: the client's early records are
        // in flight sealed under keys we never derived — trial-open with
        // client_hs_ and discard failures (§4.2.10).
        ctx_.arm_early_data_skip(kMaxEarlyDataSkipped);
    }
    // Both entry paths land here: the direct CH1 path and the HRR path
    // (advancing out of WaitClientHello2); mTLS widens the wait with the
    // client's Cert/CV pair (never in a resumed flow — no CR was sent).
    st_ = cfg_.client_trust != nullptr && !psk_accepted_ ? St::WaitClientCert : St::WaitClientFin;
}

// =====================================================================
// Client flight
// =====================================================================

void Tls13ServerHandshake::on_message(TlsHandshakeType type, std::span<const std::uint8_t> body) noexcept {
    if (st_ == St::Done) {
        return; // post-handshake traffic belongs to 08/09 (KeyUpdate, NST ack)
    }
    if (st_ == St::WaitClientHello2) {
        if (type != TlsHandshakeType::ClientHello) {
            fail(TlsAlertDesc::UnexpectedMessage);
            return;
        }
        handle_client_hello2(body);
        return;
    }
    if (st_ == St::WaitClientCert) {
        if (type != TlsHandshakeType::Certificate) {
            fail(TlsAlertDesc::UnexpectedMessage);
            return;
        }
        handle_client_certificate_13(body);
        return;
    }
    if (st_ == St::WaitClientCv) {
        if (type != TlsHandshakeType::CertificateVerify) {
            fail(TlsAlertDesc::UnexpectedMessage);
            return;
        }
        handle_client_certificate_verify_13(body);
        return;
    }
    if (st_ == St::WaitEndOfEarlyData) {
        // 0-RTT accepted: the client's second flight opens with EOED (inner
        // app data kept sinking until it arrives). RFC 8446 §4.5: the EOED
        // record itself is sealed under the EARLY keys — which is why the
        // read cipher is still the early instance here (no dual-cipher trial
        // on the server side).
        if (type != TlsHandshakeType::EndOfEarlyData) {
            fail(TlsAlertDesc::UnexpectedMessage);
            return;
        }
        handle_end_of_early_data(body);
        return;
    }
    if (st_ == St::WaitClientFin) {
        // The client flight ends with Finished.
        if (type != TlsHandshakeType::Finished) {
            fail(TlsAlertDesc::UnexpectedMessage);
            return;
        }
        handle_client_finished(body);
        return;
    }
    fail(TlsAlertDesc::UnexpectedMessage);
}

// =====================================================================
// mTLS: the client's Certificate + CertificateVerify
// =====================================================================

void Tls13ServerHandshake::handle_client_certificate_13(std::span<const std::uint8_t> body) noexcept {
    TlsCertificate13 cert;
    if (!tls_decode_certificate_13(body.data(), body.size(), cert).has_value()) {
        fail(TlsAlertDesc::DecodeError);
        return;
    }
    // We requested with an empty context; the echo must match.
    if (!cert.certificate_request_context.empty()) {
        fail(TlsAlertDesc::IllegalParameter);
        return;
    }
    if (cert.cert_count == 0) {
        // An empty chain is structurally valid (07 §3.2): fatal only when the
        // config requires a client certificate.
        if (cfg_.require_client_cert) {
            fail(TlsAlertDesc::CertificateRequired);
            return;
        }
        feed13(TlsHandshakeType::Certificate, body);
        st_ = St::WaitClientFin; // no credential — no CertificateVerify
        return;
    }
    auto chain = TlsCertificateChain::from_der_list({cert.certs, cert.cert_count});
    if (!chain.has_value()) {
        fail(TlsAlertDesc::DecodeError);
        return;
    }
    peer_chain_ = std::move(chain).value();
    feed13(TlsHandshakeType::Certificate, body);

    // Path validation with no name (a client chain has no SNI to match);
    // purpose SslClient, the config's clock and trust anchors.
    const auto verification =
            tls_verify_chain(peer_chain_, *cfg_.client_trust, TlsCertPurpose::SslClient, "", {}, cfg_.now_unix_ms);
    if (!verification.has_value()) {
        fail(TlsAlertDesc::InternalError);
        return;
    }
    if (verification->status == TlsCertVerification::Status::NotTrusted) {
        fail(verification->alert);
        return;
    }
    st_ = St::WaitClientCv;
}

void Tls13ServerHandshake::handle_client_certificate_verify_13(std::span<const std::uint8_t> body) noexcept {
    TlsCertificateVerify cv;
    if (!tls_decode_certificate_verify(body.data(), body.size(), cv).has_value()) {
        fail(TlsAlertDesc::DecodeError);
        return;
    }
    // The scheme must be one we offered in the CertificateRequest.
    bool offered = false;
    for (const TlsSignatureScheme scheme: kTls13SignaturePreference) {
        if (static_cast<std::uint16_t>(scheme) == cv.algorithm) {
            offered = true;
            break;
        }
    }
    if (!offered) {
        fail(TlsAlertDesc::IllegalParameter);
        return;
    }
    const auto public_key = peer_chain_.leaf().public_key();
    if (!public_key.has_value()) {
        fail(TlsAlertDesc::InternalError);
        return;
    }
    // The signature covers the transcript through the client's Certificate —
    // snapshotted BEFORE this message itself is fed.
    snapshot13();
    std::array<std::uint8_t, kCvContentMax> content{};
    const std::size_t content_len = 64 + kClientCvCtxLen + 1 + hash_len();
    build_cert_verify_content({content.data(), content_len}, {"TLS 1.3, client CertificateVerify", kClientCvCtxLen},
                              {hash_buf_.data(), hash_len()});
    const auto valid = tls_verify(static_cast<TlsSignatureScheme>(cv.algorithm), TlsProtocolVersion::Tls13, *public_key,
                                  {content.data(), content_len}, cv.signature);
    if (!valid.has_value()) {
        fail(TlsAlertDesc::IllegalParameter); // scheme does not match the client's key
        return;
    }
    if (!valid.value()) {
        fail(TlsAlertDesc::DecryptError);
        return;
    }
    feed13(TlsHandshakeType::CertificateVerify, body);
    st_ = St::WaitClientFin;
}

// RFC 8446 §4.5: EndOfEarlyData has an empty body by construction (a
// non-empty body is a decode_error). It is fed into the transcript — the
// client's Finished covers it — then the 0-RTT window closes: sink disarmed,
// read swapped to a fresh client_hs_ instance (new key, sequence restarts at
// zero), and the flight ends with the client's Finished as always.
void Tls13ServerHandshake::handle_end_of_early_data(std::span<const std::uint8_t> body) noexcept {
    if (cfg_.quic != nullptr) {
        // QUIC removed the message (RFC 9001 §8.3): the transport's move to
        // the Handshake CRYPTO stream closes the early window, so a received
        // EoED can only be malformed input.
        fail(TlsAlertDesc::UnexpectedMessage);
        return;
    }
    if (!body.empty()) {
        fail(TlsAlertDesc::DecodeError);
        return;
    }
    if (ctx_.has_unconsumed_record_bytes()) {
        // RFC 8446 §5.1: EndOfEarlyData precedes client_hs_ key switch.
        fail(TlsAlertDesc::UnexpectedMessage);
        return;
    }
    feed13(TlsHandshakeType::EndOfEarlyData, body);
    ctx_.disarm_early_data();
    client_early_.wipe();
    if (!swap_cipher(ctx_.read_cipher(), client_hs_)) {
        fail(TlsAlertDesc::InternalError);
        return;
    }
    st_ = St::WaitClientFin;
}

void Tls13ServerHandshake::handle_client_finished(std::span<const std::uint8_t> body) noexcept {
    TlsFinished fin;
    if (!tls_decode_finished(body.data(), body.size(), fin).has_value() || fin.verify_data.size() != hash_len()) {
        fail(TlsAlertDesc::DecodeError);
        return;
    }
    // verify_data covers the transcript through whatever preceded Fin —
    // snapshotted before Fin itself is fed.
    snapshot13();
    std::array<std::uint8_t, 48> expected{};
    if (!tls13_finished_mac(client_hs_, {hash_buf_.data(), hash_len()}, {expected.data(), hash_len()}).has_value()) {
        fail(TlsAlertDesc::InternalError);
        return;
    }
    if (!tls_constant_time_equal({expected.data(), hash_len()}, fin.verify_data)) {
        fail(TlsAlertDesc::DecryptError);
        return;
    }
    if (ctx_.has_unconsumed_record_bytes()) {
        // RFC 8446 §5.1: client Finished precedes client_app0_ key switch.
        fail(TlsAlertDesc::UnexpectedMessage);
        return;
    }
    feed13(TlsHandshakeType::Finished, body);
    finish_1_3();
}

void Tls13ServerHandshake::finish_1_3() noexcept {
    // Resumption base over Hash(CH..client Fin) — after feeding it — then the
    // read side swaps to a fresh client_app0 instance; the hs instance dies
    // with the flight.
    snapshot13();
    // The 1.3 flow constructs the schedule before first use; the state machine guarantees it here.
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access)
    auto resumption = sched_->resumption_master_secret({hash_buf_.data(), hash_len()});
    if (!resumption.has_value()) {
        fail(TlsAlertDesc::InternalError);
        return;
    }
    resumption_master_ = std::move(resumption).value();
    if (cfg_.quic == nullptr && !swap_cipher(ctx_.read_cipher(), client_app0_)) {
        fail(TlsAlertDesc::InternalError); // QUIC: client_app0 already exported at the flight tail
        return;
    }

    // ---- NewSessionTicket (§10.9): exactly one ticket, nonce 0, only when
    // the CH offered psk_dhe_ke (the only mode a resumption PSK may use) and
    // the glue installed a minter. Post-handshake: NOT transcript-fed,
    // sealed under the live server_app0 write cipher, deferred to the record
    // stream like every server emission. The ticket blob mints into the
    // scratch's back half; the NST encodes into the front. ----
    if (psk_dhe_ke_offered_ && minter_ != nullptr && minter_->mint != nullptr) {
        std::array<std::uint8_t, 4> age_add{};
        if (!tls_random_bytes(age_add)) {
            fail(TlsAlertDesc::InternalError);
            return;
        }
        const std::uint32_t age_add_v = static_cast<std::uint32_t>(static_cast<std::uint32_t>(age_add[0]) << 24) |
                                        (static_cast<std::uint32_t>(age_add[1]) << 16) |
                                        (static_cast<std::uint32_t>(age_add[2]) << 8) |
                                        static_cast<std::uint32_t>(age_add[3]);
        const std::span<std::uint8_t> scratch = tls_handshake_flight_scratch();
        const std::size_t cap = scratch.size() / 2;
        TlsTicketRequest request{};
        request.resumption_master = resumption_master_.bytes();
        request.ticket_nonce = 0;
        request.suite = suite_;
        request.ticket_age_add = age_add_v;
        // QUIC tickets carry the 0xffffffff sentinel, not a byte budget
        // (RFC 9001 §4.6.1 — initial_max_data governs volume there).
        if (cfg_.enable_early_data) {
            request.max_early_data = cfg_.quic != nullptr ? kQuicMaxEarlyDataSentinel : kMaxEarlyDataAccepted;
        } else {
            request.max_early_data = 0;
        }
        request.timeout_s = cfg_.session_timeout_s;
        request.now_unix_ms = cfg_.now_unix_ms;
        request.version = TlsProtocolVersion::Tls13;
        // The face + the 0-RTT consistency gate's mint-time binding (10
        // §6.1): the stateless service seals both into the ticket.
        request.quic = cfg_.quic != nullptr;
        request.quic_early_data_context = cfg_.quic_early_data_context;
        request.alpn = alpn_len_ > 0 ? std::string_view{reinterpret_cast<const char *>(alpn_.data()), alpn_len_}
                                     : std::string_view{};
        request.name = hello_.sni_view();
        const std::size_t ticket_len = minter_->mint(minter_->ctx, request, {scratch.data() + cap, cap});
        if (ticket_len == 0) {
            // The hook declined (e.g. no session store) — no NST this connection.
        } else if (ticket_len > cap) {
            fail(TlsAlertDesc::InternalError); // hook wrote out of bounds territory
            return;
        } else {
            TlsNewSessionTicket13Input nst{};
            nst.lifetime_s = cfg_.session_timeout_s;
            nst.ticket_age_add = age_add_v;
            nst.ticket_nonce = 0;
            nst.ticket = {scratch.data() + cap, ticket_len};
            nst.max_early_data = request.max_early_data;
            const auto nst_len = tls_encode_new_session_ticket_13(nst, {scratch.data(), cap});
            if (!nst_len.has_value() || !emit_message({scratch.data(), nst_len.value()})) {
                fail(TlsAlertDesc::InternalError);
                return;
            }
        }
    }

    // ---- Done ----
    client_hs_.wipe();
    server_hs_.wipe();
    client_early_.wipe();
    sched_.reset();
    out_.done = true;
    st_ = St::Done;
    // Reader bytes arriving after the client Fin stay buffered —
    // post-handshake messages belong to 08/09 (QUIC: the CRYPTO-stream tail
    // drains via take_inbound_leftover).
}

TlsConnectedState Tls13ServerHandshake::take_state() noexcept {
    TlsConnectedState state{};
    state.version = TlsProtocolVersion::Tls13;
    state.suite = suite_;
    state.read_cipher = std::move(ctx_.read_cipher());
    state.write_cipher = std::move(ctx_.write_cipher());
    state.client_app_secret = std::move(client_app0_);
    state.server_app_secret = std::move(server_app0_);
    state.resumption_master = std::move(resumption_master_);
    if (alpn_len_ > 0) {
        std::memcpy(state.alpn.data(), alpn_.data(), alpn_len_);
        state.alpn_len = alpn_len_;
    }
    if (hello_.sni_len > 0) {
        std::memcpy(state.sni.data(), hello_.sni.data(), hello_.sni_len);
        state.sni_len = hello_.sni_len;
    }
    state.session_resumed = psk_accepted_;
    state.early_data_accepted = early_accepted_;
    state.peer_chain = std::move(peer_chain_);
    return state;
}

TlsQuicHandshakeResult Tls13ServerHandshake::take_quic_result() noexcept {
    TlsQuicHandshakeResult result{};
    result.suite = suite_;
    result.resumption_master = std::move(resumption_master_);
    client_app0_.wipe();
    server_app0_.wipe();
    if (alpn_len_ > 0) {
        std::memcpy(result.alpn.data(), alpn_.data(), alpn_len_);
        result.alpn_len = alpn_len_;
    }
    if (hello_.sni_len > 0) {
        std::memcpy(result.sni.data(), hello_.sni.data(), hello_.sni_len);
        result.sni_len = hello_.sni_len;
    }
    result.session_resumed = psk_accepted_;
    result.early_data_accepted = early_accepted_;
    result.peer_chain = std::move(peer_chain_);
    return result;
}

} // namespace fiber::tls
