#include "TlsHandshakeContext.h"

#include <algorithm>
#include <cstring>
#include <utility>

#include <fiber/common/Assert.h>
#include <fiber/tls/record/TlsRecordCipherChain.h>

namespace fiber::tls {

namespace {

TlsInboundStep step_need_more() noexcept {
    TlsInboundStep step;
    step.kind = TlsInboundStep::Kind::NeedMore;
    return step;
}

TlsInboundStep step_fatal(TlsAlertDesc alert) noexcept {
    TlsInboundStep step;
    step.kind = TlsInboundStep::Kind::Fatal;
    step.alert = alert;
    return step;
}

constexpr std::uint8_t kAlertLevelFatal = 2;

// Gathers `out.size()` bytes off a chain's readable prefix into `out`
// (records fed one byte at a time can straddle nodes); nullptr when the chain
// holds fewer bytes.
const std::uint8_t *gather_small(const mem::IoBufChain &chain, std::span<std::uint8_t> out) noexcept {
    std::size_t done = 0;
    for (const mem::IoBufNode *node = chain.front_node(); node != nullptr && done < out.size(); node = node->next) {
        const mem::IoBuf &buf = node->buf;
        const std::size_t take = std::min(buf.readable(), out.size() - done);
        if (take > 0) {
            std::memcpy(out.data() + done, buf.readable_data(), take);
            done += take;
        }
    }
    return done == out.size() ? out.data() : nullptr;
}

} // namespace

TlsHandshakeContext::TlsHandshakeContext() noexcept : transport_(std::in_place_type<RecordState>) {}

TlsHandshakeContext::TlsHandshakeContext(const TlsQuicCallbacks *quic) noexcept :
    transport_(std::in_place_type<RecordState>) {
    if (quic != nullptr) {
        enable_quic(*quic);
    }
}

TlsHandshakeContext::~TlsHandshakeContext() noexcept = default;

std::span<std::uint8_t> tls_handshake_flight_scratch() noexcept {
    alignas(64) thread_local std::array<std::uint8_t, kTlsHandshakeFlightScratchCap> scratch;
    return scratch;
}

bool TlsHandshakeContext::feed(mem::IoBuf &&bytes) noexcept {
    FIBER_ASSERT(!quic()); // QUIC mode feeds via provide_quic
    return record().reader.feed(std::move(bytes));
}

bool TlsHandshakeContext::feed(mem::IoBufChain &&bytes) noexcept {
    FIBER_ASSERT(!quic()); // QUIC mode feeds via provide_quic
    return record().reader.feed(std::move(bytes));
}

void TlsHandshakeContext::enable_quic(const TlsQuicCallbacks &callbacks) noexcept {
    FIBER_ASSERT(!quic() && callbacks.set_secret != nullptr && callbacks.add_handshake_data != nullptr &&
                 callbacks.on_peer_transport_params != nullptr && callbacks.send_alert != nullptr);
    transport_.emplace<QuicState>(QuicState{.callbacks = &callbacks});
}

void TlsHandshakeContext::set_quic_level(TlsQuicLevel level) noexcept {
    QuicState &q = quic_state();
    FIBER_ASSERT(static_cast<std::uint8_t>(level) >= static_cast<std::uint8_t>(q.level));
    q.level = level;
}

bool TlsHandshakeContext::provide_quic(TlsQuicLevel level, mem::IoBufChain &bytes) noexcept {
    FIBER_ASSERT(quic());
    QuicState &q = quic_state();
    FIBER_ASSERT(static_cast<std::uint8_t>(level) >= static_cast<std::uint8_t>(q.provided_level)); // RFC 9001 §4.1.3
    q.provided_level = level;
    FIBER_ASSERT(!bytes.complete());
    return reassembly_.append_chain(std::move(bytes));
}

mem::IoBufChain TlsHandshakeContext::take_output() noexcept {
    if (auto *rec = record_if()) {
        return std::move(rec->out);
    }
    return mem::IoBufChain{};
}

bool TlsHandshakeContext::has_unconsumed_record_bytes() const noexcept {
    const auto *rec = record_if();
    if (rec == nullptr) {
        return false;
    }
    return (rec->has_current && rec->current_off < rec->plain_len) || reassembly_.readable_bytes() > 0;
}

std::size_t TlsHandshakeContext::pending_bytes() const noexcept {
    if (const auto *rec = record_if()) {
        return rec->reader.pending_bytes() + reassembly_.readable_bytes() +
               (rec->has_current ? rec->plain_len - rec->current_off : 0);
    }
    return reassembly_.readable_bytes();
}

// ---- inbound ----

TlsInboundStep TlsHandshakeContext::step() noexcept {
    if (quic()) {
        return quic_step();
    }
    RecordState &rec = record();
    if (message_buf_.valid()) {
        // The previous straddling message's borrowed body expires on this step
        // (matching quic_step): release up to kMaxCertificateMessage (100 KiB)
        // immediately instead of pinning it for the rest of the handshake.
        message_buf_ = mem::IoBuf{};
        if (rec.current_off == rec.plain_len) {
            rec.plain = nullptr;
            rec.plain_len = 0;
            rec.current_off = 0;
        }
    }
    for (;;) {
        if ((rec.has_current && rec.current_off < rec.plain_len) || reassembly_.readable_bytes() > 0) {
            const TlsInboundStep message = extract_message();
            if (message.kind != TlsInboundStep::Kind::NeedMore) {
                return message;
            }
        }
        if (rec.has_current) {
            rec.current = TlsRecord{};
            rec.open_scratch = mem::IoBuf{};
            rec.has_current = false;
            rec.plain = nullptr;
            rec.plain_len = 0;
            rec.current_off = 0;
        }
        TlsRecordReader::Result next = rec.reader.next();
        if (next.status == TlsRecordReader::Result::Status::Fatal) {
            return step_fatal(next.alert);
        }
        if (next.status == TlsRecordReader::Result::Status::NeedMore) {
            return step_need_more();
        }
        const TlsInboundStep routed = take_record(std::move(next.record));
        if (routed.kind != TlsInboundStep::Kind::NeedMore) {
            return routed;
        }
        // Routed into the reassembler without a complete message yet: pull
        // the next record and keep accumulating.
    }
}

// Warning-level alerts other than close_notify are dropped until TLS 1.3 is
// settled — the BoringSSL rule (ssl_process_alert): misconfigured 1.2 servers
// send unrecognized_name as a warning, OpenSSL even before its ServerHello,
// while our client cannot yet know the version. Once 1.3 is settled only a
// warning user_canceled is still dropped: RFC 8446 §6.1 keeps it without
// saying how to handle it, and JDK 11 sends it before close_notify
// (BoringSSL, NSS and OpenSSL all skip it). More than kMaxWarningAlerts in
// a row is unexpected_message. Every other alert (fatal, close_notify, any
// other 1.3 warning) is surfaced and terminal.
TlsInboundStep TlsHandshakeContext::alert_step(const std::uint8_t *bytes) noexcept {
    RecordState &rec = record();
    const bool close_notify = bytes[1] == static_cast<std::uint8_t>(TlsAlertDesc::CloseNotify);
    const bool tls13 = rec.mode == TlsInboundMode::Sealed13 || rec.tls13_settled;
    if (bytes[0] == static_cast<std::uint8_t>(TlsAlertLevel::Warning) && !close_notify &&
        (!tls13 || bytes[1] == static_cast<std::uint8_t>(TlsAlertDesc::UserCanceled))) {
        if (++rec.warning_alerts > kMaxWarningAlerts) {
            return step_fatal(TlsAlertDesc::UnexpectedMessage);
        }
        return step_need_more();
    }
    TlsInboundStep step;
    step.kind = TlsInboundStep::Kind::Alert;
    step.alert = static_cast<TlsAlertDesc>(bytes[1]);
    step.close_notify = close_notify;
    return step;
}

TlsInboundStep TlsHandshakeContext::take_record(TlsRecord &&tls_record) noexcept {
    RecordState &rec = record();
    if (tls_record.type != TlsContentType::Alert && tls_record.type != TlsContentType::ApplicationData) {
        // The warning budget counts consecutive alerts only. A sealed record
        // (outer application_data) may be a 1.3 alert: open_current resets
        // on its decrypted inner type instead.
        rec.warning_alerts = 0;
    }
    switch (tls_record.type) {
        case TlsContentType::Alert: {
            if (rec.mode == TlsInboundMode::Sealed12) {
                // 1.2: alerts after the CCS fly sealed (RFC 5246 §6.2.3.3) —
                // open first; the inner-alert branch of open_current decodes
                // and routes. A plaintext alert there is unreachable by
                // construction (the outer type under 1.2 encryption IS the
                // AAD-bound inner type).
                return open_current(tls_record);
            }
            if (tls_record.length != 2) {
                return step_fatal(TlsAlertDesc::DecodeError);
            }
            std::array<std::uint8_t, 2> alert{};
            const std::uint8_t *bytes = tls_record.contiguous_payload();
            if (bytes == nullptr) {
                bytes = gather_small(tls_record.payload, alert);
            }
            if (bytes == nullptr) {
                return step_fatal(TlsAlertDesc::DecodeError);
            }
            return alert_step(bytes);
        }
        case TlsContentType::ChangeCipherSpec: {
            // RFC 8446 §5: any CCS value other than a single 0x01 aborts the
            // handshake — enforced here for both versions; the semantics (1.3
            // ignore vs 1.2 read-cipher switch) are the engine's. A handshake
            // message may never straddle a CCS boundary.
            if (rec.mode == TlsInboundMode::Sealed12 || tls_record.length != 1 || reassembly_.readable_bytes() > 0) {
                return step_fatal(TlsAlertDesc::UnexpectedMessage);
            }
            std::array<std::uint8_t, 1> ccs{};
            const std::uint8_t *bytes = tls_record.contiguous_payload();
            if (bytes == nullptr) {
                bytes = gather_small(tls_record.payload, ccs);
            }
            if (bytes == nullptr || bytes[0] != 1) {
                return step_fatal(TlsAlertDesc::UnexpectedMessage);
            }
            TlsInboundStep step;
            step.kind = TlsInboundStep::Kind::Ccs;
            return step;
        }
        case TlsContentType::Handshake: {
            if (rec.mode == TlsInboundMode::Sealed13) {
                // 06 §2.6: everything after the 1.3 ServerHello must be sealed.
                return step_fatal(TlsAlertDesc::UnexpectedMessage);
            }
            if (rec.mode == TlsInboundMode::Plaintext13 && tls_record.length > 0 &&
                ++rec.plaintext_records_13 > kMaxPlaintextHandshakeRecords13) {
                return step_fatal(TlsAlertDesc::UnexpectedMessage);
            }
            if (rec.mode == TlsInboundMode::Plaintext13 && rec.early_skip_armed) {
                // Post-HRR early-data skip, type variant: the first plaintext
                // handshake record is CH2 — the skip window ends with it.
                rec.early_skip_armed = false;
            }
            if (rec.mode == TlsInboundMode::Sealed12) {
                // 1.2 preserves the record type under encryption; the AAD-bound
                // inner type is this outer Handshake by construction.
                const TlsInboundStep opened = open_current(tls_record);
                if (opened.kind != TlsInboundStep::Kind::NeedMore) {
                    return opened;
                }
                if (rec.plain_len == 0) {
                    return step_need_more();
                }
                return extract_message();
            }
            return route_current(std::move(tls_record));
        }
        case TlsContentType::ApplicationData: {
            if (rec.mode == TlsInboundMode::Plaintext13 && rec.early_skip_armed) {
                // Post-HRR early-data skip (RFC 8446 §4.2.10): undecryptable
                // in-flight 0-RTT records are discarded by type up to the
                // budget while CH2 is owed.
                rec.early_used += tls_record.length;
                if (rec.early_used > rec.early_budget) {
                    return step_fatal(TlsAlertDesc::UnexpectedMessage);
                }
                return step_need_more();
            }
            if (rec.mode != TlsInboundMode::Sealed13 && rec.mode != TlsInboundMode::Sealed12) {
                // Unencrypted app data is never legitimate inside a handshake.
                return step_fatal(TlsAlertDesc::UnexpectedMessage);
            }
            return open_current(tls_record);
        }
    }
    return step_fatal(TlsAlertDesc::UnexpectedMessage);
}

// Decrypts `tls_record` in place and adopts it as the current fragment (plain
// into the record's own bytes, or open_scratch when the chain topology forced
// a transcription). Surfaces non-handshake inner outcomes; NeedMore means
// "handshake plaintext installed — caller may extract".
TlsInboundStep TlsHandshakeContext::open_current(TlsRecord &tls_record) noexcept {
    RecordState &rec = record();
    // Length bounds before any buffer arithmetic (as TlsConnection does): a
    // sealed 1.2 GCM record shorter than its explicit nonce would otherwise
    // size the open workspace from a wrapped subtraction and abort on the
    // scratch-capacity assert — a remote crash for any peer past its CCS.
    // Out-of-range lengths are framing faults, fatal even in the rejected-
    // 0-RTT skip window (which only forgives authentication failures).
    if (tls_record.length < rec.read_cipher.min_ciphertext_size() ||
        tls_record.length > rec.read_cipher.max_ciphertext_size()) {
        return step_fatal(TlsAlertDesc::BadRecordMac);
    }
    const std::size_t dst_len = tls_record_open_dst_size(rec.read_cipher, tls_record.length);
    alignas(64) thread_local std::array<std::uint8_t, kOpenScratchSize> open_tmp;
    FIBER_ASSERT(dst_len <= open_tmp.size());
    const TlsRecordOpenChainResult result =
            tls_record_open_in_place(rec.read_cipher, tls_record.type, tls_record.legacy_version, tls_record.length,
                                     tls_record.payload, {open_tmp.data(), dst_len});
    if (result.open.status != TlsRecordCipher::Status::Ok) {
        if (rec.early_skip_armed && result.open.status == TlsRecordCipher::Status::AuthFail) {
            // Rejected-0-RTT trial open (RFC 8446 §4.2.10): this record was
            // sealed under early keys we never derived — discard it up to the
            // ciphertext budget and keep pumping for the client's second
            // flight. Malformed framing stays fatal.
            rec.early_used += tls_record.length;
            if (rec.early_used > rec.early_budget) {
                return step_fatal(TlsAlertDesc::UnexpectedMessage);
            }
            return step_need_more();
        }
        if (result.open.status == TlsRecordCipher::Status::Overflow) {
            return step_fatal(TlsAlertDesc::RecordOverflow); // authenticated: no oracle
        }
        if (result.open.status == TlsRecordCipher::Status::SeqExhausted) {
            return step_fatal(TlsAlertDesc::InternalError);
        }
        // AuthFail and pre-decryption Malformed both collapse to
        // bad_record_mac — no decrypt-oracle distinction is surfaced.
        return step_fatal(TlsAlertDesc::BadRecordMac);
    }
    if (rec.early_skip_armed) {
        // The first record that opens under the handshake key IS the client's
        // second flight (Fin or its first sealed message).
        rec.early_skip_armed = false;
    }
    rec.current = std::move(tls_record);
    rec.open_scratch = mem::IoBuf{};
    rec.has_current = true;
    rec.current_off = 0;
    rec.plain_len = result.open.plain_len;
    rec.plain = nullptr;
    const std::uint8_t *opened_plain = nullptr;
    bool in_tmp = false;
    if (result.in_chain) {
        const mem::IoBuf *front = rec.current.payload.first_readable();
        if (front != nullptr && front->readable() == rec.plain_len) {
            opened_plain = front->readable_data();
        }
    }
    if (opened_plain == nullptr && rec.plain_len > 0) {
        // Not in-chain contiguous: the plaintext is (or lands) in open_tmp.
        if (result.in_chain) {
            // Defensive transcription of a non-contiguous in-chain plaintext
            // (not produced by the 05 eligibility rules).
            opened_plain = gather_small(rec.current.payload, {open_tmp.data(), rec.plain_len});
            if (opened_plain == nullptr) {
                return step_fatal(TlsAlertDesc::InternalError);
            }
        } else {
            opened_plain = open_tmp.data();
        }
        in_tmp = true;
    }

    if (result.open.inner_type != TlsContentType::Alert) {
        rec.warning_alerts = 0; // a non-alert record, by its inner type
    }
    if (result.open.inner_type == TlsContentType::Alert) {
        if (rec.plain_len != 2) {
            return step_fatal(TlsAlertDesc::DecodeError);
        }
        rec.current_off = rec.plain_len; // consumed
        return alert_step(opened_plain);
    }
    if (result.open.inner_type == TlsContentType::ApplicationData && rec.early_sink_armed) {
        // Accepted-0-RTT window: the content bytes (the inner type byte and
        // padding are already stripped) are 0-RTT application data — budget,
        // deliver into the sink, and keep pumping records.
        rec.early_used += rec.plain_len;
        if (rec.early_used > rec.early_budget) {
            return step_fatal(TlsAlertDesc::UnexpectedMessage);
        }
        if (rec.plain_len > 0) {
            if (result.in_chain) {
                // Already decrypted in place and trimmed to plain_len:
                // zero-copy splice directly into early_sink_.
                FIBER_ASSERT(rec.current.payload.readable_bytes() == rec.plain_len);
                if (!rec.early_sink->append_chain(std::move(rec.current.payload))) {
                    return step_fatal(TlsAlertDesc::InternalError);
                }
            } else {
                mem::IoBuf fragment = mem::IoBuf::allocate(rec.plain_len);
                if (!fragment.valid()) {
                    return step_fatal(TlsAlertDesc::InternalError);
                }
                std::memcpy(fragment.writable_data(), opened_plain, rec.plain_len);
                fragment.commit(rec.plain_len);
                if (!rec.early_sink->append(std::move(fragment))) {
                    return step_fatal(TlsAlertDesc::InternalError);
                }
            }
        }
        rec.current = TlsRecord{};
        rec.has_current = false;
        rec.plain = nullptr;
        rec.plain_len = 0;
        rec.current_off = 0;
        return step_need_more();
    }
    if (result.open.inner_type != TlsContentType::Handshake) {
        // Inner CCS or app data outside the early window: unexpected (06 §2.6).
        return step_fatal(TlsAlertDesc::UnexpectedMessage);
    }
    if (in_tmp) {
        // Rare straddling handshake record: promote from thread-local open_tmp
        // into owned open_scratch so plain remains valid across step() calls.
        rec.open_scratch = mem::IoBuf::allocate(rec.plain_len);
        if (!rec.open_scratch.valid()) {
            return step_fatal(TlsAlertDesc::InternalError);
        }
        std::memcpy(rec.open_scratch.writable_data(), opened_plain, rec.plain_len);
        rec.open_scratch.commit(rec.plain_len);
        rec.plain = rec.open_scratch.readable_data();
    } else {
        rec.plain = opened_plain;
    }
    return step_need_more();
}

// Adopts a plaintext (never sealed) Handshake record as the current fragment
// and tries to complete a message from it.
TlsInboundStep TlsHandshakeContext::route_current(TlsRecord &&tls_record) noexcept {
    if (tls_record.length == 0) {
        // Empty handshake fragments are tolerated and carry no message bytes.
        return step_need_more();
    }
    RecordState &rec = record();
    const std::uint8_t *contiguous = tls_record.contiguous_payload();
    rec.current = std::move(tls_record); // chain move steals pointers; storage stays put
    rec.open_scratch = mem::IoBuf{};
    rec.has_current = true;
    rec.plain_len = rec.current.length;
    rec.current_off = 0;
    if (contiguous != nullptr) {
        rec.plain = contiguous;
    } else {
        // Straddling plaintext: transcribe into owned open_scratch — the one
        // copy the codec's contiguous-body requirement costs (06 §5.1).
        rec.open_scratch = mem::IoBuf::allocate(rec.current.length);
        if (!rec.open_scratch.valid()) {
            return step_fatal(TlsAlertDesc::InternalError);
        }
        if (gather_small(rec.current.payload, {rec.open_scratch.writable_data(), rec.current.length}) == nullptr) {
            return step_fatal(TlsAlertDesc::InternalError);
        }
        rec.open_scratch.commit(rec.current.length);
        rec.plain = rec.open_scratch.readable_data();
    }
    return extract_message();
}

std::size_t TlsHandshakeContext::max_body_len(std::uint8_t type) const noexcept {
    return type == static_cast<std::uint8_t>(TlsHandshakeType::Certificate) ? kMaxCertificateMessage : max_message_;
}

bool TlsHandshakeContext::append_fragment(std::span<const std::uint8_t> bytes) noexcept {
    if (bytes.empty()) {
        return true;
    }
    mem::IoBuf fragment = mem::IoBuf::allocate(bytes.size());
    if (!fragment.valid()) {
        return false;
    }
    std::memcpy(fragment.writable_data(), bytes.data(), bytes.size());
    fragment.commit(bytes.size());
    return reassembly_.append(std::move(fragment));
}

TlsInboundStep TlsHandshakeContext::extract_message() noexcept {
    RecordState &rec = record();
    // A message is already accumulating: top the reassembly chain up with the
    // current fragment, then try to complete from the chain.
    if (!reassembly_.empty()) {
        if (rec.current_off < rec.plain_len) {
            if (!append_fragment({rec.plain + rec.current_off, rec.plain_len - rec.current_off})) {
                return step_fatal(TlsAlertDesc::InternalError);
            }
            rec.current_off = rec.plain_len;
        }
        const std::size_t total = reassembly_.readable_bytes();
        if (total < kTlsHandshakeHeaderSize) {
            return step_need_more();
        }
        std::array<std::uint8_t, kTlsHandshakeHeaderSize> header{};
        if (gather_small(reassembly_, header) == nullptr) {
            return step_fatal(TlsAlertDesc::InternalError);
        }
        const std::size_t body_len = (static_cast<std::size_t>(header[1]) << 16) |
                                     (static_cast<std::size_t>(header[2]) << 8) | static_cast<std::size_t>(header[3]);
        if (body_len > max_body_len(header[0])) {
            return step_fatal(TlsAlertDesc::DecodeError);
        }
        const std::size_t message_len = kTlsHandshakeHeaderSize + body_len;
        if (total < message_len) {
            return step_need_more();
        }
        message_buf_ = mem::IoBuf::allocate(message_len);
        if (!message_buf_.valid()) {
            return step_fatal(TlsAlertDesc::InternalError);
        }
        // Copy the complete message out of the chain (the one materializing
        // copy for straddling messages) and consume what it held.
        std::size_t done = 0;
        while (done < message_len) {
            mem::IoBuf *front = reassembly_.first_readable();
            if (front == nullptr) {
                return step_fatal(TlsAlertDesc::InternalError);
            }
            const std::size_t take = std::min(front->readable(), message_len - done);
            std::memcpy(message_buf_.writable_data() + done, front->readable_data(), take);
            done += take;
            reassembly_.consume_and_compact(take);
        }
        message_buf_.commit(message_len);
        rec.plain = message_buf_.readable_data();
        rec.plain_len = message_len;
        rec.current_off = message_len; // fully consumed; span owned by message_buf_
        TlsInboundStep step;
        step.kind = TlsInboundStep::Kind::Message;
        step.type = static_cast<TlsHandshakeType>(header[0]);
        step.body = {rec.plain + kTlsHandshakeHeaderSize, body_len};
        return step;
    }

    // Fast path: the whole message inside the current contiguous fragment.
    if (rec.plain_len - rec.current_off < kTlsHandshakeHeaderSize) {
        if (!append_fragment({rec.plain + rec.current_off, rec.plain_len - rec.current_off})) {
            return step_fatal(TlsAlertDesc::InternalError);
        }
        rec.current_off = rec.plain_len;
        return step_need_more();
    }
    const std::size_t off = rec.current_off;
    const std::size_t body_len = (static_cast<std::size_t>(rec.plain[off + 1]) << 16) |
                                 (static_cast<std::size_t>(rec.plain[off + 2]) << 8) |
                                 static_cast<std::size_t>(rec.plain[off + 3]);
    if (body_len > max_body_len(rec.plain[off])) {
        return step_fatal(TlsAlertDesc::DecodeError);
    }
    if (off + kTlsHandshakeHeaderSize + body_len <= rec.plain_len) {
        rec.current_off = off + kTlsHandshakeHeaderSize + body_len;
        TlsInboundStep step;
        step.kind = TlsInboundStep::Kind::Message;
        step.type = static_cast<TlsHandshakeType>(rec.plain[off]);
        step.body = {rec.plain + off + kTlsHandshakeHeaderSize, body_len};
        return step;
    }
    if (!append_fragment({rec.plain + off, rec.plain_len - off})) {
        return step_fatal(TlsAlertDesc::InternalError);
    }
    rec.current_off = rec.plain_len;
    return step_need_more();
}

// QUIC inbound (10 §3.3): the CRYPTO stream is raw handshake messages — the
// same 4-byte-header reassembly contract as the record path, minus records,
// alerts, CCS, and the 1.3 plaintext-record DOs bound (a CH may arrive in
// any fragmentation; the per-type message bound below is the surviving
// limit). Contiguous messages retain their storage in message_buf_; only
// straddling messages are copied. The body span stays valid until the next step().
TlsInboundStep TlsHandshakeContext::quic_step() noexcept {
    message_buf_ = mem::IoBuf{}; // the previous borrowed body expires at this step
    const std::size_t total = reassembly_.readable_bytes();
    if (total < kTlsHandshakeHeaderSize) {
        return step_need_more();
    }
    std::array<std::uint8_t, kTlsHandshakeHeaderSize> header{};
    if (gather_small(reassembly_, header) == nullptr) {
        return step_fatal(TlsAlertDesc::InternalError);
    }
    const std::size_t body_len = (static_cast<std::size_t>(header[1]) << 16) |
                                 (static_cast<std::size_t>(header[2]) << 8) | static_cast<std::size_t>(header[3]);
    if (body_len > max_body_len(header[0])) {
        return step_fatal(TlsAlertDesc::DecodeError);
    }
    const std::size_t message_len = kTlsHandshakeHeaderSize + body_len;
    if (total < message_len) {
        return step_need_more();
    }
    mem::IoBuf *front = reassembly_.first_readable();
    FIBER_ASSERT(front != nullptr);
    if (front->readable() >= message_len) {
        message_buf_ = front->retain_slice(0, message_len);
        reassembly_.consume_and_compact(message_len);
    } else {
        message_buf_ = mem::IoBuf::allocate(message_len);
        if (!message_buf_.valid()) {
            return step_fatal(TlsAlertDesc::InternalError);
        }
        std::size_t done = 0;
        while (done < message_len) {
            front = reassembly_.first_readable();
            FIBER_ASSERT(front != nullptr);
            const std::size_t take = std::min(front->readable(), message_len - done);
            std::memcpy(message_buf_.writable_data() + done, front->readable_data(), take);
            done += take;
            reassembly_.consume_and_compact(take);
        }
        message_buf_.commit(message_len);
    }
    TlsInboundStep step;
    step.kind = TlsInboundStep::Kind::Message;
    step.type = static_cast<TlsHandshakeType>(header[0]);
    step.body = {message_buf_.readable_data() + kTlsHandshakeHeaderSize, body_len};
    return step;
}

// ---- outbound ----

common::IoResult<void> TlsHandshakeContext::emit(TlsContentType type, std::span<const std::uint8_t> payload,
                                                 TlsRecordCipher *cipher) noexcept {
    if (auto *q = quic_if()) {
        // QUIC: the payload is one fully-encoded handshake message; the QUIC
        // layer frames it as CRYPTO at the current outbound level. Records
        // never exist — type and any cipher argument are TCP concepts.
        return q->callbacks->add_handshake_data(q->callbacks->ctx, q->level, payload)
                       ? common::IoResult<void>{}
                       : std::unexpected(common::IoErr::NoMem);
    }
    RecordState &rec = record();
    TlsRecordCipher *seal_with = nullptr;
    if (cipher != nullptr) {
        FIBER_ASSERT(cipher->initialized());
        seal_with = cipher;
    } else if (rec.write_cipher.initialized()) {
        seal_with = &rec.write_cipher;
    }

    if (seal_with == nullptr) {
        // Plaintext: allocate one contiguous IoBuf per record (header + chunk)
        // directly, avoiding the 2-allocation / 2-node header-plus-body split.
        std::size_t off = 0;
        do {
            const std::size_t chunk = std::min(payload.size() - off, kTlsMaxPlaintextSize);
            mem::IoBuf record_buf = mem::IoBuf::allocate(kTlsRecordHeaderSize + chunk);
            if (!record_buf.valid()) {
                return std::unexpected(common::IoErr::NoMem);
            }
            tls_encode_record_header(record_buf.writable_data(), type, rec.legacy_version,
                                     static_cast<std::uint16_t>(chunk));
            if (chunk > 0) {
                std::memcpy(record_buf.writable_data() + kTlsRecordHeaderSize, payload.data() + off, chunk);
            }
            record_buf.commit(kTlsRecordHeaderSize + chunk);
            if (!rec.out.append(std::move(record_buf))) {
                return std::unexpected(common::IoErr::NoMem);
            }
            off += chunk;
        } while (off < payload.size());
        return {};
    }

    // Sealed: one record per <=14KiB chunk. 1.3 rewrites the outer type to
    // application_data; 1.2 preserves the payload's true content type under
    // encryption (the AAD binds it either way). Both fly at 0x0303.
    const TlsContentType outer_type =
            seal_with->kind() == TlsRecordProtectionKind::Tls13 ? TlsContentType::ApplicationData : type;
    std::size_t off = 0;
    do {
        const std::size_t chunk = std::min(payload.size() - off, kTlsMaxPlaintextSize);
        const std::size_t sealed_len = seal_with->seal_output_size(chunk);
        mem::IoBuf record_buf = mem::IoBuf::allocate(kTlsRecordHeaderSize + sealed_len);
        if (!record_buf.valid()) {
            return std::unexpected(common::IoErr::NoMem);
        }
        tls_encode_record_header(record_buf.writable_data(), outer_type, kTlsRecordVersionTls12,
                                 static_cast<std::uint16_t>(sealed_len));
        const TlsRecordCipher::SealResult sealed = seal_with->seal(
                type, {payload.data() + off, chunk}, {record_buf.writable_data() + kTlsRecordHeaderSize, sealed_len});
        if (sealed.status != TlsRecordCipher::Status::Ok) {
            return std::unexpected(common::IoErr::Invalid);
        }
        record_buf.commit(kTlsRecordHeaderSize + sealed.out_len);
        if (!rec.out.append(std::move(record_buf))) {
            return std::unexpected(common::IoErr::NoMem);
        }
        off += chunk;
    } while (off < payload.size());
    return {};
}

common::IoResult<void> TlsHandshakeContext::send_ccs() noexcept {
    // QUIC: the compat CCS is forbidden (RFC 9001 §5.3) — a successful
    // no-op keeps the sub-flow call sites mode-blind.
    if (quic()) {
        return {};
    }
    RecordState &rec = record();
    // Always plaintext, independent of the write-cipher state (a CCS by
    // definition precedes the cipher it announces). Single 6-byte record alloc.
    mem::IoBuf record_buf = mem::IoBuf::allocate(kTlsRecordHeaderSize + 1);
    if (!record_buf.valid()) {
        return std::unexpected(common::IoErr::NoMem);
    }
    tls_encode_record_header(record_buf.writable_data(), TlsContentType::ChangeCipherSpec, rec.legacy_version, 1);
    record_buf.writable_data()[kTlsRecordHeaderSize] = 0x01;
    record_buf.commit(kTlsRecordHeaderSize + 1);
    if (!rec.out.append(std::move(record_buf))) {
        return std::unexpected(common::IoErr::NoMem);
    }
    return {};
}

void TlsHandshakeContext::fail(TlsAlertDesc desc) noexcept {
    if (failed_) {
        return;
    }
    failed_ = true;
    failure_alert_ = desc;
    if (auto *q = quic_if()) {
        // QUIC: nothing is encoded — the layer translates the alert into a
        // CONNECTION_CLOSE 0x0100|desc (10 定谳 2).
        q->callbacks->send_alert(q->callbacks->ctx, desc);
        return;
    }
    const std::uint8_t alert[] = {kAlertLevelFatal, static_cast<std::uint8_t>(desc)};
    // Best-effort fatal alert on an already-failed connection; the send outcome must not mask it.
    // NOLINTNEXTLINE(bugprone-unused-return-value)
    (void) emit(TlsContentType::Alert, alert, nullptr);
}

} // namespace fiber::tls
