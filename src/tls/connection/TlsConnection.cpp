#include <fiber/tls/TlsConnection.h>

#include <algorithm>
#include <cstring>
#include <utility>

#include <fiber/common/Assert.h>
#include <fiber/tls/crypto/Tls13KeySchedule.h>
#include <fiber/tls/handshake/TlsHandshakeMessage.h>

namespace fiber::tls {

namespace {

constexpr std::uint8_t kAlertLevelFatal = 2;
constexpr std::uint8_t kAlertLevelWarning = 1;

// Post-handshake handshake-message cap: NSTs can straddle records;
// KeyUpdate is 4+1 bytes. 16 KiB = BoringSSL's kMaxMessageLen — either peer
// can send these at any time, so the bound caps pinned reassembly memory.
constexpr std::size_t kMaxPostHandshakeMessage = 16U << 10;

// 1.2 consecutive warning alerts tolerated (BoringSSL kMaxWarningAlerts).
constexpr std::uint8_t kMaxWarningAlerts = 4;

// Short-slice copy threshold: when a tiny plaintext record arrives inside a
// large (>= 4 KiB) wire buffer, copy it into an exact-sized small IoBuf so a
// slow upper layer never pins a 20-64 KiB wire slab (and the wire buffer stays
// unique for immediate recycling). Larger records stay zero-copy slices.
constexpr std::size_t kShortPlaintextCopyThreshold = 256;
constexpr std::size_t kLargeWireSlabThreshold = 4096;

// Gathers `out.size()` bytes off a chain's readable prefix into `out` (a
// reassembling message's header can straddle nodes); nullptr when the chain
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

TlsConnection::TlsConnection(TlsConnectionRole role, TlsConnectedState &&state) noexcept :
    read_cipher_(std::move(state.read_cipher)), write_cipher_(std::move(state.write_cipher)),
    own_secret_(std::move(role == TlsConnectionRole::Client ? state.client_app_secret : state.server_app_secret)),
    peer_secret_(std::move(role == TlsConnectionRole::Client ? state.server_app_secret : state.client_app_secret)),
    version_(state.version), suite_(state.suite), session_resumed_(state.session_resumed),
    early_data_accepted_(state.early_data_accepted) {
    const std::string_view alpn{reinterpret_cast<const char *>(state.alpn.data()), state.alpn_len};
    const std::string_view sni{state.sni.data(), state.sni_len};
    // Fits inline up to 56 B; OOM on rare oversized metadata leaves it empty.
    (void) metadata_.set(alpn, sni);
    // Role picks which app secret is ours (write-side rekey base) — the
    // ciphers themselves are already endpoint-oriented by the engines' move.
    // Wipe the remaining handshake-output secrets that the steady-state
    // connection never retains.
    state.resumption_master.wipe();
    state.tls12_master.wipe();
}

TlsConnection::~TlsConnection() noexcept {
    own_secret_.wipe();
    peer_secret_.wipe();
}

bool TlsConnection::dispatch_post_handshake(TlsHandshakeType type, std::span<const std::uint8_t> body) noexcept {
    if (version_ != TlsProtocolVersion::Tls13) {
        // 1.2 has no post-handshake message we accept: HelloRequest
        // (renegotiation) is refused outright (09 §1 decision 3), and a
        // renegotiation ClientHello is equally out of scope.
        latch_fatal(TlsAlertDesc::UnexpectedMessage);
        return false;
    }
    switch (type) {
        case TlsHandshakeType::NewSessionTicket:
            // The stateless server's tickets the peer keeps sending:
            // swallowed — the client keeps no session cache (09 §1 decision
            // 1). Size-bounded by the reassembler cap.
            return true;
        case TlsHandshakeType::KeyUpdate:
            return handle_key_update(body);
        default:
            // CertificateRequest and friends: not supported.
            latch_fatal(TlsAlertDesc::UnexpectedMessage);
            return false;
    }
}

bool TlsConnection::handle_key_update(std::span<const std::uint8_t> body) noexcept {
    // RFC 8446 §4.6.1: exactly one byte, update_not_requested(0) or
    // update_requested(1). Malformed either way → decode_error (BoringSSL's
    // alert choice — kept identical for interop).
    if (body.size() != 1 || body[0] > 1) {
        latch_fatal(TlsAlertDesc::DecodeError);
        return false;
    }
    // Read side rekeys NOW: the records after the KeyUpdate arrive under the
    // next traffic-secret generation. Stage everything that can fail before
    // any state moves.
    auto next = tls13_key_update(peer_secret_);
    if (!next.has_value()) {
        latch_fatal(TlsAlertDesc::InternalError);
        return false;
    }
    auto keys = tls13_traffic_keys(*next, suite_);
    if (!keys.has_value()) {
        next->wipe();
        latch_fatal(TlsAlertDesc::InternalError);
        return false;
    }
    TlsRecordCipher fresh;
    const bool ok = fresh.init(suite_, TlsRecordProtectionKind::Tls13, {keys->key.data(), keys->key_len},
                               {keys->iv.data(), keys->iv_len})
                            .has_value();
    keys->wipe();
    if (!ok) {
        next->wipe();
        latch_fatal(TlsAlertDesc::InternalError);
        return false;
    }
    peer_secret_ = std::move(*next);
    read_cipher_ = std::move(fresh);
    if (body[0] == 1) {
        // The passive response (RFC MUST): own KeyUpdate before the next
        // write/close_notify. This is a response, never an initiation — we
        // never send KeyUpdate otherwise (09 §1 decision 2).
        rekey_pending_ = true;
    }
    return true;
}

common::IoResult<void> TlsConnection::send_pending_rekey() noexcept {
    if (!rekey_pending_) {
        return {};
    }
    auto next = tls13_key_update(own_secret_);
    if (!next.has_value()) {
        return std::unexpected(next.error());
    }
    auto keys = tls13_traffic_keys(*next, suite_);
    if (!keys.has_value()) {
        next->wipe();
        return std::unexpected(keys.error());
    }
    TlsRecordCipher fresh;
    auto init = fresh.init(suite_, TlsRecordProtectionKind::Tls13, {keys->key.data(), keys->key_len},
                           {keys->iv.data(), keys->iv_len});
    keys->wipe();
    if (!init.has_value()) {
        next->wipe();
        return init;
    }
    // The response flies under the CURRENT write keys — the peer rotates on
    // receipt (RFC 8446 §4.6.1); our rotation applies to the records after.
    const std::uint8_t key_update[5] = {static_cast<std::uint8_t>(TlsHandshakeType::KeyUpdate), 0, 0, 1, 0};
    auto emitted = emit_sealed(TlsContentType::Handshake, key_update);
    if (!emitted.has_value()) {
        next->wipe();
        return emitted;
    }
    own_secret_ = std::move(*next);
    write_cipher_ = std::move(fresh);
    rekey_pending_ = false;
    return {};
}

void TlsConnection::latch_fatal(TlsAlertDesc alert) noexcept {
    if (failed_) {
        return;
    }
    failed_ = true;
    const std::uint8_t alert_bytes[] = {kAlertLevelFatal, static_cast<std::uint8_t>(alert)};
    // Best-effort fatal alert on an already-failed connection; the send outcome must not mask it.
    // NOLINTNEXTLINE(bugprone-unused-return-value)
    (void) emit_sealed(TlsContentType::Alert, alert_bytes);
}

common::IoResult<void> TlsConnection::write_guard() noexcept {
    if (failed_) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (close_sent_) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return send_pending_rekey();
}

// ---- inbound record pipeline ----

void TlsConnection::route_record(mem::IoBuf &wire, const TlsRecordSpan &record) noexcept {
    if (record.type != TlsContentType::Alert && record.type != TlsContentType::ApplicationData) {
        // The warning budget counts consecutive alerts only. A sealed record
        // (outer application_data) may be a 1.3 alert: open_and_route resets
        // on its decrypted inner type instead.
        warning_alerts_ = 0;
    }
    switch (record.type) {
        case TlsContentType::Alert: {
            if (version_ == TlsProtocolVersion::Tls13) {
                // 1.3: sealed alerts ride outer application_data (routed
                // below); an outer alert record is only ever the plaintext
                // 2-byte peer alert form — decoded as-is.
                if (record.length != 2) {
                    latch_fatal(TlsAlertDesc::DecodeError);
                    return;
                }
                on_alert_bytes(wire.readable_data() + record.offset);
                return;
            }
            // 1.2: alerts after the CCS fly sealed (RFC 5246 §6.2.3.3) —
            // open first; the inner-alert branch of open_and_route decodes.
            open_and_route(wire, record);
            return;
        }
        case TlsContentType::ChangeCipherSpec:
            // Post-handshake CCS has no legal meaning in either version:
            // 1.3's middlebox-compat window is handshake-only (RFC 8446
            // §5), and 1.2 renegotiation is out of scope (09 §1).
            latch_fatal(TlsAlertDesc::UnexpectedMessage);
            return;
        case TlsContentType::Handshake:
            if (version_ == TlsProtocolVersion::Tls13) {
                // Everything after the 1.3 ServerHello must be sealed.
                latch_fatal(TlsAlertDesc::UnexpectedMessage);
                return;
            }
            // 1.2 preserves the record type under encryption; the AAD-bound
            // inner type is this outer Handshake by construction.
            open_and_route(wire, record);
            return;
        case TlsContentType::ApplicationData:
            open_and_route(wire, record);
            return;
    }
    latch_fatal(TlsAlertDesc::UnexpectedMessage); // unreachable: the reader rejects unknown types
}

void TlsConnection::open_and_route(mem::IoBuf &wire, const TlsRecordSpan &record) noexcept {
    // Length bounds before any buffer arithmetic — no decrypt oracle, and
    // the in-place spans below stay underflow-free (the cipher's own check
    // would come too late for them on degenerate lengths).
    if (record.length < read_cipher_.min_ciphertext_size() || record.length > read_cipher_.max_ciphertext_size()) {
        latch_fatal(TlsAlertDesc::BadRecordMac);
        return;
    }
    // In place, per TlsRecordCipher::open()'s aliasing contract: the 1.3
    // plaintext lands at the payload's head, the 1.2 one right past the
    // explicit nonce (8 for GCM, 0 for ChaCha).
    std::uint8_t *payload = wire.readable_data() + record.offset;
    const std::size_t nonce =
            read_cipher_.kind() == TlsRecordProtectionKind::Tls12 ? read_cipher_.explicit_nonce_len() : 0;
    std::uint8_t *plain = payload + nonce;
    const TlsRecordCipher::OpenResult result =
            read_cipher_.open(record.type, record.legacy_version, record.length, {payload, record.length},
                              {plain, read_cipher_.open_output_size(record.length)});
    if (result.status != TlsRecordCipher::Status::Ok) {
        // Overflow is only reported after authentication, so naming it is no
        // oracle. AuthFail and pre-decryption Malformed both collapse to
        // bad_record_mac — no decrypt-oracle distinction is surfaced.
        const TlsAlertDesc alert =
                result.status == TlsRecordCipher::Status::Overflow
                        ? TlsAlertDesc::RecordOverflow
                        : (result.status == TlsRecordCipher::Status::SeqExhausted ? TlsAlertDesc::InternalError
                                                                                  : TlsAlertDesc::BadRecordMac);
        latch_fatal(alert);
        return;
    }

    if (result.inner_type != TlsContentType::Alert) {
        warning_alerts_ = 0; // a non-alert record, by its inner type
    }
    switch (result.inner_type) {
        case TlsContentType::Alert:
            if (result.plain_len != 2) {
                latch_fatal(TlsAlertDesc::DecodeError);
                return;
            }
            on_alert_bytes(plain);
            return;
        case TlsContentType::ApplicationData:
            deliver_plaintext(wire, record.offset + nonce, result.plain_len);
            return;
        case TlsContentType::Handshake:
            feed_handshake_fragment(plain, result.plain_len);
            return;
        default:
            // Inner CCS or app data outside any legal window: unexpected.
            latch_fatal(TlsAlertDesc::UnexpectedMessage);
            return;
    }
}

void TlsConnection::on_alert_bytes(const std::uint8_t *bytes) noexcept {
    // close_notify and the peer's fatal alert are the two terminals;
    // plaintext delivered before the alert stays readable. A 1.2 warning
    // (e.g. no_renegotiation) is dropped, up to kMaxWarningAlerts in a row
    // — the BoringSSL rule. 1.3 has no warning level; the one exception is
    // a warning user_canceled, which RFC 8446 §6.1 keeps and JDK 11 sends
    // before close_notify — dropped like a 1.2 warning (BoringSSL, NSS and
    // OpenSSL all skip it). Every other 1.3 alert stays terminal.
    const bool user_canceled = bytes[1] == static_cast<std::uint8_t>(TlsAlertDesc::UserCanceled);
    if (bytes[1] == static_cast<std::uint8_t>(TlsAlertDesc::CloseNotify)) {
        peer_closed_ = true;
    } else if (bytes[0] == kAlertLevelWarning && (version_ == TlsProtocolVersion::Tls12 || user_canceled)) {
        if (++warning_alerts_ > kMaxWarningAlerts) {
            latch_fatal(TlsAlertDesc::UnexpectedMessage);
        }
    } else {
        failed_ = true; // the peer's fatal alert: terminal, nothing to send
    }
}

void TlsConnection::deliver_plaintext(mem::IoBuf &wire, std::size_t offset, std::size_t plain_len) noexcept {
    if (plain_len == 0) {
        return; // empty inner app data (the 1.3 keep-alive form): nothing to deliver
    }
    if (plain_len <= kShortPlaintextCopyThreshold && wire.capacity() >= kLargeWireSlabThreshold) {
        mem::IoBuf compact = mem::IoBuf::allocate(plain_len);
        if (compact.valid()) {
            std::memcpy(compact.writable_data(), wire.readable_data() + offset, plain_len);
            compact.commit(plain_len);
            if (!plaintext_.append(std::move(compact))) {
                latch_fatal(TlsAlertDesc::InternalError);
            }
            return;
        }
        // Allocation failure falls back cleanly to zero-copy retain_slice.
    }
    // The atomic retain: delivered plaintext may leave the loop's thread.
    if (!plaintext_.append(wire.retain_slice(offset, plain_len))) {
        latch_fatal(TlsAlertDesc::InternalError);
    }
}

void TlsConnection::feed_handshake_fragment(const std::uint8_t *frag, std::size_t len) noexcept {
    if (len == 0) {
        return; // empty handshake fragments carry no message bytes
    }
    std::size_t off = 0;
    for (;;) {
        if (reassembly_.readable_bytes() > 0) {
            // A message is already accumulating: top the chain up with the
            // fragment tail, then try to complete from the chain.
            if (off < len && !append_fragment({frag + off, len - off})) {
                latch_fatal(TlsAlertDesc::InternalError);
                return;
            }
            off = len;
            const std::size_t total = reassembly_.readable_bytes();
            if (total < kTlsHandshakeHeaderSize) {
                return; // the header itself is still split across records: wait for more
            }
            std::array<std::uint8_t, kTlsHandshakeHeaderSize> header{};
            if (gather_small(reassembly_, header) == nullptr) {
                latch_fatal(TlsAlertDesc::InternalError);
                return;
            }
            const std::size_t body_len = (static_cast<std::size_t>(header[1]) << 16) |
                                         (static_cast<std::size_t>(header[2]) << 8) |
                                         static_cast<std::size_t>(header[3]);
            if (body_len > kMaxPostHandshakeMessage) {
                latch_fatal(TlsAlertDesc::DecodeError);
                return;
            }
            const std::size_t message_len = kTlsHandshakeHeaderSize + body_len;
            if (total < message_len) {
                return;
            }
            mem::IoBuf msg_buf;
            if (!materialize_message(message_len, msg_buf)) {
                latch_fatal(TlsAlertDesc::InternalError);
                return;
            }
            const auto type = static_cast<TlsHandshakeType>(header[0]);
            if (type == TlsHandshakeType::KeyUpdate && reassembly_.readable_bytes() > 0) {
                // RFC 8446 §5.1: KeyUpdate precedes a read key change and must
                // align with a record boundary.
                latch_fatal(TlsAlertDesc::UnexpectedMessage);
                return;
            }
            if (!dispatch_post_handshake(type, {msg_buf.readable_data() + kTlsHandshakeHeaderSize, body_len})) {
                return;
            }
            continue; // the chain may hold more complete messages
        }

        // Fast path: the whole message inside the fragment (borrowed span —
        // the record's own opened bytes, alive for the call).
        const std::size_t avail = len - off;
        if (avail == 0) {
            return; // fragment fully consumed by whole messages
        }
        if (avail < kTlsHandshakeHeaderSize) {
            if (!append_fragment({frag + off, avail})) {
                latch_fatal(TlsAlertDesc::InternalError);
            }
            return;
        }
        const std::size_t body_len = (static_cast<std::size_t>(frag[off + 1]) << 16) |
                                     (static_cast<std::size_t>(frag[off + 2]) << 8) |
                                     static_cast<std::size_t>(frag[off + 3]);
        if (body_len > kMaxPostHandshakeMessage) {
            latch_fatal(TlsAlertDesc::DecodeError);
            return;
        }
        if (off + kTlsHandshakeHeaderSize + body_len <= len) {
            const auto type = static_cast<TlsHandshakeType>(frag[off]);
            const std::size_t next_off = off + kTlsHandshakeHeaderSize + body_len;
            if (type == TlsHandshakeType::KeyUpdate && next_off < len) {
                // RFC 8446 §5.1: KeyUpdate precedes a read key change and must
                // align with a record boundary.
                latch_fatal(TlsAlertDesc::UnexpectedMessage);
                return;
            }
            if (!dispatch_post_handshake(type, {frag + off + kTlsHandshakeHeaderSize, body_len})) {
                return;
            }
            off = next_off;
            continue;
        }
        if (!append_fragment({frag + off, len - off})) {
            latch_fatal(TlsAlertDesc::InternalError);
        }
        return;
    }
}

bool TlsConnection::append_fragment(std::span<const std::uint8_t> bytes) noexcept {
    mem::IoBuf fragment = mem::IoBuf::allocate(bytes.size());
    if (!fragment.valid()) {
        return false;
    }
    std::memcpy(fragment.writable_data(), bytes.data(), bytes.size());
    fragment.commit(bytes.size());
    return reassembly_.append(std::move(fragment));
}

bool TlsConnection::materialize_message(std::size_t message_len, mem::IoBuf &out) noexcept {
    // Copy the complete message out of the chain (the one materializing
    // copy for straddling messages) and release drained reassembly nodes.
    out = mem::IoBuf::allocate(message_len);
    if (!out.valid()) {
        return false;
    }
    std::size_t done = 0;
    while (done < message_len) {
        mem::IoBuf *front = reassembly_.first_readable();
        if (front == nullptr) {
            return false;
        }
        const std::size_t take = std::min(front->readable(), message_len - done);
        std::memcpy(out.writable_data() + done, front->readable_data(), take);
        done += take;
        reassembly_.consume_and_compact(take);
    }
    out.commit(message_len);
    return true;
}

std::size_t TlsConnection::sealed_app_data_size(std::size_t plaintext_len) const noexcept {
    const std::size_t record_count =
            plaintext_len == 0 ? 1 : (plaintext_len + kTlsMaxPlaintextSize - 1) / kTlsMaxPlaintextSize;
    const std::size_t per_record_overhead = kTlsRecordHeaderSize + write_cipher_.seal_output_size(0);
    return plaintext_len + record_count * per_record_overhead;
}

common::IoResult<std::size_t> TlsConnection::seal_records_into(TlsContentType type,
                                                               std::span<const std::uint8_t> payload,
                                                               std::span<std::uint8_t> dst) noexcept {
    const std::size_t needed = sealed_app_data_size(payload.size());
    if (dst.size() < needed) {
        return std::unexpected(common::IoErr::Invalid);
    }
    const TlsContentType outer_type = outer_record_type(type);
    std::size_t off = 0;
    std::size_t wire_off = 0;
    do {
        const std::size_t chunk = std::min(payload.size() - off, kTlsMaxPlaintextSize);
        const std::size_t sealed_len = write_cipher_.seal_output_size(chunk);
        tls_encode_record_header(dst.data() + wire_off, outer_type, kTlsRecordVersionTls12,
                                 static_cast<std::uint16_t>(sealed_len));
        const TlsRecordCipher::SealResult sealed = write_cipher_.seal(
                type, {payload.data() + off, chunk}, {dst.data() + wire_off + kTlsRecordHeaderSize, sealed_len});
        if (sealed.status != TlsRecordCipher::Status::Ok) {
            return std::unexpected(common::IoErr::Invalid);
        }
        wire_off += kTlsRecordHeaderSize + sealed.out_len;
        off += chunk;
    } while (off < payload.size());
    return wire_off;
}

common::IoResult<void> TlsConnection::emit_sealed(TlsContentType type, std::span<const std::uint8_t> payload) noexcept {
    const std::size_t total_wire = sealed_app_data_size(payload.size());
    mem::IoBuf record_buf = mem::IoBuf::allocate(total_wire);
    if (!record_buf.valid()) {
        return std::unexpected(common::IoErr::NoMem);
    }
    const auto written = seal_records_into(type, payload, {record_buf.writable_data(), total_wire});
    if (!written.has_value()) {
        return std::unexpected(written.error());
    }
    record_buf.commit(*written);
    if (!out_.append(std::move(record_buf))) {
        return std::unexpected(common::IoErr::NoMem);
    }
    return {};
}

// =====================================================================
// public API
// =====================================================================

void TlsConnection::on_records(mem::IoBuf &wire, std::span<const TlsRecordSpan> records) noexcept {
    for (const TlsRecordSpan &record: records) {
        if (failed_ || peer_closed_) {
            return; // terminal: the rest of the batch drops
        }
        FIBER_ASSERT(record.offset + record.length <= wire.readable());
        route_record(wire, record);
    }
}

void TlsConnection::on_framing_fatal(TlsAlertDesc alert) noexcept { latch_fatal(alert); }

void TlsConnection::prepend_plaintext(mem::IoBufChain &&early) noexcept {
    if (early.empty()) {
        return;
    }
    if (plaintext_.empty()) {
        plaintext_ = std::move(early);
        return;
    }
    FIBER_ASSERT(early.append_chain(std::move(plaintext_)));
    plaintext_ = std::move(early);
}

TlsConnection::ReadStatus TlsConnection::read(void *buf, std::size_t len, std::size_t &out_len) noexcept {
    out_len = 0;
    const std::size_t available = plaintext_.readable_bytes();
    if (len == 0 || available == 0) {
        if (failed_) {
            return ReadStatus::Fatal;
        }
        if (peer_closed_) {
            return ReadStatus::PeerClosed;
        }
        return ReadStatus::NeedMore;
    }
    const std::size_t take = len < available ? len : available;
    std::size_t done = 0;
    while (done < take) {
        mem::IoBuf *front = plaintext_.first_readable();
        if (front == nullptr) {
            break; // readable_bytes() and the chain agree by construction
        }
        const std::size_t n = front->readable() < take - done ? front->readable() : take - done;
        std::memcpy(static_cast<std::uint8_t *>(buf) + done, front->readable_data(), n);
        plaintext_.consume_and_compact(n);
        done += n;
    }
    out_len = done;
    return ReadStatus::Ok;
}

TlsConnection::ReadStatus TlsConnection::take(std::size_t size, mem::IoBufChain &out, std::size_t &out_len) noexcept {
    out_len = 0;
    const std::size_t available = plaintext_.readable_bytes();
    if (size == 0 || available == 0) {
        if (failed_) {
            return ReadStatus::Fatal;
        }
        if (peer_closed_) {
            return ReadStatus::PeerClosed;
        }
        return ReadStatus::NeedMore;
    }
    const std::size_t bytes = size < available ? size : available;
    if (!plaintext_.take_prefix(bytes, out)) {
        return ReadStatus::NoMem; // rolled back — the plaintext is untouched
    }
    out_len = bytes;
    return ReadStatus::Ok;
}

std::size_t TlsConnection::pending_plaintext() const noexcept { return plaintext_.readable_bytes(); }

common::IoResult<void> TlsConnection::write(std::span<const std::uint8_t> payload) noexcept {
    const auto guard = write_guard();
    if (!guard.has_value()) {
        return guard;
    }
    return emit_sealed(TlsContentType::ApplicationData, payload);
}

common::IoResult<std::size_t> TlsConnection::write_into(std::span<const std::uint8_t> payload,
                                                        std::span<std::uint8_t> dst) noexcept {
    if (dst.size() < sealed_app_data_size(payload.size())) {
        return std::unexpected(common::IoErr::Invalid);
    }
    const auto guard = write_guard();
    if (!guard.has_value()) {
        return std::unexpected(guard.error());
    }
    return seal_records_into(TlsContentType::ApplicationData, payload, dst);
}

common::IoResult<void> TlsConnection::close_notify() noexcept {
    if (close_sent_) {
        return {};
    }
    if (failed_) {
        return std::unexpected(common::IoErr::Invalid);
    }
    const auto rekey = send_pending_rekey();
    if (!rekey.has_value()) {
        return rekey;
    }
    const std::uint8_t alert[2] = {kAlertLevelWarning, static_cast<std::uint8_t>(TlsAlertDesc::CloseNotify)};
    const auto emitted = emit_sealed(TlsContentType::Alert, alert);
    if (!emitted.has_value()) {
        return emitted;
    }
    close_sent_ = true;
    return {};
}

mem::IoBufChain TlsConnection::take_output() noexcept { return std::move(out_); }

bool TlsConnection::peer_closed() const noexcept { return peer_closed_; }

bool TlsConnection::failed() const noexcept { return failed_; }

std::span<const std::uint8_t> TlsConnection::alpn() const noexcept { return metadata_.alpn_bytes(); }

TlsInfoView TlsConnection::info() const noexcept {
    return TlsInfoView{
            .version = version_,
            .cipher = suite_,
            .sni = metadata_.sni(),
            .alpn = metadata_.alpn(),
            .session_resumed = session_resumed_,
            .early_data_accepted = early_data_accepted_,
    };
}

} // namespace fiber::tls
