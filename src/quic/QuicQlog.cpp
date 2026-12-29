#include <fiber/quic/QuicQlog.h>

#include <charconv>
#include <cstring>
#include <memory>

#include <fiber/common/Assert.h>

namespace fiber::quic {

namespace {

constexpr char kJsonSeqRecordSeparator = '\x1e';
constexpr char kHexDigits[] = "0123456789abcdef";

[[nodiscard]] std::string_view role_name(QuicConnectionRole role) noexcept {
    switch (role) {
        case QuicConnectionRole::Client:
            return "client";
        case QuicConnectionRole::Server:
            return "server";
    }
    return "unknown";
}

[[nodiscard]] std::string_view connection_state_name(QuicConnectionState state) noexcept {
    switch (state) {
        case QuicConnectionState::Init:
            return "attempted";
        case QuicConnectionState::Handshaking:
            return "handshake_started";
        case QuicConnectionState::Established:
            return "handshake_complete";
        case QuicConnectionState::GracefulClosing:
        case QuicConnectionState::Closing:
            return "closing";
        case QuicConnectionState::Draining:
            return "draining";
        case QuicConnectionState::Closed:
            return "closed";
    }
    return "unknown";
}

[[nodiscard]] std::string_view packet_type_name(QuicPacketType type) noexcept {
    switch (type) {
        case QuicPacketType::Initial:
            return "initial";
        case QuicPacketType::ZeroRtt:
            return "0RTT";
        case QuicPacketType::Handshake:
            return "handshake";
        case QuicPacketType::Retry:
            return "retry";
        case QuicPacketType::Short:
            return "1RTT";
        case QuicPacketType::VersionNegotiation:
            return "version_negotiation";
        case QuicPacketType::UnsupportedVersion:
            return "unknown";
    }
    return "unknown";
}

[[nodiscard]] std::string_view packet_drop_trigger_name(QuicQlogPacketDropTrigger trigger) noexcept {
    switch (trigger) {
        case QuicQlogPacketDropTrigger::Unknown:
            return "unknown";
        case QuicQlogPacketDropTrigger::KeyUnavailable:
            return "key_unavailable";
        case QuicQlogPacketDropTrigger::PayloadDecryptError:
            return "payload_decrypt_error";
        case QuicQlogPacketDropTrigger::HeaderParseError:
            return "header_parse_error";
        case QuicQlogPacketDropTrigger::UnexpectedPacket:
            return "unexpected_packet";
        case QuicQlogPacketDropTrigger::UnsupportedVersion:
            return "unsupported_version";
        case QuicQlogPacketDropTrigger::DosPrevention:
            return "dos_prevention";
        case QuicQlogPacketDropTrigger::RetainedStorageLimit:
            return "retained_storage_limit";
    }
    return "unknown";
}

[[nodiscard]] std::string_view loss_trigger_name(QuicQlogLossTrigger trigger) noexcept {
    switch (trigger) {
        case QuicQlogLossTrigger::ReorderingThreshold:
            return "reordering_threshold";
        case QuicQlogLossTrigger::TimeThreshold:
            return "time_threshold";
    }
    return "unknown";
}

[[nodiscard]] std::string_view loss_timer_event_name(QuicQlogLossTimerEvent event_type) noexcept {
    switch (event_type) {
        case QuicQlogLossTimerEvent::Set:
            return "set";
        case QuicQlogLossTimerEvent::Expired:
            return "expired";
        case QuicQlogLossTimerEvent::Cancelled:
            return "cancelled";
    }
    return "unknown";
}

[[nodiscard]] std::string_view loss_timer_mode_name(QuicLossTimerMode mode) noexcept {
    switch (mode) {
        case QuicLossTimerMode::None:
            return "none";
        case QuicLossTimerMode::Lost:
            return "ack";
        case QuicLossTimerMode::Pto:
            return "pto";
    }
    return "none";
}

[[nodiscard]] std::string_view pn_space_name(QuicEncryptionLevel level) noexcept {
    switch (level) {
        case QuicEncryptionLevel::Initial:
            return "initial";
        case QuicEncryptionLevel::Handshake:
            return "handshake";
        case QuicEncryptionLevel::EarlyData:
        case QuicEncryptionLevel::Application:
            return "application_data";
    }
    return "application_data";
}

[[nodiscard]] std::string_view congestion_state_name(QuicQlogCongestionState state) noexcept {
    switch (state) {
        case QuicQlogCongestionState::SlowStart:
            return "slow_start";
        case QuicQlogCongestionState::CongestionAvoidance:
            return "congestion_avoidance";
        case QuicQlogCongestionState::Recovery:
            return "recovery";
        case QuicQlogCongestionState::PersistentCongestion:
            return "persistent_congestion";
        case QuicQlogCongestionState::ApplicationLimited:
            return "application_limited";
    }
    return "unknown";
}

[[nodiscard]] std::string_view key_type_name(QuicQlogKeyType key_type) noexcept {
    switch (key_type) {
        case QuicQlogKeyType::ClientInitialSecret:
            return "client_initial_secret";
        case QuicQlogKeyType::ServerInitialSecret:
            return "server_initial_secret";
        case QuicQlogKeyType::Client0RttSecret:
            return "client_0rtt_secret";
        case QuicQlogKeyType::Server0RttSecret:
            return "server_0rtt_secret";
        case QuicQlogKeyType::ClientHandshakeSecret:
            return "client_handshake_secret";
        case QuicQlogKeyType::ServerHandshakeSecret:
            return "server_handshake_secret";
        case QuicQlogKeyType::Client1RttSecret:
            return "client_1rtt_secret";
        case QuicQlogKeyType::Server1RttSecret:
            return "server_1rtt_secret";
    }
    return "unknown";
}

[[nodiscard]] std::string_view key_trigger_name(QuicQlogKeyTrigger trigger) noexcept {
    switch (trigger) {
        case QuicQlogKeyTrigger::Tls:
            return "tls";
        case QuicQlogKeyTrigger::RemoteUpdate:
            return "remote_update";
        case QuicQlogKeyTrigger::LocalUpdate:
            return "local_update";
    }
    return "tls";
}

[[nodiscard]] std::string_view close_source_trigger(QuicCloseSource source) noexcept {
    switch (source) {
        case QuicCloseSource::None:
            return "unknown";
        case QuicCloseSource::Local:
            return "clean";
        case QuicCloseSource::PeerConnectionClose:
            return "error";
        case QuicCloseSource::StatelessReset:
            return "stateless_reset";
        case QuicCloseSource::IdleTimeout:
            return "idle_timeout";
    }
    return "unknown";
}

[[nodiscard]] std::string_view close_owner_name(QuicCloseSource source) noexcept {
    switch (source) {
        case QuicCloseSource::PeerConnectionClose:
        case QuicCloseSource::StatelessReset:
            return "remote";
        case QuicCloseSource::None:
        case QuicCloseSource::Local:
        case QuicCloseSource::IdleTimeout:
            return "local";
    }
    return "local";
}

[[nodiscard]] std::string_view stream_side_name(QuicQlogStreamSide side) noexcept {
    switch (side) {
        case QuicQlogStreamSide::Sending:
            return "sending";
        case QuicQlogStreamSide::Receiving:
            return "receiving";
    }
    return "unknown";
}

[[nodiscard]] std::string_view stream_state_name(QuicQlogStreamState state) noexcept {
    switch (state) {
        case QuicQlogStreamState::Ready:
            return "ready";
        case QuicQlogStreamState::Send:
            return "send";
        case QuicQlogStreamState::DataSent:
            return "data_sent";
        case QuicQlogStreamState::DataReceived:
            return "data_received";
        case QuicQlogStreamState::ResetSent:
            return "reset_sent";
        case QuicQlogStreamState::ResetReceived:
            return "reset_received";
        case QuicQlogStreamState::Receive:
            return "receive";
        case QuicQlogStreamState::SizeKnown:
            return "size_known";
        case QuicQlogStreamState::DataRead:
            return "data_read";
        case QuicQlogStreamState::Stopped:
            return "stopped";
    }
    return "unknown";
}

[[nodiscard]] std::string_view http3_frame_type_name(std::uint64_t frame_type) noexcept {
    switch (frame_type) {
        case 0x00U:
            return "data";
        case 0x01U:
            return "headers";
        case 0x03U:
            return "cancel_push";
        case 0x04U:
            return "settings";
        case 0x05U:
            return "push_promise";
        case 0x07U:
            return "goaway";
        case 0x0dU:
            return "max_push_id";
        default:
            return "unknown";
    }
}

[[nodiscard]] std::int64_t rtt_to_ms(QuicTime value) noexcept {
    if (value == QuicTime::max() || value.count() < 0) {
        return -1;
    }
    return value.count();
}

struct QlogPacketFrameScratch {
    alignas(QuicQlogFrameSummary) unsigned char storage[kQuicQlogMaxPacketFrames * sizeof(QuicQlogFrameSummary)];
    bool in_use = false;
};

struct QlogRecordScratch {
    alignas(64) char buf[kQuicQlogMaxRecordBytes];
    bool in_use = false;
};

thread_local QlogPacketFrameScratch g_packet_frame_scratch{};
thread_local QlogRecordScratch g_record_scratch{};

// Direct inline JSON-SEQ record writer operating on the thread-local 8 KiB
// scratch buffer. Avoids json::Generator virtual dispatch, constant-key escape
// scanning, and double/Ryu formatting for timestamps and RTT metrics.
class QlogJsonWriter {
public:
    QlogJsonWriter() noexcept {
        if (!g_record_scratch.in_use) [[likely]] {
            g_record_scratch.in_use = true;
            buf_ = g_record_scratch.buf;
            buf_[0] = kJsonSeqRecordSeparator;
            len_ = 1;
        } else {
            overflowed_ = true;
        }
    }

    ~QlogJsonWriter() {
        if (buf_ != nullptr) {
            FIBER_ASSERT(buf_ == g_record_scratch.buf);
            FIBER_ASSERT(g_record_scratch.in_use);
            g_record_scratch.in_use = false;
        }
    }

    QlogJsonWriter(const QlogJsonWriter &) = delete;
    QlogJsonWriter &operator=(const QlogJsonWriter &) = delete;

    [[nodiscard]] const char *data() const noexcept { return buf_; }
    [[nodiscard]] std::size_t size() const noexcept { return len_; }
    [[nodiscard]] bool ok() const noexcept { return !overflowed_; }

    void append_raw(const char *s, std::size_t n) noexcept {
        if (overflowed_) [[unlikely]] {
            return;
        }
        // Keep 1 byte reserved for trailing '\n'.
        if (n > kQuicQlogMaxRecordBytes - 1 - len_) [[unlikely]] {
            overflowed_ = true;
            return;
        }
        std::memcpy(buf_ + len_, s, n);
        len_ += n;
    }

    void append_char(char c) noexcept {
        if (overflowed_ || len_ >= kQuicQlogMaxRecordBytes - 1) [[unlikely]] {
            overflowed_ = true;
            return;
        }
        buf_[len_++] = c;
    }

    void begin_object() noexcept {
        if (need_comma_) {
            append_char(',');
        }
        append_char('{');
        need_comma_ = false;
    }

    void end_object() noexcept {
        append_char('}');
        need_comma_ = true;
    }

    void begin_array() noexcept {
        if (need_comma_) {
            append_char(',');
        }
        append_char('[');
        need_comma_ = false;
    }

    void end_array() noexcept {
        append_char(']');
        need_comma_ = true;
    }

    void key(std::string_view k) noexcept {
        if (need_comma_) {
            append_char(',');
        }
        if (overflowed_ || k.size() + 3 > kQuicQlogMaxRecordBytes - 1 - len_) [[unlikely]] {
            overflowed_ = true;
            return;
        }
        char *dst = buf_ + len_;
        *dst++ = '"';
        std::memcpy(dst, k.data(), k.size());
        dst += k.size();
        *dst++ = '"';
        *dst++ = ':';
        len_ += k.size() + 3;
        need_comma_ = false;
    }

    // Fast path for trusted ASCII literals/identifiers/hex/IPs without quotes/escapes.
    void str_val_raw(std::string_view v) noexcept {
        if (need_comma_) {
            append_char(',');
        }
        if (overflowed_ || v.size() + 2 > kQuicQlogMaxRecordBytes - 1 - len_) [[unlikely]] {
            overflowed_ = true;
            return;
        }
        char *dst = buf_ + len_;
        *dst++ = '"';
        if (!v.empty()) {
            std::memcpy(dst, v.data(), v.size());
            dst += v.size();
        }
        *dst++ = '"';
        len_ += v.size() + 2;
        need_comma_ = true;
    }

    // Safe path for caller-supplied strings (vantage_name, trigger).
    void str_val_escaped(std::string_view v) noexcept {
        if (need_comma_) {
            append_char(',');
        }
        append_char('"');
        std::size_t run_start = 0;
        for (std::size_t i = 0; i < v.size(); ++i) {
            const unsigned char ch = static_cast<unsigned char>(v[i]);
            if (ch >= 0x20U && ch != '"' && ch != '\\') [[likely]] {
                continue;
            }
            if (i > run_start) {
                append_raw(v.data() + run_start, i - run_start);
            }
            switch (ch) {
                case '"':
                    append_raw("\\\"", 2);
                    break;
                case '\\':
                    append_raw("\\\\", 2);
                    break;
                case '\b':
                    append_raw("\\b", 2);
                    break;
                case '\f':
                    append_raw("\\f", 2);
                    break;
                case '\n':
                    append_raw("\\n", 2);
                    break;
                case '\r':
                    append_raw("\\r", 2);
                    break;
                case '\t':
                    append_raw("\\t", 2);
                    break;
                default: {
                    const char esc[6] = {'\\', 'u', '0', '0', kHexDigits[(ch >> 4U) & 0x0fU], kHexDigits[ch & 0x0fU]};
                    append_raw(esc, sizeof(esc));
                    break;
                }
            }
            run_start = i + 1;
        }
        if (run_start < v.size()) {
            append_raw(v.data() + run_start, v.size() - run_start);
        }
        append_char('"');
        need_comma_ = true;
    }

    void uint_val(std::uint64_t value) noexcept {
        if (need_comma_) {
            append_char(',');
        }
        if (overflowed_) [[unlikely]] {
            return;
        }
        char *dst = buf_ + len_;
        char *end = buf_ + (kQuicQlogMaxRecordBytes - 1);
        const auto [ptr, ec] = std::to_chars(dst, end, value);
        if (ec != std::errc{}) [[unlikely]] {
            overflowed_ = true;
            return;
        }
        len_ = static_cast<std::size_t>(ptr - buf_);
        need_comma_ = true;
    }

    void bool_val(bool value) noexcept {
        if (need_comma_) {
            append_char(',');
        }
        if (value) {
            append_raw("true", 4);
        } else {
            append_raw("false", 5);
        }
        need_comma_ = true;
    }

    // Formats non-negative microseconds as fixed-point milliseconds without
    // double/Ryu formatting (e.g. 5000 -> "5", 5120 -> "5.12", 5001 -> "5.001").
    void fixed_ms_from_us(std::int64_t us) noexcept {
        const std::uint64_t u = us > 0 ? static_cast<std::uint64_t>(us) : 0;
        const std::uint64_t ms = u / 1000U;
        const std::uint32_t frac = static_cast<std::uint32_t>(u % 1000U);
        uint_val(ms);
        if (frac == 0 || overflowed_) {
            return;
        }
        char frac_buf[4] = {
                '.',
                static_cast<char>('0' + (frac / 100U)),
                static_cast<char>('0' + ((frac / 10U) % 10U)),
                static_cast<char>('0' + (frac % 10U)),
        };
        std::size_t frac_len = 4;
        while (frac_len > 2 && frac_buf[frac_len - 1] == '0') {
            --frac_len;
        }
        append_raw(frac_buf, frac_len);
    }

    void kv_str_raw(std::string_view k, std::string_view v) noexcept {
        key(k);
        str_val_raw(v);
    }

    void kv_str_escaped(std::string_view k, std::string_view v) noexcept {
        key(k);
        str_val_escaped(v);
    }

    void kv_uint(std::string_view k, std::uint64_t v) noexcept {
        key(k);
        uint_val(v);
    }

    void kv_bool(std::string_view k, bool v) noexcept {
        key(k);
        bool_val(v);
    }

    void hex_u32_val(std::uint32_t value) noexcept {
        if (need_comma_) {
            append_char(',');
        }
        if (overflowed_ || 10 > kQuicQlogMaxRecordBytes - 1 - len_) [[unlikely]] {
            overflowed_ = true;
            return;
        }
        char *dst = buf_ + len_;
        *dst++ = '"';
        for (std::size_t i = 0; i < 8; ++i) {
            const unsigned shift = static_cast<unsigned>((7U - i) * 4U);
            *dst++ = kHexDigits[(value >> shift) & 0x0fU];
        }
        *dst++ = '"';
        len_ += 10;
        need_comma_ = true;
    }

    void kv_hex_u32(std::string_view k, std::uint32_t value) noexcept {
        key(k);
        hex_u32_val(value);
    }

    void kv_cid(std::string_view k, const QuicConnectionId &cid) noexcept {
        key(k);
        const std::size_t hex_len = cid.size() * 2;
        if (overflowed_ || hex_len + 2 > kQuicQlogMaxRecordBytes - 1 - len_) [[unlikely]] {
            overflowed_ = true;
            return;
        }
        char *dst = buf_ + len_;
        *dst++ = '"';
        const std::uint8_t *bytes = cid.data();
        for (std::size_t i = 0; i < cid.size(); ++i) {
            *dst++ = kHexDigits[(bytes[i] >> 4U) & 0x0fU];
            *dst++ = kHexDigits[bytes[i] & 0x0fU];
        }
        *dst++ = '"';
        len_ += hex_len + 2;
        need_comma_ = true;
    }

    void begin_event(std::int64_t rel_us, std::string_view name) noexcept {
        begin_object();
        key("time");
        fixed_ms_from_us(rel_us);
        kv_str_raw("name", name);
        key("data");
        begin_object();
    }

    [[nodiscard]] bool finish_record() noexcept {
        if (overflowed_ || len_ >= kQuicQlogMaxRecordBytes) [[unlikely]] {
            overflowed_ = true;
            return false;
        }
        buf_[len_++] = '\n';
        return true;
    }

private:
    char *buf_ = nullptr;
    std::size_t len_ = 0;
    bool need_comma_ = false;
    bool overflowed_ = false;
};

void write_frame_summary(QlogJsonWriter &w, const QuicQlogFrameSummary &frame) noexcept {
    w.begin_object();
    switch (frame.type) {
        case QuicFrameType::Padding:
            w.kv_str_raw("frame_type", "padding");
            w.kv_uint("payload_length", frame.u.padding.length);
            break;
        case QuicFrameType::Ping:
            w.kv_str_raw("frame_type", "ping");
            break;
        case QuicFrameType::Ack:
        case QuicFrameType::AckEcn:
            w.kv_str_raw("frame_type", "ack");
            w.kv_uint("ack_delay", frame.u.ack.delay);
            w.kv_uint("largest_acknowledged", frame.u.ack.largest);
            w.kv_uint("first_ack_range", frame.u.ack.first_range);
            if (frame.u.ack.range_count != 0) {
                w.kv_uint("ack_range_count", frame.u.ack.range_count);
            }
            if (frame.type == QuicFrameType::AckEcn) {
                w.kv_uint("ect0", frame.u.ack.ect0);
                w.kv_uint("ect1", frame.u.ack.ect1);
                w.kv_uint("ce", frame.u.ack.ce);
            }
            break;
        case QuicFrameType::ResetStream:
            w.kv_str_raw("frame_type", "reset_stream");
            w.kv_uint("stream_id", frame.u.reset_stream.stream_id);
            w.kv_uint("error_code", frame.u.reset_stream.error_code);
            w.kv_uint("final_size", frame.u.reset_stream.final_size);
            break;
        case QuicFrameType::StopSending:
            w.kv_str_raw("frame_type", "stop_sending");
            w.kv_uint("stream_id", frame.u.stop_sending.stream_id);
            w.kv_uint("error_code", frame.u.stop_sending.error_code);
            break;
        case QuicFrameType::Crypto:
            w.kv_str_raw("frame_type", "crypto");
            w.kv_uint("offset", frame.u.crypto.offset);
            w.kv_uint("length", frame.u.crypto.length);
            break;
        case QuicFrameType::NewToken:
            w.kv_str_raw("frame_type", "new_token");
            w.kv_uint("length", frame.u.new_token.length);
            break;
        case QuicFrameType::Stream:
        case QuicFrameType::Stream1:
        case QuicFrameType::Stream2:
        case QuicFrameType::Stream3:
        case QuicFrameType::Stream4:
        case QuicFrameType::Stream5:
        case QuicFrameType::Stream6:
        case QuicFrameType::Stream7:
            w.kv_str_raw("frame_type", "stream");
            w.kv_uint("stream_id", frame.u.stream.stream_id);
            w.kv_uint("offset", frame.u.stream.offset);
            if (frame.u.stream.fin) {
                w.kv_bool("fin", true);
            }
            w.key("raw");
            w.begin_object();
            w.kv_uint("length", frame.u.stream.length);
            w.end_object();
            break;
        case QuicFrameType::MaxData:
            w.kv_str_raw("frame_type", "max_data");
            w.kv_uint("maximum", frame.u.limit.limit);
            break;
        case QuicFrameType::MaxStreamData:
            w.kv_str_raw("frame_type", "max_stream_data");
            w.kv_uint("stream_id", frame.u.stream_limit.stream_id);
            w.kv_uint("maximum", frame.u.stream_limit.limit);
            break;
        case QuicFrameType::MaxStreamsBidi:
        case QuicFrameType::MaxStreamsUni:
            w.kv_str_raw("frame_type", "max_streams");
            w.kv_str_raw("stream_type",
                         frame.type == QuicFrameType::MaxStreamsBidi ? "bidirectional" : "unidirectional");
            w.kv_uint("maximum", frame.u.limit.limit);
            break;
        case QuicFrameType::DataBlocked:
            w.kv_str_raw("frame_type", "data_blocked");
            w.kv_uint("limit", frame.u.limit.limit);
            break;
        case QuicFrameType::StreamDataBlocked:
            w.kv_str_raw("frame_type", "stream_data_blocked");
            w.kv_uint("stream_id", frame.u.stream_limit.stream_id);
            w.kv_uint("limit", frame.u.stream_limit.limit);
            break;
        case QuicFrameType::StreamsBlockedBidi:
        case QuicFrameType::StreamsBlockedUni:
            w.kv_str_raw("frame_type", "streams_blocked");
            w.kv_str_raw("stream_type",
                         frame.type == QuicFrameType::StreamsBlockedBidi ? "bidirectional" : "unidirectional");
            w.kv_uint("limit", frame.u.limit.limit);
            break;
        case QuicFrameType::NewConnectionId:
            w.kv_str_raw("frame_type", "new_connection_id");
            w.kv_uint("sequence_number", frame.u.new_connection_id.sequence_number);
            w.kv_uint("retire_prior_to", frame.u.new_connection_id.retire_prior_to);
            w.kv_uint("length", frame.u.new_connection_id.length);
            break;
        case QuicFrameType::RetireConnectionId:
            w.kv_str_raw("frame_type", "retire_connection_id");
            w.kv_uint("sequence_number", frame.u.retire_connection_id.sequence_number);
            break;
        case QuicFrameType::PathChallenge:
            w.kv_str_raw("frame_type", "path_challenge");
            break;
        case QuicFrameType::PathResponse:
            w.kv_str_raw("frame_type", "path_response");
            break;
        case QuicFrameType::ConnectionClose:
        case QuicFrameType::ConnectionCloseApp:
            w.kv_str_raw("frame_type", "connection_close");
            w.kv_str_raw("error_space", frame.type == QuicFrameType::ConnectionCloseApp ? "application" : "transport");
            w.kv_uint("error_code", frame.u.close.error_code);
            if (frame.type == QuicFrameType::ConnectionClose && frame.u.close.frame_type != 0) {
                w.kv_uint("trigger_frame_type", frame.u.close.frame_type);
            }
            break;
        case QuicFrameType::HandshakeDone:
            w.kv_str_raw("frame_type", "handshake_done");
            break;
    }
    w.end_object();
}

void write_packet_common(QlogJsonWriter &w, QuicPacketType packet_type, std::uint64_t packet_number,
                         std::size_t raw_length, std::span<const QuicQlogFrameSummary> frames, std::string_view trigger,
                         bool frames_truncated) noexcept {
    w.key("header");
    w.begin_object();
    w.kv_str_raw("packet_type", packet_type_name(packet_type));
    if (packet_type != QuicPacketType::Retry && packet_type != QuicPacketType::VersionNegotiation &&
        packet_type != QuicPacketType::UnsupportedVersion) {
        w.kv_uint("packet_number", packet_number);
    }
    w.end_object();

    w.key("raw");
    w.begin_object();
    w.kv_uint("length", raw_length);
    w.end_object();

    if (!trigger.empty()) {
        w.kv_str_escaped("trigger", trigger);
    }

    if (!frames.empty() || frames_truncated) {
        bool truncated = frames_truncated;
        w.key("frames");
        w.begin_array();
        for (const QuicQlogFrameSummary &frame: frames) {
            // Stop before the fixed buffer fills so we can always emit a valid
            // closed JSON-SEQ record with frames_truncated=true.
            if (w.size() + kQuicQlogFramesTailReserve >= kQuicQlogMaxRecordBytes) {
                truncated = true;
                break;
            }
            write_frame_summary(w, frame);
            if (!w.ok()) {
                return;
            }
        }
        w.end_array();
        if (truncated) {
            w.kv_bool("frames_truncated", true);
        }
    }
}

void write_path_endpoint(QlogJsonWriter &w, std::string_view key, const net::SocketAddress &addr) noexcept {
    std::array<char, net::IpAddress::kMaxTextLen> ip_buf;
    const std::string_view ip = addr.ip().to_string_view(ip_buf);
    const bool is_v6 = addr.family() == net::IpFamily::V6;

    w.key(key);
    w.begin_object();
    w.kv_str_raw(is_v6 ? "ip_v6" : "ip_v4", ip);
    w.kv_uint(is_v6 ? "port_v6" : "port_v4", addr.port());
    w.end_object();
}

} // namespace

QuicQlogFrameSummary QuicQlogFrameSummary::from_output(const QuicOutputFrame &frame) noexcept {
    QuicQlogFrameSummary summary{};
    summary.type = frame.type;
    switch (frame.type) {
        case QuicFrameType::Padding:
            summary.u.padding = Padding{.length = frame.u.padding.length};
            break;
        case QuicFrameType::Ping:
        case QuicFrameType::PathChallenge:
        case QuicFrameType::PathResponse:
        case QuicFrameType::HandshakeDone:
            break;
        case QuicFrameType::Ack:
        case QuicFrameType::AckEcn:
            summary.u.ack = Ack{
                    .largest = frame.u.ack.largest,
                    .delay = frame.u.ack.delay,
                    .first_range = frame.u.ack.first_range,
                    .range_count = frame.u.ack.range_count,
                    .ect0 = frame.u.ack.ect0,
                    .ect1 = frame.u.ack.ect1,
                    .ce = frame.u.ack.ce,
            };
            break;
        case QuicFrameType::ResetStream:
            summary.u.reset_stream = ResetStream{
                    .stream_id = frame.u.reset_stream.id,
                    .error_code = frame.u.reset_stream.error_code,
                    .final_size = frame.u.reset_stream.final_size,
            };
            break;
        case QuicFrameType::StopSending:
            summary.u.stop_sending = StopSending{
                    .stream_id = frame.u.stop_sending.id,
                    .error_code = frame.u.stop_sending.error_code,
            };
            break;
        case QuicFrameType::Crypto:
            summary.u.crypto = Crypto{
                    .offset = frame.u.crypto.offset,
                    .length = frame.data.readable(),
            };
            break;
        case QuicFrameType::NewToken:
            summary.u.new_token = NewToken{.length = frame.data.readable()};
            break;
        case QuicFrameType::Stream:
        case QuicFrameType::Stream1:
        case QuicFrameType::Stream2:
        case QuicFrameType::Stream3:
        case QuicFrameType::Stream4:
        case QuicFrameType::Stream5:
        case QuicFrameType::Stream6:
        case QuicFrameType::Stream7:
            summary.u.stream = Stream{
                    .stream_id = frame.u.stream.stream_id,
                    .offset = frame.u.stream.offset,
                    .length = frame.u.stream.length,
                    .fin = frame.u.stream.fin,
            };
            break;
        case QuicFrameType::MaxData:
            summary.u.limit = Limit{.limit = frame.u.max_data.max_data};
            break;
        case QuicFrameType::MaxStreamData:
            summary.u.stream_limit = StreamLimit{
                    .stream_id = frame.u.max_stream_data.id,
                    .limit = frame.u.max_stream_data.limit,
            };
            break;
        case QuicFrameType::MaxStreamsBidi:
        case QuicFrameType::MaxStreamsUni:
            summary.u.limit = Limit{.limit = frame.u.max_streams.limit};
            break;
        case QuicFrameType::DataBlocked:
            summary.u.limit = Limit{.limit = frame.u.data_blocked.limit};
            break;
        case QuicFrameType::StreamDataBlocked:
            summary.u.stream_limit = StreamLimit{
                    .stream_id = frame.u.stream_data_blocked.id,
                    .limit = frame.u.stream_data_blocked.limit,
            };
            break;
        case QuicFrameType::StreamsBlockedBidi:
        case QuicFrameType::StreamsBlockedUni:
            summary.u.limit = Limit{.limit = frame.u.streams_blocked.limit};
            break;
        case QuicFrameType::NewConnectionId:
            summary.u.new_connection_id = NewConnectionId{
                    .sequence_number = frame.u.new_connection_id.sequence_number,
                    .retire_prior_to = frame.u.new_connection_id.retire_prior_to,
                    .length = frame.u.new_connection_id.cid_len,
            };
            break;
        case QuicFrameType::RetireConnectionId:
            summary.u.retire_connection_id =
                    RetireConnectionId{.sequence_number = frame.u.retire_connection_id.sequence_number};
            break;
        case QuicFrameType::ConnectionClose:
        case QuicFrameType::ConnectionCloseApp:
            summary.u.close = Close{
                    .error_code = frame.u.close.error_code,
                    .frame_type = frame.u.close.frame_type,
            };
            break;
    }
    return summary;
}

QuicQlogFrameSummary QuicQlogFrameSummary::from_input(const QuicInputFrame &frame) noexcept {
    QuicQlogFrameSummary summary{};
    summary.type = frame.type;
    switch (frame.type) {
        case QuicFrameType::Padding:
            summary.u.padding = Padding{.length = frame.u.padding.length};
            break;
        case QuicFrameType::Ping:
        case QuicFrameType::PathChallenge:
        case QuicFrameType::PathResponse:
        case QuicFrameType::HandshakeDone:
            break;
        case QuicFrameType::Ack:
        case QuicFrameType::AckEcn:
            summary.u.ack = Ack{
                    .largest = frame.u.ack.largest,
                    .delay = frame.u.ack.delay,
                    .first_range = frame.u.ack.first_range,
                    .range_count = frame.u.ack.range_count,
                    .ect0 = frame.u.ack.ect0,
                    .ect1 = frame.u.ack.ect1,
                    .ce = frame.u.ack.ce,
            };
            break;
        case QuicFrameType::ResetStream:
            summary.u.reset_stream = ResetStream{
                    .stream_id = frame.u.reset_stream.id,
                    .error_code = frame.u.reset_stream.error_code,
                    .final_size = frame.u.reset_stream.final_size,
            };
            break;
        case QuicFrameType::StopSending:
            summary.u.stop_sending = StopSending{
                    .stream_id = frame.u.stop_sending.id,
                    .error_code = frame.u.stop_sending.error_code,
            };
            break;
        case QuicFrameType::Crypto:
            summary.u.crypto = Crypto{
                    .offset = frame.u.crypto.offset,
                    .length = frame.u.crypto.length,
            };
            break;
        case QuicFrameType::NewToken:
            summary.u.new_token = NewToken{.length = frame.u.new_token.length};
            break;
        case QuicFrameType::Stream:
        case QuicFrameType::Stream1:
        case QuicFrameType::Stream2:
        case QuicFrameType::Stream3:
        case QuicFrameType::Stream4:
        case QuicFrameType::Stream5:
        case QuicFrameType::Stream6:
        case QuicFrameType::Stream7:
            summary.u.stream = Stream{
                    .stream_id = frame.u.stream.stream_id,
                    .offset = frame.u.stream.offset,
                    .length = frame.u.stream.length,
                    .fin = frame.u.stream.fin,
            };
            break;
        case QuicFrameType::MaxData:
            summary.u.limit = Limit{.limit = frame.u.max_data.max_data};
            break;
        case QuicFrameType::MaxStreamData:
            summary.u.stream_limit = StreamLimit{
                    .stream_id = frame.u.max_stream_data.id,
                    .limit = frame.u.max_stream_data.limit,
            };
            break;
        case QuicFrameType::MaxStreamsBidi:
        case QuicFrameType::MaxStreamsUni:
            summary.u.limit = Limit{.limit = frame.u.max_streams.limit};
            break;
        case QuicFrameType::DataBlocked:
            summary.u.limit = Limit{.limit = frame.u.data_blocked.limit};
            break;
        case QuicFrameType::StreamDataBlocked:
            summary.u.stream_limit = StreamLimit{
                    .stream_id = frame.u.stream_data_blocked.id,
                    .limit = frame.u.stream_data_blocked.limit,
            };
            break;
        case QuicFrameType::StreamsBlockedBidi:
        case QuicFrameType::StreamsBlockedUni:
            summary.u.limit = Limit{.limit = frame.u.streams_blocked.limit};
            break;
        case QuicFrameType::NewConnectionId:
            summary.u.new_connection_id = NewConnectionId{
                    .sequence_number = frame.u.new_connection_id.sequence_number,
                    .retire_prior_to = frame.u.new_connection_id.retire_prior_to,
                    .length = frame.u.new_connection_id.cid_len,
            };
            break;
        case QuicFrameType::RetireConnectionId:
            summary.u.retire_connection_id =
                    RetireConnectionId{.sequence_number = frame.u.retire_connection_id.sequence_number};
            break;
        case QuicFrameType::ConnectionClose:
        case QuicFrameType::ConnectionCloseApp:
            summary.u.close = Close{
                    .error_code = frame.u.close.error_code,
                    .frame_type = frame.u.close.frame_type,
            };
            break;
    }
    return summary;
}

QuicQlogFrameSummary *QuicQlogFrameCollector::acquire_slot() noexcept {
    if (truncated_) {
        return nullptr;
    }
    if (buf_ == nullptr) {
        if (g_packet_frame_scratch.in_use) {
            truncated_ = true;
            return nullptr;
        }
        g_packet_frame_scratch.in_use = true;
        buf_ = reinterpret_cast<QuicQlogFrameSummary *>(g_packet_frame_scratch.storage);
    }
    if (count_ >= kQuicQlogMaxPacketFrames) {
        truncated_ = true;
        return nullptr;
    }
    return buf_ + count_++;
}

void QuicQlogFrameCollector::push_output(const QuicOutputFrame &frame) noexcept {
    if (QuicQlogFrameSummary *slot = acquire_slot(); slot != nullptr) {
        std::construct_at(slot, QuicQlogFrameSummary::from_output(frame));
    }
}

void QuicQlogFrameCollector::push_stream(std::uint64_t stream_id, std::uint64_t offset, std::uint32_t length,
                                         bool fin) noexcept {
    if (QuicQlogFrameSummary *slot = acquire_slot(); slot != nullptr) {
        QuicQlogFrameSummary summary{};
        summary.type = QuicFrameType::Stream;
        summary.u.stream = QuicQlogFrameSummary::Stream{
                .stream_id = stream_id,
                .offset = offset,
                .length = length,
                .fin = fin,
        };
        std::construct_at(slot, summary);
    }
}

void QuicQlogFrameCollector::push_input(const QuicInputFrame &frame) noexcept {
    if (QuicQlogFrameSummary *slot = acquire_slot(); slot != nullptr) {
        std::construct_at(slot, QuicQlogFrameSummary::from_input(frame));
    }
}

void QuicQlogFrameCollector::release() noexcept {
    FIBER_ASSERT(buf_ == reinterpret_cast<QuicQlogFrameSummary *>(g_packet_frame_scratch.storage));
    FIBER_ASSERT(g_packet_frame_scratch.in_use);
    g_packet_frame_scratch.in_use = false;
    buf_ = nullptr;
    count_ = 0;
    truncated_ = false;
}

QuicQlogTrace::QuicQlogTrace(QuicQlogSink sink, const QuicQlogTraceInit &init) noexcept :
    sink_(sink), reference_time_(init.reference_time) {
    if (sink_.valid()) {
        emit_trace_header(init);
    }
}

QuicQlogTrace::~QuicQlogTrace() { close(); }

void QuicQlogTrace::flush() noexcept {
    if (sink_.valid() && sink_.ops->flush != nullptr) {
        sink_.ops->flush(sink_.ctx);
    }
}

void QuicQlogTrace::close() noexcept {
    if (!sink_.valid()) {
        return;
    }
    QuicQlogSink sink = sink_;
    sink_ = {};
    if (sink.ops->close_and_destroy != nullptr) {
        sink.ops->close_and_destroy(sink.ctx);
        return;
    }
    if (sink.ops->flush != nullptr) {
        sink.ops->flush(sink.ctx);
    }
    if (sink.ops->destroy != nullptr) {
        sink.ops->destroy(sink.ctx);
    }
}

void QuicQlogTrace::emit_trace_header(const QuicQlogTraceInit &init) noexcept {
    QlogJsonWriter w;
    w.begin_object();
    w.kv_str_raw("qlog_format", kQuicQlogFormat);
    w.kv_str_raw("qlog_version", kQuicQlogVersion);
    w.key("trace");
    w.begin_object();
    w.key("vantage_point");
    w.begin_object();
    w.kv_str_escaped("name", init.vantage_name.empty() ? "fiber" : init.vantage_name);
    w.kv_str_raw("type", role_name(init.role));
    w.end_object();

    w.key("common_fields");
    w.begin_object();
    w.kv_cid("ODCID", init.odcid);
    w.key("protocol_type");
    w.begin_array();
    w.str_val_raw("QUIC");
    w.str_val_raw("HTTP3");
    w.end_array();
    w.kv_str_raw("time_format", "relative");
    w.end_object();

    w.end_object();
    w.end_object();

    if (!w.finish_record() || !sink_.ops->write_record(sink_.ctx, w.data(), w.size())) {
        ++dropped_events_;
    }
}

std::int64_t QuicQlogTrace::relative_time_us(std::chrono::steady_clock::time_point now) const noexcept {
    if (now <= reference_time_) {
        return 0;
    }
    return std::chrono::duration_cast<std::chrono::microseconds>(now - reference_time_).count();
}

bool QuicQlogTrace::emit_connection_started(std::chrono::steady_clock::time_point now,
                                            const net::SocketAddress &local_addr, const net::SocketAddress &remote_addr,
                                            std::uint32_t version, const QuicConnectionId &scid,
                                            const QuicConnectionId &dcid) noexcept {
    if (!sink_.valid()) {
        return false;
    }
    std::array<char, net::IpAddress::kMaxTextLen> src_ip_buf;
    std::array<char, net::IpAddress::kMaxTextLen> dst_ip_buf;
    const std::string_view src_ip = local_addr.ip().to_string_view(src_ip_buf);
    const std::string_view dst_ip = remote_addr.ip().to_string_view(dst_ip_buf);

    QlogJsonWriter w;
    w.begin_event(relative_time_us(now), "quic:connection_started");
    w.kv_str_raw("ip_version", remote_addr.family() == net::IpFamily::V6 ? "v6" : "v4");
    w.kv_str_raw("src_ip", src_ip);
    w.kv_str_raw("dst_ip", dst_ip);
    w.kv_uint("src_port", local_addr.port());
    w.kv_uint("dst_port", remote_addr.port());
    w.kv_hex_u32("quic_version", version);
    w.kv_cid("src_cid", scid);
    w.kv_cid("dst_cid", dcid);
    w.end_object();
    w.end_object();
    if (!w.finish_record() || !sink_.ops->write_record(sink_.ctx, w.data(), w.size())) {
        ++dropped_events_;
        return false;
    }
    ++emitted_events_;
    return true;
}

bool QuicQlogTrace::emit_connection_state_updated(std::chrono::steady_clock::time_point now,
                                                  QuicConnectionState old_state,
                                                  QuicConnectionState new_state) noexcept {
    if (!sink_.valid()) {
        return false;
    }
    QlogJsonWriter w;
    w.begin_event(relative_time_us(now), "quic:connection_state_updated");
    w.kv_str_raw("old", connection_state_name(old_state));
    w.kv_str_raw("new", connection_state_name(new_state));
    w.end_object();
    w.end_object();
    if (!w.finish_record() || !sink_.ops->write_record(sink_.ctx, w.data(), w.size())) {
        ++dropped_events_;
        return false;
    }
    ++emitted_events_;
    return true;
}

bool QuicQlogTrace::emit_connection_closed(std::chrono::steady_clock::time_point now,
                                           const QuicCloseInfo &info) noexcept {
    if (closed_emitted_ || !sink_.valid()) {
        return false;
    }
    QlogJsonWriter w;
    w.begin_event(relative_time_us(now), "quic:connection_closed");
    w.kv_str_raw("owner", close_owner_name(info.source));
    w.kv_str_raw("trigger", close_source_trigger(info.source));
    if (info.frame_kind == QuicCloseFrameKind::Application) {
        w.kv_uint("application_code", info.error_code);
    } else {
        w.kv_uint("connection_code", info.error_code);
        if (info.frame_type != 0) {
            w.kv_uint("trigger_frame_type", info.frame_type);
        }
    }
    w.end_object();
    w.end_object();
    if (!w.finish_record() || !sink_.ops->write_record(sink_.ctx, w.data(), w.size())) {
        ++dropped_events_;
        return false;
    }
    ++emitted_events_;
    closed_emitted_ = true;
    return true;
}

bool QuicQlogTrace::emit_parameters_set(std::chrono::steady_clock::time_point now, bool is_local,
                                        const QuicTransportSettings &settings) noexcept {
    if (!sink_.valid()) {
        return false;
    }
    QlogJsonWriter w;
    w.begin_event(relative_time_us(now), "quic:parameters_set");
    w.kv_str_raw("owner", is_local ? "local" : "remote");
    w.kv_uint("max_idle_timeout", static_cast<std::uint64_t>(settings.max_idle_timeout.count()));
    w.kv_uint("max_udp_payload_size", settings.max_udp_payload_size);
    w.kv_uint("initial_max_data", settings.initial_max_data);
    w.kv_uint("initial_max_stream_data_bidi_local", settings.initial_max_stream_data_bidi_local);
    w.kv_uint("initial_max_stream_data_bidi_remote", settings.initial_max_stream_data_bidi_remote);
    w.kv_uint("initial_max_stream_data_uni", settings.initial_max_stream_data_uni);
    w.kv_uint("initial_max_streams_bidi", settings.initial_max_streams_bidi);
    w.kv_uint("initial_max_streams_uni", settings.initial_max_streams_uni);
    w.kv_uint("ack_delay_exponent", settings.ack_delay_exponent);
    w.kv_uint("max_ack_delay", static_cast<std::uint64_t>(settings.max_ack_delay.count()));
    w.kv_uint("active_connection_id_limit", settings.active_connection_id_limit);
    w.kv_bool("disable_active_migration", settings.disable_active_migration);
    w.end_object();
    w.end_object();
    if (!w.finish_record() || !sink_.ops->write_record(sink_.ctx, w.data(), w.size())) {
        ++dropped_events_;
        return false;
    }
    ++emitted_events_;
    return true;
}

bool QuicQlogTrace::emit_packet_sent(std::chrono::steady_clock::time_point now, QuicPacketType packet_type,
                                     std::uint64_t packet_number, std::size_t raw_length,
                                     std::span<const QuicQlogFrameSummary> frames, std::string_view trigger,
                                     bool frames_truncated) noexcept {
    if (!sink_.valid()) {
        return false;
    }
    QlogJsonWriter w;
    w.begin_event(relative_time_us(now), "quic:packet_sent");
    write_packet_common(w, packet_type, packet_number, raw_length, frames, trigger, frames_truncated);
    w.end_object();
    w.end_object();
    if (!w.finish_record() || !sink_.ops->write_record(sink_.ctx, w.data(), w.size())) {
        ++dropped_events_;
        return false;
    }
    ++emitted_events_;
    return true;
}

bool QuicQlogTrace::emit_packet_received(std::chrono::steady_clock::time_point now, QuicPacketType packet_type,
                                         std::uint64_t packet_number, std::size_t raw_length,
                                         std::span<const QuicQlogFrameSummary> frames, bool frames_truncated) noexcept {
    if (!sink_.valid()) {
        return false;
    }
    QlogJsonWriter w;
    w.begin_event(relative_time_us(now), "quic:packet_received");
    write_packet_common(w, packet_type, packet_number, raw_length, frames, {}, frames_truncated);
    w.end_object();
    w.end_object();
    if (!w.finish_record() || !sink_.ops->write_record(sink_.ctx, w.data(), w.size())) {
        ++dropped_events_;
        return false;
    }
    ++emitted_events_;
    return true;
}

bool QuicQlogTrace::emit_packet_dropped(std::chrono::steady_clock::time_point now, QuicPacketType packet_type,
                                        std::size_t raw_length, QuicQlogPacketDropTrigger trigger) noexcept {
    if (!sink_.valid()) {
        return false;
    }
    QlogJsonWriter w;
    w.begin_event(relative_time_us(now), "quic:packet_dropped");
    w.key("header");
    w.begin_object();
    w.kv_str_raw("packet_type", packet_type_name(packet_type));
    w.end_object();
    w.key("raw");
    w.begin_object();
    w.kv_uint("length", raw_length);
    w.end_object();
    w.kv_str_raw("trigger", packet_drop_trigger_name(trigger));
    w.end_object();
    w.end_object();
    if (!w.finish_record() || !sink_.ops->write_record(sink_.ctx, w.data(), w.size())) {
        ++dropped_events_;
        return false;
    }
    ++emitted_events_;
    return true;
}

bool QuicQlogTrace::maybe_emit_recovery_metrics(std::chrono::steady_clock::time_point now, const QuicRttState &rtt,
                                                const QuicCongestionState &congestion, const QuicPacerState &pacer,
                                                std::uint32_t pto_count) noexcept {
    if (!sink_.valid()) {
        return false;
    }

    const std::int64_t min_rtt_ms = rtt_to_ms(rtt.min_rtt);
    const std::int64_t smoothed_rtt_ms = rtt_to_ms(rtt.avg_rtt);
    const std::int64_t rtt_variance_ms = rtt_to_ms(rtt.rttvar);
    const std::int64_t latest_rtt_ms = rtt_to_ms(rtt.latest_rtt);

    const bool first = !recovery_snapshot_.initialized;
    const bool min_rtt_changed = min_rtt_ms >= 0 && (first || min_rtt_ms != recovery_snapshot_.min_rtt_ms);
    const bool smoothed_rtt_changed =
            smoothed_rtt_ms >= 0 && (first || smoothed_rtt_ms != recovery_snapshot_.smoothed_rtt_ms);
    const bool rtt_var_changed =
            rtt_variance_ms >= 0 && (first || rtt_variance_ms != recovery_snapshot_.rtt_variance_ms);
    const bool latest_rtt_changed = latest_rtt_ms >= 0 && (first || latest_rtt_ms != recovery_snapshot_.latest_rtt_ms);
    const bool cwnd_changed = first || congestion.window != recovery_snapshot_.cwnd;
    const bool in_flight_changed = first || congestion.in_flight != recovery_snapshot_.bytes_in_flight;
    const bool ssthresh_changed = first || congestion.ssthresh != recovery_snapshot_.ssthresh;
    const bool pacing_changed = first || pacer.rate_bytes_per_second != recovery_snapshot_.pacing_rate;
    const bool pto_changed = first || pto_count != recovery_snapshot_.pto_count;

    if (!min_rtt_changed && !smoothed_rtt_changed && !rtt_var_changed && !latest_rtt_changed && !cwnd_changed &&
        !in_flight_changed && !ssthresh_changed && !pacing_changed && !pto_changed) {
        return false;
    }

    QlogJsonWriter w;
    w.begin_event(relative_time_us(now), "recovery:metrics_updated");
    if (min_rtt_changed) {
        w.kv_uint("min_rtt", static_cast<std::uint64_t>(min_rtt_ms));
    }
    if (smoothed_rtt_changed) {
        w.kv_uint("smoothed_rtt", static_cast<std::uint64_t>(smoothed_rtt_ms));
    }
    if (rtt_var_changed) {
        w.kv_uint("rtt_variance", static_cast<std::uint64_t>(rtt_variance_ms));
    }
    if (latest_rtt_changed) {
        w.kv_uint("latest_rtt", static_cast<std::uint64_t>(latest_rtt_ms));
    }
    if (cwnd_changed) {
        w.kv_uint("congestion_window", congestion.window);
    }
    if (in_flight_changed) {
        w.kv_uint("bytes_in_flight", congestion.in_flight);
    }
    if (ssthresh_changed) {
        w.kv_uint("ssthresh", congestion.ssthresh);
    }
    if (pacing_changed) {
        w.kv_uint("pacing_rate", pacer.rate_bytes_per_second);
    }
    if (pto_changed) {
        w.kv_uint("pto_count", pto_count);
    }
    w.end_object();
    w.end_object();

    if (!w.finish_record() || !sink_.ops->write_record(sink_.ctx, w.data(), w.size())) {
        ++dropped_events_;
        return false;
    }
    ++emitted_events_;

    recovery_snapshot_.min_rtt_ms = min_rtt_ms;
    recovery_snapshot_.smoothed_rtt_ms = smoothed_rtt_ms;
    recovery_snapshot_.rtt_variance_ms = rtt_variance_ms;
    recovery_snapshot_.latest_rtt_ms = latest_rtt_ms;
    recovery_snapshot_.cwnd = congestion.window;
    recovery_snapshot_.bytes_in_flight = congestion.in_flight;
    recovery_snapshot_.ssthresh = congestion.ssthresh;
    recovery_snapshot_.pacing_rate = pacer.rate_bytes_per_second;
    recovery_snapshot_.pto_count = pto_count;
    recovery_snapshot_.initialized = true;
    return true;
}

bool QuicQlogTrace::emit_packet_lost(std::chrono::steady_clock::time_point now, QuicPacketType packet_type,
                                     std::uint64_t packet_number, QuicQlogLossTrigger trigger) noexcept {
    if (!sink_.valid()) {
        return false;
    }
    QlogJsonWriter w;
    w.begin_event(relative_time_us(now), "recovery:packet_lost");
    w.key("header");
    w.begin_object();
    w.kv_str_raw("packet_type", packet_type_name(packet_type));
    w.kv_uint("packet_number", packet_number);
    w.end_object();
    w.kv_str_raw("trigger", loss_trigger_name(trigger));
    w.end_object();
    w.end_object();
    if (!w.finish_record() || !sink_.ops->write_record(sink_.ctx, w.data(), w.size())) {
        ++dropped_events_;
        return false;
    }
    ++emitted_events_;
    return true;
}

bool QuicQlogTrace::emit_loss_timer_updated(std::chrono::steady_clock::time_point now,
                                            QuicQlogLossTimerEvent event_type, QuicLossTimerMode timer_mode,
                                            QuicEncryptionLevel level, QuicTime delta) noexcept {
    if (!sink_.valid()) {
        return false;
    }
    QlogJsonWriter w;
    w.begin_event(relative_time_us(now), "recovery:loss_timer_updated");
    w.kv_str_raw("event_type", loss_timer_event_name(event_type));
    if (event_type != QuicQlogLossTimerEvent::Cancelled) {
        w.kv_str_raw("timer_type", loss_timer_mode_name(timer_mode));
        w.kv_str_raw("packet_number_space", pn_space_name(level));
    }
    if (event_type == QuicQlogLossTimerEvent::Set && delta.count() >= 0) {
        w.kv_uint("delta", static_cast<std::uint64_t>(delta.count()));
    }
    w.end_object();
    w.end_object();
    if (!w.finish_record() || !sink_.ops->write_record(sink_.ctx, w.data(), w.size())) {
        ++dropped_events_;
        return false;
    }
    ++emitted_events_;
    return true;
}

bool QuicQlogTrace::emit_congestion_state_updated(std::chrono::steady_clock::time_point now,
                                                  QuicQlogCongestionState old_state, QuicQlogCongestionState new_state,
                                                  std::string_view trigger) noexcept {
    if (!sink_.valid()) {
        return false;
    }
    QlogJsonWriter w;
    w.begin_event(relative_time_us(now), "recovery:congestion_state_updated");
    w.kv_str_raw("old", congestion_state_name(old_state));
    w.kv_str_raw("new", congestion_state_name(new_state));
    if (!trigger.empty()) {
        w.kv_str_escaped("trigger", trigger);
    }
    w.end_object();
    w.end_object();
    if (!w.finish_record() || !sink_.ops->write_record(sink_.ctx, w.data(), w.size())) {
        ++dropped_events_;
        return false;
    }
    ++emitted_events_;
    return true;
}

bool QuicQlogTrace::maybe_emit_congestion_state(std::chrono::steady_clock::time_point now,
                                                QuicQlogCongestionState new_state, std::string_view trigger) noexcept {
    if (!sink_.valid() || new_state == last_congestion_state_) {
        return false;
    }
    const QuicQlogCongestionState old_state = last_congestion_state_;
    if (!emit_congestion_state_updated(now, old_state, new_state, trigger)) {
        return false;
    }
    last_congestion_state_ = new_state;
    return true;
}

bool QuicQlogTrace::emit_key_updated(std::chrono::steady_clock::time_point now, QuicQlogKeyType key_type,
                                     std::uint64_t generation, QuicQlogKeyTrigger trigger) noexcept {
    if (!sink_.valid()) {
        return false;
    }
    QlogJsonWriter w;
    w.begin_event(relative_time_us(now), "security:key_updated");
    w.kv_str_raw("key_type", key_type_name(key_type));
    w.kv_uint("generation", generation);
    w.kv_str_raw("trigger", key_trigger_name(trigger));
    w.end_object();
    w.end_object();
    if (!w.finish_record() || !sink_.ops->write_record(sink_.ctx, w.data(), w.size())) {
        ++dropped_events_;
        return false;
    }
    ++emitted_events_;
    return true;
}

bool QuicQlogTrace::emit_key_discarded(std::chrono::steady_clock::time_point now, QuicQlogKeyType key_type,
                                       std::uint64_t generation, QuicQlogKeyTrigger trigger) noexcept {
    if (!sink_.valid()) {
        return false;
    }
    QlogJsonWriter w;
    w.begin_event(relative_time_us(now), "security:key_discarded");
    w.kv_str_raw("key_type", key_type_name(key_type));
    w.kv_uint("generation", generation);
    w.kv_str_raw("trigger", key_trigger_name(trigger));
    w.end_object();
    w.end_object();
    if (!w.finish_record() || !sink_.ops->write_record(sink_.ctx, w.data(), w.size())) {
        ++dropped_events_;
        return false;
    }
    ++emitted_events_;
    return true;
}

bool QuicQlogTrace::emit_version_information(std::chrono::steady_clock::time_point now, std::uint32_t chosen_version,
                                             std::span<const std::uint32_t> client_versions,
                                             std::span<const std::uint32_t> server_versions) noexcept {
    if (!sink_.valid()) {
        return false;
    }
    QlogJsonWriter w;
    w.begin_event(relative_time_us(now), "quic:version_information");
    if (chosen_version != 0) {
        w.kv_hex_u32("chosen_version", chosen_version);
    }
    if (!client_versions.empty()) {
        w.key("client_versions");
        w.begin_array();
        for (const std::uint32_t ver: client_versions) {
            w.hex_u32_val(ver);
        }
        w.end_array();
    }
    if (!server_versions.empty()) {
        w.key("server_versions");
        w.begin_array();
        for (const std::uint32_t ver: server_versions) {
            w.hex_u32_val(ver);
        }
        w.end_array();
    }
    w.end_object();
    w.end_object();
    if (!w.finish_record() || !sink_.ops->write_record(sink_.ctx, w.data(), w.size())) {
        ++dropped_events_;
        return false;
    }
    ++emitted_events_;
    return true;
}

bool QuicQlogTrace::emit_connection_id_updated(std::chrono::steady_clock::time_point now, bool is_local,
                                               const QuicConnectionId *old_cid, const QuicConnectionId *new_cid,
                                               std::uint64_t sequence_number) noexcept {
    if (!sink_.valid()) {
        return false;
    }
    QlogJsonWriter w;
    w.begin_event(relative_time_us(now), "quic:connection_id_updated");
    w.kv_str_raw("owner", is_local ? "local" : "remote");
    if (old_cid != nullptr) {
        w.kv_cid("old", *old_cid);
    }
    if (new_cid != nullptr) {
        w.kv_cid("new", *new_cid);
    }
    w.kv_uint("sequence_number", sequence_number);
    w.end_object();
    w.end_object();
    if (!w.finish_record() || !sink_.ops->write_record(sink_.ctx, w.data(), w.size())) {
        ++dropped_events_;
        return false;
    }
    ++emitted_events_;
    return true;
}

bool QuicQlogTrace::emit_mtu_updated(std::chrono::steady_clock::time_point now, std::size_t old_mtu,
                                     std::size_t new_mtu, bool done) noexcept {
    if (!sink_.valid()) {
        return false;
    }
    QlogJsonWriter w;
    w.begin_event(relative_time_us(now), "quic:mtu_updated");
    w.kv_uint("old", old_mtu);
    w.kv_uint("new", new_mtu);
    w.kv_bool("done", done);
    w.end_object();
    w.end_object();
    if (!w.finish_record() || !sink_.ops->write_record(sink_.ctx, w.data(), w.size())) {
        ++dropped_events_;
        return false;
    }
    ++emitted_events_;
    return true;
}

bool QuicQlogTrace::emit_path_assigned(std::chrono::steady_clock::time_point now, std::uint64_t path_id,
                                       const net::SocketAddress &local_addr, const net::SocketAddress &remote_addr,
                                       bool validated, std::string_view trigger) noexcept {
    if (!sink_.valid()) {
        return false;
    }
    char id_buf[24];
    const auto [ptr, ec] = std::to_chars(id_buf, id_buf + sizeof(id_buf), path_id);
    const std::string_view id_str = ec == std::errc{} ? std::string_view(id_buf, static_cast<std::size_t>(ptr - id_buf))
                                                      : std::string_view("0");

    QlogJsonWriter w;
    w.begin_event(relative_time_us(now), "quic:path_assigned");
    w.kv_str_raw("path_id", id_str);
    write_path_endpoint(w, "path_local", local_addr);
    write_path_endpoint(w, "path_remote", remote_addr);
    w.kv_bool("validated", validated);
    if (!trigger.empty()) {
        w.kv_str_escaped("trigger", trigger);
    }
    w.end_object();
    w.end_object();
    if (!w.finish_record() || !sink_.ops->write_record(sink_.ctx, w.data(), w.size())) {
        ++dropped_events_;
        return false;
    }
    ++emitted_events_;
    return true;
}

bool QuicQlogTrace::emit_stream_state_updated(std::chrono::steady_clock::time_point now, std::uint64_t stream_id,
                                              bool bidirectional, QuicQlogStreamSide side,
                                              QuicQlogStreamState old_state, QuicQlogStreamState new_state) noexcept {
    if (!sink_.valid()) {
        return false;
    }
    QlogJsonWriter w;
    w.begin_event(relative_time_us(now), "quic:stream_state_updated");
    w.kv_uint("stream_id", stream_id);
    w.kv_str_raw("stream_type", bidirectional ? "bidirectional" : "unidirectional");
    w.kv_str_raw("stream_side", stream_side_name(side));
    w.kv_str_raw("old", stream_state_name(old_state));
    w.kv_str_raw("new", stream_state_name(new_state));
    w.end_object();
    w.end_object();
    if (!w.finish_record() || !sink_.ops->write_record(sink_.ctx, w.data(), w.size())) {
        ++dropped_events_;
        return false;
    }
    ++emitted_events_;
    return true;
}

bool QuicQlogTrace::emit_http_parameters_set(std::chrono::steady_clock::time_point now, bool is_local,
                                             const QuicQlogHttp3Settings &settings) noexcept {
    if (!sink_.valid()) {
        return false;
    }
    QlogJsonWriter w;
    w.begin_event(relative_time_us(now), "http:parameters_set");
    w.kv_str_raw("owner", is_local ? "local" : "remote");
    w.kv_uint("max_field_section_size", settings.max_field_section_size);
    w.kv_uint("qpack_max_table_capacity", settings.qpack_max_table_capacity);
    w.kv_uint("qpack_blocked_streams", settings.qpack_blocked_streams);
    w.kv_bool("enable_connect_protocol", settings.enable_connect_protocol);
    w.end_object();
    w.end_object();
    if (!w.finish_record() || !sink_.ops->write_record(sink_.ctx, w.data(), w.size())) {
        ++dropped_events_;
        return false;
    }
    ++emitted_events_;
    return true;
}

bool QuicQlogTrace::emit_http_frame_event(std::chrono::steady_clock::time_point now, std::string_view event_name,
                                          std::uint64_t stream_id, std::uint64_t frame_type,
                                          std::uint64_t payload_length) noexcept {
    if (!sink_.valid()) {
        return false;
    }
    const std::string_view type_name = http3_frame_type_name(frame_type);
    QlogJsonWriter w;
    w.begin_event(relative_time_us(now), event_name);
    w.kv_uint("stream_id", stream_id);
    w.kv_uint("length", payload_length);
    w.key("frame");
    w.begin_object();
    w.kv_str_raw("frame_type", type_name);
    if (type_name == "unknown") {
        w.kv_uint("raw_frame_type", frame_type);
    }
    w.end_object();
    w.end_object();
    w.end_object();
    if (!w.finish_record() || !sink_.ops->write_record(sink_.ctx, w.data(), w.size())) {
        ++dropped_events_;
        return false;
    }
    ++emitted_events_;
    return true;
}

bool QuicQlogTrace::emit_http_frame_created(std::chrono::steady_clock::time_point now, std::uint64_t stream_id,
                                            std::uint64_t frame_type, std::uint64_t payload_length) noexcept {
    return emit_http_frame_event(now, "http:frame_created", stream_id, frame_type, payload_length);
}

bool QuicQlogTrace::emit_http_frame_parsed(std::chrono::steady_clock::time_point now, std::uint64_t stream_id,
                                           std::uint64_t frame_type, std::uint64_t payload_length) noexcept {
    return emit_http_frame_event(now, "http:frame_parsed", stream_id, frame_type, payload_length);
}

} // namespace fiber::quic
