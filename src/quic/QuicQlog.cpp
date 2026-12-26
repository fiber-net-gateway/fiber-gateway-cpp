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

[[nodiscard]] std::size_t format_hex_bytes(const std::uint8_t *bytes, std::size_t len, char *out,
                                           std::size_t out_cap) noexcept {
    if (bytes == nullptr || len == 0 || out == nullptr || out_cap < len * 2) {
        return 0;
    }
    for (std::size_t i = 0; i < len; ++i) {
        out[i * 2] = kHexDigits[(bytes[i] >> 4U) & 0x0fU];
        out[(i * 2) + 1] = kHexDigits[bytes[i] & 0x0fU];
    }
    return len * 2;
}

void format_hex_u32(std::uint32_t value, char out[8]) noexcept {
    for (std::size_t i = 0; i < 8; ++i) {
        const unsigned shift = static_cast<unsigned>((7U - i) * 4U);
        out[i] = kHexDigits[(value >> shift) & 0x0fU];
    }
}

[[nodiscard]] std::int64_t rtt_to_us(QuicTime value) noexcept {
    if (value == QuicTime::max() || value.count() < 0) {
        return -1;
    }
    return std::chrono::duration_cast<std::chrono::microseconds>(value).count();
}

struct QlogPacketFrameScratch {
    alignas(QuicQlogFrameSummary) unsigned char storage[kQuicQlogMaxPacketFrames * sizeof(QuicQlogFrameSummary)];
    bool in_use = false;
};

thread_local QlogPacketFrameScratch g_packet_frame_scratch{};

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

void QuicQlogTrace::FixedRecordSink::begin_record() noexcept {
    buf_[0] = kJsonSeqRecordSeparator;
    len_ = 1;
    overflowed_ = false;
}

bool QuicQlogTrace::FixedRecordSink::finish_record() noexcept {
    if (overflowed_ || len_ >= buf_.size()) {
        overflowed_ = true;
        return false;
    }
    buf_[len_++] = '\n';
    return true;
}

bool QuicQlogTrace::FixedRecordSink::write(const char *data, std::size_t len) noexcept {
    if (overflowed_) {
        return false;
    }
    if (len == 0) {
        return true;
    }
    // Keep 1 byte reserved for the trailing '\n'.
    if (len > buf_.size() - 1 - len_) {
        overflowed_ = true;
        return false;
    }
    std::memcpy(buf_.data() + len_, data, len);
    len_ += len;
    return true;
}

QuicQlogTrace::QuicQlogTrace(QuicQlogSink sink, const QuicQlogTraceInit &init) noexcept :
    sink_(sink), reference_time_(init.reference_time), gen_(record_sink_) {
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
    if (sink.ops->flush != nullptr) {
        sink.ops->flush(sink.ctx);
    }
    if (sink.ops->destroy != nullptr) {
        sink.ops->destroy(sink.ctx);
    }
}

void QuicQlogTrace::emit_trace_header(const QuicQlogTraceInit &init) noexcept {
    gen_.clear();
    record_sink_.begin_record();

    bool ok = gen_.map_open() == json::Generator::Result::OK;
    ok = ok && write_kv_string("qlog_format", kQuicQlogFormat);
    ok = ok && write_kv_string("qlog_version", kQuicQlogVersion);
    ok = ok && write_key("trace") && gen_.map_open() == json::Generator::Result::OK;
    ok = ok && write_key("vantage_point") && gen_.map_open() == json::Generator::Result::OK;
    ok = ok && write_kv_string("name", init.vantage_name.empty() ? "fiber" : init.vantage_name);
    ok = ok && write_kv_string("type", role_name(init.role));
    ok = ok && gen_.map_close() == json::Generator::Result::OK;

    ok = ok && write_key("common_fields") && gen_.map_open() == json::Generator::Result::OK;
    ok = ok && write_kv_cid("ODCID", init.odcid);
    ok = ok && write_key("protocol_type") && gen_.array_open() == json::Generator::Result::OK;
    ok = ok && gen_.string("QUIC", 4) == json::Generator::Result::OK;
    ok = ok && gen_.string("HTTP3", 5) == json::Generator::Result::OK;
    ok = ok && gen_.array_close() == json::Generator::Result::OK;
    ok = ok && write_kv_string("time_format", "relative");
    ok = ok && gen_.map_close() == json::Generator::Result::OK;

    ok = ok && gen_.map_close() == json::Generator::Result::OK;
    ok = ok && gen_.map_close() == json::Generator::Result::OK;
    ok = ok && record_sink_.finish_record();

    if (!ok || !sink_.ops->write_record(sink_.ctx, record_sink_.data(), record_sink_.size())) {
        ++dropped_events_;
    }
}

double QuicQlogTrace::relative_time_ms(std::chrono::steady_clock::time_point now) const noexcept {
    if (now <= reference_time_) {
        return 0.0;
    }
    const auto delta_us = std::chrono::duration_cast<std::chrono::microseconds>(now - reference_time_).count();
    return static_cast<double>(delta_us) / 1000.0;
}

bool QuicQlogTrace::begin_event(std::chrono::steady_clock::time_point now, std::string_view name) noexcept {
    if (!sink_.valid()) {
        return false;
    }
    gen_.clear();
    record_sink_.begin_record();
    bool ok = gen_.map_open() == json::Generator::Result::OK;
    ok = ok && write_kv_double("time", relative_time_ms(now));
    ok = ok && write_kv_string("name", name);
    ok = ok && write_key("data") && gen_.map_open() == json::Generator::Result::OK;
    return ok;
}

bool QuicQlogTrace::finish_event() noexcept {
    bool ok = gen_.map_close() == json::Generator::Result::OK;
    ok = ok && gen_.map_close() == json::Generator::Result::OK;
    ok = ok && record_sink_.finish_record();
    if (!ok || !sink_.ops->write_record(sink_.ctx, record_sink_.data(), record_sink_.size())) {
        ++dropped_events_;
        return false;
    }
    ++emitted_events_;
    return true;
}

bool QuicQlogTrace::write_key(std::string_view key) noexcept {
    return gen_.string(key.data(), key.size()) == json::Generator::Result::OK;
}

bool QuicQlogTrace::write_kv_string(std::string_view key, std::string_view value) noexcept {
    return write_key(key) && gen_.string(value.data(), value.size()) == json::Generator::Result::OK;
}

bool QuicQlogTrace::write_kv_uint(std::string_view key, std::uint64_t value) noexcept {
    return write_key(key) && gen_.uinteger(value) == json::Generator::Result::OK;
}

bool QuicQlogTrace::write_kv_double(std::string_view key, double value) noexcept {
    return write_key(key) && gen_.double_value(value) == json::Generator::Result::OK;
}

bool QuicQlogTrace::write_kv_bool(std::string_view key, bool value) noexcept {
    return write_key(key) && gen_.bool_value(value) == json::Generator::Result::OK;
}

bool QuicQlogTrace::write_kv_hex_u32(std::string_view key, std::uint32_t value) noexcept {
    char hex[8]{};
    format_hex_u32(value, hex);
    return write_kv_string(key, std::string_view(hex, sizeof(hex)));
}

bool QuicQlogTrace::write_kv_cid(std::string_view key, const QuicConnectionId &cid) noexcept {
    char hex[kMaxConnectionIdLength * 2]{};
    const std::size_t len = format_hex_bytes(cid.data(), cid.size(), hex, sizeof(hex));
    return write_kv_string(key, std::string_view(hex, len));
}

bool QuicQlogTrace::emit_connection_started(std::chrono::steady_clock::time_point now,
                                            const net::SocketAddress &local_addr, const net::SocketAddress &remote_addr,
                                            std::uint32_t version, const QuicConnectionId &scid,
                                            const QuicConnectionId &dcid) noexcept {
    if (!begin_event(now, "quic:connection_started")) {
        return false;
    }
    std::array<char, net::IpAddress::kMaxTextLen> src_ip_buf{};
    std::array<char, net::IpAddress::kMaxTextLen> dst_ip_buf{};
    const std::string_view src_ip = local_addr.ip().to_string_view(src_ip_buf);
    const std::string_view dst_ip = remote_addr.ip().to_string_view(dst_ip_buf);

    bool ok = write_kv_string("ip_version", remote_addr.family() == net::IpFamily::V6 ? "v6" : "v4");
    ok = ok && write_kv_string("src_ip", src_ip);
    ok = ok && write_kv_string("dst_ip", dst_ip);
    ok = ok && write_kv_uint("src_port", local_addr.port());
    ok = ok && write_kv_uint("dst_port", remote_addr.port());
    ok = ok && write_kv_hex_u32("quic_version", version);
    ok = ok && write_kv_cid("src_cid", scid);
    ok = ok && write_kv_cid("dst_cid", dcid);
    if (!ok) {
        ++dropped_events_;
        return false;
    }
    return finish_event();
}

bool QuicQlogTrace::emit_connection_state_updated(std::chrono::steady_clock::time_point now,
                                                  QuicConnectionState old_state,
                                                  QuicConnectionState new_state) noexcept {
    if (!begin_event(now, "quic:connection_state_updated")) {
        return false;
    }
    bool ok = write_kv_string("old", connection_state_name(old_state));
    ok = ok && write_kv_string("new", connection_state_name(new_state));
    if (!ok) {
        ++dropped_events_;
        return false;
    }
    return finish_event();
}

bool QuicQlogTrace::emit_connection_closed(std::chrono::steady_clock::time_point now,
                                           const QuicCloseInfo &info) noexcept {
    if (closed_emitted_) {
        return false;
    }
    if (!begin_event(now, "quic:connection_closed")) {
        return false;
    }
    bool ok = write_kv_string("owner", close_owner_name(info.source));
    ok = ok && write_kv_string("trigger", close_source_trigger(info.source));
    if (info.frame_kind == QuicCloseFrameKind::Application) {
        ok = ok && write_kv_uint("application_code", info.error_code);
    } else {
        ok = ok && write_kv_uint("connection_code", info.error_code);
        if (info.frame_type != 0) {
            ok = ok && write_kv_uint("trigger_frame_type", info.frame_type);
        }
    }
    if (!ok) {
        ++dropped_events_;
        return false;
    }
    if (!finish_event()) {
        return false;
    }
    closed_emitted_ = true;
    return true;
}

bool QuicQlogTrace::emit_parameters_set(std::chrono::steady_clock::time_point now, bool is_local,
                                        const QuicTransportSettings &settings) noexcept {
    if (!begin_event(now, "quic:parameters_set")) {
        return false;
    }
    bool ok = write_kv_string("owner", is_local ? "local" : "remote");
    ok = ok && write_kv_uint("max_idle_timeout", static_cast<std::uint64_t>(settings.max_idle_timeout.count()));
    ok = ok && write_kv_uint("max_udp_payload_size", settings.max_udp_payload_size);
    ok = ok && write_kv_uint("initial_max_data", settings.initial_max_data);
    ok = ok && write_kv_uint("initial_max_stream_data_bidi_local", settings.initial_max_stream_data_bidi_local);
    ok = ok && write_kv_uint("initial_max_stream_data_bidi_remote", settings.initial_max_stream_data_bidi_remote);
    ok = ok && write_kv_uint("initial_max_stream_data_uni", settings.initial_max_stream_data_uni);
    ok = ok && write_kv_uint("initial_max_streams_bidi", settings.initial_max_streams_bidi);
    ok = ok && write_kv_uint("initial_max_streams_uni", settings.initial_max_streams_uni);
    ok = ok && write_kv_uint("ack_delay_exponent", settings.ack_delay_exponent);
    ok = ok && write_kv_uint("max_ack_delay", static_cast<std::uint64_t>(settings.max_ack_delay.count()));
    ok = ok && write_kv_uint("active_connection_id_limit", settings.active_connection_id_limit);
    ok = ok && write_kv_bool("disable_active_migration", settings.disable_active_migration);
    if (!ok) {
        ++dropped_events_;
        return false;
    }
    return finish_event();
}

bool QuicQlogTrace::write_frame_summary(const QuicQlogFrameSummary &frame) noexcept {
    bool ok = gen_.map_open() == json::Generator::Result::OK;
    switch (frame.type) {
        case QuicFrameType::Padding:
            ok = ok && write_kv_string("frame_type", "padding");
            ok = ok && write_kv_uint("payload_length", frame.u.padding.length);
            break;
        case QuicFrameType::Ping:
            ok = ok && write_kv_string("frame_type", "ping");
            break;
        case QuicFrameType::Ack:
        case QuicFrameType::AckEcn:
            ok = ok && write_kv_string("frame_type", "ack");
            ok = ok && write_kv_uint("ack_delay", frame.u.ack.delay);
            ok = ok && write_kv_uint("largest_acknowledged", frame.u.ack.largest);
            ok = ok && write_kv_uint("first_ack_range", frame.u.ack.first_range);
            if (frame.u.ack.range_count != 0) {
                ok = ok && write_kv_uint("ack_range_count", frame.u.ack.range_count);
            }
            if (frame.type == QuicFrameType::AckEcn) {
                ok = ok && write_kv_uint("ect0", frame.u.ack.ect0);
                ok = ok && write_kv_uint("ect1", frame.u.ack.ect1);
                ok = ok && write_kv_uint("ce", frame.u.ack.ce);
            }
            break;
        case QuicFrameType::ResetStream:
            ok = ok && write_kv_string("frame_type", "reset_stream");
            ok = ok && write_kv_uint("stream_id", frame.u.reset_stream.stream_id);
            ok = ok && write_kv_uint("error_code", frame.u.reset_stream.error_code);
            ok = ok && write_kv_uint("final_size", frame.u.reset_stream.final_size);
            break;
        case QuicFrameType::StopSending:
            ok = ok && write_kv_string("frame_type", "stop_sending");
            ok = ok && write_kv_uint("stream_id", frame.u.stop_sending.stream_id);
            ok = ok && write_kv_uint("error_code", frame.u.stop_sending.error_code);
            break;
        case QuicFrameType::Crypto:
            ok = ok && write_kv_string("frame_type", "crypto");
            ok = ok && write_kv_uint("offset", frame.u.crypto.offset);
            ok = ok && write_kv_uint("length", frame.u.crypto.length);
            break;
        case QuicFrameType::NewToken:
            ok = ok && write_kv_string("frame_type", "new_token");
            ok = ok && write_kv_uint("length", frame.u.new_token.length);
            break;
        case QuicFrameType::Stream:
        case QuicFrameType::Stream1:
        case QuicFrameType::Stream2:
        case QuicFrameType::Stream3:
        case QuicFrameType::Stream4:
        case QuicFrameType::Stream5:
        case QuicFrameType::Stream6:
        case QuicFrameType::Stream7:
            ok = ok && write_kv_string("frame_type", "stream");
            ok = ok && write_kv_uint("stream_id", frame.u.stream.stream_id);
            ok = ok && write_kv_uint("offset", frame.u.stream.offset);
            if (frame.u.stream.fin) {
                ok = ok && write_kv_bool("fin", true);
            }
            ok = ok && write_key("raw") && gen_.map_open() == json::Generator::Result::OK;
            ok = ok && write_kv_uint("length", frame.u.stream.length);
            ok = ok && gen_.map_close() == json::Generator::Result::OK;
            break;
        case QuicFrameType::MaxData:
            ok = ok && write_kv_string("frame_type", "max_data");
            ok = ok && write_kv_uint("maximum", frame.u.limit.limit);
            break;
        case QuicFrameType::MaxStreamData:
            ok = ok && write_kv_string("frame_type", "max_stream_data");
            ok = ok && write_kv_uint("stream_id", frame.u.stream_limit.stream_id);
            ok = ok && write_kv_uint("maximum", frame.u.stream_limit.limit);
            break;
        case QuicFrameType::MaxStreamsBidi:
        case QuicFrameType::MaxStreamsUni:
            ok = ok && write_kv_string("frame_type", "max_streams");
            ok = ok && write_kv_string("stream_type", frame.type == QuicFrameType::MaxStreamsBidi ? "bidirectional"
                                                                                                  : "unidirectional");
            ok = ok && write_kv_uint("maximum", frame.u.limit.limit);
            break;
        case QuicFrameType::DataBlocked:
            ok = ok && write_kv_string("frame_type", "data_blocked");
            ok = ok && write_kv_uint("limit", frame.u.limit.limit);
            break;
        case QuicFrameType::StreamDataBlocked:
            ok = ok && write_kv_string("frame_type", "stream_data_blocked");
            ok = ok && write_kv_uint("stream_id", frame.u.stream_limit.stream_id);
            ok = ok && write_kv_uint("limit", frame.u.stream_limit.limit);
            break;
        case QuicFrameType::StreamsBlockedBidi:
        case QuicFrameType::StreamsBlockedUni:
            ok = ok && write_kv_string("frame_type", "streams_blocked");
            ok = ok &&
                 write_kv_string("stream_type",
                                 frame.type == QuicFrameType::StreamsBlockedBidi ? "bidirectional" : "unidirectional");
            ok = ok && write_kv_uint("limit", frame.u.limit.limit);
            break;
        case QuicFrameType::NewConnectionId:
            ok = ok && write_kv_string("frame_type", "new_connection_id");
            ok = ok && write_kv_uint("sequence_number", frame.u.new_connection_id.sequence_number);
            ok = ok && write_kv_uint("retire_prior_to", frame.u.new_connection_id.retire_prior_to);
            ok = ok && write_kv_uint("length", frame.u.new_connection_id.length);
            break;
        case QuicFrameType::RetireConnectionId:
            ok = ok && write_kv_string("frame_type", "retire_connection_id");
            ok = ok && write_kv_uint("sequence_number", frame.u.retire_connection_id.sequence_number);
            break;
        case QuicFrameType::PathChallenge:
            ok = ok && write_kv_string("frame_type", "path_challenge");
            break;
        case QuicFrameType::PathResponse:
            ok = ok && write_kv_string("frame_type", "path_response");
            break;
        case QuicFrameType::ConnectionClose:
        case QuicFrameType::ConnectionCloseApp:
            ok = ok && write_kv_string("frame_type", "connection_close");
            ok = ok && write_kv_string("error_space",
                                       frame.type == QuicFrameType::ConnectionCloseApp ? "application" : "transport");
            ok = ok && write_kv_uint("error_code", frame.u.close.error_code);
            if (frame.type == QuicFrameType::ConnectionClose && frame.u.close.frame_type != 0) {
                ok = ok && write_kv_uint("trigger_frame_type", frame.u.close.frame_type);
            }
            break;
        case QuicFrameType::HandshakeDone:
            ok = ok && write_kv_string("frame_type", "handshake_done");
            break;
    }
    ok = ok && gen_.map_close() == json::Generator::Result::OK;
    return ok;
}

bool QuicQlogTrace::write_packet_common(QuicPacketType packet_type, std::uint64_t packet_number, std::size_t raw_length,
                                        std::span<const QuicQlogFrameSummary> frames, std::string_view trigger,
                                        bool frames_truncated) noexcept {
    bool ok = write_key("header") && gen_.map_open() == json::Generator::Result::OK;
    ok = ok && write_kv_string("packet_type", packet_type_name(packet_type));
    if (packet_type != QuicPacketType::Retry && packet_type != QuicPacketType::VersionNegotiation &&
        packet_type != QuicPacketType::UnsupportedVersion) {
        ok = ok && write_kv_uint("packet_number", packet_number);
    }
    ok = ok && gen_.map_close() == json::Generator::Result::OK;

    ok = ok && write_key("raw") && gen_.map_open() == json::Generator::Result::OK;
    ok = ok && write_kv_uint("length", raw_length);
    ok = ok && gen_.map_close() == json::Generator::Result::OK;

    if (!trigger.empty()) {
        ok = ok && write_kv_string("trigger", trigger);
    }

    if (!frames.empty() || frames_truncated) {
        bool truncated = frames_truncated;
        ok = ok && write_key("frames") && gen_.array_open() == json::Generator::Result::OK;
        for (const QuicQlogFrameSummary &frame: frames) {
            // Stop before the fixed buffer fills so we can always emit a valid
            // closed JSON-SEQ record with frames_truncated=true.
            if (record_sink_.size() + kQuicQlogFramesTailReserve >= kQuicQlogMaxRecordBytes) {
                truncated = true;
                break;
            }
            ok = ok && write_frame_summary(frame);
            if (!ok) {
                return false;
            }
        }
        ok = ok && gen_.array_close() == json::Generator::Result::OK;
        if (truncated) {
            ok = ok && write_kv_bool("frames_truncated", true);
        }
    }
    return ok;
}

bool QuicQlogTrace::emit_packet_sent(std::chrono::steady_clock::time_point now, QuicPacketType packet_type,
                                     std::uint64_t packet_number, std::size_t raw_length,
                                     std::span<const QuicQlogFrameSummary> frames, std::string_view trigger,
                                     bool frames_truncated) noexcept {
    if (!begin_event(now, "quic:packet_sent")) {
        return false;
    }
    if (!write_packet_common(packet_type, packet_number, raw_length, frames, trigger, frames_truncated)) {
        ++dropped_events_;
        return false;
    }
    return finish_event();
}

bool QuicQlogTrace::emit_packet_received(std::chrono::steady_clock::time_point now, QuicPacketType packet_type,
                                         std::uint64_t packet_number, std::size_t raw_length,
                                         std::span<const QuicQlogFrameSummary> frames, bool frames_truncated) noexcept {
    if (!begin_event(now, "quic:packet_received")) {
        return false;
    }
    if (!write_packet_common(packet_type, packet_number, raw_length, frames, {}, frames_truncated)) {
        ++dropped_events_;
        return false;
    }
    return finish_event();
}

bool QuicQlogTrace::emit_packet_dropped(std::chrono::steady_clock::time_point now, QuicPacketType packet_type,
                                        std::size_t raw_length, QuicQlogPacketDropTrigger trigger) noexcept {
    if (!begin_event(now, "quic:packet_dropped")) {
        return false;
    }
    bool ok = write_key("header") && gen_.map_open() == json::Generator::Result::OK;
    ok = ok && write_kv_string("packet_type", packet_type_name(packet_type));
    ok = ok && gen_.map_close() == json::Generator::Result::OK;
    ok = ok && write_key("raw") && gen_.map_open() == json::Generator::Result::OK;
    ok = ok && write_kv_uint("length", raw_length);
    ok = ok && gen_.map_close() == json::Generator::Result::OK;
    ok = ok && write_kv_string("trigger", packet_drop_trigger_name(trigger));
    if (!ok) {
        ++dropped_events_;
        return false;
    }
    return finish_event();
}

bool QuicQlogTrace::maybe_emit_recovery_metrics(std::chrono::steady_clock::time_point now, const QuicRttState &rtt,
                                                const QuicCongestionState &congestion, const QuicPacerState &pacer,
                                                std::uint32_t pto_count) noexcept {
    if (!sink_.valid()) {
        return false;
    }

    const std::int64_t min_rtt_us = rtt_to_us(rtt.min_rtt);
    const std::int64_t smoothed_rtt_us = rtt_to_us(rtt.avg_rtt);
    const std::int64_t rtt_variance_us = rtt_to_us(rtt.rttvar);
    const std::int64_t latest_rtt_us = rtt_to_us(rtt.latest_rtt);

    const bool first = !recovery_snapshot_.initialized;
    const bool min_rtt_changed = min_rtt_us >= 0 && (first || min_rtt_us != recovery_snapshot_.min_rtt_us);
    const bool smoothed_rtt_changed =
            smoothed_rtt_us >= 0 && (first || smoothed_rtt_us != recovery_snapshot_.smoothed_rtt_us);
    const bool rtt_var_changed =
            rtt_variance_us >= 0 && (first || rtt_variance_us != recovery_snapshot_.rtt_variance_us);
    const bool latest_rtt_changed = latest_rtt_us >= 0 && (first || latest_rtt_us != recovery_snapshot_.latest_rtt_us);
    const bool cwnd_changed = first || congestion.window != recovery_snapshot_.cwnd;
    const bool in_flight_changed = first || congestion.in_flight != recovery_snapshot_.bytes_in_flight;
    const bool ssthresh_changed = first || congestion.ssthresh != recovery_snapshot_.ssthresh;
    const bool pacing_changed = first || pacer.rate_bytes_per_second != recovery_snapshot_.pacing_rate;
    const bool pto_changed = first || pto_count != recovery_snapshot_.pto_count;

    if (!min_rtt_changed && !smoothed_rtt_changed && !rtt_var_changed && !latest_rtt_changed && !cwnd_changed &&
        !in_flight_changed && !ssthresh_changed && !pacing_changed && !pto_changed) {
        return false;
    }

    if (!begin_event(now, "recovery:metrics_updated")) {
        return false;
    }

    bool ok = true;
    if (min_rtt_changed) {
        ok = ok && write_kv_double("min_rtt", static_cast<double>(min_rtt_us) / 1000.0);
    }
    if (smoothed_rtt_changed) {
        ok = ok && write_kv_double("smoothed_rtt", static_cast<double>(smoothed_rtt_us) / 1000.0);
    }
    if (rtt_var_changed) {
        ok = ok && write_kv_double("rtt_variance", static_cast<double>(rtt_variance_us) / 1000.0);
    }
    if (latest_rtt_changed) {
        ok = ok && write_kv_double("latest_rtt", static_cast<double>(latest_rtt_us) / 1000.0);
    }
    if (cwnd_changed) {
        ok = ok && write_kv_uint("congestion_window", congestion.window);
    }
    if (in_flight_changed) {
        ok = ok && write_kv_uint("bytes_in_flight", congestion.in_flight);
    }
    if (ssthresh_changed) {
        ok = ok && write_kv_uint("ssthresh", congestion.ssthresh);
    }
    if (pacing_changed) {
        ok = ok && write_kv_uint("pacing_rate", pacer.rate_bytes_per_second);
    }
    if (pto_changed) {
        ok = ok && write_kv_uint("pto_count", pto_count);
    }

    if (!ok) {
        ++dropped_events_;
        return false;
    }
    if (!finish_event()) {
        return false;
    }

    recovery_snapshot_.min_rtt_us = min_rtt_us;
    recovery_snapshot_.smoothed_rtt_us = smoothed_rtt_us;
    recovery_snapshot_.rtt_variance_us = rtt_variance_us;
    recovery_snapshot_.latest_rtt_us = latest_rtt_us;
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
    if (!begin_event(now, "recovery:packet_lost")) {
        return false;
    }
    bool ok = write_key("header") && gen_.map_open() == json::Generator::Result::OK;
    ok = ok && write_kv_string("packet_type", packet_type_name(packet_type));
    ok = ok && write_kv_uint("packet_number", packet_number);
    ok = ok && gen_.map_close() == json::Generator::Result::OK;
    ok = ok && write_kv_string("trigger", loss_trigger_name(trigger));
    if (!ok) {
        ++dropped_events_;
        return false;
    }
    return finish_event();
}

bool QuicQlogTrace::emit_loss_timer_updated(std::chrono::steady_clock::time_point now,
                                            QuicQlogLossTimerEvent event_type, QuicLossTimerMode timer_mode,
                                            QuicEncryptionLevel level, QuicTime delta) noexcept {
    if (!begin_event(now, "recovery:loss_timer_updated")) {
        return false;
    }
    bool ok = write_kv_string("event_type", loss_timer_event_name(event_type));
    if (event_type != QuicQlogLossTimerEvent::Cancelled) {
        ok = ok && write_kv_string("timer_type", loss_timer_mode_name(timer_mode));
        ok = ok && write_kv_string("packet_number_space", pn_space_name(level));
    }
    if (event_type == QuicQlogLossTimerEvent::Set && delta.count() >= 0) {
        ok = ok && write_kv_double("delta", static_cast<double>(delta.count()));
    }
    if (!ok) {
        ++dropped_events_;
        return false;
    }
    return finish_event();
}

bool QuicQlogTrace::emit_congestion_state_updated(std::chrono::steady_clock::time_point now,
                                                  QuicQlogCongestionState old_state, QuicQlogCongestionState new_state,
                                                  std::string_view trigger) noexcept {
    if (!begin_event(now, "recovery:congestion_state_updated")) {
        return false;
    }
    bool ok = write_kv_string("old", congestion_state_name(old_state));
    ok = ok && write_kv_string("new", congestion_state_name(new_state));
    if (!trigger.empty()) {
        ok = ok && write_kv_string("trigger", trigger);
    }
    if (!ok) {
        ++dropped_events_;
        return false;
    }
    return finish_event();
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
    if (!begin_event(now, "security:key_updated")) {
        return false;
    }
    bool ok = write_kv_string("key_type", key_type_name(key_type));
    ok = ok && write_kv_uint("generation", generation);
    ok = ok && write_kv_string("trigger", key_trigger_name(trigger));
    if (!ok) {
        ++dropped_events_;
        return false;
    }
    return finish_event();
}

bool QuicQlogTrace::emit_key_discarded(std::chrono::steady_clock::time_point now, QuicQlogKeyType key_type,
                                       std::uint64_t generation, QuicQlogKeyTrigger trigger) noexcept {
    if (!begin_event(now, "security:key_discarded")) {
        return false;
    }
    bool ok = write_kv_string("key_type", key_type_name(key_type));
    ok = ok && write_kv_uint("generation", generation);
    ok = ok && write_kv_string("trigger", key_trigger_name(trigger));
    if (!ok) {
        ++dropped_events_;
        return false;
    }
    return finish_event();
}

bool QuicQlogTrace::emit_version_information(std::chrono::steady_clock::time_point now, std::uint32_t chosen_version,
                                             std::span<const std::uint32_t> client_versions,
                                             std::span<const std::uint32_t> server_versions) noexcept {
    if (!begin_event(now, "quic:version_information")) {
        return false;
    }
    bool ok = true;
    if (chosen_version != 0) {
        ok = ok && write_kv_hex_u32("chosen_version", chosen_version);
    }
    if (!client_versions.empty()) {
        ok = ok && write_key("client_versions") && gen_.array_open() == json::Generator::Result::OK;
        for (const std::uint32_t ver: client_versions) {
            char hex[8]{};
            format_hex_u32(ver, hex);
            ok = ok && gen_.string(hex, sizeof(hex)) == json::Generator::Result::OK;
        }
        ok = ok && gen_.array_close() == json::Generator::Result::OK;
    }
    if (!server_versions.empty()) {
        ok = ok && write_key("server_versions") && gen_.array_open() == json::Generator::Result::OK;
        for (const std::uint32_t ver: server_versions) {
            char hex[8]{};
            format_hex_u32(ver, hex);
            ok = ok && gen_.string(hex, sizeof(hex)) == json::Generator::Result::OK;
        }
        ok = ok && gen_.array_close() == json::Generator::Result::OK;
    }
    if (!ok) {
        ++dropped_events_;
        return false;
    }
    return finish_event();
}

namespace {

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

} // namespace

bool QuicQlogTrace::write_path_endpoint(std::string_view key, const net::SocketAddress &addr) noexcept {
    std::array<char, net::IpAddress::kMaxTextLen> ip_buf{};
    const std::string_view ip = addr.ip().to_string_view(ip_buf);
    const bool is_v6 = addr.family() == net::IpFamily::V6;

    bool ok = write_key(key) && gen_.map_open() == json::Generator::Result::OK;
    ok = ok && write_kv_string(is_v6 ? "ip_v6" : "ip_v4", ip);
    ok = ok && write_kv_uint(is_v6 ? "port_v6" : "port_v4", addr.port());
    ok = ok && gen_.map_close() == json::Generator::Result::OK;
    return ok;
}

bool QuicQlogTrace::emit_connection_id_updated(std::chrono::steady_clock::time_point now, bool is_local,
                                               const QuicConnectionId *old_cid, const QuicConnectionId *new_cid,
                                               std::uint64_t sequence_number) noexcept {
    if (!begin_event(now, "quic:connection_id_updated")) {
        return false;
    }
    bool ok = write_kv_string("owner", is_local ? "local" : "remote");
    if (old_cid != nullptr) {
        ok = ok && write_kv_cid("old", *old_cid);
    }
    if (new_cid != nullptr) {
        ok = ok && write_kv_cid("new", *new_cid);
    }
    ok = ok && write_kv_uint("sequence_number", sequence_number);
    if (!ok) {
        ++dropped_events_;
        return false;
    }
    return finish_event();
}

bool QuicQlogTrace::emit_mtu_updated(std::chrono::steady_clock::time_point now, std::size_t old_mtu,
                                     std::size_t new_mtu, bool done) noexcept {
    if (!begin_event(now, "quic:mtu_updated")) {
        return false;
    }
    bool ok = write_kv_uint("old", old_mtu);
    ok = ok && write_kv_uint("new", new_mtu);
    ok = ok && write_kv_bool("done", done);
    if (!ok) {
        ++dropped_events_;
        return false;
    }
    return finish_event();
}

bool QuicQlogTrace::emit_path_assigned(std::chrono::steady_clock::time_point now, std::uint64_t path_id,
                                       const net::SocketAddress &local_addr, const net::SocketAddress &remote_addr,
                                       bool validated, std::string_view trigger) noexcept {
    if (!begin_event(now, "quic:path_assigned")) {
        return false;
    }
    char id_buf[24]{};
    const auto [ptr, ec] = std::to_chars(id_buf, id_buf + sizeof(id_buf), path_id);
    const std::string_view id_str = ec == std::errc{} ? std::string_view(id_buf, static_cast<std::size_t>(ptr - id_buf))
                                                      : std::string_view("0");

    bool ok = write_kv_string("path_id", id_str);
    ok = ok && write_path_endpoint("path_local", local_addr);
    ok = ok && write_path_endpoint("path_remote", remote_addr);
    ok = ok && write_kv_bool("validated", validated);
    if (!trigger.empty()) {
        ok = ok && write_kv_string("trigger", trigger);
    }
    if (!ok) {
        ++dropped_events_;
        return false;
    }
    return finish_event();
}

bool QuicQlogTrace::emit_stream_state_updated(std::chrono::steady_clock::time_point now, std::uint64_t stream_id,
                                              bool bidirectional, QuicQlogStreamSide side,
                                              QuicQlogStreamState old_state, QuicQlogStreamState new_state) noexcept {
    if (!begin_event(now, "quic:stream_state_updated")) {
        return false;
    }
    bool ok = write_kv_uint("stream_id", stream_id);
    ok = ok && write_kv_string("stream_type", bidirectional ? "bidirectional" : "unidirectional");
    ok = ok && write_kv_string("stream_side", stream_side_name(side));
    ok = ok && write_kv_string("old", stream_state_name(old_state));
    ok = ok && write_kv_string("new", stream_state_name(new_state));
    if (!ok) {
        ++dropped_events_;
        return false;
    }
    return finish_event();
}

bool QuicQlogTrace::emit_http_parameters_set(std::chrono::steady_clock::time_point now, bool is_local,
                                             const QuicQlogHttp3Settings &settings) noexcept {
    if (!begin_event(now, "http:parameters_set")) {
        return false;
    }
    bool ok = write_kv_string("owner", is_local ? "local" : "remote");
    ok = ok && write_kv_uint("max_field_section_size", settings.max_field_section_size);
    ok = ok && write_kv_uint("qpack_max_table_capacity", settings.qpack_max_table_capacity);
    ok = ok && write_kv_uint("qpack_blocked_streams", settings.qpack_blocked_streams);
    ok = ok && write_kv_bool("enable_connect_protocol", settings.enable_connect_protocol);
    if (!ok) {
        ++dropped_events_;
        return false;
    }
    return finish_event();
}

bool QuicQlogTrace::emit_http_frame_event(std::chrono::steady_clock::time_point now, std::string_view event_name,
                                          std::uint64_t stream_id, std::uint64_t frame_type,
                                          std::uint64_t payload_length) noexcept {
    if (!begin_event(now, event_name)) {
        return false;
    }
    const std::string_view type_name = http3_frame_type_name(frame_type);
    bool ok = write_kv_uint("stream_id", stream_id);
    ok = ok && write_kv_uint("length", payload_length);
    ok = ok && write_key("frame") && gen_.map_open() == json::Generator::Result::OK;
    ok = ok && write_kv_string("frame_type", type_name);
    if (type_name == "unknown") {
        ok = ok && write_kv_uint("raw_frame_type", frame_type);
    }
    ok = ok && gen_.map_close() == json::Generator::Result::OK;
    if (!ok) {
        ++dropped_events_;
        return false;
    }
    return finish_event();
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
