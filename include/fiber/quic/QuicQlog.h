#ifndef FIBER_QUIC_QUIC_QLOG_H
#define FIBER_QUIC_QUIC_QLOG_H

#ifndef FIBER_ENABLE_QLOG
#define FIBER_ENABLE_QLOG 0
#endif

#if FIBER_ENABLE_QLOG

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <type_traits>

#include "../common/NonCopyable.h"
#include "../common/NonMovable.h"
#include "../common/json/JsonEncode.h"
#include "../net/SocketAddress.h"
#include "QuicCongestion.h"
#include "QuicConnection.h"
#include "QuicConnectionId.h"
#include "QuicFrame.h"
#include "QuicPacer.h"
#include "QuicProtocol.h"

namespace fiber::quic {

inline constexpr bool kQuicQlogCompiled = true;
inline constexpr std::size_t kQuicQlogMaxRecordBytes = 8192;
inline constexpr std::size_t kQuicQlogFramesTailReserve = 160;
inline constexpr std::size_t kQuicQlogMaxPacketFrames = 64;
inline constexpr std::string_view kQuicQlogVersion = "0.3";
inline constexpr std::string_view kQuicQlogFormat = "JSON-SEQ";

// Single-connection JSON-SEQ record sink. Always invoked on the hosting
// connection's EventLoop thread; must never re-enter QuicConnection or block.
struct QuicQlogSinkOps {
    // Writes one complete RFC 7464 JSON-SEQ record (leading 0x1E, trailing '\n').
    // Returning false indicates backpressure/drop; callers count it without
    // affecting protocol execution.
    bool (*write_record)(void *ctx, const char *data, std::size_t len) noexcept = nullptr;
    void (*flush)(void *ctx) noexcept = nullptr;
    void (*destroy)(void *ctx) noexcept = nullptr;
};

struct QuicQlogSink {
    void *ctx = nullptr;
    const QuicQlogSinkOps *ops = nullptr;

    [[nodiscard]] bool valid() const noexcept { return ops != nullptr && ops->write_record != nullptr; }
};

// Endpoint-level factory invoked when a connection establishes its ODCID.
// Returning an invalid sink disables QLog for that connection.
struct QuicQlogFactory {
    void *ctx = nullptr;
    QuicQlogSink (*open_connection)(void *ctx, QuicConnectionRole role, const QuicConnectionId &odcid,
                                    const net::SocketAddress &remote_addr, std::uint32_t version) noexcept = nullptr;

    [[nodiscard]] bool valid() const noexcept { return open_connection != nullptr; }
};

enum class QuicQlogPacketDropTrigger : std::uint8_t {
    Unknown,
    KeyUnavailable,
    PayloadDecryptError,
    HeaderParseError,
    UnexpectedPacket,
    UnsupportedVersion,
    DosPrevention,
    RetainedStorageLimit,
};

enum class QuicQlogLossTrigger : std::uint8_t {
    ReorderingThreshold,
    TimeThreshold,
};

enum class QuicQlogLossTimerEvent : std::uint8_t {
    Set,
    Expired,
    Cancelled,
};

enum class QuicQlogCongestionState : std::uint8_t {
    SlowStart,
    CongestionAvoidance,
    Recovery,
    PersistentCongestion,
    ApplicationLimited,
};

enum class QuicQlogKeyType : std::uint8_t {
    ClientInitialSecret,
    ServerInitialSecret,
    Client0RttSecret,
    Server0RttSecret,
    ClientHandshakeSecret,
    ServerHandshakeSecret,
    Client1RttSecret,
    Server1RttSecret,
};

enum class QuicQlogKeyTrigger : std::uint8_t {
    Tls,
    RemoteUpdate,
    LocalUpdate,
};

enum class QuicQlogStreamSide : std::uint8_t {
    Sending,
    Receiving,
};

enum class QuicQlogStreamState : std::uint8_t {
    Ready,
    Send,
    DataSent,
    DataReceived,
    ResetSent,
    ResetReceived,
    Receive,
    SizeKnown,
    DataRead,
    Stopped,
};

struct QuicQlogHttp3Settings {
    std::uint64_t qpack_max_table_capacity = 0;
    std::uint64_t qpack_blocked_streams = 0;
    std::uint64_t max_field_section_size = 0;
    bool enable_connect_protocol = false;
};

// Zero-allocation summary of one QUIC frame for packet_sent / packet_received.
struct QuicQlogFrameSummary {
    struct Padding {
        std::uint64_t length = 0;
    };
    struct Ack {
        std::uint64_t largest = 0;
        std::uint64_t delay = 0;
        std::uint64_t first_range = 0;
        std::uint64_t range_count = 0;
        std::uint64_t ect0 = 0;
        std::uint64_t ect1 = 0;
        std::uint64_t ce = 0;
    };
    struct ResetStream {
        std::uint64_t stream_id = 0;
        std::uint64_t error_code = 0;
        std::uint64_t final_size = 0;
    };
    struct StopSending {
        std::uint64_t stream_id = 0;
        std::uint64_t error_code = 0;
    };
    struct Crypto {
        std::uint64_t offset = 0;
        std::uint64_t length = 0;
    };
    struct NewToken {
        std::uint64_t length = 0;
    };
    struct Stream {
        std::uint64_t stream_id = 0;
        std::uint64_t offset = 0;
        std::uint64_t length = 0;
        bool fin = false;
    };
    struct Limit {
        std::uint64_t limit = 0;
    };
    struct StreamLimit {
        std::uint64_t stream_id = 0;
        std::uint64_t limit = 0;
    };
    struct NewConnectionId {
        std::uint64_t sequence_number = 0;
        std::uint64_t retire_prior_to = 0;
        std::uint64_t length = 0;
    };
    struct RetireConnectionId {
        std::uint64_t sequence_number = 0;
    };
    struct Close {
        std::uint64_t error_code = 0;
        std::uint64_t frame_type = 0;
    };

    QuicFrameType type = QuicFrameType::Padding;
    union Payload {
        Padding padding{};
        Ack ack;
        ResetStream reset_stream;
        StopSending stop_sending;
        Crypto crypto;
        NewToken new_token;
        Stream stream;
        Limit limit;
        StreamLimit stream_limit;
        NewConnectionId new_connection_id;
        RetireConnectionId retire_connection_id;
        Close close;
    } u{};

    [[nodiscard]] static QuicQlogFrameSummary from_output(const QuicOutputFrame &frame) noexcept;
    [[nodiscard]] static QuicQlogFrameSummary from_input(const QuicInputFrame &frame) noexcept;
};
static_assert(sizeof(QuicQlogFrameSummary) == 64);
static_assert(std::is_trivially_copyable_v<QuicQlogFrameSummary>);

// Lazily borrows a thread-local scratch buffer for collecting per-packet frame
// summaries without placing a multi-kilobyte array on the TX/RX hot-path stack.
class QuicQlogFrameCollector : public common::NonCopyable, public common::NonMovable {
public:
    QuicQlogFrameCollector() noexcept = default;
    ~QuicQlogFrameCollector() {
        if (buf_ != nullptr) [[unlikely]] {
            release();
        }
    }

    void push_output(const QuicOutputFrame &frame) noexcept;
    void push_stream(std::uint64_t stream_id, std::uint64_t offset, std::uint32_t length, bool fin) noexcept;
    void push_input(const QuicInputFrame &frame) noexcept;
    void clear() noexcept {
        count_ = 0;
        truncated_ = false;
    }

    [[nodiscard]] std::span<const QuicQlogFrameSummary> frames() const noexcept { return {buf_, count_}; }
    [[nodiscard]] bool truncated() const noexcept { return truncated_; }

private:
    [[nodiscard]] QuicQlogFrameSummary *acquire_slot() noexcept;
    void release() noexcept;

    QuicQlogFrameSummary *buf_ = nullptr;
    std::size_t count_ = 0;
    bool truncated_ = false;
};

struct QuicQlogTraceInit {
    QuicConnectionRole role = QuicConnectionRole::Server;
    QuicConnectionId odcid{};
    std::chrono::steady_clock::time_point reference_time{};
    std::string_view vantage_name = "fiber";
};

// Single-connection QLog serializer producing RFC 7464 JSON-SEQ (.sqlog) records.
// Reuses one fixed record buffer and one fiber::json::Generator across all events
// so steady-state emission performs zero heap allocations.
class QuicQlogTrace : public common::NonCopyable, public common::NonMovable {
public:
    QuicQlogTrace(QuicQlogSink sink, const QuicQlogTraceInit &init) noexcept;
    ~QuicQlogTrace();

    [[nodiscard]] bool open() const noexcept { return sink_.valid(); }
    [[nodiscard]] std::uint64_t emitted_events() const noexcept { return emitted_events_; }
    [[nodiscard]] std::uint64_t dropped_events() const noexcept { return dropped_events_; }

    void flush() noexcept;
    void close() noexcept;

    bool emit_connection_started(std::chrono::steady_clock::time_point now, const net::SocketAddress &local_addr,
                                 const net::SocketAddress &remote_addr, std::uint32_t version,
                                 const QuicConnectionId &scid, const QuicConnectionId &dcid) noexcept;
    bool emit_connection_state_updated(std::chrono::steady_clock::time_point now, QuicConnectionState old_state,
                                       QuicConnectionState new_state) noexcept;
    bool emit_connection_closed(std::chrono::steady_clock::time_point now, const QuicCloseInfo &info) noexcept;
    bool emit_parameters_set(std::chrono::steady_clock::time_point now, bool is_local,
                             const QuicTransportSettings &settings) noexcept;
    bool emit_packet_sent(std::chrono::steady_clock::time_point now, QuicPacketType packet_type,
                          std::uint64_t packet_number, std::size_t raw_length,
                          std::span<const QuicQlogFrameSummary> frames, std::string_view trigger = {},
                          bool frames_truncated = false) noexcept;
    bool emit_packet_received(std::chrono::steady_clock::time_point now, QuicPacketType packet_type,
                              std::uint64_t packet_number, std::size_t raw_length,
                              std::span<const QuicQlogFrameSummary> frames, bool frames_truncated = false) noexcept;
    bool emit_packet_dropped(std::chrono::steady_clock::time_point now, QuicPacketType packet_type,
                             std::size_t raw_length, QuicQlogPacketDropTrigger trigger) noexcept;
    // Emits recovery:metrics_updated only when at least one tracked metric
    // changed since the previous call, serializing only the changed keys.
    bool maybe_emit_recovery_metrics(std::chrono::steady_clock::time_point now, const QuicRttState &rtt,
                                     const QuicCongestionState &congestion, const QuicPacerState &pacer,
                                     std::uint32_t pto_count) noexcept;
    bool emit_packet_lost(std::chrono::steady_clock::time_point now, QuicPacketType packet_type,
                          std::uint64_t packet_number, QuicQlogLossTrigger trigger) noexcept;
    bool emit_loss_timer_updated(std::chrono::steady_clock::time_point now, QuicQlogLossTimerEvent event_type,
                                 QuicLossTimerMode timer_mode, QuicEncryptionLevel level, QuicTime delta) noexcept;
    bool emit_congestion_state_updated(std::chrono::steady_clock::time_point now, QuicQlogCongestionState old_state,
                                       QuicQlogCongestionState new_state, std::string_view trigger = {}) noexcept;
    // Emits recovery:congestion_state_updated only when the state transitions.
    bool maybe_emit_congestion_state(std::chrono::steady_clock::time_point now, QuicQlogCongestionState new_state,
                                     std::string_view trigger = {}) noexcept;
    [[nodiscard]] QuicEncryptionLevel last_loss_timer_level() const noexcept { return last_loss_timer_level_; }
    void set_last_loss_timer_level(QuicEncryptionLevel level) noexcept { last_loss_timer_level_ = level; }
    // Never emits raw key material: records only key type, generation, and trigger.
    bool emit_key_updated(std::chrono::steady_clock::time_point now, QuicQlogKeyType key_type, std::uint64_t generation,
                          QuicQlogKeyTrigger trigger) noexcept;
    bool emit_key_discarded(std::chrono::steady_clock::time_point now, QuicQlogKeyType key_type,
                            std::uint64_t generation, QuicQlogKeyTrigger trigger) noexcept;
    bool emit_version_information(std::chrono::steady_clock::time_point now, std::uint32_t chosen_version,
                                  std::span<const std::uint32_t> client_versions,
                                  std::span<const std::uint32_t> server_versions) noexcept;
    bool emit_connection_id_updated(std::chrono::steady_clock::time_point now, bool is_local,
                                    const QuicConnectionId *old_cid, const QuicConnectionId *new_cid,
                                    std::uint64_t sequence_number) noexcept;
    bool emit_mtu_updated(std::chrono::steady_clock::time_point now, std::size_t old_mtu, std::size_t new_mtu,
                          bool done = false) noexcept;
    bool emit_path_assigned(std::chrono::steady_clock::time_point now, std::uint64_t path_id,
                            const net::SocketAddress &local_addr, const net::SocketAddress &remote_addr, bool validated,
                            std::string_view trigger = {}) noexcept;
    bool emit_stream_state_updated(std::chrono::steady_clock::time_point now, std::uint64_t stream_id,
                                   bool bidirectional, QuicQlogStreamSide side, QuicQlogStreamState old_state,
                                   QuicQlogStreamState new_state) noexcept;
    bool emit_http_parameters_set(std::chrono::steady_clock::time_point now, bool is_local,
                                  const QuicQlogHttp3Settings &settings) noexcept;
    bool emit_http_frame_created(std::chrono::steady_clock::time_point now, std::uint64_t stream_id,
                                 std::uint64_t frame_type, std::uint64_t payload_length) noexcept;
    bool emit_http_frame_parsed(std::chrono::steady_clock::time_point now, std::uint64_t stream_id,
                                std::uint64_t frame_type, std::uint64_t payload_length) noexcept;

private:
    class FixedRecordSink final : public json::OutputSink {
    public:
        FixedRecordSink() noexcept = default;

        void begin_record() noexcept;
        [[nodiscard]] bool finish_record() noexcept;
        [[nodiscard]] bool write(const char *data, std::size_t len) noexcept override;
        void reset() noexcept override {}

        [[nodiscard]] const char *data() const noexcept { return buf_.data(); }
        [[nodiscard]] std::size_t size() const noexcept { return len_; }
        [[nodiscard]] bool overflowed() const noexcept { return overflowed_; }

    private:
        std::array<char, kQuicQlogMaxRecordBytes> buf_{};
        std::size_t len_ = 0;
        bool overflowed_ = false;
    };

    struct RecoveryMetricsSnapshot {
        std::int64_t min_rtt_us = -1;
        std::int64_t smoothed_rtt_us = -1;
        std::int64_t rtt_variance_us = -1;
        std::int64_t latest_rtt_us = -1;
        std::size_t cwnd = 0;
        std::size_t bytes_in_flight = 0;
        std::size_t ssthresh = 0;
        std::uint64_t pacing_rate = 0;
        std::uint32_t pto_count = 0;
        bool initialized = false;
    };

    void emit_trace_header(const QuicQlogTraceInit &init) noexcept;
    [[nodiscard]] double relative_time_ms(std::chrono::steady_clock::time_point now) const noexcept;
    [[nodiscard]] bool begin_event(std::chrono::steady_clock::time_point now, std::string_view name) noexcept;
    [[nodiscard]] bool finish_event() noexcept;
    [[nodiscard]] bool write_key(std::string_view key) noexcept;
    [[nodiscard]] bool write_kv_string(std::string_view key, std::string_view value) noexcept;
    [[nodiscard]] bool write_kv_uint(std::string_view key, std::uint64_t value) noexcept;
    [[nodiscard]] bool write_kv_double(std::string_view key, double value) noexcept;
    [[nodiscard]] bool write_kv_bool(std::string_view key, bool value) noexcept;
    [[nodiscard]] bool write_kv_hex_u32(std::string_view key, std::uint32_t value) noexcept;
    [[nodiscard]] bool write_kv_cid(std::string_view key, const QuicConnectionId &cid) noexcept;
    [[nodiscard]] bool write_packet_common(QuicPacketType packet_type, std::uint64_t packet_number,
                                           std::size_t raw_length, std::span<const QuicQlogFrameSummary> frames,
                                           std::string_view trigger, bool frames_truncated) noexcept;
    [[nodiscard]] bool write_frame_summary(const QuicQlogFrameSummary &frame) noexcept;
    [[nodiscard]] bool write_path_endpoint(std::string_view key, const net::SocketAddress &addr) noexcept;
    [[nodiscard]] bool emit_http_frame_event(std::chrono::steady_clock::time_point now, std::string_view event_name,
                                             std::uint64_t stream_id, std::uint64_t frame_type,
                                             std::uint64_t payload_length) noexcept;

    QuicQlogSink sink_{};
    std::chrono::steady_clock::time_point reference_time_{};
    FixedRecordSink record_sink_{};
    json::Generator gen_;
    RecoveryMetricsSnapshot recovery_snapshot_{};
    QuicQlogCongestionState last_congestion_state_ = QuicQlogCongestionState::SlowStart;
    QuicEncryptionLevel last_loss_timer_level_ = QuicEncryptionLevel::Initial;
    bool closed_emitted_ = false;
    std::uint64_t emitted_events_ = 0;
    std::uint64_t dropped_events_ = 0;
};

} // namespace fiber::quic

#else

namespace fiber::quic {
inline constexpr bool kQuicQlogCompiled = false;
} // namespace fiber::quic

#endif // FIBER_ENABLE_QLOG

#endif // FIBER_QUIC_QUIC_QLOG_H
