#ifndef FIBER_QUIC_QUIC_SEND_SCHEDULER_H
#define FIBER_QUIC_QUIC_SEND_SCHEDULER_H

#include <array>
#include <cstddef>
#include <cstdint>

#include "../common/IntrusiveList.h"
#include "../common/IoError.h"
#include "../common/NonCopyable.h"
#include "../common/NonMovable.h"
#include "../event/EventLoop.h"
#include "../net/UdpSocket.h"
#include "QuicConnection.h"

namespace fiber::quic {

class QuicUdpEndpoint;

inline constexpr std::size_t kQuicSendBufferSize = 65536;
inline constexpr std::size_t kQuicSendMaxDatagramsPerBatch = net::kUdpMaxBatchSize;
inline constexpr std::size_t kQuicSendMaxGsoSegments = net::kUdpMaxBatchSize;
inline constexpr std::size_t kQuicSendMaxPacketsPerWakeup = 64;
inline constexpr std::size_t kQuicSendMaxPacketsPerConnection = 64;
inline constexpr std::size_t kQuicSendLevelCount = 4;
static_assert(kQuicSendBufferSize > 0);
static_assert(kQuicSendMaxDatagramsPerBatch > 0 && kQuicSendMaxDatagramsPerBatch <= net::kUdpMaxBatchSize);
static_assert(kQuicSendMaxGsoSegments > 0 && kQuicSendMaxGsoSegments <= net::kUdpMaxBatchSize);
static_assert(kQuicSendMaxPacketsPerWakeup > 0);
static_assert(kQuicSendMaxPacketsPerConnection > 0);

enum class QuicBuildMode : std::uint8_t {
    Normal,
    PacingExemptOnly,
};

enum class QuicBuildSendStatus : std::uint8_t {
    Encoded,
    NoWork,
    Blocked,
    Closed,
};

struct QuicBuildSendResult {
    QuicBuildSendStatus status = QuicBuildSendStatus::NoWork;
};

struct QuicSendPacketRecord {
    QuicSentPacket packet{};
    QuicSidecarFrameList staged_frames{};
    QuicEncryptionLevel level = QuicEncryptionLevel::Initial;
    bool sends_ack = false;
    bool ack_eliciting = false;
#if FIBER_ENABLE_QLOG
    std::uint8_t inline_stream_order = 0;
    bool qlog_pto_probe = false;
#endif
};

struct QuicSendDatagram {
    std::uint8_t *data = nullptr;
    std::size_t capacity = 0;
    std::size_t length = 0;
    QuicPath *path = nullptr;
    net::UdpPacketSendSpec spec{};
    QuicSendPacketRecord packets[kQuicSendLevelCount]{};
    std::size_t packet_count = 0;
    bool mtu_probe = false;
    bool pacing_controlled = false;
};

struct QuicSendPathReservation {
    QuicPath *path = nullptr;
    std::uint64_t sent = 0;
    std::uint32_t ecn_validation_sent = 0;
};

struct QuicSendBuildState {
    QuicCongestionState congestion{};
    QuicPacerState pacer{};
    QuicSendPathReservation paths[kQuicMaxPaths]{};
    std::uint32_t staged_packets_per_space[kQuicPacketNumberSpaceCount]{};
    bool ack_staged_per_space[kQuicPacketNumberSpaceCount]{};
};

class QuicSendScheduler : public common::NonCopyable, public common::NonMovable {
public:
    struct Options {
        QuicPacingOptions pacing{};
        bool enable_gso = true;
    };

    explicit QuicSendScheduler(QuicUdpEndpoint &endpoint) noexcept;
    ~QuicSendScheduler();

    struct PumpResult {
        std::size_t packets_sent = 0;
        bool write_blocked = false;
        bool needs_reschedule = false;
    };

    [[nodiscard]] common::IoResult<void> init(net::UdpSocket &socket, const Options &options) noexcept;
    void submit(QuicConnection &connection) noexcept;
    void remove(QuicConnection &connection) noexcept;
    void close(common::IoErr reason = common::IoErr::Canceled) noexcept;

    [[nodiscard]] PumpResult pump() noexcept;

    [[nodiscard]] bool initialized() const noexcept { return initialized_; }
    [[nodiscard]] bool has_work() const noexcept { return !ready_.empty(); }
    [[nodiscard]] common::IoErr stop_reason() const noexcept { return stop_reason_; }

private:
    struct FlushResult {
        common::IoErr error = common::IoErr::None;
        std::size_t packets_sent = 0;
    };

    struct SendMessageBatch {
        std::array<net::UdpPacketSendSpec, net::kUdpMaxBatchSize> specs{};
        std::array<std::size_t, net::kUdpMaxBatchSize> datagram_ends{};
        std::size_t count = 0;
    };

    // QuicConnection is not standard-layout, but it is non-polymorphic, which
    // is what container_of actually needs.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Winvalid-offsetof"
    using ReadyList = common::IntrusiveList<QuicConnection, offsetof(QuicConnection, send_queue_hook_)>;
#pragma GCC diagnostic pop

    static void fill_send_messages(const QuicSendDatagram *datagrams, std::size_t datagram_count, bool allow_gso,
                                   SendMessageBatch &messages) noexcept;
    void enqueue_ready(QuicConnection &connection) noexcept;
    void rotate_front_to_back(QuicConnection &connection) noexcept;
    [[nodiscard]] QuicConnection *front_ready() noexcept;
    void clear_ready() noexcept;
    [[nodiscard]] FlushResult flush_connection(QuicConnection &connection) noexcept;

    QuicUdpEndpoint &endpoint_;
    event::EventLoop &loop_;
    net::UdpSocket *socket_ = nullptr;
    Options options_{};
    ReadyList ready_{};
    std::array<QuicSendDatagram, kQuicSendMaxDatagramsPerBatch> datagrams_{};
    SendMessageBatch messages_{};
    common::IoErr stop_reason_ = common::IoErr::None;
    bool initialized_ = false;
    bool closing_ = false;
    bool gso_enabled_ = false;
};

} // namespace fiber::quic

#endif // FIBER_QUIC_QUIC_SEND_SCHEDULER_H
