#include <fiber/quic/QuicSendScheduler.h>

#include <algorithm>
#include <array>
#include <expected>
#include <limits>
#if FIBER_HAVE_UDP_SEGMENT
#include <netinet/udp.h>
#include <sys/socket.h>
#endif

#include <fiber/common/Assert.h>
#include <fiber/quic/QuicUdpEndpoint.h>

namespace fiber::quic {

namespace {

inline constexpr std::size_t kQuicMaxGsoPayloadSize = 65487;

[[nodiscard]] QuicSendBuildState make_build_state(QuicConnection &connection) noexcept {
    QuicSendBuildState state{};
    state.congestion = connection.congestion();
    auto &paths = connection.paths().paths();
    for (std::size_t i = 0; i < paths.size(); ++i) {
        state.paths[i].path = &paths[i];
        state.paths[i].sent = paths[i].sent;
        state.paths[i].ecn_validation_sent = paths[i].ecn_validation_sent;
    }
    return state;
}

[[nodiscard]] QuicSendPathReservation &find_reservation(QuicSendBuildState &state, QuicPath &path) noexcept {
    for (QuicSendPathReservation &reservation: state.paths) {
        if (reservation.path == &path) {
            return reservation;
        }
    }
    FIBER_ASSERT(false);
    return state.paths[0];
}

void reserve_datagram(QuicConnection &connection, QuicSendBuildState &state,
                      const QuicSendDatagram &datagram) noexcept {
    if (datagram.path != nullptr) {
        QuicSendPathReservation &reservation = find_reservation(state, *datagram.path);
        reservation.sent = datagram.length > std::numeric_limits<std::uint64_t>::max() - reservation.sent
                                   ? std::numeric_limits<std::uint64_t>::max()
                                   : reservation.sent + datagram.length;
        if (datagram.spec.ecn != net::UdpEcn::Unspecified && datagram.path->ecn_state == QuicEcnState::Testing) {
            for (std::size_t i = 0; i < datagram.packet_count; ++i) {
                if (datagram.packets[i].ack_eliciting && reservation.ecn_validation_sent != UINT32_MAX) {
                    ++reservation.ecn_validation_sent;
                }
            }
        }
    }
    if (datagram.pacing_controlled) {
        quic_pacer_on_datagram_sent(state.pacer, datagram.length);
    }
    for (std::size_t i = 0; i < datagram.packet_count; ++i) {
        const QuicSendPacketRecord &packet = datagram.packets[i];
        std::size_t space_idx = 2U;
        if (packet.level == QuicEncryptionLevel::Initial) {
            space_idx = 0U;
        } else if (packet.level == QuicEncryptionLevel::Handshake) {
            space_idx = 1U;
        }
        if (packet.sends_ack) {
            state.ack_staged_per_space[space_idx] = true;
        }
        if (!connection.closing()) {
            quic_congestion_on_packet_sent(state.congestion, packet.packet.packet_len, packet.ack_eliciting, false);
            if (packet.ack_eliciting) {
                ++state.staged_packets_per_space[space_idx];
            }
        }
    }
}

[[nodiscard]] std::size_t datagram_packet_count(const QuicSendDatagram *datagrams, std::size_t count) noexcept {
    std::size_t packets = 0;
    for (std::size_t i = 0; i < count; ++i) {
        packets += datagrams[i].packet_count;
    }
    return packets;
}

[[nodiscard]] bool packet_space_has_work(const QuicPacketNumberSpace &space) noexcept {
    return (space.send_ack && space.pending_ack != kUnsetPacketNumber) || !space.pending_frames.empty();
}

[[nodiscard]] bool gso_datagram_eligible(const QuicSendDatagram &datagram) noexcept {
    return datagram.path != nullptr && datagram.path->validated && !datagram.mtu_probe && datagram.pacing_controlled &&
           datagram.packet_count == 1 && datagram.packets[0].level == QuicEncryptionLevel::Application &&
           datagram.packets[0].ack_eliciting;
}

// The kernel rejects a UDP_SEGMENT (GSO) batch with EIO, EINVAL or EMSGSIZE for
// GSO-specific reasons: EIO when the route can't produce CHECKSUM_PARTIAL (tx
// checksum offload disabled — quic-network-simulator endpoints do exactly that
// via ethtool), EINVAL for a segment that won't fit the path MTU, EMSGSIZE past
// the PMTU with DF set. All are per-socket persistent, so the batch falls back
// to individual datagrams and GSO is switched off. A non-GSO cause behind the
// same errno is still handled: the fallback send fails again and the error
// propagates unchanged.
[[nodiscard]] bool gso_retryable_error(common::IoErr error) noexcept {
    return error == common::IoErr::NotSupported || error == common::IoErr::Invalid ||
           error == common::IoErr::MessageTooLarge || error == common::IoErr::Io;
}

[[nodiscard]] bool gso_unavailable_error(common::IoErr error) noexcept {
    return error == common::IoErr::NotSupported || error == common::IoErr::Invalid || error == common::IoErr::Io;
}

// FIBER_HAVE_UDP_SEGMENT only proves the build headers know the constant. A pre-4.18 kernel skips the unknown
// SOL_UDP cmsg and sends the whole GSO buffer as one oversized datagram without an error to fall back on, so ask
// the running kernel: it answers UDP_SEGMENT getsockopt from 4.18 on and fails with ENOPROTOOPT before.
[[nodiscard]] bool kernel_supports_udp_gso(int fd) noexcept {
#if FIBER_HAVE_UDP_SEGMENT
    int value = 0;
    socklen_t len = sizeof(value);
    return ::getsockopt(fd, SOL_UDP, UDP_SEGMENT, &value, &len) == 0;
#else
    (void) fd;
    return false;
#endif
}

} // namespace

QuicSendScheduler::QuicSendScheduler(QuicUdpEndpoint &endpoint) noexcept : endpoint_(endpoint), loop_(endpoint.loop_) {}

QuicSendScheduler::~QuicSendScheduler() { close(); }

common::IoResult<void> QuicSendScheduler::init(net::UdpSocket &socket, const Options &options) noexcept {
    if (initialized_ ||
        (options.pacing.enabled && (options.pacing.rate_numerator == 0 || options.pacing.rate_denominator == 0 ||
                                    options.pacing.max_burst_packets == 0 || options.pacing.max_burst_packets > 64 ||
                                    options.pacing.timer_granularity.count() < 0))) {
        return std::unexpected(common::IoErr::Invalid);
    }

    socket_ = &socket;
    options_ = options;
    stop_reason_ = common::IoErr::None;
    closing_ = false;
    gso_enabled_ = options.enable_gso && kernel_supports_udp_gso(socket.fd());
    initialized_ = true;
    return {};
}

void QuicSendScheduler::submit(QuicConnection &connection) noexcept {
    if (!initialized_ || closing_) {
        return;
    }
    FIBER_ASSERT(loop_.in_loop());
    // Ordinary work remains pending until the existing pacing timer fires. Only frames that are exempt from pacing
    // may requeue the connection early.
    if (connection.pacing_timer_armed() && !connection.has_pacing_exempt_send_work()) {
        return;
    }
    enqueue_ready(connection);
}

void QuicSendScheduler::remove(QuicConnection &connection) noexcept { ready_.erase(connection); }

void QuicSendScheduler::close(common::IoErr reason) noexcept {
    if (!initialized_) {
        return;
    }
    if (stop_reason_ == common::IoErr::None) {
        stop_reason_ = reason;
    }
    closing_ = true;
    clear_ready();
    initialized_ = false;
    socket_ = nullptr;
    gso_enabled_ = false;
}

QuicSendScheduler::PumpResult QuicSendScheduler::pump() noexcept {
    PumpResult pump_result{};
    if (!initialized_ || closing_) {
        return pump_result;
    }
    FIBER_ASSERT(loop_.in_loop());

    std::size_t flushes = 0;
    while (!closing_ && has_work()) {
        QuicConnection *connection = front_ready();
        if (connection == nullptr) {
            break;
        }

        QuicConnection::DispatchGuard guard(*connection);
        FlushResult result = flush_connection(*connection);
        ++flushes;
        pump_result.packets_sent += result.packets_sent;
        if (result.error == common::IoErr::WouldBlock) {
            pump_result.write_blocked = true;
            return pump_result;
        }
        if (result.error != common::IoErr::None) {
            connection->close(QuicErrorCode::InternalError);
            remove(*connection);
        }

        if (pump_result.packets_sent >= kQuicSendMaxPacketsPerWakeup || flushes >= kQuicSendMaxPacketsPerWakeup) {
            pump_result.needs_reschedule = has_work();
            return pump_result;
        }
    }
    return pump_result;
}

void QuicSendScheduler::enqueue_ready(QuicConnection &connection) noexcept { ready_.push_back(connection); }

void QuicSendScheduler::rotate_front_to_back(QuicConnection &connection) noexcept {
    if (!connection.send_queue_hook_.linked() || ready_.front() != &connection || ready_.back() == &connection) {
        return;
    }
    ready_.erase(connection);
    ready_.push_back(connection);
}

QuicConnection *QuicSendScheduler::front_ready() noexcept { return ready_.front(); }

void QuicSendScheduler::clear_ready() noexcept {
    while (!ready_.empty()) {
        ready_.erase(*ready_.front());
    }
}

void QuicSendScheduler::fill_send_messages(const QuicSendDatagram *datagrams, std::size_t datagram_count,
                                           bool allow_gso, SendMessageBatch &messages) noexcept {
    messages.count = 0;
    std::size_t index = 0;
    while (index < datagram_count) {
        const QuicSendDatagram &first = datagrams[index];
        std::size_t end = index + 1;
        std::size_t total = first.length;

        if (allow_gso && gso_datagram_eligible(first) && first.length == first.path->mtu && first.length != 0 &&
            first.length <= UINT16_MAX && first.length <= kQuicMaxGsoPayloadSize) {
            while (end < datagram_count && end - index < kQuicSendMaxGsoSegments) {
                const QuicSendDatagram &next = datagrams[end];
                if (!gso_datagram_eligible(next) || next.path != first.path || next.spec.ecn != first.spec.ecn ||
                    next.data != first.data + total || next.length > first.length ||
                    next.length > kQuicMaxGsoPayloadSize - total) {
                    break;
                }
                total += next.length;
                ++end;
                if (next.length < first.length) {
                    break;
                }
            }
        }

        net::UdpPacketSendSpec spec = first.spec;
        if (end - index >= 3) {
            spec.buf = first.data;
            spec.len = total;
            spec.gso_segment_size = static_cast<std::uint16_t>(first.length);
        } else {
            end = index + 1;
        }
        messages.specs[messages.count] = spec;
        messages.datagram_ends[messages.count] = end;
        ++messages.count;
        index = end;
    }
}

QuicSendScheduler::FlushResult QuicSendScheduler::flush_connection(QuicConnection &connection) noexcept {
    FIBER_ASSERT(socket_ != nullptr);
    FIBER_ASSERT(connection.send_queue_hook_.linked());

    FlushResult result{};
    connection.cancel_pacing_timer();
    for (;;) {
        QuicSendBuildState build_state = make_build_state(connection);
        const auto *initial_space = connection.find_packet_number_space(QuicEncryptionLevel::Initial);
        const auto *handshake_space = connection.find_packet_number_space(QuicEncryptionLevel::Handshake);
        const bool allow_gso = gso_enabled_ && connection.state() == QuicConnectionState::Established &&
                               !connection.has_path_send_work() &&
                               (initial_space == nullptr || !packet_space_has_work(*initial_space)) &&
                               (handshake_space == nullptr || !packet_space_has_work(*handshake_space));

        const auto batch_now = loop_.now();
        const QuicPath *initial_path = connection.active_path();
        const std::size_t initial_mtu = initial_path != nullptr ? initial_path->mtu : kQuicCongestionMinInitialSize;
        quic_pacer_prepare_batch(connection.pacer_, options_.pacing, connection.congestion(), connection.rtt(),
                                 initial_mtu, batch_now);
        build_state.pacer = connection.pacer_;

        std::size_t datagram_count = 0;
        std::size_t arena_used = 0;
        std::size_t batch_packets = 0;
        QuicBuildSendStatus terminal_status = QuicBuildSendStatus::Encoded;
        bool pacing_delayed = false;
        bool arena_limited = false;
        std::chrono::steady_clock::time_point pacing_deadline{};

        while (datagram_count < kQuicSendMaxDatagramsPerBatch && arena_used < kQuicSendBufferSize &&
               result.packets_sent + batch_packets < kQuicSendMaxPacketsPerConnection) {
            const bool pacing_ready = quic_pacer_batch_ready(build_state.pacer, options_.pacing, initial_mtu);
            const QuicBuildMode mode = pacing_ready ? QuicBuildMode::Normal : QuicBuildMode::PacingExemptOnly;

            QuicSendDatagram &datagram = datagrams_[datagram_count];
            datagram.data = endpoint_.send_buffer_.get() + arena_used;
            datagram.capacity = kQuicSendBufferSize - arena_used;
            const std::size_t min_unconstrained_capacity = std::max(initial_mtu, kMinInitialDatagramSize);
            const bool attempt_arena_limited = arena_used != 0 && (datagram.capacity < min_unconstrained_capacity ||
                                                                   connection.has_path_send_work());

            auto built = endpoint_.build_send_datagram(connection, datagram, build_state, mode);
            if (!built) {
                terminal_status = QuicBuildSendStatus::Closed;
                result.error = built.error();
                break;
            }
            terminal_status = built->status;
            if (built->status != QuicBuildSendStatus::Encoded) {
                arena_limited = attempt_arena_limited;
                if (!arena_limited && built->status == QuicBuildSendStatus::NoWork && !pacing_ready &&
                    endpoint_.connection_has_send_work(connection)) {
                    pacing_delayed = true;
                    pacing_deadline =
                            quic_pacer_batch_decision(build_state.pacer, options_.pacing, initial_mtu, batch_now)
                                    .deadline;
                }
                break;
            }

            FIBER_ASSERT(datagram.length != 0);
            FIBER_ASSERT(mode == QuicBuildMode::Normal || !datagram.pacing_controlled);
            arena_used += datagram.length;
            batch_packets += datagram.packet_count;
            reserve_datagram(connection, build_state, datagram);
            ++datagram_count;
        }

        if (datagram_count == 0) {
            endpoint_.finish_send_batch(connection);
            remove(connection);
            if (pacing_delayed) {
                connection.arm_pacing_timer(pacing_deadline);
            }
            if (result.error == common::IoErr::None && terminal_status == QuicBuildSendStatus::Encoded &&
                endpoint_.connection_has_send_work(connection)) {
                result.error = common::IoErr::NoMem;
            }
            return result;
        }

        fill_send_messages(datagrams_.data(), datagram_count, allow_gso, messages_);
        bool used_individual_fallback = false;
        std::size_t msg_offset = 0;
        std::size_t total_messages = messages_.count;
        std::size_t sent_count = 0;
        common::IoErr send_error = common::IoErr::None;

        while (msg_offset < total_messages) {
            const std::size_t remaining_messages = total_messages - msg_offset;
            common::IoResult<std::size_t> sent{};
            if (remaining_messages == 1) {
                auto one = socket_->try_send_packet(messages_.specs[msg_offset]);
                sent = one ? common::IoResult<std::size_t>{1} : std::unexpected(one.error());
            } else {
                sent = socket_->try_send_packets(&messages_.specs[msg_offset], remaining_messages);
            }
            if (!sent && !used_individual_fallback && messages_.specs[msg_offset].gso_segment_size != 0 &&
                gso_retryable_error(sent.error())) {
                if (gso_unavailable_error(sent.error())) {
                    gso_enabled_ = false;
                }
                for (std::size_t i = sent_count; i < datagram_count; ++i) {
                    messages_.specs[i] = datagrams_[i].spec;
                }
                used_individual_fallback = true;
                msg_offset = sent_count;
                total_messages = datagram_count;
                continue;
            }
            if (!sent) {
                send_error = sent.error();
                break;
            }
            const std::size_t sent_now = *sent;
            FIBER_ASSERT(sent_now <= remaining_messages);
            if (sent_now == 0) {
                break;
            }
            msg_offset += sent_now;
            sent_count = used_individual_fallback ? msg_offset : messages_.datagram_ends[msg_offset - 1];
            FIBER_ASSERT(sent_count <= datagram_count);
        }

        bool sent_ack_eliciting = false;
        for (std::size_t i = 0; i < sent_count; ++i) {
            if (datagrams_[i].pacing_controlled) {
                quic_pacer_on_datagram_sent(connection.pacer_, datagrams_[i].length);
            }
            if (endpoint_.commit_send_datagram(connection, datagrams_[i])) {
                sent_ack_eliciting = true;
            }
        }
        for (std::size_t i = datagram_count; i > sent_count; --i) {
            endpoint_.rollback_send_datagram(connection, datagrams_[i - 1]);
        }
        endpoint_.finish_send_batch(connection, sent_ack_eliciting, sent_count != 0);
        result.packets_sent += datagram_packet_count(datagrams_.data(), sent_count);

        if (send_error != common::IoErr::None) {
            if (send_error == common::IoErr::MessageTooLarge && sent_count < datagram_count &&
                datagrams_[sent_count].mtu_probe && datagrams_[sent_count].path != nullptr) {
                const QuicTime now = quic_time_ms(loop_.now());
                auto handled = connection.paths().handle_mtu_probe_send_failed(*datagrams_[sent_count].path, now);
                if (!handled) {
                    result.error = handled.error();
                    return result;
                }
                if (*handled) {
                    continue;
                }
            }
            result.error = send_error;
            return result;
        }

        if (result.error != common::IoErr::None) {
            return result;
        }

        if (result.packets_sent >= kQuicSendMaxPacketsPerConnection) {
            if (endpoint_.connection_has_send_work(connection)) {
                rotate_front_to_back(connection);
            } else {
                remove(connection);
            }
            return result;
        }
        if (!endpoint_.connection_has_send_work(connection)) {
            remove(connection);
            return result;
        }
        if (sent_count == datagram_count && !arena_limited &&
            (pacing_delayed || terminal_status != QuicBuildSendStatus::Encoded)) {
            remove(connection);
            if (pacing_delayed) {
                connection.arm_pacing_timer(pacing_deadline);
            }
            return result;
        }
    }
}

} // namespace fiber::quic
