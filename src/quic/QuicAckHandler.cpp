#include "quic/QuicAckHandler.h"

#include <algorithm>
#include <array>
#include <expected>

#include <fiber/quic/QuicCursor.h>
#include <fiber/quic/QuicPath.h>
#include <fiber/quic/QuicProtocol.h>
#if FIBER_ENABLE_QLOG
#include <fiber/quic/QuicQlog.h>
#endif
#include "quic/QuicLossRecovery.h"
#include "quic/QuicTransportCodec.h"

namespace fiber::quic {

namespace {

struct QuicAckedEcnPathStat {
    std::uint64_t path_seqnum = kQuicNoPathSeqnum;
    std::uint64_t ect0 = 0;
};

struct QuicAckedEcnStats {
    std::array<QuicAckedEcnPathStat, kQuicMaxPaths> paths{};
    std::uint64_t ect0 = 0;
    std::uint64_t ect1 = 0;
    QuicTime newest_ect_send_time{0};
    bool has_ect = false;
};

void add_ecn_path_stat(QuicAckedEcnStats &stats, std::uint64_t path_seqnum, std::uint64_t ect0) noexcept {
    if (path_seqnum == kQuicNoPathSeqnum || ect0 == 0) {
        return;
    }

    QuicAckedEcnPathStat *empty = nullptr;
    for (QuicAckedEcnPathStat &path: stats.paths) {
        if (path.path_seqnum == path_seqnum) {
            path.ect0 += ect0;
            return;
        }
        if (empty == nullptr && path.path_seqnum == kQuicNoPathSeqnum) {
            empty = &path;
        }
    }

    if (empty != nullptr) {
        empty->path_seqnum = path_seqnum;
        empty->ect0 = ect0;
    }
}

void record_acked_ecn_packet(const QuicSentPacket &packet, QuicAckedEcnStats &stats) noexcept {
    switch (packet.ecn()) {
        case net::UdpEcn::Ect0:
            ++stats.ect0;
            add_ecn_path_stat(stats, packet.path_seqnum, 1);
            break;
        case net::UdpEcn::Ect1:
            ++stats.ect1;
            break;
        case net::UdpEcn::Ce:
        case net::UdpEcn::NonEct:
        case net::UdpEcn::Unspecified:
            return;
    }

    stats.has_ect = true;
    if (stats.newest_ect_send_time < packet.send_time) {
        stats.newest_ect_send_time = packet.send_time;
    }
}

QuicPath *find_path_by_seqnum(QuicConnection &connection, std::uint64_t seqnum) noexcept {
    if (seqnum == kQuicNoPathSeqnum) {
        return nullptr;
    }
    for (QuicPath &path: connection.paths().paths()) {
        if (path.allocated && path.seqnum == seqnum) {
            return &path;
        }
    }
    return nullptr;
}

void fail_ecn_validation(QuicConnection &connection, const QuicAckedEcnStats &stats) noexcept {
    for (const QuicAckedEcnPathStat &path_stat: stats.paths) {
        QuicPath *path = find_path_by_seqnum(connection, path_stat.path_seqnum);
        if (path == nullptr || path_stat.ect0 == 0) {
            continue;
        }
        path->ecn_state = QuicEcnState::Failed;
    }
}

void confirm_ecn_validation(QuicConnection &connection, const QuicAckedEcnStats &stats) noexcept {
    for (const QuicAckedEcnPathStat &path_stat: stats.paths) {
        QuicPath *path = find_path_by_seqnum(connection, path_stat.path_seqnum);
        if (path == nullptr || path_stat.ect0 == 0 || path->ecn_state != QuicEcnState::Testing) {
            continue;
        }
        path->ecn_validation_acked += static_cast<std::uint32_t>(
                std::min<std::uint64_t>(path_stat.ect0, UINT32_MAX - path->ecn_validation_acked));
        path->ecn_state = QuicEcnState::Capable;
    }
}

[[nodiscard]] bool has_trusted_ecn_path(QuicConnection &connection, const QuicAckedEcnStats &stats) noexcept {
    for (const QuicAckedEcnPathStat &path_stat: stats.paths) {
        QuicPath *path = find_path_by_seqnum(connection, path_stat.path_seqnum);
        if (path != nullptr && path_stat.ect0 != 0 && path->ecn_state == QuicEcnState::Capable) {
            return true;
        }
    }
    return false;
}

[[nodiscard]] bool reported_ecn_counters_valid(const QuicPacketNumberSpace &space,
                                               const QuicEcnCounters &reported) noexcept {
    if (reported.ect0 < space.peer_ecn_counters.ect0 || reported.ect1 < space.peer_ecn_counters.ect1 ||
        reported.ce < space.peer_ecn_counters.ce) {
        return false;
    }
    if (reported.ect1 > space.ecn_sent_counters.ect1) {
        return false;
    }
    if (reported.ect0 > space.ecn_sent_counters.ect0) {
        return false;
    }
    return reported.ce <= space.ecn_sent_counters.ect0 - reported.ect0;
}

void validate_ecn_feedback(QuicConnection &connection, QuicPacketNumberSpace &space, const QuicInputFrame &frame,
                           const QuicAckedEcnStats &stats, QuicTime now, QuicAckProcessResult &result) noexcept {
    if (frame.type != QuicFrameType::AckEcn) {
        if (stats.has_ect) {
            fail_ecn_validation(connection, stats);
        }
        return;
    }

    QuicEcnCounters reported{};
    reported.ect0 = frame.u.ack.ect0;
    reported.ect1 = frame.u.ack.ect1;
    reported.ce = frame.u.ack.ce;
    if (!reported_ecn_counters_valid(space, reported)) {
        fail_ecn_validation(connection, stats);
        return;
    }

    const std::uint64_t delta_ect0 = reported.ect0 - space.peer_ecn_counters.ect0;
    const std::uint64_t delta_ect1 = reported.ect1 - space.peer_ecn_counters.ect1;
    const std::uint64_t delta_ce = reported.ce - space.peer_ecn_counters.ce;
    const bool counters_cover_acked_ect = delta_ect0 + delta_ce >= stats.ect0 && delta_ect1 >= stats.ect1;
    if (stats.has_ect && !counters_cover_acked_ect) {
        fail_ecn_validation(connection, stats);
        return;
    }

    space.peer_ecn_counters = reported;
    if (!stats.has_ect) {
        return;
    }

    confirm_ecn_validation(connection, stats);
    if (delta_ce == 0 || !has_trusted_ecn_path(connection, stats)) {
        return;
    }

    std::size_t path_mtu = connection.congestion().mtu;
    for (const QuicAckedEcnPathStat &path_stat: stats.paths) {
        if (QuicPath *path = find_path_by_seqnum(connection, path_stat.path_seqnum)) {
            path_mtu = path->mtu;
            break;
        }
    }
#if FIBER_ENABLE_QLOG
    const QuicTime prev_recovery_start = connection.congestion().recovery_start;
#endif
    result.unblocked = result.unblocked ||
                       quic_congestion_on_ecn_ce(connection.congestion(), stats.newest_ect_send_time, now, path_mtu);
#if FIBER_ENABLE_QLOG
    if (connection.congestion().recovery_start != prev_recovery_start) {
        if (QuicQlogTrace *qlog = connection.qlog()) {
            (void) qlog->maybe_emit_congestion_state(connection.loop().now(), QuicQlogCongestionState::Recovery,
                                                     "ecn_ce");
        }
    }
#endif
}

[[nodiscard]] common::IoResult<void> handle_ack_range(QuicConnection &connection, QuicPacketNumberSpace &space,
                                                      std::uint64_t min_packet_number, std::uint64_t max_packet_number,
                                                      QuicTime now, QuicLossAckStat &stat, QuicAckProcessResult &result,
                                                      QuicAckedEcnStats &ecn_stats, std::uint32_t &cursor_abs,
                                                      QuicCubicAckCache &cubic_cache) noexcept {
    bool found = false;
    std::uint64_t max_acked_largest = kUnsetPacketNumber;
    QuicSentPacketRing &ring = space.sent_packets;

    if (!ring.empty()) {
        std::uint32_t abs_hi = cursor_abs;
        const std::uint32_t head = ring.head_index();
        const std::uint32_t tail = ring.tail_index();
        if (static_cast<std::int32_t>(abs_hi - tail) > 0) {
            abs_hi = tail;
        }
        if (static_cast<std::int32_t>(abs_hi - head) > 0) {
            const std::uint64_t first_pn = ring.front()->packet_number;
            const std::uint64_t last_pn = ring.at_abs(abs_hi - 1U).packet_number;
            if (max_packet_number < first_pn) {
                cursor_abs = head;
            } else if (min_packet_number <= last_pn) {
                const std::uint32_t abs_start = ring.lower_bound_abs(min_packet_number, abs_hi);
                cursor_abs = abs_start;

                std::uint32_t pos = abs_start;
                while (static_cast<std::int32_t>(abs_hi - pos) > 0) {
                    const std::uint32_t cur_head = ring.head_index();
                    if (static_cast<std::int32_t>(pos - cur_head) < 0) {
                        pos = cur_head;
                        continue;
                    }
                    const std::uint32_t cur_tail = ring.tail_index();
                    if (static_cast<std::int32_t>(cur_tail - pos) <= 0) {
                        break;
                    }

                    const QuicSentPacket &slot = ring.at_abs(pos);
                    if (slot.packet_number > max_packet_number) {
                        break;
                    }
                    if (!slot.is_live()) {
                        ++pos;
                        continue;
                    }

                    const QuicSentPacket pkt = slot;
                    if (pkt.packet_len != 0) {
                        record_acked_ecn_packet(pkt, ecn_stats);
                        QuicCongestionState &cg = connection.congestion();
                        const QuicTime oldest_sent =
                                now < cg.recovery_start ? quic_oldest_sent_time(connection) : QuicTime{0};
                        const bool unblocked =
                                quic_congestion_on_ack(cg,
                                                       QuicAckSample{.packet_len = pkt.packet_len,
                                                                     .packet_number = pkt.packet_number,
                                                                     .send_time = pkt.send_time},
                                                       space.reset_packet_number, now, oldest_sent, &cubic_cache);
                        result.unblocked = result.unblocked || unblocked;
#if FIBER_ENABLE_QLOG
                        if (QuicQlogTrace *qlog = connection.qlog()) {
                            if (pkt.send_time > cg.recovery_start && cg.window >= cg.ssthresh) {
                                (void) qlog->maybe_emit_congestion_state(
                                        connection.loop().now(), QuicQlogCongestionState::CongestionAvoidance, "ack");
                            }
                        }
#endif
                    }

                    if (pkt.packet_number == max_packet_number && pkt.is_ack_eliciting()) {
                        stat.max_packet_send_time = pkt.send_time;
                        stat.max_packet_ack_eliciting = true;
                    }
                    if (stat.oldest == QuicTime::max() || pkt.send_time < stat.oldest) {
                        stat.oldest = pkt.send_time;
                    }
                    if (stat.newest == QuicTime::max() || pkt.send_time > stat.newest) {
                        stat.newest = pkt.send_time;
                    }
                    if (pkt.has_ack() &&
                        (max_acked_largest == kUnsetPacketNumber || pkt.ack_largest > max_acked_largest)) {
                        max_acked_largest = pkt.ack_largest;
                    }

                    QuicSidecarFrameList sidecar = ring.retire_at(pos);
                    found = true;
                    result.acked_frames = true;

                    if (pkt.has_stream()) {
                        auto acked = connection.on_stream_send_acked(pkt.stream_id,
                                                                     static_cast<std::size_t>(pkt.stream_offset),
                                                                     pkt.stream_length, pkt.stream_fin());
                        if (!acked) {
                            space.release_sidecar(sidecar);
                            return std::unexpected(acked.error());
                        }
                    }

                    while (QuicOutputFrame *frame = sidecar.pop_front()) {
                        if (frame->type == QuicFrameType::Stream) {
                            auto acked = connection.on_stream_send_acked(
                                    frame->u.stream.stream_id, static_cast<std::size_t>(frame->u.stream.offset),
                                    frame->u.stream.length, frame->u.stream.fin);
                            space.release_frame(*frame);
                            if (!acked) {
                                space.release_sidecar(sidecar);
                                return std::unexpected(acked.error());
                            }
                            continue;
                        }
                        space.release_frame(*frame);
                    }

                    ++pos;
                }
            }
        }
    }

    if (!found && max_packet_number >= space.next_packet_number) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (max_acked_largest != kUnsetPacketNumber) {
        space.drop_ack_ranges(max_acked_largest);
    }
    space.on_pure_sent_ack_range_acked(min_packet_number, max_packet_number);
    if (found) {
        if (space.level == QuicEncryptionLevel::Application) {
            auto mtu = connection.paths().handle_mtu_ack(min_packet_number, max_packet_number, now);
            if (!mtu) {
                return std::unexpected(mtu.error());
            }
        }
        connection.reset_pto_count();
    }
    return {};
}

} // namespace

common::IoResult<QuicAckProcessResult> quic_handle_ack_frame(QuicConnection &connection, QuicEncryptionLevel level,
                                                             const QuicInputFrame &frame, QuicTime now,
                                                             std::uint64_t ack_delay_exponent, QuicTime max_ack_delay,
                                                             bool handshake_confirmed) noexcept {
    if (frame.type != QuicFrameType::Ack && frame.type != QuicFrameType::AckEcn) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (frame.u.ack.first_range > frame.u.ack.largest) {
        return std::unexpected(common::IoErr::Invalid);
    }

    QuicPacketNumberSpace *space_ptr = connection.find_packet_number_space(level);
    if (space_ptr == nullptr) {
        return std::unexpected(common::IoErr::NotFound);
    }
    QuicPacketNumberSpace &space = *space_ptr;
    QuicAckProcessResult result{};
    QuicLossAckStat stat{};

    std::uint64_t min_packet_number = frame.u.ack.largest - frame.u.ack.first_range;
    std::uint64_t max_packet_number = frame.u.ack.largest;
    QuicAckedEcnStats ecn_stats{};
    QuicCubicAckCache cubic_cache{};
    std::uint32_t cursor_abs = space.sent_packets.tail_index();
    auto handled = handle_ack_range(connection, space, min_packet_number, max_packet_number, now, stat, result,
                                    ecn_stats, cursor_abs, cubic_cache);
    if (!handled) {
        return std::unexpected(handled.error());
    }

    const bool largest_newly_acked = space.largest_acked_packet_number == kUnsetPacketNumber ||
                                     max_packet_number > space.largest_acked_packet_number;
    if (largest_newly_acked) {
        space.record_acked_packet_number(max_packet_number);
        if (stat.max_packet_ack_eliciting && stat.max_packet_send_time != QuicTime::max()) {
            quic_rtt_sample(connection.rtt(), now, stat.max_packet_send_time, frame.u.ack.delay, ack_delay_exponent,
                            max_ack_delay, handshake_confirmed);
        }
    }

    QuicReadCursor ranges(frame.data.data, frame.data.len);
    for (std::uint64_t i = 0; i < frame.u.ack.range_count; ++i) {
        auto gap = quic_parse_varint(ranges);
        auto range = gap ? quic_parse_varint(ranges) : std::unexpected(gap.error());
        if (!range) {
            return std::unexpected(range.error());
        }
        if (*gap + 2 > min_packet_number) {
            return std::unexpected(common::IoErr::Invalid);
        }
        max_packet_number = min_packet_number - *gap - 2;
        if (*range > max_packet_number) {
            return std::unexpected(common::IoErr::Invalid);
        }
        min_packet_number = max_packet_number - *range;
        handled = handle_ack_range(connection, space, min_packet_number, max_packet_number, now, stat, result,
                                   ecn_stats, cursor_abs, cubic_cache);
        if (!handled) {
            return std::unexpected(handled.error());
        }
    }

    validate_ecn_feedback(connection, space, frame, ecn_stats, now, result);

    if (level == QuicEncryptionLevel::Application) {
        connection.on_application_packet_acked(frame.u.ack.largest, std::chrono::steady_clock::time_point{now});
    }

    auto lost = quic_detect_lost(connection, now, &stat);
    if (!lost) {
        return std::unexpected(lost.error());
    }
    space.sent_packets.maybe_shrink();
    result.unblocked = result.unblocked || lost->unblocked;
    result.lost_frames = result.lost_frames || lost->lost_frames;
    result.force_send = result.force_send || lost->force_send;
#if FIBER_ENABLE_QLOG
    if (QuicQlogTrace *qlog = connection.qlog()) {
        (void) qlog->maybe_emit_recovery_metrics(connection.loop().now(), connection.rtt(), connection.congestion(),
                                                 connection.pacer(), connection.pto_count());
    }
#endif
    return result;
}

} // namespace fiber::quic
