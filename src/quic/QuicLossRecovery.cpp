#include "quic/QuicLossRecovery.h"

#include <expected>
#include <limits>

#include <fiber/quic/QuicProtocol.h>
#include <fiber/quic/QuicQlog.h>

namespace fiber::quic {

namespace {

inline constexpr QuicEncryptionLevel kLossLevels[] = {QuicEncryptionLevel::Initial, QuicEncryptionLevel::Handshake,
                                                      QuicEncryptionLevel::Application};

[[nodiscard]] QuicTime max_time() noexcept { return QuicTime{std::numeric_limits<std::int64_t>::max()}; }

[[nodiscard]] QuicTime pto_duration(const QuicConnection &connection, QuicEncryptionLevel level) noexcept {
    return quic_pto(connection.rtt(), connection.peer_transport().params.max_ack_delay,
                    level == QuicEncryptionLevel::Application, connection.state() == QuicConnectionState::Established);
}

[[nodiscard]] QuicTime pto_backoff(QuicTime base, std::uint32_t count) noexcept {
    if (base <= QuicTime{0}) {
        return QuicTime{0};
    }

    std::int64_t value = base.count();
    constexpr std::int64_t kMax = std::numeric_limits<std::int64_t>::max();
    while (count-- != 0) {
        if (value > kMax / 2) {
            return QuicTime{kMax};
        }
        value *= 2;
    }
    return QuicTime{value};
}

[[nodiscard]] bool should_retransmit_lost_frame(const QuicConnection &connection,
                                                const QuicOutputFrame &frame) noexcept {
    switch (frame.type) {
        case QuicFrameType::DataBlocked:
            return connection.should_retransmit_data_blocked(frame.u.data_blocked.limit);
        case QuicFrameType::StreamDataBlocked:
            return connection.should_retransmit_stream_data_blocked(frame.u.stream_data_blocked.id,
                                                                    frame.u.stream_data_blocked.limit);
        case QuicFrameType::MaxStreamsBidi:
            return connection.should_retransmit_max_streams(QuicStreamType::Bidirectional, frame.u.max_streams.limit);
        case QuicFrameType::MaxStreamsUni:
            return connection.should_retransmit_max_streams(QuicStreamType::Unidirectional, frame.u.max_streams.limit);
        case QuicFrameType::StreamsBlockedBidi:
            return connection.should_retransmit_streams_blocked(QuicStreamType::Bidirectional,
                                                                frame.u.streams_blocked.limit);
        case QuicFrameType::StreamsBlockedUni:
            return connection.should_retransmit_streams_blocked(QuicStreamType::Unidirectional,
                                                                frame.u.streams_blocked.limit);
        case QuicFrameType::NewConnectionId:
            return connection.should_retransmit_new_connection_id(frame.u.new_connection_id.sequence_number);
        case QuicFrameType::RetireConnectionId:
            return connection.should_retransmit_retire_connection_id(frame.u.retire_connection_id.sequence_number);
        default:
            return quic_output_frame_retransmittable_on_loss(frame.type);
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

void record_ecn_probe_lost(QuicConnection &connection, const QuicOutputFrame &frame) noexcept {
    if (!frame.packet_ecn_validation_probe || frame.packet_len == 0) {
        return;
    }

    QuicPath *path = find_path_by_seqnum(connection, frame.packet_path_seqnum);
    if (path == nullptr || path->ecn_state != QuicEcnState::Testing) {
        return;
    }

    if (path->ecn_validation_lost != UINT32_MAX) {
        ++path->ecn_validation_lost;
    }
    if (path->ecn_validation_acked == 0 && path->ecn_validation_sent != 0 &&
        path->ecn_validation_lost >= path->ecn_validation_sent) {
        path->ecn_state = QuicEcnState::Failed;
    }
}

} // namespace

QuicTime quic_oldest_sent_time(QuicConnection &connection) noexcept {
    QuicTime oldest = QuicTime::max();
    for (QuicEncryptionLevel level: kLossLevels) {
        QuicOutputFrame *frame = connection.packet_number_space(level).sent_frames.front();
        if (frame != nullptr && frame->send_time < oldest) {
            oldest = frame->send_time;
        }
    }
    return oldest == QuicTime::max() ? QuicTime{0} : oldest;
}

common::IoResult<QuicLossRecoveryResult> quic_detect_lost(QuicConnection &connection, QuicTime now,
                                                          const QuicLossAckStat *stat) noexcept {
    QuicLossRecoveryResult result{};
    const QuicTime threshold = quic_loss_time_threshold(connection.rtt());
    std::uint32_t lost_count = 0;
    QuicTime oldest_lost{0};
    QuicTime newest_lost{0};

    for (QuicEncryptionLevel level: kLossLevels) {
        QuicPacketNumberSpace &space = connection.packet_number_space(level);
        if (space.largest_acked_packet_number == kUnsetPacketNumber) {
            continue;
        }

        QuicOutputFrame *front = space.sent_frames.front();
        if (front == nullptr) {
            continue;
        }
        const std::uint64_t packet_threshold =
                quic_loss_packet_threshold(space.next_packet_number, front->packet_number);

        while ((front = space.sent_frames.front()) != nullptr) {
            if (front->packet_number > space.largest_acked_packet_number) {
                break;
            }

            const bool time_lost = front->send_time + threshold <= now;
            const bool packet_lost = space.largest_acked_packet_number - front->packet_number >= packet_threshold;
            if (!time_lost && !packet_lost) {
                break;
            }

            if (front->send_time > connection.rtt().first_rtt) {
                if (lost_count == 0 || front->send_time < oldest_lost) {
                    oldest_lost = front->send_time;
                }
                if (lost_count == 0 || front->send_time > newest_lost) {
                    newest_lost = front->send_time;
                }
                ++lost_count;
            }

            if (front->packet_len != 0) {
                record_ecn_probe_lost(connection, *front);
#if FIBER_ENABLE_QLOG
                const QuicTime prev_recovery_start = connection.congestion().recovery_start;
                if (QuicQlogTrace *qlog = connection.qlog()) {
                    QuicPacketType pkt_type = QuicPacketType::Short;
                    if (level == QuicEncryptionLevel::Initial) {
                        pkt_type = QuicPacketType::Initial;
                    } else if (level == QuicEncryptionLevel::Handshake) {
                        pkt_type = QuicPacketType::Handshake;
                    } else if (front->zero_rtt) {
                        pkt_type = QuicPacketType::ZeroRtt;
                    }
                    (void) qlog->emit_packet_lost(connection.loop().now(), pkt_type, front->packet_number,
                                                  time_lost ? QuicQlogLossTrigger::TimeThreshold
                                                            : QuicQlogLossTrigger::ReorderingThreshold);
                }
#endif
                const bool unblocked =
                        quic_congestion_on_loss(connection.congestion(),
                                                QuicLossSample{.packet_len = front->packet_len,
                                                               .packet_number = front->packet_number,
                                                               .send_time = front->send_time,
                                                               .ignore_loss = front->ignore_loss},
                                                connection.reset_packet_number(), now, connection.congestion().mtu);
                result.unblocked = result.unblocked || unblocked;
#if FIBER_ENABLE_QLOG
                if (connection.congestion().recovery_start != prev_recovery_start) {
                    if (QuicQlogTrace *qlog = connection.qlog()) {
                        (void) qlog->maybe_emit_congestion_state(connection.loop().now(),
                                                                 QuicQlogCongestionState::Recovery, "packet_lost");
                    }
                }
#endif
            }

            (void) space.sent_frames.pop_front();

            if ((front->type == QuicFrameType::Ack || front->type == QuicFrameType::AckEcn) &&
                level == QuicEncryptionLevel::Application) {
                space.send_ack_count = kQuicMaxAckGap;
                space.send_ack = true;
                result.force_send = true;
            }

            front->packet_number = 0;
            front->packet_len = 0;
            front->send_time = QuicTime{0};
            front->packet_ack_eliciting = false;
            if (front->type == QuicFrameType::Stream) {
                auto failed = connection.on_stream_send_failed(front->u.stream.stream_id,
                                                               static_cast<std::size_t>(front->u.stream.offset),
                                                               front->u.stream.length, front->u.stream.fin);
                if (!failed) {
                    return std::unexpected(failed.error());
                }
                space.release_frame(*front);
                result.lost_frames = true;
                continue;
            }
            if (should_retransmit_lost_frame(connection, *front)) {
                space.pending_frames.push_back(*front);
                result.lost_frames = true;
            } else {
                space.release_frame(*front);
            }
        }
    }

    if (stat != nullptr && lost_count >= 2 && stat->oldest != QuicTime::max() &&
        (stat->newest < oldest_lost || stat->oldest > newest_lost) &&
        newest_lost - oldest_lost > quic_persistent_congestion_duration(
                                            connection.rtt(), connection.peer_transport().params.max_ack_delay)) {
        quic_congestion_on_persistent_congestion(connection.congestion(), quic_oldest_sent_time(connection),
                                                 connection.congestion().mtu);
#if FIBER_ENABLE_QLOG
        if (QuicQlogTrace *qlog = connection.qlog()) {
            (void) qlog->maybe_emit_congestion_state(
                    connection.loop().now(), QuicQlogCongestionState::PersistentCongestion, "persistent_congestion");
        }
#endif
    }

#if FIBER_ENABLE_QLOG
    if (result.lost_frames) {
        if (QuicQlogTrace *qlog = connection.qlog()) {
            (void) qlog->maybe_emit_recovery_metrics(connection.loop().now(), connection.rtt(), connection.congestion(),
                                                     connection.pacer(), connection.pto_count());
        }
    }
#endif
    return result;
}

QuicLossDetectionTimer quic_loss_detection_timer(const QuicConnection &connection, QuicTime now,
                                                 std::uint32_t pto_count) noexcept {
    QuicTime lost_delay = max_time();
    QuicTime pto_delay = max_time();
#if FIBER_ENABLE_QLOG
    QuicEncryptionLevel lost_level = QuicEncryptionLevel::Application;
    QuicEncryptionLevel pto_level = QuicEncryptionLevel::Application;
#endif
    bool has_lost = false;
    bool has_pto = false;

    // Anti-deadlock handshake PTO: a client whose handshake is not confirmed and
    // that has nothing in flight in the Handshake space (its Finished is blocked
    // on an incomplete server flight) would otherwise never arm a timer and
    // never send a probe. An amplification-limited server then has no received
    // bytes to grow its 3x budget and the handshake deadlocks. Anchor the PTO at
    // the last packet received in that space: an incoming flight keeps pushing
    // the probe out, silence lets it fire.
    if (connection.role() == QuicConnectionRole::Client && !connection.handshake_confirmed() &&
        connection.crypto().handshake_write().ready() &&
        connection.packet_number_space(QuicEncryptionLevel::Handshake).sent_frames.empty()) {
        const QuicPacketNumberSpace &space = connection.packet_number_space(QuicEncryptionLevel::Handshake);
        if (space.largest_received_time > QuicTime{0}) {
            QuicTime wait = space.largest_received_time +
                            pto_backoff(pto_duration(connection, QuicEncryptionLevel::Handshake), pto_count) - now;
            if (wait < QuicTime{0}) {
                wait = QuicTime{0};
            }
            if (!has_pto || wait < pto_delay) {
                pto_delay = wait;
                has_pto = true;
            }
        }
    }

    for (QuicEncryptionLevel level: kLossLevels) {
        const QuicPacketNumberSpace &space = connection.packet_number_space(level);
        if (space.sent_frames.empty()) {
            continue;
        }

        if (space.largest_acked_packet_number != kUnsetPacketNumber) {
            const QuicOutputFrame *front = space.sent_frames.front();
            QuicTime wait = front->send_time + quic_loss_time_threshold(connection.rtt()) - now;

            if (front->packet_number <= space.largest_acked_packet_number) {
                const std::uint64_t packet_threshold =
                        quic_loss_packet_threshold(space.next_packet_number, front->packet_number);

                if (wait < QuicTime{0} ||
                    space.largest_acked_packet_number - front->packet_number >= packet_threshold) {
                    wait = QuicTime{0};
                }

                if (!has_lost || wait < lost_delay) {
                    lost_delay = wait;
#if FIBER_ENABLE_QLOG
                    lost_level = level;
#endif
                    has_lost = true;
                }
            }
        }

        const QuicOutputFrame *back = space.sent_frames.back();
        QuicTime wait = back->send_time + pto_backoff(pto_duration(connection, level), pto_count) - now;
        if (wait < QuicTime{0}) {
            wait = QuicTime{0};
        }
        if (!has_pto || wait < pto_delay) {
            pto_delay = wait;
#if FIBER_ENABLE_QLOG
            pto_level = level;
#endif
            has_pto = true;
        }
    }

    if (has_lost) {
#if FIBER_ENABLE_QLOG
        return {.mode = QuicLossTimerMode::Lost, .level = lost_level, .delay = lost_delay};
#else
        return {.mode = QuicLossTimerMode::Lost, .delay = lost_delay};
#endif
    }
    if (has_pto) {
#if FIBER_ENABLE_QLOG
        return {.mode = QuicLossTimerMode::Pto, .level = pto_level, .delay = pto_delay};
#else
        return {.mode = QuicLossTimerMode::Pto, .delay = pto_delay};
#endif
    }
    return {};
}

common::IoResult<bool> quic_queue_pto_probe_frames(QuicConnection &connection, QuicTime now,
                                                   std::uint32_t pto_count) noexcept {
    bool queued = false;

    for (QuicEncryptionLevel level: kLossLevels) {
        QuicPacketNumberSpace &space = connection.packet_number_space(level);

        QuicTime pto_wait;
        if (space.sent_frames.empty()) {
            // Anti-deadlock handshake probes, the queueing half of the empty-space
            // PTO armed in quic_loss_detection_timer. Handshake write keys must
            // already be installed: has_level_send_work() does not gate the
            // Handshake level on key readiness, and encoding without keys fails
            // the datagram build.
            if (level != QuicEncryptionLevel::Handshake || connection.role() != QuicConnectionRole::Client ||
                connection.handshake_confirmed() || !connection.crypto().handshake_write().ready() ||
                space.largest_received_time <= QuicTime{0}) {
                continue;
            }
            pto_wait = space.largest_received_time + pto_backoff(pto_duration(connection, level), pto_count) - now;
        } else {
            const QuicOutputFrame *back = space.sent_frames.back();
            pto_wait = back->send_time + pto_backoff(pto_duration(connection, level), pto_count) - now;

            if (back->packet_number <= space.largest_acked_packet_number &&
                space.largest_acked_packet_number != kUnsetPacketNumber) {
                continue;
            }

            if (level != QuicEncryptionLevel::Application && pto_wait <= QuicTime{0}) {
                // RFC 9002 §6.2.2: a PTO probe may carry retransmitted data, and a
                // handshake probe SHOULD. Retransmit the unacknowledged CRYPTO of
                // the space as the probe — the same pop-and-requeue mechanics loss
                // detection uses — so a second ClientHello or flight copy goes out
                // under a long RTT before the first ACK can possibly arrive
                // (kInitialRtt puts the first PTO below one RTT). The original
                // packets stay valid: duplicate CRYPTO is deduplicated by the
                // receiver's reassembler, and the ACK of the old packet number
                // simply finds nothing left to erase.
                bool requeued_crypto = false;
                QuicOutputFrame *frame = space.sent_frames.front();
                while (frame != nullptr) {
                    QuicOutputFrame *next = space.sent_frames.next_of(*frame);
                    if (frame->type == QuicFrameType::Crypto &&
                        (space.largest_acked_packet_number == kUnsetPacketNumber ||
                         frame->packet_number > space.largest_acked_packet_number)) {
                        space.sent_frames.erase(*frame);
                        // The erased packet number leaves the tracked
                        // unacknowledged set — an ACK for it finds nothing
                        // left to erase — so its in-flight bytes must be
                        // released here, before the fields are zeroed; the
                        // retransmission is charged again on commit.
                        quic_congestion_on_packet_discarded(connection.congestion(), frame->packet_number,
                                                            frame->packet_len, connection.reset_packet_number());
                        frame->packet_number = 0;
                        frame->packet_len = 0;
                        frame->send_time = QuicTime{0};
                        frame->packet_ack_eliciting = false;
                        frame->ignore_congestion = true;
                        frame->pto_probe = true;
                        space.pending_frames.push_back(*frame);
                        requeued_crypto = true;
                    }
                    frame = next;
                }
                if (requeued_crypto) {
                    // The retransmitted CRYPTO is itself ack-eliciting, satisfying
                    // the "at least one ack-eliciting packet" requirement; a bare
                    // PING on top would only add bytes.
                    queued = true;
                    continue;
                }
            }
        }

        if (pto_wait > QuicTime{0}) {
            continue;
        }

        for (std::uint8_t i = 0; i < 2; ++i) {
            QuicOutputFrame *frame = space.alloc_frame();
            if (frame == nullptr) {
                return std::unexpected(common::IoErr::NoMem);
            }

            frame->type = QuicFrameType::Ping;
            frame->ignore_congestion = true;
            frame->pto_probe = true;
            space.pending_frames.push_front(*frame);
        }

        queued = true;
    }

    return queued;
}

} // namespace fiber::quic
