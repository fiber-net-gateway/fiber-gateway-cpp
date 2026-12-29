#include "quic/QuicLossRecovery.h"

#include <expected>
#include <limits>

#include <fiber/quic/QuicProtocol.h>
#if FIBER_ENABLE_QLOG
#include <fiber/quic/QuicQlog.h>
#endif

namespace fiber::quic {

namespace {

inline constexpr QuicEncryptionLevel kLossLevels[] = {QuicEncryptionLevel::Initial, QuicEncryptionLevel::Handshake,
                                                      QuicEncryptionLevel::Application};

[[nodiscard]] QuicTime max_time() noexcept { return QuicTime{std::numeric_limits<std::int64_t>::max()}; }

// A PTO arm anchor: the space's own time reference (last received packet,
// oldest in-flight send) clamped forward to the last probe event. Without the
// clamp a stale reference — frozen once the peer goes silent — keeps the
// computed wait at zero, and the timer re-arms at delay 0 and re-fires inside
// the same run_due_timers batch forever: the event loop starves while every
// pass allocates two more PING probe frames (the handshakeloss OOM wedge).
[[nodiscard]] QuicTime pto_anchor(QuicTime reference, QuicTime probe_time) noexcept {
    return reference < probe_time ? probe_time : reference;
}

[[nodiscard]] QuicTime pto_duration(const QuicConnection &connection, QuicEncryptionLevel level) noexcept {
    return quic_pto(connection.rtt(), connection.peer_transport().params.max_ack_delay,
                    level == QuicEncryptionLevel::Application, connection.handshake_confirmed());
}

inline constexpr QuicTime kMaxPtoBackoff{std::chrono::hours{24}};
inline constexpr QuicTime kAbsoluteMaxPtoBackoff{std::chrono::hours{24 * 365}};

[[nodiscard]] QuicTime pto_backoff(QuicTime base, std::uint32_t count) noexcept {
    if (base <= QuicTime{0}) {
        return QuicTime{0};
    }

    const std::int64_t raw = static_cast<std::int64_t>(base.count());
    // chrono::milliseconds::rep is `long long` under libc++ but `long` under
    // libstdc++, so the extremum templates cannot deduce a common type with
    // std::int64_t; the explicit argument lets both convert implicitly.
    const std::int64_t limit =
            std::min<std::int64_t>(std::max<std::int64_t>(raw, kMaxPtoBackoff.count()), kAbsoluteMaxPtoBackoff.count());
    if (raw >= limit || count >= 63U) {
        return QuicTime{limit};
    }
    const std::uint64_t u_raw = static_cast<std::uint64_t>(raw);
    const std::uint64_t u_limit = static_cast<std::uint64_t>(limit);
    if (u_raw > (u_limit >> count)) {
        return QuicTime{limit};
    }
    return QuicTime{static_cast<std::int64_t>(u_raw << count)};
}

[[nodiscard]] QuicTime compute_remaining_wait(QuicTime anchor, QuicTime interval, QuicTime now) noexcept {
    if (interval <= QuicTime{0}) {
        return QuicTime{0};
    }
    if (now >= anchor) {
        const std::int64_t elapsed = (now - anchor).count();
        return elapsed >= interval.count() ? QuicTime{0} : QuicTime{interval.count() - elapsed};
    }
    const std::int64_t ahead = (anchor - now).count();
    if (ahead > std::numeric_limits<std::int64_t>::max() - interval.count()) {
        return max_time();
    }
    return QuicTime{ahead + interval.count()};
}

// RFC 9002 Appendix A.8 (GetPtoTimeAndSpace): the anti-deadlock PTO applies
// while the endpoint has no ack-eliciting packets in flight. Non-ack-eliciting
// frames (an ACK we owe nothing for) do not count — they are neither lost nor
// probed.
[[nodiscard]] bool space_has_ack_eliciting_in_flight(const QuicPacketNumberSpace *space) noexcept {
    return space != nullptr && !space->sent_packets.empty();
}

// RFC 9002 §6.2.2.1: a client that has not had its handshake confirmed and has
// no acknowledgment for any Handshake packet must keep the PTO timer armed even
// with nothing in flight.
[[nodiscard]] bool client_handshake_quiescent(const QuicConnection &connection) noexcept {
    return connection.role() == QuicConnectionRole::Client && !connection.handshake_confirmed() &&
           !space_has_ack_eliciting_in_flight(connection.find_packet_number_space(QuicEncryptionLevel::Initial)) &&
           !space_has_ack_eliciting_in_flight(connection.find_packet_number_space(QuicEncryptionLevel::Handshake));
}

// The space the anti-deadlock probe goes out in: the Handshake space once its
// write keys are installed (a Handshake packet proves address ownership to the
// server), else the Initial space — the only other one with keys, whose padded
// datagrams also feed a blocked server's anti-amplification budget.
[[nodiscard]] QuicEncryptionLevel anti_deadlock_probe_level(const QuicConnection &connection) noexcept {
    return connection.handshake_write_ready() ? QuicEncryptionLevel::Handshake : QuicEncryptionLevel::Initial;
}

// RFC 9002 §6.2.1 doubles the PTO backoff on every expiry, and that is kept
// uncapped for servers and for the Application space. A client still working
// through the Initial or Handshake space keeps exponential backoff but caps
// the per-round delay at max(base, kClientHandshakePtoMaxDelay):
//   - at low RTT (e.g. 1 ms -> 2 ms base) it backs off naturally (2, 4, 8, ...
//     512, 1000 ms) instead of hammering a stalled peer at ~500 pkt/s;
//   - with no RTT sample yet (997 ms base) it stays at ~1 probe/s, so the
//     client's own CHLO/Finished probes still recover against servers that go
//     dormant after a handful of retransmissions (QIR handshakeloss/corruption);
//   - at high RTT (base > cap) the cap yields to base so probes are never more
//     aggressive than a single un-backed-off PTO.
//
// In the quiescent anti-deadlock path (no ack-eliciting frames in flight), the
// base PTO is also floored to kClientAntiDeadlockMinPto: a peer that keeps
// ACKing anti-deadlock PINGs without advancing TLS resets pto_count on every
// ACK, so exponential backoff alone would otherwise ping-pong at 2 ms intervals.
inline constexpr QuicTime kClientHandshakePtoMaxDelay{1000};
inline constexpr QuicTime kClientAntiDeadlockMinPto{200};

[[nodiscard]] QuicTime pto_interval(const QuicConnection &connection, QuicEncryptionLevel level,
                                    std::uint32_t pto_count, bool anti_deadlock = false) noexcept {
    QuicTime base = pto_duration(connection, level);
    if (anti_deadlock && base < kClientAntiDeadlockMinPto) {
        base = kClientAntiDeadlockMinPto;
    }
    const QuicTime backed_off = pto_backoff(base, pto_count);
    if (connection.role() == QuicConnectionRole::Client && level != QuicEncryptionLevel::Application) {
        const QuicTime cap = base > kClientHandshakePtoMaxDelay ? base : kClientHandshakePtoMaxDelay;
        return backed_off > cap ? cap : backed_off;
    }
    return backed_off;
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

void record_ecn_probe_lost(QuicConnection &connection, const QuicSentPacket &packet) noexcept {
    if (!packet.is_ecn_validation_probe() || packet.packet_len == 0) {
        return;
    }

    QuicPath *path = find_path_by_seqnum(connection, packet.path_seqnum);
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
        QuicPacketNumberSpace *space = connection.find_packet_number_space(level);
        if (space == nullptr) {
            continue;
        }
        const QuicSentPacket *pkt = space->sent_packets.front();
        if (pkt != nullptr && pkt->send_time < oldest) {
            oldest = pkt->send_time;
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
        QuicPacketNumberSpace *space_ptr = connection.find_packet_number_space(level);
        if (space_ptr == nullptr) {
            continue;
        }
        QuicPacketNumberSpace &space = *space_ptr;
        if (space.largest_acked_packet_number == kUnsetPacketNumber) {
            continue;
        }

        const QuicSentPacket *front = nullptr;
        while ((front = space.sent_packets.front()) != nullptr) {
            if (front->packet_number > space.largest_acked_packet_number) {
                break;
            }

            const std::uint64_t packet_threshold =
                    quic_loss_packet_threshold(space.next_packet_number, front->packet_number);
            const bool time_lost = now >= front->send_time && (now - front->send_time) >= threshold;
            const bool packet_lost = space.largest_acked_packet_number - front->packet_number >= packet_threshold;
            if (!time_lost && !packet_lost) {
                break;
            }

            QuicSentPacket lost_pkt{};
            (void) space.sent_packets.pop_front(lost_pkt);

            if (lost_pkt.send_time > connection.rtt().first_rtt) {
                if (lost_count == 0 || lost_pkt.send_time < oldest_lost) {
                    oldest_lost = lost_pkt.send_time;
                }
                if (lost_count == 0 || lost_pkt.send_time > newest_lost) {
                    newest_lost = lost_pkt.send_time;
                }
                ++lost_count;
            }

            if (lost_pkt.packet_len != 0) {
                record_ecn_probe_lost(connection, lost_pkt);
#if FIBER_ENABLE_QLOG
                const QuicTime prev_recovery_start = connection.congestion().recovery_start;
                if (QuicQlogTrace *qlog = connection.qlog()) {
                    QuicPacketType pkt_type = QuicPacketType::Short;
                    if (level == QuicEncryptionLevel::Initial) {
                        pkt_type = QuicPacketType::Initial;
                    } else if (level == QuicEncryptionLevel::Handshake) {
                        pkt_type = QuicPacketType::Handshake;
                    } else if (lost_pkt.is_zero_rtt()) {
                        pkt_type = QuicPacketType::ZeroRtt;
                    }
                    (void) qlog->emit_packet_lost(connection.loop().now(), pkt_type, lost_pkt.packet_number,
                                                  time_lost ? QuicQlogLossTrigger::TimeThreshold
                                                            : QuicQlogLossTrigger::ReorderingThreshold);
                }
#endif
                const bool unblocked =
                        quic_congestion_on_loss(connection.congestion(),
                                                QuicLossSample{.packet_len = lost_pkt.packet_len,
                                                               .packet_number = lost_pkt.packet_number,
                                                               .send_time = lost_pkt.send_time,
                                                               .ignore_loss = lost_pkt.is_ignore_loss()},
                                                space.reset_packet_number, now, connection.congestion().mtu);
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

            if (lost_pkt.has_ack() && level == QuicEncryptionLevel::Application &&
                space.largest_range != kUnsetPacketNumber) {
                space.send_ack_count = kQuicMaxAckGap;
                space.send_ack = true;
                result.force_send = true;
            }

            if (lost_pkt.has_stream()) {
                auto failed = connection.on_stream_send_failed(lost_pkt.stream_id,
                                                               static_cast<std::size_t>(lost_pkt.stream_offset),
                                                               lost_pkt.stream_length, lost_pkt.stream_fin());
                if (!failed) {
                    space.release_sidecar(lost_pkt.sidecar);
                    return std::unexpected(failed.error());
                }
                result.lost_frames = true;
            }

            while (QuicOutputFrame *frame = lost_pkt.sidecar.pop_front()) {
                if (frame->type == QuicFrameType::Stream) {
                    auto failed = connection.on_stream_send_failed(frame->u.stream.stream_id,
                                                                   static_cast<std::size_t>(frame->u.stream.offset),
                                                                   frame->u.stream.length, frame->u.stream.fin);
                    space.release_frame(*frame);
                    if (!failed) {
                        space.release_sidecar(lost_pkt.sidecar);
                        return std::unexpected(failed.error());
                    }
                    result.lost_frames = true;
                    continue;
                }
                if (should_retransmit_lost_frame(connection, *frame)) {
                    space.pending_frames.push_back(*frame);
                    result.lost_frames = true;
                } else {
                    space.release_frame(*frame);
                }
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
    const QuicTime loss_threshold = quic_loss_time_threshold(connection.rtt());
    const bool handshake_confirmed = connection.handshake_confirmed();
    QuicTime lost_delay = max_time();
    QuicTime pto_delay = max_time();
#if FIBER_ENABLE_QLOG
    QuicEncryptionLevel lost_level = QuicEncryptionLevel::Application;
    QuicEncryptionLevel pto_level = QuicEncryptionLevel::Application;
#endif
    bool has_lost = false;
    bool has_pto = false;

    for (QuicEncryptionLevel level: kLossLevels) {
        const QuicPacketNumberSpace *space_ptr = connection.find_packet_number_space(level);
        if (space_ptr == nullptr || space_ptr->sent_packets.empty()) {
            continue;
        }
        const QuicPacketNumberSpace &space = *space_ptr;

        if (space.largest_acked_packet_number != kUnsetPacketNumber) {
            const QuicSentPacket *front = space.sent_packets.front();
            if (front->packet_number <= space.largest_acked_packet_number) {
                const std::uint64_t packet_threshold =
                        quic_loss_packet_threshold(space.next_packet_number, front->packet_number);

                QuicTime wait{0};
                if (space.largest_acked_packet_number - front->packet_number < packet_threshold) {
                    wait = compute_remaining_wait(front->send_time, loss_threshold, now);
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

        // RFC 9002 §6.2.1 & Appendix A.8: skip Application Data PTO until the
        // handshake is confirmed, and skip PTO computation altogether once a
        // loss timer is already selected.
        if (!has_lost && (level != QuicEncryptionLevel::Application || handshake_confirmed)) {
            const QuicSentPacket *back = space.sent_packets.back();
            const QuicTime wait = compute_remaining_wait(pto_anchor(back->send_time, space.pto_probe_time),
                                                         pto_interval(connection, level, pto_count), now);
            if (!has_pto || wait < pto_delay) {
                pto_delay = wait;
#if FIBER_ENABLE_QLOG
                pto_level = level;
#endif
                has_pto = true;
            }
        }
    }

    if (has_lost) {
#if FIBER_ENABLE_QLOG
        return {.mode = QuicLossTimerMode::Lost, .level = lost_level, .delay = lost_delay};
#else
        return {.mode = QuicLossTimerMode::Lost, .delay = lost_delay};
#endif
    }

    // Anti-deadlock handshake PTO (RFC 9002 §6.2.2.1 and Appendix A.8): a
    // client whose handshake is not confirmed and that has no ack-eliciting
    // packet in flight must still arm the PTO and keep probing. Two deadlock
    // shapes need it. A server blocked by the anti-amplification limit has no
    // received bytes to grow its 3x budget, and a lossy handshake can leave
    // everything the client sent acknowledged while the flight that carries
    // the ServerHello (or the rest of it) keeps being lost or corrupted —
    // packets the client cannot even decode, so nothing is recorded in the
    // Handshake space either. The per-space arms go quiet in both shapes and
    // the client would wait out the server's backed-off retransmissions
    // passively (the handshakeloss/corruption wedge). Like the RFC's
    // GetPtoTimeAndSpace, the arm restarts from the current time — every
    // re-arm lands a full PTO ahead — and the timer is recomputed on every
    // processed datagram and every ack-eliciting send, so traffic pushes the
    // fire out while silence lets it fire.
    if (client_handshake_quiescent(connection)) {
        const QuicEncryptionLevel probe_level = anti_deadlock_probe_level(connection);
        QuicTime wait = pto_interval(connection, probe_level, pto_count, /*anti_deadlock=*/true);
        if (wait < QuicTime{0}) {
            wait = QuicTime{0};
        }
        if (!has_pto || wait < pto_delay) {
            pto_delay = wait;
#if FIBER_ENABLE_QLOG
            pto_level = probe_level;
#endif
            has_pto = true;
        }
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

    const bool handshake_confirmed = connection.handshake_confirmed();

    for (QuicEncryptionLevel level: kLossLevels) {
        if (level == QuicEncryptionLevel::Application && !handshake_confirmed) {
            continue;
        }
        QuicPacketNumberSpace *space_ptr = connection.find_packet_number_space(level);
        if (space_ptr == nullptr) {
            continue;
        }
        QuicPacketNumberSpace &space = *space_ptr;

        QuicTime pto_wait;
        if (space.sent_packets.empty()) {
            // Anti-deadlock handshake probes, the queueing half of the arm in
            // quic_loss_detection_timer. The timer firing is the only trigger:
            // the arm restarts from the current time, so there is no earlier
            // deadline to recompute — RFC 9002 Appendix A.9 (OnLossDetection
            // Timeout) sends the anti-deadlock probe unconditionally. The
            // probe level follows the arm: the Handshake space once its write
            // keys are installed — has_level_send_work() does not gate the
            // Handshake level on key readiness, and encoding without keys
            // fails the datagram build — else the Initial space, whose
            // datagrams the send path pads to the minimum size (RFC 9000
            // §14.1), which is what feeds an amplification-limited server.
            if (!client_handshake_quiescent(connection) || level != anti_deadlock_probe_level(connection)) {
                continue;
            }
            pto_wait = QuicTime{0};
        } else {
            const QuicSentPacket *back = space.sent_packets.back();
            pto_wait = compute_remaining_wait(pto_anchor(back->send_time, space.pto_probe_time),
                                              pto_interval(connection, level, pto_count), now);

            if (back->packet_number <= space.largest_acked_packet_number &&
                space.largest_acked_packet_number != kUnsetPacketNumber) {
                continue;
            }

            if (level != QuicEncryptionLevel::Application && pto_wait <= QuicTime{0} &&
                space.sent_packets.sidecar_packet_count() != 0) {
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
                QuicSentPacketRing &ring = space.sent_packets;
                const std::uint32_t end = ring.tail_index();
                std::uint32_t pos = ring.head_index();
                while (static_cast<std::int32_t>(end - pos) > 0) {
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
                    if (!slot.is_live() || slot.sidecar.empty() ||
                        (space.largest_acked_packet_number != kUnsetPacketNumber &&
                         slot.packet_number <= space.largest_acked_packet_number)) {
                        ++pos;
                        continue;
                    }
                    bool has_crypto = false;
                    slot.sidecar.for_each([&has_crypto](const QuicOutputFrame &f) noexcept {
                        if (f.type == QuicFrameType::Crypto) {
                            has_crypto = true;
                        }
                    });
                    if (!has_crypto) {
                        ++pos;
                        continue;
                    }

                    const std::uint64_t pn = slot.packet_number;
                    const std::uint16_t pkt_len = slot.packet_len;
                    QuicSidecarFrameList sidecar = ring.retire_at(pos);
                    // The retired packet number leaves the tracked
                    // unacknowledged set — an ACK for it finds nothing left to
                    // erase — so its in-flight bytes must be released here; the
                    // retransmission is charged again on commit.
                    quic_congestion_on_packet_discarded(connection.congestion(), pn, pkt_len,
                                                        space.reset_packet_number);
                    while (QuicOutputFrame *frame = sidecar.pop_front()) {
                        if (frame->type == QuicFrameType::Crypto) {
                            frame->ignore_congestion = true;
                            frame->pto_probe = true;
                            space.pending_frames.push_back(*frame);
                            requeued_crypto = true;
                        } else {
                            space.release_frame(*frame);
                        }
                    }
                    ++pos;
                }
                if (requeued_crypto) {
                    // The retransmitted CRYPTO is itself ack-eliciting, satisfying
                    // the "at least one ack-eliciting packet" requirement; a bare
                    // PING on top would only add bytes.
                    space.pto_probe_time = now;
                    queued = true;
                    continue;
                }
            }
        }

        if (pto_wait > QuicTime{0}) {
            continue;
        }

        // The probe event advances the space's stamp so every PTO arm — the
        // timer's and this queue's, this space's and the empty-space
        // anti-deadlock one — lands a full PTO past this instant. The anchors
        // those arms are otherwise computed from (last received packet,
        // oldest in-flight send) do not advance when the peer is silent, and
        // an arm at delay 0 spins the timer inside one run_due_timers batch.
        space.pto_probe_time = now;

        // A probe batch already sitting in pending_frames satisfies this
        // round: the send path carries it out as the probe, and stacking
        // PINGs behind it would grow the frame pool without bound while the
        // datagram path is stalled.
        bool probe_pending = false;
        for (const QuicOutputFrame *pending = space.pending_frames.front(); pending != nullptr;
             pending = space.pending_frames.next_of(*pending)) {
            if (pending->pto_probe) {
                probe_pending = true;
                break;
            }
        }
        if (probe_pending) {
            queued = true;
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
