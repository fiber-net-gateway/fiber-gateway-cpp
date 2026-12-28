#include <fiber/quic/QuicPacketProcessor.h>

#include <algorithm>
#include <expected>
#include <utility>

#include <fiber/quic/QuicCursor.h>
#include <fiber/quic/QuicPacketNumberSpace.h>
#if FIBER_ENABLE_QLOG
#include <fiber/quic/QuicQlog.h>
#endif
#include "quic/QuicAckHandler.h"
#include "quic/QuicCrypto.h"
#include "quic/QuicPacketCodec.h"
#include "quic/QuicTransportCodec.h"

namespace fiber::quic {

namespace {

[[nodiscard]] bool socket_address_equal(const net::SocketAddress &lhs, const net::SocketAddress &rhs) noexcept {
    return lhs.port() == rhs.port() && lhs.ip() == rhs.ip();
}

[[nodiscard]] bool connection_id_equal(const QuicConnectionId &lhs, const QuicConnectionId &rhs) noexcept {
    if (lhs.size() != rhs.size()) {
        return false;
    }
    if (lhs.empty()) {
        return true;
    }
    return std::equal(lhs.data(), lhs.data() + lhs.size(), rhs.data());
}

[[nodiscard]] common::IoResult<mem::IoBuf> take_or_retain_frame_data(mem::IoBuf &payload, QuicSlice data,
                                                                     bool is_last_frame) noexcept {
    if (data.len == 0) {
        return mem::IoBuf{};
    }
    if (!payload || data.data == nullptr) [[unlikely]] {
        return std::unexpected(common::IoErr::Invalid);
    }

    const auto begin = reinterpret_cast<std::uintptr_t>(payload.readable_data());
    const auto end = begin + payload.readable();
    const auto frame_begin = reinterpret_cast<std::uintptr_t>(data.data);
    if (end < begin || frame_begin < begin || frame_begin > end || data.len > end - frame_begin) [[unlikely]] {
        return std::unexpected(common::IoErr::Invalid);
    }

    const std::size_t offset = static_cast<std::size_t>(frame_begin - begin);
    if (is_last_frame) [[likely]] {
        const std::size_t tail = payload.readable() - (offset + data.len);
        payload.consume(offset);
        payload.uncommit(tail);
        return std::move(payload);
    }
    return payload.retain_slice(offset, data.len);
}

[[nodiscard]] bool probing_frame(QuicFrameType type) noexcept {
    return type == QuicFrameType::Padding || type == QuicFrameType::PathChallenge ||
           type == QuicFrameType::PathResponse || type == QuicFrameType::NewConnectionId;
}

struct FrameParseClose {
    QuicErrorCode error = QuicErrorCode::FrameEncodingError;
    std::uint64_t frame_type = 0;
};

[[nodiscard]] FrameParseClose classify_frame_parse_failure(QuicConnectionRole role, QuicEncryptionLevel level,
                                                           const std::uint8_t *frame_data,
                                                           std::size_t frame_len) noexcept {
    QuicReadCursor type_reader(frame_data, frame_len);
    auto type_value = quic_parse_varint(type_reader);
    if (!type_value) {
        return {};
    }

    FrameParseClose close{};
    close.frame_type = *type_value;
    if (*type_value <= kLastFrameType &&
        !quic_frame_allowed_for_receiver(role, level, static_cast<QuicFrameType>(*type_value))) {
        close.error = QuicErrorCode::ProtocolViolation;
    }
    return close;
}

[[nodiscard]] common::IoResult<QuicPath *> bind_datagram_path(QuicConnection &conn,
                                                              const QuicReceivedDatagram &datagram,
                                                              const QuicPacketHeader &packet,
                                                              std::size_t received_len) noexcept {
    if (QuicPath *path = conn.find_path(datagram.peer, datagram.local)) {
        conn.record_path_received(*path, received_len);
        return path;
    }

    if (conn.role() == QuicConnectionRole::Client) {
        QuicPath *active = conn.active_path();
        if (active == nullptr) {
            return std::unexpected(common::IoErr::Invalid);
        }
        if (active->remote.port() == 0) {
            active->remote = datagram.peer;
        } else if (!socket_address_equal(active->remote, datagram.peer)) {
            return std::unexpected(common::IoErr::Invalid);
        }
        if (active->local.ip().is_unspecified()) {
            active->local = datagram.local;
            conn.record_path_received(*active, received_len);
            return active;
        }
    }

    // The datagram carries a 4-tuple no path has yet; binding it here is safe
    // because callers run this after AEAD authentication succeeded, so the
    // packet is from the real peer (RFC 9000 section 9: migration traffic is
    // ordinary packets with fresh packet numbers from a new address). The
    // unvalidated path stays under the anti-amplification send limit, so a
    // new path cannot be used to amplify.
    if (QuicPath *probe = conn.find_path(QuicPathTag::Probe)) {
        conn.free_path(*probe);
    }

    QuicConnectionId remote_connection_id = packet.scid;
    if (remote_connection_id.empty()) {
        if (QuicPath *active = conn.active_path()) {
            remote_connection_id = active->remote_connection_id;
        }
    }

    QuicPath *path = conn.create_path(datagram.peer, datagram.local, remote_connection_id, QuicPathTag::Probe);
    if (path == nullptr) {
        return std::unexpected(common::IoErr::NoMem);
    }
    conn.record_path_received(*path, received_len);
    return path;
}

void discard_frame_queue(QuicConnection &conn, QuicPacketNumberSpace &space, QuicOutputFrameList &queue) noexcept {
    (void) conn;
    while (QuicOutputFrame *frame = queue.pop_front()) {
        space.release_frame(*frame);
    }
}

void discard_packet_number_space(QuicConnection &conn, QuicEncryptionLevel level) noexcept {
    if (QuicPacketNumberSpace *space = conn.find_packet_number_space(level); space != nullptr) {
        conn.reset_pto_count();
        discard_frame_queue(conn, *space, space->pending_frames);
        // The peer drops this space's keys with the discard, so packets still
        // in sent_packets can never be acknowledged or declared lost. Release
        // their in-flight bytes here: leaving them counted pins in_flight at the
        // pre-discard value while the window only shrinks, eventually blocking
        // every congestion-controlled send for the rest of the connection's life.
        QuicSentPacket pkt{};
        while (space->sent_packets.pop_front(pkt)) {
            quic_congestion_on_packet_discarded(conn.congestion(), pkt.packet_number, pkt.packet_len,
                                                space->reset_packet_number);
            space->release_sidecar(pkt.sidecar);
        }
        space->sent_packets.clear_and_release();
        space->clear_pure_sent_acks();
        if (space->ack_frame.hook.linked()) {
            space->pending_frames.erase(space->ack_frame);
        }
        space->ack_frame.reset();
        space->send_ack = false;
        space->send_ack_count = 0;
        space->pending_ack = kUnsetPacketNumber;
        space->largest_acked_packet_number = kUnsetPacketNumber;
        space->largest_range = kUnsetPacketNumber;
        space->ack_range_count = 0;
        space->pto_probe_time = QuicTime{0};
        space->crypto_recv.clear();
    }

#if FIBER_ENABLE_QLOG
    const bool had_keys =
            (level == QuicEncryptionLevel::Initial && !conn.initial_discarded()) ||
            (level == QuicEncryptionLevel::Handshake && (conn.handshake_read_ready() || conn.handshake_write_ready()));
#endif
    conn.mark_packet_number_space_discarded(level);
    conn.discard_encryption_level(level);
#if FIBER_ENABLE_QLOG
    if (had_keys) {
        if (QuicQlogTrace *qlog = conn.qlog()) {
            const auto now = conn.loop().now();
            if (level == QuicEncryptionLevel::Initial) {
                (void) qlog->emit_key_discarded(now, QuicQlogKeyType::ClientInitialSecret, 0, QuicQlogKeyTrigger::Tls);
                (void) qlog->emit_key_discarded(now, QuicQlogKeyType::ServerInitialSecret, 0, QuicQlogKeyTrigger::Tls);
            } else if (level == QuicEncryptionLevel::Handshake) {
                (void) qlog->emit_key_discarded(now, QuicQlogKeyType::ClientHandshakeSecret, 0,
                                                QuicQlogKeyTrigger::Tls);
                (void) qlog->emit_key_discarded(now, QuicQlogKeyType::ServerHandshakeSecret, 0,
                                                QuicQlogKeyTrigger::Tls);
            }
        }
    }
#endif
}

[[nodiscard]] common::IoResult<void> queue_handshake_done(QuicConnection &conn) noexcept {
    if (conn.role() != QuicConnectionRole::Server) {
        return {};
    }

    QuicPacketNumberSpace &space = conn.application_space();
    QuicOutputFrame *frame = space.alloc_frame();
    if (frame == nullptr) {
        return std::unexpected(common::IoErr::NoMem);
    }
    frame->type = QuicFrameType::HandshakeDone;
    space.pending_frames.push_back(*frame);
    return {};
}

[[nodiscard]] common::IoResult<void> provide_crypto_data(QuicConnection &conn, QuicEncryptionLevel level,
                                                         std::uint64_t offset, mem::IoBuf &&data) noexcept {
    if (!conn.tls().initialized()) {
        return {};
    }

    QuicPacketNumberSpace *space = conn.find_packet_number_space(level);
    if (space == nullptr) {
        return std::unexpected(common::IoErr::NotFound);
    }
    auto inserted = space->crypto_recv.insert(offset, std::move(data));
    if (!inserted) {
        if (inserted.error() == common::IoErr::MessageTooLarge) {
            conn.close(QuicErrorCode::CryptoBufferExceeded);
        }
        return std::unexpected(inserted.error());
    }

    mem::IoBufChain contiguous;
    auto taken = space->crypto_recv.take_contiguous(contiguous);
    if (!taken) {
        return std::unexpected(taken.error());
    }

    if (contiguous.readable_bytes() == 0) {
        return {};
    }
    return conn.tls().provide_crypto_data(level, contiguous);
}

[[nodiscard]] common::IoResult<bool> handle_crypto_frame(QuicConnection &conn, QuicEncryptionLevel level,
                                                         const QuicInputFrame &frame, mem::IoBuf &&data,
                                                         bool &handshake_confirmed) noexcept {
    auto provided = provide_crypto_data(conn, level, frame.u.crypto.offset, std::move(data));
    if (!provided) {
        return std::unexpected(provided.error());
    }

    if (!conn.tls().initialized()) {
        return false;
    }

    auto driven = conn.tls().drive_handshake();
    if (!driven && driven.error() != common::IoErr::WouldBlock) {
        if (!conn.terminal_closing()) {
            conn.close(QuicErrorCode::InternalError);
        }
        return std::unexpected(driven.error());
    }

    if (conn.tls().handshake_done() && conn.state() != QuicConnectionState::Established) {
        auto established = conn.mark_established();
        if (!established) {
            return std::unexpected(established.error());
        }
        if (conn.role() == QuicConnectionRole::Server) {
            auto queued = queue_handshake_done(conn);
            if (!queued) {
                return std::unexpected(queued.error());
            }
            discard_packet_number_space(conn, QuicEncryptionLevel::Handshake);
        }
        // RFC 9001 §6.5 — advance the read secret in place for forward secrecy
        // without eagerly allocating the 592 B next-epoch AEAD context; RX
        // materializes and caches next_read_key_ lazily on the first flipped
        // key_phase packet, and TX rotates on demand during promotion.
        if (conn.app_crypto().read_ready() && conn.app_crypto().write_ready()) {
            auto advanced = quic_advance_next_read_secret(conn.app_crypto(), conn.version_spec());
            if (!advanced) {
                return std::unexpected(advanced.error());
            }
        }
        if (conn.role() == QuicConnectionRole::Server) {
            conn.confirm_handshake();
            handshake_confirmed = true;
        }
        return true;
    }

    auto has_pending = [&conn](QuicEncryptionLevel check_level) noexcept {
        const QuicPacketNumberSpace *space = conn.find_packet_number_space(check_level);
        return space != nullptr && !space->pending_frames.empty();
    };
    return has_pending(level) || has_pending(QuicEncryptionLevel::Handshake) ||
           !conn.application_space().pending_frames.empty();
}

[[nodiscard]] common::IoResult<void> handle_ack_eliciting_packet(QuicPacketNumberSpace &space,
                                                                 const QuicPacketHeader &packet,
                                                                 const QuicReceivedDatagram &datagram,
                                                                 std::uint64_t previous_largest_received,
                                                                 bool ack_eliciting) noexcept {
    if (!ack_eliciting) {
        return {};
    }

    const QuicTime now = quic_time_ms(datagram.received_at);
    quic_record_ack_eliciting_received(space, packet.packet_number, now, previous_largest_received);
    return {};
}

[[nodiscard]] bool is_live_path(const QuicPath *path, std::uint64_t seqnum) noexcept {
    return path != nullptr && path->allocated && path->seqnum == seqnum;
}

void sanitize_result_paths(QuicPacketProcessResult &result) noexcept {
    if (!is_live_path(result.path, result.path_seqnum)) {
        result.path = nullptr;
        result.path_seqnum = 0;
    }
    if (!is_live_path(result.validated_path, result.validated_path_seqnum)) {
        result.validated_path = nullptr;
        result.validated_path_seqnum = 0;
        result.path_validated = false;
    }
}

[[nodiscard]] common::IoResult<QuicPacketProcessResult>
process_decoded_packet(QuicConnection &conn, const QuicReceivedDatagram &datagram, const QuicPacketHeader &packet,
                       mem::IoBuf &decoded_payload, QuicReadKeyEpoch read_epoch, std::size_t received_len,
                       std::uint64_t previous_largest_received) noexcept {
    QuicPacketNumberSpace *space_ptr = conn.find_packet_number_space(packet.level);
    if (space_ptr == nullptr) {
        return std::unexpected(common::IoErr::NotFound);
    }
    QuicPacketNumberSpace &space = *space_ptr;

    auto bound_path = bind_datagram_path(conn, datagram, packet, received_len);
    if (!bound_path) {
        return std::unexpected(bound_path.error());
    }

    QuicPacketProcessResult result{};
    result.path = *bound_path;
    const std::uint64_t bound_path_seqnum = result.path->seqnum;
    result.path_seqnum = bound_path_seqnum;
    auto bound_path_alive = [&]() noexcept -> bool { return is_live_path(result.path, bound_path_seqnum); };
    result.created_path = result.path->tag == QuicPathTag::Probe;
    result.rebound =
            result.created_path && (conn.has_active_local_connection_id(packet.dcid) ||
                                    connection_id_equal(packet.dcid, conn.original_destination_connection_id()));
    result.packet_type = packet.type;
    result.level = packet.level;
    result.packet_number = packet.packet_number;
    result.packet_count = 1;

    // RFC 9000 §10.2.2: in the Closing state, received packets only prompt a
    // CONNECTION_CLOSE frame on the same encryption level. We skip the normal
    // frame dispatch — there is no point processing stream data or flow-control
    // updates when the connection is being torn down. ACK frames are also not
    // processed, matching nginx's behaviour. Rate limiting is handled inside
    // requeue_close_frame (1s interval).
    if (conn.state() == QuicConnectionState::Closing) {
#if FIBER_ENABLE_QLOG
        if (QuicQlogTrace *qlog = conn.qlog()) {
            (void) qlog->emit_packet_received(datagram.received_at, packet.type, packet.packet_number,
                                              packet.packet_len, {});
        }
#endif
        conn.requeue_close_frame(packet.level);
        return result;
    }
    // RFC 9000 §10.2.2: in the Draining state we silently discard packets.
    if (conn.state() == QuicConnectionState::Draining || conn.state() == QuicConnectionState::Closed) {
#if FIBER_ENABLE_QLOG
        if (QuicQlogTrace *qlog = conn.qlog()) {
            (void) qlog->emit_packet_dropped(datagram.received_at, packet.type, packet.packet_len,
                                             QuicQlogPacketDropTrigger::UnexpectedPacket);
        }
#endif
        return result;
    }
    // RFC 9001 §5.7: a server MUST NOT process incoming 1-RTT packets before
    // the TLS handshake is complete, so it cannot acknowledge them either.
    // Dropping here (after AEAD authentication and path binding — the bytes
    // still count toward anti-amplification) is not just conformance: an
    // early ACK would confirm the client's handshake (§4.1.2: an
    // acknowledgement for a 1-RTT packet), forcing the client to discard its
    // Handshake keys (§4.9.2) before this server has the client's Finished.
    // If the datagram carrying the Finished was lost, the client then has no
    // way to retransmit it and both sides deadlock — observed against picoquic
    // under the interop runner's 30% drop scenario. A dropped packet is
    // simply never acknowledged; the peer re-sends its payload under a new
    // packet number, which passes once the handshake completes. 0-RTT
    // (EarlyData) packets are long-header and unaffected. On the server,
    // handshake_confirmed() flips in the same transition that completes the
    // TLS handshake (handle_crypto_frame → mark_established → confirm_handshake),
    // so it is the post-handshake predicate here.
    if (conn.role() == QuicConnectionRole::Server && packet.level == QuicEncryptionLevel::Application &&
        !conn.handshake_confirmed()) {
#if FIBER_ENABLE_QLOG
        if (QuicQlogTrace *qlog = conn.qlog()) {
            (void) qlog->emit_packet_dropped(datagram.received_at, packet.type, packet.packet_len,
                                             QuicQlogPacketDropTrigger::UnexpectedPacket);
        }
#endif
        return result;
    }
    if (packet.level == QuicEncryptionLevel::Application && read_epoch == QuicReadKeyEpoch::Next &&
        !conn.handshake_confirmed()) {
        conn.close(QuicErrorCode::KeyUpdateError);
        return std::unexpected(common::IoErr::Invalid);
    }

    const QuicTime now = quic_time_ms(datagram.received_at);
    bool path_challenged = false;
#if FIBER_ENABLE_QLOG
    QuicQlogTrace *qlog = conn.qlog();
    QuicQlogFrameCollector qlog_frames{};
#endif
    QuicReadCursor payload(decoded_payload.readable_data(), decoded_payload.readable());
    QuicInputFrame frame(QuicInputFrame::NoInit{});
    while (!payload.empty()) {
        const std::uint8_t *frame_data = payload.pos();
        const std::size_t frame_len = payload.remaining();
        auto parsed = quic_parse_frame_for_receiver(conn.role(), packet.level, payload, frame);
        if (!parsed) {
            // Initial payloads were fully prevalidated by quic_decode_packet so
            // this branch is reached only for strongly protected packets in
            // normal operation. The peer authenticated the malformed frame;
            // terminate the connection instead of silently discarding it.
            const FrameParseClose close =
                    classify_frame_parse_failure(conn.role(), packet.level, frame_data, frame_len);
            conn.close(close.error, close.frame_type);
            return std::unexpected(parsed.error());
        }

#if FIBER_ENABLE_QLOG
        if (qlog != nullptr) [[unlikely]] {
            qlog_frames.push_input(frame);
        }
#endif
        ++result.frame_count;
        result.ack_eliciting = result.ack_eliciting || frame.ack_eliciting;
        result.non_probing = result.non_probing || !probing_frame(frame.type);

        switch (frame.type) {
            case QuicFrameType::Ack:
            case QuicFrameType::AckEcn: {
                // An earlier frame of this same packet can retire the packet's own
                // number space: a server drops its Handshake keys the moment the
                // client's Finished completes the handshake, and the client's
                // retransmitted Finished carries its ACK behind the CRYPTO frame
                // (observed with picoquic under loss). That ACK covers packets this
                // endpoint no longer tracks, so it is stale, not a parse failure:
                // failing the packet here skipped everything after the frame loop
                // — the Initial space discard and the path validation — which left
                // the server retransmitting ServerHello in Initial probes and stuck
                // under the anti-amplification limit for the rest of the connection.
                if (conn.find_packet_number_space(packet.level) == nullptr) {
                    break;
                }
                const QuicPeerTransportState &peer = conn.peer_transport();
                auto acked = quic_handle_ack_frame(conn, packet.level, frame, quic_time_ms(datagram.received_at),
                                                   peer.params.ack_delay_exponent, peer.params.max_ack_delay,
                                                   conn.state() == QuicConnectionState::Established);
                if (!acked) {
                    return std::unexpected(acked.error());
                }
                result.processed_ack = true;
                result.send_output = result.send_output || acked->unblocked || acked->lost_frames || acked->force_send;
                break;
            }
            case QuicFrameType::Padding:
            case QuicFrameType::Ping:
                break;
            case QuicFrameType::ConnectionClose:
            case QuicFrameType::ConnectionCloseApp:
#if FIBER_ENABLE_QLOG
                if (qlog != nullptr) [[unlikely]] {
                    (void) qlog->emit_packet_received(datagram.received_at, packet.type, packet.packet_number,
                                                      packet.packet_len, qlog_frames.frames(), qlog_frames.truncated());
                }
#endif
                conn.begin_draining(QuicCloseInfo{
                        .source = QuicCloseSource::PeerConnectionClose,
                        .frame_kind = frame.type == QuicFrameType::ConnectionCloseApp ? QuicCloseFrameKind::Application
                                                                                      : QuicCloseFrameKind::Transport,
                        .error_code = frame.u.close.error_code,
                        .frame_type = frame.u.close.frame_type,
                });
                return result;
            case QuicFrameType::Crypto: {
                auto frame_buf = take_or_retain_frame_data(decoded_payload, frame.data, payload.empty());
                if (!frame_buf) {
                    return std::unexpected(frame_buf.error());
                }
                bool handshake_confirmed = false;
                auto handled =
                        handle_crypto_frame(conn, packet.level, frame, std::move(*frame_buf), handshake_confirmed);
                if (!handled) {
                    return std::unexpected(handled.error());
                }
                result.send_output = result.send_output || *handled;
                result.handshake_confirmed = result.handshake_confirmed || handshake_confirmed;
                break;
            }
            case QuicFrameType::Stream: {
                auto frame_buf = take_or_retain_frame_data(decoded_payload, frame.data, payload.empty());
                if (!frame_buf) {
                    return std::unexpected(frame_buf.error());
                }
                auto received = conn.recv_stream_frame(frame.u.stream, std::move(*frame_buf));
                if (!received) {
                    return std::unexpected(received.error());
                }
                break;
            }
            case QuicFrameType::ResetStream: {
                auto reset = conn.recv_reset_stream_frame(frame.u.reset_stream);
                if (!reset) {
                    return std::unexpected(reset.error());
                }
                break;
            }
            case QuicFrameType::StopSending: {
                auto stopped = conn.recv_stop_sending_frame(frame.u.stop_sending);
                if (!stopped) {
                    return std::unexpected(stopped.error());
                }
                break;
            }
            case QuicFrameType::MaxStreamData: {
                auto updated = conn.recv_max_stream_data_frame(frame.u.max_stream_data);
                if (!updated) {
                    return std::unexpected(updated.error());
                }
                break;
            }
            case QuicFrameType::MaxData: {
                auto updated = conn.recv_max_data_frame(frame.u.max_data);
                if (!updated) {
                    return std::unexpected(updated.error());
                }
                break;
            }
            case QuicFrameType::StreamDataBlocked: {
                auto blocked = conn.recv_stream_data_blocked_frame(frame.u.stream_data_blocked);
                if (!blocked) {
                    return std::unexpected(blocked.error());
                }
                break;
            }
            case QuicFrameType::MaxStreamsBidi:
            case QuicFrameType::MaxStreamsUni: {
                auto updated = conn.recv_max_streams_frame(frame.u.max_streams);
                if (!updated) {
                    return std::unexpected(updated.error());
                }
                break;
            }
            case QuicFrameType::DataBlocked:
                break;
            case QuicFrameType::StreamsBlockedBidi:
            case QuicFrameType::StreamsBlockedUni: {
                auto blocked = conn.recv_streams_blocked_frame(frame.u.streams_blocked);
                if (!blocked) {
                    return std::unexpected(blocked.error());
                }
                break;
            }
            case QuicFrameType::NewToken: {
                auto stored = conn.recv_new_token_frame(frame);
                if (!stored) {
                    conn.close(QuicErrorCode::ProtocolViolation, static_cast<std::uint64_t>(QuicFrameType::NewToken));
                    return std::unexpected(stored.error());
                }
                break;
            }
            case QuicFrameType::Stream1:
            case QuicFrameType::Stream2:
            case QuicFrameType::Stream3:
            case QuicFrameType::Stream4:
            case QuicFrameType::Stream5:
            case QuicFrameType::Stream6:
            case QuicFrameType::Stream7:
                break;
            case QuicFrameType::HandshakeDone:
                conn.confirm_handshake();
                discard_packet_number_space(conn, QuicEncryptionLevel::Handshake);
                result.handshake_confirmed = true;
                break;
            case QuicFrameType::NewConnectionId: {
                auto received = conn.recv_new_connection_id_frame(frame.u.new_connection_id);
                if (!received) {
                    return std::unexpected(received.error());
                }
                result.send_output = result.send_output || *received;
                break;
            }
            case QuicFrameType::RetireConnectionId: {
                auto retired = conn.recv_retire_connection_id_frame(frame.u.retire_connection_id, packet.dcid);
                if (!retired) {
                    return std::unexpected(retired.error());
                }
                result.send_output = result.send_output || *retired;
                break;
            }
            case QuicFrameType::PathChallenge: {
                if (packet.level != QuicEncryptionLevel::Application || path_challenged || !bound_path_alive()) {
                    break;
                }
                path_challenged = true;
                auto handled = conn.recv_path_challenge_frame(*result.path, frame.u.path_challenge);
                if (!handled) {
                    return std::unexpected(handled.error());
                }
                result.send_output = true;
                break;
            }
            case QuicFrameType::PathResponse: {
                if (packet.level != QuicEncryptionLevel::Application) {
                    break;
                }
                auto validated_path = conn.recv_path_response_frame_with_path(frame.u.path_response, now);
                if (!validated_path) {
                    return std::unexpected(validated_path.error());
                }
                if (*validated_path != nullptr) {
                    result.validated_path = *validated_path;
                    result.validated_path_seqnum = (*validated_path)->seqnum;
                    result.path_validated = true;
                    result.send_output = true;
                    auto activated = conn.on_path_validated(**validated_path, now);
                    if (!activated) {
                        return std::unexpected(activated.error());
                    }
                }
                break;
            }
        }
    }

    // Track ACK ranges for this received packet.
    // on_packet_received handles forced ACK creation internally when range
    // overflow or too-old conditions occur (mirrors ngx_quic_ack_packet).
#if FIBER_ENABLE_QLOG
    if (qlog != nullptr) [[unlikely]] {
        (void) qlog->emit_packet_received(datagram.received_at, packet.type, packet.packet_number, packet.packet_len,
                                          qlog_frames.frames(), qlog_frames.truncated());
    }
#endif
    const bool space_active = conn.find_packet_number_space(packet.level) != nullptr;
    if (space_active) {
        space.on_packet_received(packet.packet_number, now, result.ack_eliciting, datagram.ecn);

        auto acked =
                handle_ack_eliciting_packet(space, packet, datagram, previous_largest_received, result.ack_eliciting);
        if (!acked) {
            return std::unexpected(acked.error());
        }
        result.send_ack = space.send_ack;
    }

    if (conn.state() == QuicConnectionState::Init && packet.level == QuicEncryptionLevel::Initial) {
        auto started = conn.start_handshake();
        if (!started) {
            return std::unexpected(started.error());
        }
    }
    if (packet.level == QuicEncryptionLevel::Handshake) {
        discard_packet_number_space(conn, QuicEncryptionLevel::Initial);
        if (bound_path_alive()) {
            result.path->validated = true;
        }
    }

    // RFC 9000 section 9.3: a non-probing packet from a NEW peer address is
    // the migration signal. A Backup-tagged path is one this endpoint
    // deliberately moved away from — after a preferred-address migration the
    // server MUST keep sending non-probing packets from its original address
    // until it observes the client on the preferred one (section 9.6.2), and
    // those packets land on the migrated client's Backup path. Following them
    // would revert the migration and ping-pong between the two addresses.
    if (bound_path_alive() && result.path != conn.active_path() && result.path->tag != QuicPathTag::Backup &&
        result.non_probing && space_active && packet.packet_number == space.largest_received_packet_number) {
        if (packet.level == QuicEncryptionLevel::Application) {
            auto migrated = conn.handle_migration(*result.path, result.rebound, now);
            if (!migrated) {
                return std::unexpected(migrated.error());
            }
            result.send_output = true;
        } else {
            QuicPath *old = conn.active_path();
            if (old != nullptr && !old->validated) {
                conn.free_path(*old);
            }
            if (!conn.set_active_path(*result.path)) {
                return std::unexpected(common::IoErr::Invalid);
            }
        }
    }

    // RFC 9000 §9.6 migration via preferred address (and any first-probe
    // arrival): the client's first packet on a new 4-tuple is usually
    // probing-only (PATH_CHALLENGE), which skips handle_migration above. A
    // server that answers only PATH_RESPONSE never sends its own challenge
    // from the new port, and the peer's migration stalls on an unvalidated
    // path. Start validation immediately for Application-level packets on an
    // unvalidated, non-active path — start_validation is idempotent for a
    // path already Validating, and does nothing for validated paths.
    if (conn.role() == QuicConnectionRole::Server && packet.level == QuicEncryptionLevel::Application &&
        bound_path_alive() && result.path != conn.active_path() && !result.path->validated) {
        auto validating = conn.start_path_validation(*result.path, now);
        if (!validating) {
            return std::unexpected(validating.error());
        }
    }

    // RFC 9001 §6.1 — apply key update only after the packet decoded cleanly
    // (frames parsed, no protocol violations). Doing this last guarantees we
    // never rotate keys for a packet that ends up being rejected.
    if (packet.level == QuicEncryptionLevel::Application && read_epoch == QuicReadKeyEpoch::Next) {
        auto applied = conn.apply_peer_key_update(packet.packet_number);
        if (!applied) {
            return std::unexpected(applied.error());
        }
        result.send_output = true;
    } else if (packet.level == QuicEncryptionLevel::Application) {
        conn.on_application_packet_authenticated(read_epoch, packet.packet_number);
    }
    if (conn.has_handshake_state()) {
        if (packet.level == QuicEncryptionLevel::Application && conn.role() == QuicConnectionRole::Server) {
#if FIBER_ENABLE_QLOG
            const bool had_early = conn.early_read_ready();
#endif
            conn.discard_encryption_level(QuicEncryptionLevel::EarlyData);
#if FIBER_ENABLE_QLOG
            if (had_early && qlog != nullptr) {
                (void) qlog->emit_key_discarded(datagram.received_at, QuicQlogKeyType::Client0RttSecret, 0,
                                                QuicQlogKeyTrigger::Tls);
            }
#endif
        }
        conn.maybe_release_handshake_state();
    }
    sanitize_result_paths(result);
    return result;
}

} // namespace

common::IoResult<QuicReceiveApplyResult>
quic_apply_receive_result(QuicConnection &conn, const QuicPacketProcessResult &result, QuicTime now) noexcept {
    QuicReceiveApplyResult applied{};
    if (result.handshake_confirmed && is_live_path(result.path, result.path_seqnum)) {
        result.path->validated = true;
        applied.handshake_validated_path = result.path;
        if (result.path->state == QuicPathState::Idle && result.path->max_mtu == 0) {
            auto discovered = conn.paths().discover_path_mtu(*result.path, now);
            if (!discovered) {
                return std::unexpected(discovered.error());
            }
        }
    }
    return applied;
}

common::IoResult<QuicPacketProcessResult> quic_process_initial_datagram(QuicConnection &conn,
                                                                        const QuicReceivedDatagram &datagram) noexcept {
    if (conn.role() != QuicConnectionRole::Server || datagram.data == nullptr ||
        datagram.len < kMinInitialDatagramSize) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (conn.closed()) {
        return std::unexpected(common::IoErr::Canceled);
    }

    QuicPacketHeader packet{};
    auto parsed_hdr = quic_parse_packet_header(datagram.data, datagram.len, 0, packet);
    if (!parsed_hdr) {
        return std::unexpected(parsed_hdr.error());
    }
    if (!packet.long_header || packet.type != QuicPacketType::Initial || packet.level != QuicEncryptionLevel::Initial ||
        packet.version != conn.version()) {
        return std::unexpected(common::IoErr::Invalid);
    }

    if (!conn.initial_keys_ready()) {
        auto initialized = conn.init_initial_crypto(packet.dcid);
        if (!initialized) {
            return std::unexpected(initialized.error());
        }
    }

    QuicPacketNumberSpace *space_ptr = conn.find_packet_number_space(packet.level);
    if (space_ptr == nullptr) {
        return std::unexpected(common::IoErr::NotFound);
    }
    auto &space = *space_ptr;
    const std::uint64_t previous_largest_received = space.largest_received_packet_number;

    if (packet.ciphertext_len <= kAeadTagLength) [[unlikely]] {
        return std::unexpected(common::IoErr::Invalid);
    }

    // quic_process_initial_datagram never retains frame slices; decrypt into a
    // stack buffer for normal Initial sizes and borrow the endpoint scratch
    // buffer for oversized datagrams.
    const std::size_t plaintext_needed = packet.ciphertext_len - kAeadTagLength;
    std::uint8_t stack_plaintext[2048];
    mem::IoBuf heap_plaintext{};
    std::uint8_t *plaintext_ptr = stack_plaintext;
    std::size_t plaintext_cap = sizeof(stack_plaintext);
    if (plaintext_needed > sizeof(stack_plaintext)) {
        heap_plaintext = conn.acquire_rx_plaintext_buf(plaintext_needed);
        if (!heap_plaintext) [[unlikely]] {
            return std::unexpected(common::IoErr::NoMem);
        }
        plaintext_ptr = heap_plaintext.writable_data();
        plaintext_cap = heap_plaintext.writable();
    }
    auto opened =
            quic_decrypt_initial_packet(conn, packet, datagram.data, packet.packet_len, plaintext_ptr, plaintext_cap);
    if (!opened) {
        if (heap_plaintext) {
            conn.return_rx_plaintext_buf(std::move(heap_plaintext));
        }
        return std::unexpected(opened.error());
    }

    if (conn.role() == QuicConnectionRole::Server && !conn.tls().initialized()) {
        auto tls_ok = conn.ensure_server_tls();
        if (!tls_ok) {
            if (heap_plaintext) {
                conn.return_rx_plaintext_buf(std::move(heap_plaintext));
            }
            return std::unexpected(tls_ok.error());
        }
    }

    auto bound_path = bind_datagram_path(conn, datagram, packet, datagram.len);
    if (!bound_path) {
        if (heap_plaintext) {
            conn.return_rx_plaintext_buf(std::move(heap_plaintext));
        }
        return std::unexpected(bound_path.error());
    }

    QuicPacketProcessResult result{};
    result.path = *bound_path;
    result.created_path = result.path->tag == QuicPathTag::Probe;
    result.rebound =
            result.created_path && (conn.has_active_local_connection_id(packet.dcid) ||
                                    connection_id_equal(packet.dcid, conn.original_destination_connection_id()));
    result.packet_type = packet.type;
    result.level = packet.level;
    result.packet_number = packet.packet_number;

    QuicReadCursor payload(opened->data, opened->len);
    QuicInputFrame frame(QuicInputFrame::NoInit{});
    while (!payload.empty()) {
        auto parsed =
                quic_parse_frame_for_receiver(QuicConnectionRole::Server, QuicEncryptionLevel::Initial, payload, frame);
        if (!parsed) {
            if (heap_plaintext) {
                conn.return_rx_plaintext_buf(std::move(heap_plaintext));
            }
            return std::unexpected(parsed.error());
        }
        if (frame.type == QuicFrameType::Ack || frame.type == QuicFrameType::AckEcn) {
            auto acked = quic_handle_ack_frame(conn, packet.level, frame, quic_time_ms(datagram.received_at));
            if (!acked) {
                if (heap_plaintext) {
                    conn.return_rx_plaintext_buf(std::move(heap_plaintext));
                }
                return std::unexpected(acked.error());
            }
            result.send_output = result.send_output || acked->unblocked || acked->lost_frames || acked->force_send;
        }
        ++result.frame_count;
        result.ack_eliciting = result.ack_eliciting || frame.ack_eliciting;
        result.non_probing = result.non_probing || !probing_frame(frame.type);
    }

    if (heap_plaintext) {
        conn.return_rx_plaintext_buf(std::move(heap_plaintext));
    }

    if (conn.state() == QuicConnectionState::Init) {
        auto started = conn.start_handshake();
        if (!started) {
            return std::unexpected(started.error());
        }
    }

    if (result.ack_eliciting) {
        const QuicTime now = quic_time_ms(datagram.received_at);
        quic_record_ack_eliciting_received(space, packet.packet_number, now, previous_largest_received);
    }

    // Track ACK ranges for every valid received packet.
    // on_packet_received handles forced ACK creation internally when range
    // overflow or too-old conditions occur (mirrors ngx_quic_ack_packet).
    const QuicTime received_time = quic_time_ms(datagram.received_at);
    space.on_packet_received(packet.packet_number, received_time, result.ack_eliciting, datagram.ecn);
    result.send_ack = space.send_ack;

    if (result.path != conn.active_path() && result.non_probing &&
        packet.packet_number == space.largest_received_packet_number) {
        QuicPath *old = conn.active_path();
        if (old != nullptr && !old->validated) {
            conn.free_path(*old);
        }
        if (!conn.set_active_path(*result.path)) {
            return std::unexpected(common::IoErr::Invalid);
        }
    }

    return result;
}

common::IoResult<QuicPacketProcessResult> quic_process_datagram(QuicConnection &conn,
                                                                const QuicReceivedDatagram &datagram,
                                                                std::uint8_t short_dcid_len) noexcept {
    if (datagram.data == nullptr || datagram.len == 0 || conn.closed()) {
        return std::unexpected(conn.closed() ? common::IoErr::Canceled : common::IoErr::Invalid);
    }

    QuicPacketHeader first_packet{};
    auto parsed = quic_parse_packet_header(datagram.data, datagram.len, short_dcid_len, first_packet);
    if (!parsed) {
        return std::unexpected(parsed.error());
    }
    return quic_process_datagram(conn, datagram, first_packet, short_dcid_len);
}

common::IoResult<QuicPacketProcessResult> quic_process_datagram(QuicConnection &conn,
                                                                const QuicReceivedDatagram &datagram,
                                                                const QuicPacketHeader &first_packet,
                                                                std::uint8_t short_dcid_len) noexcept {
    QuicPacketHeader mutable_first = first_packet;
    return quic_process_datagram(conn, datagram, mutable_first, short_dcid_len);
}

common::IoResult<QuicPacketProcessResult>
quic_process_datagram(QuicConnection &conn, const QuicReceivedDatagram &datagram, QuicPacketHeader &first_packet,
                      std::uint8_t short_dcid_len, const QuicPreDecodedInitial *pre_decoded) noexcept {
    if (datagram.data == nullptr || datagram.len == 0 || conn.closed()) {
        return std::unexpected(conn.closed() ? common::IoErr::Canceled : common::IoErr::Invalid);
    }
    FIBER_ASSERT(first_packet.packet_data == datagram.data);

    QuicPacketProcessResult aggregate{};
    bool has_good_packet = false;
    bool recorded_datagram_bytes = false;
    std::size_t offset = 0;
    QuicPacketHeader coalesced_packet{};

    while (offset < datagram.len) {
        std::uint8_t *packet_data = datagram.data + offset;
        const std::size_t remaining = datagram.len - offset;
        QuicPacketHeader *packet = &first_packet;
        if (offset != 0) {
            packet = &coalesced_packet;
            auto parsed_hdr = quic_parse_packet_header(packet_data, remaining, short_dcid_len, coalesced_packet);
            if (!parsed_hdr) {
#if FIBER_ENABLE_QLOG
                if (QuicQlogTrace *qlog = conn.qlog()) {
                    (void) qlog->emit_packet_dropped(datagram.received_at, QuicPacketType::UnsupportedVersion,
                                                     remaining, QuicQlogPacketDropTrigger::HeaderParseError);
                }
#endif
                if (has_good_packet) {
                    return aggregate;
                }
                return std::unexpected(parsed_hdr.error());
            }
        }

        if (packet->long_header && packet->version != conn.version()) {
            // Compatible version negotiation (RFC 9368 §2.3): the client
            // learns the negotiated version from the first long header that
            // differs from the original — during the Initial phase only.
            // RFC 9369 §4.1: once the handshake is underway every other
            // version MUST be dropped, and an out-of-phase transition is a
            // protocol error, not an assert.
            const bool initial_phase =
                    conn.state() == QuicConnectionState::Init || conn.state() == QuicConnectionState::Handshaking;
            if (initial_phase && conn.transition_version(packet->version).has_value()) {
                // Fall through: this very packet decodes with the new epoch.
            } else {
#if FIBER_ENABLE_QLOG
                if (QuicQlogTrace *qlog = conn.qlog()) {
                    (void) qlog->emit_packet_dropped(datagram.received_at, packet->type, remaining,
                                                     QuicQlogPacketDropTrigger::UnsupportedVersion);
                }
#endif
                if (has_good_packet) {
                    return aggregate;
                }
                return std::unexpected(common::IoErr::NotSupported);
            }
        }
        if (packet->type == QuicPacketType::Retry || packet->type == QuicPacketType::VersionNegotiation) {
#if FIBER_ENABLE_QLOG
            if (QuicQlogTrace *qlog = conn.qlog()) {
                (void) qlog->emit_packet_dropped(datagram.received_at, packet->type, remaining,
                                                 QuicQlogPacketDropTrigger::UnexpectedPacket);
            }
#endif
            if (has_good_packet) {
                return aggregate;
            }
            return std::unexpected(common::IoErr::Invalid);
        }
        if (packet->packet_len == 0 || packet->packet_len > remaining) {
#if FIBER_ENABLE_QLOG
            if (QuicQlogTrace *qlog = conn.qlog()) {
                (void) qlog->emit_packet_dropped(datagram.received_at, packet->type, remaining,
                                                 QuicQlogPacketDropTrigger::HeaderParseError);
            }
#endif
            if (has_good_packet) {
                return aggregate;
            }
            return std::unexpected(common::IoErr::Invalid);
        }

        if (packet->level == QuicEncryptionLevel::Initial && !conn.initial_keys_ready()) {
            if (conn.initial_discarded()) {
#if FIBER_ENABLE_QLOG
                if (QuicQlogTrace *qlog = conn.qlog()) {
                    (void) qlog->emit_packet_dropped(datagram.received_at, packet->type, packet->packet_len,
                                                     QuicQlogPacketDropTrigger::KeyUnavailable);
                }
#endif
                offset += packet->packet_len;
                continue;
            }
            auto initialized = conn.init_initial_crypto(packet->dcid);
            if (!initialized) {
                if (has_good_packet) {
                    return aggregate;
                }
                return std::unexpected(initialized.error());
            }
        }

        QuicPacketNumberSpace *space = conn.find_packet_number_space(packet->level);
        if (space == nullptr) {
#if FIBER_ENABLE_QLOG
            if (QuicQlogTrace *qlog = conn.qlog()) {
                (void) qlog->emit_packet_dropped(datagram.received_at, packet->type, packet->packet_len,
                                                 QuicQlogPacketDropTrigger::KeyUnavailable);
            }
#endif
            offset += packet->packet_len;
            continue;
        }
        const std::uint64_t previous_largest_received = space->largest_received_packet_number;
        mem::IoBuf decoded_payload{};
        QuicReadKeyEpoch read_epoch = QuicReadKeyEpoch::Current;
        if (offset == 0 && pre_decoded != nullptr) {
            FIBER_ASSERT(packet->level == QuicEncryptionLevel::Initial);
            FIBER_ASSERT(pre_decoded->plaintext != nullptr && pre_decoded->plaintext_len != 0);
            decoded_payload = conn.acquire_rx_plaintext_buf(pre_decoded->plaintext_len);
            if (!decoded_payload) [[unlikely]] {
                return std::unexpected(common::IoErr::NoMem);
            }
            std::memcpy(decoded_payload.writable_data(), pre_decoded->plaintext, pre_decoded->plaintext_len);
            decoded_payload.commit(pre_decoded->plaintext_len);
            space->record_received_packet_number(packet->packet_number);
        } else {
            auto decoded = quic_decode_packet(conn, packet_data, *packet, decoded_payload, read_epoch);
            if (!decoded) {
                if (decoded.error() == common::IoErr::NotFound) {
#if FIBER_ENABLE_QLOG
                    if (QuicQlogTrace *qlog = conn.qlog()) {
                        (void) qlog->emit_packet_dropped(datagram.received_at, packet->type, packet->packet_len,
                                                         QuicQlogPacketDropTrigger::KeyUnavailable);
                    }
#endif
                    offset += packet->packet_len;
                    continue;
                }
                // RFC 9000 §10.3: a short-header (1-RTT) packet that fails to
                // decrypt may be a stateless reset. A stateless reset occupies an
                // entire datagram, so only the first packet of a datagram can be
                // one; a short header can never be coalesced behind another packet,
                // so for the first packet packet_len spans the whole datagram and
                // its trailing 16 bytes are the datagram's trailing 16 bytes. If
                // they match a stateless_reset_token the peer advertised, enter the
                // DRAINING state SILENTLY — no CONNECTION_CLOSE is sent (§10.2.2:
                // the peer already lost state, so a close frame is pointless).
                if (!conn.closing() && offset == 0 && !packet->long_header &&
                    packet->level == QuicEncryptionLevel::Application &&
                    conn.detects_stateless_reset(packet_data, packet->packet_len)) {
                    conn.begin_draining(QuicCloseInfo{
                            .source = QuicCloseSource::StatelessReset,
                            .frame_kind = QuicCloseFrameKind::Transport,
                            .error_code = static_cast<std::uint64_t>(QuicErrorCode::NoError),
                            .frame_type = 0,
                    });
                    return aggregate;
                }
#if FIBER_ENABLE_QLOG
                if (QuicQlogTrace *qlog = conn.qlog()) {
                    (void) qlog->emit_packet_dropped(datagram.received_at, packet->type, packet->packet_len,
                                                     QuicQlogPacketDropTrigger::PayloadDecryptError);
                }
#endif
                if (has_good_packet) {
                    return aggregate;
                }
                return std::unexpected(decoded.error());
            }
        }

        if (conn.role() == QuicConnectionRole::Client && packet->type == QuicPacketType::Initial) {
            auto adopted = conn.adopt_server_initial_source_connection_id(packet->scid);
            if (!adopted) {
                conn.return_rx_plaintext_buf(std::move(decoded_payload));
                if (has_good_packet) {
                    return aggregate;
                }
                return std::unexpected(adopted.error());
            }
        }
        if (conn.role() == QuicConnectionRole::Client) {
            conn.note_authenticated_server_packet();
        }

        // AEAD authentication just succeeded for this packet. Now is the
        // earliest safe point to create the server SSL object (mirrors nginx
        // ngx_quic_init_connection after ngx_quic_decrypt). Forged packets
        // fail quic_decode_packet above and never reach here, so they no
        // longer pay the SSL_new cost.
        if (conn.role() == QuicConnectionRole::Server && !conn.tls().initialized()) {
            auto tls_ok = conn.ensure_server_tls();
            if (!tls_ok) {
                conn.return_rx_plaintext_buf(std::move(decoded_payload));
                if (has_good_packet) {
                    return aggregate;
                }
                return std::unexpected(tls_ok.error());
            }
        }

        const std::size_t received_len = recorded_datagram_bytes ? 0 : datagram.len;
        auto processed = process_decoded_packet(conn, datagram, *packet, decoded_payload, read_epoch, received_len,
                                                previous_largest_received);
        conn.return_rx_plaintext_buf(std::move(decoded_payload));
        if (!processed) {
            if (has_good_packet && !conn.closing()) {
                sanitize_result_paths(aggregate);
                return aggregate;
            }
            return std::unexpected(processed.error());
        }
        recorded_datagram_bytes = true;
        has_good_packet = true;

        aggregate.path = processed->path;
        aggregate.path_seqnum = processed->path_seqnum;
        aggregate.packet_type = processed->packet_type;
        aggregate.level = processed->level;
        aggregate.packet_number = processed->packet_number;
        aggregate.packet_count += processed->packet_count;
        aggregate.frame_count += processed->frame_count;
        aggregate.ack_eliciting = aggregate.ack_eliciting || processed->ack_eliciting;
        aggregate.send_ack = aggregate.send_ack || processed->send_ack;
        aggregate.send_output = aggregate.send_output || processed->send_output;
        aggregate.non_probing = aggregate.non_probing || processed->non_probing;
        aggregate.created_path = aggregate.created_path || processed->created_path;
        aggregate.rebound = aggregate.rebound || processed->rebound;
        aggregate.handshake_confirmed = aggregate.handshake_confirmed || processed->handshake_confirmed;
        aggregate.path_validated = aggregate.path_validated || processed->path_validated;
        aggregate.processed_ack = aggregate.processed_ack || processed->processed_ack;
        if (processed->validated_path != nullptr) {
            aggregate.validated_path = processed->validated_path;
            aggregate.validated_path_seqnum = processed->validated_path_seqnum;
        }
        sanitize_result_paths(aggregate);

        offset += packet->packet_len;
    }

    if (!has_good_packet) {
        return std::unexpected(common::IoErr::NotFound);
    }
    sanitize_result_paths(aggregate);
    return aggregate;
}

} // namespace fiber::quic
