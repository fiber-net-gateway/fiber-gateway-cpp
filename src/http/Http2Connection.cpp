#include <fiber/http/Http2Connection.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <limits>
#include <new>
#include <string_view>
#include <sys/socket.h>
#include <utility>
#include "http/Http2HpackDiscardSink.h"

#include <fiber/common/Assert.h>

namespace fiber::http {

namespace {

constexpr std::string_view kClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
constexpr std::size_t kFrameHeaderSize = 9;
constexpr std::size_t kSettingsParameterSize = 6;
constexpr std::size_t kPingPayloadSize = 8;
constexpr std::size_t kWindowUpdatePayloadSize = 4;
constexpr std::size_t kRstStreamPayloadSize = 4;
constexpr std::size_t kGoawayMinimumPayloadSize = 8;
constexpr std::uint16_t kSettingsHeaderTableSize = 0x1;
constexpr std::uint16_t kSettingsEnablePush = 0x2;
constexpr std::uint16_t kSettingsMaxConcurrentStreams = 0x3;
constexpr std::uint16_t kSettingsInitialWindowSize = 0x4;
constexpr std::uint16_t kSettingsMaxFrameSize = 0x5;
constexpr std::uint16_t kSettingsMaxHeaderListSize = 0x6;
constexpr std::uint16_t kSettingsEnableConnectProtocol = 0x8;
constexpr std::uint8_t kFlagAck = 0x1;
constexpr std::uint8_t kFlagSettingsAck = 0x1;
constexpr std::uint8_t kFlagEndStream = 0x1;
constexpr std::uint8_t kFlagEndHeaders = 0x4;
constexpr std::uint8_t kFlagPadded = 0x8;
constexpr std::uint8_t kFlagPriority = 0x20;
constexpr std::int32_t kDefaultInitialWindowSize = 65535;
constexpr std::uint32_t kDefaultHeaderTableSize = 4096;
constexpr std::uint32_t kDefaultMaxFrameSize = 16384;
constexpr std::uint32_t kMaxFrameSizeLimit = 16777215;
constexpr std::uint32_t kMaxStreamId = 0x7fffffffU;
constexpr std::int64_t kMaxFlowControlWindow = 0x7fffffffLL;
constexpr std::int32_t kInitialFlowControlWindow = 65535;
constexpr std::size_t kIoPumpByteBudget = static_cast<const std::size_t>(256 * 1024);
// Bytes one connection may move per event-loop turn before its pump yields
// with post_next (nginx sendfile_max_chunk-like). Continuations under this
// cap stay in the same turn so a connection is not throttled to one batch
// per poll.
constexpr std::size_t kIoPumpTurnByteBudget = static_cast<const std::size_t>(2 * 1024 * 1024);
// Flow-controlled payload one stream may encode per outbound batch. A batch
// is split into DATA frames of the peer's max frame size; bounding it keeps
// streams interleaving on the connection without forcing one loop
// round-trip per frame.
constexpr std::size_t kStreamOutboundBatchBytes = static_cast<const std::size_t>(64 * 1024);
// Ready streams are encoded only while the in-flight chain holds less than
// this, so control frames appended to its tail wait behind at most this plus
// one stream batch. It covers about one writev's worth (16 iovecs of DATA
// frames, or one TLS record group); anything more is just lookahead.
constexpr std::size_t kOutboundEncodeWatermark = static_cast<const std::size_t>(64 * 1024);

constexpr common::IoErr connection_error_io_err(Http2ErrorCode code) noexcept {
    switch (code) {
        case Http2ErrorCode::InternalError:
            return common::IoErr::NoMem;
        case Http2ErrorCode::EnhanceYourCalm:
            return common::IoErr::MessageTooLarge;
        default:
            return common::IoErr::Invalid;
    }
}

using TimePoint = std::chrono::steady_clock::time_point;

TimePoint deadline_after(TimePoint now, std::chrono::milliseconds timeout) noexcept {
    if (timeout == std::chrono::milliseconds::max()) {
        return TimePoint::max();
    }
    return now + timeout;
}

std::uint32_t parse_frame_length(const std::uint8_t *pos) noexcept {
    return (static_cast<std::uint32_t>(pos[0]) << 16) | (static_cast<std::uint32_t>(pos[1]) << 8) |
           static_cast<std::uint32_t>(pos[2]);
}

std::uint32_t parse_stream_id(const std::uint8_t *pos) noexcept {
    return ((static_cast<std::uint32_t>(pos[0]) & 0x7fU) << 24) | (static_cast<std::uint32_t>(pos[1]) << 16) |
           (static_cast<std::uint32_t>(pos[2]) << 8) | static_cast<std::uint32_t>(pos[3]);
}

std::uint32_t parse_u32(const std::uint8_t *pos) noexcept {
    return (static_cast<std::uint32_t>(pos[0]) << 24) | (static_cast<std::uint32_t>(pos[1]) << 16) |
           (static_cast<std::uint32_t>(pos[2]) << 8) | static_cast<std::uint32_t>(pos[3]);
}

std::uint16_t parse_u16(const std::uint8_t *pos) noexcept {
    return (static_cast<std::uint16_t>(pos[0]) << 8) | static_cast<std::uint16_t>(pos[1]);
}

std::uint8_t *append_u16(std::uint8_t *out, std::uint16_t value) noexcept {
    out[0] = static_cast<std::uint8_t>((value >> 8) & 0xffU);
    out[1] = static_cast<std::uint8_t>(value & 0xffU);
    return out + 2;
}

std::uint8_t *append_u32(std::uint8_t *out, std::uint32_t value) noexcept {
    out[0] = static_cast<std::uint8_t>((value >> 24) & 0xffU);
    out[1] = static_cast<std::uint8_t>((value >> 16) & 0xffU);
    out[2] = static_cast<std::uint8_t>((value >> 8) & 0xffU);
    out[3] = static_cast<std::uint8_t>(value & 0xffU);
    return out + 4;
}

std::uint8_t *append_u64(std::uint8_t *out, std::uint64_t value) noexcept {
    out[0] = static_cast<std::uint8_t>((value >> 56) & 0xffU);
    out[1] = static_cast<std::uint8_t>((value >> 48) & 0xffU);
    out[2] = static_cast<std::uint8_t>((value >> 40) & 0xffU);
    out[3] = static_cast<std::uint8_t>((value >> 32) & 0xffU);
    out[4] = static_cast<std::uint8_t>((value >> 24) & 0xffU);
    out[5] = static_cast<std::uint8_t>((value >> 16) & 0xffU);
    out[6] = static_cast<std::uint8_t>((value >> 8) & 0xffU);
    out[7] = static_cast<std::uint8_t>(value & 0xffU);
    return out + 8;
}

// The inbound parser consumes frame heads (the client preface, a 9-byte frame
// header, or a padded/priority prefix) from one contiguous span, and payload
// handlers receive one node per chunk. A read may end anywhere, so when a head
// crosses a node boundary its bytes are gathered into a fresh front node. The
// caller has already verified the chain holds at least `want` readable bytes.
common::IoErr coalesce_chain_head(mem::IoBufChain &chain, std::size_t want) noexcept {
    mem::IoBuf stage = mem::IoBuf::allocate(want);
    if (!stage) {
        return common::IoErr::NoMem;
    }
    std::size_t gathered = 0;
    for (const mem::IoBufNode *node = chain.front_node(); node != nullptr && gathered < want; node = node->next) {
        const std::size_t readable = node->buf.readable();
        if (readable == 0) {
            continue;
        }
        const std::size_t take = std::min(readable, want - gathered);
        std::memcpy(stage.writable_data() + gathered, node->buf.readable_data(), take);
        gathered += take;
    }
    chain.consume(want);
    chain.drop_empty_front();
    stage.commit(gathered);
    if (!chain.prepend(std::move(stage))) {
        return common::IoErr::NoMem;
    }
    return common::IoErr::None;
}

std::uint32_t effective_hpack_string_limit(std::uint32_t max_header_field_size) noexcept {
    return max_header_field_size == 0 ? std::numeric_limits<std::uint32_t>::max() : max_header_field_size;
}

std::size_t hard_header_list_discard_limit(std::uint32_t max_header_list_size) noexcept {
    if (max_header_list_size == 0) {
        return 0;
    }
    const std::size_t limit = static_cast<std::size_t>(max_header_list_size);
    return limit > std::numeric_limits<std::size_t>::max() / 2 ? std::numeric_limits<std::size_t>::max() : limit * 2;
}

} // namespace

Http2Connection::Http2Connection(Options options, void *ctx, const Ops &ops) : options_(options), ctx_(ctx), ops_(ops) {
    // Servers must be able to create peer-initiated streams; clients must not.
    // Server push is unsupported, so a client has nothing to create a peer
    // stream for and announces ENABLE_PUSH=0 on that basis.
    FIBER_ASSERT((options_.role == ConnectionRole::Client) == (ops_.create_peer_stream == nullptr));
    peer_advertised_max_concurrent_streams_ = options_.local_concurrent_streams_limit;
    peer_initial_stream_send_window_ = options_.initial_stream_send_window;
    conn_recv_window_target_ =
            std::max(options_.initial_connection_recv_window, static_cast<std::uint32_t>(kInitialFlowControlWindow));
    conn_recv_window_remaining_ = static_cast<std::int32_t>(conn_recv_window_target_);
    next_local_stream_id_ = options_.role == ConnectionRole::Client ? 1U : 2U;
    peer_max_outbound_frame_size_ = options_.max_frame_size;
    conn_send_window_ = static_cast<std::int32_t>(options_.initial_connection_send_window);
    FIBER_ASSERT(inbound_hpack_decoder_.init(kDefaultHeaderTableSize,
                                             effective_hpack_string_limit(options_.max_header_field_size)));
}

void Http2Connection::set_frame_payload_hook(FramePayloadHook hook, void *ctx) noexcept {
    frame_payload_hook_ = hook;
    frame_payload_hook_ctx_ = hook != nullptr ? ctx : nullptr;
}

void Http2Connection::clear_frame_payload_hook() noexcept {
    frame_payload_hook_ = nullptr;
    frame_payload_hook_ctx_ = nullptr;
}

common::IoErr Http2Connection::start(std::unique_ptr<HttpTransport> transport) noexcept {
    FIBER_ASSERT(state_ == State::Init);
    FIBER_ASSERT(transport_ == nullptr);
    if (!transport || !transport->valid()) {
        return common::IoErr::Invalid;
    }
    if (!transport->loop().in_loop()) {
        return common::IoErr::NotSupported;
    }

    transport_ = std::move(transport);
    inbound_io_.phase = options_.role == ConnectionRole::Server ? ParsePhase::Preface : ParsePhase::FrameHeader;
    inbound_io_.last_inbound_at = transport_->loop().now();
    const common::IoErr start_err =
            options_.role == ConnectionRole::Client ? start_client_session() : start_server_session();
    if (start_err != common::IoErr::None) {
        terminal_error_ = start_err;
        abort_outbound(start_err);
        transport_->close();
        close_finished_ = true;
        transition_state(State::Closed);
        return start_err;
    }

    schedule_io_pump();
    return common::IoErr::None;
}

Http2Connection::~Http2Connection() {
    FIBER_ASSERT(!io_pump_running_);
    FIBER_ASSERT(!capacity_dispatch_running_);
    FIBER_ASSERT(!state_dispatch_running_);
    if (io_pump_posted_ && transport_ && transport_->loop().in_loop()) {
        transport_->loop().cancel<Http2Connection, &Http2Connection::io_pump_entry_>(*this);
        io_pump_posted_ = false;
    }
    FIBER_ASSERT(!io_pump_posted_);
    ops_.on_capacity_change = nullptr;
    ops_.on_state_change = nullptr;
    if (transport_ && transport_->loop().in_loop()) {
        cancel_io_timers();
        clear_transport_callbacks();
    }
    clear_inbound_stream();
    state_ = State::Closed;
    stop_sending_requested_ = true;
    abort_outbound(common::IoErr::Canceled);
    close_all_streams(common::IoErr::Canceled);
    while (Http2Stream *stream = owned_stream_list_.front()) {
        std::uint32_t stream_id = stream->stream_id_;
        owned_stream_list_.erase(*stream);
        stream->attached_to_connection_ = false;
        stream->conn_ = nullptr;
        stream->active_ = false;
        (void) streams_.erase(stream_id);
    }
    inbound_io_.read_buf = {};
    if (transport_ && transport_->valid()) {
        transport_->close();
    }
    close_finished_ = true;
}

Http2Connection::InboundResult Http2Connection::consume_read_buffer() noexcept {
    mem::IoBufChain &read_buf = inbound_io_.read_buf;
    while (state_ == State::Start || state_ == State::Running || state_ == State::Draining) {
        if (inbound_io_.phase == ParsePhase::Preface) {
            if (read_buf.readable_bytes() < kClientPreface.size()) {
                return InboundResult::keep_going();
            }
            if (read_buf.front()->readable() < kClientPreface.size()) {
                common::IoErr err = coalesce_chain_head(read_buf, kClientPreface.size());
                if (err != common::IoErr::None) {
                    return InboundResult::close_now(err);
                }
            }
            if (std::memcmp(read_buf.front()->readable_data(), kClientPreface.data(), kClientPreface.size()) != 0) {
                return InboundResult::close_now(common::IoErr::Invalid);
            }
            read_buf.consume_and_compact(kClientPreface.size());
            common::IoErr err = send_initial_flight();
            if (err != common::IoErr::None) {
                return InboundResult::close_now(err);
            }
            transition_state(State::Running);
            inbound_io_.phase = ParsePhase::FrameHeader;
            continue;
        }

        if (inbound_io_.phase == ParsePhase::FrameHeader) {
            if (read_buf.readable_bytes() < kFrameHeaderSize) {
                return InboundResult::keep_going();
            }
            if (read_buf.front()->readable() < kFrameHeaderSize) {
                common::IoErr coalesce_err = coalesce_chain_head(read_buf, kFrameHeaderSize);
                if (coalesce_err != common::IoErr::None) {
                    return InboundResult::close_now(coalesce_err);
                }
            }

            const std::uint8_t *header = read_buf.front()->readable_data();
            FrameHeader &current_header = inbound_io_.current_header;
            current_header.length = parse_frame_length(header);
            current_header.type = static_cast<Http2FrameType>(header[3]);
            current_header.flags = header[4];
            current_header.stream_id = parse_stream_id(header + 5);
            if (current_header.length > options_.max_frame_size) {
                return InboundResult::goaway(Http2ErrorCode::FrameSizeError);
            }

            read_buf.consume_and_compact(kFrameHeaderSize);
            inbound_io_.payload_remaining = current_header.length;
            inbound_io_.payload_offset = 0;
            if (inbound_io_.payload_remaining == 0) {
                // Zero-length frames carry no payload bytes; never expose bytes of
                // a following frame that may already sit at read_buf.front().
                const mem::IoBuf empty_payload{};
                InboundResult res = consume_incoming_frame_payload(current_header, empty_payload, 0, 0);
                if (!res.ok() || state_ == State::Closing || state_ == State::Closed) {
                    return res;
                }
                continue;
            }
            inbound_io_.phase = ParsePhase::FramePayload;
            continue;
        }

        if (read_buf.readable_bytes() == 0) {
            return InboundResult::keep_going();
        }

        std::size_t prefix = 0;
        const auto &frame = inbound_io_.current_header;
        if (inbound_io_.payload_offset == 0) {
            if (frame.type == Http2FrameType::Headers) {
                prefix = ((frame.flags & kFlagPadded) ? 1U : 0U) + ((frame.flags & kFlagPriority) ? 5U : 0U);
            } else if (frame.type == Http2FrameType::PushPromise) {
                prefix = 4U + ((frame.flags & kFlagPadded) ? 1U : 0U);
            }
            prefix = std::min(prefix, static_cast<std::size_t>(frame.length));
            if (read_buf.readable_bytes() < prefix)
                return InboundResult::keep_going();
        }
        // Payload handlers receive one contiguous node per chunk; the prefix
        // fields (pad length, priority, promised id) must not straddle nodes.
        if (prefix > 0 && read_buf.front()->readable() < prefix) {
            common::IoErr coalesce_err = coalesce_chain_head(read_buf, prefix);
            if (coalesce_err != common::IoErr::None) {
                return InboundResult::close_now(coalesce_err);
            }
        }
        mem::IoBuf *front = read_buf.front();
        const std::size_t chunk_len =
                std::min(front->readable(), static_cast<std::size_t>(inbound_io_.payload_remaining));
        InboundResult res = consume_incoming_frame_payload(inbound_io_.current_header, *front,
                                                           inbound_io_.payload_offset, chunk_len);
        // Processing GOAWAY or the final stream payload can finish a draining
        // connection and release chain nodes. Do not touch that storage afterwards.
        if (!res.ok() || state_ == State::Closing || state_ == State::Closed) {
            return res;
        }
        read_buf.consume_and_compact(chunk_len);
        inbound_io_.payload_remaining -= static_cast<std::uint32_t>(chunk_len);
        inbound_io_.payload_offset += chunk_len;
        if (inbound_io_.payload_remaining == 0) {
            inbound_io_.phase = ParsePhase::FrameHeader;
        }
    }
    return InboundResult::keep_going();
}

Http2Connection::ReadPumpResult Http2Connection::pump_read(std::size_t byte_budget) noexcept {
    byte_budget = std::max<std::size_t>(byte_budget, 1);
    ReadPumpResult result;
    if (inbound_eof_) {
        return result;
    }
    const std::size_t read_size = std::max(options_.read_buffer_size, kClientPreface.size());

    while (state_ == State::Start || state_ == State::Running || state_ == State::Draining) {
        if (result.bytes_read >= byte_budget) {
            result.needs_reschedule = transport_->read_ready();
            return result;
        }

        // The transport's read state is the only gate. Ready covers TLS
        // plaintext no edge announces; a short read or WouldBlock leaves it
        // not ready, and the read subscription reports the next transition —
        // so no read is spent just to learn the socket ran dry.
        if (!transport_->read_ready()) {
            return result;
        }

        // try_readv appends a fresh node; WouldBlock leaves the chain
        // untouched, so a pending retry has no buffer to keep stable.
        common::IoResult<std::size_t> read_result = transport_->try_readv(read_size, inbound_io_.read_buf);
        if (!read_result) {
            if (read_result.error() == common::IoErr::WouldBlock) {
                return result; // the transport now tests not ready
            }
            result.inbound = InboundResult::close_now(read_result.error());
            return result;
        }
        if (*read_result == 0) {
            handle_read_eof();
            return result;
        }

        result.bytes_read += *read_result;
        inbound_io_.last_inbound_at = transport_->loop().now();
        // Any inbound bytes are proof of life: they settle an outstanding
        // keepalive probe and restart the idle window from this timestamp.
        keepalive_ping_outstanding_ = false;

        InboundResult consume_res = consume_read_buffer();
        if (!consume_res.ok()) {
            result.inbound = consume_res;
            return result;
        }
    }
    return result;
}

void Http2Connection::handle_read_eof() noexcept {
    if (inbound_io_.phase != ParsePhase::FrameHeader || inbound_io_.read_buf.readable_bytes() != 0) {
        enter_closing(common::IoErr::ConnReset);
        return;
    }
    if (state_ == State::Closed || state_ == State::Closing || inbound_eof_) {
        return;
    }
    inbound_eof_ = true;
    stop_sending_requested_ = true;
    stop_sending_reason_ = common::IoErr::Canceled;
    clear_inbound_stream();
    transition_state(State::Closing);
    if (state_ == State::Closed || outbound_closed_) {
        return;
    }
    close_flush_outbound_ = true;
    close_outbound();
}

void Http2Connection::on_transport_ready(void *ctx, common::IoErr err) noexcept {
    auto *connection = static_cast<Http2Connection *>(ctx);
    FIBER_ASSERT(connection != nullptr);
    connection->handle_transport_ready(err);
}

void Http2Connection::on_io_pump(Http2Connection *connection) noexcept {
    FIBER_ASSERT(connection != nullptr);
    connection->io_pump_posted_ = false;
    connection->drive_io();
}

void Http2Connection::handle_transport_ready(common::IoErr err) noexcept {
    if (state_ == State::Closed) {
        return;
    }
    if (err != common::IoErr::None) {
        if (state_ == State::Closing && err == common::IoErr::Canceled) {
            return;
        }
        enter_closing(err);
        return;
    }
    drive_io();
}

void Http2Connection::schedule_io_pump(bool next_turn) noexcept {
    if (!transport_ || state_ == State::Closed) {
        return;
    }
    if (io_pump_running_) {
        io_pump_again_ = true;
        return;
    }
    if (io_pump_posted_) {
        return;
    }
    FIBER_ASSERT(transport_->loop().in_loop());
    io_pump_posted_ = true;
    if (next_turn) {
        // Budget-bounded continuation: yield to the poll first so other
        // connections, timers and stop interleave with this pump.
        transport_->loop().post_next<Http2Connection, &Http2Connection::io_pump_entry_, &Http2Connection::on_io_pump>(
                *this);
        return;
    }
    transport_->loop().post_local<Http2Connection, &Http2Connection::io_pump_entry_, &Http2Connection::on_io_pump>(
            *this);
}

void Http2Connection::drive_io() noexcept {
    if (!transport_ || state_ == State::Closed) {
        return;
    }
    FIBER_ASSERT(transport_->loop().in_loop());
    if (io_pump_running_) {
        io_pump_again_ = true;
        return;
    }

    const std::uint64_t turn = transport_->loop().turn();
    if (turn != pump_turn_) {
        pump_turn_ = turn;
        pump_turn_bytes_ = 0;
    }
    if (pump_turn_bytes_ >= kIoPumpTurnByteBudget) {
        schedule_io_pump(true);
        return;
    }
    const std::size_t byte_budget = std::min(kIoPumpByteBudget, kIoPumpTurnByteBudget - pump_turn_bytes_);

    io_pump_running_ = true;
    io_pump_again_ = false;
    ReadPumpResult read_result;
    OutboundPumpResult write_result;
    bool write_progress = false;

    auto pump_inbound = [&]() noexcept -> bool {
        if (!inbound_wanted()) {
            return true;
        }
        read_result = pump_read(byte_budget);
        if (!read_result.inbound.ok()) {
            if (read_result.inbound.close_with_goaway()) {
                close_after_connection_error(read_result.inbound.wire_code);
            } else {
                enter_closing(read_result.inbound.io_err);
            }
            return false;
        }
        return state_ != State::Closed;
    };

    auto pump_outbound = [&]() noexcept -> bool {
        if (outbound_stopped_) {
            return true;
        }
        auto result = this->pump_outbound(byte_budget);
        if (!result) {
            enter_closing(result.error());
            return false;
        }
        write_result = *result;
        write_progress = write_result.bytes_written != 0;
        return state_ != State::Closed;
    };

    // Inbound first: what it parses queues its replies (SETTINGS ACK,
    // WINDOW_UPDATE, responses) for the outbound pass right behind it. A
    // client's preface is queued at start, ahead of anything a read produces.
    (void) pump_inbound();
    if (state_ != State::Closed) {
        (void) pump_outbound();
    }

    if (state_ != State::Closed) {
        common::IoErr callback_err = sync_transport_callbacks();
        if (callback_err != common::IoErr::None) {
            enter_closing(callback_err);
        }
    }
    pump_turn_bytes_ += read_result.bytes_read + write_result.bytes_written;
    if (state_ != State::Closed) {
        arm_read_timer();
        arm_write_timer(write_progress);
        if (read_result.needs_reschedule || write_result.needs_reschedule) {
            io_pump_again_ = true;
        }
        if (state_ == State::Closing) {
            finish_connection();
        }
    }

    io_pump_running_ = false;
    if (state_ == State::Closed) {
        return;
    }
    if (io_pump_again_) {
        io_pump_again_ = false;
        // Continue in this turn while the per-turn share lasts; once it is
        // spent, yield so the poll, timers and other connections run first.
        schedule_io_pump(pump_turn_bytes_ >= kIoPumpTurnByteBudget);
    }
}

common::IoErr Http2Connection::sync_transport_callbacks() noexcept {
    // Subscriptions are persistent and report each transition to Ready, so a
    // wanted direction subscribes once — when it first tests not ready, as
    // the contract rejects subscribing a Ready one — and keeps it until the
    // direction is no longer wanted. A wanted direction still testing Ready
    // here was cut short by a budget, and its pump asked for a reschedule.
    const bool want_read = inbound_wanted();
    const bool want_write = !outbound_stopped_;
    if (want_read && !physical_read_registered_ && !transport_->read_ready()) {
        common::IoErr err = transport_->set_read_callback(&Http2Connection::on_transport_ready, this);
        if (err != common::IoErr::None) {
            return err;
        }
        physical_read_registered_ = true;
    }
    if (want_write && !physical_write_registered_ && !transport_->write_ready()) {
        common::IoErr err = transport_->set_write_callback(&Http2Connection::on_transport_ready, this);
        if (err != common::IoErr::None) {
            return err;
        }
        physical_write_registered_ = true;
    }
    if (!want_read && physical_read_registered_) {
        common::IoErr err = transport_->clear_read_callback(&Http2Connection::on_transport_ready, this);
        if (err != common::IoErr::None) {
            return err;
        }
        physical_read_registered_ = false;
    }
    if (!want_write && physical_write_registered_) {
        common::IoErr err = transport_->clear_write_callback(&Http2Connection::on_transport_ready, this);
        if (err != common::IoErr::None) {
            return err;
        }
        physical_write_registered_ = false;
    }
    return common::IoErr::None;
}

void Http2Connection::clear_transport_callbacks() noexcept {
    if (!transport_) {
        return;
    }
    if (physical_read_registered_) {
        (void) transport_->clear_read_callback(&Http2Connection::on_transport_ready, this);
        physical_read_registered_ = false;
    }
    if (physical_write_registered_) {
        (void) transport_->clear_write_callback(&Http2Connection::on_transport_ready, this);
        physical_write_registered_ = false;
    }
}

void Http2Connection::on_read_timer(Http2Connection *connection) noexcept {
    FIBER_ASSERT(connection != nullptr);
    if (!connection->transport_ || connection->inbound_eof_ ||
        (connection->state_ != State::Start && connection->state_ != State::Running &&
         connection->state_ != State::Draining)) {
        return;
    }
    const std::chrono::milliseconds timeout = connection->current_read_timeout();
    if (timeout == std::chrono::milliseconds::max()) {
        return;
    }
    event::EventLoop &event_loop = connection->transport_->loop();
    const TimePoint now = event_loop.now();
    TimePoint base = connection->keepalive_ping_outstanding_ ? connection->inbound_io_.ping_sent_at
                                                             : connection->inbound_io_.last_inbound_at;
    if (base == TimePoint{}) {
        base = now;
    }
    const TimePoint deadline = deadline_after(base, timeout);
    if (now < deadline) {
        event_loop.post_at<Http2Connection, &Http2Connection::read_timer_entry_, &Http2Connection::on_read_timer>(
                deadline, *connection);
        return;
    }

    common::IoErr err = connection->handle_read_timeout();
    if (err != common::IoErr::None) {
        connection->enter_closing(err);
        return;
    }
    connection->inbound_io_.ping_sent_at = now;
    connection->arm_read_timer();
    connection->schedule_io_pump();
}

void Http2Connection::on_write_timer(Http2Connection *connection) noexcept {
    FIBER_ASSERT(connection != nullptr);
    if (!connection->transport_ || connection->outbound_stopped_ || !connection->transport_write_blocked() ||
        connection->options_.write_timeout == std::chrono::milliseconds::max() || connection->state_ == State::Closed ||
        connection->write_blocked_at_ == TimePoint{}) {
        return;
    }
    event::EventLoop &event_loop = connection->transport_->loop();
    const TimePoint now = event_loop.now();
    const TimePoint deadline = deadline_after(connection->write_blocked_at_, connection->options_.write_timeout);
    if (now < deadline) {
        event_loop.post_at<Http2Connection, &Http2Connection::write_timer_entry_, &Http2Connection::on_write_timer>(
                deadline, *connection);
        return;
    }
    connection->enter_closing(common::IoErr::TimedOut);
}

void Http2Connection::arm_read_timer() noexcept {
    if (!transport_) {
        return;
    }
    event::EventLoop &event_loop = transport_->loop();
    if (inbound_eof_ || (state_ != State::Start && state_ != State::Running && state_ != State::Draining)) {
        if (read_timer_entry_.is_in_heap()) {
            event_loop.cancel<Http2Connection, &Http2Connection::read_timer_entry_>(*this);
        }
        return;
    }
    const std::chrono::milliseconds timeout = current_read_timeout();
    if (timeout == std::chrono::milliseconds::max()) {
        if (read_timer_entry_.is_in_heap()) {
            event_loop.cancel<Http2Connection, &Http2Connection::read_timer_entry_>(*this);
        }
        return;
    }
    // Lazy timer update: keep the existing heap entry across steady-state I/O
    // and re-arm on expiry if inbound activity pushed the deadline forward.
    if (read_timer_entry_.is_in_heap()) {
        return;
    }
    TimePoint base = keepalive_ping_outstanding_ ? inbound_io_.ping_sent_at : inbound_io_.last_inbound_at;
    if (base == TimePoint{}) {
        base = event_loop.now();
    }
    event_loop.post_at<Http2Connection, &Http2Connection::read_timer_entry_, &Http2Connection::on_read_timer>(
            deadline_after(base, timeout), *this);
}

void Http2Connection::arm_write_timer(bool made_progress) noexcept {
    if (!transport_) {
        return;
    }
    event::EventLoop &event_loop = transport_->loop();
    // Armed while bytes wait on the transport: blocked, or accepted and still
    // draining. Kept lazily in the timer heap across steady-state I/O so
    // transient backpressure or partial write progress avoids heap churn.
    if (outbound_stopped_ || !transport_write_blocked() || options_.write_timeout == std::chrono::milliseconds::max() ||
        state_ == State::Closed) {
        write_blocked_at_ = {};
        if ((outbound_stopped_ || state_ == State::Closed) && write_timer_entry_.is_in_heap()) {
            event_loop.cancel<Http2Connection, &Http2Connection::write_timer_entry_>(*this);
        }
        return;
    }
    if (made_progress || write_blocked_at_ == TimePoint{}) {
        write_blocked_at_ = event_loop.now();
    }
    if (write_timer_entry_.is_in_heap()) {
        return;
    }
    event_loop.post_at<Http2Connection, &Http2Connection::write_timer_entry_, &Http2Connection::on_write_timer>(
            deadline_after(write_blocked_at_, options_.write_timeout), *this);
}

void Http2Connection::cancel_io_timers() noexcept {
    if (!transport_) {
        return;
    }
    event::EventLoop &event_loop = transport_->loop();
    if (read_timer_entry_.is_in_heap()) {
        event_loop.cancel<Http2Connection, &Http2Connection::read_timer_entry_>(*this);
    }
    if (write_timer_entry_.is_in_heap()) {
        event_loop.cancel<Http2Connection, &Http2Connection::write_timer_entry_>(*this);
    }
}

void Http2Connection::finish_connection() noexcept {
    if (state_ == State::Closed) {
        return;
    }
    if (state_ != State::Closing) {
        return;
    }
    if (close_flush_outbound_ && !outbound_stopped_) {
        return;
    }

    if (!close_finished_) {
        close_finished_ = true;
        clear_inbound_stream();
        inbound_io_.read_buf = {};
        const common::IoErr stream_close_reason = stop_sending_requested_ && stop_sending_reason_ != common::IoErr::None
                                                          ? stop_sending_reason_
                                                          : common::IoErr::Canceled;
        close_all_streams(stream_close_reason);
        clear_transport_callbacks();
        cancel_io_timers();
        if (transport_->valid()) {
            if (close_flush_outbound_) {
                const int fd = transport_->fd();
                if (fd >= 0) {
                    (void) ::shutdown(fd, SHUT_WR);
                    std::array<std::uint8_t, 1024> discard{};
                    for (std::size_t drained = 0; drained < static_cast<std::size_t>(64 * 1024);) {
                        const ssize_t n = ::recv(fd, discard.data(), discard.size(), MSG_DONTWAIT);
                        if (n <= 0) {
                            break;
                        }
                        drained += static_cast<std::size_t>(n);
                    }
                }
            }
            transport_->close();
        }
    }
    if (!streams_.empty()) {
        return;
    }
    transition_state(State::Closed);
}

void Http2Connection::shutdown(common::IoErr reason) noexcept { enter_closing(reason, false); }

void Http2Connection::graceful_shutdown() noexcept {
    common::IoErr err = start_draining();
    if (err != common::IoErr::None && err != common::IoErr::Canceled) {
        enter_closing(err);
    }
}

Http2Connection::InboundResult Http2Connection::consume_incoming_frame_payload(const FrameHeader &fhr,
                                                                               const mem::IoBuf &buf,
                                                                               std::size_t offset,
                                                                               std::size_t length) noexcept {
    if (offset == 0 && inbound_stream_.header_block_open && fhr.type != Http2FrameType::Continuation) {
        return InboundResult::goaway(Http2ErrorCode::ProtocolError);
    }
    if (offset == 0 && !inbound_stream_.header_block_open && fhr.type == Http2FrameType::Continuation) {
        return InboundResult::goaway(Http2ErrorCode::ProtocolError);
    }

    switch (fhr.type) {
        case Http2FrameType::Data:
            return handle_data_payload(fhr, buf, offset, length);
        case Http2FrameType::Headers:
            return handle_headers_payload(fhr, buf, offset, length);
        case Http2FrameType::Continuation:
            return handle_continuation_payload(fhr, buf, offset, length);
        case Http2FrameType::PushPromise:
            return handle_push_promise_payload(fhr, buf, offset, length);
        case Http2FrameType::Settings:
            return handle_settings_payload(fhr, buf, offset, length);
        case Http2FrameType::Ping:
            return handle_ping_payload(fhr, buf, offset, length);
        case Http2FrameType::WindowUpdate:
            return handle_window_update_payload(fhr, buf, offset, length);
        case Http2FrameType::RstStream:
            return handle_rst_stream_payload(fhr, buf, offset, length);
        case Http2FrameType::Goaway:
            return handle_goaway_payload(fhr, buf, offset, length);
        case Http2FrameType::PriorityUpdate:
            // RFC 9218 PRIORITY_UPDATE is an optional extension frame. We do
            // not implement reprioritization yet, so ignore it like any other
            // unsupported extension frame.
            return InboundResult::keep_going();
        default:
            // Unimplemented frame types are ignored unless a hook observes
            // them (tests record extension frames this way).
            return frame_payload_hook_ != nullptr ? InboundResult::from_io_err(frame_payload_hook_(
                                                            frame_payload_hook_ctx_, fhr, buf, offset, length))
                                                  : InboundResult::keep_going();
    }
}

Http2Connection::InboundResult Http2Connection::handle_data_payload(const FrameHeader &fhr, const mem::IoBuf &buf,
                                                                    std::size_t offset, std::size_t length) noexcept {
    if (offset == 0) {
        if (fhr.stream_id == 0) {
            return InboundResult::goaway(Http2ErrorCode::ProtocolError);
        }
        Http2Stream *stream = find_stream(fhr.stream_id);
        if (!stream) {
            // A peer may already have DATA queued when the local endpoint
            // cancels a stream. The stream is removed from `streams_` as soon
            // as its RST_STREAM is queued, so such DATA must not turn into a
            // connection error. It is a STREAM_CLOSED stream error. Consume
            // the connection window before discarding the frame, otherwise a
            // burst of late DATA could permanently reduce connection credit.
            if (is_idle_stream(fhr.stream_id)) {
                return InboundResult::goaway(Http2ErrorCode::ProtocolError);
            }
            if (std::cmp_less(conn_recv_window_remaining_, fhr.length)) {
                return InboundResult::goaway(Http2ErrorCode::FlowControlError);
            }
            conn_recv_window_remaining_ -= static_cast<std::int32_t>(fhr.length);
            const common::IoErr conn_err = maybe_replenish_connection_recv_window();
            if (conn_err != common::IoErr::None) {
                return InboundResult::close_now(conn_err);
            }
            handle_stream_error(fhr.stream_id, Http2ErrorCode::StreamClosed, common::IoErr::Invalid);
            return InboundResult::keep_going();
        }

        std::uint8_t pad_length = 0;
        if ((fhr.flags & kFlagPadded) != 0) {
            if (fhr.length == 0) {
                // A zero-length frame has no room for the pad-length byte.
                return InboundResult::goaway(Http2ErrorCode::ProtocolError);
            }
            pad_length = buf.readable_data()[0];
            if (std::cmp_less(fhr.length, 1 + pad_length)) {
                return InboundResult::goaway(Http2ErrorCode::ProtocolError);
            }
        }

        if (std::cmp_less(conn_recv_window_remaining_, fhr.length)) {
            return InboundResult::goaway(Http2ErrorCode::FlowControlError);
        }
        conn_recv_window_remaining_ -= static_cast<std::int32_t>(fhr.length);

        if (stream->recv_window_remaining() < static_cast<std::int32_t>(fhr.length)) {
            handle_stream_error(fhr.stream_id, Http2ErrorCode::FlowControlError, common::IoErr::Invalid);
            if (state_ == State::Closing || state_ == State::Closed) {
                return InboundResult::keep_going();
            }
            inbound_stream_.lease.reset();
            inbound_stream_.stream_id = fhr.stream_id;
            inbound_stream_.payload_begin = 0;
            inbound_stream_.payload_end = fhr.length;
            inbound_stream_.header_block_open = false;
            inbound_stream_.end_stream_pending = false;
            inbound_stream_.payload_mode = PayloadMode::Discard;
            common::IoErr conn_err = maybe_replenish_connection_recv_window();
            if (conn_err != common::IoErr::None) {
                return InboundResult::close_now(conn_err);
            }
            if (offset + length >= fhr.length) {
                clear_inbound_stream();
            }
            return InboundResult::keep_going();
        }
        stream->consume_recv_window(fhr.length);

        if (stream->remote_end_stream_) {
            handle_stream_error(fhr.stream_id, Http2ErrorCode::StreamClosed, common::IoErr::Invalid);
            if (state_ == State::Closing || state_ == State::Closed) {
                return InboundResult::keep_going();
            }
            inbound_stream_.lease.reset();
            inbound_stream_.stream_id = fhr.stream_id;
            inbound_stream_.payload_begin = 0;
            inbound_stream_.payload_end = fhr.length;
            inbound_stream_.header_block_open = false;
            inbound_stream_.end_stream_pending = false;
            inbound_stream_.payload_mode = PayloadMode::Discard;
            common::IoErr conn_err = maybe_replenish_connection_recv_window();
            if (conn_err != common::IoErr::None) {
                return InboundResult::close_now(conn_err);
            }
            if (offset + length >= fhr.length) {
                clear_inbound_stream();
            }
            return InboundResult::keep_going();
        }

        inbound_stream_.lease = stream->lease();
        inbound_stream_.stream_id = fhr.stream_id;
        inbound_stream_.payload_begin = (fhr.flags & kFlagPadded) != 0 ? 1U : 0U;
        inbound_stream_.payload_end = fhr.length - pad_length;
        inbound_stream_.header_block_open = false;
        inbound_stream_.end_stream_pending = false;

        common::IoErr conn_err = maybe_replenish_connection_recv_window();
        if (conn_err != common::IoErr::None) {
            return InboundResult::close_now(conn_err);
        }
    }

    if (inbound_stream_.payload_mode == PayloadMode::Discard) {
        if (inbound_stream_.stream_id != fhr.stream_id) {
            return InboundResult::goaway(Http2ErrorCode::ProtocolError);
        }
        if (offset + length >= fhr.length) {
            clear_inbound_stream();
        }
        return InboundResult::keep_going();
    }

    Http2Stream *stream = inbound_stream_.lease.get();
    if (!stream || inbound_stream_.stream_id != fhr.stream_id) {
        // The stream may be released by cancellation while a DATA frame is
        // being delivered in chunks. The frame header was already accepted,
        // so discard its remaining payload instead of failing the connection.
        if (offset != 0 && !is_idle_stream(fhr.stream_id)) {
            return InboundResult::keep_going();
        }
        return InboundResult::goaway(Http2ErrorCode::ProtocolError);
    }

    std::size_t logical_total = inbound_stream_.payload_end - inbound_stream_.payload_begin;
    std::size_t frame_start = offset;
    std::size_t frame_end = offset + length;
    std::size_t data_begin = inbound_stream_.payload_begin;
    std::size_t data_end = inbound_stream_.payload_end;
    std::size_t deliver_begin = std::max(frame_start, data_begin);
    std::size_t deliver_end = std::min(frame_end, data_end);
    std::size_t chunk_begin = deliver_begin > frame_start ? deliver_begin - frame_start : 0;
    std::size_t deliver_len = deliver_end > deliver_begin ? deliver_end - deliver_begin : 0;
    std::size_t data_pos = std::min(std::max(frame_start, data_begin), data_end);
    std::size_t data_offset = data_pos > data_begin ? data_pos - data_begin : 0;
    bool end_stream = ((fhr.flags & kFlagEndStream) != 0) && (frame_end >= fhr.length);

    if (deliver_len != 0 || end_stream) {
        // Zero-length deliveries (end_stream only) must not slice: the empty
        // stand-in for a drained chain has no control block to retain.
        mem::IoBuf payload;
        if (deliver_len != 0) {
            // Compact tiny DATA slices out of large read slabs so a small body
            // queued in Http2BodyRecvState does not pin a 64 KiB read buffer.
            constexpr std::size_t kCompactDataSliceMaxBytes = 256;
            constexpr std::size_t kCompactReadSlabMinCapacity = 4096;
            if (deliver_len <= kCompactDataSliceMaxBytes && buf.capacity() >= kCompactReadSlabMinCapacity) {
                payload = mem::IoBuf::allocate(deliver_len);
                if (!payload) {
                    return InboundResult::close_now(common::IoErr::NoMem);
                }
                std::memcpy(payload.writable_data(), buf.readable_data() + chunk_begin, deliver_len);
                payload.commit(deliver_len);
            } else {
                payload = buf.retain_slice(chunk_begin, deliver_len);
                if (!payload) {
                    return InboundResult::close_now(common::IoErr::NoMem);
                }
            }
        }
        common::IoErr err = stream->on_data_payload_recv(std::move(payload), data_offset, logical_total, end_stream);
        if (err != common::IoErr::None) {
            const Http2ErrorCode code =
                    stream->remote_end_stream_ ? Http2ErrorCode::StreamClosed : Http2ErrorCode::ProtocolError;
            handle_stream_error(fhr.stream_id, code, err);
            inbound_stream_.lease.reset();
            inbound_stream_.stream_id = fhr.stream_id;
            inbound_stream_.payload_begin = 0;
            inbound_stream_.payload_end = fhr.length;
            inbound_stream_.header_block_open = false;
            inbound_stream_.end_stream_pending = false;
            inbound_stream_.payload_mode = PayloadMode::Discard;
            if (frame_end >= fhr.length) {
                clear_inbound_stream();
            }
            return InboundResult::keep_going();
        }
        try_release_stream(*stream);
    }

    if (frame_end >= fhr.length) {
        clear_inbound_stream();
    }

    return InboundResult::keep_going();
}

// Sends GOAWAY with the wire error code, then finishes through the ordinary
// flush-and-close path so the frame actually reaches the peer. Invoked only
// at the single unwind point in drive_io().
void Http2Connection::close_after_connection_error(Http2ErrorCode code) noexcept {
    const common::IoErr reason = connection_error_io_err(code);
    if (terminal_error_ == common::IoErr::None) {
        terminal_error_ = reason;
    }
    if (state_ == State::Closed || state_ == State::Closing) {
        // Already terminating; a second close would only drop the pending flush.
        return;
    }
    if (state_ == State::Init || !transport_ || local_goaway_sent_ ||
        send_goaway(last_peer_stream_id_, code) != common::IoErr::None) {
        enter_closing(reason, false);
        return;
    }
    local_goaway_sent_ = true;
    stop_sending_requested_ = true;
    stop_sending_reason_ = reason;
    clear_inbound_stream();
    transition_state(State::Closing);
    if (state_ == State::Closed || outbound_closed_) {
        return;
    }
    close_flush_outbound_ = true;
    close_outbound();
    finish_connection();
}

common::IoErr Http2Connection::begin_discard_headers() noexcept {
    if (!discard_sink_) {
        discard_sink_.reset(new (std::nothrow) Http2HpackDiscardSink(
                effective_hpack_string_limit(options_.max_header_field_size),
                hard_header_list_discard_limit(options_.max_header_list_size)));
        if (!discard_sink_)
            return common::IoErr::NoMem;
    }
    discard_sink_->begin_block();
    inbound_hpack_decoder_.begin_block(discard_sink_.get(), &Http2HpackDiscardSink::ops());
    return common::IoErr::None;
}

Http2Connection::InboundResult Http2Connection::discard_headers(const FrameHeader &fhr, const mem::IoBuf &buf,
                                                                std::size_t offset, std::size_t length) noexcept {
    const auto begin = std::max(offset, inbound_stream_.payload_begin);
    const auto end = std::min(offset + length, inbound_stream_.payload_end);
    const bool last = offset + length == fhr.length && (fhr.flags & kFlagEndHeaders);
    if (end > begin || last) {
        static const std::uint8_t empty = 0;
        const auto *data = end > begin ? buf.readable_data() + begin - offset : &empty;
        const auto status = inbound_hpack_decoder_.decode(data, end > begin ? end - begin : 0, last);
        if (status != Http2HpackDecoder::DecodeStatus::Ok) {
            switch (status) {
                case Http2HpackDecoder::DecodeStatus::NoMem:
                    return InboundResult::goaway(Http2ErrorCode::InternalError);
                case Http2HpackDecoder::DecodeStatus::LimitExceeded:
                    return InboundResult::goaway(Http2ErrorCode::EnhanceYourCalm);
                case Http2HpackDecoder::DecodeStatus::CompressionError:
                case Http2HpackDecoder::DecodeStatus::Ok:
                    return InboundResult::goaway(Http2ErrorCode::CompressionError);
            }
        }
    }
    if (last) {
        const auto promised = inbound_stream_.promised_stream_id;
        discard_sink_->finish_block();
        clear_inbound_stream();
        if (promised)
            return InboundResult::from_io_err(send_rst_stream(promised, Http2ErrorCode::Cancel));
    }
    return InboundResult::keep_going();
}

Http2Connection::InboundResult Http2Connection::handle_headers_recv_status(Http2Stream::HeadersRecvStatus status,
                                                                           const FrameHeader &fhr,
                                                                           const mem::IoBuf &buf, std::size_t offset,
                                                                           std::size_t length) noexcept {
    switch (status) {
        case Http2Stream::HeadersRecvStatus::Ok:
            return InboundResult::keep_going();
        case Http2Stream::HeadersRecvStatus::BlockStartRejected: {
            FIBER_ASSERT(offset == 0 && fhr.type == Http2FrameType::Headers);
            handle_stream_error(fhr.stream_id, Http2ErrorCode::ProtocolError, common::IoErr::Invalid);
            if (state_ == State::Closing || state_ == State::Closed) {
                return InboundResult::keep_going();
            }
            inbound_stream_.payload_mode = PayloadMode::Discard;
            inbound_stream_.lease.reset();
            const common::IoErr discard_err = begin_discard_headers();
            if (discard_err != common::IoErr::None) {
                return InboundResult::close_now(discard_err);
            }
            return discard_headers(fhr, buf, offset, length);
        }
        case Http2Stream::HeadersRecvStatus::StreamProtocolError:
            handle_stream_error(fhr.stream_id, Http2ErrorCode::ProtocolError, common::IoErr::Invalid);
            clear_inbound_stream();
            return InboundResult::keep_going();
        case Http2Stream::HeadersRecvStatus::StreamHeaderTooLarge:
            handle_stream_error(fhr.stream_id, Http2ErrorCode::EnhanceYourCalm, common::IoErr::MessageTooLarge);
            clear_inbound_stream();
            return InboundResult::keep_going();
        case Http2Stream::HeadersRecvStatus::CompressionError:
            return InboundResult::goaway(Http2ErrorCode::CompressionError);
        case Http2Stream::HeadersRecvStatus::HeaderLimitExceeded:
            return InboundResult::goaway(Http2ErrorCode::EnhanceYourCalm);
        case Http2Stream::HeadersRecvStatus::NoMem:
            return InboundResult::close_now(common::IoErr::NoMem);
    }
    return InboundResult::goaway(Http2ErrorCode::InternalError);
}

Http2Connection::InboundResult Http2Connection::handle_push_promise_payload(const FrameHeader &fhr,
                                                                            const mem::IoBuf &buf, std::size_t offset,
                                                                            std::size_t length) noexcept {
    // A server never receives PUSH_PROMISE, and a client only tolerates one the
    // peer put in flight before acknowledging our ENABLE_PUSH=0.
    if (options_.role == ConnectionRole::Server || initial_settings_acked_) {
        return InboundResult::goaway(Http2ErrorCode::ProtocolError);
    }
    if (offset == 0) {
        const std::size_t prefix = 4 + ((fhr.flags & kFlagPadded) ? 1 : 0);
        if (fhr.length < prefix || length < prefix)
            return InboundResult::goaway(Http2ErrorCode::FrameSizeError);
        if (!is_local_stream_id(fhr.stream_id) || is_idle_stream(fhr.stream_id)) {
            return InboundResult::goaway(Http2ErrorCode::ProtocolError);
        }
        auto *associated = find_stream(fhr.stream_id);
        if (associated && associated->remote_end_stream_)
            return InboundResult::goaway(Http2ErrorCode::ProtocolError);
        const auto padding = (fhr.flags & kFlagPadded) ? buf.readable_data()[0] : 0;
        if (fhr.length < prefix + padding)
            return InboundResult::goaway(Http2ErrorCode::ProtocolError);
        const auto promised = parse_stream_id(buf.readable_data() + prefix - 4);
        if (!is_next_peer_stream_id(promised) || find_stream(promised))
            return InboundResult::goaway(Http2ErrorCode::ProtocolError);
        last_peer_stream_id_ = promised;
        clear_inbound_stream();
        inbound_stream_.payload_mode = PayloadMode::Discard;
        inbound_stream_.stream_id = fhr.stream_id;
        inbound_stream_.promised_stream_id = promised;
        inbound_stream_.payload_begin = prefix;
        inbound_stream_.payload_end = fhr.length - padding;
        inbound_stream_.header_block_open = (fhr.flags & kFlagEndHeaders) == 0;
        const auto err = begin_discard_headers();
        if (err != common::IoErr::None)
            return InboundResult::close_now(err);
    }
    return discard_headers(fhr, buf, offset, length);
}

Http2Connection::InboundResult Http2Connection::handle_headers_payload(const FrameHeader &fhr, const mem::IoBuf &buf,
                                                                       std::size_t offset,
                                                                       std::size_t length) noexcept {
    if (offset == 0) {
        if (fhr.stream_id == 0) {
            return InboundResult::goaway(Http2ErrorCode::ProtocolError);
        }
        std::uint8_t pad_length = 0;
        if ((fhr.flags & kFlagPadded) != 0) {
            if (length == 0)
                return InboundResult::goaway(Http2ErrorCode::ProtocolError);
            pad_length = buf.readable_data()[0];
        }
        std::size_t frame_prefix =
                ((fhr.flags & kFlagPadded) != 0 ? 1U : 0U) + ((fhr.flags & kFlagPriority) != 0 ? 5U : 0U);
        if (fhr.length < frame_prefix + pad_length) {
            return InboundResult::goaway(Http2ErrorCode::ProtocolError);
        }

        Http2Stream *stream = find_stream(fhr.stream_id);
        if (!stream) {
            if (!is_idle_stream(fhr.stream_id)) {
                if (is_peer_stream_id(fhr.stream_id)) {
                    // RFC 9113 §5.1.1 / §5.1: a peer-initiated stream id below the
                    // highest seen peer stream id is a PROTOCOL_ERROR connection error;
                    // a HEADERS frame on an already-closed peer stream is STREAM_CLOSED.
                    if (fhr.stream_id < last_peer_stream_id_) {
                        return InboundResult::goaway(Http2ErrorCode::ProtocolError);
                    }
                    return InboundResult::goaway(Http2ErrorCode::StreamClosed);
                }
                handle_stream_error(fhr.stream_id, Http2ErrorCode::StreamClosed, common::IoErr::Invalid);
                inbound_stream_.payload_mode = PayloadMode::Discard;
            } else {
                // Only a server opens streams the peer initiates; on a client
                // this is either an unsolicited push or a stream id it should
                // have opened itself.
                if (options_.role == ConnectionRole::Client)
                    return InboundResult::goaway(Http2ErrorCode::ProtocolError);
                stream = create_peer_stream(fhr.stream_id);
                if (!stream) {
                    if (!is_peer_stream_id(fhr.stream_id))
                        return InboundResult::goaway(Http2ErrorCode::ProtocolError);
                    last_peer_stream_id_ = fhr.stream_id;
                    handle_stream_error(fhr.stream_id, Http2ErrorCode::RefusedStream, common::IoErr::Canceled);
                    inbound_stream_.payload_mode = PayloadMode::Discard;
                }
            }
        } else if (stream->remote_end_stream_) {
            return InboundResult::goaway(Http2ErrorCode::StreamClosed);
        }
        if (inbound_stream_.payload_mode == PayloadMode::Discard) {
            auto err = begin_discard_headers();
            if (err != common::IoErr::None)
                return InboundResult::close_now(err);
        }
        inbound_stream_.lease = stream ? stream->lease() : Http2Stream::Lease{};
        inbound_stream_.stream_id = fhr.stream_id;
        inbound_stream_.payload_begin = frame_prefix;
        inbound_stream_.payload_end = fhr.length - pad_length;
        inbound_stream_.header_block_open = (fhr.flags & kFlagEndHeaders) == 0;
        inbound_stream_.end_stream_pending = (fhr.flags & kFlagEndStream) != 0;
        inbound_stream_.promised_stream_id = 0;
    }

    if (inbound_stream_.payload_mode == PayloadMode::Discard) {
        return discard_headers(fhr, buf, offset, length);
    }

    Http2Stream *stream = inbound_stream_.lease.get();
    if (!stream || inbound_stream_.stream_id != fhr.stream_id) {
        return InboundResult::goaway(Http2ErrorCode::ProtocolError);
    }

    std::size_t frame_start = offset;
    std::size_t frame_end = offset + length;
    std::size_t fragment_begin = inbound_stream_.payload_begin;
    std::size_t fragment_end = inbound_stream_.payload_end;
    std::size_t deliver_begin = std::max(frame_start, fragment_begin);
    std::size_t deliver_end = std::min(frame_end, fragment_end);
    std::size_t chunk_begin = deliver_begin > frame_start ? deliver_begin - frame_start : 0;
    std::size_t deliver_len = deliver_end > deliver_begin ? deliver_end - deliver_begin : 0;
    bool end_headers = ((fhr.flags & kFlagEndHeaders) != 0) && (frame_end >= fhr.length);
    bool end_stream = end_headers && inbound_stream_.end_stream_pending;

    const bool block_start = (offset == 0);
    if (block_start || deliver_len != 0 || end_headers || end_stream) {
        const std::uint8_t *payload_data = deliver_len != 0 ? buf.readable_data() + chunk_begin : nullptr;
        const Http2Stream::HeadersRecvStatus status =
                stream->on_headers_payload_recv(payload_data, deliver_len, block_start, end_headers, end_stream);
        if (status != Http2Stream::HeadersRecvStatus::Ok) {
            return handle_headers_recv_status(status, fhr, buf, offset, length);
        }
        try_release_stream(*stream);
    }

    if (frame_end >= fhr.length) {
        if (end_headers) {
            clear_inbound_stream();
        } else {
            inbound_stream_.payload_begin = 0;
            inbound_stream_.payload_end = 0;
        }
    }

    return InboundResult::keep_going();
}

Http2Connection::InboundResult Http2Connection::handle_continuation_payload(const FrameHeader &fhr,
                                                                            const mem::IoBuf &buf, std::size_t offset,
                                                                            std::size_t length) noexcept {
    if (offset == 0) {
        if (!inbound_stream_.header_block_open || fhr.stream_id != inbound_stream_.stream_id) {
            return InboundResult::goaway(Http2ErrorCode::ProtocolError);
        }
        inbound_stream_.payload_begin = 0;
        inbound_stream_.payload_end = fhr.length;
    }

    if (inbound_stream_.payload_mode == PayloadMode::Discard) {
        return discard_headers(fhr, buf, offset, length);
    }

    Http2Stream *stream = inbound_stream_.lease.get();
    if (!stream) {
        return InboundResult::goaway(Http2ErrorCode::ProtocolError);
    }

    std::size_t frame_start = offset;
    std::size_t frame_end = offset + length;
    bool end_headers = ((fhr.flags & kFlagEndHeaders) != 0) && (frame_end >= fhr.length);
    bool end_stream = end_headers && inbound_stream_.end_stream_pending;
    if (length != 0 || end_headers || end_stream) {
        const std::uint8_t *payload_data = length != 0 ? buf.readable_data() : nullptr;
        const Http2Stream::HeadersRecvStatus status =
                stream->on_headers_payload_recv(payload_data, length, false, end_headers, end_stream);
        if (status != Http2Stream::HeadersRecvStatus::Ok) {
            return handle_headers_recv_status(status, fhr, buf, offset, length);
        }
        try_release_stream(*stream);
    }

    if (frame_end >= fhr.length) {
        if (end_headers) {
            clear_inbound_stream();
        } else {
            inbound_stream_.payload_begin = 0;
            inbound_stream_.payload_end = 0;
        }
    }

    return InboundResult::keep_going();
}

Http2Connection::InboundResult Http2Connection::handle_settings_payload(const FrameHeader &fhr, const mem::IoBuf &buf,
                                                                        std::size_t offset,
                                                                        std::size_t length) noexcept {
    if (offset == 0) {
        settings_scratch_used_ = 0;
        if (fhr.stream_id != 0) {
            return InboundResult::goaway(Http2ErrorCode::ProtocolError);
        }
        if ((fhr.flags & kFlagSettingsAck) != 0) {
            if (fhr.length != 0) {
                return InboundResult::goaway(Http2ErrorCode::FrameSizeError);
            }
            initial_settings_acked_ = true;
            return InboundResult::keep_going();
        }
        if ((fhr.length % kSettingsParameterSize) != 0) {
            return InboundResult::goaway(Http2ErrorCode::FrameSizeError);
        }
    }

    if ((fhr.flags & kFlagSettingsAck) != 0) {
        return InboundResult::keep_going();
    }

    const std::uint8_t *pos = buf.readable_data();
    std::size_t remaining = length;
    while (remaining != 0) {
        std::size_t take = std::min<std::size_t>(remaining, kSettingsParameterSize - settings_scratch_used_);
        std::memcpy(settings_scratch_.data() + settings_scratch_used_, pos, take);
        settings_scratch_used_ += take;
        pos += take;
        remaining -= take;

        if (settings_scratch_used_ == kSettingsParameterSize) {
            std::uint16_t id = parse_u16(settings_scratch_.data());
            std::uint32_t value = parse_u32(settings_scratch_.data() + 2);
            InboundResult res = apply_settings_parameter(id, value);
            if (!res.ok()) {
                return res;
            }
            settings_scratch_used_ = 0;
        }
    }

    if (offset + length == fhr.length) {
        if (settings_scratch_used_ != 0) {
            return InboundResult::goaway(Http2ErrorCode::FrameSizeError);
        }
        // A frame without the MAX_CONCURRENT_STREAMS entry leaves the budget
        // where it was, so the completion itself has nothing to notify about:
        // per-entry diffs in apply_settings_parameter cover every change.
        peer_settings_received_ = true;
        return InboundResult::from_io_err(send_settings_ack());
    }

    return InboundResult::keep_going();
}

Http2Connection::InboundResult Http2Connection::handle_ping_payload(const FrameHeader &fhr, const mem::IoBuf &buf,
                                                                    std::size_t offset, std::size_t length) noexcept {
    if (offset == 0) {
        control_payload_used_ = 0;
        if (fhr.stream_id != 0) {
            return InboundResult::goaway(Http2ErrorCode::ProtocolError);
        }
        if (fhr.length != kPingPayloadSize) {
            return InboundResult::goaway(Http2ErrorCode::FrameSizeError);
        }
    }

    if (length != 0) {
        std::memcpy(control_payload_scratch_.data() + control_payload_used_, buf.readable_data(), length);
        control_payload_used_ += length;
    }

    if (offset + length != fhr.length) {
        return InboundResult::keep_going();
    }

    if ((fhr.flags & kFlagAck) != 0) {
        if (keepalive_ping_outstanding_ && std::memcmp(control_payload_scratch_.data(), keepalive_ping_payload_.data(),
                                                       keepalive_ping_payload_.size()) == 0) {
            keepalive_ping_outstanding_ = false;
        }
        return InboundResult::keep_going();
    }

    return InboundResult::from_io_err(send_ping_ack(control_payload_scratch_.data()));
}

Http2Connection::InboundResult Http2Connection::handle_window_update_payload(const FrameHeader &fhr,
                                                                             const mem::IoBuf &buf, std::size_t offset,
                                                                             std::size_t length) noexcept {
    if (offset == 0) {
        control_payload_used_ = 0;
        if (fhr.length != kWindowUpdatePayloadSize) {
            return InboundResult::goaway(Http2ErrorCode::FrameSizeError);
        }
    }

    if (length != 0) {
        std::memcpy(control_payload_scratch_.data() + control_payload_used_, buf.readable_data(), length);
        control_payload_used_ += length;
    }

    if (offset + length != fhr.length) {
        return InboundResult::keep_going();
    }

    std::uint32_t increment = parse_u32(control_payload_scratch_.data()) & 0x7fffffffU;
    if (increment == 0) {
        if (fhr.stream_id == 0) {
            return InboundResult::goaway(Http2ErrorCode::ProtocolError);
        }
        handle_stream_error(fhr.stream_id, Http2ErrorCode::ProtocolError, common::IoErr::Invalid);
        return InboundResult::keep_going();
    }

    if (fhr.stream_id == 0) {
        const std::int32_t current_window = conn_send_window_;
        std::int64_t next_window = static_cast<std::int64_t>(current_window) + static_cast<std::int64_t>(increment);
        if (next_window > kMaxFlowControlWindow) {
            return InboundResult::goaway(Http2ErrorCode::FlowControlError);
        }
        update_connection_send_window(static_cast<std::int32_t>(increment));
        return InboundResult::keep_going();
    }

    Http2Stream *stream = streams_.find(fhr.stream_id);
    if (!stream) {
        return is_idle_stream(fhr.stream_id) ? InboundResult::goaway(Http2ErrorCode::ProtocolError)
                                             : InboundResult::keep_going();
    }

    std::int64_t next_window = static_cast<std::int64_t>(stream->send_window_) + static_cast<std::int64_t>(increment);
    if (next_window > kMaxFlowControlWindow) {
        handle_stream_error(fhr.stream_id, Http2ErrorCode::FlowControlError, common::IoErr::Invalid);
        return InboundResult::keep_going();
    }

    stream->update_send_window(static_cast<std::int32_t>(increment));
    return InboundResult::keep_going();
}

Http2Connection::InboundResult Http2Connection::handle_rst_stream_payload(const FrameHeader &fhr, const mem::IoBuf &buf,
                                                                          std::size_t offset,
                                                                          std::size_t length) noexcept {
    if (offset == 0) {
        control_payload_used_ = 0;
        if (fhr.stream_id == 0) {
            return InboundResult::goaway(Http2ErrorCode::ProtocolError);
        }
        if (fhr.length != kRstStreamPayloadSize) {
            return InboundResult::goaway(Http2ErrorCode::FrameSizeError);
        }
    }

    if (length != 0) {
        std::memcpy(control_payload_scratch_.data() + control_payload_used_, buf.readable_data(), length);
        control_payload_used_ += length;
    }

    if (offset + length != fhr.length) {
        return InboundResult::keep_going();
    }

    Http2Stream *stream = streams_.find(fhr.stream_id);
    if (!stream) {
        return is_idle_stream(fhr.stream_id) ? InboundResult::goaway(Http2ErrorCode::ProtocolError)
                                             : InboundResult::keep_going();
    }

    stream->on_rst_recv(static_cast<Http2ErrorCode>(parse_u32(control_payload_scratch_.data())));
    try_release_stream(*stream);
    return InboundResult::keep_going();
}

Http2Connection::InboundResult Http2Connection::handle_goaway_payload(const FrameHeader &fhr, const mem::IoBuf &buf,
                                                                      std::size_t offset, std::size_t length) noexcept {
    if (offset == 0) {
        control_payload_used_ = 0;
        if (fhr.stream_id != 0) {
            return InboundResult::goaway(Http2ErrorCode::ProtocolError);
        }
        if (fhr.length < kGoawayMinimumPayloadSize) {
            return InboundResult::goaway(Http2ErrorCode::FrameSizeError);
        }
    }

    std::size_t take = std::min<std::size_t>(length, control_payload_scratch_.size() - control_payload_used_);
    if (take != 0) {
        std::memcpy(control_payload_scratch_.data() + control_payload_used_, buf.readable_data(), take);
        control_payload_used_ += take;
    }

    if (offset + length != fhr.length) {
        return InboundResult::keep_going();
    }

    std::uint32_t last_stream_id = parse_stream_id(control_payload_scratch_.data());
    Http2ErrorCode error_code = static_cast<Http2ErrorCode>(parse_u32(control_payload_scratch_.data() + 4));
    handle_peer_goaway(last_stream_id, error_code);
    return InboundResult::keep_going();
}

Http2Connection::InboundResult Http2Connection::apply_settings_parameter(std::uint16_t id,
                                                                         std::uint32_t value) noexcept {
    switch (id) {
        case kSettingsHeaderTableSize:
            // Every outbound header block starts by selecting a zero-sized
            // dynamic table, so the peer's upper bound cannot restrict it.
            return InboundResult::keep_going();
        case kSettingsEnablePush:
            if (value > 1) {
                return InboundResult::goaway(Http2ErrorCode::ProtocolError);
            }
            if (options_.role == ConnectionRole::Client && value == 1) {
                return InboundResult::goaway(Http2ErrorCode::ProtocolError);
            }
            peer_enable_push_ = value != 0;
            return InboundResult::keep_going();
        case kSettingsMaxConcurrentStreams: {
            // The stored budget is the advertised value clamped by our own
            // limit, and only a change of that clamped result notifies.
            const std::uint32_t budget_before = peer_advertised_max_concurrent_streams_;
            peer_advertised_max_concurrent_streams_ = std::min(options_.local_concurrent_streams_limit, value);
            if (peer_advertised_max_concurrent_streams_ != budget_before) {
                on_local_stream_attach_capacity_changed();
            }
            return InboundResult::keep_going();
        }
        case kSettingsInitialWindowSize:
            return apply_peer_initial_stream_window(value);
        case kSettingsMaxFrameSize:
            if (value < kDefaultMaxFrameSize || value > kMaxFrameSizeLimit) {
                return InboundResult::goaway(Http2ErrorCode::ProtocolError);
            }
            peer_max_outbound_frame_size_ = value;
            return InboundResult::keep_going();
        case kSettingsMaxHeaderListSize:
            return InboundResult::keep_going();
        case kSettingsEnableConnectProtocol:
            if (value > 1) {
                return InboundResult::goaway(Http2ErrorCode::ProtocolError);
            }
            peer_enable_connect_protocol_ = value != 0;
            return InboundResult::keep_going();
        default:
            return InboundResult::keep_going();
    }
}

Http2Connection::InboundResult Http2Connection::apply_peer_initial_stream_window(std::uint32_t value) noexcept {
    if (value > static_cast<std::uint32_t>(kMaxFlowControlWindow)) {
        return InboundResult::goaway(Http2ErrorCode::FlowControlError);
    }

    std::int64_t delta = static_cast<std::int64_t>(value) - static_cast<std::int64_t>(peer_initial_stream_send_window_);
    if (delta != 0) {
        bool overflowed = false;
        streams_.for_each([&](Http2Stream &stream) {
            if (overflowed) {
                return;
            }
            std::int64_t next_window = static_cast<std::int64_t>(stream.send_window()) + delta;
            if (next_window > kMaxFlowControlWindow || next_window < -kMaxFlowControlWindow - 1) {
                overflowed = true;
                return;
            }
            stream.update_send_window(static_cast<std::int32_t>(delta));
        });
        if (overflowed) {
            // A SETTINGS flow-control error is connection-fatal, so streams already
            // updated during this pass are torn down and do not need rollback.
            return InboundResult::goaway(Http2ErrorCode::FlowControlError);
        }
    }

    peer_initial_stream_send_window_ = static_cast<std::int32_t>(value);
    return InboundResult::keep_going();
}

common::IoErr Http2Connection::send_initial_flight() noexcept {
    const bool announce_push_disabled = options_.role == ConnectionRole::Client;
    const bool announce_max_header_list_size = options_.max_header_list_size != 0;
    const std::size_t settings_count = 3 + (announce_max_header_list_size ? 1 : 0) +
                                       (options_.enable_connect_protocol ? 1 : 0) + (announce_push_disabled ? 1 : 0);
    const std::size_t settings_payload_size = settings_count * kSettingsParameterSize;
    bool send_client_preface = options_.role == ConnectionRole::Client;
    bool send_conn_window_update =
            options_.initial_connection_recv_window > static_cast<std::uint32_t>(kInitialFlowControlWindow);
    std::size_t total_size = kFrameHeaderSize + settings_payload_size;
    if (send_client_preface) {
        total_size += kClientPreface.size();
    }
    if (send_conn_window_update) {
        total_size += kFrameHeaderSize + kWindowUpdatePayloadSize;
    }
    return alloc_and_enqueue_control(total_size, [&](std::uint8_t *dst) noexcept {
        std::uint8_t *out = dst;
        if (send_client_preface) {
            std::memcpy(out, kClientPreface.data(), kClientPreface.size());
            out += kClientPreface.size();
        }

        encode_http2_frame_header(out, static_cast<std::uint32_t>(settings_payload_size), Http2FrameType::Settings, 0,
                                  0);
        out += kFrameHeaderSize;
        if (announce_push_disabled) {
            out = append_u16(out, kSettingsEnablePush);
            out = append_u32(out, 0);
        }
        out = append_u16(out, kSettingsMaxConcurrentStreams);
        out = append_u32(out, options_.local_max_concurrent_streams);
        out = append_u16(out, kSettingsInitialWindowSize);
        out = append_u32(out, configured_initial_stream_recv_window());
        out = append_u16(out, kSettingsMaxFrameSize);
        out = append_u32(out, options_.max_frame_size);
        if (announce_max_header_list_size) {
            out = append_u16(out, kSettingsMaxHeaderListSize);
            out = append_u32(out, options_.max_header_list_size);
        }
        if (options_.enable_connect_protocol) {
            out = append_u16(out, kSettingsEnableConnectProtocol);
            out = append_u32(out, 1);
        }

        if (send_conn_window_update) {
            std::uint32_t increment =
                    options_.initial_connection_recv_window - static_cast<std::uint32_t>(kInitialFlowControlWindow);
            encode_http2_frame_header(out, kWindowUpdatePayloadSize, Http2FrameType::WindowUpdate, 0, 0);
            out += kFrameHeaderSize;
            out = append_u32(out, increment & 0x7fffffffU);
        }
    });
}

common::IoErr Http2Connection::send_settings_ack() noexcept {
    return alloc_and_enqueue_control(kFrameHeaderSize, [&](std::uint8_t *dst) noexcept {
        encode_http2_frame_header(dst, 0, Http2FrameType::Settings, kFlagSettingsAck, 0);
    });
}

common::IoErr Http2Connection::send_ping_ack(const std::uint8_t *opaque_data) noexcept {
    return alloc_and_enqueue_control(kFrameHeaderSize + kPingPayloadSize, [&](std::uint8_t *dst) noexcept {
        encode_http2_frame_header(dst, kPingPayloadSize, Http2FrameType::Ping, kFlagAck, 0);
        std::memcpy(dst + kFrameHeaderSize, opaque_data, kPingPayloadSize);
    });
}

common::IoErr Http2Connection::send_window_update(std::uint32_t stream_id, std::uint32_t increment) noexcept {
    if (increment == 0 || increment > static_cast<std::uint32_t>(kMaxFlowControlWindow)) {
        return common::IoErr::Invalid;
    }

    return alloc_and_enqueue_control(kFrameHeaderSize + kWindowUpdatePayloadSize, [&](std::uint8_t *dst) noexcept {
        encode_http2_frame_header(dst, kWindowUpdatePayloadSize, Http2FrameType::WindowUpdate, 0, stream_id);
        append_u32(dst + kFrameHeaderSize, increment);
    });
}

common::IoErr Http2Connection::send_rst_stream(std::uint32_t stream_id, Http2ErrorCode error_code) noexcept {
    return alloc_and_enqueue_control(kFrameHeaderSize + kRstStreamPayloadSize, [&](std::uint8_t *dst) noexcept {
        encode_http2_frame_header(dst, kRstStreamPayloadSize, Http2FrameType::RstStream, 0, stream_id);
        append_u32(dst + kFrameHeaderSize, static_cast<std::uint32_t>(error_code));
    });
}

common::IoErr Http2Connection::send_goaway(std::uint32_t last_stream_id, Http2ErrorCode error_code) noexcept {
    return alloc_and_enqueue_control(kFrameHeaderSize + kGoawayMinimumPayloadSize, [&](std::uint8_t *dst) noexcept {
        encode_http2_frame_header(dst, kGoawayMinimumPayloadSize, Http2FrameType::Goaway, 0, 0);
        std::uint8_t *out = append_u32(dst + kFrameHeaderSize, last_stream_id & 0x7fffffffU);
        append_u32(out, static_cast<std::uint32_t>(error_code));
    });
}

common::IoErr Http2Connection::maybe_replenish_connection_recv_window() noexcept {
    if (std::cmp_greater(conn_recv_window_remaining_, options_.connection_recv_window_low_watermark)) {
        return common::IoErr::None;
    }

    if (std::cmp_greater_equal(conn_recv_window_remaining_, conn_recv_window_target_)) {
        return common::IoErr::None;
    }

    std::uint32_t increment = conn_recv_window_target_ - static_cast<std::uint32_t>(conn_recv_window_remaining_);
    common::IoErr err = send_window_update(0, increment);
    if (err != common::IoErr::None) {
        return err;
    }
    conn_recv_window_remaining_ = static_cast<std::int32_t>(conn_recv_window_target_);
    return common::IoErr::None;
}

std::uint32_t Http2Connection::configured_initial_stream_recv_window() const noexcept {
    if (options_.initial_stream_recv_window != 0) {
        return options_.initial_stream_recv_window;
    }
    return static_cast<std::uint32_t>(options_.initial_stream_send_window);
}

void Http2Connection::handle_stream_error(std::uint32_t stream_id, Http2ErrorCode error_code,
                                          common::IoErr pending_result) noexcept {
    (void) send_rst_stream(stream_id, error_code);

    Http2Stream *stream = find_stream(stream_id);
    if (!stream) {
        return;
    }

    stream->close(pending_result);
    try_release_stream(*stream);
}

Http2Stream *Http2Connection::find_stream(std::uint32_t stream_id) noexcept { return streams_.find(stream_id); }

const Http2Stream *Http2Connection::find_stream(std::uint32_t stream_id) const noexcept {
    return streams_.find(stream_id);
}

Http2Stream *Http2Connection::create_peer_stream(std::uint32_t stream_id) noexcept {
    if (!can_accept_peer_stream(stream_id) || find_stream(stream_id)) {
        return nullptr;
    }

    Http2Stream::Lease stream = alloc_peer_stream(stream_id);
    if (!stream) {
        return nullptr;
    }
    Http2Stream *stream_ptr = stream.get();
    stream_ptr->attach_to_connection(*this, stream_id);
    stream_ptr->active_ = true;
    stream_ptr->opening_committed_ = true;
    stream_ptr->send_window_ = peer_initial_stream_send_window_;
    stream_ptr->recv_window_target_ = configured_initial_stream_recv_window();
    stream_ptr->recv_window_low_watermark_ = options_.stream_recv_window_low_watermark;
    stream_ptr->recv_window_remaining_ = static_cast<std::int32_t>(stream_ptr->recv_window_target_);
    if (!streams_.insert(std::move(stream))) {
        stream_ptr->attached_to_connection_ = false;
        stream_ptr->conn_ = nullptr;
        stream_ptr->stream_id_ = 0;
        stream_ptr->active_ = false;
        stream_ptr->close_reason_ = common::IoErr::NoMem;
        return nullptr;
    }
    owned_stream_list_.push_back(*stream_ptr);

    last_peer_stream_id_ = stream_id;
    ++peer_active_stream_count_;
    on_local_stream_attach_capacity_changed();
    return stream_ptr;
}

common::IoResult<Http2Stream::Lease> Http2Connection::try_attach_local_stream(Http2Stream &stream) noexcept {
    if (stream.attached_to_connection_ || stream.conn_ != nullptr || stream.stream_id_ != 0) {
        return std::unexpected(common::IoErr::Invalid);
    }

    const common::IoErr gate = local_stream_attach_status();
    if (gate != common::IoErr::None) {
        return std::unexpected(gate);
    }

    const std::uint32_t stream_id = next_local_stream_id_;
    if (find_stream(stream_id) != nullptr) {
        return std::unexpected(common::IoErr::Already);
    }

    stream.attach_to_connection(*this, stream_id);
    stream.active_ = true;
    stream.send_window_ = peer_initial_stream_send_window_;
    stream.recv_window_target_ = configured_initial_stream_recv_window();
    stream.recv_window_low_watermark_ = options_.stream_recv_window_low_watermark;
    stream.recv_window_remaining_ = static_cast<std::int32_t>(stream.recv_window_target_);

    Http2Stream::Lease lease = Http2Stream::Lease::adopt(&stream);
    if (!streams_.insert(std::move(lease))) {
        // insert() only takes the lease on success; on failure the moved-from
        // Lease still carries nothing and release_raw() is defensive.
        // NOLINTNEXTLINE(bugprone-use-after-move)
        (void) lease.release_raw();
        stream.attached_to_connection_ = false;
        stream.conn_ = nullptr;
        stream.stream_id_ = 0;
        stream.active_ = false;
        return std::unexpected(common::IoErr::NoMem);
    }
    owned_stream_list_.push_back(stream);

    last_local_stream_id_ = stream_id;
    const std::uint32_t last_usable_stream_id =
            options_.role == ConnectionRole::Client ? kMaxStreamId : kMaxStreamId - 1U;
    if (stream_id == last_usable_stream_id) {
        local_stream_ids_exhausted_ = true;
    } else {
        next_local_stream_id_ += 2U;
    }
    ++local_active_stream_count_;
    auto result = stream.lease();
    on_local_stream_attach_capacity_changed();
    return result;
}

void Http2Connection::detach_stream(Http2Stream &stream) noexcept {
    if (!stream.attached_to_connection_) {
        return;
    }

    Http2Stream::Lease held = streams_.erase(stream.stream_id_);
    if (is_peer_stream_id(stream.stream_id_) && peer_active_stream_count_ != 0) {
        --peer_active_stream_count_;
    }
    if (is_local_stream_id(stream.stream_id_) && local_active_stream_count_ != 0) {
        --local_active_stream_count_;
    }
    owned_stream_list_.erase(stream);
    stream.attached_to_connection_ = false;
    stream.conn_ = nullptr;
    stream.active_ = false;
    if (state_ == State::Closing) {
        finish_connection();
        return;
    }
    on_local_stream_attach_capacity_changed();
    maybe_enter_closing_from_draining();
}

void Http2Connection::try_release_stream(Http2Stream &stream) noexcept {
    if (!stream.ready_for_connection_release()) {
        return;
    }
    if (!stream.attached_to_connection_) {
        return;
    }
    if (stream.outbound_hook_.state_ != Http2OutboundHook::State::Idle ||
        stream.outbound_kind_ != Http2OutboundKind::None) {
        return;
    }
    if (inbound_stream_.header_block_open && inbound_stream_.lease.get() == &stream) {
        return;
    }
    detach_stream(stream);
}

bool Http2Connection::can_accept_peer_stream(std::uint32_t stream_id) const noexcept {
    return state_ == State::Running && stream_id != 0 && is_peer_stream_id(stream_id) &&
           is_next_peer_stream_id(stream_id) && peer_active_stream_count_ < options_.local_max_concurrent_streams;
}

common::IoErr Http2Connection::local_stream_attach_status() const noexcept {
    const bool local_session_ready =
            state_ == State::Running || (options_.role == ConnectionRole::Client && state_ == State::Start);
    if (!local_session_ready) {
        if (state_ == State::Draining || state_ == State::Closing || state_ == State::Closed) {
            return common::IoErr::Canceled;
        }
        return common::IoErr::Invalid;
    }
    if (peer_goaway_received_ || local_stream_ids_exhausted_) {
        return common::IoErr::Canceled;
    }
    if (available_local_stream_slots() == 0) {
        return common::IoErr::Busy;
    }
    return common::IoErr::None;
}

std::size_t Http2Connection::available_local_stream_slots() const noexcept {
    const std::size_t limit = static_cast<std::size_t>(peer_advertised_max_concurrent_streams_);
    return limit > local_active_stream_count_ ? limit - local_active_stream_count_ : 0;
}

void Http2Connection::on_local_stream_attach_capacity_changed() noexcept {
    // A capacity change raised from inside the callback is folded into one more
    // pass so an observer that reacts by closing or retiring cannot recurse.
    if (capacity_dispatch_running_) {
        capacity_dispatch_again_ = true;
        return;
    }
    capacity_dispatch_running_ = true;
    do {
        capacity_dispatch_again_ = false;
        apply_local_stream_attach_capacity_change();
        if (ops_.on_capacity_change != nullptr) {
            ops_.on_capacity_change(ctx_, *this);
        }
    } while (capacity_dispatch_again_);
    capacity_dispatch_running_ = false;
}

void Http2Connection::transition_state(State next) noexcept {
    if (state_ == next) {
        return;
    }
    state_ = next;
    // A transition raised from inside the callback is folded into one more
    // pass so an observer that reacts by closing or draining cannot recurse.
    if (state_dispatch_running_) {
        state_dispatch_again_ = true;
        return;
    }
    state_dispatch_running_ = true;
    do {
        state_dispatch_again_ = false;
        if (ops_.on_state_change != nullptr) {
            ops_.on_state_change(ctx_, *this);
        }
    } while (state_dispatch_again_);
    state_dispatch_running_ = false;
}

// Observers read the new capacity themselves; the connection only has to keep
// its own close bookkeeping moving.
void Http2Connection::apply_local_stream_attach_capacity_change() noexcept {
    if (state_ == State::Closing) {
        finish_connection();
        return;
    }
    if (state_ == State::Draining) {
        maybe_enter_closing_from_draining();
    }
}

bool Http2Connection::is_next_peer_stream_id(std::uint32_t stream_id) const noexcept {
    return is_peer_stream_id(stream_id) && stream_id > last_peer_stream_id_;
}

void Http2Connection::handle_peer_goaway(std::uint32_t last_stream_id, Http2ErrorCode error_code) noexcept {
    // The Running -> Draining transition inside notifies the state hook, which
    // is what cancels attach waiters: refusing new local streams is exactly
    // what an observer needs to hear.
    apply_peer_goaway(last_stream_id, error_code);
}

void Http2Connection::apply_peer_goaway(std::uint32_t last_stream_id, Http2ErrorCode /*error_code*/) noexcept {
    peer_goaway_received_ = true;
    if (state_ == State::Running) {
        transition_state(State::Draining);
    }
    close_streams_after_goaway(last_stream_id);
    if (!local_goaway_sent_ && state_ != State::Closing && state_ != State::Closed) {
        common::IoErr err = send_goaway(last_peer_stream_id_, Http2ErrorCode::NoError);
        if (err != common::IoErr::None) {
            enter_closing(err);
            return;
        }
        local_goaway_sent_ = true;
    }
    maybe_enter_closing_from_draining();
}

void Http2Connection::close_streams_after_goaway(std::uint32_t last_stream_id) noexcept {
    for (Http2Stream *stream = owned_stream_list_.front(); stream != nullptr;) {
        Http2Stream *next = owned_stream_list_.next_of(*stream);
        if (is_local_stream_id(stream->stream_id_) && stream->stream_id_ > last_stream_id) {
            Http2Stream::Lease held = stream->lease();
            stream->close(common::IoErr::Canceled);
            try_release_stream(*stream);
        }
        stream = next;
    }
}

bool Http2Connection::is_idle_stream(std::uint32_t stream_id) const noexcept {
    if (stream_id == 0 || streams_.find(stream_id)) {
        return false;
    }
    if (is_local_stream_id(stream_id)) {
        return stream_id > last_local_stream_id_;
    }
    if (is_peer_stream_id(stream_id)) {
        return stream_id > last_peer_stream_id_;
    }
    return false;
}

bool Http2Connection::is_local_stream_id(std::uint32_t stream_id) const noexcept {
    if (stream_id == 0) {
        return false;
    }
    bool odd = (stream_id & 1U) != 0;
    if (options_.role == ConnectionRole::Client) {
        return odd;
    }
    return !odd;
}

bool Http2Connection::is_peer_stream_id(std::uint32_t stream_id) const noexcept {
    if (stream_id == 0) {
        return false;
    }
    return !is_local_stream_id(stream_id);
}

std::chrono::milliseconds Http2Connection::current_read_timeout() const noexcept {
    if (keepalive_ping_outstanding_) {
        // Grace an outstanding keepalive PING grants the peer to prove itself
        // alive with any inbound bytes. One third of the read timeout, floored
        // at 10s so a probe never waits sub-RTT noise; the floor itself scales
        // down with timeouts below 10s so millisecond-scale configurations keep
        // the two-phase behavior.
        const std::chrono::milliseconds floor =
                std::min<std::chrono::milliseconds>(std::chrono::seconds(10), options_.read_timeout);
        return std::max(floor, options_.read_timeout / 3);
    }
    return options_.read_timeout;
}

void Http2Connection::update_connection_send_window(std::int32_t delta) noexcept {
    conn_send_window_ += delta;
    if (delta > 0) {
        wake_connection_window_waiters();
    }
}

common::IoErr Http2Connection::handle_read_timeout() noexcept {
    if (stop_sending_requested_ || state_ != State::Running) {
        return common::IoErr::TimedOut;
    }
    if (keepalive_ping_outstanding_) {
        return common::IoErr::TimedOut;
    }
    return send_keepalive_ping();
}

common::IoErr Http2Connection::send_keepalive_ping() noexcept {
    ++keepalive_ping_sequence_;
    append_u64(keepalive_ping_payload_.data(), keepalive_ping_sequence_);
    common::IoErr err = alloc_and_enqueue_control(
            kFrameHeaderSize + keepalive_ping_payload_.size(), [&](std::uint8_t *dst) noexcept {
                encode_http2_frame_header(dst, static_cast<std::uint32_t>(keepalive_ping_payload_.size()),
                                          Http2FrameType::Ping, 0, 0);
                std::memcpy(dst + kFrameHeaderSize, keepalive_ping_payload_.data(), keepalive_ping_payload_.size());
            });
    if (err == common::IoErr::None) {
        keepalive_ping_outstanding_ = true;
        if (transport_) {
            inbound_io_.ping_sent_at = transport_->loop().now();
        }
    }
    return err;
}

common::IoErr Http2Connection::start_client_session() noexcept {
    common::IoErr err = send_initial_flight();
    if (err != common::IoErr::None) {
        stop_sending_requested_ = true;
        stop_sending_reason_ = err;
        abort_outbound(err);
        transition_state(State::Closing);
        return err;
    }
    transition_state(State::Running);
    return common::IoErr::None;
}

common::IoErr Http2Connection::start_server_session() noexcept {
    transition_state(State::Start);
    return common::IoErr::None;
}

void Http2Connection::stop_sending(common::IoErr reason) noexcept { enter_closing(reason); }

common::IoErr Http2Connection::start_draining() noexcept {
    if (stop_sending_requested_) {
        return stop_sending_reason_;
    }
    if (state_ == State::Closed || state_ == State::Closing) {
        return common::IoErr::Canceled;
    }
    if (state_ == State::Init || state_ == State::Start) {
        return common::IoErr::Invalid;
    }
    if (state_ == State::Draining) {
        return common::IoErr::None;
    }

    common::IoErr err = send_goaway(last_peer_stream_id_, Http2ErrorCode::NoError);
    if (err != common::IoErr::None) {
        enter_closing(err);
        return err;
    }

    local_goaway_sent_ = true;
    transition_state(State::Draining);
    maybe_enter_closing_from_draining();
    return common::IoErr::None;
}

void Http2Connection::enter_closing(common::IoErr reason, bool report_error) noexcept {
    if (state_ == State::Closed) {
        return;
    }
    if (state_ == State::Init) {
        stop_sending_requested_ = true;
        stop_sending_reason_ = reason;
        if (report_error && reason != common::IoErr::None) {
            terminal_error_ = reason;
        }
        abort_outbound(reason);
        close_finished_ = true;
        transition_state(State::Closed);
        return;
    }
    stop_sending_requested_ = true;
    stop_sending_reason_ = reason;
    if (report_error && reason != common::IoErr::None) {
        terminal_error_ = reason;
    }
    close_flush_outbound_ = false;
    transition_state(State::Closing);
    if (state_ == State::Closed)
        return;
    clear_inbound_stream();
    abort_outbound(reason);
    finish_connection();
}

// Parks a DATA send that still has payload but no window to send it in.
bool Http2Connection::wait_for_send_window(Http2Stream &stream) noexcept {
    if (stream.outbound_kind_ != Http2OutboundKind::Data || stream.outbound_pending_flow_controlled_bytes_ == 0) {
        return false;
    }
    Http2OutboundHook &hook = stream.outbound_hook_;
    if (stream.send_window_ <= 0) {
        hook.state_ = Http2OutboundHook::State::WaitStreamWindow;
        return true;
    }
    if (conn_send_window_ <= 0) {
        hook.state_ = Http2OutboundHook::State::WaitConnWindow;
        connection_window_waiters_.push_back(hook);
        return true;
    }
    return false;
}

// Queues the stream to encode its next batch on the pump. Nothing is encoded
// or charged to a window before then, so the send can still be withdrawn.
void Http2Connection::queue_stream_send(Http2Stream &stream) noexcept {
    FIBER_ASSERT(stream.conn_ == this);
    FIBER_ASSERT(stream.outbound_operation_);
    FIBER_ASSERT(stream.outbound_kind_ != Http2OutboundKind::None);
    FIBER_ASSERT(stream.outbound_hook_.state_ == Http2OutboundHook::State::Idle);
    FIBER_ASSERT(!outbound_closed_);
    if (wait_for_send_window(stream)) {
        return;
    }

    Http2OutboundHook &hook = stream.outbound_hook_;
    hook.state_ = Http2OutboundHook::State::Ready;
    outbound_ready_queue_.push_back(hook);
    schedule_io_pump();
}

// Encodes the stream's next batch straight onto the in-flight chain, packing
// into its tail buffer where there is room. Once there it must reach the wire,
// so the windows are charged for good.
void Http2Connection::encode_stream_batch(Http2Stream &stream) noexcept {
    FIBER_ASSERT(stream.conn_ == this);
    FIBER_ASSERT(stream.outbound_operation_);
    FIBER_ASSERT(stream.outbound_kind_ != Http2OutboundKind::None);
    FIBER_ASSERT(stream.outbound_hook_.state_ == Http2OutboundHook::State::Idle);
    // Streams encoded first, or a smaller SETTINGS_INITIAL_WINDOW_SIZE, can
    // spend the windows while this one waits in the ready queue.
    if (wait_for_send_window(stream)) {
        return;
    }

    const std::size_t pending_flow_controlled = stream.outbound_pending_flow_controlled_bytes_;
    std::uint32_t payload_budget = 0;
    if (stream.outbound_kind_ == Http2OutboundKind::Data && pending_flow_controlled != 0) {
        payload_budget = static_cast<std::uint32_t>(
                std::min<std::size_t>({pending_flow_controlled, static_cast<std::size_t>(stream.send_window_),
                                       static_cast<std::size_t>(conn_send_window_), kStreamOutboundBatchBytes}));
        FIBER_ASSERT(payload_budget != 0);
    }

    Http2OutboundEncodeRequest request;
    request.stream_id = stream.stream_id_;
    request.max_frame_size = peer_max_outbound_frame_size_;
    request.max_hpack_string_size = effective_hpack_string_limit(options_.max_header_field_size);
    request.payload_budget = payload_budget;
    Http2OutboundEncodeTarget target(inflight_outbound_chain_);
    Http2OutboundEncodeResult result;
    outbound_encoding_ = true;
    common::IoErr err = stream.encode_outbound_batch(request, target, result);
    outbound_encoding_ = false;
    if (err == common::IoErr::None && (target.empty() || result.flow_controlled_bytes > payload_budget)) {
        err = common::IoErr::Invalid;
    }
    if (err == common::IoErr::None && result.operation_final_batch &&
        result.flow_controlled_bytes != pending_flow_controlled &&
        !stream.outbound_operation_.ops->allow_partial_final_batch) {
        err = common::IoErr::Invalid;
    }
    if (err != common::IoErr::None) {
        // The partial batch leaves the chain, so only this operation fails.
        target.rollback();
        stream.notify_outbound_send_done(err, false);
        return;
    }
    FIBER_ASSERT(!result.end_stream || result.operation_final_batch);

    stream.outbound_pending_flow_controlled_bytes_ =
            result.operation_final_batch ? 0 : pending_flow_controlled - result.flow_controlled_bytes;
    conn_send_window_ -= static_cast<std::int32_t>(result.flow_controlled_bytes);
    stream.send_window_ -= static_cast<std::int32_t>(result.flow_controlled_bytes);
    if (stream.outbound_kind_ == Http2OutboundKind::Headers) {
        stream.opening_committed_ = true;
    }

    outbound_appended_bytes_ += target.total_bytes();

    Http2OutboundHook &hook = stream.outbound_hook_;
    hook.inflight_end_ = outbound_appended_bytes_;
    hook.completion_result_ = common::IoErr::None;
    hook.operation_final_batch_ = result.operation_final_batch;
    hook.end_stream_ = result.end_stream;
    hook.state_ = Http2OutboundHook::State::InFlight;
    inflight_outbound_hooks_.push_back(hook);
}

// Encodes ready streams while the in-flight chain holds less than the
// watermark, so a control frame never waits behind more than the watermark
// plus one batch.
void Http2Connection::encode_ready_streams() noexcept {
    if (outbound_closed_) {
        FIBER_ASSERT(outbound_ready_queue_.empty());
        return;
    }
    while (inflight_outbound_chain_.readable_bytes() < kOutboundEncodeWatermark) {
        Http2OutboundHook *hook = outbound_ready_queue_.front();
        if (!hook) {
            return;
        }
        outbound_ready_queue_.erase(*hook);
        hook->state_ = Http2OutboundHook::State::Idle;
        encode_stream_batch(*static_cast<Http2Stream *>(hook->ctx_));
    }
}

// Called by the stream once it has bound the operation.
common::IoErr Http2Connection::stream_send_status() const noexcept {
    if (state_ == State::Init || state_ == State::Closed || !transport_ || !transport_->valid()) {
        return common::IoErr::Invalid;
    }
    if (stop_sending_requested_) {
        return stop_sending_reason_;
    }
    if (outbound_closed_ || state_ == State::Closing) {
        return stop_sending_reason_ != common::IoErr::None ? stop_sending_reason_ : common::IoErr::Canceled;
    }
    return common::IoErr::None;
}

common::IoErr Http2Connection::request_stream_send(Http2Stream &stream) noexcept {
    FIBER_ASSERT(stream.conn_ == this);
    FIBER_ASSERT(stream.outbound_operation_);
    FIBER_ASSERT(stream.outbound_kind_ == Http2OutboundKind::None);
    FIBER_ASSERT(stream.outbound_hook_.state_ == Http2OutboundHook::State::Idle);
    const common::IoErr status = stream_send_status();
    if (status != common::IoErr::None) {
        return status;
    }

    stream.outbound_kind_ = stream.outbound_operation_.ops->kind;
    queue_stream_send(stream);
    return common::IoErr::None;
}

// Withdraws a send that is not encoded yet: no window was charged and
// nothing reaches the peer.
bool Http2Connection::cancel_queued_stream_send(Http2Stream &stream) noexcept {
    Http2OutboundHook &hook = stream.outbound_hook_;
    switch (hook.state_) {
        case Http2OutboundHook::State::Ready:
            outbound_ready_queue_.erase(hook);
            break;
        case Http2OutboundHook::State::WaitConnWindow:
            connection_window_waiters_.erase(hook);
            break;
        case Http2OutboundHook::State::WaitStreamWindow:
            break;
        case Http2OutboundHook::State::Idle:
        case Http2OutboundHook::State::InFlight:
            return false;
    }
    hook.state_ = Http2OutboundHook::State::Idle;
    stream.outbound_kind_ = Http2OutboundKind::None;
    stream.outbound_pending_flow_controlled_bytes_ = 0;
    return true;
}

void Http2Connection::cancel_stream_send(Http2Stream &stream, common::IoErr reason) noexcept {
    // A send not yet encoded is withdrawn; an encoded batch drains first and
    // then reports `reason`.
    (void) cancel_queued_stream_send(stream);
    stream.outbound_kind_ = Http2OutboundKind::None;
    if (stream.outbound_hook_.state_ == Http2OutboundHook::State::InFlight) {
        stream.outbound_hook_.completion_result_ = reason;
    } else if (stream.outbound_operation_) {
        stream.notify_outbound_send_done(reason, false);
    }
}

void Http2Connection::on_stream_send_window_update(Http2Stream &stream) noexcept {
    if (outbound_closed_ || stop_sending_requested_) {
        return;
    }
    Http2OutboundHook &hook = stream.outbound_hook_;
    if (hook.state_ != Http2OutboundHook::State::WaitStreamWindow || stream.send_window_ <= 0 ||
        stream.close_reason_ != common::IoErr::None) {
        return;
    }
    hook.state_ = Http2OutboundHook::State::Idle;
    queue_stream_send(stream);
}

void Http2Connection::wake_connection_window_waiters() noexcept {
    if (conn_send_window_ <= 0 || outbound_closed_ || stop_sending_requested_) {
        return;
    }
    // Every waiter requeues. Encoding charges the window in queue order, and a
    // stream that finds it spent again parks behind the rest.
    while (Http2OutboundHook *hook = connection_window_waiters_.front()) {
        connection_window_waiters_.erase(*hook);
        hook->state_ = Http2OutboundHook::State::Idle;
        auto &stream = *static_cast<Http2Stream *>(hook->ctx_);
        if (stream.close_reason_ != common::IoErr::None) {
            stream.outbound_kind_ = Http2OutboundKind::None;
            continue;
        }
        queue_stream_send(stream);
    }
}

// Drops both kinds of window wait without notifying their operations: closing
// the streams reports them.
void Http2Connection::clear_window_waits() noexcept {
    while (Http2OutboundHook *hook = connection_window_waiters_.front()) {
        connection_window_waiters_.erase(*hook);
        hook->state_ = Http2OutboundHook::State::Idle;
        auto *stream = static_cast<Http2Stream *>(hook->ctx_);
        FIBER_ASSERT(stream != nullptr);
        stream->outbound_kind_ = Http2OutboundKind::None;
        stream->outbound_pending_flow_controlled_bytes_ = 0;
    }
    for (Http2Stream *stream = owned_stream_list_.front(); stream != nullptr;
         stream = owned_stream_list_.next_of(*stream)) {
        if (stream->outbound_hook_.state_ == Http2OutboundHook::State::WaitStreamWindow) {
            stream->outbound_hook_.state_ = Http2OutboundHook::State::Idle;
            stream->outbound_kind_ = Http2OutboundKind::None;
            stream->outbound_pending_flow_controlled_bytes_ = 0;
        }
    }
}

void Http2Connection::finish_written_outbound_hooks(std::size_t bytes_written) noexcept {
    outbound_written_bytes_ += bytes_written;
    while (Http2OutboundHook *hook = inflight_outbound_hooks_.front()) {
        if (hook->inflight_end_ > outbound_written_bytes_) {
            break;
        }
        inflight_outbound_hooks_.erase(*hook);
        hook->state_ = Http2OutboundHook::State::Idle;
        common::IoErr completion_result = std::exchange(hook->completion_result_, common::IoErr::None);
        hook->send_done_cb_(*hook, completion_result);
    }
}

common::IoResult<Http2Connection::OutboundPumpResult> Http2Connection::pump_outbound(std::size_t byte_budget) noexcept {
    OutboundPumpResult result;
    byte_budget = std::max<std::size_t>(byte_budget, 1);
    // A TLS transport writes one record group per try_writev, so keep writing until
    // the transport blocks, the queue drains or the byte budget is spent
    // instead of handing each record back to the loop. Ready streams are
    // encoded just ahead of each write, against the windows of that moment.
    while (!outbound_stopped_ && state_ != State::Closed && result.bytes_written < byte_budget) {
        encode_ready_streams();
        if (inflight_outbound_chain_.empty()) {
            // Not idle while the transport still drains what it accepted
            // (outbound_idle): a close cannot cut those bytes off.
            if (outbound_closed_ && outbound_idle()) {
                outbound_stopped_ = true;
            }
            return result;
        }
        if (!transport_ || !transport_->valid()) {
            abort_outbound(common::IoErr::Invalid);
            return std::unexpected(common::IoErr::Invalid);
        }
        if (!transport_->write_ready()) {
            // Blocked, or still draining bytes it accepted (TLS): a write
            // could only fail. The write subscription resumes the pump.
            return result;
        }

        common::IoResult<std::size_t> written_result = transport_->try_writev(inflight_outbound_chain_);
        if (!written_result) {
            if (written_result.error() == common::IoErr::WouldBlock) {
                return result; // the transport now tests not ready
            }
            abort_outbound(written_result.error());
            return std::unexpected(written_result.error());
        }
        if (*written_result == 0) {
            abort_outbound(common::IoErr::ConnReset);
            return std::unexpected(common::IoErr::ConnReset);
        }

        result.bytes_written += *written_result;
        finish_written_outbound_hooks(*written_result);
    }
    // The budget ran out: continue only while the transport still takes
    // bytes, else the write subscription resumes the pump.
    result.needs_reschedule = !outbound_stopped_ && !transport_write_blocked() &&
                              (!inflight_outbound_chain_.empty() || !outbound_ready_queue_.empty());
    if (outbound_closed_ && outbound_idle()) {
        outbound_stopped_ = true;
        result.needs_reschedule = false;
    }
    return result;
}

bool Http2Connection::outbound_idle() const noexcept {
    return outbound_ready_queue_.empty() && inflight_outbound_hooks_.empty() && inflight_outbound_chain_.empty() &&
           connection_window_waiters_.empty() && !transport_write_blocked();
}

bool Http2Connection::inbound_wanted() const noexcept {
    return !inbound_eof_ && (state_ == State::Start || state_ == State::Running || state_ == State::Draining);
}

bool Http2Connection::transport_write_blocked() const noexcept {
    // Ready implies everything accepted is on the wire. Not Ready also covers
    // a socket that has not reported writable yet, which costs one wait for
    // an edge that comes at once. A closed transport has dropped whatever it
    // held.
    return transport_ && transport_->valid() && !transport_->write_ready();
}

void Http2Connection::close_outbound() noexcept {
    if (outbound_closed_) {
        return;
    }
    outbound_closed_ = true;
    clear_window_waits();
    // Withdraw queued sends that have not been encoded yet; closing the
    // streams reports their operations once the in-flight chain finishes.
    while (Http2OutboundHook *hook = outbound_ready_queue_.front()) {
        outbound_ready_queue_.erase(*hook);
        hook->state_ = Http2OutboundHook::State::Idle;
        auto *stream = static_cast<Http2Stream *>(hook->ctx_);
        FIBER_ASSERT(stream != nullptr);
        stream->outbound_kind_ = Http2OutboundKind::None;
        stream->outbound_pending_flow_controlled_bytes_ = 0;
    }
    if (outbound_idle()) {
        outbound_stopped_ = true;
    }
    schedule_io_pump();
}

void Http2Connection::abort_outbound(common::IoErr reason) noexcept {
    if (outbound_stopped_) {
        return;
    }
    outbound_stop_reason_ = reason != common::IoErr::None ? reason : common::IoErr::Canceled;
    outbound_closed_ = true;

    // Frames may be partly on the wire (a TCP short write, or a TLS batch cut
    // mid-frame): close the transport rather than leave the peer a torn frame.
    if (!inflight_outbound_chain_.empty() && transport_ && transport_->valid()) {
        transport_->close();
    }

    clear_window_waits();
    while (Http2OutboundHook *hook = outbound_ready_queue_.front()) {
        outbound_ready_queue_.erase(*hook);
        drop_outbound_hook(*hook);
    }
    while (Http2OutboundHook *hook = inflight_outbound_hooks_.front()) {
        inflight_outbound_hooks_.erase(*hook);
        drop_outbound_hook(*hook);
    }
    inflight_outbound_chain_.clear();
    outbound_stopped_ = true;
}

void Http2Connection::drop_outbound_hook(Http2OutboundHook &hook) noexcept {
    const common::IoErr completion =
            hook.completion_result_ != common::IoErr::None ? hook.completion_result_ : outbound_stop_reason_;
    hook.completion_result_ = common::IoErr::None;
    hook.operation_final_batch_ = false;
    hook.end_stream_ = false;
    hook.state_ = Http2OutboundHook::State::Idle;
    auto *stream = static_cast<Http2Stream *>(hook.ctx_);
    FIBER_ASSERT(stream != nullptr);
    stream->outbound_kind_ = Http2OutboundKind::None;
    // These bytes never finish on the wire, so the operation waiting on them
    // hears it here. A stream closed while the batch was in flight is not told
    // again when the connection closes its streams. Only the operation is
    // notified: the stream's idle path would re-enter connection teardown.
    stream->notify_outbound_send_done(completion, false);
}

void Http2Connection::on_stream_outbound_idle(Http2Stream &stream) noexcept {
    if (stream.close_reason_ == common::IoErr::None && stream.outbound_kind_ != Http2OutboundKind::None) {
        if (outbound_closed_ || stop_sending_requested_) {
            stream.outbound_kind_ = Http2OutboundKind::None;
            stream.outbound_pending_flow_controlled_bytes_ = 0;
        } else {
            queue_stream_send(stream);
        }
    }
    try_release_stream(stream);
}

void Http2Connection::clear_inbound_stream() noexcept {
    inbound_stream_.lease.reset();
    inbound_stream_.stream_id = 0;
    inbound_stream_.payload_begin = 0;
    inbound_stream_.payload_end = 0;
    inbound_stream_.header_block_open = false;
    inbound_stream_.end_stream_pending = false;
    inbound_stream_.payload_mode = PayloadMode::Deliver;
    inbound_stream_.promised_stream_id = 0;
}

Http2Stream::Lease Http2Connection::alloc_peer_stream(std::uint32_t stream_id) noexcept {
    FIBER_ASSERT(ops_.create_peer_stream != nullptr);
    return ops_.create_peer_stream(ctx_, stream_id, *this);
}

void Http2Connection::close_all_streams(common::IoErr result) noexcept {
    for (Http2Stream *stream = owned_stream_list_.front(); stream != nullptr;) {
        Http2Stream *next = owned_stream_list_.next_of(*stream);
        Http2Stream::Lease held = stream->lease();
        stream->close(result);
        try_release_stream(*stream);
        stream = next;
    }
}

void Http2Connection::maybe_enter_closing_from_draining() noexcept {
    if (stop_sending_requested_ || state_ != State::Draining) {
        return;
    }
    if (!streams_.empty()) {
        return;
    }
    if (!local_goaway_sent_) {
        return;
    }

    transition_state(State::Closing);
    if (state_ == State::Closed || stop_sending_requested_) {
        return;
    }
    close_flush_outbound_ = true;
    stop_sending_requested_ = true;
    stop_sending_reason_ = common::IoErr::Canceled;
    clear_inbound_stream();
    close_all_streams(common::IoErr::Canceled);
    close_outbound();
    schedule_io_pump();
    finish_connection();
}

} // namespace fiber::http
