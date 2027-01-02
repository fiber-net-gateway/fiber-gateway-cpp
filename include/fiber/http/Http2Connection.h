#ifndef FIBER_HTTP_HTTP2_CONNECTION_H
#define FIBER_HTTP_HTTP2_CONNECTION_H

#include <array>
#include <chrono>
#include <concepts>
#include <cstddef>
#include <cstring>
#include <functional>
#include <memory>
#include <type_traits>
#include <utility>

#include "../common/Assert.h"
#include "../common/IntrusiveList.h"
#include "../common/IoError.h"
#include "../common/NonCopyable.h"
#include "../common/NonMovable.h"
#include "../common/mem/IoBuf.h"
#include "Http2HpackDecoder.h"
#include "Http2OutboundHook.h"
#include "Http2Protocol.h"
#include "Http2Stream.h"
#include "Http2StreamTable.h"
#include "HttpConnectionInfo.h"
#include "HttpHeaderLimits.h"
#include "HttpTransport.h"

namespace fiber::http {

class ServerHttp2Request;
class Http2HpackDiscardSink;

class Http2Connection : public common::NonCopyable, public common::NonMovable {
public:
    enum class ConnectionRole : std::uint8_t {
        Client,
        Server,
    };

    enum class State : std::uint8_t {
        Init,
        Start,
        Running,
        Draining,
        Closing,
        Closed,
    };

    using FrameHeader = Http2FrameHeader;
    using CloseResult = common::IoResult<void>;
    using CapacityCallback = void (*)(void *ctx, Http2Connection &connection) noexcept;

    // Constructed with one borrowed owner context. Notifications run inline and
    // must not destroy the owner/connection or drive a nested event loop.
    struct Ops {
        // Required for servers and rejected for clients: server push is not
        // supported, so a client announces ENABLE_PUSH=0 and treats an
        // unsolicited peer-initiated stream as a connection error.
        Http2Stream::Lease (*create_peer_stream)(void *ctx, std::uint32_t stream_id,
                                                 Http2Connection &connection) noexcept = nullptr;
        void (*on_state_change)(void *ctx, Http2Connection &connection) noexcept = nullptr;
        // Reports updated capacity and attachment changes for streams in either
        // direction. Reentrant notifications may coalesce. Closing may omit
        // detach notifications; owners must also observe on_state_change.
        void (*on_capacity_change)(void *ctx, Http2Connection &connection) noexcept = nullptr;
    };

    struct Options {
        ConnectionRole role = ConnectionRole::Server;
        std::size_t read_buffer_size = static_cast<std::size_t>(64 * 1024) - mem::kIoBufControlBlockSize;
        // Inbound-idle deadline: while running, expiry sends a keepalive PING and
        // the peer then has keepalive grace (one third of this, floored at 10s,
        // scaled down for shorter timeouts) to answer with any inbound bytes
        // before the connection is closed. Outside the running state, or when the
        // peer never answers, expiry closes with TimedOut. max() disables.
        std::chrono::milliseconds read_timeout = std::chrono::seconds(75);
        std::chrono::milliseconds write_timeout = std::chrono::seconds(30);
        std::uint32_t max_frame_size = 16384;
        // Maximum decoded size of a single header field (name + value). Zero disables.
        std::uint32_t max_header_field_size = static_cast<std::uint32_t>(kDefaultMaxHeaderFieldSize);
        // Maximum uncompressed header list size (RFC 9113 section 6.5.2,
        // sum(name + value + 32)) advertised via SETTINGS_MAX_HEADER_LIST_SIZE.
        // Zero disables.
        std::uint32_t max_header_list_size = static_cast<std::uint32_t>(kDefaultMaxHeaderListSize);
        // The budget for streams we create, in one knob: it is the assumption
        // before the peer's SETTINGS arrives and the permanent clamp after —
        // the live budget is min(this, the peer's
        // SETTINGS_MAX_CONCURRENT_STREAMS), and a SETTINGS frame without the
        // entry simply leaves it where it was.
        std::uint32_t local_concurrent_streams_limit = 512;
        // SETTINGS_MAX_CONCURRENT_STREAMS that we advertise to the peer and
        // enforce for peer-created streams on this connection.
        std::uint32_t local_max_concurrent_streams = 128;
        std::uint32_t initial_connection_recv_window = 0x7fffffffU;
        std::uint32_t connection_recv_window_low_watermark = 16 * 1024 * 1024;
        std::uint32_t initial_stream_recv_window = 64 * 1024;
        std::uint32_t stream_recv_window_low_watermark = 16 * 1024;
        std::int32_t initial_connection_send_window = 65535;
        std::int32_t initial_stream_send_window = 65535;
        bool enable_connect_protocol = false;
    };

    ~Http2Connection();

    Http2Connection(Options options, void *ctx, const Ops &ops);

    // Must be called on transport->loop(). A successful start owns and drives
    // transport I/O until closure; no run coroutine is required.
    common::IoErr start(std::unique_ptr<HttpTransport> transport) noexcept;

    // Sink for inbound frame types this connection does not implement; the
    // built-in behavior is to ignore them. Deliberately not a virtual: the
    // connection stays free of vtables so it can sit inside intrusive
    // containers by value.
    using FramePayloadHook = common::IoErr (*)(void *ctx, const FrameHeader &fhr, const mem::IoBuf &buf,
                                               std::size_t offset, std::size_t length) noexcept;
    void set_frame_payload_hook(FramePayloadHook hook, void *ctx) noexcept;
    void clear_frame_payload_hook() noexcept;

    [[nodiscard]] common::IoErr terminal_error() const noexcept { return terminal_error_; }
    // Immediate fast path. Returns Busy when the peer's concurrent-stream budget is exhausted.
    [[nodiscard]] common::IoResult<Http2Stream::Lease> try_attach_local_stream(Http2Stream &stream) noexcept;
    void shutdown(common::IoErr reason = common::IoErr::Canceled) noexcept;
    void graceful_shutdown() noexcept;
    [[nodiscard]] State state() const noexcept { return state_; }
    // Includes locally and remotely initiated, and half-closed, streams.
    // Query on the owning event loop; detached leases do not count.
    [[nodiscard]] bool has_active_streams() const noexcept { return !streams_.empty(); }
    [[nodiscard]] bool peer_settings_received() const noexcept { return peer_settings_received_; }
    [[nodiscard]] bool peer_enable_connect_protocol() const noexcept { return peer_enable_connect_protocol_; }

    // Ops notifications run inline and coalesce reentrant changes independently.
    // Closed reports protocol closure, not permission to destroy this object:
    // owners defer completion through Http2CloseGate until this stack unwinds.

    // The budget attach admission actually uses: the peer's
    // SETTINGS_MAX_CONCURRENT_STREAMS clamped by local_concurrent_streams_limit,
    // which is also the assumption before the peer's SETTINGS arrives.
    [[nodiscard]] std::uint32_t peer_max_concurrent_streams() const noexcept {
        return peer_advertised_max_concurrent_streams_;
    }
    [[nodiscard]] std::size_t local_active_stream_count() const noexcept { return local_active_stream_count_; }
    // Locally initiated streams that can be attached right now, already net of
    // the slots handed to resumed attach waiters.
    [[nodiscard]] std::size_t available_local_stream_slots() const noexcept;
    [[nodiscard]] bool peer_goaway_received() const noexcept { return peer_goaway_received_; }
    // can be attached, Busy while the peer budget is full, Canceled once the
    // connection is draining, closing, or out of local stream ids, Invalid
    // before the session starts. Waiting callers use this to tell "retry later"
    // What try_attach_local_stream would return right now: None when a stream
    // apart from "never again"; see Http2LocalStreamGate.
    [[nodiscard]] common::IoErr local_stream_attach_status() const noexcept;
    [[nodiscard]] bool accepts_new_local_stream() const noexcept {
        return local_stream_attach_status() == common::IoErr::None;
    }
    // NOLINTNEXTLINE(readability-make-member-function-const) non-const twin returns a mutable reference
    [[nodiscard]] event::EventLoop &loop() noexcept {
        FIBER_ASSERT(transport_ != nullptr);
        return transport_->loop();
    }
    [[nodiscard]] const event::EventLoop &loop() const noexcept {
        FIBER_ASSERT(transport_ != nullptr);
        return transport_->loop();
    }
    // NOLINTNEXTLINE(readability-make-member-function-const) non-const twin returns a mutable reference
    [[nodiscard]] HttpTransport &transport() noexcept {
        FIBER_ASSERT(transport_ != nullptr);
        return *transport_;
    }
    [[nodiscard]] const HttpTransport &transport() const noexcept {
        FIBER_ASSERT(transport_ != nullptr);
        return *transport_;
    }
    [[nodiscard]] std::uint64_t connection_id() const noexcept { return connection_id_; }

protected:
    [[nodiscard]] std::uint64_t next_peer_request_number() noexcept { return ++peer_request_count_; }
    Http2Stream *find_stream(std::uint32_t stream_id) noexcept;
    const Http2Stream *find_stream(std::uint32_t stream_id) const noexcept;
    void update_connection_send_window(std::int32_t delta) noexcept;
    void stop_sending(common::IoErr reason = common::IoErr::Canceled) noexcept;
    [[nodiscard]] std::int32_t connection_send_window() const noexcept { return conn_send_window_; }
    [[nodiscard]] std::uint32_t peer_max_outbound_frame_size() const noexcept { return peer_max_outbound_frame_size_; }
    [[nodiscard]] ConnectionRole role() const noexcept { return options_.role; }
    [[nodiscard]] bool peer_enable_push() const noexcept { return peer_enable_push_; }
    [[nodiscard]] bool local_enable_connect_protocol() const noexcept { return options_.enable_connect_protocol; }
    [[nodiscard]] std::uint32_t local_max_header_field_size() const noexcept { return options_.max_header_field_size; }
    [[nodiscard]] std::uint32_t local_max_header_list_size() const noexcept { return options_.max_header_list_size; }
    [[nodiscard]] bool has_stream(std::uint32_t stream_id) const noexcept {
        return streams_.find(stream_id) != nullptr;
    }
    [[nodiscard]] bool outbound_stopped() const noexcept { return outbound_stopped_; }
    [[nodiscard]] Http2HpackDecoder &inbound_hpack_decoder() noexcept { return inbound_hpack_decoder_; }
    [[nodiscard]] const Http2HpackDecoder &inbound_hpack_decoder() const noexcept { return inbound_hpack_decoder_; }

private:
    enum class ParsePhase : std::uint8_t {
        Preface,
        FrameHeader,
        FramePayload,
    };

    struct InboundIoState {
        mem::IoBufChain read_buf{};
        FrameHeader current_header{};
        std::chrono::steady_clock::time_point last_inbound_at{};
        std::chrono::steady_clock::time_point ping_sent_at{};
        std::uint32_t payload_remaining = 0;
        std::size_t payload_offset = 0;
        ParsePhase phase = ParsePhase::FrameHeader;
    };

    // Outcome of parsing or handling inbound HTTP/2 bytes.
    // Protocol violations carry only the wire Http2ErrorCode for GOAWAY;
    // local/transport fatal failures carry only common::IoErr and close
    // immediately without sending GOAWAY.
    struct InboundResult {
        enum class Action : std::uint8_t {
            Continue,
            CloseWithGoaway,
            CloseImmediate,
        };

        Action action = Action::Continue;
        union {
            Http2ErrorCode wire_code;
            common::IoErr io_err;
        };

        constexpr InboundResult() noexcept : wire_code(Http2ErrorCode::NoError) {}

        [[nodiscard]] constexpr bool ok() const noexcept { return action == Action::Continue; }
        [[nodiscard]] constexpr bool close_with_goaway() const noexcept { return action == Action::CloseWithGoaway; }
        [[nodiscard]] constexpr bool close_immediate() const noexcept { return action == Action::CloseImmediate; }

        [[nodiscard]] static constexpr InboundResult keep_going() noexcept { return {}; }
        [[nodiscard]] static constexpr InboundResult goaway(Http2ErrorCode code) noexcept {
            InboundResult result;
            result.action = Action::CloseWithGoaway;
            result.wire_code = code;
            return result;
        }
        [[nodiscard]] static constexpr InboundResult close_now(common::IoErr err) noexcept {
            InboundResult result;
            result.action = Action::CloseImmediate;
            result.io_err = err;
            return result;
        }
        [[nodiscard]] static constexpr InboundResult from_io_err(common::IoErr err) noexcept {
            return err == common::IoErr::None ? keep_going() : close_now(err);
        }
    };

    // A pump stops when its direction tests not ready (the persistent
    // transport subscription resumes it) or when a budget runs out
    // (needs_reschedule: no edge will announce what is left).
    struct ReadPumpResult {
        std::size_t bytes_read = 0;
        bool needs_reschedule = false;
        InboundResult inbound{};
    };

    struct OutboundPumpResult {
        std::size_t bytes_written = 0;
        bool needs_reschedule = false;
    };

    // Governs the rest of the current frame's payload, header block or DATA.
    // Discarded header blocks still run through the HPACK decoder, so the
    // dynamic table stays in sync with the peer.
    enum class PayloadMode : std::uint8_t { Deliver, Discard };

    struct InboundStream {
        Http2Stream::Lease lease{};
        std::uint32_t stream_id = 0;
        std::size_t payload_begin = 0;
        std::size_t payload_end = 0;
        bool header_block_open = false;
        bool end_stream_pending = false;
        PayloadMode payload_mode = PayloadMode::Deliver;
        // Non-zero only for a PUSH_PROMISE being discarded: RST_STREAM(CANCEL)
        // goes to this id once its header block has been decoded. This is what
        // distinguishes a promise discard from any other discarded block.
        std::uint32_t promised_stream_id = 0;
    };

    InboundResult handle_push_promise_payload(const FrameHeader &fhr, const mem::IoBuf &buf, std::size_t offset,
                                              std::size_t length) noexcept;
    common::IoErr begin_discard_headers() noexcept;
    InboundResult discard_headers(const FrameHeader &fhr, const mem::IoBuf &buf, std::size_t offset,
                                  std::size_t length) noexcept;
    InboundResult handle_headers_recv_status(Http2Stream::HeadersRecvStatus status, const FrameHeader &fhr,
                                             const mem::IoBuf &buf, std::size_t offset, std::size_t length) noexcept;
    void close_after_connection_error(Http2ErrorCode code) noexcept;
    InboundResult consume_incoming_frame_payload(const FrameHeader &fhr, const mem::IoBuf &buf, std::size_t offset,
                                                 std::size_t length) noexcept;
    InboundResult handle_data_payload(const FrameHeader &fhr, const mem::IoBuf &buf, std::size_t offset,
                                      std::size_t length) noexcept;
    InboundResult handle_headers_payload(const FrameHeader &fhr, const mem::IoBuf &buf, std::size_t offset,
                                         std::size_t length) noexcept;
    InboundResult handle_continuation_payload(const FrameHeader &fhr, const mem::IoBuf &buf, std::size_t offset,
                                              std::size_t length) noexcept;
    InboundResult handle_settings_payload(const FrameHeader &fhr, const mem::IoBuf &buf, std::size_t offset,
                                          std::size_t length) noexcept;
    InboundResult handle_ping_payload(const FrameHeader &fhr, const mem::IoBuf &buf, std::size_t offset,
                                      std::size_t length) noexcept;
    InboundResult handle_window_update_payload(const FrameHeader &fhr, const mem::IoBuf &buf, std::size_t offset,
                                               std::size_t length) noexcept;
    InboundResult handle_rst_stream_payload(const FrameHeader &fhr, const mem::IoBuf &buf, std::size_t offset,
                                            std::size_t length) noexcept;
    InboundResult handle_goaway_payload(const FrameHeader &fhr, const mem::IoBuf &buf, std::size_t offset,
                                        std::size_t length) noexcept;
    InboundResult apply_settings_parameter(std::uint16_t id, std::uint32_t value) noexcept;
    InboundResult apply_peer_initial_stream_window(std::uint32_t value) noexcept;
    common::IoErr send_initial_flight() noexcept;
    common::IoErr send_settings_ack() noexcept;
    common::IoErr send_ping_ack(const std::uint8_t *opaque_data) noexcept;
    common::IoErr send_window_update(std::uint32_t stream_id, std::uint32_t increment) noexcept;
    common::IoErr send_rst_stream(std::uint32_t stream_id, Http2ErrorCode error_code) noexcept;
    common::IoErr send_goaway(std::uint32_t last_stream_id, Http2ErrorCode error_code) noexcept;
    [[nodiscard]] common::IoErr maybe_replenish_connection_recv_window() noexcept;
    [[nodiscard]] std::uint32_t configured_initial_stream_recv_window() const noexcept;
    void handle_stream_error(std::uint32_t stream_id, Http2ErrorCode error_code,
                             common::IoErr pending_result = common::IoErr::Canceled) noexcept;
    Http2Stream *create_peer_stream(std::uint32_t stream_id) noexcept;
    void detach_stream(Http2Stream &stream) noexcept;
    void try_release_stream(Http2Stream &stream) noexcept;
    bool can_accept_peer_stream(std::uint32_t stream_id) const noexcept;
    void on_local_stream_attach_capacity_changed() noexcept;
    void apply_local_stream_attach_capacity_change() noexcept;
    // The single funnel for state_ changes in live code: assigns and fires the
    // state callback. Same-value writes are ignored; the destructor writes
    // state_ directly because nothing may observe a dying connection.
    void transition_state(State next) noexcept;
    void apply_peer_goaway(std::uint32_t last_stream_id, Http2ErrorCode error_code) noexcept;
    bool is_next_peer_stream_id(std::uint32_t stream_id) const noexcept;
    void handle_peer_goaway(std::uint32_t last_stream_id, Http2ErrorCode error_code) noexcept;
    void close_streams_after_goaway(std::uint32_t last_stream_id) noexcept;
    [[nodiscard]] bool is_idle_stream(std::uint32_t stream_id) const noexcept;
    [[nodiscard]] bool is_local_stream_id(std::uint32_t stream_id) const noexcept;
    [[nodiscard]] bool is_peer_stream_id(std::uint32_t stream_id) const noexcept;
    template<typename T>
    static constexpr bool kAlwaysFalse = false;
    // A fresh buffer for one control frame keeps room for the next few, which
    // pack into it while it is still the in-flight chain's tail.
    static constexpr std::size_t kControlFrameBufferCapacity = 256;

    template<typename Encoder>
    [[nodiscard]] static common::IoErr invoke_control_encoder(std::uint8_t *dst, std::size_t bytes,
                                                              Encoder &&encoder) noexcept {
        if constexpr (std::invocable<Encoder &, std::uint8_t *, std::size_t>) {
            using Result = std::invoke_result_t<Encoder &, std::uint8_t *, std::size_t>;
            if constexpr (std::same_as<Result, void>) {
                std::invoke(encoder, dst, bytes);
                return common::IoErr::None;
            } else if constexpr (std::same_as<Result, bool>) {
                return std::invoke(encoder, dst, bytes) ? common::IoErr::None : common::IoErr::Invalid;
            } else if constexpr (std::same_as<Result, common::IoErr>) {
                return std::invoke(encoder, dst, bytes);
            } else {
                static_assert(kAlwaysFalse<Result>, "encoder must return void, bool, or common::IoErr");
            }
        } else if constexpr (std::invocable<Encoder &, std::uint8_t *>) {
            using Result = std::invoke_result_t<Encoder &, std::uint8_t *>;
            if constexpr (std::same_as<Result, void>) {
                std::invoke(encoder, dst);
                return common::IoErr::None;
            } else if constexpr (std::same_as<Result, bool>) {
                return std::invoke(encoder, dst) ? common::IoErr::None : common::IoErr::Invalid;
            } else if constexpr (std::same_as<Result, common::IoErr>) {
                return std::invoke(encoder, dst);
            } else {
                static_assert(kAlwaysFalse<Result>, "encoder must return void, bool, or common::IoErr");
            }
        } else {
            static_assert(kAlwaysFalse<Encoder>,
                          "encoder must be invocable as (std::uint8_t *) or (std::uint8_t *, std::size_t)");
        }
    }

    template<typename Encoder>
    [[nodiscard]] common::IoErr alloc_and_enqueue_control(std::size_t bytes, Encoder &&encoder) noexcept {
        event::EventLoop *owner_loop = transport_ ? &transport_->loop() : event::EventLoop::current_or_null();
        if (bytes == 0 || !owner_loop || !owner_loop->in_loop()) {
            return common::IoErr::Invalid;
        }
        if (outbound_stop_reason_ != common::IoErr::None) {
            return outbound_stop_reason_;
        }
        if (outbound_closed_) {
            return common::IoErr::Canceled;
        }

        // Control frames carry no completion: they go straight to the tail of
        // the in-flight chain, behind at most the encode watermark of DATA,
        // and pack into its tail buffer when there is room. One appended in
        // the middle of a stream's encode would split that stream's frames.
        FIBER_ASSERT(!outbound_encoding_);
        Http2OutboundEncodeTarget target(inflight_outbound_chain_);
        std::uint8_t *dst = nullptr;
        std::size_t room = 0;
        common::IoErr err = target.acquire(bytes, kControlFrameBufferCapacity, dst, room);
        if (err != common::IoErr::None) {
            return err;
        }
        err = invoke_control_encoder(dst, bytes, std::forward<Encoder>(encoder));
        if (err != common::IoErr::None) {
            return err;
        }
        target.commit(bytes);
        outbound_appended_bytes_ += bytes;
        schedule_io_pump();
        return common::IoErr::None;
    }

    [[nodiscard]] common::IoErr stream_send_status() const noexcept;
    [[nodiscard]] common::IoErr request_stream_send(Http2Stream &stream) noexcept;
    [[nodiscard]] bool cancel_queued_stream_send(Http2Stream &stream) noexcept;
    void cancel_stream_send(Http2Stream &stream, common::IoErr reason) noexcept;
    void on_stream_send_window_update(Http2Stream &stream) noexcept;
    [[nodiscard]] bool wait_for_send_window(Http2Stream &stream) noexcept;
    void queue_stream_send(Http2Stream &stream) noexcept;
    void encode_stream_batch(Http2Stream &stream) noexcept;
    void encode_ready_streams() noexcept;
    void wake_connection_window_waiters() noexcept;
    void clear_window_waits() noexcept;
    void finish_written_outbound_hooks(std::size_t bytes_written) noexcept;
    [[nodiscard]] common::IoResult<OutboundPumpResult> pump_outbound(std::size_t byte_budget) noexcept;
    void close_outbound() noexcept;
    void abort_outbound(common::IoErr reason) noexcept;
    void drop_outbound_hook(Http2OutboundHook &hook) noexcept;
    [[nodiscard]] bool outbound_idle() const noexcept;
    // The connection still reads: not past the peer's EOF, not closing.
    [[nodiscard]] bool inbound_wanted() const noexcept;
    // The transport's write direction is not ready: blocked, or still holding
    // bytes it accepted (TLS sealed records the socket has not taken).
    [[nodiscard]] bool transport_write_blocked() const noexcept;
    [[nodiscard]] ReadPumpResult pump_read(std::size_t byte_budget) noexcept;
    [[nodiscard]] InboundResult consume_read_buffer() noexcept;
    void handle_read_eof() noexcept;
    [[nodiscard]] std::chrono::milliseconds current_read_timeout() const noexcept;
    common::IoErr handle_read_timeout() noexcept;
    common::IoErr send_keepalive_ping() noexcept;
    common::IoErr start_client_session() noexcept;
    common::IoErr start_server_session() noexcept;
    void on_stream_outbound_idle(Http2Stream &stream) noexcept;
    // Both directions' subscriptions: the transport's state says which is
    // ready, so either one just drives the pump.
    static void on_transport_ready(void *ctx, common::IoErr err) noexcept;
    static void on_io_pump(Http2Connection *connection) noexcept;
    static void on_read_timer(Http2Connection *connection) noexcept;
    static void on_write_timer(Http2Connection *connection) noexcept;
    void handle_transport_ready(common::IoErr err) noexcept;
    void schedule_io_pump(bool next_turn = false) noexcept;
    void drive_io() noexcept;
    [[nodiscard]] common::IoErr sync_transport_callbacks() noexcept;
    void clear_transport_callbacks() noexcept;
    void arm_read_timer() noexcept;
    void arm_write_timer(bool made_progress) noexcept;
    void cancel_io_timers() noexcept;
    void finish_connection() noexcept;
    common::IoErr start_draining() noexcept;
    void maybe_enter_closing_from_draining() noexcept;
    void enter_closing(common::IoErr reason, bool report_error = true) noexcept;
    void close_all_streams(common::IoErr result) noexcept;
    void clear_inbound_stream() noexcept;
    [[nodiscard]] Http2Stream::Lease alloc_peer_stream(std::uint32_t stream_id) noexcept;

    // RFC 9113 section 6.10: at most one header block is decoded at a time on a
    // connection, so transient HPACK block state lives here rather than on
    // every live stream object.
    struct InboundHeaderDecodeState {
        enum class Reject : std::uint8_t {
            None = 0,
            ProtocolError,
            TooLarge,
        };

        std::string_view pending_name{};
        std::uint64_t pending_name_hash = 0;
        std::size_t pending_name_len = 0;
        std::size_t current_header_list_size = 0;
        std::uint8_t pending_name_flags = 0;
        Reject reject = Reject::None;
        bool pending_name_stable = false;
        bool pending_name_discarded = false;
        bool saw_regular_header = false;
        bool has_status = false;

        void reset_block() noexcept {
            pending_name = {};
            pending_name_hash = 0;
            pending_name_len = 0;
            current_header_list_size = 0;
            pending_name_flags = 0;
            reject = Reject::None;
            pending_name_stable = false;
            pending_name_discarded = false;
            saw_regular_header = false;
            has_status = false;
        }

        void clear_pending_name() noexcept {
            pending_name = {};
            pending_name_hash = 0;
            pending_name_len = 0;
            pending_name_flags = 0;
            pending_name_stable = false;
            pending_name_discarded = false;
        }

        void set_reject(Reject reason) noexcept {
            if (reject == Reject::None) {
                reject = reason;
            }
        }
    };

    [[nodiscard]] InboundHeaderDecodeState &inbound_header_decode_state() noexcept { return inbound_header_decode_; }

    std::unique_ptr<HttpTransport> transport_;
    Options options_;
    void *ctx_;
    Ops ops_;
    Http2StreamTable streams_;
    Http2HpackDecoder inbound_hpack_decoder_;
    std::unique_ptr<Http2HpackDiscardSink> discard_sink_;
    InboundHeaderDecodeState inbound_header_decode_{};
    InboundStream inbound_stream_{};
    InboundIoState inbound_io_{};
    using OutboundHookList = common::IntrusiveList<Http2OutboundHook, offsetof(Http2OutboundHook, queue_hook_)>;

    // Streams waiting to encode their next batch; nothing of theirs is
    // encoded yet. The pump encodes them into the in-flight chain.
    OutboundHookList outbound_ready_queue_{};
    // Encoded batches still draining, in chain order.
    OutboundHookList inflight_outbound_hooks_{};
    // DATA sends parked until the connection window opens.
    OutboundHookList connection_window_waiters_{};
    // Every encoded byte goes here and must reach the wire: nothing in the
    // chain is withdrawn.
    mem::IoBufChain inflight_outbound_chain_{};
    common::IntrusiveList<Http2Stream, offsetof(Http2Stream, owned_hook_)> owned_stream_list_;
    event::EventLoop::DeferEntry io_pump_entry_{};
    event::EventLoop::TimerEntry read_timer_entry_{};
    event::EventLoop::TimerEntry write_timer_entry_{};
    std::chrono::steady_clock::time_point write_blocked_at_{};
    FramePayloadHook frame_payload_hook_ = nullptr;
    void *frame_payload_hook_ctx_ = nullptr;
    std::size_t peer_active_stream_count_ = 0;
    std::size_t local_active_stream_count_ = 0;
    std::uint64_t connection_id_ = next_http_connection_id();
    std::uint64_t peer_request_count_ = 0;
    // Monotonic byte counts appended to and written from the in-flight chain;
    // a batch is written once outbound_written_bytes_ reaches its inflight_end_.
    std::uint64_t outbound_appended_bytes_ = 0;
    std::uint64_t outbound_written_bytes_ = 0;
    std::uint64_t keepalive_ping_sequence_ = 0;
    std::uint64_t pump_turn_ = 0;
    std::size_t pump_turn_bytes_ = 0;
    std::size_t control_payload_used_ = 0;
    std::size_t settings_scratch_used_ = 0;
    std::uint32_t peer_advertised_max_concurrent_streams_ = 100;
    std::uint32_t last_peer_stream_id_ = 0;
    std::uint32_t last_local_stream_id_ = 0;
    std::uint32_t next_local_stream_id_ = 0;
    std::int32_t conn_recv_window_remaining_ = 65535;
    std::uint32_t conn_recv_window_target_ = 65535;
    std::int32_t peer_initial_stream_send_window_ = 65535;
    std::int32_t conn_send_window_ = 65535;
    std::uint32_t peer_max_outbound_frame_size_ = 16384;
    std::array<std::uint8_t, 8> control_payload_scratch_{};
    std::array<std::uint8_t, 8> keepalive_ping_payload_{};
    std::array<std::uint8_t, 6> settings_scratch_{};
    State state_ = State::Init;
    common::IoErr stop_sending_reason_ = common::IoErr::Canceled;
    common::IoErr outbound_stop_reason_ = common::IoErr::None;
    common::IoErr terminal_error_ = common::IoErr::None;
    bool peer_enable_push_ = true;
    bool peer_settings_received_ = false;
    bool initial_settings_acked_ = false;
    bool peer_enable_connect_protocol_ = false;
    bool local_stream_ids_exhausted_ = false;
    bool local_goaway_sent_ = false;
    bool peer_goaway_received_ = false;
    bool keepalive_ping_outstanding_ = false;
    // Set while a stream encodes onto the in-flight chain.
    bool outbound_encoding_ = false;
    bool stop_sending_requested_ = false;
    bool physical_read_registered_ = false;
    bool physical_write_registered_ = false;
    bool io_pump_posted_ = false;
    bool io_pump_running_ = false;
    bool io_pump_again_ = false;
    bool capacity_dispatch_running_ = false;
    bool capacity_dispatch_again_ = false;
    bool state_dispatch_running_ = false;
    bool state_dispatch_again_ = false;
    bool inbound_eof_ = false;
    bool close_flush_outbound_ = false;
    bool close_finished_ = false;
    bool outbound_closed_ = false;
    bool outbound_stopped_ = false;

    friend class Http2Stream;
    friend class ServerHttp2Request;
    friend class ClientHttp2Exchange;
};

} // namespace fiber::http

#endif // FIBER_HTTP_HTTP2_CONNECTION_H
