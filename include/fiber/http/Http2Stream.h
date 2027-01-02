#ifndef FIBER_HTTP_HTTP2_STREAM_H
#define FIBER_HTTP_HTTP2_STREAM_H

#include <cstddef>
#include <cstdint>

#include "../common/IntrusiveList.h"
#include "../common/IoError.h"
#include "../common/SpecialMember.h"
#include "../common/mem/IoBuf.h"
#include "Http2HpackDecoder.h"
#include "Http2Outbound.h"
#include "Http2OutboundHook.h"
#include "Http2Protocol.h"

namespace fiber::http {

class ClientHttp2Exchange;
class Http2Connection;
class ServerHttp2Request;

namespace detail {

template<class Op>
class Http2SendAwaiter;

} // namespace detail

class Http2Stream {
public:
    enum class HeadersRecvStatus : std::uint8_t {
        Ok = 0,
        BlockStartRejected,
        StreamProtocolError,
        StreamHeaderTooLarge,
        CompressionError,
        HeaderLimitExceeded,
        NoMem,
    };

    struct Ops {
        void (*on_destroy)(void *owner) noexcept = nullptr;
        common::IoErr (*on_header_block_start)(void *owner, Http2HpackDecoder::Sink &sink) noexcept = nullptr;
        common::IoErr (*on_header_block_complete)(void *owner, bool end_stream) noexcept = nullptr;
        common::IoErr (*on_body)(void *owner, mem::IoBuf &&buf, bool end_stream) noexcept = nullptr;
        void (*on_abort)(void *owner, common::IoErr reason) noexcept = nullptr;
    };

    class Lease {
    public:
        Lease() noexcept = default;
        explicit Lease(Http2Stream *stream) noexcept : stream_(stream) {
            if (stream_) {
                stream_->retain();
            }
        }

        Lease(const Lease &) = delete;
        Lease &operator=(const Lease &) = delete;

        Lease(Lease &&other) noexcept : stream_(other.stream_) { other.stream_ = nullptr; }

        Lease &operator=(Lease &&other) noexcept {
            if (this == &other) {
                return *this;
            }
            reset();
            stream_ = other.stream_;
            other.stream_ = nullptr;
            return *this;
        }

        ~Lease() { reset(); }

        void reset() noexcept {
            if (!stream_) {
                return;
            }
            Http2Stream *stream = stream_;
            stream_ = nullptr;
            stream->release();
        }

        [[nodiscard]] Http2Stream *release_raw() noexcept {
            Http2Stream *stream = stream_;
            stream_ = nullptr;
            return stream;
        }

        [[nodiscard]] Http2Stream *get() const noexcept { return stream_; }
        [[nodiscard]] Http2Stream &operator*() const noexcept { return *stream_; }
        [[nodiscard]] Http2Stream *operator->() const noexcept { return stream_; }
        [[nodiscard]] explicit operator bool() const noexcept { return stream_ != nullptr; }

        // `adopt` transfers an existing initial reference into the lease
        // without incrementing the stream ref-count. This is the right entry
        // point for newly allocated self-owned streams and embedded streams
        // whose owner has just been heap-allocated.
        [[nodiscard]] static Lease adopt(Http2Stream *stream) noexcept {
            Lease lease;
            lease.stream_ = stream;
            return lease;
        }

    private:
        Http2Stream *stream_ = nullptr;
    };

    FIBER_NON_COPYABLE_NON_MOVABLE(Http2Stream);

    Http2Stream(void *owner, const Ops &ops) noexcept;

    [[nodiscard]] std::uint32_t stream_id() const noexcept { return stream_id_; }
    // NOLINTNEXTLINE(readability-make-member-function-const) non-const twin returns a mutable pointer
    [[nodiscard]] void *owner() noexcept { return owner_; }
    [[nodiscard]] const void *owner() const noexcept { return owner_; }
    [[nodiscard]] std::int32_t send_window() const noexcept { return send_window_; }
    [[nodiscard]] std::int32_t recv_window_remaining() const noexcept { return recv_window_remaining_; }
    [[nodiscard]] bool attached_to_connection() const noexcept { return attached_to_connection_; }
    [[nodiscard]] common::IoErr close_reason() const noexcept { return close_reason_; }
    [[nodiscard]] bool remote_end_stream() const noexcept { return remote_end_stream_; }
    [[nodiscard]] bool remote_rst() const noexcept { return remote_rst_; }
    [[nodiscard]] bool local_end_stream() const noexcept { return local_end_stream_; }
    [[nodiscard]] bool local_rst() const noexcept { return local_rst_; }
    [[nodiscard]] Lease lease() noexcept { return Lease(this); }

    [[nodiscard]] bool active() const noexcept { return active_; }
    void set_active(bool active) noexcept { active_ = active; }

    [[nodiscard]] HeadersRecvStatus on_headers_payload_recv(const std::uint8_t *data, std::size_t len, bool block_start,
                                                            bool end_headers, bool end_stream) noexcept;
    common::IoErr on_data_payload_recv(mem::IoBuf payload, std::size_t offset, std::size_t length,
                                       bool end_stream) noexcept;
    void on_rst_recv(Http2ErrorCode code, common::IoErr result = common::IoErr::Canceled) noexcept;
    common::IoErr close_rst(Http2ErrorCode code, common::IoErr result = common::IoErr::Canceled) noexcept;
    // Peer SETTINGS_INITIAL_WINDOW_SIZE can shrink after we have already
    // reserved/sent DATA on this stream, so the per-stream send window is
    // allowed to become negative until future WINDOW_UPDATE frames restore it.
    void update_send_window(std::int32_t delta) noexcept;
    void consume_recv_window(std::uint32_t bytes) noexcept;
    common::IoErr maybe_replenish_recv_window(std::size_t buffered_bytes) noexcept;
    void close(common::IoErr result = common::IoErr::Canceled) noexcept;

private:
    // Why a send cannot start now: an earlier send still owns the hook or the
    // kind, even after its operation let go, or the stream is closed.
    [[nodiscard]] common::IoErr outbound_idle_status() const noexcept;
    // Same as outbound_idle_status(), plus connection attachment and outbound
    // state checks, without enqueueing or scheduling the connection pump.
    [[nodiscard]] common::IoErr outbound_arm_status() const noexcept;
    // Binds one send operation and queues it on the connection. On failure
    // nothing stays bound.
    [[nodiscard]] common::IoErr try_arm_outbound(const Http2OutboundOperation::Ops &ops, void *ctx,
                                                 std::size_t pending_flow_controlled_bytes) noexcept;
    // Withdraws the bound send while none of it is encoded yet.
    [[nodiscard]] bool cancel_queued_outbound() noexcept;
    // Unbinds an operation whose send has finished.
    void disarm_outbound(void *ctx) noexcept;
    // Stops a multi-batch send after an in-flight batch finishes so the
    // connection does not requeue the remaining payload.
    void stop_outbound_continuation(void *ctx) noexcept;
    // Unbinds an operation that is going away before its send finished. The
    // send is withdrawn where it can be and otherwise left to drain without an
    // operation, and the stream is canceled.
    void abandon_outbound(void *ctx) noexcept;
    [[nodiscard]] common::IoErr encode_outbound_batch(const Http2OutboundEncodeRequest &req,
                                                      Http2OutboundEncodeTarget &target,
                                                      Http2OutboundEncodeResult &result) noexcept;
    void notify_outbound_send_done(common::IoErr error, bool operation_final_batch) noexcept;
    static void on_outbound_hook_send_done(Http2OutboundHook &hook, common::IoErr result) noexcept;
    [[nodiscard]] bool ready_for_connection_release() const noexcept;
    [[nodiscard]] bool ready_for_destruction() const noexcept;
    void attach_to_connection(Http2Connection &conn, std::uint32_t stream_id) noexcept;
    void retain() noexcept;
    void release() noexcept;

    Http2Connection *conn_ = nullptr;
    void *owner_ = nullptr;
    const Ops *ops_ = nullptr;
    Http2OutboundOperation outbound_operation_{};
    std::size_t outbound_pending_flow_controlled_bytes_ = 0;
    Http2OutboundHook outbound_hook_{};
    common::IntrusiveListHook owned_hook_{};
    std::uint32_t stream_id_ = 0;
    // RFC 7540 allows the stream-level send window to become negative after a
    // smaller SETTINGS_INITIAL_WINDOW_SIZE is applied to in-flight streams.
    std::int32_t send_window_ = 65535;
    std::int32_t recv_window_remaining_ = 65535;
    std::uint32_t recv_window_target_ = 65535;
    std::uint32_t recv_window_low_watermark_ = 0;
    std::uint32_t ref_count_ = 1;
    Http2OutboundKind outbound_kind_ = Http2OutboundKind::None;
    common::IoErr close_reason_ = common::IoErr::None;
    bool remote_end_stream_ = false;
    bool remote_rst_ = false;
    bool local_end_stream_ = false;
    bool local_rst_ = false;
    bool active_ = false;
    // Opening HEADERS were received or committed to the in-flight chain,
    // which must drain before a later RST_STREAM.
    bool opening_committed_ = false;
    bool attached_to_connection_ = false;

    friend class ClientHttp2Exchange;
    friend class Http2Connection;
    friend class ServerHttp2Request;
    template<class Op>
    friend class detail::Http2SendAwaiter;
};

} // namespace fiber::http

#endif // FIBER_HTTP_HTTP2_STREAM_H
