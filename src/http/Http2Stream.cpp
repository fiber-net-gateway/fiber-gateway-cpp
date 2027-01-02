#include <fiber/http/Http2Stream.h>

#include <utility>

#include <fiber/common/Assert.h>
#include <fiber/http/Http2Connection.h>

namespace fiber::http {

Http2Stream::Http2Stream(void *owner, const Ops &ops) noexcept : owner_(owner), ops_(&ops) {
    FIBER_ASSERT(owner_ != nullptr);
    FIBER_ASSERT(ops_ != nullptr);
    FIBER_ASSERT(ops_->on_destroy != nullptr);
    FIBER_ASSERT(ops_->on_header_block_start != nullptr);
    FIBER_ASSERT(ops_->on_header_block_complete != nullptr);
    FIBER_ASSERT(ops_->on_body != nullptr);
    outbound_hook_.ctx_ = this;
    outbound_hook_.send_done_cb_ = &Http2Stream::on_outbound_hook_send_done;
}

namespace {

[[nodiscard]] Http2Stream::HeadersRecvStatus map_hpack_decode_status(Http2HpackDecoder::DecodeStatus status) noexcept {
    switch (status) {
        case Http2HpackDecoder::DecodeStatus::Ok:
            return Http2Stream::HeadersRecvStatus::Ok;
        case Http2HpackDecoder::DecodeStatus::CompressionError:
            return Http2Stream::HeadersRecvStatus::CompressionError;
        case Http2HpackDecoder::DecodeStatus::LimitExceeded:
            return Http2Stream::HeadersRecvStatus::HeaderLimitExceeded;
        case Http2HpackDecoder::DecodeStatus::NoMem:
            return Http2Stream::HeadersRecvStatus::NoMem;
    }
    return Http2Stream::HeadersRecvStatus::CompressionError;
}

} // namespace

Http2Stream::HeadersRecvStatus Http2Stream::on_headers_payload_recv(const std::uint8_t *data, std::size_t len,
                                                                    bool block_start, bool end_headers,
                                                                    bool end_stream) noexcept {
    if (remote_rst_ || local_rst_ || remote_end_stream_) {
        return block_start ? HeadersRecvStatus::BlockStartRejected : HeadersRecvStatus::CompressionError;
    }
    if (!conn_) {
        return HeadersRecvStatus::CompressionError;
    }
    if (block_start) {
        Http2HpackDecoder::Sink sink;
        common::IoErr err = ops_->on_header_block_start(owner_, sink);
        if (err != common::IoErr::None) {
            return err == common::IoErr::NoMem ? HeadersRecvStatus::NoMem : HeadersRecvStatus::BlockStartRejected;
        }
        if (!sink.ops) {
            return HeadersRecvStatus::BlockStartRejected;
        }
        conn_->inbound_hpack_decoder().begin_block(sink.ctx, sink.ops);
    }

    if (len != 0 || end_headers) {
        FIBER_ASSERT(len == 0 || data != nullptr);
        const Http2HpackDecoder::DecodeStatus status =
                conn_->inbound_hpack_decoder().decode(len != 0 ? data : nullptr, len, end_headers);
        if (status != Http2HpackDecoder::DecodeStatus::Ok) {
            return map_hpack_decode_status(status);
        }
    }
    if (end_headers) {
        common::IoErr err = ops_->on_header_block_complete(owner_, end_stream);
        if (err != common::IoErr::None) {
            if (err == common::IoErr::NoMem) {
                return HeadersRecvStatus::NoMem;
            }
            if (err == common::IoErr::MessageTooLarge) {
                return HeadersRecvStatus::StreamHeaderTooLarge;
            }
            return HeadersRecvStatus::StreamProtocolError;
        }
    }

    if (end_stream) {
        remote_end_stream_ = true;
    }
    return HeadersRecvStatus::Ok;
}

common::IoErr Http2Stream::on_data_payload_recv(mem::IoBuf payload, std::size_t offset, std::size_t length,
                                                bool end_stream) noexcept {
    if (remote_rst_ || local_rst_ || remote_end_stream_) {
        return common::IoErr::Invalid;
    }
    if (offset > length) {
        return common::IoErr::Invalid;
    }
    if (payload.readable() > length - offset) {
        return common::IoErr::Invalid;
    }

    common::IoErr err = ops_->on_body(owner_, std::move(payload), end_stream);
    if (err != common::IoErr::None) {
        return err;
    }

    if (end_stream) {
        remote_end_stream_ = true;
    }
    return common::IoErr::None;
}

void Http2Stream::on_rst_recv(Http2ErrorCode /*unused*/, common::IoErr result) noexcept {
    remote_rst_ = true;
    close(result);
}

common::IoErr Http2Stream::close_rst(Http2ErrorCode code, common::IoErr result) noexcept {
    if (!conn_) {
        return close_reason_ != common::IoErr::None ? close_reason_ : common::IoErr::Canceled;
    }
    if (local_rst_ || remote_rst_) {
        // Already reset and closed; no frame may follow on a closed stream.
        return common::IoErr::None;
    }

    Lease held(this);
    // A locally allocated stream whose opening HEADERS can still be withdrawn
    // is idle at the peer. Resetting it on the wire would fail the connection.
    if (opening_committed_) {
        common::IoErr err = conn_->send_rst_stream(stream_id_, code);
        if (err != common::IoErr::None) {
            return err;
        }
        local_rst_ = true;
    }

    close(result);
    if (conn_) {
        conn_->try_release_stream(*this);
    }
    return common::IoErr::None;
}

void Http2Stream::update_send_window(std::int32_t delta) noexcept {
    send_window_ += delta;
    if (delta > 0 && conn_ && outbound_hook_.state_ == Http2OutboundHook::State::WaitStreamWindow) {
        conn_->on_stream_send_window_update(*this);
    }
}

void Http2Stream::consume_recv_window(std::uint32_t bytes) noexcept {
    FIBER_ASSERT(recv_window_remaining_ >= 0);
    FIBER_ASSERT(std::cmp_less_equal(bytes, recv_window_remaining_));
    recv_window_remaining_ -= static_cast<std::int32_t>(bytes);
}

common::IoErr Http2Stream::maybe_replenish_recv_window(std::size_t buffered_bytes) noexcept {
    if (!conn_ || remote_end_stream_ || remote_rst_ || local_rst_) {
        return common::IoErr::None;
    }

    if (buffered_bytes > recv_window_target_) {
        return common::IoErr::Invalid;
    }

    if (std::cmp_greater(recv_window_remaining_, recv_window_low_watermark_)) {
        return common::IoErr::None;
    }

    if (buffered_bytes > recv_window_low_watermark_) {
        return common::IoErr::None;
    }

    FIBER_ASSERT(recv_window_remaining_ >= 0);
    std::uint32_t current_window = static_cast<std::uint32_t>(recv_window_remaining_);
    std::uint32_t target_window = recv_window_target_ - static_cast<std::uint32_t>(buffered_bytes);
    if (target_window <= current_window) {
        return common::IoErr::None;
    }

    std::uint32_t increment = target_window - current_window;
    common::IoErr err = conn_->send_window_update(stream_id_, increment);
    if (err != common::IoErr::None) {
        return err;
    }

    recv_window_remaining_ += static_cast<std::int32_t>(increment);
    return common::IoErr::None;
}

void Http2Stream::close(common::IoErr result) noexcept {
    const bool first_abort = close_reason_ == common::IoErr::None;
    if (first_abort) {
        close_reason_ = result;
    }
    active_ = false;
    if (first_abort && conn_) {
        conn_->cancel_stream_send(*this, close_reason_);
    }
    if (first_abort && ops_ && ops_->on_abort) {
        ops_->on_abort(owner_, close_reason_);
    }
    if (first_abort && !conn_ && outbound_operation_) {
        notify_outbound_send_done(close_reason_, false);
    }
}

common::IoErr Http2Stream::outbound_idle_status() const noexcept {
    // An abandoned batch can still be draining with no operation bound; a new
    // operation must not inherit its completion.
    if (outbound_operation_ || outbound_hook_.state_ != Http2OutboundHook::State::Idle ||
        outbound_kind_ != Http2OutboundKind::None) {
        return common::IoErr::Already;
    }
    return close_reason_;
}

common::IoErr Http2Stream::outbound_arm_status() const noexcept {
    const common::IoErr status = outbound_idle_status();
    if (status != common::IoErr::None) {
        return status;
    }
    if (!conn_) {
        return common::IoErr::Invalid;
    }
    return conn_->stream_send_status();
}

common::IoErr Http2Stream::try_arm_outbound(const Http2OutboundOperation::Ops &ops, void *ctx,
                                            std::size_t pending_flow_controlled_bytes) noexcept {
    const common::IoErr status = outbound_idle_status();
    if (status != common::IoErr::None) {
        return status;
    }
    if (!conn_) {
        return common::IoErr::Invalid;
    }
    FIBER_ASSERT(ctx != nullptr);
    FIBER_ASSERT(ops.on_encode != nullptr);
    FIBER_ASSERT(ops.on_send_done != nullptr);
    FIBER_ASSERT(ops.kind != Http2OutboundKind::None);
    outbound_operation_ = {
            .ops = &ops,
            .ctx = ctx,
    };
    outbound_pending_flow_controlled_bytes_ = pending_flow_controlled_bytes;
    const common::IoErr err = conn_->request_stream_send(*this);
    if (err != common::IoErr::None) {
        outbound_operation_ = {};
        outbound_pending_flow_controlled_bytes_ = 0;
    }
    return err;
}

bool Http2Stream::cancel_queued_outbound() noexcept { return conn_ && conn_->cancel_queued_stream_send(*this); }

void Http2Stream::disarm_outbound(void *ctx) noexcept {
    if (outbound_operation_.ctx != ctx) {
        return;
    }
    FIBER_ASSERT(outbound_hook_.state_ == Http2OutboundHook::State::Idle);
    FIBER_ASSERT(outbound_kind_ == Http2OutboundKind::None);
    outbound_operation_ = {};
    outbound_pending_flow_controlled_bytes_ = 0;
}

void Http2Stream::stop_outbound_continuation(void *ctx) noexcept {
    if (outbound_operation_.ctx != ctx) {
        return;
    }
    FIBER_ASSERT(outbound_hook_.state_ == Http2OutboundHook::State::Idle);
    outbound_kind_ = Http2OutboundKind::None;
    outbound_pending_flow_controlled_bytes_ = 0;
    outbound_operation_ = {};
}

void Http2Stream::abandon_outbound(void *ctx) noexcept {
    if (outbound_operation_.ctx != ctx) {
        return;
    }
    // Closing below can detach the stream and drop the connection's lease.
    Lease held(this);
    const bool send_pending =
            outbound_kind_ != Http2OutboundKind::None || outbound_hook_.state_ != Http2OutboundHook::State::Idle;
    // Unbind before anything that can call back: the operation is being
    // destroyed, and without it no further batch is encoded.
    outbound_operation_ = {};
    outbound_pending_flow_controlled_bytes_ = 0;
    if (!send_pending) {
        return;
    }

    // The caller cannot learn how much of the send went out, so the stream
    // ends here. Closing withdraws a send that is not encoded yet; an encoded
    // batch stays with the connection, since nothing in its in-flight chain is
    // withdrawn. It drains, or goes with the connection, and the stream is
    // released once the hook is idle again. A stream closed earlier had its
    // send withdrawn then.
    if (close_reason_ != common::IoErr::None) {
        if (conn_) {
            conn_->try_release_stream(*this);
        }
        return;
    }
    const common::IoErr err = close_rst(Http2ErrorCode::Cancel, common::IoErr::Canceled);
    if (err == common::IoErr::None) {
        return;
    }
    // RST_STREAM could not be queued: cancel locally anyway. A connection that
    // is still sending would leave the peer holding an open stream, so it goes
    // down with the stream.
    Http2Connection *conn = conn_;
    close(common::IoErr::Canceled);
    if (!conn) {
        return;
    }
    if (!conn->outbound_closed_) {
        conn->enter_closing(err);
        return;
    }
    conn->try_release_stream(*this);
}

common::IoErr Http2Stream::encode_outbound_batch(const Http2OutboundEncodeRequest &req,
                                                 Http2OutboundEncodeTarget &target,
                                                 Http2OutboundEncodeResult &result) noexcept {
    FIBER_ASSERT(outbound_operation_);
    // Closing withdraws a send that is not encoded yet, and nothing requeues
    // a closed stream.
    FIBER_ASSERT(close_reason_ == common::IoErr::None);
    return outbound_operation_.ops->on_encode(outbound_operation_.ctx, req, target, result);
}

void Http2Stream::notify_outbound_send_done(common::IoErr error, bool operation_final_batch) noexcept {
    if (!outbound_operation_) {
        return;
    }

    if (error != common::IoErr::None || operation_final_batch) {
        outbound_kind_ = Http2OutboundKind::None;
        outbound_pending_flow_controlled_bytes_ = 0;
    }

    Http2OutboundSendResult result{
            .error = error,
            .operation_final_batch = error == common::IoErr::None && operation_final_batch,
    };
    Http2OutboundOperation operation = outbound_operation_;
    operation.ops->on_send_done(operation.ctx, result);
}

void Http2Stream::on_outbound_hook_send_done(Http2OutboundHook &hook, common::IoErr result) noexcept {
    auto *stream = static_cast<Http2Stream *>(hook.ctx_);
    FIBER_ASSERT(stream != nullptr);
    FIBER_ASSERT(&stream->outbound_hook_ == &hook);
    FIBER_ASSERT(hook.state_ == Http2OutboundHook::State::Idle);

    // Keep the stream alive across notify_outbound_send_done(): the hook is
    // already Idle, so a callback that closes the stream and drops external
    // leases could otherwise destroy it before on_stream_outbound_idle().
    Lease held(stream);

    const bool operation_final_batch = std::exchange(hook.operation_final_batch_, false);
    const bool end_stream = std::exchange(hook.end_stream_, false);
    common::IoErr completion_result = result;
    if (completion_result == common::IoErr::None && stream->close_reason_ != common::IoErr::None) {
        completion_result = stream->close_reason_;
    }
    // Set before the connection's idle hook, which releases a stream that has
    // ended both ways.
    if (completion_result == common::IoErr::None && end_stream) {
        stream->local_end_stream_ = true;
    }
    stream->notify_outbound_send_done(completion_result, operation_final_batch);

    if (stream->conn_) {
        stream->conn_->on_stream_outbound_idle(*stream);
    }
}

bool Http2Stream::ready_for_connection_release() const noexcept {
    return close_reason_ != common::IoErr::None || remote_rst_ || local_rst_ ||
           (remote_end_stream_ && local_end_stream_);
}

bool Http2Stream::ready_for_destruction() const noexcept {
    return !attached_to_connection_ && ready_for_connection_release() && ref_count_ == 0;
}

void Http2Stream::attach_to_connection(Http2Connection &conn, std::uint32_t stream_id) noexcept {
    FIBER_ASSERT(!attached_to_connection_);
    FIBER_ASSERT(conn_ == nullptr);
    FIBER_ASSERT(stream_id_ == 0);
    FIBER_ASSERT(stream_id != 0);
    stream_id_ = stream_id;
    conn_ = &conn;
    attached_to_connection_ = true;
}

void Http2Stream::retain() noexcept { ++ref_count_; }

void Http2Stream::release() noexcept {
    FIBER_ASSERT(ref_count_ != 0);
    --ref_count_;
    if (ready_for_destruction()) {
        void *owner = owner_;
        const Ops *ops = ops_;
        owner_ = nullptr;
        ops_ = nullptr;
        FIBER_ASSERT(owner != nullptr);
        FIBER_ASSERT(ops != nullptr);
        ops->on_destroy(owner);
    }
}

} // namespace fiber::http
