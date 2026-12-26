#include <fiber/quic/QuicStream.h>

#include <algorithm>
#include <coroutine>
#include <cstddef>
#include <cstring>
#include <expected>
#include <limits>
#include <utility>

#include <fiber/async/WaitAwaiter.h>
#include <fiber/common/Assert.h>
#include <fiber/event/EventLoop.h>
#include <fiber/quic/QuicConnection.h>
#if FIBER_ENABLE_QLOG
#include <fiber/quic/QuicQlog.h>
#endif

namespace fiber::quic {

namespace {

constexpr std::uint64_t kStreamTypeMask = 0x02;

#if FIBER_ENABLE_QLOG
[[nodiscard]] QuicQlogStreamState map_qlog_recv_state(QuicStreamRecvState state) noexcept {
    switch (state) {
        case QuicStreamRecvState::Open:
            return QuicQlogStreamState::Receive;
        case QuicStreamRecvState::SizeKnown:
            return QuicQlogStreamState::SizeKnown;
        case QuicStreamRecvState::ResetRecvd:
            return QuicQlogStreamState::ResetReceived;
        case QuicStreamRecvState::Stopped:
            return QuicQlogStreamState::Stopped;
        case QuicStreamRecvState::Closed:
            return QuicQlogStreamState::DataRead;
    }
    return QuicQlogStreamState::Receive;
}
#endif

} // namespace

class QuicStream::WriteAwaiter : public async::WaitAwaiter {
public:
    WriteAwaiter(QuicStream &stream, std::chrono::steady_clock::time_point deadline) noexcept :
        WaitAwaiter(deadline, &WriteAwaiter::detach_from_connection_window), stream_(&stream) {}

    ~WriteAwaiter() {
        detach();
        if (stream_ != nullptr) {
            stream_->cancel_write_waiter(this);
        }
    }

    bool await_ready() noexcept {
        if (stream_ == nullptr || should_resume()) {
            return true;
        }
        if (has_timer()) {
            event::EventLoop *loop = event::EventLoop::current_or_null();
            FIBER_ASSERT(loop != nullptr);
            if (timed_out(loop->now())) {
                set_result(common::IoErr::TimedOut);
                mark_completed();
                return true;
            }
        }
        return false;
    }

    bool await_suspend(std::coroutine_handle<> handle) noexcept {
        if (stream_ == nullptr || should_resume()) {
            return false;
        }
        event::EventLoop *loop = event::EventLoop::current_or_null();
        FIBER_ASSERT(loop != nullptr);
        if (timed_out(loop->now())) {
            set_result(common::IoErr::TimedOut);
            mark_completed();
            return false;
        }
        if (stream_->write_waiter_ != nullptr) {
            set_result(common::IoErr::Busy);
            mark_completed();
            return false;
        }

        stream_->write_waiter_ = this;
        maybe_wait_for_connection_window();
        begin_wait(handle, *loop);
        return true;
    }

    common::IoErr await_resume() noexcept {
        const common::IoErr outcome = result();
        end_wait();
        detach();
        if (stream_ != nullptr && stream_->write_waiter_ == this) {
            stream_->write_waiter_ = nullptr;
        }
        stream_ = nullptr;
        return outcome;
    }

    [[nodiscard]] bool should_resume() const noexcept {
        return stream_ == nullptr || stream_->terminal_write_error() != common::IoErr::None ||
               stream_->write_available() > 0;
    }

    void maybe_wait_for_connection_window() noexcept {
        if (completed() || stream_ == nullptr) {
            return;
        }
        if (!stream_->blocked_by_connection_window()) {
            detach();
            return;
        }
        stream_->conn_->wait_for_peer_data(*this);
    }

private:
    // The connection-wide send window queue is the only link this awaiter can
    // still be on once it completes; the stream's single write_waiter_ slot is
    // released by await_resume or the destructor, whichever the caller reaches.
    static void detach_from_connection_window(async::WaitAwaiter &base) noexcept {
        auto &self = static_cast<WriteAwaiter &>(base);
        if (self.peer_data_wait_link_.linked()) {
            self.peer_data_wait_link_.unlink_self();
        }
    }

    // WriteAwaiter is not standard-layout, but it is non-polymorphic, which
    // is what container_of actually needs.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Winvalid-offsetof"
    [[nodiscard]] static WriteAwaiter *from_peer_data_wait_link(common::IntrusiveListHook *hook) noexcept {
        if (hook == nullptr) {
            return nullptr;
        }
        return reinterpret_cast<WriteAwaiter *>(reinterpret_cast<std::uint8_t *>(hook) -
                                                offsetof(WriteAwaiter, peer_data_wait_link_));
    }
#pragma GCC diagnostic pop

    QuicStream *stream_ = nullptr;
    common::IntrusiveListHook peer_data_wait_link_{};

    friend class QuicConnection;
};

void QuicConnection::wait_for_peer_data(QuicStream::WriteAwaiter &awaiter) noexcept {
    FIBER_ASSERT(!awaiter.completed());
    common::IntrusiveListHook &hook = awaiter.peer_data_wait_link_;
    if (hook.linked()) {
        return;
    }

    hook.insert_before(peer_data_wait_anchor_);
}

void QuicConnection::cancel_peer_data_wait(QuicStream::WriteAwaiter &awaiter) noexcept {
    awaiter.peer_data_wait_link_.unlink_self();
}

void QuicConnection::notify_peer_data_waiters(common::IoErr result) noexcept {
    // Advance the queue explicitly; completion is idempotent and must not be
    // responsible for making this walk progress.
    common::IntrusiveListHook &anchor = peer_data_wait_anchor_;
    while (anchor.next != &anchor) {
        auto *awaiter = QuicStream::WriteAwaiter::from_peer_data_wait_link(anchor.next);
        cancel_peer_data_wait(*awaiter);
        awaiter->complete(result);
    }
    FIBER_ASSERT(anchor.next == &anchor);
}

void QuicStream::Lease::reset() noexcept {
    if (!stream_) {
        return;
    }
    QuicStream *stream = stream_;
    stream_ = nullptr;
    stream->release();
}

QuicStream::QuicStream(void *destroy_owner, DestroyCallback on_destroy) noexcept :
    destroy_owner_(destroy_owner), on_destroy_(on_destroy) {
    FIBER_ASSERT(on_destroy_ != nullptr);
}

QuicStream::~QuicStream() {
    FIBER_ASSERT(send_aborted_callback_ == nullptr);
    FIBER_ASSERT(write_waiter_ == nullptr);
}

std::uint64_t QuicStream::sequence() const noexcept {
    FIBER_ASSERT(stream_id_assigned());
    return stream_sequence(stream_id_);
}

QuicStreamType QuicStream::type() const noexcept {
    FIBER_ASSERT(stream_id_assigned());
    return bidirectional() ? QuicStreamType::Bidirectional : QuicStreamType::Unidirectional;
}

bool QuicStream::bidirectional() const noexcept {
    FIBER_ASSERT(stream_id_assigned());
    return is_bidirectional_stream_id(stream_id_);
}

bool QuicStream::unidirectional() const noexcept {
    FIBER_ASSERT(stream_id_assigned());
    return is_unidirectional_stream_id(stream_id_);
}

common::IoResult<std::size_t> QuicStream::try_read(std::size_t max_bytes, mem::IoBufChain &out) noexcept {
    if (!recv_queue_.initialized()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (const common::IoErr terminal = recv_queue_.terminal_read_error(); terminal != common::IoErr::None) {
        return std::unexpected(terminal);
    }
    if (!attached_to_connection_) {
        if (recv_queue_.finished()) {
            if (max_bytes > 0) {
                out.mark_complete();
            }
            return 0;
        }
        return std::unexpected(common::IoErr::Invalid);
    }
    auto taken = recv_queue_.try_take(max_bytes, out);
    if (!taken) {
        return std::unexpected(taken.error());
    }
    sync_recv_state_from_queue();
    maybe_extend_recv_flow_control();
    sync_conn_recv_data_consumed(recv_queue_.next_read_offset());
    const std::size_t result = *taken;
    if (conn_ != nullptr && !conn_->terminal_closing()) {
        conn_->try_release_stream(*this);
    }
    return result;
}

async::Task<common::IoResult<std::size_t>> QuicStream::read(std::size_t max_bytes, mem::IoBufChain &out,
                                                            std::chrono::milliseconds timeout) noexcept {
    if (!recv_queue_.initialized()) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (const common::IoErr terminal = recv_queue_.terminal_read_error(); terminal != common::IoErr::None) {
        co_return std::unexpected(terminal);
    }
    if (!attached_to_connection_) {
        if (recv_queue_.finished()) {
            if (max_bytes > 0) {
                out.mark_complete();
            }
            co_return 0;
        }
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (timeout < std::chrono::milliseconds::zero()) {
        timeout = std::chrono::milliseconds::zero();
    }

    std::chrono::steady_clock::time_point deadline = std::chrono::steady_clock::time_point::max();
    bool deadline_set = timeout == std::chrono::milliseconds::max();

    for (;;) {
        auto taken = recv_queue_.try_take(max_bytes, out);
        if (taken || taken.error() != common::IoErr::WouldBlock) {
            if (!taken) {
                co_return std::unexpected(taken.error());
            }
            sync_recv_state_from_queue();
            maybe_extend_recv_flow_control();
            sync_conn_recv_data_consumed(recv_queue_.next_read_offset());
            const std::size_t result = *taken;
            if (conn_ != nullptr && !conn_->terminal_closing()) {
                conn_->try_release_stream(*this);
            }
            co_return result;
        }
        if (timeout == std::chrono::milliseconds::zero()) {
            co_return std::unexpected(common::IoErr::TimedOut);
        }
        if (!deadline_set) {
            auto *loop = event::EventLoop::current_or_null();
            FIBER_ASSERT(loop != nullptr);
            deadline = loop->now() + timeout;
            deadline_set = true;
        }

        common::IoErr wait_result = co_await QuicStreamRecvQueue::ReadAwaiter(recv_queue_, deadline);
        if (wait_result != common::IoErr::None) {
            co_return std::unexpected(wait_result);
        }
    }
}

common::IoResult<std::size_t> QuicStream::try_write(const mem::IoBuf &buf, bool fin) noexcept {
    if (!send_queue_.initialized()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (const common::IoErr terminal = terminal_write_error(); terminal != common::IoErr::None) {
        return std::unexpected(terminal);
    }
    if (!attached_to_connection_) {
        return std::unexpected(common::IoErr::Invalid);
    }
    const std::size_t bytes = buf.readable();

    bool report_flow_blocked = false;
    common::IoResult<std::size_t> appended{};
    if (bytes == 0) {
        appended = send_queue_.try_append(mem::IoBuf{}, fin);
    } else {
        const std::size_t available = write_available();
        if (available == 0) {
            maybe_report_write_flow_blocked();
            return std::unexpected(common::IoErr::WouldBlock);
        }
        const std::size_t append_bytes = std::min(bytes, available);
        report_flow_blocked = append_bytes < bytes;
        if (append_bytes == bytes) {
            appended = send_queue_.try_append(buf, fin);
        } else {
            mem::IoBuf slice = buf.retain_slice(0, append_bytes);
            if (!slice) {
                return std::unexpected(common::IoErr::NoMem);
            }
            appended = send_queue_.try_append(std::move(slice), false);
        }
    }

    if (appended && *appended > 0 && conn_ != nullptr) {
        const bool reserved = conn_->reserve_peer_data(*appended);
        FIBER_ASSERT(reserved);
    }
    if (appended && conn_ != nullptr && has_send_work()) {
        (void) conn_->queue_stream_frame(*this);
    }
    if (appended && report_flow_blocked) {
        maybe_report_write_flow_blocked();
    }
    return appended;
}

common::IoResult<std::size_t> QuicStream::try_write(mem::IoBuf &&buf, bool fin) noexcept {
    if (!send_queue_.initialized()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (const common::IoErr terminal = terminal_write_error(); terminal != common::IoErr::None) {
        return std::unexpected(terminal);
    }
    if (!attached_to_connection_) {
        return std::unexpected(common::IoErr::Invalid);
    }
    const std::size_t bytes = buf.readable();

    bool report_flow_blocked = false;
    common::IoResult<std::size_t> appended{};
    if (bytes == 0) {
        appended = send_queue_.try_append(mem::IoBuf{}, fin);
    } else {
        const std::size_t available = write_available();
        if (available == 0) {
            maybe_report_write_flow_blocked();
            return std::unexpected(common::IoErr::WouldBlock);
        }
        const std::size_t append_bytes = std::min(bytes, available);
        report_flow_blocked = append_bytes < bytes;
        if (append_bytes == bytes) {
            appended = send_queue_.try_append(std::move(buf), fin);
        } else {
            mem::IoBuf slice = buf.retain_slice(0, append_bytes);
            if (!slice) {
                return std::unexpected(common::IoErr::NoMem);
            }
            appended = send_queue_.try_append(std::move(slice), false);
        }
    }

    if (appended && *appended > 0 && conn_ != nullptr) {
        const bool reserved = conn_->reserve_peer_data(*appended);
        FIBER_ASSERT(reserved);
    }
    if (appended && conn_ != nullptr && has_send_work()) {
        (void) conn_->queue_stream_frame(*this);
    }
    if (appended && report_flow_blocked) {
        maybe_report_write_flow_blocked();
    }
    return appended;
}

common::IoResult<std::size_t> QuicStream::try_write(const void *buf, std::size_t len, bool fin) noexcept {
    if (len != 0 && buf == nullptr) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (len == 0) {
        return try_write(mem::IoBuf{}, fin);
    }
    if (!send_queue_.initialized()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (const common::IoErr terminal = terminal_write_error(); terminal != common::IoErr::None) {
        return std::unexpected(terminal);
    }
    if (!attached_to_connection_) {
        return std::unexpected(common::IoErr::Invalid);
    }

    const std::size_t available = write_available();
    if (available == 0) {
        maybe_report_write_flow_blocked();
        return std::unexpected(common::IoErr::WouldBlock);
    }
    const std::size_t append_bytes = std::min(len, available);

    auto appended = send_queue_.try_append_bytes(buf, append_bytes, fin && append_bytes == len);
    if (appended && *appended > 0 && conn_ != nullptr) {
        const bool reserved = conn_->reserve_peer_data(*appended);
        FIBER_ASSERT(reserved);
    }
    if (appended && conn_ != nullptr && has_send_work()) {
        (void) conn_->queue_stream_frame(*this);
    }
    if (appended && append_bytes < len) {
        maybe_report_write_flow_blocked();
    }
    return appended;
}

common::IoResult<std::size_t> QuicStream::try_write(mem::IoBufChain &chain) noexcept {
    if (!send_queue_.initialized()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (const common::IoErr terminal = terminal_write_error(); terminal != common::IoErr::None) {
        return std::unexpected(terminal);
    }
    if (!attached_to_connection_) {
        return std::unexpected(common::IoErr::Invalid);
    }

    const std::size_t bytes = chain.readable_bytes();
    if (!send_queue_.can_append()) {
        if (send_queue_.fin_acked() || bytes > 0 || chain.complete()) {
            return std::unexpected(common::IoErr::Invalid);
        }
        return 0;
    }

    std::size_t append_bytes = bytes;
    bool report_flow_blocked = false;
    if (bytes > 0) {
        const std::size_t available = write_available();
        if (available == 0) {
            maybe_report_write_flow_blocked();
            return std::unexpected(common::IoErr::WouldBlock);
        }
        append_bytes = std::min(bytes, available);
        report_flow_blocked = append_bytes < bytes;
    }

    auto appended = send_queue_.try_append_chain(chain, append_bytes);
    if (appended && *appended > 0 && conn_ != nullptr) {
        const bool reserved = conn_->reserve_peer_data(*appended);
        FIBER_ASSERT(reserved);
    }
    if (appended && conn_ != nullptr && has_send_work()) {
        (void) conn_->queue_stream_frame(*this);
    }
    if (appended && report_flow_blocked) {
        maybe_report_write_flow_blocked();
    }
    return appended;
}

async::Task<common::IoResult<std::size_t>> QuicStream::write(const void *buf, std::size_t len, bool fin,
                                                             std::chrono::milliseconds timeout) noexcept {
    if (timeout < std::chrono::milliseconds::zero()) {
        timeout = std::chrono::milliseconds::zero();
    }

    std::chrono::steady_clock::time_point deadline = std::chrono::steady_clock::time_point::max();
    bool deadline_set = timeout == std::chrono::milliseconds::max();

    for (;;) {
        auto written = try_write(buf, len, fin);
        if (written || written.error() != common::IoErr::WouldBlock) {
            co_return written;
        }
        if (timeout == std::chrono::milliseconds::zero()) {
            co_return std::unexpected(common::IoErr::TimedOut);
        }
        if (!deadline_set) {
            auto *loop = event::EventLoop::current_or_null();
            FIBER_ASSERT(loop != nullptr);
            deadline = loop->now() + timeout;
            deadline_set = true;
        }

        common::IoErr wait_result = co_await WriteAwaiter(*this, deadline);
        if (wait_result != common::IoErr::None) {
            co_return std::unexpected(wait_result);
        }
    }
}

async::Task<common::IoResult<std::size_t>> QuicStream::write(mem::IoBuf buf, bool fin,
                                                             std::chrono::milliseconds timeout) noexcept {
    if (timeout < std::chrono::milliseconds::zero()) {
        timeout = std::chrono::milliseconds::zero();
    }

    std::chrono::steady_clock::time_point deadline = std::chrono::steady_clock::time_point::max();
    bool deadline_set = timeout == std::chrono::milliseconds::max();

    for (;;) {
        // try_write(IoBuf&&) leaves buf intact on WouldBlock / error.
        // NOLINTNEXTLINE(bugprone-use-after-move)
        auto written = try_write(std::move(buf), fin);
        if (written || written.error() != common::IoErr::WouldBlock) {
            co_return written;
        }
        if (timeout == std::chrono::milliseconds::zero()) {
            co_return std::unexpected(common::IoErr::TimedOut);
        }
        if (!deadline_set) {
            auto *loop = event::EventLoop::current_or_null();
            FIBER_ASSERT(loop != nullptr);
            deadline = loop->now() + timeout;
            deadline_set = true;
        }

        common::IoErr wait_result = co_await WriteAwaiter(*this, deadline);
        if (wait_result != common::IoErr::None) {
            co_return std::unexpected(wait_result);
        }
    }
}

async::Task<common::IoResult<std::size_t>> QuicStream::write(mem::IoBufChain &chain,
                                                             std::chrono::milliseconds timeout) noexcept {
    if (timeout < std::chrono::milliseconds::zero()) {
        timeout = std::chrono::milliseconds::zero();
    }

    std::chrono::steady_clock::time_point deadline = std::chrono::steady_clock::time_point::max();
    bool deadline_set = timeout == std::chrono::milliseconds::max();

    for (;;) {
        auto written = try_write(chain);
        if (written || written.error() != common::IoErr::WouldBlock) {
            co_return written;
        }
        if (timeout == std::chrono::milliseconds::zero()) {
            co_return std::unexpected(common::IoErr::TimedOut);
        }
        if (!deadline_set) {
            auto *loop = event::EventLoop::current_or_null();
            FIBER_ASSERT(loop != nullptr);
            deadline = loop->now() + timeout;
            deadline_set = true;
        }

        common::IoErr wait_result = co_await WriteAwaiter(*this, deadline);
        if (wait_result != common::IoErr::None) {
            co_return std::unexpected(wait_result);
        }
    }
}

common::IoResult<void> QuicStream::stop_read(std::uint64_t error_code) noexcept {
    if (!recv_queue_.initialized()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (terminal_error_ != common::IoErr::None) {
        return std::unexpected(terminal_error_);
    }
    if (recv_queue_.stop_sending()) {
        return {};
    }
    if (!attached_to_connection_) {
        if (recv_queue_.finished() || recv_queue_.reset_received()) {
            return {};
        }
        return std::unexpected(common::IoErr::Invalid);
    }
    if (conn_ != nullptr) {
        auto queued = conn_->queue_stop_sending_frame(stream_id_, error_code);
        if (!queued) {
            return std::unexpected(queued.error());
        }
    }
    recv_queue_.stop_receiving(error_code);
    sync_recv_state_from_queue();
    sync_conn_recv_data_consumed(recv_queue_.received_end_offset());
    return {};
}

common::IoResult<void> QuicStream::reset(std::uint64_t error_code) noexcept {
    if (!send_queue_.initialized()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (terminal_error_ != common::IoErr::None) {
        return std::unexpected(terminal_error_);
    }
    if (send_queue_.reset_sent()) {
        mark_send_aborted();
        return {};
    }
    if (send_queue_.fin_acked()) {
        return {};
    }
    if (!attached_to_connection_) {
        return std::unexpected(common::IoErr::Invalid);
    }
    Lease self_pin = lease();
    auto final_size = send_queue_.reset(error_code);
    if (!final_size) {
        return std::unexpected(final_size.error());
    }
#if FIBER_ENABLE_QLOG
    transition_qlog_send_state(static_cast<std::uint8_t>(QuicQlogStreamState::ResetSent));
#endif
    mark_send_aborted();
    notify_write_waiter(common::IoErr::BrokenPipe);
    if (conn_ == nullptr) {
        return {};
    }
    auto queued = conn_->queue_reset_stream_frame(stream_id_, error_code, *final_size);
    if (conn_ != nullptr && !conn_->terminal_closing()) {
        conn_->try_release_stream(*this);
    }
    return queued;
}

common::IoErr QuicStream::set_send_aborted_callback(SendAbortedCallback callback, void *ctx) noexcept {
    if (callback == nullptr) {
        return common::IoErr::Invalid;
    }
    if (send_aborted_callback_ != nullptr) {
        return common::IoErr::Busy;
    }
    if (send_aborted_) {
        callback(ctx);
        return common::IoErr::None;
    }
    send_aborted_callback_ = callback;
    send_aborted_callback_ctx_ = ctx;
    return common::IoErr::None;
}

common::IoErr QuicStream::clear_send_aborted_callback(SendAbortedCallback callback, void *ctx) noexcept {
    if (callback == nullptr) {
        return common::IoErr::Invalid;
    }
    if (send_aborted_callback_ == callback && send_aborted_callback_ctx_ == ctx) {
        send_aborted_callback_ = nullptr;
        send_aborted_callback_ctx_ = nullptr;
    }
    return common::IoErr::None;
}

void QuicStream::close(std::uint64_t error_code, common::IoErr terminal) noexcept {
    if (closed_) {
        return;
    }
    closed_ = true;
    terminal_error_ = terminal;

    const bool can_send_control = conn_ != nullptr && !conn_->terminal_closing();

    if (can_send_control && !recv_queue_.receive_completed() && !recv_queue_.stop_sending()) {
        (void) conn_->queue_stop_sending_frame(stream_id_, error_code);
    }

    recv_queue_.stop_receiving(error_code, terminal);
    sync_recv_state_from_queue();
    sync_conn_recv_data_consumed(recv_queue_.received_end_offset());

    if (send_queue_.reset_sent()) {
        mark_send_aborted();
    } else if (!send_queue_.fin_acked()) {
        auto final_size = send_queue_.reset(error_code);
        if (can_send_control && final_size) {
            (void) conn_->queue_reset_stream_frame(stream_id_, error_code, *final_size);
        }
        if (final_size) {
#if FIBER_ENABLE_QLOG
            transition_qlog_send_state(static_cast<std::uint8_t>(QuicQlogStreamState::ResetSent));
#endif
            mark_send_aborted();
        }
    }

    notify_write_waiter(terminal);
    if (conn_ != nullptr && !conn_->terminal_closing()) {
        conn_->try_release_stream(*this);
    }
}

common::IoResult<std::uint64_t> QuicStream::on_stream_data_recv(mem::IoBuf data, std::uint64_t offset,
                                                                bool fin) noexcept {
    const std::uint64_t old_end = recv_queue_.received_end_offset();
    auto inserted = recv_queue_.recv_stream_data(offset, std::move(data), fin);
    if (!inserted) {
        return std::unexpected(inserted.error());
    }
    sync_recv_state_from_queue();
    return recv_queue_.received_end_offset() - old_end;
}

common::IoResult<std::uint64_t> QuicStream::on_remote_reset(std::uint64_t error_code,
                                                            std::uint64_t final_size) noexcept {
    const std::uint64_t old_end = recv_queue_.received_end_offset();
    auto reset = recv_queue_.recv_reset(error_code, final_size);
    if (!reset) {
        return std::unexpected(reset.error());
    }
    sync_recv_state_from_queue();
    return recv_queue_.received_end_offset() - old_end;
}

common::IoResult<void> QuicStream::on_remote_stop_sending(std::uint64_t error_code) noexcept {
    return reset(error_code);
}

void QuicStream::mark_send_aborted() noexcept {
    if (send_aborted_) {
        return;
    }
    send_aborted_ = true;
    SendAbortedCallback callback = send_aborted_callback_;
    void *ctx = send_aborted_callback_ctx_;
    send_aborted_callback_ = nullptr;
    send_aborted_callback_ctx_ = nullptr;
    if (callback != nullptr) {
        callback(ctx);
    }
}

void QuicStream::on_max_stream_data(std::uint64_t limit) noexcept {
    max_stream_data_ = std::max(limit, max_stream_data_);
    notify_write_waiter();
    if (conn_ != nullptr && has_send_work()) {
        (void) conn_->queue_stream_frame(*this);
    }
}

bool QuicStream::has_send_work() const noexcept { return send_queue_.initialized() && send_queue_.has_send_work(); }

common::IoResult<QuicStreamFrameEncodeStatus> QuicStream::encode_stream_frame(QuicOutputFrame &frame, std::uint8_t *dst,
                                                                              std::size_t capacity) noexcept {
    if (!attached_to_connection_ || !has_send_work()) {
        stream_send_pending_ = false;
        return QuicStreamFrameEncodeStatus::Skipped;
    }

    auto encoded = send_queue_.encode_stream_frame(stream_id_, dst, capacity);
    if (!encoded) {
        return std::unexpected(encoded.error());
    }
    if (!encoded->encoded) {
        return QuicStreamFrameEncodeStatus::Blocked;
    }

    stream_send_pending_ = false;
    frame.type = QuicFrameType::Stream;
    frame.encoded_len = encoded->encoded_len;
    frame.u.stream.length = static_cast<std::uint32_t>(encoded->data_len);
    frame.u.stream.stream_id = stream_id_;
    frame.u.stream.offset = encoded->offset;
    frame.u.stream.has_length = encoded->has_length;
    frame.u.stream.fin = encoded->fin;

#if FIBER_ENABLE_QLOG
    if (encoded->fin) {
        transition_qlog_send_state(static_cast<std::uint8_t>(QuicQlogStreamState::DataSent));
    }
#endif

    if (has_send_work() && conn_ != nullptr) {
        (void) conn_->queue_stream_frame(*this);
    }
    return QuicStreamFrameEncodeStatus::Encoded;
}

common::IoResult<void> QuicStream::mark_send_acked(std::size_t offset, std::size_t length, bool fin) noexcept {
    auto acked = send_queue_.mark_acked(offset, length, fin);
    if (acked) {
#if FIBER_ENABLE_QLOG
        if (send_queue_.fin_acked()) {
            transition_qlog_send_state(static_cast<std::uint8_t>(QuicQlogStreamState::DataReceived));
        }
#endif
        notify_write_waiter();
    }
    return acked;
}

common::IoResult<void> QuicStream::mark_send_failed(std::size_t offset, std::size_t length, bool fin) noexcept {
    return send_queue_.mark_failed(offset, length, fin);
}

void QuicStream::maybe_extend_recv_flow_control() noexcept {
    if (conn_ == nullptr || !recv_queue_.should_extend_max_stream_data()) {
        return;
    }
    const std::uint64_t limit = recv_queue_.next_max_stream_data_limit();
    auto queued = conn_->queue_max_stream_data_frame(stream_id_, limit);
    if (queued) {
        recv_queue_.update_max_stream_data(limit);
    }
}

void QuicStream::sync_conn_recv_data_consumed(std::uint64_t target_offset) noexcept {
    if (target_offset <= conn_recv_consumed_offset_) {
        return;
    }
    const std::uint64_t delta = target_offset - conn_recv_consumed_offset_;
    conn_recv_consumed_offset_ = target_offset;
    if (conn_ != nullptr) {
        conn_->consume_recv_data(delta);
    }
}

bool QuicStream::ready_for_connection_release() const noexcept {
    if (!attached_to_connection_) {
        return false;
    }
    // send 侧排空条件（所有路径共用）：缓冲清空且无待打包帧。
    const bool send_drained = send_queue_.empty() && !stream_send_pending_;

    // 强制关闭逃生口：close() 已 reset 发送队列 → empty() 成立。
    // 仍等 pending 帧排空，避免 retire 后 packet number space 残留 STREAM 帧误用。
    if (closed_) {
        return send_drained;
    }

    const bool recv_done = recv_queue_.finished() || recv_queue_.reset_received();
    const bool send_done = send_queue_.send_closed() && send_drained;

    if (bidirectional()) {
        return recv_done && send_done;
    }
    // 单向流：只有适用方向需要结束。local 发起看 send，peer 发起看 recv。
    return local_initiated_ ? send_done : recv_done;
}

bool QuicStream::ready_for_destruction() const noexcept { return !attached_to_connection_ && ref_count_ == 0; }

std::uint64_t QuicStream::stream_sequence(std::uint64_t stream_id) noexcept { return stream_id >> 2U; }

bool QuicStream::is_bidirectional_stream_id(std::uint64_t stream_id) noexcept {
    return (stream_id & kStreamTypeMask) == 0;
}

bool QuicStream::is_unidirectional_stream_id(std::uint64_t stream_id) noexcept {
    return !is_bidirectional_stream_id(stream_id);
}

void QuicStream::assign_conn_ctx(QuicConnection &conn, std::uint64_t stream_id,
                                 QuicStreamRecvQueue::Options recv_options, bool local_initiated,
                                 QuicStreamEarlyDataMode early_data_mode) noexcept {
    FIBER_ASSERT(!attached_to_connection_);
    FIBER_ASSERT(!stream_id_assigned());
    FIBER_ASSERT(!recv_queue_.initialized());
    FIBER_ASSERT(!send_queue_.initialized());
    stream_id_ = stream_id;
    conn_ = &conn;
    local_initiated_ = local_initiated;
    early_data_mode_ = early_data_mode;
    created_during_early_data_ =
            early_data_mode == QuicStreamEarlyDataMode::ReplaySafe && conn.state() == QuicConnectionState::Handshaking;
    recv_queue_.init(conn.recv_extent_pool(), recv_options);
    send_queue_.init(conn.recv_extent_pool());
    attached_to_connection_ = true;
    max_stream_data_ = std::max(max_stream_data_, conn.initial_stream_send_limit(stream_id_));
#if FIBER_ENABLE_QLOG
    qlog_send_state_ = static_cast<std::uint8_t>(QuicQlogStreamState::Ready);
    if (bidirectional() || local_initiated_) {
        transition_qlog_send_state(static_cast<std::uint8_t>(QuicQlogStreamState::Send));
    }
    if (bidirectional() || !local_initiated_) {
        if (QuicQlogTrace *qlog = conn.qlog(); qlog != nullptr) {
            (void) qlog->emit_stream_state_updated(conn.loop().now(), stream_id_, bidirectional(),
                                                   QuicQlogStreamSide::Receiving, QuicQlogStreamState::Ready,
                                                   QuicQlogStreamState::Receive);
        }
    }
#endif
}

void QuicStream::detach_from_connection() noexcept {
    const common::IoErr terminal = terminal_error_ != common::IoErr::None ? terminal_error_ : common::IoErr::Canceled;
    if (recv_queue_.initialized() && !recv_queue_.finished() && !recv_queue_.reset_received() &&
        !recv_queue_.stop_sending()) {
        recv_queue_.stop_receiving(0, terminal);
        sync_recv_state_from_queue();
    }
    const bool abort_send = send_queue_.initialized() && !send_queue_.fin_acked();
    if (abort_send && !send_queue_.reset_sent()) {
        (void) send_queue_.reset(0);
    }
    notify_write_waiter(terminal);
    conn_ = nullptr;
    attached_to_connection_ = false;
    stream_send_pending_ = false;
    stream_data_blocked_reported_ = false;
    if (abort_send) {
        mark_send_aborted();
    }
}

void QuicStream::retain() noexcept { ++ref_count_; }

void QuicStream::release() noexcept {
    FIBER_ASSERT(ref_count_ > 0);
    --ref_count_;
    if (ready_for_destruction()) {
        on_destroy_(destroy_owner_, *this);
    }
}

void QuicStream::sync_recv_state_from_queue() noexcept {
    QuicStreamRecvState next_state = QuicStreamRecvState::Open;
    if (recv_queue_.reset_received()) {
        next_state = QuicStreamRecvState::ResetRecvd;
    } else if (recv_queue_.stop_sending()) {
        next_state = QuicStreamRecvState::Stopped;
    } else if (recv_queue_.finished()) {
        next_state = QuicStreamRecvState::Closed;
    } else if (recv_queue_.has_final_size()) {
        next_state = QuicStreamRecvState::SizeKnown;
    }
#if FIBER_ENABLE_QLOG
    const QuicStreamRecvState prev_state = recv_state_;
#endif
    recv_state_ = next_state;
#if FIBER_ENABLE_QLOG
    if (prev_state != next_state && conn_ != nullptr && stream_id_assigned()) {
        if (QuicQlogTrace *qlog = conn_->qlog(); qlog != nullptr) {
            (void) qlog->emit_stream_state_updated(conn_->loop().now(), stream_id_, bidirectional(),
                                                   QuicQlogStreamSide::Receiving, map_qlog_recv_state(prev_state),
                                                   map_qlog_recv_state(next_state));
        }
    }
#endif
}

#if FIBER_ENABLE_QLOG
void QuicStream::transition_qlog_send_state(std::uint8_t next_state) noexcept {
    if (qlog_send_state_ == next_state) {
        return;
    }
    const auto prev = static_cast<QuicQlogStreamState>(qlog_send_state_);
    const auto next = static_cast<QuicQlogStreamState>(next_state);
    qlog_send_state_ = next_state;
    if (conn_ != nullptr && stream_id_assigned()) {
        if (QuicQlogTrace *qlog = conn_->qlog(); qlog != nullptr) {
            (void) qlog->emit_stream_state_updated(conn_->loop().now(), stream_id_, bidirectional(),
                                                   QuicQlogStreamSide::Sending, prev, next);
        }
    }
}
#endif

std::uint64_t QuicStream::stream_data_available() const noexcept {
    const std::uint64_t appended = send_queue_.total_appended_bytes();
    if (appended >= max_stream_data_) {
        return 0;
    }
    return max_stream_data_ - appended;
}

std::size_t QuicStream::write_available() const noexcept {
    std::uint64_t available = send_queue_.buffer_available();
    available = std::min(available, stream_data_available());
    if (conn_ != nullptr) {
        available = std::min(available, conn_->peer_data_available());
    }
    if (available > std::numeric_limits<std::size_t>::max()) {
        return std::numeric_limits<std::size_t>::max();
    }
    return static_cast<std::size_t>(available);
}

bool QuicStream::blocked_by_connection_window() const noexcept {
    if (conn_ == nullptr || terminal_write_error() != common::IoErr::None) {
        return false;
    }
    return send_queue_.buffer_available() > 0 && stream_data_available() > 0 && conn_->peer_data_available() == 0;
}

void QuicStream::maybe_report_write_flow_blocked() noexcept {
    if (conn_ == nullptr || terminal_write_error() != common::IoErr::None || !send_queue_.can_append()) {
        return;
    }

    if (stream_data_available() == 0) {
        (void) conn_->queue_stream_data_blocked_frame(*this, max_stream_data_);
    }
    if (conn_->peer_data_available() == 0) {
        (void) conn_->queue_data_blocked_frame(conn_->peer_max_data_);
    }
}

bool QuicStream::should_retransmit_stream_data_blocked(std::uint64_t limit) const noexcept {
    return terminal_write_error() == common::IoErr::None && max_stream_data_ == limit && stream_data_available() == 0;
}

common::IoErr QuicStream::terminal_write_error() const noexcept {
    if (terminal_error_ != common::IoErr::None) {
        return terminal_error_;
    }
    if (send_queue_.reset_sent()) {
        return common::IoErr::BrokenPipe;
    }
    if (conn_ != nullptr && conn_->terminal_closing()) {
        return quic_close_source_io_error(conn_->close_source());
    }
    return common::IoErr::None;
}

void QuicStream::notify_write_waiter(common::IoErr result) noexcept {
    WriteAwaiter *waiter = write_waiter_;
    if (waiter == nullptr || waiter->completed()) {
        return;
    }
    if (result != common::IoErr::None || waiter->should_resume()) {
        waiter->complete(result);
        return;
    }
    waiter->maybe_wait_for_connection_window();
}

void QuicStream::cancel_write_waiter(WriteAwaiter *awaiter) noexcept {
    if (write_waiter_ == awaiter) {
        write_waiter_ = nullptr;
    }
}

} // namespace fiber::quic
