#ifndef FIBER_ASYNC_READY_AWAITER_H
#define FIBER_ASYNC_READY_AWAITER_H

#include <chrono>
#include <concepts>
#include <coroutine>
#include <expected>

#include "../common/Assert.h"
#include "../common/IoError.h"
#include "../event/EventLoop.h"
#include "WaitAwaiter.h"

namespace fiber::async {

using IoReadyCallback = void (*)(void *ctx, common::IoErr err) noexcept;

template<typename T>
concept ReadableSource = requires(T &source, const T &const_source, IoReadyCallback cb, void *ctx) {
    { const_source.read_ready() } noexcept -> std::same_as<bool>;
    { source.set_read_callback(cb, ctx) } noexcept -> std::same_as<common::IoErr>;
    { source.clear_read_callback(cb, ctx) } noexcept -> std::same_as<common::IoErr>;
};

template<typename T>
concept WritableSource = requires(T &source, const T &const_source, IoReadyCallback cb, void *ctx) {
    { const_source.write_ready() } noexcept -> std::same_as<bool>;
    { source.set_write_callback(cb, ctx) } noexcept -> std::same_as<common::IoErr>;
    { source.clear_write_callback(cb, ctx) } noexcept -> std::same_as<common::IoErr>;
};

namespace detail {

[[nodiscard]] inline std::chrono::steady_clock::time_point
ready_deadline_from_timeout(std::chrono::milliseconds timeout) noexcept {
    using TimePoint = std::chrono::steady_clock::time_point;
    if (timeout == std::chrono::milliseconds::max()) {
        return TimePoint::max();
    }
    if (timeout <= std::chrono::milliseconds::zero()) {
        return TimePoint::min();
    }
    event::EventLoop *loop = event::EventLoop::current_or_null();
    FIBER_ASSERT(loop != nullptr);
    const TimePoint now = loop->now();
    const auto max_delta = std::chrono::duration_cast<std::chrono::milliseconds>(TimePoint::max() - now);
    if (timeout >= max_delta) {
        return TimePoint::max();
    }
    return now + timeout;
}

template<typename Source, bool IsRead>
class ReadyAwaiter : public WaitAwaiter {
public:
    ReadyAwaiter(Source &source, std::chrono::steady_clock::time_point deadline) noexcept :
        WaitAwaiter(deadline, &ReadyAwaiter::detach_callback), source_(&source) {}

    explicit ReadyAwaiter(Source &source, std::chrono::milliseconds timeout = std::chrono::milliseconds::max()) noexcept
        : WaitAwaiter(ready_deadline_from_timeout(timeout), &ReadyAwaiter::detach_callback), source_(&source) {}

    ~ReadyAwaiter() { detach(); }

    bool await_ready() noexcept {
        if (source_ == nullptr || is_ready()) {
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
        if (source_ == nullptr || is_ready()) {
            return false;
        }
        event::EventLoop *loop = event::EventLoop::current_or_null();
        FIBER_ASSERT(loop != nullptr);
        if (timed_out(loop->now())) {
            set_result(common::IoErr::TimedOut);
            mark_completed();
            return false;
        }

        const common::IoErr err = install_callback();
        if (err != common::IoErr::None) {
            set_result(err);
            mark_completed();
            return false;
        }
        registered_ = true;
        begin_wait(handle, *loop);
        return true;
    }

    common::IoResult<void> await_resume() noexcept {
        const common::IoErr outcome = result();
        end_wait();
        detach();
        source_ = nullptr;
        if (outcome != common::IoErr::None) {
            return std::unexpected(outcome);
        }
        return {};
    }

private:
    [[nodiscard]] bool is_ready() const noexcept {
        if constexpr (IsRead) {
            return source_->read_ready();
        } else {
            return source_->write_ready();
        }
    }

    [[nodiscard]] common::IoErr install_callback() noexcept {
        if constexpr (IsRead) {
            return source_->set_read_callback(&ReadyAwaiter::on_ready, this);
        } else {
            return source_->set_write_callback(&ReadyAwaiter::on_ready, this);
        }
    }

    void clear_callback() noexcept {
        if constexpr (IsRead) {
            (void) source_->clear_read_callback(&ReadyAwaiter::on_ready, this);
        } else {
            (void) source_->clear_write_callback(&ReadyAwaiter::on_ready, this);
        }
    }

    static void on_ready(void *ctx, common::IoErr err) noexcept { static_cast<ReadyAwaiter *>(ctx)->complete(err); }

    static void detach_callback(WaitAwaiter &base) noexcept {
        auto &self = static_cast<ReadyAwaiter &>(base);
        if (self.registered_ && self.source_ != nullptr) {
            self.registered_ = false;
            self.clear_callback();
        }
    }

    Source *source_ = nullptr;
    bool registered_ = false;
};

} // namespace detail

template<ReadableSource Source>
using ReadableAwaiter = detail::ReadyAwaiter<Source, true>;

template<WritableSource Source>
using WritableAwaiter = detail::ReadyAwaiter<Source, false>;

} // namespace fiber::async

#endif // FIBER_ASYNC_READY_AWAITER_H
