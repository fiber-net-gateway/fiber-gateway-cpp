#include <fiber/http/Http2CloseGate.h>

#include <chrono>
#include <coroutine>
#include <utility>

#include <fiber/async/Awaitable.h>
#include <fiber/common/Assert.h>
#include <fiber/event/EventLoop.h>

namespace fiber::http {

static_assert(fiber::async::SelectableAwaiter<Http2CloseGate::JoinAwaiter>);

Http2CloseGate::JoinAwaiter::JoinAwaiter(Http2CloseGate &gate) noexcept :
    fiber::async::WaitAwaiter(std::chrono::steady_clock::time_point::max(), &JoinAwaiter::detach_from_gate,
                              common::IoErr::WouldBlock),
    gate_(&gate) {}

Http2CloseGate::JoinAwaiter::JoinAwaiter(common::IoErr error) noexcept :
    fiber::async::WaitAwaiter(std::chrono::steady_clock::time_point::max(), &JoinAwaiter::detach_from_gate, error) {
    FIBER_ASSERT(error != common::IoErr::WouldBlock);
    mark_completed();
}

Http2CloseGate::JoinAwaiter Http2CloseGate::JoinAwaiter::ready_error(common::IoErr error) noexcept {
    return JoinAwaiter(error);
}

Http2CloseGate::JoinAwaiter::~JoinAwaiter() noexcept { detach(); }

bool Http2CloseGate::JoinAwaiter::await_ready() noexcept {
    if (completed()) {
        return true;
    }
    FIBER_ASSERT(gate_ != nullptr);
    FIBER_ASSERT(gate_->loop_->in_loop());
    if (gate_->closed()) {
        set_result(gate_->terminal_error());
        mark_completed();
        return true;
    }
    return false;
}

bool Http2CloseGate::JoinAwaiter::await_suspend(std::coroutine_handle<> handle) noexcept {
    if (completed()) {
        return false;
    }
    FIBER_ASSERT(gate_ != nullptr);
    FIBER_ASSERT(gate_->loop_->in_loop());
    if (gate_->closed()) {
        set_result(gate_->terminal_error());
        mark_completed();
        return false;
    }
    gate_->link_joiner(*this);
    begin_wait(handle, *gate_->loop_);
    return true;
}

Http2CloseGate::CloseResult Http2CloseGate::JoinAwaiter::await_resume() noexcept {
    FIBER_ASSERT(completed());
    end_wait();
    detach();
    gate_ = nullptr;
    const common::IoErr reason = result();
    FIBER_ASSERT(reason != common::IoErr::WouldBlock);
    return reason == common::IoErr::None ? CloseResult{} : CloseResult(std::unexpected(reason));
}

void Http2CloseGate::JoinAwaiter::detach_from_gate(fiber::async::WaitAwaiter &base) noexcept {
    auto &self = static_cast<JoinAwaiter &>(base);
    if (self.linked_) {
        FIBER_ASSERT(self.gate_ != nullptr);
        self.gate_->unlink_joiner(self);
    }
}

Http2CloseGate::ObserverHook::~ObserverHook() {
    if (linked) {
        FIBER_ASSERT(gate != nullptr);
        gate->remove_observer(*this);
    }
}

Http2CloseGate::Http2CloseGate(event::EventLoop &loop, Http2Connection &connection) noexcept :
    loop_(&loop), connection_(&connection) {
    if (connection.state() == Http2Connection::State::Closed) {
        on_connection_closed();
    }
}

Http2CloseGate::~Http2CloseGate() {
    FIBER_ASSERT(phase_ != Phase::Dispatching);
    if (phase_ == Phase::Pending) {
        loop_->cancel<Http2CloseGate, &Http2CloseGate::completion_entry_>(*this);
    }
    while (JoinAwaiter *joiner = joiner_head_) {
        unlink_joiner(*joiner);
        joiner->complete(common::IoErr::Canceled);
    }
    while (observer_head_ != nullptr) {
        remove_observer(*observer_head_);
    }
}

void Http2CloseGate::on_connection_closed() noexcept {
    FIBER_ASSERT(loop_->in_loop());
    FIBER_ASSERT(connection_->state() == Http2Connection::State::Closed);
    if (phase_ != Phase::Open) {
        return;
    }
    terminal_error_ = connection_->terminal_error();
    phase_ = Phase::Pending;
    loop_->post_local<Http2CloseGate, &Http2CloseGate::completion_entry_, &Http2CloseGate::on_completion>(*this);
}

void Http2CloseGate::on_completion(Http2CloseGate *gate) noexcept { gate->dispatch(); }

bool Http2CloseGate::closed() const noexcept { return phase_ == Phase::Complete; }

common::IoErr Http2CloseGate::terminal_error() const noexcept {
    return phase_ == Phase::Open ? connection_->terminal_error() : terminal_error_;
}

void Http2CloseGate::add_observer(ObserverHook &hook, ObserverCallback callback, void *ctx) noexcept {
    FIBER_ASSERT(phase_ == Phase::Open || phase_ == Phase::Pending);
    FIBER_ASSERT(!hook.linked);
    FIBER_ASSERT(callback != nullptr);
    hook.gate = this;
    hook.callback = callback;
    hook.ctx = ctx;
    hook.prev = observer_tail_;
    hook.next = nullptr;
    if (observer_tail_ != nullptr) {
        observer_tail_->next = &hook;
    } else {
        observer_head_ = &hook;
    }
    observer_tail_ = &hook;
    hook.linked = true;
}

void Http2CloseGate::remove_observer(ObserverHook &hook) noexcept {
    if (!hook.linked) {
        return;
    }
    if (hook.prev != nullptr) {
        hook.prev->next = hook.next;
    } else {
        observer_head_ = hook.next;
    }
    if (hook.next != nullptr) {
        hook.next->prev = hook.prev;
    } else {
        observer_tail_ = hook.prev;
    }
    hook.prev = nullptr;
    hook.next = nullptr;
    hook.linked = false;
    hook.gate = nullptr;
    hook.callback = nullptr;
    hook.ctx = nullptr;
}

void Http2CloseGate::dispatch() noexcept {
    FIBER_ASSERT(phase_ == Phase::Pending);
    phase_ = Phase::Dispatching;
    while (ObserverHook *hook = observer_head_) {
        ObserverCallback callback = hook->callback;
        void *observer_ctx = hook->ctx;
        remove_observer(*hook);
        // Non-null is a registration invariant (add_observer asserts it).
        // NOLINTNEXTLINE(clang-analyzer-core.CallAndMessage)
        callback(observer_ctx, *connection_, terminal_error_);
    }
    phase_ = Phase::Complete;
    while (JoinAwaiter *joiner = joiner_head_) {
        unlink_joiner(*joiner);
        joiner->complete(terminal_error_);
    }
}

void Http2CloseGate::link_joiner(JoinAwaiter &joiner) noexcept {
    FIBER_ASSERT(!joiner.linked_);
    joiner.prev_ = joiner_tail_;
    joiner.next_ = nullptr;
    if (joiner_tail_ != nullptr) {
        joiner_tail_->next_ = &joiner;
    } else {
        joiner_head_ = &joiner;
    }
    joiner_tail_ = &joiner;
    joiner.linked_ = true;
    ++joiner_count_;
}

void Http2CloseGate::unlink_joiner(JoinAwaiter &joiner) noexcept {
    FIBER_ASSERT(joiner.linked_);
    if (joiner.prev_ != nullptr) {
        joiner.prev_->next_ = joiner.next_;
    } else {
        joiner_head_ = joiner.next_;
    }
    if (joiner.next_ != nullptr) {
        joiner.next_->prev_ = joiner.prev_;
    } else {
        joiner_tail_ = joiner.prev_;
    }
    joiner.prev_ = nullptr;
    joiner.next_ = nullptr;
    joiner.linked_ = false;
    joiner.gate_ = nullptr;
    FIBER_ASSERT(joiner_count_ != 0);
    --joiner_count_;
}

} // namespace fiber::http
