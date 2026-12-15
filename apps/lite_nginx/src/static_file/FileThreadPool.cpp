#include "FileThreadPool.h"

#include <algorithm>

#include <fiber/common/Assert.h>

namespace fiber::lite_nginx::static_file {

FileThreadPool::FileThreadPool(std::size_t thread_count) :
    thread_count_(std::max<std::size_t>(thread_count, 1)), threads_(thread_count_) {}

FileThreadPool::~FileThreadPool() { shutdown(); }

void FileThreadPool::start() {
    {
        std::scoped_lock lock(mutex_);
        FIBER_ASSERT(!started_);
        FIBER_ASSERT(!stopping_);
        started_ = true;
    }
    threads_.start([this](fiber::async::ThreadGroup::Thread & /*unused*/) { worker_loop(); });
}

void FileThreadPool::shutdown() noexcept {
    bool should_join = false;
    {
        std::scoped_lock lock(mutex_);
        if (!started_) {
            stopping_ = true;
            active_state_.fetch_or(kStoppingBit, std::memory_order_acq_rel);
            return;
        }
        if (!stopping_) {
            stopping_ = true;
            active_state_.fetch_or(kStoppingBit, std::memory_order_acq_rel);
            should_join = true;
        }
    }
    queue_cv_.notify_all();
    if (should_join) {
        threads_.join();
    }
    std::unique_lock<std::mutex> lock(mutex_);
    drain_cv_.wait(lock,
                   [this]() noexcept { return (active_state_.load(std::memory_order_acquire) & kCountMask) == 0; });
}

bool FileThreadPool::try_submit(Task &task) noexcept {
    FIBER_ASSERT(task.run != nullptr);
    {
        std::scoped_lock lock(mutex_);
        if (!started_ || stopping_) {
            return false;
        }
        const std::uint64_t prev = active_state_.fetch_add(1, std::memory_order_relaxed);
        FIBER_ASSERT((prev & kCountMask) < kCountMask);
        task.next = nullptr;
        if (tail_ != nullptr) {
            tail_->next = &task;
        } else {
            head_ = &task;
        }
        tail_ = &task;
    }
    queue_cv_.notify_one();
    return true;
}

void FileThreadPool::finish_op() noexcept {
    // Fast path: when not stopping, decrement lock-free so EventLoop threads
    // never contend on mutex_ in steady state.
    std::uint64_t cur = active_state_.load(std::memory_order_acquire);
    while ((cur & kStoppingBit) == 0) {
        FIBER_ASSERT((cur & kCountMask) > 0);
        if (active_state_.compare_exchange_weak(cur, cur - 1, std::memory_order_acq_rel, std::memory_order_acquire)) {
            return;
        }
    }

    // Stopping path: hold mutex_ across the decrement and notify so shutdown()
    // cannot observe zero and destroy *this before notify_all() completes.
    std::scoped_lock lock(mutex_);
    const std::uint64_t prev = active_state_.fetch_sub(1, std::memory_order_acq_rel);
    FIBER_ASSERT((prev & kCountMask) > 0);
    if ((prev & kCountMask) == 1) {
        drain_cv_.notify_all();
    }
}

void FileThreadPool::worker_loop() noexcept {
    for (;;) {
        Task *task = nullptr;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            queue_cv_.wait(lock, [this]() noexcept { return head_ != nullptr || stopping_; });
            if (head_ == nullptr) {
                return;
            }
            task = head_;
            head_ = head_->next;
            if (head_ == nullptr) {
                tail_ = nullptr;
            }
            task->next = nullptr;
        }
        task->run(task);
    }
}

} // namespace fiber::lite_nginx::static_file
