#include "FileThreadPool.h"

#include <algorithm>

#include <fiber/common/Assert.h>

namespace fiber::lite_nginx::static_file {

FileThreadPool::FileThreadPool(std::size_t thread_count) :
    thread_count_(std::max<std::size_t>(thread_count, 1)), threads_(thread_count_) {}

FileThreadPool::~FileThreadPool() { shutdown(); }

void FileThreadPool::start() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        FIBER_ASSERT(!started_);
        FIBER_ASSERT(!stopping_);
        started_ = true;
    }
    threads_.start([this](fiber::async::ThreadGroup::Thread & /*unused*/) { worker_loop(); });
}

void FileThreadPool::shutdown() noexcept {
    bool should_join = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!started_) {
            stopping_ = true;
            return;
        }
        if (!stopping_) {
            stopping_ = true;
            should_join = true;
        }
    }
    queue_cv_.notify_all();
    if (should_join) {
        threads_.join();
    }
    std::unique_lock<std::mutex> lock(mutex_);
    drain_cv_.wait(lock, [this]() noexcept { return active_ops_ == 0; });
}

bool FileThreadPool::try_submit(Task &task) noexcept {
    FIBER_ASSERT(task.run != nullptr);
    std::lock_guard<std::mutex> lock(mutex_);
    if (!started_ || stopping_) {
        return false;
    }
    ++active_ops_;
    task.next = nullptr;
    if (tail_ != nullptr) {
        tail_->next = &task;
    } else {
        head_ = &task;
    }
    tail_ = &task;
    queue_cv_.notify_one();
    return true;
}

void FileThreadPool::finish_op() noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    FIBER_ASSERT(active_ops_ > 0);
    --active_ops_;
    if (stopping_ && active_ops_ == 0) {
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
