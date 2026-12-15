#ifndef FIBER_LITE_NGINX_STATIC_FILE_FILE_THREAD_POOL_H
#define FIBER_LITE_NGINX_STATIC_FILE_FILE_THREAD_POOL_H

#include <condition_variable>
#include <cstddef>
#include <mutex>

#include <fiber/async/ThreadGroup.h>
#include <fiber/common/NonCopyable.h>
#include <fiber/common/NonMovable.h>

namespace fiber::lite_nginx::static_file {

class FileThreadPool : public fiber::common::NonCopyable, public fiber::common::NonMovable {
public:
    struct Task {
        using RunFn = void (*)(Task *) noexcept;

        RunFn run = nullptr;
        Task *next = nullptr;
    };

    explicit FileThreadPool(std::size_t thread_count);
    ~FileThreadPool();

    void start();
    // Rejects new submissions, drains all queued tasks, joins worker threads,
    // and waits until every active operation calls finish_op() (including any
    // EventLoop completion callback already posted).
    void shutdown() noexcept;

    [[nodiscard]] bool try_submit(Task &task) noexcept;
    void finish_op() noexcept;

    [[nodiscard]] std::size_t thread_count() const noexcept { return thread_count_; }

private:
    void worker_loop() noexcept;

    std::size_t thread_count_ = 0;
    fiber::async::ThreadGroup threads_;
    std::mutex mutex_;
    std::condition_variable queue_cv_;
    std::condition_variable drain_cv_;
    Task *head_ = nullptr;
    Task *tail_ = nullptr;
    std::size_t active_ops_ = 0;
    bool started_ = false;
    bool stopping_ = false;
};

} // namespace fiber::lite_nginx::static_file

#endif // FIBER_LITE_NGINX_STATIC_FILE_FILE_THREAD_POOL_H
