#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <coroutine>
#include <cstring>
#include <exception>
#include <future>
#include <thread>
#include <utility>

#include <fiber/async/CoroutinePromiseBase.h>
#include <fiber/async/Sleep.h>
#include <fiber/async/Spawn.h>
#include <fiber/common/IoError.h>
#include <fiber/event/EventLoop.h>
#include <fiber/event/EventLoopGroup.h>
#include <fiber/http/Http2Stream.h>
#include <fiber/http/detail/Http2BodyRecvState.h>
#include <fiber/http/detail/Http2HeaderBlockQueue.h>

namespace {

using namespace std::chrono_literals;
using fiber::async::DetachedTask;
using fiber::common::IoErr;
using fiber::event::EventLoop;
using fiber::http::Http2Stream;
using fiber::http::detail::Http2BodyRecvState;
using fiber::http::detail::Http2HeaderBlockQueue;

class ManualTask {
public:
    struct promise_type : fiber::async::CoroutinePromiseBase {
        ManualTask get_return_object() noexcept { return ManualTask(handle_type::from_promise(*this)); }
        std::suspend_always initial_suspend() noexcept { return {}; }
        std::suspend_always final_suspend() noexcept { return {}; }
        void return_void() noexcept {}
        void unhandled_exception() { std::terminate(); }
    };

    using handle_type = std::coroutine_handle<promise_type>;

    explicit ManualTask(handle_type handle) noexcept : handle_(handle) {}
    ManualTask(const ManualTask &) = delete;
    ManualTask &operator=(const ManualTask &) = delete;
    ManualTask(ManualTask &&other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}

    ~ManualTask() { reset(); }

    void resume() const noexcept { handle_.resume(); }

    void reset() noexcept {
        if (!handle_) {
            return;
        }
        handle_type handle = std::exchange(handle_, nullptr);
        handle.destroy();
    }

private:
    handle_type handle_{};
};

struct DeferredHeaderAbort {
    Http2HeaderBlockQueue *queue = nullptr;
    EventLoop::DeferEntry entry;

    static void run(DeferredHeaderAbort *abort) noexcept { abort->queue->abort(IoErr::Canceled); }
};

struct DeferredBodyAbort {
    Http2BodyRecvState *state = nullptr;
    EventLoop::DeferEntry entry;

    static void run(DeferredBodyAbort *abort) noexcept { abort->state->abort(IoErr::Canceled); }
};

void on_stream_destroy(void * /*unused*/) noexcept {}

IoErr on_header_block_start(void * /*unused*/, fiber::http::Http2HpackDecoder::Sink & /*unused*/) noexcept {
    return IoErr::None;
}

IoErr on_header_block_complete(void * /*unused*/, bool /*unused*/) noexcept { return IoErr::None; }

IoErr on_body(void * /*unused*/, fiber::mem::IoBuf && /*unused*/, bool /*unused*/) noexcept { return IoErr::None; }

constexpr Http2Stream::Ops kStreamOps{
        .on_destroy = &on_stream_destroy,
        .on_header_block_start = &on_header_block_start,
        .on_header_block_complete = &on_header_block_complete,
        .on_body = &on_body,
};

DetachedTask abort_pending_header_read(std::promise<IoErr> *result) {
    fiber::mem::BufPool pool;
    Http2HeaderBlockQueue queue(pool);
    DeferredHeaderAbort abort{.queue = &queue};
    EventLoop &loop = EventLoop::current();
    loop.post_local<DeferredHeaderAbort, &DeferredHeaderAbort::entry, &DeferredHeaderAbort::run>(abort);

    auto read = co_await queue.read_header(std::chrono::milliseconds::max());
    result->set_value(read ? IoErr::None : read.error());
}

DetachedTask abort_pending_body_read(std::promise<IoErr> *result) {
    EventLoop &loop = EventLoop::current();
    Http2BodyRecvState state;
    int owner = 0;
    Http2Stream stream(&owner, kStreamOps);
    DeferredBodyAbort abort{.state = &state};
    loop.post_local<DeferredBodyAbort, &DeferredBodyAbort::entry, &DeferredBodyAbort::run>(abort);

    auto read = co_await state.read_body(stream, 1, std::chrono::milliseconds::max());
    result->set_value(read ? IoErr::None : read.error());
}

ManualTask wait_for_header(Http2HeaderBlockQueue *queue, std::atomic<int> *resumed) {
    (void) co_await queue->read_header(std::chrono::milliseconds::max());
    resumed->fetch_add(1, std::memory_order_relaxed);
}

ManualTask wait_for_body(Http2BodyRecvState *state, Http2Stream *stream, std::atomic<int> *resumed) {
    (void) co_await state->read_body(*stream, 1, std::chrono::milliseconds::max());
    resumed->fetch_add(1, std::memory_order_relaxed);
}

DetachedTask destroy_notified_header_read(std::promise<int> *result) {
    fiber::mem::BufPool pool;
    Http2HeaderBlockQueue queue(pool);
    std::atomic<int> resumed{0};
    ManualTask pending = wait_for_header(&queue, &resumed);
    pending.resume();

    queue.abort(IoErr::Canceled);
    pending.reset();
    co_await fiber::async::sleep(1ms);
    result->set_value(resumed.load(std::memory_order_relaxed));
}

DetachedTask destroy_notified_body_read(std::promise<int> *result) {
    EventLoop &loop = EventLoop::current();
    Http2BodyRecvState state;
    int owner = 0;
    Http2Stream stream(&owner, kStreamOps);
    std::atomic<int> resumed{0};
    ManualTask pending = wait_for_body(&state, &stream, &resumed);
    pending.resume();

    state.abort(IoErr::Canceled);
    pending.reset();
    co_await fiber::async::sleep(1ms);
    result->set_value(resumed.load(std::memory_order_relaxed));
}

TEST(Http2ReceiveAwaiterTest, HeaderAbortResumesFromSameLoopDefer) {
    fiber::event::EventLoopGroup group(1);
    std::promise<IoErr> result;
    auto future = result.get_future();

    group.start();
    fiber::async::spawn(group.at(0), [&]() { return abort_pending_header_read(&result); });
    const auto status = future.wait_for(1s);
    group.stop();
    group.join();

    ASSERT_EQ(status, std::future_status::ready);
    EXPECT_EQ(future.get(), IoErr::Canceled);
}

TEST(Http2ReceiveAwaiterTest, BodyAbortResumesFromSameLoopDefer) {
    fiber::event::EventLoopGroup group(1);
    std::promise<IoErr> result;
    auto future = result.get_future();

    group.start();
    fiber::async::spawn(group.at(0), [&]() { return abort_pending_body_read(&result); });
    const auto status = future.wait_for(1s);
    group.stop();
    group.join();

    ASSERT_EQ(status, std::future_status::ready);
    EXPECT_EQ(future.get(), IoErr::Canceled);
}

TEST(Http2ReceiveAwaiterTest, DestroyingNotifiedHeaderReadCancelsDeferredResume) {
    fiber::event::EventLoopGroup group(1);
    std::promise<int> result;
    auto future = result.get_future();

    group.start();
    fiber::async::spawn(group.at(0), [&]() { return destroy_notified_header_read(&result); });
    const auto status = future.wait_for(1s);
    group.stop();
    group.join();

    ASSERT_EQ(status, std::future_status::ready);
    EXPECT_EQ(future.get(), 0);
}

TEST(Http2ReceiveAwaiterTest, DestroyingNotifiedBodyReadCancelsDeferredResume) {
    fiber::event::EventLoopGroup group(1);
    std::promise<int> result;
    auto future = result.get_future();

    group.start();
    fiber::async::spawn(group.at(0), [&]() { return destroy_notified_body_read(&result); });
    const auto status = future.wait_for(1s);
    group.stop();
    group.join();

    ASSERT_EQ(status, std::future_status::ready);
    EXPECT_EQ(future.get(), 0);
}

TEST(Http2ReceiveAwaiterTest, NegativeTimeoutImmediatelyTimesOutWithoutHanging) {
    fiber::event::EventLoopGroup group(1);
    std::promise<std::pair<IoErr, IoErr>> result;
    auto future = result.get_future();

    group.start();
    fiber::async::spawn(group.at(0), [&]() -> DetachedTask {
        fiber::mem::BufPool pool;
        Http2HeaderBlockQueue header_queue(pool);
        auto header_res = co_await header_queue.read_header(std::chrono::milliseconds(-5));

        Http2BodyRecvState body_state;
        int owner = 0;
        Http2Stream stream(&owner, kStreamOps);
        auto body_res = co_await body_state.read_body(stream, 64, std::chrono::milliseconds(-5));

        result.set_value({header_res ? IoErr::None : header_res.error(), body_res ? IoErr::None : body_res.error()});
    });

    const auto status = future.wait_for(1s);
    group.stop();
    group.join();

    ASSERT_EQ(status, std::future_status::ready);
    const auto [header_err, body_err] = future.get();
    EXPECT_EQ(header_err, IoErr::TimedOut);
    EXPECT_EQ(body_err, IoErr::TimedOut);
}

TEST(Http2ReceiveAwaiterTest, SameTickNotificationCancelsPendingTimeout) {
    fiber::event::EventLoopGroup group(1);
    std::promise<std::pair<IoErr, IoErr>> result;
    auto future = result.get_future();

    group.start();
    fiber::async::spawn(group.at(0), [&]() -> DetachedTask {
        EventLoop &loop = EventLoop::current();

        // Start a header read with a very short timeout, then notify it before
        // letting the loop run past the timeout deadline in the same tick.
        fiber::mem::BufPool pool;
        Http2HeaderBlockQueue header_queue(pool);
        IoErr header_err = IoErr::Busy;
        bool header_done = false;
        fiber::async::spawn(loop, [&]() -> DetachedTask {
            auto res = co_await header_queue.read_header(1ms);
            header_err = res ? IoErr::None : res.error();
            header_done = true;
        });
        co_await fiber::async::sleep(0ms);
        auto *node = header_queue.allocate_node();
        EXPECT_NE(node, nullptr);
        if (node != nullptr) {
            node->head.status_code = 200;
            EXPECT_EQ(header_queue.push_header_block(node), IoErr::None);
        }
        // Sleep inline on the loop thread so the 1ms timer would have expired
        // if notify_waiter() had not cancelled it.
        std::this_thread::sleep_for(5ms);
        while (!header_done) {
            co_await fiber::async::sleep(1ms);
        }

        // Same test for Http2BodyRecvState.
        Http2BodyRecvState body_state;
        int owner = 0;
        Http2Stream stream(&owner, kStreamOps);
        IoErr body_err = IoErr::Busy;
        bool body_done = false;
        fiber::async::spawn(loop, [&]() -> DetachedTask {
            auto res = co_await body_state.read_body(stream, 64, 1ms);
            body_err = res ? IoErr::None : res.error();
            body_done = true;
        });
        co_await fiber::async::sleep(0ms);
        fiber::mem::IoBuf buf = fiber::mem::IoBuf::allocate(4);
        EXPECT_TRUE(buf);
        if (buf) {
            std::memcpy(buf.writable_data(), "ping", 4);
            buf.commit(4);
            EXPECT_EQ(body_state.push_body(std::move(buf), true), IoErr::None);
        }
        std::this_thread::sleep_for(5ms);
        while (!body_done) {
            co_await fiber::async::sleep(1ms);
        }

        result.set_value({header_err, body_err});
    });

    const auto status = future.wait_for(2s);
    group.stop();
    group.join();

    ASSERT_EQ(status, std::future_status::ready);
    const auto [header_err, body_err] = future.get();
    EXPECT_EQ(header_err, IoErr::None);
    EXPECT_EQ(body_err, IoErr::None);
}

} // namespace
