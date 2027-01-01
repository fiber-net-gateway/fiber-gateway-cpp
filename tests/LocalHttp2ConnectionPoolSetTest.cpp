#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <chrono>
#include <fiber/async/Sleep.h>
#include <fiber/async/Spawn.h>
#include <fiber/http/LocalHttp2ConnectionPoolSet.h>
#include <future>

namespace {
using namespace std::chrono_literals;
using namespace fiber;

struct PendingConnector {
    event::EventLoop *expected_loop;
    std::atomic<unsigned> *started;
    std::atomic<unsigned> *canceled;
    static async::Task<common::IoResult<void>> connect(void *ctx, http::Http2ClientConnection &conn,
                                                       const http::HttpConnectionGroupKey & /*unused*/) noexcept {
        auto &self = *static_cast<PendingConnector *>(ctx);
        EXPECT_EQ(&conn.loop(), self.expected_loop);
        EXPECT_EQ(&event::EventLoop::current(), self.expected_loop);
        struct Guard {
            PendingConnector &self;
            ~Guard() { self.canceled->fetch_add(1); }
        } guard{self};
        self.started->fetch_add(1);
        co_await async::sleep(10s);
        co_return std::unexpected(common::IoErr::ConnRefused);
    }
};

TEST(LocalHttp2ConnectionPoolSetTest, InitializesOneCorePerLoop) {
    event::EventLoopGroup group(3);
    http::LocalHttp2ConnectionPoolSet::Options options;
    options.initial_group_capacity = 7;
    http::LocalHttp2ConnectionPoolSet set(group, options);
    EXPECT_TRUE(set.init());
    EXPECT_EQ(set.size(), 3U);
    EXPECT_EQ(set.options().initial_group_capacity, 7U);
}

TEST(LocalHttp2ConnectionPoolSetTest, ShutdownCancelsEveryShardAndConcurrentCallersJoinDrain) {
    // NOLINTBEGIN(bugprone-unchecked-optional-access) ASSERT guard is opaque to the checker
    event::EventLoopGroup group(2);
    http::LocalHttp2ConnectionPoolSet set(group);
    ASSERT_TRUE(set.init());
    std::atomic<unsigned> started{0}, canceled{0}, completed{0};
    std::array<PendingConnector, 2> connectors{
            {{.expected_loop = &group.at(0), .started = &started, .canceled = &canceled},
             {.expected_loop = &group.at(1), .started = &started, .canceled = &canceled}}};
    std::array<std::promise<void>, 2> done;
    auto f0 = done[0].get_future();
    auto f1 = done[1].get_future();
    const auto key = *http::HttpConnectionGroupKey::make("127.0.0.1", 80, http::HttpConnectionGroupKey::Scheme::Http);
    group.start();
    for (unsigned i = 0; i < 2; ++i) {
        async::spawn(group.at(i), [&, i]() -> async::DetachedTask {
            EXPECT_EQ(&set.loop(), &group.at(i));
            auto lease = co_await set.acquire(key, {.connect = &PendingConnector::connect, .ctx = &connectors[i]}, 5s);
            EXPECT_FALSE(lease);
            EXPECT_EQ(lease.error(), common::IoErr::Canceled);
            completed.fetch_add(1);
        });
        async::spawn(group.at(i), [&, i]() -> async::DetachedTask {
            while (started.load() != 2)
                co_await async::sleep(1ms);
            co_await set.shutdown_async();
            EXPECT_EQ(canceled.load(), 2U);
            EXPECT_EQ(completed.load(), 2U);
            EXPECT_EQ(set.connection_total(), 0U);
            EXPECT_EQ(set.group_count(), 0U);
            auto lease = co_await set.acquire(key, {}, 0ms);
            EXPECT_FALSE(lease);
            EXPECT_EQ(lease.error(), common::IoErr::Canceled);
            done[i].set_value();
        });
    }
    ASSERT_EQ(f0.wait_for(3s), std::future_status::ready);
    ASSERT_EQ(f1.wait_for(3s), std::future_status::ready);
    group.stop();
    group.join();
    // NOLINTEND(bugprone-unchecked-optional-access)
}

TEST(LocalHttp2ConnectionPoolSetTest, ClearAcrossShardsAllowsSubsequentAcquire) {
    event::EventLoopGroup group(2);
    http::LocalHttp2ConnectionPoolSet set(group);
    ASSERT_TRUE(set.init());
    std::promise<void> done;
    auto future = done.get_future();
    group.start();
    async::spawn(group.at(0), [&]() -> async::DetachedTask {
        co_await set.clear_async();
        const auto key =
                *http::HttpConnectionGroupKey::make("127.0.0.1", 80, http::HttpConnectionGroupKey::Scheme::Http);
        auto poll = co_await set.acquire(key, {}, 0ms);
        EXPECT_FALSE(poll);
        EXPECT_EQ(poll.error(), common::IoErr::Busy);
        co_await set.shutdown_async();
        done.set_value();
    });
    ASSERT_EQ(future.wait_for(3s), std::future_status::ready);
    group.stop();
    group.join();
}

TEST(LocalHttp2ConnectionPoolSetTest, CancelingSuspendedClearAsyncIsSafeAndShutdownWaitsForDrain) {
    // NOLINTBEGIN(bugprone-unchecked-optional-access) ASSERT guard is opaque to the checker
    event::EventLoopGroup group(2);
    auto set = std::make_unique<http::LocalHttp2ConnectionPoolSet>(group);
    ASSERT_TRUE(set->init());

    std::atomic<unsigned> started{0}, canceled{0}, completed{0};
    PendingConnector connector{.expected_loop = &group.at(1), .started = &started, .canceled = &canceled};
    const auto key = *http::HttpConnectionGroupKey::make("127.0.0.1", 80, http::HttpConnectionGroupKey::Scheme::Http);
    std::promise<void> done;
    auto future = done.get_future();

    group.start();
    async::spawn(group.at(1), [&]() -> async::DetachedTask {
        auto lease = co_await set->acquire(key, {.connect = &PendingConnector::connect, .ctx = &connector}, 5s);
        EXPECT_FALSE(lease);
        EXPECT_EQ(lease.error(), common::IoErr::Canceled);
        completed.fetch_add(1, std::memory_order_release);
    });
    async::spawn(group.at(0), [&]() -> async::DetachedTask {
        while (started.load(std::memory_order_acquire) != 1) {
            co_await async::sleep(1ms);
        }
        {
            auto clear_task = set->clear_async();
            auto handle = std::move(clear_task).operator co_await().handle;
            handle.promise().set_continuation(std::noop_coroutine());
            handle.resume();
            // Destroy clear_task while its cross-shard ops are still in flight.
        }
        co_await set->shutdown_async();
        // Destroy the pool set immediately after shutdown_async returns; all
        // in-flight clear ops must have already completed.
        set.reset();
        EXPECT_EQ(canceled.load(std::memory_order_acquire), 1U);
        EXPECT_EQ(completed.load(std::memory_order_acquire), 1U);
        done.set_value();
    });

    ASSERT_EQ(future.wait_for(3s), std::future_status::ready);
    group.stop();
    group.join();
    // NOLINTEND(bugprone-unchecked-optional-access)
}

TEST(LocalHttp2ConnectionPoolSetTest, ConcurrentClearAndShutdownWaitsForInFlightClearBeforeDestruction) {
    // NOLINTBEGIN(bugprone-unchecked-optional-access) ASSERT guard is opaque to the checker
    event::EventLoopGroup group(2);
    auto set = std::make_unique<http::LocalHttp2ConnectionPoolSet>(group);
    ASSERT_TRUE(set->init());

    std::atomic<unsigned> started{0}, canceled{0};
    std::array<PendingConnector, 2> connectors{
            {{.expected_loop = &group.at(0), .started = &started, .canceled = &canceled},
             {.expected_loop = &group.at(1), .started = &started, .canceled = &canceled}}};
    const auto key = *http::HttpConnectionGroupKey::make("127.0.0.1", 80, http::HttpConnectionGroupKey::Scheme::Http);
    std::promise<void> clear_done;
    std::promise<void> shutdown_done;
    auto clear_future = clear_done.get_future();
    auto shutdown_future = shutdown_done.get_future();

    group.start();
    for (unsigned i = 0; i < 2; ++i) {
        async::spawn(group.at(i), [&, i]() -> async::DetachedTask {
            auto lease = co_await set->acquire(key, {.connect = &PendingConnector::connect, .ctx = &connectors[i]}, 5s);
            EXPECT_FALSE(lease);
        });
    }
    async::spawn(group.at(0), [&]() -> async::DetachedTask {
        while (started.load(std::memory_order_acquire) != 2) {
            co_await async::sleep(1ms);
        }
        co_await set->clear_async();
        clear_done.set_value();
    });
    async::spawn(group.at(1), [&]() -> async::DetachedTask {
        while (started.load(std::memory_order_acquire) != 2) {
            co_await async::sleep(1ms);
        }
        co_await set->shutdown_async();
        // Wait for clear_async coroutine to observe completion before reset so
        // clear_async's stack never holds a reference past destruction, while
        // still verifying shutdown_async waited for all shard clear ops.
        shutdown_done.set_value();
    });

    ASSERT_EQ(shutdown_future.wait_for(3s), std::future_status::ready);
    ASSERT_EQ(clear_future.wait_for(3s), std::future_status::ready);
    set.reset();
    EXPECT_EQ(canceled.load(std::memory_order_acquire), 2U);
    group.stop();
    group.join();
    // NOLINTEND(bugprone-unchecked-optional-access)
}

TEST(LocalHttp2ConnectionPoolSetTest, CancelingLeaderShutdownAsyncDoesNotDeadlockFollowers) {
    // NOLINTBEGIN(bugprone-unchecked-optional-access) ASSERT guard is opaque to the checker
    event::EventLoopGroup group(2);
    http::LocalHttp2ConnectionPoolSet set(group);
    ASSERT_TRUE(set.init());

    std::atomic<unsigned> started{0}, canceled{0};
    std::array<PendingConnector, 2> connectors{
            {{.expected_loop = &group.at(0), .started = &started, .canceled = &canceled},
             {.expected_loop = &group.at(1), .started = &started, .canceled = &canceled}}};
    const auto key = *http::HttpConnectionGroupKey::make("127.0.0.1", 80, http::HttpConnectionGroupKey::Scheme::Http);
    std::promise<void> follower_done;
    auto follower_future = follower_done.get_future();

    group.start();
    for (unsigned i = 0; i < 2; ++i) {
        async::spawn(group.at(i), [&, i]() -> async::DetachedTask {
            auto lease = co_await set.acquire(key, {.connect = &PendingConnector::connect, .ctx = &connectors[i]}, 5s);
            EXPECT_FALSE(lease);
        });
    }
    async::spawn(group.at(0), [&]() -> async::DetachedTask {
        while (started.load(std::memory_order_acquire) != 2) {
            co_await async::sleep(1ms);
        }
        {
            auto leader_shutdown = set.shutdown_async();
            auto handle = std::move(leader_shutdown).operator co_await().handle;
            handle.promise().set_continuation(std::noop_coroutine());
            handle.resume();
            // Cancel the leader shutdown_async coroutine while suspended.
        }
        async::spawn(group.at(1), [&]() -> async::DetachedTask {
            co_await set.shutdown_async();
            EXPECT_EQ(set.connection_total(), 0U);
            EXPECT_EQ(set.group_count(), 0U);
            follower_done.set_value();
        });
    });

    ASSERT_EQ(follower_future.wait_for(3s), std::future_status::ready);
    EXPECT_EQ(canceled.load(std::memory_order_acquire), 2U);
    group.stop();
    group.join();
    // NOLINTEND(bugprone-unchecked-optional-access)
}

TEST(LocalHttp2ConnectionPoolSetTest, ClearAsyncCompletesUnderContinuousNewTraffic) {
    // NOLINTBEGIN(bugprone-unchecked-optional-access) ASSERT guard is opaque to the checker
    event::EventLoopGroup group(2);
    http::LocalHttp2ConnectionPoolSet set(group);
    ASSERT_TRUE(set.init());

    std::atomic<unsigned> old_started{0}, old_canceled{0}, new_started{0}, new_canceled{0};
    PendingConnector old_connector{.expected_loop = &group.at(1), .started = &old_started, .canceled = &old_canceled};
    PendingConnector new_connector{.expected_loop = &group.at(1), .started = &new_started, .canceled = &new_canceled};
    const auto key = *http::HttpConnectionGroupKey::make("127.0.0.1", 80, http::HttpConnectionGroupKey::Scheme::Http);
    std::promise<void> clear_done;
    std::promise<void> all_done;
    auto clear_future = clear_done.get_future();
    auto all_future = all_done.get_future();

    group.start();
    async::spawn(group.at(1), [&]() -> async::DetachedTask {
        // Pre-clear acquire: gets canceled by clear_async(), then immediately
        // starts a brand new long-lived acquire in the post-clear epoch.
        auto first = co_await set.acquire(key, {.connect = &PendingConnector::connect, .ctx = &old_connector}, 5s);
        EXPECT_FALSE(first);
        EXPECT_EQ(first.error(), common::IoErr::Canceled);

        auto second = co_await set.acquire(key, {.connect = &PendingConnector::connect, .ctx = &new_connector}, 5s);
        EXPECT_FALSE(second);
        EXPECT_EQ(second.error(), common::IoErr::Canceled);
    });

    async::spawn(group.at(0), [&]() -> async::DetachedTask {
        while (old_started.load(std::memory_order_acquire) != 1) {
            co_await async::sleep(1ms);
        }
        // Must complete once the pre-clear epoch drains even though the second
        // acquire keeps shard 1 busy in the new epoch.
        co_await set.clear_async();
        clear_done.set_value();

        while (new_started.load(std::memory_order_acquire) != 1) {
            co_await async::sleep(1ms);
        }
        co_await set.shutdown_async();
        all_done.set_value();
    });

    ASSERT_EQ(clear_future.wait_for(2s), std::future_status::ready);
    ASSERT_EQ(all_future.wait_for(3s), std::future_status::ready);
    EXPECT_EQ(old_canceled.load(std::memory_order_acquire), 1U);
    EXPECT_EQ(new_canceled.load(std::memory_order_acquire), 1U);
    group.stop();
    group.join();
    // NOLINTEND(bugprone-unchecked-optional-access)
}
} // namespace
