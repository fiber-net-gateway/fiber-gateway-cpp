#include <gtest/gtest.h>

#include <fiber/async/Awaitable.h>
#include <fiber/async/Sleep.h>
#include <fiber/async/Spawn.h>
#include <fiber/async/Timeout.h>
#include <fiber/async/WhenAny.h>
#include <fiber/event/EventLoopGroup.h>
#include <fiber/http/Http2CloseGate.h>
#include <future>
#include <memory>
#include <vector>

namespace {
using namespace fiber;
using namespace std::chrono_literals;

struct Owner {
    Owner() :
        connection(options(), this,
                   {.create_peer_stream = nullptr, .on_state_change = &changed, .on_capacity_change = nullptr}),
        gate(event::EventLoop::current(), connection) {}
    static http::Http2Connection::Options options() {
        http::Http2Connection::Options opts;
        opts.role = http::Http2Connection::ConnectionRole::Client;
        return opts;
    }
    static void changed(void *ctx, http::Http2Connection &conn) noexcept {
        auto &self = *static_cast<Owner *>(ctx);
        if (conn.state() == http::Http2Connection::State::Closed) {
            self.gate.on_connection_closed();
            EXPECT_FALSE(self.gate.closed());
            ++self.notifications;
        }
    }
    http::Http2Connection connection;
    http::Http2CloseGate gate;
    unsigned notifications = 0;
};

template<class Fn>
void run(Fn fn) {
    event::EventLoopGroup group(1);
    std::promise<void> done;
    auto future = done.get_future();
    group.start();
    async::spawn(group.at(0), [&]() -> async::DetachedTask {
        co_await fn();
        done.set_value();
    });
    EXPECT_EQ(future.wait_for(5s), std::future_status::ready);
    group.at(0).stop();
    group.join();
}
} // namespace

TEST(Http2CloseGateTest, ClosureIsDeferredAndObserversPrecedeJoiners) {
    run([]() -> async::Task<void> {
        auto owner = std::make_unique<Owner>();
        std::vector<int> order;
        http::Http2CloseGate::ObserverHook hook;
        owner->gate.add_observer(
                hook,
                [](void *ctx, http::Http2Connection &, common::IoErr) noexcept {
                    static_cast<std::vector<int> *>(ctx)->push_back(1);
                },
                &order);
        owner->connection.shutdown();
        owner->connection.shutdown();
        EXPECT_EQ(owner->notifications, 1U);
        EXPECT_FALSE(owner->gate.closed());
        EXPECT_TRUE(order.empty());
        EXPECT_TRUE((co_await owner->gate.join()).has_value());
        order.push_back(2);
        EXPECT_EQ(order, (std::vector<int>{1, 2}));
        EXPECT_TRUE(owner->gate.closed());
        EXPECT_FALSE(hook.linked);
        EXPECT_TRUE((co_await owner->gate.join()).has_value());
        owner.reset();
    });
}

TEST(Http2CloseGateTest, ObserverCanRemoveAndDestroyNextObserver) {
    run([]() -> async::Task<void> {
        Owner owner;
        http::Http2CloseGate::ObserverHook first;
        auto second = std::make_unique<http::Http2CloseGate::ObserverHook>();
        owner.gate.add_observer(
                first,
                [](void *ctx, http::Http2Connection &, common::IoErr) noexcept {
                    static_cast<std::unique_ptr<http::Http2CloseGate::ObserverHook> *>(ctx)->reset();
                },
                &second);
        owner.gate.add_observer(
                *second,
                [](void *, http::Http2Connection &, common::IoErr) noexcept {
                    ADD_FAILURE() << "removed observer was invoked";
                },
                nullptr);
        owner.connection.shutdown();
        (void) co_await owner.gate.join();
        EXPECT_FALSE(second);
    });
}

TEST(Http2CloseGateTest, LateGateStillDefersCompletion) {
    run([]() -> async::Task<void> {
        http::Http2Connection conn(Owner::options(), nullptr, {});
        conn.shutdown();
        http::Http2CloseGate gate(event::EventLoop::current(), conn);
        EXPECT_FALSE(gate.closed());
        gate.on_connection_closed();
        EXPECT_TRUE((co_await gate.join()).has_value());
        EXPECT_TRUE(gate.closed());
    });
}

TEST(Http2CloseGateTest, PendingTeardownCancelsDeferredEntry) {
    run([]() -> async::Task<void> {
        {
            Owner owner;
            owner.connection.shutdown();
            EXPECT_FALSE(owner.gate.closed());
        }
        co_await async::sleep(1ms);
    });
}

TEST(Http2CloseGateTest, JoinAwaiterIsSelectableAndRetractsOnCancel) {
    static_assert(async::SelectableAwaiter<http::Http2CloseGate::JoinAwaiter>);
    run([]() -> async::Task<void> {
        Owner owner;

        auto timed_out = co_await async::timeout_for([&]() { return owner.gate.join(); }, 5ms);
        EXPECT_FALSE(timed_out.has_value());
        if (!timed_out) {
            EXPECT_EQ(timed_out.error(), common::IoErr::TimedOut);
        }
        EXPECT_FALSE(owner.gate.has_joiners());
        EXPECT_EQ(owner.gate.joiner_count(), 0U);

        auto ready = co_await async::when_any(
                [&]() { return owner.gate.join(); },
                []() { return http::Http2CloseGate::JoinAwaiter::ready_error(common::IoErr::Invalid); });
        EXPECT_TRUE(ready.is<1>());
        EXPECT_FALSE(ready.get<1>().has_value());
        if (!ready.get<1>()) {
            EXPECT_EQ(ready.get<1>().error(), common::IoErr::Invalid);
        }
        EXPECT_FALSE(owner.gate.has_joiners());

        owner.connection.shutdown();
        EXPECT_TRUE((co_await owner.gate.join()).has_value());
    });
}

TEST(Http2CloseGateTest, DestroyingGateCancelsParkedJoinAwaiter) {
    run([]() -> async::Task<void> {
        auto owner = std::make_unique<Owner>();
        std::promise<http::Http2CloseGate::CloseResult> join_done;
        auto join_future = join_done.get_future();

        async::spawn(event::EventLoop::current(), [&]() -> async::DetachedTask {
            auto result = co_await owner->gate.join();
            join_done.set_value(result);
        });

        co_await async::sleep(2ms);
        EXPECT_EQ(owner->gate.joiner_count(), 1U);
        owner.reset();

        co_await async::sleep(2ms);
        EXPECT_EQ(join_future.wait_for(0s), std::future_status::ready);
        if (join_future.wait_for(0s) == std::future_status::ready) {
            auto result = join_future.get();
            EXPECT_FALSE(result.has_value());
            if (!result) {
                EXPECT_EQ(result.error(), common::IoErr::Canceled);
            }
        }
    });
}
