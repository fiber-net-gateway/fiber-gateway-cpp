#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <fiber/async/Sleep.h>
#include <fiber/async/Spawn.h>
#include <fiber/async/TaskSelect.h>
#include <fiber/async/Timeout.h>
#include <fiber/async/Yield.h>
#include <fiber/event/EventLoopGroup.h>
#include <fiber/http/Http2PooledExchange.h>
#include <fiber/http/LocalHttp2ConnectionPoolSet.h>
#include <fiber/http/ServerRequestFactory.h>
#include <fiber/net/TcpListener.h>
#include <functional>
#include <future>
#include <memory>
#include <netinet/in.h>
#include <vector>

namespace {
using namespace std::chrono_literals;
using namespace fiber;
using async::DetachedTask;
using async::Task;
using common::IoErr;
using http::Http2ConnectionPoolCore;
using http::HttpConnectionGroupKey;
using Lease = Http2ConnectionPoolCore::Lease;

struct PoolHarness {
    struct Server {
        Server(http::Http2Connection::Options options, http::ServerRequestFactory &factory) :
            factory(&factory), conn(options, this, ops()), gate(event::EventLoop::current(), conn) {}
        static const http::Http2Connection::Ops &ops() noexcept {
            static const http::Http2Connection::Ops ops{
                    .create_peer_stream =
                            [](void *ctx, std::uint32_t id, http::Http2Connection &conn) noexcept {
                                return static_cast<Server *>(ctx)->factory->create_peer_stream(id, conn);
                            },
                    .on_state_change =
                            [](void *ctx, http::Http2Connection &conn) noexcept {
                                if (conn.state() == http::Http2Connection::State::Closed)
                                    static_cast<Server *>(ctx)->gate.on_connection_closed();
                            },
                    .on_capacity_change = nullptr};
            return ops;
        }
        http::ServerRequestFactory *factory;
        http::Http2Connection conn;
        http::Http2CloseGate gate;
    };
    PoolHarness(event::EventLoop &loop, Http2ConnectionPoolCore::Options options, std::uint32_t server_max) :
        loop(loop), pool(loop, options), listener(loop), factory([this](http::HttpExchange &ex) -> Task<void> {
            ++requests;
            struct Done {
                PoolHarness &h;
                ~Done() { ++h.handlers_done; }
            } done{*this};
            while (hold_responses)
                co_await async::sleep(1ms);
            auto sent = co_await ex.send_header({.kind = http::OutgoingHeaderKind::Final,
                                                 .status_code = 204,
                                                 .body = http::ResponseBodySpec::None(),
                                                 .end_stream = true},
                                                1s);
            if (sent)
                ++responses;
        }) {
        server_options.local_max_concurrent_streams = server_max;
        EXPECT_TRUE(pool.init());
        auto bound = listener.bind(net::SocketAddress(net::IpAddress::loopback_v4(), 0), {});
        EXPECT_TRUE(bound);
        sockaddr_in addr{};
        socklen_t len = sizeof(addr);
        EXPECT_EQ(::getsockname(listener.fd(), reinterpret_cast<sockaddr *>(&addr), &len), 0);
        port = ntohs(addr.sin_port);
        async::spawn(loop, [this]() { return accept_loop(); });
    }
    HttpConnectionGroupKey key(std::uint16_t identity = 0) const {
        // NOLINTNEXTLINE(bugprone-unchecked-optional-access) ASSERT guard is opaque to the checker
        return *HttpConnectionGroupKey::make("127.0.0.1", identity ? identity : port,
                                             HttpConnectionGroupKey::Scheme::Http);
    }
    Http2ConnectionPoolCore::Connector connector() { return {.connect = &PoolHarness::connect, .ctx = this}; }
    static Task<common::IoResult<void>> connect(void *ctx, http::Http2ClientConnection &conn,
                                                const HttpConnectionGroupKey & /*unused*/) noexcept {
        auto &h = *static_cast<PoolHarness *>(ctx);
        ++h.dials;
        ++h.dials_active;
        h.max_dials_active = std::max(h.max_dials_active, h.dials_active);
        struct Guard {
            PoolHarness &h;
            ~Guard() { --h.dials_active; }
        } guard{h};
        if (h.dial_delay > 0ms)
            co_await async::sleep(h.dial_delay);
        if (h.fail_dials > 0) {
            --h.fail_dials;
            co_return std::unexpected(IoErr::ConnRefused);
        }
        co_return co_await conn.connect(net::SocketAddress(net::IpAddress::loopback_v4(), h.port), 1s);
    }
    Task<common::IoResult<Lease>> acquire(std::chrono::milliseconds timeout = 1s) {
        return pool.acquire(key(), connector(), timeout);
    }
    DetachedTask accept_loop() {
        for (;;) {
            auto accepted = co_await listener.accept();
            if (!accepted)
                break;
            auto transport = http::TcpTransport::create(loop, std::move(*accepted), net::kNoDelayTcpSocketOptions);
            EXPECT_TRUE(transport);
            if (!transport)
                break;
            auto server = std::make_unique<Server>(server_options, factory);
            EXPECT_EQ(server->conn.start(std::move(*transport)), IoErr::None);
            servers.push_back(std::move(server));
        }
        accept_done = true;
    }
    Task<void> settings(Lease &lease, std::uint32_t value) {
        EXPECT_FALSE(servers.empty());
        // Send a real SETTINGS frame over the idle server transport. Its initial
        // SETTINGS has already drained when this helper is called.
        const std::array<std::uint8_t, 15> frame{0,
                                                 0,
                                                 6,
                                                 4,
                                                 0,
                                                 0,
                                                 0,
                                                 0,
                                                 0,
                                                 0,
                                                 3,
                                                 static_cast<std::uint8_t>(value >> 24),
                                                 static_cast<std::uint8_t>(value >> 16),
                                                 static_cast<std::uint8_t>(value >> 8),
                                                 static_cast<std::uint8_t>(value)};
        auto &transport = servers.front()->conn.transport();
        mem::IoBuf node = mem::IoBuf::allocate(frame.size());
        if (!node) {
            ADD_FAILURE() << "frame node allocation failed";
            co_return;
        }
        std::memcpy(node.writable_data(), frame.data(), frame.size());
        node.commit(frame.size());
        mem::IoBufChain chain;
        if (!chain.append(std::move(node))) {
            ADD_FAILURE() << "frame chain append failed";
            co_return;
        }
        auto result = co_await transport.writev(chain, 1s);
        EXPECT_TRUE(result);
        EXPECT_EQ(*result, frame.size());
        for (int i = 0; i < 1000 && lease.connection().http2().peer_max_concurrent_streams() != value; ++i)
            co_await async::sleep(1ms);
        EXPECT_EQ(lease.connection().http2().peer_max_concurrent_streams(), value);
    }
    Task<void> settled(Lease &lease) {
        for (int i = 0; i < 1000 && !lease.connection().http2().peer_settings_received(); ++i)
            co_await async::sleep(1ms);
        EXPECT_TRUE(lease.connection().http2().peer_settings_received());
    }
    Task<void> close() {
        hold_responses = false;
        // Handler coroutines are spawned detached (ServerHttp2Request::run_handler_task):
        // the connection gates below quiesce exchange I/O but never wait for a handler
        // parked on async::sleep. The teardown after this point is fd/defer driven and
        // can complete well inside one 1ms poll, so the harness would be freed while a
        // handler still holds its `this`. Wait for every started handler to return first.
        while (handlers_done != requests)
            co_await async::sleep(1ms);
        pool.shutdown();
        co_await pool.join();
        EXPECT_EQ(pool.connection_total(), 0U);
        EXPECT_EQ(pool.group_count(), 0U);
        listener.close();
        while (!accept_done)
            co_await async::sleep(1ms);
        for (auto &server: servers) {
            server->conn.shutdown();
            (void) co_await server->gate.join();
        }
    }
    event::EventLoop &loop;
    Http2ConnectionPoolCore pool;
    net::TcpListener listener;
    http::ServerRequestFactory factory;
    http::Http2Connection::Options server_options{};
    std::vector<std::unique_ptr<Server>> servers;
    std::uint16_t port = 0;
    unsigned dials = 0, dials_active = 0, max_dials_active = 0, fail_dials = 0;
    unsigned requests = 0, responses = 0, handlers_done = 0;
    std::chrono::milliseconds dial_delay{};
    bool hold_responses = false, accept_done = false;
};

using Scenario = std::function<Task<void>(PoolHarness &)>;
DetachedTask run_scenario(event::EventLoop &loop, Http2ConnectionPoolCore::Options options, std::uint32_t server_max,
                          Scenario scenario, std::promise<void> &done) {
    {
        PoolHarness harness(loop, options, server_max);
        co_await scenario(harness);
        co_await harness.close();
    }
    done.set_value();
}
void run_case(Scenario scenario, Http2ConnectionPoolCore::Options options = {}, std::uint32_t server_max = 100) {
    event::EventLoopGroup group(1);
    group.start();
    std::promise<void> done;
    auto future = done.get_future();
    async::spawn(group.at(0),
                 [&]() { return run_scenario(group.at(0), options, server_max, std::move(scenario), done); });
    // A hung coroutine is a test failure with a bounded process lifetime.
    if (future.wait_for(15s) != std::future_status::ready) {
        ADD_FAILURE() << "HTTP/2 pool scenario did not finish";
        std::abort();
    }
    future.get();
    group.stop();
    group.join();
}
Http2ConnectionPoolCore::Options single_connection(std::size_t streams = 1) {
    Http2ConnectionPoolCore::Options options;
    options.max_connections_per_group = 1;
    // Zero keeps the pool's default budget, which is what the old "no
    // per-connection cap" setting effectively produced.
    if (streams)
        options.local_concurrent_streams_limit = static_cast<std::uint32_t>(streams);
    return options;
}

TEST(Http2ConnectionPoolTest, ConcurrentRequestsShareSingleDialAndConnection) {
    run_case([](PoolHarness &h) -> Task<void> {
        h.dial_delay = 10ms;
        h.hold_responses = true;
        unsigned done = 0;
        for (int i = 0; i < 12; ++i) {
            async::spawn(h.loop, [&]() -> DetachedTask {
                auto lease = co_await h.acquire();
                EXPECT_TRUE(lease);
                if (lease) {
                    http::Http2PooledExchange ex(std::move(*lease));
                    auto sent = co_await ex->send_request_header(
                            {.method = http::HttpMethod::Get, .scheme = "http", .authority = "localhost", .path = "/"},
                            true, 1s);
                    EXPECT_TRUE(sent);
                    auto response = co_await ex->read_header(1s);
                    EXPECT_TRUE(response);
                    if (response)
                        EXPECT_EQ((*response)->status_code, 204);
                }
                ++done;
            });
        }
        while (h.requests != 12)
            co_await async::sleep(1ms);
        EXPECT_EQ(h.dials, 1U);
        EXPECT_EQ(h.servers.size(), 1U);
        EXPECT_EQ(h.max_dials_active, 1U);
        h.hold_responses = false;
        while (done != 12)
            co_await async::sleep(1ms);
        EXPECT_EQ(h.pool.idle_total(), 1U);
    });
}

TEST(Http2ConnectionPoolTest, SaturationWaitsAndReturnsSameConnection) {
    run_case(
            [](PoolHarness &h) -> Task<void> {
                auto a = co_await h.acquire();
                EXPECT_TRUE(a);
                if (!a)
                    co_return;
                co_await h.settled(*a);
                auto *conn = &a->connection();
                auto b = co_await h.acquire();
                EXPECT_TRUE(b);
                if (!b)
                    co_return;
                auto poll = co_await h.acquire(0ms);
                EXPECT_FALSE(poll);
                EXPECT_EQ(poll.error(), IoErr::Busy);
                bool acquired = false;
                async::spawn(h.loop, [&]() -> DetachedTask {
                    auto c = co_await h.acquire();
                    EXPECT_TRUE(c);
                    if (c)
                        EXPECT_EQ(&c->connection(), conn);
                    acquired = true;
                });
                co_await async::sleep(5ms);
                EXPECT_FALSE(acquired);
                a->reset();
                while (!acquired)
                    co_await async::sleep(1ms);
                EXPECT_EQ(h.dials, 1U);
            },
            single_connection(0), 2);
}

TEST(Http2ConnectionPoolTest, SaturatedConnectionReturnsToHeadWithoutReorderingOthers) {
    auto options = single_connection();
    options.max_connections_per_group = 3;
    run_case(
            [](PoolHarness &h) -> Task<void> {
                auto a = co_await h.acquire();
                auto b = co_await h.acquire();
                auto c = co_await h.acquire();
                EXPECT_TRUE(a && b && c);
                if (!a || !b || !c)
                    co_return;
                auto *first = &a->connection();
                auto *second = &b->connection();
                EXPECT_NE(first, second);
                b->reset();
                a->reset();
                auto next = co_await h.acquire();
                EXPECT_TRUE(next);
                if (next)
                    EXPECT_EQ(&next->connection(), first);
                EXPECT_EQ(h.dials, 3U);
            },
            options);
}

TEST(Http2ConnectionPoolTest, WaitersAreFifoAndNewPollCannotBarge) {
    run_case(
            [](PoolHarness &h) -> Task<void> {
                auto lease = co_await h.acquire();
                EXPECT_TRUE(lease);
                if (!lease)
                    co_return;
                std::vector<int> order;
                for (int i = 0; i < 5; ++i) {
                    async::spawn(h.loop, [&, i]() -> DetachedTask {
                        auto next = co_await h.acquire();
                        EXPECT_TRUE(next);
                        order.push_back(i);
                    });
                }
                co_await async::sleep(5ms);
                lease->reset();
                auto barging = co_await h.acquire(0ms);
                EXPECT_FALSE(barging);
                EXPECT_EQ(barging.error(), IoErr::Busy);
                while (order.size() != 5)
                    co_await async::sleep(1ms);
                EXPECT_EQ(order, (std::vector<int>{0, 1, 2, 3, 4}));
            },
            single_connection());
}

TEST(Http2ConnectionPoolTest, TimeoutUnlinksWaiterAndLaterAcquireSucceeds) {
    run_case(
            [](PoolHarness &h) -> Task<void> {
                auto lease = co_await h.acquire();
                EXPECT_TRUE(lease);
                if (!lease)
                    co_return;
                const auto start = h.loop.now();
                auto result = co_await h.acquire(50ms);
                EXPECT_FALSE(result);
                EXPECT_EQ(result.error(), IoErr::TimedOut);
                EXPECT_GE(h.loop.now() - start, 45ms);
                lease->reset();
                auto next = co_await h.acquire(0ms);
                EXPECT_TRUE(next);
                EXPECT_EQ(h.dials, 1U);
            },
            single_connection());
}

TEST(Http2ConnectionPoolTest, IdleExpiryClosesAndRecyclesBucket) {
    auto options = single_connection();
    options.idle_timeout = 15ms;
    run_case(
            [](PoolHarness &h) -> Task<void> {
                auto lease = co_await h.acquire();
                EXPECT_TRUE(lease);
                if (!lease)
                    co_return;
                co_await h.settled(*lease);
                co_await async::sleep(25ms);
                EXPECT_EQ(h.pool.connection_total(), 1U); // A held lease never expires.
                lease->reset();
                co_await h.pool.join();
                EXPECT_EQ(h.pool.group_count(), 0U);
                EXPECT_EQ(h.pool.idle_total(), 0U);
                (void) co_await h.servers.front()->gate.join();
                EXPECT_TRUE(h.servers.front()->conn.peer_goaway_received());
            },
            options);
}

TEST(Http2ConnectionPoolTest, SettingsShrinkAndGrowRecomputeAvailableSlots) {
    run_case(
            [](PoolHarness &h) -> Task<void> {
                auto a = co_await h.acquire();
                auto b = co_await h.acquire();
                EXPECT_TRUE(a && b);
                if (!a || !b)
                    co_return;
                co_await h.settled(*a);
                co_await h.settings(*a, 1);
                auto blocked = co_await h.acquire(0ms);
                EXPECT_FALSE(blocked);
                b->reset();
                blocked = co_await h.acquire(0ms);
                EXPECT_FALSE(blocked);
                bool acquired = false;
                async::spawn(h.loop, [&]() -> DetachedTask {
                    auto c = co_await h.acquire();
                    EXPECT_TRUE(c);
                    acquired = true;
                });
                co_await async::sleep(5ms);
                EXPECT_FALSE(acquired);
                co_await h.settings(*a, 3);
                while (!acquired)
                    co_await async::sleep(1ms);
                EXPECT_EQ(h.dials, 1U);
            },
            single_connection(0));
}

TEST(Http2ConnectionPoolTest, PeerGoawayDrainsInFlightRequestAndAllowsReplacement) {
    run_case([](PoolHarness &h) -> Task<void> {
        auto lease = co_await h.acquire();
        EXPECT_TRUE(lease);
        if (!lease)
            co_return;
        co_await h.settled(*lease);
        auto *old = &lease->connection();
        h.hold_responses = true;
        http::Http2PooledExchange ex(std::move(*lease));
        auto sent = co_await ex->send_request_header(
                {.method = http::HttpMethod::Get, .scheme = "http", .authority = "localhost", .path = "/"}, true, 1s);
        EXPECT_TRUE(sent);
        while (!h.requests)
            co_await async::sleep(1ms);
        h.servers.front()->conn.graceful_shutdown();
        while (!old->http2().peer_goaway_received())
            co_await async::sleep(1ms);
        auto next = co_await h.acquire();
        EXPECT_TRUE(next);
        if (next)
            EXPECT_NE(&next->connection(), old);
        h.hold_responses = false;
        auto response = co_await ex->read_header(1s);
        EXPECT_TRUE(response);
        ex.reset();
        EXPECT_EQ(h.dials, 2U);
    });
}

TEST(Http2ConnectionPoolTest, ClosedConnectionLivesUntilLastLeaseReturns) {
    run_case([](PoolHarness &h) -> Task<void> {
        auto lease = co_await h.acquire();
        EXPECT_TRUE(lease);
        if (!lease)
            co_return;
        co_await h.settled(*lease);
        h.servers.front()->conn.shutdown(IoErr::ConnReset);
        (void) co_await lease->connection().wait_closed();
        co_await async::yield();
        EXPECT_EQ(h.pool.connection_total(), 1U);
        EXPECT_EQ(h.pool.idle_total(), 0U);
        EXPECT_TRUE(lease->connection().close_gate().closed());
        EXPECT_EQ(lease->key(), h.key());
        lease->reset();
        EXPECT_EQ(h.pool.connection_total(), 1U); // Deferred, even outside the callback.
        co_await h.pool.join();
        EXPECT_EQ(h.pool.connection_total(), 0U);
    });
}

TEST(Http2ConnectionPoolTest, DialFailuresRetryWithoutBroadcastingError) {
    run_case([](PoolHarness &h) -> Task<void> {
        h.fail_dials = 2;
        unsigned completed = 0;
        for (int i = 0; i < 5; ++i) {
            async::spawn(h.loop, [&]() -> DetachedTask {
                auto lease = co_await h.acquire();
                EXPECT_TRUE(lease);
                ++completed;
            });
        }
        while (completed != 5)
            co_await async::sleep(1ms);
        EXPECT_EQ(h.dials, 3U);
        EXPECT_EQ(h.max_dials_active, 1U);
    });
}

TEST(Http2ConnectionPoolTest, PersistentDialFailureTimesOutWithBoundedRetries) {
    run_case([](PoolHarness &h) -> Task<void> {
        h.fail_dials = 1000;
        auto lease = co_await h.acquire(45ms);
        EXPECT_FALSE(lease);
        EXPECT_EQ(lease.error(), IoErr::TimedOut);
        EXPECT_GE(h.dials, 2U);
        EXPECT_LE(h.dials, 6U);
        co_await h.pool.join();
        EXPECT_EQ(h.pool.group_count(), 0U);
    });
}

TEST(Http2ConnectionPoolTest, DeadlineCancelsSuspendedConnector) {
    run_case([](PoolHarness &h) -> Task<void> {
        h.dial_delay = 1s;
        auto result = co_await h.acquire(10ms);
        EXPECT_FALSE(result);
        EXPECT_EQ(result.error(), IoErr::TimedOut);
        EXPECT_EQ(h.dials_active, 0U);
        co_await h.pool.join();
        EXPECT_EQ(h.pool.group_count(), 0U);
    });
}

TEST(Http2ConnectionPoolTest, ClearCancelsDialAndWaitersAndCanBeReused) {
    run_case([](PoolHarness &h) -> Task<void> {
        h.dial_delay = 1s;
        unsigned done = 0;
        for (int i = 0; i < 3; ++i) {
            async::spawn(h.loop, [&]() -> DetachedTask {
                auto result = co_await h.acquire();
                EXPECT_FALSE(result);
                EXPECT_EQ(result.error(), IoErr::Canceled);
                ++done;
            });
        }
        while (!h.dials_active)
            co_await async::sleep(1ms);
        h.pool.clear();
        co_await h.pool.join();
        EXPECT_EQ(done, 3U);
        EXPECT_EQ(h.dials_active, 0U);
        h.dial_delay = 0ms;
        auto lease = co_await h.acquire();
        EXPECT_TRUE(lease);
    });
}

TEST(Http2ConnectionPoolTest, ShutdownWithLiveLeaseCancelsWaitersAndJoinsAfterRelease) {
    run_case(
            [](PoolHarness &h) -> Task<void> {
                auto lease = co_await h.acquire();
                EXPECT_TRUE(lease);
                if (!lease)
                    co_return;
                bool done = false;
                async::spawn(h.loop, [&]() -> DetachedTask {
                    auto result = co_await h.acquire();
                    EXPECT_FALSE(result);
                    EXPECT_EQ(result.error(), IoErr::Canceled);
                    done = true;
                });
                co_await async::sleep(2ms);
                h.pool.shutdown();
                while (!done)
                    co_await async::sleep(1ms);
                EXPECT_EQ(h.pool.connection_total(), 1U);
                auto rejected = co_await h.acquire(0ms);
                EXPECT_FALSE(rejected);
                EXPECT_EQ(rejected.error(), IoErr::Canceled);
                lease->reset();
                co_await h.pool.join();
            },
            single_connection());
}

TEST(Http2ConnectionPoolTest, LifetimeLimitRetiresAfterFinalLease) {
    auto options = single_connection(2);
    options.max_streams_lifetime = 1;
    run_case(
            [](PoolHarness &h) -> Task<void> {
                auto a = co_await h.acquire();
                auto b = co_await h.acquire();
                EXPECT_TRUE(a && b);
                if (!a || !b)
                    co_return;
                a->reset();
                auto poll = co_await h.acquire(0ms);
                EXPECT_FALSE(poll);
                EXPECT_EQ(h.pool.connection_total(), 1U);
                b->reset();
                co_await h.pool.join();
                auto next = co_await h.acquire();
                EXPECT_TRUE(next);
                EXPECT_EQ(h.dials, 2U);
            },
            options);
}

TEST(Http2ConnectionPoolTest, ZeroIdleBudgetStillAllowsAcquireAndReusesEntryStorage) {
    auto options = single_connection();
    options.max_idle_total = 0;
    run_case(
            [](PoolHarness &h) -> Task<void> {
                http::Http2ClientConnection *storage = nullptr;
                for (int i = 0; i < 100; ++i) {
                    auto lease = co_await h.acquire();
                    EXPECT_TRUE(lease);
                    if (!lease)
                        co_return;
                    if (storage)
                        EXPECT_EQ(&lease->connection(), storage);
                    storage = &lease->connection();
                    lease->reset();
                    co_await h.pool.join();
                    EXPECT_EQ(h.pool.group_count(), 0U);
                }
                EXPECT_EQ(h.dials, 100U);
            },
            options);
}

TEST(Http2ConnectionPoolTest, GlobalLimitReleaseWakesAnotherGroup) {
    auto options = single_connection();
    options.max_connections_total = 1;
    options.max_idle_total = 0;
    run_case(
            [](PoolHarness &h) -> Task<void> {
                auto first = co_await h.acquire();
                EXPECT_TRUE(first);
                if (!first)
                    co_return;
                bool done = false;
                async::spawn(h.loop, [&]() -> DetachedTask {
                    auto second = co_await h.pool.acquire(h.key(1), h.connector(), 1s);
                    EXPECT_TRUE(second);
                    if (second)
                        EXPECT_EQ(second->key(), h.key(1));
                    done = true;
                });
                co_await async::sleep(5ms);
                EXPECT_FALSE(done);
                first->reset();
                while (!done)
                    co_await async::sleep(1ms);
                EXPECT_EQ(h.dials, 2U);
            },
            options);
}

TEST(Http2ConnectionPoolTest, DestroyingAcquireCoroutineCancelsWaiterAndDial) {
    run_case(
            [](PoolHarness &h) -> Task<void> {
                h.dial_delay = 1s;
                auto result = co_await async::timeout_for([&]() { return h.acquire().select(); }, 5ms);
                EXPECT_FALSE(result);
                EXPECT_EQ(result.error(), IoErr::TimedOut);
                co_await h.pool.join();
                EXPECT_EQ(h.dials_active, 0U);
                EXPECT_EQ(h.pool.group_count(), 0U);
                h.dial_delay = 0ms;
                auto lease = co_await h.acquire();
                EXPECT_TRUE(lease);
                if (!lease)
                    co_return;
                result = co_await async::timeout_for([&]() { return h.acquire().select(); }, 5ms);
                EXPECT_FALSE(result);
                EXPECT_EQ(result.error(), IoErr::TimedOut);
                lease->reset();
                auto next = co_await h.acquire(0ms);
                EXPECT_TRUE(next);
            },
            single_connection());
}

TEST(Http2ConnectionPoolTest, PooledExchangeMoveAssignmentReleasesOldSlotFirst) {
    auto options = single_connection(2);
    run_case(
            [](PoolHarness &h) -> Task<void> {
                auto a = co_await h.acquire();
                auto b = co_await h.acquire();
                EXPECT_TRUE(a && b);
                if (!a || !b)
                    co_return;
                http::Http2PooledExchange left(std::move(*a)), right(std::move(*b));
                left = std::move(right);
                EXPECT_TRUE(left.valid());
                // NOLINTNEXTLINE(bugprone-use-after-move) moved-from inspection is the test subject
                EXPECT_FALSE(right.valid());
                auto free = co_await h.acquire(0ms);
                EXPECT_TRUE(free);
                auto full = co_await h.acquire(0ms);
                EXPECT_FALSE(full);
                left.reset();
                free->reset();
                EXPECT_EQ(h.pool.idle_total(), 1U);
            },
            options);
}
TEST(Http2ConnectionPoolTest, IdleBudgetEvictsOldestAndUnsaturatedReleaseKeepsOrder) {
    auto options = single_connection(2);
    options.max_connections_per_group = 3;
    options.max_idle_total = 1;
    run_case(
            [](PoolHarness &h) -> Task<void> {
                auto a1 = co_await h.acquire();
                auto a2 = co_await h.acquire();
                auto b1 = co_await h.acquire();
                auto b2 = co_await h.acquire();
                EXPECT_TRUE(a1 && a2 && b1 && b2);
                if (!a1 || !a2 || !b1 || !b2)
                    co_return;
                co_await h.settled(*a1);
                co_await h.settled(*b1);
                auto *a = &a1->connection();
                auto *b = &b1->connection();
                a1->reset();
                b1->reset();
                a2->reset(); // B remains the head; A was already ready.
                auto next = co_await h.acquire();
                EXPECT_TRUE(next);
                if (next)
                    EXPECT_EQ(&next->connection(), b);
                EXPECT_NE(a, b);
                b2->reset();
                next->reset(); // A is the oldest idle connection.
                EXPECT_EQ(h.pool.idle_total(), 1U);
                while (h.pool.connection_total() != 1)
                    co_await async::sleep(1ms);
                auto survivor = co_await h.acquire();
                EXPECT_TRUE(survivor);
                if (survivor)
                    EXPECT_EQ(&survivor->connection(), b);
            },
            options);
}

TEST(Http2ConnectionPoolTest, ParallelDialOptionHonorsConfiguredLimit) {
    auto options = single_connection();
    options.max_connections_per_group = 4;
    options.max_concurrent_dials_per_group = 2;
    run_case(
            [](PoolHarness &h) -> Task<void> {
                h.dial_delay = 10ms;
                unsigned acquired = 0, done = 0;
                bool release = false;
                for (int i = 0; i < 4; ++i) {
                    async::spawn(h.loop, [&]() -> DetachedTask {
                        auto lease = co_await h.acquire();
                        EXPECT_TRUE(lease);
                        ++acquired;
                        while (!release)
                            co_await async::sleep(1ms);
                        ++done;
                    });
                }
                while (acquired != 4)
                    co_await async::sleep(1ms);
                EXPECT_EQ(h.dials, 4U);
                EXPECT_EQ(h.max_dials_active, 2U);
                release = true;
                while (done != 4)
                    co_await async::sleep(1ms);
            },
            options);
}

TEST(Http2ConnectionPoolTest, PollNeverDialsAndLocalLimitIsConservative) {
    auto options = single_connection(0);
    options.local_concurrent_streams_limit = 1;
    run_case(
            [](PoolHarness &h) -> Task<void> {
                auto poll = co_await h.acquire(0ms);
                EXPECT_FALSE(poll);
                EXPECT_EQ(poll.error(), IoErr::Busy);
                EXPECT_EQ(h.dials, 0U);
                EXPECT_EQ(h.pool.group_count(), 0U);
                auto lease = co_await h.acquire();
                EXPECT_TRUE(lease);
                if (!lease)
                    co_return;
                // The single slot stays taken for the lease's lifetime: the
                // local limit clamps the peer's budget, before its SETTINGS
                // and after it alike.
                co_await h.settled(*lease);
                auto held = co_await h.acquire(0ms);
                EXPECT_FALSE(held);
                EXPECT_EQ(held.error(), IoErr::Busy);
                lease->reset();
                auto after = co_await h.acquire(0ms);
                EXPECT_TRUE(after);
            },
            options);
}

TEST(Http2ConnectionPoolTest, CountObserverReportsReadyTransitionsAndFinalZero) {
    struct Counts {
        std::size_t total = 0, ready = 0;
        unsigned calls = 0;
    };
    run_case(
            [](PoolHarness &h) -> Task<void> {
                Counts counts;
                h.pool.set_conn_count_changed_callback(
                        [](void *ctx, const HttpConnectionGroupKey &, std::size_t total, std::size_t ready) noexcept {
                            auto &counts = *static_cast<Counts *>(ctx);
                            counts.total = total;
                            counts.ready = ready;
                            ++counts.calls;
                            EXPECT_LE(ready, total);
                        },
                        &counts);
                auto lease = co_await h.acquire();
                EXPECT_TRUE(lease);
                EXPECT_EQ(counts.total, 1U);
                EXPECT_EQ(counts.ready, 0U);
                if (lease)
                    lease->reset();
                EXPECT_EQ(counts.ready, 1U);
                h.pool.clear();
                co_await h.pool.join();
                EXPECT_EQ(counts.total, 0U);
                EXPECT_EQ(counts.ready, 0U);
                EXPECT_GE(counts.calls, 5U);
                h.pool.clear_conn_count_changed_callback();
            },
            single_connection());
}

TEST(Http2ConnectionPoolTest, LeaseKeysSurviveBucketIndexGrowthAndBackwardShift) {
    auto options = single_connection();
    options.max_connections_total = 48;
    run_case(
            [](PoolHarness &h) -> Task<void> {
                std::vector<Lease> leases;
                for (std::uint16_t i = 1; i <= 40; ++i) {
                    auto lease = co_await h.pool.acquire(h.key(i), h.connector(), 1s);
                    EXPECT_TRUE(lease);
                    if (!lease)
                        break;
                    leases.push_back(std::move(*lease));
                }
                for (std::size_t i = 0; i < leases.size(); ++i)
                    EXPECT_EQ(leases[i].key(), h.key(i + 1));
                h.pool.clear();
                for (std::size_t i = 0; i < leases.size(); i += 2)
                    leases[i].reset();
                co_await async::sleep(5ms);
                for (std::size_t i = 1; i < leases.size(); i += 2)
                    EXPECT_EQ(leases[i].key(), h.key(i + 1));
            },
            options);
}

TEST(LocalHttp2ConnectionPoolSetTest, ShutdownWaitsForRealConnectionLeaseAndDeferredDestruction) {
    run_case([](PoolHarness &h) -> Task<void> {
        http::LocalHttp2ConnectionPoolSet set(*h.loop.group());
        EXPECT_TRUE(set.init());
        auto lease = co_await set.acquire(h.key(), h.connector(), 1s);
        EXPECT_TRUE(lease);
        if (!lease)
            co_return;
        bool released = false;
        async::spawn(h.loop, [&]() -> DetachedTask {
            co_await async::sleep(10ms);
            EXPECT_EQ(set.connection_total(), 1U);
            lease->reset();
            released = true;
        });
        co_await set.shutdown_async();
        EXPECT_TRUE(released);
        EXPECT_EQ(set.connection_total(), 0U);
        EXPECT_EQ(set.group_count(), 0U);
    });
}
TEST(Http2ConnectionPoolTest, AbandonedPooledExchangeCancelsStreamBeforeReturningSlot) {
    run_case(
            [](PoolHarness &h) -> Task<void> {
                auto lease = co_await h.acquire();
                EXPECT_TRUE(lease);
                if (!lease)
                    co_return;
                co_await h.settled(*lease);
                auto *connection = &lease->connection();
                h.hold_responses = true;
                {
                    http::Http2PooledExchange ex(std::move(*lease));
                    auto sent = co_await ex->send_request_header(
                            {.method = http::HttpMethod::Get, .scheme = "http", .authority = "localhost", .path = "/"},
                            true, 1s);
                    EXPECT_TRUE(sent);
                    while (!h.requests)
                        co_await async::sleep(1ms);
                    EXPECT_EQ(connection->http2().local_active_stream_count(), 1U);
                }
                EXPECT_EQ(connection->http2().local_active_stream_count(), 0U);
                auto next = co_await h.acquire(0ms);
                EXPECT_TRUE(next);
                if (next)
                    EXPECT_EQ(&next->connection(), connection);
                h.hold_responses = false;
            },
            single_connection());
}
} // namespace

TEST(Http2ConnectionPoolTest, DialFailuresAreReportedAndBackOffExponentially) {
    struct Report {
        std::vector<std::chrono::milliseconds> backoffs;
        std::vector<std::size_t> counts;
        IoErr last = IoErr::None;
    };
    Http2ConnectionPoolCore::Options options;
    options.dial_retry_backoff = 10ms;
    options.max_dial_retry_backoff = 40ms;
    run_case(
            [](PoolHarness &h) -> Task<void> {
                Report report;
                h.pool.set_dial_failed_callback(
                        [](void *ctx, const HttpConnectionGroupKey &, IoErr error, std::size_t failures,
                           std::chrono::milliseconds retry_after) noexcept {
                            auto &report = *static_cast<Report *>(ctx);
                            report.last = error;
                            report.counts.push_back(failures);
                            report.backoffs.push_back(retry_after);
                        },
                        &report);
                h.fail_dials = 4;
                auto lease = co_await h.acquire(5s);
                EXPECT_TRUE(lease);
                EXPECT_EQ(report.last, IoErr::ConnRefused);
                EXPECT_EQ(report.counts, (std::vector<std::size_t>{1, 2, 3, 4}));
                // Doubles from the configured base and saturates at the cap.
                EXPECT_EQ(report.backoffs, (std::vector<std::chrono::milliseconds>{10ms, 20ms, 40ms, 40ms}));
                // A success clears the group's failure streak.
                if (lease)
                    lease->reset();
                h.fail_dials = 1;
                h.pool.clear();
                co_await h.pool.join();
                auto again = co_await h.acquire(5s);
                EXPECT_TRUE(again);
                EXPECT_EQ(report.counts.back(), 1U);
                h.pool.clear_dial_failed_callback();
            },
            options);
}

TEST(Http2ConnectionPoolTest, TryAcquireReusesWithoutDialingOrBarging) {
    run_case(
            [](PoolHarness &h) -> Task<void> {
                // Nothing pooled yet: no group is created and no dial starts.
                EXPECT_FALSE(h.pool.try_acquire(h.key()).has_value());
                EXPECT_EQ(h.dials, 0U);
                EXPECT_EQ(h.pool.group_count(), 0U);

                auto lease = co_await h.acquire();
                EXPECT_TRUE(lease);
                if (!lease)
                    co_return;
                co_await h.settled(*lease);
                lease->reset();

                auto reused = h.pool.try_acquire(h.key());
                EXPECT_TRUE(reused.has_value());
                EXPECT_EQ(h.dials, 1U);
                // Saturated at one stream per connection: no slot, still no dial.
                EXPECT_FALSE(h.pool.try_acquire(h.key()).has_value());
                EXPECT_EQ(h.dials, 1U);

                // A queued waiter owns the next slot; try_acquire must not barge.
                bool queued = false;
                async::spawn(h.loop, [&]() -> DetachedTask {
                    auto next = co_await h.acquire();
                    EXPECT_TRUE(next);
                    queued = true;
                });
                co_await async::sleep(5ms);
                EXPECT_FALSE(queued);
                EXPECT_FALSE(h.pool.try_acquire(h.key()).has_value());
                reused->reset();
                while (!queued)
                    co_await async::sleep(1ms);
            },
            single_connection());
}

TEST(Http2ConnectionPoolTest, MaxIdleTimeoutAndLargeBackoffDoNotOverflowOrSpin) {
    Http2ConnectionPoolCore::Options idle_opts = single_connection();
    idle_opts.idle_timeout = std::chrono::milliseconds::max();
    run_case(
            [](PoolHarness &h) -> Task<void> {
                auto lease = co_await h.acquire();
                EXPECT_TRUE(lease);
                if (!lease)
                    co_return;
                co_await h.settled(*lease);
                lease->reset();
                co_await async::sleep(15ms);
                EXPECT_EQ(h.pool.idle_total(), 1U);
                EXPECT_EQ(h.pool.connection_total(), 1U);
            },
            idle_opts);

    Http2ConnectionPoolCore::Options backoff_opts = single_connection();
    const auto large_base = (std::chrono::milliseconds::max() / 3) * 2;
    backoff_opts.dial_retry_backoff = large_base;
    backoff_opts.max_dial_retry_backoff = std::chrono::milliseconds::max();
    run_case(
            [large_base](PoolHarness &h) -> Task<void> {
                std::vector<std::chrono::milliseconds> reported;
                h.pool.set_dial_failed_callback(
                        [](void *ctx, const HttpConnectionGroupKey &, IoErr, std::size_t,
                           std::chrono::milliseconds retry_after) noexcept {
                            static_cast<std::vector<std::chrono::milliseconds> *>(ctx)->push_back(retry_after);
                        },
                        &reported);
                h.fail_dials = 10;
                auto res = co_await h.acquire(20ms);
                EXPECT_FALSE(res);
                EXPECT_EQ(res.error(), IoErr::TimedOut);
                EXPECT_EQ(h.dials, 1U);
                EXPECT_EQ(reported, (std::vector<std::chrono::milliseconds>{large_base}));
                h.pool.clear_dial_failed_callback();
            },
            backoff_opts);
}

TEST(Http2ConnectionPoolTest, GlobalLimitEvictsIdleConnectionForAnotherGroup) {
    auto options = single_connection();
    options.max_connections_total = 1;
    options.max_idle_total = 1;
    options.idle_timeout = 60s;
    run_case(
            [](PoolHarness &h) -> Task<void> {
                auto first = co_await h.pool.acquire(h.key(1), h.connector(), 1s);
                EXPECT_TRUE(first);
                if (!first)
                    co_return;
                co_await h.settled(*first);
                first->reset();
                EXPECT_EQ(h.pool.connection_total(), 1U);
                EXPECT_EQ(h.pool.idle_total(), 1U);

                auto second = co_await h.pool.acquire(h.key(2), h.connector(), 500ms);
                EXPECT_TRUE(second);
                if (second)
                    EXPECT_EQ(second->key(), h.key(2));
                EXPECT_EQ(h.dials, 2U);
                EXPECT_EQ(h.pool.connection_total(), 1U);
                EXPECT_EQ(h.pool.idle_total(), 0U);
            },
            options);
}

TEST(Http2ConnectionPoolTest, GlobalLimitWaiterWakesWhenBusyConnectionBecomesIdle) {
    auto options = single_connection();
    options.max_connections_total = 1;
    options.max_idle_total = 1;
    options.idle_timeout = 60s;
    run_case(
            [](PoolHarness &h) -> Task<void> {
                auto first = co_await h.pool.acquire(h.key(1), h.connector(), 1s);
                EXPECT_TRUE(first);
                if (!first)
                    co_return;
                co_await h.settled(*first);

                bool done = false;
                async::spawn(h.loop, [&]() -> DetachedTask {
                    auto second = co_await h.pool.acquire(h.key(2), h.connector(), 1s);
                    EXPECT_TRUE(second);
                    if (second)
                        EXPECT_EQ(second->key(), h.key(2));
                    done = true;
                });
                co_await async::sleep(5ms);
                EXPECT_FALSE(done);

                first->reset();
                while (!done)
                    co_await async::sleep(1ms);
                EXPECT_EQ(h.dials, 2U);
            },
            options);
}

TEST(Http2ConnectionPoolTest, GlobalLimitEvictionDoesNotOverEvictOnSingleDemand) {
    auto options = single_connection();
    options.max_connections_total = 2;
    options.max_idle_total = 2;
    options.idle_timeout = 60s;
    run_case(
            [](PoolHarness &h) -> Task<void> {
                auto a1 = co_await h.pool.acquire(h.key(1), h.connector(), 1s);
                auto a2 = co_await h.pool.acquire(h.key(2), h.connector(), 1s);
                EXPECT_TRUE(a1 && a2);
                if (!a1 || !a2)
                    co_return;
                co_await h.settled(*a1);
                co_await h.settled(*a2);
                a1->reset();
                a2->reset();
                EXPECT_EQ(h.pool.connection_total(), 2U);
                EXPECT_EQ(h.pool.idle_total(), 2U);

                auto b = co_await h.pool.acquire(h.key(3), h.connector(), 1s);
                EXPECT_TRUE(b);
                if (!b)
                    co_return;
                EXPECT_EQ(h.pool.connection_total(), 2U);
                EXPECT_EQ(h.pool.idle_total(), 1U);

                // The newer idle connection (key 2) must survive and be reused without dialing.
                auto reused = h.pool.try_acquire(h.key(2));
                EXPECT_TRUE(reused.has_value());
                EXPECT_EQ(h.dials, 3U);
            },
            options);
}

TEST(Http2ConnectionPoolTest, NewZeroCapacityDialTakenByOtherReadyConnectionStillParksIdle) {
    auto options = single_connection(2);
    options.max_connections_per_group = 2;
    options.max_connections_total = 2;
    options.max_idle_total = 2;
    options.idle_timeout = 25ms;
    run_case(
            [](PoolHarness &h) -> Task<void> {
                auto a1 = co_await h.acquire();
                auto a2 = co_await h.acquire();
                EXPECT_TRUE(a1 && a2);
                if (!a1 || !a2)
                    co_return;
                co_await h.settled(*a1);
                auto *first_conn = &a1->connection();

                // Second server connection advertises MAX_CONCURRENT_STREAMS = 0.
                h.server_options.local_max_concurrent_streams = 0;

                struct CustomCtx {
                    PoolHarness *h;
                    Lease *lease_to_release;
                } custom_ctx{.h = &h, .lease_to_release = &*a1};

                Http2ConnectionPoolCore::Connector custom_connector{
                        .connect = [](void *ctx, http::Http2ClientConnection &conn,
                                      const HttpConnectionGroupKey &) noexcept -> Task<common::IoResult<void>> {
                            auto &c = *static_cast<CustomCtx *>(ctx);
                            ++c.h->dials;
                            auto res = co_await conn.connect(
                                    net::SocketAddress(net::IpAddress::loopback_v4(), c.h->port), 1s);
                            if (!res)
                                co_return res;
                            for (int i = 0; i < 1000 && !conn.http2().peer_settings_received(); ++i)
                                co_await async::sleep(1ms);
                            EXPECT_TRUE(conn.http2().peer_settings_received());
                            EXPECT_EQ(conn.http2().peer_max_concurrent_streams(), 0U);
                            // Put first_conn back into bucket.ready_ before returning success.
                            c.lease_to_release->reset();
                            co_return common::IoResult<void>{};
                        },
                        .ctx = &custom_ctx};

                auto taken = co_await h.pool.acquire(h.key(), custom_connector, 1s);
                EXPECT_TRUE(taken);
                if (!taken)
                    co_return;
                EXPECT_EQ(&taken->connection(), first_conn);
                // The newly dialed zero-capacity connection must be parked in global_idle_.
                EXPECT_EQ(h.pool.connection_total(), 2U);
                EXPECT_EQ(h.pool.idle_total(), 1U);

                // It must expire after idle_timeout instead of leaking forever.
                for (int i = 0; i < 200 && h.pool.connection_total() != 1U; ++i)
                    co_await async::sleep(1ms);
                EXPECT_EQ(h.pool.connection_total(), 1U);
                EXPECT_EQ(h.pool.idle_total(), 0U);
            },
            options);
}

TEST(Http2ConnectionPoolTest, SuccessfulConcurrentDialCancelsArmedRetryTimer) {
    auto options = single_connection(1);
    options.max_connections_per_group = 3;
    options.max_connections_total = 3;
    options.max_idle_total = 3;
    options.max_concurrent_dials_per_group = 2;
    options.dial_retry_backoff = 5s;
    options.max_dial_retry_backoff = 5s;
    run_case(
            [](PoolHarness &h) -> Task<void> {
                struct ConcurrentDialCtx {
                    PoolHarness *h;
                    std::size_t attempts = 0;
                    bool first_failed = false;
                } ctx{.h = &h};

                Http2ConnectionPoolCore::Connector custom{
                        .connect = [](void *raw, http::Http2ClientConnection &conn,
                                      const HttpConnectionGroupKey &) noexcept -> Task<common::IoResult<void>> {
                            auto &c = *static_cast<ConcurrentDialCtx *>(raw);
                            const std::size_t attempt = ++c.attempts;
                            ++c.h->dials;
                            if (attempt == 1) {
                                co_await async::sleep(5ms);
                                c.first_failed = true;
                                co_return std::unexpected(IoErr::ConnRefused);
                            }
                            if (attempt == 2) {
                                // Succeed after attempt 1 fails and arms the 5s retry_timer_.
                                while (!c.first_failed)
                                    co_await async::sleep(1ms);
                                co_await async::sleep(5ms);
                            }
                            co_return co_await conn.connect(
                                    net::SocketAddress(net::IpAddress::loopback_v4(), c.h->port), 1s);
                        },
                        .ctx = &ctx};

                Lease lease1;
                Lease lease2;
                bool done1 = false;
                bool done2 = false;
                async::spawn(h.loop, [&]() -> DetachedTask {
                    auto res = co_await h.pool.acquire(h.key(), custom, 500ms);
                    if (res)
                        lease1 = std::move(*res);
                    done1 = true;
                });
                async::spawn(h.loop, [&]() -> DetachedTask {
                    auto res = co_await h.pool.acquire(h.key(), custom, 500ms);
                    if (res)
                        lease2 = std::move(*res);
                    done2 = true;
                });
                while (!done1 || !done2)
                    co_await async::sleep(1ms);
                // Attempt 2 succeeded and must have cancelled the 5s retry_timer_,
                // allowing attempt 3 to dial immediately for the remaining waiter.
                EXPECT_TRUE(lease1.valid());
                EXPECT_TRUE(lease2.valid());
                EXPECT_EQ(h.dials, 3U);
            },
            options);
}

TEST(Http2ConnectionPoolTest, ReleaseSlotWithWaiterAndZeroMaxIdleHandsOffWithoutEvicting) {
    auto options = single_connection(1);
    options.max_idle_total = 0;
    run_case(
            [](PoolHarness &h) -> Task<void> {
                auto first = co_await h.acquire();
                EXPECT_TRUE(first);
                if (!first)
                    co_return;
                co_await h.settled(*first);
                auto *first_conn = &first->connection();

                Lease second_lease;
                bool second_done = false;
                async::spawn(h.loop, [&]() -> DetachedTask {
                    auto res = co_await h.acquire();
                    EXPECT_TRUE(res);
                    if (res)
                        second_lease = std::move(*res);
                    second_done = true;
                });
                co_await async::sleep(5ms);
                EXPECT_FALSE(second_done);

                // Releasing while a waiter is queued must hand off without evicting
                // the connection despite max_idle_total == 0.
                first->reset();
                while (!second_done)
                    co_await async::sleep(1ms);
                EXPECT_TRUE(second_lease.valid());
                EXPECT_EQ(&second_lease.connection(), first_conn);
                EXPECT_EQ(h.dials, 1U);

                // If a queued waiter is cancelled after handoff skips park_idle,
                // destroying the waiter must still park/retire the unclaimed connection.
                {
                    auto canceled_acquire = h.pool.acquire(h.key(), h.connector(), 1s);
                    auto handle = std::move(canceled_acquire).operator co_await().handle;
                    handle.promise().set_continuation(std::noop_coroutine());
                    handle.resume();
                    second_lease.reset();
                    // Destroy canceled_acquire before its resumed defer runs.
                }
                for (int i = 0; i < 200 && h.pool.connection_total() != 0U; ++i)
                    co_await async::sleep(1ms);
                EXPECT_EQ(h.pool.connection_total(), 0U);
                EXPECT_EQ(h.pool.idle_total(), 0U);
            },
            options);
}

TEST(Http2ConnectionPoolTest, PollAcquireMissReturnsBusyWithoutCreatingBucket) {
    run_case([](PoolHarness &h) -> Task<void> {
        auto miss = co_await h.pool.acquire(h.key(1), h.connector(), 0ms);
        EXPECT_FALSE(miss);
        if (!miss) {
            EXPECT_EQ(miss.error(), IoErr::Busy);
        }
        EXPECT_EQ(h.dials, 0U);
        EXPECT_EQ(h.pool.group_count(), 0U);
        EXPECT_EQ(h.pool.connection_total(), 0U);
    });
}

TEST(Http2ConnectionPoolTest, BatchWakesQueuedWaitersWhenMultiplexedConnectionReady) {
    auto options = single_connection(16);
    run_case(
            [](PoolHarness &h) -> Task<void> {
                constexpr std::size_t kWaiters = 8;
                std::vector<Lease> leases(kWaiters);
                std::size_t completed = 0;

                for (std::size_t i = 0; i < kWaiters; ++i) {
                    async::spawn(h.loop, [&, i]() -> DetachedTask {
                        auto res = co_await h.acquire();
                        EXPECT_TRUE(res);
                        if (res) {
                            leases[i] = std::move(*res);
                        }
                        ++completed;
                    });
                }

                for (int i = 0; i < 200 && completed < kWaiters; ++i) {
                    co_await async::sleep(1ms);
                }
                EXPECT_EQ(completed, kWaiters);
                EXPECT_EQ(h.dials, 1U);
                for (std::size_t i = 0; i < kWaiters; ++i) {
                    EXPECT_TRUE(leases[i].valid());
                    if (leases[i].valid() && leases[0].valid()) {
                        EXPECT_EQ(&leases[i].connection(), &leases[0].connection());
                    }
                }
                leases.clear();
            },
            options);
}

TEST(Http2ConnectionPoolTest, GlobalLimitWaitersWakeFairlyInFifoOrder) {
    auto options = single_connection(1);
    options.max_connections_total = 1;
    options.max_idle_total = 0;
    run_case(
            [](PoolHarness &h) -> Task<void> {
                auto first = co_await h.pool.acquire(h.key(1), h.connector());
                EXPECT_TRUE(first);
                if (!first)
                    co_return;

                std::vector<int> acquired_order;
                bool done_b = false;
                bool done_c = false;

                async::spawn(h.loop, [&]() -> DetachedTask {
                    auto res = co_await h.pool.acquire(h.key(2), h.connector());
                    EXPECT_TRUE(res);
                    if (res) {
                        acquired_order.push_back(2);
                        co_await async::sleep(5ms);
                    }
                    done_b = true;
                });
                co_await async::sleep(5ms);

                async::spawn(h.loop, [&]() -> DetachedTask {
                    auto res = co_await h.pool.acquire(h.key(3), h.connector());
                    EXPECT_TRUE(res);
                    if (res) {
                        acquired_order.push_back(3);
                    }
                    done_c = true;
                });
                co_await async::sleep(5ms);

                first->reset();
                for (int i = 0; i < 300 && (!done_b || !done_c); ++i) {
                    co_await async::sleep(1ms);
                }
                EXPECT_TRUE(done_b);
                EXPECT_TRUE(done_c);
                EXPECT_EQ(acquired_order, (std::vector<int>{2, 3}));
            },
            options);
}
