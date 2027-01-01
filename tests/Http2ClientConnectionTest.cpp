#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <chrono>
#include <future>
#include <netinet/in.h>
#include <netinet/tcp.h>

#include <fiber/async/Sleep.h>
#include <fiber/async/Spawn.h>
#include <fiber/async/TaskSelect.h>
#include <fiber/async/Timeout.h>
#include <fiber/common/IoError.h>
#include <fiber/event/EventLoopGroup.h>
#include <fiber/http/ClientHttp2Exchange.h>
#include <fiber/http/Http2ClientConnection.h>
#include <fiber/http/HttpTransport.h>
#include <fiber/net/TcpListener.h>
#include <fiber/net/TlsCredential.h>
#include <fiber/net/TlsServerHandshakeConfig.h>
#include "TlsCertFixtures.h"

namespace {

using namespace std::chrono_literals;
using fiber::async::DetachedTask;

fiber::common::IoResult<std::uint16_t> resolve_port(int fd) {
    sockaddr_storage bound{};
    socklen_t len = sizeof(bound);
    if (::getsockname(fd, reinterpret_cast<sockaddr *>(&bound), &len) != 0) {
        return std::unexpected(fiber::common::io_err_from_errno(errno));
    }
    fiber::net::SocketAddress local;
    if (!fiber::net::SocketAddress::from_sockaddr(reinterpret_cast<sockaddr *>(&bound), len, local)) {
        return std::unexpected(fiber::common::IoErr::NotSupported);
    }
    return local.port();
}

DetachedTask run_hold_server(fiber::event::EventLoop *loop, std::promise<std::uint16_t> *port_promise,
                             std::atomic<bool> *stop_flag) {
    fiber::net::TcpListener listener(*loop);
    fiber::net::ListenOptions listen_options{};
    auto bind_result =
            listener.bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), listen_options);
    if (!bind_result) {
        port_promise->set_value(0);
        co_return;
    }

    auto port_result = resolve_port(listener.fd());
    port_promise->set_value(port_result ? *port_result : 0);

    auto accept_result = co_await listener.accept();
    if (!accept_result) {
        co_return;
    }

    while (!stop_flag->load(std::memory_order_acquire)) {
        co_await fiber::async::sleep(1ms);
    }
    listener.close();
}

DetachedTask run_client_connect_and_shutdown(fiber::event::EventLoop *loop, std::uint16_t port,
                                             std::atomic<bool> *stop_flag,
                                             std::promise<fiber::common::IoErr> *result_promise,
                                             std::promise<bool> *opened_promise, std::promise<bool> *no_delay_promise) {
    fiber::http::Http2ClientConnection connection(*loop);
    auto connect_result =
            co_await connection.connect(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), port), 5s);
    if (!connect_result) {
        opened_promise->set_value(false);
        no_delay_promise->set_value(false);
        result_promise->set_value(connect_result.error());
        co_return;
    }

    int no_delay = 0;
    socklen_t no_delay_len = sizeof(no_delay);
    no_delay_promise->set_value(::getsockopt(connection.http2().transport().fd(), IPPROTO_TCP, TCP_NODELAY, &no_delay,
                                             &no_delay_len) == 0 &&
                                no_delay == 1);

    fiber::http::ClientHttp2Exchange exchange = connection.open_exchange();
    auto send_result = co_await exchange.send_request_header(
            {
                    .method = fiber::http::HttpMethod::Get,
                    .scheme = "http",
                    .authority = "127.0.0.1",
                    .path = "/",
            },
            true);
    bool opened = send_result.has_value() && exchange.stream_id() != 0;
    opened_promise->set_value(opened);
    stop_flag->store(true, std::memory_order_release);

    auto run_result = co_await connection.wait_closed();
    result_promise->set_value(run_result ? fiber::common::IoErr::None : run_result.error());
}

TEST(Http2ClientConnectionTest, ConnectStartsIoAndAllowsOpeningLocalStream) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    std::promise<std::uint16_t> port_promise;
    auto port_future = port_promise.get_future();
    std::atomic<bool> stop_flag{false};
    fiber::async::spawn(group.at(0), [&]() { return run_hold_server(&group.at(0), &port_promise, &stop_flag); });

    const std::uint16_t port = port_future.get();
    ASSERT_NE(port, 0);

    std::promise<fiber::common::IoErr> result_promise;
    std::promise<bool> opened_promise;
    std::promise<bool> no_delay_promise;
    auto result_future = result_promise.get_future();
    auto opened_future = opened_promise.get_future();
    auto no_delay_future = no_delay_promise.get_future();
    fiber::async::spawn(group.at(0), [&]() {
        return run_client_connect_and_shutdown(&group.at(0), port, &stop_flag, &result_promise, &opened_promise,
                                               &no_delay_promise);
    });

    EXPECT_TRUE(opened_future.get());
    EXPECT_TRUE(no_delay_future.get());
    fiber::common::IoErr run_result = result_future.get();
    EXPECT_TRUE(run_result == fiber::common::IoErr::None || run_result == fiber::common::IoErr::ConnReset);

    group.stop();
    group.join();
}

fiber::common::IoResult<fiber::net::TlsCredential> make_test_tls_credential() {
    fiber::net::TlsCredentialOptions options{};
    options.certificate_chain = fiber::net::TlsPemSource::from_content(fiber::tls::certfix::kLeafSelfSignedPem);
    options.private_key = fiber::net::TlsPemSource::from_content(fiber::tls::certfix::kRsa2048KeyPem);
    return fiber::net::TlsCredential::create(options);
}

fiber::http::HttpClientTlsOptions make_test_client_tls_options(std::chrono::milliseconds handshake_timeout = 5s) {
    fiber::http::HttpClientTlsOptions options{};
    options.server_name = "example.com";
    options.handshake_timeout = handshake_timeout;
    options.security.verify_peer = false;
    return options;
}

DetachedTask run_gated_tls_server(fiber::event::EventLoop *loop, std::promise<std::uint16_t> *port_promise,
                                  std::atomic<bool> *accepted_flag, std::atomic<bool> *release_handshake,
                                  std::atomic<bool> *stop_flag, std::promise<void> *server_done) {
    struct DoneGuard {
        std::promise<void> *done;
        ~DoneGuard() { done->set_value(); }
    } done_guard{server_done};

    auto credential = make_test_tls_credential();
    if (!credential) {
        port_promise->set_value(0);
        co_return;
    }

    fiber::net::TcpListener listener(*loop);
    auto bind_result = listener.bind(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), {});
    if (!bind_result) {
        port_promise->set_value(0);
        co_return;
    }

    auto port_result = resolve_port(listener.fd());
    port_promise->set_value(port_result ? *port_result : 0);

    auto accept_result = co_await listener.accept();
    if (!accept_result) {
        listener.close();
        co_return;
    }
    accepted_flag->store(true, std::memory_order_release);

    while (!release_handshake->load(std::memory_order_acquire) && !stop_flag->load(std::memory_order_acquire)) {
        co_await fiber::async::sleep(1ms);
    }

    if (!stop_flag->load(std::memory_order_acquire)) {
        auto transport_result = fiber::http::TlsTransport::create(*loop, std::move(*accept_result),
                                                                  fiber::net::kNoDelayTcpSocketOptions);
        if (transport_result) {
            auto server_tls = std::move(*transport_result);
            constexpr std::array<std::string_view, 1> kAlpn{"h2"};
            fiber::net::TlsServerParam server_param{};
            server_param.configure_callback = &fiber::net::configure_tls_with_credential;
            server_param.configure_ctx = &*credential;
            server_param.alpn = kAlpn;
            (void) co_await server_tls->handshake(server_param, 5s);
            while (!stop_flag->load(std::memory_order_acquire)) {
                co_await fiber::async::sleep(1ms);
            }
            server_tls->close();
        }
    }
    listener.close();
}

TEST(Http2ClientConnectionTest, ConcurrentConnectReturnsBusyWithoutCrashing) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    std::promise<std::uint16_t> port_promise;
    auto port_future = port_promise.get_future();
    std::promise<void> server_done;
    auto server_done_future = server_done.get_future();
    std::atomic<bool> accepted{false};
    std::atomic<bool> release_handshake{false};
    std::atomic<bool> stop_flag{false};
    fiber::async::spawn(group.at(0), [&]() {
        return run_gated_tls_server(&group.at(0), &port_promise, &accepted, &release_handshake, &stop_flag,
                                    &server_done);
    });

    const std::uint16_t port = port_future.get();
    ASSERT_NE(port, 0);

    std::promise<fiber::common::IoErr> first_promise;
    std::promise<fiber::common::IoErr> second_promise;
    auto first_future = first_promise.get_future();
    auto second_future = second_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() -> DetachedTask {
        fiber::http::Http2ClientConnection connection(group.at(0));
        const fiber::net::SocketAddress peer(fiber::net::IpAddress::loopback_v4(), port);
        const auto tls = make_test_client_tls_options();

        bool first_done = false;
        fiber::async::spawn(group.at(0), [&]() -> DetachedTask {
            auto result = co_await connection.connect(peer, 5s, tls);
            first_promise.set_value(result ? fiber::common::IoErr::None : result.error());
            first_done = true;
        });

        while (!accepted.load(std::memory_order_acquire)) {
            co_await fiber::async::sleep(1ms);
        }
        // Let the first connect enter and suspend inside TlsTransport::handshake.
        co_await fiber::async::sleep(5ms);

        auto second_result = co_await connection.connect(peer, 1s);
        second_promise.set_value(second_result ? fiber::common::IoErr::None : second_result.error());

        release_handshake.store(true, std::memory_order_release);
        while (!first_done) {
            co_await fiber::async::sleep(1ms);
        }

        connection.shutdown();
        (void) co_await connection.wait_closed();
        stop_flag.store(true, std::memory_order_release);
    });

    EXPECT_EQ(second_future.get(), fiber::common::IoErr::Busy);
    EXPECT_EQ(first_future.get(), fiber::common::IoErr::None);
    server_done_future.get();

    group.stop();
    group.join();
}

TEST(Http2ClientConnectionTest, ShutdownDuringTlsHandshakeReturnsCanceledWithoutCrash) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    std::promise<std::uint16_t> port_promise;
    auto port_future = port_promise.get_future();
    std::promise<void> server_done;
    auto server_done_future = server_done.get_future();
    std::atomic<bool> accepted{false};
    std::atomic<bool> release_handshake{false};
    std::atomic<bool> stop_flag{false};
    fiber::async::spawn(group.at(0), [&]() {
        return run_gated_tls_server(&group.at(0), &port_promise, &accepted, &release_handshake, &stop_flag,
                                    &server_done);
    });

    const std::uint16_t port = port_future.get();
    ASSERT_NE(port, 0);

    std::promise<fiber::common::IoErr> connect_promise;
    std::promise<bool> local_addr_empty_promise;
    auto connect_future = connect_promise.get_future();
    auto local_addr_empty_future = local_addr_empty_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() -> DetachedTask {
        fiber::http::Http2ClientConnection connection(group.at(0));
        const fiber::net::SocketAddress peer(fiber::net::IpAddress::loopback_v4(), port);
        const auto tls = make_test_client_tls_options();

        bool connect_done = false;
        fiber::async::spawn(group.at(0), [&]() -> DetachedTask {
            auto result = co_await connection.connect(peer, 5s, tls);
            connect_promise.set_value(result ? fiber::common::IoErr::None : result.error());
            connect_done = true;
        });

        while (!accepted.load(std::memory_order_acquire)) {
            co_await fiber::async::sleep(1ms);
        }
        co_await fiber::async::sleep(5ms);

        // Close connection while connect_impl is suspended in TLS handshake,
        // then let the TLS handshake succeed to verify conn_.start() is skipped.
        connection.shutdown(fiber::common::IoErr::Canceled);
        release_handshake.store(true, std::memory_order_release);

        while (!connect_done) {
            co_await fiber::async::sleep(1ms);
        }
        local_addr_empty_promise.set_value(!connection.local_addr().has_value() &&
                                           connection.http2().state() == fiber::http::Http2Connection::State::Closed);
        (void) co_await connection.wait_closed();
        stop_flag.store(true, std::memory_order_release);
    });

    EXPECT_EQ(connect_future.get(), fiber::common::IoErr::Canceled);
    EXPECT_TRUE(local_addr_empty_future.get());
    server_done_future.get();

    group.stop();
    group.join();
}

TEST(Http2ClientConnectionTest, ConnectAfterShutdownReturnsCanceledAndCanceledConnectResetsGuard) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    std::promise<std::uint16_t> port_promise;
    auto port_future = port_promise.get_future();
    std::promise<void> server_done;
    auto server_done_future = server_done.get_future();
    std::atomic<bool> accepted{false};
    std::atomic<bool> release_handshake{false};
    std::atomic<bool> stop_flag{false};
    fiber::async::spawn(group.at(0), [&]() {
        return run_gated_tls_server(&group.at(0), &port_promise, &accepted, &release_handshake, &stop_flag,
                                    &server_done);
    });

    const std::uint16_t port = port_future.get();
    ASSERT_NE(port, 0);

    std::promise<fiber::common::IoErr> pre_shutdown_err;
    std::promise<fiber::common::IoErr> canceled_err;
    std::promise<fiber::common::IoErr> retry_err;
    auto pre_shutdown_future = pre_shutdown_err.get_future();
    auto canceled_future = canceled_err.get_future();
    auto retry_future = retry_err.get_future();

    fiber::async::spawn(group.at(0), [&]() -> DetachedTask {
        const fiber::net::SocketAddress peer(fiber::net::IpAddress::loopback_v4(), port);
        {
            fiber::http::Http2ClientConnection closed_conn(group.at(0));
            closed_conn.shutdown(fiber::common::IoErr::Canceled);
            auto res = co_await closed_conn.connect(peer, 1s);
            pre_shutdown_err.set_value(res ? fiber::common::IoErr::None : res.error());
            (void) co_await closed_conn.wait_closed();
        }
        {
            fiber::http::Http2ClientConnection conn(group.at(0));
            const auto tls = make_test_client_tls_options(5s);
            auto timed =
                    co_await fiber::async::timeout_for([&]() { return conn.connect(peer, 5s, tls).select(); }, 15ms);
            canceled_err.set_value(timed ? fiber::common::IoErr::None : timed.error());

            // Destroying the suspended connect coroutine must clear connecting_,
            // allowing shutdown + clean destruction without tripping FIBER_ASSERT(!connecting_).
            conn.shutdown(fiber::common::IoErr::Canceled);
            auto after = co_await conn.connect(peer, 1s);
            retry_err.set_value(after ? fiber::common::IoErr::None : after.error());
            (void) co_await conn.wait_closed();
        }
        stop_flag.store(true, std::memory_order_release);
    });

    EXPECT_EQ(pre_shutdown_future.get(), fiber::common::IoErr::Canceled);
    EXPECT_EQ(canceled_future.get(), fiber::common::IoErr::TimedOut);
    EXPECT_EQ(retry_future.get(), fiber::common::IoErr::Canceled);
    server_done_future.get();

    group.stop();
    group.join();
}

} // namespace
