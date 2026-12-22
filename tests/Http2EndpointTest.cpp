#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <dirent.h>
#include <future>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include <fiber/async/Sleep.h>
#include <fiber/async/Spawn.h>
#include <fiber/async/Task.h>
#include <fiber/common/mem/BufPool.h>
#include <fiber/event/EventLoop.h>
#include <fiber/event/EventLoopGroup.h>
#include <fiber/http/ClientHttp2Exchange.h>
#include <fiber/http/Http2ClientConnection.h>
#include <fiber/http/HttpBodyPipe.h>
#include <fiber/http/HttpClientTlsOptions.h>
#include <fiber/http/HttpExchange.h>
#include <fiber/http/HttpHeaders.h>
#include <fiber/http/HttpResponseWriter.h>
#include <fiber/http/Server.h>
#include <fiber/http/endpoint/Http2Endpoint.h>
#include <fiber/net/IpAddress.h>
#include <fiber/net/SocketAddress.h>
#include <fiber/net/TlsCredential.h>
#include <fiber/net/TlsServerHandshakeConfig.h>
#include <fiber/tls/TlsTicketService.h>

#include <openssl/ssl.h>
#include "LoopTestSupport.h"

namespace {

using fiber::async::DetachedTask;
using fiber::http::Http2Endpoint;
using fiber::http::HttpServerTlsTicketKey;
using fiber::http::Server;
using namespace std::chrono_literals;

const char kSelfSignedCertPem[] = R"(-----BEGIN CERTIFICATE-----
MIIDCTCCAfGgAwIBAgIUEDCdxH6aX38+fEeFx3nlY3pJwdkwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDExNzEzMDcwNVoXDTI3MDEx
NzEzMDcwNVowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEA4+tN+7EU3WmwFfjE4bn720reQJkTnAOUOYXg9zejQ75q
vHOpFxLU9z866mVpT7jVYAupmKfXrJ9U5Vd9znrWFzZt9rTdg+hISdujXjaEfEf+
GQ+66xthO2tAF3c6XokoqRpJR0GVInJoWaHBpV0PcvRb9AhRfuk+ja3W1dfdHnE8
LWutJCVK0HOWifIBGqpED3YMBNKZxFSKTCKLiqbxmnd6TT1fh8UI+AibEKhuJX4A
m3enMonO1PHeSOUY1dfXpZfdRdnYgjiyVyEw7oQL11r6O2LJZMJsoW912uIUnYrs
A4bDbMMfDgHe+PiyERCG62xydAlj1phGVlbGI/8HOQIDAQABo1MwUTAdBgNVHQ4E
FgQUvM4+Ad+L+GYd6i4nZgRFaPkRo7UwHwYDVR0jBBgwFoAUvM4+Ad+L+GYd6i4n
ZgRFaPkRo7UwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAxo8i
jbyceTsjxiMDoXd/OPtPCD2CcpWOUxMb4hdGk3pMK6xFq8c7bdMcn6oZMF7xpdHg
jDTrfa8TlPITcG/34MtvPS3hq7klCPi948Z9wbtJWGfKAl3rHYK7PIIj3wNipTcQ
IkfIlO/t6VKPSx1S9HQA6nCDOvCufOL54Mfz0vI9Y47c4O1TNtbJiiWUkP/pEjEw
RMeULfoobqmMYTjbjQ8nKC25cQAmhQ0koOqJPquPtAHvaowqBT6jDLEL+8vR4Kfc
9UqEtfRr0+7LgbcofOsseDFYMPBW2GdpPMJ2PMYsQtFMXRoomlhjdpIct6e3rRnd
GiDzEZ0VwkYlJDwF4w==
-----END CERTIFICATE-----
)";

const char kSelfSignedKeyPem[] = R"(-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDj6037sRTdabAV
+MThufvbSt5AmROcA5Q5heD3N6NDvmq8c6kXEtT3PzrqZWlPuNVgC6mYp9esn1Tl
V33OetYXNm32tN2D6EhJ26NeNoR8R/4ZD7rrG2E7a0AXdzpeiSipGklHQZUicmhZ
ocGlXQ9y9Fv0CFF+6T6NrdbV190ecTwta60kJUrQc5aJ8gEaqkQPdgwE0pnEVIpM
IouKpvGad3pNPV+HxQj4CJsQqG4lfgCbd6cyic7U8d5I5RjV19ell91F2diCOLJX
ITDuhAvXWvo7Yslkwmyhb3Xa4hSdiuwDhsNswx8OAd74+LIREIbrbHJ0CWPWmEZW
VsYj/wc5AgMBAAECggEAHomvmDKg1g3MHxWG46u0uCwu3T7lZrkACjkK7HTS9ke0
K23f0Qyf5kTdkvxlgN4GEOlfHuoWNrXefSAc5iaFOvT7BNw09fCQhvzbxcrOM4y9
2gPGiqvPelOjccFy26nK/eVcviRmZAgqPSA0PwDaCg/9phPbP4Lm87rAF0TmBqbq
n5s+7MXf4iFTbRIec2zTikWfbUglhNmKr3eC/4+K+hk3TX95Wltvz6dGz+godV/L
FilwLEa+e0cSTUA8FYzYtoEUiV7/8dl8VBIvQWtx8sRNNihCmnlYrJ3N8tw/hO6F
PKpfoOo+L9uRJG4LGtAkM0Pqs9U9uN5v7F5HNMxO1QKBgQD61LhiF/ftPlTRFQm2
CrnIN4PcQtIDRar/cuwgyq3F8AAfJ5PSYD/GvitaQYxa9Ya1IM3T7UPx6L3OmJl6
updR3Mh/+6BtAYwSwoWLv0tHQ01xOe9pwML52JShVocVXQFE/UXNtuffuUpXVeWk
miVen8SI4CHLeFU+6Dfcp0l3owKBgQDonbYbB9bRVzG0gbgdp2K1pxvMQizR8IkU
GsYaT/LMooBpRBOHrane+9KCztkghjmTyDKEl7jwt65fvFl0ttkipq1ISTepV6Rt
Cmdc5PnBc+ON49/6ivTGFAdU5CY3sE/7L6ngPqZq6bq8nBJ0NPcjpfEl2JfBeND8
NisrSQEjcwKBgQDlcp1QLji/LtuLf0Eo41rbCd13KTDPiXVIw6m4vW6EuGyEE0In
mZ/9f4xMvdVUh3C4U8+04z/aFFs8l18eY310hxBp8pXn4RhvOL3M/iowgCJhRuv4
wzoYLsSXaX2cTz2QDFdEPOKTRv34Mj0le1Rf4Kp5wv1nESZ5qxceo3CTHQKBgFWb
jSR/ixB57YIH53GKY6qEuJdAl2wgAOLUQ6n1WF71Qxr6gdGCGS1GMiAP7hqpK1F2
8RiZGegFQXhcQfPRQzIcc1NSFtkMtyemF4o5fq0ycEGM5qY3M4QeZOBaIrKGAblo
vjUX+XkJUb8OFUCNKZMGBCywfJEoXIklilegw3l/AoGBALtmVrX28WQ42DOYWdKD
dmDMBg1+21d8wIWs4k5bu1LdlY8XqMnV9TAHwOwGcleK2uM3AfoLOho6HwFwdyhJ
x20XBogOziImjh+cvWNpm951EC3oWHOFYPsMjX1mRCye88LQHwm3gQ8iCIOzPj+8
RB6SahiCZEhAtLq/9Q/O1bL5
-----END PRIVATE KEY-----
)";

fiber::async::Task<void> write_text(fiber::http::HttpExchange &exchange, int status, std::string_view body) {
    fiber::http::HttpHeaders headers(exchange.pool());
    headers.set("Content-Type", "text/plain");
    auto sent = co_await exchange.send_header({
            .kind = fiber::http::OutgoingHeaderKind::Final,
            .status_code = status,
            .headers = &headers,
            .body = fiber::http::ResponseBodySpec::ContentLength(body.size()),
            .end_stream = body.empty(),
    });
    if (!sent || body.empty()) {
        co_return;
    }
    (void) co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>(body.data()), body.size(), true);
    co_return;
}

struct RunningServer {
    std::unique_ptr<Server> server{};
    Http2Endpoint *endpoint = nullptr;
    std::uint16_t port = 0;
    std::future<void> serve_done{};

    RunningServer() = default;
    RunningServer(RunningServer &&) = default;
    RunningServer &operator=(RunningServer &&) = default;

    void stop_and_join() {
        server->stop();
        serve_done.get();
    }

    ~RunningServer() {
        if (server && server->state() != Server::State::Stopped && server->state() != Server::State::Created) {
            stop_and_join();
        }
    }
};

RunningServer start_server(fiber::event::EventLoopGroup &group, Http2Endpoint::Options options,
                           fiber::event::EventLoopGroup *workers = nullptr) {
    RunningServer running;
    running.server = std::make_unique<Server>(group.at(0), fiber::http::HttpHandler{}, workers);
    options.address = fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0);
    running.endpoint = running.server->add_endpoint<Http2Endpoint>(std::move(options));
    if (running.endpoint == nullptr || !running.server->start().has_value()) {
        running.server.reset();
        return running;
    }
    running.port = running.endpoint->local_addr().port();

    auto done = std::make_shared<std::promise<void>>();
    running.serve_done = done->get_future();
    Server *server = running.server.get();
    fiber::async::spawn(group.at(0), [server, done]() -> DetachedTask {
        co_await server->serve();
        done->set_value();
        co_return;
    });
    return running;
}

std::string chain_to_string(fiber::mem::IoBufChain chain) {
    std::string out;
    while (auto *front = chain.front()) {
        if (front->readable() == 0) {
            chain.drop_empty_front();
            continue;
        }
        out.append(reinterpret_cast<const char *>(front->readable_data()), front->readable());
        chain.consume_and_compact(front->readable());
    }
    return out;
}

// ---- HTTP/2 client plumbing ----

struct Http2RunState {
    std::atomic<bool> done{false};
    std::atomic<fiber::common::IoErr> err{fiber::common::IoErr::None};
};

DetachedTask run_connection(fiber::http::Http2ClientConnection *connection, Http2RunState *state) {
    auto result = co_await connection->wait_closed();
    state->err.store(result ? fiber::common::IoErr::None : result.error(), std::memory_order_release);
    state->done.store(true, std::memory_order_release);
    co_return;
}

struct ClientResult {
    fiber::common::IoErr err = fiber::common::IoErr::None;
    int status_code = 0;
    std::string alpn{};
    std::string body{};
};

// Opens one h2 session, runs `requests` GETs on it, and reports the last
// response. `hold` keeps the session open until the caller releases it, which
// is how the drain tests observe a GOAWAY mid-session.
DetachedTask run_http2_client(fiber::event::EventLoop *loop, std::uint16_t port, std::promise<ClientResult> *promise,
                              std::shared_ptr<std::promise<void>> opened = {}, std::shared_future<void> hold = {}) {
    ClientResult result;
    fiber::http::HttpClientTlsOptions tls;
    tls.server_name = "localhost";

    fiber::http::Http2ClientConnection connection(*loop);
    auto connected =
            co_await connection.connect(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), port), 5s, tls);
    if (!connected) {
        result.err = connected.error();
        promise->set_value(std::move(result));
        co_return;
    }

    auto run_state = std::make_shared<Http2RunState>();
    fiber::async::spawn(*loop, [conn = &connection, state = run_state.get()]() { return run_connection(conn, state); });

    fiber::mem::BufPool pool;
    {
        fiber::http::ClientHttp2Exchange exchange(connection, pool);
        auto sent = co_await exchange.send_request_header(
                {
                        .method = fiber::http::HttpMethod::Get,
                        .scheme = "https",
                        .authority = "localhost",
                        .path = "/first",
                },
                true);
        if (!sent) {
            result.err = sent.error();
        } else {
            auto header = co_await exchange.read_header();
            if (!header) {
                result.err = header.error();
            } else {
                result.status_code = (*header)->status_code;
                auto body = co_await exchange.read_body(64);
                if (body) {
                    result.body = chain_to_string(std::move(*body));
                }
            }
        }
    }

    if (opened) {
        opened->set_value();
    }
    if (hold.valid()) {
        // Park until the test says so, so the session is still open when the
        // server starts draining.
        while (hold.wait_for(0ms) != std::future_status::ready) {
            co_await fiber::async::sleep(2ms);
        }
    }

    connection.shutdown();
    for (int i = 0; i < 2500 && !run_state->done.load(std::memory_order_acquire); ++i) {
        co_await fiber::async::sleep(2ms);
    }
    promise->set_value(std::move(result));
    co_return;
}

ClientResult http2_round_trip(fiber::event::EventLoopGroup &client_group, std::uint16_t port) {
    std::promise<ClientResult> promise;
    auto future = promise.get_future();
    fiber::async::spawn(client_group.at(0), [&client_group, port, &promise]() {
        return run_http2_client(&client_group.at(0), port, &promise);
    });
    return future.get();
}

// ---- plain HTTP/1 client, for the negotiated-down path ----

int connect_to(std::uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    fiber::net::SocketAddress target(fiber::net::IpAddress::loopback_v4(), port);
    sockaddr_storage storage{};
    socklen_t len = 0;
    if (!target.to_sockaddr(storage, len) || ::connect(fd, reinterpret_cast<sockaddr *>(&storage), len) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

std::string recv_all(int fd) {
    std::string out;
    char buffer[4096];
    for (;;) {
        ssize_t received = ::recv(fd, buffer, sizeof(buffer), 0);
        if (received <= 0) {
            break;
        }
        out.append(buffer, static_cast<std::size_t>(received));
    }
    return out;
}

fiber::common::IoResult<fiber::net::TlsCredential> make_credential() {
    fiber::net::TlsCredentialOptions options{};
    options.certificate_chain = fiber::net::TlsPemSource::from_content(kSelfSignedCertPem);
    options.private_key = fiber::net::TlsPemSource::from_content(kSelfSignedKeyPem);
    return fiber::net::TlsCredential::create(options);
}

fiber::http::HttpServerTlsOptions tls_options(fiber::net::TlsCredential &credential) {
    fiber::http::HttpServerTlsOptions options{};
    options.configure_callback = &fiber::net::configure_tls_with_credential;
    options.configure_ctx = &credential;
    return options;
}

TEST(Http2EndpointTest, ServesHttp2OverTlsAlpn) {
    fiber::event::EventLoopGroup group(1);
    fiber::event::EventLoopGroup client_group(1);
    group.start();
    client_group.start();

    auto credential = make_credential();
    ASSERT_TRUE(credential);

    std::atomic<int> handled{0};
    auto running = start_server(group, Http2Endpoint::Options{
                                               .tls = tls_options(*credential),
                                               .handler =
                                                       [&handled](fiber::http::HttpExchange &exchange) {
                                                           handled.fetch_add(1, std::memory_order_relaxed);
                                                           return write_text(exchange, 200, "h2-ok");
                                                       },
                                       });
    ASSERT_NE(running.server, nullptr);

    ClientResult result = http2_round_trip(client_group, running.port);
    EXPECT_EQ(result.err, fiber::common::IoErr::None);
    EXPECT_EQ(result.status_code, 200);
    EXPECT_EQ(result.body, "h2-ok");
    EXPECT_EQ(handled.load(), 1);

    running.stop_and_join();
    group.stop();
    group.join();
    client_group.stop();
    client_group.join();
}

// allow_http1 keeps one endpoint serving both: same port, same handler, the
// peer's ALPN decides.
TEST(Http2EndpointTest, NegotiatesDownToHttp1WhenAllowed) {
    fiber::event::EventLoopGroup group(1);
    fiber::event::EventLoopGroup client_group(1);
    group.start();
    client_group.start();

    auto credential = make_credential();
    ASSERT_TRUE(credential);

    std::atomic<int> handled{0};
    auto running = start_server(group, Http2Endpoint::Options{
                                               .tls = tls_options(*credential),
                                               .allow_http1 = true,
                                               .handler =
                                                       [&handled](fiber::http::HttpExchange &exchange) {
                                                           handled.fetch_add(1, std::memory_order_relaxed);
                                                           return write_text(exchange, 200, "shared");
                                                       },
                                       });
    ASSERT_NE(running.server, nullptr);

    ClientResult result = http2_round_trip(client_group, running.port);
    EXPECT_EQ(result.err, fiber::common::IoErr::None);
    EXPECT_EQ(result.status_code, 200);
    EXPECT_EQ(result.body, "shared");
    EXPECT_EQ(handled.load(), 1);

    running.stop_and_join();
    group.stop();
    group.join();
    client_group.stop();
    client_group.join();
}

// Plaintext cannot negotiate and Upgrade: h2c is not supported (D6), so
// allow_http1 picks the protocol outright.
TEST(Http2EndpointTest, PlaintextWithHttp1AllowedServesHttp1) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    auto running = start_server(group, Http2Endpoint::Options{
                                               .allow_http1 = true,
                                               .handler =
                                                       [](fiber::http::HttpExchange &exchange) {
                                                           return write_text(exchange, 200, "plain-h1");
                                                       },
                                       });
    ASSERT_NE(running.server, nullptr);

    int client = connect_to(running.port);
    ASSERT_GE(client, 0);
    const char *request = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(client, request, std::strlen(request), 0), static_cast<ssize_t>(std::strlen(request)));
    std::string response = recv_all(client);
    ::close(client);

    EXPECT_NE(response.find("200"), std::string::npos);
    EXPECT_NE(response.find("plain-h1"), std::string::npos);

    running.stop_and_join();
    group.stop();
    group.join();
}

TEST(Http2EndpointTest, PlaintextWithoutHttp1ServesPriorKnowledgeH2c) {
    fiber::event::EventLoopGroup group(1);
    fiber::event::EventLoopGroup client_group(1);
    group.start();
    client_group.start();

    auto running = start_server(
            group,
            Http2Endpoint::Options{
                    .allow_http1 = false, // h2c prior knowledge
                    .handler = [](fiber::http::HttpExchange &exchange) { return write_text(exchange, 200, "h2c-ok"); },
            });
    ASSERT_NE(running.server, nullptr);

    std::promise<ClientResult> promise;
    auto future = promise.get_future();
    const std::uint16_t port = running.port;
    fiber::async::spawn(client_group.at(0), [&client_group, port, &promise]() -> DetachedTask {
        ClientResult result;
        fiber::http::Http2ClientConnection connection(client_group.at(0));
        // No TLS overload: cleartext prior knowledge.
        auto connected =
                co_await connection.connect(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), port), 5s);
        if (!connected) {
            result.err = connected.error();
            promise.set_value(std::move(result));
            co_return;
        }

        auto run_state = std::make_shared<Http2RunState>();
        fiber::async::spawn(client_group.at(0),
                            [conn = &connection, state = run_state.get()]() { return run_connection(conn, state); });

        fiber::mem::BufPool pool;
        {
            fiber::http::ClientHttp2Exchange exchange(connection, pool);
            auto sent = co_await exchange.send_request_header(
                    {
                            .method = fiber::http::HttpMethod::Get,
                            .scheme = "http",
                            .authority = "localhost",
                            .path = "/h2c",
                    },
                    true);
            if (!sent) {
                result.err = sent.error();
            } else {
                auto header = co_await exchange.read_header();
                if (!header) {
                    result.err = header.error();
                } else {
                    result.status_code = (*header)->status_code;
                    auto body = co_await exchange.read_body(64);
                    if (body) {
                        result.body = chain_to_string(std::move(*body));
                    }
                }
            }
        }
        connection.shutdown();
        for (int i = 0; i < 2500 && !run_state->done.load(std::memory_order_acquire); ++i) {
            co_await fiber::async::sleep(2ms);
        }
        promise.set_value(std::move(result));
        co_return;
    });

    ClientResult result = future.get();
    EXPECT_EQ(result.err, fiber::common::IoErr::None);
    EXPECT_EQ(result.status_code, 200);
    EXPECT_EQ(result.body, "h2c-ok");

    running.stop_and_join();
    group.stop();
    group.join();
    client_group.stop();
    client_group.join();
}

TEST(Http2EndpointTest, ConfiguredIdleTimeoutClosesWithoutAnyRequest) {
    fiber::event::EventLoopGroup group(1);
    group.start();
    Http2Endpoint::Options options;
    options.allow_http1 = false;
    options.http2.read_timeout = std::chrono::milliseconds::max();
    options.http2.idle_timeout = 100ms;
    auto running = start_server(group, options);
    ASSERT_NE(running.server, nullptr);

    int fd = connect_to(running.port);
    ASSERT_GE(fd, 0);
    timeval timeout{.tv_sec = 2, .tv_usec = 0};
    ASSERT_EQ(::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)), 0);
    std::string preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    preface.append("\0\0\0\x04\0\0\0\0\0", 9);
    EXPECT_EQ(::send(fd, preface.data(), preface.size(), MSG_NOSIGNAL), static_cast<ssize_t>(preface.size()));
    const std::string received = recv_all(fd);
    std::string goaway(17, '\0');
    fiber::http::encode_http2_frame_header(reinterpret_cast<std::uint8_t *>(goaway.data()), 8,
                                           fiber::http::Http2FrameType::Goaway, 0, 0);
    EXPECT_NE(received.find(goaway), std::string::npos);
    char byte = 0;
    EXPECT_EQ(::recv(fd, &byte, 1, 0), 0);
    ::close(fd);

    running.stop_and_join();
    group.stop();
    group.join();
}

TEST(Http2EndpointTest, RejectsNegativeIdleTimeoutBeforeListening) {
    fiber::event::EventLoopGroup group(1);
    Server server(group.at(0), fiber::http::HttpHandler{});
    Http2Endpoint::Options options;
    options.address = fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0);
    options.http2.idle_timeout = -1ms;
    auto *endpoint = server.add_endpoint<Http2Endpoint>(options);
    ASSERT_NE(endpoint, nullptr);
    auto started = server.start();
    ASSERT_FALSE(started);
    EXPECT_EQ(started.error(), fiber::common::IoErr::Invalid);
    EXPECT_EQ(endpoint->local_addr().port(), 0);
    EXPECT_EQ(server.state(), Server::State::Created);
}

// An h2 session with no streams in flight is the HTTP/2 equivalent of an idle
// keep-alive connection: GOAWAY closes it out immediately, so shutdown does not
// wait on a client that is merely still connected.
TEST(Http2EndpointTest, DrainClosesAnIdleSession) {
    fiber::event::EventLoopGroup group(2);
    fiber::event::EventLoopGroup client_group(1);
    group.start();
    client_group.start();

    auto credential = make_credential();
    ASSERT_TRUE(credential);

    auto running = start_server(
            group,
            Http2Endpoint::Options{
                    .tls = tls_options(*credential),
                    .handler = [](fiber::http::HttpExchange &exchange) { return write_text(exchange, 200, "idle"); },
            });
    ASSERT_NE(running.server, nullptr);

    auto opened = std::make_shared<std::promise<void>>();
    auto opened_future = opened->get_future();
    std::promise<void> release;
    std::shared_future<void> release_future = release.get_future().share();

    std::promise<ClientResult> promise;
    auto client_future = promise.get_future();
    const std::uint16_t port = running.port;
    fiber::async::spawn(client_group.at(0), [&client_group, port, &promise, opened, release_future]() {
        return run_http2_client(&client_group.at(0), port, &promise, opened, release_future);
    });

    // Request done, client still connected and parked.
    ASSERT_EQ(opened_future.wait_for(10s), std::future_status::ready);

    running.server->stop();
    running.serve_done.get(); // completes without the client doing anything
    EXPECT_EQ(running.server->state(), Server::State::Stopped);

    release.set_value();
    ClientResult result = client_future.get();
    EXPECT_EQ(result.status_code, 200);
    EXPECT_EQ(result.body, "idle");

    group.stop();
    group.join();
    client_group.stop();
    client_group.join();
}

// A stream still in flight holds the session open: GOAWAY stops new streams,
// the running one finishes, and only then does the server reach Stopped.
TEST(Http2EndpointTest, DrainWaitsForAnInFlightStream) {
    fiber::event::EventLoopGroup group(2);
    fiber::event::EventLoopGroup client_group(1);
    group.start();
    client_group.start();

    auto credential = make_credential();
    ASSERT_TRUE(credential);

    std::promise<void> in_handler;
    auto in_handler_future = in_handler.get_future();
    std::atomic<bool> entered{false};
    std::atomic<bool> completed{false};

    auto running = start_server(
            group, Http2Endpoint::Options{
                           .tls = tls_options(*credential),
                           .handler = [&](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
                               if (!entered.exchange(true)) {
                                   in_handler.set_value();
                               }
                               // Still running when stop() lands.
                               co_await fiber::async::sleep(300ms);
                               co_await write_text(exchange, 200, "late-but-complete");
                               completed.store(true);
                               co_return;
                           },
                   });
    ASSERT_NE(running.server, nullptr);

    std::promise<ClientResult> promise;
    auto client_future = promise.get_future();
    const std::uint16_t port = running.port;
    fiber::async::spawn(client_group.at(0), [&client_group, port, &promise]() {
        return run_http2_client(&client_group.at(0), port, &promise);
    });

    ASSERT_EQ(in_handler_future.wait_for(10s), std::future_status::ready);
    running.server->stop();

    std::this_thread::sleep_for(100ms);
    EXPECT_NE(running.server->state(), Server::State::Stopped); // the stream still holds it

    ClientResult result = client_future.get();
    running.serve_done.get();

    EXPECT_TRUE(completed.load());
    EXPECT_EQ(result.status_code, 200);
    EXPECT_EQ(result.body, "late-but-complete");
    EXPECT_EQ(running.server->state(), Server::State::Stopped);

    group.stop();
    group.join();
    client_group.stop();
    client_group.join();
}

TEST(Http2EndpointTest, ConnectionsSpreadOverWorkerLoops) {
    fiber::event::EventLoopGroup accept_group(1);
    fiber::event::EventLoopGroup workers(2);
    fiber::event::EventLoopGroup client_group(1);
    accept_group.start();
    workers.start();
    client_group.start();

    auto credential = make_credential();
    ASSERT_TRUE(credential);

    std::mutex loops_mu;
    std::set<fiber::event::EventLoop *> seen;
    auto running = start_server(accept_group,
                                Http2Endpoint::Options{
                                        .tls = tls_options(*credential),
                                        .handler =
                                                [&](fiber::http::HttpExchange &exchange) {
                                                    {
                                                        std::lock_guard guard(loops_mu);
                                                        seen.insert(&fiber::event::EventLoop::current());
                                                    }
                                                    return write_text(exchange, 200, "ok");
                                                },
                                },
                                &workers);
    ASSERT_NE(running.server, nullptr);
    EXPECT_EQ(running.server->worker_count(), 2U);

    for (int i = 0; i < 2; ++i) {
        ClientResult result = http2_round_trip(client_group, running.port);
        EXPECT_EQ(result.err, fiber::common::IoErr::None);
        EXPECT_EQ(result.status_code, 200);
    }

    {
        std::lock_guard guard(loops_mu);
        EXPECT_EQ(seen.size(), 2U);
        for (fiber::event::EventLoop *loop: seen) {
            EXPECT_NE(loop, &accept_group.at(0));
        }
    }

    running.stop_and_join();
    accept_group.stop();
    accept_group.join();
    workers.stop();
    workers.join();
    client_group.stop();
    client_group.join();
}


TEST(Http2EndpointTest, DrainWaitsForPendingTlsHandshakeBeforeReleasingWorkers) {
    fiber::event::EventLoopGroup group(2);
    group.start();
    auto credential = make_credential();
    ASSERT_TRUE(credential);
    auto running = start_server(group, Http2Endpoint::Options{.tls = tls_options(*credential)}, &group);
    ASSERT_TRUE(running.server);
    int fd = connect_to(running.port);
    ASSERT_GE(fd, 0);
    // Give accept and the worker handoff time to reach the incomplete TLS read.
    std::this_thread::sleep_for(50ms);
    running.server->stop();
    EXPECT_EQ(running.serve_done.wait_for(100ms), std::future_status::timeout);
    ::close(fd);
    EXPECT_EQ(running.serve_done.wait_for(3s), std::future_status::ready);
    running.serve_done.get();
    EXPECT_EQ(running.server->state(), Server::State::Stopped);
    group.stop();
    group.join();
}

// Counts this process's open descriptors (minus the DIR's own fd).
int count_open_fds() {
    DIR *dir = ::opendir("/proc/self/fd");
    if (dir == nullptr) {
        return -1;
    }
    int count = 0;
    while (::readdir(dir) != nullptr) {
        ++count;
    }
    ::closedir(dir);
    return count - 1;
}

// Volume variant of the handshake drain race (§13-G of the rewrite design):
// fresh TLS sessions are established continuously while stop() lands
// off-loop, so handshakes permanently straddle the drain. Some complete into
// an already-draining worker and must be dropped at dispatch, some fail
// mid-read, some serve a full request. The invariants: a response that
// started always finishes, serve() still returns, and no descriptor
// outlives the drain.
TEST(Http2EndpointTest, ConcurrentTlsHandshakesAndStopReleaseEveryConnection) {
    fiber::event::EventLoopGroup group(2);
    fiber::event::EventLoopGroup client_group(2);
    group.start();
    client_group.start();

    auto credential = make_credential();
    ASSERT_TRUE(credential);

    constexpr std::string_view kBody = "h2-stress";
    Http2Endpoint::Options options{};
    options.tls = tls_options(*credential);
    options.handler = [](fiber::http::HttpExchange &exchange) { return write_text(exchange, 200, "h2-stress"); };

    // Warmup round: one full session so lazily-created global state (BoringSSL
    // et al.) exists before the descriptor baseline is taken.
    {
        auto warmup = start_server(group, options, &group);
        ASSERT_TRUE(warmup.server);
        ClientResult result = http2_round_trip(client_group, warmup.port);
        ASSERT_EQ(result.err, fiber::common::IoErr::None);
        ASSERT_EQ(result.status_code, 200);
        ASSERT_EQ(result.body, kBody);
        warmup.stop_and_join();
    }
    const int fd_baseline = count_open_fds();
    ASSERT_GE(fd_baseline, 0);
    int total_served = 0;

    for (int iteration = 0; iteration < 6; ++iteration) {
        auto running = start_server(group, options, &group);
        ASSERT_TRUE(running.server);
        const std::uint16_t port = running.port;

        std::atomic<bool> stopping{false};
        std::atomic<int> served{0};
        std::atomic<int> dropped{0};
        std::atomic<int> bad{0};
        std::atomic<int> remaining{6};
        std::promise<void> hammer_done;
        auto hammer_future = hammer_done.get_future();

        for (int i = 0; i < 6; ++i) {
            fiber::event::EventLoop &loop = client_group.at(static_cast<std::size_t>(i) % client_group.size());
            fiber::async::spawn(loop, [&]() -> DetachedTask {
                while (!stopping.load(std::memory_order_relaxed)) {
                    fiber::http::HttpClientTlsOptions tls;
                    tls.server_name = "localhost";
                    auto connection = std::make_shared<fiber::http::Http2ClientConnection>(loop);
                    auto connected = co_await connection->connect(
                            fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), port), 3s, tls);
                    if (!connected) {
                        break; // listener is gone: the server is stopping
                    }
                    auto state = std::make_shared<Http2RunState>();
                    fiber::async::spawn(loop,
                                        [connection, state] { return run_connection(connection.get(), state.get()); });

                    fiber::mem::BufPool pool;
                    {
                        fiber::http::ClientHttp2Exchange exchange(*connection, pool);
                        auto sent = co_await exchange.send_request_header(
                                {
                                        .method = fiber::http::HttpMethod::Get,
                                        .scheme = "https",
                                        .authority = "localhost",
                                        .path = "/stress",
                                },
                                true);
                        if (!sent) {
                            // GOAWAY beat the stream before it was accepted.
                            dropped.fetch_add(1, std::memory_order_relaxed);
                        } else {
                            auto header = co_await exchange.read_header();
                            if (!header) {
                                // Refused or reset before any response bytes.
                                dropped.fetch_add(1, std::memory_order_relaxed);
                            } else {
                                auto body = co_await exchange.read_body(64);
                                if (body) {
                                    std::string text = chain_to_string(std::move(*body));
                                    if ((*header)->status_code == 200 && std::string_view{text} == kBody) {
                                        served.fetch_add(1, std::memory_order_relaxed);
                                    } else {
                                        bad.fetch_add(1, std::memory_order_relaxed);
                                    }
                                } else {
                                    // Headers arrived, the body did not: the
                                    // response was cut short.
                                    bad.fetch_add(1, std::memory_order_relaxed);
                                }
                            }
                        }
                    }

                    connection->shutdown();
                    // Bounded close wait: a wedged session must fail the
                    // serve() deadline below instead of hanging the hammer.
                    for (int spin = 0; spin < 3000 && !state->done.load(std::memory_order_acquire); ++spin) {
                        co_await fiber::async::sleep(1ms);
                    }
                }
                if (remaining.fetch_sub(1) == 1) {
                    hammer_done.set_value();
                }
                co_return;
            });
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(10 + (8 * iteration)));
        running.server->stop(); // off the owner loop, racing handshakes
        stopping.store(true);
        ASSERT_EQ(hammer_future.wait_for(15s), std::future_status::ready);
        ASSERT_EQ(running.serve_done.wait_for(10s), std::future_status::ready);
        running.serve_done.get();
        EXPECT_EQ(running.server->state(), Server::State::Stopped);
        EXPECT_EQ(bad.load(), 0);
        EXPECT_GT(served.load() + dropped.load(), 0);
        total_served += served.load();
        std::this_thread::sleep_for(20ms);
        EXPECT_EQ(count_open_fds(), fd_baseline);
    }
    // Across the rounds the hammer genuinely exchanged traffic, so the
    // no-truncation check above was not vacuous.
    EXPECT_GT(total_served, 0);

    client_group.stop();
    client_group.join();
    group.stop();
    group.join();
}

// ---- streamed (no Content-Length) body through pipe_http_body ----

constexpr std::string_view kStreamedBody = "0123456789abcdefghijklmnopqrstuvwxyz0123";

// A body source whose payload and terminator arrive as separate reads, the
// shape an upstream delivers when its final chunked write lands in its own
// TCP segment. With an unbuffered pipe (low_water = 0) that turns the
// terminator into a terminal-only write on the sink.
class FixedBodySource {
public:
    explicit FixedBodySource(std::string_view body) : body_(body) {}

    fiber::async::Task<fiber::common::IoResult<fiber::mem::IoBufChain>>
    read_body(std::size_t /*max_bytes*/, std::chrono::milliseconds /*timeout*/) noexcept {
        fiber::mem::IoBufChain chunk;
        if (!served_body_) {
            served_body_ = true;
            fiber::mem::IoBuf data = fiber::mem::IoBuf::allocate(body_.size());
            if (!data) {
                co_return std::unexpected(fiber::common::IoErr::NoMem);
            }
            std::memcpy(data.writable_data(), body_.data(), body_.size());
            data.commit(body_.size());
            if (!chunk.append(std::move(data))) {
                co_return std::unexpected(fiber::common::IoErr::NoMem);
            }
            co_return chunk; // payload, not complete yet
        }
        if (!served_terminator_) {
            served_terminator_ = true;
            chunk.mark_complete(); // empty terminator
            co_return chunk;
        }
        co_return std::unexpected(fiber::common::IoErr::Invalid);
    }

    fiber::common::IoResult<void> abort(fiber::common::IoErr /*reason*/) noexcept { return {}; }

private:
    std::string_view body_;
    bool served_body_ = false;
    bool served_terminator_ = false;
};

// Like run_http2_client but reading a length-unknown body to its completion
// marker instead of one bounded read.
DetachedTask run_http2_streaming_client(fiber::event::EventLoop *loop, std::uint16_t port,
                                        std::promise<ClientResult> *promise) {
    ClientResult result;
    fiber::http::HttpClientTlsOptions tls;
    tls.server_name = "localhost";

    fiber::http::Http2ClientConnection connection(*loop);
    auto connected =
            co_await connection.connect(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), port), 5s, tls);
    if (!connected) {
        result.err = connected.error();
        promise->set_value(std::move(result));
        co_return;
    }

    auto run_state = std::make_shared<Http2RunState>();
    fiber::async::spawn(*loop, [conn = &connection, state = run_state.get()]() { return run_connection(conn, state); });

    fiber::mem::BufPool pool;
    {
        fiber::http::ClientHttp2Exchange exchange(connection, pool);
        auto sent = co_await exchange.send_request_header(
                {
                        .method = fiber::http::HttpMethod::Get,
                        .scheme = "https",
                        .authority = "localhost",
                        .path = "/streamed",
                },
                true);
        if (!sent) {
            result.err = sent.error();
        } else {
            auto header = co_await exchange.read_header();
            if (!header) {
                result.err = header.error();
            } else {
                result.status_code = (*header)->status_code;
                bool complete = false;
                while (result.err == fiber::common::IoErr::None && !complete) {
                    auto chunk = co_await exchange.read_body(static_cast<std::size_t>(64 * 1024));
                    if (!chunk) {
                        result.err = chunk.error();
                        break;
                    }
                    complete = chunk->complete();
                    result.body.append(chain_to_string(std::move(*chunk)));
                }
            }
        }
    }

    connection.shutdown();
    for (int i = 0; i < 2500 && !run_state->done.load(std::memory_order_acquire); ++i) {
        co_await fiber::async::sleep(2ms);
    }
    promise->set_value(std::move(result));
    co_return;
}

// An Auto (no Content-Length) response streamed through pipe_http_body in
// unbuffered mode: the source's empty terminator becomes a terminal-only
// write, whose success must consume the chain's completion marker — otherwise
// the pipe's completion-progress invariant reports Invalid and the proxy
// journal records a bogus write_response_body failure for a response the
// client in fact received intact.
TEST(Http2EndpointTest, StreamedAutoBodyThroughPipeCompletes) {
    fiber::event::EventLoopGroup group(1);
    fiber::event::EventLoopGroup client_group(1);
    group.start();
    client_group.start();

    auto credential = make_credential();
    ASSERT_TRUE(credential);

    std::promise<fiber::http::HttpBodyPipeResult> pipe_promise;
    auto pipe_future = pipe_promise.get_future();

    auto running = start_server(
            group, Http2Endpoint::Options{
                           .tls = tls_options(*credential),
                           .handler = [&pipe_promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
                               fiber::http::HttpHeaders headers(exchange.pool());
                               auto sent = co_await exchange.send_header({
                                       .kind = fiber::http::OutgoingHeaderKind::Final,
                                       .status_code = 200,
                                       .headers = &headers,
                                       .body = fiber::http::HttpBodySpec::Auto(),
                                       .end_stream = false,
                               });
                               if (!sent) {
                                   pipe_promise.set_value(std::unexpected(fiber::http::HttpBodyPipeError{
                                           .code = sent.error(), .phase = fiber::http::HttpBodyPipePhase::Validate}));
                                   co_return;
                               }
                               FixedBodySource source(kStreamedBody);
                               auto writer = fiber::http::make_http_response_writer(exchange);
                               auto piped = co_await fiber::http::pipe_http_body(
                                       fiber::http::make_http_body_pipe_reader(source),
                                       fiber::http::make_http_body_pipe_writer(writer),
                                       {.low_water = fiber::http::kUnbufferedBodyPipeLowWater});
                               pipe_promise.set_value(std::move(piped));
                               co_return;
                           },
                   });
    ASSERT_NE(running.server, nullptr);

    std::promise<ClientResult> promise;
    auto client_future = promise.get_future();
    const std::uint16_t port = running.port;
    fiber::async::spawn(client_group.at(0), [&client_group, port, &promise]() {
        return run_http2_streaming_client(&client_group.at(0), port, &promise);
    });

    ASSERT_EQ(client_future.wait_for(15s), std::future_status::ready);
    ClientResult result = client_future.get();
    EXPECT_EQ(result.err, fiber::common::IoErr::None);
    EXPECT_EQ(result.status_code, 200);
    EXPECT_EQ(result.body, kStreamedBody);

    ASSERT_EQ(pipe_future.wait_for(15s), std::future_status::ready);
    auto piped = pipe_future.get();
    ASSERT_TRUE(piped.has_value());
    EXPECT_EQ(piped->bytes_written, kStreamedBody.size());

    running.stop_and_join();
    group.stop();
    group.join();
    client_group.stop();
    client_group.join();
}

// ---- stateless ticket material: validation + full-stack resumption (09 §6) ----

std::vector<SSL_SESSION *> &stashed_sessions() {
    static std::vector<SSL_SESSION *> stash;
    return stash;
}

int stash_new_session(SSL * /*unused*/, SSL_SESSION *sess) noexcept {
    stashed_sessions().push_back(sess);
    return 1; // the stash took ownership
}

struct StashedSessionsGuard {
    ~StashedSessionsGuard() {
        for (SSL_SESSION *sess: stashed_sessions()) {
            SSL_SESSION_free(sess);
        }
        stashed_sessions().clear();
    }
};

HttpServerTlsTicketKey ticket_key(std::uint32_t id) {
    return HttpServerTlsTicketKey{
            .id = id,
            .key_hex = "00112233445566778899aabbccddeeff",
            .created_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  std::chrono::system_clock::now().time_since_epoch())
                                  .count() -
                          60'000,
    };
}

// A blocking BoringSSL client speaking raw HTTP/1.1 over the negotiated
// "http/1.1" ALPN — an independent oracle for the endpoint-assembled ticket
// service. resume_from banks a previously stashed session.
struct RawTlsHttpClient {
    SSL_CTX *ctx = nullptr;
    SSL *ssl = nullptr;
    int fd = -1;

    static bool make(bool collect_tickets, std::unique_ptr<RawTlsHttpClient> &out) {
        auto client = std::make_unique<RawTlsHttpClient>();
        client->ctx = SSL_CTX_new(TLS_client_method());
        if (client->ctx == nullptr) {
            return false;
        }
        SSL_CTX_set_verify(client->ctx, SSL_VERIFY_NONE, nullptr); // self-signed test credential
        if (collect_tickets) {
            SSL_CTX_set_session_cache_mode(client->ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
            SSL_CTX_sess_set_new_cb(client->ctx, &stash_new_session);
        }
        client->ssl = SSL_new(client->ctx);
        if (client->ssl == nullptr) {
            return false;
        }
        SSL_set_connect_state(client->ssl);
        // Split literals: \x08h would greedily parse as one hex escape.
        static const unsigned char kProtos[] = "\x08"
                                               "http/1.1";
        if (SSL_set_alpn_protos(client->ssl, kProtos, sizeof(kProtos) - 1) != 0) {
            return false;
        }
        out = std::move(client);
        return true;
    }

    ~RawTlsHttpClient() {
        if (ssl != nullptr) {
            SSL_free(ssl);
        }
        if (ctx != nullptr) {
            SSL_CTX_free(ctx);
        }
        if (fd >= 0) {
            ::close(fd);
        }
    }

    RawTlsHttpClient() = default;
    RawTlsHttpClient(const RawTlsHttpClient &) = delete;
    RawTlsHttpClient &operator=(const RawTlsHttpClient &) = delete;

    bool connect(std::uint16_t port) {
        fd = connect_to(port);
        if (fd < 0) {
            return false;
        }
        timeval timeout{.tv_sec = 5, .tv_usec = 0};
        (void) ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        SSL_set_bio(ssl, BIO_new_socket(fd, BIO_NOCLOSE), BIO_new_socket(fd, BIO_NOCLOSE));
        return SSL_do_handshake(ssl) == 1;
    }

    void resume_from(SSL_SESSION *session) const { (void) SSL_set_session(ssl, session); }

    [[nodiscard]] bool reused() const { return SSL_session_reused(ssl) == 1; }

    // GET with Connection: close; returns true when the 200 status line came
    // back. Any trailing NewSessionTicket rides the read path on the way.
    bool get_and_expect_ok() const {
        static const char kRequest[] = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        if (SSL_write(ssl, kRequest, static_cast<int>(sizeof(kRequest) - 1)) !=
            static_cast<int>(sizeof(kRequest) - 1)) {
            return false;
        }
        char buffer[2048];
        const int got = SSL_read(ssl, buffer, sizeof(buffer) - 1);
        return got > 0 && std::memcmp(buffer, "HTTP/1.1 200", 12) == 0;
    }
};

// Bad material refuses the start before anything binds (09 §6 validation).
TEST(Http2EndpointTest, RejectsBadTicketKeyMaterialBeforeListening) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    auto credential = make_credential();
    ASSERT_TRUE(credential);

    std::vector<std::vector<HttpServerTlsTicketKey>> bad_sets;
    HttpServerTlsTicketKey wrong_width = ticket_key(1);
    wrong_width.key_hex.pop_back(); // 31 chars
    bad_sets.push_back({wrong_width});
    HttpServerTlsTicketKey not_hex = ticket_key(1);
    not_hex.key_hex[0] = 'z';
    bad_sets.push_back({not_hex});
    bad_sets.push_back({ticket_key(1), ticket_key(1)}); // duplicate id
    bad_sets.push_back({ticket_key(1), ticket_key(2), ticket_key(3), ticket_key(4), ticket_key(5), ticket_key(6),
                        ticket_key(7), ticket_key(8), ticket_key(9)}); // one past the bound

    for (const auto &keys: bad_sets) {
        Server server(group.at(0), fiber::http::HttpHandler{});
        Http2Endpoint::Options options;
        options.address = fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0);
        options.tls = tls_options(*credential);
        options.tls.ticket_keys = keys;
        auto *endpoint = server.add_endpoint<Http2Endpoint>(options);
        ASSERT_NE(endpoint, nullptr);
        auto started = server.start();
        ASSERT_FALSE(started);
        EXPECT_EQ(started.error(), fiber::common::IoErr::Invalid);
    }

    // Valid material starts cleanly (via the serve-future helper — a bare
    // stop() would not wait out the state machine).
    Http2Endpoint::Options good_options;
    good_options.tls = tls_options(*credential);
    good_options.tls.ticket_keys = {ticket_key(1), ticket_key(2)};
    good_options.allow_http1 = true;
    good_options.handler = [](fiber::http::HttpExchange &exchange) { return write_text(exchange, 200, "ok"); };
    auto good = start_server(group, std::move(good_options));
    ASSERT_NE(good.server, nullptr);
    good.stop_and_join();

    group.stop();
    group.join();
}

// The full assembly over a real listener: options carry hex material, the
// endpoint builds the service, a BoringSSL client banks a ticket and — after
// the server is stopped and a NEW one started from the same material —
// resumes with it (stateless: the new process would hold no session state).
TEST(Http2EndpointTest, ServesResumableTicketsAcrossServerRestart) {
    StashedSessionsGuard stash_guard;
    fiber::event::EventLoopGroup group(1);
    group.start();

    auto credential = make_credential();
    ASSERT_TRUE(credential);

    const std::vector<HttpServerTlsTicketKey> keys = {ticket_key(4)};
    auto tls_with_tickets = tls_options(*credential);
    tls_with_tickets.ticket_keys = keys; // the shared material

    // Server A: the client completes a full handshake, banks the ticket, and
    // pulls one response over HTTP/1.1.
    auto first = start_server(
            group,
            Http2Endpoint::Options{
                    .tls = tls_with_tickets,
                    .allow_http1 = true,
                    .handler = [](fiber::http::HttpExchange &exchange) { return write_text(exchange, 200, "tickets"); },
            });
    ASSERT_NE(first.server, nullptr);

    std::unique_ptr<RawTlsHttpClient> collector;
    ASSERT_TRUE(RawTlsHttpClient::make(true, collector));
    ASSERT_TRUE(collector->connect(first.port));
    EXPECT_TRUE(collector->get_and_expect_ok());
    ASSERT_FALSE(stashed_sessions().empty()) << "the endpoint-minted ticket reached the client";
    SSL_SESSION *banked = stashed_sessions().back();
    collector.reset();

    first.stop_and_join();

    // Server B: a fresh process shape — same ticket material, nothing else
    // carried over. The client resumes and gets its response.
    auto second = start_server(
            group,
            Http2Endpoint::Options{
                    .tls = tls_with_tickets,
                    .allow_http1 = true,
                    .handler = [](fiber::http::HttpExchange &exchange) { return write_text(exchange, 200, "resumed"); },
            });
    ASSERT_NE(second.server, nullptr);

    std::unique_ptr<RawTlsHttpClient> resumer;
    ASSERT_TRUE(RawTlsHttpClient::make(false, resumer));
    resumer->resume_from(banked);
    ASSERT_TRUE(resumer->connect(second.port));
    EXPECT_TRUE(resumer->reused()) << "the restarted server resumed the stateless ticket";
    EXPECT_TRUE(resumer->get_and_expect_ok());
    resumer.reset();

    second.stop_and_join();
    group.stop();
    group.join();
}

TEST(Http2EndpointTest, ExposesConnectionAndTlsInfoForHttp1AndHttp2AndSessionResumption) {
    StashedSessionsGuard stash_guard;
    fiber::event::EventLoopGroup group(1);
    fiber::event::EventLoopGroup client_group(1);
    group.start();
    client_group.start();

    auto credential = make_credential();
    ASSERT_TRUE(credential);

    struct Observed {
        fiber::net::SocketAddress local_addr{};
        fiber::net::SocketAddress remote_addr{};
        std::uint64_t connection_id = 0;
        std::uint64_t connection_requests = 0;
        std::uint64_t stream_id = 0;
        fiber::http::HttpTransportKind transport = fiber::http::HttpTransportKind::Unknown;
        bool is_tls = false;
        std::string version_name;
        std::string cipher_name;
        std::string sni;
        std::string alpn;
        bool session_resumed = false;
        bool early_data = false;
        std::string scheme;
    };

    std::mutex mutex;
    std::vector<Observed> observed;
    auto tls_with_tickets = tls_options(*credential);
    tls_with_tickets.ticket_keys = {ticket_key(9)};

    auto running = start_server(
            group, Http2Endpoint::Options{
                           .tls = tls_with_tickets,
                           .allow_http1 = true,
                           .handler = [&](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
                               Observed item{};
                               item.local_addr = exchange.local_addr();
                               item.remote_addr = exchange.remote_addr();
                               item.connection_id = exchange.connection_id();
                               item.connection_requests = exchange.connection_requests();
                               item.stream_id = exchange.stream_id();
                               item.transport = exchange.connection_info().transport;
                               item.is_tls = exchange.is_tls();
                               item.scheme = std::string(exchange.scheme());
                               if (const auto *tls = exchange.tls_info(); tls != nullptr) {
                                   item.version_name = std::string(tls->version_name());
                                   item.cipher_name = std::string(tls->cipher_name());
                                   item.sni = std::string(tls->sni);
                                   item.alpn = std::string(tls->alpn);
                                   item.session_resumed = tls->session_resumed;
                                   item.early_data = tls->early_data_accepted;
                               }
                               co_await write_text(exchange, 200, "ok");
                               // Metadata must remain valid on HttpExchange even after response completion.
                               if (const auto *tls = exchange.tls_info(); tls != nullptr) {
                                   EXPECT_EQ(tls->sni, item.sni);
                                   EXPECT_EQ(tls->alpn, item.alpn);
                               }
                               {
                                   std::lock_guard<std::mutex> lock(mutex);
                                   observed.push_back(std::move(item));
                               }
                               co_return;
                           },
                   });
    ASSERT_NE(running.server, nullptr);

    // 1) HTTP/2 over TLS (ALPN "h2", SNI "localhost").
    ClientResult h2_result = http2_round_trip(client_group, running.port);
    EXPECT_EQ(h2_result.err, fiber::common::IoErr::None);
    EXPECT_EQ(h2_result.status_code, 200);

    // 2) HTTP/1.1 over TLS full handshake (ALPN "http/1.1", SNI "h1.example.test").
    std::unique_ptr<RawTlsHttpClient> full_client;
    ASSERT_TRUE(RawTlsHttpClient::make(true, full_client));
    ASSERT_EQ(1, SSL_set_tlsext_host_name(full_client->ssl, "h1.example.test"));
    ASSERT_TRUE(full_client->connect(running.port));
    EXPECT_FALSE(full_client->reused());
    EXPECT_TRUE(full_client->get_and_expect_ok());
    ASSERT_FALSE(stashed_sessions().empty());
    SSL_SESSION *banked = stashed_sessions().back();
    full_client.reset();

    // 3) HTTP/1.1 over TLS resumed handshake.
    std::unique_ptr<RawTlsHttpClient> resumed_client;
    ASSERT_TRUE(RawTlsHttpClient::make(false, resumed_client));
    ASSERT_EQ(1, SSL_set_tlsext_host_name(resumed_client->ssl, "h1.example.test"));
    resumed_client->resume_from(banked);
    ASSERT_TRUE(resumed_client->connect(running.port));
    EXPECT_TRUE(resumed_client->reused());
    EXPECT_TRUE(resumed_client->get_and_expect_ok());
    resumed_client.reset();

    running.stop_and_join();
    group.stop();
    group.join();
    client_group.stop();
    client_group.join();

    ASSERT_EQ(observed.size(), 3U);

    // HTTP/2 request
    EXPECT_EQ(observed[0].local_addr.ip(), fiber::net::IpAddress::loopback_v4());
    EXPECT_EQ(observed[0].local_addr.port(), running.port);
    EXPECT_GT(observed[0].connection_id, 0U);
    EXPECT_EQ(observed[0].connection_requests, 1U);
    EXPECT_EQ(observed[0].stream_id, 1U);
    EXPECT_EQ(observed[0].transport, fiber::http::HttpTransportKind::Tls);
    EXPECT_TRUE(observed[0].is_tls);
    EXPECT_EQ(observed[0].version_name, "TLSv1.3");
    EXPECT_FALSE(observed[0].cipher_name.empty());
    EXPECT_EQ(observed[0].sni, "localhost");
    EXPECT_EQ(observed[0].alpn, "h2");
    EXPECT_FALSE(observed[0].session_resumed);
    EXPECT_EQ(observed[0].scheme, "https");

    // HTTP/1.1 full TLS handshake
    EXPECT_EQ(observed[1].local_addr.port(), running.port);
    EXPECT_NE(observed[1].connection_id, observed[0].connection_id);
    EXPECT_EQ(observed[1].connection_requests, 1U);
    EXPECT_EQ(observed[1].stream_id, 0U);
    EXPECT_EQ(observed[1].transport, fiber::http::HttpTransportKind::Tls);
    EXPECT_TRUE(observed[1].is_tls);
    EXPECT_EQ(observed[1].version_name, "TLSv1.3");
    EXPECT_FALSE(observed[1].cipher_name.empty());
    EXPECT_EQ(observed[1].sni, "h1.example.test");
    EXPECT_EQ(observed[1].alpn, "http/1.1");
    EXPECT_FALSE(observed[1].session_resumed);
    EXPECT_TRUE(observed[1].scheme.empty());

    // HTTP/1.1 resumed TLS handshake
    EXPECT_NE(observed[2].connection_id, observed[1].connection_id);
    EXPECT_EQ(observed[2].connection_requests, 1U);
    EXPECT_EQ(observed[2].stream_id, 0U);
    EXPECT_EQ(observed[2].transport, fiber::http::HttpTransportKind::Tls);
    EXPECT_TRUE(observed[2].is_tls);
    EXPECT_EQ(observed[2].version_name, "TLSv1.3");
    EXPECT_EQ(observed[2].sni, "h1.example.test");
    EXPECT_EQ(observed[2].alpn, "http/1.1");
    EXPECT_TRUE(observed[2].session_resumed);
    EXPECT_TRUE(observed[2].scheme.empty());
}

} // namespace
