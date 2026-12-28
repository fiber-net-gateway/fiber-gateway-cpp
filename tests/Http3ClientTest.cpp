#include <chrono>
#include <cstddef>
#include <cstdlib>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include <gtest/gtest.h>

#include <fiber/async/Sleep.h>
#include <fiber/async/Spawn.h>
#include <fiber/async/TaskSelect.h>
#include <fiber/async/Timeout.h>
#include <fiber/async/WaitGroup.h>
#include <fiber/common/mem/BufPool.h>
#include <fiber/event/EventLoopGroup.h>
#include <fiber/http/ClientHttp3Exchange.h>
#include <fiber/http/Http3Client.h>
#include <fiber/http/Server.h>
#include <fiber/http/endpoint/Http3Endpoint.h>
#include <fiber/net/TlsCredential.h>
#include <fiber/net/TlsServerHandshakeConfig.h>
#include <fiber/net/TrustStore.h>
#include "QuicTestLoop.h"
#include "QuicTestTlsCertificate.h"

namespace {

using namespace std::chrono_literals;

struct ServerObservation {
    fiber::common::IoErr error = fiber::common::IoErr::None;
    fiber::http::HttpVersion version = fiber::http::HttpVersion::HTTP_0_9;
    std::string path;
    std::string host;
    std::string body;
    std::string trailer;
};

struct ClientObservation {
    fiber::common::IoErr error = fiber::common::IoErr::None;
    fiber::http::Http3ClientConnectPhase connect_phase = fiber::http::Http3ClientConnectPhase::ClientInit;
    int informational_status = 0;
    int status = 0;
    int head_status = 0;
    std::string body;
    std::string trailer;
    fiber::http::Http3RequestOutcome outcome = fiber::http::Http3RequestOutcome::NotSent;
    bool body_complete = false;
    bool head_body_complete = false;
    bool trailer_end_stream = false;
    std::uint32_t negotiated_quic_version = 0;
};

struct PartialClientObservation {
    fiber::common::IoErr error = fiber::common::IoErr::None;
    std::size_t first_written = 0;
    std::size_t total_written = 0;
    std::size_t write_calls = 0;
    int status = 0;
    std::string response_body;
    bool response_complete = false;
};

std::string chain_to_string(fiber::mem::IoBufChain chain) {
    std::string result;
    while (fiber::mem::IoBuf *buf = chain.first_readable()) {
        result.append(reinterpret_cast<const char *>(buf->readable_data()), buf->readable());
        chain.consume_and_compact(buf->readable());
    }
    return result;
}

fiber::async::Task<void> echo_handler(fiber::http::HttpExchange &exchange,
                                      std::shared_ptr<std::promise<ServerObservation>> promise) {
    ServerObservation observation{};
    observation.version = exchange.version();
    observation.path.assign(exchange.uri().path);
    observation.host.assign(exchange.request_headers().get("host"));
    if (observation.path == "/http3/head") {
        fiber::http::HttpHeaders headers(exchange.pool());
        headers.set("content-length", "17");
        (void) co_await exchange.send_header({
                .kind = fiber::http::OutgoingHeaderKind::Final,
                .status_code = 200,
                .headers = &headers,
                .body = fiber::http::HttpBodySpec::None(),
                .end_stream = true,
        });
        co_return;
    }
    for (;;) {
        auto chunk = co_await exchange.read_body(static_cast<std::size_t>(64 * 1024), 2s);
        if (!chunk) {
            observation.error = chunk.error();
            promise->set_value(std::move(observation));
            co_return;
        }
        const bool complete = chunk->complete();
        observation.body.append(chain_to_string(std::move(*chunk)));
        if (complete) {
            break;
        }
    }
    observation.trailer.assign(exchange.request_trailers().get("digest"));
    promise->set_value(observation);

    auto sent_informational = co_await exchange.send_header({
            .kind = fiber::http::OutgoingHeaderKind::Informational,
            .status_code = 103,
            .end_stream = false,
    });
    if (!sent_informational) {
        co_return;
    }
    fiber::http::HttpHeaders headers(exchange.pool());
    const std::string content_length = std::to_string(observation.body.size());
    headers.set("content-length", content_length);
    auto sent_head = co_await exchange.send_header({
            .kind = fiber::http::OutgoingHeaderKind::Final,
            .status_code = 200,
            .headers = &headers,
            .body = fiber::http::HttpBodySpec::ContentLength(observation.body.size()),
            .end_stream = observation.body.empty(),
    });
    if (!sent_head || observation.body.empty()) {
        co_return;
    }
    auto sent_body = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>(observation.body.data()),
                                                 observation.body.size(), false, 2s);
    if (!sent_body) {
        co_return;
    }
    fiber::http::HttpHeaders trailers(exchange.pool());
    trailers.set("digest", "test-trailer");
    (void) co_await exchange.send_header({
            .kind = fiber::http::OutgoingHeaderKind::Trailer,
            .headers = &trailers,
            .end_stream = true,
    });
}

fiber::async::DetachedTask run_client(fiber::quic::QuicUdpEndpoint *endpoint,
                                      const fiber::net::SocketAddress *server_addr, const std::string *cert_path,
                                      std::promise<ClientObservation> *promise, bool negotiate = false) {
    ClientObservation observation{};
    auto trust_store = fiber::net::TrustStore::create(fiber::net::TrustStoreOptions::from_file(*cert_path));
    if (!trust_store) {
        observation.error = trust_store.error();
        promise->set_value(std::move(observation));
        co_return;
    }
    fiber::http::Http3Client::Options client_options{};
    client_options.tls.trust_store = trust_store->get();
    client_options.tls.verify_peer = true;
    fiber::http::Http3Client client(*endpoint, client_options);

    auto endpoint_started = endpoint->start();
    if (!endpoint_started) {
        observation.error = endpoint_started.error();
        promise->set_value(std::move(observation));
        co_return;
    }

    fiber::http::Http3ClientConnectOptions connect_options{};
    connect_options.remote_addr = *server_addr;
    connect_options.server_name = "localhost";
    connect_options.handshake_timeout = 2s;
    // The slot lives on this frame: connect_negotiating reconstructs it per
    // attempt; a direct connect() uses it exactly once.
    std::optional<fiber::http::Http3ClientConnection> connection;
    if (negotiate) {
        auto negotiated =
                co_await fiber::http::Http3ClientConnection::connect_negotiating(connection, client, connect_options);
        if (!negotiated) {
            observation.error = negotiated.error().io_error;
            observation.connect_phase = negotiated.error().phase;
            promise->set_value(std::move(observation));
            co_return;
        }
    } else {
        connection.emplace(client, connect_options);
        auto connected = co_await connection->connect();
        if (!connected) {
            observation.error = connected.error().io_error;
            observation.connect_phase = connected.error().phase;
            promise->set_value(std::move(observation));
            co_return;
        }
    }
    if (!connection.has_value()) {
        observation.error = fiber::common::IoErr::Invalid;
        promise->set_value(std::move(observation));
        co_return;
    }
    observation.negotiated_quic_version = connection->quic().version();

    {
        fiber::mem::BufPool pool;
        fiber::http::HttpHeaders headers(pool);
        headers.set("content-length", "17");
        fiber::http::ClientHttp3Exchange exchange = connection->open_exchange(pool);
        fiber::http::Http3RequestHead head{
                .method = fiber::http::HttpMethod::Post,
                .scheme = "https",
                .authority = "localhost",
                .path = "/http3/echo",
                .headers = &headers,
        };
        auto sent_head = co_await exchange.send_request_header(head, false, 2s);
        if (!sent_head) {
            observation.error = sent_head.error();
        } else {
            constexpr std::string_view kBody = "http3-client-body";
            auto sent_body = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>(kBody.data()),
                                                         kBody.size(), false, 2s);
            if (!sent_body) {
                observation.error = sent_body.error();
            } else {
                fiber::http::HttpHeaders trailers(pool);
                trailers.set("digest", "request-trailer");
                auto sent_trailer = co_await exchange.write_trailer(trailers, 2s);
                if (!sent_trailer) {
                    observation.error = sent_trailer.error();
                }
            }
        }

        if (observation.error == fiber::common::IoErr::None) {
            for (;;) {
                auto response_head = co_await exchange.read_header(2s);
                if (!response_head || *response_head == nullptr) {
                    observation.error = response_head ? fiber::common::IoErr::Invalid : response_head.error();
                    break;
                }
                if ((*response_head)->kind == fiber::http::OutgoingHeaderKind::Informational) {
                    observation.informational_status = (*response_head)->status_code;
                    continue;
                }
                observation.status = (*response_head)->status_code;
                break;
            }
        }
        while (observation.error == fiber::common::IoErr::None && !observation.body_complete) {
            auto chunk = co_await exchange.read_body(static_cast<std::size_t>(64 * 1024), 2s);
            if (!chunk) {
                observation.error = chunk.error();
                break;
            }
            observation.body_complete = chunk->complete();
            observation.body.append(chain_to_string(std::move(*chunk)));
        }
        observation.outcome = exchange.outcome();
        if (observation.error == fiber::common::IoErr::None) {
            auto trailer = co_await exchange.read_header(2s);
            if (!trailer || *trailer == nullptr || (*trailer)->kind != fiber::http::OutgoingHeaderKind::Trailer) {
                observation.error = trailer ? fiber::common::IoErr::Invalid : trailer.error();
            } else {
                observation.trailer.assign((*trailer)->headers.get("digest"));
                observation.trailer_end_stream = (*trailer)->end_stream;
            }
        }

        fiber::http::ClientHttp3Exchange head_exchange = connection->open_exchange(pool);
        fiber::http::Http3RequestHead head_request{
                .method = fiber::http::HttpMethod::Head,
                .scheme = "https",
                .authority = "localhost",
                .path = "/http3/head",
        };
        auto sent_head_request = co_await head_exchange.send_request_header(head_request, true, 2s);
        if (!sent_head_request) {
            observation.error = sent_head_request.error();
        }
        if (observation.error == fiber::common::IoErr::None) {
            auto response_head = co_await head_exchange.read_header(2s);
            if (!response_head || *response_head == nullptr) {
                observation.error = response_head ? fiber::common::IoErr::Invalid : response_head.error();
            } else {
                observation.head_status = (*response_head)->status_code;
            }
        }
        if (observation.error == fiber::common::IoErr::None) {
            auto head_body = co_await head_exchange.read_body(static_cast<std::size_t>(64 * 1024), 2s);
            if (!head_body) {
                observation.error = head_body.error();
            } else {
                observation.head_body_complete = head_body->complete();
                if (head_body->readable_bytes() != 0) {
                    observation.error = fiber::common::IoErr::Invalid;
                }
            }
        }
    }

    connection->shutdown(fiber::http::Http3ErrorCode::NoError);
    // The endpoint's shutdown cuts the closing period short; the connection
    // object is then joined before this frame destroys it.
    co_await endpoint->shutdown();
    co_await connection->wait_closed();
    promise->set_value(std::move(observation));
}

fiber::async::DetachedTask run_nginx_client(fiber::quic::QuicUdpEndpoint *endpoint,
                                            const fiber::net::SocketAddress *server_addr,
                                            std::promise<ClientObservation> *promise) {
    ClientObservation observation{};
    fiber::http::Http3Client::Options client_options{};
    client_options.tls.verify_peer = false;
    fiber::http::Http3Client client(*endpoint, client_options);

    auto endpoint_started = endpoint->start();
    if (!endpoint_started) {
        observation.error = endpoint_started.error();
        promise->set_value(std::move(observation));
        co_return;
    }

    fiber::http::Http3ClientConnectOptions connect_options{};
    connect_options.remote_addr = *server_addr;
    connect_options.server_name = "localhost";
    connect_options.handshake_timeout = 2s;
    connect_options.allow_insecure = true;
    fiber::http::Http3ClientConnection connection(client, connect_options);
    auto connected = co_await connection.connect();
    if (!connected) {
        observation.error = connected.error().io_error;
        observation.connect_phase = connected.error().phase;
        promise->set_value(std::move(observation));
        co_return;
    }

    {
        fiber::mem::BufPool pool;
        fiber::http::ClientHttp3Exchange exchange = connection.open_exchange(pool);
        fiber::http::Http3RequestHead head{
                .method = fiber::http::HttpMethod::Get,
                .scheme = "https",
                .authority = "localhost",
                .path = "/",
        };
        auto sent_head = co_await exchange.send_request_header(head, true, 2s);
        if (!sent_head) {
            observation.error = sent_head.error();
        }
        if (observation.error == fiber::common::IoErr::None) {
            auto response_head = co_await exchange.read_header(2s);
            if (!response_head || *response_head == nullptr) {
                observation.error = response_head ? fiber::common::IoErr::Invalid : response_head.error();
            } else {
                observation.status = (*response_head)->status_code;
            }
        }
        while (observation.error == fiber::common::IoErr::None && !observation.body_complete) {
            auto chunk = co_await exchange.read_body(static_cast<std::size_t>(64 * 1024), 2s);
            if (!chunk) {
                observation.error = chunk.error();
                break;
            }
            observation.body_complete = chunk->complete();
            observation.body.append(chain_to_string(std::move(*chunk)));
        }
        observation.outcome = exchange.outcome();
    }

    connection.shutdown(fiber::http::Http3ErrorCode::NoError);
    // The endpoint's shutdown cuts the closing period short; the connection
    // object is then joined before this frame destroys it.
    co_await endpoint->shutdown();
    co_await connection.wait_closed();
    promise->set_value(std::move(observation));
}

fiber::async::DetachedTask run_partial_client(fiber::quic::QuicUdpEndpoint *endpoint,
                                              const fiber::net::SocketAddress *server_addr,
                                              const std::string *cert_path,
                                              std::promise<PartialClientObservation> *promise) {
    PartialClientObservation observation{};
    auto trust_store = fiber::net::TrustStore::create(fiber::net::TrustStoreOptions::from_file(*cert_path));
    if (!trust_store) {
        observation.error = trust_store.error();
        promise->set_value(std::move(observation));
        co_return;
    }
    fiber::http::Http3Client::Options client_options{};
    client_options.tls.trust_store = trust_store->get();
    client_options.tls.verify_peer = true;
    fiber::http::Http3Client client(*endpoint, client_options);

    auto endpoint_started = endpoint->start();
    if (!endpoint_started) {
        observation.error = endpoint_started.error();
        promise->set_value(std::move(observation));
        co_return;
    }

    fiber::http::Http3ClientConnectOptions connect_options{};
    connect_options.remote_addr = *server_addr;
    connect_options.server_name = "localhost";
    connect_options.handshake_timeout = 2s;
    fiber::http::Http3ClientConnection connection(client, connect_options);
    auto connected = co_await connection.connect();
    if (!connected) {
        observation.error = connected.error().io_error;
        promise->set_value(std::move(observation));
        co_return;
    }

    {
        constexpr std::size_t kBodySize = 2048;
        std::string body(kBodySize, '\0');
        for (std::size_t i = 0; i < body.size(); ++i) {
            body[i] = static_cast<char>('a' + (i % 26));
        }

        fiber::mem::BufPool pool;
        fiber::http::HttpHeaders headers(pool);
        const std::string content_length = std::to_string(body.size());
        headers.set("content-length", content_length);
        fiber::http::ClientHttp3Exchange exchange = connection.open_exchange(pool);
        fiber::http::Http3RequestHead head{
                .method = fiber::http::HttpMethod::Post,
                .scheme = "https",
                .authority = "localhost",
                .path = "/http3/partial",
                .headers = &headers,
        };
        auto sent_head = co_await exchange.send_request_header(head, false, 2s);
        if (!sent_head) {
            observation.error = sent_head.error();
        } else {
            const auto *data = reinterpret_cast<const std::uint8_t *>(body.data());
            std::size_t remaining = body.size();
            while (remaining != 0) {
                auto written = co_await exchange.write(data + observation.total_written, remaining, true, 2s);
                ++observation.write_calls;
                if (!written) {
                    observation.error = written.error();
                    break;
                }
                if (observation.write_calls == 1) {
                    observation.first_written = *written;
                }
                observation.total_written += *written;
                remaining -= *written;
            }
        }

        while (observation.error == fiber::common::IoErr::None && observation.status == 0) {
            auto response_head = co_await exchange.read_header(2s);
            if (!response_head || *response_head == nullptr) {
                observation.error = response_head ? fiber::common::IoErr::Invalid : response_head.error();
                break;
            }
            if ((*response_head)->kind == fiber::http::OutgoingHeaderKind::Final) {
                observation.status = (*response_head)->status_code;
            }
        }
        while (observation.error == fiber::common::IoErr::None && !observation.response_complete) {
            auto chunk = co_await exchange.read_body(static_cast<std::size_t>(64 * 1024), 2s);
            if (!chunk) {
                observation.error = chunk.error();
                break;
            }
            observation.response_complete = chunk->complete();
            observation.response_body.append(chain_to_string(std::move(*chunk)));
        }
    }

    connection.shutdown(fiber::http::Http3ErrorCode::NoError);
    // The endpoint's shutdown cuts the closing period short; the connection
    // object is then joined before this frame destroys it.
    co_await endpoint->shutdown();
    co_await connection.wait_closed();
    promise->set_value(std::move(observation));
}

} // namespace

namespace {

enum class ConnectInterruption { Cancel, Closing, Draining };

void check_interrupted_connect(ConnectInterruption interruption) {
    fiber::event::EventLoopGroup group(1);
    group.start();
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    // Bound but never started: Initial packets have a destination, but no
    // peer can complete the handshake or reset the connection.
    fiber::test::QuicTestEndpoint silent_peer(group.at(0));
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        EXPECT_TRUE(endpoint.get().start());
        fiber::http::Http3Client::Options options{};
        options.tls.verify_peer = false;
        fiber::http::Http3Client client(endpoint.get(), options);
        fiber::http::Http3ClientConnectOptions target{};
        target.remote_addr = silent_peer.get().local_addr();
        target.allow_insecure = true;
        target.handshake_timeout = 2s;
        {
            fiber::http::Http3ClientConnection connection(client, target);
            fiber::async::WaitGroup injector;
            injector.add();
            fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
                co_await fiber::async::sleep(1ms);
                EXPECT_TRUE(connection.quic().attached_to_endpoint());
                if (interruption == ConnectInterruption::Closing) {
                    connection.quic().close(fiber::quic::QuicErrorCode::InternalError);
                } else if (interruption == ConnectInterruption::Draining) {
                    connection.quic().begin_draining();
                }
                injector.done();
            });
            auto result =
                    co_await fiber::async::timeout_for([&]() { return connection.connect().select(); },
                                                       interruption == ConnectInterruption::Cancel ? 20ms : 500ms);
            if (interruption == ConnectInterruption::Cancel) {
                EXPECT_FALSE(result);
                if (!result) {
                    EXPECT_EQ(result.error(), fiber::common::IoErr::TimedOut);
                }
                EXPECT_NE(connection.state(), fiber::http::Http3ConnectionState::Prepared);
            } else {
                // The error must return without spending the default ~3 s
                // closing period. It must also leave the object detached.
                EXPECT_TRUE(result);
                if (result) {
                    EXPECT_FALSE(*result);
                    EXPECT_FALSE(connection.quic().attached_to_endpoint());
                }
            }
            co_await injector.join();
            // Canceled connect initiates closure itself; no explicit shutdown
            // should be needed before joining and destroying the connection.
            auto closed =
                    co_await fiber::async::timeout_for([&]() { return connection.wait_closed().select(); }, 500ms);
            EXPECT_TRUE(closed);
            if (!closed) {
                // Keep failures diagnostic instead of destroying attached storage.
                connection.shutdown();
                connection.quic().arm_close_timer_immediate();
                co_await connection.wait_closed();
            }
            EXPECT_FALSE(connection.quic().attached_to_endpoint());
            EXPECT_EQ(connection.quic().ref_count(), 1U);
            EXPECT_EQ(endpoint.get().active_connection_count(), 0U);
        }
        co_await endpoint.get().shutdown();
        done.set_value();
    });
    ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
    group.stop();
    group.join();
}

} // namespace

TEST(Http3ClientTest, CanceledConnectClosesAndDetaches) { check_interrupted_connect(ConnectInterruption::Cancel); }

TEST(Http3ClientTest, FailedConnectAcceleratesClosing) { check_interrupted_connect(ConnectInterruption::Closing); }

TEST(Http3ClientTest, FailedConnectAcceleratesDraining) { check_interrupted_connect(ConnectInterruption::Draining); }

namespace {

enum class ConnectRejection { EndpointNotInitialized, EndpointNotStarted };

// A connect() refused before the connection ever attaches ends in the same
// place as one that failed on the wire: Closed, detached, destructible.
void check_rejected_connect(ConnectRejection rejection) {
    fiber::event::EventLoopGroup group(1);
    group.start();
    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    if (rejection == ConnectRejection::EndpointNotStarted) {
        fiber::quic::QuicUdpEndpoint::EndpointOptions endpoint_options{};
        endpoint_options.bind_addr = {fiber::net::IpAddress::loopback_v4(), 0};
        ASSERT_TRUE(endpoint.init(endpoint_options));
    }
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        fiber::http::Http3Client::Options options{};
        options.tls.verify_peer = false;
        fiber::http::Http3Client client(endpoint, options);
        fiber::http::Http3ClientConnectOptions target{};
        target.remote_addr = {fiber::net::IpAddress::loopback_v4(), 4433};
        target.allow_insecure = true;
        {
            fiber::http::Http3ClientConnection connection(client, target);
            auto result = co_await connection.connect();
            EXPECT_FALSE(result);
            if (!result) {
                EXPECT_EQ(result.error().phase, fiber::http::Http3ClientConnectPhase::Quic);
                EXPECT_EQ(result.error().io_error, fiber::common::IoErr::Invalid);
                EXPECT_EQ(result.error().quic_error.phase, rejection == ConnectRejection::EndpointNotInitialized
                                                                   ? fiber::quic::QuicConnectPhase::Connection
                                                                   : fiber::quic::QuicConnectPhase::Endpoint);
            }
            EXPECT_EQ(connection.state(), fiber::http::Http3ConnectionState::Closed);
            EXPECT_EQ(connection.quic().state(), fiber::quic::QuicConnectionState::Closed);
            EXPECT_FALSE(connection.quic().attached_to_endpoint());
            EXPECT_EQ(endpoint.active_connection_count(), 0U);
            // A repeat call is refused without disturbing the closed object.
            auto again = co_await connection.connect();
            EXPECT_FALSE(again);
            if (!again) {
                EXPECT_EQ(again.error().phase, fiber::http::Http3ClientConnectPhase::ClientInit);
                EXPECT_EQ(again.error().io_error, fiber::common::IoErr::Already);
            }
            co_await connection.wait_closed();
        }
        co_await endpoint.shutdown();
        done.set_value();
    });
    ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
    group.stop();
    group.join();
}

} // namespace

TEST(Http3ClientTest, RejectedConnectOnUninitializedEndpointClosesConnection) {
    check_rejected_connect(ConnectRejection::EndpointNotInitialized);
}

TEST(Http3ClientTest, RejectedConnectOnUnstartedEndpointClosesConnection) {
    check_rejected_connect(ConnectRejection::EndpointNotStarted);
}

TEST(Http3ClientTest, NegotiatesV1FallbackWhenServerIsV1Only) {
    // feature/quic_v2.md CS4/C1: connect_negotiating() now starts at the
    // OLDEST preference (v1) — a v1-only server completes it directly in a
    // single attempt; the Version Negotiation fallback stays armed for
    // servers that refuse v1.
    fiber::test::QuicTestTlsFile cert("h3-client-cert", fiber::test::kQuicTestCertificatePem);
    fiber::test::QuicTestTlsFile key("h3-client-key", fiber::test::kQuicTestPrivateKeyPem);
    ASSERT_TRUE(cert.valid());
    ASSERT_TRUE(key.valid());

    fiber::event::EventLoopGroup group(1);
    group.start();

    auto server_promise = std::make_shared<std::promise<ServerObservation>>();
    auto server_future = server_promise->get_future();
    fiber::net::TlsCredentialOptions credential_options{};
    credential_options.certificate_chain = fiber::net::TlsPemSource::from_file(cert.path());
    credential_options.private_key = fiber::net::TlsPemSource::from_file(key.path());
    auto credential = fiber::net::TlsCredential::create(credential_options);
    ASSERT_TRUE(credential);
    fiber::http::Http3Endpoint::Options server_options{};
    server_options.tls.configure_callback = &fiber::net::configure_tls_with_credential;
    server_options.tls.configure_ctx = &*credential;
    server_options.http3.quic_supported_versions = {fiber::quic::kQuicVersion1};
    server_options.http3.quic_supported_version_count = 1;

    fiber::http::HttpHandler handler = [server_promise](fiber::http::HttpExchange &exchange) {
        return echo_handler(exchange, server_promise);
    };
    fiber::http::Server server(group.at(0), std::move(handler));
    server_options.address = {fiber::net::IpAddress::loopback_v4(), 0};
    auto *server_endpoint = server.add_endpoint<fiber::http::Http3Endpoint>(std::move(server_options));
    ASSERT_TRUE(server.start());
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask { co_await server.serve(); });

    fiber::quic::QuicUdpEndpoint client_endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::EndpointOptions endpoint_options{};
    endpoint_options.bind_addr = {fiber::net::IpAddress::loopback_v4(), 0};
    ASSERT_TRUE(client_endpoint.init(endpoint_options));

    std::promise<ClientObservation> client_promise;
    auto client_future = client_promise.get_future();
    const fiber::net::SocketAddress server_addr = server_endpoint->local_addr();
    const std::string &cert_path = cert.path();
    fiber::async::spawn(group.at(0), [&]() {
        return run_client(&client_endpoint, &server_addr, &cert_path, &client_promise, /*negotiate=*/true);
    });

    ASSERT_EQ(client_future.wait_for(5s), std::future_status::ready);
    ASSERT_EQ(server_future.wait_for(5s), std::future_status::ready);
    ClientObservation client = client_future.get();
    ServerObservation observed = server_future.get();

    EXPECT_EQ(client.error, fiber::common::IoErr::None);
    EXPECT_EQ(client.negotiated_quic_version, fiber::quic::kQuicVersion1);
    EXPECT_EQ(client.status, 200);
    EXPECT_EQ(client.body, "http3-client-body");
    EXPECT_EQ(observed.error, fiber::common::IoErr::None);
    EXPECT_FALSE(client.body.empty());

    std::promise<void> close_promise;
    auto close_future = close_promise.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        co_await server.stop_and_wait();
        close_promise.set_value();
        co_return;
    });
    close_future.get();
    group.stop();
    group.join();
}

TEST(Http3ClientTest, RoundTripsStreamingRequestAndResponse) {
    fiber::test::QuicTestTlsFile cert("h3-client-cert", fiber::test::kQuicTestCertificatePem);
    fiber::test::QuicTestTlsFile key("h3-client-key", fiber::test::kQuicTestPrivateKeyPem);
    ASSERT_TRUE(cert.valid());
    ASSERT_TRUE(key.valid());

    fiber::event::EventLoopGroup group(1);
    group.start();

    auto server_promise = std::make_shared<std::promise<ServerObservation>>();
    auto server_future = server_promise->get_future();
    fiber::net::TlsCredentialOptions credential_options{};
    credential_options.certificate_chain = fiber::net::TlsPemSource::from_file(cert.path());
    credential_options.private_key = fiber::net::TlsPemSource::from_file(key.path());
    auto credential = fiber::net::TlsCredential::create(credential_options);
    ASSERT_TRUE(credential);
    fiber::http::Http3Endpoint::Options server_options{};
    server_options.tls.configure_callback = &fiber::net::configure_tls_with_credential;
    server_options.tls.configure_ctx = &*credential;

    fiber::http::HttpHandler handler = [server_promise](fiber::http::HttpExchange &exchange) {
        return echo_handler(exchange, server_promise);
    };
    fiber::http::Server server(group.at(0), std::move(handler));
    server_options.address = {fiber::net::IpAddress::loopback_v4(), 0};
    auto *server_endpoint = server.add_endpoint<fiber::http::Http3Endpoint>(std::move(server_options));
    ASSERT_TRUE(server.start());
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask { co_await server.serve(); });

    fiber::quic::QuicUdpEndpoint client_endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::EndpointOptions endpoint_options{};
    endpoint_options.bind_addr = {fiber::net::IpAddress::loopback_v4(), 0};
    ASSERT_TRUE(client_endpoint.init(endpoint_options));

    std::promise<ClientObservation> client_promise;
    auto client_future = client_promise.get_future();
    const fiber::net::SocketAddress server_addr = server_endpoint->local_addr();
    const std::string &cert_path = cert.path();
    fiber::async::spawn(group.at(0),
                        [&]() { return run_client(&client_endpoint, &server_addr, &cert_path, &client_promise); });

    ASSERT_EQ(client_future.wait_for(5s), std::future_status::ready);
    ASSERT_EQ(server_future.wait_for(5s), std::future_status::ready);
    ClientObservation client = client_future.get();
    ServerObservation observed = server_future.get();

    EXPECT_EQ(client.error, fiber::common::IoErr::None);
    // C1/C4 (feature/quic_v2.md §11.1): the default v1 first flight carries
    // Available=[v2, v1] and the dual server switches it — HTTP/3 runs over
    // v2 with no extra round trip and no reconnect.
    EXPECT_EQ(client.negotiated_quic_version, fiber::quic::kQuicVersion2);
    EXPECT_EQ(client.informational_status, 103);
    EXPECT_EQ(client.status, 200);
    EXPECT_EQ(client.head_status, 200);
    EXPECT_EQ(client.body, "http3-client-body");
    EXPECT_EQ(client.trailer, "test-trailer");
    EXPECT_TRUE(client.body_complete);
    EXPECT_TRUE(client.head_body_complete);
    EXPECT_TRUE(client.trailer_end_stream);
    EXPECT_EQ(client.outcome, fiber::http::Http3RequestOutcome::Complete);

    EXPECT_EQ(observed.error, fiber::common::IoErr::None);
    EXPECT_EQ(observed.version, fiber::http::HttpVersion::HTTP_3_0);
    EXPECT_EQ(observed.path, "/http3/echo");
    EXPECT_EQ(observed.host, "localhost");
    EXPECT_EQ(observed.body, "http3-client-body");
    EXPECT_EQ(observed.trailer, "request-trailer");

    std::promise<void> close_promise;
    auto close_future = close_promise.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        co_await server.stop_and_wait();
        close_promise.set_value();
        co_return;
    });
    close_future.get();
    group.stop();
    group.join();
}

TEST(Http3ClientTest, PartialWriteContinuesDataFrameWithoutRepeatingHeader) {
    fiber::test::QuicTestTlsFile cert("h3-client-partial-cert", fiber::test::kQuicTestCertificatePem);
    fiber::test::QuicTestTlsFile key("h3-client-partial-key", fiber::test::kQuicTestPrivateKeyPem);
    ASSERT_TRUE(cert.valid());
    ASSERT_TRUE(key.valid());

    fiber::event::EventLoopGroup group(1);
    group.start();

    auto server_promise = std::make_shared<std::promise<ServerObservation>>();
    auto server_future = server_promise->get_future();
    fiber::net::TlsCredentialOptions credential_options{};
    credential_options.certificate_chain = fiber::net::TlsPemSource::from_file(cert.path());
    credential_options.private_key = fiber::net::TlsPemSource::from_file(key.path());
    auto credential = fiber::net::TlsCredential::create(credential_options);
    ASSERT_TRUE(credential);
    fiber::http::Http3Endpoint::Options server_options{};
    server_options.tls.configure_callback = &fiber::net::configure_tls_with_credential;
    server_options.tls.configure_ctx = &*credential;

    server_options.http3.recv_flow.stream_buffer_limit = 128;
    server_options.http3.recv_flow.stream_low_water = 64;
    fiber::http::HttpHandler handler = [server_promise](fiber::http::HttpExchange &exchange) {
        return echo_handler(exchange, server_promise);
    };
    fiber::http::Server server(group.at(0), std::move(handler));
    server_options.address = {fiber::net::IpAddress::loopback_v4(), 0};
    auto *server_endpoint = server.add_endpoint<fiber::http::Http3Endpoint>(std::move(server_options));
    ASSERT_TRUE(server.start());
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask { co_await server.serve(); });

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::EndpointOptions endpoint_options{};
    endpoint_options.bind_addr = {fiber::net::IpAddress::loopback_v4(), 0};
    ASSERT_TRUE(endpoint.init(endpoint_options));
    std::promise<PartialClientObservation> client_promise;
    auto client_future = client_promise.get_future();
    const fiber::net::SocketAddress server_addr = server_endpoint->local_addr();
    const std::string &cert_path = cert.path();
    fiber::async::spawn(group.at(0),
                        [&]() { return run_partial_client(&endpoint, &server_addr, &cert_path, &client_promise); });

    ASSERT_EQ(client_future.wait_for(5s), std::future_status::ready);
    PartialClientObservation client_observation = client_future.get();
    ASSERT_EQ(server_future.wait_for(5s), std::future_status::ready);
    ServerObservation server_observation = server_future.get();

    EXPECT_EQ(client_observation.error, fiber::common::IoErr::None);
    EXPECT_GT(client_observation.first_written, 0U);
    EXPECT_LT(client_observation.first_written, 2048U);
    EXPECT_EQ(client_observation.total_written, 2048U);
    EXPECT_GT(client_observation.write_calls, 1U);
    EXPECT_EQ(client_observation.status, 200);
    EXPECT_TRUE(client_observation.response_complete);
    EXPECT_EQ(client_observation.response_body.size(), 2048U);

    EXPECT_EQ(server_observation.error, fiber::common::IoErr::None);
    EXPECT_EQ(server_observation.path, "/http3/partial");
    EXPECT_EQ(server_observation.body.size(), 2048U);
    EXPECT_EQ(server_observation.body, client_observation.response_body);

    std::promise<void> close_promise;
    auto close_future = close_promise.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        co_await server.stop_and_wait();
        close_promise.set_value();
        co_return;
    });
    close_future.get();
    group.stop();
    group.join();
}

TEST(Http3ClientTest, NginxInterop) {
    const char *port_text = std::getenv("FIBER_HTTP3_NGINX_PORT");
    if (port_text == nullptr || port_text[0] == '\0') {
        GTEST_SKIP() << "set FIBER_HTTP3_NGINX_PORT for repository Nginx interoperability";
    }
    char *end = nullptr;
    const unsigned long port = std::strtoul(port_text, &end, 10);
    ASSERT_NE(end, port_text);
    ASSERT_EQ(*end, '\0');
    ASSERT_GT(port, 0U);
    ASSERT_LE(port, 65535U);

    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::EndpointOptions endpoint_options{};
    endpoint_options.bind_addr = {fiber::net::IpAddress::loopback_v4(), 0};
    ASSERT_TRUE(endpoint.init(endpoint_options));

    std::promise<ClientObservation> promise;
    auto future = promise.get_future();
    const fiber::net::SocketAddress server_addr{fiber::net::IpAddress::loopback_v4(), static_cast<std::uint16_t>(port)};
    fiber::async::spawn(group.at(0), [&]() { return run_nginx_client(&endpoint, &server_addr, &promise); });

    ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
    ClientObservation observed = future.get();
    EXPECT_EQ(observed.error, fiber::common::IoErr::None);
    EXPECT_EQ(observed.status, 200);
    EXPECT_EQ(observed.body, "nginx debug backend is running\n");
    EXPECT_TRUE(observed.body_complete);
    EXPECT_EQ(observed.outcome, fiber::http::Http3RequestOutcome::Complete);

    group.stop();
    group.join();
}

TEST(Http3ClientTest, ServerAddViewUppercaseHeaderEncodesLowercaseOnWire) {
    fiber::test::QuicTestTlsFile cert("h3-addview-cert", fiber::test::kQuicTestCertificatePem);
    fiber::test::QuicTestTlsFile key("h3-addview-key", fiber::test::kQuicTestPrivateKeyPem);
    ASSERT_TRUE(cert.valid());
    ASSERT_TRUE(key.valid());

    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::net::TlsCredentialOptions credential_options{};
    credential_options.certificate_chain = fiber::net::TlsPemSource::from_file(cert.path());
    credential_options.private_key = fiber::net::TlsPemSource::from_file(key.path());
    auto credential = fiber::net::TlsCredential::create(credential_options);
    ASSERT_TRUE(credential);

    fiber::http::Http3Endpoint::Options server_options{};
    server_options.tls.configure_callback = &fiber::net::configure_tls_with_credential;
    server_options.tls.configure_ctx = &*credential;
    server_options.address = {fiber::net::IpAddress::loopback_v4(), 0};

    fiber::http::HttpHandler handler = [](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
        fiber::http::HttpHeaders resp_headers(exchange.pool());
        if (resp_headers.add_view("X-Custom", "1") == nullptr) {
            co_return;
        }
        (void) co_await exchange.send_header({
                .kind = fiber::http::OutgoingHeaderKind::Final,
                .status_code = 200,
                .headers = &resp_headers,
                .body = fiber::http::HttpBodySpec::ContentLength(0),
                .end_stream = true,
        });
    };

    fiber::http::Server server(group.at(0), std::move(handler));
    auto *server_endpoint = server.add_endpoint<fiber::http::Http3Endpoint>(std::move(server_options));
    ASSERT_TRUE(server.start());
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask { co_await server.serve(); });

    fiber::quic::QuicUdpEndpoint client_endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::EndpointOptions endpoint_options{};
    endpoint_options.bind_addr = {fiber::net::IpAddress::loopback_v4(), 0};
    ASSERT_TRUE(client_endpoint.init(endpoint_options));

    struct Result {
        fiber::common::IoErr error = fiber::common::IoErr::None;
        int status = 0;
        std::string custom_value;
    };
    std::promise<Result> promise;
    auto future = promise.get_future();
    const fiber::net::SocketAddress server_addr = server_endpoint->local_addr();
    const std::string &cert_path = cert.path();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        Result res{};
        auto trust_store = fiber::net::TrustStore::create(fiber::net::TrustStoreOptions::from_file(cert_path));
        if (!trust_store) {
            res.error = trust_store.error();
            promise.set_value(std::move(res));
            co_return;
        }
        fiber::http::Http3Client::Options client_options{};
        client_options.tls.trust_store = trust_store->get();
        client_options.tls.verify_peer = true;
        fiber::http::Http3Client client(client_endpoint, client_options);

        auto started = client_endpoint.start();
        if (!started) {
            res.error = started.error();
            promise.set_value(std::move(res));
            co_return;
        }
        fiber::http::Http3ClientConnectOptions connect_options{};
        connect_options.remote_addr = server_addr;
        connect_options.server_name = "localhost";
        connect_options.handshake_timeout = 2s;
        std::optional<fiber::http::Http3ClientConnection> conn;
        conn.emplace(client, connect_options);
        auto connected = co_await conn->connect();
        if (!connected) {
            res.error = connected.error().io_error;
            conn->shutdown(fiber::http::Http3ErrorCode::NoError);
            co_await client_endpoint.shutdown();
            co_await conn->wait_closed();
            promise.set_value(std::move(res));
            co_return;
        }

        {
            fiber::mem::BufPool pool;
            auto exchange = conn->open_exchange(pool);
            auto sent = co_await exchange.send_request_header(
                    {
                            .method = fiber::http::HttpMethod::Get,
                            .scheme = "https",
                            .authority = "localhost",
                            .path = "/add-view-case",
                    },
                    true, 2s);
            if (!sent) {
                res.error = sent.error();
            } else {
                auto head = co_await exchange.read_header(2s);
                if (!head || *head == nullptr) {
                    res.error = head ? fiber::common::IoErr::Invalid : head.error();
                } else {
                    res.status = (*head)->status_code;
                    res.custom_value = std::string((*head)->headers.get("x-custom"));
                }
            }
        }

        conn->shutdown(fiber::http::Http3ErrorCode::NoError);
        co_await client_endpoint.shutdown();
        co_await conn->wait_closed();
        promise.set_value(std::move(res));
    });

    ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
    const Result res = future.get();
    EXPECT_EQ(res.error, fiber::common::IoErr::None);
    EXPECT_EQ(res.status, 200);
    EXPECT_EQ(res.custom_value, "1");

    std::promise<void> close_promise;
    auto close_future = close_promise.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        co_await server.stop_and_wait();
        close_promise.set_value();
        co_return;
    });
    close_future.get();
    group.stop();
    group.join();
}

TEST(Http3ClientTest, WaitClosedWaitsForPeerQuicCloseWithoutPrematureClosedState) {
    fiber::test::QuicTestTlsFile cert("h3-wait-closed-cert", fiber::test::kQuicTestCertificatePem);
    fiber::test::QuicTestTlsFile key("h3-wait-closed-key", fiber::test::kQuicTestPrivateKeyPem);
    ASSERT_TRUE(cert.valid());
    ASSERT_TRUE(key.valid());

    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::net::TlsCredentialOptions credential_options{};
    credential_options.certificate_chain = fiber::net::TlsPemSource::from_file(cert.path());
    credential_options.private_key = fiber::net::TlsPemSource::from_file(key.path());
    auto credential = fiber::net::TlsCredential::create(credential_options);
    ASSERT_TRUE(credential);

    fiber::http::Http3Endpoint::Options server_options{};
    server_options.tls.configure_callback = &fiber::net::configure_tls_with_credential;
    server_options.tls.configure_ctx = &*credential;
    server_options.address = {fiber::net::IpAddress::loopback_v4(), 0};

    fiber::http::HttpHandler handler = [](fiber::http::HttpExchange &) -> fiber::async::Task<void> { co_return; };
    fiber::http::Server server(group.at(0), std::move(handler));
    auto *server_endpoint = server.add_endpoint<fiber::http::Http3Endpoint>(std::move(server_options));
    ASSERT_TRUE(server.start());
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask { co_await server.serve(); });

    fiber::quic::QuicUdpEndpoint client_endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::EndpointOptions endpoint_options{};
    endpoint_options.bind_addr = {fiber::net::IpAddress::loopback_v4(), 0};
    ASSERT_TRUE(client_endpoint.init(endpoint_options));

    std::promise<void> done;
    auto future = done.get_future();
    const fiber::net::SocketAddress server_addr = server_endpoint->local_addr();
    const std::string &cert_path = cert.path();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        auto trust_store = fiber::net::TrustStore::create(fiber::net::TrustStoreOptions::from_file(cert_path));
        EXPECT_TRUE(trust_store);
        if (!trust_store) {
            done.set_value();
            co_return;
        }
        fiber::http::Http3Client::Options client_options{};
        client_options.tls.trust_store = trust_store->get();
        client_options.tls.verify_peer = true;
        fiber::http::Http3Client client(client_endpoint, client_options);
        EXPECT_TRUE(client_endpoint.start());

        fiber::http::Http3ClientConnectOptions connect_options{};
        connect_options.remote_addr = server_addr;
        connect_options.server_name = "localhost";
        connect_options.handshake_timeout = 2s;
        fiber::http::Http3ClientConnection conn(client, connect_options);
        auto connected = co_await conn.connect();
        EXPECT_TRUE(connected);
        if (connected) {
            fiber::async::WaitGroup wait_done;
            wait_done.add();
            bool wait_completed = false;
            fiber::async::spawn(fiber::event::EventLoop::current(), [&]() -> fiber::async::DetachedTask {
                co_await conn.wait_closed();
                wait_completed = true;
                wait_done.done();
            });
            co_await fiber::async::sleep(20ms);
            EXPECT_FALSE(wait_completed);
            EXPECT_EQ(conn.state(), fiber::http::Http3ConnectionState::Running);

            // Server stops and closes QUIC without client calling conn.shutdown().
            co_await server.stop_and_wait();
            co_await client_endpoint.shutdown();
            co_await wait_done.join();
            EXPECT_TRUE(wait_completed);
            EXPECT_EQ(conn.state(), fiber::http::Http3ConnectionState::Closed);
            EXPECT_FALSE(conn.quic().attached_to_endpoint());
        } else {
            co_await server.stop_and_wait();
            co_await client_endpoint.shutdown();
            co_await conn.wait_closed();
        }
        done.set_value();
    });

    ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
    group.stop();
    group.join();
}
