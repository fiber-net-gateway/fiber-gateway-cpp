#include <array>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#if defined(FIBER_ENABLE_QLOG) && FIBER_ENABLE_QLOG
#include <filesystem>
#endif
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <fiber/async/Spawn.h>
#include <fiber/async/Task.h>
#include <fiber/common/IoError.h>
#include <fiber/event/EventLoop.h>
#include <fiber/event/EventLoopGroup.h>
#include <fiber/http/HttpExchange.h>
#include <fiber/http/Server.h>
#include <fiber/http/endpoint/Http2Endpoint.h>
#include <fiber/http/endpoint/Http3Endpoint.h>
#include <fiber/net/IpAddress.h>
#include <fiber/net/SocketAddress.h>
#include <fiber/net/TlsCredential.h>
#include <fiber/net/TlsServerHandshakeConfig.h>
#if defined(FIBER_ENABLE_QLOG) && FIBER_ENABLE_QLOG
#include <fiber/quic/QuicQlogFileSink.h>
#endif

namespace {

constexpr std::size_t kBody128Size = 128;
constexpr std::size_t kBody1kSize = 1024;
constexpr std::size_t kBody64kSize = static_cast<std::size_t>(64 * 1024);
constexpr std::size_t kBody1mSize = static_cast<std::size_t>(1024 * 1024);

const std::array<std::uint8_t, kBody128Size> kBody128 = [] {
    std::array<std::uint8_t, kBody128Size> body{};
    body.fill(static_cast<std::uint8_t>('x'));
    return body;
}();

const std::array<std::uint8_t, kBody1kSize> kBody1k = [] {
    std::array<std::uint8_t, kBody1kSize> body{};
    body.fill(static_cast<std::uint8_t>('a'));
    return body;
}();

const std::array<std::uint8_t, kBody64kSize> kBody64k = [] {
    std::array<std::uint8_t, kBody64kSize> body{};
    body.fill(static_cast<std::uint8_t>('b'));
    return body;
}();

const std::array<std::uint8_t, kBody1mSize> kBody1m = [] {
    std::array<std::uint8_t, kBody1mSize> body{};
    body.fill(static_cast<std::uint8_t>('c'));
    return body;
}();

std::optional<std::size_t> parse_size(const char *text, std::size_t maximum) noexcept {
    if (text == nullptr) {
        return std::nullopt;
    }
    char *end = nullptr;
    const unsigned long value = std::strtoul(text, &end, 10);
    if (end == nullptr || *end != '\0' || value == 0 || value > maximum) {
        return std::nullopt;
    }
    return static_cast<std::size_t>(value);
}

fiber::async::Task<fiber::common::IoResult<void>> send_header(fiber::http::HttpExchange &exchange, int status,
                                                              const fiber::http::HttpHeaders *headers,
                                                              fiber::http::HttpBodySpec body, bool end_stream) {
    co_return co_await exchange.send_header({
            .kind = fiber::http::OutgoingHeaderKind::Final,
            .status_code = status,
            .headers = headers,
            .body = body,
            .end_stream = end_stream,
    });
}

fiber::async::Task<void> send_fixed(fiber::http::HttpExchange &exchange, const std::uint8_t *body,
                                    std::size_t body_size) {
    fiber::http::HttpHeaders headers(exchange.pool());
    headers.set("Content-Type", "application/octet-stream");
    auto header_result = co_await send_header(exchange, 200, &headers,
                                              fiber::http::HttpBodySpec::ContentLength(body_size), body_size == 0);
    if (!header_result || body_size == 0) {
        co_return;
    }
    (void) co_await exchange.write_all(body, body_size, true);
}

fiber::async::Task<void> echo_body(fiber::http::HttpExchange &exchange) {
    const auto request_body = exchange.request_body_spec();
    const auto response_body = request_body.is_content_length()
                                       ? fiber::http::HttpBodySpec::ContentLength(request_body.content_length())
                                       : fiber::http::HttpBodySpec::Auto();

    fiber::http::HttpHeaders headers(exchange.pool());
    headers.set("Content-Type", "application/octet-stream");
    auto header_result = co_await send_header(exchange, 200, &headers, response_body, false);
    if (!header_result) {
        co_return;
    }

    for (;;) {
        auto read_result = co_await exchange.read_body(static_cast<std::size_t>(64 * 1024));
        if (!read_result) {
            (void) exchange.abort(read_result.error());
            co_return;
        }
        const bool complete = read_result->complete();
        auto write_result = co_await exchange.write_all(std::move(*read_result));
        if (!write_result || complete) {
            co_return;
        }
    }
}

fiber::async::Task<void> handle_request(fiber::http::HttpExchange &exchange) {
    const std::string_view path = exchange.uri().path;
    if (path == "/bench/128b") {
        co_await send_fixed(exchange, kBody128.data(), kBody128.size());
        co_return;
    }
    if (path == "/bench/1k") {
        co_await send_fixed(exchange, kBody1k.data(), kBody1k.size());
        co_return;
    }
    if (path == "/bench/64k") {
        co_await send_fixed(exchange, kBody64k.data(), kBody64k.size());
        co_return;
    }
    if (path == "/bench/1m") {
        co_await send_fixed(exchange, kBody1m.data(), kBody1m.size());
        co_return;
    }
    if (path == "/bench/echo") {
        co_await echo_body(exchange);
        co_return;
    }

    static constexpr std::string_view kNotFound = "404 Not Found\n";
    auto header_result = co_await send_header(exchange, 404, nullptr,
                                              fiber::http::HttpBodySpec::ContentLength(kNotFound.size()), false);
    if (header_result) {
        (void) co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>(kNotFound.data()), kNotFound.size(),
                                           true);
    }
}

} // namespace

int main(int argc, char **argv) {
    std::uint16_t port = 18443;
    std::size_t workers = 2;
    const char *cert_file = "build/http3-demo/cert.pem";
    const char *key_file = "build/http3-demo/key.pem";
    bool pacing_enabled = true;
    std::string qlog_dir;

    std::vector<const char *> positional;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "--qlog-dir") {
            if (i + 1 >= argc) {
                std::cerr << "--qlog-dir requires a directory path\n";
                return 1;
            }
            qlog_dir = argv[++i];
            continue;
        }
        positional.push_back(argv[i]);
    }

    if (!positional.empty()) {
        auto parsed = parse_size(positional[0], 65535);
        if (!parsed) {
            std::cerr << "invalid port\n";
            return 1;
        }
        port = static_cast<std::uint16_t>(*parsed);
    }
    if (positional.size() > 1) {
        auto parsed = parse_size(positional[1], 64);
        if (!parsed) {
            std::cerr << "invalid worker count\n";
            return 1;
        }
        workers = *parsed;
    }
    if (positional.size() > 2) {
        cert_file = positional[2];
    }
    if (positional.size() > 3) {
        key_file = positional[3];
    }
    if (positional.size() > 4) {
        const std::string_view pacing_mode(positional[4]);
        if (pacing_mode == "on") {
            pacing_enabled = true;
        } else if (pacing_mode == "off") {
            pacing_enabled = false;
        } else {
            std::cerr << "invalid pacing mode (expected on or off)\n";
            return 1;
        }
    }
    if (positional.size() > 5) {
        std::cerr << "usage: http3_benchmark_server [port] [workers] [cert] [key] [pacing] [--qlog-dir DIR]\n";
        return 1;
    }

    (void) ::signal(SIGPIPE, SIG_IGN);

#if defined(FIBER_ENABLE_QLOG) && FIBER_ENABLE_QLOG
    std::unique_ptr<fiber::quic::QuicQlogDirectoryFactory> qlog_factory;
#endif
    if (!qlog_dir.empty()) {
#if !defined(FIBER_ENABLE_QLOG) || !FIBER_ENABLE_QLOG
        std::cerr << "warning: --qlog-dir ignored because FIBER_ENABLE_QLOG=OFF\n";
#else
        std::error_code ec;
        std::filesystem::create_directories(qlog_dir, ec);
        if (ec) {
            std::cerr << "failed to create qlog directory: " << ec.message() << '\n';
            return 1;
        }
        qlog_factory =
                std::make_unique<fiber::quic::QuicQlogDirectoryFactory>(fiber::quic::QuicQlogDirectoryFactory::Options{
                        .directory = qlog_dir,
                        .sample_rate = 1,
                        .async_writer = true,
                });
#endif
    }

    fiber::event::EventLoop accept_loop;
    fiber::event::EventLoopGroup worker_group(workers);
    worker_group.start();

    fiber::net::TlsCredentialOptions credential_options{};
    credential_options.certificate_chain = fiber::net::TlsPemSource::from_file(cert_file);
    credential_options.private_key = fiber::net::TlsPemSource::from_file(key_file);
    auto credential = fiber::net::TlsCredential::create(credential_options);
    if (!credential) {
        std::cerr << "TLS credential initialization failed: " << fiber::common::io_err_name(credential.error()) << '\n';
        worker_group.stop();
        worker_group.join();
        return 1;
    }

    fiber::http::Http2Endpoint::Options server_options{};
    server_options.http1.drain_unread_body = true;
    server_options.tls.configure_callback = &fiber::net::configure_tls_with_credential;
    server_options.tls.configure_ctx = &*credential;
    fiber::http::Server server(accept_loop, handle_request, &worker_group);
    fiber::net::ListenOptions listen_options{};
    fiber::net::SocketAddress address(fiber::net::IpAddress::loopback_v4(), port);
    server_options.address = address;
    server_options.listen = listen_options;
    auto *endpoint = server.add_endpoint<fiber::http::Http2Endpoint>(server_options);
    fiber::http::Http3Endpoint::Options h3_options{};
    h3_options.address = server_options.address;
    h3_options.tls = server_options.tls;
    h3_options.inherit_port_from = endpoint;
    h3_options.http3.send.pacing.enabled = pacing_enabled;
#if defined(FIBER_ENABLE_QLOG) && FIBER_ENABLE_QLOG
    if (qlog_factory) {
        h3_options.http3.qlog = qlog_factory->factory();
    }
#endif
    if (!server.add_endpoint<fiber::http::Http3Endpoint>(std::move(h3_options))) {
        return 1;
    }
    auto bind_result = server.start();
    if (!bind_result) {
        std::cerr << "bind failed: " << fiber::common::io_err_name(bind_result.error()) << '\n';
        worker_group.stop();
        worker_group.join();
        return 1;
    }

    std::cout << "HTTP/3 benchmark server listening on 127.0.0.1:" << port << " workers=" << workers
              << " pacing=" << (pacing_enabled ? "on" : "off");
    if (!qlog_dir.empty()) {
        std::cout << " qlog_dir=" << qlog_dir;
    }
    std::cout << '\n';
    fiber::async::spawn(accept_loop, [&server]() -> fiber::async::DetachedTask { co_await server.serve(); });
    accept_loop.run();

    fiber::async::spawn(accept_loop, [&]() -> fiber::async::DetachedTask {
        co_await server.stop_and_wait();
        accept_loop.stop();
    });
    accept_loop.run();
    worker_group.stop();
    worker_group.join();
#if defined(FIBER_ENABLE_QLOG) && FIBER_ENABLE_QLOG
    if (qlog_factory) {
        qlog_factory->drain();
    }
#endif
    return 0;
}
