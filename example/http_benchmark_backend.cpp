#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <string_view>
#include <sys/socket.h>
#include <vector>

#include <fiber/async/Sleep.h>
#include <fiber/async/Spawn.h>
#include <fiber/async/Task.h>
#include <fiber/common/IoError.h>
#include <fiber/event/EventLoop.h>
#include <fiber/event/EventLoopGroup.h>
#include <fiber/http/HttpExchange.h>
#include <fiber/http/Server.h>
#include <fiber/http/endpoint/Http2Endpoint.h>
#include <fiber/net/IpAddress.h>
#include <fiber/net/SocketAddress.h>

namespace {

constexpr std::size_t kBody64bSize = 64;
constexpr std::size_t kBody1kSize = 1024;
constexpr std::size_t kBody4kSize = static_cast<std::size_t>(4 * 1024);
constexpr std::size_t kBody16kSize = static_cast<std::size_t>(16 * 1024);
constexpr std::size_t kBody64kSize = static_cast<std::size_t>(64 * 1024);
constexpr std::size_t kBody256kSize = static_cast<std::size_t>(256 * 1024);
constexpr std::size_t kBody1mSize = static_cast<std::size_t>(1024 * 1024);
constexpr std::size_t kBody4mSize = static_cast<std::size_t>(4 * 1024 * 1024);

const std::array<std::uint8_t, kBody1kSize> &body_1k() noexcept {
    static const std::array<std::uint8_t, kBody1kSize> kBody1k = []() noexcept {
        std::array<std::uint8_t, kBody1kSize> body{};
        body.fill(static_cast<std::uint8_t>('a'));
        return body;
    }();
    return kBody1k;
}

const std::array<std::uint8_t, kBody64kSize> &body_64k() noexcept {
    static const std::array<std::uint8_t, kBody64kSize> kBody64k = []() noexcept {
        std::array<std::uint8_t, kBody64kSize> body{};
        body.fill(static_cast<std::uint8_t>('b'));
        return body;
    }();
    return kBody64k;
}

const std::array<std::uint8_t, kBody1mSize> &body_1m() noexcept {
    static const std::array<std::uint8_t, kBody1mSize> kBody1m = []() noexcept {
        std::array<std::uint8_t, kBody1mSize> body{};
        body.fill(static_cast<std::uint8_t>('c'));
        return body;
    }();
    return kBody1m;
}

const std::vector<std::uint8_t> &body_4m() {
    static const std::vector<std::uint8_t> kBody4m = [] {
        std::vector<std::uint8_t> body(kBody4mSize);
        for (std::size_t i = 0; i < body.size(); ++i) {
            body[i] = static_cast<std::uint8_t>('A' + (i % 26));
        }
        return body;
    }();
    return kBody4m;
}

std::optional<std::size_t> parse_workers(const char *text) noexcept {
    if (text == nullptr) {
        return std::nullopt;
    }
    char *end = nullptr;
    unsigned long value = std::strtoul(text, &end, 10);
    if (end == nullptr || *end != '\0' || value == 0 || value > 256) {
        return std::nullopt;
    }
    return static_cast<std::size_t>(value);
}

std::optional<std::uint16_t> parse_port(const char *text) noexcept {
    if (text == nullptr) {
        return std::nullopt;
    }
    char *end = nullptr;
    unsigned long value = std::strtoul(text, &end, 10);
    if (end == nullptr || *end != '\0' || value > 65535) {
        return std::nullopt;
    }
    return static_cast<std::uint16_t>(value);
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
        bool complete = read_result->complete();
        auto write_result = co_await exchange.write_all(std::move(*read_result));
        if (!write_result || complete) {
            co_return;
        }
    }
}

fiber::async::Task<void> discard_body(fiber::http::HttpExchange &exchange) {
    auto discard_result = co_await exchange.discard_body();
    if (!discard_result) {
        (void) exchange.abort(discard_result.error());
        co_return;
    }
    (void) co_await send_header(exchange, 204, nullptr, fiber::http::HttpBodySpec::None(), true);
}

fiber::async::Task<void> handle_request(fiber::http::HttpExchange &exchange) {
    const std::string_view path = exchange.uri().path;
    if (path == "/bench/0") {
        co_await send_fixed(exchange, nullptr, 0);
        co_return;
    }
    if (path == "/bench/64b") {
        co_await send_fixed(exchange, body_4m().data(), kBody64bSize);
        co_return;
    }
    if (path == "/bench/1k") {
        co_await send_fixed(exchange, body_1k().data(), body_1k().size());
        co_return;
    }
    if (path == "/bench/4k") {
        co_await send_fixed(exchange, body_4m().data(), kBody4kSize);
        co_return;
    }
    if (path == "/bench/16k") {
        co_await send_fixed(exchange, body_4m().data(), kBody16kSize);
        co_return;
    }
    if (path == "/bench/64k") {
        co_await send_fixed(exchange, body_64k().data(), body_64k().size());
        co_return;
    }
    if (path == "/bench/256k") {
        co_await send_fixed(exchange, body_4m().data(), kBody256kSize);
        co_return;
    }
    if (path == "/bench/1m") {
        co_await send_fixed(exchange, body_1m().data(), body_1m().size());
        co_return;
    }
    if (path == "/bench/4m") {
        co_await send_fixed(exchange, body_4m().data(), kBody4mSize);
        co_return;
    }
    if (path == "/bench/echo") {
        co_await echo_body(exchange);
        co_return;
    }
    if (path == "/bench/discard") {
        co_await discard_body(exchange);
        co_return;
    }
    if (path == "/fault/delay") {
        co_await fiber::async::sleep(std::chrono::milliseconds(250));
        co_await send_fixed(exchange, body_1k().data(), body_1k().size());
        co_return;
    }
    if (path == "/fault/hang") {
        co_await fiber::async::sleep(std::chrono::seconds(60));
        co_await send_fixed(exchange, nullptr, 0);
        co_return;
    }
    if (path == "/fault/close") {
        (void) exchange.abort(fiber::common::IoErr::Canceled);
        co_return;
    }
    if (path == "/fault/partial") {
        auto header_result = co_await send_header(exchange, 200, nullptr,
                                                  fiber::http::HttpBodySpec::ContentLength(body_64k().size()), false);
        if (header_result) {
            (void) co_await exchange.write_all(body_1k().data(), body_1k().size(), false);
        }
        (void) exchange.abort(fiber::common::IoErr::Canceled);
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
    std::uint16_t port = 19001;
    std::size_t workers = 4;
    fiber::net::IpAddress bind_ip = fiber::net::IpAddress::loopback_v4();
    if (argc > 4) {
        std::cerr << "usage: http_benchmark_backend [port] [workers] [host]\n";
        return 1;
    }
    if (argc > 1) {
        auto parsed_port = parse_port(argv[1]);
        if (!parsed_port) {
            std::cerr << "usage: http_benchmark_backend [port] [workers] [host]\n";
            return 1;
        }
        port = *parsed_port;
    }
    if (argc > 2) {
        auto parsed_workers = parse_workers(argv[2]);
        if (!parsed_workers) {
            std::cerr << "usage: http_benchmark_backend [port] [workers] [host]\n";
            return 1;
        }
        workers = *parsed_workers;
    }
    if (argc > 3) {
        if (!fiber::net::IpAddress::parse(argv[3], bind_ip)) {
            std::cerr << "invalid host address: " << argv[3] << '\n';
            return 1;
        }
    }

    (void) ::signal(SIGPIPE, SIG_IGN);
    (void) body_1k();
    (void) body_64k();
    (void) body_1m();
    (void) body_4m();

    fiber::event::EventLoop accept_loop;
    fiber::event::EventLoopGroup worker_group(workers);
    worker_group.start();

    fiber::http::Http2Endpoint::Options server_options{};
    server_options.http1.drain_unread_body = true;
    fiber::http::Server server(accept_loop, handle_request, &worker_group);
    fiber::net::ListenOptions listen_options{};
    fiber::net::SocketAddress address(bind_ip, port);
    server_options.address = address;
    server_options.listen = listen_options;
    (void) server.add_endpoint<fiber::http::Http2Endpoint>(server_options);
    auto bind_result = server.start();
    if (!bind_result) {
        std::cerr << "bind failed: " << fiber::common::io_err_name(bind_result.error()) << '\n';
        worker_group.stop();
        worker_group.join();
        return 1;
    }

    std::cout << "benchmark backend listening on " << bind_ip.to_string() << ':' << port << '\n';
    fiber::async::spawn(accept_loop, [&server]() -> fiber::async::DetachedTask { co_await server.serve(); });
    accept_loop.run();

    fiber::async::spawn(accept_loop, [&]() -> fiber::async::DetachedTask {
        co_await server.stop_and_wait();
        accept_loop.stop();
    });
    accept_loop.run();
    worker_group.stop();
    worker_group.join();
    return 0;
}
