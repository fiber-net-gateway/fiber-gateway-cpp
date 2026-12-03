// fiber_quic_interop_server: quic-interop-runner server endpoint
// (feature/quic_interop_runner_plan.md §1.2). Two modes:
//
//   hq-interop  raw QUIC + the "GET /<file>\r\n" HTTP/0.9-style protocol on
//               bidirectional streams (ALPN "hq-interop"), serving /www.
//   h3          the stock fiber::http::Server + Http3Endpoint stack (ALPN
//               "h3"), serving the same /www tree as a static file handler.
//
// Session tickets are always minted (stateless TlsTicketService, one random
// key) so resumption works; --enable-0rtt additionally accepts early data.

#include <algorithm>
#include <array>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <new>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <fiber/async/Sleep.h>
#include <fiber/async/Spawn.h>
#include <fiber/async/Task.h>
#include <fiber/common/IoError.h>
#include <fiber/common/mem/IoBuf.h>
#include <fiber/common/mem/IoBufChain.h>
#include <fiber/event/EventLoop.h>
#include <fiber/event/EventLoopGroup.h>
#include <fiber/http/HttpExchange.h>
#include <fiber/http/HttpServerTlsOptions.h>
#include <fiber/http/Server.h>
#include <fiber/http/endpoint/Http2Endpoint.h>
#include <fiber/http/endpoint/Http3Endpoint.h>
#include <fiber/net/IpAddress.h>
#include <fiber/net/SocketAddress.h>
#include <fiber/net/TlsCredential.h>
#include <fiber/net/TlsPemSource.h>
#include <fiber/net/TlsServerHandshakeConfig.h>
#include <fiber/quic/QuicConnection.h>
#include <fiber/quic/QuicStream.h>
#include <fiber/quic/QuicUdpEndpoint.h>
#include <fiber/tls/TlsTicketService.h>

#include "InteropCommon.h"

namespace {

using namespace std::chrono_literals;

constexpr std::string_view kHqInteropAlpn[] = {"hq-interop"};

// Generous flow-control windows (plan §1.2): 64 MiB connection, 16 MiB per
// stream, 1000 peer-initiated streams, so the server is never the
// multiplexing/goodput bottleneck. The bidi limit must stay <= 1000: the QIR
// multiplexing check fails any larger initial advertisement (it wants the
// server to replenish credit with MAX_STREAMS as streams retire, not
// pre-authorize the whole 2000-request run).
constexpr std::uint64_t kInitialMaxData = 64ULL * 1024 * 1024;
constexpr std::uint64_t kInitialMaxStreamData = 16ULL * 1024 * 1024;
constexpr std::uint64_t kInitialMaxStreamsBidi = 1000;
constexpr std::uint64_t kInitialMaxStreamsUni = 128;

constexpr std::size_t kMaxRequestLineBytes = 4096;
constexpr std::size_t kServeChunkBytes = 64U << 10;
constexpr auto kStreamIoTimeout = 30s;

volatile std::sig_atomic_t g_stop_requested = 0;
// The h3 request handler is a bare function registered on the http::Server;
// it reads the process config through this pointer, set before start().
const struct ServerConfig *g_h3_config = nullptr;

void on_signal(int /*unused*/) { g_stop_requested = 1; }

struct ServerConfig {
    std::string bind; // empty = [::]:443
    std::string www_root = "/www";
    std::string cert_file = "/certs/cert.pem";
    std::string key_file = "/certs/priv.key";
    std::string mode = "hq-interop";
    interop::VersionSelection versions{}; // count 0 = endpoint default {v1, v2}
    // --preferred-address host:port values (runner convention: this server's
    // own address, a different port; one IPv4 and/or one IPv6).
    std::vector<std::string> preferred_addresses;
    bool retry = false;
    bool enable_0rtt = false;
    std::size_t h3_workers = 2;
};

struct HqServerContext {
    fiber::event::EventLoop &loop;
    const ServerConfig &config;
};

// ---- hq-interop mode -------------------------------------------------------

void destroy_connection(void * /*unused*/, fiber::quic::QuicConnection &connection) noexcept { delete &connection; }

void destroy_stream(void * /*unused*/, fiber::quic::QuicStream &stream) noexcept { delete &stream; }

fiber::quic::QuicStream::Lease create_stream(void * /*unused*/, std::uint64_t /*unused*/) noexcept {
    return fiber::quic::QuicStream::Lease::adopt(new (std::nothrow) fiber::quic::QuicStream(nullptr, destroy_stream));
}

// Writes the whole buffer, retrying the remaining suffix after partial
// writes (QuicStream::write returns after the first payload batch). `fin` is
// delivered with the final batch.
fiber::async::Task<fiber::common::IoResult<std::size_t>> write_all(fiber::quic::QuicStream &stream,
                                                                   const std::uint8_t *data, std::size_t len, bool fin,
                                                                   std::chrono::milliseconds timeout) noexcept {
    if (len == 0) {
        if (fin) {
            const auto written = co_await stream.write(nullptr, 0, true, timeout);
            if (!written) {
                co_return std::unexpected(written.error());
            }
        }
        co_return std::size_t{0};
    }
    std::size_t total = 0;
    while (len > 0) {
        const auto written = co_await stream.write(data, len, fin, timeout);
        if (!written) {
            co_return std::unexpected(written.error());
        }
        data += *written;
        len -= *written;
        total += *written;
    }
    co_return total;
}

// Reads the request line ("GET /<path>", CRLF or LF terminated) and returns
// the path. False on malformed input, stream teardown or timeout.
fiber::async::Task<bool> read_request_path(fiber::quic::QuicStream &stream, std::string &path_out) noexcept {
    std::array<char, kMaxRequestLineBytes> line{};
    std::size_t line_len = 0;
    bool terminated = false;
    while (!terminated && line_len < line.size()) {
        fiber::mem::IoBufChain chunk;
        const auto read = co_await stream.read(line.size() - line_len, chunk, kStreamIoTimeout);
        if (!read) {
            co_return false;
        }
        const bool fin_seen = chunk.complete();
        while (fiber::mem::IoBufNode *node = chunk.pop_front_node()) {
            const fiber::mem::IoBuf &view = node->buf;
            const std::size_t bytes = std::min(view.readable(), line.size() - line_len);
            for (std::size_t i = 0; i < bytes; ++i) {
                const char c = static_cast<char>(view.readable_data()[i]);
                if (c == '\n') {
                    terminated = true;
                    break;
                }
                if (c != '\r') {
                    line[line_len++] = c;
                }
            }
            fiber::event::EventLoop::current().io_buf_node_pool().release(node);
            if (terminated) {
                break;
            }
        }
        if (fin_seen && !terminated) {
            co_return false; // request line never completed
        }
    }
    if (!terminated) {
        co_return false; // request line exceeds the bound
    }

    const std::string_view request(line.data(), line_len);
    constexpr std::string_view kGetPrefix = "GET ";
    if (!request.starts_with(kGetPrefix)) {
        co_return false; // hq-interop is GET-only; drop anything else
    }
    std::string_view path = request.substr(kGetPrefix.size());
    if (!path.empty() && path.back() == ' ') {
        path.remove_suffix(1);
    }
    std::string sanitized;
    std::string error;
    if (!interop::sanitize_www_path(path, sanitized, error)) {
        std::cerr << "interop server: rejected request path: " << error << '\n';
        co_return false;
    }
    path_out = std::move(sanitized);
    co_return true;
}

fiber::async::Task<void> serve_hq_stream(HqServerContext &ctx, fiber::quic::QuicStream *stream_raw) noexcept {
    // The lease pins the stream storage: after the connection closes, reads
    // and writes fail with terminal errors instead of touching freed memory.
    fiber::quic::QuicStream::Lease lease = fiber::quic::QuicStream::Lease::adopt(stream_raw);

    std::string rel_path;
    if (!co_await read_request_path(*lease, rel_path)) {
        co_return;
    }

    const std::string file_path = ctx.config.www_root + "/" + rel_path;
    std::FILE *file = std::fopen(file_path.c_str(), "rb");
    if (file == nullptr) {
        // Missing file: half-close with no payload. The runner's exact byte
        // comparison then fails visibly, which is the honest outcome for a
        // server-side /www setup problem.
        std::cerr << "interop server: file not found: " << file_path << '\n';
        (void) co_await write_all(*lease, nullptr, 0, true, kStreamIoTimeout);
        co_return;
    }

    std::vector<std::uint8_t> chunk(kServeChunkBytes);
    bool ok = true;
    for (;;) {
        const std::size_t got = std::fread(chunk.data(), 1, chunk.size(), file);
        const bool last = got < chunk.size();
        const auto written = co_await write_all(*lease, chunk.data(), got, last, kStreamIoTimeout);
        if (!written) {
            ok = false;
            break;
        }
        if (last) {
            break;
        }
    }
    if (std::ferror(file) != 0) {
        std::cerr << "interop server: read error on " << file_path << '\n';
        ok = false;
    }
    std::fclose(file);
    if (!ok) {
        std::cerr << "interop server: aborted serving " << file_path << '\n';
    }
}

void on_peer_stream_attached(void *owner, fiber::quic::QuicStream &stream) noexcept {
    auto &ctx = *static_cast<HqServerContext *>(owner);
    // Take the lease synchronously (the stream may be retired before the
    // coroutine first runs) and hand it to the handler through the coroutine
    // parameter, which lives in the frame.
    fiber::quic::QuicStream::Lease lease = stream.lease();
    fiber::quic::QuicStream *pinned = lease.release_raw();
    fiber::async::spawn(ctx.loop,
                        [&ctx, pinned]() -> fiber::async::DetachedTask { co_await serve_hq_stream(ctx, pinned); });
}

fiber::quic::QuicConnection::Lease
create_server_connection(void *owner, fiber::quic::QuicUdpEndpoint &endpoint,
                         const fiber::quic::QuicConnection::Options &options) noexcept {
    fiber::quic::QuicConnection::Options owned = options;
    owned.on_destroy = destroy_connection;
    owned.owner = owner;
    owned.ops.create_stream = create_stream;
    owned.ops.on_peer_stream_attached = on_peer_stream_attached;
    return fiber::quic::QuicConnection::Lease::adopt(new (std::nothrow) fiber::quic::QuicConnection(endpoint, owned));
}

// Bind addresses: "" / "*" / "v6" / "v4" (wildcards), "[ipv6]", "[ipv6]:port",
// "host:port" (single colon), "host", or a bare IPv6 literal. The bracketed
// form is what the runner passes ("[::]:443" — dual-stack on Linux).
[[nodiscard]] bool parse_bind_port(const std::string &text, std::uint16_t &port) noexcept {
    if (text.empty()) {
        return false;
    }
    char *end = nullptr;
    const unsigned long value = std::strtoul(text.c_str(), &end, 10);
    if (end == nullptr || *end != '\0' || value == 0 || value > 65535) {
        return false;
    }
    port = static_cast<std::uint16_t>(value);
    return true;
}

[[nodiscard]] fiber::common::IoResult<fiber::net::SocketAddress> parse_bind(const std::string &text) noexcept {
    std::string host = text;
    std::uint16_t port = 443;
    if (host.starts_with('[')) {
        const std::size_t bracket = host.find(']');
        if (bracket == std::string::npos || bracket == 1) {
            return std::unexpected(fiber::common::IoErr::Invalid);
        }
        std::string literal = host.substr(1, bracket - 1);
        if (bracket + 1 != host.size()) {
            if (bracket + 2 > host.size() || host[bracket + 1] != ':' ||
                !parse_bind_port(host.substr(bracket + 2), port)) {
                return std::unexpected(fiber::common::IoErr::Invalid);
            }
        }
        host = std::move(literal);
    } else if (!host.empty()) {
        const std::size_t colon = host.rfind(':');
        if (colon != std::string::npos && host.find(':') == colon) {
            if (!parse_bind_port(host.substr(colon + 1), port)) {
                return std::unexpected(fiber::common::IoErr::Invalid);
            }
            host.resize(colon);
        }
    }

    if (host.empty() || host == "*") {
        return fiber::net::SocketAddress::any_v6(port);
    }
    if (host == "v4" || host == "0.0.0.0") {
        return fiber::net::SocketAddress::any_v4(port);
    }
    if (host == "v6" || host == "::") {
        return fiber::net::SocketAddress::any_v6(port);
    }
    fiber::net::IpAddress address;
    if (fiber::net::IpAddress::parse(host, address)) {
        return fiber::net::SocketAddress(address, port);
    }
    return std::unexpected(fiber::common::IoErr::Invalid);
}

// Splits a --preferred-address value into host and port ("host:port" or
// "[v6literal]:port"; the port is mandatory — a bare host has no obvious
// default here, unlike the main bind's 443).
[[nodiscard]] bool split_host_port(const std::string &text, std::string &host, std::uint16_t &port,
                                   std::string &error) {
    if (text.starts_with('[')) {
        const std::size_t bracket = text.find(']');
        if (bracket == std::string::npos || bracket == 1 || bracket + 2 > text.size() || text[bracket + 1] != ':') {
            error = "expected [host]:port: " + text;
            return false;
        }
        host = text.substr(1, bracket - 1);
        if (!parse_bind_port(text.substr(bracket + 2), port)) {
            error = "invalid port: " + text;
            return false;
        }
        return true;
    }
    const std::size_t colon = text.rfind(':');
    if (colon == std::string::npos || text.find(':') != colon || colon == 0) {
        error = "expected host:port: " + text;
        return false;
    }
    host = text.substr(0, colon);
    if (!parse_bind_port(text.substr(colon + 1), port)) {
        error = "invalid port: " + text;
        return false;
    }
    return true;
}

// Resolves the --preferred-address values into the transport settings the
// endpoint advertises (RFC 9000 §9.6). At most one address per family; the
// endpoint binds one second socket on the shared port and replies to
// migrated clients from it.
[[nodiscard]] bool configure_preferred_addresses(const ServerConfig &config,
                                                 fiber::quic::QuicTransportSettings &transport, std::string &error) {
    for (const std::string &value: config.preferred_addresses) {
        std::string host;
        std::uint16_t port = 0;
        if (!split_host_port(value, host, port, error)) {
            return false;
        }
        fiber::net::SocketAddress address;
        if (!interop::resolve_host(host, port, address, error)) {
            std::string prefix = "--preferred-address ";
            prefix += value;
            prefix += ": ";
            prefix += error;
            error = std::move(prefix);
            return false;
        }
        if (address.ip().is_v4()) {
            if (transport.preferred_address_v4.port() != 0) {
                error = "duplicate IPv4 --preferred-address: " + value;
                return false;
            }
            transport.preferred_address_v4 = address;
        } else {
            if (transport.preferred_address_v6.port() != 0) {
                error = "duplicate IPv6 --preferred-address: " + value;
                return false;
            }
            transport.preferred_address_v6 = address;
        }
    }
    return true;
}

int run_hq_server(const ServerConfig &config, interop::KeylogWriter &keylog) {
    const auto bind = parse_bind(config.bind);
    if (!bind) {
        std::cerr << "interop server: invalid --bind value: " << config.bind << '\n';
        return 1;
    }

    fiber::event::EventLoop loop;
    HqServerContext ctx{.loop = loop, .config = config};
    fiber::quic::QuicUdpEndpoint endpoint(ctx.loop);

    fiber::net::TlsCredentialOptions credential_options{};
    credential_options.certificate_chain = fiber::net::TlsPemSource::from_file(config.cert_file);
    credential_options.private_key = fiber::net::TlsPemSource::from_file(config.key_file);
    auto credential = fiber::net::TlsCredential::create(credential_options);
    if (!credential) {
        std::cerr << "interop server: TLS credential failed: " << fiber::common::io_err_name(credential.error())
                  << '\n';
        return 1;
    }

    // One random ticket key per process (plan §1.2): resumption and 0-RTT
    // only need tickets to survive restarts of the *client*, not the server.
    fiber::tls::TlsTicketKeyMaterial key_material{};
    const std::int64_t now_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
                    .count();
    if (!fiber::tls::TlsTicketService::random_key(1, now_ms, key_material)) {
        std::cerr << "interop server: ticket key entropy failure\n";
        return 1;
    }
    const std::array<fiber::tls::TlsTicketKeyMaterial, 1> keys{key_material};
    const fiber::tls::TlsTicketKeyPolicy policy{};
    fiber::tls::TlsTicketService ticket_service(keys, policy);
    if (!ticket_service.valid()) {
        std::cerr << "interop server: ticket service initialization failed\n";
        return 1;
    }

    fiber::net::TlsServerParam tls_param{};
    tls_param.configure_callback = &fiber::net::configure_tls_with_credential;
    tls_param.configure_ctx = &*credential;
    tls_param.min_version = 0x0304;
    tls_param.max_version = 0x0304;
    tls_param.alpn = kHqInteropAlpn;
    tls_param.enable_early_data = config.enable_0rtt;
    tls_param.ticket_service = &ticket_service;
    if (keylog.valid()) {
        tls_param.keylog = &interop::KeylogWriter::callback;
        tls_param.keylog_ctx = &keylog;
    }

    fiber::quic::QuicUdpEndpoint::EndpointOptions endpoint_options{};
    endpoint_options.bind_addr = *bind;
    endpoint_options.max_connections = 1024;

    fiber::quic::QuicUdpEndpoint::ServerAdmissionOptions admission{};
    admission.tls = &tls_param;
    if (config.versions.count > 0) {
        admission.supported_versions = config.versions.versions;
        admission.supported_version_count = config.versions.count;
    }
    // The connection constructor derives the advertised windows from
    // recv_flow (transport.initial_max_data / initial_max_stream_data_* are
    // overwritten): conn_recv_limit -> connection window, stream_buffer_limit
    // -> per-stream window. The stream COUNT flows from transport.
    admission.recv_flow.conn_recv_limit = kInitialMaxData;
    admission.recv_flow.stream_buffer_limit = kInitialMaxStreamData;
    admission.transport.initial_max_streams_bidi = kInitialMaxStreamsBidi;
    admission.transport.initial_max_streams_uni = kInitialMaxStreamsUni;
    std::string preferred_error;
    if (!configure_preferred_addresses(config, admission.transport, preferred_error)) {
        std::cerr << "interop server: " << preferred_error << '\n';
        return 1;
    }
    admission.retry = config.retry;
    admission.connection_owner = &ctx;
    admission.create_connection = create_server_connection;

    const auto initialized = endpoint.init(endpoint_options, admission);
    if (!initialized) {
        std::cerr << "interop server: endpoint init failed: " << fiber::common::io_err_name(initialized.error())
                  << '\n';
        return 1;
    }
    // start() arms the socket callbacks, which is loop-only; the bind itself
    // already happened in init(), so main stays free to bail on failure.
    int start_error = 0;
    fiber::async::spawn(loop, [&endpoint, &loop, &config, &start_error]() -> fiber::async::DetachedTask {
        const auto started = endpoint.start();
        if (!started) {
            start_error = 1;
            std::cerr << "interop server: endpoint start failed: " << fiber::common::io_err_name(started.error())
                      << '\n';
            co_await endpoint.shutdown();
            loop.stop();
            co_return;
        }
        std::cout << "interop server: hq-interop listening on " << endpoint.local_addr().to_string()
                  << " www=" << config.www_root << " retry=" << (config.retry ? "on" : "off")
                  << " 0rtt=" << (config.enable_0rtt ? "on" : "off") << '\n';
        std::cout.flush(); // the runner greps this line while the loop holds
        while (g_stop_requested == 0) {
            co_await fiber::async::sleep(200ms);
        }
        // Graceful teardown: CONNECTION_CLOSE on every hosted connection, join
        // the leases, then deregister the socket -- all while the loop still
        // turns, because the loop asserts that no poller registration
        // outlives a stop.
        co_await endpoint.shutdown();
        loop.stop();
    });
    loop.run();
    return start_error != 0 ? 1 : 0;
}

// ---- h3 mode ----------------------------------------------------------------

fiber::async::Task<fiber::common::IoResult<void>> send_header(fiber::http::HttpExchange &exchange, int status,
                                                              const fiber::http::HttpHeaders *headers,
                                                              fiber::http::HttpBodySpec body,
                                                              bool end_stream) noexcept {
    co_return co_await exchange.send_header({
            .kind = fiber::http::OutgoingHeaderKind::Final,
            .status_code = status,
            .headers = headers,
            .body = body,
            .end_stream = end_stream,
    });
}

fiber::async::Task<bool> serve_file_h3(fiber::http::HttpExchange &exchange, const ServerConfig &config) noexcept {
    std::string rel_path;
    std::string error;
    if (!interop::sanitize_www_path(exchange.uri().path, rel_path, error)) {
        std::cerr << "interop server: rejected request path: " << error << '\n';
        const auto refused =
                co_await send_header(exchange, 400, nullptr, fiber::http::HttpBodySpec::ContentLength(0), true);
        co_return refused.has_value();
    }

    const std::string file_path = config.www_root + "/" + rel_path;
    std::FILE *file = std::fopen(file_path.c_str(), "rb");
    if (file == nullptr) {
        std::cerr << "interop server: file not found: " << file_path << '\n';
        constexpr std::string_view kNotFound = "not found\n";
        const auto head = co_await send_header(exchange, 404, nullptr,
                                               fiber::http::HttpBodySpec::ContentLength(kNotFound.size()), false);
        if (!head) {
            co_return false;
        }
        (void) co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>(kNotFound.data()), kNotFound.size(),
                                           true);
        co_return true;
    }

    std::fseek(file, 0, SEEK_END);
    const long size = std::ftell(file);
    std::fseek(file, 0, SEEK_SET);
    if (size < 0) {
        std::fclose(file);
        const auto head =
                co_await send_header(exchange, 500, nullptr, fiber::http::HttpBodySpec::ContentLength(0), true);
        co_return head.has_value();
    }

    fiber::http::HttpHeaders headers(exchange.pool());
    headers.set("Content-Type", "application/octet-stream");
    const bool head_only = exchange.method() == fiber::http::HttpMethod::Head;
    const auto head =
            co_await send_header(exchange, 200, &headers,
                                 fiber::http::HttpBodySpec::ContentLength(static_cast<std::size_t>(size)), head_only);
    if (!head || head_only) {
        std::fclose(file);
        co_return head.has_value();
    }

    std::vector<std::uint8_t> chunk(kServeChunkBytes);
    bool ok = true;
    std::size_t remaining = static_cast<std::size_t>(size);
    while (remaining > 0) {
        const std::size_t want = std::min(remaining, chunk.size());
        const std::size_t got = std::fread(chunk.data(), 1, want, file);
        if (got == 0) {
            ok = false; // short read: the body ends early, which the exact
            break; // byte comparison will flag
        }
        const bool last = got == remaining;
        const auto written = co_await exchange.write_all(chunk.data(), got, last);
        if (!written) {
            ok = false;
            break;
        }
        remaining -= got;
    }
    std::fclose(file);
    if (!ok) {
        std::cerr << "interop server: aborted serving " << file_path << '\n';
    }
    co_return ok;
}

fiber::async::Task<void> handle_h3_request(fiber::http::HttpExchange &exchange) noexcept {
    // g_h3_config is set before server.start() and points at storage that
    // outlives every request (the config lives in main's frame).
    const bool served = co_await serve_file_h3(exchange, *g_h3_config);
    if (!served) {
        (void) exchange.abort(fiber::common::IoErr::Canceled);
    }
}

int run_h3_server(const ServerConfig &config) {
    const auto bind = parse_bind(config.bind);
    if (!bind) {
        std::cerr << "interop server: invalid --bind value: " << config.bind << '\n';
        return 1;
    }

    fiber::event::EventLoop accept_loop;
    fiber::event::EventLoopGroup worker_group(config.h3_workers);
    worker_group.start();

    fiber::net::TlsCredentialOptions credential_options{};
    credential_options.certificate_chain = fiber::net::TlsPemSource::from_file(config.cert_file);
    credential_options.private_key = fiber::net::TlsPemSource::from_file(config.key_file);
    auto credential = fiber::net::TlsCredential::create(credential_options);
    if (!credential) {
        std::cerr << "interop server: TLS credential failed: " << fiber::common::io_err_name(credential.error())
                  << '\n';
        worker_group.stop();
        worker_group.join();
        return 1;
    }

    fiber::http::Http2Endpoint::Options server_options{};
    server_options.tls.configure_callback = &fiber::net::configure_tls_with_credential;
    server_options.tls.configure_ctx = &*credential;
    server_options.tls.min_version = 0x0304;
    server_options.tls.max_version = 0x0304;
    server_options.address = *bind;
    fiber::http::Server server(accept_loop, handle_h3_request, &worker_group);
    const auto *shared_endpoint = server.add_endpoint<fiber::http::Http2Endpoint>(server_options);
    if (shared_endpoint == nullptr) {
        worker_group.stop();
        worker_group.join();
        return 1;
    }

    fiber::http::Http3Endpoint::Options h3_options{};
    h3_options.address = server_options.address;
    h3_options.tls = server_options.tls;
    h3_options.inherit_port_from = shared_endpoint;
    if (!server.add_endpoint<fiber::http::Http3Endpoint>(std::move(h3_options))) {
        worker_group.stop();
        worker_group.join();
        return 1;
    }
    g_h3_config = &config;
    const auto started = server.start();
    if (!started) {
        std::cerr << "interop server: bind failed: " << fiber::common::io_err_name(started.error()) << '\n';
        worker_group.stop();
        worker_group.join();
        return 1;
    }

    std::cout << "interop server: h3 listening on " << shared_endpoint->local_addr().to_string()
              << " www=" << config.www_root << " workers=" << config.h3_workers << '\n';
    std::cout.flush(); // the runner greps this line before sending traffic
    fiber::async::spawn(accept_loop, [&server]() -> fiber::async::DetachedTask { co_await server.serve(); });
    fiber::async::spawn(accept_loop, [&server, &accept_loop]() -> fiber::async::DetachedTask {
        while (g_stop_requested == 0) {
            co_await fiber::async::sleep(200ms);
        }
        // Teardown runs while the loop still turns: stop_and_wait() drops
        // every listener, connection and per-worker context (including the
        // endpoint fds' poller registrations) before the loops are stopped.
        co_await server.stop_and_wait();
        accept_loop.stop();
    });
    accept_loop.run();
    worker_group.stop();
    worker_group.join();
    return 0;
}

// ---- CLI ---------------------------------------------------------------------

void print_usage(std::ostream &out) {
    out << "usage: fiber_quic_interop_server [options]\n"
           "\n"
           "  --bind ADDR[:PORT]   bind address (default [::]:443, dual-stack)\n"
           "  --www DIR            document root (default /www)\n"
           "  --cert FILE          certificate chain PEM (default /certs/cert.pem)\n"
           "  --key FILE           private key PEM (default /certs/priv.key)\n"
           "  --mode hq-interop|h3 application protocol (default hq-interop)\n"
           "  --versions v1,v2     accepted wire versions (default v1,v2)\n"
           "  --preferred-address HOST:PORT\n"
           "                       advertise a preferred address (RFC 9000 section 9.6;\n"
           "                       repeatable, one IPv4 and/or one IPv6, shared port)\n"
           "  --retry              require QUIC address validation (Retry)\n"
           "  --enable-0rtt        accept TLS 0-RTT early data\n"
           "  --workers N          h3 worker event loops (default 2)\n"
           "  --keylog FILE        NSS key log file ($SSLKEYLOGFILE)\n"
           "  --help               show this help\n";
}

[[nodiscard]] bool parse_args(int argc, char **argv, ServerConfig &config, interop::KeylogWriter &keylog,
                              std::string &error) {
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        const auto next_value = [&argv, &argc, &i]() -> const char * {
            if (i + 1 >= argc) {
                return nullptr;
            }
            return argv[++i];
        };
        if (arg == "--help") {
            print_usage(std::cout);
            std::exit(0);
        }
        if (arg == "--bind") {
            const char *value = next_value();
            if (value == nullptr) {
                error = "--bind requires a value";
                return false;
            }
            config.bind = value;
        } else if (arg == "--www") {
            const char *value = next_value();
            if (value == nullptr) {
                error = "--www requires a value";
                return false;
            }
            config.www_root = value;
        } else if (arg == "--cert") {
            const char *value = next_value();
            if (value == nullptr) {
                error = "--cert requires a value";
                return false;
            }
            config.cert_file = value;
        } else if (arg == "--key") {
            const char *value = next_value();
            if (value == nullptr) {
                error = "--key requires a value";
                return false;
            }
            config.key_file = value;
        } else if (arg == "--mode") {
            const char *value = next_value();
            if (value == nullptr) {
                error = "--mode requires a value";
                return false;
            }
            config.mode = value;
        } else if (arg == "--versions") {
            const char *value = next_value();
            if (value == nullptr) {
                error = "--versions requires a value";
                return false;
            }
            if (!interop::parse_versions(value, config.versions, error)) {
                return false;
            }
        } else if (arg == "--preferred-address") {
            const char *value = next_value();
            if (value == nullptr) {
                error = "--preferred-address requires a value";
                return false;
            }
            config.preferred_addresses.emplace_back(value);
        } else if (arg == "--retry") {
            config.retry = true;
        } else if (arg == "--enable-0rtt") {
            config.enable_0rtt = true;
        } else if (arg == "--workers") {
            const char *value = next_value();
            if (value == nullptr) {
                error = "--workers requires a value";
                return false;
            }
            char *end = nullptr;
            const unsigned long parsed = std::strtoul(value, &end, 10);
            if (end == nullptr || *end != '\0' || parsed == 0 || parsed > 64) {
                error = "invalid --workers value";
                return false;
            }
            config.h3_workers = static_cast<std::size_t>(parsed);
        } else if (arg == "--keylog") {
            const char *value = next_value();
            if (value == nullptr) {
                error = "--keylog requires a value";
                return false;
            }
            if (!keylog.open(value)) {
                error = "cannot open keylog file: " + std::string(value);
                return false;
            }
        } else {
            error = "unknown option: " + std::string(arg);
            return false;
        }
    }
    if (config.mode != "hq-interop" && config.mode != "h3") {
        error = "--mode must be hq-interop or h3";
        return false;
    }
    if (!config.preferred_addresses.empty() && config.mode != "hq-interop") {
        error = "--preferred-address requires --mode hq-interop";
        return false;
    }
    return true;
}

} // namespace

int main(int argc, char **argv) {
    ServerConfig config;
    interop::KeylogWriter keylog;
    std::string error;
    if (!parse_args(argc, argv, config, keylog, error)) {
        std::cerr << "error: " << error << "\n\n";
        print_usage(std::cerr);
        return 1;
    }

    (void) std::signal(SIGINT, on_signal);
    (void) std::signal(SIGTERM, on_signal);
    (void) std::signal(SIGPIPE, SIG_IGN);

    return config.mode == "h3" ? run_h3_server(config) : run_hq_server(config, keylog);
}
