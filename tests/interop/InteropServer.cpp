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

#include <sys/stat.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <memory>
#include <new>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <fiber/async/LocalWaitGroup.h>
#include <fiber/async/ReadyAwaiter.h>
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
#include <fiber/http/endpoint/Http3Endpoint.h>
#include <fiber/net/IpAddress.h>
#include <fiber/net/SocketAddress.h>
#include <fiber/net/TlsCredential.h>
#include <fiber/net/TlsPemSource.h>
#include <fiber/net/TlsServerHandshakeConfig.h>
#include <fiber/quic/QuicConnection.h>
#if FIBER_ENABLE_QLOG
#include <fiber/quic/QuicQlogFileSink.h>
#endif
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

void on_signal(int /*unused*/) { g_stop_requested = 1; }

struct ServerConfig {
    std::string bind; // empty = [::]:443
    std::string www_root = "/www";
    std::string cert_file = "/certs/cert.pem";
    std::string key_file = "/certs/priv.key";
    std::string mode = "hq-interop";
    std::string qlog_dir;
    interop::VersionSelection versions{}; // count 0 = endpoint default {v1, v2}
    bool retry = false;
    bool enable_0rtt = false;
    std::size_t h3_workers = 2;
};

struct HqServerContext {
    fiber::event::EventLoop &loop;
    const ServerConfig &config;
    fiber::async::LocalWaitGroup stream_group{};
};

struct FileGuard {
    std::FILE *file = nullptr;
    ~FileGuard() {
        if (file != nullptr) {
            std::fclose(file);
        }
    }
};

// ---- hq-interop mode -------------------------------------------------------

void destroy_connection(void * /*unused*/, fiber::quic::QuicConnection &connection) noexcept { delete &connection; }

fiber::async::Task<fiber::common::IoResult<std::size_t>> stream_read(fiber::quic::QuicStream &stream,
                                                                     std::size_t max_bytes, fiber::mem::IoBufChain &out,
                                                                     std::chrono::milliseconds timeout) noexcept {
    const auto deadline = fiber::async::detail::ready_deadline_from_timeout(timeout);
    for (;;) {
        auto taken = stream.try_read(max_bytes, out);
        if (taken || taken.error() != fiber::common::IoErr::WouldBlock) {
            co_return taken;
        }
        auto ready = co_await fiber::async::ReadableAwaiter<fiber::quic::QuicStream>(stream, deadline);
        if (!ready) {
            co_return std::unexpected(ready.error());
        }
    }
}

// Writes the whole buffer, retrying the remaining suffix after partial
// writes (QuicStream::try_write returns after the first payload batch). `fin`
// is delivered with the final batch.
fiber::async::Task<fiber::common::IoResult<std::size_t>> write_all(fiber::quic::QuicStream &stream,
                                                                   const std::uint8_t *data, std::size_t len, bool fin,
                                                                   std::chrono::milliseconds timeout) noexcept {
    if (len == 0) {
        if (fin) {
            const auto written = stream.try_write(nullptr, 0, true);
            if (!written) {
                co_return std::unexpected(written.error());
            }
        }
        co_return std::size_t{0};
    }
    const auto deadline = fiber::async::detail::ready_deadline_from_timeout(timeout);
    std::size_t total = 0;
    while (len > 0) {
        const auto written = stream.try_write(data, len, fin);
        if (!written) {
            if (written.error() == fiber::common::IoErr::WouldBlock) {
                const auto ready = co_await fiber::async::WritableAwaiter<fiber::quic::QuicStream>(stream, deadline);
                if (!ready) {
                    co_return std::unexpected(ready.error());
                }
                continue;
            }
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
        const auto read = co_await stream_read(stream, line.size() - line_len, chunk, kStreamIoTimeout);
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

struct InteropServerStream {
    fiber::quic::QuicStream stream;
    bool stream_detached = false;
    bool app_done = false;

    InteropServerStream() noexcept : stream(this, &InteropServerStream::on_detached) {}

    static void on_detached(void *owner, fiber::quic::QuicStream & /*unused*/) noexcept {
        auto *self = static_cast<InteropServerStream *>(owner);
        self->stream_detached = true;
        self->maybe_destroy();
    }

    void finish_app() noexcept {
        app_done = true;
        maybe_destroy();
    }

    void maybe_destroy() noexcept {
        if (stream_detached && app_done) {
            delete this;
        }
    }
};

fiber::async::Task<void> serve_hq_stream(HqServerContext &ctx, InteropServerStream *stream_owner) noexcept {
    struct StreamScope {
        fiber::async::LocalWaitGroup &group;
        InteropServerStream *owner;
        ~StreamScope() {
            owner->finish_app();
            group.done();
        }
    } stream_scope{.group = ctx.stream_group, .owner = stream_owner};

    fiber::quic::QuicStream &stream = stream_owner->stream;

    std::string rel_path;
    if (!co_await read_request_path(stream, rel_path)) {
        (void) stream.reset(0);
        co_return;
    }

    const std::string file_path = ctx.config.www_root + "/" + rel_path;
    FileGuard file_guard{std::fopen(file_path.c_str(), "rb")};
    struct stat st{};
    if (file_guard.file == nullptr || ::fstat(::fileno(file_guard.file), &st) != 0 || !S_ISREG(st.st_mode)) {
        // Missing or non-regular file: half-close with no payload. The runner's
        // exact byte comparison then fails visibly, which is the honest outcome
        // for a server-side /www setup problem.
        std::cerr << "interop server: file not found: " << file_path << '\n';
        (void) co_await write_all(stream, nullptr, 0, true, kStreamIoTimeout);
        co_return;
    }

    const std::size_t file_size = st.st_size > 0 ? static_cast<std::size_t>(st.st_size) : 0;
    if (file_size == 0) {
        (void) co_await write_all(stream, nullptr, 0, true, kStreamIoTimeout);
        co_return;
    }

    std::vector<std::uint8_t> chunk(std::min(kServeChunkBytes, file_size));
    std::size_t remaining = file_size;
    bool ok = true;
    while (remaining > 0) {
        const std::size_t want = std::min(remaining, chunk.size());
        const std::size_t got = std::fread(chunk.data(), 1, want, file_guard.file);
        if (std::ferror(file_guard.file) != 0) {
            std::cerr << "interop server: read error on " << file_path << '\n';
            (void) stream.reset(0);
            ok = false;
            break;
        }
        const bool eof = got < want;
        const bool last = eof || got == remaining;
        if (got > 0 || last) {
            const auto written =
                    co_await write_all(stream, got > 0 ? chunk.data() : nullptr, got, last, kStreamIoTimeout);
            if (!written) {
                ok = false;
                break;
            }
        }
        if (last) {
            break;
        }
        remaining -= got;
    }
    if (!ok) {
        std::cerr << "interop server: aborted serving " << file_path << '\n';
    }
}

fiber::quic::QuicPeerStreamResult create_peer_stream(void *owner, std::uint64_t /*stream_id*/,
                                                     fiber::quic::QuicConnection & /*conn*/) noexcept {
    auto &ctx = *static_cast<HqServerContext *>(owner);
    auto *stream_owner = new (std::nothrow) InteropServerStream();
    if (stream_owner == nullptr) {
        return fiber::quic::QuicPeerStreamResult::fail_no_mem();
    }
    ctx.stream_group.add();
    fiber::async::spawn(ctx.loop, [&ctx, stream_owner]() -> fiber::async::DetachedTask {
        co_await serve_hq_stream(ctx, stream_owner);
    });
    return fiber::quic::QuicPeerStreamResult::accept(stream_owner->stream);
}

fiber::quic::QuicConnection::Lease
create_server_connection(void *owner, fiber::quic::QuicUdpEndpoint &endpoint,
                         const fiber::quic::QuicConnection::Options &options) noexcept {
    fiber::quic::QuicConnection::Options owned = options;
    owned.on_destroy = destroy_connection;
    owned.owner = owner;
    owned.ops.create_peer_stream = create_peer_stream;
    return fiber::quic::QuicConnection::Lease::adopt(new (std::nothrow) fiber::quic::QuicConnection(endpoint, owned));
}

// Bind addresses: "" / "*" / "v6" / "v4" (wildcards), "[ipv6]", "[ipv6]:port",
// "host:port" (single colon), "host", or a bare IPv6 literal. The bracketed
// form is what the runner passes ("[::]:443" — dual-stack on Linux).
[[nodiscard]] fiber::common::IoResult<fiber::net::SocketAddress> parse_bind(const std::string &text) noexcept {
    std::string_view host;
    std::uint16_t port = 443;
    std::string error;
    if (!interop::split_host_port(text, host, port, /*allow_bare_ipv6=*/true, /*allow_empty_host=*/true, error)) {
        return std::unexpected(fiber::common::IoErr::Invalid);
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

int run_hq_server(const ServerConfig &config, interop::KeylogWriter &keylog) {
    const auto bind = parse_bind(config.bind);
    if (!bind) {
        std::cerr << "interop server: invalid --bind value: " << config.bind << '\n';
        return 1;
    }

    fiber::event::EventLoop loop;
    HqServerContext ctx{.loop = loop, .config = config};
#if FIBER_ENABLE_QLOG
    std::unique_ptr<fiber::quic::QuicQlogDirectoryFactory> qlog_factory;
    if (!config.qlog_dir.empty()) {
        fiber::quic::QuicQlogDirectoryFactory::Options qlog_opts{};
        qlog_opts.directory = config.qlog_dir;
        qlog_opts.sample_rate = 1;
        qlog_opts.max_active_traces = 1024;
        qlog_opts.async_writer = false;
        qlog_factory = std::make_unique<fiber::quic::QuicQlogDirectoryFactory>(std::move(qlog_opts));
    }
#endif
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
#if FIBER_ENABLE_QLOG
    if (qlog_factory != nullptr) {
        endpoint_options.qlog = qlog_factory->factory();
    }
#endif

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
    fiber::async::spawn(loop, [&endpoint, &loop, &ctx, &config, &start_error]() -> fiber::async::DetachedTask {
        const auto started = endpoint.start();
        if (!started) {
            start_error = 1;
            std::cerr << "interop server: endpoint start failed: " << fiber::common::io_err_name(started.error())
                      << '\n';
            co_await endpoint.shutdown();
            co_await ctx.stream_group.join();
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
        // the leases and in-flight stream tasks, then deregister the socket --
        // all while the loop still turns, because the loop asserts that no
        // poller registration outlives a stop and stream tasks borrow `ctx`.
        co_await endpoint.shutdown();
        co_await ctx.stream_group.join();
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
    FileGuard file_guard{std::fopen(file_path.c_str(), "rb")};
    struct stat st{};
    if (file_guard.file == nullptr || ::fstat(::fileno(file_guard.file), &st) != 0 || !S_ISREG(st.st_mode)) {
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

    const std::size_t file_size = st.st_size > 0 ? static_cast<std::size_t>(st.st_size) : 0;
    fiber::http::HttpHeaders headers(exchange.pool());
    headers.set("Content-Type", "application/octet-stream");
    const bool head_only = exchange.method() == fiber::http::HttpMethod::Head;
    const bool empty_body = head_only || file_size == 0;
    const auto head = co_await send_header(exchange, 200, &headers, fiber::http::HttpBodySpec::ContentLength(file_size),
                                           empty_body);
    if (!head || empty_body) {
        co_return head.has_value();
    }

    std::vector<std::uint8_t> chunk(std::min(kServeChunkBytes, file_size));
    bool ok = true;
    std::size_t remaining = file_size;
    while (remaining > 0) {
        const std::size_t want = std::min(remaining, chunk.size());
        const std::size_t got = std::fread(chunk.data(), 1, want, file_guard.file);
        if (got == 0 || std::ferror(file_guard.file) != 0) {
            ok = false; // short read or I/O error: abort the stream
            break;
        }
        const bool last = got == remaining;
        const auto written = co_await exchange.write_all(chunk.data(), got, last);
        if (!written) {
            ok = false;
            break;
        }
        remaining -= got;
    }
    if (!ok) {
        std::cerr << "interop server: aborted serving " << file_path << '\n';
    }
    co_return ok;
}

int run_h3_server(const ServerConfig &config, interop::KeylogWriter &keylog) {
    const auto bind = parse_bind(config.bind);
    if (!bind) {
        std::cerr << "interop server: invalid --bind value: " << config.bind << '\n';
        return 1;
    }

#if FIBER_ENABLE_QLOG
    std::unique_ptr<fiber::quic::QuicQlogDirectoryFactory> qlog_factory;
    if (!config.qlog_dir.empty()) {
        fiber::quic::QuicQlogDirectoryFactory::Options qlog_opts{};
        qlog_opts.directory = config.qlog_dir;
        qlog_opts.sample_rate = 1;
        qlog_opts.max_active_traces = 1024;
        qlog_opts.async_writer = false;
        qlog_factory = std::make_unique<fiber::quic::QuicQlogDirectoryFactory>(std::move(qlog_opts));
    }
#endif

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

    fiber::http::HttpHandler handler = [&config](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
        const bool served = co_await serve_file_h3(exchange, config);
        if (!served) {
            (void) exchange.abort(fiber::common::IoErr::Canceled);
        }
    };
    fiber::http::Server server(accept_loop, std::move(handler), &worker_group);

    fiber::http::Http3Endpoint::Options h3_options{};
    h3_options.address = *bind;
    h3_options.tls.configure_callback = &fiber::net::configure_tls_with_credential;
    h3_options.tls.configure_ctx = &*credential;
    h3_options.tls.min_version = 0x0304;
    h3_options.tls.max_version = 0x0304;
    h3_options.tls.enable_early_data = config.enable_0rtt;
    if (keylog.valid()) {
        h3_options.tls.keylog = &interop::KeylogWriter::callback;
        h3_options.tls.keylog_ctx = &keylog;
    }
    if (config.versions.count > 0) {
        h3_options.http3.quic_supported_versions = config.versions.versions;
        h3_options.http3.quic_supported_version_count = config.versions.count;
    }
    h3_options.http3.retry = config.retry;
#if FIBER_ENABLE_QLOG
    if (qlog_factory != nullptr) {
        h3_options.http3.qlog = qlog_factory->factory();
    }
#endif
    const auto *h3_endpoint = server.add_endpoint<fiber::http::Http3Endpoint>(std::move(h3_options));
    if (h3_endpoint == nullptr) {
        worker_group.stop();
        worker_group.join();
        return 1;
    }
    const auto started = server.start();
    if (!started) {
        std::cerr << "interop server: bind failed: " << fiber::common::io_err_name(started.error()) << '\n';
        worker_group.stop();
        worker_group.join();
        return 1;
    }

    std::cout << "interop server: h3 listening on " << h3_endpoint->local_addr().to_string()
              << " www=" << config.www_root << " workers=" << config.h3_workers
              << " retry=" << (config.retry ? "on" : "off") << " 0rtt=" << (config.enable_0rtt ? "on" : "off") << '\n';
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
           "  --retry              require QUIC address validation (Retry)\n"
           "  --enable-0rtt        accept TLS 0-RTT early data\n"
           "  --workers N          h3 worker event loops (default 2)\n"
           "  --keylog FILE        NSS key log file ($SSLKEYLOGFILE)\n"
           "  --qlog-dir DIR       QLog output directory ($QLOGDIR)\n"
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
        } else if (arg == "--qlog-dir") {
            const char *value = next_value();
            if (value == nullptr) {
                error = "--qlog-dir requires a value";
                return false;
            }
            config.qlog_dir = value;
        } else {
            error = "unknown option: " + std::string(arg);
            return false;
        }
    }
    if (config.mode != "hq-interop" && config.mode != "h3") {
        error = "--mode must be hq-interop or h3";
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

    return config.mode == "h3" ? run_h3_server(config, keylog) : run_hq_server(config, keylog);
}
