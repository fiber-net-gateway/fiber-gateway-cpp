// fiber_quic_interop_client: quic-interop-runner client endpoint
// (feature/quic_interop_runner_plan.md §1.2). Two modes:
//
//   hq-interop  raw QUIC + "GET /<file>\r\n" per URL on one bidirectional
//               stream each (ALPN "hq-interop"), downloads to --out.
//   h3          the fiber h3 client stack (Http3Client + per-URL exchanges).
//
// All URLs are fetched concurrently on one connection (transfer /
// multiplexing). --resume splits them over two connections, the second
// resuming the TLS session of the first; --zerortt additionally sends the
// second connection's requests as 0-RTT before the handshake completes. The
// client exits 0 only when every URL downloaded completely.

#include <sys/stat.h>

#include <array>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>
#include <memory>
#include <new>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <fiber/async/ReadyAwaiter.h>
#include <fiber/async/Sleep.h>
#include <fiber/async/Spawn.h>
#include <fiber/async/Task.h>
#include <fiber/async/WaitGroup.h>
#include <fiber/common/IoError.h>
#include <fiber/common/mem/BufPool.h>
#include <fiber/common/mem/IoBuf.h>
#include <fiber/common/mem/IoBufChain.h>
#include <fiber/event/EventLoop.h>
#include <fiber/http/ClientHttp3Exchange.h>
#include <fiber/http/ClientHttp3Types.h>
#include <fiber/http/Http3Client.h>
#include <fiber/http/Http3ClientConnection.h>
#include <fiber/net/IpAddress.h>
#include <fiber/net/SocketAddress.h>
#include <fiber/net/TrustStore.h>
#include <fiber/quic/QuicConnection.h>
#include <fiber/quic/QuicLocalStreamGate.h>
#if FIBER_ENABLE_QLOG
#include <fiber/quic/QuicQlogFileSink.h>
#endif
#include <fiber/quic/QuicStream.h>
#include <fiber/quic/QuicUdpEndpoint.h>
#include <fiber/tls/TlsConfig.h>

#include "InteropCommon.h"

namespace {

using namespace std::chrono_literals;

constexpr std::string_view kHqInteropAlpn[] = {"hq-interop"};

// Mirrors the server's windows (plan §1.2) so neither side throttles the
// other: 64 MiB connection / 16 MiB stream receive, >= 1024 local streams.
constexpr std::uint64_t kConnRecvLimit = 64ULL * 1024 * 1024;
constexpr std::size_t kStreamBufferLimit = 16U << 20;
constexpr std::uint64_t kMaxLocalStreams = 1024;

// 30 s: under the runner's 30 % handshakeloss/corruption scenarios a wedged
// Initial flight recovers via the client's flat-cadence PTO probes (one per
// ~1 s), and a serial 50-connection run must fit the 300 s testcase budget —
// normal connections still establish in one RTT.
constexpr auto kConnectTimeout = 30s;
constexpr auto kStreamIoTimeout = 30s;
// Maximum wait for peer MAX_STREAMS credit while attaching a local stream.
constexpr auto kStreamCreditStall = 30s;
// The resumption session must arrive (as a NewSessionTicket) before the first
// connection closes, or the second connection silently degrades to a full
// handshake and the resumption/zerortt testcases fail.
constexpr auto kSessionWaitTimeout = 5s;
// NEW_TOKEN storage cap (QuicClientConnectParams caps at 16 KiB).
constexpr std::size_t kMaxTokenBytes = 16U << 10;
// Response read granularity (drain_response / h3 read_body).
constexpr std::size_t kReadChunkBytes = 64U << 10;

struct ClientConfig {
    std::string out_dir = "/downloads";
    std::string mode = "hq-interop";
    std::string ca_file;
    std::string qlog_dir;
    interop::VersionSelection versions{}; // count 0 = v1 only, no version_information
    bool insecure = false;
    bool resume = false;
    bool zerortt = false;
    // --key-update: ask for a locally-initiated key update (RFC 9001 §6) once
    // the connection is established; the flip rides on the next outbound
    // 1-RTT packet whose safety gates pass, i.e. mid-transfer.
    bool key_update = false;
    // --multiconnect: one fresh connection per URL, serially (the runner's
    // multiconnect / handshakeloss / handshakecorruption subtest).
    bool multiconnect = false;
    // --cipher: TLS 1.3 suite override (empty = engine default). Borrowed by
    // QuicClientConnectParams, so it must live as long as the connections —
    // it does: the config is main()-scoped.
    std::vector<std::uint16_t> cipher_suites;
    std::vector<interop::RequestTarget> targets;
};

// Session material carried from connection 1 to connection 2 (resumption /
// 0-RTT). Written from the connection ops callbacks on the loop; read between
// connections, when nothing else runs.
struct SessionStore {
    fiber::tls::TlsSessionState session{};
    bool have_session = false;
    fiber::quic::QuicTransportSettings remembered{};
    bool have_remembered = false;
    bool early_data_rejected = false;
    std::array<std::uint8_t, kMaxTokenBytes> token{};
    std::size_t token_len = 0;
};

struct InteropStream {
    fiber::quic::QuicStream stream;
    bool stream_detached = false;
    bool app_done = false;

    InteropStream() noexcept : stream(this, &InteropStream::on_detached) {}

    static void on_detached(void *owner, fiber::quic::QuicStream & /*unused*/) noexcept {
        auto *self = static_cast<InteropStream *>(owner);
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

struct InteropStreamHandle {
    InteropStream *ptr = nullptr;

    InteropStreamHandle() noexcept = default;
    explicit InteropStreamHandle(InteropStream *p) noexcept : ptr(p) {}
    InteropStreamHandle(const InteropStreamHandle &) = delete;
    InteropStreamHandle &operator=(const InteropStreamHandle &) = delete;
    InteropStreamHandle(InteropStreamHandle &&other) noexcept : ptr(other.ptr) { other.ptr = nullptr; }
    InteropStreamHandle &operator=(InteropStreamHandle &&other) noexcept {
        if (this != &other) {
            reset();
            ptr = other.ptr;
            other.ptr = nullptr;
        }
        return *this;
    }
    ~InteropStreamHandle() { reset(); }

    void reset() noexcept {
        if (ptr != nullptr) {
            InteropStream *p = ptr;
            ptr = nullptr;
            p->finish_app();
        }
    }

    [[nodiscard]] explicit operator bool() const noexcept { return ptr != nullptr; }
    [[nodiscard]] fiber::quic::QuicStream &stream() const noexcept { return ptr->stream; }
};

void destroy_stream(void * /*unused*/, fiber::quic::QuicStream &stream) noexcept { delete &stream; }

fiber::quic::QuicPeerStreamResult create_peer_stream(void * /*unused*/, std::uint64_t /*unused*/,
                                                     fiber::quic::QuicConnection & /*unused*/) noexcept {
    return fiber::quic::QuicPeerStreamResult::accept(new (std::nothrow)
                                                             fiber::quic::QuicStream(nullptr, destroy_stream));
}

// ---- shared plumbing -------------------------------------------------------

[[nodiscard]] std::string download_file_name(const interop::RequestTarget &target) {
    const std::string_view path = target.path;
    const std::size_t slash = path.rfind('/');
    std::string name(path.substr(slash + 1));
    if (name.empty()) {
        // Path ends in '/': flatten the whole path so the name stays unique.
        name = "root";
        for (const char c: path) {
            name.push_back(c == '/' ? '_' : c);
        }
    }
    return name;
}

struct OutputFile {
    std::FILE *file = nullptr;

    ~OutputFile() {
        if (file != nullptr) {
            (void) std::fclose(file);
        }
    }

    [[nodiscard]] bool close() noexcept {
        if (file == nullptr) {
            return true;
        }
        std::FILE *handle = file;
        file = nullptr;
        return std::fclose(handle) == 0;
    }
};

// Writes one drained IoBufChain to the file; false on I/O failure.
[[nodiscard]] bool write_chain(std::FILE *file, fiber::mem::IoBufChain &chunk) noexcept {
    while (fiber::mem::IoBufNode *node = chunk.pop_front_node()) {
        const fiber::mem::IoBuf &view = node->buf;
        const bool ok =
                view.readable() == 0 || std::fwrite(view.readable_data(), 1, view.readable(), file) == view.readable();
        fiber::event::EventLoop::current().io_buf_node_pool().release(node);
        if (!ok) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool ensure_output_dir(const std::string &dir) noexcept {
    if (::mkdir(dir.c_str(), 0755) == 0) {
        return true;
    }
    struct stat info{};
    return ::stat(dir.c_str(), &info) == 0 && S_ISDIR(info.st_mode);
}

// Verification roots: the runner's CA (or the system roots when run by hand).
// Nullptr when --insecure. TrustStore::create returns the object by
// unique_ptr (it is NonMovable). `error` is set on failure.
[[nodiscard]] std::unique_ptr<fiber::net::TrustStore> make_trust_store(const ClientConfig &config,
                                                                       std::string &error) noexcept {
    if (config.insecure) {
        return nullptr;
    }
    const auto trust_options = config.ca_file.empty() ? fiber::net::TrustStoreOptions::system()
                                                      : fiber::net::TrustStoreOptions::from_file(config.ca_file);
    auto created = fiber::net::TrustStore::create(trust_options);
    if (!created) {
        error = "trust store initialization failed: " + std::string(fiber::common::io_err_name(created.error()));
        return nullptr;
    }
    return std::move(*created);
}

// ---- hq-interop mode -------------------------------------------------------

struct HqConnectionOwner {
    SessionStore &store;
    fiber::quic::QuicLocalStreamGate *gate = nullptr;
};

// Client-role ops callbacks. `owner` points at HqConnectionOwner.
bool on_new_tls_session(void *owner, fiber::quic::QuicConnection &connection,
                        fiber::tls::TlsSessionState &&session) noexcept {
    SessionStore &store = static_cast<HqConnectionOwner *>(owner)->store;
    store.session = std::move(session);
    store.have_session = true;
    // Seed conn2's flow-control limits with the values observed on conn1 so
    // 0-RTT frames pass the remembered-parameter validation (RFC 9000 §7.4.1).
    if (connection.peer_transport_params_received()) {
        store.remembered = connection.peer_transport().params;
        store.have_remembered = true;
    }
    return true;
}

void on_new_token(void *owner, fiber::quic::QuicConnection & /*unused*/, const std::uint8_t *token,
                  std::size_t token_len) noexcept {
    if (token == nullptr || token_len == 0 || token_len > kMaxTokenBytes) {
        return;
    }
    SessionStore &store = static_cast<HqConnectionOwner *>(owner)->store;
    std::memcpy(store.token.data(), token, token_len);
    store.token_len = token_len;
}

void on_early_data_rejected(void *owner) noexcept {
    static_cast<HqConnectionOwner *>(owner)->store.early_data_rejected = true;
}

void on_state_change(void *owner, fiber::quic::QuicConnection & /*unused*/) noexcept {
    if (auto *gate = static_cast<HqConnectionOwner *>(owner)->gate; gate != nullptr) {
        gate->on_state_change();
    }
}

void on_capacity_change(void *owner, fiber::quic::QuicConnection & /*unused*/) noexcept {
    if (auto *gate = static_cast<HqConnectionOwner *>(owner)->gate; gate != nullptr) {
        gate->on_capacity_change();
    }
}

// Reads the response into `file` until fin; false on stream error.
fiber::async::Task<bool> drain_response(fiber::quic::QuicStream &stream, std::FILE *file) noexcept {
    for (;;) {
        fiber::mem::IoBufChain chunk;
        const auto deadline = fiber::async::detail::ready_deadline_from_timeout(kStreamIoTimeout);
        for (;;) {
            const auto read = stream.try_read(kReadChunkBytes, chunk);
            if (read) {
                break;
            }
            if (read.error() != fiber::common::IoErr::WouldBlock) {
                co_return false;
            }
            const auto ready = co_await fiber::async::ReadableAwaiter<fiber::quic::QuicStream>(stream, deadline);
            if (!ready) {
                co_return false;
            }
        }
        if (!write_chain(file, chunk)) {
            co_return false;
        }
        if (chunk.complete()) {
            co_return true;
        }
    }
}

// One GET on one locally initiated stream, for the established-connection
// path: wait for stream credit through the gate, open the file, write the
// request, and drain the response.
fiber::async::Task<bool> hq_get(fiber::quic::QuicLocalStreamGate &gate, const interop::RequestTarget &target,
                                const std::string &out_dir, std::string &error) noexcept {
    std::unique_ptr<InteropStream> holder(new (std::nothrow) InteropStream());
    if (!holder) {
        error = "stream allocation failed";
        co_return false;
    }
    const auto attached = co_await gate.attach(holder->stream, fiber::quic::QuicStreamType::Bidirectional,
                                               kStreamCreditStall, fiber::quic::QuicStreamEarlyDataMode::OneRttOnly);
    if (!attached || *attached == nullptr) {
        error = "cannot open stream for " + target.url;
        co_return false;
    }
    // Keep stream storage alive until both this coroutine finishes and QUIC
    // detaches the stream.
    InteropStreamHandle handle(holder.release());
    fiber::quic::QuicStream &stream = handle.stream();

    // Open the output file only after stream credit is acquired so a 2000-URL
    // multiplexing fan-out never exceeds RLIMIT_NOFILE while queued.
    const std::string out_path = out_dir + "/" + download_file_name(target);
    OutputFile out_file{std::fopen(out_path.c_str(), "wb")};
    if (out_file.file == nullptr) {
        error = "cannot open output file: " + out_path;
        (void) stream.reset(0);
        co_return false;
    }

    // QuicStream::try_write returns after the first payload batch; the fin goes
    // out with the final one. The request line is ~30 bytes against a 16 MiB
    // stream window, so the retry loop is formality, not hot path.
    const std::string request = "GET " + target.path + "\r\n";
    const auto *data = reinterpret_cast<const std::uint8_t *>(request.data());
    std::size_t remaining = request.size();
    const auto write_deadline = fiber::async::detail::ready_deadline_from_timeout(kStreamIoTimeout);
    while (remaining > 0) {
        const auto written = stream.try_write(data, remaining, true);
        if (!written) {
            if (written.error() == fiber::common::IoErr::WouldBlock) {
                const auto ready =
                        co_await fiber::async::WritableAwaiter<fiber::quic::QuicStream>(stream, write_deadline);
                if (!ready) {
                    error = "request write failed for " + target.url;
                    co_return false;
                }
                continue;
            }
            error = "request write failed for " + target.url;
            co_return false;
        }
        data += *written;
        remaining -= *written;
    }

    if (!co_await drain_response(stream, out_file.file)) {
        error = "response read failed for " + target.url;
        co_return false;
    }
    if (!out_file.close()) {
        error = "output close failed for " + out_path;
        co_return false;
    }
    co_return true;
}

// 0-RTT phase: opens the stream and queues the request BEFORE the handshake
// completes (QuicStreamEarlyDataMode::ReplaySafe), so the GET line travels as
// early data — which is what the zerortt testcase measures. Returns a handle
// keeping the stream storage alive until the reader finishes and QUIC detaches
// it. An empty handle means failure.
[[nodiscard]] InteropStreamHandle hq_get_early_write(fiber::quic::QuicConnection &connection,
                                                     const interop::RequestTarget &target,
                                                     std::string &error) noexcept {
    std::unique_ptr<InteropStream> holder(new (std::nothrow) InteropStream());
    if (!holder) {
        error = "stream allocation failed";
        return {};
    }
    const auto attached = connection.try_attach_local_stream(holder->stream, fiber::quic::QuicStreamType::Bidirectional,
                                                             fiber::quic::QuicStreamEarlyDataMode::ReplaySafe);
    if (!attached || *attached == nullptr) {
        error = "cannot open 0-RTT stream for " + target.url;
        return {};
    }
    InteropStreamHandle handle(holder.release());
    fiber::quic::QuicStream &stream = handle.stream();

    const std::string request = "GET " + target.path + "\r\n";
    const auto *data = reinterpret_cast<const std::uint8_t *>(request.data());
    const auto appended = stream.try_write(data, request.size(), true);
    if (!appended || *appended != request.size()) {
        error = "0-RTT request write failed for " + target.url;
        return {};
    }
    return handle;
}

// Reads one already-written 0-RTT stream's response to a file. The stream
// handle is by value on purpose: the coroutine frame must own it across the
// parked read, or QUIC may delete the stream on detach mid-suspension.
// NOLINTNEXTLINE(performance-unnecessary-value-param)
fiber::async::Task<bool> hq_get_early_read(InteropStreamHandle stream_handle, const interop::RequestTarget &target,
                                           const std::string &out_dir, std::string &error) noexcept {
    const std::string out_path = out_dir + "/" + download_file_name(target);
    OutputFile out_file{std::fopen(out_path.c_str(), "wb")};
    if (out_file.file == nullptr) {
        error = "cannot open output file: " + out_path;
        co_return false;
    }

    if (!co_await drain_response(stream_handle.stream(), out_file.file)) {
        error = "response read failed for " + target.url;
        co_return false;
    }
    if (!out_file.close()) {
        error = "output close failed for " + out_path;
        co_return false;
    }
    co_return true;
}

struct HqClientContext {
    fiber::event::EventLoop &loop;
    const ClientConfig &config;
    interop::KeylogWriter &keylog;
    fiber::net::SocketAddress remote;
    std::unique_ptr<fiber::net::TrustStore> trust_store;
    SessionStore store{};
};

[[nodiscard]] fiber::quic::QuicConnection::Options make_client_options(fiber::quic::QuicUdpEndpoint &endpoint,
                                                                       HqClientContext &ctx,
                                                                       HqConnectionOwner &conn_owner) noexcept {
    fiber::quic::QuicConnection::Options options{};
    options.role = fiber::quic::QuicConnectionRole::Client;
    options.local_addr = endpoint.local_addr();
    options.remote_addr = ctx.remote;
    if (ctx.config.versions.count > 0) {
        // Start on the first listed version (the bootstrap every server can
        // answer); the rest are upgrade targets. RFC 9368 §3 lists Available
        // Versions in descending preference, and peers read it exactly that
        // way — picoquic and ngtcp2 only switch a connection to v2 when a
        // non-original version tops the client's list (`--versions v1,v2`
        // must therefore advertise [v2, v1], matching both their wire
        // formats). The bootstrap version stays in the list, advertised last.
        options.version = ctx.config.versions.versions[0];
        options.version_preference_count = ctx.config.versions.count;
        for (std::size_t i = 1; i < ctx.config.versions.count; ++i) {
            options.version_preference[i - 1] = ctx.config.versions.versions[i];
        }
        options.version_preference[ctx.config.versions.count - 1] = ctx.config.versions.versions[0];
    } else {
        options.version = fiber::quic::kQuicVersion1;
    }
    // recv_flow feeds the advertised windows (the connection constructor
    // derives initial_max_data / initial_max_stream_data_* from it).
    options.recv_flow.conn_recv_limit = kConnRecvLimit;
    options.recv_flow.stream_buffer_limit = kStreamBufferLimit;
    options.max_local_bidirectional_streams = kMaxLocalStreams;
    options.max_local_unidirectional_streams = kMaxLocalStreams;
    options.ops.create_peer_stream = create_peer_stream;
    options.ops.on_new_tls_session = on_new_tls_session;
    options.ops.on_new_token = on_new_token;
    options.ops.on_early_data_rejected = on_early_data_rejected;
    options.ops.on_state_change = on_state_change;
    options.ops.on_capacity_change = on_capacity_change;
    options.owner = &conn_owner;
    return options;
}

[[nodiscard]] fiber::quic::QuicClientConnectParams make_connect_params(HqClientContext &ctx, bool second) noexcept {
    fiber::quic::QuicClientConnectParams params{};
    params.tls.security.trust_store = ctx.trust_store.get();
    params.tls.security.verify_peer = !ctx.config.insecure;
    params.tls.min_version = 0x0304;
    params.tls.max_version = 0x0304;
    params.tls.alpn = kHqInteropAlpn;
    params.tls.server_name = ctx.config.targets.front().host;
    params.tls.verify_name = ctx.config.targets.front().host;
    params.tls.cipher_suites = ctx.config.cipher_suites;
    params.allow_insecure = ctx.config.insecure;
    if (ctx.keylog.valid()) {
        params.tls.keylog = &interop::KeylogWriter::callback;
        params.tls.keylog_ctx = &ctx.keylog;
    }
    if (second && ctx.store.have_session) {
        SessionStore &store = ctx.store;
        params.resumption_session = &store.session;
        if (store.token_len > 0) {
            params.token = store.token.data();
            params.token_len = store.token_len;
        }
        if (ctx.config.zerortt && store.have_remembered) {
            params.enable_early_data = true;
            params.remembered_peer_transport = &store.remembered;
        }
    }
    return params;
}

// Tears a caller-owned connection down far enough to destroy it: an immediate
// close if it is still open, then the detach wait.
fiber::async::Task<void> close_and_wait(fiber::quic::QuicConnection &connection) noexcept {
    if (!connection.terminal_closing()) {
        connection.close_immediately();
    }
    co_await connection.wait_closed();
}

// One connection over `urls`: connect, fetch everything, close. `second`
// selects the resumption session (and 0-RTT, when --zerortt made it
// available); `wait_for_session` parks briefly before closing so a pending
// NewSessionTicket can still be captured (conn1 of a --resume run). The
// connection storage is caller-owned and frame-local.
fiber::async::Task<bool> hq_connection_run(HqClientContext &ctx, fiber::quic::QuicUdpEndpoint &endpoint,
                                           std::vector<const interop::RequestTarget *> urls, bool second,
                                           bool wait_for_session, std::string &error) noexcept {
    auto identity = endpoint.allocate_client_identity();
    if (!identity) {
        error = "client identity allocation failed: " + std::string(fiber::common::io_err_name(identity.error()));
        co_return false;
    }
    HqConnectionOwner conn_owner{.store = ctx.store, .gate = nullptr};
    fiber::quic::QuicConnection::Options options = make_client_options(endpoint, ctx, conn_owner);
    options.original_destination_connection_id = identity->original_destination_connection_id;
    options.initial_destination_connection_id = identity->original_destination_connection_id;
    options.remote_connection_id = identity->original_destination_connection_id;
    options.local_connection_id = identity->local_connection_id;

    auto connection = std::make_unique<fiber::quic::QuicConnection>(endpoint, options);
    fiber::quic::QuicClientConnectParams params = make_connect_params(ctx, second);
    const auto connected = connection->connect(params);
    if (!connected) {
        error = "connect failed: " + std::string(fiber::common::io_err_name(connected.error()));
        co_await close_and_wait(*connection);
        co_return false;
    }

    bool ok = true;
    if (params.enable_early_data) {
        // 0-RTT two-phase: attach ReplaySafe streams and queue every request
        // BEFORE waiting for the handshake — the GET lines then travel as
        // early data, which is what the zerortt testcase measures. The vector
        // holds the pinning leases; each entry is moved into its reader below.
        std::vector<InteropStreamHandle> early_streams;
        early_streams.reserve(urls.size());
        for (const interop::RequestTarget *target: urls) {
            InteropStreamHandle stream = hq_get_early_write(*connection, *target, error);
            if (!stream) {
                ok = false;
                break;
            }
            early_streams.push_back(std::move(stream));
        }
        if (ok) {
            const auto established = co_await connection->wait_established(kConnectTimeout);
            if (!established) {
                error = "0-RTT connection did not establish: " +
                        std::string(fiber::common::io_err_name(established.error()));
                ok = false;
            } else if (ctx.store.early_data_rejected) {
                error = "server rejected 0-RTT early data";
                ok = false;
            }
        }
        if (ok) {
            fiber::async::WaitGroup group;
            group.add(early_streams.size());
            std::string first_error;
            for (std::size_t i = 0; i < early_streams.size(); ++i) {
                fiber::async::spawn(
                        ctx.loop,
                        [&group, &first_error, &urls, &early_streams, &ctx, i]() -> fiber::async::DetachedTask {
                            std::string local_error;
                            const bool got = co_await hq_get_early_read(std::move(early_streams[i]), *urls[i],
                                                                        ctx.config.out_dir, local_error);
                            if (!got && first_error.empty()) {
                                first_error = local_error;
                            }
                            group.done();
                        });
            }
            co_await group.join();
            if (!first_error.empty()) {
                error = first_error;
                ok = false;
            }
        }
    } else {
        const auto established = co_await connection->wait_established(kConnectTimeout);
        if (!established) {
            error = "connection did not establish: " + std::string(fiber::common::io_err_name(established.error()));
            ok = false;
        }
        if (ok && ctx.config.key_update) {
            // The update needs a confirmed handshake (HANDSHAKE_DONE, ~1 RTT
            // after establishment) plus one acked 1-RTT generation; the phase
            // flip then lands mid-transfer with requests in flight.
            const auto confirmed = co_await connection->wait_confirmed(kConnectTimeout);
            if (!confirmed) {
                error = "connection did not confirm: " + std::string(fiber::common::io_err_name(confirmed.error()));
                ok = false;
            } else {
                const auto requested = connection->request_key_update();
                if (!requested) {
                    error = "key update request rejected: " +
                            std::string(fiber::common::io_err_name(requested.error()));
                    ok = false;
                }
            }
        }
        if (ok) {
            fiber::quic::QuicLocalStreamGate gate(*connection);
            conn_owner.gate = &gate;
            {
                fiber::async::WaitGroup group;
                group.add(urls.size());
                std::string first_error;
                for (const auto *url: urls) {
                    fiber::async::spawn(
                            ctx.loop, [&group, &first_error, &gate, &ctx, url]() -> fiber::async::DetachedTask {
                                std::string local_error;
                                const bool got = co_await hq_get(gate, *url, ctx.config.out_dir, local_error);
                                if (!got && first_error.empty()) {
                                    first_error = local_error;
                                }
                                group.done();
                            });
                }
                co_await group.join();
                if (!first_error.empty()) {
                    error = first_error;
                    ok = false;
                }
            }
            conn_owner.gate = nullptr;
        }
    }

    if (wait_for_session && !ctx.store.have_session) {
        // The ticket is issued right after the handshake; give it a moment
        // before the close cuts the connection.
        const auto deadline = ctx.loop.now() + kSessionWaitTimeout;
        while (!ctx.store.have_session && ctx.loop.now() < deadline) {
            co_await fiber::async::sleep(20ms);
        }
    }

    co_await close_and_wait(*connection);
    co_return ok;
}

fiber::async::Task<bool> run_hq_client(HqClientContext &ctx, fiber::quic::QuicUdpEndpoint &endpoint,
                                       std::string &error) noexcept {
    const ClientConfig &config = ctx.config;
    if (config.targets.empty()) {
        error = "no URLs given";
        co_return false;
    }

    if (config.multiconnect) {
        // handshakeloss / handshakecorruption map to the runner's multiconnect
        // subtest: one fresh connection per URL, serially. Each connection
        // handshakes under the scenario's loss/corruption profile, which is
        // what the check counts (exactly as many handshakes as URLs).
        for (const interop::RequestTarget &target: config.targets) {
            std::vector<const interop::RequestTarget *> one;
            one.push_back(&target);
            if (!co_await hq_connection_run(ctx, endpoint, std::move(one), false, false, error)) {
                co_return false;
            }
        }
        co_return true;
    }

    if (!config.resume) {
        std::vector<const interop::RequestTarget *> urls;
        urls.reserve(config.targets.size());
        for (const interop::RequestTarget &target: config.targets) {
            urls.push_back(&target);
        }
        co_return co_await hq_connection_run(ctx, endpoint, std::move(urls), false, false, error);
    }

    // Resumption / 0-RTT: connection 1 runs a full handshake (one URL) and
    // collects the session; connection 2 resumes it for the rest.
    std::vector<const interop::RequestTarget *> rest;
    rest.reserve(config.targets.size() - 1);
    for (std::size_t i = 1; i < config.targets.size(); ++i) {
        rest.push_back(&config.targets[i]);
    }

    std::vector<const interop::RequestTarget *> first;
    first.push_back(&config.targets.front());
    if (!co_await hq_connection_run(ctx, endpoint, std::move(first), false, true, error)) {
        co_return false;
    }
    if (!ctx.store.have_session) {
        error = "no session ticket received on the first connection";
        co_return false;
    }
    if (rest.empty()) {
        co_return true;
    }
    co_return co_await hq_connection_run(ctx, endpoint, std::move(rest), true, false, error);
}

// ---- h3 mode ----------------------------------------------------------------

fiber::async::Task<bool> h3_get(fiber::http::Http3ClientConnection &connection, const interop::RequestTarget &target,
                                const std::string &out_dir, std::string &error) noexcept {
    const std::string out_path = out_dir + "/" + download_file_name(target);
    OutputFile out_file{std::fopen(out_path.c_str(), "wb")};
    if (out_file.file == nullptr) {
        error = "cannot open output file: " + out_path;
        co_return false;
    }

    fiber::mem::BufPool pool;
    fiber::http::ClientHttp3Exchange exchange = connection.open_exchange(pool);
    fiber::http::Http3RequestHead head{
            .method = fiber::http::HttpMethod::Get,
            .scheme = "https",
            .authority = target.authority,
            .path = target.path,
            .headers = nullptr,
    };
    const auto sent = co_await exchange.send_request_header(head, true, kStreamIoTimeout);
    if (!sent) {
        error = "request header send failed for " + target.url;
        (void) exchange.abort(sent.error());
        co_return false;
    }

    int status = 0;
    for (;;) {
        const auto response_head = co_await exchange.read_header(kStreamIoTimeout);
        if (!response_head) {
            error = "response header read failed for " + target.url;
            (void) exchange.abort(response_head.error());
            co_return false;
        }
        if (*response_head == nullptr) {
            error = "response ended before headers for " + target.url;
            (void) exchange.abort(fiber::common::IoErr::Invalid);
            co_return false;
        }
        if ((*response_head)->kind == fiber::http::OutgoingHeaderKind::Informational) {
            continue;
        }
        status = (*response_head)->status_code;
        break;
    }
    if (status != 200) {
        error = "unexpected status " + std::to_string(status) + " for " + target.url;
        (void) exchange.abort(fiber::common::IoErr::Invalid);
        co_return false;
    }

    bool complete = false;
    while (!complete) {
        auto chunk = co_await exchange.read_body(kReadChunkBytes, kStreamIoTimeout);
        if (!chunk) {
            error = "response body read failed for " + target.url;
            (void) exchange.abort(chunk.error());
            co_return false;
        }
        if (!write_chain(out_file.file, *chunk)) {
            error = "output write failed for " + out_path;
            (void) exchange.abort(fiber::common::IoErr::Io);
            co_return false;
        }
        complete = chunk->complete() && exchange.outcome() == fiber::http::Http3RequestOutcome::Complete;
    }
    if (!out_file.close()) {
        error = "output close failed for " + out_path;
        (void) exchange.abort(fiber::common::IoErr::Io);
        co_return false;
    }
    co_return true;
}

fiber::async::Task<bool> run_h3_client(fiber::event::EventLoop &loop, const ClientConfig &config,
                                       interop::KeylogWriter &keylog, fiber::net::SocketAddress remote,
                                       std::string &error) noexcept {
#if FIBER_ENABLE_QLOG
    std::unique_ptr<fiber::quic::QuicQlogDirectoryFactory> qlog_factory;
    if (!config.qlog_dir.empty()) {
        fiber::quic::QuicQlogDirectoryFactory::Options qlog_opts{};
        qlog_opts.directory = config.qlog_dir;
        qlog_opts.sample_rate = 1;
        qlog_opts.async_writer = false;
        qlog_factory = std::make_unique<fiber::quic::QuicQlogDirectoryFactory>(std::move(qlog_opts));
    }
#endif
    fiber::quic::QuicUdpEndpoint endpoint(loop);
    fiber::quic::QuicUdpEndpoint::EndpointOptions endpoint_options{};
    endpoint_options.bind_addr =
            remote.ip().is_v4() ? fiber::net::SocketAddress::any_v4(0) : fiber::net::SocketAddress::any_v6(0);
    // An exclusive port: SO_REUSEADDR can let bind(0) select a port already
    // handed to another endpoint and route QUIC replies to the wrong one.
    endpoint_options.udp.reuse_addr = false;
    endpoint_options.max_connections = 8;
#if FIBER_ENABLE_QLOG
    if (qlog_factory != nullptr) {
        endpoint_options.qlog = qlog_factory->factory();
    }
#endif
    const auto initialized = endpoint.init(endpoint_options);
    if (!initialized) {
        error = "endpoint init failed: " + std::string(fiber::common::io_err_name(initialized.error()));
        co_return false;
    }
    const auto started = endpoint.start();
    if (!started) {
        error = "endpoint start failed: " + std::string(fiber::common::io_err_name(started.error()));
        co_return false;
    }

    std::unique_ptr<fiber::net::TrustStore> trust_store = make_trust_store(config, error);
    if (trust_store == nullptr && !config.insecure) {
        // error set by make_trust_store
        co_await endpoint.shutdown();
        co_return false;
    }
    fiber::http::Http3Client::Options client_options{};
    client_options.tls.trust_store = trust_store.get();
    client_options.tls.verify_peer = !config.insecure;
    fiber::http::Http3Client client(endpoint, client_options);

    fiber::http::Http3ClientConnectOptions connect_options{};
    connect_options.remote_addr = remote;
    connect_options.server_name = config.targets.front().host;
    connect_options.handshake_timeout = kConnectTimeout;
    connect_options.allow_insecure = config.insecure;
    if (keylog.valid()) {
        connect_options.keylog = &interop::KeylogWriter::callback;
        connect_options.keylog_ctx = &keylog;
    }
    if (config.versions.count > 0) {
        connect_options.quic_version = config.versions.versions[0];
        connect_options.quic_version_preference_count = config.versions.count;
        for (std::size_t i = 1; i < config.versions.count; ++i) {
            connect_options.quic_version_preference[i - 1] = config.versions.versions[i];
        }
        connect_options.quic_version_preference[config.versions.count - 1] = config.versions.versions[0];
    } else {
        // Pin v1: the default preference {v2, v1} advertises v2 in the QUIC
        // version_information, and a server supporting both would
        // compatible-negotiate the connection to v2 — the runner's http3
        // testcase requires exactly v1 in the server's Initials.
        connect_options.quic_version_preference[0] = fiber::quic::kQuicVersion1;
        connect_options.quic_version_preference_count = 1;
    }
    fiber::http::Http3ClientConnection connection(client, connect_options);
    const auto connected = co_await connection.connect();
    if (!connected) {
        // connect() leaves the connection closed and detached on every
        // failure path; only the endpoint needs tearing down.
        error = "h3 connect failed: " + std::string(fiber::common::io_err_name(connected.error().io_error));
        co_await endpoint.shutdown();
        co_return false;
    }

    bool ok = true;
    {
        fiber::async::WaitGroup group;
        group.add(config.targets.size());
        std::string first_error;
        for (const interop::RequestTarget &target: config.targets) {
            fiber::async::spawn(loop,
                                [&group, &first_error, &connection, &target, &config]() -> fiber::async::DetachedTask {
                                    std::string local_error;
                                    const bool got = co_await h3_get(connection, target, config.out_dir, local_error);
                                    if (!got && first_error.empty()) {
                                        first_error = local_error;
                                    }
                                    group.done();
                                });
        }
        co_await group.join();
        if (!first_error.empty()) {
            error = first_error;
            ok = false;
        }
    }

    // Teardown before the frame objects die: immediate close, one joiner
    // parked on wait_closed(), and the endpoint shutdown cutting any closing
    // period short before the join settles.
    connection.shutdown(fiber::http::Http3ErrorCode::RequestCancelled);
    fiber::async::WaitGroup close_group;
    close_group.add(1);
    fiber::async::spawn(loop, [&close_group, &connection]() -> fiber::async::DetachedTask {
        co_await connection.wait_closed();
        close_group.done();
    });
    co_await endpoint.shutdown();
    co_await close_group.join();
    co_return ok;
}

// ---- CLI ---------------------------------------------------------------------

void print_usage(std::ostream &out) {
    out << "usage: fiber_quic_interop_client <https-url>... [options]\n"
           "\n"
           "  --out DIR         download directory (default /downloads)\n"
           "  --mode hq-interop|h3\n"
           "                    application protocol (default hq-interop)\n"
           "  --insecure        skip peer certificate verification\n"
           "  --ca-file FILE    trusted CA bundle or certificate (default system roots)\n"
           "  --versions v1,v2  wire versions: first = the bootstrap Initial\n"
           "                    version, the rest = upgrade targets, advertised as\n"
           "                    preferred ahead of it (default v1 only)\n"
           "  --resume          two connections: the second resumes the first's session\n"
           "  --zerortt         with --resume: send the second connection's requests\n"
           "                    as 0-RTT before the handshake completes\n"
           "  --key-update      ask for a locally-initiated key update (RFC 9001\n"
           "                    §6) once the handshake is confirmed; the flip lands\n"
           "                    mid-transfer (keyupdate testcase)\n"
           "  --multiconnect    one fresh connection per URL, serially\n"
           "                    (multiconnect / handshakeloss / handshakecorruption)\n"
           "  --cipher NAME     TLS 1.3 suite override: chacha20 | aes128gcm |\n"
           "                    aes256gcm (default: engine preference order)\n"
           "  --keylog FILE     NSS key log file ($SSLKEYLOGFILE)\n"
           "  --qlog-dir DIR    QLog output directory ($QLOGDIR)\n"
           "  --help            show this help\n";
}

[[nodiscard]] bool parse_args(int argc, char **argv, ClientConfig &config, interop::KeylogWriter &keylog,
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
        if (arg == "--out") {
            const char *value = next_value();
            if (value == nullptr) {
                error = "--out requires a value";
                return false;
            }
            config.out_dir = value;
        } else if (arg == "--mode") {
            const char *value = next_value();
            if (value == nullptr) {
                error = "--mode requires a value";
                return false;
            }
            config.mode = value;
        } else if (arg == "--ca-file") {
            const char *value = next_value();
            if (value == nullptr) {
                error = "--ca-file requires a value";
                return false;
            }
            config.ca_file = value;
        } else if (arg == "--insecure") {
            config.insecure = true;
        } else if (arg == "--versions") {
            const char *value = next_value();
            if (value == nullptr) {
                error = "--versions requires a value";
                return false;
            }
            if (!interop::parse_versions(value, config.versions, error)) {
                return false;
            }
        } else if (arg == "--resume") {
            config.resume = true;
        } else if (arg == "--zerortt") {
            config.zerortt = true;
            config.resume = true;
        } else if (arg == "--key-update") {
            config.key_update = true;
        } else if (arg == "--multiconnect") {
            config.multiconnect = true;
        } else if (arg == "--cipher") {
            const char *value = next_value();
            if (value == nullptr) {
                error = "--cipher requires a value";
                return false;
            }
            const std::string_view name(value);
            std::uint16_t suite = 0;
            if (name == "chacha20") {
                suite = 0x1303;
            } else if (name == "aes128gcm") {
                suite = 0x1301;
            } else if (name == "aes256gcm") {
                suite = 0x1302;
            } else {
                error = "unknown cipher: " + std::string(name);
                return false;
            }
            config.cipher_suites.assign(1, suite);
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
        } else if (arg.starts_with("--")) {
            error = "unknown option: " + std::string(arg);
            return false;
        } else {
            interop::RequestTarget target;
            if (!interop::parse_request_url(arg, target, error)) {
                return false;
            }
            config.targets.push_back(std::move(target));
        }
    }
    if (config.targets.empty()) {
        error = "at least one https:// URL is required";
        return false;
    }
    if (config.mode != "hq-interop" && config.mode != "h3") {
        error = "--mode must be hq-interop or h3";
        return false;
    }
    if (config.mode == "h3" && (config.resume || config.zerortt || config.multiconnect || config.key_update ||
                                !config.cipher_suites.empty())) {
        // The hq-only knobs: the h3 path builds a single HTTP/3 connection and
        // the runner never combines these testcases with h3.
        error = "--resume, --zerortt, --multiconnect, --key-update and --cipher apply to hq-interop mode only";
        return false;
    }
    if (config.multiconnect && (config.resume || config.key_update || !config.cipher_suites.empty())) {
        // Multiconnect runs one plain connection per URL; session reuse and
        // per-connection tweaks belong to the single-connection testcases.
        error = "--multiconnect cannot be combined with --resume, --zerortt, --key-update or --cipher";
        return false;
    }
    // One connection serves every URL (multiplexing): the URLs must all point
    // at the same server, which is also what the runner generates.
    const std::string &authority = config.targets.front().authority;
    for (const interop::RequestTarget &target: config.targets) {
        if (target.authority != authority) {
            error = "all URLs must share one authority: " + target.authority + " vs " + authority;
            return false;
        }
    }
    // Distinct output names: the runner compares the download directory as
    // a set, so two URLs with the same basename would be indistinguishable.
    std::map<std::string, std::size_t> names;
    for (const interop::RequestTarget &target: config.targets) {
        if (++names[download_file_name(target)] > 1) {
            error = "duplicate output name for path: " + target.path;
            return false;
        }
    }
    return true;
}

} // namespace

int main(int argc, char **argv) {
    ClientConfig config;
    interop::KeylogWriter keylog;
    std::string error;
    if (!parse_args(argc, argv, config, keylog, error)) {
        std::cerr << "error: " << error << "\n\n";
        print_usage(std::cerr);
        return 1;
    }

    (void) std::signal(SIGPIPE, SIG_IGN);

    const interop::RequestTarget &first = config.targets.front();
    fiber::net::SocketAddress remote;
    if (!interop::resolve_host(first.host, first.port, remote, error)) {
        std::cerr << "error: " << error << '\n';
        return 1;
    }
    if (!ensure_output_dir(config.out_dir)) {
        std::cerr << "error: cannot create output directory: " << config.out_dir << '\n';
        return 1;
    }

    fiber::event::EventLoop loop;
    int exit_code = 1;
    fiber::async::spawn(loop, [&]() -> fiber::async::DetachedTask {
        bool ok = false;
        if (config.mode == "h3") {
            ok = co_await run_h3_client(loop, config, keylog, remote, error);
        } else {
#if FIBER_ENABLE_QLOG
            std::unique_ptr<fiber::quic::QuicQlogDirectoryFactory> qlog_factory;
            if (!config.qlog_dir.empty()) {
                fiber::quic::QuicQlogDirectoryFactory::Options qlog_opts{};
                qlog_opts.directory = config.qlog_dir;
                qlog_opts.sample_rate = 1;
                qlog_opts.async_writer = false;
                qlog_factory = std::make_unique<fiber::quic::QuicQlogDirectoryFactory>(std::move(qlog_opts));
            }
#endif
            fiber::quic::QuicUdpEndpoint endpoint(loop);
            fiber::quic::QuicUdpEndpoint::EndpointOptions endpoint_options{};
            endpoint_options.bind_addr =
                    remote.ip().is_v4() ? fiber::net::SocketAddress::any_v4(0) : fiber::net::SocketAddress::any_v6(0);
            // An exclusive port: SO_REUSEADDR can let bind(0) select a port
            // already handed to another endpoint and route QUIC replies to
            // the wrong one.
            endpoint_options.udp.reuse_addr = false;
            endpoint_options.max_connections = config.targets.size() + 4;
#if FIBER_ENABLE_QLOG
            if (qlog_factory != nullptr) {
                endpoint_options.qlog = qlog_factory->factory();
            }
#endif
            const auto initialized = endpoint.init(endpoint_options);
            if (!initialized) {
                error = "endpoint init failed: " + std::string(fiber::common::io_err_name(initialized.error()));
            } else {
                const auto started = endpoint.start();
                if (!started) {
                    error = "endpoint start failed: " + std::string(fiber::common::io_err_name(started.error()));
                } else {
                    std::unique_ptr<fiber::net::TrustStore> trust_store = make_trust_store(config, error);
                    if (trust_store == nullptr && !config.insecure) {
                        // error set by make_trust_store
                    } else {
                        HqClientContext ctx{.loop = loop,
                                            .config = config,
                                            .keylog = keylog,
                                            .remote = remote,
                                            .trust_store = std::move(trust_store),
                                            .store = {}};
                        ok = co_await run_hq_client(ctx, endpoint, error);
                    }
                    co_await endpoint.shutdown();
                }
            }
        }
        if (!ok && error.empty()) {
            error = "download failed";
        }
        exit_code = ok ? 0 : 1;
        if (!ok) {
            std::cerr << "interop client: " << error << '\n';
        }
        loop.stop();
    });
    loop.run();
    return exit_code;
}
