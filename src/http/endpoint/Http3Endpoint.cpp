#include <fiber/http/endpoint/Http3Endpoint.h>

#include <new>
#include <utility>

#include <fiber/async/Spawn.h>
#include <fiber/common/Assert.h>
#include <fiber/quic/QuicUdpEndpoint.h>
#include "http/Http3ServerConnection.h"
#include "http/TlsAlpn.h"

namespace fiber::http {

// One shard: the UDP endpoint bound to this worker's loop, plus the sessions
// admitted through it. Everything here runs on that loop, except construction
// and init() (startup thread, before the loop ever sees the socket).
class Http3EndpointWorker final : public EndpointWorker {
public:
    Http3EndpointWorker(event::EventLoop &loop, const HttpHandler &handler, const Http3ServerOptions &options) noexcept
        : loop_(loop), handler_(&handler), options_(&options), endpoint_(loop) {}

    ~Http3EndpointWorker() override {
        // Either wait_stopped() already closed it on this loop, or the endpoint
        // never started and closing here is safe (see QuicUdpEndpoint::close).
        endpoint_.close();
        if (owner_) {
            owner_->workers_[index_] = nullptr;
        }
    }

    void attach(Http3Endpoint &owner, std::size_t index) noexcept {
        owner_ = &owner;
        index_ = index;
    }

    [[nodiscard]] event::EventLoop &loop() const noexcept { return loop_; }

    [[nodiscard]] common::IoResult<void> init(const net::SocketAddress &addr, bool reuse_port,
                                              const net::TlsServerParam &tls) noexcept {
        quic::QuicUdpEndpoint::EndpointOptions endpoint_options{};
        endpoint_options.bind_addr = addr;
        endpoint_options.max_connections = options_->max_connections_per_shard;
        endpoint_options.retained_storage_limit = options_->retained_storage_limit;
        endpoint_options.udp = options_->udp;
        endpoint_options.udp.reuse_addr = true;
        endpoint_options.udp.reuse_port = endpoint_options.udp.reuse_port || reuse_port;
        endpoint_options.send = options_->send;
#if defined(FIBER_ENABLE_QLOG) && FIBER_ENABLE_QLOG
        endpoint_options.qlog = options_->qlog;
#endif

        quic::QuicUdpEndpoint::ServerAdmissionOptions admission{};
        if (options_->quic_supported_version_count > 0) {
            admission.supported_versions = options_->quic_supported_versions;
            admission.supported_version_count = options_->quic_supported_version_count;
        }
        admission.tls = &tls;
        admission.transport = options_->transport;
        admission.transport.initial_max_streams_uni =
                normalize_http3_peer_unidirectional_stream_limit(admission.transport.initial_max_streams_uni);
        admission.transport.max_ack_delay = options_->max_ack_delay;
        admission.transport.ack_delay_exponent = options_->ack_delay_exponent;
        admission.keepalive_interval = options_->keepalive_interval;
        admission.recv_flow = options_->recv_flow;
        admission.retry = options_->retry;
        admission.issue_new_token = options_->issue_new_token;
        admission.connection_owner = this;
        admission.create_connection = &Http3EndpointWorker::create_connection_op;

        return endpoint_.init(endpoint_options, admission);
    }

    [[nodiscard]] const net::SocketAddress &local_addr() const noexcept { return endpoint_.local_addr(); }

    // Starts this shard's receive path, on its own loop.
    void post_start() noexcept {
        if (loop_.in_loop()) {
            start();
            return;
        }
        loop_.post<Http3EndpointWorker, &Http3EndpointWorker::start_entry_, &Http3EndpointWorker::on_start>(*this);
    }

    void start() noexcept {
        FIBER_ASSERT(loop_.in_loop());
        if (!admitting_ || !endpoint_.valid()) {
            return;
        }
        auto started = endpoint_.start();
        if (!started && started.error() != common::IoErr::Already) {
            const common::IoErr err = started.error();
            endpoint_.close();
            if (owner_ != nullptr) {
                owner_->report_shard_start_error(index_, err);
            }
        }
    }

    // Stop admitting, and GOAWAY what is already running. The UDP socket stays
    // open: the live sessions still need to send and receive on it.
    void drain() noexcept override {
        admitting_ = false;
        connections_.drain_all();
    }

    async::Task<void> wait_stopped() noexcept override {
        co_await live_.join();
        // Last session is gone, so nothing is left for shutdown() to close;
        // it still joins the transport's own count before closing the socket.
        co_await endpoint_.shutdown();
        co_return;
    }

private:
    static void on_start(Http3EndpointWorker *self) noexcept { self->start(); }

    [[nodiscard]] static quic::QuicConnection::Lease
    create_connection_op(void *owner, quic::QuicUdpEndpoint &endpoint,
                         const quic::QuicConnection::Options &options) noexcept {
        return static_cast<Http3EndpointWorker *>(owner)->create_connection(endpoint, options);
    }

    [[nodiscard]] quic::QuicConnection::Lease create_connection(quic::QuicUdpEndpoint &endpoint,
                                                                const quic::QuicConnection::Options &options) noexcept {
        FIBER_ASSERT(&endpoint == &endpoint_);
        if (!admitting_) {
            return {};
        }
        live_.add();
        Http3ServerConnection *connection =
                Http3ServerConnection::create(endpoint, options, *handler_, *options_, this, connection_ops());
        if (connection == nullptr) {
            live_.done();
            return {};
        }
        connections_.link(*connection);
        connection->start_on_established();
        return quic::QuicConnection::Lease::adopt(&connection->quic());
    }

    static const Http3ServerConnection::Ops &connection_ops() noexcept {
        static const Http3ServerConnection::Ops ops{&Http3EndpointWorker::on_connection_closed};
        return ops;
    }

    // On the shard's loop, just before the session is destroyed.
    static void on_connection_closed(void *owner, Http3ServerConnection &connection) noexcept {
        auto *self = static_cast<Http3EndpointWorker *>(owner);
        self->connections_.unlink(connection);
        self->live_.done();
    }

    Http3Endpoint *owner_ = nullptr;
    std::size_t index_ = 0;
    event::EventLoop &loop_;
    const HttpHandler *handler_;
    const Http3ServerOptions *options_;
    event::EventLoop::NotifyEntry start_entry_{};
    quic::QuicUdpEndpoint endpoint_;
    Http3ConnectionRegistry connections_{};
    async::LocalWaitGroup live_{};
    bool admitting_ = true;
};

Http3Endpoint::Http3Endpoint(Options options) noexcept : options_(std::move(options)) { serve_gate_.add(); }

Http3Endpoint::~Http3Endpoint() {
    for (std::size_t index = 0; index < worker_count_; ++index) {
        FIBER_ASSERT(workers_[index] == nullptr);
    }
    if (!gate_opened_) {
        serve_gate_.done();
    }
}

common::IoResult<void> Http3Endpoint::on_start(Server &server) noexcept {
    if (!options_.tls.enabled()) {
        return std::unexpected(common::IoErr::Invalid); // HTTP/3 is TLS-only
    }
    for (std::size_t index = 0; index < worker_count_; ++index) {
        FIBER_ASSERT(workers_[index] == nullptr);
    }
    workers_.reset();
    pending_workers_.reset();
    worker_count_ = 0;
    claimed_worker_count_ = 0;
    failed_shard_count_.store(0, std::memory_order_release);
    shard_start_error_.store(common::IoErr::None, std::memory_order_release);
    handler_ = nullptr;
    if (gate_opened_) {
        serve_gate_.add();
        gate_opened_ = false;
    }

    handler_ = options_.handler ? &options_.handler : &server.default_handler();
    tls_param_ = make_http3_server_tls_param(options_.tls);

    net::SocketAddress addr = options_.address;
    if (addr.port() == 0 && options_.inherit_port_from != nullptr) {
        const std::uint16_t inherited = options_.inherit_port_from->local_addr().port();
        // Endpoints start in insertion order, so the target must already be bound.
        FIBER_ASSERT_MSG(inherited != 0, "inherit_port_from endpoint has not been started yet");
        addr = net::SocketAddress(addr.ip(), inherited);
    }

    const std::size_t count = server.worker_count();
    const bool reuse_port = count > 1;
    if (count == 0) {
        return {};
    }

    std::unique_ptr<std::unique_ptr<Http3EndpointWorker>[]> pending(
            new (std::nothrow) std::unique_ptr<Http3EndpointWorker>[count]);
    std::unique_ptr<Http3EndpointWorker *[]> workers(new (std::nothrow) Http3EndpointWorker *[count] {});
    if (!pending || !workers) {
        return std::unexpected(common::IoErr::NoMem);
    }

    for (std::size_t index = 0; index < count; ++index) {
        auto worker = std::unique_ptr<Http3EndpointWorker>(
                new (std::nothrow) Http3EndpointWorker(server.worker_loop(index), *handler_, options_.http3));
        if (!worker) {
            return std::unexpected(common::IoErr::NoMem);
        }

        auto initialized = worker->init(addr, reuse_port, tls_param_);
        if (!initialized) {
            return std::unexpected(initialized.error());
        }
        if (index == 0) {
            // Resolve the kernel-assigned port once, then bind the rest to it.
            local_addr_ = worker->local_addr();
            addr = local_addr_;
        }
        pending[index] = std::move(worker);
    }

    pending_workers_ = std::move(pending);
    workers_ = std::move(workers);
    worker_count_ = count;
    return {};
}

EndpointWorker *Http3Endpoint::create_worker(event::EventLoop &loop, std::size_t index) noexcept {
    if (index >= worker_count_ || !pending_workers_ || !pending_workers_[index]) {
        return nullptr;
    }
    FIBER_ASSERT(&pending_workers_[index]->loop() == &loop);
    Http3EndpointWorker *worker = pending_workers_[index].release();
    workers_[index] = worker;
    ++claimed_worker_count_;
    worker->attach(*this, index);
    return worker;
}

async::Task<void> Http3Endpoint::on_serve() noexcept {
    // No accept loop: QUIC admission runs inside each shard's receive path.
    // Kick the shards off on their own loops and then wait for on_stop().
    if (gate_opened_) {
        co_return;
    }
    for (std::size_t index = 0; index < worker_count_; ++index) {
        if (workers_[index] != nullptr) {
            workers_[index]->post_start();
        }
    }

    co_await serve_gate_.join();
    co_return;
}

void Http3Endpoint::on_stop() noexcept {
    if (gate_opened_) {
        return;
    }
    pending_workers_.reset();
    gate_opened_ = true;
    serve_gate_.done();
}

void Http3Endpoint::report_shard_start_error(std::size_t index, common::IoErr error) noexcept {
    failed_shard_count_.fetch_add(1, std::memory_order_acq_rel);
    common::IoErr expected = common::IoErr::None;
    (void) shard_start_error_.compare_exchange_strong(expected, error, std::memory_order_acq_rel,
                                                      std::memory_order_relaxed);
    if (options_.on_shard_start_error != nullptr) {
        options_.on_shard_start_error(options_.on_shard_start_error_ctx, index, error);
    }
}

} // namespace fiber::http
