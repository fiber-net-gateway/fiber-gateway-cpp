#ifndef FIBER_LITE_NGINX_RUNTIME_SERVER_LAUNCHER_H
#define FIBER_LITE_NGINX_RUNTIME_SERVER_LAUNCHER_H

#include <expected>
#include <memory>
#include <vector>

#include <fiber/dns/DnsResolverConfig.h>
#include <fiber/event/EventLoop.h>
#include <fiber/event/EventLoopGroup.h>
#include <fiber/http/Server.h>
#include <fiber/net/SocketAddress.h>

#include "RuntimeConfig.h"

#if defined(FIBER_ENABLE_QLOG) && FIBER_ENABLE_QLOG
namespace fiber::quic {
class QuicQlogDirectoryFactory;
} // namespace fiber::quic
#endif

namespace fiber::lite_nginx::upstream {
class ConnectionPool;
class UpstreamRegistry;
} // namespace fiber::lite_nginx::upstream

namespace fiber::lite_nginx::static_file {
class FileThreadPool;
} // namespace fiber::lite_nginx::static_file

namespace fiber::lite_nginx::runtime {

class DnsService;
class HttpScriptServicesImpl;
struct ListenerTlsCredentials;

class ServerLauncher {
public:
    struct BoundListener {
        fiber::net::SocketAddress address;
        bool tls = false;
        bool http3 = false;
    };

    explicit ServerLauncher(fiber::event::EventLoop &accept_loop);
    ~ServerLauncher();

    std::expected<void, RuntimeError> start(const RuntimeConfig &runtime,
                                            const fiber::dns::SystemResolverConfig &resolver_config);
    // Await before stopping the accept loop; close() releases the drained runtime.
    [[nodiscard]] fiber::async::Task<void> stop_and_wait() noexcept;
    void close();

    [[nodiscard]] const std::vector<BoundListener> &bound_listeners() const noexcept { return bound_listeners_; }

private:
    fiber::event::EventLoop &accept_loop_;
    std::shared_ptr<const RuntimeConfig> runtime_{};
    std::shared_ptr<upstream::UpstreamRegistry> upstreams_{};
    std::unique_ptr<upstream::ConnectionPool> connection_pool_{};
    std::unique_ptr<DnsService> dns_{};
    std::unique_ptr<HttpScriptServicesImpl> script_services_{};
    std::unique_ptr<static_file::FileThreadPool> file_thread_pool_{};
    std::unique_ptr<fiber::event::EventLoopGroup> worker_group_;
#if defined(FIBER_ENABLE_QLOG) && FIBER_ENABLE_QLOG
    std::unique_ptr<fiber::quic::QuicQlogDirectoryFactory> qlog_factory_;
#endif
    std::unique_ptr<fiber::http::Server> server_;
    std::vector<std::unique_ptr<ListenerTlsCredentials>> tls_credentials_;
    std::vector<BoundListener> bound_listeners_;
    bool started_ = false;
};

} // namespace fiber::lite_nginx::runtime

#endif // FIBER_LITE_NGINX_RUNTIME_SERVER_LAUNCHER_H
