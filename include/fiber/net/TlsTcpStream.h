#ifndef FIBER_NET_TLS_TCP_STREAM_H
#define FIBER_NET_TLS_TCP_STREAM_H

#include <chrono>
#include <cstddef>
#include <optional>
#include <string_view>
#include <utility>

#include "../async/Task.h"
#include "../common/IoError.h"
#include "../common/NonCopyable.h"
#include "../common/NonMovable.h"
#include "../event/EventLoop.h"
#include "../event/Poller.h"
#include "SocketAddress.h"
#include "TcpSocketOptions.h"
#include "TlsParams.h"
#include "detail/TlsStreamFd.h"

namespace fiber::net {

class TlsTcpStream : public common::NonCopyable, public common::NonMovable {
public:
    using HandshakeTask = detail::TlsStreamFd::HandshakeTask;
    using ReadyCallback = detail::TlsStreamFd::ReadyCallback;

    TlsTcpStream(fiber::event::EventLoop &loop, int fd, SocketAddress remote_addr);
    ~TlsTcpStream();

    [[nodiscard]] bool valid() const noexcept { return stream_.valid(); }
    [[nodiscard]] int fd() const noexcept { return stream_.fd(); }
    [[nodiscard]] fiber::event::EventLoop &loop() const noexcept { return stream_.loop(); }
    [[nodiscard]] const SocketAddress &remote_addr() const noexcept { return remote_addr_; }
    [[nodiscard]] std::string_view selected_alpn() const noexcept { return stream_.selected_alpn(); }
    [[nodiscard]] std::optional<tls::TlsInfoView> tls_info() const noexcept { return stream_.tls_info(); }
    [[nodiscard]] bool handshake_done() const noexcept { return stream_.handshake_done(); }
    [[nodiscard]] bool terminal() const noexcept { return stream_.terminal(); }
    [[nodiscard]] bool peer_closed() const noexcept { return stream_.peer_closed(); }
    // Direction readiness, see detail::TlsStreamFd: buffered plaintext reads
    // as Ready.
    [[nodiscard]] bool read_ready() const noexcept { return stream_.read_ready(); }
    [[nodiscard]] bool write_ready() const noexcept { return stream_.write_ready(); }
    [[nodiscard]] fiber::common::IoErr apply_socket_options(const TcpSocketOptions &options) const noexcept {
        return detail::apply_tcp_socket_options(fd(), options);
    }
    void close() { stream_.close(); }

    // Loop handover, see detail::TlsStreamFd. Requires no in-flight
    // operation, pending subscriptions or undrained output.
    fiber::common::IoErr detach_for_handover() noexcept { return stream_.detach_for_handover(); }
    fiber::common::IoErr adopt_loop(fiber::event::EventLoop &loop) noexcept { return stream_.adopt_loop(loop); }
    // Idle-pool observation, see detail::TlsStreamFd.
    fiber::common::IoErr ensure_state_observation() noexcept { return stream_.ensure_state_observation(); }

    fiber::common::IoErr set_read_callback(ReadyCallback callback, void *ctx) noexcept {
        return stream_.set_read_callback(callback, ctx);
    }
    fiber::common::IoErr set_write_callback(ReadyCallback callback, void *ctx) noexcept {
        return stream_.set_write_callback(callback, ctx);
    }
    fiber::common::IoErr set_terminal_callback(ReadyCallback callback, void *ctx) noexcept {
        return stream_.set_terminal_callback(callback, ctx);
    }
    fiber::common::IoErr clear_read_callback(ReadyCallback callback, void *ctx) noexcept {
        return stream_.clear_read_callback(callback, ctx);
    }
    fiber::common::IoErr clear_write_callback(ReadyCallback callback, void *ctx) noexcept {
        return stream_.clear_write_callback(callback, ctx);
    }
    fiber::common::IoErr clear_terminal_callback(ReadyCallback callback, void *ctx) noexcept {
        return stream_.clear_terminal_callback(callback, ctx);
    }

    [[nodiscard]] HandshakeTask handshake(const TlsClientParam &param,
                                          std::chrono::milliseconds timeout = kDefaultTlsHandshakeTimeout) {
        return stream_.handshake(param, timeout);
    }
    [[nodiscard]] HandshakeTask handshake(const TlsServerParam &param,
                                          std::chrono::milliseconds timeout = kDefaultTlsHandshakeTimeout) {
        return stream_.handshake(param, timeout);
    }
    [[nodiscard]] detail::StreamFd::WaitReadableAwaiter
    wait_readable(std::chrono::milliseconds timeout = std::chrono::milliseconds::max()) noexcept {
        return stream_.wait_readable(timeout);
    }
    [[nodiscard]] detail::TlsStreamFd::WaitWritableAwaiter
    wait_writable(std::chrono::milliseconds timeout = std::chrono::milliseconds::max()) noexcept {
        return stream_.wait_writable(timeout);
    }
    fiber::common::IoErr poll_shutdown(fiber::event::IoEvent &event) noexcept { return stream_.poll_shutdown(event); }
    // Chain-based read/write, see detail::TlsStreamFd: WouldBlock waits on
    // the operation's own direction; the suspending variants drive that loop
    // (writev also waits out the drain of what it wrote).
    [[nodiscard]] fiber::common::IoResult<size_t> try_read(size_t size, mem::IoBufChain &out) noexcept {
        return stream_.try_read(size, out);
    }
    [[nodiscard]] fiber::async::Task<fiber::common::IoResult<size_t>>
    readv(size_t size, mem::IoBufChain &out, std::chrono::milliseconds timeout = std::chrono::milliseconds::max()) {
        return stream_.readv(size, out, timeout);
    }
    [[nodiscard]] fiber::common::IoResult<size_t> try_write(mem::IoBufChain &buf) noexcept {
        return stream_.try_write(buf);
    }
    [[nodiscard]] fiber::async::Task<fiber::common::IoResult<size_t>>
    writev(mem::IoBufChain &buf, std::chrono::milliseconds timeout = std::chrono::milliseconds::max()) {
        return stream_.writev(buf, timeout);
    }

private:
    detail::TlsStreamFd stream_;
    SocketAddress remote_addr_{};
};

} // namespace fiber::net

#endif // FIBER_NET_TLS_TCP_STREAM_H
