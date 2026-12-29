#include <fiber/http/ClientHttp3Exchange.h>

#include <expected>
#include <memory>
#include <utility>

#include <fiber/async/ReadyAwaiter.h>
#include <fiber/common/Assert.h>
#include <fiber/event/EventLoop.h>
#include <fiber/http/Http3ClientConnection.h>
#include "http/ClientHttp3Request.h"

namespace fiber::http {

namespace {

using TimePoint = std::chrono::steady_clock::time_point;

TimePoint deadline_after(std::chrono::milliseconds timeout) noexcept {
    if (timeout == std::chrono::milliseconds::max()) {
        return TimePoint::max();
    }
    const TimePoint now = event::EventLoop::current().now();
    if (timeout <= std::chrono::milliseconds::zero()) {
        return now;
    }
    const auto max_delta = std::chrono::duration_cast<std::chrono::milliseconds>(TimePoint::max() - now);
    if (timeout >= max_delta) {
        return TimePoint::max();
    }
    return now + timeout;
}

std::chrono::milliseconds remaining_timeout(TimePoint deadline) noexcept {
    if (deadline == TimePoint::max()) {
        return std::chrono::milliseconds::max();
    }
    const TimePoint now = event::EventLoop::current().now();
    if (now >= deadline) {
        return std::chrono::milliseconds::zero();
    }
    return std::chrono::ceil<std::chrono::milliseconds>(deadline - now);
}

template<typename T>
async::Task<common::IoResult<T>> make_error_task(common::IoErr err) noexcept {
    co_return std::unexpected(err);
}

} // namespace

ClientHttp3Exchange::ClientHttp3Exchange(Http3ClientConnection &conn, mem::BufPool &pool) noexcept :
    conn_(&conn), pool_(&pool) {}

ClientHttp3Exchange::ClientHttp3Exchange(ClientHttp3Exchange &&other) noexcept :
    conn_(other.conn_), pool_(other.pool_), request_(other.request_) {
    other.conn_ = nullptr;
    other.pool_ = nullptr;
    other.request_ = nullptr;
}

ClientHttp3Exchange &ClientHttp3Exchange::operator=(ClientHttp3Exchange &&other) noexcept {
    if (this == &other) {
        return *this;
    }
    if (request_ != nullptr) {
        request_->detach_exchange();
        request_ = nullptr;
    }
    conn_ = other.conn_;
    pool_ = other.pool_;
    request_ = other.request_;
    other.conn_ = nullptr;
    other.pool_ = nullptr;
    other.request_ = nullptr;
    return *this;
}

ClientHttp3Exchange::~ClientHttp3Exchange() {
    if (request_ != nullptr) {
        request_->detach_exchange();
        request_ = nullptr;
    }
}

async::Task<common::IoResult<void>>
ClientHttp3Exchange::send_request_header(const Http3RequestHead &head, bool end_stream,
                                         std::chrono::milliseconds timeout) noexcept {
    const TimePoint deadline = deadline_after(timeout);
    ClientHttp3Request *req = request_;
    if (req == nullptr) {
        if (conn_ == nullptr || pool_ == nullptr || !conn_->accepting_requests()) {
            co_return std::unexpected(conn_ == nullptr || pool_ == nullptr ? common::IoErr::Invalid
                                                                           : common::IoErr::Canceled);
        }

        std::unique_ptr<ClientHttp3Request> owned(ClientHttp3Request::create(*conn_, *pool_));
        if (!owned) {
            co_return std::unexpected(common::IoErr::NoMem);
        }

        auto attached = conn_->local_stream_gate().try_attach(owned->stream(), quic::QuicStreamType::Bidirectional);
        if (!attached && attached.error() == common::IoErr::Busy) {
            attached = co_await conn_->local_stream_gate().attach(owned->stream(), quic::QuicStreamType::Bidirectional,
                                                                  remaining_timeout(deadline));
        }
        if (!attached) {
            co_return std::unexpected(attached.error());
        }

        req = owned.release();
        request_ = req;
        auto registered = req->register_attached();
        if (!registered) {
            request_ = nullptr;
            req->detach_exchange();
            co_return std::unexpected(registered.error());
        }
    }

    ClientHttp3Request::WriteOperationGuard write_guard;
    mem::IoBufChain frame;
    auto prepared = req->prepare_request_header(head, end_stream, frame, write_guard);
    if (!prepared) {
        co_return std::unexpected(prepared.error());
    }

    for (;;) {
        auto step = req->try_write_chain_all(frame);
        if (!step) {
            co_return std::unexpected(step.error());
        }
        if (*step) {
            break;
        }
        auto ready = co_await async::WritableAwaiter<quic::QuicStream>(req->stream(), deadline);
        if (!ready) {
            req->handle_write_error(ready.error());
            co_return std::unexpected(ready.error());
        }
    }

    req->finish_request_header_send(end_stream);
    co_return common::IoResult<void>{};
}

async::Task<common::IoResult<std::size_t>> ClientHttp3Exchange::write_all(mem::IoBufChain chunk,
                                                                          std::chrono::milliseconds timeout) noexcept {
    ClientHttp3Request *req = request();
    if (req == nullptr) {
        return make_error_task<std::size_t>(common::IoErr::Invalid);
    }
    return req->write_all(std::move(chunk), timeout);
}

async::Task<common::IoResult<std::size_t>> ClientHttp3Exchange::write_all(const std::uint8_t *buf, std::size_t len,
                                                                          bool end_stream,
                                                                          std::chrono::milliseconds timeout) noexcept {
    if (len != 0 && buf == nullptr) {
        return make_error_task<std::size_t>(common::IoErr::Invalid);
    }
    ClientHttp3Request *req = request();
    if (req == nullptr) {
        return make_error_task<std::size_t>(common::IoErr::Invalid);
    }
    return req->write_all(buf, len, end_stream, timeout);
}

async::Task<common::IoResult<std::size_t>> ClientHttp3Exchange::write(mem::IoBufChain &chunk,
                                                                      std::chrono::milliseconds timeout) noexcept {
    ClientHttp3Request *req = request();
    if (req == nullptr) {
        return make_error_task<std::size_t>(common::IoErr::Invalid);
    }
    return req->write(chunk, timeout);
}

async::Task<common::IoResult<std::size_t>> ClientHttp3Exchange::write(const std::uint8_t *buf, std::size_t len,
                                                                      bool end_stream,
                                                                      std::chrono::milliseconds timeout) noexcept {
    if (len != 0 && buf == nullptr) {
        return make_error_task<std::size_t>(common::IoErr::Invalid);
    }
    ClientHttp3Request *req = request();
    if (req == nullptr) {
        return make_error_task<std::size_t>(common::IoErr::Invalid);
    }
    return req->write(buf, len, end_stream, timeout);
}

async::Task<common::IoResult<void>> ClientHttp3Exchange::write_trailer(const HttpHeaders &headers,
                                                                       std::chrono::milliseconds timeout) noexcept {
    ClientHttp3Request *req = request();
    if (req == nullptr) {
        return make_error_task<void>(common::IoErr::Invalid);
    }
    return req->write_trailer(headers, timeout);
}

async::Task<common::IoResult<const Http3ResponseHead *>>
ClientHttp3Exchange::read_header(std::chrono::milliseconds timeout) noexcept {
    ClientHttp3Request *req = request();
    if (req == nullptr) {
        return make_error_task<const Http3ResponseHead *>(common::IoErr::Invalid);
    }
    return req->read_header(timeout);
}

async::Task<common::IoResult<mem::IoBufChain>>
ClientHttp3Exchange::read_body(std::size_t max_bytes, std::chrono::milliseconds timeout) noexcept {
    ClientHttp3Request *req = request();
    if (req == nullptr) {
        return make_error_task<mem::IoBufChain>(common::IoErr::Invalid);
    }
    return req->read_body(max_bytes, timeout);
}

common::IoResult<void> ClientHttp3Exchange::abort(common::IoErr reason) noexcept {
    ClientHttp3Request *req = request();
    if (req == nullptr) {
        conn_ = nullptr;
        return std::unexpected(common::IoErr::Invalid);
    }
    return req->abort(reason);
}

void ClientHttp3Exchange::cancel(common::IoErr reason) noexcept { (void) abort(reason); }

Http3ExtendedConnectSupport ClientHttp3Exchange::extended_connect_support() const noexcept {
    const ClientHttp3Request *req = request();
    if (req != nullptr) {
        return req->extended_connect_support();
    }
    if (conn_ == nullptr || !conn_->peer_settings_received()) {
        return Http3ExtendedConnectSupport::Unknown;
    }
    return conn_->peer_settings().enable_connect_protocol ? Http3ExtendedConnectSupport::Enabled
                                                          : Http3ExtendedConnectSupport::Disabled;
}

Http3RequestOutcome ClientHttp3Exchange::outcome() const noexcept {
    const ClientHttp3Request *req = request();
    return req == nullptr ? Http3RequestOutcome::NotSent : req->outcome();
}

std::uint64_t ClientHttp3Exchange::stream_id() const noexcept {
    return request_ == nullptr ? quic::kQuicUnassignedStreamId : request_->stream().stream_id();
}

quic::QuicStream *ClientHttp3Exchange::stream() noexcept { return request_ == nullptr ? nullptr : &request_->stream(); }

const quic::QuicStream *ClientHttp3Exchange::stream() const noexcept {
    return request_ == nullptr ? nullptr : &request_->stream();
}

} // namespace fiber::http
