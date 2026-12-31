#ifndef FIBER_HTTP_SERVER_REQUEST_FACTORY_H
#define FIBER_HTTP_SERVER_REQUEST_FACTORY_H

#include <cstdint>
#include <utility>

#include "Http2Connection.h"
#include "HttpExchange.h"
#include "detail/SharedHttpHandler.h"

namespace fiber::http {

class Http2Connection;

class ServerRequestFactory {
public:
    // The factory owns the handler so protocol connections may safely outlive
    // the endpoint facade during asynchronous shutdown. ServerHttp2Request
    // needs nothing else from the server configuration.
    explicit ServerRequestFactory(const HttpHandler &handler) noexcept :
        handler_(detail::SharedHttpHandler::create(handler)) {}
    explicit ServerRequestFactory(detail::SharedHttpHandler handler) noexcept : handler_(std::move(handler)) {}

    [[nodiscard]] static const Http2Connection::Ops &ops() noexcept;
    [[nodiscard]] Http2Stream::Lease create_peer_stream(std::uint32_t stream_id, Http2Connection &conn) noexcept;

private:
    static Http2Stream::Lease create_peer_stream_op(void *ctx, std::uint32_t stream_id, Http2Connection &conn) noexcept;

    detail::SharedHttpHandler handler_{};
};

} // namespace fiber::http

#endif // FIBER_HTTP_SERVER_REQUEST_FACTORY_H
