#ifndef FIBER_HTTP_HTTP2_SERVER_OPTIONS_H
#define FIBER_HTTP_HTTP2_SERVER_OPTIONS_H

#include <chrono>
#include <cstdint>

#include "HttpHeaderLimits.h"

namespace fiber::http {

// HTTP/2 endpoint policy; other Http2Connection::Options retain their defaults.
struct Http2ServerOptions {
    // Inbound-idle deadline. Expiry sends a keepalive PING first and only
    // closes if the peer stays silent (see Http2Connection::Options).
    std::chrono::milliseconds read_timeout{std::chrono::seconds(70)};
    std::chrono::milliseconds write_timeout{std::chrono::seconds(30)};
    // Maximum decoded size of a single header field (name + value). Zero disables.
    std::uint32_t max_header_field_size = static_cast<std::uint32_t>(kDefaultMaxHeaderFieldSize);
    // Maximum uncompressed header list size (RFC 9113 section 6.5.2,
    // sum(name + value + 32)) advertised via SETTINGS_MAX_HEADER_LIST_SIZE.
    // Zero disables.
    std::uint32_t max_header_list_size = static_cast<std::uint32_t>(kDefaultMaxHeaderListSize);
    // Advertise SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 8441), which WebSocket
    // over HTTP/2 needs.
    bool enable_connect_protocol = false;
    // Maximum continuous time with no attached streams while Running.
    // Control frames do not refresh this deadline. max() disables it;
    // zero schedules immediate graceful retirement. Negative values are invalid.
    std::chrono::milliseconds idle_timeout{std::chrono::seconds(70)};
};

} // namespace fiber::http

#endif // FIBER_HTTP_HTTP2_SERVER_OPTIONS_H
