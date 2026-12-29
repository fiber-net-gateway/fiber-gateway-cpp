#ifndef FIBER_HTTP_HTTP1_SERVER_OPTIONS_H
#define FIBER_HTTP_HTTP1_SERVER_OPTIONS_H

#include <chrono>
#include <cstddef>

#include "HttpHeaderLimits.h"

namespace fiber::http {

// HTTP/1 session policy. Timeouts and header sizing are independent of the
// corresponding HTTP/2 and HTTP/3 endpoint settings.
struct Http1ServerOptions {
    // Idle wait between requests on a kept-alive connection.
    std::chrono::seconds keep_alive_timeout{70};
    // Budget for reading one request head.
    std::chrono::seconds header_timeout{10};
    std::chrono::seconds write_timeout{30};
    // Request-header arena sizing (see Http1HeaderParseBufferOptions).
    // Defaults bound a single line to 32 KiB and a full head to 136 KiB
    // (8 KiB initial + 4 * 32 KiB large buffers).
    std::size_t header_init_size = kDefaultHttp1HeaderInitSize;
    std::size_t header_large_size = kDefaultMaxHeaderFieldSize;
    std::size_t header_large_num = kDefaultHttp1HeaderLargeNum;
    // Read and discard an unread request body so the connection can be reused
    // instead of closed.
    bool drain_unread_body = false;
    // Drop header lines whose names contain non-tchar bytes instead of storing
    // them (Nginx ignore_invalid_headers). Defaults to false to preserve
    // permissive pass-through behavior.
    bool ignore_invalid_headers = false;
};

} // namespace fiber::http

#endif // FIBER_HTTP_HTTP1_SERVER_OPTIONS_H
