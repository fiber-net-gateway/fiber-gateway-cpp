#ifndef FIBER_HTTP_HTTP_HOST_H
#define FIBER_HTTP_HTTP_HOST_H

#include <cstdint>
#include <string_view>

#include "../common/IoError.h"
#include "../common/mem/BufPool.h"

namespace fiber::http {

// Validates and normalizes an HTTP Host / :authority value using Nginx
// ngx_http_validate_host semantics:
//   - strips an optional :port suffix (validating 0..65535 decimal digits);
//   - lowercases ASCII A-Z -> a-z (zero-copy borrow of `raw` when already
//     lowercase; allocates a lowercased copy from `pool` only when uppercase
//     letters are present);
//   - strips a single trailing '.' (rejecting ".." and bare ".");
//   - preserves IPv6 / IP-literal brackets (e.g. "[2001:DB8::1]:8080" ->
//     "[2001:db8::1]");
//   - validates RFC 3986 reg-name / IP-literal character set (rejecting empty
//     input and empty "[]" literals).
//
// Return values:
//   - IoErr::None: `normalized` is populated (borrowing `raw` or `pool`). If
//     `port` is non-null, it receives the parsed port or 0 when absent/empty.
//   - IoErr::Invalid: `raw` is empty or syntactically invalid (`normalized`
//     cleared, `*port` zeroed if provided).
//   - IoErr::NoMem: lowercasing needed a copy and `pool` is null or exhausted
//     (`normalized` cleared, `*port` zeroed if provided).
[[nodiscard]] common::IoErr http_normalize_host(std::string_view raw, std::string_view &normalized,
                                                mem::BufPool *pool = nullptr, std::uint16_t *port = nullptr) noexcept;

// Zero-allocation read-only syntax check matching http_normalize_host() /
// Nginx ngx_http_validate_host semantics (rejects empty input, userinfo '@',
// whitespace, control chars, malformed IP-literals, '..', bare '.', and ports
// outside 0..65535).
[[nodiscard]] bool http_validate_host(std::string_view raw) noexcept;

} // namespace fiber::http

#endif // FIBER_HTTP_HTTP_HOST_H
