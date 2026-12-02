#ifndef FIBER_HTTP_DETAIL_HTTP2_HEADER_DECODE_UTIL_H
#define FIBER_HTTP_DETAIL_HTTP2_HEADER_DECODE_UTIL_H

#include <cstddef>
#include <cstdint>
#include <string_view>

#include <fiber/common/IoError.h>
#include <fiber/common/mem/BufPool.h>

namespace fiber::http::detail {

[[nodiscard]] std::string_view copy_to_pool(mem::BufPool &pool, const std::uint8_t *data, std::size_t len) noexcept;
[[nodiscard]] std::string_view copy_to_pool(mem::BufPool &pool, std::string_view value) noexcept;

[[nodiscard]] common::IoErr materialize_name_raw(mem::BufPool &pool, const std::uint8_t *data, std::size_t len,
                                                 std::string_view &out, std::uint64_t &name_hash) noexcept;
[[nodiscard]] common::IoErr materialize_name_huffman(mem::BufPool &pool, const std::uint8_t *data, std::size_t len,
                                                     std::string_view &out, std::uint64_t &name_hash) noexcept;
[[nodiscard]] common::IoErr materialize_value_raw(mem::BufPool &pool, const std::uint8_t *data, std::size_t len,
                                                  std::string_view &out) noexcept;
[[nodiscard]] common::IoErr materialize_value_huffman(mem::BufPool &pool, const std::uint8_t *data, std::size_t len,
                                                      std::string_view &out) noexcept;

// RFC 9113 section 8.2.1: regular HTTP/2 header field names must be non-empty
// lowercase HTTP tokens (no uppercase A-Z, no ':').
[[nodiscard]] bool is_valid_http2_regular_header_name(std::string_view name) noexcept;

// RFC 9113 section 8.2.2: connection-specific header fields are forbidden
// (connection, keep-alive, proxy-connection, transfer-encoding, upgrade), and
// `te` is only permitted with the exact value "trailers".
[[nodiscard]] bool is_forbidden_http2_connection_header(std::string_view name, std::uint64_t name_hash,
                                                        std::string_view value) noexcept;

} // namespace fiber::http::detail

#endif // FIBER_HTTP_DETAIL_HTTP2_HEADER_DECODE_UTIL_H
