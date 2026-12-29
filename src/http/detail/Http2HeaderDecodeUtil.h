#ifndef FIBER_HTTP_DETAIL_HTTP2_HEADER_DECODE_UTIL_H
#define FIBER_HTTP_DETAIL_HTTP2_HEADER_DECODE_UTIL_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

#include <fiber/common/IoError.h>
#include <fiber/common/mem/BufPool.h>
#include <fiber/http/Http2HpackTableEntryView.h>
#include <fiber/http/HttpHeaderHash.h>
#include "http/detail/HttpHeaderValidation.h"

namespace fiber::http::detail {

[[nodiscard]] std::string_view copy_to_pool(mem::BufPool &pool, const std::uint8_t *data, std::size_t len) noexcept;
[[nodiscard]] std::string_view copy_to_pool(mem::BufPool &pool, std::string_view value) noexcept;

[[nodiscard]] common::IoErr materialize_name_raw(mem::BufPool &pool, const std::uint8_t *data, std::size_t len,
                                                 std::string_view &out, std::uint64_t &name_hash) noexcept;
[[nodiscard]] common::IoErr materialize_name_huffman(mem::BufPool &pool, const std::uint8_t *data, std::size_t len,
                                                     std::string_view &out, std::uint64_t &name_hash) noexcept;
[[nodiscard]] common::IoErr materialize_name_huffman(mem::BufPool &pool, const std::uint8_t *data, std::size_t len,
                                                     std::size_t decoded_len, std::string_view &out,
                                                     std::uint64_t &name_hash) noexcept;
[[nodiscard]] common::IoErr materialize_value_raw(mem::BufPool &pool, const std::uint8_t *data, std::size_t len,
                                                  std::string_view &out) noexcept;
[[nodiscard]] common::IoErr materialize_value_huffman(mem::BufPool &pool, const std::uint8_t *data, std::size_t len,
                                                      std::string_view &out) noexcept;
[[nodiscard]] common::IoErr materialize_value_huffman(mem::BufPool &pool, const std::uint8_t *data, std::size_t len,
                                                      std::size_t decoded_len, std::string_view &out) noexcept;

// RFC 9113 section 8.2.1: regular HTTP/2 header field names must be non-empty
// lowercase HTTP tokens (no uppercase A-Z, no ':').
inline constexpr auto &kHttp2RegularHeaderNameTable = kLowercaseTcharTable;

[[nodiscard]] constexpr bool is_valid_http2_regular_header_name(std::string_view name) noexcept {
    return is_valid_lowercase_tchar_name(name);
}

// RFC 9113 section 8.2.1 / 8.2.2: classify a header field name into precomputed
// Http2HpackTableEntryView flag bits (validity + connection-specific headers).
[[nodiscard]] constexpr std::uint8_t classify_http2_header_name(std::string_view name,
                                                                std::uint64_t name_hash) noexcept {
    if (!is_valid_http2_regular_header_name(name)) {
        return 0;
    }
    std::uint8_t flags = Http2HpackTableEntryView::kFlagValidRegularName;

    constexpr std::uint64_t kConnectionHash = http_header_name_hash("connection");
    constexpr std::uint64_t kKeepAliveHash = http_header_name_hash("keep-alive");
    constexpr std::uint64_t kProxyConnectionHash = http_header_name_hash("proxy-connection");
    constexpr std::uint64_t kTransferEncodingHash = http_header_name_hash("transfer-encoding");
    constexpr std::uint64_t kUpgradeHash = http_header_name_hash("upgrade");
    constexpr std::uint64_t kTeHash = http_header_name_hash("te");

    if ((name_hash == kConnectionHash && name == "connection") ||
        (name_hash == kKeepAliveHash && name == "keep-alive") ||
        (name_hash == kProxyConnectionHash && name == "proxy-connection") ||
        (name_hash == kTransferEncodingHash && name == "transfer-encoding") ||
        (name_hash == kUpgradeHash && name == "upgrade")) {
        flags |= Http2HpackTableEntryView::kFlagForbiddenConnectionName;
    } else if (name_hash == kTeHash && name == "te") {
        flags |= Http2HpackTableEntryView::kFlagIsTeName;
    }
    return flags;
}

[[nodiscard]] constexpr bool is_valid_http2_regular_field_with_name_flags(std::uint8_t name_flags,
                                                                          std::string_view value) noexcept {
    constexpr std::uint8_t kNameMask = Http2HpackTableEntryView::kFlagValidRegularName |
                                       Http2HpackTableEntryView::kFlagForbiddenConnectionName |
                                       Http2HpackTableEntryView::kFlagIsTeName;
    const std::uint8_t masked = name_flags & kNameMask;
    if (masked == Http2HpackTableEntryView::kFlagValidRegularName) {
        return is_valid_header_value_nginx(value);
    }
    return masked == (Http2HpackTableEntryView::kFlagValidRegularName | Http2HpackTableEntryView::kFlagIsTeName) &&
           value == "trailers";
}

[[nodiscard]] constexpr std::uint8_t classify_http2_header_field(std::string_view name, std::uint64_t name_hash,
                                                                 std::string_view value) noexcept {
    std::uint8_t flags = classify_http2_header_name(name, name_hash);
    if (is_valid_header_value_nginx(value)) {
        flags |= Http2HpackTableEntryView::kFlagValidValue;
        constexpr std::uint8_t kNameMask = Http2HpackTableEntryView::kFlagValidRegularName |
                                           Http2HpackTableEntryView::kFlagForbiddenConnectionName |
                                           Http2HpackTableEntryView::kFlagIsTeName;
        const std::uint8_t masked = flags & kNameMask;
        if (masked == Http2HpackTableEntryView::kFlagValidRegularName ||
            (masked == (Http2HpackTableEntryView::kFlagValidRegularName | Http2HpackTableEntryView::kFlagIsTeName) &&
             value == "trailers")) {
            flags |= Http2HpackTableEntryView::kFlagValidRegularField;
        }
    }
    return flags;
}

} // namespace fiber::http::detail

#endif // FIBER_HTTP_DETAIL_HTTP2_HEADER_DECODE_UTIL_H
