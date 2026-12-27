#ifndef FIBER_HTTP_HTTP3_HEADER_RULES_H
#define FIBER_HTTP_HTTP3_HEADER_RULES_H

#include <cstdint>
#include <string_view>

#include "http/Http3FrameWriter.h"

namespace fiber::http::h3_rules {

// Outgoing field-name check (RFC 9114 section 4.2): a lowercase token.
[[nodiscard]] inline bool is_valid_header_name(std::string_view name) noexcept {
    if (name.empty()) {
        return false;
    }
    for (char ch: name) {
        const auto c = static_cast<unsigned char>(ch);
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
            continue;
        }
        switch (c) {
            case '!':
            case '#':
            case '$':
            case '%':
            case '&':
            case '\'':
            case '*':
            case '+':
            case '-':
            case '.':
            case '^':
            case '_':
            case '`':
            case '|':
            case '~':
                continue;
            default:
                break;
        }
        return false;
    }
    return true;
}

[[nodiscard]] inline bool is_valid_header_value(std::string_view value) noexcept {
    if (!value.empty() &&
        (value.front() == ' ' || value.front() == '\t' || value.back() == ' ' || value.back() == '\t')) {
        return false;
    }
    for (char ch: value) {
        const auto c = static_cast<unsigned char>(ch);
        if (c == 0x7fU || (c < 0x20U && c != '\t')) {
            return false;
        }
    }
    return true;
}

// RFC 9114 section 4.2: connection-specific fields MUST NOT be generated.
[[nodiscard]] inline bool is_forbidden_connection_header(std::string_view name) noexcept {
    return name == "connection" || name == "keep-alive" || name == "proxy-connection" || name == "transfer-encoding" ||
           name == "upgrade";
}

// Accumulates the RFC 9114 section 4.2.2 field section size (name + value + 32).
// Returns false on overflow or when limit (non-zero) is exceeded.
[[nodiscard]] inline bool account_outgoing_field(std::uint64_t &total, std::string_view name, std::string_view value,
                                                 std::uint64_t limit) noexcept {
    constexpr std::uint64_t kFieldOverhead = 32;
    const auto name_size = static_cast<std::uint64_t>(name.size());
    const auto value_size = static_cast<std::uint64_t>(value.size());
    if (value_size > kMaxHttp3FramePayloadLength - kFieldOverhead ||
        name_size > kMaxHttp3FramePayloadLength - kFieldOverhead - value_size) {
        return false;
    }
    const std::uint64_t size = name_size + value_size + kFieldOverhead;
    if (total > kMaxHttp3FramePayloadLength - size) {
        return false;
    }
    total += size;
    return limit == 0 || total <= limit;
}

} // namespace fiber::http::h3_rules

#endif // FIBER_HTTP_HTTP3_HEADER_RULES_H
