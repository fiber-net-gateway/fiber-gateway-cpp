#ifndef FIBER_HTTP_HTTP3_QPACK_TABLE_ENTRY_VIEW_H
#define FIBER_HTTP_HTTP3_QPACK_TABLE_ENTRY_VIEW_H

#include <cstdint>
#include <string_view>

namespace fiber::http {

struct Http3QpackTableEntryView {
    static constexpr std::uint8_t kFlagPseudoHeader = 1U << 0U;
    static constexpr std::uint8_t kFlagValidRegularName = 1U << 1U;
    static constexpr std::uint8_t kFlagValidValue = 1U << 2U;
    static constexpr std::uint8_t kFlagForbiddenConnectionName = 1U << 3U;
    static constexpr std::uint8_t kFlagIsTeName = 1U << 4U;
    static constexpr std::uint8_t kFlagIsContentLength = 1U << 5U;

    std::string_view name;
    std::string_view value;
    std::uint64_t name_hash = 0;
    std::uint8_t flags = 0;

    [[nodiscard]] constexpr bool is_pseudo_header() const noexcept { return (flags & kFlagPseudoHeader) != 0; }
    [[nodiscard]] constexpr bool valid_regular_name() const noexcept { return (flags & kFlagValidRegularName) != 0; }
    [[nodiscard]] constexpr bool valid_value() const noexcept { return (flags & kFlagValidValue) != 0; }
    [[nodiscard]] constexpr bool forbidden_connection_name() const noexcept {
        return (flags & kFlagForbiddenConnectionName) != 0;
    }
    [[nodiscard]] constexpr bool is_te_name() const noexcept { return (flags & kFlagIsTeName) != 0; }
    [[nodiscard]] constexpr bool is_content_length() const noexcept { return (flags & kFlagIsContentLength) != 0; }
    [[nodiscard]] constexpr bool is_plain_regular_name() const noexcept {
        constexpr std::uint8_t kMask =
                kFlagValidRegularName | kFlagForbiddenConnectionName | kFlagIsTeName | kFlagIsContentLength;
        return (flags & kMask) == kFlagValidRegularName;
    }
    [[nodiscard]] constexpr bool is_plain_regular_field() const noexcept {
        constexpr std::uint8_t kMask = kFlagValidRegularName | kFlagValidValue | kFlagForbiddenConnectionName |
                                       kFlagIsTeName | kFlagIsContentLength;
        return (flags & kMask) == (kFlagValidRegularName | kFlagValidValue);
    }
};

} // namespace fiber::http

#endif // FIBER_HTTP_HTTP3_QPACK_TABLE_ENTRY_VIEW_H
