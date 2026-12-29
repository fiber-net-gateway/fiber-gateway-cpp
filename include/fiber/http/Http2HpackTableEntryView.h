#ifndef FIBER_HTTP_HTTP2_HPACK_TABLE_ENTRY_VIEW_H
#define FIBER_HTTP_HTTP2_HPACK_TABLE_ENTRY_VIEW_H

#include <cstdint>
#include <string_view>

namespace fiber::http {

enum class Http2HpackEntryStorage : std::uint8_t {
    Dynamic,
    Static,
};

struct Http2HpackTableEntryView {
    static constexpr std::uint8_t kFlagValidRegularName = 1U << 0U;
    static constexpr std::uint8_t kFlagForbiddenConnectionName = 1U << 1U;
    static constexpr std::uint8_t kFlagIsTeName = 1U << 2U;
    static constexpr std::uint8_t kFlagValidRegularField = 1U << 3U;
    static constexpr std::uint8_t kFlagValidValue = 1U << 4U;

    std::string_view name;
    std::string_view value;
    std::uint64_t name_hash = 0;
    Http2HpackEntryStorage storage = Http2HpackEntryStorage::Dynamic;
    std::uint8_t flags = 0;

    [[nodiscard]] bool stable_for_exchange() const noexcept { return storage == Http2HpackEntryStorage::Static; }
    [[nodiscard]] bool valid_regular_name() const noexcept { return (flags & kFlagValidRegularName) != 0; }
    [[nodiscard]] bool forbidden_connection_name() const noexcept {
        return (flags & kFlagForbiddenConnectionName) != 0;
    }
    [[nodiscard]] bool is_te_name() const noexcept { return (flags & kFlagIsTeName) != 0; }
    [[nodiscard]] bool valid_regular_field() const noexcept { return (flags & kFlagValidRegularField) != 0; }
    [[nodiscard]] bool valid_value() const noexcept { return (flags & kFlagValidValue) != 0; }
};

} // namespace fiber::http

#endif // FIBER_HTTP_HTTP2_HPACK_TABLE_ENTRY_VIEW_H
