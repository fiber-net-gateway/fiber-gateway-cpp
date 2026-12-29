#include <fiber/http/Http3QpackStaticTable.h>

#include <array>
#include <cstring>
#include <string_view>

#include <fiber/http/HttpHeaderHash.h>
#include "http/detail/Http2HeaderDecodeUtil.h"

namespace fiber::http {

namespace {

struct StaticEntry {
    const char *name = nullptr;
    const char *value = nullptr;
    std::uint32_t name_hash = 0;
    std::uint8_t name_len = 0;
    std::uint8_t value_len = 0;
    std::uint8_t flags = 0;
};

static_assert(sizeof(StaticEntry) <= 24U);

[[nodiscard]] constexpr bool is_valid_static_header_value(std::string_view value) noexcept {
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

[[nodiscard]] consteval std::uint8_t classify_static_field(std::string_view name, std::uint64_t name_hash,
                                                           std::string_view value) {
    if (name.empty()) {
        return 0;
    }
    std::uint8_t flags = 0;
    if (is_valid_static_header_value(value)) {
        flags |= Http3QpackTableEntryView::kFlagValidValue;
    }
    if (name.front() == ':') {
        flags |= Http3QpackTableEntryView::kFlagPseudoHeader;
        return flags;
    }
    if (!detail::is_valid_http2_regular_header_name(name)) {
        return flags;
    }
    flags |= Http3QpackTableEntryView::kFlagValidRegularName;

    constexpr std::uint64_t kConnectionHash = http_header_name_hash("connection");
    constexpr std::uint64_t kKeepAliveHash = http_header_name_hash("keep-alive");
    constexpr std::uint64_t kProxyConnectionHash = http_header_name_hash("proxy-connection");
    constexpr std::uint64_t kTransferEncodingHash = http_header_name_hash("transfer-encoding");
    constexpr std::uint64_t kUpgradeHash = http_header_name_hash("upgrade");
    constexpr std::uint64_t kTeHash = http_header_name_hash("te");
    constexpr std::uint64_t kContentLengthHash = http_header_name_hash("content-length");

    if ((name_hash == kConnectionHash && name == "connection") ||
        (name_hash == kKeepAliveHash && name == "keep-alive") ||
        (name_hash == kProxyConnectionHash && name == "proxy-connection") ||
        (name_hash == kTransferEncodingHash && name == "transfer-encoding") ||
        (name_hash == kUpgradeHash && name == "upgrade")) {
        flags |= Http3QpackTableEntryView::kFlagForbiddenConnectionName;
    } else if (name_hash == kTeHash && name == "te") {
        flags |= Http3QpackTableEntryView::kFlagIsTeName;
    } else if (name_hash == kContentLengthHash && name == "content-length") {
        flags |= Http3QpackTableEntryView::kFlagIsContentLength;
    }
    return flags;
}

#define FIBER_HTTP3_QPACK_STATIC_ENTRY(name_literal, value_literal)                                                    \
    {name_literal,                                                                                                     \
     value_literal,                                                                                                    \
     static_cast<std::uint32_t>(fiber::http::http_header_name_hash(name_literal)),                                     \
     static_cast<std::uint8_t>(sizeof(name_literal) - 1),                                                              \
     static_cast<std::uint8_t>(sizeof(value_literal) - 1),                                                             \
     classify_static_field(name_literal, fiber::http::http_header_name_hash(name_literal), value_literal)}

constexpr std::array<StaticEntry, Http3QpackStaticTable::kEntryCount> kEntries{{
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":authority", ""),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":path", "/"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("age", "0"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("content-disposition", ""),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("content-length", "0"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("cookie", ""),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("date", ""),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("etag", ""),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("if-modified-since", ""),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("if-none-match", ""),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("last-modified", ""),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("link", ""),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("location", ""),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("referer", ""),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("set-cookie", ""),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":method", "CONNECT"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":method", "DELETE"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":method", "GET"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":method", "HEAD"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":method", "OPTIONS"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":method", "POST"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":method", "PUT"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":scheme", "http"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":scheme", "https"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":status", "103"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":status", "200"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":status", "304"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":status", "404"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":status", "503"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("accept", "*/*"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("accept", "application/dns-message"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("accept-encoding", "gzip, deflate, br"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("accept-ranges", "bytes"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("access-control-allow-headers", "cache-control"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("access-control-allow-headers", "content-type"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("access-control-allow-origin", "*"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("cache-control", "max-age=0"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("cache-control", "max-age=2592000"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("cache-control", "max-age=604800"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("cache-control", "no-cache"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("cache-control", "no-store"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("cache-control", "public, max-age=31536000"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("content-encoding", "br"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("content-encoding", "gzip"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("content-type", "application/dns-message"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("content-type", "application/javascript"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("content-type", "application/json"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("content-type", "application/x-www-form-urlencoded"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("content-type", "image/gif"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("content-type", "image/jpeg"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("content-type", "image/png"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("content-type", "text/css"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("content-type", "text/html; charset=utf-8"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("content-type", "text/plain"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("content-type", "text/plain;charset=utf-8"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("range", "bytes=0-"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("strict-transport-security", "max-age=31536000"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("strict-transport-security", "max-age=31536000; includesubdomains"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("strict-transport-security", "max-age=31536000; includesubdomains; preload"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("vary", "accept-encoding"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("vary", "origin"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("x-content-type-options", "nosniff"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("x-xss-protection", "1; mode=block"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":status", "100"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":status", "204"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":status", "206"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":status", "302"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":status", "400"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":status", "403"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":status", "421"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":status", "425"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY(":status", "500"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("accept-language", ""),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("access-control-allow-credentials", "FALSE"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("access-control-allow-credentials", "TRUE"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("access-control-allow-headers", "*"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("access-control-allow-methods", "get"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("access-control-allow-methods", "get, post, options"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("access-control-allow-methods", "options"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("access-control-expose-headers", "content-length"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("access-control-request-headers", "content-type"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("access-control-request-method", "get"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("access-control-request-method", "post"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("alt-svc", "clear"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("authorization", ""),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("content-security-policy",
                                       "script-src 'none'; object-src 'none'; base-uri 'none'"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("early-data", "1"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("expect-ct", ""),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("forwarded", ""),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("if-range", ""),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("origin", ""),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("purpose", "prefetch"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("server", ""),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("timing-allow-origin", "*"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("upgrade-insecure-requests", "1"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("user-agent", ""),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("x-forwarded-for", ""),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("x-frame-options", "deny"),
        FIBER_HTTP3_QPACK_STATIC_ENTRY("x-frame-options", "sameorigin"),
}};

// Separate-chaining hash index over kEntries, keyed by name_hash. Entries are
// inserted in reverse index order so each bucket chain is strictly ascending by
// entry id, guaranteeing the first name match is the lowest static index.
constexpr std::uint32_t kBucketCap = 256U;
constexpr std::uint8_t kEmptySlot = 0xffU;

static_assert((kBucketCap & (kBucketCap - 1U)) == 0U);
static_assert(Http3QpackStaticTable::kEntryCount < kEmptySlot);

struct BucketIndex {
    std::array<std::uint8_t, kBucketCap> head{};
    std::array<std::uint8_t, Http3QpackStaticTable::kEntryCount> next{};
};

[[nodiscard]] consteval BucketIndex make_bucket_index() {
    BucketIndex idx{};
    idx.head.fill(kEmptySlot);
    idx.next.fill(kEmptySlot);
    for (std::uint32_t id = Http3QpackStaticTable::kEntryCount; id-- > 0;) {
        const std::uint32_t bucket = kEntries[id].name_hash & (kBucketCap - 1U);
        idx.next[id] = idx.head[bucket];
        idx.head[bucket] = static_cast<std::uint8_t>(id);
    }
    return idx;
}

[[nodiscard]] consteval bool all_static_entries_classified() {
    for (const StaticEntry &entry: kEntries) {
        const bool valid_val = (entry.flags & Http3QpackTableEntryView::kFlagValidValue) != 0;
        const bool is_pseudo = (entry.flags & Http3QpackTableEntryView::kFlagPseudoHeader) != 0;
        const bool is_regular = (entry.flags & Http3QpackTableEntryView::kFlagValidRegularName) != 0;
        if (!valid_val || (is_pseudo == is_regular)) {
            return false;
        }
    }
    return true;
}

constexpr BucketIndex kBucketIndex = make_bucket_index();

static_assert(all_static_entries_classified());
static_assert((kEntries[0].flags & Http3QpackTableEntryView::kFlagPseudoHeader) != 0);
static_assert((kEntries[4].flags & Http3QpackTableEntryView::kFlagIsContentLength) != 0);
static_assert((kEntries[4].flags & Http3QpackTableEntryView::kFlagValidRegularName) != 0);
static_assert((kEntries[46].flags &
               (Http3QpackTableEntryView::kFlagValidRegularName | Http3QpackTableEntryView::kFlagValidValue)) ==
              (Http3QpackTableEntryView::kFlagValidRegularName | Http3QpackTableEntryView::kFlagValidValue));

[[nodiscard]] inline bool same_bytes(std::string_view left, std::string_view right) noexcept {
    return left.size() == right.size() && (right.empty() || std::memcmp(left.data(), right.data(), right.size()) == 0);
}

} // namespace

bool Http3QpackStaticTable::get_by_index(std::uint32_t index, TableEntryView &view) noexcept {
    view = TableEntryView{};
    if (index >= kEntryCount) {
        return false;
    }

    const StaticEntry &entry = kEntries[index];
    view.name = std::string_view(entry.name, entry.name_len);
    view.value = std::string_view(entry.value, entry.value_len);
    view.name_hash = entry.name_hash;
    view.flags = entry.flags;
    return true;
}

Http3QpackStaticTable::FindResult Http3QpackStaticTable::find(std::string_view name, std::uint64_t name_hash,
                                                              std::string_view value) noexcept {
    const std::uint32_t bucket = static_cast<std::uint32_t>(name_hash) & (kBucketCap - 1U);

    FindResult name_match;
    for (std::uint8_t id = kBucketIndex.head[bucket]; id != kEmptySlot; id = kBucketIndex.next[id]) {
        const StaticEntry &entry = kEntries[id];
        if (entry.name_hash != name_hash || entry.name_len != name.size()) {
            continue;
        }
        const std::string_view entry_name(entry.name, entry.name_len);
        if (!http_header_name_equals_ci(name, entry_name)) {
            continue;
        }

        const std::string_view entry_value(entry.value, entry.value_len);
        if (same_bytes(value, entry_value)) {
            return {
                    .kind = FindKind::EntryMatch,
                    .index = id,
                    .entry = {.name = entry_name,
                              .value = entry_value,
                              .name_hash = entry.name_hash,
                              .flags = entry.flags},
            };
        }

        // Chains are strictly ascending by id, so the first name match is always the lowest index.
        if (name_match.kind == FindKind::NoMatch) {
            name_match.kind = FindKind::NameMatch;
            name_match.index = id;
            name_match.entry.name = entry_name;
            name_match.entry.value = entry_value;
            name_match.entry.name_hash = entry.name_hash;
            name_match.entry.flags = entry.flags;
        }
    }
    return name_match;
}

#undef FIBER_HTTP3_QPACK_STATIC_ENTRY

} // namespace fiber::http
