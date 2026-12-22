#include "StaticFileHandler.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <limits>
#include <optional>
#include <string_view>
#include <utility>

#include <fiber/common/Assert.h>
#include <fiber/common/IoError.h>
#include <fiber/common/mem/IoBuf.h>
#include <fiber/common/mem/IoBufChain.h>
#include <fiber/http/HttpBodySpec.h>
#include <fiber/http/HttpCommon.h>
#include <fiber/http/HttpHeaders.h>
#include <fiber/http_script/ScriptExchangeCtx.h>
#include <fiber/log/Log.h>
#include <fiber/script/JsGc.h>
#include <fiber/script/JsValue.h>
#include <fiber/script/std/NodeText.h>

#include "MimeTypes.h"

namespace fiber::lite_nginx::static_file {
namespace {

constexpr std::string_view kForbiddenBody = "403 Forbidden\n";
constexpr std::string_view kNotFoundBody = "404 Not Found\n";
constexpr std::string_view kMethodNotAllowedBody = "405 Method Not Allowed\n";
constexpr std::string_view kRangeNotSatisfiableBody = "416 Range Not Satisfiable\n";
constexpr std::string_view kInternalErrorBody = "500 Internal Server Error\n";

DEFINE_LOGGER(LOG_STATIC, "lite_nginx.static_file");

std::string_view trim_ows(std::string_view value) noexcept {
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
        value.remove_prefix(1);
    }
    while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) {
        value.remove_suffix(1);
    }
    return value;
}

bool ascii_equal_ci(std::string_view lhs, std::string_view rhs) noexcept {
    if (lhs.size() != rhs.size()) {
        return false;
    }
    for (std::size_t i = 0; i < lhs.size(); ++i) {
        char a = lhs[i];
        char b = rhs[i];
        if (a >= 'A' && a <= 'Z') {
            a = static_cast<char>(a - 'A' + 'a');
        }
        if (b >= 'A' && b <= 'Z') {
            b = static_cast<char>(b - 'A' + 'a');
        }
        if (a != b) {
            return false;
        }
    }
    return true;
}

template<typename Callback>
void for_each_comma_token(std::string_view value, Callback &&callback) noexcept {
    while (!value.empty()) {
        const std::size_t comma = value.find(',');
        callback(trim_ows(value.substr(0, comma)));
        if (comma == std::string_view::npos) {
            return;
        }
        value.remove_prefix(comma + 1);
    }
}

int parse_quality(std::string_view value) noexcept {
    value = trim_ows(value);
    if (value.empty() || (value.front() != '0' && value.front() != '1')) {
        return -1;
    }
    const int whole = value.front() - '0';
    value.remove_prefix(1);
    if (value.empty()) {
        return whole * 1000;
    }
    if (value.front() != '.') {
        return -1;
    }
    value.remove_prefix(1);
    if (value.size() > 3) {
        return -1;
    }
    int fraction = 0;
    int scale = 100;
    for (char ch: value) {
        if (ch < '0' || ch > '9') {
            return -1;
        }
        if (whole == 1 && ch != '0') {
            return -1;
        }
        fraction += (ch - '0') * scale;
        scale /= 10;
    }
    return (whole * 1000) + fraction;
}

int coding_quality(std::string_view item) noexcept {
    const std::size_t semicolon = item.find(';');
    if (semicolon == std::string_view::npos) {
        return 1000;
    }
    item.remove_prefix(semicolon + 1);
    while (!item.empty()) {
        const std::size_t next = item.find(';');
        const std::string_view parameter = trim_ows(item.substr(0, next));
        const std::size_t equal = parameter.find('=');
        if (equal != std::string_view::npos && ascii_equal_ci(trim_ows(parameter.substr(0, equal)), "q")) {
            const int quality = parse_quality(parameter.substr(equal + 1));
            return quality < 0 ? 0 : quality;
        }
        if (next == std::string_view::npos) {
            break;
        }
        item.remove_prefix(next + 1);
    }
    return 1000;
}

bool request_accepts_gzip(const fiber::http::HttpExchange &exchange) noexcept {
    if (exchange.accept_encoding_header() == nullptr) {
        return false;
    }
    int gzip_quality = -1;
    int wildcard_quality = -1;
    for (const auto &field: exchange.request_headers().get_all("accept-encoding")) {
        for_each_comma_token(field.value_view(), [&](std::string_view item) noexcept {
            const std::size_t semicolon = item.find(';');
            const std::string_view coding = trim_ows(item.substr(0, semicolon));
            const int quality = coding_quality(item);
            if (ascii_equal_ci(coding, "gzip")) {
                gzip_quality = std::max(gzip_quality, quality);
            } else if (coding == "*") {
                wildcard_quality = std::max(wildcard_quality, quality);
            }
        });
    }
    return gzip_quality >= 0 ? gzip_quality > 0 : wildcard_quality > 0;
}

bool value_contains_directive(std::string_view value, std::string_view directive) noexcept {
    bool found = false;
    for_each_comma_token(value, [&](std::string_view item) noexcept {
        const std::size_t equal = item.find('=');
        if (ascii_equal_ci(trim_ows(item.substr(0, equal)), directive)) {
            found = true;
        }
    });
    return found;
}

bool headers_contain_directive(const fiber::http::HttpHeaders &headers, std::string_view name,
                               std::string_view directive) noexcept {
    for (const auto &field: headers.get_all(name)) {
        if (value_contains_directive(field.value_view(), directive)) {
            return true;
        }
    }
    return false;
}

bool gzip_matches_content_type(std::string_view content_type, const runtime::GzipRuntime &gzip) noexcept {
    if (gzip.any_type) {
        return true;
    }
    const std::size_t semicolon = content_type.find(';');
    content_type = trim_ows(content_type.substr(0, semicolon));
    if (content_type.empty()) {
        return false;
    }
    if (!gzip.types.empty()) {
        return std::ranges::any_of(
                gzip.types, [&](const std::string &type) noexcept { return ascii_equal_ci(content_type, type); });
    }
    return ascii_equal_ci(content_type, "text/html");
}

struct GzipHeaderPlan {
    bool would_gzip = false;
    bool add_vary = false;
};

// Mirrors fiber::http::GzipResponseWriter's eligibility policy so 304 and HEAD
// responses (which GzipResponseWriter bypasses) emit consistent validators,
// Vary, and Content-Length metadata.
GzipHeaderPlan evaluate_gzip_plan(const fiber::http::HttpExchange &exchange, const runtime::GzipRuntime &gzip,
                                  int status_code, std::uint64_t body_length, std::string_view content_type,
                                  std::string_view cache_control) noexcept {
    const bool status_ok = status_code == 200 || status_code == 403 || status_code == 404;
    const bool intrinsic = gzip.enabled && status_ok && body_length > 0 && body_length >= gzip.min_length &&
                           !value_contains_directive(cache_control, "no-transform") &&
                           gzip_matches_content_type(content_type, gzip);
    if (!intrinsic) {
        return {};
    }
    const bool active = !headers_contain_directive(exchange.request_headers(), "cache-control", "no-transform") &&
                        request_accepts_gzip(exchange);
    return {.would_gzip = active, .add_vary = true};
}

std::string_view format_weak_etag(std::string_view strong_etag, char (&buf)[50]) noexcept {
    if (strong_etag.empty() || strong_etag.size() + 2 > sizeof(buf)) {
        return {};
    }
    buf[0] = 'W';
    buf[1] = '/';
    std::memcpy(buf + 2, strong_etag.data(), strong_etag.size());
    return {buf, strong_etag.size() + 2};
}

bool has_single_header(const fiber::http::HttpHeaders &headers, std::string_view name) noexcept {
    std::size_t count = 0;
    for (const auto &field: headers.get_all(name)) {
        (void) field;
        ++count;
        if (count > 1) {
            return false;
        }
    }
    return count == 1;
}

void apply_http3_alt_svc(const runtime::ListenerRuntime &listener, fiber::http::HttpHeaders &headers) {
    if (listener.http3 && !listener.http3_alt_svc.empty()) {
        headers.set("Alt-Svc", listener.http3_alt_svc);
    }
}

fiber::async::Task<void> send_error_response(fiber::http::HttpExchange &exchange,
                                             fiber::http::HttpResponseWriter response, int status_code,
                                             std::string_view body, const runtime::ListenerRuntime &listener,
                                             const runtime::GzipRuntime &gzip, std::chrono::milliseconds send_timeout,
                                             std::string_view extra_header_name = {},
                                             std::string_view extra_header_value = {}, std::string_view reason = {}) {
    fiber::http::HttpHeaders headers(exchange.pool());
    headers.set("Content-Type", "text/plain");
    if (!extra_header_name.empty()) {
        headers.set(extra_header_name, extra_header_value);
    }
    apply_http3_alt_svc(listener, headers);

    const bool has_body = exchange.response_has_body(status_code) && !body.empty();
    fiber::http::HttpBodySpec body_spec = fiber::http::HttpBodySpec::ContentLength(body.size());
    if (exchange.method() == fiber::http::HttpMethod::Head) {
        const GzipHeaderPlan head_gzip = evaluate_gzip_plan(exchange, gzip, status_code, body.size(), "text/plain", {});
        if (head_gzip.would_gzip) {
            headers.set("Content-Encoding", "gzip");
            headers.set("Vary", "Accept-Encoding");
            body_spec = fiber::http::HttpBodySpec::None();
        } else if (head_gzip.add_vary) {
            headers.set("Vary", "Accept-Encoding");
        }
    }

    auto header_res = co_await response.send_header(
            {
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = status_code,
                    .reason = reason,
                    .headers = &headers,
                    .body = body_spec,
                    .end_stream = !has_body,
            },
            send_timeout);
    if (!header_res || !has_body) {
        co_return;
    }
    (void) co_await response.write_all(reinterpret_cast<const std::uint8_t *>(body.data()), body.size(), true,
                                       send_timeout);
}

void write_2digits(char *dst, int value) noexcept {
    dst[0] = static_cast<char>('0' + ((value / 10) % 10));
    dst[1] = static_cast<char>('0' + (value % 10));
}

void write_4digits(char *dst, int value) noexcept {
    dst[0] = static_cast<char>('0' + ((value / 1000) % 10));
    dst[1] = static_cast<char>('0' + ((value / 100) % 10));
    dst[2] = static_cast<char>('0' + ((value / 10) % 10));
    dst[3] = static_cast<char>('0' + (value % 10));
}

std::string_view format_http_date(std::int64_t epoch_sec, char (&buf)[40]) noexcept {
    static constexpr std::array<std::string_view, 7> kWeekdays{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    static constexpr std::array<std::string_view, 12> kMonths{"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                                              "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    const time_t t = static_cast<time_t>(epoch_sec);
    struct tm gmt{};
    if (::gmtime_r(&t, &gmt) == nullptr) {
        return {};
    }
    const int year = gmt.tm_year + 1900;
    if (gmt.tm_wday < 0 || gmt.tm_wday >= 7 || gmt.tm_mon < 0 || gmt.tm_mon >= 12 || year < 0 || year > 9999 ||
        gmt.tm_mday < 0 || gmt.tm_mday > 99 || gmt.tm_hour < 0 || gmt.tm_hour > 99 || gmt.tm_min < 0 ||
        gmt.tm_min > 99 || gmt.tm_sec < 0 || gmt.tm_sec > 99) {
        return {};
    }

    // IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT" (29 chars)
    const std::string_view wday = kWeekdays[gmt.tm_wday];
    const std::string_view mon = kMonths[gmt.tm_mon];
    std::memcpy(buf, wday.data(), 3);
    buf[3] = ',';
    buf[4] = ' ';
    write_2digits(buf + 5, gmt.tm_mday);
    buf[7] = ' ';
    std::memcpy(buf + 8, mon.data(), 3);
    buf[11] = ' ';
    write_4digits(buf + 12, year);
    buf[16] = ' ';
    write_2digits(buf + 17, gmt.tm_hour);
    buf[19] = ':';
    write_2digits(buf + 20, gmt.tm_min);
    buf[22] = ':';
    write_2digits(buf + 23, gmt.tm_sec);
    std::memcpy(buf + 25, " GMT", 4);
    return {buf, 29};
}

std::string_view format_content_range_unsatisfiable(std::uint64_t total_size, char (&buf)[64]) noexcept {
    static constexpr std::string_view kPrefix = "bytes */";
    std::memcpy(buf, kPrefix.data(), kPrefix.size());
    const auto [ptr, ec] = std::to_chars(buf + kPrefix.size(), buf + sizeof(buf), total_size);
    if (ec != std::errc{}) {
        return "bytes */0";
    }
    return {buf, static_cast<std::size_t>(ptr - buf)};
}

std::string_view format_content_range(std::uint64_t start, std::uint64_t end, std::uint64_t total_size,
                                      char (&buf)[96]) noexcept {
    static constexpr std::string_view kPrefix = "bytes ";
    char *cur = buf;
    char *const limit = buf + sizeof(buf);
    std::memcpy(cur, kPrefix.data(), kPrefix.size());
    cur += kPrefix.size();

    auto r1 = std::to_chars(cur, limit, start);
    if (r1.ec != std::errc{} || r1.ptr >= limit) {
        return {};
    }
    cur = r1.ptr;
    *cur++ = '-';

    auto r2 = std::to_chars(cur, limit, end);
    if (r2.ec != std::errc{} || r2.ptr >= limit) {
        return {};
    }
    cur = r2.ptr;
    *cur++ = '/';

    auto r3 = std::to_chars(cur, limit, total_size);
    if (r3.ec != std::errc{}) {
        return {};
    }
    return {buf, static_cast<std::size_t>(r3.ptr - buf)};
}

int parse_month(std::string_view mon) noexcept {
    static constexpr std::array<std::string_view, 12> kMonths{"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                                              "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    for (int i = 0; i < 12; ++i) {
        if (mon == kMonths[i]) {
            return i + 1;
        }
    }
    return 0;
}

bool parse_fixed_digits(std::string_view text, std::size_t count, int &out) noexcept {
    if (text.size() != count) {
        return false;
    }
    int value = 0;
    for (char ch: text) {
        if (ch < '0' || ch > '9') {
            return false;
        }
        value = (value * 10) + (ch - '0');
    }
    out = value;
    return true;
}

bool is_leap_year(int year) noexcept { return (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0); }

int days_in_month(int year, int month) noexcept {
    static constexpr std::array<int, 12> kDays{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (month == 2 && is_leap_year(year)) {
        return 29;
    }
    return kDays[month - 1];
}

// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
std::int64_t days_from_civil(std::int64_t year, unsigned month, unsigned day) noexcept {
    year -= (month <= 2) ? 1 : 0;
    const std::int64_t era = (year >= 0 ? year : year - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(year - (era * 400));
    const unsigned doy = (((153 * (month + (month > 2 ? static_cast<unsigned>(-3) : 9U))) + 2) / 5) + day - 1;
    const unsigned doe = (yoe * 365) + (yoe / 4) - (yoe / 100) + doy;
    return (era * 146097) + static_cast<std::int64_t>(doe) - 719468;
}

std::optional<std::int64_t> civil_to_epoch(int year, int month, int day, int hour, int minute, int second) noexcept {
    if (year < 1970 || month < 1 || month > 12 || day < 1 || day > days_in_month(year, month) || hour < 0 ||
        hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 60) {
        return std::nullopt;
    }
    const std::int64_t clamped_second = second == 60 ? 59 : second;
    const std::int64_t days =
            days_from_civil(static_cast<std::int64_t>(year), static_cast<unsigned>(month), static_cast<unsigned>(day));
    return (days * 86400) + (static_cast<std::int64_t>(hour) * 3600) + (static_cast<std::int64_t>(minute) * 60) +
           clamped_second;
}

// Parses RFC 9110 §5.6.7 HTTP-date (IMF-fixdate, RFC 850, and asctime).
std::optional<std::int64_t> parse_http_date(std::string_view value) noexcept {
    value = trim_ows(value);
    int day = 0;
    int month = 0;
    int year = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;

    // IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT" (29 chars)
    if (value.size() == 29 && value[3] == ',' && value[4] == ' ' && value[7] == ' ' && value[11] == ' ' &&
        value[16] == ' ' && value[19] == ':' && value[22] == ':' && value[25] == ' ' && value.substr(26) == "GMT") {
        month = parse_month(value.substr(8, 3));
        if (month != 0 && parse_fixed_digits(value.substr(5, 2), 2, day) &&
            parse_fixed_digits(value.substr(12, 4), 4, year) && parse_fixed_digits(value.substr(17, 2), 2, hour) &&
            parse_fixed_digits(value.substr(20, 2), 2, minute) && parse_fixed_digits(value.substr(23, 2), 2, second)) {
            return civil_to_epoch(year, month, day, hour, minute, second);
        }
        return std::nullopt;
    }

    // RFC 850: "Sunday, 06-Nov-94 08:49:37 GMT"
    const std::size_t comma = value.find(',');
    if (comma != std::string_view::npos && comma + 2 < value.size() && value[comma + 1] == ' ') {
        const std::string_view rest = value.substr(comma + 2);
        if (rest.size() == 22 && rest[2] == '-' && rest[6] == '-' && rest[9] == ' ' && rest[12] == ':' &&
            rest[15] == ':' && rest[18] == ' ' && rest.substr(19) == "GMT") {
            month = parse_month(rest.substr(3, 3));
            int year2 = 0;
            if (month != 0 && parse_fixed_digits(rest.substr(0, 2), 2, day) &&
                parse_fixed_digits(rest.substr(7, 2), 2, year2) && parse_fixed_digits(rest.substr(10, 2), 2, hour) &&
                parse_fixed_digits(rest.substr(13, 2), 2, minute) &&
                parse_fixed_digits(rest.substr(16, 2), 2, second)) {
                year = year2 >= 70 ? (1900 + year2) : (2000 + year2);
                return civil_to_epoch(year, month, day, hour, minute, second);
            }
        }
        return std::nullopt;
    }

    // asctime: "Sun Nov  6 08:49:37 1994" (24 chars)
    if (value.size() == 24 && value[3] == ' ' && value[7] == ' ' && value[10] == ' ' && value[13] == ':' &&
        value[16] == ':' && value[19] == ' ') {
        month = parse_month(value.substr(4, 3));
        const std::string_view day_view = value[8] == ' ' ? value.substr(9, 1) : value.substr(8, 2);
        if (month != 0 && parse_fixed_digits(day_view, day_view.size(), day) &&
            parse_fixed_digits(value.substr(11, 2), 2, hour) && parse_fixed_digits(value.substr(14, 2), 2, minute) &&
            parse_fixed_digits(value.substr(17, 2), 2, second) && parse_fixed_digits(value.substr(20, 4), 4, year)) {
            return civil_to_epoch(year, month, day, hour, minute, second);
        }
    }

    return std::nullopt;
}

std::string_view format_etag(const FileMeta &meta, char (&buf)[48]) noexcept {
    char *cur = buf;
    *cur++ = '"';
    const std::uint64_t mtime_u = static_cast<std::uint64_t>(meta.mtime_sec);
    auto r1 = std::to_chars(cur, buf + sizeof(buf) - 2, mtime_u, 16);
    if (r1.ec != std::errc{}) {
        return {};
    }
    cur = r1.ptr;
    *cur++ = '-';
    auto r2 = std::to_chars(cur, buf + sizeof(buf) - 1, meta.size, 16);
    if (r2.ec != std::errc{}) {
        return {};
    }
    cur = r2.ptr;
    *cur++ = '"';
    return {buf, static_cast<std::size_t>(cur - buf)};
}

bool weak_etag_equal(std::string_view lhs, std::string_view rhs) noexcept {
    if (lhs.starts_with("W/")) {
        lhs.remove_prefix(2);
    }
    if (rhs.starts_with("W/")) {
        rhs.remove_prefix(2);
    }
    return !lhs.empty() && lhs == rhs;
}

bool if_none_match_matches(const fiber::http::HttpHeaders &headers, std::string_view current_etag,
                           bool &header_present) noexcept {
    header_present = false;
    for (const auto &field: headers.get_all("if-none-match")) {
        header_present = true;
        std::string_view remaining = trim_ows(field.value_view());
        if (remaining == "*") {
            return true;
        }
        while (!remaining.empty()) {
            remaining = trim_ows(remaining);
            if (remaining.empty()) {
                break;
            }
            if (remaining.front() == ',') {
                remaining.remove_prefix(1);
                continue;
            }
            std::size_t end = 0;
            bool in_quotes = false;
            while (end < remaining.size()) {
                const char ch = remaining[end];
                if (ch == '"') {
                    in_quotes = !in_quotes;
                } else if (ch == ',' && !in_quotes) {
                    break;
                }
                ++end;
            }
            const std::string_view token = trim_ows(remaining.substr(0, end));
            if (token == "*" || weak_etag_equal(token, current_etag)) {
                return true;
            }
            if (end >= remaining.size()) {
                break;
            }
            remaining.remove_prefix(end + 1);
        }
    }
    return false;
}

bool if_range_matches(std::string_view if_range, std::string_view current_etag, std::int64_t mtime_sec) noexcept {
    if_range = trim_ows(if_range);
    if (if_range.empty()) {
        return false;
    }
    // RFC 9110 §13.1.5: ETag uses strong comparison (weak ETags never match).
    if (if_range.front() == '"' || if_range.starts_with("W/")) {
        if (if_range.starts_with("W/")) {
            return false;
        }
        return if_range == current_etag;
    }
    auto parsed = parse_http_date(if_range);
    return parsed.has_value() && *parsed == mtime_sec;
}

enum class RangeParseStatus : std::uint8_t {
    None,
    Valid,
    Unsatisfiable,
};

struct ByteRange {
    RangeParseStatus status = RangeParseStatus::None;
    std::uint64_t first = 0;
    std::uint64_t last = 0;
};

bool parse_u64(std::string_view text, std::uint64_t &out) noexcept {
    if (text.empty()) {
        return false;
    }
    std::uint64_t value = 0;
    const auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (ec != std::errc{} || ptr != text.data() + text.size()) {
        return false;
    }
    out = value;
    return true;
}

ByteRange parse_single_byte_range(std::string_view header_value, std::uint64_t file_size) noexcept {
    header_value = trim_ows(header_value);
    const std::size_t eq = header_value.find('=');
    if (eq == std::string_view::npos || !ascii_equal_ci(header_value.substr(0, eq), "bytes")) {
        return {};
    }
    const std::string_view spec = trim_ows(header_value.substr(eq + 1));
    if (spec.empty() || spec.contains(',')) {
        return {};
    }
    const std::size_t dash = spec.find('-');
    if (dash == std::string_view::npos || spec.find('-', dash + 1) != std::string_view::npos) {
        return {};
    }
    const std::string_view start_str = trim_ows(spec.substr(0, dash));
    const std::string_view end_str = trim_ows(spec.substr(dash + 1));

    if (start_str.empty()) {
        // Suffix range: "-N"
        std::uint64_t suffix = 0;
        if (!parse_u64(end_str, suffix)) {
            return {};
        }
        if (suffix == 0 || file_size == 0) {
            return {.status = RangeParseStatus::Unsatisfiable};
        }
        const std::uint64_t first = suffix >= file_size ? 0 : (file_size - suffix);
        return {.status = RangeParseStatus::Valid, .first = first, .last = file_size - 1};
    }

    std::uint64_t first = 0;
    if (!parse_u64(start_str, first)) {
        return {};
    }

    if (end_str.empty()) {
        // Open-ended range: "first-"
        if (first >= file_size) {
            return {.status = RangeParseStatus::Unsatisfiable};
        }
        return {.status = RangeParseStatus::Valid, .first = first, .last = file_size - 1};
    }

    std::uint64_t last = 0;
    if (!parse_u64(end_str, last)) {
        return {};
    }
    if (first > last) {
        return {};
    }
    if (first >= file_size) {
        return {.status = RangeParseStatus::Unsatisfiable};
    }
    if (last >= file_size) {
        last = file_size - 1;
    }
    return {.status = RangeParseStatus::Valid, .first = first, .last = last};
}

bool evaluate_candidates(fiber::http::HttpExchange &exchange, const runtime::LocationRuntime &location,
                         const std::vector<std::pair<std::string_view, std::string_view>> &path_vars,
                         fiber::http_script::HttpScriptServices *services,
                         fiber::http_script::ScriptConnectionInfo connection, StaticCandidateBatch &out) {
    const auto &candidates = location.static_file.candidates;
    out.clear();

    if (!location.static_file.has_templates) {
        for (const auto &candidate: candidates) {
            if (!out.push_back(candidate.literal)) {
                return false;
            }
        }
        return true;
    }

    fiber::script::GcHeap heap(exchange.pool());
    heap.set_max_bytes(location.script_max_heap_size);
    fiber::http_script::ScriptExchangeCtx ctx{exchange, heap, connection};
    ctx.set_path_vars(path_vars);
    ctx.set_services(services);

    for (const auto &candidate: candidates) {
        if (!candidate.template_script) {
            if (!out.push_back(candidate.literal)) {
                return false;
            }
            continue;
        }
        auto result = candidate.template_script->exec_sync(fiber::script::JsValue::make_undefined(), &ctx, heap);
        if (!result.is_success()) {
            return false;
        }
        std::string_view view;
        if (!fiber::script::std_lib::string_utf8_view(result.value(), view)) {
            return false;
        }
        if (!out.push_back(view)) {
            return false;
        }
    }
    return true;
}

} // namespace

StaticFileHandler::StaticFileHandler(FileThreadPool *pool,
                                     std::vector<std::shared_ptr<const RootDirHandle>> roots) noexcept :
    pool_(pool), roots_(std::move(roots)) {}

fiber::async::Task<void>
StaticFileHandler::handle(fiber::http::HttpExchange &exchange, fiber::http::HttpResponseWriter response,
                          const runtime::ListenerRuntime &listener, const runtime::LocationRuntime &location,
                          const std::vector<std::pair<std::string_view, std::string_view>> &path_vars,
                          fiber::http_script::HttpScriptServices *services,
                          const logging::RequestLogContext &log_context) const {
    const std::chrono::milliseconds send_timeout = location.static_file.send_timeout;

    if (exchange.method() != fiber::http::HttpMethod::Get && exchange.method() != fiber::http::HttpMethod::Head) {
        co_await send_error_response(exchange, response, 405, kMethodNotAllowedBody, listener, location.gzip,
                                     send_timeout, "Allow", "GET, HEAD");
        co_return;
    }

    FIBER_ASSERT(pool_ != nullptr);
    FIBER_ASSERT(location.static_file.root_index < roots_.size());
    FIBER_ASSERT(roots_[location.static_file.root_index] != nullptr);

    StaticCandidateBatch evaluated_candidates;
    if (!evaluate_candidates(exchange, location, path_vars, services, log_context.connection, evaluated_candidates)) {
        LOG(LOG_STATIC, ERROR) << "request_id=" << log_context.request_id
                               << " static_file template evaluation failed location="
                               << fiber::log::quoted(location.pattern);
        co_await send_error_response(exchange, response, 500, kInternalErrorBody, listener, location.gzip,
                                     send_timeout);
        co_return;
    }

    auto opened = co_await TpFile::open_first_beneath(*pool_, roots_[location.static_file.root_index],
                                                      std::move(evaluated_candidates));
    switch (opened.status) {
        case StaticOpenStatus::Found:
            break;
        case StaticOpenStatus::NotFound:
            co_await send_error_response(exchange, response, 404, kNotFoundBody, listener, location.gzip, send_timeout);
            co_return;
        case StaticOpenStatus::Forbidden:
            co_await send_error_response(exchange, response, 403, kForbiddenBody, listener, location.gzip,
                                         send_timeout);
            co_return;
        case StaticOpenStatus::IoError:
            LOG(LOG_STATIC, WARN) << "request_id=" << log_context.request_id
                                  << " static_file open failed error=" << fiber::common::io_err_name(opened.error);
            co_await send_error_response(exchange, response, 500, kInternalErrorBody, listener, location.gzip,
                                         send_timeout);
            co_return;
    }

    TpFile file = std::move(opened.file);
    const FileMeta meta = file.meta();
    const std::string_view mime_type = resolve_mime_type_by_extension(
            opened.matched_ext.view(), location.static_file.mime_types, location.static_file.default_type);

    char etag_buf[48];
    const std::string_view etag = format_etag(meta, etag_buf);
    char last_modified_buf[40];
    const std::string_view last_modified = format_http_date(meta.mtime_sec, last_modified_buf);

    // Conditional request evaluation (RFC 9110 §13.1).
    bool has_if_none_match = false;
    bool not_modified = false;
    if (!etag.empty() && if_none_match_matches(exchange.request_headers(), etag, has_if_none_match)) {
        not_modified = true;
    } else if (!has_if_none_match) {
        const std::string_view ims = exchange.header("if-modified-since");
        if (!ims.empty()) {
            const auto ims_sec = parse_http_date(ims);
            if (ims_sec.has_value() && meta.mtime_sec <= *ims_sec) {
                not_modified = true;
            }
        }
    }

    if (not_modified) {
        const GzipHeaderPlan gzip_plan = evaluate_gzip_plan(exchange, location.gzip, 200, meta.size, mime_type,
                                                            location.static_file.cache_control);
        fiber::http::HttpHeaders headers(exchange.pool());
        char weak_etag_buf[50];
        if (!etag.empty()) {
            const std::string_view response_etag = gzip_plan.would_gzip ? format_weak_etag(etag, weak_etag_buf) : etag;
            if (!response_etag.empty()) {
                headers.set("ETag", response_etag);
            }
        }
        if (!last_modified.empty()) {
            headers.set("Last-Modified", last_modified);
        }
        if (!location.static_file.cache_control.empty()) {
            headers.set("Cache-Control", location.static_file.cache_control);
        }
        if (gzip_plan.add_vary) {
            headers.set("Vary", "Accept-Encoding");
        }
        apply_http3_alt_svc(listener, headers);
        (void) co_await response.send_header(
                {
                        .kind = fiber::http::OutgoingHeaderKind::Final,
                        .status_code = 304,
                        .headers = &headers,
                        .body = fiber::http::HttpBodySpec::None(),
                        .end_stream = true,
                },
                send_timeout);
        co_return;
    }

    // Single-range evaluation (RFC 9110 §14).
    int status_code = 200;
    std::uint64_t range_start = 0;
    std::uint64_t content_length = meta.size;
    std::uint64_t range_end = meta.size > 0 ? meta.size - 1 : 0;

    if (const auto *range_hdr = exchange.range_header();
        range_hdr != nullptr && has_single_header(exchange.request_headers(), "range")) {
        bool allow_range = true;
        if (const auto *if_range_hdr = exchange.if_range_header(); if_range_hdr != nullptr) {
            allow_range = has_single_header(exchange.request_headers(), "if-range") &&
                          if_range_matches(if_range_hdr->value_view(), etag, meta.mtime_sec);
        }
        if (allow_range) {
            const ByteRange parsed_range = parse_single_byte_range(range_hdr->value_view(), meta.size);
            if (parsed_range.status == RangeParseStatus::Unsatisfiable) {
                char cr_buf[64];
                const std::string_view cr_view = format_content_range_unsatisfiable(meta.size, cr_buf);
                co_await send_error_response(exchange, response, 416, kRangeNotSatisfiableBody, listener, location.gzip,
                                             send_timeout, "Content-Range", cr_view, "Range Not Satisfiable");
                co_return;
            }
            if (parsed_range.status == RangeParseStatus::Valid) {
                status_code = 206;
                range_start = parsed_range.first;
                range_end = parsed_range.last;
                content_length = (range_end - range_start) + 1;
            }
        }
    }

    const bool is_head = exchange.method() == fiber::http::HttpMethod::Head;
    const GzipHeaderPlan head_gzip_plan =
            is_head ? evaluate_gzip_plan(exchange, location.gzip, status_code, content_length, mime_type,
                                         location.static_file.cache_control)
                    : GzipHeaderPlan{};

    fiber::http::HttpHeaders headers(exchange.pool());
    headers.set("Content-Type", mime_type);
    if (!head_gzip_plan.would_gzip) {
        headers.set("Accept-Ranges", "bytes");
    }
    char weak_etag_buf[50];
    if (!etag.empty()) {
        const std::string_view response_etag = head_gzip_plan.would_gzip ? format_weak_etag(etag, weak_etag_buf) : etag;
        if (!response_etag.empty()) {
            headers.set("ETag", response_etag);
        }
    }
    if (!last_modified.empty()) {
        headers.set("Last-Modified", last_modified);
    }
    if (!location.static_file.cache_control.empty()) {
        headers.set("Cache-Control", location.static_file.cache_control);
    }
    if (head_gzip_plan.would_gzip) {
        headers.set("Content-Encoding", "gzip");
    }
    if (head_gzip_plan.add_vary) {
        headers.set("Vary", "Accept-Encoding");
    }
    if (status_code == 206) {
        char cr_buf[96];
        const std::string_view cr_view = format_content_range(range_start, range_end, meta.size, cr_buf);
        if (!cr_view.empty()) {
            headers.set("Content-Range", cr_view);
        }
    }
    apply_http3_alt_svc(listener, headers);

    const bool send_body = exchange.response_has_body(status_code) && content_length > 0;
    const fiber::http::HttpBodySpec body_spec = head_gzip_plan.would_gzip
                                                        ? fiber::http::HttpBodySpec::None()
                                                        : fiber::http::HttpBodySpec::ContentLength(content_length);
    const std::string_view reason = status_code == 206 ? std::string_view("Partial Content") : std::string_view{};
    auto header_res = co_await response.send_header(
            {
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = status_code,
                    .reason = reason,
                    .headers = &headers,
                    .body = body_spec,
                    .end_stream = !send_body,
            },
            send_timeout);
    if (!header_res || !send_body) {
        co_return;
    }

    if (range_start != 0) {
        file.seek(range_start);
    }

    const std::size_t configured_chunk = location.static_file.read_chunk_size;
    const std::size_t aligned_chunk = configured_chunk > fiber::mem::kIoBufControlBlockSize
                                              ? configured_chunk - fiber::mem::kIoBufControlBlockSize
                                              : configured_chunk;

    fiber::mem::IoBuf reusable_buf;
    std::uint64_t remaining = content_length;
    while (remaining > 0) {
        const std::size_t to_read =
                static_cast<std::size_t>(std::min<std::uint64_t>(remaining, static_cast<std::uint64_t>(aligned_chunk)));
        auto read_res = co_await file.read(to_read, std::exchange(reusable_buf, {}));
        if (!read_res) {
            LOG(LOG_STATIC, WARN) << "request_id=" << log_context.request_id
                                  << " static_file read failed error=" << fiber::common::io_err_name(read_res.error());
            (void) response.abort(read_res.error());
            co_return;
        }
        fiber::mem::IoBuf buf = std::move(*read_res);
        if (buf.readable() == 0) {
            // File was truncated below its stat size while streaming.
            (void) response.abort(fiber::common::IoErr::Io);
            co_return;
        }
        if (buf.readable() > remaining) {
            buf.uncommit(buf.readable() - static_cast<std::size_t>(remaining));
        }
        remaining -= buf.readable();

        fiber::mem::IoBuf keep;
        if (remaining > 0) {
            keep = buf;
        }

        fiber::mem::IoBufChain chain;
        if (!chain.append(std::move(buf))) {
            (void) response.abort(fiber::common::IoErr::NoMem);
            co_return;
        }
        if (remaining == 0) {
            chain.mark_complete();
        }
        auto write_res = co_await response.write_all(std::move(chain), send_timeout);
        if (!write_res) {
            co_return;
        }
        if (keep && keep.unique()) {
            reusable_buf = std::move(keep);
        }
    }
}

} // namespace fiber::lite_nginx::static_file
