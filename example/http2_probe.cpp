#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <pthread.h>

#include <fiber/async/Signal.h>
#include <fiber/async/Sleep.h>
#include <fiber/async/Spawn.h>
#include <fiber/async/Task.h>
#include <fiber/async/WaitGroup.h>
#include <fiber/async/WhenAny.h>
#include <fiber/common/IoError.h>
#include <fiber/common/mem/BufPool.h>
#include <fiber/event/EventLoop.h>
#include <fiber/event/EventLoopGroup.h>
#include <fiber/event/SignalService.h>
#include <fiber/http/ClientHttp2Exchange.h>
#include <fiber/http/ClientHttp2Types.h>
#include <fiber/http/Http2ClientConnection.h>
#include <fiber/http/Http2ConnectionPoolCore.h>
#include <fiber/http/HttpClientTlsOptions.h>
#include <fiber/http/HttpCommon.h>
#include <fiber/http/HttpConnectionGroupKey.h>
#include <fiber/http/HttpExchange.h>
#include <fiber/http/HttpHeaderLimits.h>
#include <fiber/http/HttpHeaders.h>
#include <fiber/http/Server.h>
#include <fiber/http/endpoint/Http2Endpoint.h>
#include <fiber/net/IpAddress.h>
#include <fiber/net/SocketAddress.h>
#include <fiber/net/TlsCredential.h>
#include <fiber/net/TlsServerHandshakeConfig.h>
#include <fiber/net/TrustStore.h>

namespace {

// Self-contained FIPS 180-4 SHA-256 for deterministic cross-implementation body checks.
class Sha256 {
public:
    void update(const std::uint8_t *data, std::size_t len) noexcept {
        if (len == 0) {
            return;
        }
        total_bits_ += static_cast<std::uint64_t>(len) * 8ULL;
        std::size_t pos = 0;
        if (buf_len_ > 0) {
            const std::size_t take = std::min(len, block_.size() - buf_len_);
            std::memcpy(block_.data() + buf_len_, data, take);
            buf_len_ += take;
            pos += take;
            if (buf_len_ == block_.size()) {
                compress(block_.data());
                buf_len_ = 0;
            }
        }
        while (len - pos >= block_.size()) {
            compress(data + pos);
            pos += block_.size();
        }
        if (pos < len) {
            buf_len_ = len - pos;
            std::memcpy(block_.data(), data + pos, buf_len_);
        }
    }

    std::string final_hex() noexcept {
        block_[buf_len_++] = 0x80U;
        if (buf_len_ > 56) {
            std::memset(block_.data() + buf_len_, 0, block_.size() - buf_len_);
            compress(block_.data());
            buf_len_ = 0;
        }
        std::memset(block_.data() + buf_len_, 0, 56 - buf_len_);
        for (int i = 0; i < 8; ++i) {
            block_[56 + i] = static_cast<std::uint8_t>((total_bits_ >> (56 - (i * 8))) & 0xffU);
        }
        compress(block_.data());

        static constexpr char kHex[] = "0123456789abcdef";
        std::string out(64, '0');
        for (std::size_t i = 0; i < 8; ++i) {
            const std::uint32_t w = state_[i];
            for (std::size_t j = 0; j < 8; ++j) {
                out[(i * 8) + j] = kHex[(w >> (28 - (j * 4))) & 0x0fU];
            }
        }
        return out;
    }

private:
    static constexpr std::uint32_t rotr(std::uint32_t x, unsigned int n) noexcept {
        return (x >> n) | (x << (32U - n));
    }

    void compress(const std::uint8_t *blk) noexcept {
        static constexpr std::array<std::uint32_t, 64> kK = {
                0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
                0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
                0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
                0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
                0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
                0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
                0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
                0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
        };
        std::array<std::uint32_t, 64> w{};
        for (std::size_t i = 0; i < 16; ++i) {
            const std::size_t off = i * 4;
            w[i] = (static_cast<std::uint32_t>(blk[off]) << 24U) | (static_cast<std::uint32_t>(blk[off + 1]) << 16U) |
                   (static_cast<std::uint32_t>(blk[off + 2]) << 8U) | static_cast<std::uint32_t>(blk[off + 3]);
        }
        for (std::size_t i = 16; i < 64; ++i) {
            const std::uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3U);
            const std::uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10U);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        std::uint32_t a = state_[0];
        std::uint32_t b = state_[1];
        std::uint32_t c = state_[2];
        std::uint32_t d = state_[3];
        std::uint32_t e = state_[4];
        std::uint32_t f = state_[5];
        std::uint32_t g = state_[6];
        std::uint32_t h = state_[7];
        for (std::size_t i = 0; i < 64; ++i) {
            const std::uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const std::uint32_t ch = (e & f) ^ ((~e) & g);
            const std::uint32_t temp1 = h + s1 + ch + kK[i] + w[i];
            const std::uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t temp2 = s0 + maj;
            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }
        state_[0] += a;
        state_[1] += b;
        state_[2] += c;
        state_[3] += d;
        state_[4] += e;
        state_[5] += f;
        state_[6] += g;
        state_[7] += h;
    }

    std::array<std::uint32_t, 8> state_{0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
                                        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
    std::array<std::uint8_t, 64> block_{};
    std::size_t buf_len_ = 0;
    std::uint64_t total_bits_ = 0;
};

struct ServerConfig {
    std::string listen_host = "127.0.0.1";
    std::uint16_t listen_port = 0;
    std::string cert_path;
    std::string key_path;
    bool allow_http1 = true;
    bool enable_connect_protocol = false;
    std::uint32_t max_header_field_size = static_cast<std::uint32_t>(fiber::http::kDefaultMaxHeaderFieldSize);
    std::uint32_t max_header_list_size = static_cast<std::uint32_t>(fiber::http::kDefaultMaxHeaderListSize);
    std::int64_t idle_timeout_ms = 70000;
    std::int64_t read_timeout_ms = 70000;
    std::int64_t write_timeout_ms = 30000;
    std::size_t workers = 1;
    std::string stats_file;
};

struct ClientConfig {
    std::string host = "127.0.0.1";
    std::uint16_t port = 0;
    bool use_tls = false;
    std::string ca_path;
    std::string sni = "localhost";
    int tls_min_version = 0x0303;
    int tls_max_version = 0x0304;
    fiber::http::HttpMethod method = fiber::http::HttpMethod::Get;
    std::vector<std::string> paths;
    std::string authority;
    std::string protocol;
    std::vector<std::pair<std::string, std::string>> headers;
    std::vector<std::pair<std::string, std::string>> trailers;
    std::size_t body_size = 0;
    std::size_t body_chunk = 16384;
    std::uint64_t body_delay_ms = 0;
    bool duplex_echo = false;
    std::size_t tunnel_bytes = 0;
    std::size_t cancel_index = std::numeric_limits<std::size_t>::max();
    std::size_t cancel_after_bytes = 0;
    std::uint64_t wait_settings_ms = 0;
    std::size_t large_headers_count = 0;
    std::size_t large_headers_vlen = 128;
    std::size_t concurrency = 1;
    std::size_t repeat = 1;
    std::int64_t timeout_ms = 10000;
    std::uint32_t initial_stream_recv_window = 65536;
    std::uint32_t max_frame_size = 16384;
    std::uint32_t max_header_field_size = static_cast<std::uint32_t>(fiber::http::kDefaultMaxHeaderFieldSize);
    std::uint32_t max_header_list_size = static_cast<std::uint32_t>(fiber::http::kDefaultMaxHeaderListSize);
    std::uint32_t local_concurrent_streams_limit = 128;
    bool graceful_shutdown = true;
    // Pool-only knobs
    std::size_t max_connections_per_group = 4;
    std::int64_t pool_idle_timeout_ms = 60000;
    std::uint64_t sleep_after_ms = 0;
    std::uint64_t stagger_ms = 0;
};

struct ServerStats {
    std::atomic<std::uint64_t> requests_started{0};
    std::atomic<std::uint64_t> requests_completed{0};
    std::atomic<std::int64_t> active_requests{0};
    std::int64_t drain_ms = 0;
};

struct ActiveRequestGuard {
    ServerStats *stats = nullptr;

    explicit ActiveRequestGuard(ServerStats &s) noexcept : stats(&s) {
        stats->requests_started.fetch_add(1, std::memory_order_relaxed);
        stats->active_requests.fetch_add(1, std::memory_order_relaxed);
    }

    ~ActiveRequestGuard() {
        if (stats != nullptr) {
            stats->active_requests.fetch_sub(1, std::memory_order_relaxed);
            stats->requests_completed.fetch_add(1, std::memory_order_relaxed);
        }
    }

    ActiveRequestGuard(const ActiveRequestGuard &) = delete;
    ActiveRequestGuard &operator=(const ActiveRequestGuard &) = delete;
};

struct StreamOutcome {
    std::size_t index = 0;
    std::uint32_t stream_id = 0;
    std::uint16_t local_port = 0;
    std::string path;
    bool ok = false;
    std::string err = "None";
    std::vector<int> info_statuses;
    int status_code = 0;
    std::size_t body_bytes = 0;
    std::string body_sha256;
    std::vector<std::pair<std::string, std::string>> headers;
    std::vector<std::pair<std::string, std::string>> trailers;
};

template<typename T>
std::optional<T> parse_int(std::string_view text) noexcept {
    if (text.empty()) {
        return std::nullopt;
    }
    T value{};
    const char *begin = text.data();
    const char *end = begin + text.size();
    auto [ptr, ec] = std::from_chars(begin, end, value);
    if (ec != std::errc{} || ptr != end) {
        return std::nullopt;
    }
    return value;
}

bool parse_bool_flag(std::string_view text, bool &out) noexcept {
    if (text == "1" || text == "true") {
        out = true;
        return true;
    }
    if (text == "0" || text == "false") {
        out = false;
        return true;
    }
    return false;
}

bool parse_tls_version(std::string_view text, int &out) noexcept {
    if (text == "1.2") {
        out = 0x0303;
        return true;
    }
    if (text == "1.3") {
        out = 0x0304;
        return true;
    }
    return false;
}

std::optional<fiber::http::HttpMethod> parse_method(std::string_view text) noexcept {
    if (text == "GET") {
        return fiber::http::HttpMethod::Get;
    }
    if (text == "HEAD") {
        return fiber::http::HttpMethod::Head;
    }
    if (text == "POST") {
        return fiber::http::HttpMethod::Post;
    }
    if (text == "PUT") {
        return fiber::http::HttpMethod::Put;
    }
    if (text == "DELETE") {
        return fiber::http::HttpMethod::Delete;
    }
    if (text == "PATCH") {
        return fiber::http::HttpMethod::Patch;
    }
    if (text == "OPTIONS") {
        return fiber::http::HttpMethod::Options;
    }
    if (text == "CONNECT") {
        return fiber::http::HttpMethod::Connect;
    }
    return std::nullopt;
}

bool parse_listen_addr(std::string_view text, std::string &host, std::uint16_t &port) {
    const std::size_t colon = text.rfind(':');
    if (colon == std::string_view::npos) {
        return false;
    }
    std::string_view host_view = text.substr(0, colon);
    if (host_view.size() >= 2 && host_view.front() == '[' && host_view.back() == ']') {
        host_view.remove_prefix(1);
        host_view.remove_suffix(1);
    }
    auto parsed_port = parse_int<std::uint16_t>(text.substr(colon + 1));
    if (!parsed_port || host_view.empty()) {
        return false;
    }
    host.assign(host_view);
    port = *parsed_port;
    return true;
}

std::optional<std::string_view> query_param(std::string_view query, std::string_view key) noexcept {
    while (!query.empty()) {
        const std::size_t amp = query.find('&');
        std::string_view part = amp == std::string_view::npos ? query : query.substr(0, amp);
        const std::size_t eq = part.find('=');
        if (eq != std::string_view::npos && part.substr(0, eq) == key) {
            return part.substr(eq + 1);
        }
        if (amp == std::string_view::npos) {
            break;
        }
        query.remove_prefix(amp + 1);
    }
    return std::nullopt;
}

void append_json_escaped(std::string &out, std::string_view input) {
    out.push_back('"');
    for (unsigned char ch: input) {
        switch (ch) {
            case '"':
                out.append("\\\"");
                break;
            case '\\':
                out.append("\\\\");
                break;
            case '\b':
                out.append("\\b");
                break;
            case '\f':
                out.append("\\f");
                break;
            case '\n':
                out.append("\\n");
                break;
            case '\r':
                out.append("\\r");
                break;
            case '\t':
                out.append("\\t");
                break;
            default:
                if (ch < 0x20U) {
                    std::array<char, 8> buf{};
                    std::snprintf(buf.data(), buf.size(), "\\u%04x", static_cast<unsigned int>(ch));
                    out.append(buf.data());
                } else {
                    out.push_back(static_cast<char>(ch));
                }
                break;
        }
    }
    out.push_back('"');
}

void append_kv_array_json(std::string &out, const std::vector<std::pair<std::string, std::string>> &items) {
    out.push_back('[');
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i != 0) {
            out.push_back(',');
        }
        out.push_back('[');
        append_json_escaped(out, items[i].first);
        out.push_back(',');
        append_json_escaped(out, items[i].second);
        out.push_back(']');
    }
    out.push_back(']');
}

void append_stream_outcome_json(std::string &out, const StreamOutcome &s) {
    out.append("{\"index\":");
    out.append(std::to_string(s.index));
    out.append(",\"stream_id\":");
    out.append(std::to_string(s.stream_id));
    out.append(",\"local_port\":");
    out.append(std::to_string(s.local_port));
    out.append(",\"path\":");
    append_json_escaped(out, s.path);
    out.append(",\"ok\":");
    out.append(s.ok ? "true" : "false");
    out.append(",\"err\":");
    append_json_escaped(out, s.err);
    out.append(",\"info_statuses\":[");
    for (std::size_t i = 0; i < s.info_statuses.size(); ++i) {
        if (i != 0) {
            out.push_back(',');
        }
        out.append(std::to_string(s.info_statuses[i]));
    }
    out.append("],\"status_code\":");
    out.append(std::to_string(s.status_code));
    out.append(",\"body_bytes\":");
    out.append(std::to_string(s.body_bytes));
    out.append(",\"body_sha256\":");
    append_json_escaped(out, s.body_sha256);
    out.append(",\"headers\":");
    append_kv_array_json(out, s.headers);
    out.append(",\"trailers\":");
    append_kv_array_json(out, s.trailers);
    out.push_back('}');
}

std::string_view extended_connect_name(fiber::http::Http2ExtendedConnectSupport support) noexcept {
    switch (support) {
        case fiber::http::Http2ExtendedConnectSupport::Enabled:
            return "Enabled";
        case fiber::http::Http2ExtendedConnectSupport::Disabled:
            return "Disabled";
        case fiber::http::Http2ExtendedConnectSupport::Unknown:
        default:
            return "Unknown";
    }
}

void fill_deterministic_bytes(std::uint64_t &state, std::uint8_t *dst, std::size_t len) noexcept {
    std::size_t pos = 0;
    while (pos < len) {
        state ^= state >> 12U;
        state ^= state << 25U;
        state ^= state >> 27U;
        const std::uint64_t word = state * 0x2545f4914f6cdd1dULL;
        const std::size_t take = std::min<std::size_t>(sizeof(word), len - pos);
        std::memcpy(dst + pos, &word, take);
        pos += take;
    }
}

fiber::async::Task<fiber::common::IoResult<void>> send_final_header(fiber::http::HttpExchange &exchange,
                                                                    int status_code,
                                                                    const fiber::http::HttpHeaders *headers,
                                                                    fiber::http::HttpBodySpec body, bool end_stream) {
    co_return co_await exchange.send_header({
            .kind = fiber::http::OutgoingHeaderKind::Final,
            .status_code = status_code,
            .headers = headers,
            .body = body,
            .end_stream = end_stream,
    });
}

fiber::async::Task<void> handle_ok_text(fiber::http::HttpExchange &exchange, std::string_view text) {
    if (auto drain = co_await exchange.discard_body(); !drain) {
        co_return;
    }
    fiber::http::HttpHeaders headers(exchange.pool());
    headers.set("content-type", "text/plain");
    const bool has_body = exchange.response_has_body(200);
    auto hdr = co_await send_final_header(
            exchange, 200, &headers, fiber::http::HttpBodySpec::ContentLength(text.size()), !has_body || text.empty());
    if (!hdr || !has_body || text.empty()) {
        co_return;
    }
    (void) co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>(text.data()), text.size(), true);
}

fiber::async::Task<void> handle_bytes(fiber::http::HttpExchange &exchange) {
    if (auto drain = co_await exchange.discard_body(); !drain) {
        co_return;
    }
    std::size_t total_size = 1024;
    if (auto v = query_param(exchange.uri().query, "size")) {
        if (auto parsed = parse_int<std::size_t>(*v)) {
            total_size = *parsed;
        }
    }
    std::size_t chunk_size = 16384;
    if (auto v = query_param(exchange.uri().query, "chunk")) {
        if (auto parsed = parse_int<std::size_t>(*v); parsed && *parsed > 0) {
            chunk_size = std::min<std::size_t>(*parsed, 262144);
        }
    }
    std::uint64_t delay_ms = 0;
    if (auto v = query_param(exchange.uri().query, "delay_ms")) {
        if (auto parsed = parse_int<std::uint64_t>(*v)) {
            delay_ms = *parsed;
        }
    }

    fiber::http::HttpHeaders headers(exchange.pool());
    headers.set("content-type", "application/octet-stream");
    headers.set("content-length", std::to_string(total_size));
    const bool has_body = exchange.response_has_body(200);
    auto hdr = co_await send_final_header(exchange, 200, &headers, fiber::http::HttpBodySpec::ContentLength(total_size),
                                          !has_body || total_size == 0);
    if (!hdr || !has_body || total_size == 0) {
        co_return;
    }

    std::vector<std::uint8_t> buf(std::min(chunk_size, total_size));
    std::uint64_t prng = 0x9e3779b97f4a7c15ULL;
    std::size_t remaining = total_size;
    while (remaining > 0) {
        const std::size_t n = std::min(remaining, buf.size());
        fill_deterministic_bytes(prng, buf.data(), n);
        const bool is_last = (n == remaining);
        auto wr = co_await exchange.write_all(buf.data(), n, is_last);
        if (!wr) {
            co_return;
        }
        remaining -= n;
        if (!is_last && delay_ms > 0) {
            co_await fiber::async::sleep(std::chrono::milliseconds(delay_ms));
        }
    }
}

fiber::async::Task<void> handle_echo(fiber::http::HttpExchange &exchange) {
    fiber::http::HttpHeaders headers(exchange.pool());
    headers.set("content-type", "application/octet-stream");
    auto hdr = co_await send_final_header(exchange, 200, &headers, fiber::http::HttpBodySpec::Auto(), false);
    if (!hdr) {
        co_return;
    }
    for (;;) {
        auto chunk = co_await exchange.read_body(16384);
        if (!chunk) {
            co_return;
        }
        const bool last = chunk->complete();
        auto wr = co_await exchange.write_all(std::move(*chunk));
        if (!wr || last) {
            co_return;
        }
    }
}

fiber::async::Task<void> handle_headers_echo(fiber::http::HttpExchange &exchange) {
    if (auto drain = co_await exchange.discard_body(); !drain) {
        co_return;
    }
    std::string body;
    body.reserve(512);
    body.append("{\"method\":");
    append_json_escaped(body, exchange.method_view());
    body.append(",\"path\":");
    append_json_escaped(body, exchange.uri().unparsed_uri);
    body.append(",\"scheme\":");
    append_json_escaped(body, exchange.scheme());
    body.append(",\"protocol\":");
    append_json_escaped(body, exchange.protocol());
    body.append(",\"headers\":[");
    bool first = true;
    for (const auto &field: exchange.request_headers()) {
        if (!first) {
            body.push_back(',');
        }
        first = false;
        body.push_back('[');
        append_json_escaped(body, field.lowcase_view());
        body.push_back(',');
        append_json_escaped(body, field.value_view());
        body.push_back(']');
    }
    body.append("]}");

    fiber::http::HttpHeaders headers(exchange.pool());
    headers.set("content-type", "application/json");
    const bool has_body = exchange.response_has_body(200);
    auto hdr = co_await send_final_header(exchange, 200, &headers,
                                          fiber::http::HttpBodySpec::ContentLength(body.size()), !has_body);
    if (!hdr || !has_body) {
        co_return;
    }
    (void) co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>(body.data()), body.size(), true);
}

fiber::async::Task<void> handle_large_headers(fiber::http::HttpExchange &exchange) {
    if (auto drain = co_await exchange.discard_body(); !drain) {
        co_return;
    }
    std::size_t count = 64;
    std::size_t vlen = 128;
    if (auto v = query_param(exchange.uri().query, "count")) {
        if (auto parsed = parse_int<std::size_t>(*v)) {
            count = std::min<std::size_t>(*parsed, 512);
        }
    }
    if (auto v = query_param(exchange.uri().query, "vlen")) {
        if (auto parsed = parse_int<std::size_t>(*v)) {
            vlen = std::min<std::size_t>(*parsed, 4096);
        }
    }

    fiber::http::HttpHeaders headers(exchange.pool());
    headers.set("content-type", "text/plain");
    std::string value(vlen, 'a');
    for (std::size_t i = 0; i < count; ++i) {
        std::string name = "x-large-header-" + std::to_string(i);
        if (!value.empty()) {
            value[0] = static_cast<char>('a' + (i % 26));
        }
        headers.add(name, value);
    }
    constexpr std::string_view kOk = "ok";
    const bool has_body = exchange.response_has_body(200);
    auto hdr = co_await send_final_header(exchange, 200, &headers, fiber::http::HttpBodySpec::ContentLength(kOk.size()),
                                          !has_body);
    if (!hdr || !has_body) {
        co_return;
    }
    (void) co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>(kOk.data()), kOk.size(), true);
}

fiber::async::Task<void> handle_delay(fiber::http::HttpExchange &exchange) {
    if (auto drain = co_await exchange.discard_body(); !drain) {
        co_return;
    }
    std::uint64_t delay_ms = 50;
    if (auto v = query_param(exchange.uri().query, "ms")) {
        if (auto parsed = parse_int<std::uint64_t>(*v)) {
            delay_ms = *parsed;
        }
    }
    co_await fiber::async::sleep(std::chrono::milliseconds(delay_ms));
    co_await handle_ok_text(exchange, "ok");
}

fiber::async::Task<void> handle_1xx(fiber::http::HttpExchange &exchange) {
    if (auto drain = co_await exchange.discard_body(); !drain) {
        co_return;
    }
    int info_code = 103;
    int final_code = 200;
    if (auto v = query_param(exchange.uri().query, "info")) {
        if (auto parsed = parse_int<int>(*v)) {
            info_code = *parsed;
        }
    }
    if (auto v = query_param(exchange.uri().query, "final")) {
        if (auto parsed = parse_int<int>(*v)) {
            final_code = *parsed;
        }
    }

    fiber::http::HttpHeaders info_headers(exchange.pool());
    info_headers.set("link", "</style.css>; rel=preload; as=style");
    auto info_res = co_await exchange.send_informational_header(info_code, &info_headers);
    if (!info_res) {
        co_return;
    }

    fiber::http::HttpHeaders final_headers(exchange.pool());
    final_headers.set("content-type", "text/plain");
    constexpr std::string_view kBody = "after-1xx";
    final_headers.set("content-length", std::to_string(kBody.size()));
    auto hdr = co_await send_final_header(exchange, final_code, &final_headers,
                                          fiber::http::HttpBodySpec::ContentLength(kBody.size()), false);
    if (!hdr) {
        co_return;
    }
    (void) co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>(kBody.data()), kBody.size(), true);
}

fiber::async::Task<void> handle_trailers(fiber::http::HttpExchange &exchange) {
    Sha256 req_sha;
    std::size_t req_bytes = 0;
    for (;;) {
        auto chunk = co_await exchange.read_body(16384);
        if (!chunk) {
            co_return;
        }
        for (const fiber::mem::IoBufNode *node = chunk->front_node(); node != nullptr; node = node->next) {
            if (node->buf.readable() > 0) {
                req_sha.update(node->buf.readable_data(), node->buf.readable());
                req_bytes += node->buf.readable();
            }
        }
        if (chunk->complete()) {
            break;
        }
    }

    std::size_t body_size = 16;
    if (auto v = query_param(exchange.uri().query, "body_size")) {
        if (auto parsed = parse_int<std::size_t>(*v)) {
            body_size = *parsed;
        }
    }

    fiber::http::HttpHeaders resp_headers(exchange.pool());
    resp_headers.set("content-type", "application/octet-stream");
    resp_headers.set("trailer", "x-trailer-ok, x-req-bytes, x-req-sha256, x-req-trailer-echo");
    auto hdr = co_await send_final_header(exchange, 200, &resp_headers, fiber::http::HttpBodySpec::Auto(), false);
    if (!hdr) {
        co_return;
    }

    if (body_size > 0) {
        std::vector<std::uint8_t> buf(body_size);
        std::uint64_t prng = 0x9e3779b97f4a7c15ULL;
        fill_deterministic_bytes(prng, buf.data(), buf.size());
        auto wr = co_await exchange.write_all(buf.data(), buf.size(), false);
        if (!wr) {
            co_return;
        }
    }

    fiber::http::HttpHeaders trailers(exchange.pool());
    trailers.set("x-trailer-ok", "1");
    trailers.set("x-req-bytes", std::to_string(req_bytes));
    trailers.set("x-req-sha256", req_sha.final_hex());
    std::string req_tr_echo;
    for (const auto &f: exchange.request_trailers()) {
        if (!req_tr_echo.empty()) {
            req_tr_echo.push_back(';');
        }
        req_tr_echo.append(f.lowcase_view());
        req_tr_echo.push_back('=');
        req_tr_echo.append(f.value_view());
    }
    trailers.set("x-req-trailer-echo", req_tr_echo);
    (void) co_await exchange.send_header({
            .kind = fiber::http::OutgoingHeaderKind::Trailer,
            .headers = &trailers,
            .end_stream = true,
    });
}

fiber::async::Task<void> handle_slow_read(fiber::http::HttpExchange &exchange) {
    std::size_t chunk_size = 4096;
    std::uint64_t delay_ms = 5;
    if (auto v = query_param(exchange.uri().query, "chunk")) {
        if (auto parsed = parse_int<std::size_t>(*v); parsed && *parsed > 0) {
            chunk_size = *parsed;
        }
    }
    if (auto v = query_param(exchange.uri().query, "delay_ms")) {
        if (auto parsed = parse_int<std::uint64_t>(*v)) {
            delay_ms = *parsed;
        }
    }

    Sha256 sha;
    std::size_t total = 0;
    for (;;) {
        auto chunk = co_await exchange.read_body(chunk_size);
        if (!chunk) {
            co_return;
        }
        for (const fiber::mem::IoBufNode *node = chunk->front_node(); node != nullptr; node = node->next) {
            if (node->buf.readable() > 0) {
                sha.update(node->buf.readable_data(), node->buf.readable());
                total += node->buf.readable();
            }
        }
        if (chunk->complete()) {
            break;
        }
        if (delay_ms > 0) {
            co_await fiber::async::sleep(std::chrono::milliseconds(delay_ms));
        }
    }

    std::string body = R"({"bytes":)" + std::to_string(total) + R"(,"sha256":")" + sha.final_hex() + "\"}";
    fiber::http::HttpHeaders headers(exchange.pool());
    headers.set("content-type", "application/json");
    headers.set("content-length", std::to_string(body.size()));
    auto hdr = co_await send_final_header(exchange, 200, &headers,
                                          fiber::http::HttpBodySpec::ContentLength(body.size()), false);
    if (!hdr) {
        co_return;
    }
    (void) co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>(body.data()), body.size(), true);
}

fiber::async::Task<void> handle_connect_tunnel(fiber::http::HttpExchange &exchange) {
    fiber::http::HttpHeaders headers(exchange.pool());
    if (!exchange.protocol().empty()) {
        headers.set("x-connect-protocol", exchange.protocol());
    }
    auto hdr = co_await send_final_header(exchange, 200, &headers, fiber::http::HttpBodySpec::Raw(), false);
    if (!hdr) {
        co_return;
    }
    for (;;) {
        auto chunk = co_await exchange.read_body(16384);
        if (!chunk) {
            co_return;
        }
        const bool last = chunk->complete();
        auto wr = co_await exchange.write_all(std::move(*chunk));
        if (!wr || last) {
            co_return;
        }
    }
}

fiber::async::Task<void> handle_request(fiber::http::HttpExchange &exchange, ServerStats &stats) {
    ActiveRequestGuard guard(stats);
    if (exchange.method() == fiber::http::HttpMethod::Connect) {
        co_await handle_connect_tunnel(exchange);
        co_return;
    }
    const std::string_view path = exchange.uri().path;
    if (path == "/bytes") {
        co_await handle_bytes(exchange);
        co_return;
    }
    if (path == "/echo") {
        co_await handle_echo(exchange);
        co_return;
    }
    if (path == "/headers-echo") {
        co_await handle_headers_echo(exchange);
        co_return;
    }
    if (path == "/large-headers") {
        co_await handle_large_headers(exchange);
        co_return;
    }
    if (path == "/delay") {
        co_await handle_delay(exchange);
        co_return;
    }
    if (path == "/1xx") {
        co_await handle_1xx(exchange);
        co_return;
    }
    if (path == "/trailers") {
        co_await handle_trailers(exchange);
        co_return;
    }
    if (path == "/slow-read") {
        co_await handle_slow_read(exchange);
        co_return;
    }
    co_await handle_ok_text(exchange, "ok");
}

int run_server_mode(const ServerConfig &cfg) {
    ::signal(SIGPIPE, SIG_IGN);

    struct TerminationMask {
        fiber::async::SignalSet signals;
        sigset_t previous{};
        TerminationMask() {
            signals.add(SIGINT).add(SIGTERM);
            (void) ::pthread_sigmask(SIG_BLOCK, &signals.native(), &previous);
        }
        ~TerminationMask() { (void) ::pthread_sigmask(SIG_SETMASK, &previous, nullptr); }
        TerminationMask(const TerminationMask &) = delete;
        TerminationMask &operator=(const TerminationMask &) = delete;
    } termination;

    fiber::net::IpAddress ip;
    if (!fiber::net::IpAddress::parse(cfg.listen_host, ip)) {
        std::cerr << "invalid listen host: " << cfg.listen_host << '\n';
        return 2;
    }

    fiber::http::Http2Endpoint::Options ep_options{};
    ep_options.address = fiber::net::SocketAddress(ip, cfg.listen_port);
    ep_options.allow_http1 = cfg.allow_http1;
    ep_options.http2.enable_connect_protocol = cfg.enable_connect_protocol;
    ep_options.http2.max_header_field_size = cfg.max_header_field_size;
    ep_options.http2.max_header_list_size = cfg.max_header_list_size;
    ep_options.http2.idle_timeout = std::chrono::milliseconds(cfg.idle_timeout_ms);
    ep_options.http2.read_timeout = std::chrono::milliseconds(cfg.read_timeout_ms);
    ep_options.http2.write_timeout = std::chrono::milliseconds(cfg.write_timeout_ms);

    std::unique_ptr<fiber::net::TlsCredential> credential;
    if (!cfg.cert_path.empty() || !cfg.key_path.empty()) {
        if (cfg.cert_path.empty() || cfg.key_path.empty()) {
            std::cerr << "--cert and --key must be provided together\n";
            return 2;
        }
        fiber::net::TlsCredentialOptions cred_opts{};
        cred_opts.certificate_chain = fiber::net::TlsPemSource::from_file(cfg.cert_path);
        cred_opts.private_key = fiber::net::TlsPemSource::from_file(cfg.key_path);
        auto cred_res = fiber::net::TlsCredential::create(cred_opts);
        if (!cred_res) {
            std::cerr << "TLS credential init failed: " << fiber::common::io_err_name(cred_res.error()) << '\n';
            return 1;
        }
        credential = std::make_unique<fiber::net::TlsCredential>(std::move(*cred_res));
        ep_options.tls.configure_callback = &fiber::net::configure_tls_with_credential;
        ep_options.tls.configure_ctx = credential.get();
    }

    fiber::event::EventLoop owner_loop;
    std::unique_ptr<fiber::event::EventLoopGroup> workers;
    if (cfg.workers > 1) {
        workers = std::make_unique<fiber::event::EventLoopGroup>(cfg.workers);
        workers->start();
    }

    ServerStats stats;
    fiber::http::Server server(
            owner_loop, [&stats](fiber::http::HttpExchange &exchange) { return handle_request(exchange, stats); },
            workers.get());
    auto *endpoint = server.add_endpoint<fiber::http::Http2Endpoint>(std::move(ep_options));
    if (endpoint == nullptr) {
        std::cerr << "add_endpoint failed\n";
        if (workers) {
            workers->stop();
            workers->join();
        }
        return 1;
    }

    auto start_res = server.start();
    if (!start_res) {
        std::cerr << "server start failed: " << fiber::common::io_err_name(start_res.error()) << '\n';
        if (workers) {
            workers->stop();
            workers->join();
        }
        return 1;
    }

    const std::uint16_t bound_port = endpoint->local_addr().port();
    std::cout << "READY {\"port\":" << bound_port << "}\n" << std::flush;

    fiber::async::spawn(owner_loop, [&]() -> fiber::async::DetachedTask { co_await server.serve(); });
    fiber::async::spawn(owner_loop, [&]() -> fiber::async::DetachedTask {
        fiber::event::SignalService signals(owner_loop);
        if (signals.attach(termination.signals)) {
            (void) co_await fiber::async::when_any([] { return fiber::async::wait_signal(SIGINT); },
                                                   [] { return fiber::async::wait_signal(SIGTERM); });
            signals.detach();
        }
        const auto drain_start = std::chrono::steady_clock::now();
        co_await server.stop_and_wait();
        stats.drain_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - drain_start)
                        .count();
        owner_loop.stop();
    });

    owner_loop.run();

    if (workers) {
        workers->stop();
        workers->join();
    }

    if (!cfg.stats_file.empty()) {
        std::ofstream out(cfg.stats_file, std::ios::binary | std::ios::trunc);
        if (out) {
            out << "{\"requests_started\":" << stats.requests_started.load(std::memory_order_relaxed)
                << ",\"requests_completed\":" << stats.requests_completed.load(std::memory_order_relaxed)
                << ",\"active_requests\":" << stats.active_requests.load(std::memory_order_relaxed)
                << ",\"drain_ms\":" << stats.drain_ms << "}\n";
        }
    }
    return 0;
}

fiber::http::Http2Connection::Options make_client_h2_options(const ClientConfig &cfg) noexcept {
    fiber::http::Http2Connection::Options opts{};
    opts.role = fiber::http::Http2Connection::ConnectionRole::Client;
    opts.initial_stream_recv_window = cfg.initial_stream_recv_window;
    opts.stream_recv_window_low_watermark = std::max<std::uint32_t>(cfg.initial_stream_recv_window / 4U, 1024U);
    opts.max_frame_size = cfg.max_frame_size;
    opts.max_header_field_size = cfg.max_header_field_size;
    opts.max_header_list_size = cfg.max_header_list_size;
    opts.local_concurrent_streams_limit = cfg.local_concurrent_streams_limit;
    opts.read_timeout = std::chrono::milliseconds(cfg.timeout_ms);
    opts.write_timeout = std::chrono::milliseconds(cfg.timeout_ms);
    return opts;
}

fiber::http::HttpClientTlsOptions make_client_tls_options(const ClientConfig &cfg,
                                                          const fiber::net::TrustStore *trust_store) noexcept {
    fiber::http::HttpClientTlsOptions tls{};
    tls.handshake_timeout = std::chrono::milliseconds(cfg.timeout_ms);
    tls.min_version = cfg.tls_min_version;
    tls.max_version = cfg.tls_max_version;
    tls.server_name = cfg.sni;
    tls.verify_name = cfg.sni;
    if (trust_store != nullptr) {
        tls.security.trust_store = trust_store;
        tls.security.verify_peer = true;
    } else {
        tls.security.verify_peer = false;
    }
    return tls;
}

fiber::async::Task<fiber::common::IoResult<void>>
write_client_body_and_trailers(fiber::http::ClientHttp2Exchange &exchange, fiber::mem::BufPool &pool,
                               const ClientConfig &cfg, std::size_t bytes_to_send, bool send_trailers,
                               std::chrono::milliseconds timeout) {
    if (bytes_to_send > 0) {
        const std::size_t chunk_cap = std::max<std::size_t>(1, std::min(cfg.body_chunk, bytes_to_send));
        std::vector<std::uint8_t> buf(chunk_cap);
        std::uint64_t prng = 0x9e3779b97f4a7c15ULL;
        std::size_t remaining = bytes_to_send;
        while (remaining > 0) {
            const std::size_t n = std::min(remaining, buf.size());
            fill_deterministic_bytes(prng, buf.data(), n);
            const bool is_last = (n == remaining) && !send_trailers;
            auto wr = co_await exchange.write_all(buf.data(), n, is_last, timeout);
            if (!wr) {
                co_return std::unexpected(wr.error());
            }
            remaining -= n;
            if (remaining > 0 && cfg.body_delay_ms > 0) {
                co_await fiber::async::sleep(std::chrono::milliseconds(cfg.body_delay_ms));
            }
        }
    }
    if (send_trailers) {
        fiber::http::HttpHeaders tr(pool);
        for (const auto &[k, v]: cfg.trailers) {
            tr.add(k, v);
        }
        auto tr_res = co_await exchange.write_trailer(tr, timeout);
        if (!tr_res) {
            co_return std::unexpected(tr_res.error());
        }
    }
    co_return fiber::common::IoResult<void>{};
}

fiber::async::Task<void> execute_client_exchange(fiber::event::EventLoop &loop,
                                                 fiber::http::ClientHttp2Exchange &exchange, fiber::mem::BufPool &pool,
                                                 const ClientConfig &cfg, std::size_t index, std::uint16_t local_port,
                                                 StreamOutcome &out) {
    out.index = index;
    out.local_port = local_port;
    const std::string &path = cfg.paths.empty() ? std::string("/") : cfg.paths[index % cfg.paths.size()];
    out.path = path;

    const std::chrono::milliseconds timeout(cfg.timeout_ms);
    const std::string authority_storage =
            !cfg.authority.empty() ? cfg.authority : (cfg.sni + ":" + std::to_string(cfg.port));

    fiber::http::HttpHeaders req_headers(pool);
    for (const auto &[k, v]: cfg.headers) {
        req_headers.add(k, v);
    }
    if (cfg.large_headers_count > 0) {
        std::string val(cfg.large_headers_vlen, 'x');
        for (std::size_t i = 0; i < cfg.large_headers_count; ++i) {
            if (!val.empty()) {
                val[0] = static_cast<char>('a' + (i % 26));
            }
            req_headers.add("x-client-hdr-" + std::to_string(i), val);
        }
    }

    const bool is_connect = (cfg.method == fiber::http::HttpMethod::Connect);
    const bool is_classic_connect = is_connect && cfg.protocol.empty();
    const bool has_trailers = !cfg.trailers.empty() && !is_connect;
    const bool has_body = (!is_connect && cfg.body_size > 0);
    const bool end_with_headers = !is_connect && !has_body && !has_trailers;

    fiber::http::Http2RequestHead head{};
    head.method = cfg.method;
    head.authority = authority_storage;
    if (!is_classic_connect) {
        head.scheme = cfg.use_tls ? "https" : "http";
        head.path = path;
    }
    if (!cfg.protocol.empty()) {
        head.protocol = cfg.protocol;
    }
    head.headers = (cfg.headers.empty() && cfg.large_headers_count == 0) ? nullptr : &req_headers;

    auto hdr_res = co_await exchange.send_request_header(head, end_with_headers, timeout);
    out.stream_id = exchange.stream_id();
    if (!hdr_res) {
        out.ok = false;
        out.err = std::string(fiber::common::io_err_name(hdr_res.error()));
        co_return;
    }

    const bool run_duplex = cfg.duplex_echo && (has_body || has_trailers);
    fiber::common::IoResult<void> write_result{};
    fiber::async::WaitGroup duplex_wg;
    if (run_duplex) {
        duplex_wg.add(1);
        fiber::async::spawn(loop, [&]() -> fiber::async::DetachedTask {
            write_result =
                    co_await write_client_body_and_trailers(exchange, pool, cfg, cfg.body_size, has_trailers, timeout);
            duplex_wg.done();
        });
    } else if (has_body || has_trailers) {
        write_result =
                co_await write_client_body_and_trailers(exchange, pool, cfg, cfg.body_size, has_trailers, timeout);
        if (!write_result) {
            out.ok = false;
            out.err = std::string(fiber::common::io_err_name(write_result.error()));
            co_return;
        }
    }

    bool header_end_stream = false;
    for (;;) {
        auto resp_hdr = co_await exchange.read_header(timeout);
        if (!resp_hdr) {
            if (run_duplex) {
                co_await duplex_wg.join();
            }
            out.ok = false;
            out.err = std::string(fiber::common::io_err_name(resp_hdr.error()));
            co_return;
        }
        const fiber::http::Http2ResponseHead *rh = *resp_hdr;
        if (rh == nullptr) {
            if (run_duplex) {
                co_await duplex_wg.join();
            }
            out.ok = false;
            out.err = "NullResponseHead";
            co_return;
        }
        if (rh->kind == fiber::http::OutgoingHeaderKind::Informational) {
            out.info_statuses.push_back(rh->status_code);
            continue;
        }
        out.status_code = rh->status_code;
        header_end_stream = rh->end_stream;
        for (const auto &f: rh->headers) {
            out.headers.emplace_back(std::string(f.lowcase_view()), std::string(f.value_view()));
        }
        break;
    }

    const bool run_tunnel = is_connect && out.status_code >= 200 && out.status_code < 300 && cfg.tunnel_bytes > 0;
    fiber::common::IoResult<void> tunnel_write_res{};
    fiber::async::WaitGroup tunnel_wg;
    if (run_tunnel) {
        tunnel_wg.add(1);
        fiber::async::spawn(loop, [&]() -> fiber::async::DetachedTask {
            tunnel_write_res =
                    co_await write_client_body_and_trailers(exchange, pool, cfg, cfg.tunnel_bytes, false, timeout);
            tunnel_wg.done();
        });
    }

    Sha256 sha;
    if (!header_end_stream) {
        for (;;) {
            if (cfg.cancel_index == index && out.body_bytes >= cfg.cancel_after_bytes) {
                exchange.cancel(fiber::common::IoErr::Canceled);
                if (run_duplex) {
                    co_await duplex_wg.join();
                }
                if (run_tunnel) {
                    co_await tunnel_wg.join();
                }
                out.ok = false;
                out.err = "Canceled";
                co_return;
            }
            auto chunk = co_await exchange.read_body(65536, timeout);
            if (!chunk) {
                if (run_duplex) {
                    co_await duplex_wg.join();
                }
                if (run_tunnel) {
                    co_await tunnel_wg.join();
                }
                out.ok = false;
                out.err = std::string(fiber::common::io_err_name(chunk.error()));
                co_return;
            }
            for (const fiber::mem::IoBufNode *node = chunk->front_node(); node != nullptr; node = node->next) {
                if (node->buf.readable() > 0) {
                    sha.update(node->buf.readable_data(), node->buf.readable());
                    out.body_bytes += node->buf.readable();
                }
            }
            if (chunk->complete()) {
                break;
            }
        }
        if (!is_connect) {
            auto tr_res = co_await exchange.read_header(timeout);
            if (tr_res && *tr_res != nullptr && (*tr_res)->kind == fiber::http::OutgoingHeaderKind::Trailer) {
                for (const auto &f: (*tr_res)->headers) {
                    out.trailers.emplace_back(std::string(f.lowcase_view()), std::string(f.value_view()));
                }
            }
        }
    }

    if (run_duplex) {
        co_await duplex_wg.join();
        if (!write_result) {
            out.ok = false;
            out.err = std::string(fiber::common::io_err_name(write_result.error()));
            co_return;
        }
    }
    if (run_tunnel) {
        co_await tunnel_wg.join();
        if (!tunnel_write_res) {
            out.ok = false;
            out.err = std::string(fiber::common::io_err_name(tunnel_write_res.error()));
            co_return;
        }
    }

    out.body_sha256 = sha.final_hex();
    out.ok = true;
    out.err = "None";
}

int run_client_mode(const ClientConfig &cfg) {
    ::signal(SIGPIPE, SIG_IGN);

    if (cfg.port == 0) {
        std::cerr << "--port is required for client mode\n";
        return 2;
    }
    fiber::net::IpAddress ip;
    if (!fiber::net::IpAddress::parse(cfg.host, ip)) {
        std::cerr << "invalid --host IP: " << cfg.host << '\n';
        return 2;
    }

    std::unique_ptr<fiber::net::TrustStore> trust_store;
    if (cfg.use_tls && !cfg.ca_path.empty()) {
        auto ts_res = fiber::net::TrustStore::create(fiber::net::TrustStoreOptions::from_file(cfg.ca_path));
        if (!ts_res) {
            std::cerr << "TrustStore init failed: " << fiber::common::io_err_name(ts_res.error()) << '\n';
            return 1;
        }
        trust_store = std::move(*ts_res);
    }

    const std::size_t total_requests = cfg.concurrency * cfg.repeat;
    std::vector<StreamOutcome> outcomes(total_requests);
    bool connect_ok = false;
    std::string connect_err = "None";
    std::string ext_connect = "Unknown";
    bool peer_goaway = false;
    std::string terminal_err = "None";
    std::size_t dangling_streams = 0;
    std::uint16_t local_port = 0;

    const auto start_tp = std::chrono::steady_clock::now();
    fiber::event::EventLoop loop;
    const fiber::net::SocketAddress peer(ip, cfg.port);

    fiber::async::spawn(loop, [&]() -> fiber::async::DetachedTask {
        fiber::http::Http2ClientConnection conn(loop, make_client_h2_options(cfg));
        const std::chrono::milliseconds timeout(cfg.timeout_ms);

        fiber::common::IoResult<void> conn_res;
        if (cfg.use_tls) {
            const auto tls_opts = make_client_tls_options(cfg, trust_store.get());
            conn_res = co_await conn.connect(peer, timeout, tls_opts);
        } else {
            conn_res = co_await conn.connect(peer, timeout);
        }

        if (!conn_res) {
            connect_ok = false;
            connect_err = std::string(fiber::common::io_err_name(conn_res.error()));
            loop.stop();
            co_return;
        }
        connect_ok = true;
        if (conn.local_addr().has_value()) {
            local_port = conn.local_addr()->port();
        }

        if (cfg.wait_settings_ms > 0) {
            co_await fiber::async::sleep(std::chrono::milliseconds(cfg.wait_settings_ms));
        }

        for (std::size_t round = 0; round < cfg.repeat; ++round) {
            fiber::async::WaitGroup wg;
            wg.add(cfg.concurrency);
            for (std::size_t c = 0; c < cfg.concurrency; ++c) {
                const std::size_t idx = (round * cfg.concurrency) + c;
                fiber::async::spawn(loop, [&, idx]() -> fiber::async::DetachedTask {
                    fiber::mem::BufPool pool;
                    auto exchange = conn.open_exchange(pool);
                    co_await execute_client_exchange(loop, exchange, pool, cfg, idx, local_port, outcomes[idx]);
                    wg.done();
                });
            }
            co_await wg.join();
            if (cfg.stagger_ms > 0 && round + 1 < cfg.repeat) {
                co_await fiber::async::sleep(std::chrono::milliseconds(cfg.stagger_ms));
            }
        }

        {
            fiber::mem::BufPool tmp_pool;
            auto probe_ex = conn.open_exchange(tmp_pool);
            ext_connect = std::string(extended_connect_name(probe_ex.extended_connect_support()));
        }
        peer_goaway = conn.http2().peer_goaway_received();

        if (cfg.graceful_shutdown) {
            (void) co_await conn.graceful_shutdown();
        } else {
            conn.shutdown();
            (void) co_await conn.wait_closed();
        }
        terminal_err = std::string(fiber::common::io_err_name(conn.http2().terminal_error()));
        dangling_streams = conn.http2().local_active_stream_count();
        loop.stop();
    });

    loop.run();
    const auto elapsed_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start_tp).count();

    std::string out;
    out.reserve(512);
    out.append(R"({"mode":"client","connect_ok":)");
    out.append(connect_ok ? "true" : "false");
    out.append(",\"connect_err\":");
    append_json_escaped(out, connect_err);
    out.append(",\"local_port\":");
    out.append(std::to_string(local_port));
    out.append(",\"extended_connect_support\":");
    append_json_escaped(out, ext_connect);
    out.append(",\"peer_goaway_received\":");
    out.append(peer_goaway ? "true" : "false");
    out.append(",\"terminal_error\":");
    append_json_escaped(out, terminal_err);
    out.append(",\"dangling_streams\":");
    out.append(std::to_string(dangling_streams));
    out.append(",\"elapsed_ms\":");
    out.append(std::to_string(elapsed_ms));
    out.append(",\"streams\":[");
    for (std::size_t i = 0; i < outcomes.size(); ++i) {
        if (i != 0) {
            out.push_back(',');
        }
        append_stream_outcome_json(out, outcomes[i]);
    }
    out.append("]}\n");
    std::cout << out << std::flush;

    bool all_ok = connect_ok && dangling_streams == 0;
    for (const auto &s: outcomes) {
        if (!s.ok) {
            all_ok = false;
            break;
        }
    }
    return all_ok ? 0 : 1;
}

struct PoolConnectCtx {
    const ClientConfig *cfg = nullptr;
    const fiber::net::TrustStore *trust_store = nullptr;
    fiber::net::SocketAddress peer{};
    std::atomic<std::uint64_t> dials_total{0};
    std::atomic<std::uint64_t> dial_failures{0};

    static fiber::async::Task<fiber::common::IoResult<void>>
    connect(void *raw_ctx, fiber::http::Http2ClientConnection &conn,
            const fiber::http::HttpConnectionGroupKey & /*key*/) noexcept {
        auto *ctx = static_cast<PoolConnectCtx *>(raw_ctx);
        ctx->dials_total.fetch_add(1, std::memory_order_relaxed);
        const std::chrono::milliseconds timeout(ctx->cfg->timeout_ms);
        fiber::common::IoResult<void> res;
        if (ctx->cfg->use_tls) {
            const auto tls_opts = make_client_tls_options(*ctx->cfg, ctx->trust_store);
            res = co_await conn.connect(ctx->peer, timeout, tls_opts);
        } else {
            res = co_await conn.connect(ctx->peer, timeout);
        }
        if (!res) {
            ctx->dial_failures.fetch_add(1, std::memory_order_relaxed);
        }
        co_return res;
    }
};

int run_pool_mode(const ClientConfig &cfg) {
    ::signal(SIGPIPE, SIG_IGN);

    if (cfg.port == 0) {
        std::cerr << "--port is required for pool mode\n";
        return 2;
    }
    fiber::net::IpAddress ip;
    if (!fiber::net::IpAddress::parse(cfg.host, ip)) {
        std::cerr << "invalid --host IP: " << cfg.host << '\n';
        return 2;
    }

    std::unique_ptr<fiber::net::TrustStore> trust_store;
    if (cfg.use_tls && !cfg.ca_path.empty()) {
        auto ts_res = fiber::net::TrustStore::create(fiber::net::TrustStoreOptions::from_file(cfg.ca_path));
        if (!ts_res) {
            std::cerr << "TrustStore init failed: " << fiber::common::io_err_name(ts_res.error()) << '\n';
            return 1;
        }
        trust_store = std::move(*ts_res);
    }

    const auto scheme = cfg.use_tls ? fiber::http::HttpConnectionGroupKey::Scheme::Https
                                    : fiber::http::HttpConnectionGroupKey::Scheme::Http;
    const auto key = fiber::http::HttpConnectionGroupKey::make(cfg.sni, cfg.port, scheme, ip);
    if (!key) {
        std::cerr << "failed to construct HttpConnectionGroupKey\n";
        return 2;
    }

    const std::size_t total_requests = cfg.concurrency * cfg.repeat;
    std::vector<StreamOutcome> outcomes(total_requests);
    std::set<std::uint16_t> local_ports;
    std::size_t pre_shutdown_conn_total = 0;
    std::size_t pre_shutdown_idle_total = 0;
    std::size_t post_join_conn_total = 0;
    std::size_t post_join_idle_total = 0;

    PoolConnectCtx connect_ctx{};
    connect_ctx.cfg = &cfg;
    connect_ctx.trust_store = trust_store.get();
    connect_ctx.peer = fiber::net::SocketAddress(ip, cfg.port);

    const auto start_tp = std::chrono::steady_clock::now();
    fiber::event::EventLoop loop;

    fiber::async::spawn(loop, [&]() -> fiber::async::DetachedTask {
        fiber::http::Http2ConnectionPoolCore::Options pool_opts{};
        pool_opts.local_concurrent_streams_limit = cfg.local_concurrent_streams_limit;
        pool_opts.max_connections_per_group = cfg.max_connections_per_group;
        pool_opts.idle_timeout = std::chrono::milliseconds(cfg.pool_idle_timeout_ms);
        pool_opts.h2 = make_client_h2_options(cfg);

        fiber::http::Http2ConnectionPoolCore pool_core(loop, pool_opts);
        if (!pool_core.init()) {
            loop.stop();
            co_return;
        }

        const fiber::http::Http2ConnectionPoolCore::Connector connector{
                .connect = &PoolConnectCtx::connect,
                .ctx = &connect_ctx,
        };
        const std::chrono::milliseconds timeout(cfg.timeout_ms);

        for (std::size_t round = 0; round < cfg.repeat; ++round) {
            fiber::async::WaitGroup wg;
            wg.add(cfg.concurrency);
            for (std::size_t c = 0; c < cfg.concurrency; ++c) {
                const std::size_t idx = (round * cfg.concurrency) + c;
                fiber::async::spawn(loop, [&, idx]() -> fiber::async::DetachedTask {
                    auto lease_res = co_await pool_core.acquire(*key, connector, timeout);
                    if (!lease_res) {
                        outcomes[idx].index = idx;
                        outcomes[idx].ok = false;
                        outcomes[idx].err = std::string(fiber::common::io_err_name(lease_res.error()));
                        wg.done();
                        co_return;
                    }
                    auto lease = std::move(*lease_res);
                    std::uint16_t lp = 0;
                    if (lease.connection().local_addr().has_value()) {
                        lp = lease.connection().local_addr()->port();
                        local_ports.insert(lp);
                    }
                    fiber::mem::BufPool buf_pool;
                    auto exchange = lease.open_exchange(buf_pool);
                    co_await execute_client_exchange(loop, exchange, buf_pool, cfg, idx, lp, outcomes[idx]);
                    lease.reset();
                    wg.done();
                });
            }
            co_await wg.join();
            if (cfg.stagger_ms > 0 && round + 1 < cfg.repeat) {
                co_await fiber::async::sleep(std::chrono::milliseconds(cfg.stagger_ms));
            }
        }

        if (cfg.sleep_after_ms > 0) {
            co_await fiber::async::sleep(std::chrono::milliseconds(cfg.sleep_after_ms));
        }
        pre_shutdown_conn_total = pool_core.connection_total();
        pre_shutdown_idle_total = pool_core.idle_total();

        pool_core.shutdown();
        co_await pool_core.join();

        post_join_conn_total = pool_core.connection_total();
        post_join_idle_total = pool_core.idle_total();
        loop.stop();
    });

    loop.run();
    const auto elapsed_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start_tp).count();

    std::string out;
    out.reserve(512);
    out.append(R"({"mode":"pool","dials_total":)");
    out.append(std::to_string(connect_ctx.dials_total.load(std::memory_order_relaxed)));
    out.append(",\"dial_failures\":");
    out.append(std::to_string(connect_ctx.dial_failures.load(std::memory_order_relaxed)));
    out.append(",\"distinct_local_ports\":");
    out.append(std::to_string(local_ports.size()));
    out.append(",\"pre_shutdown_conn_total\":");
    out.append(std::to_string(pre_shutdown_conn_total));
    out.append(",\"pre_shutdown_idle_total\":");
    out.append(std::to_string(pre_shutdown_idle_total));
    out.append(",\"post_join_conn_total\":");
    out.append(std::to_string(post_join_conn_total));
    out.append(",\"post_join_idle_total\":");
    out.append(std::to_string(post_join_idle_total));
    out.append(",\"elapsed_ms\":");
    out.append(std::to_string(elapsed_ms));
    out.append(",\"streams\":[");
    for (std::size_t i = 0; i < outcomes.size(); ++i) {
        if (i != 0) {
            out.push_back(',');
        }
        append_stream_outcome_json(out, outcomes[i]);
    }
    out.append("]}\n");
    std::cout << out << std::flush;

    bool all_ok = post_join_conn_total == 0 && post_join_idle_total == 0;
    for (const auto &s: outcomes) {
        if (!s.ok) {
            all_ok = false;
            break;
        }
    }
    return all_ok ? 0 : 1;
}

void print_usage() {
    std::cerr << "usage: http2_probe --mode <server|client|pool> [options]\n"
              << "server options:\n"
              << "  --listen <ip:port>                default 127.0.0.1:0\n"
              << "  --cert <pem> --key <pem>          enable TLS\n"
              << "  --allow-http1 <0|1>               default 1\n"
              << "  --enable-connect-protocol <0|1>   default 0\n"
              << "  --max-header-field-size <bytes>\n"
              << "  --max-header-list-size <bytes>\n"
              << "  --idle-timeout-ms <ms>            default 70000\n"
              << "  --read-timeout-ms <ms>            default 70000\n"
              << "  --write-timeout-ms <ms>           default 30000\n"
              << "  --workers <n>                     default 1\n"
              << "  --stats-file <path>\n"
              << "client/pool options:\n"
              << "  --host <ip> --port <port>         target server\n"
              << "  --tls [--ca <pem>] [--sni <name>] [--tls-min 1.2|1.3] [--tls-max 1.2|1.3]\n"
              << "  --method <GET|HEAD|POST|...>      default GET\n"
              << "  --path <path>                     repeatable\n"
              << "  --authority <host:port>           optional :authority override\n"
              << "  --header <name:value>             repeatable\n"
              << "  --body-size <N> [--body-chunk <C>] [--body-delay-ms <D>]\n"
              << "  --concurrency <K> --repeat <R> [--stagger-ms <ms>]\n"
              << "  --initial-stream-recv-window <N> --max-frame-size <N>\n"
              << "  --local-concurrent-streams-limit <N> --timeout-ms <ms>\n"
              << "  --max-connections-per-group <N> --pool-idle-timeout-ms <ms> --sleep-after-ms <ms>\n";
}

} // namespace

int main(int argc, char **argv) {
    std::string mode;
    ServerConfig server_cfg;
    ClientConfig client_cfg;

    auto require_value = [&](int &i, std::string_view flag) -> std::optional<std::string_view> {
        if (i + 1 >= argc) {
            std::cerr << "missing value for " << flag << '\n';
            return std::nullopt;
        }
        return std::string_view(argv[++i]);
    };

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            print_usage();
            return 0;
        }
        if (arg == "--mode") {
            auto v = require_value(i, arg);
            if (!v) {
                return 2;
            }
            mode.assign(*v);
        } else if (arg == "--listen") {
            auto v = require_value(i, arg);
            if (!v || !parse_listen_addr(*v, server_cfg.listen_host, server_cfg.listen_port)) {
                return 2;
            }
        } else if (arg == "--cert") {
            auto v = require_value(i, arg);
            if (!v) {
                return 2;
            }
            server_cfg.cert_path.assign(*v);
        } else if (arg == "--key") {
            auto v = require_value(i, arg);
            if (!v) {
                return 2;
            }
            server_cfg.key_path.assign(*v);
        } else if (arg == "--allow-http1") {
            auto v = require_value(i, arg);
            if (!v || !parse_bool_flag(*v, server_cfg.allow_http1)) {
                return 2;
            }
        } else if (arg == "--enable-connect-protocol") {
            auto v = require_value(i, arg);
            if (!v || !parse_bool_flag(*v, server_cfg.enable_connect_protocol)) {
                return 2;
            }
        } else if (arg == "--max-header-field-size") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::uint32_t>(*v) : std::nullopt;
            if (!parsed) {
                return 2;
            }
            server_cfg.max_header_field_size = *parsed;
            client_cfg.max_header_field_size = *parsed;
        } else if (arg == "--max-header-list-size") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::uint32_t>(*v) : std::nullopt;
            if (!parsed) {
                return 2;
            }
            server_cfg.max_header_list_size = *parsed;
            client_cfg.max_header_list_size = *parsed;
        } else if (arg == "--idle-timeout-ms") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::int64_t>(*v) : std::nullopt;
            if (!parsed) {
                return 2;
            }
            server_cfg.idle_timeout_ms = *parsed;
        } else if (arg == "--read-timeout-ms") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::int64_t>(*v) : std::nullopt;
            if (!parsed) {
                return 2;
            }
            server_cfg.read_timeout_ms = *parsed;
        } else if (arg == "--write-timeout-ms") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::int64_t>(*v) : std::nullopt;
            if (!parsed) {
                return 2;
            }
            server_cfg.write_timeout_ms = *parsed;
        } else if (arg == "--workers") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::size_t>(*v) : std::nullopt;
            if (!parsed || *parsed == 0) {
                return 2;
            }
            server_cfg.workers = *parsed;
        } else if (arg == "--stats-file") {
            auto v = require_value(i, arg);
            if (!v) {
                return 2;
            }
            server_cfg.stats_file.assign(*v);
        } else if (arg == "--host") {
            auto v = require_value(i, arg);
            if (!v) {
                return 2;
            }
            client_cfg.host.assign(*v);
        } else if (arg == "--port") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::uint16_t>(*v) : std::nullopt;
            if (!parsed) {
                return 2;
            }
            client_cfg.port = *parsed;
        } else if (arg == "--tls") {
            client_cfg.use_tls = true;
        } else if (arg == "--ca") {
            auto v = require_value(i, arg);
            if (!v) {
                return 2;
            }
            client_cfg.ca_path.assign(*v);
        } else if (arg == "--sni") {
            auto v = require_value(i, arg);
            if (!v) {
                return 2;
            }
            client_cfg.sni.assign(*v);
        } else if (arg == "--tls-min") {
            auto v = require_value(i, arg);
            if (!v || !parse_tls_version(*v, client_cfg.tls_min_version)) {
                return 2;
            }
        } else if (arg == "--tls-max") {
            auto v = require_value(i, arg);
            if (!v || !parse_tls_version(*v, client_cfg.tls_max_version)) {
                return 2;
            }
        } else if (arg == "--method") {
            auto v = require_value(i, arg);
            auto m = v ? parse_method(*v) : std::nullopt;
            if (!m) {
                return 2;
            }
            client_cfg.method = *m;
        } else if (arg == "--path") {
            auto v = require_value(i, arg);
            if (!v) {
                return 2;
            }
            client_cfg.paths.emplace_back(*v);
        } else if (arg == "--authority") {
            auto v = require_value(i, arg);
            if (!v) {
                return 2;
            }
            client_cfg.authority.assign(*v);
        } else if (arg == "--protocol") {
            auto v = require_value(i, arg);
            if (!v) {
                return 2;
            }
            client_cfg.protocol.assign(*v);
        } else if (arg == "--trailer") {
            auto v = require_value(i, arg);
            if (!v) {
                return 2;
            }
            const std::size_t colon = v->find(':');
            if (colon == std::string_view::npos || colon == 0) {
                return 2;
            }
            std::string_view val = v->substr(colon + 1);
            while (!val.empty() && val.front() == ' ') {
                val.remove_prefix(1);
            }
            client_cfg.trailers.emplace_back(std::string(v->substr(0, colon)), std::string(val));
        } else if (arg == "--duplex-echo") {
            client_cfg.duplex_echo = true;
        } else if (arg == "--tunnel-bytes") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::size_t>(*v) : std::nullopt;
            if (!parsed) {
                return 2;
            }
            client_cfg.tunnel_bytes = *parsed;
        } else if (arg == "--cancel-index") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::size_t>(*v) : std::nullopt;
            if (!parsed) {
                return 2;
            }
            client_cfg.cancel_index = *parsed;
        } else if (arg == "--cancel-after-bytes") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::size_t>(*v) : std::nullopt;
            if (!parsed) {
                return 2;
            }
            client_cfg.cancel_after_bytes = *parsed;
        } else if (arg == "--wait-settings-ms") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::uint64_t>(*v) : std::nullopt;
            if (!parsed) {
                return 2;
            }
            client_cfg.wait_settings_ms = *parsed;
        } else if (arg == "--large-headers-count") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::size_t>(*v) : std::nullopt;
            if (!parsed) {
                return 2;
            }
            client_cfg.large_headers_count = *parsed;
        } else if (arg == "--large-headers-vlen") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::size_t>(*v) : std::nullopt;
            if (!parsed) {
                return 2;
            }
            client_cfg.large_headers_vlen = *parsed;
        } else if (arg == "--header") {
            auto v = require_value(i, arg);
            if (!v) {
                return 2;
            }
            const std::size_t colon = v->find(':');
            if (colon == std::string_view::npos || colon == 0) {
                return 2;
            }
            std::string_view val = v->substr(colon + 1);
            while (!val.empty() && val.front() == ' ') {
                val.remove_prefix(1);
            }
            client_cfg.headers.emplace_back(std::string(v->substr(0, colon)), std::string(val));
        } else if (arg == "--body-size") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::size_t>(*v) : std::nullopt;
            if (!parsed) {
                return 2;
            }
            client_cfg.body_size = *parsed;
        } else if (arg == "--body-chunk") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::size_t>(*v) : std::nullopt;
            if (!parsed || *parsed == 0) {
                return 2;
            }
            client_cfg.body_chunk = *parsed;
        } else if (arg == "--body-delay-ms") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::uint64_t>(*v) : std::nullopt;
            if (!parsed) {
                return 2;
            }
            client_cfg.body_delay_ms = *parsed;
        } else if (arg == "--concurrency") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::size_t>(*v) : std::nullopt;
            if (!parsed || *parsed == 0) {
                return 2;
            }
            client_cfg.concurrency = *parsed;
        } else if (arg == "--repeat") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::size_t>(*v) : std::nullopt;
            if (!parsed || *parsed == 0) {
                return 2;
            }
            client_cfg.repeat = *parsed;
        } else if (arg == "--stagger-ms") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::uint64_t>(*v) : std::nullopt;
            if (!parsed) {
                return 2;
            }
            client_cfg.stagger_ms = *parsed;
        } else if (arg == "--timeout-ms") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::int64_t>(*v) : std::nullopt;
            if (!parsed || *parsed <= 0) {
                return 2;
            }
            client_cfg.timeout_ms = *parsed;
        } else if (arg == "--initial-stream-recv-window") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::uint32_t>(*v) : std::nullopt;
            if (!parsed || *parsed == 0) {
                return 2;
            }
            client_cfg.initial_stream_recv_window = *parsed;
        } else if (arg == "--max-frame-size") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::uint32_t>(*v) : std::nullopt;
            if (!parsed) {
                return 2;
            }
            client_cfg.max_frame_size = *parsed;
        } else if (arg == "--local-concurrent-streams-limit") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::uint32_t>(*v) : std::nullopt;
            if (!parsed || *parsed == 0) {
                return 2;
            }
            client_cfg.local_concurrent_streams_limit = *parsed;
        } else if (arg == "--graceful-shutdown") {
            auto v = require_value(i, arg);
            if (!v || !parse_bool_flag(*v, client_cfg.graceful_shutdown)) {
                return 2;
            }
        } else if (arg == "--max-connections-per-group") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::size_t>(*v) : std::nullopt;
            if (!parsed || *parsed == 0) {
                return 2;
            }
            client_cfg.max_connections_per_group = *parsed;
        } else if (arg == "--pool-idle-timeout-ms") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::int64_t>(*v) : std::nullopt;
            if (!parsed) {
                return 2;
            }
            client_cfg.pool_idle_timeout_ms = *parsed;
        } else if (arg == "--sleep-after-ms") {
            auto v = require_value(i, arg);
            auto parsed = v ? parse_int<std::uint64_t>(*v) : std::nullopt;
            if (!parsed) {
                return 2;
            }
            client_cfg.sleep_after_ms = *parsed;
        } else {
            std::cerr << "unknown argument: " << arg << '\n';
            print_usage();
            return 2;
        }
    }

    if (mode == "server") {
        return run_server_mode(server_cfg);
    }
    if (mode == "client") {
        return run_client_mode(client_cfg);
    }
    if (mode == "pool") {
        return run_pool_mode(client_cfg);
    }

    std::cerr << "unsupported or missing --mode (expected: server|client|pool)\n";
    print_usage();
    return 2;
}
