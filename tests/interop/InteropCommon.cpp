#include "InteropCommon.h"

#include <cstring>
#include <netdb.h>

#include <fiber/net/IpAddress.h>
#include <fiber/quic/QuicProtocol.h>

namespace interop {

namespace {

constexpr std::size_t kKeylogLineCapacity = 256;

void append_hex(char *dst, std::size_t &len, std::span<const std::uint8_t> bytes) noexcept {
    static constexpr char kHexDigits[] = "0123456789abcdef";
    for (const std::uint8_t byte: bytes) {
        dst[len++] = kHexDigits[byte >> 4];
        dst[len++] = kHexDigits[byte & 0x0f];
    }
}

} // namespace

bool parse_port(std::string_view text, std::uint16_t &port_out) noexcept {
    if (text.empty() || text.size() > 5) {
        return false;
    }
    int value = 0;
    for (const char c: text) {
        if (c < '0' || c > '9') {
            return false;
        }
        value = (value * 10) + (c - '0');
    }
    if (value <= 0 || value > 65535) {
        return false;
    }
    port_out = static_cast<std::uint16_t>(value);
    return true;
}

bool split_host_port(std::string_view text, std::string_view &host_out, std::uint16_t &port_out, bool allow_bare_ipv6,
                     bool allow_empty_host, std::string &error) {
    if (text.empty()) {
        if (!allow_empty_host) {
            error = "empty host";
            return false;
        }
        host_out = {};
        return true;
    }

    std::string_view host_view;
    if (text.starts_with('[')) {
        const std::size_t bracket = text.find(']');
        if (bracket == std::string_view::npos) {
            error = "malformed bracketed authority: " + std::string(text);
            return false;
        }
        host_view = text.substr(1, bracket - 1);
        if (bracket + 1 < text.size()) {
            if (text[bracket + 1] != ':') {
                error = "malformed bracketed authority: " + std::string(text);
                return false;
            }
            const std::string_view port_view = text.substr(bracket + 2);
            if (!parse_port(port_view, port_out)) {
                error = "invalid port: " + std::string(port_view);
                return false;
            }
        }
    } else {
        const std::size_t first_colon = text.find(':');
        if (first_colon == std::string_view::npos) {
            host_view = text;
        } else {
            const std::size_t last_colon = text.rfind(':');
            if (allow_bare_ipv6 && first_colon != last_colon) {
                host_view = text;
            } else {
                host_view = text.substr(0, first_colon);
                const std::string_view port_view = text.substr(first_colon + 1);
                if (!parse_port(port_view, port_out)) {
                    error = "invalid port: " + std::string(port_view);
                    return false;
                }
            }
        }
    }

    if (host_view.empty()) {
        error = "empty host: " + std::string(text);
        return false;
    }
    host_out = host_view;
    return true;
}

KeylogWriter::~KeylogWriter() {
    if (file_ != nullptr) {
        std::fclose(file_);
    }
}

bool KeylogWriter::open(const char *path) noexcept {
    if (path == nullptr || path[0] == '\0') {
        return false;
    }
    std::FILE *next = std::fopen(path, "a");
    if (next == nullptr) {
        return false;
    }
    const std::scoped_lock guard(mutex_);
    if (file_ != nullptr) {
        std::fclose(file_);
    }
    file_ = next;
    return true;
}

void KeylogWriter::callback(void *ctx, std::string_view label, std::span<const std::uint8_t> client_random,
                            std::span<const std::uint8_t> secret) noexcept {
    if (ctx == nullptr) {
        return;
    }
    static_cast<KeylogWriter *>(ctx)->write_line(label, client_random, secret);
}

void KeylogWriter::write_line(std::string_view label, std::span<const std::uint8_t> client_random,
                              std::span<const std::uint8_t> secret) noexcept {
    if (file_ == nullptr) {
        return;
    }
    if (label.size() + (client_random.size() * 2) + (secret.size() * 2) + 3 > kKeylogLineCapacity) {
        return; // a malformed label; the runner never sends one this large
    }
    char line[kKeylogLineCapacity];
    std::size_t len = 0;
    std::memcpy(line, label.data(), label.size());
    len += label.size();
    line[len++] = ' ';
    append_hex(line, len, client_random);
    line[len++] = ' ';
    append_hex(line, len, secret);
    line[len++] = '\n';

    const std::scoped_lock guard(mutex_);
    (void) std::fwrite(line, 1, len, file_);
    (void) std::fflush(file_); // the runner may read the file while we run
}

bool parse_versions(std::string_view text, VersionSelection &out, std::string &error) {
    if (text.empty()) {
        return true; // keep the caller's default
    }
    VersionSelection parsed{};
    std::size_t pos = 0;
    while (pos <= text.size() && parsed.count < parsed.versions.size()) {
        const std::size_t comma = text.find(',', pos);
        const std::size_t end = comma == std::string_view::npos ? text.size() : comma;
        const std::string_view token = text.substr(pos, end - pos);
        if (token == "v1") {
            parsed.versions[parsed.count++] = fiber::quic::kQuicVersion1;
        } else if (token == "v2") {
            parsed.versions[parsed.count++] = fiber::quic::kQuicVersion2;
        } else {
            error = "unknown QUIC version token: " + std::string(token);
            return false;
        }
        if (end == text.size()) {
            break;
        }
        pos = end + 1;
    }
    if (parsed.count == 0) {
        error = "empty --versions list";
        return false;
    }
    out = parsed;
    return true;
}

bool parse_request_url(std::string_view url, RequestTarget &out, std::string &error) {
    constexpr std::string_view kScheme = "https://";
    if (!url.starts_with(kScheme)) {
        error = "URL must start with https://: " + std::string(url);
        return false;
    }
    const std::string_view rest = url.substr(kScheme.size());
    const std::size_t slash = rest.find('/');
    const std::string_view authority = slash == std::string_view::npos ? rest : rest.substr(0, slash);
    const std::string_view path = slash == std::string_view::npos ? std::string_view("/") : rest.substr(slash);
    if (authority.empty()) {
        error = "URL has an empty authority: " + std::string(url);
        return false;
    }

    std::string_view host_view;
    std::uint16_t port = 443;
    if (!split_host_port(authority, host_view, port, /*allow_bare_ipv6=*/false, /*allow_empty_host=*/false, error)) {
        return false;
    }

    out.url = std::string(url);
    out.host = std::string(host_view);
    out.authority = std::string(authority);
    out.path = std::string(path);
    out.port = port;
    return true;
}

bool resolve_host(const std::string &host, std::uint16_t port, fiber::net::SocketAddress &out, std::string &error) {
    fiber::net::IpAddress literal;
    if (fiber::net::IpAddress::parse(host, literal)) {
        out = fiber::net::SocketAddress(literal, port);
        return true;
    }

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    addrinfo *addresses = nullptr;
    const std::string service = std::to_string(port);
    const int resolved = ::getaddrinfo(host.c_str(), service.c_str(), &hints, &addresses);
    if (resolved != 0) {
        error = "DNS resolution failed: " + std::string(::gai_strerror(resolved));
        return false;
    }
    bool found = false;
    for (addrinfo *entry = addresses; entry != nullptr; entry = entry->ai_next) {
        if (fiber::net::SocketAddress::from_sockaddr(entry->ai_addr, entry->ai_addrlen, out)) {
            found = true;
            break;
        }
    }
    ::freeaddrinfo(addresses);
    if (!found) {
        error = "DNS result contained no usable UDP address for " + host;
    }
    return found;
}

bool sanitize_www_path(std::string_view path, std::string &out, std::string &error) {
    if (path.contains('\0')) {
        error = "NUL byte in path";
        return false;
    }
    if (!path.starts_with('/')) {
        error = "path does not start with '/': " + std::string(path);
        return false;
    }
    std::string joined;
    std::size_t pos = 1;
    for (;;) {
        const std::size_t slash = path.find('/', pos);
        const std::size_t end = slash == std::string_view::npos ? path.size() : slash;
        const std::string_view segment = path.substr(pos, end - pos);
        if (segment.empty()) {
            if (slash == std::string_view::npos) {
                break;
            }
            error = "empty path segment: " + std::string(path);
            return false;
        }
        if (segment == "." || segment == "..") {
            error = "path traversal segment: " + std::string(path);
            return false;
        }
        if (segment.contains('\\')) {
            error = "backslash in path segment: " + std::string(path);
            return false;
        }
        if (!joined.empty()) {
            joined.push_back('/');
        }
        joined.append(segment);
        if (slash == std::string_view::npos) {
            break;
        }
        pos = end + 1;
    }
    if (joined.empty()) {
        error = "empty path";
        return false;
    }
    out = std::move(joined);
    return true;
}

} // namespace interop
