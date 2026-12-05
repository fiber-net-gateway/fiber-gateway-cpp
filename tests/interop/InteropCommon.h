#ifndef FIBER_TESTS_INTEROP_COMMON_H
#define FIBER_TESTS_INTEROP_COMMON_H

#include <array>
#include <cstdint>
#include <cstdio>
#include <mutex>
#include <span>
#include <string>
#include <string_view>

#include <fiber/common/IoError.h>
#include <fiber/net/SocketAddress.h>
#include <fiber/quic/QuicConnection.h>
#include <fiber/tls/TlsConfig.h>

// Shared plumbing for the quic-interop-runner endpoint binaries
// (feature/quic_interop_runner_plan.md §1.2). These are interop test
// executables, not library surface: cold-path std::string is fine here.

namespace interop {

// NSS Key Log sink (plan §3.1). fiber_lib emits every TLS 1.3 secret through
// tls::TlsKeylogCallback; this class turns the callbacks into the
// "<LABEL> <hex(client_random)> <hex(secret)>\n" lines Wireshark derives the
// session keys from. A line is at most ~196 bytes (33-byte label + 64 + 192
// hex + separators), so the write path formats into a stack buffer: no
// allocation, no exceptions. The callback fires on the connection's event
// loop, which may be a worker thread, so the FILE* is mutex-guarded — a cold
// path (once per key derivation).
class KeylogWriter {
public:
    KeylogWriter() noexcept = default;
    ~KeylogWriter();

    KeylogWriter(const KeylogWriter &) = delete;
    KeylogWriter &operator=(const KeylogWriter &) = delete;
    KeylogWriter(KeylogWriter &&) = delete;
    KeylogWriter &operator=(KeylogWriter &&) = delete;

    // Opens `path` for append (SSLKEYLOGFILE semantics: a single file
    // accumulating rows across connections). False on I/O error.
    [[nodiscard]] bool open(const char *path) noexcept;

    // Whether open() succeeded: only then does wiring the writer into a TLS
    // param do anything. Read on the startup thread before the loop runs.
    [[nodiscard]] bool valid() const noexcept { return file_ != nullptr; }

    // Usable directly as fiber::tls::TlsKeylogCallback with ctx = this.
    static void callback(void *ctx, std::string_view label, std::span<const std::uint8_t> client_random,
                         std::span<const std::uint8_t> secret) noexcept;

private:
    void write_line(std::string_view label, std::span<const std::uint8_t> client_random,
                    std::span<const std::uint8_t> secret) noexcept;

    std::FILE *file_ = nullptr;
    std::mutex mutex_{};
};

// Wire-version selection shared by the --versions flag of both binaries.
// Order is meaningful: server preference for compatible version negotiation,
// client preference (RFC 9368 §4 fallback and the Available Versions list).
struct VersionSelection {
    std::array<std::uint32_t, fiber::quic::kQuicMaxEndpointVersions> versions{};
    std::size_t count = 0;
};

// Parses "v1,v2" style lists. Empty input keeps `out` untouched (count 0 =
// "use the caller's default"). Unknown tokens set `error` and return false.
[[nodiscard]] bool parse_versions(std::string_view text, VersionSelection &out, std::string &error);

// One https:// URL from the REQUESTS environment variable.
struct RequestTarget {
    std::string url;
    std::string host; // SNI / verify name
    std::string authority; // host[:port] as spelled in the URL
    std::string path; // begins with '/'
    std::uint16_t port = 443;
};

// Parses a decimal TCP/UDP port in [1, 65535].
[[nodiscard]] bool parse_port(std::string_view text, std::uint16_t &port_out) noexcept;

// Splits "[ipv6][:port]", "host[:port]", or (when allow_bare_ipv6 is true) a
// bare IPv6 literal. Leaves `port_out` untouched when no port is present.
[[nodiscard]] bool split_host_port(std::string_view text, std::string_view &host_out, std::uint16_t &port_out,
                                   bool allow_bare_ipv6, bool allow_empty_host, std::string &error);

// Parses "https://host[:port]/path" (bracketed IPv6 literals included).
[[nodiscard]] bool parse_request_url(std::string_view url, RequestTarget &out, std::string &error);

// Resolves host + port to a UDP-reachable socket address (literal IP fast
// path, then getaddrinfo with AF_UNSPEC so IPv6-only hosts work).
[[nodiscard]] bool resolve_host(const std::string &host, std::uint16_t port, fiber::net::SocketAddress &out,
                                std::string &error);

// Maps a URL path ("/a/b") to a relative path safe to join onto the www root:
// no empty segments, no "." or "..", no backslash. The result has no leading
// '/' and is non-empty. Used by both server modes before touching the
// filesystem.
[[nodiscard]] bool sanitize_www_path(std::string_view path, std::string &out, std::string &error);

} // namespace interop

#endif // FIBER_TESTS_INTEROP_COMMON_H
