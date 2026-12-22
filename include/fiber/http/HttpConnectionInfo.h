#ifndef FIBER_HTTP_HTTP_CONNECTION_INFO_H
#define FIBER_HTTP_HTTP_CONNECTION_INFO_H

#include <cstdint>
#include <string_view>

#include "../net/SocketAddress.h"
#include "../tls/TlsInfo.h"

namespace fiber::http {

enum class HttpTransportKind : std::uint8_t {
    Unknown = 0,
    Tcp,
    Tls,
    Quic,
};

[[nodiscard]] constexpr std::string_view http_transport_kind_name(HttpTransportKind kind) noexcept {
    switch (kind) {
        case HttpTransportKind::Tcp:
            return "tcp";
        case HttpTransportKind::Tls:
            return "tls";
        case HttpTransportKind::Quic:
            return "quic";
        case HttpTransportKind::Unknown:
            break;
    }
    return {};
}

struct HttpTlsInfo {
    tls::TlsProtocolVersion version = tls::TlsProtocolVersion::Tls13;
    tls::TlsCipherSuiteId cipher = tls::TlsCipherSuiteId::TlsAes128GcmSha256;
    std::string_view sni;
    std::string_view alpn;
    bool session_resumed = false;
    bool early_data_accepted = false;

    [[nodiscard]] constexpr std::string_view version_name() const noexcept {
        return tls::tls_protocol_version_name(version);
    }

    [[nodiscard]] constexpr std::string_view cipher_name() const noexcept { return tls::tls_cipher_suite_name(cipher); }
};

// Connection-level immutable metadata attached to an HttpExchange.
// String views inside `tls` are backed by the owning HttpExchange's BufPool.
struct HttpConnectionInfo {
    net::SocketAddress local_addr{};
    net::SocketAddress remote_addr{};
    std::uint64_t connection_id = 0;
    HttpTransportKind transport = HttpTransportKind::Unknown;
    bool has_tls = false;
    HttpTlsInfo tls{};

    [[nodiscard]] bool is_tls() const noexcept { return has_tls; }
    [[nodiscard]] const HttpTlsInfo *tls_info() const noexcept { return has_tls ? &tls : nullptr; }
    [[nodiscard]] constexpr std::string_view transport_name() const noexcept {
        return http_transport_kind_name(transport);
    }
};

// Process-wide monotonic connection identifier (starts at 1; 0 means unassigned).
[[nodiscard]] std::uint64_t next_http_connection_id() noexcept;

} // namespace fiber::http

#endif // FIBER_HTTP_HTTP_CONNECTION_INFO_H
