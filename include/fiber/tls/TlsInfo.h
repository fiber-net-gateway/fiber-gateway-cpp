#ifndef FIBER_TLS_TLS_INFO_H
#define FIBER_TLS_TLS_INFO_H

#include <cstddef>
#include <string_view>

#include "TlsVersion.h"
#include "handshake/TlsCipherSuites.h"

namespace fiber::tls {

// RFC 6066 §3 DNS host_name upper bound.
inline constexpr std::size_t kTlsMaxSniLen = 255;

// Borrowed metadata view of a completed (or QUIC early-data) TLS handshake.
// String views are owned by the underlying TLS connection or session.
struct TlsInfoView {
    TlsProtocolVersion version = TlsProtocolVersion::Tls13;
    TlsCipherSuiteId cipher = TlsCipherSuiteId::TlsAes128GcmSha256;
    std::string_view sni;
    std::string_view alpn;
    bool session_resumed = false;
    bool early_data_accepted = false;

    [[nodiscard]] constexpr std::string_view version_name() const noexcept {
        return tls_protocol_version_name(version);
    }

    [[nodiscard]] constexpr std::string_view cipher_name() const noexcept { return tls_cipher_suite_name(cipher); }
};

} // namespace fiber::tls

#endif // FIBER_TLS_TLS_INFO_H
