#ifndef FIBER_HTTP_HTTP3_SERVER_OPTIONS_H
#define FIBER_HTTP_HTTP3_SERVER_OPTIONS_H

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>

#include "../net/UdpSocket.h"
#include "../quic/QuicConnection.h"
#if defined(FIBER_ENABLE_QLOG) && FIBER_ENABLE_QLOG
#include "../quic/QuicQlog.h"
#endif
#include "../quic/QuicSendScheduler.h"
#include "Http3Protocol.h"
#include "HttpHeaderLimits.h"

namespace fiber::http {

[[nodiscard]] constexpr quic::QuicTransportSettings default_http3_server_transport_settings() noexcept {
    quic::QuicTransportSettings settings{};
    settings.initial_max_streams_uni = kHttp3DefaultMaxPeerUnidirectionalStreams;
    return settings;
}

// HTTP/3 endpoint, QUIC transport and request policy.
struct Http3ServerOptions {
    // One QuicUdpEndpoint is bound per worker loop (SO_REUSEPORT), so this is
    // a per-shard ceiling rather than a server-wide one.
    std::size_t max_connections_per_shard = std::size_t{16} * 1024;
    // Wire versions the sharded QUIC endpoints accept and advertise
    // (feature/quic_v2.md §5.6). Zero count keeps the endpoint default
    // {v1, v2}; narrowing to v1 serves legacy-only deployments.
    std::array<std::uint32_t, quic::kQuicMaxEndpointVersions> quic_supported_versions{};
    std::size_t quic_supported_version_count = 0;
    std::size_t retained_storage_limit = quic::kQuicDefaultEndpointRetainedStorageLimit;
    net::UdpBindOptions udp{};
    quic::QuicSendScheduler::Options send{};
    quic::QuicTransportSettings transport = default_http3_server_transport_settings();
    quic::QuicRecvFlowControlSettings recv_flow{};
#if defined(FIBER_ENABLE_QLOG) && FIBER_ENABLE_QLOG
    quic::QuicQlogFactory qlog{};
#endif
    Http3Settings settings{};
    std::chrono::milliseconds keepalive_interval{0};
    // How long a session may sit with no request running before the server
    // retires it with a GOAWAY. Zero disables it.
    //
    // Distinct from transport.max_idle_timeout: that one is QUIC liveness, and
    // fires when the peer has stopped answering. This one fires on a perfectly
    // healthy connection that simply has no work, which is a question only
    // HTTP/3 can answer -- a session always holds four long-lived control
    // streams, so QUIC's own stream count never reaches zero.
    std::chrono::milliseconds idle_connection_timeout{70'000};
    std::chrono::milliseconds max_ack_delay{25};
    // Total budget for receiving and decoding one request head (including any
    // preceding unknown frames). Zero or max() disables it.
    std::chrono::milliseconds header_timeout{std::chrono::seconds(10)};
    // Maximum decoded size of a single header field (name + value). Zero disables.
    std::size_t max_header_field_size = kDefaultMaxHeaderFieldSize;
    // Maximum uncompressed header list size (RFC 9114 section 4.2.2,
    // sum(name + value + 32)) advertised via SETTINGS_MAX_FIELD_SECTION_SIZE
    // when settings.max_field_section_size is 0. Zero disables.
    std::size_t max_header_list_size = kDefaultMaxHeaderListSize;
    std::uint64_t ack_delay_exponent = 3;
    // Advertise SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 9220).
    bool enable_connect_protocol = false;
    bool retry = false;
    bool issue_new_token = false;
};

} // namespace fiber::http

#endif // FIBER_HTTP_HTTP3_SERVER_OPTIONS_H
