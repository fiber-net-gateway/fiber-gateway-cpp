#ifndef FIBER_HTTP_HTTP3_SERVER_OPTIONS_H
#define FIBER_HTTP_HTTP3_SERVER_OPTIONS_H

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>

#include "../net/UdpSocket.h"
#include "../quic/QuicConnection.h"
#include "../quic/QuicSendScheduler.h"
#include "Http3Protocol.h"

namespace fiber::http {

// HTTP/3 endpoint, QUIC transport and request policy.
struct Http3ServerOptions {
    // One QuicUdpEndpoint is bound per worker loop (SO_REUSEPORT), so this is
    // a per-shard ceiling rather than a server-wide one.
    std::size_t max_connections_per_shard = 1024;
    // Wire versions the sharded QUIC endpoints accept and advertise
    // (feature/quic_v2.md §5.6). Zero count keeps the endpoint default
    // {v1, v2}; narrowing to v1 serves legacy-only deployments.
    std::array<std::uint32_t, quic::kQuicMaxEndpointVersions> quic_supported_versions{};
    std::size_t quic_supported_version_count = 0;
    std::size_t retained_storage_limit = quic::kQuicDefaultEndpointRetainedStorageLimit;
    net::UdpBindOptions udp{};
    quic::QuicSendScheduler::Options send{};
    quic::QuicTransportSettings transport{};
    quic::QuicRecvFlowControlSettings recv_flow{};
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
    // Request-header arena sizing for the large path.
    std::size_t header_large_size = static_cast<std::size_t>(32 * 1024);
    std::uint64_t ack_delay_exponent = 3;
    // Advertise SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 9220).
    bool enable_connect_protocol = false;
    bool retry = false;
    bool issue_new_token = false;
    bool enable_early_data = false;
};

} // namespace fiber::http

#endif // FIBER_HTTP_HTTP3_SERVER_OPTIONS_H
