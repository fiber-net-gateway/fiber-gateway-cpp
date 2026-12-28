#ifndef FIBER_QUIC_QUIC_UDP_ENDPOINT_H
#define FIBER_QUIC_QUIC_UDP_ENDPOINT_H

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>

#include <openssl/sha2.h>

#include "../async/LocalWaitGroup.h"
#include "../async/Task.h"
#include "../common/IntrusiveList.h"
#include "../common/IoError.h"
#include "../common/NonCopyable.h"
#include "../common/NonMovable.h"
#include "../common/mem/IoBufChain.h"
#include "../event/EventLoop.h"
#include "../net/SocketAddress.h"
#include "../net/UdpSocket.h"
#include "QuicConnection.h"
#include "QuicPacketProcessor.h"
#if defined(FIBER_ENABLE_QLOG) && FIBER_ENABLE_QLOG
#include "QuicQlog.h"
#endif
#include "QuicSendScheduler.h"
#include "QuicToken.h"

namespace fiber::net {
struct TlsServerParam;
} // namespace fiber::net

namespace fiber::quic {

inline constexpr std::size_t kQuicUdpReadBufferSize = 65536;
inline constexpr std::size_t kQuicUdpRecvBatchSize = 16;
inline constexpr std::size_t kQuicUdpPlaintextBufferSize = 65536;
inline constexpr std::size_t kQuicUdpMaxRecvDatagramsPerWakeup = 64;
inline constexpr std::size_t kQuicUdpMaxRecvBytesPerWakeup = std::size_t{256} * 1024;
static_assert(kQuicUdpReadBufferSize > 0);
static_assert(kQuicUdpRecvBatchSize > 0 && kQuicUdpRecvBatchSize <= net::kUdpMaxBatchSize);
static_assert(kQuicUdpPlaintextBufferSize > 0);
static_assert(kQuicUdpMaxRecvDatagramsPerWakeup > 0);
static_assert(kQuicUdpMaxRecvBytesPerWakeup > 0);
inline constexpr std::size_t kQuicStatelessResetSecretLength = 32;
// Stateless reset packet sizing, matching nginx (ngx_event_quic_output.c):
// NGX_QUIC_MIN_PKT_LEN (41 = 21 + 20-byte server CID) is the smallest short
// header that may trigger a reset; NGX_QUIC_MIN_SR_PACKET (43) / MAX (1200) bound
// the generated reset's length.
inline constexpr std::size_t kQuicStatelessResetMinTriggerSize = 41;
inline constexpr std::size_t kQuicStatelessResetMinPacket = 43;
inline constexpr std::size_t kQuicStatelessResetMaxPacket = 1200;
// Per-endpoint stateless-reset rate-limit capacity: resets permitted per second.
inline constexpr std::size_t kQuicStatelessResetRateLimitCapacity = 8;
inline constexpr std::size_t kQuicStatelessPeerBucketCount = 256;
inline constexpr std::size_t kQuicInitialHashBucketCap = 256;

struct QuicUdpReceiveResult {
    QuicConnection *connection = nullptr;
    QuicPacketProcessResult packet{};
    bool created = false;
};

// Connection IDs a client connection is built with: the random Original
// Destination Connection ID its Initial keys derive from, and the local CID
// the endpoint will index it under. See QuicUdpEndpoint::allocate_client_identity.
struct QuicClientIdentity {
    QuicConnectionId original_destination_connection_id{};
    QuicConnectionId local_connection_id{};
};

// Prefer separate endpoint instances for server admission and outbound client
// connections so their UDP binding policies can be configured independently.
// udp.reuse_addr defaults to false here (net::UdpBindOptions defaults it to
// true): with SO_REUSEADDR even bind(0) can hand out a live UDP port, and the
// kernel then delivers that port's datagrams to whichever socket bound last,
// an endpoint that does not own the destination connection ID. Keep it off for
// client endpoints and ephemeral binds; server endpoints that share a port
// across workers opt in to udp.reuse_port (and reuse_addr) explicitly.
class QuicUdpEndpoint : public common::NonCopyable, public common::NonMovable {
public:
    struct StatelessResponseLimit {
        // Zero disables the corresponding endpoint-wide or per-peer ceiling.
        std::uint32_t endpoint_per_second = 0;
        std::uint16_t peer_per_second = 0;
    };

    struct StatelessResponseLimits {
        StatelessResponseLimit stateless_reset{.endpoint_per_second = kQuicStatelessResetRateLimitCapacity,
                                               .peer_per_second = 3};
        StatelessResponseLimit version_negotiation{.endpoint_per_second = 256, .peer_per_second = 4};
        StatelessResponseLimit retry{.endpoint_per_second = 4096, .peer_per_second = 8};
        StatelessResponseLimit invalid_token_close{.endpoint_per_second = 128, .peer_per_second = 2};
    };

    struct EndpointOptions {
        net::SocketAddress bind_addr{};
        std::size_t max_connections = std::size_t{16} * 1024;
        net::UdpBindOptions udp{.reuse_addr = false};
        QuicSendScheduler::Options send{};
        std::size_t retained_storage_limit = kQuicDefaultEndpointRetainedStorageLimit;
        // Per-slot receive buffer capacity [kMinInitialDatagramSize, kQuicUdpReadBufferSize].
        // Defaults to 64 KiB so Linux UDP_GRO can coalesce multi-packet trains into a single slot;
        // callers that do not use UDP_GRO may shrink this (e.g. 2048 B) to reduce memory usage.
        std::size_t recv_buffer_slot_size = kQuicUdpReadBufferSize;
        // Enables Linux UDP_GRO when the kernel supports it and recv_buffer_slot_size == 64 KiB.
        bool enable_udp_gro = true;
        bool stateless_reset_secret_set = false;
        std::array<std::uint8_t, kQuicStatelessResetSecretLength> stateless_reset_secret{};
#if defined(FIBER_ENABLE_QLOG) && FIBER_ENABLE_QLOG
        QuicQlogFactory qlog{};
#endif
    };

    struct ServerAdmissionOptions {
        const net::TlsServerParam *tls = nullptr;
        // Wire versions this endpoint accepts and advertises — Version
        // Negotiation replies, Initial admission, and the server's
        // version_information Available Versions (RFC 9368 §5: Fully
        // Deployed Versions). Ordered by preference; every entry must resolve
        // via quic_version_spec (init rejects the options otherwise). Default
        // {v1, v2} (feature/quic_v2.md D2); narrow to v1 only for legacy
        // deployments.
        std::array<std::uint32_t, kQuicMaxEndpointVersions> supported_versions{kQuicVersion1, kQuicVersion2};
        std::size_t supported_version_count = 2;
        // Compatible version negotiation (RFC 9368 §2.3, feature/quic_v2.md
        // C4): switch a connection to a preferred mutually available version
        // at the client's transport parameters, with no extra round trip.
        bool compatible_version_negotiation = true;
        QuicTransportSettings transport{};
        std::chrono::milliseconds keepalive_interval{0};
        QuicRecvFlowControlSettings recv_flow{};
        bool retry = false;
        bool issue_new_token = false;
        bool address_validation_key_set = false;
        std::array<std::uint8_t, kQuicAddressValidationKeyLength> address_validation_key{};
        StatelessResponseLimits stateless_response_limits{};
        std::chrono::seconds retry_token_lifetime{3};
        std::chrono::seconds new_token_lifetime{600};
        void *connection_owner = nullptr;
        // Required. The endpoint never allocates QuicConnection itself; this
        // callback must construct the connection on the given endpoint and
        // return an owning lease whose destroy callback releases the concrete
        // connection storage when ref_count reaches zero.
        QuicConnection::Lease (*create_connection)(void *owner, QuicUdpEndpoint &endpoint,
                                                   const QuicConnection::Options &options) noexcept = nullptr;
    };

    // The endpoint, every connection it hosts and the send scheduler all run
    // on this loop for the endpoint's whole lifetime; init() may be repeated
    // after close() but never rebinds the loop.
    //
    // Lifetime: the endpoint outlives every connection it has hosted. A
    // lease-owned connection stays alive until its last lease drops, and the
    // endpoint refuses to close while any of them exists -- shutdown() is the
    // only way to close an endpoint that still hosts connections. A
    // caller-owned connection (QuicConnection::Options::on_destroy null) is
    // hosted only until it detaches; its storage may outlive close(), but not
    // this object, which asserts that in its destructor. Destroy all such
    // storage before reinitializing the endpoint too: detached connections
    // can still hold resources from its pools and receive-storage budget.
    explicit QuicUdpEndpoint(event::EventLoop &loop) noexcept;
    ~QuicUdpEndpoint();

    [[nodiscard]] common::IoResult<void> init(const EndpointOptions &endpoint_options) noexcept;
    [[nodiscard]] common::IoResult<void> init(const EndpointOptions &endpoint_options,
                                              const ServerAdmissionOptions &server_options) noexcept;
    // Starts callback-driven I/O and must run on the endpoint's event loop.
    [[nodiscard]] common::IoResult<void> start() noexcept;
    // Graceful teardown, on the endpoint's loop: stops admitting connections,
    // sends CONNECTION_CLOSE(`error`) on every hosted connection that is not
    // already closing, and completes once the last lease-owned connection has
    // been destroyed and the last caller-owned one has detached -- the socket
    // stays open until then so the closes can go out.
    // Owners that drain at their own layer first (GOAWAY and friends) reach
    // the join with nothing left to close. I/O failure stops the socket and
    // detaches connections immediately; shutdown() still joins their leases
    // before the endpoint can be destroyed or initialized again.
    [[nodiscard]] async::Task<void> shutdown(QuicErrorCode error = QuicErrorCode::NoError) noexcept;
    // Immediate close. No hosted connection may still exist: either shutdown()
    // completed or none was ever admitted. Asserted.
    void close() noexcept;
    [[nodiscard]] bool valid() const noexcept;
    [[nodiscard]] bool running() const noexcept { return started_ && !closing_; }
    [[nodiscard]] bool udp_gro_enabled() const noexcept { return udp_gro_enabled_; }
    [[nodiscard]] std::size_t recv_slot_capacity() const noexcept { return recv_slot_capacity_; }
    [[nodiscard]] std::size_t recv_slot_stride() const noexcept { return recv_slot_stride_; }
    [[nodiscard]] event::EventLoop &loop() const noexcept { return loop_; }
    [[nodiscard]] const net::SocketAddress &local_addr() const noexcept;
#if defined(FIBER_ENABLE_QLOG) && FIBER_ENABLE_QLOG
    [[nodiscard]] const QuicQlogFactory &qlog_factory() const noexcept { return endpoint_options_.qlog; }
#endif
    [[nodiscard]] std::size_t active_connection_count() const noexcept { return active_connection_count_; }
    [[nodiscard]] std::size_t dropped_datagram_count() const noexcept { return dropped_datagram_count_; }
    [[nodiscard]] std::size_t rejected_connection_count() const noexcept { return rejected_connection_count_; }
    [[nodiscard]] std::size_t retained_recv_storage_capacity() const noexcept {
        return recv_storage_budget_.retained_capacity();
    }
    [[nodiscard]] std::size_t retained_recv_storage_high_water() const noexcept {
        return recv_storage_budget_.high_water();
    }
    [[nodiscard]] std::size_t retained_recv_storage_rejected_count() const noexcept {
        return recv_storage_budget_.rejected_count();
    }
    // Version Negotiation packets this endpoint sent (server role) and
    // dispatched to client connections (client role).
    [[nodiscard]] std::size_t version_negotiation_sent_count() const noexcept {
        return version_negotiation_sent_count_;
    }
    [[nodiscard]] std::size_t version_negotiation_received_count() const noexcept {
        return version_negotiation_received_count_;
    }
    // Connections this endpoint switched to a preferred version at the
    // client's transport parameters (server role, RFC 9368 §2.3).
    [[nodiscard]] std::size_t compatible_version_switch_count() const noexcept {
        return compatible_version_switch_count_;
    }
    [[nodiscard]] std::size_t rate_limited_stateless_response_count() const noexcept {
        return rate_limited_stateless_response_count_;
    }

    [[nodiscard]] QuicConnection *find_connection(const QuicConnectionId &dcid) noexcept;
    [[nodiscard]] const QuicConnection *find_connection(const QuicConnectionId &dcid) const noexcept;
    [[nodiscard]] common::IoResult<void> remove_connection(const QuicConnectionId &dcid) noexcept;
    void schedule_send(QuicConnection &connection) noexcept;
    // On the endpoint's loop (asserted), after init(). A random ODCID plus a
    // local CID that is unique in this endpoint's index and differs from the
    // ODCID. Nothing is registered until the connection built with them calls
    // connect().
    // The validated supported-version list from ServerAdmissionOptions.
    [[nodiscard]] std::span<const std::uint32_t> supported_versions() const noexcept;
    void note_compatible_version_switch() noexcept { ++compatible_version_switch_count_; }
    [[nodiscard]] bool compatible_version_negotiation() const noexcept {
        return server_options_.compatible_version_negotiation;
    }

    [[nodiscard]] common::IoResult<QuicClientIdentity> allocate_client_identity() noexcept;

    // Manual one-shot receive for focused callers and tests. It is unavailable
    // after start() because readiness callbacks and awaiters share the read slot.
    [[nodiscard]] async::Task<common::IoResult<QuicUdpReceiveResult>> recv_once() noexcept;

private:
    friend struct QuicUdpEndpointTestAccess;
    friend class QuicSendScheduler;
    friend class QuicConnection;

    // QuicConnection is not standard-layout, but it is non-polymorphic, which
    // is what container_of actually needs.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Winvalid-offsetof"
    using ConnectionList = common::IntrusiveList<QuicConnection, offsetof(QuicConnection, endpoint_link_)>;
#pragma GCC diagnostic pop

    enum class QuicInitialValidationAction : std::uint8_t {
        Accept,
        SendRetry,
        SendInvalidTokenClose,
    };

    enum class QuicStatelessResponseKind : std::uint8_t {
        StatelessReset,
        VersionNegotiation,
        Retry,
        InvalidTokenClose,
        Count,
    };

    static constexpr std::size_t kStatelessResponseKindCount =
            static_cast<std::size_t>(QuicStatelessResponseKind::Count);

    struct QuicStatelessPeerBucket {
        std::uint64_t peer_hash = 0;
        // 0 is reserved as the unoccupied sentinel.
        std::uint64_t epoch = 0;
        std::array<std::uint16_t, kStatelessResponseKindCount> used{};
    };
    static_assert(sizeof(QuicStatelessPeerBucket) == 24);

    struct QuicStatelessRateState {
        // 0 is reserved as the uninitialized sentinel.
        std::uint64_t global_epoch = 0;
        std::array<std::uint32_t, kStatelessResponseKindCount> global_used{};
        std::array<QuicStatelessPeerBucket, kQuicStatelessPeerBucketCount> peers{};
    };

    struct QuicInitialValidation {
        QuicConnectionId original_destination_connection_id{};
        QuicConnectionId retry_source_connection_id{};
        const char *close_reason = nullptr;
        QuicInitialValidationAction action = QuicInitialValidationAction::Accept;
        bool address_validated = false;
        bool retried = false;
    };

    struct ReceivePumpResult {
        common::IoErr error = common::IoErr::None;
        std::size_t datagrams_received = 0;
        std::size_t bytes_received = 0;
        bool needs_reschedule = false;
    };

    [[nodiscard]] std::uint64_t hash_dcid(const QuicConnectionId &cid) const noexcept;
    [[nodiscard]] std::uint64_t
    hash_stateless_reset_token(const std::uint8_t token[kStatelessResetTokenLength]) const noexcept;
    [[nodiscard]] std::uint64_t hash_stateless_peer(const net::SocketAddress &peer) const noexcept;
    [[nodiscard]] static QuicConnectionIdIndex *index_from_dcid_hook(common::IntrusiveListHook *hook) noexcept;
    [[nodiscard]] static const QuicConnectionIdIndex *
    index_from_dcid_hook(const common::IntrusiveListHook *hook) noexcept;
    [[nodiscard]] static QuicStatelessResetTokenIndex *
    index_from_reset_token_hook(common::IntrusiveListHook *hook) noexcept;
    [[nodiscard]] static QuicRemoteConnectionIdSlot *
    slot_from_reset_token_index(QuicStatelessResetTokenIndex *index) noexcept;
    void maybe_grow_dcid_buckets() noexcept;
    void maybe_grow_reset_token_buckets() noexcept;
    void release_routing_tables() noexcept;

    [[nodiscard]] mem::IoBuf acquire_rx_plaintext_buf(std::size_t min_capacity) noexcept;
    void return_rx_plaintext_buf(mem::IoBuf &&buf) noexcept;

    [[nodiscard]] common::IoResult<void> init_internal(const EndpointOptions &endpoint_options,
                                                       const ServerAdmissionOptions *server_options) noexcept;
    void init_stateless_reset_hmac() noexcept;
    void clear_stateless_reset_hmac() noexcept;
    void reset_init_state() noexcept;
    void detach_connection(QuicConnection &connection) noexcept;
    void force_detach_connection(QuicConnection &connection) noexcept;
    [[nodiscard]] common::IoResult<QuicConnectionId> generate_connection_id() noexcept;
    [[nodiscard]] common::IoResult<QuicConnectionId> generate_unique_connection_id() noexcept;
    [[nodiscard]] common::IoResult<void> register_connection_id(QuicConnection &connection,
                                                                QuicConnectionIdIndex &index,
                                                                const QuicConnectionId &cid) noexcept;
    [[nodiscard]] common::IoResult<void> attach_client_connection(QuicConnection::Lease lease) noexcept;
    void register_stateless_reset_token(QuicConnection &connection, QuicRemoteConnectionIdSlot &slot) noexcept;
    void unregister_stateless_reset_token(QuicRemoteConnectionIdSlot &slot) noexcept;
    [[nodiscard]] bool handle_peer_stateless_reset(const std::uint8_t *packet_data, std::size_t packet_len) noexcept;
    void unregister_connection_id(QuicConnectionIdIndex &index) noexcept;
    [[nodiscard]] common::IoResult<void>
    create_stateless_reset_token(const QuicConnectionId &cid,
                                 std::uint8_t out[kStatelessResetTokenLength]) const noexcept;
    [[nodiscard]] common::IoResult<bool> fill_local_connection_ids(QuicConnection &connection) noexcept;
    [[nodiscard]] common::IoResult<bool>
    retire_local_connection_id_and_resend(QuicConnection &connection, std::uint64_t sequence_number,
                                          const QuicConnectionId &packet_dcid) noexcept;
    [[nodiscard]] common::IoResult<QuicInitialValidation>
    validate_initial_address(const QuicPacketHeader &packet, const QuicReceivedDatagram &datagram) const noexcept;
    [[nodiscard]] common::IoResult<void> send_direct_datagram(const std::uint8_t *data, std::size_t len,
                                                              const QuicReceivedDatagram &datagram) noexcept;
    [[nodiscard]] bool allow_stateless_response(QuicStatelessResponseKind kind, const net::SocketAddress &peer,
                                                std::chrono::steady_clock::time_point now) noexcept;
    [[nodiscard]] const StatelessResponseLimit &stateless_response_limit(QuicStatelessResponseKind kind) const noexcept;
    [[nodiscard]] common::IoResult<void> send_stateless_reset(const QuicPacketHeader &packet, std::uint8_t *out,
                                                              std::size_t out_cap,
                                                              const QuicReceivedDatagram &datagram) noexcept;
    [[nodiscard]] common::IoResult<void> queue_new_token(QuicConnection &connection, QuicPath &path) const noexcept;
    [[nodiscard]] common::IoResult<QuicConnection *>
    create_connection(const QuicPacketHeader &packet, const QuicReceivedDatagram &datagram,
                      const QuicInitialValidation &validation) noexcept;
    [[nodiscard]] common::IoResult<QuicUdpReceiveResult>
    process_datagram(std::uint8_t *data, net::UdpPacketRecvResult recv,
                     std::chrono::steady_clock::time_point now) noexcept;
    [[nodiscard]] ReceivePumpResult pump_receive() noexcept;
    [[nodiscard]] common::IoErr sync_socket_callbacks() noexcept;
    void clear_socket_callbacks() noexcept;
    void schedule_io_pump(bool next_turn = false) noexcept;
    void drive_io() noexcept;
    void stop_io() noexcept;
    void fail_io() noexcept;
    void handle_socket_ready(event::IoEvent event, common::IoErr err) noexcept;
    static void on_socket_read_ready(void *ctx, common::IoErr err) noexcept;
    static void on_socket_write_ready(void *ctx, common::IoErr err) noexcept;
    static void on_io_pump(QuicUdpEndpoint *endpoint) noexcept;
    [[nodiscard]] common::IoResult<QuicBuildSendResult>
    build_send_datagram(QuicConnection &connection, QuicSendDatagram &datagram, QuicSendBuildState &build_state,
                        QuicBuildMode mode = QuicBuildMode::Normal) noexcept;
    [[nodiscard]] common::IoResult<QuicBuildSendResult>
    build_path_control_datagram(QuicConnection &connection, QuicSendDatagram &datagram,
                                QuicSendBuildState &build_state) noexcept;
    [[nodiscard]] static common::IoResult<QuicStreamFrameEncodeStatus>
    encode_stream_frame_into_payload(QuicConnection &connection, QuicOutputFrame &frame, std::uint8_t *dst,
                                     std::size_t available) noexcept;
    [[nodiscard]] bool commit_send_datagram(QuicConnection &connection, QuicSendDatagram &datagram) noexcept;
    void rollback_send_datagram(QuicConnection &connection, QuicSendDatagram &datagram) noexcept;
    void finish_send_batch(QuicConnection &connection, bool sent_ack_eliciting = false, bool sent_any = false) noexcept;
    [[nodiscard]] bool connection_has_send_work(const QuicConnection &connection) const noexcept;
    void handle_receive_result(QuicConnection &connection, const QuicPacketProcessResult &result) noexcept;
    [[nodiscard]] static bool should_delay_ack(const QuicConnection &connection, const QuicPacketNumberSpace &space,
                                               QuicTime now) noexcept;

    EndpointOptions endpoint_options_{};
    ServerAdmissionOptions server_options_{};
    event::EventLoop &loop_;
    net::UdpSocket socket_;
    std::unique_ptr<std::uint8_t[]> read_buffer_{};
    std::size_t recv_slot_capacity_ = 0;
    std::size_t recv_slot_stride_ = 0;
    std::array<net::UdpPacketRecvSlot, kQuicUdpRecvBatchSize> recv_slots_{};
    std::size_t recv_pending_index_ = 0;
    std::size_t recv_pending_count_ = 0;
    std::size_t recv_pending_offset_ = 0;
    std::unique_ptr<std::uint8_t[]> send_plaintext_buffer_{};
    std::unique_ptr<std::uint8_t[]> send_buffer_{};
    mem::IoBuf rx_plaintext_buf_{};
    QuicAddressTokenCodec address_token_codec_{};
    SHA256_CTX stateless_reset_inner_ctx_{};
    SHA256_CTX stateless_reset_outer_ctx_{};
    mem::IoBufStorageBudget recv_storage_budget_{};
    QuicOutputFramePool output_frame_pool_{};
    QuicSendScheduler send_scheduler_;
    std::array<std::uint64_t, 2> hash_seed_{};
    std::unique_ptr<common::IntrusiveListHook[]> dcid_buckets_{};
    std::size_t dcid_bucket_count_ = 0;
    std::size_t dcid_max_buckets_ = 0;
    std::size_t dcid_count_ = 0;
    std::unique_ptr<common::IntrusiveListHook[]> reset_token_buckets_{};
    std::size_t reset_token_bucket_count_ = 0;
    std::size_t reset_token_max_buckets_ = 0;
    std::size_t reset_token_count_ = 0;
    ConnectionList connections_{};
    // Every connection ever attached: a lease-owned one from attach until its
    // destructor runs, a caller-owned one from attach until it detaches.
    // shutdown() joins it and close() requires it empty. Loop-local: a hosted
    // connection is destroyed on this loop, or on it once quiescent.
    async::LocalWaitGroup hosted_{};
    // Caller-owned connections attached and not yet destroyed. Their storage
    // may outlive close() but never this object.
    std::size_t external_connections_alive_ = 0;
    std::size_t active_connection_count_ = 0;
    std::size_t dropped_datagram_count_ = 0;
    std::size_t version_negotiation_sent_count_ = 0;
    std::size_t version_negotiation_received_count_ = 0;
    std::size_t compatible_version_switch_count_ = 0;
    std::size_t rejected_connection_count_ = 0;
    std::size_t rate_limited_stateless_response_count_ = 0;
    // Server-only fixed-memory per-kind limiter (allocated at server init, null
    // on client endpoints). The endpoint-wide ceiling remains effective when an
    // attacker rotates spoofed source addresses; the direct-mapped peer table
    // adds a tighter per-IP ceiling without allowing network traffic to drive
    // dynamic allocation.
    std::unique_ptr<QuicStatelessRateState> stateless_rate_{};
    event::EventLoop::DeferEntry io_pump_entry_{};
    bool initialized_ = false;
    bool server_admission_enabled_ = false;
    bool stateless_reset_hmac_ready_ = false;
    bool udp_gro_enabled_ = false;
    bool started_ = false;
    bool closing_ = false;
    bool draining_ = false;
    bool read_callback_registered_ = false;
    bool write_callback_registered_ = false;
    bool read_ready_ = false;
    bool write_ready_ = false;
    bool write_blocked_ = false;
    bool io_pump_running_ = false;
    bool io_pump_again_ = false;
    bool prefer_write_ = false;
};

} // namespace fiber::quic

#endif // FIBER_QUIC_QUIC_UDP_ENDPOINT_H
