#include <fiber/quic/QuicConnection.h>

#include <algorithm>
#include <coroutine>
#include <cstddef>
#include <cstring>
#include <expected>
#include <limits>
#include <new>
#include <utility>

#include <openssl/mem.h>

#include <fiber/async/WaitAwaiter.h>
#include <fiber/event/EventLoopGroup.h>
#include <fiber/quic/QuicPacketProcessor.h>
#include <fiber/quic/QuicProtocol.h>
#if FIBER_ENABLE_QLOG
#include <fiber/quic/QuicQlog.h>
#endif
#include <fiber/quic/QuicUdpEndpoint.h>
#include "quic/QuicCrypto.h"
#include "quic/QuicLossRecovery.h"
#include "quic/QuicTransportParamsCodec.h"

namespace fiber::quic {

namespace {

constexpr std::uint64_t kStreamTypeMask = 0x02;
constexpr std::uint64_t kStreamInitiatorMask = 0x01;
constexpr std::uint64_t kStreamIncrement = 4;
constexpr QuicEncryptionLevel kCloseLevels[] = {
        QuicEncryptionLevel::Initial,
        QuicEncryptionLevel::Handshake,
        QuicEncryptionLevel::Application,
};

// RFC 9000 doesn't mandate a specific retransmission interval for CONNECTION_CLOSE
// in the Closing state. nginx uses 1s (NGX_QUIC_CC_MIN_INTERVAL); we match that to
// avoid sending more than one CC per second when receiving a burst of peer packets.
constexpr std::chrono::milliseconds kQuicCloseFrameMinInterval{1000};

[[nodiscard]] std::uint64_t stream_sequence(std::uint64_t stream_id) noexcept { return stream_id >> 2; }

[[nodiscard]] std::uint64_t initial_stream_id(QuicConnectionRole role, QuicStreamType type) noexcept {
    std::uint64_t id = role == QuicConnectionRole::Server ? 1 : 0;
    if (type == QuicStreamType::Unidirectional) {
        id |= kStreamTypeMask;
    }
    return id;
}

[[nodiscard]] bool connection_id_equal(const QuicConnectionId &left, const QuicConnectionId &right) noexcept {
    if (left.size() != right.size()) {
        return false;
    }
    if (left.empty()) {
        return true;
    }
    return std::memcmp(left.data(), right.data(), left.size()) == 0;
}

[[nodiscard]] bool ip_address_equal(const net::IpAddress &left, const net::IpAddress &right) noexcept {
    if (left.family() != right.family()) {
        return false;
    }
    if (left.is_v4()) {
        return left.v4_bytes() == right.v4_bytes();
    }
    return left.scope_id() == right.scope_id() && left.v6_bytes() == right.v6_bytes();
}

[[nodiscard]] bool socket_address_equal(const net::SocketAddress &left, const net::SocketAddress &right) noexcept {
    return left.port() == right.port() && ip_address_equal(left.ip(), right.ip());
}

} // namespace

QuicPacketProtectionKeys::QuicPacketProtectionKeys() noexcept { EVP_AEAD_CTX_zero(&aead); }

QuicPacketProtectionKeys::QuicPacketProtectionKeys(QuicPacketProtectionKeys &&other) noexcept {
    if (other.aead_initialized) {
        std::memcpy(static_cast<void *>(&aead), &other.aead, sizeof(aead));
        OPENSSL_cleanse(&other.aead, sizeof(other.aead));
    } else {
        EVP_AEAD_CTX_zero(&aead);
    }
    iv = other.iv;
    suite = other.suite;
    aead_initialized = other.aead_initialized;
    ready = other.ready;
    OPENSSL_cleanse(other.iv.data(), other.iv.size());
    other.suite = QuicCryptoSuite::InitialAes128GcmSha256;
    other.aead_initialized = false;
    other.ready = false;
}

QuicPacketProtectionKeys &QuicPacketProtectionKeys::operator=(QuicPacketProtectionKeys &&other) noexcept {
    if (this == &other) {
        return *this;
    }
    reset();
    if (other.aead_initialized) {
        std::memcpy(static_cast<void *>(&aead), &other.aead, sizeof(aead));
        OPENSSL_cleanse(&other.aead, sizeof(other.aead));
    }
    iv = other.iv;
    suite = other.suite;
    aead_initialized = other.aead_initialized;
    ready = other.ready;
    OPENSSL_cleanse(other.iv.data(), other.iv.size());
    other.suite = QuicCryptoSuite::InitialAes128GcmSha256;
    other.aead_initialized = false;
    other.ready = false;
    return *this;
}

QuicPacketProtectionKeys::~QuicPacketProtectionKeys() { reset(); }

void QuicPacketProtectionKeys::reset() noexcept {
    if (aead_initialized) {
        EVP_AEAD_CTX_cleanup(&aead);
        aead_initialized = false;
    }
    EVP_AEAD_CTX_zero(&aead);
    OPENSSL_cleanse(iv.data(), iv.size());
    suite = QuicCryptoSuite::InitialAes128GcmSha256;
    ready = false;
}

QuicHeaderProtectionKeys::QuicHeaderProtectionKeys(QuicHeaderProtectionKeys &&other) noexcept {
    if (other.ready) {
        std::memcpy(&storage_, &other.storage_, sizeof(storage_));
    }
    chacha20 = other.chacha20;
    ready = other.ready;
    other.reset();
}

QuicHeaderProtectionKeys &QuicHeaderProtectionKeys::operator=(QuicHeaderProtectionKeys &&other) noexcept {
    if (this == &other) {
        return *this;
    }
    reset();
    if (other.ready) {
        std::memcpy(&storage_, &other.storage_, sizeof(storage_));
    }
    chacha20 = other.chacha20;
    ready = other.ready;
    other.reset();
    return *this;
}

QuicHeaderProtectionKeys::~QuicHeaderProtectionKeys() { reset(); }

void QuicHeaderProtectionKeys::reset() noexcept {
    OPENSSL_cleanse(&storage_, sizeof(storage_));
    chacha20 = false;
    ready = false;
}

void QuicHandshakeCrypto::reset() noexcept {
    initial_read.reset();
    initial_write.reset();
    legacy_initial_read.reset();
    legacy_initial_version = 0;
    early_key.reset();
    early_is_write = false;
    handshake_read.reset();
    handshake_write.reset();
    initial_discarded = false;
}

void QuicHandshakeCrypto::reset_initial_keys() noexcept {
    initial_read.reset();
    initial_write.reset();
    initial_discarded = false;
}

void QuicHandshakeCrypto::discard_level(QuicEncryptionLevel level) noexcept {
    switch (level) {
        case QuicEncryptionLevel::Initial:
            initial_discarded = true;
            discard_legacy_initial();
            initial_read.reset();
            initial_write.reset();
            break;
        case QuicEncryptionLevel::EarlyData:
            early_key.reset();
            early_is_write = false;
            break;
        case QuicEncryptionLevel::Handshake:
            handshake_read.reset();
            handshake_write.reset();
            break;
        case QuicEncryptionLevel::Application:
            break;
    }
}

common::IoResult<void> QuicHandshakeCrypto::install_legacy_initial(QuicConnectionRole role,
                                                                   const QuicConnectionId &derivation_cid,
                                                                   const QuicVersionSpec &spec) noexcept {
    if (has_legacy_initial() || derivation_cid.empty()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    auto secrets = quic_derive_initial_secrets(spec, derivation_cid);
    if (!secrets) {
        return std::unexpected(secrets.error());
    }
    // Read direction = the peer's writing secret.
    const std::array<std::uint8_t, kQuicInitialSecretLength> &peer_secret =
            role == QuicConnectionRole::Server ? secrets->client : secrets->server;
    auto installed =
            quic_set_packet_protection_secret(legacy_initial_read.view(), QuicCryptoSuite::InitialAes128GcmSha256,
                                              peer_secret.data(), peer_secret.size(), spec);
    if (!installed) {
        return std::unexpected(installed.error());
    }
    legacy_initial_version = spec.version;
    return {};
}

void QuicHandshakeCrypto::discard_legacy_initial() noexcept {
    legacy_initial_read.reset();
    legacy_initial_version = 0;
}

bool QuicHandshakeCrypto::empty() const noexcept {
    return !initial_read.packet.ready && !initial_write.packet.ready && !legacy_initial_read.packet.ready &&
           !early_key.packet.ready && !handshake_read.packet.ready && !handshake_write.packet.ready;
}

QuicPacketProtectionKeyView QuicHandshakeCrypto::select_initial_read(std::uint32_t packet_version) noexcept {
    if (has_legacy_initial() && packet_version == legacy_initial_version) {
        return legacy_initial_read.view();
    }
    return initial_read.view();
}

QuicPacketProtectionKeyView QuicHandshakeCrypto::install_early_slot(bool write_secret) noexcept {
    if (early_key.packet.ready && early_is_write != write_secret) {
        return {};
    }
    early_is_write = write_secret;
    return early_key.view();
}

QuicApplicationCrypto::~QuicApplicationCrypto() { reset(); }

void QuicApplicationCrypto::reset() noexcept {
    read_key_.reset();
    discard_next_read();
    write_key_.reset();
    read_header_.reset();
    write_header_.reset();
    discard_previous_read();
    OPENSSL_cleanse(read_secret_.data(), read_secret_.size());
    OPENSSL_cleanse(write_secret_.data(), write_secret_.size());
    read_secret_len_ = 0;
    write_secret_len_ = 0;
    next_read_secret_ready_ = false;
    epoch_ = {};
}

void QuicApplicationCrypto::discard_previous_read() noexcept {
    previous_read_key_ = nullptr;
    epoch_.previous_discard_deadline = {};
}

void QuicApplicationCrypto::discard_next_read() noexcept { next_read_key_ = nullptr; }

QuicPacketProtectionKeys *QuicApplicationCrypto::ensure_next_read_storage() noexcept {
    if (!next_read_key_) {
        next_read_key_.reset(new (std::nothrow) QuicPacketProtectionKeys());
    }
    return next_read_key_.get();
}

common::IoResult<void> QuicApplicationCrypto::promote_keys(const QuicVersionSpec &version) noexcept {
    return quic_promote_application_keys(*this, version);
}

common::IoResult<void> QuicApplicationCrypto::commit_promotion(QuicPacketProtectionKeys &&new_read_key,
                                                               QuicPacketProtectionKeys &&new_write_key,
                                                               const std::uint8_t *new_write_secret,
                                                               std::size_t new_write_secret_len) noexcept {
    if (!read_key_.ready || !new_read_key.ready || !new_write_key.ready || new_write_secret == nullptr ||
        new_write_secret_len == 0 || new_write_secret_len > kQuicMaxSecretLength) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (!previous_read_key_) {
        previous_read_key_.reset(new (std::nothrow) QuicPacketProtectionKeys());
        if (!previous_read_key_) {
            return std::unexpected(common::IoErr::NoMem);
        }
    }
    *previous_read_key_ = std::move(read_key_);
    read_key_ = std::move(new_read_key);
    next_read_key_ = nullptr;
    next_read_secret_ready_ = false;

    write_key_ = std::move(new_write_key);
    OPENSSL_cleanse(write_secret_.data(), write_secret_.size());
    std::memcpy(write_secret_.data(), new_write_secret, new_write_secret_len);
    write_secret_len_ = static_cast<std::uint8_t>(new_write_secret_len);
    return {};
}

void QuicApplicationCrypto::set_read_secret(const std::uint8_t *secret, std::size_t secret_len) noexcept {
    FIBER_ASSERT(secret != nullptr && secret_len <= kQuicMaxSecretLength);
    OPENSSL_cleanse(read_secret_.data(), read_secret_.size());
    if (secret_len != 0) {
        std::memcpy(read_secret_.data(), secret, secret_len);
    }
    read_secret_len_ = static_cast<std::uint8_t>(secret_len);
    next_read_secret_ready_ = false;
    next_read_key_ = nullptr;
}

void QuicApplicationCrypto::set_next_read_secret(const std::uint8_t *secret, std::size_t secret_len) noexcept {
    FIBER_ASSERT(secret != nullptr && secret_len <= kQuicMaxSecretLength);
    OPENSSL_cleanse(read_secret_.data(), read_secret_.size());
    if (secret_len != 0) {
        std::memcpy(read_secret_.data(), secret, secret_len);
    }
    read_secret_len_ = static_cast<std::uint8_t>(secret_len);
    next_read_secret_ready_ = secret_len != 0;
    next_read_key_ = nullptr;
}

void QuicApplicationCrypto::set_write_secret(const std::uint8_t *secret, std::size_t secret_len) noexcept {
    FIBER_ASSERT(secret != nullptr && secret_len <= kQuicMaxSecretLength);
    OPENSSL_cleanse(write_secret_.data(), write_secret_.size());
    if (secret_len != 0) {
        std::memcpy(write_secret_.data(), secret, secret_len);
    }
    write_secret_len_ = static_cast<std::uint8_t>(secret_len);
}

QuicPacketProtectionKeyView QuicApplicationCrypto::read() noexcept {
    return {.packet = &read_key_, .header = &read_header_};
}

QuicPacketProtectionKeyView QuicApplicationCrypto::write() noexcept {
    return {.packet = &write_key_, .header = &write_header_};
}

QuicPacketProtectionKeyView QuicApplicationCrypto::next_read() noexcept {
    return next_read_key_ != nullptr
                   ? QuicPacketProtectionKeyView{.packet = next_read_key_.get(), .header = &read_header_}
                   : QuicPacketProtectionKeyView{};
}

QuicPacketProtectionKeyView QuicApplicationCrypto::previous_read() noexcept {
    return previous_read_key_ != nullptr
                   ? QuicPacketProtectionKeyView{.packet = previous_read_key_.get(), .header = &read_header_}
                   : QuicPacketProtectionKeyView{};
}

QuicPacketProtectionKeyView QuicApplicationCrypto::read(QuicReadKeyEpoch epoch) noexcept {
    switch (epoch) {
        case QuicReadKeyEpoch::Previous:
            return previous_read();
        case QuicReadKeyEpoch::Current:
            return read();
        case QuicReadKeyEpoch::Next:
            return next_read();
    }
    return {};
}

QuicReadKeyEpoch QuicApplicationCrypto::select_read_epoch(bool wire_phase, std::uint64_t packet_number) const noexcept {
    if (wire_phase == epoch_.phase) {
        return QuicReadKeyEpoch::Current;
    }
    if (previous_read_key_ != nullptr && previous_read_key_->ready &&
        (epoch_.current_read_lowest_pn == kUnsetPacketNumber || packet_number < epoch_.current_read_lowest_pn)) {
        return QuicReadKeyEpoch::Previous;
    }
    return QuicReadKeyEpoch::Next;
}

QuicConnection::QuicConnection(QuicUdpEndpoint &endpoint, const Options &options) noexcept :
    endpoint_(endpoint), loop_(endpoint.loop_), detach_owner_(options.detach_owner), on_detached_(options.on_detached),
    owner_(options.owner), ops_(options.ops), server_tls_(options.server_tls), local_transport_(options.transport),
    original_destination_connection_id_(options.original_destination_connection_id),
    local_connection_id_(options.local_connection_id), keepalive_interval_(options.keepalive_interval),
    graceful_shutdown_grace_(options.graceful_shutdown_grace),
    conn_recv_low_water_(options.recv_flow.conn_recv_low_water),
    stream_recv_low_water_(options.recv_flow.stream_low_water),
    max_local_bidi_streams_(std::min(options.max_local_bidirectional_streams, kQuicMaxStreamLimit)),
    max_local_uni_streams_(std::min(options.max_local_unidirectional_streams, kQuicMaxStreamLimit)),
    next_local_bidi_stream_id_(initial_stream_id(options.role, QuicStreamType::Bidirectional)),
    next_local_uni_stream_id_(initial_stream_id(options.role, QuicStreamType::Unidirectional)),
    version_preference_(options.version_preference), version_(options.version), original_version_(options.version),
    role_(options.role), version_preference_count_(static_cast<std::uint8_t>(options.version_preference_count)),
    version_negotiation_reacted_(options.version_negotiation_reacted),
    has_retry_source_connection_id_(options.has_retry_source_connection_id) {
    // The wire version is fixed for this connection's lifetime (feature/
    // quic_v2.md §5.1); rejecting an unknown one here pins the invariant at
    // the construction boundary instead of at the first version_spec() call.
    FIBER_ASSERT(quic_version_spec(version_) != nullptr);
    // The preference list, when present, is the ranking the driver selected
    // this version from (RFC 9368 §4 validates against it): the connection's
    // version must be one of its entries, and a reacted fallback connection
    // must carry one at all — an empty list would silently neuter the
    // downgrade check.
    if (options.version_preference_count > 0) {
        FIBER_ASSERT(options.version_preference_count <= version_preference_.size());
        bool contains_version = false;
        for (std::size_t i = 0; i < version_preference_count_; ++i) {
            contains_version = contains_version || version_preference_[i] == version_;
        }
        FIBER_ASSERT(contains_version);
    }
    FIBER_ASSERT(!version_negotiation_reacted_ || version_preference_count_ > 0);
    FIBER_ASSERT(options.initial_destination_connection_id.empty() ||
                 connection_id_equal(options.initial_destination_connection_id, original_destination_connection_id_) ||
                 (has_retry_source_connection_id_ &&
                  connection_id_equal(options.initial_destination_connection_id, options.retry_source_connection_id)));
    recv_storage_budget_.init(options.recv_flow.retained_storage_limit, &endpoint_.recv_storage_budget_);
    auto peer_stream_limit = [](std::uint64_t concurrent_limit, std::uint64_t transport_limit,
                                std::uint64_t default_limit) noexcept {
        concurrent_limit = std::min(concurrent_limit, kQuicMaxStreamLimit);
        transport_limit = std::min(transport_limit, kQuicMaxStreamLimit);
        return concurrent_limit == default_limit && transport_limit != default_limit ? transport_limit
                                                                                     : concurrent_limit;
    };
    const std::uint64_t max_peer_bidi =
            peer_stream_limit(options.max_peer_bidirectional_streams, local_transport_.initial_max_streams_bidi,
                              kQuicDefaultMaxBidirectionalStreams);
    const std::uint64_t max_peer_uni =
            peer_stream_limit(options.max_peer_unidirectional_streams, local_transport_.initial_max_streams_uni,
                              kQuicDefaultMaxUnidirectionalStreams);
    local_cids_[0].endpoint_index.cid_key = local_connection_id_;
    local_cids_[0].sequence_number = 0;
    local_cids_[0].used = true;
    local_cids_[0].advertised = true;
    // Seed the peer-CID pool with the peer's initial Source Connection ID at
    // sequence 0 (RFC 9000 §5.1.1). This CID arrived in the long-header SCID
    // field, not via a NEW_CONNECTION_ID frame, but RFC 9000 §19.16 mandates
    // that the peer not RETIRE_CONNECTION_ID(0) referencing the packet's own
    // DCID; we track it like any other slot so path-CID accounting is uniform.
    remote_cids_[0].cid = options.remote_connection_id;
    remote_cids_[0].sequence_number = 0;
    remote_cids_[0].in_use = !options.remote_connection_id.empty();
    remote_cids_[0].used = remote_cids_[0].in_use;
    local_transport_.initial_max_data = options.recv_flow.conn_recv_limit;
    local_transport_.initial_max_stream_data_bidi_local = options.recv_flow.stream_buffer_limit;
    local_transport_.initial_max_stream_data_bidi_remote = options.recv_flow.stream_buffer_limit;
    local_transport_.initial_max_stream_data_uni = options.recv_flow.stream_buffer_limit;
    local_transport_.initial_max_streams_bidi = max_peer_bidi;
    local_transport_.initial_max_streams_uni = max_peer_uni;
    peer_bidi_streams_.concurrent_limit = max_peer_bidi;
    peer_bidi_streams_.advertised_limit = max_peer_bidi;
    peer_uni_streams_.concurrent_limit = max_peer_uni;
    peer_uni_streams_.advertised_limit = max_peer_uni;
    recv_data_limit_ = options.recv_flow.conn_recv_limit;
    FIBER_ASSERT(role_ == QuicConnectionRole::Server || server_tls_ == nullptr);
    QuicOutputFramePool &frame_pool = endpoint_.output_frame_pool_;
    application_space_.reset(QuicEncryptionLevel::Application);
    application_space_.set_frame_pool(frame_pool);
    application_space_.crypto_recv.init(recv_extent_pool(), {.storage_budget = &recv_storage_budget_});
    if (has_retry_source_connection_id_) {
        if (auto hs = ensure_handshake_state(); hs) {
            (*hs)->retry_source_connection_id = options.retry_source_connection_id;
            if (!options.initial_destination_connection_id.empty()) {
                (*hs)->current_initial_destination_connection_id = options.initial_destination_connection_id;
            } else if (role_ == QuicConnectionRole::Server) {
                (*hs)->current_initial_destination_connection_id = options.retry_source_connection_id;
            } else {
                (*hs)->current_initial_destination_connection_id = original_destination_connection_id_;
            }
        }
    }
    quic_congestion_init(congestion_, QuicTime{0});
    quic_rtt_init(rtt_);

    QuicPath *path = path_manager_.create(options.remote_addr, options.local_addr, options.remote_connection_id,
                                          QuicPathTag::Active);
    if (path != nullptr) {
        path->validated = options.initial_path_validated;
        (void) path_manager_.set_active(*path);
    }
#if FIBER_ENABLE_QLOG
    const QuicQlogFactory &qlog_factory = endpoint_.qlog_factory();
    if (qlog_factory.valid()) {
        QuicQlogSink sink = qlog_factory.open_connection(qlog_factory.ctx, role_, original_destination_connection_id_,
                                                         options.remote_addr, version_);
        if (sink.valid()) {
            const auto now = loop_.now();
            qlog_ = new (std::nothrow) QuicQlogTrace(sink, QuicQlogTraceInit{
                                                                   .role = role_,
                                                                   .odcid = original_destination_connection_id_,
                                                                   .reference_time = now,
                                                           });
            if (qlog_ == nullptr) {
                if (sink.ops->destroy != nullptr) {
                    sink.ops->destroy(sink.ctx);
                }
            } else {
                (void) qlog_->emit_connection_started(now, options.local_addr, options.remote_addr, version_,
                                                      local_connection_id_, options.remote_connection_id);
                (void) qlog_->emit_parameters_set(now, true, local_transport_);
            }
        }
    }
#endif
}

void QuicConnection::assert_loop_affinity() const noexcept {
    event::EventLoop *current = event::EventLoop::current_or_null();
    FIBER_ASSERT(current == nullptr || current == &loop_);
}

event::EventLoop *QuicConnection::active_timer_loop() const noexcept {
    event::EventLoop *current = event::EventLoop::current_or_null();
    if (current == nullptr) {
        // Synchronous codec/connection tests intentionally bind a non-running
        // loop only for its receive buffer pool. They do not drive timers.
        return nullptr;
    }
    if (current != &loop_) {
        FIBER_ASSERT(false);
        return nullptr;
    }
    return &loop_;
}

QuicConnection::~QuicConnection() {
    // A hosted connection is destroyed only after the endpoint detached it and
    // all synchronous dispatch frames exited, which drained the flow-control
    // and handshake waiters and cancelled every timer on the loop. Do not
    // notify here: waiter completion posts a resume, which is not safe from a
    // possibly off-loop destructor.
    FIBER_ASSERT(!attached_to_endpoint());
    FIBER_ASSERT(dispatch_depth_ == 0);
    FIBER_ASSERT(peer_data_wait_anchor_.next == &peer_data_wait_anchor_);
    FIBER_ASSERT(!handshake_gate_.has_waiters());
    if (loop_.in_loop()) {
        cancel_all_timers();
    } else if (loop_.group() != nullptr && !loop_.group()->running()) {
        // A never-attached connection (synchronous tests drive those) may be
        // torn down after its loop stopped. A stopped and joined
        // EventLoopGroup is quiescent, so no callback can race this
        // destructor; remove intrusive entries directly from the owner loop's
        // heaps, which would be an illegal cross-thread mutation on a running
        // loop.
        cancel_all_timers_quiesced();
    }
    FIBER_ASSERT(!loss_timer_entry_.is_in_heap());
    FIBER_ASSERT(!lifecycle_timer_entry_.is_in_heap());
    FIBER_ASSERT(!ack_timer_entry_.is_in_heap());
    FIBER_ASSERT(!pacing_timer_entry_.is_in_heap());
    FIBER_ASSERT(!path_manager_.validation_timer_armed());
    for (const QuicRemoteConnectionIdSlot &slot: remote_cids_) {
        FIBER_ASSERT(!slot.reset_token_index.hook.linked());
    }
    FIBER_ASSERT(!closed_.has_waiters());
#if FIBER_ENABLE_QLOG
    if (qlog_ != nullptr) {
        delete qlog_;
        qlog_ = nullptr;
    }
#endif
    if (endpoint_attachment_ == EndpointAttachment::Unattached) {
        return;
    }
    FIBER_ASSERT(endpoint_.attached_connections_alive_ > 0);
    --endpoint_.attached_connections_alive_;
}

bool QuicConnection::early_data_enabled() const noexcept {
    if (role() == QuicConnectionRole::Client) {
        return early_data_enabled_;
    }
    return server_tls_ != nullptr && server_tls_->enable_early_data;
}

common::IoResult<QuicHandshakeState *> QuicConnection::ensure_handshake_state() noexcept {
    if (handshake_ != nullptr) {
        return handshake_.get();
    }
    std::unique_ptr<QuicHandshakeState> state(new (std::nothrow) QuicHandshakeState());
    if (!state) {
        return std::unexpected(common::IoErr::NoMem);
    }
    QuicOutputFramePool &frame_pool = endpoint_.output_frame_pool_;
    state->initial_space.reset(QuicEncryptionLevel::Initial);
    state->initial_space.set_frame_pool(frame_pool);
    state->initial_space.crypto_recv.init(recv_extent_pool(), {.storage_budget = &recv_storage_budget_});
    state->handshake_space.reset(QuicEncryptionLevel::Handshake);
    state->handshake_space.set_frame_pool(frame_pool);
    state->handshake_space.crypto_recv.init(recv_extent_pool(), {.storage_budget = &recv_storage_budget_});
    state->current_initial_destination_connection_id = original_destination_connection_id_;
    state->crypto.initial_discarded = initial_discarded_;
    state->handshake_discarded = handshake_discarded_;
    handshake_ = std::move(state);
    return handshake_.get();
}

void QuicConnection::release_handshake_state_immediately() noexcept {
    if (handshake_ == nullptr) {
        return;
    }
    clear_packet_space_frames_for_detach(handshake_->initial_space);
    clear_packet_space_frames_for_detach(handshake_->handshake_space);
    handshake_.reset();
}

const QuicConnectionId &QuicConnection::initial_destination_connection_id() const noexcept {
    if (role_ == QuicConnectionRole::Server && has_retry_source_connection_id_) {
        return retry_source_connection_id();
    }
    return original_destination_connection_id_;
}

const QuicConnectionId &QuicConnection::retry_source_connection_id() const noexcept {
    static const QuicConnectionId kEmptyCid{};
    if (const QuicHandshakeState *handshake = handshake_.get(); handshake != nullptr) {
        return handshake->retry_source_connection_id;
    }
    return kEmptyCid;
}

const QuicConnectionId &QuicConnection::current_initial_destination_connection_id() const noexcept {
    if (const QuicHandshakeState *handshake = handshake_.get(); handshake != nullptr) {
        return handshake->current_initial_destination_connection_id;
    }
    return initial_destination_connection_id();
}

const QuicConnectionId &QuicConnection::server_initial_source_connection_id() const noexcept {
    static const QuicConnectionId kEmptyCid{};
    if (const QuicHandshakeState *handshake = handshake_.get(); handshake != nullptr) {
        return handshake->server_initial_source_connection_id;
    }
    return has_server_initial_source_connection_id_ ? remote_connection_id() : kEmptyCid;
}

const mem::IoBuf &QuicConnection::initial_token() const noexcept {
    static const mem::IoBuf kEmptyToken{};
    if (const QuicHandshakeState *handshake = handshake_.get(); handshake != nullptr) {
        return handshake->initial_token;
    }
    return kEmptyToken;
}

common::IoResult<void> QuicConnection::remember_peer_transport(const QuicTransportSettings &remembered) noexcept {
    if (role() != QuicConnectionRole::Client || state_ != QuicConnectionState::Init || early_data_attempted_) {
        return std::unexpected(common::IoErr::Invalid);
    }
    auto hs = ensure_handshake_state();
    if (!hs) {
        return std::unexpected(hs.error());
    }
    (*hs)->remembered_peer_transport = remembered;
    peer_transport_.params = remembered;
    peer_max_data_ = remembered.initial_max_data;
    max_local_bidi_streams_ = std::min(remembered.initial_max_streams_bidi, kQuicMaxStreamLimit);
    max_local_uni_streams_ = std::min(remembered.initial_max_streams_uni, kQuicMaxStreamLimit);
    early_data_attempted_ = true;
    (*hs)->early_next_local_bidi_stream_id = next_local_bidi_stream_id_;
    (*hs)->early_next_local_uni_stream_id = next_local_uni_stream_id_;
    (*hs)->early_peer_data_reserved = peer_data_reserved_;
    return {};
}

common::IoResult<void> QuicConnection::connect(const QuicClientConnectParams &params) noexcept {
    // Strictly on the loop, not merely off every other one: the sequence ends
    // by attaching to the endpoint, which indexes and sends from its loop.
    FIBER_ASSERT(loop_.in_loop());
    if (role() != QuicConnectionRole::Client || state_ != QuicConnectionState::Init ||
        endpoint_attachment_ != EndpointAttachment::Unattached || tls_.initialized()) {
        // A repeat call on a connection already on the wire must not disturb
        // the classification of that attempt.
        if (state_ == QuicConnectionState::Init) {
            connect_phase_ = QuicConnectPhase::Connection;
        }
        return std::unexpected(common::IoErr::Invalid);
    }
    auto fail = [this](QuicConnectPhase phase, common::IoErr error) noexcept -> common::IoResult<void> {
        connect_phase_ = phase;
        close_info_ = QuicCloseInfo{.source = QuicCloseSource::Local};
        mark_closed();
        return std::unexpected(error);
    };

    early_data_enabled_ = params.enable_early_data;
    if (params.enable_early_data && params.resumption_session != nullptr &&
        params.remembered_peer_transport != nullptr) {
        auto remembered = remember_peer_transport(*params.remembered_peer_transport);
        if (!remembered) {
            return fail(QuicConnectPhase::Connection, remembered.error());
        }
    }
    auto token = set_initial_token(params.token, params.token_len);
    if (!token) {
        return fail(QuicConnectPhase::Connection, token.error());
    }
    auto initial_crypto = init_initial_crypto(original_destination_connection_id_);
    if (!initial_crypto) {
        return fail(QuicConnectPhase::InitialCrypto, initial_crypto.error());
    }
    auto initialized_tls = tls_.init_client(params.tls, params.allow_insecure, params.resumption_session);
    if (!initialized_tls) {
        return fail(QuicConnectPhase::Tls, initialized_tls.error());
    }
    auto driven = tls_.drive_handshake();
    if (!driven && driven.error() != common::IoErr::WouldBlock) {
        return fail(QuicConnectPhase::Tls, driven.error());
    }
    auto started = start_handshake();
    if (!started) {
        return fail(QuicConnectPhase::Handshake, started.error());
    }
    auto attached = endpoint_.attach_client_connection(*this);
    if (!attached) {
        return fail(QuicConnectPhase::Endpoint, attached.error());
    }
    endpoint_.schedule_send(*this);
    return {};
}

QuicConnectError QuicConnection::connect_error(common::IoErr error) const noexcept {
    QuicConnectError result{};
    result.io_error = error;
    if (connect_phase_ != QuicConnectPhase::Handshake) {
        result.phase = connect_phase_;
        result.offered_version = version_;
        return result;
    }
    result.phase = error == common::IoErr::TimedOut ? QuicConnectPhase::Timeout : QuicConnectPhase::Handshake;
    result.close = close_info_;
    result.tls_verify_result = tls_.peer_verify_result();
    if (const auto alert = tls_.last_alert()) {
        result.tls_alert = *alert;
    } else if (result.close.error_code >= kQuicCryptoErrorBase &&
               result.close.error_code <= kQuicCryptoErrorBase + UINT8_MAX) {
        result.tls_alert = static_cast<std::uint8_t>(result.close.error_code - kQuicCryptoErrorBase);
    }
    if (error != common::IoErr::TimedOut) {
        if (connect_failure_ == common::IoErr::NotSupported && !has_authenticated_server_packet_) {
            result.phase = QuicConnectPhase::VersionNegotiation;
            result.offered_version = version_;
        } else if (result.close.error_code == static_cast<std::uint64_t>(QuicErrorCode::TransportParameterError)) {
            result.phase = QuicConnectPhase::TransportParameters;
        } else if (result.tls_alert != 0 || result.tls_verify_result != 0) {
            result.phase = QuicConnectPhase::Tls;
        }
    }
    if (close_info_.source == QuicCloseSource::PeerConnectionClose ||
        close_info_.source == QuicCloseSource::StatelessReset) {
        result.phase = QuicConnectPhase::PeerClose;
    }
    return result;
}

async::Task<void> QuicConnection::wait_closed() noexcept { co_await closed_.join(); }

common::IoResult<void> QuicConnection::start_handshake() noexcept {
    assert_loop_affinity();
    if (state_ != QuicConnectionState::Init) {
        return std::unexpected(common::IoErr::Already);
    }
    publish_state(QuicConnectionState::Handshaking);
    dispatch_state_change();
    return {};
}

common::IoResult<void> QuicConnection::mark_established() noexcept {
    assert_loop_affinity();
    if (terminal_closing()) {
        return std::unexpected(common::IoErr::Canceled);
    }
    if (state_ == QuicConnectionState::GracefulClosing) {
        enter_closing(close_info_);
        return {};
    }
    if (state_ != QuicConnectionState::Init && state_ != QuicConnectionState::Handshaking) {
        return std::unexpected(common::IoErr::Already);
    }
    if (attached_to_endpoint()) {
        auto filled = endpoint_.fill_local_connection_ids(*this);
        if (!filled) {
            close(QuicErrorCode::InternalError);
            return std::unexpected(filled.error());
        }
    }
    // Publish Established only after endpoint-owned connection-id state is
    // complete. State observers are synchronous and may immediately send or
    // register the connection, so they must never observe a half-initialized
    // established connection.
    publish_state(QuicConnectionState::Established);
    dispatch_state_change();
    return {};
}

void QuicConnection::confirm_handshake() noexcept {
    if (app_crypto_.epoch().handshake_confirmed) {
        return;
    }
    app_crypto_.epoch().handshake_confirmed = true;
    handshake_gate_.notify();
    auto preferred = start_preferred_path_validation();
    if (!preferred) {
        close(QuicErrorCode::InternalError);
    }
}

async::Task<common::IoResult<void>> QuicConnection::wait_established(std::chrono::milliseconds timeout) noexcept {
    return handshake_gate_.wait(/*confirmed=*/false, timeout);
}

async::Task<common::IoResult<void>> QuicConnection::wait_confirmed(std::chrono::milliseconds timeout) noexcept {
    return handshake_gate_.wait(/*confirmed=*/true, timeout);
}

void QuicConnection::begin_draining(QuicErrorCode error) noexcept {
    enter_draining(QuicCloseInfo{
            .source = QuicCloseSource::PeerConnectionClose,
            .frame_kind = QuicCloseFrameKind::Transport,
            .error_code = static_cast<std::uint64_t>(error),
            .frame_type = 0,
    });
}

void QuicConnection::begin_draining(QuicCloseInfo info) noexcept { enter_draining(info); }

bool QuicConnection::queue_close_frame_for_level(QuicEncryptionLevel level) noexcept {
    if (!can_queue_frame()) {
        return false;
    }
    QuicPacketNumberSpace *space = find_packet_number_space(level);
    if (space == nullptr) {
        return false;
    }
    const auto keys = packet_keys(level, /*write_keys=*/true);
    if (!keys.ready()) {
        return false;
    }

    QuicOutputFrame *frame = space->alloc_frame();
    if (frame == nullptr) {
        return false;
    }

    // RFC 9000 §10.2.3: Application-level close uses CONNECTION_CLOSE_APP on the
    // Application level. Initial/Handshake levels always use plain
    // CONNECTION_CLOSE, with error code APPLICATION_ERROR.
    frame->u.close = QuicOutputCloseFrame{
            .error_code = close_info_.error_code,
            .frame_type = close_info_.frame_kind == QuicCloseFrameKind::Transport ? close_info_.frame_type : 0,
    };
    if (close_info_.frame_kind == QuicCloseFrameKind::Application && level == QuicEncryptionLevel::Application) {
        frame->type = QuicFrameType::ConnectionCloseApp;
    } else if (close_info_.frame_kind == QuicCloseFrameKind::Application) {
        // Non-application level: downgrade to transport CC with APPLICATION_ERROR
        frame->type = QuicFrameType::ConnectionClose;
        frame->u.close.error_code = static_cast<std::uint64_t>(QuicErrorCode::ApplicationError);
    } else {
        frame->type = QuicFrameType::ConnectionClose;
    }
    frame->ignore_congestion = true;
    frame->ignore_loss = true;

    space->pending_frames.push_back(*frame);
    return true;
}

void QuicConnection::enqueue_close_frames_all_levels() noexcept {
    clear_pending_frames_all_levels();

    bool any_queued = false;
    for (QuicEncryptionLevel level: kCloseLevels) {
        if (queue_close_frame_for_level(level)) {
            any_queued = true;
        }
    }

    // Stamp last_cc_msec_ so requeue_close_frame() rate-limits subsequent
    // retransmissions against this initial send. Matches nginx's qc->last_cc.
    if (any_queued) {
        if (active_timer_loop() != nullptr) {
            last_cc_msec_ = quic_time_ms(loop_.now());
        }
    }
}

void QuicConnection::clear_pending_frames_all_levels() noexcept {
    for (QuicEncryptionLevel level: kCloseLevels) {
        QuicPacketNumberSpace *space = find_packet_number_space(level);
        if (space == nullptr) {
            continue;
        }
        while (QuicOutputFrame *frame = space->pending_frames.pop_front()) {
            space->release_frame(*frame);
        }
        space->send_ack = false;
        space->send_ack_count = 0;
        space->pending_ack = kUnsetPacketNumber;
    }

    for (QuicPath &path: path_manager_.paths()) {
        if (path.allocated) {
            path_manager_.clear_frames(path);
        }
    }
}

void QuicConnection::close_all_streams() noexcept {
    const common::IoErr terminal = quic_close_source_io_error(close_info_.source);
    streams_.for_each(
            [this, terminal](QuicStream &stream) noexcept { stream.close(close_info_.error_code, terminal); });
}

void QuicConnection::clear_packet_space_frames_for_detach(QuicPacketNumberSpace &space) noexcept {
    while (QuicOutputFrame *frame = space.pending_frames.pop_front()) {
        if (frame->type == QuicFrameType::Stream) {
            drop_stream_send_ticket(frame->u.stream.stream_id);
        }
        frame->path = nullptr;
        space.release_frame(*frame);
    }
    space.clear_sent_packets();
    space.clear_pure_sent_acks();

    space.ack_frame.reset();
    space.send_ack = false;
    space.send_ack_count = 0;
    space.pending_ack = kUnsetPacketNumber;
    space.crypto_recv.clear();
}

void QuicConnection::clear_frames_for_detach() noexcept {
    for (QuicPath &path: path_manager_.paths()) {
        if (path.allocated) {
            path_manager_.clear_frames(path);
        }
    }

    release_handshake_state_immediately();
    clear_packet_space_frames_for_detach(application_space_);
}

void QuicConnection::close(QuicErrorCode error, std::uint64_t frame_type) noexcept {
    assert_loop_affinity();
    enter_closing(QuicCloseInfo{
            .source = QuicCloseSource::Local,
            .frame_kind = QuicCloseFrameKind::Transport,
            .error_code = static_cast<std::uint64_t>(error),
            .frame_type = frame_type,
    });
}

void QuicConnection::close_immediately(QuicErrorCode error, std::uint64_t frame_type) noexcept {
    assert_loop_affinity();
    enter_closing(
            QuicCloseInfo{
                    .source = QuicCloseSource::Local,
                    .frame_kind = QuicCloseFrameKind::Transport,
                    .error_code = static_cast<std::uint64_t>(error),
                    .frame_type = frame_type,
            },
            true);
}

void QuicConnection::close_application(std::uint64_t error_code) noexcept {
    assert_loop_affinity();
    enter_closing(QuicCloseInfo{
            .source = QuicCloseSource::Local,
            .frame_kind = QuicCloseFrameKind::Application,
            .error_code = error_code,
            .frame_type = 0,
    });
}

void QuicConnection::close_crypto_error(std::uint8_t alert, std::uint64_t frame_type) noexcept {
    assert_loop_affinity();
    enter_closing(
            QuicCloseInfo{
                    .source = QuicCloseSource::Local,
                    .frame_kind = QuicCloseFrameKind::Transport,
                    .error_code = quic_crypto_error_code(alert),
                    .frame_type = frame_type,
            },
            /*immediate=*/true);
}

void QuicConnection::shutdown(QuicErrorCode error, std::uint64_t frame_type, std::chrono::milliseconds grace) noexcept {
    assert_loop_affinity();
    if (state_ == QuicConnectionState::GracefulClosing || terminal_closing()) {
        return;
    }

    QuicCloseInfo info{
            .source = QuicCloseSource::Local,
            .frame_kind = QuicCloseFrameKind::Transport,
            .error_code = static_cast<std::uint64_t>(error),
            .frame_type = frame_type,
    };

    if (active_stream_count() == 0) {
        enter_closing(info);
        return;
    }

    enter_graceful_closing(info, grace);
}

void QuicConnection::shutdown_application(std::uint64_t error_code, std::chrono::milliseconds grace) noexcept {
    assert_loop_affinity();
    if (state_ == QuicConnectionState::GracefulClosing || terminal_closing()) {
        return;
    }

    QuicCloseInfo info{
            .source = QuicCloseSource::Local,
            .frame_kind = QuicCloseFrameKind::Application,
            .error_code = error_code,
            .frame_type = 0,
    };

    if (active_stream_count() == 0) {
        enter_closing(info);
        return;
    }

    enter_graceful_closing(info, grace);
}

void QuicConnection::publish_state(QuicConnectionState next) noexcept {
    FIBER_ASSERT(!capacity_dispatch_running_);
    if (state_ == next) {
        return;
    }
#if FIBER_ENABLE_QLOG
    const QuicConnectionState previous = state_;
#endif
    state_ = next;
#if FIBER_ENABLE_QLOG
    if (qlog_ != nullptr) {
        (void) qlog_->emit_connection_state_updated(loop_.now(), previous, next);
    }
#endif
    handshake_gate_.notify();
}

void QuicConnection::dispatch_state_change() noexcept {
    // A transition raised from inside the callback is folded into one more pass
    // so an owner that reacts by closing or shutting down cannot recurse. The
    // nested transition has already published state_, so the extra pass reports
    // the latest state rather than the one it superseded.
    if (state_dispatch_running_) {
        state_dispatch_again_ = true;
        return;
    }
    state_dispatch_running_ = true;
    do {
        state_dispatch_again_ = false;
        if (ops_.on_state_change != nullptr) {
            ops_.on_state_change(owner_, *this);
        }
    } while (state_dispatch_again_);
    state_dispatch_running_ = false;
}

void QuicConnection::dispatch_capacity_change() noexcept {
    if (capacity_dispatch_running_) {
        capacity_dispatch_again_ = true;
        return;
    }
    capacity_dispatch_running_ = true;
    do {
        capacity_dispatch_again_ = false;
        if (ops_.on_capacity_change != nullptr) {
            ops_.on_capacity_change(owner_, *this);
        }
    } while (capacity_dispatch_again_);
    capacity_dispatch_running_ = false;
}

void QuicConnection::enter_graceful_closing(QuicCloseInfo info, std::chrono::milliseconds grace) noexcept {
    FIBER_ASSERT(!capacity_dispatch_running_);
    assert_loop_affinity();
    if (state_ == QuicConnectionState::GracefulClosing || terminal_closing()) {
        return;
    }
    close_info_ = info;
    publish_state(QuicConnectionState::GracefulClosing);

    const std::chrono::milliseconds delay = grace.count() > 0 ? grace : graceful_shutdown_grace_;
    if (delay.count() > 0 && active_timer_loop() != nullptr) {
        close_deadline_ = loop_.now() + delay;
        sync_lifecycle_timer();
    }
    dispatch_state_change();
}

void QuicConnection::enter_closing(QuicCloseInfo info, bool immediate) noexcept {
    FIBER_ASSERT(!capacity_dispatch_running_);
    assert_loop_affinity();
    if (state_ == QuicConnectionState::Closed) {
        return;
    }
    if (state_ == QuicConnectionState::Closing || state_ == QuicConnectionState::Draining) {
        // Already on the way out: the close info stands and a Draining
        // connection still sends nothing (RFC 9000 §10.2.2). An immediate
        // close only cuts the remaining closing or draining period short.
        if (immediate) {
            arm_close_timer_immediate();
        }
        return;
    }

    close_deadline_ = {};
    cancel_ack_timer();

    close_info_ = info;
    publish_state(QuicConnectionState::Closing);
#if FIBER_ENABLE_QLOG
    if (qlog_ != nullptr) {
        (void) qlog_->emit_connection_closed(loop_.now(), close_info_);
    }
#endif

    tls_.release_on_close();
    enqueue_close_frames_all_levels();
    close_all_streams();

    if (active_timer_loop() != nullptr) {
        schedule_send();
        if (immediate) {
            arm_close_timer_immediate();
        } else {
            arm_close_timer();
        }
    }
    dispatch_state_change();
}

void QuicConnection::enter_draining(QuicCloseInfo info) noexcept {
    FIBER_ASSERT(!capacity_dispatch_running_);
    assert_loop_affinity();
    if (state_ == QuicConnectionState::Closed || state_ == QuicConnectionState::Draining) {
        return;
    }
    close_deadline_ = {};
    cancel_ack_timer();

    close_info_ = info;
    publish_state(QuicConnectionState::Draining);
#if FIBER_ENABLE_QLOG
    if (qlog_ != nullptr) {
        (void) qlog_->emit_connection_closed(loop_.now(), close_info_);
    }
#endif
    clear_pending_frames_all_levels();
    tls_.release_on_close();
    release_handshake_state_immediately();
    app_crypto_.discard_previous_read();
    close_all_streams();

    if (active_timer_loop() != nullptr) {
        arm_close_timer();
    }
    dispatch_state_change();
}

void QuicConnection::enter_closed() noexcept {
    FIBER_ASSERT(!capacity_dispatch_running_);
    assert_loop_affinity();
    if (state_ == QuicConnectionState::Closed) {
        return;
    }
    DispatchGuard guard(*this);
    mark_closed();
    // Detaching schedules on_detached once the outermost DispatchGuard exits.
    if (attached_to_endpoint()) {
        endpoint_.detach_connection(*this);
    }
}

void QuicConnection::maybe_finish_graceful_close() noexcept {
    assert_loop_affinity();
    if (state_ != QuicConnectionState::GracefulClosing || active_stream_count() > 0) {
        return;
    }
    // Defer the GracefulClosing -> Closing transition out of the packet-
    // processing frame loop (audit #3 re-entrancy). This is reached from inside
    // process_decoded_packet's frame loop via recv_stream_frame /
    // on_stream_send_acked -> try_release_stream -> retire_stream. Running
    // enter_closing inline would clear_pending_frames_all_levels() and
    // close_all_streams() while the loop still has frames to process for this
    // packet, silently dropping already-queued ACK/flow-control frames and then
    // handling the packet's later frames on a Closing connection (RFC 9000
    // §10.2: Closing only emits CONNECTION_CLOSE). nginx defers equivalently via
    // ngx_post_event(&qc->close, &ngx_posted_events) -- qc->closing is only set
    // in the deferred close handler, never mid-frame-loop.
    //
    // When running on the connection's event loop, arm the close timer for
    // "now" so on_close_timer performs the transition on the next tick, after
    // this turn's packet processing completes. active_stream_count() cannot rise
    // again in GracefulClosing (accepting_new_streams() is false), so no re-check
    // is needed at fire time, and ~QuicConnection's cancel_close_timer covers
    // lifetime safety. When invoked off-loop (synchronous direct calls in
    // tests, where no EventLoop is active), there is no frame loop to
    // re-enter, so complete the transition inline.
    if (active_timer_loop() == nullptr) {
        enter_closing(close_info_);
        return;
    }
    arm_close_timer_immediate();
}

void QuicConnection::requeue_close_frame(QuicEncryptionLevel level) noexcept {
    if (state_ != QuicConnectionState::Closing) {
        return;
    }

    if (active_timer_loop() == nullptr) {
        return;
    }

    const std::chrono::milliseconds now = quic_time_ms(loop_.now());
    if (last_cc_msec_.count() > 0 && now - last_cc_msec_ < kQuicCloseFrameMinInterval) {
        return; // rate-limited
    }

    // Clear any existing CC frame on this level first (N + 1 duplicates)
    QuicPacketNumberSpace *space = find_packet_number_space(level);
    if (space == nullptr) {
        return;
    }
    QuicOutputFrame *existing = space->pending_frames.front();
    while (existing != nullptr) {
        QuicOutputFrame *next = space->pending_frames.next_of(*existing);
        if (existing->type == QuicFrameType::ConnectionClose || existing->type == QuicFrameType::ConnectionCloseApp) {
            space->pending_frames.erase(*existing);
            space->release_frame(*existing);
        }
        existing = next;
    }

    if (queue_close_frame_for_level(level)) {
        last_cc_msec_ = now;
        schedule_send();
    }
}

void QuicConnection::mark_closed() noexcept {
    FIBER_ASSERT(!capacity_dispatch_running_);
    assert_loop_affinity();
    if (state_ == QuicConnectionState::Closed) {
        return;
    }
    if (active_timer_loop() != nullptr) {
        cancel_all_timers();
    }
    publish_state(QuicConnectionState::Closed);
#if FIBER_ENABLE_QLOG
    if (qlog_ != nullptr) {
        (void) qlog_->emit_connection_closed(loop_.now(), close_info_);
        qlog_->flush();
    }
#endif
    close_all_streams();
    streams_.clear();
    dispatch_state_change();
}

std::chrono::milliseconds QuicConnection::effective_idle_timeout() const noexcept {
    return local_transport_.max_idle_timeout;
}

void QuicConnection::arm_idle_timer() noexcept {
    if (active_timer_loop() == nullptr) {
        return;
    }
    const std::chrono::milliseconds timeout = effective_idle_timeout();
    if (timeout.count() <= 0 || state_ == QuicConnectionState::Closed) {
        if (idle_deadline_ != std::chrono::steady_clock::time_point{}) {
            idle_deadline_ = {};
            sync_lifecycle_timer();
        }
        return;
    }

    idle_deadline_ = loop_.now() + timeout;
    // Lazy re-arm: avoid touching the timer heap on every packet when the
    // deadline moves forward; on_lifecycle_timer re-arms if activity moved it.
    if (!lifecycle_timer_entry_.is_in_heap() || idle_deadline_ < lifecycle_armed_deadline_) {
        sync_lifecycle_timer();
    }
}

void QuicConnection::cancel_idle_timer() noexcept {
    if (active_timer_loop() == nullptr) {
        return;
    }
    idle_send_timer_set_ = false;
    if (idle_deadline_ != std::chrono::steady_clock::time_point{}) {
        idle_deadline_ = {};
        sync_lifecycle_timer();
    }
}

void QuicConnection::arm_close_timer() noexcept {
    if (active_timer_loop() == nullptr) {
        return;
    }
    if (close_deadline_ != std::chrono::steady_clock::time_point{}) {
        return;
    }
    if (state_ == QuicConnectionState::Closed) {
        return;
    }

    idle_deadline_ = {};
    idle_send_timer_set_ = false;
    keepalive_deadline_ = {};
    app_crypto_.epoch().previous_discard_deadline = {};
    cancel_loss_detection_timer();
    cancel_pacing_timer();
    path_manager_.cancel_validation_timer();

    QuicTime pto =
            quic_pto(rtt_, peer_transport_.params.max_ack_delay, app_crypto_.write_ready(), handshake_confirmed());
    if (pto <= QuicTime{0}) {
        pto = QuicTime{1};
    }

    close_deadline_ = loop_.now() + pto * 3;
    sync_lifecycle_timer();
}

void QuicConnection::arm_close_timer_immediate() noexcept {
    if (active_timer_loop() == nullptr) {
        return;
    }
    if (state_ == QuicConnectionState::Closed) {
        return;
    }

    idle_deadline_ = {};
    idle_send_timer_set_ = false;
    keepalive_deadline_ = {};
    app_crypto_.epoch().previous_discard_deadline = {};
    cancel_loss_detection_timer();
    cancel_pacing_timer();
    path_manager_.cancel_validation_timer();

    close_deadline_ = loop_.now();
    sync_lifecycle_timer();
}

common::IoResult<void> QuicConnection::prepare_application_packet_encryption() noexcept {
    auto keys = app_crypto_.write();
    if (!keys.ready()) {
        return std::unexpected(common::IoErr::NotFound);
    }

    QuicKeyEpochState &epoch = app_crypto_.epoch();
    const std::uint64_t limit = quic_confidentiality_limit(keys.packet->suite);
    constexpr std::uint64_t kUpdateMargin = 1024;
    const std::uint64_t update_at = limit > kUpdateMargin ? limit - kUpdateMargin : limit;
    if (epoch.encrypted_packets < update_at && !epoch.pending_key_update) {
        return {};
    }

    const auto now = loop_.now();
    if (epoch.handshake_confirmed && epoch.current_write_acked && app_crypto_.next_keys_ready() &&
        (epoch.next_update_not_before == std::chrono::steady_clock::time_point{} ||
         now >= epoch.next_update_not_before)) {
        auto promoted = app_crypto_.promote_keys(version_spec());
        if (!promoted) {
            close(QuicErrorCode::InternalError);
            return std::unexpected(promoted.error());
        }
        cancel_key_update_discard_timer();
        ++epoch.generation;
        epoch.phase = !epoch.phase;
        epoch.current_read_lowest_pn = kUnsetPacketNumber;
        epoch.current_write_first_pn = kUnsetPacketNumber;
        epoch.encrypted_packets = 0;
        epoch.previous_discard_deadline = {};
        epoch.next_update_not_before = {};
        epoch.current_write_acked = false;
        epoch.pending_key_update = false;
        auto derived = quic_advance_next_read_secret(app_crypto_, version_spec());
        if (!derived) {
            close(QuicErrorCode::InternalError);
            return std::unexpected(derived.error());
        }
#if FIBER_ENABLE_QLOG
        if (qlog_ != nullptr) {
            (void) qlog_->emit_key_updated(now, QuicQlogKeyType::Client1RttSecret, epoch.generation,
                                           QuicQlogKeyTrigger::LocalUpdate);
            (void) qlog_->emit_key_updated(now, QuicQlogKeyType::Server1RttSecret, epoch.generation,
                                           QuicQlogKeyTrigger::LocalUpdate);
        }
#endif
        return {};
    }

    if (epoch.encrypted_packets >= limit) {
        close(QuicErrorCode::AeadLimitReached);
        return std::unexpected(common::IoErr::Busy);
    }
    return {};
}

common::IoResult<void> QuicConnection::request_key_update() noexcept {
    assert_loop_affinity();
    QuicKeyEpochState &epoch = app_crypto_.epoch();
    if (!epoch.handshake_confirmed || terminal_closing()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    epoch.pending_key_update = true;
    // The phase flip piggybacks on the next outbound 1-RTT packet once the
    // safety gates pass; flush any already-queued outbound work without
    // synthesizing a PING on an idle connection.
    schedule_send();
    return {};
}

void QuicConnection::on_application_packet_encrypted(std::uint64_t packet_number) noexcept {
    QuicKeyEpochState &epoch = app_crypto_.epoch();
    if (epoch.current_write_first_pn == kUnsetPacketNumber) {
        epoch.current_write_first_pn = packet_number;
    }
    if (epoch.encrypted_packets != UINT64_MAX) {
        ++epoch.encrypted_packets;
    }
}

void QuicConnection::on_application_packet_acked(std::uint64_t largest_acked,
                                                 std::chrono::steady_clock::time_point now) noexcept {
    QuicKeyEpochState &epoch = app_crypto_.epoch();
    if (epoch.current_write_acked || epoch.current_write_first_pn == kUnsetPacketNumber ||
        largest_acked < epoch.current_write_first_pn) {
        return;
    }
    epoch.current_write_acked = true;
    const QuicTime pto = quic_pto(rtt_, std::chrono::duration_cast<QuicTime>(peer_transport_.params.max_ack_delay),
                                  true, state_ == QuicConnectionState::Established);
    epoch.next_update_not_before = now + pto * 3;
}

common::IoResult<void> QuicConnection::apply_peer_key_update(std::uint64_t packet_number) noexcept {
    QuicKeyEpochState &epoch = app_crypto_.epoch();
    if (!epoch.handshake_confirmed || !app_crypto_.next_keys_ready()) {
        close(QuicErrorCode::KeyUpdateError);
        return std::unexpected(common::IoErr::Invalid);
    }

    auto promoted = app_crypto_.promote_keys(version_spec());
    if (!promoted) {
        close(QuicErrorCode::InternalError);
        return std::unexpected(promoted.error());
    }
    cancel_key_update_discard_timer();
    ++epoch.generation;
    epoch.phase = !epoch.phase;
    epoch.current_read_lowest_pn = packet_number;
    epoch.current_write_first_pn = kUnsetPacketNumber;
    epoch.encrypted_packets = 0;
    epoch.previous_discard_deadline = {};
    epoch.next_update_not_before = {};
    epoch.current_write_acked = false;
    auto derived = quic_advance_next_read_secret(app_crypto_, version_spec());
    if (!derived) {
        close(QuicErrorCode::InternalError);
        return std::unexpected(derived.error());
    }
#if FIBER_ENABLE_QLOG
    if (qlog_ != nullptr) {
        const auto now = loop_.now();
        (void) qlog_->emit_key_updated(now, QuicQlogKeyType::Client1RttSecret, epoch.generation,
                                       QuicQlogKeyTrigger::RemoteUpdate);
        (void) qlog_->emit_key_updated(now, QuicQlogKeyType::Server1RttSecret, epoch.generation,
                                       QuicQlogKeyTrigger::RemoteUpdate);
    }
#endif
    arm_key_update_discard_timer();
    return {};
}

void QuicConnection::on_application_packet_authenticated(QuicReadKeyEpoch epoch, std::uint64_t packet_number) noexcept {
    if (epoch != QuicReadKeyEpoch::Current) {
        return;
    }
    QuicKeyEpochState &state = app_crypto_.epoch();
    state.current_read_lowest_pn = state.current_read_lowest_pn == kUnsetPacketNumber
                                           ? packet_number
                                           : std::min(state.current_read_lowest_pn, packet_number);
    if (app_crypto_.previous_keys_ready() &&
        state.previous_discard_deadline == std::chrono::steady_clock::time_point{}) {
        arm_key_update_discard_timer();
    }
}

bool QuicConnection::record_application_authentication_failure() noexcept {
    QuicKeyEpochState &epoch = app_crypto_.epoch();
    if (epoch.authentication_failures != UINT64_MAX) {
        ++epoch.authentication_failures;
    }
    const auto keys = app_crypto_.read();
    if (keys.packet != nullptr && epoch.authentication_failures >= quic_integrity_limit(keys.packet->suite)) {
        close(QuicErrorCode::AeadLimitReached);
        return false;
    }
    return true;
}

void QuicConnection::cancel_close_timer() noexcept {
    if (active_timer_loop() == nullptr) {
        return;
    }
    if (close_deadline_ != std::chrono::steady_clock::time_point{}) {
        close_deadline_ = {};
        sync_lifecycle_timer();
    }
}

std::chrono::milliseconds QuicConnection::keepalive_delay() const noexcept {
    const std::chrono::milliseconds delay = keepalive_interval_;
    if (delay.count() <= 0) {
        return std::chrono::milliseconds{0}; // keepalive disabled
    }

    const std::chrono::milliseconds idle = effective_idle_timeout();
    if (idle.count() <= 0) {
        return delay; // no idle timeout to stay ahead of
    }

    // A PING only earns its keep if the peer's answer can arrive before the idle
    // timeout expires, so cap at half the negotiated timeout however it was
    // configured -- and note that timeout is negotiated, so the peer's transport
    // parameters can lower it under a value that was fine when it was set.
    //
    // Only the upper end is capped. Asking for something shorter is legitimate:
    // a NAT binding can expire long before an idle timeout measured in minutes.
    std::chrono::milliseconds cap = idle / 2;
    if (cap.count() <= 0) {
        cap = idle; // a 1ms idle timeout halves to zero, which would read as "off"
    }
    return delay < cap ? delay : cap;
}

void QuicConnection::arm_keepalive_timer() noexcept {
    if (active_timer_loop() == nullptr) {
        return;
    }
    if (state_ != QuicConnectionState::Established || !app_crypto_.write_ready()) {
        if (keepalive_deadline_ != std::chrono::steady_clock::time_point{}) {
            keepalive_deadline_ = {};
            sync_lifecycle_timer();
        }
        return;
    }

    const std::chrono::milliseconds delay = keepalive_delay();
    if (delay.count() <= 0) {
        if (keepalive_deadline_ != std::chrono::steady_clock::time_point{}) {
            keepalive_deadline_ = {};
            sync_lifecycle_timer();
        }
        return;
    }

    keepalive_deadline_ = loop_.now() + delay;
    if (!lifecycle_timer_entry_.is_in_heap() || keepalive_deadline_ < lifecycle_armed_deadline_) {
        sync_lifecycle_timer();
    }
}

void QuicConnection::cancel_keepalive_timer() noexcept {
    if (active_timer_loop() == nullptr) {
        return;
    }
    if (keepalive_deadline_ != std::chrono::steady_clock::time_point{}) {
        keepalive_deadline_ = {};
        sync_lifecycle_timer();
    }
}

void QuicConnection::arm_ack_timer(std::chrono::steady_clock::time_point deadline) noexcept {
    if (active_timer_loop() == nullptr || ack_timer_entry_.is_in_heap()) {
        return;
    }
    if (terminal_closing() || !attached_to_endpoint()) {
        return;
    }

    loop_.post_at<QuicConnection, &QuicConnection::ack_timer_entry_, &QuicConnection::on_ack_timer>(
            std::max(deadline, loop_.now()), *this);
}

void QuicConnection::cancel_ack_timer() noexcept {
    if (active_timer_loop() == nullptr) {
        return;
    }
    if (ack_timer_entry_.is_in_heap()) {
        loop_.cancel<QuicConnection, &QuicConnection::ack_timer_entry_>(*this);
    }
}

void QuicConnection::arm_pacing_timer(std::chrono::steady_clock::time_point deadline) noexcept {
    if (active_timer_loop() == nullptr) {
        return;
    }
    if (pacing_timer_entry_.is_in_heap()) {
        loop_.cancel<QuicConnection, &QuicConnection::pacing_timer_entry_>(*this);
    }
    if (state_ == QuicConnectionState::Draining || state_ == QuicConnectionState::Closed || !attached_to_endpoint()) {
        return;
    }

    loop_.post_at<QuicConnection, &QuicConnection::pacing_timer_entry_, &QuicConnection::on_pacing_timer>(
            std::max(deadline, loop_.now()), *this);
}

void QuicConnection::cancel_pacing_timer() noexcept {
    if (active_timer_loop() == nullptr) {
        return;
    }
    if (pacing_timer_entry_.is_in_heap()) {
        loop_.cancel<QuicConnection, &QuicConnection::pacing_timer_entry_>(*this);
    }
}

void QuicConnection::on_packet_processed() noexcept {
    if (closing()) {
        return;
    }
    idle_send_timer_set_ = false;
    arm_idle_timer();
    arm_keepalive_timer();
}

void QuicConnection::on_ack_eliciting_packet_sent() noexcept {
    if (closing()) {
        return;
    }
    if (!idle_send_timer_set_) {
        idle_send_timer_set_ = true;
        arm_idle_timer();
    }
    arm_keepalive_timer();
}

void QuicConnection::arm_loss_detection_timer() noexcept {
    if (active_timer_loop() == nullptr) {
        return;
    }
    if (closing()) {
        cancel_loss_detection_timer();
        return;
    }

    const auto loop_now = loop_.now();
    const QuicTime now = quic_time_ms(loop_now);
    const QuicLossDetectionTimer timer = quic_loss_detection_timer(*this, now, pto_count_);
    if (timer.mode == QuicLossTimerMode::None) {
        cancel_loss_detection_timer();
        return;
    }

    const auto deadline = loop_now + timer.delay;
    if (loss_timer_entry_.is_in_heap() && loss_timer_mode_ == timer.mode && loss_armed_deadline_ == deadline) {
        return;
    }
    if (loss_timer_entry_.is_in_heap()) {
        loop_.cancel<QuicConnection, &QuicConnection::loss_timer_entry_>(*this);
    }

    loss_timer_mode_ = timer.mode;
    loss_armed_deadline_ = deadline;
    loop_.post_at<QuicConnection, &QuicConnection::loss_timer_entry_, &QuicConnection::on_loss_detection_timer>(
            deadline, *this);
#if FIBER_ENABLE_QLOG
    if (qlog_ != nullptr) {
        qlog_->set_last_loss_timer_level(timer.level);
        (void) qlog_->emit_loss_timer_updated(loop_now, QuicQlogLossTimerEvent::Set, timer.mode, timer.level,
                                              timer.delay);
    }
#endif
}

void QuicConnection::cancel_loss_detection_timer() noexcept {
    if (active_timer_loop() == nullptr) {
        return;
    }
#if FIBER_ENABLE_QLOG
    const bool was_armed = loss_timer_entry_.is_in_heap();
    if (was_armed) {
        loop_.cancel<QuicConnection, &QuicConnection::loss_timer_entry_>(*this);
    }
#else
    if (loss_timer_entry_.is_in_heap()) {
        loop_.cancel<QuicConnection, &QuicConnection::loss_timer_entry_>(*this);
    }
#endif
    loss_timer_mode_ = QuicLossTimerMode::None;
    loss_armed_deadline_ = {};
#if FIBER_ENABLE_QLOG
    if (was_armed && qlog_ != nullptr) {
        (void) qlog_->emit_loss_timer_updated(loop_.now(), QuicQlogLossTimerEvent::Cancelled, QuicLossTimerMode::None,
                                              qlog_->last_loss_timer_level(), QuicTime{0});
    }
#endif
}

void QuicConnection::sync_lifecycle_timer() noexcept {
    if (active_timer_loop() == nullptr) {
        return;
    }
    constexpr std::chrono::steady_clock::time_point kUnset{};
    if (state_ == QuicConnectionState::Closed) {
        if (lifecycle_timer_entry_.is_in_heap()) {
            loop_.cancel<QuicConnection, &QuicConnection::lifecycle_timer_entry_>(*this);
        }
        lifecycle_armed_deadline_ = kUnset;
        return;
    }

    std::chrono::steady_clock::time_point earliest = kUnset;
    auto consider = [&](std::chrono::steady_clock::time_point candidate) noexcept {
        if (candidate == kUnset) {
            return;
        }
        if (earliest == kUnset || candidate < earliest) {
            earliest = candidate;
        }
    };
    consider(close_deadline_);
    consider(app_crypto_.epoch().previous_discard_deadline);
    consider(idle_deadline_);
    consider(keepalive_deadline_);

    if (earliest == kUnset) {
        if (lifecycle_timer_entry_.is_in_heap()) {
            loop_.cancel<QuicConnection, &QuicConnection::lifecycle_timer_entry_>(*this);
        }
        lifecycle_armed_deadline_ = kUnset;
        return;
    }

    if (lifecycle_timer_entry_.is_in_heap() && earliest == lifecycle_armed_deadline_) {
        return;
    }
    if (lifecycle_timer_entry_.is_in_heap()) {
        loop_.cancel<QuicConnection, &QuicConnection::lifecycle_timer_entry_>(*this);
    }
    lifecycle_armed_deadline_ = earliest;
    loop_.post_at<QuicConnection, &QuicConnection::lifecycle_timer_entry_, &QuicConnection::on_lifecycle_timer>(
            earliest, *this);
}

void QuicConnection::cancel_lifecycle_timer() noexcept {
    if (active_timer_loop() == nullptr) {
        return;
    }
    if (lifecycle_timer_entry_.is_in_heap()) {
        loop_.cancel<QuicConnection, &QuicConnection::lifecycle_timer_entry_>(*this);
    }
    lifecycle_armed_deadline_ = {};
    idle_deadline_ = {};
    keepalive_deadline_ = {};
    close_deadline_ = {};
    app_crypto_.epoch().previous_discard_deadline = {};
    idle_send_timer_set_ = false;
}

void QuicConnection::arm_key_update_discard_timer() noexcept {
    if (active_timer_loop() == nullptr) {
        return;
    }
    if (closing() || !app_crypto_.previous_keys_ready()) {
        cancel_key_update_discard_timer();
        return;
    }
    // RFC 9001 §6.5: retain old keys for at least three times the PTO so that
    // reordered packets carrying the previous key phase can still be decrypted.
    const QuicTime pto = quic_pto(rtt_, std::chrono::duration_cast<QuicTime>(peer_transport_.params.max_ack_delay),
                                  true, state_ == QuicConnectionState::Established);
    const QuicTime delay = pto * 3;
    app_crypto_.epoch().previous_discard_deadline = loop_.now() + delay;
    sync_lifecycle_timer();
}

void QuicConnection::cancel_key_update_discard_timer() noexcept {
    if (active_timer_loop() == nullptr) {
        return;
    }
    if (app_crypto_.epoch().previous_discard_deadline != std::chrono::steady_clock::time_point{}) {
        app_crypto_.epoch().previous_discard_deadline = {};
        sync_lifecycle_timer();
    }
}

void QuicConnection::cancel_all_timers() noexcept {
    if (active_timer_loop() == nullptr) {
        return;
    }
    cancel_loss_detection_timer();
    cancel_lifecycle_timer();
    cancel_ack_timer();
    cancel_pacing_timer();
    path_manager_.cancel_validation_timer();
}

void QuicConnection::cancel_all_timers_quiesced() noexcept {
    FIBER_ASSERT(loop_.group() != nullptr && !loop_.group()->running());
    loop_.cancel_quiesced<QuicConnection, &QuicConnection::loss_timer_entry_>(*this);
    loop_.cancel_quiesced<QuicConnection, &QuicConnection::lifecycle_timer_entry_>(*this);
    loop_.cancel_quiesced<QuicConnection, &QuicConnection::ack_timer_entry_>(*this);
    loop_.cancel_quiesced<QuicConnection, &QuicConnection::pacing_timer_entry_>(*this);
    path_manager_.cancel_validation_timer_quiesced();
    loss_timer_mode_ = QuicLossTimerMode::None;
    loss_armed_deadline_ = {};
    lifecycle_armed_deadline_ = {};
    idle_deadline_ = {};
    keepalive_deadline_ = {};
    close_deadline_ = {};
    app_crypto_.epoch().previous_discard_deadline = {};
    idle_send_timer_set_ = false;
}

void QuicConnection::on_lifecycle_timer(QuicConnection *connection) noexcept {
    if (connection == nullptr || connection->state_ == QuicConnectionState::Closed) {
        return;
    }
    FIBER_ASSERT(connection->loop_.in_loop());
    if (!connection->loop_.in_loop()) {
        return;
    }

    constexpr std::chrono::steady_clock::time_point kUnset{};
    connection->lifecycle_armed_deadline_ = kUnset;
    const auto now = connection->loop_.now();

    DispatchGuard guard(*connection);

    if (connection->close_deadline_ != kUnset && now >= connection->close_deadline_) {
        connection->close_deadline_ = kUnset;
        switch (connection->state_) {
            case QuicConnectionState::GracefulClosing:
                connection->enter_closing(connection->close_info_);
                break;
            case QuicConnectionState::Closing:
            case QuicConnectionState::Draining:
                connection->enter_closed();
                return;
            default:
                break;
        }
        if (connection->state_ == QuicConnectionState::Closed) {
            return;
        }
    }

    if (connection->app_crypto_.epoch().previous_discard_deadline != kUnset &&
        now >= connection->app_crypto_.epoch().previous_discard_deadline) {
        on_key_update_discard_timer(connection);
    }

    if (!connection->terminal_closing() && connection->idle_deadline_ != kUnset && now >= connection->idle_deadline_) {
        connection->idle_deadline_ = kUnset;
        connection->idle_send_timer_set_ = false;
        on_idle_timer(connection);
        return;
    }

    if (connection->state_ == QuicConnectionState::Established && connection->keepalive_deadline_ != kUnset &&
        now >= connection->keepalive_deadline_) {
        connection->keepalive_deadline_ = kUnset;
        on_keepalive_timer(connection);
        if (connection->state_ == QuicConnectionState::Closed) {
            return;
        }
    }

    connection->sync_lifecycle_timer();
}

void QuicConnection::on_key_update_discard_timer(QuicConnection *connection) noexcept {
    if (connection == nullptr) {
        return;
    }
    FIBER_ASSERT(connection->loop_.in_loop());
    if (!connection->loop_.in_loop()) {
        return;
    }
#if FIBER_ENABLE_QLOG
    const bool had_previous = connection->app_crypto_.previous_keys_ready();
#endif
    connection->app_crypto_.discard_previous_read();
#if FIBER_ENABLE_QLOG
    if (had_previous && connection->qlog_ != nullptr) {
        const QuicQlogKeyType peer_key = connection->role_ == QuicConnectionRole::Server
                                                 ? QuicQlogKeyType::Client1RttSecret
                                                 : QuicQlogKeyType::Server1RttSecret;
        const std::uint64_t discarded_gen =
                connection->app_crypto_.epoch().generation > 0 ? connection->app_crypto_.epoch().generation - 1 : 0;
        (void) connection->qlog_->emit_key_discarded(connection->loop_.now(), peer_key, discarded_gen,
                                                     QuicQlogKeyTrigger::RemoteUpdate);
    }
#endif
}

void QuicConnection::on_ack_timer(QuicConnection *connection) noexcept {
    if (connection == nullptr) {
        return;
    }
    FIBER_ASSERT(connection->loop_.in_loop());
    if (!connection->loop_.in_loop() || !connection->attached_to_endpoint() || connection->terminal_closing()) {
        return;
    }

    const QuicPacketNumberSpace &space = connection->application_space_;
    if (space.send_ack && space.pending_ack != kUnsetPacketNumber) {
        connection->schedule_send();
    }
}

void QuicConnection::on_pacing_timer(QuicConnection *connection) noexcept {
    if (connection == nullptr) {
        return;
    }
    FIBER_ASSERT(connection->loop_.in_loop());
    if (!connection->loop_.in_loop() || !connection->attached_to_endpoint() ||
        connection->state_ == QuicConnectionState::Draining || connection->state_ == QuicConnectionState::Closed ||
        !connection->has_pending_send_work()) {
        return;
    }
    connection->schedule_send();
}

void QuicConnection::on_idle_timer(QuicConnection *connection) noexcept {
    if (connection == nullptr || connection->state_ == QuicConnectionState::Closed) {
        return;
    }
    FIBER_ASSERT(connection->loop_.in_loop());
    if (!connection->loop_.in_loop()) {
        return;
    }
    // RFC 9000 §10.1: idle timeout is silent -- discard state without sending a
    // CONNECTION_CLOSE. enter_closed() is that silent path; enter_closing() is
    // the one that queues CC frames. Keep it that way: this caller depends on
    // enter_closed() never putting anything on the wire.
    //
    // Streams still in flight are torn down like any other close, reporting
    // the per-source terminal (TimedOut here) to parked and late IO alike.
    // The connection is already Closed by then, so no STOP_SENDING or
    // RESET_STREAM goes out either.
    connection->close_info_ = QuicCloseInfo{
            .source = QuicCloseSource::IdleTimeout,
            .frame_kind = QuicCloseFrameKind::Transport,
            .error_code = static_cast<std::uint64_t>(QuicErrorCode::NoError),
            .frame_type = 0,
    };
    connection->enter_closed();
}

void QuicConnection::on_keepalive_timer(QuicConnection *connection) noexcept {
    if (connection == nullptr || connection->state_ != QuicConnectionState::Established ||
        !connection->app_crypto_.write_ready()) {
        return;
    }
    FIBER_ASSERT(connection->loop_.in_loop());
    if (!connection->loop_.in_loop()) {
        return;
    }

    if (connection->has_pending_send_work()) {
        // Backlog must not reduce the timer to a re-arm loop: give the send pump
        // another chance to flush stranded work, then keep watching.
        connection->schedule_send();
        connection->arm_keepalive_timer();
        return;
    }

    auto queued = connection->queue_ping_frame();
    if (!queued) {
        connection->close(QuicErrorCode::InternalError);
        connection->arm_close_timer();
    }
}


void QuicConnection::on_loss_detection_timer(QuicConnection *connection) noexcept {
    if (connection == nullptr) {
        return;
    }
    FIBER_ASSERT(connection->loop_.in_loop());
    connection->loss_armed_deadline_ = {};
    if (!connection->loop_.in_loop()) {
        connection->loss_timer_mode_ = QuicLossTimerMode::None;
        return;
    }

    if (connection->closing()) {
        connection->loss_timer_mode_ = QuicLossTimerMode::None;
        return;
    }

    DispatchGuard guard(*connection);
    const QuicTime now = quic_time_ms(connection->loop_.now());
    const QuicLossTimerMode mode = connection->loss_timer_mode_;
#if FIBER_ENABLE_QLOG
    if (connection->qlog_ != nullptr && mode != QuicLossTimerMode::None) {
        (void) connection->qlog_->emit_loss_timer_updated(connection->loop_.now(), QuicQlogLossTimerEvent::Expired,
                                                          mode, connection->qlog_->last_loss_timer_level(),
                                                          QuicTime{0});
    }
#endif

    if (mode == QuicLossTimerMode::Lost) {
        auto lost = quic_detect_lost(*connection, now, nullptr);
        if (!lost) {
            connection->close(QuicErrorCode::InternalError);
            connection->loss_timer_mode_ = QuicLossTimerMode::None;
            return;
        }

        if (lost->unblocked || lost->lost_frames || lost->force_send) {
            connection->schedule_send();
        }

    } else if (mode == QuicLossTimerMode::Pto) {
        auto queued = quic_queue_pto_probe_frames(*connection, now, connection->pto_count_);
        if (!queued) {
            connection->close(QuicErrorCode::InternalError);
            connection->loss_timer_mode_ = QuicLossTimerMode::None;
            return;
        }

        // RFC 9002 Appendix A.7 (OnLossDetectionTimer): pto_count is incremented
        // unconditionally, not only when a probe was queued. If every level was
        // skipped (e.g. invariant drift where back->PN <= largest_acked), keeping
        // the backoff advancing makes the next arm's delay grow instead of spinning
        // at delay 0. Mirrors nginx ngx_quic_pto_handler (ngx_event_quic_ack.c).
        ++connection->pto_count_;
#if FIBER_ENABLE_QLOG
        if (connection->qlog_ != nullptr) {
            (void) connection->qlog_->maybe_emit_recovery_metrics(connection->loop_.now(), connection->rtt_,
                                                                  connection->congestion_, connection->pacer_,
                                                                  connection->pto_count_);
        }
#endif
        if (*queued) {
            connection->schedule_send();
        }
    }

    connection->arm_loss_detection_timer();
}


common::IoResult<QuicStream *> QuicConnection::attach_stream(QuicStream &stream, std::uint64_t stream_id,
                                                             QuicStreamRecvQueue::Options recv_options,
                                                             bool local_initiated,
                                                             QuicStreamEarlyDataMode early_data_mode) noexcept {
    if (stream.attached_to_connection() || stream.stream_id_assigned()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    auto slot = streams_.prepare_insert_slot(stream_id);
    if (!slot) {
        return std::unexpected(slot.error());
    }

    stream.assign_conn_ctx(*this, stream_id, recv_options, local_initiated, early_data_mode);
    streams_.commit_insert_slot(*slot, stream);
    // Deliberately silent. Both callers still have bookkeeping to finish that an
    // on_capacity_change observer reads -- the local stream id counter here, the
    // peer's attach hook there -- so each notifies once it is done.
    return &stream;
}

common::IoResult<QuicStream *>
QuicConnection::try_attach_local_stream(QuicStream &stream, QuicStreamType type,
                                        QuicStreamEarlyDataMode early_data_mode) noexcept {
    if (!accepting_new_streams()) {
        return std::unexpected(common::IoErr::Canceled);
    }
    if (state_ != QuicConnectionState::Established && !early_attach_ready(early_data_mode)) {
        return std::unexpected(common::IoErr::Busy);
    }
    if (event::EventLoop *current = event::EventLoop::current_or_null()) {
        FIBER_ASSERT(current == &loop_);
    }
    if (stream.attached_to_connection() || stream.stream_id_assigned()) {
        return std::unexpected(common::IoErr::Invalid);
    }

    std::uint64_t &next =
            type == QuicStreamType::Bidirectional ? next_local_bidi_stream_id_ : next_local_uni_stream_id_;
    if (local_stream_blocked(type)) {
        auto queued = queue_streams_blocked_frame(type, local_stream_limit(type));
        if (!queued) {
            return std::unexpected(queued.error());
        }
        return std::unexpected(common::IoErr::Busy);
    }

    const std::size_t stream_buffer_limit =
            static_cast<std::size_t>(local_transport_.initial_max_stream_data_bidi_local);
    QuicStreamRecvQueue::Options recv_options{
            .buffer_limit = stream_buffer_limit,
            .low_water = stream_recv_low_water_,
            .max_stream_data = stream_buffer_limit,
            .storage_budget = &recv_storage_budget_,
    };
    const std::uint64_t id = next;
    auto attached = attach_stream(stream, id, recv_options, /*local_initiated=*/true, early_data_mode);
    if (!attached) {
        return std::unexpected(attached.error());
    }

    next += kStreamIncrement;
    dispatch_capacity_change();
    return *attached;
}

common::IoResult<std::uint64_t> QuicConnection::next_local_stream_id(QuicStreamType type) noexcept {
    if (!accepting_new_streams()) {
        return std::unexpected(common::IoErr::Canceled);
    }

    std::uint64_t &next =
            type == QuicStreamType::Bidirectional ? next_local_bidi_stream_id_ : next_local_uni_stream_id_;
    const std::uint64_t limit = local_stream_limit(type);
    if (stream_sequence(next) >= limit) {
        auto queued = queue_streams_blocked_frame(type, limit);
        if (!queued) {
            return std::unexpected(queued.error());
        }
        return std::unexpected(common::IoErr::Busy);
    }

    const std::uint64_t id = next;
    next += kStreamIncrement;
    return id;
}

bool QuicConnection::can_accept_peer_stream(std::uint64_t stream_id) const noexcept {
    if (!accepting_new_streams()) {
        return false;
    }
    if (!is_peer_stream(stream_id)) {
        return false;
    }
    const QuicStreamType type = stream_type(stream_id);
    const PeerStreamLimitWindow &window = peer_stream_window(type);
    const std::uint64_t sequence = stream_sequence(stream_id);
    if (sequence >= window.advertised_limit) {
        return false;
    }
    if (sequence >= window.opened_count && window.opened_count - window.retired_count >= window.concurrent_limit) {
        return false;
    }
    return true;
}

common::IoResult<void> QuicConnection::record_peer_stream_id(std::uint64_t stream_id) noexcept {
    if (!can_accept_peer_stream(stream_id)) {
        return std::unexpected(common::IoErr::Busy);
    }

    // Advance the per-type high-water mark to include this stream id. RFC 9000
    // §2.1: a stream ID used out of order opens all lower-numbered streams of
    // that type — they are REAL active streams (created by
    // get_or_create_peer_stream), not retired. Only on_peer_stream_retired
    // increments retired_count; the gap must NOT inflate it (the previous code
    // did, which caused the implicit streams to be skipped and their later data
    // silently dropped). nginx advances client_streams_bidi to (id>>2)+1
    // unconditionally before its create loop (ngx_quic_get_stream).
    const QuicStreamType type = stream_type(stream_id);
    PeerStreamLimitWindow &window = peer_stream_window(type);
    const std::uint64_t opened = stream_sequence(stream_id) + 1;
    window.opened_count = std::max(opened, window.opened_count);
    return {};
}

mem::IoBuf QuicConnection::acquire_rx_plaintext_buf(std::size_t min_capacity) noexcept {
    return endpoint_.acquire_rx_plaintext_buf(min_capacity);
}

void QuicConnection::return_rx_plaintext_buf(mem::IoBuf &&buf) noexcept {
    endpoint_.return_rx_plaintext_buf(std::move(buf));
}

QuicStream *QuicConnection::find_stream(std::uint64_t stream_id) noexcept { return streams_.find(stream_id); }

const QuicStream *QuicConnection::find_stream(std::uint64_t stream_id) const noexcept {
    return streams_.find(stream_id);
}

common::IoResult<void> QuicConnection::create_peer_stream(std::uint64_t stream_id) noexcept {
    auto slot = streams_.prepare_insert_slot(stream_id);
    if (!slot) {
        return std::unexpected(slot.error());
    }
    const std::size_t expected_size = streams_.size();
    const std::size_t expected_buckets = streams_.bucket_count();

    QuicPeerStreamResult created = ops_.create_peer_stream(owner_, stream_id, *this);
    if (!accepting_new_streams()) {
        if (created.action == QuicPeerStreamResult::Action::Accept && created.stream != nullptr) {
            created.stream->notify_detached_without_attach();
        }
        return std::unexpected(common::IoErr::Canceled);
    }

    switch (created.action) {
        case QuicPeerStreamResult::Action::FailNoMem:
            return std::unexpected(common::IoErr::NoMem);

        case QuicPeerStreamResult::Action::Reject: {
            PeerStreamLimitWindow &window = peer_stream_window(stream_type(stream_id));
            window.opened_count = std::max(window.opened_count, stream_sequence(stream_id) + 1);
            (void) queue_stop_sending_frame(stream_id, created.error_code);
            if (is_bidirectional_stream(stream_id)) {
                (void) queue_reset_stream_frame(stream_id, created.error_code, 0);
            }
            on_peer_stream_retired(stream_id);
            dispatch_capacity_change();
            return {};
        }

        case QuicPeerStreamResult::Action::Accept: {
            if (created.stream == nullptr) {
                return std::unexpected(common::IoErr::NoMem);
            }
            if (created.stream->attached_to_connection() || created.stream->stream_id_assigned()) {
                return std::unexpected(common::IoErr::Invalid);
            }
            FIBER_ASSERT(streams_.size() == expected_size);
            FIBER_ASSERT(streams_.bucket_count() == expected_buckets);
            (void) expected_size;
            (void) expected_buckets;

            const std::size_t stream_buffer_limit =
                    static_cast<std::size_t>(local_transport_.initial_max_stream_data_bidi_local);
            QuicStreamRecvQueue::Options recv_options{
                    .buffer_limit = stream_buffer_limit,
                    .low_water = stream_recv_low_water_,
                    .max_stream_data = stream_buffer_limit,
                    .storage_budget = &recv_storage_budget_,
            };
            QuicStream &stream = *created.stream;
            stream.assign_conn_ctx(*this, stream_id, recv_options, /*local_initiated=*/false);
            streams_.commit_insert_slot(*slot, stream);

            PeerStreamLimitWindow &window = peer_stream_window(stream_type(stream_id));
            window.opened_count = std::max(window.opened_count, stream_sequence(stream_id) + 1);
            dispatch_capacity_change();
            return {};
        }
    }
    return std::unexpected(common::IoErr::Invalid);
}

common::IoResult<QuicStream *> QuicConnection::get_or_create_peer_stream(std::uint64_t stream_id) noexcept {
    if (!accepting_new_streams()) {
        return std::unexpected(common::IoErr::Canceled);
    }
    if (QuicStream *stream = streams_.find(stream_id)) {
        return stream;
    }
    if (!can_accept_peer_stream(stream_id)) {
        return std::unexpected(common::IoErr::Busy);
    }
    if (ops_.create_peer_stream == nullptr) {
        return std::unexpected(common::IoErr::NotSupported);
    }

    const QuicStreamType type = stream_type(stream_id);
    PeerStreamLimitWindow &window = peer_stream_window(type);
    const std::uint64_t from_seq = window.opened_count;

    // RFC 9000 §2.1 / §4.6: a stream ID used out of order opens all
    // lower-numbered streams of that type. Create each intermediate stream in
    // ascending order, advancing opened_count per attached/rejected stream so a
    // mid-loop failure (e.g. OOM or a connection close inside
    // create_peer_stream) never leaks uncreated stream IDs into opened_count.
    const std::uint64_t target_seq = stream_sequence(stream_id);
    const std::uint64_t type_bits = stream_id & 3ULL;
    const std::uint64_t lower = from_seq < target_seq ? from_seq : target_seq;
    for (std::uint64_t seq = lower; seq <= target_seq; ++seq) {
        if (!accepting_new_streams()) {
            return std::unexpected(common::IoErr::Canceled);
        }
        const std::uint64_t id = (seq << 2) | type_bits;
        if (streams_.find(id) != nullptr) {
            window.opened_count = std::max(window.opened_count, seq + 1);
            continue;
        }
        auto created = create_peer_stream(id);
        if (!created) {
            return std::unexpected(created.error());
        }
    }

    // Look the target up again: the application may have rejected it via
    // QuicPeerStreamResult::reject(). nullptr means the stream is already gone.
    return streams_.find(stream_id);
}

common::IoResult<void> QuicConnection::recv_stream_frame(const QuicStreamFrame &frame, mem::IoBuf data) noexcept {
    // RFC 9000 §4.1: STREAM data is sent by the stream sender. On a
    // unidirectional stream the local side initiated, the local side is the
    // sender and the peer is the receiver, so the peer MUST NOT send STREAM
    // data on it. nginx closes with STREAM_STATE_ERROR at the top of
    // ngx_quic_handle_stream_frame.
    if (is_local_stream(frame.stream_id) && is_unidirectional_stream(frame.stream_id)) {
        close(QuicErrorCode::StreamStateError, static_cast<std::uint64_t>(QuicFrameType::Stream));
        return std::unexpected(common::IoErr::Busy);
    }

    QuicStream *stream = find_stream(frame.stream_id);
    if (stream == nullptr) {
        if (is_gone_peer_stream(frame.stream_id)) {
            return {};
        }

        // RFC 9000 §4.6: a stream ID at or beyond the advertised max_streams is a
        // STREAM_LIMIT_ERROR. The concurrent-active-stream window is a separate,
        // non-fatal gate handled by get_or_create_peer_stream (returns Busy) and is
        // NOT closed here.
        if (peer_stream_exceeds_advertised_limit(frame.stream_id)) {
            close(QuicErrorCode::StreamLimitError, static_cast<std::uint64_t>(QuicFrameType::Stream));
            return std::unexpected(common::IoErr::Busy);
        }

        auto created = get_or_create_peer_stream(frame.stream_id);
        if (!created) {
            return std::unexpected(created.error());
        }
        if (*created == nullptr) {
            return {}; // rejected at attach: drop the data like any gone stream's
        }
        stream = *created;
    }

    const std::size_t data_len = data.readable();
    if (frame.offset > std::numeric_limits<std::uint64_t>::max() - data_len) {
        return std::unexpected(common::IoErr::Invalid);
    }
    const std::uint64_t old_end = stream->recv_queue_.received_end_offset();
    const std::uint64_t frame_end = frame.offset + data_len;
    const std::uint64_t pending_delta = frame_end > old_end ? frame_end - old_end : 0;

    // Connection-level flow control (max_data). nginx's ngx_quic_control_flow
    // closes with FLOW_CONTROL_ERROR when qc->streams.recv_last exceeds
    // recv_max_data.
    auto allowed = check_recv_data_delta(pending_delta);
    if (!allowed) {
        close(QuicErrorCode::FlowControlError, static_cast<std::uint64_t>(QuicFrameType::Stream));
        return std::unexpected(allowed.error());
    }

    // Per-stream flow control (max_stream_data). nginx gates this on
    // recv_state == RECV (final size not yet known); once the final size is
    // known, data beyond it is a FINAL_SIZE_ERROR, handled below.
    if (!stream->has_final_size() && frame_end > stream->recv_queue_.max_stream_data()) {
        close(QuicErrorCode::FlowControlError, static_cast<std::uint64_t>(QuicFrameType::Stream));
        return std::unexpected(common::IoErr::MessageTooLarge);
    }

    // FINAL_SIZE_ERROR: data extends beyond an already-known final size
    // (set by a prior FIN or RESET_STREAM).
    if (stream->has_final_size() && frame_end > stream->final_size()) {
        close(QuicErrorCode::FinalSizeError, static_cast<std::uint64_t>(QuicFrameType::Stream));
        return std::unexpected(common::IoErr::Invalid);
    }

    if (frame.fin) {
        // FIN final size conflicts with a previously-known final size.
        if (stream->has_final_size() && stream->final_size() != frame_end) {
            close(QuicErrorCode::FinalSizeError, static_cast<std::uint64_t>(QuicFrameType::Stream));
            return std::unexpected(common::IoErr::Invalid);
        }
        // FIN final size is smaller than data already received on the stream
        // (recv_last > last in nginx).
        if (stream->recv_queue_.received_end_offset() > frame_end) {
            close(QuicErrorCode::FinalSizeError, static_cast<std::uint64_t>(QuicFrameType::Stream));
            return std::unexpected(common::IoErr::Invalid);
        }
    }

    QuicStream::DispatchGuard guard(*stream);
    auto received = stream->on_stream_data_recv(std::move(data), frame.offset, frame.fin);
    if (!received) {
        // Per-stream flow control and final-size checks already ran above, so
        // MessageTooLarge here means the stream reassembler hit its hard
        // active-extent or buffer cap after coalescing adjacent runs. Closing
        // with INTERNAL_ERROR prevents silently dropping packets without an
        // ACK and permanently stalling the stream.
        if (received.error() == common::IoErr::MessageTooLarge && !terminal_closing()) {
            close(QuicErrorCode::InternalError, static_cast<std::uint64_t>(QuicFrameType::Stream));
        }
        return std::unexpected(received.error());
    }
    commit_recv_data_delta(*received);
    if (stream->recv_queue_.stop_sending() || stream->recv_queue_.reset_received()) {
        stream->sync_conn_recv_data_consumed(stream->recv_queue_.received_end_offset());
    } else {
        stream->notify_readable();
    }
    try_release_stream(*stream);
    return {};
}

common::IoResult<void> QuicConnection::recv_reset_stream_frame(const QuicResetStreamFrame &frame) noexcept {
    // RFC 9000 §4.1: RESET_STREAM is sent by the stream sender. On a
    // unidirectional stream the local side initiated, the peer is the receiver
    // and MUST NOT reset it → STREAM_STATE_ERROR (nginx
    // ngx_quic_handle_reset_stream_frame).
    if (is_local_stream(frame.id) && is_unidirectional_stream(frame.id)) {
        close(QuicErrorCode::StreamStateError, static_cast<std::uint64_t>(QuicFrameType::ResetStream));
        return std::unexpected(common::IoErr::Busy);
    }

    QuicStream *stream = find_stream(frame.id);
    if (stream == nullptr) {
        if (is_gone_peer_stream(frame.id)) {
            return {};
        }

        if (peer_stream_exceeds_advertised_limit(frame.id)) {
            close(QuicErrorCode::StreamLimitError, static_cast<std::uint64_t>(QuicFrameType::ResetStream));
            return std::unexpected(common::IoErr::Busy);
        }

        auto created = get_or_create_peer_stream(frame.id);
        if (!created) {
            return std::unexpected(created.error());
        }
        if (*created == nullptr) {
            return {}; // rejected at attach: a gone stream
        }
        stream = *created;
    }

    const std::uint64_t old_end = stream->recv_queue_.received_end_offset();
    // FINAL_SIZE_ERROR: reset final size is smaller than data already received
    // (recv_last > final_size in nginx). Checked before the connection-flow
    // delta to avoid underflow in the subtraction below.
    if (frame.final_size < old_end) {
        close(QuicErrorCode::FinalSizeError, static_cast<std::uint64_t>(QuicFrameType::ResetStream));
        return std::unexpected(common::IoErr::Invalid);
    }
    // Connection-level flow control (max_data).
    auto allowed = check_recv_data_delta(frame.final_size - old_end);
    if (!allowed) {
        close(QuicErrorCode::FlowControlError, static_cast<std::uint64_t>(QuicFrameType::ResetStream));
        return std::unexpected(allowed.error());
    }
    // RFC 9000 §4.1 & §4.5: final_size is the flow-control credit consumed by
    // the stream. Exceeding the advertised per-stream max_stream_data before
    // the final size is established is a FLOW_CONTROL_ERROR.
    if (!stream->has_final_size() && frame.final_size > stream->recv_queue_.max_stream_data()) {
        close(QuicErrorCode::FlowControlError, static_cast<std::uint64_t>(QuicFrameType::ResetStream));
        return std::unexpected(common::IoErr::MessageTooLarge);
    }
    // FINAL_SIZE_ERROR: reset final size conflicts with a previously-known
    // final size (recv_final_size != final_size in nginx).
    if (stream->has_final_size() && stream->final_size() != frame.final_size) {
        close(QuicErrorCode::FinalSizeError, static_cast<std::uint64_t>(QuicFrameType::ResetStream));
        return std::unexpected(common::IoErr::Invalid);
    }

    QuicStream::DispatchGuard guard(*stream);
    auto reset = stream->on_remote_reset(frame.error_code, frame.final_size);
    if (!reset) {
        return std::unexpected(reset.error());
    }
    commit_recv_data_delta(*reset);
    stream->sync_conn_recv_data_consumed(stream->recv_queue_.received_end_offset());
    stream->notify_readable(common::IoErr::ConnReset);
    try_release_stream(*stream);
    return {};
}

common::IoResult<void> QuicConnection::recv_stop_sending_frame(const QuicStopSendingFrame &frame) noexcept {
    // RFC 9000 §4.1: STOP_SENDING is sent by the stream receiver. On a
    // peer-initiated unidirectional stream the peer is the sender (the local
    // side is the receiver), so the peer MUST NOT send STOP_SENDING on it →
    // STREAM_STATE_ERROR (nginx ngx_quic_handle_stop_sending_frame).
    if (is_peer_stream(frame.id) && is_unidirectional_stream(frame.id)) {
        close(QuicErrorCode::StreamStateError, static_cast<std::uint64_t>(QuicFrameType::StopSending));
        return std::unexpected(common::IoErr::Busy);
    }
    QuicStream *stream = find_stream(frame.id);
    if (stream == nullptr) {
        if (is_local_stream(frame.id)) {
            const std::uint64_t next = stream_type(frame.id) == QuicStreamType::Bidirectional
                                               ? next_local_bidi_stream_id_
                                               : next_local_uni_stream_id_;
            if (stream_sequence(frame.id) < stream_sequence(next)) {
                return {};
            }
            close(QuicErrorCode::StreamStateError, static_cast<std::uint64_t>(QuicFrameType::StopSending));
            return std::unexpected(common::IoErr::Busy);
        }
        if (is_gone_peer_stream(frame.id)) {
            return {};
        }
        if (peer_stream_exceeds_advertised_limit(frame.id)) {
            close(QuicErrorCode::StreamLimitError, static_cast<std::uint64_t>(QuicFrameType::StopSending));
            return std::unexpected(common::IoErr::Busy);
        }
        auto created = get_or_create_peer_stream(frame.id);
        if (!created) {
            return std::unexpected(created.error());
        }
        if (*created == nullptr) {
            return {}; // rejected at attach: a gone stream
        }
        stream = *created;
    }
    QuicStream::DispatchGuard guard(*stream);
    auto stopped = stream->on_remote_stop_sending(frame.error_code);
    if (!stopped) {
        return std::unexpected(stopped.error());
    }
    try_release_stream(*stream);
    return {};
}

common::IoResult<void> QuicConnection::recv_max_stream_data_frame(const QuicMaxStreamDataFrame &frame) noexcept {
    // RFC 9000 §4.1: MAX_STREAM_DATA is sent by the stream receiver. On a
    // peer-initiated unidirectional stream the peer is the sender, so it MUST
    // NOT raise the local receive window → STREAM_STATE_ERROR (nginx
    // ngx_quic_handle_max_stream_data_frame).
    if (is_peer_stream(frame.id) && is_unidirectional_stream(frame.id)) {
        close(QuicErrorCode::StreamStateError, static_cast<std::uint64_t>(QuicFrameType::MaxStreamData));
        return std::unexpected(common::IoErr::Busy);
    }
    QuicStream *stream = find_stream(frame.id);
    if (stream == nullptr) {
        if (is_local_stream(frame.id)) {
            const std::uint64_t next = stream_type(frame.id) == QuicStreamType::Bidirectional
                                               ? next_local_bidi_stream_id_
                                               : next_local_uni_stream_id_;
            if (stream_sequence(frame.id) < stream_sequence(next)) {
                return {};
            }
            close(QuicErrorCode::StreamStateError, static_cast<std::uint64_t>(QuicFrameType::MaxStreamData));
            return std::unexpected(common::IoErr::Busy);
        }
        if (is_gone_peer_stream(frame.id)) {
            return {};
        }
        if (peer_stream_exceeds_advertised_limit(frame.id)) {
            close(QuicErrorCode::StreamLimitError, static_cast<std::uint64_t>(QuicFrameType::MaxStreamData));
            return std::unexpected(common::IoErr::Busy);
        }
        auto created = get_or_create_peer_stream(frame.id);
        if (!created) {
            return std::unexpected(created.error());
        }
        if (*created == nullptr) {
            return {}; // rejected at attach: a gone stream
        }
        stream = *created;
    }
    stream->on_max_stream_data(frame.limit);
    return {};
}

common::IoResult<void>
QuicConnection::recv_stream_data_blocked_frame(const QuicStreamDataBlockedFrame &frame) noexcept {
    // RFC 9000 §4.1: STREAM_DATA_BLOCKED is sent by the stream sender. On a
    // unidirectional stream the local side initiated, the peer is the receiver
    // and MUST NOT send it -> STREAM_STATE_ERROR (nginx
    // ngx_quic_handle_stream_data_blocked_frame).
    if (is_local_stream(frame.id) && is_unidirectional_stream(frame.id)) {
        close(QuicErrorCode::StreamStateError, static_cast<std::uint64_t>(QuicFrameType::StreamDataBlocked));
        return std::unexpected(common::IoErr::Busy);
    }
    if (find_stream(frame.id) != nullptr) {
        return {};
    }
    if (is_local_stream(frame.id)) {
        if (stream_sequence(frame.id) < stream_sequence(next_local_bidi_stream_id_)) {
            return {};
        }
        close(QuicErrorCode::StreamStateError, static_cast<std::uint64_t>(QuicFrameType::StreamDataBlocked));
        return std::unexpected(common::IoErr::Busy);
    }
    if (is_gone_peer_stream(frame.id)) {
        return {};
    }
    if (peer_stream_exceeds_advertised_limit(frame.id)) {
        close(QuicErrorCode::StreamLimitError, static_cast<std::uint64_t>(QuicFrameType::StreamDataBlocked));
        return std::unexpected(common::IoErr::Busy);
    }
    auto created = get_or_create_peer_stream(frame.id);
    if (!created) {
        return std::unexpected(created.error());
    }
    return {};
}

common::IoResult<void> QuicConnection::recv_max_streams_frame(const QuicMaxStreamsFrame &frame) noexcept {
    if (frame.limit > kQuicMaxStreamLimit) {
        // RFC 9000 §19.11: a value greater than 2^60 MUST trigger a connection
        // error of type FRAME_ENCODING_ERROR or STREAM_LIMIT_ERROR. The frame
        // decoder rejects this on wire packets; enforce defensively here too.
        const QuicFrameType frame_type =
                frame.bidirectional ? QuicFrameType::MaxStreamsBidi : QuicFrameType::MaxStreamsUni;
        close(QuicErrorCode::FrameEncodingError, static_cast<std::uint64_t>(frame_type));
        return std::unexpected(common::IoErr::Invalid);
    }

    const QuicStreamType type = frame.bidirectional ? QuicStreamType::Bidirectional : QuicStreamType::Unidirectional;
    std::uint64_t &limit = frame.bidirectional ? max_local_bidi_streams_ : max_local_uni_streams_;
    if (frame.limit <= limit) {
        return {};
    }

    limit = frame.limit;
    LocalStreamBlockedState &blocked = local_stream_blocked_state(type);
    blocked.reported = false;
    blocked.last_limit = 0;
    dispatch_capacity_change();
    return {};
}

common::IoResult<void> QuicConnection::recv_max_data_frame(const QuicMaxDataFrame &frame) noexcept {
    if (frame.max_data > peer_max_data_) {
        peer_max_data_ = frame.max_data;
        notify_peer_data_waiters();
    }
    return {};
}

common::IoResult<void> QuicConnection::recv_streams_blocked_frame(const QuicStreamsBlockedFrame &frame) noexcept {
    if (frame.limit > kQuicMaxStreamLimit) {
        // RFC 9000 §19.14: a value greater than 2^60 MUST trigger a connection
        // error of type FRAME_ENCODING_ERROR or STREAM_LIMIT_ERROR.
        const QuicFrameType frame_type =
                frame.bidirectional ? QuicFrameType::StreamsBlockedBidi : QuicFrameType::StreamsBlockedUni;
        close(QuicErrorCode::FrameEncodingError, static_cast<std::uint64_t>(frame_type));
        return std::unexpected(common::IoErr::Invalid);
    }
    return {};
}

common::IoResult<void> QuicConnection::set_app_ops(void *owner, const Ops &ops) noexcept {
    if (active_stream_count() != 0) {
        return std::unexpected(common::IoErr::Busy);
    }
    owner_ = owner;
    ops_ = ops;
    return {};
}

bool QuicConnection::is_local_stream(std::uint64_t stream_id) const noexcept {
    return (stream_id & kStreamInitiatorMask) == local_initiator_bit();
}

bool QuicConnection::is_bidirectional_stream(std::uint64_t stream_id) noexcept {
    return (stream_id & kStreamTypeMask) == 0;
}

bool QuicConnection::is_unidirectional_stream(std::uint64_t stream_id) noexcept {
    return !is_bidirectional_stream(stream_id);
}

QuicStreamType QuicConnection::stream_type(std::uint64_t stream_id) noexcept {
    return is_bidirectional_stream(stream_id) ? QuicStreamType::Bidirectional : QuicStreamType::Unidirectional;
}

QuicPacketNumberSpace *QuicConnection::find_packet_number_space(QuicEncryptionLevel level) noexcept {
    switch (level) {
        case QuicEncryptionLevel::Initial:
            return (handshake_ != nullptr && !initial_discarded_) ? &handshake_->initial_space : nullptr;
        case QuicEncryptionLevel::Handshake:
            return (handshake_ != nullptr && !handshake_discarded_) ? &handshake_->handshake_space : nullptr;
        case QuicEncryptionLevel::EarlyData:
        case QuicEncryptionLevel::Application:
            return &application_space_;
    }
    return &application_space_;
}

const QuicPacketNumberSpace *QuicConnection::find_packet_number_space(QuicEncryptionLevel level) const noexcept {
    switch (level) {
        case QuicEncryptionLevel::Initial:
            return (handshake_ != nullptr && !initial_discarded_) ? &handshake_->initial_space : nullptr;
        case QuicEncryptionLevel::Handshake:
            return (handshake_ != nullptr && !handshake_discarded_) ? &handshake_->handshake_space : nullptr;
        case QuicEncryptionLevel::EarlyData:
        case QuicEncryptionLevel::Application:
            return &application_space_;
    }
    return &application_space_;
}

common::IoResult<QuicPacketNumberSpace *>
QuicConnection::ensure_packet_number_space(QuicEncryptionLevel level) noexcept {
    if (level == QuicEncryptionLevel::Application || level == QuicEncryptionLevel::EarlyData) {
        return &application_space_;
    }
    if (level == QuicEncryptionLevel::Initial && initial_discarded_) {
        return std::unexpected(common::IoErr::NotFound);
    }
    if (level == QuicEncryptionLevel::Handshake && handshake_discarded_) {
        return std::unexpected(common::IoErr::NotFound);
    }
    auto hs = ensure_handshake_state();
    if (!hs) {
        return std::unexpected(hs.error());
    }
    return level == QuicEncryptionLevel::Initial ? &(*hs)->initial_space : &(*hs)->handshake_space;
}

QuicPacketProtectionKeyView QuicConnection::packet_keys(QuicEncryptionLevel level, bool write_keys) noexcept {
    if (level == QuicEncryptionLevel::Application) {
        return write_keys ? app_crypto_.write() : app_crypto_.read();
    }
    if (handshake_ == nullptr) {
        return {};
    }
    return quic_handshake_packet_keys(handshake_->crypto, level, write_keys);
}

QuicPacketProtectionKeyView QuicConnection::select_initial_read_keys(std::uint32_t packet_version) noexcept {
    if (handshake_ == nullptr) {
        return {};
    }
    return handshake_->crypto.select_initial_read(packet_version);
}

common::IoResult<void> QuicConnection::install_encryption_secret(QuicEncryptionLevel level, bool write_secret,
                                                                 QuicCryptoSuite suite, const std::uint8_t *secret,
                                                                 std::size_t secret_len) noexcept {
    if (level == QuicEncryptionLevel::Initial) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (level == QuicEncryptionLevel::Application) {
        return quic_set_application_secret(app_crypto_, write_secret, suite, secret, secret_len, version_spec());
    }
    auto hs = ensure_handshake_state();
    if (!hs) {
        return std::unexpected(hs.error());
    }
    return quic_set_handshake_secret((*hs)->crypto, level, write_secret, suite, secret, secret_len, version_spec());
}

void QuicConnection::discard_encryption_level(QuicEncryptionLevel level) noexcept {
    if (level == QuicEncryptionLevel::Application) {
        app_crypto_.reset();
        return;
    }
    if (level == QuicEncryptionLevel::Initial) {
        initial_discarded_ = true;
    }
    if (handshake_ == nullptr) {
        return;
    }
    if (level == QuicEncryptionLevel::Initial) {
        handshake_->initial_token = {};
    }
    handshake_->crypto.discard_level(level);
}

void QuicConnection::mark_packet_number_space_discarded(QuicEncryptionLevel level) noexcept {
    if (level == QuicEncryptionLevel::Initial) {
        initial_discarded_ = true;
        if (handshake_ != nullptr) {
            handshake_->initial_token = {};
        }
    } else if (level == QuicEncryptionLevel::Handshake) {
        handshake_discarded_ = true;
        if (handshake_ != nullptr) {
            handshake_->handshake_discarded = true;
        }
    }
}

void QuicConnection::maybe_release_handshake_state() noexcept {
    if (handshake_ != nullptr && initial_discarded_ && handshake_discarded_ && handshake_->crypto.empty()) {
        release_handshake_state_immediately();
    }
}

const QuicVersionSpec &QuicConnection::version_spec() const noexcept {
    const QuicVersionSpec *spec = quic_version_spec(version_);
    FIBER_ASSERT(spec != nullptr);
    return *spec;
}

common::IoResult<void> QuicConnection::transition_version(std::uint32_t target) noexcept {
    if (version_transitioned_ || target == version_ || quic_version_spec(target) == nullptr) {
        return std::unexpected(common::IoErr::Invalid);
    }
    // A peer-driven target must lie inside the set we advertised.
    if (version_preference_count_ > 0) {
        bool offered = false;
        for (std::size_t i = 0; i < version_preference_count_; ++i) {
            offered = offered || version_preference_[i] == target;
        }
        if (!offered) {
            return std::unexpected(common::IoErr::Invalid);
        }
    }
    // The Initial phase: a server connection is still Init when the client's
    // first flight arrives (Handshaking is published later in its flow); a
    // client is Handshaking from start_handshake on.
    FIBER_ASSERT(state_ == QuicConnectionState::Init || state_ == QuicConnectionState::Handshaking);
    auto hs = ensure_handshake_state();
    if (!hs) {
        return std::unexpected(hs.error());
    }
    // RFC 9001 §5.2: Initial secrets derive from the client's ORIGINAL DCID
    // and are Retry-invariant — both roles, both epochs, the same CID.
    const QuicConnectionId &derivation_cid = original_destination_connection_id_;
    auto stashed = (*hs)->crypto.install_legacy_initial(role_, derivation_cid, version_spec());
    if (!stashed) {
        return std::unexpected(stashed.error());
    }
    version_ = target;
    auto rekeyed = reinit_initial_crypto(derivation_cid);
    if (!rekeyed) {
        return std::unexpected(rekeyed.error());
    }
    version_transitioned_ = true;
    if (role_ == QuicConnectionRole::Server) {
        tls_.on_version_transition();
    } else {
        // RFC 9369 §4.1: the client MUST NOT send 0-RTT in the negotiated
        // version. Dropping the early keys stops the send path (pending
        // frames are discarded there); the server's 0-RTT rejection makes
        // the application retransmit at 1-RTT.
#if FIBER_ENABLE_QLOG
        const bool had_early = early_write_ready();
#endif
        discard_encryption_level(QuicEncryptionLevel::EarlyData);
#if FIBER_ENABLE_QLOG
        if (had_early && qlog_ != nullptr) {
            (void) qlog_->emit_key_discarded(loop_.now(), QuicQlogKeyType::Client0RttSecret, 0,
                                             QuicQlogKeyTrigger::Tls);
        }
#endif
    }
#if FIBER_ENABLE_QLOG
    if (qlog_ != nullptr) {
        (void) qlog_->emit_version_information(loop_.now(), target,
                                               role_ == QuicConnectionRole::Client ? version_preference()
                                                                                   : std::span<const std::uint32_t>{},
                                               role_ == QuicConnectionRole::Server ? endpoint_.supported_versions()
                                                                                   : std::span<const std::uint32_t>{});
    }
#endif
    return {};
}

std::span<const std::uint32_t> QuicConnection::version_preference() const noexcept {
    if (version_preference_count_ == 0) {
        return {};
    }
    FIBER_ASSERT(version_preference_count_ <= version_preference_.size());
    return {version_preference_.data(), version_preference_count_};
}

common::IoResult<void> QuicConnection::init_initial_crypto(const QuicConnectionId &original_dcid) noexcept {
    if (initial_discarded_) {
        return std::unexpected(common::IoErr::NotFound);
    }
    auto hs = ensure_handshake_state();
    if (!hs) {
        return std::unexpected(hs.error());
    }
    auto res = quic_init_initial_crypto((*hs)->crypto, role_, original_dcid, version_spec());
#if FIBER_ENABLE_QLOG
    if (res && qlog_ != nullptr) {
        const auto now = loop_.now();
        (void) qlog_->emit_key_updated(now, QuicQlogKeyType::ClientInitialSecret, 0, QuicQlogKeyTrigger::Tls);
        (void) qlog_->emit_key_updated(now, QuicQlogKeyType::ServerInitialSecret, 0, QuicQlogKeyTrigger::Tls);
    }
#endif
    return res;
}

common::IoResult<void> QuicConnection::install_preverified_initial_crypto(
        const std::array<std::uint8_t, kQuicInitialSecretLength> &initial_secret,
        QuicProtectionKeySlot &&initial_read_keys) noexcept {
    if (initial_discarded_ || role_ != QuicConnectionRole::Server || !initial_read_keys.view().ready()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    auto hs = ensure_handshake_state();
    if (!hs) {
        return std::unexpected(hs.error());
    }
    QuicHandshakeCrypto &crypto = (*hs)->crypto;
    crypto.reset();
    crypto.initial_read = std::move(initial_read_keys);
    auto derived = quic_derive_initial_key_from_secret(version_spec(), initial_secret, /*server_secret=*/true,
                                                       crypto.initial_write);
    if (!derived) {
        crypto.reset_initial_keys();
        return std::unexpected(derived.error());
    }
#if FIBER_ENABLE_QLOG
    if (qlog_ != nullptr) {
        const auto now = loop_.now();
        (void) qlog_->emit_key_updated(now, QuicQlogKeyType::ClientInitialSecret, 0, QuicQlogKeyTrigger::Tls);
        (void) qlog_->emit_key_updated(now, QuicQlogKeyType::ServerInitialSecret, 0, QuicQlogKeyTrigger::Tls);
    }
#endif
    return {};
}

common::IoResult<void> QuicConnection::reinit_initial_crypto(const QuicConnectionId &destination_cid) noexcept {
    if (initial_discarded_) {
        return std::unexpected(common::IoErr::NotFound);
    }
    auto hs = ensure_handshake_state();
    if (!hs) {
        return std::unexpected(hs.error());
    }
    auto res = quic_reinit_initial_crypto((*hs)->crypto, role_, destination_cid, version_spec());
#if FIBER_ENABLE_QLOG
    if (res && qlog_ != nullptr) {
        const auto now = loop_.now();
        (void) qlog_->emit_key_updated(now, QuicQlogKeyType::ClientInitialSecret, 0, QuicQlogKeyTrigger::Tls);
        (void) qlog_->emit_key_updated(now, QuicQlogKeyType::ServerInitialSecret, 0, QuicQlogKeyTrigger::Tls);
    }
#endif
    return res;
}

common::IoResult<void> QuicConnection::set_initial_token(const std::uint8_t *token, std::size_t token_len) noexcept {
    constexpr std::size_t kMaxInitialTokenLength = static_cast<const std::size_t>(16 * 1024);
    if ((token == nullptr && token_len != 0) || token_len > kMaxInitialTokenLength) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (token_len == 0) {
        if (handshake_ != nullptr) {
            handshake_->initial_token = {};
        }
        return {};
    }
    auto hs = ensure_handshake_state();
    if (!hs) {
        return std::unexpected(hs.error());
    }
    mem::IoBuf owned = mem::IoBuf::allocate(token_len);
    if (!owned) {
        return std::unexpected(common::IoErr::NoMem);
    }
    std::memcpy(owned.writable_data(), token, token_len);
    owned.commit(token_len);
    (*hs)->initial_token.swap(owned);
    return {};
}

common::IoResult<void> QuicConnection::recv_new_token_frame(const QuicInputFrame &frame) noexcept {
    constexpr std::size_t kMaxNewTokenLength = static_cast<const std::size_t>(16 * 1024);
    if (role() != QuicConnectionRole::Client || frame.type != QuicFrameType::NewToken || frame.data.data == nullptr ||
        frame.data.len == 0 || frame.data.len > kMaxNewTokenLength) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (ops_.on_new_token != nullptr) {
        ops_.on_new_token(owner_, *this, frame.data.data, frame.data.len);
    }
    return {};
}

bool QuicConnection::on_new_tls_session(tls::TlsSessionState &&session) noexcept {
    return role() == QuicConnectionRole::Client && !session.empty() && ops_.on_new_tls_session != nullptr &&
           ops_.on_new_tls_session(owner_, *this, std::move(session));
}

void QuicConnection::reset_after_retry() noexcept {
    cancel_loss_detection_timer();
    pto_count_ = 0;
    loss_timer_mode_ = QuicLossTimerMode::None;

    if (QuicPacketNumberSpace *space = find_packet_number_space(QuicEncryptionLevel::Initial); space != nullptr) {
        QuicOutputFrameList retransmit{};
        QuicSentPacket pkt{};
        while (space->sent_packets.pop_front(pkt)) {
            while (QuicOutputFrame *frame = pkt.sidecar.pop_front()) {
                if (quic_output_frame_retransmittable_on_loss(frame->type)) {
                    frame->path = nullptr;
                    retransmit.push_back(*frame);
                } else {
                    space->release_frame(*frame);
                }
            }
        }
        space->sent_packets.clear_and_release();
        space->clear_pure_sent_acks();
        space->pending_frames.splice_front(retransmit);

        space->largest_acked_packet_number = kUnsetPacketNumber;
        space->send_ack = false;
        space->send_ack_count = 0;
        space->pending_ack = kUnsetPacketNumber;
        space->ecn_sent_counters = {};
        space->peer_ecn_counters = {};
        if (!space->ack_frame.hook.linked()) {
            space->ack_frame.reset();
        }
    }

    QuicPacketNumberSpace &application = application_space_;
    QuicOutputFrameList early_retransmit{};
    QuicSentPacketRing &app_ring = application.sent_packets;
    const std::uint32_t app_end = app_ring.tail_index();
    std::uint32_t pos = app_ring.head_index();
    while (static_cast<std::int32_t>(app_end - pos) > 0) {
        const std::uint32_t cur_head = app_ring.head_index();
        if (static_cast<std::int32_t>(pos - cur_head) < 0) {
            pos = cur_head;
            continue;
        }
        const std::uint32_t cur_tail = app_ring.tail_index();
        if (static_cast<std::int32_t>(cur_tail - pos) <= 0) {
            break;
        }
        const QuicSentPacket &slot = app_ring.at_abs(pos);
        if (!slot.is_live() || !slot.is_zero_rtt()) {
            ++pos;
            continue;
        }

        const QuicSentPacket pkt = slot;
        QuicSidecarFrameList sidecar = app_ring.retire_at(pos);
        if (pkt.has_stream()) {
            (void) on_stream_send_failed(pkt.stream_id, static_cast<std::size_t>(pkt.stream_offset), pkt.stream_length,
                                         pkt.stream_fin());
        }
        while (QuicOutputFrame *frame = sidecar.pop_front()) {
            if (frame->type == QuicFrameType::Stream) {
                (void) on_stream_send_failed(frame->u.stream.stream_id,
                                             static_cast<std::size_t>(frame->u.stream.offset), frame->u.stream.length,
                                             frame->u.stream.fin);
                application.release_frame(*frame);
            } else if (quic_output_frame_retransmittable_on_loss(frame->type)) {
                frame->path = nullptr;
                frame->zero_rtt = true;
                early_retransmit.push_back(*frame);
            } else {
                application.release_frame(*frame);
            }
        }
        ++pos;
    }
    application.pending_frames.splice_front(early_retransmit);
    app_ring.maybe_shrink();

    const QuicTime now = active_timer_loop() != nullptr ? quic_time_ms(loop_.now()) : QuicTime{0};
    quic_congestion_reset_for_path(congestion_, rtt_, now);
    recount_in_flight_after_reset();
    quic_pacer_reset(pacer_);
    cancel_pacing_timer();
}

common::IoResult<bool> QuicConnection::handle_retry(const QuicPacketHeader &packet,
                                                    const QuicReceivedDatagram &datagram) noexcept {
    constexpr std::size_t kMaxRetryTokenLength = static_cast<const std::size_t>(16 * 1024);
    if (role() != QuicConnectionRole::Client || state_ != QuicConnectionState::Handshaking || retry_processed_ ||
        has_authenticated_server_packet_ || packet.type != QuicPacketType::Retry || packet.version != version_ ||
        packet.scid.empty() || packet.token.len == 0 || packet.token.len > kMaxRetryTokenLength ||
        !connection_id_equal(packet.dcid, local_connection_id_)) {
        return false;
    }

    const QuicPath *path = active_path();
    if (path == nullptr || !socket_address_equal(path->remote, datagram.peer) ||
        (!path->local.ip().is_unspecified() && !socket_address_equal(path->local, datagram.local))) {
        return false;
    }

    auto valid_tag = quic_validate_retry_integrity_tag(version_spec(), original_destination_connection_id_,
                                                       packet.packet_data, packet.packet_len);
    // RFC 9000 §17.2.5.2: clients MUST discard Retry packets whose Retry
    // Integrity Tag cannot be validated (including oversized packets that
    // exceed the pseudo-packet validation buffer), rather than treating an
    // unauthenticated packet as a fatal connection error.
    if (!valid_tag || !*valid_tag) {
        return false;
    }

    mem::IoBuf token = mem::IoBuf::allocate(packet.token.len);
    if (!token) {
        return std::unexpected(common::IoErr::NoMem);
    }
    std::memcpy(token.writable_data(), packet.token.data, packet.token.len);
    token.commit(packet.token.len);

    auto reinitialized = reinit_initial_crypto(packet.scid);
    if (!reinitialized) {
        return std::unexpected(reinitialized.error());
    }

#if FIBER_ENABLE_QLOG
    const QuicConnectionId prev_remote_cid = remote_connection_id();
#endif
    FIBER_ASSERT(handshake_ != nullptr);
    handshake_->retry_source_connection_id = packet.scid;
    has_retry_source_connection_id_ = true;
    handshake_->current_initial_destination_connection_id = packet.scid;
    remote_cids_[0].cid = packet.scid;
    remote_cids_[0].sequence_number = 0;
    remote_cids_[0].in_use = true;
    remote_cids_[0].used = true;
    if (QuicPath *active = active_path(); active != nullptr) {
        active->remote_connection_id = packet.scid;
        active->remote_connection_id_sequence = 0;
    }
#if FIBER_ENABLE_QLOG
    if (qlog_ != nullptr) {
        (void) qlog_->emit_connection_id_updated(loop_.now(), false, &prev_remote_cid, &packet.scid, 0);
    }
#endif
    handshake_->initial_token.swap(token);
    retry_processed_ = true;
    reset_after_retry();
    schedule_send();
    return true;
}

bool QuicConnection::handle_version_negotiation(const QuicPacketHeader &packet) noexcept {
    if (role() != QuicConnectionRole::Client || state_ != QuicConnectionState::Handshaking ||
        has_authenticated_server_packet_ || packet.type != QuicPacketType::VersionNegotiation ||
        !connection_id_equal(packet.dcid, local_connection_id_) ||
        !connection_id_equal(packet.scid, original_destination_connection_id_) || packet.version_list.data == nullptr ||
        packet.version_list.len == 0 || packet.version_list.len % sizeof(std::uint32_t) != 0) {
        return false;
    }
    // RFC 9368 §4: a client that made this attempt based on a Version
    // Negotiation packet ignores every VN packet it receives from now on —
    // this connection's version is settled; further VNs are spoofable noise.
    if (version_negotiation_reacted_) {
        return false;
    }

    std::size_t entries = 0;
    for (std::size_t offset = 0; offset < packet.version_list.len; offset += sizeof(std::uint32_t)) {
        const std::uint8_t *version = packet.version_list.data + offset;
        const std::uint32_t value =
                (static_cast<std::uint32_t>(version[0]) << 24U) | (static_cast<std::uint32_t>(version[1]) << 16U) |
                (static_cast<std::uint32_t>(version[2]) << 8U) | static_cast<std::uint32_t>(version[3]);
        if (value == version_) {
            // RFC 9000 §6.2: a server listing the offered version would have
            // accepted it — this packet is not a genuine negotiation.
            return false;
        }
        if (entries < version_negotiation_list_.size()) {
            version_negotiation_list_[entries] = value;
        }
        ++entries;
    }
    // Longer lists than the stored prefix are truncated: only the
    // intersection with the client's preferences is ever consumed.
    version_negotiation_list_len_ = static_cast<std::uint8_t>(std::min(entries, version_negotiation_list_.size()));
#if FIBER_ENABLE_QLOG
    if (qlog_ != nullptr) {
        (void) qlog_->emit_version_information(loop_.now(), 0, version_preference(), version_negotiation_list());
    }
#endif

    fail_client_connect(common::IoErr::NotSupported);
    return true;
}

void QuicConnection::fail_client_connect(common::IoErr error) noexcept {
    if (role() != QuicConnectionRole::Client || terminal_closing()) {
        return;
    }
    connect_failure_ = error;
    close_info_ = QuicCloseInfo{
            .source = QuicCloseSource::Local,
            .frame_kind = QuicCloseFrameKind::Transport,
            .error_code = static_cast<std::uint64_t>(QuicErrorCode::NoError),
            .frame_type = 0,
    };
    enter_closed();
}

common::IoResult<void> QuicConnection::adopt_server_initial_source_connection_id(const QuicConnectionId &cid) noexcept {
    if (role_ != QuicConnectionRole::Client || cid.empty()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    auto hs = ensure_handshake_state();
    if (!hs) {
        return std::unexpected(hs.error());
    }
    if ((*hs)->has_server_initial_source_connection_id) {
        return connection_id_equal((*hs)->server_initial_source_connection_id, cid)
                       ? common::IoResult<void>{}
                       : std::unexpected(common::IoErr::Already);
    }

#if FIBER_ENABLE_QLOG
    const QuicConnectionId prev_remote_cid = remote_connection_id();
#endif
    (*hs)->server_initial_source_connection_id = cid;
    (*hs)->has_server_initial_source_connection_id = true;
    has_server_initial_source_connection_id_ = true;
    remote_cids_[0].cid = cid;
    remote_cids_[0].sequence_number = 0;
    remote_cids_[0].in_use = true;
    remote_cids_[0].used = true;
    if (QuicPath *path = active_path(); path != nullptr) {
        path->remote_connection_id = cid;
        path->remote_connection_id_sequence = 0;
    }
#if FIBER_ENABLE_QLOG
    if (qlog_ != nullptr && !connection_id_equal(prev_remote_cid, cid)) {
        (void) qlog_->emit_connection_id_updated(loop_.now(), false, &prev_remote_cid, &cid, 0);
    }
#endif
    return {};
}

common::IoResult<void> QuicConnection::ensure_server_tls() noexcept {
    if (tls_.initialized()) {
        return {};
    }
    if (server_tls_ == nullptr) {
        return {};
    }
    return tls_.init_server(*server_tls_);
}

common::IoResult<void> QuicConnection::apply_peer_transport_params(const QuicTransportParams &params) noexcept {
    if (peer_transport_.received) {
        return std::unexpected(common::IoErr::Already);
    }
    if (!params.has_initial_source_connection_id) {
        return std::unexpected(common::IoErr::Invalid);
    }
    const QuicConnectionId &expected_initial_source =
            role_ == QuicConnectionRole::Client ? server_initial_source_connection_id() : remote_connection_id();
    if ((role_ == QuicConnectionRole::Client && !has_server_initial_source_connection_id()) ||
        params.initial_source_connection_id.size() != expected_initial_source.size() ||
        (!params.initial_source_connection_id.empty() &&
         std::memcmp(params.initial_source_connection_id.data(), expected_initial_source.data(),
                     params.initial_source_connection_id.size()) != 0)) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (role_ == QuicConnectionRole::Server) {
        if (params.has_original_destination_connection_id || params.has_retry_source_connection_id ||
            params.has_stateless_reset_token) {
            return std::unexpected(common::IoErr::Invalid);
        }
    } else {
        if (!params.has_original_destination_connection_id ||
            !connection_id_equal(params.original_destination_connection_id, original_destination_connection_id_)) {
            return std::unexpected(common::IoErr::Invalid);
        }
        if (has_retry_source_connection_id_) {
            if (handshake_ == nullptr) {
                return std::unexpected(common::IoErr::NoMem);
            }
            if (!params.has_retry_source_connection_id ||
                !connection_id_equal(params.retry_source_connection_id, handshake_->retry_source_connection_id)) {
                return std::unexpected(common::IoErr::Invalid);
            }
        } else if (params.has_retry_source_connection_id) {
            return std::unexpected(common::IoErr::Invalid);
        }
    }
    if (params.max_udp_payload_size < kMinInitialDatagramSize || params.max_udp_payload_size > kQuicMaxUdpPayloadSize ||
        params.active_connection_id_limit < 2 || params.ack_delay_exponent > 20 || params.max_ack_delay >= 16384) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (params.initial_max_streams_bidi > kQuicMaxStreamLimit || params.initial_max_streams_uni > kQuicMaxStreamLimit) {
        return std::unexpected(common::IoErr::Invalid);
    }

    QuicTransportSettings applied{};
    applied.max_idle_timeout = std::chrono::milliseconds(params.max_idle_timeout);
    applied.max_udp_payload_size = static_cast<std::size_t>(params.max_udp_payload_size);
    applied.initial_max_data = params.initial_max_data;
    applied.initial_max_stream_data_bidi_local = params.initial_max_stream_data_bidi_local;
    applied.initial_max_stream_data_bidi_remote = params.initial_max_stream_data_bidi_remote;
    applied.initial_max_stream_data_uni = params.initial_max_stream_data_uni;
    applied.initial_max_streams_bidi = params.initial_max_streams_bidi;
    applied.initial_max_streams_uni = params.initial_max_streams_uni;
    applied.ack_delay_exponent = params.ack_delay_exponent;
    applied.max_ack_delay = std::chrono::milliseconds(params.max_ack_delay);
    applied.active_connection_id_limit = params.active_connection_id_limit;
    applied.disable_active_migration = params.disable_active_migration;

    peer_transport_.params = applied;
    peer_transport_.received = true;
#if FIBER_ENABLE_QLOG
    if (qlog_ != nullptr) {
        (void) qlog_->emit_parameters_set(loop_.now(), false, applied);
    }
#endif
    if (role_ == QuicConnectionRole::Client && params.has_stateless_reset_token) {
        install_remote_stateless_reset_token(remote_cids_[0], params.stateless_reset_token);
    }
    if (role_ == QuicConnectionRole::Client && params.has_preferred_address) {
        if (connection_id_equal(params.preferred_address.connection_id, remote_cids_[0].cid) ||
            remote_cids_[1].in_use) {
            return std::unexpected(common::IoErr::Invalid);
        }
        remote_cids_[1].cid = params.preferred_address.connection_id;
        remote_cids_[1].sequence_number = 1;
        remote_cids_[1].in_use = true;
        remote_cids_[1].used = false;
        install_remote_stateless_reset_token(remote_cids_[1], params.preferred_address.stateless_reset_token);
        largest_seen_remote_seq_ = std::max<std::uint64_t>(largest_seen_remote_seq_, 1);
#if FIBER_ENABLE_QLOG
        if (qlog_ != nullptr) {
            (void) qlog_->emit_connection_id_updated(loop_.now(), false, nullptr, &remote_cids_[1].cid, 1);
        }
#endif

        QuicPath *current = active_path();
        if (current != nullptr) {
            const net::SocketAddress *remote = nullptr;
            if (current->local.ip().is_v4() && params.preferred_address.ipv4.port() != 0 &&
                !params.preferred_address.ipv4.ip().is_unspecified()) {
                remote = &params.preferred_address.ipv4;
            } else if (current->local.ip().is_v6() && params.preferred_address.ipv6.port() != 0 &&
                       !params.preferred_address.ipv6.ip().is_unspecified()) {
                remote = &params.preferred_address.ipv6;
            }
            if (remote != nullptr) {
                QuicPath *preferred_path = path_manager_.create(
                        *remote, current->local, params.preferred_address.connection_id, QuicPathTag::Probe);
                if (preferred_path == nullptr) {
                    return std::unexpected(common::IoErr::NoMem);
                }
                preferred_path_seqnum_ = preferred_path->seqnum;
            }
        }
    }
    max_local_bidi_streams_ = params.initial_max_streams_bidi;
    max_local_uni_streams_ = params.initial_max_streams_uni;
    local_bidi_streams_blocked_ = {};
    local_uni_streams_blocked_ = {};
    streams_.for_each([this](QuicStream &stream) noexcept {
        const bool was_writable = stream.write_ready();
        stream.update_max_stream_data(initial_stream_send_limit(stream.stream_id()));
        if (!was_writable && stream.has_write_callback()) {
            wait_for_peer_data(stream);
        }
    });
    peer_max_data_ = params.initial_max_data;
    notify_peer_data_waiters();
    dispatch_capacity_change();
    const std::chrono::milliseconds peer_idle_timeout(params.max_idle_timeout);
    if (peer_idle_timeout.count() > 0 &&
        (local_transport_.max_idle_timeout.count() <= 0 || peer_idle_timeout < local_transport_.max_idle_timeout)) {
        local_transport_.max_idle_timeout = peer_idle_timeout;
    }
    if (QuicPath *path = active_path(); path != nullptr && path->validated) {
        const QuicTime now = active_timer_loop() != nullptr ? quic_time_ms(loop_.now()) : QuicTime{0};
        auto discovered = path_manager_.discover_path_mtu(*path, now);
        if (!discovered) {
            return std::unexpected(discovered.error());
        }
    }
    return {};
}

common::IoResult<void> QuicConnection::start_preferred_path_validation() noexcept {
    if (preferred_path_seqnum_ == kQuicNoPathSeqnum || !handshake_confirmed() || terminal_closing()) {
        return {};
    }
    for (QuicPath &path: path_manager_.paths()) {
        if (path.allocated && path.seqnum == preferred_path_seqnum_) {
            const QuicTime now = active_timer_loop() != nullptr ? quic_time_ms(loop_.now()) : QuicTime{0};
            return path_manager_.start_validation(path, now);
        }
    }
    return {};
}

common::IoResult<void> QuicConnection::on_path_validated(QuicPath &path, QuicTime now) noexcept {
    if (path.seqnum != preferred_path_seqnum_ || !path.validated || &path == active_path()) {
        return {};
    }
    if (!path_manager_.set_active(path)) {
        return std::unexpected(common::IoErr::Invalid);
    }
    preferred_path_seqnum_ = kQuicNoPathSeqnum;
    reset_congestion_for_path(now);
    return {};
}

common::IoResult<void> QuicConnection::on_early_data_accepted() noexcept {
    if (!early_data_attempted_) {
        return {};
    }
    if (!peer_transport_.received || handshake_ == nullptr) {
        return std::unexpected(common::IoErr::Invalid);
    }
    const QuicTransportSettings &remembered = handshake_->remembered_peer_transport;
    const QuicTransportSettings &current = peer_transport_.params;
    if (current.active_connection_id_limit < remembered.active_connection_id_limit ||
        current.initial_max_data < remembered.initial_max_data ||
        current.initial_max_stream_data_bidi_local < remembered.initial_max_stream_data_bidi_local ||
        current.initial_max_stream_data_bidi_remote < remembered.initial_max_stream_data_bidi_remote ||
        current.initial_max_stream_data_uni < remembered.initial_max_stream_data_uni ||
        current.initial_max_streams_bidi < remembered.initial_max_streams_bidi ||
        current.initial_max_streams_uni < remembered.initial_max_streams_uni) {
        return std::unexpected(common::IoErr::Invalid);
    }
    early_data_accepted_ = true;
    return {};
}

void QuicConnection::on_early_data_rejected() noexcept {
    if (!early_data_attempted_ || early_data_accepted_) {
        return;
    }

    QuicPacketNumberSpace &space = application_space_;
    QuicOutputFrame *frame = space.pending_frames.front();
    while (frame != nullptr) {
        QuicOutputFrame *next = space.pending_frames.next_of(*frame);
        if (frame->zero_rtt) {
            space.pending_frames.erase(*frame);
            if (frame->type == QuicFrameType::Stream) {
                if (QuicStream *stream = find_stream(frame->u.stream.stream_id); stream != nullptr) {
                    stream->stream_send_pending_ = false;
                }
            }
            space.release_frame(*frame);
        }
        frame = next;
    }

    QuicSentPacketRing &ring = space.sent_packets;
    const std::uint32_t end = ring.tail_index();
    std::uint32_t pos = ring.head_index();
    while (static_cast<std::int32_t>(end - pos) > 0) {
        const std::uint32_t cur_head = ring.head_index();
        if (static_cast<std::int32_t>(pos - cur_head) < 0) {
            pos = cur_head;
            continue;
        }
        const std::uint32_t cur_tail = ring.tail_index();
        if (static_cast<std::int32_t>(cur_tail - pos) <= 0) {
            break;
        }
        const QuicSentPacket &slot = ring.at_abs(pos);
        if (slot.is_live() && slot.is_zero_rtt()) {
            QuicSidecarFrameList sidecar = ring.retire_at(pos);
            space.release_sidecar(sidecar);
        }
        ++pos;
    }
    ring.maybe_shrink();

    bool retired_any = false;
    streams_.erase_if([](const QuicStream &stream) noexcept { return stream.created_during_early_data(); },
                      [this, &retired_any](QuicStream &stream) noexcept {
                          retired_any = true;
                          const std::uint64_t stream_id = stream.stream_id();
                          if (is_peer_stream(stream_id)) {
                              on_peer_stream_retired(stream_id);
                          }
                          stream.detach_from_connection();
                      });
    if (retired_any) {
        dispatch_capacity_change();
        maybe_finish_graceful_close();
    }

    if (handshake_ != nullptr) {
        next_local_bidi_stream_id_ = handshake_->early_next_local_bidi_stream_id;
        next_local_uni_stream_id_ = handshake_->early_next_local_uni_stream_id;
        peer_data_reserved_ = handshake_->early_peer_data_reserved;
    }
    discard_encryption_level(QuicEncryptionLevel::EarlyData);
    const QuicTime now = active_timer_loop() != nullptr ? quic_time_ms(loop_.now()) : QuicTime{0};
    quic_congestion_reset_for_path(congestion_, rtt_, now);
    recount_in_flight_after_reset();
    quic_pacer_reset(pacer_);
    if (ops_.on_early_data_rejected != nullptr) {
        ops_.on_early_data_rejected(owner_);
    }
}

common::IoResult<bool> QuicConnection::recv_retire_connection_id_frame(const QuicRetireConnectionIdFrame &frame,
                                                                       const QuicConnectionId &packet_dcid) noexcept {
    // Only an indexed connection holds endpoint-issued connection IDs.
    if (!attached_to_endpoint()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return endpoint_.retire_local_connection_id_and_resend(*this, frame.sequence_number, packet_dcid);
}

bool QuicConnection::should_retransmit_new_connection_id(std::uint64_t sequence_number) const noexcept {
    const QuicLocalConnectionIdSlot *slot = find_local_connection_id_slot(sequence_number);
    return slot != nullptr && slot->used && slot->advertised;
}

bool QuicConnection::has_active_local_connection_id(const QuicConnectionId &cid) const noexcept {
    for (const QuicLocalConnectionIdSlot &slot: local_cids_) {
        if (!slot.used) {
            continue;
        }
        if (connection_id_equal(slot.endpoint_index.cid_key, cid)) {
            return true;
        }
    }
    return false;
}

common::IoResult<void>
QuicConnection::stateless_reset_token_for(const QuicConnectionId &cid,
                                          std::uint8_t out[kStatelessResetTokenLength]) const noexcept {
    return endpoint_.create_stateless_reset_token(cid, out);
}

bool QuicConnection::detects_stateless_reset(const std::uint8_t *packet_data, std::size_t packet_len) const noexcept {
    // RFC 9000 §10.3 / §10.3.1: a stateless reset is a short-header datagram
    // whose final 16 bytes equal a stateless_reset_token the peer advertised via
    // NEW_CONNECTION_ID. It must be strictly longer than the token itself (there
    // is at least a header byte preceding the trailing token); this also keeps
    // the tail pointer below in bounds.
    if (packet_data == nullptr || packet_len <= kStatelessResetTokenLength) {
        return false;
    }
    const std::uint8_t *tail = packet_data + packet_len - kStatelessResetTokenLength;
    for (const QuicRemoteConnectionIdSlot &slot: remote_cids_) {
        if (!slot.in_use || !slot.has_stateless_reset_token) {
            continue;
        }
        // Constant-time compare (cf. nginx ngx_quic_handle_stateless_reset):
        // accumulate the XOR of every byte and match iff the aggregate is zero.
        // Do NOT short-circuit per-byte or use std::memcmp on the secret token.
        std::uint8_t diff = 0;
        for (std::size_t i = 0; i < kStatelessResetTokenLength; ++i) {
            diff |= static_cast<std::uint8_t>(tail[i] ^ slot.stateless_reset_token[i]);
        }
        if (diff == 0) {
            return true;
        }
    }
    return false;
}

std::size_t QuicConnection::active_local_connection_id_count() const noexcept {
    std::size_t count = 0;
    for (const QuicLocalConnectionIdSlot &slot: local_cids_) {
        if (slot.used) {
            ++count;
        }
    }
    return count;
}

std::size_t QuicConnection::local_connection_id_target() const noexcept {
    if (!peer_transport_.received) {
        return 1;
    }
    const std::uint64_t peer_limit = peer_transport_.params.active_connection_id_limit;
    const std::uint64_t capped =
            std::min<std::uint64_t>(peer_limit, static_cast<std::uint64_t>(kQuicLocalConnectionIdSlotCount));
    return static_cast<std::size_t>(capped);
}

QuicLocalConnectionIdSlot *QuicConnection::find_local_connection_id_slot(std::uint64_t sequence_number) noexcept {
    for (QuicLocalConnectionIdSlot &slot: local_cids_) {
        if (slot.used && slot.sequence_number == sequence_number) {
            return &slot;
        }
    }
    return nullptr;
}

const QuicLocalConnectionIdSlot *
QuicConnection::find_local_connection_id_slot(std::uint64_t sequence_number) const noexcept {
    for (const QuicLocalConnectionIdSlot &slot: local_cids_) {
        if (slot.used && slot.sequence_number == sequence_number) {
            return &slot;
        }
    }
    return nullptr;
}

QuicLocalConnectionIdSlot *QuicConnection::find_free_local_connection_id_slot() noexcept {
    for (QuicLocalConnectionIdSlot &slot: local_cids_) {
        if (!slot.used) {
            return &slot;
        }
    }
    return nullptr;
}

common::IoResult<void>
QuicConnection::queue_new_connection_id_frame(const QuicLocalConnectionIdSlot &slot,
                                              const std::uint8_t token[kStatelessResetTokenLength]) noexcept {
    if (!can_queue_frame()) {
        return {};
    }
    if (!slot.used || token == nullptr) {
        return std::unexpected(common::IoErr::Invalid);
    }

    const QuicConnectionId &cid = slot.endpoint_index.cid_key;
    if (cid.empty() || cid.size() > kMaxConnectionIdLength) {
        return std::unexpected(common::IoErr::Invalid);
    }

    QuicPacketNumberSpace &space = application_space_;
    QuicOutputFrame *frame = space.alloc_frame();
    if (frame == nullptr) {
        return std::unexpected(common::IoErr::NoMem);
    }

    frame->type = QuicFrameType::NewConnectionId;
    frame->u.new_connection_id = QuicNewConnectionIdFrame{
            .sequence_number = slot.sequence_number,
            .retire_prior_to = 0,
            .cid_len = static_cast<std::uint8_t>(cid.size()),
    };
    std::memcpy(frame->u.new_connection_id.cid, cid.data(), cid.size());
    std::memcpy(frame->u.new_connection_id.stateless_reset_token, token, kStatelessResetTokenLength);
    space.pending_frames.push_back(*frame);
    return {};
}

common::IoResult<void> QuicConnection::queue_retire_connection_id_frame(std::uint64_t sequence_number) noexcept {
    if (!can_queue_frame()) {
        return {};
    }
    QuicPacketNumberSpace &space = application_space_;
    QuicOutputFrame *frame = space.alloc_frame();
    if (frame == nullptr) {
        return std::unexpected(common::IoErr::NoMem);
    }

    frame->type = QuicFrameType::RetireConnectionId;
    frame->u.retire_connection_id.sequence_number = sequence_number;
    space.pending_frames.push_back(*frame);
    return {};
}

QuicRemoteConnectionIdSlot *QuicConnection::find_remote_connection_id_slot(std::uint64_t sequence_number) noexcept {
    for (QuicRemoteConnectionIdSlot &slot: remote_cids_) {
        if (slot.in_use && slot.sequence_number == sequence_number) {
            return &slot;
        }
    }
    return nullptr;
}

const QuicRemoteConnectionIdSlot *
QuicConnection::find_remote_connection_id_slot(std::uint64_t sequence_number) const noexcept {
    for (const QuicRemoteConnectionIdSlot &slot: remote_cids_) {
        if (slot.in_use && slot.sequence_number == sequence_number) {
            return &slot;
        }
    }
    return nullptr;
}

QuicRemoteConnectionIdSlot *QuicConnection::find_free_remote_connection_id_slot() noexcept {
    for (QuicRemoteConnectionIdSlot &slot: remote_cids_) {
        if (!slot.in_use) {
            return &slot;
        }
    }
    return nullptr;
}

void QuicConnection::install_remote_stateless_reset_token(
        QuicRemoteConnectionIdSlot &slot, const std::uint8_t token[kStatelessResetTokenLength]) noexcept {
    FIBER_ASSERT(token != nullptr);
    endpoint_.unregister_stateless_reset_token(slot);
    std::memcpy(slot.stateless_reset_token, token, kStatelessResetTokenLength);
    slot.has_stateless_reset_token = true;
    // Tokens of a not-yet-indexed connection are registered at attach time.
    if (attached_to_endpoint()) {
        endpoint_.register_stateless_reset_token(*this, slot);
    }
}

std::size_t QuicConnection::active_remote_connection_id_count() const noexcept {
    std::size_t count = 0;
    for (const QuicRemoteConnectionIdSlot &slot: remote_cids_) {
        if (slot.in_use) {
            ++count;
        }
    }
    return count;
}

bool QuicConnection::should_retransmit_retire_connection_id(std::uint64_t sequence_number) const noexcept {
    // Only retransmit a lost RETIRE_CONNECTION_ID when the CID it refers to is
    // no longer in our pool. If the slot is still in_use, the peer will (or
    // already did) re-issue it via NEW_CONNECTION_ID and we'll re-RETIRE.
    return find_remote_connection_id_slot(sequence_number) == nullptr;
}

common::IoResult<bool> QuicConnection::retire_remote_connection_id(QuicRemoteConnectionIdSlot &slot) noexcept {
    if (!slot.in_use) {
        return false;
    }

    bool queued = false;
#if FIBER_ENABLE_QLOG
    const QuicConnectionId retired_cid = slot.cid;
    const QuicRemoteConnectionIdSlot *rotated_to = nullptr;
#endif
    if (slot.used) {
        QuicPath *active = path_manager_.active();
        if (active != nullptr && active->allocated && active->remote_connection_id_sequence == slot.sequence_number) {
            // Active path needs a replacement CID, otherwise we cannot keep
            // sending; if none available the connection has run out of
            // peer-provided CIDs and must close (RFC 9000 §5.1.2 — implicit:
            // a peer that retires more than it issues breaks the protocol).
            QuicRemoteConnectionIdSlot *replacement = nullptr;
            for (QuicRemoteConnectionIdSlot &candidate: remote_cids_) {
                if (&candidate == &slot) {
                    continue;
                }
                if (candidate.in_use && !candidate.used) {
                    replacement = &candidate;
                    break;
                }
            }
            if (replacement == nullptr) {
                close(QuicErrorCode::InternalError);
                return std::unexpected(common::IoErr::Invalid);
            }
            replacement->used = true;
            for (QuicPath &path: path_manager_.paths()) {
                if (path.allocated && &path != active && path.remote_connection_id_sequence == slot.sequence_number) {
                    path_manager_.free(path);
                }
            }
            (void) path_manager_.rebind_paths_to_cid(slot.sequence_number, *replacement);
#if FIBER_ENABLE_QLOG
            rotated_to = replacement;
#endif
        } else {
            for (QuicPath &path: path_manager_.paths()) {
                if (path.allocated && path.remote_connection_id_sequence == slot.sequence_number) {
                    path_manager_.free(path);
                }
            }
        }
    }

    const std::uint64_t seq = slot.sequence_number;
    endpoint_.unregister_stateless_reset_token(slot);
    slot.reset();
#if FIBER_ENABLE_QLOG
    if (qlog_ != nullptr) {
        if (rotated_to != nullptr) {
            (void) qlog_->emit_connection_id_updated(loop_.now(), false, &retired_cid, &rotated_to->cid,
                                                     rotated_to->sequence_number);
        } else {
            (void) qlog_->emit_connection_id_updated(loop_.now(), false, &retired_cid, nullptr, seq);
        }
    }
#endif
    auto enqueued = queue_retire_connection_id_frame(seq);
    if (!enqueued) {
        return std::unexpected(enqueued.error());
    }
    queued = true;
    return queued;
}

common::IoResult<bool> QuicConnection::recv_new_connection_id_frame(const QuicNewConnectionIdFrame &frame) noexcept {
    // RFC 9000 §19.15: Connection ID length MUST be at least 1 and MUST NOT
    // exceed 20. retire_prior_to MUST be ≤ sequence_number.
    if (frame.cid_len == 0 || frame.cid_len > kMaxConnectionIdLength || frame.retire_prior_to > frame.sequence_number) {
        close(QuicErrorCode::FrameEncodingError, static_cast<std::uint64_t>(QuicFrameType::NewConnectionId));
        return std::unexpected(common::IoErr::Invalid);
    }

    auto incoming = QuicConnectionId::from_bytes(frame.cid, frame.cid_len);
    if (!incoming) {
        close(QuicErrorCode::FrameEncodingError, static_cast<std::uint64_t>(QuicFrameType::NewConnectionId));
        return std::unexpected(common::IoErr::Invalid);
    }
    const QuicConnectionId &new_cid = *incoming;

    bool send_output = false;

    // RFC 9000 §19.15:
    //   An endpoint that receives a NEW_CONNECTION_ID frame with a sequence
    //   number smaller than the Retire Prior To field of a previously received
    //   NEW_CONNECTION_ID frame MUST send a corresponding RETIRE_CONNECTION_ID
    //   frame.
    if (frame.sequence_number < max_retired_remote_seq_) {
        auto queued = queue_retire_connection_id_frame(frame.sequence_number);
        if (!queued) {
            return std::unexpected(queued.error());
        }
        return true;
    }

    // De-duplicate: a retransmitted NEW_CONNECTION_ID with the same seqnum is
    // legal as long as the cid bytes and token match; otherwise § says we MAY
    // treat as PROTOCOL_VIOLATION.
    if (QuicRemoteConnectionIdSlot *existing = find_remote_connection_id_slot(frame.sequence_number)) {
        if (!connection_id_equal(existing->cid, new_cid) ||
            std::memcmp(existing->stateless_reset_token, frame.stateless_reset_token, kStatelessResetTokenLength) !=
                    0) {
            close(QuicErrorCode::ProtocolViolation, static_cast<std::uint64_t>(QuicFrameType::NewConnectionId));
            return std::unexpected(common::IoErr::Invalid);
        }
        // Already in pool: only retire_prior_to / limit checks remain.
    } else {
        QuicRemoteConnectionIdSlot *slot = find_free_remote_connection_id_slot();
        if (slot == nullptr) {
            // Over capacity even before applying retire_prior_to from this
            // very frame (which might free slots below). RFC 9000 §5.1.1
            // grants us at most active_connection_id_limit + 1 transient
            // entries — kQuicRemoteConnectionIdSlotCount is sized generously
            // so this is a hard limit error.
            close(QuicErrorCode::ConnectionIdLimitError, static_cast<std::uint64_t>(QuicFrameType::NewConnectionId));
            return std::unexpected(common::IoErr::Invalid);
        }
        slot->cid = new_cid;
        slot->sequence_number = frame.sequence_number;
        slot->in_use = true;
        slot->used = false;
        install_remote_stateless_reset_token(*slot, frame.stateless_reset_token);
        largest_seen_remote_seq_ = std::max(frame.sequence_number, largest_seen_remote_seq_);
#if FIBER_ENABLE_QLOG
        if (qlog_ != nullptr) {
            (void) qlog_->emit_connection_id_updated(loop_.now(), false, nullptr, &slot->cid, slot->sequence_number);
        }
#endif
    }

    if (frame.retire_prior_to > max_retired_remote_seq_) {
        max_retired_remote_seq_ = frame.retire_prior_to;
        for (QuicRemoteConnectionIdSlot &slot: remote_cids_) {
            if (!slot.in_use || slot.sequence_number >= max_retired_remote_seq_) {
                continue;
            }
            auto retired = retire_remote_connection_id(slot);
            if (!retired) {
                return std::unexpected(retired.error());
            }
            send_output = send_output || *retired;
        }
    }

    // RFC 9000 §5.1.1: After processing NEW_CONNECTION_ID and adding/retiring
    // CIDs, if the number of active CIDs exceeds our advertised limit, close
    // the connection with CONNECTION_ID_LIMIT_ERROR.
    if (active_remote_connection_id_count() > local_transport_.active_connection_id_limit) {
        close(QuicErrorCode::ConnectionIdLimitError, static_cast<std::uint64_t>(QuicFrameType::NewConnectionId));
        return std::unexpected(common::IoErr::Invalid);
    }

    return send_output;
}

void QuicConnection::recount_in_flight_after_reset() noexcept {
    // A congestion reset zeroes bytes in flight, while each packet number
    // space maintains its own reset_packet_number threshold. Count only
    // in-flight packets at or above each space's threshold so subsequent ACKs
    // or losses neither underflow nor leak in_flight across spaces.
    for (const QuicEncryptionLevel level:
         {QuicEncryptionLevel::Initial, QuicEncryptionLevel::Handshake, QuicEncryptionLevel::Application}) {
        const QuicPacketNumberSpace *space = find_packet_number_space(level);
        if (space == nullptr) {
            continue;
        }
        const std::uint64_t reset_pn = space->reset_packet_number;
        space->sent_packets.for_each_live([this, reset_pn](const QuicSentPacket &pkt) noexcept {
            if (pkt.packet_len != 0 && pkt.packet_number >= reset_pn) {
                congestion_.in_flight += pkt.packet_len;
            }
        });
    }
}

void QuicConnection::reset_congestion_for_path(QuicTime now) noexcept {
    for (const QuicEncryptionLevel level:
         {QuicEncryptionLevel::Initial, QuicEncryptionLevel::Handshake, QuicEncryptionLevel::Application}) {
        QuicPacketNumberSpace *space = find_packet_number_space(level);
        if (space != nullptr) {
            space->reset_packet_number = space->next_packet_number;
        }
    }
    quic_congestion_reset_for_path(congestion_, rtt_, now);
    recount_in_flight_after_reset();
    quic_pacer_reset(pacer_);
    if (active_timer_loop() != nullptr) {
        cancel_pacing_timer();
        if (has_pending_send_work()) {
            schedule_send();
        }
    }
}

std::size_t QuicConnection::packet_number_space_index(QuicEncryptionLevel level) noexcept {
    switch (level) {
        case QuicEncryptionLevel::Initial:
            return 0;
        case QuicEncryptionLevel::Handshake:
            return 1;
        case QuicEncryptionLevel::EarlyData:
        case QuicEncryptionLevel::Application:
            return 2;
    }
    return 2;
}

std::uint8_t QuicConnection::local_initiator_bit() const noexcept {
    return role_ == QuicConnectionRole::Server ? 1 : 0;
}

QuicConnection::PeerStreamLimitWindow &QuicConnection::peer_stream_window(QuicStreamType type) noexcept {
    return type == QuicStreamType::Bidirectional ? peer_bidi_streams_ : peer_uni_streams_;
}

const QuicConnection::PeerStreamLimitWindow &QuicConnection::peer_stream_window(QuicStreamType type) const noexcept {
    return type == QuicStreamType::Bidirectional ? peer_bidi_streams_ : peer_uni_streams_;
}

QuicConnection::LocalStreamBlockedState &QuicConnection::local_stream_blocked_state(QuicStreamType type) noexcept {
    return type == QuicStreamType::Bidirectional ? local_bidi_streams_blocked_ : local_uni_streams_blocked_;
}

const QuicConnection::LocalStreamBlockedState &
QuicConnection::local_stream_blocked_state(QuicStreamType type) const noexcept {
    return type == QuicStreamType::Bidirectional ? local_bidi_streams_blocked_ : local_uni_streams_blocked_;
}

std::uint64_t QuicConnection::local_stream_limit(QuicStreamType type) const noexcept {
    return type == QuicStreamType::Bidirectional ? max_local_bidi_streams_ : max_local_uni_streams_;
}

std::uint64_t QuicConnection::peer_stream_limit(QuicStreamType type) const noexcept {
    return peer_stream_window(type).advertised_limit;
}

bool QuicConnection::local_stream_blocked(QuicStreamType type) const noexcept {
    const std::uint64_t next =
            type == QuicStreamType::Bidirectional ? next_local_bidi_stream_id_ : next_local_uni_stream_id_;
    return stream_sequence(next) >= local_stream_limit(type);
}

std::uint64_t QuicConnection::available_local_stream_slots(QuicStreamType type) const noexcept {
    const std::uint64_t next =
            type == QuicStreamType::Bidirectional ? next_local_bidi_stream_id_ : next_local_uni_stream_id_;
    const std::uint64_t limit = local_stream_limit(type);
    const std::uint64_t used = stream_sequence(next);
    return limit > used ? limit - used : 0;
}

bool QuicConnection::early_attach_ready(QuicStreamEarlyDataMode early_data_mode) const noexcept {
    return state_ == QuicConnectionState::Handshaking && early_data_mode == QuicStreamEarlyDataMode::ReplaySafe &&
           early_data_attempted_ && early_write_ready();
}

common::IoErr QuicConnection::local_stream_attach_status(QuicStreamType type,
                                                         QuicStreamEarlyDataMode early_data_mode) const noexcept {
    // Same predicates, in the same order, as try_attach_local_stream's
    // connection-level admission; that one adds the per-stream checks and the
    // STREAMS_BLOCKED side effect this query must not have.
    if (!accepting_new_streams()) {
        return common::IoErr::Canceled;
    }
    if (state_ != QuicConnectionState::Established && !early_attach_ready(early_data_mode)) {
        return common::IoErr::Busy;
    }
    if (local_stream_blocked(type)) {
        return common::IoErr::Busy;
    }
    return common::IoErr::None;
}

void QuicConnection::attach_to_endpoint() noexcept {
    FIBER_ASSERT(endpoint_attachment_ == EndpointAttachment::Unattached);
    endpoint_attachment_ = EndpointAttachment::Attached;
    closed_.add();
}

void QuicConnection::detach_from_endpoint() noexcept {
    if (endpoint_attachment_ == EndpointAttachment::Detached) {
        return;
    }
    FIBER_ASSERT(state_ == QuicConnectionState::Closed);

    DispatchGuard guard(*this);
    handshake_gate_.notify();
    notify_peer_data_waiters(quic_close_source_io_error(close_info_.source));
    close_all_streams();
    tls_.release_on_close();
    clear_frames_for_detach();
    app_crypto_.reset();
    streams_.clear();

    endpoint_attachment_ = EndpointAttachment::Detached;
    endpoint_.hosted_.done();
    closed_.done();
    detach_pending_ = true;
}

void QuicConnection::enter_dispatch() noexcept {
    FIBER_ASSERT(dispatch_depth_ < UINT16_MAX);
    ++dispatch_depth_;
}

void QuicConnection::leave_dispatch() noexcept {
    FIBER_ASSERT(dispatch_depth_ > 0);
    --dispatch_depth_;
    if (dispatch_depth_ == 0 && detach_pending_) {
        finish_detach();
    }
}

void QuicConnection::finish_detach() noexcept {
    FIBER_ASSERT(!attached_to_endpoint());
    FIBER_ASSERT(dispatch_depth_ == 0);
    if (!detach_pending_) {
        return;
    }
    detach_pending_ = false;
    if (on_detached_ != nullptr) {
        DetachCallback cb = on_detached_;
        void *owner = detach_owner_;
        cb(owner, *this);
    }
}

void QuicConnection::notify_detached_without_attach() noexcept {
    FIBER_ASSERT(endpoint_attachment_ == EndpointAttachment::Unattached);
    FIBER_ASSERT(!detach_pending_);
    detach_pending_ = true;
    if (dispatch_depth_ == 0) {
        finish_detach();
    }
}

bool QuicConnection::can_queue_frame() const noexcept { return !detached_from_endpoint(); }

bool QuicConnection::is_gone_peer_stream(std::uint64_t stream_id) const noexcept {
    if (!is_peer_stream(stream_id)) {
        return false;
    }

    return stream_sequence(stream_id) < peer_stream_window(stream_type(stream_id)).opened_count;
}

bool QuicConnection::peer_stream_exceeds_advertised_limit(std::uint64_t stream_id) const noexcept {
    if (!is_peer_stream(stream_id)) {
        return false;
    }
    return stream_sequence(stream_id) >= peer_stream_window(stream_type(stream_id)).advertised_limit;
}

void QuicConnection::on_peer_stream_retired(std::uint64_t stream_id) noexcept {
    if (!is_peer_stream(stream_id)) {
        return;
    }

    const QuicStreamType type = stream_type(stream_id);
    PeerStreamLimitWindow &window = peer_stream_window(type);
    if (window.retired_count < window.opened_count) {
        ++window.retired_count;
    }
    maybe_extend_peer_stream_limit(type);
}

void QuicConnection::maybe_extend_peer_stream_limit(QuicStreamType type) noexcept {
    PeerStreamLimitWindow &window = peer_stream_window(type);
    if (window.concurrent_limit == 0 || window.advertised_limit >= kQuicMaxStreamLimit) {
        return;
    }

    std::uint64_t target = kQuicMaxStreamLimit;
    if (window.retired_count <= kQuicMaxStreamLimit &&
        window.concurrent_limit <= kQuicMaxStreamLimit - window.retired_count) {
        target = window.retired_count + window.concurrent_limit;
    }
    if (target <= window.advertised_limit) {
        return;
    }

    std::uint64_t threshold = window.concurrent_limit / 4;
    if (threshold == 0) {
        threshold = 1;
    }
    if (target != kQuicMaxStreamLimit && target - window.advertised_limit < threshold) {
        return;
    }

    auto queued = queue_max_streams_frame(type, target);
    if (queued) {
        window.advertised_limit = target;
    }
}

void QuicConnection::retire_stream(QuicStream &stream) noexcept {
    if (!stream.attached_to_connection()) {
        return;
    }

    QuicStream::DispatchGuard guard(stream);
    const std::uint64_t stream_id = stream.stream_id();
    const bool peer_stream = is_peer_stream(stream_id);
    QuicStream *erased = streams_.erase(stream.stream_id());
    if (erased == nullptr) {
        stream.detach_from_connection();
        // No further bookkeeping needed; if the stream wasn't in the table the
        // active count didn't change, so a graceful shutdown waiting on a count
        // transition to zero won't be falsely advanced.
        return;
    }
    if (peer_stream) {
        on_peer_stream_retired(stream_id);
    }
    erased->detach_from_connection();

    // After on_peer_stream_retired: any MAX_STREAMS it queued has already
    // extended the peer's advertised limit, so the observer sees the settled
    // state and that extension needs no notification of its own.
    dispatch_capacity_change();

    maybe_finish_graceful_close();
}

void QuicConnection::try_release_stream(QuicStream &stream) noexcept {
    if (stream.ready_for_connection_release()) {
        retire_stream(stream);
    }
}

void QuicConnection::drop_stream_send_ticket(std::uint64_t stream_id) noexcept {
    QuicStream *stream = find_stream(stream_id);
    if (stream == nullptr) {
        return;
    }
    stream->stream_send_pending_ = false;
    try_release_stream(*stream);
}

common::IoResult<void> QuicConnection::queue_stream_frame(QuicStream &stream) noexcept {
    if (!can_queue_frame() || closing() || !stream.attached_to_connection() || stream.stream_send_pending_ ||
        !stream.has_send_work()) {
        return {};
    }

    auto &space = application_space_;
    QuicOutputFrame *frame = space.alloc_frame();
    if (frame == nullptr) {
        return std::unexpected(common::IoErr::NoMem);
    }

    frame->type = QuicFrameType::Stream;
    frame->u.stream = QuicOutputStreamFrame{.stream_id = stream.stream_id()};
    frame->zero_rtt = state_ == QuicConnectionState::Handshaking &&
                      stream.early_data_mode() == QuicStreamEarlyDataMode::ReplaySafe;
    stream.stream_send_pending_ = true;
    space.pending_frames.push_back(*frame);
    schedule_send();
    return {};
}

void QuicConnection::schedule_send() noexcept {
    // Frames queued before attach are flushed by the endpoint once it indexes
    // the connection; nothing is sent after detach.
    if (attached_to_endpoint()) {
        endpoint_.schedule_send(*this);
    }
}

common::IoResult<void> QuicConnection::queue_ping_frame() noexcept {
    if (!can_queue_frame() || closing()) {
        return {};
    }

    auto &space = application_space_;
    QuicOutputFrame *frame = space.alloc_frame();
    if (frame == nullptr) {
        return std::unexpected(common::IoErr::NoMem);
    }

    frame->type = QuicFrameType::Ping;
    space.pending_frames.push_back(*frame);
    schedule_send();
    return {};
}

bool QuicConnection::has_pending_send_work() const noexcept {
    if (!can_queue_frame()) {
        return false;
    }
    if (has_path_send_work()) {
        return true;
    }
    auto space_pending = [](const QuicPacketNumberSpace &space) noexcept {
        return (space.send_ack && space.pending_ack != kUnsetPacketNumber) || !space.pending_frames.empty();
    };
    if (space_pending(application_space_)) {
        return true;
    }
    if (handshake_ != nullptr) {
        if ((!initial_discarded_ && space_pending(handshake_->initial_space)) ||
            (!handshake_discarded_ && space_pending(handshake_->handshake_space))) {
            return true;
        }
    }
    return false;
}

bool QuicConnection::has_pacing_exempt_send_work() const noexcept {
    if (state_ == QuicConnectionState::Closing) {
        return has_pending_send_work();
    }
    auto space_exempt = [](const QuicPacketNumberSpace &space) noexcept {
        return space.ack_frame.hook.linked() || (space.send_ack && space.pending_ack != kUnsetPacketNumber);
    };
    if (space_exempt(application_space_)) {
        return true;
    }
    if (handshake_ != nullptr) {
        if ((!initial_discarded_ && space_exempt(handshake_->initial_space)) ||
            (!handshake_discarded_ && space_exempt(handshake_->handshake_space))) {
            return true;
        }
    }
    return false;
}


common::IoResult<void> QuicConnection::on_stream_send_acked(std::uint64_t stream_id, std::size_t offset,
                                                            std::size_t length, bool fin) noexcept {
    QuicStream *stream = find_stream(stream_id);
    if (stream == nullptr) {
        return {};
    }
    QuicStream::DispatchGuard guard(*stream);
    const bool was_writable = stream->write_ready();
    auto acked = stream->mark_send_acked(offset, length, fin);
    if (!acked) {
        return std::unexpected(acked.error());
    }
    // The acked extents may have been all that held back remaining send work
    // (e.g. a pending terminal frame); re-queue it here instead of waiting for
    // unrelated send activity to bail it out. No-op when the stream has no
    // sendable work or a ticket is already pending.
    auto queued = queue_stream_frame(*stream);
    if (!queued) {
        return std::unexpected(queued.error());
    }
    if (!was_writable) {
        stream->notify_writable();
    }
    try_release_stream(*stream);
    return {};
}

common::IoResult<void> QuicConnection::on_stream_send_failed(std::uint64_t stream_id, std::size_t offset,
                                                             std::size_t length, bool fin) noexcept {
    QuicStream *stream = find_stream(stream_id);
    if (stream == nullptr) {
        return {};
    }
    auto failed = stream->mark_send_failed(offset, length, fin);
    if (!failed) {
        return std::unexpected(failed.error());
    }
    return queue_stream_frame(*stream);
}

common::IoResult<void> QuicConnection::queue_reset_stream_frame(std::uint64_t stream_id, std::uint64_t error_code,
                                                                std::uint64_t final_size) noexcept {
    if (!can_queue_frame() || terminal_closing()) {
        return {};
    }
    auto &space = application_space_;
    QuicOutputFrame *frame = space.alloc_frame();
    if (frame == nullptr) {
        return std::unexpected(common::IoErr::NoMem);
    }
    frame->type = QuicFrameType::ResetStream;
    frame->u.reset_stream.id = stream_id;
    frame->u.reset_stream.error_code = error_code;
    frame->u.reset_stream.final_size = final_size;
    space.pending_frames.push_back(*frame);
    schedule_send();
    return {};
}

common::IoResult<void> QuicConnection::queue_stop_sending_frame(std::uint64_t stream_id,
                                                                std::uint64_t error_code) noexcept {
    if (!can_queue_frame() || terminal_closing()) {
        return {};
    }
    auto &space = application_space_;
    QuicOutputFrame *frame = space.alloc_frame();
    if (frame == nullptr) {
        return std::unexpected(common::IoErr::NoMem);
    }
    frame->type = QuicFrameType::StopSending;
    frame->u.stop_sending.id = stream_id;
    frame->u.stop_sending.error_code = error_code;
    space.pending_frames.push_back(*frame);
    schedule_send();
    return {};
}

common::IoResult<void> QuicConnection::queue_max_stream_data_frame(std::uint64_t stream_id,
                                                                   std::uint64_t limit) noexcept {
    if (!can_queue_frame()) {
        return {};
    }
    auto &space = application_space_;
    QuicOutputFrame *frame = space.alloc_frame();
    if (frame == nullptr) {
        return std::unexpected(common::IoErr::NoMem);
    }
    frame->type = QuicFrameType::MaxStreamData;
    frame->u.max_stream_data.id = stream_id;
    frame->u.max_stream_data.limit = limit;
    space.pending_frames.push_back(*frame);
    schedule_send();
    return {};
}

common::IoResult<void> QuicConnection::queue_max_streams_frame(QuicStreamType type, std::uint64_t limit) noexcept {
    if (!can_queue_frame() || closing()) {
        return {};
    }
    if (limit > kQuicMaxStreamLimit) {
        return std::unexpected(common::IoErr::Invalid);
    }

    auto &space = application_space_;
    QuicOutputFrame *frame = space.alloc_frame();
    if (frame == nullptr) {
        return std::unexpected(common::IoErr::NoMem);
    }
    frame->type = type == QuicStreamType::Bidirectional ? QuicFrameType::MaxStreamsBidi : QuicFrameType::MaxStreamsUni;
    frame->u.max_streams.limit = limit;
    space.pending_frames.push_back(*frame);
    schedule_send();
    return {};
}

common::IoResult<void> QuicConnection::queue_max_data_frame(std::uint64_t limit) noexcept {
    if (!can_queue_frame() || closing()) {
        return {};
    }
    auto &space = application_space_;
    QuicOutputFrame *frame = space.alloc_frame();
    if (frame == nullptr) {
        return std::unexpected(common::IoErr::NoMem);
    }
    frame->type = QuicFrameType::MaxData;
    frame->u.max_data.max_data = limit;
    space.pending_frames.push_back(*frame);
    schedule_send();
    return {};
}

common::IoResult<void> QuicConnection::queue_streams_blocked_frame(QuicStreamType type, std::uint64_t limit) noexcept {
    if (!can_queue_frame() || closing()) {
        return {};
    }
    if (limit > kQuicMaxStreamLimit) {
        return std::unexpected(common::IoErr::Invalid);
    }

    LocalStreamBlockedState &blocked = local_stream_blocked_state(type);
    if (blocked.reported && blocked.last_limit == limit) {
        return {};
    }

    auto &space = application_space_;
    QuicOutputFrame *frame = space.alloc_frame();
    if (frame == nullptr) {
        return std::unexpected(common::IoErr::NoMem);
    }
    frame->type = type == QuicStreamType::Bidirectional ? QuicFrameType::StreamsBlockedBidi
                                                        : QuicFrameType::StreamsBlockedUni;
    frame->u.streams_blocked.limit = limit;
    space.pending_frames.push_back(*frame);
    blocked.reported = true;
    blocked.last_limit = limit;
    schedule_send();
    return {};
}

common::IoResult<void> QuicConnection::queue_data_blocked_frame(std::uint64_t limit) noexcept {
    if (!can_queue_frame() || closing() || (data_blocked_reported_ && last_data_blocked_limit_ == limit)) {
        return {};
    }

    auto &space = application_space_;
    QuicOutputFrame *frame = space.alloc_frame();
    if (frame == nullptr) {
        return std::unexpected(common::IoErr::NoMem);
    }
    frame->type = QuicFrameType::DataBlocked;
    frame->u.data_blocked.limit = limit;
    space.pending_frames.push_back(*frame);
    data_blocked_reported_ = true;
    last_data_blocked_limit_ = limit;
    schedule_send();
    return {};
}

common::IoResult<void> QuicConnection::queue_stream_data_blocked_frame(QuicStream &stream,
                                                                       std::uint64_t limit) noexcept {
    if (!can_queue_frame() || closing() || !stream.attached_to_connection() ||
        (stream.stream_data_blocked_reported_ && stream.last_stream_data_blocked_limit_ == limit)) {
        return {};
    }

    auto &space = application_space_;
    QuicOutputFrame *frame = space.alloc_frame();
    if (frame == nullptr) {
        return std::unexpected(common::IoErr::NoMem);
    }
    frame->type = QuicFrameType::StreamDataBlocked;
    frame->u.stream_data_blocked.id = stream.stream_id();
    frame->u.stream_data_blocked.limit = limit;
    space.pending_frames.push_back(*frame);
    stream.stream_data_blocked_reported_ = true;
    stream.last_stream_data_blocked_limit_ = limit;
    schedule_send();
    return {};
}

std::uint64_t QuicConnection::peer_data_available() const noexcept {
    if (peer_data_reserved_ >= peer_max_data_) {
        return 0;
    }
    return peer_max_data_ - peer_data_reserved_;
}

bool QuicConnection::should_retransmit_data_blocked(std::uint64_t limit) const noexcept {
    return !closing() && peer_max_data_ == limit && peer_data_available() == 0;
}

bool QuicConnection::should_retransmit_stream_data_blocked(std::uint64_t stream_id,
                                                           std::uint64_t limit) const noexcept {
    const QuicStream *stream = find_stream(stream_id);
    return stream != nullptr && !closing() && stream->should_retransmit_stream_data_blocked(limit);
}

bool QuicConnection::should_retransmit_max_streams(QuicStreamType type, std::uint64_t limit) const noexcept {
    return !closing() && peer_stream_window(type).advertised_limit == limit;
}

bool QuicConnection::should_retransmit_streams_blocked(QuicStreamType type, std::uint64_t limit) const noexcept {
    return !closing() && local_stream_limit(type) == limit && local_stream_blocked(type);
}

bool QuicConnection::reserve_peer_data(std::uint64_t bytes) noexcept {
    if (bytes == 0) {
        return true;
    }
    if (bytes > peer_data_available()) {
        return false;
    }
    peer_data_reserved_ += bytes;
    return true;
}

std::uint64_t QuicConnection::initial_stream_send_limit(std::uint64_t stream_id) const noexcept {
    if (!peer_transport_.received && !early_data_attempted_) {
        return 0;
    }
    const QuicStreamType type = stream_type(stream_id);
    if (type == QuicStreamType::Unidirectional) {
        return is_local_stream(stream_id) ? peer_transport_.params.initial_max_stream_data_uni : 0;
    }
    return is_local_stream(stream_id) ? peer_transport_.params.initial_max_stream_data_bidi_remote
                                      : peer_transport_.params.initial_max_stream_data_bidi_local;
}

common::IoResult<void> QuicConnection::check_recv_data_delta(std::uint64_t delta) const noexcept {
    if (delta > recv_data_limit_ || recv_data_received_ > recv_data_limit_ - delta) {
        return std::unexpected(common::IoErr::MessageTooLarge);
    }
    return {};
}

void QuicConnection::commit_recv_data_delta(std::uint64_t delta) noexcept { recv_data_received_ += delta; }

void QuicConnection::consume_recv_data(std::uint64_t delta) noexcept {
    if (delta == 0) {
        return;
    }
    FIBER_ASSERT(delta <= recv_data_received_ - recv_data_consumed_);
    recv_data_consumed_ += delta;
    maybe_extend_recv_data_flow_control();
}

void QuicConnection::maybe_extend_recv_data_flow_control() noexcept {
    if (terminal_closing()) {
        return;
    }
    const std::uint64_t window = local_transport_.initial_max_data;
    if (window == 0) {
        return;
    }

    const std::uint64_t remaining = recv_data_limit_ > recv_data_consumed_ ? recv_data_limit_ - recv_data_consumed_ : 0;
    if (remaining >= conn_recv_low_water_) {
        return;
    }

    std::uint64_t limit = kMaxVarint;
    if (recv_data_consumed_ <= kMaxVarint && window <= kMaxVarint - recv_data_consumed_) {
        limit = recv_data_consumed_ + window;
    }
    if (limit <= recv_data_limit_) {
        return;
    }

    auto queued = queue_max_data_frame(limit);
    if (queued) {
        recv_data_limit_ = limit;
    }
}

} // namespace fiber::quic
