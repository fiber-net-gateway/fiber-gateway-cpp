#include <fiber/quic/QuicUdpEndpoint.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <expected>
#include <new>
#include <unistd.h>

#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <fiber/common/Assert.h>
#include <fiber/net/TlsParams.h>
#include <fiber/quic/QuicCongestion.h>
#include "quic/QuicCrypto.h"
#include "quic/QuicPacketCodec.h"
#include "quic/QuicTransportCodec.h"

namespace fiber::quic {

namespace {

inline constexpr std::uint64_t kFnvOffset = 14695981039346656037ULL;
inline constexpr std::uint64_t kFnvPrime = 1099511628211ULL;
inline constexpr std::size_t kQuicStatelessResponseBufferSize = 1500;
inline constexpr const char kInvalidAddressValidationTokenReason[] = "invalid address validation token";
inline constexpr const char kExpiredAddressValidationTokenReason[] = "expired address validation token";
inline constexpr QuicEncryptionLevel kSendLevels[] = {
        QuicEncryptionLevel::Initial,
        QuicEncryptionLevel::EarlyData,
        QuicEncryptionLevel::Handshake,
        QuicEncryptionLevel::Application,
};

[[nodiscard]] common::IoResult<std::size_t> encode_retry_packet(const QuicPacketHeader &packet,
                                                                const QuicConnectionId &retry_scid,
                                                                const QuicAddressToken &token,
                                                                QuicWriteCursor &out) noexcept {
    QuicRetryPacketSpec spec{};
    spec.version = packet.version;
    spec.original_dcid = packet.dcid;
    spec.dcid = packet.scid;
    spec.scid = retry_scid;
    spec.token = token.slice();
    return quic_create_retry_packet(spec, out);
}

[[nodiscard]] common::IoResult<std::size_t>
encode_invalid_token_close_packet(QuicUdpEndpoint &endpoint, const QuicPacketHeader &packet,
                                  const QuicReceivedDatagram &datagram, const char *reason, std::uint8_t *out,
                                  std::size_t out_cap, QuicPacketPlaintext plaintext) noexcept {
    if (reason == nullptr || out == nullptr || out_cap == 0 || plaintext.data == nullptr || plaintext.capacity == 0) {
        return std::unexpected(common::IoErr::Invalid);
    }

    QuicOutputFrame frame{};
    frame.type = QuicFrameType::ConnectionClose;
    frame.u.close.error_code = static_cast<std::uint64_t>(QuicErrorCode::InvalidToken);
    frame.u.close.frame_type = 0;
    auto copied = quic_output_frame_set_owned_data(frame, reinterpret_cast<const std::uint8_t *>(reason),
                                                   std::strlen(reason));
    if (!copied) {
        return std::unexpected(copied.error());
    }

    std::array<std::uint8_t, 256> payload{};
    QuicWriteCursor payload_writer(payload.data(), payload.size());
    auto frame_len = quic_create_output_frame(&payload_writer, frame);
    if (!frame_len) {
        return std::unexpected(frame_len.error());
    }

    QuicConnection::Options conn_options{};
    conn_options.role = QuicConnectionRole::Server;
    conn_options.version = packet.version;
    conn_options.local_addr = datagram.local;
    conn_options.remote_addr = datagram.peer;
    conn_options.original_destination_connection_id = packet.dcid;
    conn_options.initial_destination_connection_id = packet.dcid;
    conn_options.local_connection_id = packet.dcid;
    conn_options.remote_connection_id = packet.scid;

    QuicConnection temp(endpoint, conn_options);
    auto initialized = temp.init_initial_crypto(packet.dcid);
    if (!initialized) {
        return std::unexpected(initialized.error());
    }

    QuicPacketEncodeSpec spec{};
    spec.level = QuicEncryptionLevel::Initial;
    spec.dcid = packet.scid;
    spec.scid = packet.dcid;
    spec.payload = payload.data();
    spec.payload_len = *frame_len;
    spec.payload_frame_count = 1;
    spec.payload_ack_eliciting = false;
    spec.max_packet_len = out_cap;

    auto encoded = quic_encode_packet(temp, spec, plaintext, out, out_cap);
    if (!encoded) {
        return std::unexpected(encoded.error());
    }
    return encoded->packet_len;
}

} // namespace

QuicUdpEndpoint::QuicUdpEndpoint(event::EventLoop &loop) noexcept : loop_(loop), send_scheduler_(*this) {}

QuicUdpEndpoint::~QuicUdpEndpoint() {
    close();
    // A caller-owned connection destroyed after this object would return its
    // crypto blocks and receive credit to freed memory.
    FIBER_ASSERT(external_connections_alive_ == 0);
    FIBER_ASSERT(recv_storage_budget_.retained_capacity() == 0);
}

namespace {

[[nodiscard]] bool has_packet_space_work(const QuicPacketNumberSpace &space) noexcept {
    return (space.send_ack && space.pending_ack != kUnsetPacketNumber) || !space.pending_frames.empty();
}

[[nodiscard]] std::size_t padding_level_index(const QuicConnection &connection) noexcept {
    const QuicPacketNumberSpace &initial = connection.packet_number_space(QuicEncryptionLevel::Initial);
    // RFC 9000 §14.1: a client MUST expand every UDP datagram carrying an Initial
    // packet to 1200 bytes, ACK-only Initials included. A server is only held to
    // that floor when its Initial packet is ack-eliciting, but §14.1 also lets a
    // server discard any smaller Initial datagram — an unpadded client ACK never
    // reaches the peer's loss recovery, and its retransmission PTO never resets
    // (the nginx handshakeloss wedge).
    bool pad_datagram = connection.role() == QuicConnectionRole::Client && has_packet_space_work(initial);
    if (!pad_datagram) {
        for (const QuicOutputFrame *frame = initial.pending_frames.front(); frame != nullptr;
             frame = initial.pending_frames.next_of(*frame)) {
            if (quic_output_frame_ack_eliciting(frame->type)) {
                pad_datagram = true;
                break;
            }
        }
    }
    if (!pad_datagram) {
        return kQuicSendLevelCount;
    }

    std::size_t index = 0;
    const QuicPacketNumberSpace &application = connection.packet_number_space(QuicEncryptionLevel::Application);
    if (connection.crypto().early_write_ready()) {
        const QuicOutputFrame *frame = application.pending_frames.front();
        if (frame != nullptr && frame->zero_rtt) {
            index = 1;
        }
    }
    if (!connection.packet_number_space(QuicEncryptionLevel::Handshake).pending_frames.empty()) {
        index = 2;
    }
    if (connection.crypto().application_write_ready() && !application.pending_frames.empty()) {
        index = 3;
    }
    return index;
}

[[nodiscard]] bool has_level_send_work(const QuicConnection &connection, QuicEncryptionLevel level,
                                       const QuicPacketNumberSpace &space) noexcept {
    if (level == QuicEncryptionLevel::EarlyData) {
        const QuicOutputFrame *frame = space.pending_frames.front();
        return connection.crypto().early_write_ready() && frame != nullptr && frame->zero_rtt;
    }
    if (level == QuicEncryptionLevel::Application && !connection.crypto().application_write_ready()) {
        return false;
    }
    return has_packet_space_work(space);
}

void restore_sending_frame(QuicConnection &connection, QuicPacketNumberSpace &space, QuicOutputFrame &frame) noexcept {
    if (frame.type == QuicFrameType::Stream) {
        (void) connection.on_stream_send_failed(frame.u.stream.stream_id,
                                                static_cast<std::size_t>(frame.u.stream.offset), frame.u.stream.length,
                                                frame.u.stream.fin);
        space.release_frame(frame);
        return;
    }
    if (frame.path != nullptr) {
        if (frame.path->allocated) {
            frame.path->pending_frames.push_front(frame);
        } else {
            frame.path = nullptr;
            space.release_frame(frame);
        }
        return;
    }
    space.pending_frames.push_front(frame);
}

void restore_sending_frames_after(QuicConnection &connection, QuicPacketNumberSpace &space,
                                  QuicOutputFrame *tail) noexcept {
    while (space.sending_frames.back() != tail) {
        QuicOutputFrame *frame = space.sending_frames.pop_back();
        FIBER_ASSERT(frame != nullptr);
        restore_sending_frame(connection, space, *frame);
    }
}

void discard_pending_frames(QuicConnection &connection, QuicPacketNumberSpace &space) noexcept {
    while (QuicOutputFrame *frame = space.pending_frames.pop_front()) {
        if (frame == &space.ack_frame) {
            space.send_ack = false;
            space.send_ack_count = 0;
        } else if (frame->type == QuicFrameType::Stream) {
            connection.drop_stream_send_ticket(frame->u.stream.stream_id);
        }
        space.release_frame(*frame);
    }
}

enum class QuicSplitFrameResult : std::uint8_t {
    Ok,
    Declined,
};

[[nodiscard]] std::size_t crypto_frame_len(std::uint64_t offset, std::size_t payload_len) noexcept {
    return 1 + quic_varint_len(offset) + quic_varint_len(payload_len) + payload_len;
}

[[nodiscard]] std::size_t max_crypto_payload_for_space(std::uint64_t offset, std::size_t payload_len,
                                                       std::size_t available) noexcept {
    if (payload_len == 0 || crypto_frame_len(offset, 1) > available) {
        return 0;
    }

    std::size_t lo = 1;
    std::size_t hi = payload_len;
    std::size_t best = 0;
    while (lo <= hi) {
        const std::size_t mid = lo + ((hi - lo) / 2);
        if (crypto_frame_len(offset, mid) <= available) {
            best = mid;
            lo = mid + 1;
            continue;
        }
        hi = mid - 1;
    }
    return best;
}

[[nodiscard]] common::IoResult<QuicSplitFrameResult>
split_crypto_frame(QuicPacketNumberSpace &space, QuicOutputFrame &frame, std::size_t available) noexcept {
    if (frame.type != QuicFrameType::Crypto) {
        return QuicSplitFrameResult::Declined;
    }

    auto current_len = quic_output_frame_encoded_len(frame);
    if (!current_len) {
        return std::unexpected(current_len.error());
    }
    if (*current_len <= available) {
        return QuicSplitFrameResult::Ok;
    }

    if (!frame.data) {
        return std::unexpected(common::IoErr::Invalid);
    }
    const std::size_t payload_len = frame.data.readable();
    const std::size_t first_payload_len = max_crypto_payload_for_space(frame.u.crypto.offset, payload_len, available);

    if (first_payload_len == 0) {
        return QuicSplitFrameResult::Declined;
    }
    if (first_payload_len >= payload_len) {
        return QuicSplitFrameResult::Ok;
    }

    QuicOutputFrame *remainder = space.alloc_frame();
    if (remainder == nullptr) {
        return std::unexpected(common::IoErr::NoMem);
    }
    mem::IoBuf source = std::move(frame.data);
    frame.data = source.retain_slice(0, first_payload_len);
    remainder->data = source.retain_slice(first_payload_len, payload_len - first_payload_len);

    remainder->type = QuicFrameType::Crypto;
    remainder->u.crypto.offset = frame.u.crypto.offset + first_payload_len;
    remainder->encoded_len = 0;

    frame.encoded_len = 0;

    auto split_len = quic_output_frame_encoded_len(frame);
    if (!split_len) {
        space.release_frame(*remainder);
        return std::unexpected(split_len.error());
    }
    if (*split_len > available) {
        space.release_frame(*remainder);
        return std::unexpected(common::IoErr::MessageTooLarge);
    }

    space.pending_frames.insert_after(frame, *remainder);
    return QuicSplitFrameResult::Ok;
}

[[nodiscard]] bool ack_frame_type(QuicFrameType type) noexcept {
    return type == QuicFrameType::Ack || type == QuicFrameType::AckEcn;
}

[[nodiscard]] bool pacing_exempt_frame_type(QuicFrameType type) noexcept {
    return ack_frame_type(type) || type == QuicFrameType::ConnectionClose || type == QuicFrameType::ConnectionCloseApp;
}

[[nodiscard]] bool datagram_ecn_trackable(const QuicSendDatagram &datagram) noexcept {
    if (datagram.packet_count == 0) {
        return false;
    }
    for (std::size_t i = 0; i < datagram.packet_count; ++i) {
        if (!datagram.packets[i].ack_eliciting) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] net::UdpEcn choose_send_ecn(const QuicPath &path, const QuicSendDatagram &datagram,
                                          std::uint32_t ecn_validation_sent) noexcept {
    if (!datagram_ecn_trackable(datagram)) {
        return net::UdpEcn::Unspecified;
    }
    switch (path.ecn_state) {
        case QuicEcnState::Capable:
            return net::UdpEcn::Ect0;
        case QuicEcnState::Testing:
            return ecn_validation_sent < kQuicEcnValidationProbePackets ? net::UdpEcn::Ect0 : net::UdpEcn::Unspecified;
        case QuicEcnState::Failed:
            return net::UdpEcn::Unspecified;
    }
    return net::UdpEcn::Unspecified;
}

[[nodiscard]] QuicSendPathReservation &find_path_reservation(QuicSendBuildState &state, QuicPath &path) noexcept {
    for (QuicSendPathReservation &reservation: state.paths) {
        if (reservation.path == &path) {
            return reservation;
        }
    }
    FIBER_ASSERT(false);
    return state.paths[0];
}

[[nodiscard]] std::size_t reserved_path_send_limit(QuicConnectionRole role, const QuicPath &path, std::uint64_t sent,
                                                   std::size_t size) noexcept {
    if (role == QuicConnectionRole::Client || path.validated) {
        return size;
    }
    const std::uint64_t max = path.received > UINT64_MAX / 3 ? UINT64_MAX : path.received * 3;
    if (sent >= max) {
        return 0;
    }
    return static_cast<std::size_t>(std::min<std::uint64_t>(size, max - sent));
}

void record_sent_ecn_counters(QuicConnection &connection, QuicSendDatagram const &datagram) noexcept {
    if (datagram.spec.ecn == net::UdpEcn::Unspecified) {
        return;
    }

    std::uint32_t validation_probe_count = 0;
    const bool validation_probe = datagram.path != nullptr && datagram.path->ecn_state == QuicEcnState::Testing;
    for (std::size_t i = 0; i < datagram.packet_count; ++i) {
        const QuicSendPacketRecord &packet = datagram.packets[i];
        if (!packet.ack_eliciting) {
            continue;
        }

        QuicPacketNumberSpace &space = connection.packet_number_space(packet.level);
        switch (datagram.spec.ecn) {
            case net::UdpEcn::Ect0:
                ++space.ecn_sent_counters.ect0;
                break;
            case net::UdpEcn::Ect1:
                ++space.ecn_sent_counters.ect1;
                break;
            case net::UdpEcn::Ce:
                ++space.ecn_sent_counters.ce;
                break;
            case net::UdpEcn::NonEct:
            case net::UdpEcn::Unspecified:
                break;
        }
        if (validation_probe && validation_probe_count != UINT32_MAX) {
            ++validation_probe_count;
        }
    }

    if (validation_probe && validation_probe_count != 0) {
        datagram.path->ecn_validation_sent +=
                std::min<std::uint32_t>(validation_probe_count, UINT32_MAX - datagram.path->ecn_validation_sent);
    }
}

} // namespace

common::IoResult<QuicStreamFrameEncodeStatus>
QuicUdpEndpoint::encode_stream_frame_into_payload(QuicConnection &connection, QuicOutputFrame &frame, std::uint8_t *dst,
                                                  std::size_t available) noexcept {
    QuicStream *stream = connection.find_stream(frame.u.stream.stream_id);
    if (stream == nullptr) {
        return QuicStreamFrameEncodeStatus::Skipped;
    }
    return stream->encode_stream_frame(frame, dst, available);
}

namespace {

[[nodiscard]] common::IoResult<void> generate_ack_frame_into_pending(QuicPacketNumberSpace &space, QuicTime now,
                                                                     std::uint64_t ack_delay_exponent) noexcept {
    if (!space.send_ack || space.pending_ack == kUnsetPacketNumber) {
        return {};
    }
    if (space.ack_frame.hook.linked()) {
        return {};
    }

    // Use tracked ACK ranges when available, otherwise fall back to simple tracking.
    const std::uint64_t largest = space.largest_range != kUnsetPacketNumber ? space.largest_range : space.pending_ack;
    const std::uint64_t first_range = space.largest_range != kUnsetPacketNumber ? space.first_range : 0;
    const std::uint32_t range_count = space.largest_range != kUnsetPacketNumber ? space.ack_range_count : 0;

    std::uint64_t ack_delay_us = 0;
    if (space.level == QuicEncryptionLevel::Application && now > space.largest_received_time) {
        ack_delay_us = static_cast<std::uint64_t>((now - space.largest_received_time).count()) * 1000;
        if (ack_delay_exponent < 63) {
            ack_delay_us >>= ack_delay_exponent;
        } else {
            ack_delay_us = 0;
        }
    }

    auto prepared = quic_prepare_ack_frame(space.ack_frame, largest, ack_delay_us, range_count, first_range,
                                           space.ack_ranges.data(), space.ecn_counters);
    if (!prepared) {
        return std::unexpected(prepared.error());
    }
    space.pending_frames.push_front(space.ack_frame);
    return {};
}

} // namespace

common::IoResult<void> QuicUdpEndpoint::init(const EndpointOptions &endpoint_options) noexcept {
    Options options{};
    options.bind_addr = endpoint_options.bind_addr;
    options.max_connections = endpoint_options.max_connections;
    options.udp = endpoint_options.udp;
    options.send = endpoint_options.send;
    options.max_recv_datagrams_per_wakeup = endpoint_options.max_recv_datagrams_per_wakeup;
    options.max_recv_bytes_per_wakeup = endpoint_options.max_recv_bytes_per_wakeup;
    options.recv_batch_size = endpoint_options.recv_batch_size;
    options.retained_storage_limit = endpoint_options.retained_storage_limit;
    options.stateless_reset_secret_set = endpoint_options.stateless_reset_secret_set;
    options.stateless_reset_secret = endpoint_options.stateless_reset_secret;
    options.qlog = endpoint_options.qlog;
    return init(options);
}

common::IoResult<void> QuicUdpEndpoint::init(const EndpointOptions &endpoint_options,
                                             const ServerAdmissionOptions &server_options) noexcept {
    if (server_options.create_connection == nullptr) {
        return std::unexpected(common::IoErr::Invalid);
    }

    Options options{};
    options.bind_addr = endpoint_options.bind_addr;
    options.max_connections = endpoint_options.max_connections;
    options.udp = endpoint_options.udp;
    options.send = endpoint_options.send;
    options.max_recv_datagrams_per_wakeup = endpoint_options.max_recv_datagrams_per_wakeup;
    options.max_recv_bytes_per_wakeup = endpoint_options.max_recv_bytes_per_wakeup;
    options.recv_batch_size = endpoint_options.recv_batch_size;
    options.retained_storage_limit = endpoint_options.retained_storage_limit;
    options.stateless_reset_secret_set = endpoint_options.stateless_reset_secret_set;
    options.stateless_reset_secret = endpoint_options.stateless_reset_secret;
    options.qlog = endpoint_options.qlog;
    options.tls = server_options.tls;
    options.supported_versions = server_options.supported_versions;
    options.supported_version_count = server_options.supported_version_count;
    options.compatible_version_negotiation = server_options.compatible_version_negotiation;
    options.transport = server_options.transport;
    options.keepalive_interval = server_options.keepalive_interval;
    options.recv_flow = server_options.recv_flow;
    options.max_ack_delay = server_options.transport.max_ack_delay;
    options.ack_delay_exponent = server_options.transport.ack_delay_exponent;
    options.retry = server_options.retry;
    options.issue_new_token = server_options.issue_new_token;
    options.address_validation_key_set = server_options.address_validation_key_set;
    options.address_validation_key = server_options.address_validation_key;
    options.stateless_response_limits = server_options.stateless_response_limits;
    options.retry_token_lifetime = server_options.retry_token_lifetime;
    options.new_token_lifetime = server_options.new_token_lifetime;
    options.connection_owner = server_options.connection_owner;
    options.create_connection = server_options.create_connection;
    return init(options);
}

common::IoResult<void> QuicUdpEndpoint::init(const Options &options) noexcept {
    if (initialized_ || options.max_connections == 0 || options.send.send_buffer_size == 0 ||
        options.max_recv_datagrams_per_wakeup == 0 || options.max_recv_bytes_per_wakeup == 0 ||
        options.recv_batch_size == 0 || options.recv_batch_size > net::kUdpMaxBatchSize ||
        options.recv_batch_size > SIZE_MAX / kQuicUdpDefaultReadBufferSize ||
        options.retry_token_lifetime.count() < 0 || options.new_token_lifetime.count() < 0) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (options.supported_version_count == 0 || options.supported_version_count > kQuicMaxEndpointVersions) {
        return std::unexpected(common::IoErr::Invalid);
    }
    for (std::size_t i = 0; i < options.supported_version_count; ++i) {
        if (quic_version_spec(options.supported_versions[i]) == nullptr) {
            return std::unexpected(common::IoErr::Invalid);
        }
        for (std::size_t j = 0; j < i; ++j) {
            if (options.supported_versions[j] == options.supported_versions[i]) {
                return std::unexpected(common::IoErr::Invalid);
            }
        }
    }

    // A caller-owned connection still alive from an earlier run may hold
    // credit in the budget about to be reinitialized.
    FIBER_ASSERT(external_connections_alive_ == 0);
    options_ = options;
    server_admission_enabled_ = options_.create_connection != nullptr;
    recv_storage_budget_.init(options_.retained_storage_limit);
    if (options_.retry) {
        options_.issue_new_token = true;
    }
    if ((options_.retry || options_.issue_new_token) && !options_.address_validation_key_set) {
        if (RAND_bytes(options_.address_validation_key.data(), options_.address_validation_key.size()) != 1) {
            return std::unexpected(common::IoErr::Invalid);
        }
        options_.address_validation_key_set = true;
    }
    if (!options_.stateless_reset_secret_set) {
        if (RAND_bytes(options_.stateless_reset_secret.data(), options_.stateless_reset_secret.size()) != 1) {
            return std::unexpected(common::IoErr::Invalid);
        }
        options_.stateless_reset_secret_set = true;
    }
    started_ = false;
    closing_ = false;
    draining_ = false;
    read_callback_registered_ = false;
    write_callback_registered_ = false;
    read_ready_ = false;
    write_ready_ = false;
    write_blocked_ = false;
    preferred_read_callback_registered_ = false;
    preferred_write_callback_registered_ = false;
    preferred_read_ready_ = false;
    preferred_write_blocked_ = false;
    preferred_port_ = 0;
    io_pump_running_ = false;
    io_pump_again_ = false;
    prefer_write_ = false;
    active_connection_count_ = 0;
    dropped_datagram_count_ = 0;
    rejected_connection_count_ = 0;
    rate_limited_stateless_response_count_ = 0;
    recv_pending_index_ = 0;
    recv_pending_count_ = 0;
    stateless_rate_ = {};
    reset_token_buckets_.fill(nullptr);

    socket_ = std::make_unique<net::UdpSocket>(loop_);
    read_buffer_ = std::make_unique<std::uint8_t[]>(options_.recv_batch_size * kQuicUdpDefaultReadBufferSize);
    send_plaintext_buffer_ = std::make_unique<std::uint8_t[]>(kQuicUdpDefaultPlaintextBufferSize);
    send_buffer_ = std::make_unique<std::uint8_t[]>(options_.send.send_buffer_size);
    if (!socket_ || !read_buffer_ || !send_plaintext_buffer_ || !send_buffer_) {
        close();
        return std::unexpected(common::IoErr::NoMem);
    }
    for (std::size_t i = 0; i < options_.recv_batch_size; ++i) {
        recv_slots_[i].buf = read_buffer_.get() + i * kQuicUdpDefaultReadBufferSize;
        recv_slots_[i].capacity = kQuicUdpDefaultReadBufferSize;
    }

    net::UdpBindOptions bind_options = options_.udp;
    bind_options.recv_packet_info = true;
    bind_options.recv_ecn = true;
    auto bound = socket_->bind(options_.bind_addr, bind_options);
    if (!bound) {
        close();
        return std::unexpected(bound.error());
    }

    // Second socket for the advertised preferred address (RFC 9000 §9.6):
    // receiving on and replying from the preferred port both require a socket
    // bound to it. Both advertised families must share the port (the runner
    // convention — one extra port), and it must differ from the main bind.
    preferred_socket_.reset();
    if (options_.transport.preferred_address_configured() && server_admission_enabled_) {
        const std::uint16_t v4_port = options_.transport.preferred_address_v4.port();
        const std::uint16_t v6_port = options_.transport.preferred_address_v6.port();
        if (v4_port != 0 && v6_port != 0 && v4_port != v6_port) {
            close();
            return std::unexpected(common::IoErr::Invalid);
        }
        preferred_port_ = v4_port != 0 ? v4_port : v6_port;
        if (preferred_port_ == options_.bind_addr.port()) {
            close();
            return std::unexpected(common::IoErr::Invalid);
        }
        // Wildcard bind on every advertised family: dual-stack any_v6 when
        // the advertisement includes v6 (covers v4 too), any_v4 for a
        // v4-only advertisement. The routable addresses live in the transport
        // parameter; the bind only has to own the port.
        const net::SocketAddress preferred_bind_addr = v6_port != 0 ? net::SocketAddress::any_v6(preferred_port_)
                                                                    : net::SocketAddress::any_v4(preferred_port_);
        preferred_socket_ = std::make_unique<net::UdpSocket>(loop_);
        if (!preferred_socket_) {
            close();
            return std::unexpected(common::IoErr::NoMem);
        }
        auto preferred_bound = preferred_socket_->bind(preferred_bind_addr, bind_options);
        if (!preferred_bound) {
            close();
            return std::unexpected(preferred_bound.error());
        }
    }

    auto send_initialized = send_scheduler_.init(*socket_, options_.send);
    if (!send_initialized) {
        close();
        return std::unexpected(send_initialized.error());
    }

    initialized_ = true;
    return {};
}

common::IoResult<void> QuicUdpEndpoint::start() noexcept {
    if (!initialized_ || closing_ || !valid()) {
        return std::unexpected(common::IoErr::BadFd);
    }
    if (started_) {
        return std::unexpected(common::IoErr::Already);
    }
    if (!loop_.in_loop()) {
        return std::unexpected(common::IoErr::NotSupported);
    }

    started_ = true;
    const common::IoErr err = sync_socket_callbacks();
    if (err != common::IoErr::None) {
        started_ = false;
        clear_socket_callbacks();
        return std::unexpected(err);
    }
    if (send_scheduler_.has_work() && !write_blocked_ && !preferred_write_blocked_) {
        schedule_io_pump();
    }
    return {};
}

async::Task<void> QuicUdpEndpoint::shutdown(QuicErrorCode error) noexcept {
    FIBER_ASSERT(loop_.in_loop());
    if (initialized_ && !closing_) {
        draining_ = true;
        server_admission_enabled_ = false;
        // Closing arms a timer and leaves the connection in the list; only the
        // Closed transition (on that timer, or from a peer CONNECTION_CLOSE)
        // detaches, so the walk is stable. The immediate variant skips the
        // 3*PTO linger, and cuts short one already under way: the endpoint is
        // going away and cannot service it.
        for (QuicConnection *connection = connections_.front(); connection != nullptr;
             connection = connections_.next_of(*connection)) {
            connection->close_immediately(error);
        }
    }
    co_await hosted_.join();
    close();
}

void QuicUdpEndpoint::close() noexcept {
    // Lease-owned connections are destroyed by their owners on the last lease
    // drop; the endpoint cannot force that, so a close with such connections
    // alive is an ordering bug in the caller. shutdown() waits for them. A
    // caller-owned connection only has to be detached: its storage may still
    // hold receive credit here, which is checked once it is gone, in the
    // destructor.
    FIBER_ASSERT(hosted_.empty());
    FIBER_ASSERT(connections_.empty());
    if (!initialized_ && (!socket_ || !socket_->valid())) {
        return;
    }
    stop_io();

    for (QuicStatelessResetTokenIndex *bucket: reset_token_buckets_) {
        FIBER_ASSERT(bucket == nullptr);
    }

    active_connection_count_ = 0;
    stateless_rate_ = {};
    read_ready_ = false;
    write_ready_ = false;
    write_blocked_ = false;
    preferred_read_ready_ = false;
    preferred_write_blocked_ = false;
    io_pump_again_ = false;
    if (!io_pump_running_) {
        read_buffer_.reset();
        recv_slots_ = {};
        recv_pending_index_ = 0;
        recv_pending_count_ = 0;
        send_plaintext_buffer_.reset();
        send_buffer_.reset();
    }
    // RWFd readiness dispatch still refers to the UdpSocket after invoking a
    // callback. Keep the closed wrapper alive until reinitialization or
    // destruction instead of resetting it from a callback-driven close.
    initialized_ = false;
    draining_ = false;
    server_admission_enabled_ = false;
}

// Keep initialized_ and the connection pools intact until shutdown() joins
// all leases. In particular, init() cannot reuse a failed endpoint too early.
void QuicUdpEndpoint::stop_io() noexcept {
    // Only a started endpoint has callbacks registered with the loop. Before
    // start() nothing but this object references the socket, so init()'s own
    // error paths -- and a server whose startup rolls back before the endpoint
    // ever runs -- may close it from the thread that built it.
    if (started_ && socket_ && socket_->valid()) {
        FIBER_ASSERT(loop_.in_loop());
    }

    closing_ = true;
    started_ = false;
    server_admission_enabled_ = false;
    if (io_pump_entry_.is_in_queue()) {
        FIBER_ASSERT(loop_.in_loop());
        loop_.cancel<QuicUdpEndpoint, &QuicUdpEndpoint::io_pump_entry_>(*this);
    }
    clear_socket_callbacks();
    send_scheduler_.close();
    if (socket_ && socket_->valid()) {
        if (loop_.in_loop()) {
            socket_->close();
        } else {
            // Startup rollback: no readiness callback or connection has ever
            // used this fd. RWFd::close() is loop-affine; release the untouched
            // descriptor before closing it on the constructing thread.
            FIBER_ASSERT(connections_.empty());
            (void) ::close(socket_->release_fd());
        }
    }
    if (preferred_socket_ && preferred_socket_->valid()) {
        if (loop_.in_loop()) {
            preferred_socket_->close();
        } else {
            FIBER_ASSERT(connections_.empty());
            (void) ::close(preferred_socket_->release_fd());
        }
    }
}

void QuicUdpEndpoint::fail_io() noexcept {
    FIBER_ASSERT(loop_.in_loop());
    stop_io();
    while (QuicConnection *connection = connections_.front()) {
        connection->close_immediately(QuicErrorCode::InternalError);
        force_detach_connection(*connection);
    }
}

bool QuicUdpEndpoint::valid() const noexcept { return socket_ && socket_->valid(); }

const net::SocketAddress &QuicUdpEndpoint::local_addr() const noexcept { return socket_->local_addr(); }

common::IoResult<void> QuicUdpEndpoint::remove_connection(const QuicConnectionId &dcid) noexcept {
    QuicConnection *connection = find_connection(dcid);
    if (connection == nullptr) {
        return std::unexpected(common::IoErr::NotFound);
    }
    force_detach_connection(*connection);
    return {};
}

common::IoResult<void> QuicUdpEndpoint::attach_client_connection(QuicConnection::Lease lease) noexcept {
    if (!initialized_ || closing_ || draining_ || !loop_.in_loop()) {
        return std::unexpected(common::IoErr::BadFd);
    }
    QuicConnection *connection = lease.get();
    if (connection == nullptr || connection->role() != QuicConnectionRole::Client ||
        connection->attached_to_endpoint() || connection->endpoint_link_.linked() ||
        connection->local_connection_id().empty()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (active_connection_count_ >= options_.max_connections) {
        ++rejected_connection_count_;
        return std::unexpected(common::IoErr::NoMem);
    }

    FIBER_ASSERT(&connection->endpoint() == this);
    auto registered = register_connection_id(*connection, connection->local_cids_[0].endpoint_index,
                                             connection->local_connection_id());
    if (!registered) {
        ++rejected_connection_count_;
        return std::unexpected(registered.error());
    }

    hosted_.add();
    if (connection->on_destroy_ == nullptr) {
        ++external_connections_alive_;
    }
    connection->attach_to_endpoint();
    for (QuicRemoteConnectionIdSlot &slot: connection->remote_cids_) {
        if (slot.in_use && slot.has_stateless_reset_token) {
            register_stateless_reset_token(*connection, slot);
        }
    }
    connection->endpoint_lease_ = std::move(lease);
    connections_.push_back(*connection);
    ++active_connection_count_;
    return {};
}

std::uint32_t quic_random_grease_version() noexcept {
    std::uint8_t bytes[4] = {};
    if (RAND_bytes(bytes, sizeof(bytes)) != 1) {
        return 0x0a0a0a0aU; // deterministic fallback; still a valid pattern
    }
    // 0x?a?a?a?a: every byte carries the low nibble 0xa (RFC 9000 §15).
    std::uint32_t version = 0;
    for (std::uint8_t &byte: bytes) {
        byte = static_cast<std::uint8_t>((byte & 0xf0U) | 0x0aU);
        version = (version << 8U) | byte;
    }
    return version;
}

std::span<const std::uint32_t> QuicUdpEndpoint::supported_versions() const noexcept {
    FIBER_ASSERT(options_.supported_version_count <= options_.supported_versions.size());
    return {options_.supported_versions.data(), options_.supported_version_count};
}

common::IoResult<QuicClientIdentity> QuicUdpEndpoint::allocate_client_identity() noexcept {
    FIBER_ASSERT(loop_.in_loop());
    if (!initialized_) {
        return std::unexpected(common::IoErr::Invalid);
    }
    auto original_dcid = generate_connection_id();
    if (!original_dcid) {
        return std::unexpected(original_dcid.error());
    }
    // The local CID is what this endpoint indexes the connection under; the
    // ODCID doubles as the peer's CID (remote slot 0) until the server picks
    // its own, so the two must differ.
    for (std::uint8_t attempt = 0; attempt < 8; ++attempt) {
        auto local_cid = generate_unique_connection_id();
        if (!local_cid) {
            return std::unexpected(local_cid.error());
        }
        if (local_cid->size() != original_dcid->size() ||
            std::memcmp(local_cid->data(), original_dcid->data(), local_cid->size()) != 0) {
            return QuicClientIdentity{.original_destination_connection_id = *original_dcid,
                                      .local_connection_id = *local_cid};
        }
    }
    return std::unexpected(common::IoErr::Already);
}

void QuicUdpEndpoint::schedule_send(QuicConnection &connection) noexcept {
    send_scheduler_.submit(connection);
    if (!write_blocked_) {
        schedule_io_pump();
    }
}

common::IoResult<void> QuicUdpEndpoint::send_direct_datagram(const std::uint8_t *data, std::size_t len,
                                                             const QuicReceivedDatagram &datagram) noexcept {
    if (!valid() || data == nullptr || len == 0) {
        return std::unexpected(common::IoErr::Invalid);
    }

    net::UdpPacketSendSpec spec{};
    spec.buf = data;
    spec.len = len;
    spec.peer = datagram.peer;
    spec.local = datagram.local;
    spec.has_local = !datagram.local.ip().is_unspecified();
    net::UdpSocket &socket = send_socket_for(spec);
    auto sent = socket.try_send_packet(spec);
    if (!sent) {
        return std::unexpected(sent.error());
    }
    if (*sent != len) {
        return std::unexpected(common::IoErr::Invalid);
    }
    // A successful direct send proves the socket it left through is
    // writable. The write direction is Ready now and takes no readiness
    // notification, so mirror one for the scheduler: without this, a
    // registered write callback would wait for a Blocked→Ready transition
    // that never comes.
    if (&socket == socket_.get() ? write_blocked_ : preferred_write_blocked_) {
        write_ready_ = true;
        schedule_io_pump();
    }
    return {};
}

net::UdpSocket &QuicUdpEndpoint::send_socket_for(const net::UdpPacketSendSpec &spec) noexcept {
    if (preferred_socket_ && spec.local.port() == preferred_port_) {
        return *preferred_socket_;
    }
    return *socket_;
}

async::Task<common::IoResult<QuicUdpReceiveResult>> QuicUdpEndpoint::recv_once() noexcept {
    if (!valid() || !read_buffer_) {
        co_return std::unexpected(common::IoErr::BadFd);
    }
    if (started_ || read_callback_registered_) {
        co_return std::unexpected(common::IoErr::Busy);
    }

    auto recv = co_await socket_->recv_packet(read_buffer_.get(), kQuicUdpDefaultReadBufferSize);
    if (!recv) {
        co_return std::unexpected(recv.error());
    }
    co_return process_datagram(read_buffer_.get(), *recv, loop_.now());
}

QuicUdpEndpoint::ReceivePumpResult QuicUdpEndpoint::pump_receive() noexcept {
    ReceivePumpResult result{};
    FIBER_ASSERT(loop_.in_loop());
    FIBER_ASSERT(read_buffer_ != nullptr);

    auto budget_available = [&]() noexcept {
        return result.datagrams_received < options_.max_recv_datagrams_per_wakeup &&
               result.bytes_received < options_.max_recv_bytes_per_wakeup;
    };

    auto drain_pending = [&]() noexcept {
        while (!closing_ && recv_pending_count_ != 0 && budget_available()) {
            net::UdpPacketRecvSlot &slot = recv_slots_[recv_pending_index_];
            ++recv_pending_index_;
            --recv_pending_count_;
            ++result.datagrams_received;
            result.bytes_received += slot.result.size;
            (void) process_datagram(static_cast<std::uint8_t *>(slot.buf), slot.result, loop_.now());
        }
        if (recv_pending_count_ == 0) {
            recv_pending_index_ = 0;
        }
    };

    // One socket's non-blocking receive loop. The recv slots are shared, so
    // only one socket's batch is pending at a time: a batch is fully drained
    // before the other socket is polled. The ready flag is cleared only after
    // the socket ran dry (WouldBlock or an empty batch) — exhaustion is what
    // re-arms the epoll edge.
    auto recv_from = [&](net::UdpSocket &socket, bool &read_ready_flag) noexcept {
        if (!read_ready_flag) {
            return;
        }
        while (!closing_ && recv_pending_count_ == 0 && budget_available()) {
            auto received = socket.try_recv_packets(recv_slots_.data(), options_.recv_batch_size);
            if (!received) {
                if (received.error() == common::IoErr::WouldBlock) {
                    read_ready_flag = false;
                } else {
                    result.error = received.error();
                }
                return;
            }
            if (*received == 0) {
                read_ready_flag = false;
                return;
            }
            recv_pending_index_ = 0;
            recv_pending_count_ = *received;
            drain_pending();
        }
    };

    drain_pending();
    // Main socket first, then the preferred-address socket.
    recv_from(*socket_, read_ready_);
    if (result.error == common::IoErr::None && !closing_ && preferred_socket_) {
        recv_from(*preferred_socket_, preferred_read_ready_);
    }

    result.needs_reschedule = !closing_ && (recv_pending_count_ != 0 || read_ready_ || preferred_read_ready_);
    return result;
}

common::IoErr QuicUdpEndpoint::sync_socket_callbacks() noexcept {
    if (!socket_ || !socket_->valid()) {
        return common::IoErr::BadFd;
    }

    // Both sockets have persistent ET read interest once started. Write
    // notifications are per-socket and subscribed only after backpressure on
    // that socket (pacing and congestion use their own wakeups), so the
    // Ready-at-subscribe trick below can only fire for a socket that actually
    // owes a Blocked→Ready edge.
    const bool want_read = started_ && !closing_;
    const common::IoErr err =
            sync_one_socket_callbacks(*socket_, want_read, write_blocked_ && send_scheduler_.has_work() && !closing_,
                                      read_callback_registered_, write_callback_registered_, read_ready_,
                                      &QuicUdpEndpoint::on_socket_read_ready, &QuicUdpEndpoint::on_socket_write_ready);
    if (err != common::IoErr::None) {
        return err;
    }
    if (preferred_socket_ && preferred_socket_->valid()) {
        return sync_one_socket_callbacks(
                *preferred_socket_, want_read, preferred_write_blocked_ && send_scheduler_.has_work() && !closing_,
                preferred_read_callback_registered_, preferred_write_callback_registered_, preferred_read_ready_,
                &QuicUdpEndpoint::on_preferred_socket_read_ready, &QuicUdpEndpoint::on_preferred_socket_write_ready);
    }
    return common::IoErr::None;
}

common::IoErr QuicUdpEndpoint::sync_one_socket_callbacks(net::UdpSocket &socket, bool want_read, bool want_write,
                                                         bool &read_registered, bool &write_registered,
                                                         bool &read_ready_flag,
                                                         void (*read_cb)(void *, common::IoErr) noexcept,
                                                         void (*write_cb)(void *, common::IoErr) noexcept) noexcept {
    // A direction whose fd still tests Ready must be advanced by pumping, not
    // by subscribing: a Ready direction takes no subscription and produces no
    // Blocked→Ready transition to fire one. Treat it as an immediate wakeup.
    if (want_read && !read_registered && socket.read_ready()) {
        read_ready_flag = true;
        io_pump_again_ = true;
    } else if (want_read && !read_registered) {
        const common::IoErr err = socket.set_read_callback(read_cb, this);
        if (err != common::IoErr::None) {
            return err;
        }
        read_registered = true;
    }
    // write_ready_ is shared: any send-blocked socket becoming writable
    // re-arms the outbound pump.
    if (want_write && !write_registered && socket.write_ready()) {
        write_ready_ = true;
        io_pump_again_ = true;
    } else if (want_write && !write_registered) {
        const common::IoErr err = socket.set_write_callback(write_cb, this);
        if (err != common::IoErr::None) {
            return err;
        }
        write_registered = true;
    }
    if (!want_read && read_registered) {
        const common::IoErr err = socket.clear_read_callback(read_cb, this);
        if (err != common::IoErr::None) {
            return err;
        }
        read_registered = false;
    }
    if (!want_write && write_registered) {
        const common::IoErr err = socket.clear_write_callback(write_cb, this);
        if (err != common::IoErr::None) {
            return err;
        }
        write_registered = false;
    }
    return common::IoErr::None;
}

void QuicUdpEndpoint::clear_socket_callbacks() noexcept {
    if (socket_ && socket_->valid()) {
        if (read_callback_registered_) {
            (void) socket_->clear_read_callback(&QuicUdpEndpoint::on_socket_read_ready, this);
            read_callback_registered_ = false;
        }
        if (write_callback_registered_) {
            (void) socket_->clear_write_callback(&QuicUdpEndpoint::on_socket_write_ready, this);
            write_callback_registered_ = false;
        }
    } else {
        read_callback_registered_ = false;
        write_callback_registered_ = false;
    }
    if (preferred_socket_ && preferred_socket_->valid()) {
        if (preferred_read_callback_registered_) {
            (void) preferred_socket_->clear_read_callback(&QuicUdpEndpoint::on_preferred_socket_read_ready, this);
            preferred_read_callback_registered_ = false;
        }
        if (preferred_write_callback_registered_) {
            (void) preferred_socket_->clear_write_callback(&QuicUdpEndpoint::on_preferred_socket_write_ready, this);
            preferred_write_callback_registered_ = false;
        }
    } else {
        preferred_read_callback_registered_ = false;
        preferred_write_callback_registered_ = false;
    }
}

void QuicUdpEndpoint::schedule_io_pump(bool next_turn) noexcept {
    if (!initialized_ || closing_) {
        return;
    }
    FIBER_ASSERT(loop_.in_loop());
    if (io_pump_running_) {
        io_pump_again_ = true;
        return;
    }
    if (io_pump_entry_.is_in_queue()) {
        return;
    }
    if (next_turn) {
        // Budget-bounded continuation: yield to the poll first.
        loop_.post_next<QuicUdpEndpoint, &QuicUdpEndpoint::io_pump_entry_, &QuicUdpEndpoint::on_io_pump>(*this);
        return;
    }
    loop_.post_local<QuicUdpEndpoint, &QuicUdpEndpoint::io_pump_entry_, &QuicUdpEndpoint::on_io_pump>(*this);
}

void QuicUdpEndpoint::drive_io() noexcept {
    if (!initialized_ || closing_) {
        return;
    }
    FIBER_ASSERT(loop_.in_loop());
    if (io_pump_running_) {
        io_pump_again_ = true;
        return;
    }

    io_pump_running_ = true;
    io_pump_again_ = false;
    bool needs_reschedule = false;

    auto pump_inbound = [&]() noexcept -> bool {
        if (!started_ || (!read_ready_ && !preferred_read_ready_)) {
            return true;
        }
        const ReceivePumpResult result = pump_receive();
        if (result.error != common::IoErr::None) {
            fail_io();
            return false;
        }
        needs_reschedule = needs_reschedule || result.needs_reschedule;
        return !closing_;
    };

    auto pump_outbound = [&]() noexcept -> bool {
        if (!send_scheduler_.has_work()) {
            write_blocked_ = false;
            preferred_write_blocked_ = false;
            write_ready_ = false;
            return true;
        }
        // Either socket owing a Blocked→Ready edge holds the pump; write_ready_
        // is shared, so one socket going writable releases both.
        if ((write_blocked_ || preferred_write_blocked_) && !write_ready_) {
            return true;
        }

        write_ready_ = false;
        const QuicSendScheduler::PumpResult result = send_scheduler_.pump();
        write_blocked_ = result.write_blocked;
        preferred_write_blocked_ = result.write_blocked && result.blocked_preferred;
        needs_reschedule = needs_reschedule || result.needs_reschedule;
        return !closing_;
    };

    if (prefer_write_) {
        (void) pump_outbound();
        if (!closing_) {
            (void) pump_inbound();
        }
    } else {
        (void) pump_inbound();
        if (!closing_) {
            (void) pump_outbound();
        }
    }
    prefer_write_ = !prefer_write_;

    if (!closing_) {
        const common::IoErr callback_err = sync_socket_callbacks();
        if (callback_err != common::IoErr::None) {
            fail_io();
        }
    }

    io_pump_running_ = false;
    if (closing_) {
        read_buffer_.reset();
        recv_slots_ = {};
        recv_pending_index_ = 0;
        recv_pending_count_ = 0;
        send_plaintext_buffer_.reset();
        send_buffer_.reset();
        return;
    }
    // Stopping on the pump budget with work left yields to the next turn;
    // work that arrived while pumping is resumed in this turn.
    if (needs_reschedule) {
        io_pump_again_ = false;
        schedule_io_pump(true);
    } else if (io_pump_again_) {
        io_pump_again_ = false;
        schedule_io_pump();
    }
}

void QuicUdpEndpoint::handle_socket_ready(bool preferred, event::IoEvent event, common::IoErr err) noexcept {
    if (preferred) {
        if (event == event::IoEvent::Read && err != common::IoErr::None) {
            preferred_read_callback_registered_ = false;
        }
        if (event == event::IoEvent::Write && err != common::IoErr::None) {
            preferred_write_callback_registered_ = false;
        }
    } else {
        if (event == event::IoEvent::Read && err != common::IoErr::None) {
            read_callback_registered_ = false;
        }
        if (event == event::IoEvent::Write && err != common::IoErr::None) {
            write_callback_registered_ = false;
        }
    }
    if (closing_) {
        return;
    }
    if (err != common::IoErr::None) {
        fail_io();
        return;
    }

    if (event == event::IoEvent::Read) {
        if (preferred) {
            preferred_read_ready_ = true;
        } else {
            read_ready_ = true;
        }
    } else {
        FIBER_ASSERT(event == event::IoEvent::Write);
        // Shared: any send-blocked socket becoming writable re-arms the
        // outbound pump.
        write_ready_ = true;
    }
    drive_io();
}

void QuicUdpEndpoint::on_socket_read_ready(void *ctx, common::IoErr err) noexcept {
    auto *endpoint = static_cast<QuicUdpEndpoint *>(ctx);
    FIBER_ASSERT(endpoint != nullptr);
    endpoint->handle_socket_ready(false, event::IoEvent::Read, err);
}

void QuicUdpEndpoint::on_socket_write_ready(void *ctx, common::IoErr err) noexcept {
    auto *endpoint = static_cast<QuicUdpEndpoint *>(ctx);
    FIBER_ASSERT(endpoint != nullptr);
    endpoint->handle_socket_ready(false, event::IoEvent::Write, err);
}

void QuicUdpEndpoint::on_preferred_socket_read_ready(void *ctx, common::IoErr err) noexcept {
    auto *endpoint = static_cast<QuicUdpEndpoint *>(ctx);
    FIBER_ASSERT(endpoint != nullptr);
    endpoint->handle_socket_ready(true, event::IoEvent::Read, err);
}

void QuicUdpEndpoint::on_preferred_socket_write_ready(void *ctx, common::IoErr err) noexcept {
    auto *endpoint = static_cast<QuicUdpEndpoint *>(ctx);
    FIBER_ASSERT(endpoint != nullptr);
    endpoint->handle_socket_ready(true, event::IoEvent::Write, err);
}

void QuicUdpEndpoint::on_io_pump(QuicUdpEndpoint *endpoint) noexcept {
    FIBER_ASSERT(endpoint != nullptr);
    endpoint->drive_io();
}

bool QuicUdpEndpoint::QuicConnectionDcidLess::operator()(const QuicConnectionIdIndex *left,
                                                         const QuicConnectionIdIndex *right) const noexcept {
    return compare_dcid_key(left->cid_key, right->cid_key) < 0;
}

std::uint64_t
QuicUdpEndpoint::hash_stateless_reset_token(const std::uint8_t token[kStatelessResetTokenLength]) noexcept {
    std::uint64_t hash = kFnvOffset;
    for (std::size_t i = 0; i < kStatelessResetTokenLength; ++i) {
        hash ^= token[i];
        hash *= kFnvPrime;
    }
    return hash;
}

std::uint64_t QuicUdpEndpoint::hash_stateless_peer(const net::SocketAddress &peer) noexcept {
    const net::IpAddress &ip = peer.ip();
    std::uint64_t hash = kFnvOffset;
    hash ^= ip.is_v4() ? 4U : 6U;
    hash *= kFnvPrime;

    // IPv4 is limited per address. IPv6 is limited per /64 so temporary
    // interface identifiers cannot trivially bypass the peer ceiling.
    const std::size_t len = ip.is_v4() ? net::IpAddress::kV4Size : net::IpAddress::kV6Size / 2;
    const std::uint8_t *bytes = ip.data();
    for (std::size_t i = 0; i < len; ++i) {
        hash ^= bytes[i];
        hash *= kFnvPrime;
    }
    return hash;
}

int QuicUdpEndpoint::compare_dcid_key(const QuicConnectionId &left, const QuicConnectionId &right) noexcept {
    if (left.hash() != right.hash()) {
        return left.hash() < right.hash() ? -1 : 1;
    }
    const std::size_t common_len = std::min(left.size(), right.size());
    if (common_len != 0) {
        const int cmp = std::memcmp(left.data(), right.data(), common_len);
        if (cmp != 0) {
            return cmp < 0 ? -1 : 1;
        }
    }
    if (left.size() == right.size()) {
        return 0;
    }
    return left.size() < right.size() ? -1 : 1;
}

QuicConnectionIdIndex *QuicUdpEndpoint::index_from_dcid_hook(common::IntrusiveRbTreeHook *hook) noexcept {
    if (hook == nullptr || !hook->linked()) {
        return nullptr;
    }
    return reinterpret_cast<QuicConnectionIdIndex *>(reinterpret_cast<std::uint8_t *>(hook) -
                                                     offsetof(QuicConnectionIdIndex, cid_hook));
}

const QuicConnectionIdIndex *QuicUdpEndpoint::index_from_dcid_hook(const common::IntrusiveRbTreeHook *hook) noexcept {
    if (hook == nullptr || !hook->linked()) {
        return nullptr;
    }
    return reinterpret_cast<const QuicConnectionIdIndex *>(reinterpret_cast<const std::uint8_t *>(hook) -
                                                           offsetof(QuicConnectionIdIndex, cid_hook));
}

QuicConnection *QuicUdpEndpoint::find_connection(const QuicConnectionId &dcid) noexcept {
    QuicConnectionIdIndex *node = dcid_tree_.root();
    while (node != nullptr) {
        const int cmp = compare_dcid_key(dcid, node->cid_key);
        if (cmp == 0) {
            return node->connection;
        }
        node = cmp < 0 ? index_from_dcid_hook(node->cid_hook.left) : index_from_dcid_hook(node->cid_hook.right);
    }
    return nullptr;
}

const QuicConnection *QuicUdpEndpoint::find_connection(const QuicConnectionId &dcid) const noexcept {
    const QuicConnectionIdIndex *node = dcid_tree_.root();
    while (node != nullptr) {
        const int cmp = compare_dcid_key(dcid, node->cid_key);
        if (cmp == 0) {
            return node->connection;
        }
        node = cmp < 0 ? index_from_dcid_hook(node->cid_hook.left) : index_from_dcid_hook(node->cid_hook.right);
    }
    return nullptr;
}

void QuicUdpEndpoint::detach_connection(QuicConnection &connection) noexcept {
    FIBER_ASSERT(&connection.loop() == &loop_);
    connection.cancel_all_timers();
    send_scheduler_.remove(connection);
    if (write_blocked_ && !send_scheduler_.has_work()) {
        schedule_io_pump();
    }
    unregister_connection_id(connection.original_dcid_index);
    for (QuicLocalConnectionIdSlot &slot: connection.local_cids_) {
        unregister_connection_id(slot.endpoint_index);
    }
    for (QuicRemoteConnectionIdSlot &slot: connection.remote_cids_) {
        unregister_stateless_reset_token(slot);
    }
    connections_.erase(connection);
    if (active_connection_count_ != 0) {
        --active_connection_count_;
    }

    // The lease keeps the connection alive until it is fully unindexed;
    // dropping it may be the final release, which destroys the connection.
    QuicConnection::Lease lease = std::move(connection.endpoint_lease_);
    connection.detach_from_endpoint();
    lease.reset();
}

void QuicUdpEndpoint::force_detach_connection(QuicConnection &connection) noexcept {
    connection.mark_closed();
    detach_connection(connection);
}

common::IoResult<QuicConnectionId> QuicUdpEndpoint::generate_connection_id() noexcept {
    std::uint8_t bytes[kQuicConnectionIdLength]{};
    if (RAND_bytes(bytes, sizeof(bytes)) != 1) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return QuicConnectionId::from_bytes(bytes, sizeof(bytes));
}

common::IoResult<QuicConnectionId> QuicUdpEndpoint::generate_unique_connection_id() noexcept {
    for (std::uint8_t attempt = 0; attempt < 8; ++attempt) {
        auto generated = generate_connection_id();
        if (!generated) {
            return std::unexpected(generated.error());
        }
        if (find_connection(*generated) == nullptr) {
            return *generated;
        }
    }
    return std::unexpected(common::IoErr::Already);
}

common::IoResult<void> QuicUdpEndpoint::register_connection_id(QuicConnection &connection, QuicConnectionIdIndex &index,
                                                               const QuicConnectionId &cid) noexcept {
    if (index.cid_hook.linked()) {
        return std::unexpected(common::IoErr::Already);
    }
    if (find_connection(cid) != nullptr) {
        return std::unexpected(common::IoErr::Already);
    }

    index.connection = &connection;
    index.cid_key = cid;
    dcid_tree_.insert(index);
    return {};
}

void QuicUdpEndpoint::unregister_connection_id(QuicConnectionIdIndex &index) noexcept {
    if (index.cid_hook.linked()) {
        dcid_tree_.erase(index);
    }
    index.connection = nullptr;
    index.cid_key = {};
}

void QuicUdpEndpoint::register_stateless_reset_token(QuicConnection &connection,
                                                     QuicRemoteConnectionIdSlot &slot) noexcept {
    QuicStatelessResetTokenIndex &index = slot.reset_token_index;
    if (index.linked || !slot.in_use || !slot.has_stateless_reset_token) {
        return;
    }

    index.connection = &connection;
    index.token = slot.stateless_reset_token;
    index.token_hash = hash_stateless_reset_token(slot.stateless_reset_token);
    const std::size_t bucket = index.token_hash % reset_token_buckets_.size();
    index.next = reset_token_buckets_[bucket];
    index.linked = true;
    reset_token_buckets_[bucket] = &index;
}

void QuicUdpEndpoint::unregister_stateless_reset_token(QuicRemoteConnectionIdSlot &slot) noexcept {
    QuicStatelessResetTokenIndex &index = slot.reset_token_index;
    if (!index.linked) {
        index = {};
        return;
    }

    const std::size_t bucket = index.token_hash % reset_token_buckets_.size();
    QuicStatelessResetTokenIndex **cursor = &reset_token_buckets_[bucket];
    while (*cursor != nullptr && *cursor != &index) {
        cursor = &(*cursor)->next;
    }
    FIBER_ASSERT(*cursor == &index);
    if (*cursor == &index) {
        *cursor = index.next;
    }
    index = {};
}

bool QuicUdpEndpoint::handle_peer_stateless_reset(const std::uint8_t *packet_data, std::size_t packet_len) noexcept {
    if (packet_data == nullptr || packet_len <= kStatelessResetTokenLength) {
        return false;
    }

    const std::uint8_t *token = packet_data + packet_len - kStatelessResetTokenLength;
    const std::uint64_t hash = hash_stateless_reset_token(token);
    QuicStatelessResetTokenIndex *index = reset_token_buckets_[hash % reset_token_buckets_.size()];
    bool matched = false;
    while (index != nullptr) {
        QuicStatelessResetTokenIndex *next = index->next;
        std::uint8_t diff = 0;
        if (index->token_hash == hash && index->token != nullptr) {
            for (std::size_t i = 0; i < kStatelessResetTokenLength; ++i) {
                diff |= static_cast<std::uint8_t>(token[i] ^ index->token[i]);
            }
            QuicConnection *connection = index->connection;
            if (diff == 0 && connection != nullptr && connection->attached_to_endpoint() &&
                !connection->terminal_closing()) {
                matched = true;
                connection->begin_draining(QuicCloseInfo{
                        .source = QuicCloseSource::StatelessReset,
                        .frame_kind = QuicCloseFrameKind::Transport,
                        .error_code = static_cast<std::uint64_t>(QuicErrorCode::NoError),
                        .frame_type = 0,
                });
            }
        }
        index = next;
    }
    return matched;
}

common::IoResult<void>
QuicUdpEndpoint::create_stateless_reset_token(const QuicConnectionId &cid,
                                              std::uint8_t out[kStatelessResetTokenLength]) const noexcept {
    if (out == nullptr || !options_.stateless_reset_secret_set) {
        return std::unexpected(common::IoErr::Invalid);
    }

    std::uint8_t message[1 + kMaxConnectionIdLength]{};
    message[0] = cid.size();
    if (!cid.empty()) {
        std::memcpy(message + 1, cid.data(), cid.size());
    }

    std::uint8_t digest[32]{};
    unsigned int digest_len = 0;
    if (HMAC(EVP_sha256(), options_.stateless_reset_secret.data(),
             static_cast<int>(options_.stateless_reset_secret.size()), message, 1 + cid.size(), digest,
             &digest_len) == nullptr) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (digest_len < kStatelessResetTokenLength) {
        return std::unexpected(common::IoErr::Invalid);
    }

    std::memcpy(out, digest, kStatelessResetTokenLength);
    return {};
}

const QuicUdpEndpoint::StatelessResponseLimit &
QuicUdpEndpoint::stateless_response_limit(QuicStatelessResponseKind kind) const noexcept {
    switch (kind) {
        case QuicStatelessResponseKind::StatelessReset:
            return options_.stateless_response_limits.stateless_reset;
        case QuicStatelessResponseKind::VersionNegotiation:
            return options_.stateless_response_limits.version_negotiation;
        case QuicStatelessResponseKind::Retry:
            return options_.stateless_response_limits.retry;
        case QuicStatelessResponseKind::InvalidTokenClose:
            return options_.stateless_response_limits.invalid_token_close;
        case QuicStatelessResponseKind::Count:
            break;
    }
    FIBER_ASSERT(false);
    return options_.stateless_response_limits.stateless_reset;
}

bool QuicUdpEndpoint::allow_stateless_response(QuicStatelessResponseKind kind, const net::SocketAddress &peer,
                                               std::chrono::steady_clock::time_point now) noexcept {
    const std::size_t kind_index = static_cast<std::size_t>(kind);
    if (kind_index >= kStatelessResponseKindCount) {
        FIBER_ASSERT(false);
        return false;
    }

    const StatelessResponseLimit &limit = stateless_response_limit(kind);
    if (limit.endpoint_per_second == 0 && limit.peer_per_second == 0) {
        return true;
    }

    const auto epoch_count = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
    const std::uint64_t epoch = static_cast<std::uint64_t>(epoch_count);
    if (!stateless_rate_.global_initialized || stateless_rate_.global_epoch != epoch) {
        stateless_rate_.global_epoch = epoch;
        stateless_rate_.global_used = {};
        stateless_rate_.global_initialized = true;
    }

    QuicStatelessPeerBucket *peer_bucket = nullptr;
    if (limit.peer_per_second != 0) {
        const std::uint64_t peer_hash = hash_stateless_peer(peer);
        QuicStatelessPeerBucket &bucket = stateless_rate_.peers[peer_hash % kQuicStatelessPeerBucketCount];
        if (!bucket.occupied || bucket.peer_hash != peer_hash || bucket.epoch != epoch) {
            bucket = {};
            bucket.peer_hash = peer_hash;
            bucket.epoch = epoch;
            bucket.occupied = true;
        }
        if (bucket.used[kind_index] >= limit.peer_per_second) {
            return false;
        }
        peer_bucket = &bucket;
    }

    if (limit.endpoint_per_second != 0 && stateless_rate_.global_used[kind_index] >= limit.endpoint_per_second) {
        return false;
    }

    if (peer_bucket != nullptr) {
        ++peer_bucket->used[kind_index];
    }
    if (limit.endpoint_per_second != 0) {
        ++stateless_rate_.global_used[kind_index];
    }
    return true;
}

common::IoResult<void> QuicUdpEndpoint::send_stateless_reset(const QuicPacketHeader &packet, std::uint8_t *out,
                                                             std::size_t out_cap,
                                                             const QuicReceivedDatagram &datagram) noexcept {
    // Mirrors nginx ngx_quic_send_stateless_reset: pick a random length in
    // [kQuicStatelessResetMinPacket, min(kQuicStatelessResetMaxPacket, pkt_len))
    // (or pkt_len-1 for tiny triggers), randomize the body, shape the first byte
    // as a short header, and append the 16-byte stateless_reset_token. The reset
    // is never larger than the triggering datagram (anti-amplification).
    const std::size_t pkt_len = packet.packet_len;

    std::size_t len;
    if (pkt_len <= kQuicStatelessResetMinPacket) {
        len = pkt_len - 1;
    } else {
        const std::size_t max = std::min(kQuicStatelessResetMaxPacket, pkt_len);
        std::uint16_t rndbytes = 0;
        if (RAND_bytes(reinterpret_cast<std::uint8_t *>(&rndbytes), sizeof(rndbytes)) != 1) {
            return std::unexpected(common::IoErr::Invalid);
        }
        len = (static_cast<std::size_t>(rndbytes) % (max - kQuicStatelessResetMinPacket)) +
              kQuicStatelessResetMinPacket;
    }

    if (len <= kStatelessResetTokenLength || len > out_cap) {
        return std::unexpected(common::IoErr::Invalid);
    }

    // Randomize everything except the final 16-byte token.
    if (RAND_bytes(out, len - kStatelessResetTokenLength) != 1) {
        return std::unexpected(common::IoErr::Invalid);
    }

    // Shape it as a short header: clear the long-header bit, set the fixed bit.
    out[0] &= ~kPacketFlagLong;
    out[0] |= kPacketFlagFixed;

    // Final 16 bytes = HMAC-SHA256(stateless_reset_secret, [len|dcid])[:16].
    auto token_ok = create_stateless_reset_token(packet.dcid, out + len - kStatelessResetTokenLength);
    if (!token_ok) {
        return std::unexpected(token_ok.error());
    }

    return send_direct_datagram(out, len, datagram);
}

common::IoResult<bool> QuicUdpEndpoint::fill_local_connection_ids(QuicConnection &connection) noexcept {
    if (connection.terminal_closing()) {
        return false;
    }

    const std::size_t target = connection.local_connection_id_target();
    bool queued = false;
    while (connection.active_local_connection_id_count() < target) {
        QuicLocalConnectionIdSlot *slot = connection.find_free_local_connection_id_slot();
        if (slot == nullptr) {
            return std::unexpected(common::IoErr::NoMem);
        }

        auto generated = generate_unique_connection_id();
        if (!generated) {
            return std::unexpected(generated.error());
        }

        auto registered = register_connection_id(connection, slot->endpoint_index, *generated);
        if (!registered) {
            return std::unexpected(registered.error());
        }

        slot->sequence_number = connection.next_local_cid_sequence_;
        slot->used = true;
        slot->advertised = false;

        std::uint8_t token[kStatelessResetTokenLength]{};
        auto token_created = create_stateless_reset_token(slot->endpoint_index.cid_key, token);
        if (!token_created) {
            unregister_connection_id(slot->endpoint_index);
            slot->sequence_number = 0;
            slot->used = false;
            slot->advertised = false;
            return std::unexpected(token_created.error());
        }

        auto frame_queued = connection.queue_new_connection_id_frame(*slot, token);
        if (!frame_queued) {
            unregister_connection_id(slot->endpoint_index);
            slot->sequence_number = 0;
            slot->used = false;
            slot->advertised = false;
            return std::unexpected(frame_queued.error());
        }

        slot->advertised = true;
#if FIBER_ENABLE_QLOG
        if (QuicQlogTrace *qlog = connection.qlog(); qlog != nullptr) {
            (void) qlog->emit_connection_id_updated(loop_.now(), true, nullptr, &slot->endpoint_index.cid_key,
                                                    slot->sequence_number);
        }
#endif
        ++connection.next_local_cid_sequence_;
        queued = true;
    }

    return queued;
}

common::IoResult<bool>
QuicUdpEndpoint::retire_local_connection_id_and_resend(QuicConnection &connection, std::uint64_t sequence_number,
                                                       const QuicConnectionId &packet_dcid) noexcept {
    if (sequence_number >= connection.next_local_cid_sequence_) {
        connection.close(QuicErrorCode::ProtocolViolation,
                         static_cast<std::uint64_t>(QuicFrameType::RetireConnectionId));
        return true;
    }

    QuicLocalConnectionIdSlot *slot = connection.find_local_connection_id_slot(sequence_number);
    if (slot == nullptr) {
        return false;
    }
    if (compare_dcid_key(slot->endpoint_index.cid_key, packet_dcid) == 0) {
        connection.close(QuicErrorCode::ProtocolViolation,
                         static_cast<std::uint64_t>(QuicFrameType::RetireConnectionId));
        return true;
    }

#if FIBER_ENABLE_QLOG
    const QuicConnectionId retired_cid = slot->endpoint_index.cid_key;
#endif
    unregister_connection_id(slot->endpoint_index);
    slot->sequence_number = 0;
    slot->used = false;
    slot->advertised = false;
#if FIBER_ENABLE_QLOG
    if (QuicQlogTrace *qlog = connection.qlog(); qlog != nullptr) {
        (void) qlog->emit_connection_id_updated(loop_.now(), true, &retired_cid, nullptr, sequence_number);
    }
#endif
    auto filled = fill_local_connection_ids(connection);
    if (!filled) {
        connection.close(QuicErrorCode::InternalError);
        return true;
    }
    return *filled;
}

common::IoResult<QuicUdpEndpoint::QuicInitialValidation>
QuicUdpEndpoint::validate_initial_address(const QuicPacketHeader &packet,
                                          const QuicReceivedDatagram &datagram) const noexcept {
    QuicInitialValidation validation{};
    validation.original_destination_connection_id = packet.dcid;

    if (packet.token.empty()) {
        if (options_.retry) {
            validation.action = QuicInitialValidationAction::SendRetry;
        }
        return validation;
    }

    if (!options_.address_validation_key_set) {
        if (options_.retry) {
            validation.action = QuicInitialValidationAction::SendRetry;
        }
        return validation;
    }

    auto checked = quic_validate_address_token(options_.address_validation_key, datagram.peer, quic_unix_seconds_now(),
                                               packet.version, packet.token);
    if (!checked) {
        return std::unexpected(checked.error());
    }

    switch (checked->status) {
        case QuicAddressTokenValidationStatus::Valid:
            validation.address_validated = true;
            if (checked->kind == QuicAddressTokenKind::Retry) {
                validation.retried = true;
                validation.original_destination_connection_id = checked->original_destination_connection_id;
                validation.retry_source_connection_id = packet.dcid;
            }
            return validation;

        case QuicAddressTokenValidationStatus::Garbage: {
            // The token could not be authenticated, so its purpose is unknown.
            // RFC 9000 §8.1.3 requires an unrecognized token to be treated as
            // an unvalidated address; only an authenticated Retry token can be
            // rejected with INVALID_TOKEN under the stricter §8.1.2 rule.
            if (options_.retry) {
                validation.action = QuicInitialValidationAction::SendRetry;
            }
            return validation;
        }

        case QuicAddressTokenValidationStatus::Invalid:
        case QuicAddressTokenValidationStatus::Expired:
            if (checked->kind == QuicAddressTokenKind::Retry) {
                validation.action = QuicInitialValidationAction::SendInvalidTokenClose;
                validation.close_reason = checked->status == QuicAddressTokenValidationStatus::Expired
                                                  ? kExpiredAddressValidationTokenReason
                                                  : kInvalidAddressValidationTokenReason;
                return validation;
            }
            if (options_.retry) {
                validation.action = QuicInitialValidationAction::SendRetry;
            }
            return validation;
    }

    return std::unexpected(common::IoErr::Invalid);
}

common::IoResult<void> QuicUdpEndpoint::queue_new_token(QuicConnection &connection, QuicPath &path) const noexcept {
    if (!options_.issue_new_token) {
        return {};
    }
    if (!options_.address_validation_key_set) {
        return std::unexpected(common::IoErr::Invalid);
    }

    const std::uint64_t expires =
            quic_unix_seconds_now() + static_cast<std::uint64_t>(options_.new_token_lifetime.count());
    auto token = quic_create_address_token(options_.address_validation_key, path.remote, expires,
                                           QuicAddressTokenKind::NewToken, connection.version(), nullptr);
    if (!token) {
        return std::unexpected(token.error());
    }

    QuicPacketNumberSpace &space = connection.packet_number_space(QuicEncryptionLevel::Application);
    QuicOutputFrame *frame = space.alloc_frame();
    if (frame == nullptr) {
        return std::unexpected(common::IoErr::NoMem);
    }

    frame->type = QuicFrameType::NewToken;
    auto copied = quic_output_frame_set_owned_data(*frame, token->bytes.data(), token->len);
    if (!copied) {
        space.release_frame(*frame);
        return std::unexpected(copied.error());
    }
    space.pending_frames.push_back(*frame);
    return {};
}

common::IoResult<QuicConnection *>
QuicUdpEndpoint::create_connection(const QuicPacketHeader &packet, const QuicReceivedDatagram &datagram,
                                   const QuicInitialValidation &validation) noexcept {
    if (!server_admission_enabled_ || options_.create_connection == nullptr) {
        return std::unexpected(common::IoErr::NotSupported);
    }
    if (find_connection(packet.dcid) != nullptr) {
        return std::unexpected(common::IoErr::Already);
    }
    if (active_connection_count_ >= options_.max_connections) {
        ++rejected_connection_count_;
        return std::unexpected(common::IoErr::NoMem);
    }

    QuicConnectionId local_connection_id{};
    bool generated_unique_cid = false;
    for (std::uint8_t attempt = 0; attempt < 8; ++attempt) {
        auto generated = generate_connection_id();
        if (!generated) {
            ++rejected_connection_count_;
            return std::unexpected(generated.error());
        }
        if (compare_dcid_key(*generated, packet.dcid) != 0 && find_connection(*generated) == nullptr) {
            local_connection_id = *generated;
            generated_unique_cid = true;
            break;
        }
    }
    if (!generated_unique_cid) {
        ++rejected_connection_count_;
        return std::unexpected(common::IoErr::Already);
    }

    QuicConnection::Options conn_options{};
    conn_options.role = QuicConnectionRole::Server;
    conn_options.version = packet.version;
    conn_options.local_addr = datagram.local;
    conn_options.remote_addr = datagram.peer;
    conn_options.original_destination_connection_id = validation.original_destination_connection_id;
    conn_options.initial_destination_connection_id = packet.dcid;
    conn_options.local_connection_id = local_connection_id;
    conn_options.remote_connection_id = packet.scid;
    conn_options.retry_source_connection_id = validation.retry_source_connection_id;
    conn_options.transport = options_.transport;
    conn_options.keepalive_interval = options_.keepalive_interval;
    conn_options.transport.max_ack_delay = options_.max_ack_delay;
    conn_options.transport.ack_delay_exponent = options_.ack_delay_exponent;
    conn_options.recv_flow = options_.recv_flow;
    conn_options.max_peer_bidirectional_streams = options_.transport.initial_max_streams_bidi;
    conn_options.max_peer_unidirectional_streams = options_.transport.initial_max_streams_uni;
    conn_options.has_retry_source_connection_id = validation.retried;
    conn_options.initial_path_validated = validation.address_validated;
    conn_options.server_tls = options_.tls;

    QuicConnection::Lease lease = options_.create_connection(options_.connection_owner, *this, conn_options);
    QuicConnection *connection = lease.get();
    if (connection == nullptr) {
        ++rejected_connection_count_;
        return std::unexpected(common::IoErr::NoMem);
    }
    FIBER_ASSERT(connection->on_destroy_ != nullptr);
    FIBER_ASSERT(&connection->endpoint() == this);

    auto registered = register_connection_id(*connection, connection->original_dcid_index, packet.dcid);
    if (!registered) {
        return std::unexpected(registered.error());
    }
    registered = register_connection_id(*connection, connection->local_cids_[0].endpoint_index, local_connection_id);
    if (!registered) {
        unregister_connection_id(connection->original_dcid_index);
        return std::unexpected(registered.error());
    }
    // The preferred_address transport parameter (RFC 9000 §9.6) carries one
    // connection ID issued exactly once, in the parameter itself, never via
    // NEW_CONNECTION_ID. Install it as slot 1 at admission — sequence 1, used
    // and advertised — and advance next_local_cid_sequence_ to 2, so the
    // first NEW_CONNECTION_ID fill_local_connection_ids issues starts at
    // sequence 2. The parameter is encoded after this install (TLS is
    // deferred past admission), so it always sees a live slot-1 CID.
    if (options_.transport.preferred_address_configured()) {
        auto preferred_cid = generate_unique_connection_id();
        if (!preferred_cid) {
            unregister_connection_id(connection->original_dcid_index);
            unregister_connection_id(connection->local_cids_[0].endpoint_index);
            return std::unexpected(preferred_cid.error());
        }
        registered = register_connection_id(*connection, connection->local_cids_[1].endpoint_index, *preferred_cid);
        if (!registered) {
            unregister_connection_id(connection->original_dcid_index);
            unregister_connection_id(connection->local_cids_[0].endpoint_index);
            return std::unexpected(registered.error());
        }
        connection->local_cids_[1].sequence_number = 1;
        connection->local_cids_[1].used = true;
        connection->local_cids_[1].advertised = true;
        connection->next_local_cid_sequence_ = 2;
    }
    // TLS (SSL_new) is deferred to QuicConnection::ensure_server_tls(),
    // invoked from quic_process_datagram after the first Initial packet is
    // authenticated. This avoids per-forged-packet SSL_new cost.
    hosted_.add();
    connection->attach_to_endpoint();
    connection->endpoint_lease_ = std::move(lease);
    connections_.push_back(*connection);
    ++active_connection_count_;
    return connection;
}

common::IoResult<QuicUdpReceiveResult>
QuicUdpEndpoint::process_datagram(std::uint8_t *data, net::UdpPacketRecvResult recv,
                                  std::chrono::steady_clock::time_point now) noexcept {
    if (data == nullptr || recv.truncated) {
        ++dropped_datagram_count_;
        return std::unexpected(recv.truncated ? common::IoErr::MessageTooLarge : common::IoErr::Invalid);
    }
    auto packet = quic_parse_packet_header(data, recv.size, static_cast<std::uint8_t>(kQuicConnectionIdLength));
    if (!packet) {
        ++dropped_datagram_count_;
        return std::unexpected(packet.error());
    }

    QuicReceivedDatagram datagram{};
    datagram.data = data;
    datagram.len = recv.size;
    datagram.peer = recv.peer;
    datagram.local = recv.local;
    datagram.ecn = recv.ecn;
    datagram.received_at = now;

    QuicConnection *connection = find_connection(packet->dcid);
    bool created = false;
    if (connection == nullptr) {
        if (!packet->long_header && handle_peer_stateless_reset(data, recv.size)) {
            return std::unexpected(common::IoErr::WouldBlock);
        }
        if (!server_admission_enabled_) {
            ++dropped_datagram_count_;
            return std::unexpected(common::IoErr::NotFound);
        }
        // RFC 9000 §10.3 / nginx ngx_quic_send_stateless_reset: a short-header
        // (1-RTT) packet addressed to a DCID we no longer recognize means this
        // endpoint has lost state. Send a stateless reset so the peer can tear
        // the dead connection down instead of waiting for a timeout. Long
        // headers (Initial/Handshake/0-RTT/Retry/VN) are NOT reset triggers and
        // keep their existing handling below.
        if (!packet->long_header) {
            if (packet->packet_len > kQuicStatelessResetMinTriggerSize) {
                if (!allow_stateless_response(QuicStatelessResponseKind::StatelessReset, datagram.peer, now)) {
                    ++dropped_datagram_count_;
                    ++rate_limited_stateless_response_count_;
                    return std::unexpected(common::IoErr::Invalid);
                }
                std::array<std::uint8_t, kQuicStatelessResponseBufferSize> out{};
                auto sent = send_stateless_reset(*packet, out.data(), out.size(), datagram);
                if (!sent) {
                    ++dropped_datagram_count_;
                    return std::unexpected(sent.error());
                }
                return std::unexpected(common::IoErr::WouldBlock);
            }
            // Too small to be a plausible short header, or rate-limited: drop
            // silently. No stateless reset is sent.
            ++dropped_datagram_count_;
            return std::unexpected(common::IoErr::Invalid);
        }
        // The Offered Versions of this deployment (RFC 9368 §5): an Initial
        // in a version outside the list gets the same Version Negotiation
        // reply as a globally unknown version.
        const std::span<const std::uint32_t> offered_versions = supported_versions();
        const auto version_offered = [offered_versions](std::uint32_t version) noexcept {
            for (const std::uint32_t candidate: offered_versions) {
                if (candidate == version) {
                    return true;
                }
            }
            return false;
        };
        if (packet->type == QuicPacketType::UnsupportedVersion ||
            (packet->type == QuicPacketType::Initial && !version_offered(packet->version))) {
            // RFC 9000 §5.2.2: an unsupported-version datagram that is too
            // small to initiate a connection in any supported version MUST be
            // dropped; the minimum Initial datagram size is 1200 bytes.
            if (recv.size < kMinInitialDatagramSize) {
                ++dropped_datagram_count_;
                return std::unexpected(common::IoErr::Invalid);
            }
            if (!allow_stateless_response(QuicStatelessResponseKind::VersionNegotiation, datagram.peer, now)) {
                ++dropped_datagram_count_;
                ++rate_limited_stateless_response_count_;
                return std::unexpected(common::IoErr::Invalid);
            }
            QuicPacketHeader response{};
            response.long_header = true;
            response.type = QuicPacketType::VersionNegotiation;
            response.flags = kPacketFlagLong | kPacketFlagFixed;
            response.dcid = packet->scid;
            response.scid = packet->dcid;

            // RFC 9000 §6.3: a server MAY append a reserved 0x?a?a?a?a
            // version to exercise the client's discard logic; it is never
            // selected.
            std::array<std::uint32_t, kQuicMaxEndpointVersions + 1> advertised{};
            std::size_t advertised_count = 0;
            for (const std::uint32_t offered: offered_versions) {
                advertised[advertised_count++] = offered;
            }
            advertised[advertised_count++] = quic_random_grease_version();

            std::array<std::uint8_t, kQuicStatelessResponseBufferSize> out{};
            QuicWriteCursor writer(out.data(), out.size());
            auto written =
                    quic_create_version_negotiation_packet(response, {advertised.data(), advertised_count}, writer);
            if (!written) {
                ++dropped_datagram_count_;
                return std::unexpected(written.error());
            }
            auto sent = send_direct_datagram(out.data(), *written, datagram);
            if (!sent) {
                ++dropped_datagram_count_;
                return std::unexpected(sent.error());
            }
            ++version_negotiation_sent_count_;
            return std::unexpected(common::IoErr::WouldBlock);
        }
        if (!packet->long_header || packet->type != QuicPacketType::Initial || !version_offered(packet->version) ||
            recv.size < kMinInitialDatagramSize) {
            ++dropped_datagram_count_;
            return std::unexpected(common::IoErr::Invalid);
        }

        auto validation = validate_initial_address(*packet, datagram);
        if (!validation) {
            ++dropped_datagram_count_;
            return std::unexpected(validation.error());
        }

        if (validation->action == QuicInitialValidationAction::SendRetry) {
            if (!allow_stateless_response(QuicStatelessResponseKind::Retry, datagram.peer, now)) {
                ++dropped_datagram_count_;
                ++rate_limited_stateless_response_count_;
                return std::unexpected(common::IoErr::Invalid);
            }
            QuicConnectionId retry_scid{};
            bool generated_unique_cid = false;
            for (std::uint8_t attempt = 0; attempt < 8; ++attempt) {
                auto generated = generate_connection_id();
                if (!generated) {
                    ++dropped_datagram_count_;
                    return std::unexpected(generated.error());
                }
                if (compare_dcid_key(*generated, packet->dcid) != 0 &&
                    compare_dcid_key(*generated, packet->scid) != 0 && find_connection(*generated) == nullptr) {
                    retry_scid = *generated;
                    generated_unique_cid = true;
                    break;
                }
            }
            if (!generated_unique_cid) {
                ++dropped_datagram_count_;
                return std::unexpected(common::IoErr::Already);
            }

            const std::uint64_t expires =
                    quic_unix_seconds_now() + static_cast<std::uint64_t>(options_.retry_token_lifetime.count());
            auto token = quic_create_address_token(options_.address_validation_key, datagram.peer, expires,
                                                   QuicAddressTokenKind::Retry, packet->version, &packet->dcid);
            if (!token) {
                ++dropped_datagram_count_;
                return std::unexpected(token.error());
            }

            std::array<std::uint8_t, kQuicStatelessResponseBufferSize> out{};
            QuicWriteCursor writer(out.data(), out.size());
            auto written = encode_retry_packet(*packet, retry_scid, *token, writer);
            if (!written) {
                ++dropped_datagram_count_;
                return std::unexpected(written.error());
            }
            auto sent = send_direct_datagram(out.data(), *written, datagram);
            if (!sent) {
                ++dropped_datagram_count_;
                return std::unexpected(sent.error());
            }
            return std::unexpected(common::IoErr::WouldBlock);
        }

        if (validation->action == QuicInitialValidationAction::SendInvalidTokenClose) {
            if (!allow_stateless_response(QuicStatelessResponseKind::InvalidTokenClose, datagram.peer, now)) {
                ++dropped_datagram_count_;
                ++rate_limited_stateless_response_count_;
                return std::unexpected(common::IoErr::Invalid);
            }
            std::array<std::uint8_t, kQuicStatelessResponseBufferSize> out{};
            QuicPacketPlaintext plaintext{.data = send_plaintext_buffer_.get(),
                                          .capacity = kQuicUdpDefaultPlaintextBufferSize};
            auto written = encode_invalid_token_close_packet(*this, *packet, datagram, validation->close_reason,
                                                             out.data(), out.size(), plaintext);
            if (!written) {
                ++dropped_datagram_count_;
                return std::unexpected(written.error());
            }
            auto sent = send_direct_datagram(out.data(), *written, datagram);
            if (!sent) {
                ++dropped_datagram_count_;
                return std::unexpected(sent.error());
            }
            return std::unexpected(common::IoErr::WouldBlock);
        }

        auto created_connection = create_connection(*packet, datagram, *validation);
        if (!created_connection) {
            ++dropped_datagram_count_;
            return std::unexpected(created_connection.error());
        }
        connection = *created_connection;
        created = true;
    }

    if (!created && connection->role() == QuicConnectionRole::Client && packet->long_header) {
        if (packet->type == QuicPacketType::Retry) {
            auto accepted = connection->handle_retry(*packet, datagram);
            if (!accepted) {
                connection->fail_client_connect(accepted.error());
                ++dropped_datagram_count_;
                return std::unexpected(accepted.error());
            }
            if (!*accepted) {
                ++dropped_datagram_count_;
                return std::unexpected(common::IoErr::WouldBlock);
            }
            QuicUdpReceiveResult out{};
            out.connection = connection;
            out.packet.packet_type = QuicPacketType::Retry;
            out.packet.level = QuicEncryptionLevel::Initial;
            out.packet.send_output = true;
            return out;
        }
        if (packet->type == QuicPacketType::VersionNegotiation) {
            ++version_negotiation_received_count_;
            (void) connection->handle_version_negotiation(*packet);
            return std::unexpected(common::IoErr::WouldBlock);
        }
    }

    auto result =
            quic_process_datagram(*connection, datagram, *packet, static_cast<std::uint8_t>(kQuicConnectionIdLength));
    if (!result) {
        ++dropped_datagram_count_;
        if (created) {
            force_detach_connection(*connection);
        }
        return std::unexpected(result.error());
    }

    QuicUdpReceiveResult out{};
    out.connection = connection;
    out.packet = *result;
    out.created = created;
    handle_receive_result(*connection, *result);
    return out;
}

void QuicUdpEndpoint::handle_receive_result(QuicConnection &connection,
                                            const QuicPacketProcessResult &result) noexcept {
    const QuicTime now = quic_time_ms(loop_.now());
    const auto applied_result = quic_apply_receive_result(connection, result, now);
    QuicReceiveApplyResult applied{};
    bool should_send = result.send_output;
    if (applied_result) {
        applied = *applied_result;
    } else {
        connection.close(QuicErrorCode::InternalError);
        should_send = true;
    }

    auto queue_token = [&](QuicPath *path) noexcept {
        if (path == nullptr) {
            return;
        }
        auto queued = queue_new_token(connection, *path);
        if (queued) {
            should_send = true;
        } else {
            connection.close(QuicErrorCode::InternalError);
            should_send = true;
        }
    };

    if (applied_result) {
        queue_token(applied.handshake_validated_path);
        if (result.path_validated && result.validated_path != applied.handshake_validated_path) {
            queue_token(result.validated_path);
        }
    }

    if (result.send_ack && !should_send) {
        QuicPacketNumberSpace &space = connection.packet_number_space(result.level);
        if (should_delay_ack(connection, space, now)) {
            const QuicTime remaining = connection.local_transport().max_ack_delay - (now - space.ack_delay_start);
            connection.arm_ack_timer(loop_.now() + remaining);
        } else {
            should_send = true;
        }
    }

    if (connection.closing()) {
        // arm_close_timer is idempotent; this is a safety net in case close() was
        // called without an EventLoop context (the 3*PTO timer must be armed before
        // we let the connection idle).
        connection.arm_close_timer();
    } else {
        connection.on_packet_processed();
        connection.arm_loss_detection_timer();
        connection.paths().arm_validation_timer();
    }

    // In Draining state we never send anything (RFC §10.2.2).
    if (connection.state() == QuicConnectionState::Draining || connection.state() == QuicConnectionState::Closed) {
        return;
    }

    // In Closing we may have CC frames queued by close() or by the packet processor
    // requeueing them in response to this datagram; in either case let the scheduler
    // flush them.
    if (connection.state() == QuicConnectionState::Closing) {
        if (connection_has_send_work(connection)) {
            schedule_send(connection);
        }
        return;
    }

    if (!should_send) {
        return;
    }

    schedule_send(connection);
}

bool QuicUdpEndpoint::should_delay_ack(const QuicConnection &connection, const QuicPacketNumberSpace &space,
                                       QuicTime now) noexcept {
    if (space.level != QuicEncryptionLevel::Application || !space.send_ack || space.pending_ack == kUnsetPacketNumber ||
        !space.pending_frames.empty() || space.send_ack_count >= kQuicMaxAckGap) {
        return false;
    }

    return now - space.ack_delay_start < connection.local_transport().max_ack_delay;
}

common::IoResult<QuicBuildSendResult>
QuicUdpEndpoint::build_path_control_datagram(QuicConnection &connection, QuicSendDatagram &datagram,
                                             QuicSendBuildState &build_state) noexcept {
    if (!valid() || datagram.data == nullptr || datagram.capacity == 0 || connection.closing()) {
        return QuicBuildSendResult{QuicBuildSendStatus::Closed};
    }

    QuicPacketNumberSpace &space = connection.packet_number_space(QuicEncryptionLevel::Application);
    const auto keys = quic_packet_keys(connection.crypto(), QuicEncryptionLevel::Application, true);
    if (!keys.ready()) {
        return QuicBuildSendResult{QuicBuildSendStatus::NoWork};
    }

    std::uint8_t *const data = datagram.data;
    const std::size_t capacity = datagram.capacity;

    for (QuicPath &candidate: connection.paths().paths()) {
        if (!candidate.allocated || candidate.pending_frames.empty()) {
            continue;
        }

        QuicOutputFrame *source = candidate.pending_frames.front();
        if (source == nullptr) {
            continue;
        }
        if (!quic_congestion_can_send(build_state.congestion, source->ignore_congestion)) {
            continue;
        }

        const std::size_t packet_limit =
                source->mtu_probe ? std::max(candidate.mtu, static_cast<std::size_t>(source->min_packet_len))
                                  : candidate.mtu;
        const std::size_t requested = std::min(capacity, packet_limit);
        QuicSendPathReservation &path_reservation = find_path_reservation(build_state, candidate);
        const std::size_t allowed =
                reserved_path_send_limit(connection.role(), candidate, path_reservation.sent, requested);
        if (allowed == 0) {
            continue;
        }

        QuicPacketHeader header{};
        quic_init_packet_header(header, space, connection.version_spec(), connection.key_phase());
        header.version = connection.version();
        header.dcid = candidate.remote_connection_id;
        header.scid = connection.local_connection_id();

        std::size_t min_packet_len = 0;
        if (source->min_packet_len != 0 && reserved_path_send_limit(connection.role(), candidate, path_reservation.sent,
                                                                    source->min_packet_len) >= source->min_packet_len) {
            min_packet_len = source->min_packet_len;
        }

        const std::size_t max_payload = quic_packet_payload_capacity(header, allowed);

        // Coalesce the path's pending control frames into this one packet
        // instead of spending a datagram per frame. This is a correctness
        // requirement, not just efficiency: the first packet an endpoint
        // puts on a path must carry a PATH_CHALLENGE of its own (RFC 9000
        // §8.2.1), and answering an incoming probe with a PATH_RESPONSE-only
        // packet leaves the new path unvalidated from this side until some
        // later packet — peers that wait for the sender's challenge before
        // migrating stall, and the interop runner's connectionmigration check
        // rejects a challenge-less first packet outright. Frames whose
        // packet-shaping flags differ from the front's (mtu-probe or
        // minimum-length class) stay queued: they change the budget the
        // front frame already fixed.
        QuicOutputFrameList coalesced{};
        std::size_t frames_len = 0;
        bool payload_has_padding = false;
        while (!candidate.pending_frames.empty()) {
            QuicOutputFrame *next = candidate.pending_frames.front();
            if (next->mtu_probe != source->mtu_probe || next->min_packet_len != source->min_packet_len) {
                break;
            }
            auto next_len = quic_output_frame_encoded_len(*next);
            if (!next_len) {
                while (!coalesced.empty()) {
                    candidate.pending_frames.push_front(*coalesced.pop_back());
                }
                return std::unexpected(next_len.error());
            }
            if (frames_len + *next_len > max_payload) {
                break;
            }
            frames_len += *next_len;
            payload_has_padding = payload_has_padding || next->type == QuicFrameType::Padding;
            coalesced.push_back(*candidate.pending_frames.pop_front());
        }
        if (coalesced.empty()) {
            // The front frame alone does not fit the packet budget; leave it
            // queued for a fresh attempt with a larger allowance.
            continue;
        }

        datagram = QuicSendDatagram{};
        datagram.data = data;
        datagram.capacity = allowed;
        datagram.path = &candidate;
        datagram.mtu_probe = source->mtu_probe;

        QuicPacketEncodeSpec spec{};
        spec.level = QuicEncryptionLevel::Application;
        spec.dcid = candidate.remote_connection_id;
        spec.scid = connection.local_connection_id();
        spec.frame_queue = &coalesced;
        spec.min_packet_len = min_packet_len;
        spec.max_packet_len = allowed;

        QuicPacketPlaintext plaintext{.data = send_plaintext_buffer_.get(),
                                      .capacity = kQuicUdpDefaultPlaintextBufferSize};
        auto encoded = quic_encode_packet(connection, spec, plaintext, datagram.data, datagram.capacity);
        if (!encoded) {
            while (!coalesced.empty()) {
                candidate.pending_frames.push_front(*coalesced.pop_back());
            }
            datagram = QuicSendDatagram{};
            datagram.data = data;
            datagram.capacity = capacity;
            if (encoded.error() == common::IoErr::NoMem) {
                continue;
            }
            return std::unexpected(encoded.error());
        }

        const QuicTime now = quic_time_ms(loop_.now());
        std::size_t frame_count = 0;
        bool accounted_packet = false;
        while (!coalesced.empty()) {
            QuicOutputFrame *frame = coalesced.pop_front();
            frame->packet_number = encoded->packet_number;
            frame->send_time = now;
            frame->packet_ack_eliciting = encoded->ack_eliciting;
            frame->packet_len = 0;
            if (encoded->ack_eliciting && !accounted_packet && quic_output_frame_ack_eliciting(frame->type)) {
                frame->packet_len = static_cast<std::uint32_t>(encoded->packet_len);
                accounted_packet = true;
            }
            space.sending_frames.push_back(*frame);
            ++frame_count;
        }

        QuicSendPacketRecord &packet = datagram.packets[0];
        packet = QuicSendPacketRecord{};
        packet.level = QuicEncryptionLevel::Application;
        packet.length = encoded->packet_len;
        packet.packet_number = encoded->packet_number;
        packet.ack_eliciting = encoded->ack_eliciting;
        packet.frame_count = frame_count;

        datagram.length = encoded->packet_len;
        datagram.packet_count = 1;
        datagram.pacing_controlled = encoded->ack_eliciting || payload_has_padding;
        datagram.spec.buf = datagram.data;
        datagram.spec.len = datagram.length;
        datagram.spec.peer = candidate.remote;
        datagram.spec.local = candidate.local;
        datagram.spec.has_local = !candidate.local.ip().is_unspecified();
        datagram.spec.ecn = choose_send_ecn(candidate, datagram, path_reservation.ecn_validation_sent);
        return QuicBuildSendResult{QuicBuildSendStatus::Encoded};
    }

    return QuicBuildSendResult{QuicBuildSendStatus::NoWork};
}

common::IoResult<QuicBuildSendResult> QuicUdpEndpoint::build_send_datagram(QuicConnection &connection,
                                                                           QuicSendDatagram &datagram,
                                                                           QuicSendBuildState &build_state,
                                                                           QuicBuildMode mode) noexcept {
    // In Closing state the connection has CC frames queued; the only way those
    // frames reach the wire is through this function. Draining and Closed never
    // send anything (RFC §10.2.2).
    if (!valid() || datagram.data == nullptr || datagram.capacity == 0 ||
        connection.state() == QuicConnectionState::Closed || connection.state() == QuicConnectionState::Draining) {
        return QuicBuildSendResult{QuicBuildSendStatus::Closed};
    }

    // Path-control frames (PATH_CHALLENGE / PATH_RESPONSE / NEW_CONNECTION_ID) are
    // suppressed once the connection is Closing — only the CC frame is allowed out.
    if (mode == QuicBuildMode::Normal && !connection.closing() && connection.has_path_send_work()) {
        auto path_control = build_path_control_datagram(connection, datagram, build_state);
        if (!path_control) {
            return std::unexpected(path_control.error());
        }
        if (path_control->status != QuicBuildSendStatus::NoWork) {
            return path_control;
        }
    }

    QuicPath *path = connection.active_path();
    if (path == nullptr) {
        return QuicBuildSendResult{QuicBuildSendStatus::Closed};
    }

    std::uint8_t *data = datagram.data;
    const std::size_t requested = std::min(datagram.capacity, path->mtu);
    datagram = QuicSendDatagram{};
    datagram.data = data;
    datagram.path = path;

    QuicSendPathReservation &path_reservation = find_path_reservation(build_state, *path);
    const std::size_t allowed = reserved_path_send_limit(connection.role(), *path, path_reservation.sent, requested);
    if (allowed == 0) {
        return QuicBuildSendResult{QuicBuildSendStatus::Blocked};
    }
    datagram.capacity = allowed;

    const QuicTime now = quic_time_ms(loop_.now());
    const std::size_t pad_level = padding_level_index(connection);
    QuicOutputFrame *sending_tails[kQuicSendLevelCount]{};
    for (std::size_t i = 0; i < kQuicSendLevelCount; ++i) {
        sending_tails[i] = connection.packet_number_space(kSendLevels[i]).sending_frames.back();
    }

    auto rollback_encoded = [&]() noexcept {
        for (std::size_t i = 0; i < kQuicSendLevelCount; ++i) {
            QuicPacketNumberSpace &space = connection.packet_number_space(kSendLevels[i]);
            restore_sending_frames_after(connection, space, sending_tails[i]);
        }
        datagram.length = 0;
        datagram.packet_count = 0;
    };

    for (std::size_t level_index = 0; level_index < kQuicSendLevelCount; ++level_index) {
        QuicEncryptionLevel level = kSendLevels[level_index];
        QuicPacketNumberSpace &space = connection.packet_number_space(level);
        if (!has_level_send_work(connection, level, space)) {
            continue;
        }

        if (level != QuicEncryptionLevel::EarlyData && should_delay_ack(connection, space, now)) {
            if (datagram.packet_count != 0) {
                break;
            }
            continue;
        }

        if (level != QuicEncryptionLevel::EarlyData) {
            auto generated_ack =
                    generate_ack_frame_into_pending(space, now, connection.local_transport().ack_delay_exponent);
            if (!generated_ack) {
                return std::unexpected(generated_ack.error());
            }
        }

        QuicSendPacketRecord &packet = datagram.packets[datagram.packet_count];
        packet = QuicSendPacketRecord{};
        packet.level = level;

        std::size_t min_packet_len = 0;
        if (level_index == pad_level && datagram.length < kMinInitialDatagramSize) {
            min_packet_len = kMinInitialDatagramSize - datagram.length;
            if (min_packet_len > datagram.capacity - datagram.length) {
                rollback_encoded();
                return QuicBuildSendResult{QuicBuildSendStatus::Blocked};
            }
        }

        const std::size_t max_packet_len = datagram.capacity - datagram.length;
        const auto keys = quic_packet_keys(connection.crypto(), level, true);
        if (!keys.ready()) {
            if (level == QuicEncryptionLevel::Application) {
                continue;
            }
            discard_pending_frames(connection, space);
            continue;
        }

        QuicPacketHeader header{};
        quic_init_packet_header(header, space, connection.version_spec(), connection.key_phase());
        header.version = connection.version();
        header.dcid = path->remote_connection_id;
        header.scid = connection.local_connection_id();
        if (level == QuicEncryptionLevel::EarlyData) {
            header.level = level;
            header.long_header = true;
            header.type = QuicPacketType::ZeroRtt;
            header.flags = kPacketFlagLong | kPacketFlagFixed | connection.version_spec().zero_rtt_type_bits |
                           static_cast<std::uint8_t>(header.pn_len - 1);
            header.protected_flags = header.flags;
        }
        if (connection.role() == QuicConnectionRole::Client && level == QuicEncryptionLevel::Initial) {
            const mem::IoBuf &token = connection.initial_token();
            header.token = {.data = token.readable_data(), .len = token.readable()};
        }

        const std::size_t min_payload = std::max(quic_packet_payload_capacity(header, min_packet_len),
                                                 static_cast<std::size_t>(4U - header.pn_len));
        const std::size_t max_payload = quic_packet_payload_capacity(header, max_packet_len);
        if (min_payload > max_payload) {
            continue;
        }
        std::uint8_t *packet_payload = send_plaintext_buffer_.get();
        constexpr std::size_t packet_payload_cap = kQuicUdpDefaultPlaintextBufferSize;
        if (packet_payload == nullptr || max_payload > packet_payload_cap) {
            rollback_encoded();
            return std::unexpected(common::IoErr::NoMem);
        }

        const bool ack_only = build_state.congestion.in_flight >= build_state.congestion.window;
        std::size_t payload_len = 0;
        bool payload_ack_eliciting = false;
        bool payload_has_padding = false;
        while (QuicOutputFrame *source = space.pending_frames.front()) {
            if (level == QuicEncryptionLevel::EarlyData && !source->zero_rtt) {
                break;
            }
            if (mode == QuicBuildMode::PacingExemptOnly && !pacing_exempt_frame_type(source->type)) {
                break;
            }
            if (ack_only && !ack_frame_type(source->type) && !source->ignore_congestion) {
                break;
            }

            if (payload_len >= max_payload) {
                break;
            }

            if (source->type == QuicFrameType::Stream) {
                QuicOutputFrame *frame = space.pending_frames.pop_front();
                if (frame == nullptr) {
                    packet = QuicSendPacketRecord{};
                    rollback_encoded();
                    return std::unexpected(common::IoErr::Invalid);
                }

                auto encoded_stream = encode_stream_frame_into_payload(connection, *frame, packet_payload + payload_len,
                                                                       max_payload - payload_len);
                if (!encoded_stream) {
                    space.release_frame(*frame);
                    packet = QuicSendPacketRecord{};
                    rollback_encoded();
                    return std::unexpected(encoded_stream.error());
                }
                if (*encoded_stream == QuicStreamFrameEncodeStatus::Skipped) {
                    const std::uint64_t stream_id = frame->u.stream.stream_id;
                    space.release_frame(*frame);
                    connection.drop_stream_send_ticket(stream_id);
                    continue;
                }
                if (*encoded_stream == QuicStreamFrameEncodeStatus::Blocked) {
                    space.pending_frames.push_front(*frame);
                    break;
                }

                payload_len += frame->encoded_len;
                payload_ack_eliciting = true;
                space.sending_frames.push_back(*frame);
                ++packet.frame_count;
                if (!frame->u.stream.has_length) {
                    // LEN-less STREAM data extends to the end of the packet.
                    // The send queue only omits LEN when it fills the capacity,
                    // so packet protection cannot append padding either.
                    FIBER_ASSERT(payload_len == max_payload);
                    break;
                }
                continue;
            }

            auto frame_len = quic_output_frame_encoded_len(*source);
            if (!frame_len) {
                packet = QuicSendPacketRecord{};
                rollback_encoded();
                return std::unexpected(frame_len.error());
            }

            if (payload_len + *frame_len > max_payload) {
                auto split = split_crypto_frame(space, *source, max_payload - payload_len);
                if (!split) {
                    packet = QuicSendPacketRecord{};
                    rollback_encoded();
                    return std::unexpected(split.error());
                }
                if (*split == QuicSplitFrameResult::Declined) {
                    break;
                }
                frame_len = quic_output_frame_encoded_len(*source);
                if (!frame_len) {
                    packet = QuicSendPacketRecord{};
                    rollback_encoded();
                    return std::unexpected(frame_len.error());
                }
            }

            QuicOutputFrame *frame = space.pending_frames.pop_front();
            if (frame == nullptr) {
                packet = QuicSendPacketRecord{};
                rollback_encoded();
                return std::unexpected(common::IoErr::Invalid);
            }
            space.sending_frames.push_back(*frame);
            packet.sends_ack = packet.sends_ack || frame == &space.ack_frame;
            payload_ack_eliciting = payload_ack_eliciting || quic_output_frame_ack_eliciting(frame->type);
            payload_has_padding = payload_has_padding || frame->type == QuicFrameType::Padding;

            QuicWriteCursor payload_writer(packet_payload + payload_len, max_payload - payload_len);
            auto written = quic_create_output_frame(&payload_writer, *frame);
            if (!written) {
                packet = QuicSendPacketRecord{};
                rollback_encoded();
                return std::unexpected(written.error());
            }
            payload_len += *written;
            ++packet.frame_count;
            if (frame->pto_probe && frame->type == QuicFrameType::Ping) {
                // A queued PING probe isolates itself into its own packet so a
                // PTO expiration produces two separate probe packets (RFC 9002
                // §6.2.2). PTO-retransmitted CRYPTO keeps the coalesced shape
                // of the original flight instead: one padded datagram carries
                // the whole retransmission, which matters under loss and the
                // anti-amplification limit where one frame per packet burns
                // budget 1.5x faster and needs every small datagram delivered.
                break;
            }
        }

        if (packet.frame_count == 0) {
            packet = QuicSendPacketRecord{};
            if (!space.pending_frames.empty()) {
                if (mode == QuicBuildMode::PacingExemptOnly) {
                    continue;
                }
                if (datagram.packet_count != 0) {
                    break;
                }
                return QuicBuildSendResult{QuicBuildSendStatus::Blocked};
            }
            continue;
        }

        QuicPacketEncodeSpec spec{};
        spec.level = level;
        spec.dcid = path->remote_connection_id;
        spec.scid = connection.local_connection_id();
        if (connection.role() == QuicConnectionRole::Client && level == QuicEncryptionLevel::Initial) {
            const mem::IoBuf &token = connection.initial_token();
            spec.token = {.data = token.readable_data(), .len = token.readable()};
        }
        spec.payload = packet_payload;
        spec.payload_len = payload_len;
        spec.payload_frame_count = packet.frame_count;
        spec.payload_ack_eliciting = payload_ack_eliciting;
        spec.min_packet_len = min_packet_len;
        spec.max_packet_len = max_packet_len;

        QuicPacketPlaintext plaintext{.data = packet_payload, .capacity = packet_payload_cap};
        auto encoded = quic_encode_packet(connection, spec, plaintext, datagram.data + datagram.length,
                                          datagram.capacity - datagram.length);
        if (!encoded) {
            restore_sending_frames_after(connection, space, sending_tails[level_index]);
            packet = QuicSendPacketRecord{};
            if (encoded.error() == common::IoErr::NotFound) {
                discard_pending_frames(connection, space);
                continue;
            }
            rollback_encoded();
            return std::unexpected(encoded.error());
        }

        packet.length = encoded->packet_len;
        packet.packet_number = encoded->packet_number;
        packet.ack_eliciting = encoded->ack_eliciting;
        datagram.pacing_controlled = datagram.pacing_controlled ||
                                     (mode == QuicBuildMode::Normal && (encoded->ack_eliciting || payload_has_padding));

        bool accounted_packet = false;
        QuicOutputFrame *first_encoded = sending_tails[level_index] == nullptr
                                                 ? space.sending_frames.front()
                                                 : space.sending_frames.next_of(*sending_tails[level_index]);
        for (QuicOutputFrame *frame = first_encoded; frame != nullptr; frame = space.sending_frames.next_of(*frame)) {
            frame->packet_number = encoded->packet_number;
            frame->send_time = now;
            frame->packet_ack_eliciting = encoded->ack_eliciting;
            frame->packet_len = 0;
            if (encoded->ack_eliciting && !accounted_packet && quic_output_frame_ack_eliciting(frame->type)) {
                frame->packet_len = static_cast<std::uint32_t>(encoded->packet_len);
                accounted_packet = true;
            }
        }

        datagram.length += encoded->packet_len;
        ++datagram.packet_count;
    }

    if (datagram.packet_count == 0) {
        return QuicBuildSendResult{QuicBuildSendStatus::NoWork};
    }

    datagram.spec.buf = datagram.data;
    datagram.spec.len = datagram.length;
    datagram.spec.peer = path->remote;
    datagram.spec.local = path->local;
    datagram.spec.has_local = !path->local.ip().is_unspecified();
    datagram.spec.ecn = choose_send_ecn(*path, datagram, path_reservation.ecn_validation_sent);
    return QuicBuildSendResult{QuicBuildSendStatus::Encoded};
}

void QuicUdpEndpoint::commit_send_datagram(QuicConnection &connection, const QuicSendDatagram &datagram) noexcept {
    bool sent_ack_eliciting = false;
    const std::uint64_t path_seqnum = datagram.path != nullptr ? datagram.path->seqnum : kQuicNoPathSeqnum;
    const bool ecn_validation_probe = datagram.spec.ecn != net::UdpEcn::Unspecified && datagram.path != nullptr &&
                                      datagram.path->ecn_state == QuicEcnState::Testing;

    record_sent_ecn_counters(connection, datagram);

    for (std::size_t packet_index = 0; packet_index < datagram.packet_count; ++packet_index) {
        const QuicSendPacketRecord &packet = datagram.packets[packet_index];
        QuicPacketNumberSpace &space = connection.packet_number_space(packet.level);
#if FIBER_ENABLE_QLOG
        QuicQlogTrace *qlog = connection.qlog();
        std::array<QuicQlogFrameSummary, 64> qlog_frames{};
        std::size_t qlog_frame_count = 0;
        bool qlog_zero_rtt = false;
        bool qlog_pto_probe = false;
#endif
        for (std::size_t frame_index = 0; frame_index < packet.frame_count; ++frame_index) {
            QuicOutputFrame *frame = space.sending_frames.pop_front();
            FIBER_ASSERT(frame != nullptr);
            FIBER_ASSERT(frame->packet_number == packet.packet_number);
#if FIBER_ENABLE_QLOG
            if (qlog != nullptr) {
                qlog_zero_rtt = qlog_zero_rtt || frame->zero_rtt;
                qlog_pto_probe = qlog_pto_probe || frame->pto_probe;
                if (qlog_frame_count < qlog_frames.size()) {
                    qlog_frames[qlog_frame_count++] = QuicQlogFrameSummary::from_output(*frame);
                }
            }
#endif
            if (frame == &space.ack_frame) {
                space.send_ack = false;
                space.send_ack_count = 0;
                if (packet.level == QuicEncryptionLevel::Application) {
                    connection.cancel_ack_timer();
                }
            }

            if (ack_frame_type(frame->type)) {
                space.release_frame(*frame);
                continue;
            }

            if (frame->packet_ack_eliciting && !connection.closing()) {
                if (frame->packet_len != 0) {
                    quic_congestion_on_packet_sent(connection.congestion(), frame->packet_len, true, false);
                }
                frame->packet_ecn = datagram.spec.ecn;
                frame->packet_path_seqnum = path_seqnum;
                frame->packet_ecn_validation_probe = ecn_validation_probe;
                if (frame->mtu_probe && frame->path != nullptr) {
                    for (std::uint64_t &packet_number: frame->path->mtu_packet_numbers) {
                        if (packet_number == kUnsetPacketNumber) {
                            packet_number = frame->packet_number;
                            break;
                        }
                    }
                }
                space.sent_frames.push_back(*frame);
                sent_ack_eliciting = true;
            } else {
                space.release_frame(*frame);
            }
        }
#if FIBER_ENABLE_QLOG
        if (qlog != nullptr) {
            QuicPacketType qlog_type = QuicPacketType::Short;
            if (packet.level == QuicEncryptionLevel::Initial) {
                qlog_type = QuicPacketType::Initial;
            } else if (packet.level == QuicEncryptionLevel::Handshake) {
                qlog_type = QuicPacketType::Handshake;
            } else if (packet.level == QuicEncryptionLevel::EarlyData || qlog_zero_rtt) {
                qlog_type = QuicPacketType::ZeroRtt;
            }
            std::string_view trigger{};
            if (qlog_pto_probe) {
                trigger = "pto_probe";
            } else if (datagram.mtu_probe) {
                trigger = "mtu_probe";
            }
            (void) qlog->emit_packet_sent(connection.loop().now(), qlog_type, packet.packet_number, packet.length,
                                          std::span<const QuicQlogFrameSummary>(qlog_frames.data(), qlog_frame_count),
                                          trigger);
        }
#endif
    }

    if (datagram.path != nullptr) {
        connection.record_path_sent(*datagram.path, datagram.length);
    }
    if (sent_ack_eliciting) {
        connection.on_ack_eliciting_packet_sent();
        connection.arm_loss_detection_timer();
    }
#if FIBER_ENABLE_QLOG
    if (QuicQlogTrace *qlog = connection.qlog()) {
        (void) qlog->maybe_emit_recovery_metrics(connection.loop().now(), connection.rtt(), connection.congestion(),
                                                 connection.pacer(), connection.pto_count());
    }
#endif
}

void QuicUdpEndpoint::rollback_send_datagram(QuicConnection &connection, const QuicSendDatagram &datagram) noexcept {
    for (std::size_t packet_index = datagram.packet_count; packet_index != 0; --packet_index) {
        const QuicSendPacketRecord &packet = datagram.packets[packet_index - 1];
        QuicPacketNumberSpace &space = connection.packet_number_space(packet.level);
        for (std::size_t frame_index = 0; frame_index < packet.frame_count; ++frame_index) {
            QuicOutputFrame *frame = space.sending_frames.pop_back();
            FIBER_ASSERT(frame != nullptr);
            FIBER_ASSERT(frame->packet_number == packet.packet_number);
            restore_sending_frame(connection, space, *frame);
        }
    }
}

void QuicUdpEndpoint::finish_send_batch(QuicConnection &connection) noexcept {
    const QuicTime now = quic_time_ms(loop_.now());
    quic_congestion_on_idle(connection.congestion(), !connection_has_send_work(connection), now);
}

bool QuicUdpEndpoint::connection_has_send_work(const QuicConnection &connection) const noexcept {
    return connection.has_path_send_work() ||
           has_packet_space_work(connection.packet_number_space(QuicEncryptionLevel::Initial)) ||
           has_packet_space_work(connection.packet_number_space(QuicEncryptionLevel::Handshake)) ||
           has_packet_space_work(connection.packet_number_space(QuicEncryptionLevel::Application));
}

} // namespace fiber::quic
