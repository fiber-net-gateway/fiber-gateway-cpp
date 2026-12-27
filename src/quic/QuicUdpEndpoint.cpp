#include <fiber/quic/QuicUdpEndpoint.h>

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstring>
#include <expected>
#include <new>
#include <unistd.h>

#include <openssl/mem.h>
#include <openssl/rand.h>

#include <fiber/common/Assert.h>
#include <fiber/net/TlsParams.h>
#include <fiber/quic/QuicCongestion.h>
#include "quic/QuicCrypto.h"
#include "quic/QuicPacketCodec.h"
#include "quic/QuicTransportCodec.h"

namespace fiber::quic {

namespace {

inline constexpr std::size_t kQuicStatelessResponseBufferSize = 1500;
inline constexpr std::uint8_t kLongReservedBitsMask = 0x0c;

[[nodiscard]] std::uint64_t quic_hash_mix(std::uint64_t a, std::uint64_t b) noexcept {
    const unsigned __int128 prod = static_cast<unsigned __int128>(a) * b;
    return static_cast<std::uint64_t>(prod) ^ static_cast<std::uint64_t>(prod >> 64U);
}

[[nodiscard]] std::size_t compute_max_hash_buckets(std::size_t max_connections, std::size_t per_connection) noexcept {
    constexpr std::size_t kMinBuckets = 16;
    constexpr std::size_t kMaxBuckets = std::size_t{1} << 22U;
    std::size_t target = 0;
    if (__builtin_mul_overflow(max_connections, per_connection, &target) || target >= kMaxBuckets) {
        return kMaxBuckets;
    }
    return std::bit_ceil(std::max(target, kMinBuckets));
}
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

[[nodiscard]] std::size_t compute_recv_slot_stride(std::size_t slot_capacity) noexcept {
    // Round up to a 64-byte cache line and ensure an odd multiple of 64 bytes
    // so consecutive slots walk across all L1d/L2 cache sets instead of
    // aliasing onto the exact same set (as 65536 B / 2^N strides do).
    const std::size_t aligned = (slot_capacity + 63U) & ~std::size_t{63};
    return ((aligned / 64U) % 2U == 0U) ? (aligned + 64U) : aligned;
}

[[nodiscard]] common::IoResult<std::size_t> encode_invalid_token_close_packet(const QuicPacketHeader &packet,
                                                                              const char *reason, std::uint8_t *out,
                                                                              std::size_t out_cap,
                                                                              QuicPacketPlaintext plaintext) noexcept {
    if (reason == nullptr || out == nullptr || out_cap == 0 || plaintext.data == nullptr || plaintext.capacity == 0) {
        return std::unexpected(common::IoErr::Invalid);
    }

    const QuicVersionSpec *version = quic_version_spec(packet.version);
    if (version == nullptr || packet.dcid.empty()) {
        return std::unexpected(common::IoErr::Invalid);
    }

    const std::size_t reason_len = std::strlen(reason);
    std::uint8_t payload[256];
    QuicWriteCursor payload_writer(payload, sizeof(payload));
    if (!quic_write_varint(payload_writer, static_cast<std::uint64_t>(QuicFrameType::ConnectionClose)) ||
        !quic_write_varint(payload_writer, static_cast<std::uint64_t>(QuicErrorCode::InvalidToken)) ||
        !quic_write_varint(payload_writer, 0) || !quic_write_varint(payload_writer, reason_len) ||
        !payload_writer.write_bytes(reinterpret_cast<const std::uint8_t *>(reason), reason_len)) {
        return std::unexpected(common::IoErr::MessageTooLarge);
    }

    QuicProtectionKeySlot write_slot{};
    auto installed = quic_derive_initial_key_slot(*version, packet.dcid, /*server_secret=*/true, write_slot);
    if (!installed) {
        return std::unexpected(installed.error());
    }

    QuicPacketEncodeSpec spec{};
    spec.level = QuicEncryptionLevel::Initial;
    spec.dcid = packet.scid;
    spec.scid = packet.dcid;
    spec.payload = payload;
    spec.payload_len = payload_writer.offset();
    spec.payload_frame_count = 1;
    spec.payload_ack_eliciting = false;
    spec.max_packet_len = out_cap;

    return quic_encode_stateless_initial_packet(*version, write_slot.view(), spec, plaintext, out, out_cap);
}

[[nodiscard]] common::IoResult<QuicSlice>
pre_verify_server_initial(const QuicVersionSpec &version, QuicPacketHeader &packet, std::uint8_t *datagram_data,
                          std::size_t datagram_len, std::uint8_t *plaintext_buf, std::size_t plaintext_cap,
                          QuicProtectionKeySlot &read_slot_out,
                          std::array<std::uint8_t, kQuicInitialSecretLength> &initial_secret_out) noexcept {
    if (datagram_data == nullptr || plaintext_buf == nullptr || packet.packet_len == 0 ||
        packet.packet_len > datagram_len || packet.ciphertext_len <= kAeadTagLength) {
        return std::unexpected(common::IoErr::Invalid);
    }

    auto derived = quic_derive_initial_key_slot(version, packet.dcid, /*server_secret=*/false, read_slot_out,
                                                &initial_secret_out);
    if (!derived) {
        return std::unexpected(derived.error());
    }

    auto unprotected = quic_remove_header_protection(packet, read_slot_out.view(), datagram_data, packet.packet_len);
    if (!unprotected) {
        return std::unexpected(unprotected.error());
    }
    auto read_pn = quic_read_packet_number(packet, kUnsetPacketNumber);
    if (!read_pn) {
        return std::unexpected(read_pn.error());
    }
    if (packet.ciphertext_len <= kAeadTagLength) {
        return std::unexpected(common::IoErr::Invalid);
    }
    const std::size_t plaintext_needed = packet.ciphertext_len - kAeadTagLength;
    if (plaintext_needed > plaintext_cap) {
        return std::unexpected(common::IoErr::MessageTooLarge);
    }

    auto opened = quic_decrypt_aead_payload(packet, read_slot_out.view(), plaintext_buf, plaintext_cap);
    if (!opened) {
        return std::unexpected(opened.error());
    }
    if (opened->empty() || (packet.flags & kLongReservedBitsMask) != 0) {
        return std::unexpected(common::IoErr::Invalid);
    }

    // Syntax-check all frames before allocating a QuicConnection so malformed
    // Initials are dropped without allocating connection/routing state.
    QuicReadCursor payload_reader(opened->data, opened->len);
    QuicInputFrame frame(QuicInputFrame::NoInit{});
    while (!payload_reader.empty()) {
        auto parsed = quic_parse_frame_for_receiver(QuicConnectionRole::Server, QuicEncryptionLevel::Initial,
                                                    payload_reader, frame);
        if (!parsed) {
            return std::unexpected(parsed.error());
        }
    }
    return *opened;
}

} // namespace

QuicUdpEndpoint::QuicUdpEndpoint(event::EventLoop &loop) noexcept :
    loop_(loop), socket_(loop), send_scheduler_(*this) {}

QuicUdpEndpoint::~QuicUdpEndpoint() {
    close();
    address_token_codec_.reset();
    clear_stateless_reset_hmac();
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
    const QuicPacketNumberSpace *initial = connection.find_packet_number_space(QuicEncryptionLevel::Initial);
    if (initial == nullptr) {
        return kQuicSendLevelCount;
    }
    // RFC 9000 §14.1: a client MUST expand every UDP datagram carrying an Initial
    // packet to 1200 bytes, ACK-only Initials included. A server is only held to
    // that floor when its Initial packet is ack-eliciting, but §14.1 also lets a
    // server discard any smaller Initial datagram — an unpadded client ACK never
    // reaches the peer's loss recovery, and its retransmission PTO never resets
    // (the nginx handshakeloss wedge).
    bool pad_datagram = connection.role() == QuicConnectionRole::Client && has_packet_space_work(*initial);
    if (!pad_datagram) {
        for (const QuicOutputFrame *frame = initial->pending_frames.front(); frame != nullptr;
             frame = initial->pending_frames.next_of(*frame)) {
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
    const QuicPacketNumberSpace &application = connection.application_space();
    if (connection.early_write_ready()) {
        const QuicOutputFrame *frame = application.pending_frames.front();
        if (frame != nullptr && frame->zero_rtt) {
            index = 1;
        }
    }
    if (const QuicPacketNumberSpace *handshake = connection.find_packet_number_space(QuicEncryptionLevel::Handshake);
        handshake != nullptr && !handshake->pending_frames.empty()) {
        index = 2;
    }
    if (connection.application_write_ready() && !application.pending_frames.empty()) {
        index = 3;
    }
    return index;
}

[[nodiscard]] bool has_level_send_work(const QuicConnection &connection, QuicEncryptionLevel level,
                                       const QuicPacketNumberSpace &space) noexcept {
    if (level == QuicEncryptionLevel::EarlyData) {
        const QuicOutputFrame *frame = space.pending_frames.front();
        return connection.early_write_ready() && frame != nullptr && frame->zero_rtt;
    }
    if (level == QuicEncryptionLevel::Application && !connection.application_write_ready()) {
        return false;
    }
    return has_packet_space_work(space);
}

[[nodiscard]] std::size_t send_space_index(QuicEncryptionLevel level) noexcept {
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

void restore_staged_frame(QuicConnection &connection, QuicPacketNumberSpace &space, QuicOutputFrame &frame) noexcept {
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

void rollback_packet_record(QuicConnection &connection, QuicPacketNumberSpace &space,
                            QuicSendPacketRecord &record) noexcept {
    while (QuicOutputFrame *frame = record.staged_frames.pop_back()) {
        restore_staged_frame(connection, space, *frame);
    }
    if (record.packet.has_stream()) {
        (void) connection.on_stream_send_failed(record.packet.stream_id,
                                                static_cast<std::size_t>(record.packet.stream_offset),
                                                record.packet.stream_length, record.packet.stream_fin());
    }
    record = QuicSendPacketRecord{};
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

        QuicPacketNumberSpace *space = connection.find_packet_number_space(packet.level);
        if (space == nullptr) {
            continue;
        }
        switch (datagram.spec.ecn) {
            case net::UdpEcn::Ect0:
                ++space->ecn_sent_counters.ect0;
                break;
            case net::UdpEcn::Ect1:
                ++space->ecn_sent_counters.ect1;
                break;
            case net::UdpEcn::Ce:
                ++space->ecn_sent_counters.ce;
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
    return init_internal(endpoint_options, nullptr);
}

common::IoResult<void> QuicUdpEndpoint::init(const EndpointOptions &endpoint_options,
                                             const ServerAdmissionOptions &server_options) noexcept {
    if (server_options.create_connection == nullptr) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return init_internal(endpoint_options, &server_options);
}

common::IoResult<void> QuicUdpEndpoint::init_internal(const EndpointOptions &endpoint_options,
                                                      const ServerAdmissionOptions *server_options) noexcept {
    if (initialized_ || endpoint_options.max_connections == 0 ||
        endpoint_options.recv_buffer_slot_size < kMinInitialDatagramSize ||
        endpoint_options.recv_buffer_slot_size > kQuicUdpReadBufferSize) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (server_options != nullptr) {
        if (server_options->create_connection == nullptr || server_options->retry_token_lifetime.count() < 0 ||
            server_options->new_token_lifetime.count() < 0) {
            return std::unexpected(common::IoErr::Invalid);
        }
        if (server_options->supported_version_count == 0 ||
            server_options->supported_version_count > kQuicMaxEndpointVersions) {
            return std::unexpected(common::IoErr::Invalid);
        }
        for (std::size_t i = 0; i < server_options->supported_version_count; ++i) {
            if (quic_version_spec(server_options->supported_versions[i]) == nullptr) {
                return std::unexpected(common::IoErr::Invalid);
            }
            for (std::size_t j = 0; j < i; ++j) {
                if (server_options->supported_versions[j] == server_options->supported_versions[i]) {
                    return std::unexpected(common::IoErr::Invalid);
                }
            }
        }
    }

    // A caller-owned connection still alive from an earlier run may hold
    // credit in the budget about to be reinitialized.
    FIBER_ASSERT(external_connections_alive_ == 0);
    endpoint_options_ = endpoint_options;
    server_options_ = server_options != nullptr ? *server_options : ServerAdmissionOptions{};
    server_admission_enabled_ = server_options != nullptr;
    recv_storage_budget_.init(endpoint_options_.retained_storage_limit);
    if (server_admission_enabled_) {
        if (server_options_.retry) {
            server_options_.issue_new_token = true;
        }
        if ((server_options_.retry || server_options_.issue_new_token) && !server_options_.address_validation_key_set) {
            if (RAND_bytes(server_options_.address_validation_key.data(),
                           server_options_.address_validation_key.size()) != 1) {
                reset_init_state();
                return std::unexpected(common::IoErr::Invalid);
            }
            server_options_.address_validation_key_set = true;
        }
        if (server_options_.address_validation_key_set) {
            auto token_ready = address_token_codec_.init(server_options_.address_validation_key);
            if (!token_ready) {
                reset_init_state();
                return std::unexpected(token_ready.error());
            }
        } else {
            address_token_codec_.reset();
        }
    } else {
        address_token_codec_.reset();
    }
    if (!endpoint_options_.stateless_reset_secret_set) {
        if (RAND_bytes(endpoint_options_.stateless_reset_secret.data(),
                       endpoint_options_.stateless_reset_secret.size()) != 1) {
            reset_init_state();
            return std::unexpected(common::IoErr::Invalid);
        }
        endpoint_options_.stateless_reset_secret_set = true;
    }
    if (RAND_bytes(reinterpret_cast<unsigned char *>(hash_seed_.data()), sizeof(hash_seed_)) != 1) {
        reset_init_state();
        return std::unexpected(common::IoErr::Invalid);
    }
    init_stateless_reset_hmac();
    started_ = false;
    closing_ = false;
    draining_ = false;
    udp_gro_enabled_ = false;
    read_callback_registered_ = false;
    write_callback_registered_ = false;
    read_ready_ = false;
    write_ready_ = false;
    write_blocked_ = false;
    io_pump_running_ = false;
    io_pump_again_ = false;
    prefer_write_ = false;
    active_connection_count_ = 0;
    dropped_datagram_count_ = 0;
    version_negotiation_sent_count_ = 0;
    version_negotiation_received_count_ = 0;
    compatible_version_switch_count_ = 0;
    rejected_connection_count_ = 0;
    rate_limited_stateless_response_count_ = 0;
    recv_pending_index_ = 0;
    recv_pending_count_ = 0;
    recv_pending_offset_ = 0;
    stateless_rate_.reset();
    if (server_admission_enabled_) {
        stateless_rate_.reset(new (std::nothrow) QuicStatelessRateState{});
        if (!stateless_rate_) {
            reset_init_state();
            return std::unexpected(common::IoErr::NoMem);
        }
    }

    dcid_max_buckets_ = compute_max_hash_buckets(endpoint_options_.max_connections, 4);
    dcid_bucket_count_ = std::min(dcid_max_buckets_, kQuicInitialHashBucketCap);
    dcid_count_ = 0;
    dcid_buckets_.reset(new (std::nothrow) common::IntrusiveListHook[dcid_bucket_count_]);

    reset_token_max_buckets_ = compute_max_hash_buckets(endpoint_options_.max_connections, 8);
    reset_token_bucket_count_ = std::min(reset_token_max_buckets_, kQuicInitialHashBucketCap);
    reset_token_count_ = 0;
    reset_token_buckets_.reset(new (std::nothrow) common::IntrusiveListHook[reset_token_bucket_count_]);

    recv_slot_capacity_ = endpoint_options_.recv_buffer_slot_size;
    recv_slot_stride_ = compute_recv_slot_stride(recv_slot_capacity_);
    read_buffer_.reset(new (std::nothrow) std::uint8_t[kQuicUdpRecvBatchSize * recv_slot_stride_]);
    send_plaintext_buffer_.reset(new (std::nothrow) std::uint8_t[kQuicUdpPlaintextBufferSize]);
    send_buffer_.reset(new (std::nothrow) std::uint8_t[kQuicSendBufferSize]);
    if (!dcid_buckets_ || !reset_token_buckets_ || !read_buffer_ || !send_plaintext_buffer_ || !send_buffer_) {
        if (!dcid_buckets_) {
            dcid_bucket_count_ = 0;
            dcid_max_buckets_ = 0;
        }
        if (!reset_token_buckets_) {
            reset_token_bucket_count_ = 0;
            reset_token_max_buckets_ = 0;
        }
        reset_init_state();
        return std::unexpected(common::IoErr::NoMem);
    }
    for (std::size_t i = 0; i < kQuicUdpRecvBatchSize; ++i) {
        recv_slots_[i].buf = read_buffer_.get() + (i * recv_slot_stride_);
        recv_slots_[i].capacity = recv_slot_capacity_;
    }

    net::UdpBindOptions bind_options = endpoint_options_.udp;
    bind_options.recv_packet_info = true;
    bind_options.recv_ecn = true;
    bind_options.recv_gro = false;
    auto bound = socket_.bind(endpoint_options_.bind_addr, bind_options);
    if (!bound) {
        reset_init_state();
        return std::unexpected(bound.error());
    }
    if (endpoint_options_.enable_udp_gro && recv_slot_capacity_ >= kQuicUdpReadBufferSize) {
        udp_gro_enabled_ = socket_.set_recv_gro(true).has_value();
    }

    auto send_initialized = send_scheduler_.init(socket_, endpoint_options_.send);
    if (!send_initialized) {
        reset_init_state();
        return std::unexpected(send_initialized.error());
    }

    initialized_ = true;
    return {};
}

void QuicUdpEndpoint::init_stateless_reset_hmac() noexcept {
    static_assert(kQuicStatelessResetSecretLength <= SHA256_CBLOCK);
    std::uint8_t ipad[SHA256_CBLOCK];
    std::uint8_t opad[SHA256_CBLOCK];
    for (std::size_t i = 0; i < kQuicStatelessResetSecretLength; ++i) {
        const std::uint8_t b = endpoint_options_.stateless_reset_secret[i];
        ipad[i] = static_cast<std::uint8_t>(b ^ 0x36U);
        opad[i] = static_cast<std::uint8_t>(b ^ 0x5cU);
    }
    std::memset(ipad + kQuicStatelessResetSecretLength, 0x36, SHA256_CBLOCK - kQuicStatelessResetSecretLength);
    std::memset(opad + kQuicStatelessResetSecretLength, 0x5c, SHA256_CBLOCK - kQuicStatelessResetSecretLength);

    SHA256_Init(&stateless_reset_inner_ctx_);
    SHA256_Update(&stateless_reset_inner_ctx_, ipad, sizeof(ipad));
    SHA256_Init(&stateless_reset_outer_ctx_);
    SHA256_Update(&stateless_reset_outer_ctx_, opad, sizeof(opad));
    OPENSSL_cleanse(ipad, sizeof(ipad));
    OPENSSL_cleanse(opad, sizeof(opad));
    stateless_reset_hmac_ready_ = true;
}

void QuicUdpEndpoint::clear_stateless_reset_hmac() noexcept {
    OPENSSL_cleanse(&stateless_reset_inner_ctx_, sizeof(stateless_reset_inner_ctx_));
    OPENSSL_cleanse(&stateless_reset_outer_ctx_, sizeof(stateless_reset_outer_ctx_));
    stateless_reset_hmac_ready_ = false;
}

void QuicUdpEndpoint::reset_init_state() noexcept {
    send_scheduler_.close();
    if (socket_.valid()) {
        if (loop_.in_loop()) {
            socket_.close();
        } else {
            FIBER_ASSERT(connections_.empty());
            (void) ::close(socket_.release_fd());
        }
    }
    address_token_codec_.reset();
    clear_stateless_reset_hmac();
    read_buffer_.reset();
    recv_slot_capacity_ = 0;
    recv_slot_stride_ = 0;
    recv_slots_ = {};
    recv_pending_index_ = 0;
    recv_pending_count_ = 0;
    recv_pending_offset_ = 0;
    send_plaintext_buffer_.reset();
    send_buffer_.reset();
    rx_plaintext_buf_ = {};
    active_connection_count_ = 0;
    dropped_datagram_count_ = 0;
    version_negotiation_sent_count_ = 0;
    version_negotiation_received_count_ = 0;
    compatible_version_switch_count_ = 0;
    rejected_connection_count_ = 0;
    rate_limited_stateless_response_count_ = 0;
    stateless_rate_.reset();
    release_routing_tables();
    initialized_ = false;
    server_admission_enabled_ = false;
    udp_gro_enabled_ = false;
    started_ = false;
    closing_ = false;
    draining_ = false;
    read_callback_registered_ = false;
    write_callback_registered_ = false;
    read_ready_ = false;
    write_ready_ = false;
    write_blocked_ = false;
    io_pump_running_ = false;
    io_pump_again_ = false;
    prefer_write_ = false;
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
    if (io_pump_again_ || (send_scheduler_.has_work() && !write_blocked_)) {
        io_pump_again_ = false;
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
        QuicConnection *connection = connections_.front();
        while (connection != nullptr) {
            QuicConnection *next = connections_.next_of(*connection);
            connection->close_immediately(error);
            connection = next;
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
    if (!initialized_ && !socket_.valid()) {
        return;
    }
    stop_io();
    release_routing_tables();

    active_connection_count_ = 0;
    stateless_rate_.reset();
    read_ready_ = false;
    write_ready_ = false;
    write_blocked_ = false;
    io_pump_again_ = false;
    if (!io_pump_running_) {
        read_buffer_.reset();
        recv_slot_capacity_ = 0;
        recv_slot_stride_ = 0;
        recv_slots_ = {};
        recv_pending_index_ = 0;
        recv_pending_count_ = 0;
        recv_pending_offset_ = 0;
        send_plaintext_buffer_.reset();
        send_buffer_.reset();
        rx_plaintext_buf_ = {};
    }
    address_token_codec_.reset();
    clear_stateless_reset_hmac();
    output_frame_pool_.trim_empty();
    // RWFd readiness dispatch still refers to the UdpSocket after invoking a
    // callback. Keep the closed wrapper alive until reinitialization or
    // destruction instead of resetting it from a callback-driven close.
    initialized_ = false;
    draining_ = false;
    server_admission_enabled_ = false;
    udp_gro_enabled_ = false;
}

// Keep initialized_ and the connection pools intact until shutdown() joins
// all leases. In particular, init() cannot reuse a failed endpoint too early.
void QuicUdpEndpoint::stop_io() noexcept {
    // Only a started endpoint has callbacks registered with the loop. Before
    // start() nothing but this object references the socket, so init()'s own
    // error paths -- and a server whose startup rolls back before the endpoint
    // ever runs -- may close it from the thread that built it.
    if (started_ && socket_.valid()) {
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
    if (socket_.valid()) {
        if (loop_.in_loop()) {
            socket_.close();
        } else {
            // Startup rollback: no readiness callback or connection has ever
            // used this fd. RWFd::close() is loop-affine; release the untouched
            // descriptor before closing it on the constructing thread.
            FIBER_ASSERT(connections_.empty());
            (void) ::close(socket_.release_fd());
        }
    }
}

void QuicUdpEndpoint::fail_io() noexcept {
    FIBER_ASSERT(loop_.in_loop());
    stop_io();
    while (QuicConnection *connection = connections_.front()) {
        if (!connection->terminal_closing()) {
            connection->close_info_ = QuicCloseInfo{
                    .source = QuicCloseSource::Local,
                    .frame_kind = QuicCloseFrameKind::Transport,
                    .error_code = static_cast<std::uint64_t>(QuicErrorCode::InternalError),
                    .frame_type = 0,
            };
        }
        force_detach_connection(*connection);
    }
}

bool QuicUdpEndpoint::valid() const noexcept { return socket_.valid(); }

const net::SocketAddress &QuicUdpEndpoint::local_addr() const noexcept { return socket_.local_addr(); }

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
    if (active_connection_count_ >= endpoint_options_.max_connections) {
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
    FIBER_ASSERT(server_options_.supported_version_count <= server_options_.supported_versions.size());
    return {server_options_.supported_versions.data(), server_options_.supported_version_count};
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
    auto sent = socket_.try_send_packet(spec);
    if (!sent) {
        return std::unexpected(sent.error());
    }
    if (*sent != len) {
        return std::unexpected(common::IoErr::Invalid);
    }
    // A successful direct send proves the socket is writable. The write
    // direction is Ready now and takes no readiness notification, so mirror
    // one for the scheduler: without this, a registered write callback would
    // wait for a Blocked→Ready transition that never comes.
    if (write_blocked_) {
        write_ready_ = true;
        schedule_io_pump();
    }
    return {};
}

async::Task<common::IoResult<QuicUdpReceiveResult>> QuicUdpEndpoint::recv_once() noexcept {
    if (!valid() || !read_buffer_) {
        co_return std::unexpected(common::IoErr::BadFd);
    }
    if (started_ || read_callback_registered_) {
        co_return std::unexpected(common::IoErr::Busy);
    }

    if (recv_pending_count_ == 0) {
        auto recv = co_await socket_.recv_packet(recv_slots_[0].buf, recv_slots_[0].capacity);
        if (!recv) {
            co_return std::unexpected(recv.error());
        }
        recv_slots_[0].result = *recv;
        recv_pending_index_ = 0;
        recv_pending_count_ = 1;
        recv_pending_offset_ = 0;
    }

    net::UdpPacketRecvSlot &slot = recv_slots_[recv_pending_index_];
    const net::UdpPacketRecvResult &full = slot.result;
    if (full.truncated || full.gro_segment_size == 0 || full.gro_segment_size >= full.size) {
        recv_pending_index_ = 0;
        recv_pending_count_ = 0;
        recv_pending_offset_ = 0;
        co_return process_datagram(static_cast<std::uint8_t *>(slot.buf), full, loop_.now());
    }

    const std::size_t remaining = full.size - recv_pending_offset_;
    const std::size_t seg_len = std::min<std::size_t>(full.gro_segment_size, remaining);
    std::uint8_t *seg_data = static_cast<std::uint8_t *>(slot.buf) + recv_pending_offset_;
    net::UdpPacketRecvResult seg_recv = full;
    seg_recv.size = seg_len;
    seg_recv.gro_segment_size = 0;
    recv_pending_offset_ += seg_len;
    if (recv_pending_offset_ >= full.size) {
        recv_pending_index_ = 0;
        recv_pending_count_ = 0;
        recv_pending_offset_ = 0;
    }
    co_return process_datagram(seg_data, seg_recv, loop_.now());
}

QuicUdpEndpoint::ReceivePumpResult QuicUdpEndpoint::pump_receive() noexcept {
    ReceivePumpResult result{};
    FIBER_ASSERT(loop_.in_loop());
    FIBER_ASSERT(read_buffer_ != nullptr);

    auto budget_available = [&]() noexcept {
        return result.datagrams_received < kQuicUdpMaxRecvDatagramsPerWakeup &&
               result.bytes_received < kQuicUdpMaxRecvBytesPerWakeup;
    };

    auto drain_pending = [&]() noexcept {
        while (!closing_ && recv_pending_count_ != 0 && budget_available()) {
            net::UdpPacketRecvSlot &slot = recv_slots_[recv_pending_index_];
            const net::UdpPacketRecvResult &full = slot.result;
            if (full.truncated || full.gro_segment_size == 0 || full.gro_segment_size >= full.size) {
                ++recv_pending_index_;
                --recv_pending_count_;
                recv_pending_offset_ = 0;
                ++result.datagrams_received;
                result.bytes_received += full.size;
                (void) process_datagram(static_cast<std::uint8_t *>(slot.buf), full, loop_.now());
                continue;
            }

            while (!closing_ && recv_pending_offset_ < full.size && budget_available()) {
                const std::size_t remaining = full.size - recv_pending_offset_;
                const std::size_t seg_len = std::min<std::size_t>(full.gro_segment_size, remaining);
                std::uint8_t *seg_data = static_cast<std::uint8_t *>(slot.buf) + recv_pending_offset_;
                net::UdpPacketRecvResult seg_recv = full;
                seg_recv.size = seg_len;
                seg_recv.gro_segment_size = 0;
                recv_pending_offset_ += seg_len;
                ++result.datagrams_received;
                result.bytes_received += seg_len;
                (void) process_datagram(seg_data, seg_recv, loop_.now());
            }
            if (recv_pending_offset_ >= full.size) {
                recv_pending_offset_ = 0;
                ++recv_pending_index_;
                --recv_pending_count_;
            }
        }
        if (recv_pending_count_ == 0) {
            recv_pending_index_ = 0;
            recv_pending_offset_ = 0;
        }
    };

    bool probe_single = false;
    drain_pending();
    while (!closing_ && recv_pending_count_ == 0 && budget_available()) {
        if (probe_single) {
            auto received = socket_.try_recv_packet(recv_slots_[0].buf, recv_slots_[0].capacity);
            if (!received) {
                if (received.error() == common::IoErr::WouldBlock) {
                    read_ready_ = false;
                } else {
                    result.error = received.error();
                }
                return result;
            }
            recv_slots_[0].result = *received;
            recv_pending_index_ = 0;
            recv_pending_count_ = 1;
            recv_pending_offset_ = 0;
            probe_single = false;
            drain_pending();
            continue;
        }

        auto received = socket_.try_recv_packets(recv_slots_.data(), kQuicUdpRecvBatchSize);
        if (!received) {
            if (received.error() == common::IoErr::WouldBlock) {
                read_ready_ = false;
            } else {
                result.error = received.error();
            }
            return result;
        }
        if (*received == 0) {
            read_ready_ = false;
            return result;
        }
        probe_single = *received < kQuicUdpRecvBatchSize;
        recv_pending_index_ = 0;
        recv_pending_count_ = *received;
        recv_pending_offset_ = 0;
        drain_pending();
    }

    result.needs_reschedule = !closing_ && (recv_pending_count_ != 0 || read_ready_);
    return result;
}

common::IoErr QuicUdpEndpoint::sync_socket_callbacks() noexcept {
    if (!socket_.valid()) {
        return common::IoErr::BadFd;
    }

    const bool want_read = started_ && !closing_;
    // The socket has persistent ET interest. Subscribe to write notifications
    // only after socket backpressure; pacing and congestion use their own wakeups.
    const bool want_write = write_blocked_ && send_scheduler_.has_work() && !closing_;
    // A direction whose fd still tests Ready must be advanced by pumping, not
    // by subscribing: a Ready direction takes no subscription and produces no
    // Blocked→Ready transition to fire one. Treat it as an immediate wakeup.
    if (want_read && !read_callback_registered_ && socket_.read_ready()) {
        read_ready_ = true;
        io_pump_again_ = true;
    } else if (want_read && !read_callback_registered_) {
        const common::IoErr err = socket_.set_read_callback(&QuicUdpEndpoint::on_socket_read_ready, this);
        if (err != common::IoErr::None) {
            return err;
        }
        read_callback_registered_ = true;
    }
    if (want_write && !write_callback_registered_ && socket_.write_ready()) {
        write_ready_ = true;
        io_pump_again_ = true;
    } else if (want_write && !write_callback_registered_) {
        const common::IoErr err = socket_.set_write_callback(&QuicUdpEndpoint::on_socket_write_ready, this);
        if (err != common::IoErr::None) {
            return err;
        }
        write_callback_registered_ = true;
    }
    if (!want_read && read_callback_registered_) {
        const common::IoErr err = socket_.clear_read_callback(&QuicUdpEndpoint::on_socket_read_ready, this);
        if (err != common::IoErr::None) {
            return err;
        }
        read_callback_registered_ = false;
    }
    if (!want_write && write_callback_registered_) {
        const common::IoErr err = socket_.clear_write_callback(&QuicUdpEndpoint::on_socket_write_ready, this);
        if (err != common::IoErr::None) {
            return err;
        }
        write_callback_registered_ = false;
    }
    return common::IoErr::None;
}

void QuicUdpEndpoint::clear_socket_callbacks() noexcept {
    if (!socket_.valid()) {
        read_callback_registered_ = false;
        write_callback_registered_ = false;
        return;
    }
    if (read_callback_registered_) {
        (void) socket_.clear_read_callback(&QuicUdpEndpoint::on_socket_read_ready, this);
        read_callback_registered_ = false;
    }
    if (write_callback_registered_) {
        (void) socket_.clear_write_callback(&QuicUdpEndpoint::on_socket_write_ready, this);
        write_callback_registered_ = false;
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
        if (!started_ || !read_ready_) {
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
            write_ready_ = false;
            return true;
        }
        if (write_blocked_ && !write_ready_) {
            return true;
        }

        write_ready_ = false;
        const QuicSendScheduler::PumpResult result = send_scheduler_.pump();
        write_blocked_ = result.write_blocked;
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
        recv_slot_capacity_ = 0;
        recv_slot_stride_ = 0;
        recv_slots_ = {};
        recv_pending_index_ = 0;
        recv_pending_count_ = 0;
        recv_pending_offset_ = 0;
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

void QuicUdpEndpoint::handle_socket_ready(event::IoEvent event, common::IoErr err) noexcept {
    if (event == event::IoEvent::Read && err != common::IoErr::None) {
        read_callback_registered_ = false;
    }
    if (event == event::IoEvent::Write && err != common::IoErr::None) {
        write_callback_registered_ = false;
    }
    if (closing_) {
        return;
    }
    if (err != common::IoErr::None) {
        fail_io();
        return;
    }

    if (event == event::IoEvent::Read) {
        read_ready_ = true;
    } else {
        FIBER_ASSERT(event == event::IoEvent::Write);
        write_ready_ = true;
    }
    drive_io();
}

void QuicUdpEndpoint::on_socket_read_ready(void *ctx, common::IoErr err) noexcept {
    auto *endpoint = static_cast<QuicUdpEndpoint *>(ctx);
    FIBER_ASSERT(endpoint != nullptr);
    endpoint->handle_socket_ready(event::IoEvent::Read, err);
}

void QuicUdpEndpoint::on_socket_write_ready(void *ctx, common::IoErr err) noexcept {
    auto *endpoint = static_cast<QuicUdpEndpoint *>(ctx);
    FIBER_ASSERT(endpoint != nullptr);
    endpoint->handle_socket_ready(event::IoEvent::Write, err);
}

void QuicUdpEndpoint::on_io_pump(QuicUdpEndpoint *endpoint) noexcept {
    FIBER_ASSERT(endpoint != nullptr);
    endpoint->drive_io();
}

std::uint64_t QuicUdpEndpoint::hash_dcid(const QuicConnectionId &cid) const noexcept {
    constexpr std::uint64_t kLenSalt = 0x9e3779b97f4a7c15ULL;
    const std::size_t len = cid.size();
    const std::uint8_t *data = cid.data();
    const std::uint64_t seed0 = hash_seed_[0] ^ (static_cast<std::uint64_t>(len) * kLenSalt);
    const std::uint64_t seed1 = hash_seed_[1];

    if (len == kQuicConnectionIdLength) [[likely]] {
        std::uint64_t word = 0;
        std::memcpy(&word, data, sizeof(word));
        return quic_hash_mix(word ^ seed0, seed1);
    }
    if (len == 0) {
        return quic_hash_mix(seed0, seed1);
    }
    if (len < 8) {
        std::uint64_t word = 0;
        if (len >= 4) {
            std::uint32_t lo = 0;
            std::uint32_t hi = 0;
            std::memcpy(&lo, data, sizeof(lo));
            std::memcpy(&hi, data + len - 4, sizeof(hi));
            word = static_cast<std::uint64_t>(lo) | (static_cast<std::uint64_t>(hi) << 32U);
        } else {
            word = static_cast<std::uint64_t>(data[0]) | (static_cast<std::uint64_t>(data[len >> 1U]) << 8U) |
                   (static_cast<std::uint64_t>(data[len - 1]) << 16U);
        }
        return quic_hash_mix(word ^ seed0, seed1);
    }
    if (len <= 16) {
        std::uint64_t lo = 0;
        std::uint64_t hi = 0;
        std::memcpy(&lo, data, sizeof(lo));
        std::memcpy(&hi, data + len - 8, sizeof(hi));
        return quic_hash_mix(lo ^ seed0, hi ^ seed1);
    }
    std::uint64_t lo = 0;
    std::uint64_t mid = 0;
    std::uint32_t tail = 0;
    std::memcpy(&lo, data, sizeof(lo));
    std::memcpy(&mid, data + 8, sizeof(mid));
    std::memcpy(&tail, data + len - 4, sizeof(tail));
    const std::uint64_t acc = quic_hash_mix(lo ^ seed0, mid ^ seed1);
    return quic_hash_mix(acc ^ static_cast<std::uint64_t>(tail), seed1 ^ kLenSalt);
}

std::uint64_t
QuicUdpEndpoint::hash_stateless_reset_token(const std::uint8_t token[kStatelessResetTokenLength]) const noexcept {
    static_assert(kStatelessResetTokenLength == 16);
    std::uint64_t lo = 0;
    std::uint64_t hi = 0;
    std::memcpy(&lo, token, sizeof(lo));
    std::memcpy(&hi, token + sizeof(lo), sizeof(hi));
    return quic_hash_mix(lo ^ hash_seed_[0], hi ^ hash_seed_[1]);
}

std::uint64_t QuicUdpEndpoint::hash_stateless_peer(const net::SocketAddress &peer) const noexcept {
    const net::IpAddress &ip = peer.ip();
    const std::uint8_t *bytes = ip.data();
    if (ip.is_v4()) {
        std::uint32_t v4 = 0;
        std::memcpy(&v4, bytes, sizeof(v4));
        return quic_hash_mix(static_cast<std::uint64_t>(v4) ^ hash_seed_[0] ^ 4U, hash_seed_[1]);
    }
    // IPv6 is limited per /64 so temporary interface identifiers cannot
    // trivially bypass the peer ceiling.
    std::uint64_t v6_prefix = 0;
    std::memcpy(&v6_prefix, bytes, sizeof(v6_prefix));
    return quic_hash_mix(v6_prefix ^ hash_seed_[0] ^ 6U, hash_seed_[1]);
}

QuicConnectionIdIndex *QuicUdpEndpoint::index_from_dcid_hook(common::IntrusiveListHook *hook) noexcept {
    FIBER_ASSERT(hook != nullptr);
    return reinterpret_cast<QuicConnectionIdIndex *>(reinterpret_cast<std::uint8_t *>(hook) -
                                                     offsetof(QuicConnectionIdIndex, cid_hook));
}

const QuicConnectionIdIndex *QuicUdpEndpoint::index_from_dcid_hook(const common::IntrusiveListHook *hook) noexcept {
    FIBER_ASSERT(hook != nullptr);
    return reinterpret_cast<const QuicConnectionIdIndex *>(reinterpret_cast<const std::uint8_t *>(hook) -
                                                           offsetof(QuicConnectionIdIndex, cid_hook));
}

QuicStatelessResetTokenIndex *QuicUdpEndpoint::index_from_reset_token_hook(common::IntrusiveListHook *hook) noexcept {
    FIBER_ASSERT(hook != nullptr);
    return reinterpret_cast<QuicStatelessResetTokenIndex *>(reinterpret_cast<std::uint8_t *>(hook) -
                                                            offsetof(QuicStatelessResetTokenIndex, hook));
}

QuicRemoteConnectionIdSlot *QuicUdpEndpoint::slot_from_reset_token_index(QuicStatelessResetTokenIndex *index) noexcept {
    FIBER_ASSERT(index != nullptr);
    return reinterpret_cast<QuicRemoteConnectionIdSlot *>(reinterpret_cast<std::uint8_t *>(index) -
                                                          offsetof(QuicRemoteConnectionIdSlot, reset_token_index));
}

void QuicUdpEndpoint::maybe_grow_dcid_buckets() noexcept {
    if (dcid_bucket_count_ >= dcid_max_buckets_ || dcid_bucket_count_ == 0 || !dcid_buckets_) {
        return;
    }
    const std::size_t new_count = std::min(dcid_bucket_count_ * 2U, dcid_max_buckets_);
    std::unique_ptr<common::IntrusiveListHook[]> fresh(new (std::nothrow) common::IntrusiveListHook[new_count]);
    if (!fresh) {
        return;
    }
    const std::size_t new_mask = new_count - 1U;
    for (std::size_t i = 0; i < dcid_bucket_count_; ++i) {
        common::IntrusiveListHook &old_anchor = dcid_buckets_[i];
        while (old_anchor.next != &old_anchor) {
            common::IntrusiveListHook *hook = old_anchor.next;
            hook->unlink_self();
            QuicConnectionIdIndex *node = index_from_dcid_hook(hook);
            const std::size_t target = static_cast<std::size_t>(hash_dcid(node->cid_key)) & new_mask;
            hook->insert_after(fresh[target]);
        }
    }
    dcid_buckets_ = std::move(fresh);
    dcid_bucket_count_ = new_count;
}

void QuicUdpEndpoint::maybe_grow_reset_token_buckets() noexcept {
    if (reset_token_bucket_count_ >= reset_token_max_buckets_ || reset_token_bucket_count_ == 0 ||
        !reset_token_buckets_) {
        return;
    }
    const std::size_t new_count = std::min(reset_token_bucket_count_ * 2U, reset_token_max_buckets_);
    std::unique_ptr<common::IntrusiveListHook[]> fresh(new (std::nothrow) common::IntrusiveListHook[new_count]);
    if (!fresh) {
        return;
    }
    const std::size_t new_mask = new_count - 1U;
    for (std::size_t i = 0; i < reset_token_bucket_count_; ++i) {
        common::IntrusiveListHook &old_anchor = reset_token_buckets_[i];
        while (old_anchor.next != &old_anchor) {
            common::IntrusiveListHook *hook = old_anchor.next;
            hook->unlink_self();
            QuicStatelessResetTokenIndex *node = index_from_reset_token_hook(hook);
            const std::size_t target = static_cast<std::size_t>(node->token_hash) & new_mask;
            hook->insert_after(fresh[target]);
        }
    }
    reset_token_buckets_ = std::move(fresh);
    reset_token_bucket_count_ = new_count;
}

void QuicUdpEndpoint::release_routing_tables() noexcept {
    FIBER_ASSERT(dcid_count_ == 0);
    FIBER_ASSERT(reset_token_count_ == 0);
    for (std::size_t i = 0; i < dcid_bucket_count_; ++i) {
        FIBER_ASSERT(!dcid_buckets_[i].linked());
    }
    for (std::size_t i = 0; i < reset_token_bucket_count_; ++i) {
        FIBER_ASSERT(!reset_token_buckets_[i].linked());
    }
    dcid_buckets_.reset();
    dcid_bucket_count_ = 0;
    dcid_max_buckets_ = 0;
    reset_token_buckets_.reset();
    reset_token_bucket_count_ = 0;
    reset_token_max_buckets_ = 0;
    OPENSSL_cleanse(hash_seed_.data(), sizeof(hash_seed_));
}

QuicConnection *QuicUdpEndpoint::find_connection(const QuicConnectionId &dcid) noexcept {
    if (dcid_count_ == 0 || !dcid_buckets_) {
        return nullptr;
    }
    const std::size_t bucket = static_cast<std::size_t>(hash_dcid(dcid)) & (dcid_bucket_count_ - 1U);
    common::IntrusiveListHook &anchor = dcid_buckets_[bucket];
    for (common::IntrusiveListHook *hook = anchor.next; hook != &anchor; hook = hook->next) {
        QuicConnectionIdIndex *node = index_from_dcid_hook(hook);
        if (node->cid_key.equals(dcid)) {
            return node->connection;
        }
    }
    return nullptr;
}

const QuicConnection *QuicUdpEndpoint::find_connection(const QuicConnectionId &dcid) const noexcept {
    if (dcid_count_ == 0 || !dcid_buckets_) {
        return nullptr;
    }
    const std::size_t bucket = static_cast<std::size_t>(hash_dcid(dcid)) & (dcid_bucket_count_ - 1U);
    const common::IntrusiveListHook &anchor = dcid_buckets_[bucket];
    for (const common::IntrusiveListHook *hook = anchor.next; hook != &anchor; hook = hook->next) {
        const QuicConnectionIdIndex *node = index_from_dcid_hook(hook);
        if (node->cid_key.equals(dcid)) {
            return node->connection;
        }
    }
    return nullptr;
}

void QuicUdpEndpoint::detach_connection(QuicConnection &connection) noexcept {
    FIBER_ASSERT(&connection.loop() == &loop_);
    if (!connection.attached_to_endpoint()) {
        return;
    }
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
    QuicConnection::Lease pin = connection.lease();
    connection.mark_closed();
    if (connection.attached_to_endpoint()) {
        detach_connection(connection);
    }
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
    if (!dcid_buckets_ || dcid_bucket_count_ == 0) {
        return std::unexpected(common::IoErr::BadFd);
    }
    if (dcid_count_ >= dcid_bucket_count_ && dcid_bucket_count_ < dcid_max_buckets_) {
        maybe_grow_dcid_buckets();
    }

    const std::size_t bucket = static_cast<std::size_t>(hash_dcid(cid)) & (dcid_bucket_count_ - 1U);
    common::IntrusiveListHook &anchor = dcid_buckets_[bucket];
    for (common::IntrusiveListHook *hook = anchor.next; hook != &anchor; hook = hook->next) {
        if (index_from_dcid_hook(hook)->cid_key.equals(cid)) {
            return std::unexpected(common::IoErr::Already);
        }
    }

    index.connection = &connection;
    index.cid_key = cid;
    index.cid_hook.insert_after(anchor);
    ++dcid_count_;
    return {};
}

void QuicUdpEndpoint::unregister_connection_id(QuicConnectionIdIndex &index) noexcept {
    if (index.cid_hook.linked()) {
        index.cid_hook.unlink_self();
        FIBER_ASSERT(dcid_count_ > 0);
        --dcid_count_;
    }
    index.connection = nullptr;
    index.cid_key.clear();
}

void QuicUdpEndpoint::register_stateless_reset_token(QuicConnection &connection,
                                                     QuicRemoteConnectionIdSlot &slot) noexcept {
    QuicStatelessResetTokenIndex &index = slot.reset_token_index;
    if (index.hook.linked() || !slot.in_use || !slot.has_stateless_reset_token || !reset_token_buckets_ ||
        reset_token_bucket_count_ == 0) {
        return;
    }
    if (reset_token_count_ >= reset_token_bucket_count_ && reset_token_bucket_count_ < reset_token_max_buckets_) {
        maybe_grow_reset_token_buckets();
    }

    index.connection = &connection;
    index.token_hash = hash_stateless_reset_token(slot.stateless_reset_token);
    const std::size_t bucket = static_cast<std::size_t>(index.token_hash) & (reset_token_bucket_count_ - 1U);
    index.hook.insert_after(reset_token_buckets_[bucket]);
    ++reset_token_count_;
}

void QuicUdpEndpoint::unregister_stateless_reset_token(QuicRemoteConnectionIdSlot &slot) noexcept {
    QuicStatelessResetTokenIndex &index = slot.reset_token_index;
    if (index.hook.linked()) {
        index.hook.unlink_self();
        FIBER_ASSERT(reset_token_count_ > 0);
        --reset_token_count_;
    }
    index.reset();
}

bool QuicUdpEndpoint::handle_peer_stateless_reset(const std::uint8_t *packet_data, std::size_t packet_len) noexcept {
    if (reset_token_count_ == 0 || !reset_token_buckets_ || packet_data == nullptr ||
        packet_len <= kStatelessResetTokenLength) {
        return false;
    }

    const std::uint8_t *token = packet_data + packet_len - kStatelessResetTokenLength;
    const std::uint64_t hash = hash_stateless_reset_token(token);
    common::IntrusiveListHook &anchor =
            reset_token_buckets_[static_cast<std::size_t>(hash) & (reset_token_bucket_count_ - 1U)];
    bool matched = false;
    for (common::IntrusiveListHook *hook = anchor.next; hook != &anchor;) {
        common::IntrusiveListHook *next = hook->next;
        QuicStatelessResetTokenIndex *index = index_from_reset_token_hook(hook);
        if (index->token_hash == hash) {
            const QuicRemoteConnectionIdSlot *slot = slot_from_reset_token_index(index);
            std::uint8_t diff = 0;
            for (std::size_t i = 0; i < kStatelessResetTokenLength; ++i) {
                diff |= static_cast<std::uint8_t>(token[i] ^ slot->stateless_reset_token[i]);
            }
            QuicConnection *connection = index->connection;
            if (diff == 0 && connection != nullptr && connection->attached_to_endpoint()) {
                matched = true;
                if (!connection->terminal_closing()) {
                    connection->begin_draining(QuicCloseInfo{
                            .source = QuicCloseSource::StatelessReset,
                            .frame_kind = QuicCloseFrameKind::Transport,
                            .error_code = static_cast<std::uint64_t>(QuicErrorCode::NoError),
                            .frame_type = 0,
                    });
                }
            }
        }
        hook = next;
    }
    return matched;
}

common::IoResult<void>
QuicUdpEndpoint::create_stateless_reset_token(const QuicConnectionId &cid,
                                              std::uint8_t out[kStatelessResetTokenLength]) const noexcept {
    if (out == nullptr || !stateless_reset_hmac_ready_) {
        return std::unexpected(common::IoErr::Invalid);
    }

    std::uint8_t message[1 + kMaxConnectionIdLength];
    message[0] = cid.size();
    if (!cid.empty()) {
        std::memcpy(message + 1, cid.data(), cid.size());
    }

    std::uint8_t inner_digest[SHA256_DIGEST_LENGTH];
    SHA256_CTX inner = stateless_reset_inner_ctx_;
    if (SHA256_Update(&inner, message, 1 + cid.size()) != 1 || SHA256_Final(inner_digest, &inner) != 1) {
        return std::unexpected(common::IoErr::Invalid);
    }

    std::uint8_t digest[SHA256_DIGEST_LENGTH];
    SHA256_CTX outer = stateless_reset_outer_ctx_;
    if (SHA256_Update(&outer, inner_digest, sizeof(inner_digest)) != 1 || SHA256_Final(digest, &outer) != 1) {
        return std::unexpected(common::IoErr::Invalid);
    }

    std::memcpy(out, digest, kStatelessResetTokenLength);
    return {};
}

const QuicUdpEndpoint::StatelessResponseLimit &
QuicUdpEndpoint::stateless_response_limit(QuicStatelessResponseKind kind) const noexcept {
    switch (kind) {
        case QuicStatelessResponseKind::StatelessReset:
            return server_options_.stateless_response_limits.stateless_reset;
        case QuicStatelessResponseKind::VersionNegotiation:
            return server_options_.stateless_response_limits.version_negotiation;
        case QuicStatelessResponseKind::Retry:
            return server_options_.stateless_response_limits.retry;
        case QuicStatelessResponseKind::InvalidTokenClose:
            return server_options_.stateless_response_limits.invalid_token_close;
        case QuicStatelessResponseKind::Count:
            break;
    }
    FIBER_ASSERT(false);
    return server_options_.stateless_response_limits.stateless_reset;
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

    FIBER_ASSERT(stateless_rate_ != nullptr);
    QuicStatelessRateState &rate = *stateless_rate_;

    const auto epoch_count = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
    // Reserve 0 as the unoccupied/uninitialized sentinel without colliding with second 0.
    std::uint64_t epoch = static_cast<std::uint64_t>(epoch_count) ^ (1ULL << 63U);
    if (epoch == 0) {
        epoch = 1ULL;
    }
    if (rate.global_epoch != epoch) {
        rate.global_epoch = epoch;
        rate.global_used = {};
    }

    QuicStatelessPeerBucket *peer_bucket = nullptr;
    if (limit.peer_per_second != 0) {
        const std::uint64_t peer_hash = hash_stateless_peer(peer);
        QuicStatelessPeerBucket &bucket = rate.peers[peer_hash % kQuicStatelessPeerBucketCount];
        if (bucket.epoch != epoch || bucket.peer_hash != peer_hash) {
            bucket = {};
            bucket.peer_hash = peer_hash;
            bucket.epoch = epoch;
        }
        if (bucket.used[kind_index] >= limit.peer_per_second) {
            return false;
        }
        peer_bucket = &bucket;
    }

    if (limit.endpoint_per_second != 0 && rate.global_used[kind_index] >= limit.endpoint_per_second) {
        return false;
    }

    if (peer_bucket != nullptr) {
        ++peer_bucket->used[kind_index];
    }
    if (limit.endpoint_per_second != 0) {
        ++rate.global_used[kind_index];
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
    if (slot->endpoint_index.cid_key.equals(packet_dcid)) {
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
        if (server_options_.retry) {
            validation.action = QuicInitialValidationAction::SendRetry;
        }
        return validation;
    }

    if (!address_token_codec_.ready()) {
        if (server_options_.retry) {
            validation.action = QuicInitialValidationAction::SendRetry;
        }
        return validation;
    }

    auto checked = address_token_codec_.validate(datagram.peer, quic_unix_seconds_now(), packet.version, packet.token);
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
            if (server_options_.retry) {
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
            if (server_options_.retry) {
                validation.action = QuicInitialValidationAction::SendRetry;
            }
            return validation;
    }

    return std::unexpected(common::IoErr::Invalid);
}

common::IoResult<void> QuicUdpEndpoint::queue_new_token(QuicConnection &connection, QuicPath &path) const noexcept {
    if (!server_options_.issue_new_token) {
        return {};
    }
    if (!address_token_codec_.ready()) {
        return std::unexpected(common::IoErr::Invalid);
    }

    const std::uint64_t expires =
            quic_unix_seconds_now() + static_cast<std::uint64_t>(server_options_.new_token_lifetime.count());
    auto token = address_token_codec_.create(path.remote, expires, QuicAddressTokenKind::NewToken, connection.version(),
                                             nullptr);
    if (!token) {
        return std::unexpected(token.error());
    }

    QuicPacketNumberSpace &space = connection.application_space();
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
    if (!server_admission_enabled_ || server_options_.create_connection == nullptr) {
        return std::unexpected(common::IoErr::NotSupported);
    }
    if (find_connection(packet.dcid) != nullptr) {
        return std::unexpected(common::IoErr::Already);
    }
    if (active_connection_count_ >= endpoint_options_.max_connections) {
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
        if (!generated->equals(packet.dcid) && find_connection(*generated) == nullptr) {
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
    conn_options.transport = server_options_.transport;
    conn_options.keepalive_interval = server_options_.keepalive_interval;
    conn_options.recv_flow = server_options_.recv_flow;
    conn_options.max_peer_bidirectional_streams = server_options_.transport.initial_max_streams_bidi;
    conn_options.max_peer_unidirectional_streams = server_options_.transport.initial_max_streams_uni;
    conn_options.has_retry_source_connection_id = validation.retried;
    conn_options.initial_path_validated = validation.address_validated;
    conn_options.server_tls = server_options_.tls;

    QuicConnection::Lease lease =
            server_options_.create_connection(server_options_.connection_owner, *this, conn_options);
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

mem::IoBuf QuicUdpEndpoint::acquire_rx_plaintext_buf(std::size_t min_capacity) noexcept {
    if (min_capacity == 0) {
        return {};
    }
    if (rx_plaintext_buf_ && rx_plaintext_buf_.unique() && rx_plaintext_buf_.storage_trackable() &&
        rx_plaintext_buf_.capacity() >= min_capacity) {
        mem::IoBuf buf = std::move(rx_plaintext_buf_);
        buf.reset();
        return buf;
    }
    return mem::IoBuf::allocate_trackable(min_capacity);
}

void QuicUdpEndpoint::return_rx_plaintext_buf(mem::IoBuf &&buf) noexcept {
    constexpr std::size_t kMaxReuseCapacity = 4096;
    if (!buf || !buf.unique() || !buf.storage_trackable() || buf.capacity() > kMaxReuseCapacity) {
        return;
    }
    if (!rx_plaintext_buf_ || buf.capacity() > rx_plaintext_buf_.capacity()) {
        buf.reset();
        rx_plaintext_buf_ = std::move(buf);
    }
}

common::IoResult<QuicUdpReceiveResult>
QuicUdpEndpoint::process_datagram(std::uint8_t *data, net::UdpPacketRecvResult recv,
                                  std::chrono::steady_clock::time_point now) noexcept {
    if (data == nullptr || recv.truncated) {
        ++dropped_datagram_count_;
        return std::unexpected(recv.truncated ? common::IoErr::MessageTooLarge : common::IoErr::Invalid);
    }
    QuicPacketHeader packet{};
    auto parsed = quic_parse_packet_header(data, recv.size, static_cast<std::uint8_t>(kQuicConnectionIdLength), packet);
    if (!parsed) {
        ++dropped_datagram_count_;
        return std::unexpected(parsed.error());
    }

    QuicReceivedDatagram datagram{};
    datagram.data = data;
    datagram.len = recv.size;
    datagram.peer = recv.peer;
    datagram.local = recv.local;
    datagram.ecn = recv.ecn;
    datagram.received_at = now;

    QuicConnection *connection = find_connection(packet.dcid);
    bool created = false;
    QuicPreDecodedInitial pre_decoded_initial{};
    const QuicPreDecodedInitial *pre_decoded_ptr = nullptr;
    if (connection == nullptr) {
        if (!packet.long_header && handle_peer_stateless_reset(data, recv.size)) {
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
        if (!packet.long_header) {
            if (packet.packet_len > kQuicStatelessResetMinTriggerSize) {
                if (!allow_stateless_response(QuicStatelessResponseKind::StatelessReset, datagram.peer, now)) {
                    ++dropped_datagram_count_;
                    ++rate_limited_stateless_response_count_;
                    return std::unexpected(common::IoErr::Invalid);
                }
                std::array<std::uint8_t, kQuicStatelessResponseBufferSize> out{};
                auto sent = send_stateless_reset(packet, out.data(), out.size(), datagram);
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
        if (packet.type == QuicPacketType::UnsupportedVersion ||
            (packet.type == QuicPacketType::Initial && !version_offered(packet.version))) {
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
            response.dcid = packet.scid;
            response.scid = packet.dcid;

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
        if (!packet.long_header || packet.type != QuicPacketType::Initial || !version_offered(packet.version) ||
            recv.size < kMinInitialDatagramSize) {
            ++dropped_datagram_count_;
            return std::unexpected(common::IoErr::Invalid);
        }

        auto validation = validate_initial_address(packet, datagram);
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
                if (!generated->equals(packet.dcid) && !generated->equals(packet.scid) &&
                    find_connection(*generated) == nullptr) {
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
                    quic_unix_seconds_now() + static_cast<std::uint64_t>(server_options_.retry_token_lifetime.count());
            auto token = address_token_codec_.create(datagram.peer, expires, QuicAddressTokenKind::Retry,
                                                     packet.version, &packet.dcid);
            if (!token) {
                ++dropped_datagram_count_;
                return std::unexpected(token.error());
            }

            std::array<std::uint8_t, kQuicStatelessResponseBufferSize> out{};
            QuicWriteCursor writer(out.data(), out.size());
            auto written = encode_retry_packet(packet, retry_scid, *token, writer);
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
                                          .capacity = kQuicUdpPlaintextBufferSize};
            auto written = encode_invalid_token_close_packet(packet, validation->close_reason, out.data(), out.size(),
                                                             plaintext);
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

        if (active_connection_count_ >= endpoint_options_.max_connections) {
            ++rejected_connection_count_;
            ++dropped_datagram_count_;
            return std::unexpected(common::IoErr::NoMem);
        }

        const QuicVersionSpec *version_spec = quic_version_spec(packet.version);
        if (version_spec == nullptr) {
            ++dropped_datagram_count_;
            return std::unexpected(common::IoErr::NotSupported);
        }

        // Pre-verify the Initial packet on stack before allocating any
        // QuicConnection or routing state: derive only the client read key,
        // decrypt into the endpoint's scratch buffer, and syntax-check all
        // frames. Forged Initial floods are dropped here with zero allocations.
        QuicProtectionKeySlot pre_read_slot{};
        std::array<std::uint8_t, kQuicInitialSecretLength> initial_secret{};
        auto verified = pre_verify_server_initial(*version_spec, packet, data, recv.size, send_plaintext_buffer_.get(),
                                                  kQuicUdpPlaintextBufferSize, pre_read_slot, initial_secret);
        if (!verified) {
            OPENSSL_cleanse(initial_secret.data(), initial_secret.size());
            ++dropped_datagram_count_;
            return std::unexpected(verified.error());
        }

        auto created_connection = create_connection(packet, datagram, *validation);
        if (!created_connection) {
            OPENSSL_cleanse(initial_secret.data(), initial_secret.size());
            ++dropped_datagram_count_;
            return std::unexpected(created_connection.error());
        }
        connection = *created_connection;
        created = true;

        auto installed_initial =
                connection->install_preverified_initial_crypto(initial_secret, std::move(pre_read_slot));
        OPENSSL_cleanse(initial_secret.data(), initial_secret.size());
        if (!installed_initial) {
            ++dropped_datagram_count_;
            force_detach_connection(*connection);
            return std::unexpected(installed_initial.error());
        }

        pre_decoded_initial.plaintext = verified->data;
        pre_decoded_initial.plaintext_len = verified->len;
        pre_decoded_ptr = &pre_decoded_initial;
    }

    if (!created && connection->role() == QuicConnectionRole::Client && packet.long_header) {
        if (packet.type == QuicPacketType::Retry) {
            auto accepted = connection->handle_retry(packet, datagram);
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
        if (packet.type == QuicPacketType::VersionNegotiation) {
            ++version_negotiation_received_count_;
            (void) connection->handle_version_negotiation(packet);
            return std::unexpected(common::IoErr::WouldBlock);
        }
    }

    auto result = quic_process_datagram(*connection, datagram, packet,
                                        static_cast<std::uint8_t>(kQuicConnectionIdLength), pre_decoded_ptr);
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
        if (result.path_validated && result.validated_path != nullptr && result.validated_path->allocated &&
            result.validated_path->seqnum == result.validated_path_seqnum &&
            result.validated_path != applied.handshake_validated_path) {
            queue_token(result.validated_path);
        }
    }

    if (result.send_ack && !should_send) {
        if (const QuicPacketNumberSpace *space = connection.find_packet_number_space(result.level); space != nullptr) {
            if (should_delay_ack(connection, *space, now)) {
                const QuicTime remaining = connection.local_transport().max_ack_delay - (now - space->ack_delay_start);
                connection.arm_ack_timer(loop_.now() + remaining);
            } else {
                should_send = true;
            }
        }
    }

    if (connection.closing()) {
        // arm_close_timer is idempotent; this is a safety net in case close() was
        // called without an EventLoop context (the 3*PTO timer must be armed before
        // we let the connection idle).
        connection.arm_close_timer();
    } else {
        connection.on_packet_processed();
        if (result.processed_ack || result.handshake_confirmed || result.path_validated ||
            connection.has_handshake_state()) {
            connection.arm_loss_detection_timer();
        }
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

    QuicPacketNumberSpace &space = connection.application_space();
    const auto keys = connection.packet_keys(QuicEncryptionLevel::Application, true);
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
                source->mtu_probe ? std::max<std::size_t>(candidate.mtu, source->min_packet_len) : candidate.mtu;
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

        const std::size_t min_payload = std::max(quic_packet_payload_capacity(header, min_packet_len),
                                                 static_cast<std::size_t>(4U - header.pn_len));
        const std::size_t max_payload = quic_packet_payload_capacity(header, allowed);
        if (max_payload == 0 || min_payload > max_payload) {
            continue;
        }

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
        std::size_t frame_count = 0;
        bool ack_eliciting = false;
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
            ++frame_count;
            ack_eliciting = ack_eliciting || quic_output_frame_ack_eliciting(next->type);
            payload_has_padding = payload_has_padding || next->type == QuicFrameType::Padding;
            coalesced.push_back(*candidate.pending_frames.pop_front());
        }
        if (coalesced.empty()) {
            // The front frame alone does not fit the packet budget; leave it
            // queued for a fresh attempt with a larger allowance.
            continue;
        }

        if (!space.sent_packets.reserve_additional(
                    build_state.staged_packets_per_space[send_space_index(QuicEncryptionLevel::Application)] + 1U)) {
            while (!coalesced.empty()) {
                candidate.pending_frames.push_front(*coalesced.pop_back());
            }
            return std::unexpected(common::IoErr::NoMem);
        }

        datagram = QuicSendDatagram{};
        datagram.data = data;
        datagram.capacity = allowed;
        datagram.path = &candidate;
        datagram.mtu_probe = source->mtu_probe;

        // 1-RTT short header length is fixed; encode frames directly into the
        // datagram tail and AEAD-seal in place without touching send_plaintext_buffer_.
        const std::size_t short_header_len = 1 + header.dcid.size() + header.pn_len;
        std::uint8_t *packet_payload = datagram.data + short_header_len;
        QuicWriteCursor payload_writer(packet_payload, max_payload);
        for (QuicOutputFrame *frame = coalesced.front(); frame != nullptr; frame = coalesced.next_of(*frame)) {
            auto written = quic_create_output_frame(&payload_writer, *frame);
            if (!written) {
                while (!coalesced.empty()) {
                    candidate.pending_frames.push_front(*coalesced.pop_back());
                }
                datagram = QuicSendDatagram{};
                datagram.data = data;
                datagram.capacity = capacity;
                return std::unexpected(written.error());
            }
        }

        auto encoded = quic_seal_prepared_packet(connection, space, header, datagram.data, datagram.capacity,
                                                 packet_payload, payload_writer.offset(), min_payload, max_payload,
                                                 frame_count, ack_eliciting);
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

        FIBER_ASSERT(encoded->packet_len <= UINT16_MAX);
        const QuicTime now = quic_time_ms(loop_.now());
        QuicSendPacketRecord &record = datagram.packets[0];
        record = QuicSendPacketRecord{};
        record.level = QuicEncryptionLevel::Application;
        record.ack_eliciting = encoded->ack_eliciting;
        record.packet.packet_number = encoded->packet_number;
        record.packet.send_time = now;
        record.packet.packet_len = static_cast<std::uint16_t>(encoded->packet_len);
        record.packet.set_ack_eliciting(encoded->ack_eliciting);
        while (!coalesced.empty()) {
            QuicOutputFrame *frame = coalesced.pop_front();
            if (frame->ignore_loss) {
                record.packet.set_ignore_loss(true);
            }
            if (frame->mtu_probe) {
                record.packet.set_mtu_probe(true);
            }
            if (frame->zero_rtt) {
                record.packet.set_zero_rtt(true);
            }
#if FIBER_ENABLE_QLOG
            record.qlog_pto_probe = record.qlog_pto_probe || frame->pto_probe;
#endif
            record.staged_frames.push_back(*frame);
        }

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
    const std::size_t requested = std::min<std::size_t>(datagram.capacity, path->mtu);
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
    std::uint32_t datagram_staged[kQuicPacketNumberSpaceCount]{};

    auto rollback_encoded = [&]() noexcept {
        for (std::size_t i = datagram.packet_count; i != 0; --i) {
            QuicSendPacketRecord &record = datagram.packets[i - 1];
            if (QuicPacketNumberSpace *space = connection.find_packet_number_space(record.level); space != nullptr) {
                rollback_packet_record(connection, *space, record);
            }
        }
        datagram.length = 0;
        datagram.packet_count = 0;
    };

    for (std::size_t level_index = 0; level_index < kQuicSendLevelCount; ++level_index) {
        QuicEncryptionLevel level = kSendLevels[level_index];
        QuicPacketNumberSpace *space_ptr = connection.find_packet_number_space(level);
        if (space_ptr == nullptr) {
            continue;
        }
        QuicPacketNumberSpace &space = *space_ptr;
        if (!has_level_send_work(connection, level, space)) {
            continue;
        }

        const std::size_t space_idx = send_space_index(level);
        if (level != QuicEncryptionLevel::EarlyData && build_state.ack_staged_per_space[space_idx] &&
            space.pending_frames.empty()) {
            continue;
        }

        if (level != QuicEncryptionLevel::EarlyData && !build_state.ack_staged_per_space[space_idx] &&
            should_delay_ack(connection, space, now)) {
            if (datagram.packet_count != 0) {
                break;
            }
            continue;
        }

        const std::size_t max_packet_len = datagram.capacity - datagram.length;
        const auto keys = connection.packet_keys(level, true);
        if (!keys.ready()) {
            if (level == QuicEncryptionLevel::Application) {
                continue;
            }
            discard_pending_frames(connection, space);
            if (level != QuicEncryptionLevel::EarlyData) {
                space.send_ack = false;
                space.send_ack_count = 0;
            }
            continue;
        }

        std::size_t min_packet_len = 0;
        if (level_index == pad_level && datagram.length < kMinInitialDatagramSize) {
            min_packet_len = kMinInitialDatagramSize - datagram.length;
            if (min_packet_len > max_packet_len) {
                rollback_encoded();
                return QuicBuildSendResult{QuicBuildSendStatus::Blocked};
            }
        }

        if (!connection.closing() &&
            !space.sent_packets.reserve_additional(build_state.staged_packets_per_space[space_idx] +
                                                   datagram_staged[space_idx] + 1U)) {
            rollback_encoded();
            return std::unexpected(common::IoErr::NoMem);
        }

        if (level != QuicEncryptionLevel::EarlyData && !build_state.ack_staged_per_space[space_idx]) {
            auto generated_ack =
                    generate_ack_frame_into_pending(space, now, connection.local_transport().ack_delay_exponent);
            if (!generated_ack) {
                rollback_encoded();
                return std::unexpected(generated_ack.error());
            }
        }

        QuicSendPacketRecord &packet = datagram.packets[datagram.packet_count];
        packet = QuicSendPacketRecord{};
        packet.level = level;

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
        if (max_payload == 0 || min_payload > max_payload) {
            continue;
        }
        std::uint8_t *const packet_out = datagram.data + datagram.length;
        std::uint8_t *packet_payload = nullptr;
        if (!header.long_header) {
            // 1-RTT short header length is fixed before frame encoding; write
            // frames directly into the datagram buffer and AEAD-seal in place.
            const std::size_t short_header_len = 1 + header.dcid.size() + header.pn_len;
            packet_payload = packet_out + short_header_len;
        } else {
            packet_payload = send_plaintext_buffer_.get();
            if (packet_payload == nullptr || max_payload > kQuicUdpPlaintextBufferSize) {
                rollback_encoded();
                return std::unexpected(common::IoErr::NoMem);
            }
        }

        const bool ack_only = build_state.congestion.in_flight >= build_state.congestion.window;
        std::size_t payload_len = 0;
        std::size_t frame_count = 0;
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
                    rollback_packet_record(connection, space, packet);
                    rollback_encoded();
                    return std::unexpected(common::IoErr::Invalid);
                }

                auto encoded_stream = encode_stream_frame_into_payload(connection, *frame, packet_payload + payload_len,
                                                                       max_payload - payload_len);
                if (!encoded_stream) {
                    space.release_frame(*frame);
                    rollback_packet_record(connection, space, packet);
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
                const bool has_length = frame->u.stream.has_length;
                if (frame->zero_rtt) {
                    packet.packet.set_zero_rtt(true);
                }
                if (!packet.packet.has_stream()) {
                    FIBER_ASSERT(frame->u.stream.length <= UINT16_MAX);
                    packet.packet.set_stream(frame->u.stream.stream_id, frame->u.stream.offset,
                                             static_cast<std::uint16_t>(frame->u.stream.length), frame->u.stream.fin);
#if FIBER_ENABLE_QLOG
                    packet.inline_stream_order =
                            static_cast<std::uint8_t>(std::min<std::size_t>(frame_count, UINT8_MAX));
#endif
                    space.release_frame(*frame);
                } else {
                    packet.staged_frames.push_back(*frame);
                }
                ++frame_count;
                if (!has_length) {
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
                rollback_packet_record(connection, space, packet);
                rollback_encoded();
                return std::unexpected(frame_len.error());
            }

            if (payload_len + *frame_len > max_payload) {
                auto split = split_crypto_frame(space, *source, max_payload - payload_len);
                if (!split) {
                    rollback_packet_record(connection, space, packet);
                    rollback_encoded();
                    return std::unexpected(split.error());
                }
                if (*split == QuicSplitFrameResult::Declined) {
                    break;
                }
                frame_len = quic_output_frame_encoded_len(*source);
                if (!frame_len) {
                    rollback_packet_record(connection, space, packet);
                    rollback_encoded();
                    return std::unexpected(frame_len.error());
                }
            }

            QuicOutputFrame *frame = space.pending_frames.pop_front();
            if (frame == nullptr) {
                rollback_packet_record(connection, space, packet);
                rollback_encoded();
                return std::unexpected(common::IoErr::Invalid);
            }
            packet.staged_frames.push_back(*frame);
            if (ack_frame_type(frame->type)) {
                packet.packet.set_ack(frame->u.ack.largest);
                packet.sends_ack = packet.sends_ack || frame == &space.ack_frame;
            }
            if (frame->ignore_loss) {
                packet.packet.set_ignore_loss(true);
            }
            if (frame->zero_rtt) {
                packet.packet.set_zero_rtt(true);
            }
            if (frame->mtu_probe) {
                packet.packet.set_mtu_probe(true);
            }
#if FIBER_ENABLE_QLOG
            packet.qlog_pto_probe = packet.qlog_pto_probe || frame->pto_probe;
#endif
            payload_ack_eliciting = payload_ack_eliciting || quic_output_frame_ack_eliciting(frame->type);
            payload_has_padding = payload_has_padding || frame->type == QuicFrameType::Padding;

            QuicWriteCursor payload_writer(packet_payload + payload_len, max_payload - payload_len);
            auto written = quic_create_output_frame(&payload_writer, *frame);
            if (!written) {
                rollback_packet_record(connection, space, packet);
                rollback_encoded();
                return std::unexpected(written.error());
            }
            payload_len += *written;
            ++frame_count;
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

        if (frame_count == 0) {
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

        auto encoded =
                quic_seal_prepared_packet(connection, space, header, packet_out, max_packet_len, packet_payload,
                                          payload_len, min_payload, max_payload, frame_count, payload_ack_eliciting);
        if (!encoded) {
            rollback_packet_record(connection, space, packet);
            if (encoded.error() == common::IoErr::NotFound) {
                discard_pending_frames(connection, space);
                continue;
            }
            rollback_encoded();
            return std::unexpected(encoded.error());
        }

        FIBER_ASSERT(encoded->packet_len <= UINT16_MAX);
        packet.ack_eliciting = encoded->ack_eliciting;
        packet.packet.packet_number = encoded->packet_number;
        packet.packet.send_time = now;
        packet.packet.packet_len = static_cast<std::uint16_t>(encoded->packet_len);
        packet.packet.set_ack_eliciting(encoded->ack_eliciting);
        if (encoded->ack_eliciting) {
            ++datagram_staged[space_idx];
        }
        datagram.pacing_controlled = datagram.pacing_controlled ||
                                     (mode == QuicBuildMode::Normal && (encoded->ack_eliciting || payload_has_padding));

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

bool QuicUdpEndpoint::commit_send_datagram(QuicConnection &connection, QuicSendDatagram &datagram) noexcept {
    bool sent_ack_eliciting = false;
    const std::uint64_t path_seqnum = datagram.path != nullptr ? datagram.path->seqnum : kQuicNoPathSeqnum;
    const bool ecn_validation_probe = datagram.spec.ecn != net::UdpEcn::Unspecified && datagram.path != nullptr &&
                                      datagram.path->ecn_state == QuicEcnState::Testing;

    record_sent_ecn_counters(connection, datagram);
#if FIBER_ENABLE_QLOG
    QuicQlogTrace *qlog = connection.qlog();
    QuicQlogFrameCollector qlog_frames{};
#endif

    for (std::size_t packet_index = 0; packet_index < datagram.packet_count; ++packet_index) {
        QuicSendPacketRecord &record = datagram.packets[packet_index];
        QuicPacketNumberSpace *space_ptr = connection.find_packet_number_space(record.level);
        FIBER_ASSERT(space_ptr != nullptr);
        QuicPacketNumberSpace &space = *space_ptr;
        const bool track_in_flight = record.ack_eliciting && !connection.closing();

#if FIBER_ENABLE_QLOG
        if (qlog != nullptr) [[unlikely]] {
            qlog_frames.clear();
        }
        bool inline_stream_logged = !record.packet.has_stream();
        std::size_t qlog_frame_index = 0;
#endif
        while (QuicOutputFrame *frame = record.staged_frames.pop_front()) {
#if FIBER_ENABLE_QLOG
            if (qlog != nullptr) [[unlikely]] {
                if (!inline_stream_logged && qlog_frame_index == record.inline_stream_order) {
                    qlog_frames.push_stream(record.packet.stream_id, record.packet.stream_offset,
                                            record.packet.stream_length, record.packet.stream_fin());
                    inline_stream_logged = true;
                    ++qlog_frame_index;
                }
                qlog_frames.push_output(*frame);
                ++qlog_frame_index;
            }
#endif
            if (frame == &space.ack_frame) {
                space.send_ack = false;
                space.send_ack_count = 0;
                if (record.level == QuicEncryptionLevel::Application) {
                    connection.cancel_ack_timer();
                }
            }

            if (track_in_flight && quic_output_frame_retransmittable_on_loss(frame->type)) {
                frame->path = nullptr;
                record.packet.sidecar.push_back(*frame);
            } else {
                frame->path = nullptr;
                space.release_frame(*frame);
            }
        }
#if FIBER_ENABLE_QLOG
        if (qlog != nullptr && !inline_stream_logged) [[unlikely]] {
            qlog_frames.push_stream(record.packet.stream_id, record.packet.stream_offset, record.packet.stream_length,
                                    record.packet.stream_fin());
        }
#endif

        if (track_in_flight) {
            record.packet.set_ecn(datagram.spec.ecn);
            record.packet.path_seqnum = path_seqnum;
            record.packet.set_ecn_validation_probe(ecn_validation_probe);
            if (record.packet.packet_len != 0) {
                quic_congestion_on_packet_sent(connection.congestion(), record.packet.packet_len, true, false);
            }
            if (record.packet.is_mtu_probe() && datagram.path != nullptr) {
                for (std::uint64_t &packet_number: datagram.path->mtu_packet_numbers) {
                    if (packet_number == kUnsetPacketNumber) {
                        packet_number = record.packet.packet_number;
                        break;
                    }
                }
            }
            space.sent_packets.push_back_reserved(record.packet);
            sent_ack_eliciting = true;
        } else if (!connection.closing() && record.packet.has_ack()) {
            space.record_pure_sent_ack(record.packet.packet_number, record.packet.ack_largest);
        }

#if FIBER_ENABLE_QLOG
        if (qlog != nullptr) [[unlikely]] {
            QuicPacketType qlog_type = QuicPacketType::Short;
            if (record.level == QuicEncryptionLevel::Initial) {
                qlog_type = QuicPacketType::Initial;
            } else if (record.level == QuicEncryptionLevel::Handshake) {
                qlog_type = QuicPacketType::Handshake;
            } else if (record.level == QuicEncryptionLevel::EarlyData || record.packet.is_zero_rtt()) {
                qlog_type = QuicPacketType::ZeroRtt;
            }
            std::string_view trigger{};
            if (record.qlog_pto_probe) {
                trigger = "pto_probe";
            } else if (datagram.mtu_probe) {
                trigger = "mtu_probe";
            }
            (void) qlog->emit_packet_sent(connection.loop().now(), qlog_type, record.packet.packet_number,
                                          record.packet.packet_len, qlog_frames.frames(), trigger,
                                          qlog_frames.truncated());
        }
#endif
        record.packet.sidecar = QuicSidecarFrameList{};
    }

    if (datagram.path != nullptr) {
        connection.record_path_sent(*datagram.path, datagram.length);
    }
    return sent_ack_eliciting;
}

void QuicUdpEndpoint::rollback_send_datagram(QuicConnection &connection, QuicSendDatagram &datagram) noexcept {
    for (std::size_t packet_index = datagram.packet_count; packet_index != 0; --packet_index) {
        QuicSendPacketRecord &record = datagram.packets[packet_index - 1];
        QuicPacketNumberSpace *space_ptr = connection.find_packet_number_space(record.level);
        FIBER_ASSERT(space_ptr != nullptr);
        rollback_packet_record(connection, *space_ptr, record);
    }
    datagram.packet_count = 0;
    datagram.length = 0;
}

void QuicUdpEndpoint::finish_send_batch(QuicConnection &connection, bool sent_ack_eliciting, bool sent_any) noexcept {
    if (sent_ack_eliciting) {
        connection.on_ack_eliciting_packet_sent();
        connection.arm_loss_detection_timer();
    }
#if FIBER_ENABLE_QLOG
    if (sent_any) {
        if (QuicQlogTrace *qlog = connection.qlog()) {
            (void) qlog->maybe_emit_recovery_metrics(connection.loop().now(), connection.rtt(), connection.congestion(),
                                                     connection.pacer(), connection.pto_count());
        }
    }
#else
    (void) sent_any;
#endif
    const QuicTime now = quic_time_ms(loop_.now());
    quic_congestion_on_idle(connection.congestion(), !connection_has_send_work(connection), now);
}

bool QuicUdpEndpoint::connection_has_send_work(const QuicConnection &connection) const noexcept {
    if (connection.has_path_send_work() || has_packet_space_work(connection.application_space())) {
        return true;
    }
    const QuicPacketNumberSpace *initial = connection.find_packet_number_space(QuicEncryptionLevel::Initial);
    if (initial != nullptr && has_packet_space_work(*initial)) {
        return true;
    }
    const QuicPacketNumberSpace *handshake = connection.find_packet_number_space(QuicEncryptionLevel::Handshake);
    return handshake != nullptr && has_packet_space_work(*handshake);
}

} // namespace fiber::quic
