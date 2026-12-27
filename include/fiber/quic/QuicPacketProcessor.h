#ifndef FIBER_QUIC_QUIC_PACKET_PROCESSOR_H
#define FIBER_QUIC_QUIC_PACKET_PROCESSOR_H

#include <chrono>
#include <cstddef>
#include <cstdint>

#include "../common/IoError.h"
#include "../net/SocketAddress.h"
#include "../net/UdpPacket.h"
#include "QuicConnection.h"
#include "QuicProtocol.h"

namespace fiber::quic {

struct QuicReceivedDatagram {
    std::uint8_t *data = nullptr;
    std::size_t len = 0;
    net::SocketAddress peer{};
    net::SocketAddress local{};
    net::UdpEcn ecn = net::UdpEcn::Unspecified;
    std::chrono::steady_clock::time_point received_at{};
};

struct QuicPacketProcessResult {
    QuicPath *path = nullptr;
    std::uint64_t path_seqnum = 0;
    QuicPath *validated_path = nullptr;
    std::uint64_t validated_path_seqnum = 0;
    QuicPacketType packet_type = QuicPacketType::Initial;
    QuicEncryptionLevel level = QuicEncryptionLevel::Initial;
    std::uint64_t packet_number = 0;
    std::uint32_t packet_count = 0;
    std::uint32_t frame_count = 0;
    bool ack_eliciting = false;
    bool send_ack = false;
    bool send_output = false;
    bool non_probing = false;
    bool created_path = false;
    bool rebound = false;
    bool handshake_confirmed = false;
    bool path_validated = false;
    bool processed_ack = false;
};

struct QuicReceiveApplyResult {
    QuicPath *handshake_validated_path = nullptr;
};

// Pre-authenticated first Initial packet produced before server connection
// allocation so forged Initial packets never allocate QuicConnection state.
struct QuicPreDecodedInitial {
    const std::uint8_t *plaintext = nullptr;
    std::size_t plaintext_len = 0;
};

[[nodiscard]] common::IoResult<QuicReceiveApplyResult>
quic_apply_receive_result(QuicConnection &conn, const QuicPacketProcessResult &result, QuicTime now) noexcept;

[[nodiscard]] common::IoResult<QuicPacketProcessResult>
quic_process_initial_datagram(QuicConnection &conn, const QuicReceivedDatagram &datagram) noexcept;

[[nodiscard]] common::IoResult<QuicPacketProcessResult>
quic_process_datagram(QuicConnection &conn, const QuicReceivedDatagram &datagram,
                      std::uint8_t short_dcid_len = kQuicConnectionIdLength) noexcept;

// first_packet must be freshly parsed from datagram.data, before removing
// protection (or already unprotected/decoded when pre_decoded is non-null).
// Subsequent coalesced packets are parsed by the processor.
[[nodiscard]] common::IoResult<QuicPacketProcessResult>
quic_process_datagram(QuicConnection &conn, const QuicReceivedDatagram &datagram, QuicPacketHeader &first_packet,
                      std::uint8_t short_dcid_len = kQuicConnectionIdLength,
                      const QuicPreDecodedInitial *pre_decoded = nullptr) noexcept;
[[nodiscard]] common::IoResult<QuicPacketProcessResult>
quic_process_datagram(QuicConnection &conn, const QuicReceivedDatagram &datagram, const QuicPacketHeader &first_packet,
                      std::uint8_t short_dcid_len = kQuicConnectionIdLength) noexcept;

} // namespace fiber::quic

#endif // FIBER_QUIC_QUIC_PACKET_PROCESSOR_H
