#ifndef FIBER_QUIC_QUIC_PACKET_CODEC_H
#define FIBER_QUIC_QUIC_PACKET_CODEC_H

#include <cstddef>
#include <cstdint>

#include <fiber/common/IoError.h>
#include <fiber/quic/QuicConnection.h>
#include <fiber/quic/QuicCursor.h>
#include <fiber/quic/QuicProtocol.h>

namespace fiber::quic {

struct QuicPacketEncodeSpec {
    QuicEncryptionLevel level = QuicEncryptionLevel::Initial;
    QuicConnectionId dcid{};
    QuicConnectionId scid{};
    QuicSlice token{};
    QuicOutputFrameList *frame_queue = nullptr;
    QuicOutputFrame *frames = nullptr;
    std::size_t frame_count = 0;
    const std::uint8_t *payload = nullptr;
    std::size_t payload_len = 0;
    std::size_t payload_frame_count = 0;
    bool payload_ack_eliciting = false;
    std::size_t min_packet_len = 0;
    std::size_t max_packet_len = 0;
};

struct QuicPacketEncodeResult {
    std::size_t packet_len = 0;
    std::uint64_t packet_number = 0;
    std::uint32_t frame_count = 0;
    bool ack_eliciting = false;
};

struct QuicPacketPlaintext {
    std::uint8_t *data = nullptr;
    std::size_t capacity = 0;
};

struct QuicPacketDecodeResult {
    QuicPacketHeader header{};
    mem::IoBuf payload{};
    QuicReadKeyEpoch read_epoch = QuicReadKeyEpoch::Current;
};

struct QuicRetryPacketSpec {
    std::uint32_t version = kQuicVersion1;
    QuicConnectionId original_dcid{};
    QuicConnectionId dcid{};
    QuicConnectionId scid{};
    QuicSlice token{};
};

// `supported_versions` is the deployment's Offered Versions list (RFC 9368
// §5); it must be non-empty — the packet always carries at least one entry.
[[nodiscard]] common::IoResult<std::size_t>
quic_create_version_negotiation_packet(const QuicPacketHeader &request,
                                       std::span<const std::uint32_t> supported_versions,
                                       QuicWriteCursor &out) noexcept;

[[nodiscard]] common::IoResult<std::size_t> quic_create_retry_packet(const QuicRetryPacketSpec &spec,
                                                                     QuicWriteCursor &out) noexcept;

[[nodiscard]] common::IoResult<QuicConnectionId>
quic_get_packet_dcid(const std::uint8_t *datagram, std::size_t datagram_len, std::uint8_t short_dcid_len) noexcept;

[[nodiscard]] common::IoResult<QuicPacketEncodeResult>
quic_encode_packet(QuicConnection &connection, const QuicPacketEncodeSpec &spec, QuicPacketPlaintext plaintext,
                   std::uint8_t *out, std::size_t out_cap) noexcept;

// Seals a packet whose header is already initialized and whose payload has
// already been written into `plaintext`. When `plaintext == out + header_len`
// (1-RTT short headers), AEAD sealing runs in-place without staging.
[[nodiscard]] common::IoResult<QuicPacketEncodeResult>
quic_seal_prepared_packet(QuicConnection &connection, QuicPacketNumberSpace &space, QuicPacketHeader &packet,
                          std::uint8_t *out, std::size_t out_cap, std::uint8_t *plaintext, std::size_t payload_len,
                          std::size_t min_payload, std::size_t max_payload, std::size_t frame_count,
                          bool ack_eliciting) noexcept;

// Encodes a single stateless Initial packet (packet number 0) without
// constructing a QuicConnection, e.g. for pre-admission INVALID_TOKEN closes.
[[nodiscard]] common::IoResult<std::size_t>
quic_encode_stateless_initial_packet(const QuicVersionSpec &version, QuicPacketProtectionKeyView keys,
                                     const QuicPacketEncodeSpec &spec, QuicPacketPlaintext plaintext, std::uint8_t *out,
                                     std::size_t out_cap) noexcept;

// Removes packet protection and returns the plaintext payload. Initial payloads
// are fully frame-validated so callers can discard malformed unauthenticated
// packets without side effects; strongly protected payloads are intentionally
// left for the packet processor to parse exactly once.
[[nodiscard]] common::IoResult<QuicPacketDecodeResult> quic_decode_packet(QuicConnection &connection,
                                                                          std::uint8_t *datagram,
                                                                          std::size_t datagram_len,
                                                                          std::uint8_t short_dcid_len) noexcept;

// The header must be freshly parsed from datagram, before removing protection.
// Reuse it to avoid parsing and hashing the connection IDs again.
[[nodiscard]] common::IoResult<void> quic_decode_packet(QuicConnection &connection, std::uint8_t *datagram,
                                                        QuicPacketHeader &packet, mem::IoBuf &payload_out,
                                                        QuicReadKeyEpoch &read_epoch_out) noexcept;

[[nodiscard]] common::IoResult<QuicPacketDecodeResult>
quic_decode_packet(QuicConnection &connection, std::uint8_t *datagram, QuicPacketHeader packet) noexcept;

} // namespace fiber::quic

#endif // FIBER_QUIC_QUIC_PACKET_CODEC_H
