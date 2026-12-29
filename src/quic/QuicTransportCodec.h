#ifndef FIBER_QUIC_QUIC_TRANSPORT_CODEC_H
#define FIBER_QUIC_QUIC_TRANSPORT_CODEC_H

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>

#include <fiber/common/IoError.h>
#include <fiber/quic/QuicCursor.h>
#include <fiber/quic/QuicProtocol.h>

namespace fiber::quic {

[[nodiscard]] inline std::size_t quic_varint_len(std::uint64_t value) noexcept {
    if (value < (1ULL << 6U)) [[likely]] {
        return 1;
    }
    if (value < (1ULL << 14U)) {
        return 2;
    }
    if (value < (1ULL << 30U)) {
        return 4;
    }
    return 8;
}

namespace detail {

[[nodiscard]] constexpr std::uint16_t quic_be16(std::uint16_t value) noexcept {
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    return value;
#else
    return __builtin_bswap16(value);
#endif
}

[[nodiscard]] constexpr std::uint32_t quic_be32(std::uint32_t value) noexcept {
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    return value;
#else
    return __builtin_bswap32(value);
#endif
}

[[nodiscard]] constexpr std::uint64_t quic_be64(std::uint64_t value) noexcept {
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    return value;
#else
    return __builtin_bswap64(value);
#endif
}

} // namespace detail

[[nodiscard]] inline common::IoResult<std::uint64_t> quic_parse_varint(QuicReadCursor &in) noexcept {
    const std::uint8_t *p = in.pos();
    const std::size_t rem = in.remaining();
    if (rem == 0) [[unlikely]] {
        return std::unexpected(common::IoErr::Invalid);
    }
    const std::uint8_t first = p[0];
    const std::uint8_t prefix = first >> 6U;
    if (prefix == 0) [[likely]] {
        in.advance_unchecked(1);
        return static_cast<std::uint64_t>(first);
    }
    const std::size_t len = std::size_t{1} << prefix;
    if (rem < len) [[unlikely]] {
        return std::unexpected(common::IoErr::Invalid);
    }
    std::uint64_t value = 0;
    if (len == 2) {
        std::uint16_t raw = 0;
        std::memcpy(&raw, p, sizeof(raw));
        value = detail::quic_be16(raw) & 0x3fffU;
    } else if (len == 4) {
        std::uint32_t raw = 0;
        std::memcpy(&raw, p, sizeof(raw));
        value = detail::quic_be32(raw) & 0x3fffffffU;
    } else {
        std::uint64_t raw = 0;
        std::memcpy(&raw, p, sizeof(raw));
        value = detail::quic_be64(raw) & 0x3fffffffffffffffULL;
    }
    in.advance_unchecked(len);
    return value;
}

[[nodiscard]] inline bool quic_skip_varint(QuicReadCursor &in) noexcept {
    const std::size_t rem = in.remaining();
    if (rem == 0) [[unlikely]] {
        return false;
    }
    const std::size_t len = std::size_t{1} << (in.pos()[0] >> 6U);
    if (rem < len) [[unlikely]] {
        return false;
    }
    in.advance_unchecked(len);
    return true;
}

[[nodiscard]] inline common::IoResult<void> quic_write_varint(QuicWriteCursor &out, std::uint64_t value) noexcept {
    std::uint8_t *p = out.pos();
    const std::size_t rem = out.remaining();
    if (value < (1ULL << 6U)) [[likely]] {
        if (rem < 1) [[unlikely]] {
            return std::unexpected(common::IoErr::NoMem);
        }
        p[0] = static_cast<std::uint8_t>(value);
        out.advance_unchecked(1);
        return {};
    }
    if (value < (1ULL << 14U)) {
        if (rem < 2) [[unlikely]] {
            return std::unexpected(common::IoErr::NoMem);
        }
        const std::uint16_t raw = detail::quic_be16(static_cast<std::uint16_t>(0x4000U | value));
        std::memcpy(p, &raw, sizeof(raw));
        out.advance_unchecked(2);
        return {};
    }
    if (value < (1ULL << 30U)) {
        if (rem < 4) [[unlikely]] {
            return std::unexpected(common::IoErr::NoMem);
        }
        const std::uint32_t raw = detail::quic_be32(static_cast<std::uint32_t>(0x80000000U | value));
        std::memcpy(p, &raw, sizeof(raw));
        out.advance_unchecked(4);
        return {};
    }
    if (value <= kMaxVarint) {
        if (rem < 8) [[unlikely]] {
            return std::unexpected(common::IoErr::NoMem);
        }
        const std::uint64_t raw = detail::quic_be64(0xC000000000000000ULL | value);
        std::memcpy(p, &raw, sizeof(raw));
        out.advance_unchecked(8);
        return {};
    }
    return std::unexpected(common::IoErr::Invalid);
}

[[nodiscard]] common::IoResult<void> quic_parse_packet_header(const std::uint8_t *datagram, std::size_t datagram_len,
                                                              std::uint8_t short_dcid_len,
                                                              QuicPacketHeader &out) noexcept;
[[nodiscard]] inline common::IoResult<QuicPacketHeader>
quic_parse_packet_header(const std::uint8_t *datagram, std::size_t datagram_len, std::uint8_t short_dcid_len) noexcept {
    QuicPacketHeader packet{};
    auto parsed = quic_parse_packet_header(datagram, datagram_len, short_dcid_len, packet);
    if (!parsed) {
        return std::unexpected(parsed.error());
    }
    return packet;
}

[[nodiscard]] common::IoResult<std::size_t> quic_create_packet_header(QuicWriteCursor &out,
                                                                      const QuicPacketHeader &packet,
                                                                      std::uint8_t **packet_number_pos) noexcept;

[[nodiscard]] std::uint8_t quic_packet_number_len(std::uint64_t next_packet_number,
                                                  std::uint64_t largest_acked_packet_number) noexcept;
[[nodiscard]] std::uint8_t quic_packet_number_len(const QuicPacketNumberSpace &space) noexcept;
[[nodiscard]] std::uint32_t quic_truncate_packet_number(std::uint64_t packet_number, std::uint8_t pn_len) noexcept;
[[nodiscard]] common::IoResult<std::uint64_t>
quic_decode_packet_number(std::uint32_t truncated_packet_number, std::uint8_t pn_len,
                          std::uint64_t largest_received_packet_number) noexcept;
[[nodiscard]] common::IoResult<void> quic_read_packet_number(QuicPacketHeader &packet,
                                                             std::uint64_t largest_received_packet_number) noexcept;
[[nodiscard]] common::IoResult<void> quic_read_packet_number(QuicPacketHeader &packet,
                                                             const QuicPacketNumberSpace &space) noexcept;
void quic_init_packet_header(QuicPacketHeader &packet, const QuicPacketNumberSpace &space,
                             const QuicVersionSpec &version, bool key_phase = false) noexcept;
[[nodiscard]] QuicPacketNumberSpaceSnapshot quic_preserve_packet_number(const QuicPacketNumberSpace &space) noexcept;
void quic_restore_packet_number(QuicPacketNumberSpace &space, QuicPacketNumberSpaceSnapshot snapshot) noexcept;
[[nodiscard]] std::uint64_t quic_use_next_packet_number(QuicPacketNumberSpace &space) noexcept;

[[nodiscard]] std::size_t quic_packet_payload_capacity(const QuicPacketHeader &packet,
                                                       std::size_t target_packet_len) noexcept;

[[nodiscard]] bool quic_frame_allowed(QuicEncryptionLevel level, QuicFrameType frame_type) noexcept;
[[nodiscard]] bool quic_frame_allowed_for_receiver(QuicConnectionRole receiver_role, QuicEncryptionLevel level,
                                                   QuicFrameType frame_type) noexcept;
[[nodiscard]] common::IoResult<void> quic_parse_frame_for_receiver(QuicConnectionRole receiver_role,
                                                                   QuicEncryptionLevel level, QuicReadCursor &payload,
                                                                   QuicInputFrame &frame) noexcept;
[[nodiscard]] inline common::IoResult<QuicInputFrameParseResult>
quic_parse_frame_for_receiver(QuicConnectionRole receiver_role, QuicEncryptionLevel level,
                              QuicReadCursor &payload) noexcept {
    const std::size_t start = payload.offset();
    QuicInputFrameParseResult result{};
    auto parsed = quic_parse_frame_for_receiver(receiver_role, level, payload, result.frame);
    if (!parsed) {
        return std::unexpected(parsed.error());
    }
    result.consumed = payload.offset() - start;
    return result;
}
[[nodiscard]] inline common::IoResult<QuicInputFrameParseResult> quic_parse_frame(QuicEncryptionLevel level,
                                                                                  QuicReadCursor &payload) noexcept {
    return quic_parse_frame_for_receiver(QuicConnectionRole::Server, level, payload);
}
[[nodiscard]] common::IoResult<std::size_t> quic_output_frame_encoded_len(QuicOutputFrame &frame) noexcept;
[[nodiscard]] common::IoResult<std::size_t> quic_create_output_frame(QuicWriteCursor *out,
                                                                     QuicOutputFrame &frame) noexcept;

} // namespace fiber::quic

#endif // FIBER_QUIC_QUIC_TRANSPORT_CODEC_H
