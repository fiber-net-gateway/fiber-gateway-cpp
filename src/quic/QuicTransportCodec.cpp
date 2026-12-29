#include "quic/QuicTransportCodec.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <expected>
#include <utility>

namespace fiber::quic {

namespace {

constexpr std::uint8_t kStreamFrameFin = 0x01;
constexpr std::uint8_t kStreamFrameLen = 0x02;
constexpr std::uint8_t kStreamFrameOff = 0x04;

enum class FramePermission : std::uint8_t {
    Application = 0x1,
    EarlyData = 0x2,
    Handshake = 0x4,
    Initial = 0x8,
};

constexpr std::uint8_t kFrameInfoClientApp = 0x10;
constexpr std::uint8_t kFrameInfoAckEliciting = 0x20;
constexpr std::uint8_t kFrameInfoLevelMask = 0x0F;

constexpr std::array<std::uint8_t, static_cast<std::size_t>(kLastFrameType + 1)> kFrameInfoTable{{
        0x0F, // PADDING
        0x0F | kFrameInfoAckEliciting, // PING
        0x0D, // ACK
        0x0D, // ACK_ECN
        0x03 | kFrameInfoAckEliciting, // RESET_STREAM
        0x03 | kFrameInfoAckEliciting, // STOP_SENDING
        0x0D | kFrameInfoAckEliciting, // CRYPTO
        kFrameInfoClientApp | kFrameInfoAckEliciting, // NEW_TOKEN: server-sent only
        0x03 | kFrameInfoAckEliciting, // STREAM
        0x03 | kFrameInfoAckEliciting, // STREAM1
        0x03 | kFrameInfoAckEliciting, // STREAM2
        0x03 | kFrameInfoAckEliciting, // STREAM3
        0x03 | kFrameInfoAckEliciting, // STREAM4
        0x03 | kFrameInfoAckEliciting, // STREAM5
        0x03 | kFrameInfoAckEliciting, // STREAM6
        0x03 | kFrameInfoAckEliciting, // STREAM7
        0x03 | kFrameInfoAckEliciting, // MAX_DATA
        0x03 | kFrameInfoAckEliciting, // MAX_STREAM_DATA
        0x03 | kFrameInfoAckEliciting, // MAX_STREAMS bidi
        0x03 | kFrameInfoAckEliciting, // MAX_STREAMS uni
        0x03 | kFrameInfoAckEliciting, // DATA_BLOCKED
        0x03 | kFrameInfoAckEliciting, // STREAM_DATA_BLOCKED
        0x03 | kFrameInfoAckEliciting, // STREAMS_BLOCKED bidi
        0x03 | kFrameInfoAckEliciting, // STREAMS_BLOCKED uni
        0x03 | kFrameInfoAckEliciting, // NEW_CONNECTION_ID
        0x03 | kFrameInfoAckEliciting, // RETIRE_CONNECTION_ID
        0x03 | kFrameInfoAckEliciting, // PATH_CHALLENGE
        0x01 | kFrameInfoAckEliciting, // PATH_RESPONSE
        0x0F, // CONNECTION_CLOSE
        0x03, // CONNECTION_CLOSE_APP
        kFrameInfoClientApp | kFrameInfoAckEliciting, // HANDSHAKE_DONE: server-sent only
}};

[[nodiscard]] common::IoResult<void> ensure_fixed_bit(std::uint8_t flags) noexcept {
    if ((flags & kPacketFlagFixed) == 0) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return {};
}

[[nodiscard]] common::IoResult<QuicConnectionId> read_connection_id(QuicReadCursor &in, std::size_t len) noexcept {
    auto slice = in.read_slice(len);
    if (!slice) {
        return std::unexpected(slice.error());
    }
    auto cid = QuicConnectionId::from_bytes(slice->data, slice->len);
    if (!cid) {
        return std::unexpected(cid.error());
    }
    return *cid;
}

[[nodiscard]] common::IoResult<void> write_connection_id(QuicWriteCursor &out, const QuicConnectionId &cid) noexcept {
    return out.write_bytes(cid.data(), cid.size());
}

[[nodiscard]] common::IoResult<void> write_packet_number(QuicWriteCursor &out, std::uint8_t pn_len,
                                                         std::uint32_t truncated_pn) noexcept {
    switch (pn_len) {
        case 1:
            return out.write_u8(static_cast<std::uint8_t>(truncated_pn & 0xffU));
        case 2:
            return out.write_be16(static_cast<std::uint16_t>(truncated_pn & 0xffffU));
        case 3:
            return out.write_be24(truncated_pn & 0xffffffU);
        case 4:
            return out.write_be32(truncated_pn);
        default:
            return std::unexpected(common::IoErr::Invalid);
    }
}

[[nodiscard]] common::IoResult<void> parse_short_header(const std::uint8_t *datagram, std::size_t datagram_len,
                                                        std::uint8_t flags, std::uint8_t short_dcid_len,
                                                        QuicPacketHeader &packet) noexcept {
    if (short_dcid_len > kMaxConnectionIdLength) {
        return std::unexpected(common::IoErr::Invalid);
    }
    auto fixed = ensure_fixed_bit(flags);
    if (!fixed) {
        return std::unexpected(fixed.error());
    }

    QuicReadCursor in(datagram + 1, datagram_len - 1);
    auto dcid = read_connection_id(in, short_dcid_len);
    if (!dcid) {
        return std::unexpected(dcid.error());
    }

    packet.packet_data = datagram;
    packet.packet_len = datagram_len;
    packet.protected_flags = flags;
    packet.flags = flags;
    packet.long_header = false;
    packet.type = QuicPacketType::Short;
    packet.level = QuicEncryptionLevel::Application;
    packet.version = 0;
    packet.dcid = *dcid;
    packet.scid.clear();
    packet.token = {};
    packet.version_list = {};
    packet.length = 0;
    packet.protected_pn = in.pos();
    packet.ciphertext = in.pos();
    packet.ciphertext_len = in.remaining();
    packet.pn_len = 0;
    packet.truncated_pn = 0;
    packet.packet_number = 0;
    return {};
}

[[nodiscard]] common::IoResult<void> parse_long_header(const std::uint8_t *datagram, std::size_t datagram_len,
                                                       std::uint8_t flags, QuicPacketHeader &packet) noexcept {
    QuicReadCursor in(datagram + 1, datagram_len - 1);
    auto version = in.read_be32();
    if (!version) {
        return std::unexpected(version.error());
    }

    packet.packet_data = datagram;
    packet.packet_len = 0;
    packet.protected_flags = flags;
    packet.flags = flags;
    packet.long_header = true;
    packet.version = *version;
    packet.token = {};
    packet.version_list = {};
    packet.length = 0;
    packet.protected_pn = nullptr;
    packet.ciphertext = nullptr;
    packet.ciphertext_len = 0;
    packet.pn_len = 0;
    packet.truncated_pn = 0;
    packet.packet_number = 0;

    auto dcid_len = in.read_u8();
    if (!dcid_len) {
        return std::unexpected(dcid_len.error());
    }
    auto dcid = read_connection_id(in, *dcid_len);
    if (!dcid) {
        return std::unexpected(dcid.error());
    }
    packet.dcid = *dcid;

    auto scid_len = in.read_u8();
    if (!scid_len) {
        return std::unexpected(scid_len.error());
    }
    auto scid = read_connection_id(in, *scid_len);
    if (!scid) {
        return std::unexpected(scid.error());
    }
    packet.scid = *scid;

    if (*version == 0) {
        if (in.remaining() == 0 || in.remaining() % sizeof(std::uint32_t) != 0) {
            return std::unexpected(common::IoErr::Invalid);
        }
        packet.type = QuicPacketType::VersionNegotiation;
        packet.level = QuicEncryptionLevel::Application;
        packet.version_list = {.data = in.pos(), .len = in.remaining()};
        packet.packet_len = datagram_len;
        return {};
    }
    if (!quic_is_supported_version(*version)) {
        packet.type = QuicPacketType::UnsupportedVersion;
        packet.level = QuicEncryptionLevel::Application;
        packet.packet_len = datagram_len;
        return {};
    }
    // The Fixed Bit is a v1 field. In Version Negotiation it is Unused, which
    // clients MUST ignore (RFC 9000 §17.2.1), and other versions define the
    // first byte their own way (RFC 8999 §5.1): only v1 headers are checked.
    auto fixed = ensure_fixed_bit(flags);
    if (!fixed) {
        return std::unexpected(fixed.error());
    }

    const QuicVersionSpec *version_spec = quic_version_spec(*version);
    const std::uint8_t long_type = flags & kPacketFlagLongTypeMask;
    if (long_type == version_spec->retry_type_bits) {
        if (in.remaining() < kAeadTagLength) {
            return std::unexpected(common::IoErr::Invalid);
        }
        packet.type = QuicPacketType::Retry;
        packet.level = QuicEncryptionLevel::Initial;
        packet.token = {.data = in.pos(), .len = in.remaining() - kAeadTagLength};
        packet.packet_len = datagram_len;
        return {};
    }

    if (long_type == version_spec->initial_type_bits) {
        auto token_len = quic_parse_varint(in);
        if (!token_len) {
            return std::unexpected(token_len.error());
        }
        auto token = in.read_slice(static_cast<std::size_t>(*token_len));
        if (!token) {
            return std::unexpected(token.error());
        }
        packet.type = QuicPacketType::Initial;
        packet.level = QuicEncryptionLevel::Initial;
        packet.token = *token;

    } else if (long_type == version_spec->zero_rtt_type_bits) {
        packet.type = QuicPacketType::ZeroRtt;
        packet.level = QuicEncryptionLevel::EarlyData;

    } else if (long_type == version_spec->handshake_type_bits) {
        packet.type = QuicPacketType::Handshake;
        packet.level = QuicEncryptionLevel::Handshake;

    } else {
        return std::unexpected(common::IoErr::Invalid);
    }

    auto length = quic_parse_varint(in);
    if (!length) {
        return std::unexpected(length.error());
    }
    if (*length > in.remaining()) {
        return std::unexpected(common::IoErr::Invalid);
    }

    packet.length = *length;
    packet.protected_pn = in.pos();
    packet.ciphertext = in.pos();
    packet.ciphertext_len = static_cast<std::size_t>(*length);
    packet.packet_len = in.offset() + static_cast<std::size_t>(*length) + 1;
    return {};
}

[[nodiscard]] std::uint8_t permission_for_level(QuicEncryptionLevel level) noexcept {
    switch (level) {
        case QuicEncryptionLevel::Initial:
            return static_cast<std::uint8_t>(FramePermission::Initial);
        case QuicEncryptionLevel::Handshake:
            return static_cast<std::uint8_t>(FramePermission::Handshake);
        case QuicEncryptionLevel::EarlyData:
            return static_cast<std::uint8_t>(FramePermission::EarlyData);
        case QuicEncryptionLevel::Application:
            return static_cast<std::uint8_t>(FramePermission::Application);
    }
    return 0;
}

[[nodiscard]] common::IoResult<std::size_t> measure_output_frame(const QuicOutputFrame &frame) noexcept {
    if (frame.data.readable() > UINT32_MAX) {
        return std::unexpected(common::IoErr::Invalid);
    }

    switch (frame.type) {
        case QuicFrameType::Padding:
            return std::max<std::size_t>(1, static_cast<std::size_t>(frame.u.padding.length));

        case QuicFrameType::Ping:
        case QuicFrameType::HandshakeDone:
            return 1;

        case QuicFrameType::Ack:
        case QuicFrameType::AckEcn: {
            std::size_t len = 1 + quic_varint_len(frame.u.ack.largest) + quic_varint_len(frame.u.ack.delay) +
                              quic_varint_len(frame.u.ack.range_count) + quic_varint_len(frame.u.ack.first_range) +
                              frame.data.readable();
            if (frame.type == QuicFrameType::AckEcn) {
                len += quic_varint_len(frame.u.ack.ect0) + quic_varint_len(frame.u.ack.ect1) +
                       quic_varint_len(frame.u.ack.ce);
            }
            return len;
        }

        case QuicFrameType::Crypto: {
            if (!frame.data) {
                return std::unexpected(common::IoErr::Invalid);
            }
            const std::size_t data_len = frame.data.readable();
            return 1 + quic_varint_len(frame.u.crypto.offset) + quic_varint_len(data_len) + data_len;
        }

        case QuicFrameType::Stream: {
            std::size_t len = 1 + quic_varint_len(frame.u.stream.stream_id);
            if (frame.u.stream.offset != 0) {
                len += quic_varint_len(frame.u.stream.offset);
            }
            if (frame.u.stream.has_length) {
                len += quic_varint_len(frame.u.stream.length);
            }
            return len + frame.u.stream.length;
        }

        case QuicFrameType::ConnectionClose:
        case QuicFrameType::ConnectionCloseApp: {
            const std::size_t reason_len = frame.data.readable();
            std::size_t len = 1 + quic_varint_len(frame.u.close.error_code) + quic_varint_len(reason_len) + reason_len;
            if (frame.type == QuicFrameType::ConnectionClose) {
                len += quic_varint_len(frame.u.close.frame_type);
            }
            return len;
        }

        case QuicFrameType::ResetStream:
            return 1 + quic_varint_len(frame.u.reset_stream.id) + quic_varint_len(frame.u.reset_stream.error_code) +
                   quic_varint_len(frame.u.reset_stream.final_size);

        case QuicFrameType::StopSending:
            return 1 + quic_varint_len(frame.u.stop_sending.id) + quic_varint_len(frame.u.stop_sending.error_code);

        case QuicFrameType::MaxData:
            return 1 + quic_varint_len(frame.u.max_data.max_data);

        case QuicFrameType::MaxStreamData:
            return 1 + quic_varint_len(frame.u.max_stream_data.id) + quic_varint_len(frame.u.max_stream_data.limit);

        case QuicFrameType::MaxStreamsBidi:
        case QuicFrameType::MaxStreamsUni:
            return 1 + quic_varint_len(frame.u.max_streams.limit);

        case QuicFrameType::DataBlocked:
            return 1 + quic_varint_len(frame.u.data_blocked.limit);

        case QuicFrameType::StreamDataBlocked:
            return 1 + quic_varint_len(frame.u.stream_data_blocked.id) +
                   quic_varint_len(frame.u.stream_data_blocked.limit);

        case QuicFrameType::StreamsBlockedBidi:
        case QuicFrameType::StreamsBlockedUni:
            return 1 + quic_varint_len(frame.u.streams_blocked.limit);

        case QuicFrameType::NewConnectionId: {
            const QuicNewConnectionIdFrame &ncid = frame.u.new_connection_id;
            if (ncid.cid_len == 0 || ncid.cid_len > kMaxConnectionIdLength ||
                ncid.retire_prior_to > ncid.sequence_number) {
                return std::unexpected(common::IoErr::Invalid);
            }
            return 1 + quic_varint_len(ncid.sequence_number) + quic_varint_len(ncid.retire_prior_to) + 1 +
                   ncid.cid_len + kStatelessResetTokenLength;
        }

        case QuicFrameType::RetireConnectionId:
            return 1 + quic_varint_len(frame.u.retire_connection_id.sequence_number);

        case QuicFrameType::PathChallenge:
        case QuicFrameType::PathResponse:
            return 1 + 8;

        case QuicFrameType::NewToken: {
            const std::size_t token_len = frame.data.readable();
            return 1 + quic_varint_len(token_len) + token_len;
        }

        case QuicFrameType::Stream1:
        case QuicFrameType::Stream2:
        case QuicFrameType::Stream3:
        case QuicFrameType::Stream4:
        case QuicFrameType::Stream5:
        case QuicFrameType::Stream6:
        case QuicFrameType::Stream7:
            return std::unexpected(common::IoErr::NotSupported);
    }

    return std::unexpected(common::IoErr::NotSupported);
}

[[nodiscard]] common::IoResult<std::size_t> write_output_frame(QuicWriteCursor &out,
                                                               const QuicOutputFrame &frame) noexcept {
    if (frame.data.readable() > UINT32_MAX) {
        return std::unexpected(common::IoErr::Invalid);
    }
    const std::size_t start = out.offset();

    switch (frame.type) {
        case QuicFrameType::Padding: {
            const std::size_t count = std::max<std::size_t>(1, static_cast<std::size_t>(frame.u.padding.length));
            if (auto wrote = out.fill(0, count); !wrote) {
                return std::unexpected(wrote.error());
            }
            return out.offset() - start;
        }

        case QuicFrameType::Ping:
        case QuicFrameType::HandshakeDone: {
            if (auto wrote = out.write_u8(static_cast<std::uint8_t>(frame.type)); !wrote) {
                return std::unexpected(wrote.error());
            }
            return out.offset() - start;
        }

        case QuicFrameType::Ack:
        case QuicFrameType::AckEcn: {
            if (auto wrote = out.write_u8(static_cast<std::uint8_t>(frame.type)); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.u.ack.largest); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.u.ack.delay); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.u.ack.range_count); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.u.ack.first_range); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = out.write_bytes(frame.data.readable_data(), frame.data.readable()); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (frame.type == QuicFrameType::AckEcn) {
                if (auto wrote = quic_write_varint(out, frame.u.ack.ect0); !wrote) {
                    return std::unexpected(wrote.error());
                }
                if (auto wrote = quic_write_varint(out, frame.u.ack.ect1); !wrote) {
                    return std::unexpected(wrote.error());
                }
                if (auto wrote = quic_write_varint(out, frame.u.ack.ce); !wrote) {
                    return std::unexpected(wrote.error());
                }
            }
            return out.offset() - start;
        }

        case QuicFrameType::Crypto: {
            if (!frame.data) {
                return std::unexpected(common::IoErr::Invalid);
            }
            if (auto wrote = out.write_u8(static_cast<std::uint8_t>(QuicFrameType::Crypto)); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.u.crypto.offset); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.data.readable()); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = out.write_bytes(frame.data.readable_data(), frame.data.readable()); !wrote) {
                return std::unexpected(wrote.error());
            }
            return out.offset() - start;
        }

        case QuicFrameType::Stream: {
            std::uint8_t type = static_cast<std::uint8_t>(QuicFrameType::Stream);
            if (frame.u.stream.offset != 0) {
                type |= kStreamFrameOff;
            }
            if (frame.u.stream.has_length) {
                type |= kStreamFrameLen;
            }
            if (frame.u.stream.fin) {
                type |= kStreamFrameFin;
            }
            if (auto wrote = out.write_u8(type); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.u.stream.stream_id); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (frame.u.stream.offset != 0) {
                if (auto wrote = quic_write_varint(out, frame.u.stream.offset); !wrote) {
                    return std::unexpected(wrote.error());
                }
            }
            if (frame.u.stream.has_length) {
                if (auto wrote = quic_write_varint(out, frame.u.stream.length); !wrote) {
                    return std::unexpected(wrote.error());
                }
            }
            if (frame.u.stream.length != 0) {
                return std::unexpected(common::IoErr::NotSupported);
            }
            return out.offset() - start;
        }

        case QuicFrameType::ConnectionClose:
        case QuicFrameType::ConnectionCloseApp: {
            if (auto wrote = out.write_u8(static_cast<std::uint8_t>(frame.type)); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.u.close.error_code); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (frame.type == QuicFrameType::ConnectionClose) {
                if (auto wrote = quic_write_varint(out, frame.u.close.frame_type); !wrote) {
                    return std::unexpected(wrote.error());
                }
            }
            if (auto wrote = quic_write_varint(out, frame.data.readable()); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = out.write_bytes(frame.data.readable_data(), frame.data.readable()); !wrote) {
                return std::unexpected(wrote.error());
            }
            return out.offset() - start;
        }

        case QuicFrameType::ResetStream: {
            if (auto wrote = out.write_u8(static_cast<std::uint8_t>(QuicFrameType::ResetStream)); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.u.reset_stream.id); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.u.reset_stream.error_code); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.u.reset_stream.final_size); !wrote) {
                return std::unexpected(wrote.error());
            }
            return out.offset() - start;
        }

        case QuicFrameType::StopSending: {
            if (auto wrote = out.write_u8(static_cast<std::uint8_t>(QuicFrameType::StopSending)); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.u.stop_sending.id); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.u.stop_sending.error_code); !wrote) {
                return std::unexpected(wrote.error());
            }
            return out.offset() - start;
        }

        case QuicFrameType::MaxData: {
            if (auto wrote = out.write_u8(static_cast<std::uint8_t>(QuicFrameType::MaxData)); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.u.max_data.max_data); !wrote) {
                return std::unexpected(wrote.error());
            }
            return out.offset() - start;
        }

        case QuicFrameType::MaxStreamData: {
            if (auto wrote = out.write_u8(static_cast<std::uint8_t>(QuicFrameType::MaxStreamData)); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.u.max_stream_data.id); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.u.max_stream_data.limit); !wrote) {
                return std::unexpected(wrote.error());
            }
            return out.offset() - start;
        }

        case QuicFrameType::MaxStreamsBidi:
        case QuicFrameType::MaxStreamsUni: {
            if (auto wrote = out.write_u8(static_cast<std::uint8_t>(frame.type)); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.u.max_streams.limit); !wrote) {
                return std::unexpected(wrote.error());
            }
            return out.offset() - start;
        }

        case QuicFrameType::DataBlocked: {
            if (auto wrote = out.write_u8(static_cast<std::uint8_t>(QuicFrameType::DataBlocked)); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.u.data_blocked.limit); !wrote) {
                return std::unexpected(wrote.error());
            }
            return out.offset() - start;
        }

        case QuicFrameType::StreamDataBlocked: {
            if (auto wrote = out.write_u8(static_cast<std::uint8_t>(QuicFrameType::StreamDataBlocked)); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.u.stream_data_blocked.id); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.u.stream_data_blocked.limit); !wrote) {
                return std::unexpected(wrote.error());
            }
            return out.offset() - start;
        }

        case QuicFrameType::StreamsBlockedBidi:
        case QuicFrameType::StreamsBlockedUni: {
            if (auto wrote = out.write_u8(static_cast<std::uint8_t>(frame.type)); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.u.streams_blocked.limit); !wrote) {
                return std::unexpected(wrote.error());
            }
            return out.offset() - start;
        }

        case QuicFrameType::NewConnectionId: {
            const QuicNewConnectionIdFrame &ncid = frame.u.new_connection_id;
            if (ncid.cid_len == 0 || ncid.cid_len > kMaxConnectionIdLength ||
                ncid.retire_prior_to > ncid.sequence_number) {
                return std::unexpected(common::IoErr::Invalid);
            }
            if (auto wrote = out.write_u8(static_cast<std::uint8_t>(QuicFrameType::NewConnectionId)); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, ncid.sequence_number); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, ncid.retire_prior_to); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = out.write_u8(ncid.cid_len); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = out.write_bytes(ncid.cid, ncid.cid_len); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = out.write_bytes(ncid.stateless_reset_token, kStatelessResetTokenLength); !wrote) {
                return std::unexpected(wrote.error());
            }
            return out.offset() - start;
        }

        case QuicFrameType::RetireConnectionId: {
            if (auto wrote = out.write_u8(static_cast<std::uint8_t>(QuicFrameType::RetireConnectionId)); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.u.retire_connection_id.sequence_number); !wrote) {
                return std::unexpected(wrote.error());
            }
            return out.offset() - start;
        }

        case QuicFrameType::PathChallenge:
        case QuicFrameType::PathResponse: {
            const auto *bytes = frame.type == QuicFrameType::PathChallenge ? frame.u.path_challenge.data
                                                                           : frame.u.path_response.data;
            if (auto wrote = out.write_u8(static_cast<std::uint8_t>(frame.type)); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = out.write_bytes(bytes, 8); !wrote) {
                return std::unexpected(wrote.error());
            }
            return out.offset() - start;
        }

        case QuicFrameType::NewToken: {
            if (auto wrote = out.write_u8(static_cast<std::uint8_t>(QuicFrameType::NewToken)); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = quic_write_varint(out, frame.data.readable()); !wrote) {
                return std::unexpected(wrote.error());
            }
            if (auto wrote = out.write_bytes(frame.data.readable_data(), frame.data.readable()); !wrote) {
                return std::unexpected(wrote.error());
            }
            return out.offset() - start;
        }

        case QuicFrameType::Stream1:
        case QuicFrameType::Stream2:
        case QuicFrameType::Stream3:
        case QuicFrameType::Stream4:
        case QuicFrameType::Stream5:
        case QuicFrameType::Stream6:
        case QuicFrameType::Stream7:
            return std::unexpected(common::IoErr::NotSupported);
    }

    return std::unexpected(common::IoErr::NotSupported);
}

[[nodiscard]] common::IoResult<void> parse_close_frame(QuicReadCursor &payload, QuicInputFrame &frame) noexcept {
    auto error_code = quic_parse_varint(payload);
    if (!error_code) {
        return std::unexpected(error_code.error());
    }
    frame.u.close.error_code = *error_code;

    if (frame.type == QuicFrameType::ConnectionClose) {
        auto frame_type = quic_parse_varint(payload);
        if (!frame_type) {
            return std::unexpected(frame_type.error());
        }
        frame.u.close.frame_type = *frame_type;
    } else {
        frame.u.close.frame_type = 0;
    }

    auto reason_len = quic_parse_varint(payload);
    if (!reason_len) {
        return std::unexpected(reason_len.error());
    }
    auto reason = payload.read_slice(static_cast<std::size_t>(*reason_len));
    if (!reason) {
        return std::unexpected(reason.error());
    }
    frame.u.close.reason = *reason;
    return {};
}

} // namespace

common::IoResult<void> quic_parse_packet_header(const std::uint8_t *datagram, std::size_t datagram_len,
                                                std::uint8_t short_dcid_len, QuicPacketHeader &out) noexcept {
    if (datagram == nullptr || datagram_len == 0) {
        return std::unexpected(common::IoErr::Invalid);
    }

    const std::uint8_t flags = datagram[0];
    if (quic_is_short_packet(flags)) [[likely]] {
        return parse_short_header(datagram, datagram_len, flags, short_dcid_len, out);
    }
    return parse_long_header(datagram, datagram_len, flags, out);
}

common::IoResult<std::size_t> quic_create_packet_header(QuicWriteCursor &out, const QuicPacketHeader &packet,
                                                        std::uint8_t **packet_number_pos) noexcept {
    if (packet_number_pos == nullptr || packet.pn_len == 0 || packet.pn_len > 4) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (packet.type == QuicPacketType::Retry || packet.type == QuicPacketType::VersionNegotiation ||
        packet.type == QuicPacketType::UnsupportedVersion) {
        return std::unexpected(common::IoErr::NotSupported);
    }

    const std::size_t start = out.offset();
    auto wrote = out.write_u8(packet.flags);
    if (!wrote) {
        return std::unexpected(wrote.error());
    }

    if (packet.long_header) {
        wrote = out.write_be32(packet.version);
        if (!wrote) {
            return std::unexpected(wrote.error());
        }
        wrote = out.write_u8(packet.dcid.size());
        if (!wrote) {
            return std::unexpected(wrote.error());
        }
        wrote = write_connection_id(out, packet.dcid);
        if (!wrote) {
            return std::unexpected(wrote.error());
        }
        wrote = out.write_u8(packet.scid.size());
        if (!wrote) {
            return std::unexpected(wrote.error());
        }
        wrote = write_connection_id(out, packet.scid);
        if (!wrote) {
            return std::unexpected(wrote.error());
        }

        if (packet.type == QuicPacketType::Initial) {
            wrote = quic_write_varint(out, packet.token.len);
            if (!wrote) {
                return std::unexpected(wrote.error());
            }
            wrote = out.write_bytes(packet.token.data, packet.token.len);
            if (!wrote) {
                return std::unexpected(wrote.error());
            }
        }

        wrote = quic_write_varint(out, packet.length);
        if (!wrote) {
            return std::unexpected(wrote.error());
        }
    } else {
        wrote = write_connection_id(out, packet.dcid);
        if (!wrote) {
            return std::unexpected(wrote.error());
        }
    }

    *packet_number_pos = out.pos();
    wrote = write_packet_number(out, packet.pn_len, packet.truncated_pn);
    if (!wrote) {
        return std::unexpected(wrote.error());
    }
    return out.offset() - start;
}

std::uint8_t quic_packet_number_len(std::uint64_t next_packet_number,
                                    std::uint64_t largest_acked_packet_number) noexcept {
    std::uint64_t delta = 0;
    if (largest_acked_packet_number == kUnsetPacketNumber) {
        delta = next_packet_number == UINT64_MAX ? UINT64_MAX : next_packet_number + 1;
    } else if (next_packet_number >= largest_acked_packet_number) {
        delta = next_packet_number - largest_acked_packet_number;
    }

    if (delta <= 0x7fU) {
        return 1;
    }
    if (delta <= 0x7fffU) {
        return 2;
    }
    if (delta <= 0x7fffffU) {
        return 3;
    }
    return 4;
}

std::uint8_t quic_packet_number_len(const QuicPacketNumberSpace &space) noexcept {
    return quic_packet_number_len(space.next_packet_number, space.largest_acked_packet_number);
}

std::uint32_t quic_truncate_packet_number(std::uint64_t packet_number, std::uint8_t pn_len) noexcept {
    switch (pn_len) {
        case 1:
            return static_cast<std::uint32_t>(packet_number & 0xffU);
        case 2:
            return static_cast<std::uint32_t>(packet_number & 0xffffU);
        case 3:
            return static_cast<std::uint32_t>(packet_number & 0xffffffU);
        default:
            return static_cast<std::uint32_t>(packet_number & 0xffffffffU);
    }
}

common::IoResult<std::uint64_t> quic_decode_packet_number(std::uint32_t truncated_packet_number, std::uint8_t pn_len,
                                                          std::uint64_t largest_received_packet_number) noexcept {
    if (pn_len == 0 || pn_len > 4) {
        return std::unexpected(common::IoErr::Invalid);
    }

    const std::uint32_t pn_nbits = static_cast<std::uint32_t>(pn_len) * 8U;
    const std::uint64_t pn_win = 1ULL << pn_nbits;
    const std::uint64_t pn_hwin = pn_win / 2;
    const std::uint64_t pn_mask = pn_win - 1;
    const std::uint64_t expected_packet_number =
            largest_received_packet_number == kUnsetPacketNumber ? 0 : largest_received_packet_number + 1;

    std::uint64_t candidate = (expected_packet_number & ~pn_mask) | truncated_packet_number;
    if (candidate + pn_hwin <= expected_packet_number && candidate < kMaxVarint - pn_win) {
        candidate += pn_win;
    } else if (candidate > expected_packet_number + pn_hwin && candidate >= pn_win) {
        candidate -= pn_win;
    }
    return candidate;
}

common::IoResult<void> quic_read_packet_number(QuicPacketHeader &packet,
                                               std::uint64_t largest_received_packet_number) noexcept {
    if (packet.protected_pn == nullptr || packet.packet_data == nullptr) {
        return std::unexpected(common::IoErr::Invalid);
    }

    const std::uint8_t pn_len = static_cast<std::uint8_t>((packet.flags & kPacketFlagPnLengthMask) + 1);
    const std::uint8_t *packet_end = packet.packet_data + packet.packet_len;
    if (packet.protected_pn > packet_end || std::cmp_less(packet_end - packet.protected_pn, pn_len)) {
        return std::unexpected(common::IoErr::Invalid);
    }

    std::uint32_t truncated = 0;
    for (std::uint8_t i = 0; i < pn_len; ++i) {
        truncated = (truncated << 8U) | packet.protected_pn[i];
    }

    auto decoded = quic_decode_packet_number(truncated, pn_len, largest_received_packet_number);
    if (!decoded) {
        return std::unexpected(decoded.error());
    }

    packet.pn_len = pn_len;
    packet.truncated_pn = truncated;
    packet.packet_number = *decoded;
    packet.ciphertext = packet.protected_pn + pn_len;
    if (packet.long_header) {
        if (packet.length < pn_len) {
            return std::unexpected(common::IoErr::Invalid);
        }
        packet.ciphertext_len = static_cast<std::size_t>(packet.length - pn_len);
    } else {
        packet.ciphertext_len = static_cast<std::size_t>(packet_end - packet.ciphertext);
    }
    return {};
}

common::IoResult<void> quic_read_packet_number(QuicPacketHeader &packet, const QuicPacketNumberSpace &space) noexcept {
    return quic_read_packet_number(packet, space.largest_received_packet_number);
}

void quic_init_packet_header(QuicPacketHeader &packet, const QuicPacketNumberSpace &space,
                             const QuicVersionSpec &version, bool key_phase) noexcept {
    const std::uint8_t pn_len = quic_packet_number_len(space);
    const std::uint8_t pn_bits = static_cast<std::uint8_t>(pn_len - 1);

    packet.level = space.level;
    packet.packet_number = space.next_packet_number;
    packet.pn_len = pn_len;
    packet.truncated_pn = quic_truncate_packet_number(packet.packet_number, pn_len);

    switch (space.level) {
        case QuicEncryptionLevel::Initial:
            packet.long_header = true;
            packet.type = QuicPacketType::Initial;
            packet.flags = kPacketFlagLong | kPacketFlagFixed | version.initial_type_bits | pn_bits;
            break;
        case QuicEncryptionLevel::Handshake:
            packet.long_header = true;
            packet.type = QuicPacketType::Handshake;
            packet.flags = kPacketFlagLong | kPacketFlagFixed | version.handshake_type_bits | pn_bits;
            break;
        case QuicEncryptionLevel::EarlyData:
            packet.long_header = true;
            packet.type = QuicPacketType::ZeroRtt;
            packet.flags = kPacketFlagLong | kPacketFlagFixed | version.zero_rtt_type_bits | pn_bits;
            break;
        case QuicEncryptionLevel::Application:
            packet.long_header = false;
            packet.type = QuicPacketType::Short;
            packet.flags = kPacketFlagFixed | pn_bits;
            if (key_phase) {
                packet.flags |= kPacketFlagKeyPhase;
            }
            break;
    }
    packet.protected_flags = packet.flags;
}

QuicPacketNumberSpaceSnapshot quic_preserve_packet_number(const QuicPacketNumberSpace &space) noexcept {
    return QuicPacketNumberSpaceSnapshot{space.next_packet_number};
}

void quic_restore_packet_number(QuicPacketNumberSpace &space, QuicPacketNumberSpaceSnapshot snapshot) noexcept {
    space.next_packet_number = snapshot.next_packet_number;
}

std::uint64_t quic_use_next_packet_number(QuicPacketNumberSpace &space) noexcept {
    const std::uint64_t packet_number = space.next_packet_number;
    ++space.next_packet_number;
    return packet_number;
}

std::size_t quic_packet_payload_capacity(const QuicPacketHeader &packet, std::size_t target_packet_len) noexcept {
    std::size_t len = 0;

    if (!packet.long_header) {
        len = 1 + packet.dcid.size() + packet.pn_len + kAeadTagLength;
        return len > target_packet_len ? 0 : target_packet_len - len;
    }

    len = 1 + 4 + 1 + packet.dcid.size() + 1 + packet.scid.size();
    if (packet.type == QuicPacketType::Initial) {
        len += quic_varint_len(packet.token.len) + packet.token.len;
    }
    if (len > target_packet_len) {
        return 0;
    }

    len += quic_varint_len(target_packet_len - len) + packet.pn_len + kAeadTagLength;
    if (len > target_packet_len) {
        return 0;
    }
    return target_packet_len - len;
}

bool quic_frame_allowed(QuicEncryptionLevel level, QuicFrameType frame_type) noexcept {
    const std::uint64_t type = static_cast<std::uint64_t>(frame_type);
    if (type > kLastFrameType) {
        return false;
    }
    return (permission_for_level(level) & (kFrameInfoTable[static_cast<std::size_t>(type)] & kFrameInfoLevelMask)) != 0;
}

bool quic_frame_allowed_for_receiver(QuicConnectionRole receiver_role, QuicEncryptionLevel level,
                                     QuicFrameType frame_type) noexcept {
    const std::uint64_t type = static_cast<std::uint64_t>(frame_type);
    if (type > kLastFrameType) {
        return false;
    }
    const std::uint8_t info = kFrameInfoTable[static_cast<std::size_t>(type)];
    if ((permission_for_level(level) & (info & kFrameInfoLevelMask)) != 0) {
        return true;
    }
    return receiver_role == QuicConnectionRole::Client && level == QuicEncryptionLevel::Application &&
           (info & kFrameInfoClientApp) != 0;
}

common::IoResult<void> quic_parse_frame_for_receiver(QuicConnectionRole receiver_role, QuicEncryptionLevel level,
                                                     QuicReadCursor &payload, QuicInputFrame &frame) noexcept {
    if (payload.empty()) [[unlikely]] {
        return std::unexpected(common::IoErr::Invalid);
    }
    // All valid QUIC frame types fit in a 1-byte varint (<= 0x1E), and RFC 9000
    // requires minimal encoding for frame types (any multi-byte encoding has
    // top bits != 00 and therefore value > 0x1E or non-minimal length).
    const std::uint8_t raw_type = *payload.pos();
    if (raw_type > kLastFrameType) [[unlikely]] {
        return std::unexpected(common::IoErr::Invalid);
    }
    payload.advance_unchecked(1);

    const std::uint8_t info = kFrameInfoTable[raw_type];
    const bool allowed = (permission_for_level(level) & (info & kFrameInfoLevelMask)) != 0 ||
                         (receiver_role == QuicConnectionRole::Client && level == QuicEncryptionLevel::Application &&
                          (info & kFrameInfoClientApp) != 0);
    if (!allowed) [[unlikely]] {
        return std::unexpected(common::IoErr::Invalid);
    }

    frame.type = static_cast<QuicFrameType>(raw_type);
    frame.level = level;
    frame.ack_eliciting = (info & kFrameInfoAckEliciting) != 0;
    frame.data = {};

    switch (frame.type) {
        case QuicFrameType::Padding: {
            const std::uint8_t *padding_start = payload.pos();
            const std::uint8_t *padding_end = padding_start;
            while (static_cast<std::size_t>(payload.end() - padding_end) >= sizeof(std::uint64_t)) {
                std::uint64_t padding_word = 0;
                std::memcpy(&padding_word, padding_end, sizeof(padding_word));
                if (padding_word != 0) {
                    break;
                }
                padding_end += sizeof(padding_word);
            }
            while (padding_end != payload.end() && *padding_end == 0) {
                ++padding_end;
            }
            const std::size_t extra = static_cast<std::size_t>(padding_end - padding_start);
            payload.advance_unchecked(extra);
            frame.u.padding.length = 1 + extra;
            break;
        }

        case QuicFrameType::Ping:
            break;

        case QuicFrameType::Ack:
        case QuicFrameType::AckEcn: {
            auto largest = quic_parse_varint(payload);
            auto delay = largest ? quic_parse_varint(payload) : std::unexpected(largest.error());
            auto range_count = delay ? quic_parse_varint(payload) : std::unexpected(delay.error());
            auto first_range = range_count ? quic_parse_varint(payload) : std::unexpected(range_count.error());
            if (!first_range) {
                return std::unexpected(first_range.error());
            }
            frame.u.ack.largest = *largest;
            frame.u.ack.delay = *delay;
            frame.u.ack.range_count = *range_count;
            frame.u.ack.first_range = *first_range;

            const std::uint8_t *ranges = payload.pos();
            for (std::uint64_t i = 0; i < frame.u.ack.range_count; ++i) {
                if (!quic_skip_varint(payload)) [[unlikely]] {
                    return std::unexpected(common::IoErr::Invalid);
                }
                if (!quic_skip_varint(payload)) [[unlikely]] {
                    return std::unexpected(common::IoErr::Invalid);
                }
            }
            frame.u.ack.ranges_length = static_cast<std::uint64_t>(payload.pos() - ranges);
            frame.data = {.data = ranges, .len = static_cast<std::size_t>(frame.u.ack.ranges_length)};

            if (frame.type == QuicFrameType::AckEcn) {
                auto ect0 = quic_parse_varint(payload);
                auto ect1 = ect0 ? quic_parse_varint(payload) : std::unexpected(ect0.error());
                auto ce = ect1 ? quic_parse_varint(payload) : std::unexpected(ect1.error());
                if (!ce) {
                    return std::unexpected(ce.error());
                }
                frame.u.ack.ect0 = *ect0;
                frame.u.ack.ect1 = *ect1;
                frame.u.ack.ce = *ce;
            } else {
                frame.u.ack.ect0 = 0;
                frame.u.ack.ect1 = 0;
                frame.u.ack.ce = 0;
            }
            break;
        }

        case QuicFrameType::Crypto: {
            auto offset = quic_parse_varint(payload);
            auto length = offset ? quic_parse_varint(payload) : std::unexpected(offset.error());
            if (!length) {
                return std::unexpected(length.error());
            }
            auto data = payload.read_slice(static_cast<std::size_t>(*length));
            if (!data) {
                return std::unexpected(data.error());
            }
            frame.u.crypto.offset = *offset;
            frame.u.crypto.length = *length;
            frame.data = *data;
            break;
        }

        case QuicFrameType::NewToken: {
            auto length = quic_parse_varint(payload);
            if (!length) {
                return std::unexpected(length.error());
            }
            auto data = payload.read_slice(static_cast<std::size_t>(*length));
            if (!data) {
                return std::unexpected(data.error());
            }
            frame.u.new_token.length = *length;
            frame.data = *data;
            break;
        }

        case QuicFrameType::Stream:
        case QuicFrameType::Stream1:
        case QuicFrameType::Stream2:
        case QuicFrameType::Stream3:
        case QuicFrameType::Stream4:
        case QuicFrameType::Stream5:
        case QuicFrameType::Stream6:
        case QuicFrameType::Stream7: {
            const std::uint8_t stream_bits = static_cast<std::uint8_t>(raw_type & 0x07U);
            frame.u.stream.fin = (stream_bits & kStreamFrameFin) != 0;
            frame.u.stream.has_offset = (stream_bits & kStreamFrameOff) != 0;
            frame.u.stream.has_length = (stream_bits & kStreamFrameLen) != 0;

            auto stream_id = quic_parse_varint(payload);
            if (!stream_id) {
                return std::unexpected(stream_id.error());
            }
            frame.u.stream.stream_id = *stream_id;

            if (frame.u.stream.has_offset) {
                auto offset = quic_parse_varint(payload);
                if (!offset) {
                    return std::unexpected(offset.error());
                }
                frame.u.stream.offset = *offset;
            } else {
                frame.u.stream.offset = 0;
            }

            if (frame.u.stream.has_length) {
                auto length = quic_parse_varint(payload);
                if (!length) {
                    return std::unexpected(length.error());
                }
                frame.u.stream.length = *length;
            } else {
                frame.u.stream.length = payload.remaining();
            }

            auto data = payload.read_slice(static_cast<std::size_t>(frame.u.stream.length));
            if (!data) {
                return std::unexpected(data.error());
            }
            frame.data = *data;
            frame.type = QuicFrameType::Stream;
            break;
        }

        case QuicFrameType::ResetStream: {
            auto id = quic_parse_varint(payload);
            auto code = id ? quic_parse_varint(payload) : std::unexpected(id.error());
            auto final_size = code ? quic_parse_varint(payload) : std::unexpected(code.error());
            if (!final_size) {
                return std::unexpected(final_size.error());
            }
            frame.u.reset_stream.id = *id;
            frame.u.reset_stream.error_code = *code;
            frame.u.reset_stream.final_size = *final_size;
            break;
        }

        case QuicFrameType::StopSending: {
            auto id = quic_parse_varint(payload);
            auto code = id ? quic_parse_varint(payload) : std::unexpected(id.error());
            if (!code) {
                return std::unexpected(code.error());
            }
            frame.u.stop_sending.id = *id;
            frame.u.stop_sending.error_code = *code;
            break;
        }

        case QuicFrameType::MaxData: {
            auto max_data = quic_parse_varint(payload);
            if (!max_data) {
                return std::unexpected(max_data.error());
            }
            frame.u.max_data.max_data = *max_data;
            break;
        }

        case QuicFrameType::MaxStreamData: {
            auto id = quic_parse_varint(payload);
            auto limit = id ? quic_parse_varint(payload) : std::unexpected(id.error());
            if (!limit) {
                return std::unexpected(limit.error());
            }
            frame.u.max_stream_data.id = *id;
            frame.u.max_stream_data.limit = *limit;
            break;
        }

        case QuicFrameType::MaxStreamsBidi:
        case QuicFrameType::MaxStreamsUni: {
            auto limit = quic_parse_varint(payload);
            if (!limit || *limit > kQuicMaxStreamLimit) {
                return std::unexpected(common::IoErr::Invalid);
            }
            frame.u.max_streams.limit = *limit;
            frame.u.max_streams.bidirectional = frame.type == QuicFrameType::MaxStreamsBidi;
            break;
        }

        case QuicFrameType::DataBlocked: {
            auto limit = quic_parse_varint(payload);
            if (!limit) {
                return std::unexpected(limit.error());
            }
            frame.u.data_blocked.limit = *limit;
            break;
        }

        case QuicFrameType::StreamDataBlocked: {
            auto id = quic_parse_varint(payload);
            auto limit = id ? quic_parse_varint(payload) : std::unexpected(id.error());
            if (!limit) {
                return std::unexpected(limit.error());
            }
            frame.u.stream_data_blocked.id = *id;
            frame.u.stream_data_blocked.limit = *limit;
            break;
        }

        case QuicFrameType::StreamsBlockedBidi:
        case QuicFrameType::StreamsBlockedUni: {
            auto limit = quic_parse_varint(payload);
            if (!limit || *limit > kQuicMaxStreamLimit) {
                return std::unexpected(common::IoErr::Invalid);
            }
            frame.u.streams_blocked.limit = *limit;
            frame.u.streams_blocked.bidirectional = frame.type == QuicFrameType::StreamsBlockedBidi;
            break;
        }

        case QuicFrameType::NewConnectionId: {
            auto sequence = quic_parse_varint(payload);
            auto retire = sequence ? quic_parse_varint(payload) : std::unexpected(sequence.error());
            if (!retire || *retire > *sequence) {
                return std::unexpected(common::IoErr::Invalid);
            }
            auto cid_len = payload.read_u8();
            if (!cid_len || *cid_len == 0 || *cid_len > kMaxConnectionIdLength) {
                return std::unexpected(common::IoErr::Invalid);
            }
            frame.u.new_connection_id.sequence_number = *sequence;
            frame.u.new_connection_id.retire_prior_to = *retire;
            frame.u.new_connection_id.cid_len = *cid_len;
            auto copied = payload.copy_bytes(frame.u.new_connection_id.cid, *cid_len);
            if (!copied) {
                return std::unexpected(copied.error());
            }
            copied = payload.copy_bytes(frame.u.new_connection_id.stateless_reset_token, kStatelessResetTokenLength);
            if (!copied) {
                return std::unexpected(copied.error());
            }
            break;
        }

        case QuicFrameType::RetireConnectionId: {
            auto sequence = quic_parse_varint(payload);
            if (!sequence) {
                return std::unexpected(sequence.error());
            }
            frame.u.retire_connection_id.sequence_number = *sequence;
            break;
        }

        case QuicFrameType::PathChallenge: {
            auto copied = payload.copy_bytes(frame.u.path_challenge.data, sizeof(frame.u.path_challenge.data));
            if (!copied) {
                return std::unexpected(copied.error());
            }
            break;
        }

        case QuicFrameType::PathResponse: {
            auto copied = payload.copy_bytes(frame.u.path_response.data, sizeof(frame.u.path_response.data));
            if (!copied) {
                return std::unexpected(copied.error());
            }
            break;
        }

        case QuicFrameType::ConnectionClose:
        case QuicFrameType::ConnectionCloseApp: {
            auto parsed = parse_close_frame(payload, frame);
            if (!parsed) {
                return std::unexpected(parsed.error());
            }
            break;
        }

        case QuicFrameType::HandshakeDone:
            break;
    }

    return {};
}

common::IoResult<std::size_t> quic_create_output_frame(QuicWriteCursor *out, QuicOutputFrame &frame) noexcept {
    if (out == nullptr) {
        return measure_output_frame(frame);
    }
    return write_output_frame(*out, frame);
}

common::IoResult<std::size_t> quic_output_frame_encoded_len(QuicOutputFrame &frame) noexcept {
    if (frame.encoded_len != 0) {
        return frame.encoded_len;
    }

    auto frame_len = measure_output_frame(frame);
    if (!frame_len) {
        return std::unexpected(frame_len.error());
    }
    frame.encoded_len = static_cast<std::uint32_t>(*frame_len);
    return frame.encoded_len;
}

} // namespace fiber::quic
