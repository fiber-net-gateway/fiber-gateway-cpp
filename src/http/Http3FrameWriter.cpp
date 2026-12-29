#include "http/Http3FrameWriter.h"

#include <array>
#include <cstring>
#include <expected>
#include <limits>
#include <utility>

#include <fiber/common/Assert.h>
#include <fiber/http/Http3Protocol.h>
#include <fiber/quic/QuicStream.h>
#include "http/Http3QpackEncoderIoBufWriter.h"
#include "quic/QuicTransportCodec.h"

namespace fiber::http {

#if defined(FIBER_ENABLE_QLOG) && FIBER_ENABLE_QLOG
common::IoResult<void> http3_finish_headers_frame(Http3QpackEncoderIoBufWriter &writer, mem::IoBufChain &frame,
                                                  bool end_stream, std::size_t *payload_len_out) noexcept {
#else
common::IoResult<void> http3_finish_headers_frame(Http3QpackEncoderIoBufWriter &writer, mem::IoBufChain &frame,
                                                  bool end_stream) noexcept {
#endif
    common::IoErr err = writer.finish(frame);
    if (err != common::IoErr::None) {
        return std::unexpected(err);
    }

    const std::size_t total_len = frame.readable_bytes();
    std::uint8_t *reserved = writer.prefix_reserved_data();
    if (reserved == nullptr || writer.prefix_reserved_size() != kHttp3FrameHeaderReserve ||
        total_len < kHttp3FrameHeaderReserve) {
        return std::unexpected(common::IoErr::Invalid);
    }

    const std::size_t payload_len = total_len - kHttp3FrameHeaderReserve;
    if (static_cast<std::uint64_t>(payload_len) > kMaxHttp3FramePayloadLength) {
        return std::unexpected(common::IoErr::Invalid);
    }
#if defined(FIBER_ENABLE_QLOG) && FIBER_ENABLE_QLOG
    if (payload_len_out != nullptr) {
        *payload_len_out = payload_len;
    }
#endif

    const std::size_t frame_header_len = quic::quic_varint_len(static_cast<std::uint64_t>(Http3FrameType::Headers)) +
                                         quic::quic_varint_len(static_cast<std::uint64_t>(payload_len));
    if (frame_header_len > kHttp3FrameHeaderReserve) {
        return std::unexpected(common::IoErr::Invalid);
    }

    const std::size_t gap = kHttp3FrameHeaderReserve - frame_header_len;
    quic::QuicWriteCursor out(reserved + gap, frame_header_len);
    auto wrote = quic::quic_write_varint(out, static_cast<std::uint64_t>(Http3FrameType::Headers));
    if (!wrote) {
        return std::unexpected(wrote.error());
    }
    wrote = quic::quic_write_varint(out, payload_len);
    if (!wrote) {
        return std::unexpected(wrote.error());
    }
    if (out.offset() != frame_header_len) {
        return std::unexpected(common::IoErr::Invalid);
    }

    if (gap != 0) {
        frame.consume_and_compact(gap);
    }
    if (end_stream) {
        frame.mark_complete();
    }
    return {};
}

common::IoResult<std::size_t> http3_data_frame_header_len(std::size_t payload_len) noexcept {
    if (static_cast<std::uint64_t>(payload_len) > kMaxHttp3FramePayloadLength) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (payload_len == 0) {
        return 0;
    }
    const std::uint64_t frame_type = static_cast<std::uint64_t>(Http3FrameType::Data);
    return quic::quic_varint_len(frame_type) + quic::quic_varint_len(payload_len);
}

common::IoResult<std::size_t> http3_encode_data_frame_header(std::size_t payload_len, std::uint8_t *dst,
                                                             std::size_t capacity) noexcept {
    auto header_len = http3_data_frame_header_len(payload_len);
    if (!header_len) {
        return std::unexpected(header_len.error());
    }
    if (*header_len == 0) {
        return 0;
    }

    const std::uint64_t frame_type = static_cast<std::uint64_t>(Http3FrameType::Data);
    const std::size_t frame_header_len = *header_len;
    if (dst == nullptr || capacity < frame_header_len) {
        return std::unexpected(common::IoErr::Invalid);
    }

    quic::QuicWriteCursor out(dst, frame_header_len);
    auto wrote = quic::quic_write_varint(out, frame_type);
    if (!wrote) {
        return std::unexpected(wrote.error());
    }
    wrote = quic::quic_write_varint(out, payload_len);
    if (!wrote) {
        return std::unexpected(wrote.error());
    }
    if (out.offset() != frame_header_len) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return frame_header_len;
}

common::IoResult<mem::IoBuf> http3_build_data_frame_header(std::size_t payload_len) noexcept {
    auto header_len = http3_data_frame_header_len(payload_len);
    if (!header_len) {
        return std::unexpected(header_len.error());
    }
    if (*header_len == 0) {
        return mem::IoBuf{};
    }

    const std::size_t frame_header_len = *header_len;
    mem::IoBuf frame_header = mem::IoBuf::allocate(frame_header_len);
    if (!frame_header) {
        return std::unexpected(common::IoErr::NoMem);
    }

    auto encoded = http3_encode_data_frame_header(payload_len, frame_header.writable_data(), frame_header_len);
    if (!encoded) {
        return std::unexpected(encoded.error());
    }
    frame_header.commit(*encoded);
    return frame_header;
}

common::IoResult<mem::IoBuf> http3_build_data_frame(const std::uint8_t *buf, std::size_t copy_len,
                                                    std::size_t declared_payload_len) noexcept {
    if ((copy_len != 0 && buf == nullptr) || copy_len > declared_payload_len) {
        return std::unexpected(common::IoErr::Invalid);
    }
    auto header_len = http3_data_frame_header_len(declared_payload_len);
    if (!header_len) {
        return std::unexpected(header_len.error());
    }
    if (*header_len == 0) {
        return mem::IoBuf{};
    }

    const std::size_t frame_header_len = *header_len;
    if (copy_len > std::numeric_limits<std::size_t>::max() - frame_header_len) {
        return std::unexpected(common::IoErr::Invalid);
    }
    mem::IoBuf frame = mem::IoBuf::allocate(frame_header_len + copy_len);
    if (!frame) {
        return std::unexpected(common::IoErr::NoMem);
    }

    auto encoded = http3_encode_data_frame_header(declared_payload_len, frame.writable_data(), frame_header_len);
    if (!encoded) {
        return std::unexpected(encoded.error());
    }
    if (copy_len != 0) {
        std::memcpy(frame.writable_data() + *encoded, buf, copy_len);
    }
    frame.commit(*encoded + copy_len);
    return frame;
}

common::IoResult<mem::IoBuf> http3_build_data_frame(const std::uint8_t *buf, std::size_t len) noexcept {
    return http3_build_data_frame(buf, len, len);
}

common::IoResult<bool> http3_try_write_small_data_frame(quic::QuicStream &stream, const std::uint8_t *buf,
                                                        std::size_t len, bool end_stream) noexcept {
    if (len == 0 || len > kHttp3SmallInlineDataFrameBytes) {
        return false;
    }
    if (buf == nullptr) {
        return std::unexpected(common::IoErr::Invalid);
    }
    auto header_len = http3_data_frame_header_len(len);
    if (!header_len) {
        return std::unexpected(header_len.error());
    }
    const std::size_t frame_header_len = *header_len;
    if (frame_header_len > kHttp3SmallInlineDataFrameBytes - len) {
        return false;
    }

    const std::size_t total = frame_header_len + len;
    if (!stream.attached_to_connection() || stream.terminal_write_error() != common::IoErr::None ||
        stream.write_available() < total) {
        return false;
    }

    std::array<std::uint8_t, kHttp3SmallInlineDataFrameBytes> stack_buf;
    auto encoded = http3_encode_data_frame_header(len, stack_buf.data(), frame_header_len);
    if (!encoded) {
        return std::unexpected(encoded.error());
    }
    std::memcpy(stack_buf.data() + *encoded, buf, len);

    auto written = stream.try_write(stack_buf.data(), total, end_stream);
    if (!written) {
        if (written.error() == common::IoErr::WouldBlock) {
            return false;
        }
        return std::unexpected(written.error());
    }
    FIBER_ASSERT(*written == total);
    return true;
}

common::IoResult<void> http3_prepare_data_frame(mem::IoBufChain &chunk) noexcept {
    const std::size_t payload_len = chunk.readable_bytes();
    auto header_len = http3_data_frame_header_len(payload_len);
    if (!header_len) {
        return std::unexpected(header_len.error());
    }
    if (*header_len == 0) {
        return {};
    }

    const std::size_t frame_header_len = *header_len;
    if (std::uint8_t *hdr_dst = chunk.try_prepend_headroom(frame_header_len); hdr_dst != nullptr) {
        auto encoded = http3_encode_data_frame_header(payload_len, hdr_dst, frame_header_len);
        if (!encoded) {
            chunk.consume(frame_header_len);
            return std::unexpected(encoded.error());
        }
        FIBER_ASSERT(*encoded == frame_header_len);
        return {};
    }

    auto frame_header = http3_build_data_frame_header(payload_len);
    if (!frame_header) {
        return std::unexpected(frame_header.error());
    }
    if (!*frame_header) {
        return {};
    }
    if (!chunk.prepend(std::move(*frame_header))) {
        return std::unexpected(common::IoErr::NoMem);
    }
    return {};
}

} // namespace fiber::http
