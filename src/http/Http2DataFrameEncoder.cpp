#include "http/Http2DataFrameEncoder.h"

#include <algorithm>
#include <cstring>

#include <fiber/http/Http2Outbound.h>
#include <fiber/http/Http2Protocol.h>

namespace fiber::http {

namespace {

constexpr std::size_t kFrameHeaderSize = 9;
constexpr std::uint8_t kFlagEndStream = 0x1;

} // namespace

common::IoErr Http2DataFrameEncoder::encode(Http2OutboundEncodeTarget &target, mem::IoBufChain &payload,
                                            std::size_t payload_bytes) noexcept {
    common::IoErr err = validate_options();
    if (err != common::IoErr::None) {
        return err;
    }
    if (payload_bytes > payload.readable_bytes()) {
        return common::IoErr::Invalid;
    }

    if (payload_bytes == 0) {
        if (!options_.end_stream) {
            return common::IoErr::None;
        }
        return append_empty_end_frame(target);
    }

    mem::IoBuf header_slab;
    std::size_t remaining = payload_bytes;
    std::size_t remaining_frames = (remaining + options_.max_frame_size - 1U) / options_.max_frame_size;
    while (remaining != 0) {
        const std::uint32_t frame_payload_bytes =
                static_cast<std::uint32_t>(std::min<std::size_t>(remaining, options_.max_frame_size));
        const bool end_stream = options_.end_stream && remaining == frame_payload_bytes;
        err = append_chain_frame(target, payload, frame_payload_bytes, end_stream,
                                 remaining_frames > 1U || header_slab ? &header_slab : nullptr, remaining_frames);
        if (err != common::IoErr::None) {
            return err;
        }
        remaining -= frame_payload_bytes;
        --remaining_frames;
    }

    return common::IoErr::None;
}

common::IoErr Http2DataFrameEncoder::encode(Http2OutboundEncodeTarget &target, const std::uint8_t *payload,
                                            std::size_t payload_bytes) noexcept {
    common::IoErr err = validate_options();
    if (err != common::IoErr::None) {
        return err;
    }
    if (payload_bytes != 0 && payload == nullptr) {
        return common::IoErr::Invalid;
    }

    if (payload_bytes == 0) {
        if (!options_.end_stream) {
            return common::IoErr::None;
        }
        return append_empty_end_frame(target);
    }

    std::size_t offset = 0;
    std::size_t remaining = payload_bytes;
    while (remaining != 0) {
        const std::uint32_t frame_payload_bytes =
                static_cast<std::uint32_t>(std::min<std::size_t>(remaining, options_.max_frame_size));
        const bool end_stream = options_.end_stream && remaining == frame_payload_bytes;
        const std::size_t frame_total = kFrameHeaderSize + frame_payload_bytes;

        std::uint8_t *dst = nullptr;
        std::size_t room = 0;
        err = target.acquire(frame_total, frame_total, dst, room);
        if (err != common::IoErr::None) {
            return err;
        }
        encode_http2_frame_header(dst, frame_payload_bytes, Http2FrameType::Data, end_stream ? kFlagEndStream : 0,
                                  options_.stream_id);
        std::memcpy(dst + kFrameHeaderSize, payload + offset, frame_payload_bytes);
        target.commit(frame_total);

        offset += frame_payload_bytes;
        remaining -= frame_payload_bytes;
    }

    return common::IoErr::None;
}

common::IoErr Http2DataFrameEncoder::validate_options() const noexcept {
    if (options_.stream_id == 0 || options_.max_frame_size == 0) {
        return common::IoErr::Invalid;
    }
    return common::IoErr::None;
}

common::IoErr Http2DataFrameEncoder::append_empty_end_frame(Http2OutboundEncodeTarget &target) const noexcept {
    std::uint8_t *header = nullptr;
    std::size_t room = 0;
    common::IoErr err = target.acquire(kFrameHeaderSize, kFrameHeaderSize, header, room);
    if (err != common::IoErr::None) {
        return err;
    }
    encode_http2_frame_header(header, 0, Http2FrameType::Data, kFlagEndStream, options_.stream_id);
    target.commit(kFrameHeaderSize);
    return common::IoErr::None;
}

common::IoErr Http2DataFrameEncoder::append_chain_frame(Http2OutboundEncodeTarget &target, mem::IoBufChain &payload,
                                                        std::uint32_t payload_bytes, bool end_stream,
                                                        mem::IoBuf *header_slab,
                                                        std::size_t remaining_frames) const noexcept {
    if (std::uint8_t *headroom = payload.try_prepend_headroom(kFrameHeaderSize); headroom != nullptr) {
        encode_http2_frame_header(headroom, payload_bytes, Http2FrameType::Data, end_stream ? kFlagEndStream : 0,
                                  options_.stream_id);
        common::IoErr err = target.append_prefix(payload, kFrameHeaderSize + payload_bytes);
        if (err != common::IoErr::None) {
            payload.consume(kFrameHeaderSize);
        }
        return err;
    }

    if (header_slab != nullptr) {
        if (!*header_slab) {
            *header_slab = mem::IoBuf::allocate(remaining_frames * kFrameHeaderSize);
            if (!*header_slab) {
                return common::IoErr::NoMem;
            }
        }
        const std::size_t slab_offset = header_slab->readable();
        encode_http2_frame_header(header_slab->writable_data(), payload_bytes, Http2FrameType::Data,
                                  end_stream ? kFlagEndStream : 0, options_.stream_id);
        header_slab->commit(kFrameHeaderSize);
        mem::IoBuf header_slice = header_slab->retain_slice(slab_offset, kFrameHeaderSize);
        if (!header_slice) {
            return common::IoErr::NoMem;
        }
        common::IoErr err = target.append_buf(std::move(header_slice));
        if (err != common::IoErr::None) {
            return err;
        }
        return target.append_prefix(payload, payload_bytes);
    }

    std::uint8_t *header = nullptr;
    std::size_t room = 0;
    common::IoErr err = target.acquire(kFrameHeaderSize, kFrameHeaderSize, header, room);
    if (err != common::IoErr::None) {
        return err;
    }
    encode_http2_frame_header(header, payload_bytes, Http2FrameType::Data, end_stream ? kFlagEndStream : 0,
                              options_.stream_id);
    target.commit(kFrameHeaderSize);
    return target.append_prefix(payload, payload_bytes);
}

} // namespace fiber::http
