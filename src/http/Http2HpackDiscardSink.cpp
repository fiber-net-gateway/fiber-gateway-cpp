#include "http/Http2HpackDiscardSink.h"

#include <algorithm>
#include <cstring>
#include <limits>

#include <fiber/http/HttpHeaderHash.h>
#include <fiber/http/HttpHeaderLimits.h>
#include "http/Huffman.h"

namespace fiber::http {

const Http2HpackDecoder::Ops &Http2HpackDiscardSink::ops() noexcept {
    static const Http2HpackDecoder::Ops ops{.on_indexed_field = &indexed_field,
                                            .on_indexed_name = &indexed_name,
                                            .on_name_raw = &name_raw,
                                            .on_name_huffman = &name_huffman,
                                            .on_value_raw = &value_raw,
                                            .on_value_huffman = &value_huffman};
    return ops;
}

Http2HpackDecoder::DecodeStatus Http2HpackDiscardSink::materialize(mem::IoBuf &buffer, const std::uint8_t *data,
                                                                   std::size_t len, bool huffman) const noexcept {
    bool valid = true;
    const std::size_t size = huffman ? hpack_huffman_decoded_length(data, len, &valid) : len;
    if (!valid) {
        return DecodeStatus::CompressionError;
    }
    if (size > max_string_size_) {
        return DecodeStatus::LimitExceeded;
    }
    // An empty name or value is legal HPACK, so the buffer must be backed even
    // when nothing is written into it: FieldView needs a real pointer, and
    // clear() requires storage. Always keep at least the minimum block.
    if (!buffer || buffer.capacity() < size) {
        auto replacement = mem::IoBuf::allocate(std::max(size, kMinBufferSize));
        if (!replacement) {
            return DecodeStatus::NoMem;
        }
        buffer = std::move(replacement);
    }
    buffer.clear();
    if (size) {
        if (huffman) {
            HpackHuffmanDecodeState state;
            auto result = hpack_huffman_decode_exact(state, data, len, buffer.writable_data(), true);
            if (result.code != HpackHuffmanCode::Ok || result.written != size) {
                return DecodeStatus::CompressionError;
            }
        } else {
            std::memcpy(buffer.writable_data(), data, size);
        }
        buffer.commit(size);
    }
    return DecodeStatus::Ok;
}

Http2HpackDecoder::DecodeStatus Http2HpackDiscardSink::account_field(std::size_t name_len,
                                                                     std::size_t value_len) noexcept {
    if (max_list_size_ == 0) {
        return DecodeStatus::Ok;
    }
    if (value_len > std::numeric_limits<std::size_t>::max() - kHttpHeaderFieldOverhead ||
        name_len > std::numeric_limits<std::size_t>::max() - kHttpHeaderFieldOverhead - value_len) {
        return DecodeStatus::LimitExceeded;
    }
    const std::size_t field_size = name_len + value_len + kHttpHeaderFieldOverhead;
    if (current_list_size_ > std::numeric_limits<std::size_t>::max() - field_size ||
        current_list_size_ + field_size > max_list_size_) {
        return DecodeStatus::LimitExceeded;
    }
    current_list_size_ += field_size;
    return DecodeStatus::Ok;
}

Http2HpackDecoder::DecodeStatus Http2HpackDiscardSink::indexed_field(void *ctx,
                                                                     Http2HpackDecoder::TableEntryView entry) noexcept {
    auto &self = *static_cast<Http2HpackDiscardSink *>(ctx);
    return self.account_field(entry.name.size(), entry.value.size());
}
Http2HpackDecoder::DecodeStatus Http2HpackDiscardSink::indexed_name(void *ctx,
                                                                    Http2HpackDecoder::TableEntryView entry) noexcept {
    return name_raw(ctx, reinterpret_cast<const std::uint8_t *>(entry.name.data()), entry.name.size());
}
Http2HpackDecoder::DecodeStatus Http2HpackDiscardSink::name_raw(void *ctx, const std::uint8_t *data,
                                                                std::size_t len) noexcept {
    auto &self = *static_cast<Http2HpackDiscardSink *>(ctx);
    return self.materialize(self.name_, data, len, false);
}
Http2HpackDecoder::DecodeStatus Http2HpackDiscardSink::name_huffman(void *ctx, const std::uint8_t *data,
                                                                    std::size_t len) noexcept {
    auto &self = *static_cast<Http2HpackDiscardSink *>(ctx);
    return self.materialize(self.name_, data, len, true);
}
Http2HpackDecoder::DecodeStatus Http2HpackDiscardSink::value(const std::uint8_t *data, std::size_t len, bool huffman,
                                                             Http2HpackDecoder::FieldView *out) noexcept {
    const auto status = materialize(value_, data, len, huffman);
    if (status != DecodeStatus::Ok) {
        return status;
    }
    const std::string_view name = view_of(name_);
    const std::string_view val = view_of(value_);
    const auto limit_status = account_field(name.size(), val.size());
    if (limit_status != DecodeStatus::Ok) {
        return limit_status;
    }
    if (out) {
        out->name = name;
        out->name_hash = http_header_name_hash(out->name);
        out->value = val;
    }
    return DecodeStatus::Ok;
}
std::string_view Http2HpackDiscardSink::view_of(const mem::IoBuf &buffer) noexcept {
    // materialize() always backs the buffer, so readable_data() stays non-null
    // for the empty string: the decoder rejects a FieldView that pairs a null
    // pointer with a non-zero size, and an empty view is accepted either way.
    if (!buffer) {
        return {};
    }
    return {reinterpret_cast<const char *>(buffer.readable_data()), buffer.readable()};
}
Http2HpackDecoder::DecodeStatus Http2HpackDiscardSink::value_raw(void *ctx, const std::uint8_t *data, std::size_t len,
                                                                 Http2HpackDecoder::FieldView *out) noexcept {
    return static_cast<Http2HpackDiscardSink *>(ctx)->value(data, len, false, out);
}
Http2HpackDecoder::DecodeStatus Http2HpackDiscardSink::value_huffman(void *ctx, const std::uint8_t *data,
                                                                     std::size_t len,
                                                                     Http2HpackDecoder::FieldView *out) noexcept {
    return static_cast<Http2HpackDiscardSink *>(ctx)->value(data, len, true, out);
}
void Http2HpackDiscardSink::begin_block() noexcept { current_list_size_ = 0; }
void Http2HpackDiscardSink::finish_block() noexcept {
    current_list_size_ = 0;
    if (name_.capacity() > 4096)
        name_.reset();
    if (value_.capacity() > 4096)
        value_.reset();
}

} // namespace fiber::http
