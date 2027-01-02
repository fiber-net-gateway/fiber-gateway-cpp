#include "http/Http2HpackDiscardSink.h"

#include <algorithm>
#include <cstring>
#include <limits>

#include <fiber/http/HttpHeaderHash.h>
#include <fiber/http/HttpHeaderLimits.h>
#include "http/Huffman.h"
#include "http/detail/Http2HeaderDecodeUtil.h"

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

Http2HpackDecoder::DecodeStatus Http2HpackDiscardSink::copy_into_buffer(mem::IoBuf &buffer, const std::uint8_t *data,
                                                                        std::size_t len, std::size_t decoded_len,
                                                                        bool huffman) const noexcept {
    if (decoded_len == 0) {
        return DecodeStatus::Ok;
    }
    if (!buffer || buffer.capacity() < decoded_len) {
        auto replacement = mem::IoBuf::allocate(std::max(decoded_len, kMinBufferSize));
        if (!replacement) {
            return DecodeStatus::NoMem;
        }
        buffer = std::move(replacement);
    }
    buffer.clear();
    if (huffman) {
        HpackHuffmanDecodeState state;
        auto result = hpack_huffman_decode_exact(state, data, len, buffer.writable_data(), true);
        if (result.code != HpackHuffmanCode::Ok || result.written != decoded_len) {
            return DecodeStatus::CompressionError;
        }
    } else {
        std::memcpy(buffer.writable_data(), data, decoded_len);
    }
    buffer.commit(decoded_len);
    return DecodeStatus::Ok;
}

void Http2HpackDiscardSink::reset_pending_name() noexcept {
    pending_name_ = {};
    pending_name_hash_ = 0;
    pending_name_len_ = 0;
    pending_name_stable_ = false;
    pending_name_in_buf_ = false;
}

Http2HpackDecoder::DecodeStatus Http2HpackDiscardSink::set_literal_name(const std::uint8_t *data, std::size_t len,
                                                                        bool huffman) noexcept {
    std::uint8_t stack_buf[detail::kHuffmanStackBufferSize];
    bool decoded_on_stack = false;
    std::size_t decoded_len = len;
    if (huffman) {
        if (len <= detail::kHuffmanStackInputLimit) {
            if (!detail::decode_huffman_to_stack(data, len, stack_buf, decoded_len)) {
                return DecodeStatus::CompressionError;
            }
            decoded_on_stack = true;
        } else {
            bool valid = false;
            decoded_len = hpack_huffman_decoded_length(data, len, &valid);
            if (!valid) {
                return DecodeStatus::CompressionError;
            }
        }
    }
    if (decoded_len > max_string_size_) {
        return DecodeStatus::LimitExceeded;
    }
    if (decoded_len == 0) {
        pending_name_ = "";
        pending_name_hash_ = 0;
        pending_name_len_ = 0;
        pending_name_stable_ = true;
        pending_name_in_buf_ = false;
        return DecodeStatus::Ok;
    }
    const auto status = decoded_on_stack ? copy_into_buffer(name_, stack_buf, decoded_len, decoded_len, false)
                                         : copy_into_buffer(name_, data, len, decoded_len, huffman);
    if (status != DecodeStatus::Ok) {
        return status;
    }
    pending_name_ = view_of(name_);
    pending_name_hash_ = 0;
    pending_name_len_ = decoded_len;
    pending_name_stable_ = false;
    pending_name_in_buf_ = true;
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

Http2HpackDecoder::DecodeStatus
Http2HpackDiscardSink::indexed_field(void *ctx, const Http2HpackDecoder::TableEntryView &entry) noexcept {
    auto &self = *static_cast<Http2HpackDiscardSink *>(ctx);
    return self.account_field(entry.name.size(), entry.value.size());
}
Http2HpackDecoder::DecodeStatus
Http2HpackDiscardSink::indexed_name(void *ctx, const Http2HpackDecoder::TableEntryView &entry) noexcept {
    auto &self = *static_cast<Http2HpackDiscardSink *>(ctx);
    if (entry.name.size() > self.max_string_size_) {
        return DecodeStatus::LimitExceeded;
    }
    self.pending_name_ = entry.name.empty() ? std::string_view("") : entry.name;
    self.pending_name_hash_ = entry.name_hash;
    self.pending_name_len_ = entry.name.size();
    self.pending_name_stable_ = entry.stable_for_exchange() || entry.name.empty();
    self.pending_name_in_buf_ = false;
    return DecodeStatus::Ok;
}
Http2HpackDecoder::DecodeStatus Http2HpackDiscardSink::name_raw(void *ctx, const std::uint8_t *data,
                                                                std::size_t len) noexcept {
    auto &self = *static_cast<Http2HpackDiscardSink *>(ctx);
    return self.set_literal_name(data, len, false);
}
Http2HpackDecoder::DecodeStatus Http2HpackDiscardSink::name_huffman(void *ctx, const std::uint8_t *data,
                                                                    std::size_t len) noexcept {
    auto &self = *static_cast<Http2HpackDiscardSink *>(ctx);
    return self.set_literal_name(data, len, true);
}
Http2HpackDecoder::DecodeStatus Http2HpackDiscardSink::value(const std::uint8_t *data, std::size_t len, bool huffman,
                                                             Http2HpackDecoder::FieldView *out) noexcept {
    std::uint8_t stack_buf[detail::kHuffmanStackBufferSize];
    bool decoded_on_stack = false;
    std::size_t decoded_len = len;
    if (huffman) {
        if (out != nullptr && len <= detail::kHuffmanStackInputLimit) {
            if (!detail::decode_huffman_to_stack(data, len, stack_buf, decoded_len)) {
                reset_pending_name();
                return DecodeStatus::CompressionError;
            }
            decoded_on_stack = true;
        } else {
            bool valid = false;
            decoded_len = hpack_huffman_decoded_length(data, len, &valid);
            if (!valid) {
                reset_pending_name();
                return DecodeStatus::CompressionError;
            }
        }
    }
    if (decoded_len > max_string_size_) {
        reset_pending_name();
        return DecodeStatus::LimitExceeded;
    }

    const std::size_t name_len = pending_name_len_;
    const auto limit_status = account_field(name_len, decoded_len);
    if (limit_status != DecodeStatus::Ok) {
        reset_pending_name();
        return limit_status;
    }

    if (out == nullptr) {
        reset_pending_name();
        return DecodeStatus::Ok;
    }

    std::string_view name = pending_name_;
    std::uint64_t name_hash = pending_name_hash_;
    if (!pending_name_stable_ && !pending_name_in_buf_) {
        // Dynamic table name must be copied before decode_table_.insert() can
        // evict or compact the table's backing buffer.
        const auto copy_status = copy_into_buffer(name_, reinterpret_cast<const std::uint8_t *>(name.data()),
                                                  name.size(), name.size(), false);
        if (copy_status != DecodeStatus::Ok) {
            reset_pending_name();
            return copy_status;
        }
        name = view_of(name_);
    } else if (pending_name_in_buf_) {
        name_hash = http_header_name_hash(name);
    }

    std::string_view val;
    if (decoded_len == 0) {
        val = "";
    } else if (!huffman) {
        val = {reinterpret_cast<const char *>(data), decoded_len};
    } else if (decoded_on_stack) {
        const auto copy_status = copy_into_buffer(value_, stack_buf, decoded_len, decoded_len, false);
        if (copy_status != DecodeStatus::Ok) {
            reset_pending_name();
            return copy_status;
        }
        val = view_of(value_);
    } else {
        const auto copy_status = copy_into_buffer(value_, data, len, decoded_len, true);
        if (copy_status != DecodeStatus::Ok) {
            reset_pending_name();
            return copy_status;
        }
        val = view_of(value_);
    }

    out->name = name;
    out->name_hash = name_hash;
    out->value = val;
    reset_pending_name();
    return DecodeStatus::Ok;
}
std::string_view Http2HpackDiscardSink::view_of(const mem::IoBuf &buffer) noexcept {
    if (!buffer) {
        return "";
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
void Http2HpackDiscardSink::begin_block() noexcept {
    current_list_size_ = 0;
    reset_pending_name();
}
void Http2HpackDiscardSink::finish_block() noexcept {
    current_list_size_ = 0;
    reset_pending_name();
    if (name_.capacity() > 4096)
        name_.reset();
    if (value_.capacity() > 4096)
        value_.reset();
}

} // namespace fiber::http
