#ifndef FIBER_HTTP_HTTP2_HPACK_DISCARD_SINK_H
#define FIBER_HTTP_HTTP2_HPACK_DISCARD_SINK_H

#include <cstddef>
#include <string_view>

#include <fiber/common/mem/IoBuf.h>
#include <fiber/http/Http2HpackDecoder.h>

namespace fiber::http {

// Keeps only the current field; the connection decoder owns the dynamic table.
class Http2HpackDiscardSink {
public:
    explicit Http2HpackDiscardSink(std::size_t max_string_size, std::size_t max_list_size = 0) noexcept :
        max_string_size_(max_string_size), max_list_size_(max_list_size) {}
    static const Http2HpackDecoder::Ops &ops() noexcept;
    void begin_block() noexcept;
    void finish_block() noexcept;

private:
    using DecodeStatus = Http2HpackDecoder::DecodeStatus;

    static DecodeStatus indexed_field(void * /*ctx*/, Http2HpackDecoder::TableEntryView /*entry*/) noexcept;
    static DecodeStatus indexed_name(void * /*ctx*/, Http2HpackDecoder::TableEntryView /*entry*/) noexcept;
    static DecodeStatus name_raw(void * /*ctx*/, const std::uint8_t * /*data*/, std::size_t /*len*/) noexcept;
    static DecodeStatus name_huffman(void * /*ctx*/, const std::uint8_t * /*data*/, std::size_t /*len*/) noexcept;
    static DecodeStatus value_raw(void * /*ctx*/, const std::uint8_t * /*data*/, std::size_t /*len*/,
                                  Http2HpackDecoder::FieldView * /*out*/) noexcept;
    static DecodeStatus value_huffman(void * /*ctx*/, const std::uint8_t * /*data*/, std::size_t /*len*/,
                                      Http2HpackDecoder::FieldView * /*out*/) noexcept;
    // Smallest backing block, so an empty name/value still owns storage.
    static constexpr std::size_t kMinBufferSize = 64;

    static std::string_view view_of(const mem::IoBuf &buffer) noexcept;
    DecodeStatus account_field(std::size_t name_len, std::size_t value_len) noexcept;
    DecodeStatus materialize(mem::IoBuf &buffer, const std::uint8_t *data, std::size_t len,
                             bool huffman) const noexcept;
    DecodeStatus value(const std::uint8_t *data, std::size_t len, bool huffman,
                       Http2HpackDecoder::FieldView *out) noexcept;
    mem::IoBuf name_;
    mem::IoBuf value_;
    std::size_t max_string_size_;
    std::size_t max_list_size_ = 0;
    std::size_t current_list_size_ = 0;
};

} // namespace fiber::http
#endif
