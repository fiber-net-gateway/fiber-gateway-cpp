#ifndef FIBER_HTTP_HTTP2_HPACK_DECODER_H
#define FIBER_HTTP_HTTP2_HPACK_DECODER_H

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string_view>

#include "../common/IoError.h"
#include "../common/NonCopyable.h"
#include "../common/NonMovable.h"
#include "Http2HpackDecodeTable.h"
#include "Http2HpackStaticTable.h"
#include "Http2HpackTableEntryView.h"
#include "HttpHeaderLimits.h"

namespace fiber::http {

class Http2HpackDecoder : public common::NonCopyable, public common::NonMovable {
public:
    using TableEntryView = Http2HpackTableEntryView;

    struct FieldView {
        std::string_view name;
        std::uint64_t name_hash = 0;
        std::string_view value;
        // When set on an incrementally indexed field, clear the dynamic table
        // instead of inserting (RFC 7541 section 4.4 for oversized entries).
        bool clear_dynamic_table = false;
    };

    struct Ops {
        common::IoErr (*on_indexed_field)(void *ctx, TableEntryView entry) noexcept = nullptr;
        common::IoErr (*on_indexed_name)(void *ctx, TableEntryView entry) noexcept = nullptr;
        common::IoErr (*on_name_raw)(void *ctx, const std::uint8_t *data, std::size_t len) noexcept = nullptr;
        common::IoErr (*on_name_huffman)(void *ctx, const std::uint8_t *data, std::size_t len) noexcept = nullptr;
        common::IoErr (*on_value_raw)(void *ctx, const std::uint8_t *data, std::size_t len,
                                      FieldView *out) noexcept = nullptr;
        common::IoErr (*on_value_huffman)(void *ctx, const std::uint8_t *data, std::size_t len,
                                          FieldView *out) noexcept = nullptr;
    };

    struct Sink {
        void *ctx = nullptr;
        const Ops *ops = nullptr;
    };

    Http2HpackDecoder() noexcept = default;

    [[nodiscard]] bool
    init(std::uint32_t max_dynamic_table_size = 4096U,
         std::uint32_t max_string_size = static_cast<std::uint32_t>(kDefaultMaxHeaderFieldSize)) noexcept;
    void release() noexcept;
    void begin_block(void *ctx, const Ops *ops) noexcept;
    [[nodiscard]] common::IoErr decode(const std::uint8_t *data, std::size_t len, bool end_block) noexcept;
    [[nodiscard]] bool block_complete() const noexcept { return block_complete_; }
    [[nodiscard]] bool string_limit_exceeded() const noexcept { return string_limit_exceeded_; }
    [[nodiscard]] bool compression_error() const noexcept { return compression_error_; }
    void mark_compression_error() noexcept { compression_error_ = true; }
    [[nodiscard]] std::uint32_t max_dynamic_table_size() const noexcept { return max_dynamic_table_size_; }

private:
    enum class State : std::uint8_t {
        Ready,
        IndexedCont,
        LiteralNameIndexCont,
        LiteralNameLenFirst,
        LiteralNameLenCont,
        LiteralNameData,
        LiteralValueLenFirst,
        LiteralValueLenCont,
        LiteralValueData,
        TableSizeUpdateCont,
    };

    enum class LiteralMode : std::uint8_t {
        IncrementalIndexing,
        WithoutIndexing,
        NeverIndexed,
    };

    [[nodiscard]] common::IoErr parse_ready(const std::uint8_t *&pos, const std::uint8_t *end) noexcept;
    [[nodiscard]] common::IoErr parse_integer_cont(const std::uint8_t *&pos, const std::uint8_t *end) noexcept;
    [[nodiscard]] common::IoErr parse_string_data(const std::uint8_t *&pos, const std::uint8_t *end) noexcept;
    [[nodiscard]] common::IoErr handle_indexed_field(std::uint32_t index) noexcept;
    [[nodiscard]] common::IoErr handle_indexed_name(std::uint32_t index) noexcept;
    [[nodiscard]] common::IoErr handle_string_complete() noexcept;
    [[nodiscard]] common::IoErr handle_literal_value_start() noexcept;
    [[nodiscard]] common::IoErr apply_table_size_update(std::uint32_t size) noexcept;
    [[nodiscard]] common::IoErr prepare_string_accumulator(std::uint32_t string_length, State data_state) noexcept;
    [[nodiscard]] bool resolve_index(std::uint32_t index, TableEntryView &entry) const noexcept;
    [[nodiscard]] bool ensure_scratch_capacity(std::size_t size) noexcept;
    void reset_block_state() noexcept;
    void reset_string_accumulator() noexcept;
    void finish_literal_field() noexcept;

    Http2HpackDecodeTable decode_table_;
    std::unique_ptr<std::uint8_t[]> scratch_;
    std::uint32_t scratch_cap_ = 0;
    std::uint32_t max_dynamic_table_size_ = 4096U;
    std::uint32_t max_string_size_ = static_cast<std::uint32_t>(kDefaultMaxHeaderFieldSize);
    void *ctx_ = nullptr;
    const Ops *ops_ = nullptr;
    State state_ = State::Ready;
    LiteralMode literal_mode_ = LiteralMode::WithoutIndexing;
    bool string_huffman_ = false;
    bool allow_table_size_update_ = true;
    bool have_literal_name_ = false;
    bool block_complete_ = false;
    bool string_limit_exceeded_ = false;
    bool compression_error_ = false;
    std::uint32_t integer_value_ = 0;
    std::uint32_t integer_prefix_max_ = 0;
    std::uint32_t integer_shift_ = 0;
    std::uint32_t string_length_ = 0;
    std::uint32_t string_received_ = 0;
};

} // namespace fiber::http

#endif // FIBER_HTTP_HTTP2_HPACK_DECODER_H
