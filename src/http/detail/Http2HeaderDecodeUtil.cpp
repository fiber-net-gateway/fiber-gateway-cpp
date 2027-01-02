#include "http/detail/Http2HeaderDecodeUtil.h"

#include <array>
#include <cstring>

#include <fiber/http/HttpHeaderHash.h>
#include "http/Huffman.h"

namespace fiber::http::detail {

namespace {

constexpr std::array<std::uint8_t, 256> kAsciiLowerByteTable = []() consteval {
    std::array<std::uint8_t, 256> table{};
    for (std::size_t i = 0; i < table.size(); ++i) {
        auto ch = static_cast<std::uint8_t>(i);
        if (ch >= 'A' && ch <= 'Z') {
            ch = static_cast<std::uint8_t>(ch - 'A' + 'a');
        }
        table[i] = ch;
    }
    return table;
}();

} // namespace

bool decode_huffman_to_stack(const std::uint8_t *data, std::size_t len, std::uint8_t (&dst)[kHuffmanStackBufferSize],
                             std::size_t &decoded_len) noexcept {
    HpackHuffmanDecodeState state;
    const HpackHuffmanDecodeResult result = hpack_huffman_decode(state, data, len, dst, kHuffmanStackBufferSize, true);
    if (result.code != HpackHuffmanCode::Ok) {
        decoded_len = 0;
        return false;
    }
    decoded_len = result.written;
    return true;
}

std::string_view copy_to_pool(mem::BufPool &pool, const std::uint8_t *data, std::size_t len) noexcept {
    if (len == 0) {
        return {};
    }
    auto *mem = static_cast<char *>(pool.alloc(len));
    if (!mem) {
        return {};
    }
    std::memcpy(mem, data, len);
    return {mem, len};
}

std::string_view copy_to_pool(mem::BufPool &pool, std::string_view value) noexcept {
    return copy_to_pool(pool, reinterpret_cast<const std::uint8_t *>(value.data()), value.size());
}

common::IoErr materialize_name_raw(mem::BufPool &pool, const std::uint8_t *data, std::size_t len, std::string_view &out,
                                   std::uint64_t &name_hash) noexcept {
    out = copy_to_pool(pool, data, len);
    if (!out.data() && len != 0) {
        return common::IoErr::NoMem;
    }
    name_hash = http_header_name_hash(out);
    return common::IoErr::None;
}

common::IoErr materialize_name_raw_and_classify(mem::BufPool &pool, const std::uint8_t *data, std::size_t len,
                                                std::string_view &out, std::uint64_t &name_hash,
                                                std::uint8_t &name_flags) noexcept {
    if (len == 0) {
        out = {};
        name_hash = 0;
        name_flags = 0;
        return common::IoErr::None;
    }
    auto *mem = static_cast<char *>(pool.alloc(len));
    if (!mem) {
        out = {};
        name_hash = 0;
        name_flags = 0;
        return common::IoErr::NoMem;
    }
    std::uint32_t hash = 0;
    std::uint8_t valid_lower = 1;
    for (std::size_t i = 0; i < len; ++i) {
        const std::uint8_t ch = data[i];
        mem[i] = static_cast<char>(ch);
        valid_lower &= kLowercaseTcharTable[ch];
        hash = (hash * 31U) + kAsciiLowerByteTable[ch];
    }
    out = std::string_view(mem, len);
    name_hash = static_cast<std::uint64_t>(hash);
    name_flags = classify_http2_header_name_prevalidated(out, name_hash, valid_lower != 0);
    return common::IoErr::None;
}

common::IoErr materialize_name_huffman(mem::BufPool &pool, const std::uint8_t *data, std::size_t len,
                                       std::string_view &out, std::uint64_t &name_hash) noexcept {
    out = {};
    bool ok = false;
    std::size_t decoded_len = hpack_huffman_decoded_length(data, len, &ok);
    if (!ok) {
        return common::IoErr::Invalid;
    }
    return materialize_name_huffman(pool, data, len, decoded_len, out, name_hash);
}

common::IoErr materialize_name_huffman(mem::BufPool &pool, const std::uint8_t *data, std::size_t len,
                                       std::size_t decoded_len, std::string_view &out,
                                       std::uint64_t &name_hash) noexcept {
    out = {};
    if (decoded_len != 0) {
        auto *mem = static_cast<char *>(pool.alloc(decoded_len));
        if (!mem) {
            return common::IoErr::NoMem;
        }
        HpackHuffmanDecodeState state;
        HpackHuffmanDecodeResult result =
                hpack_huffman_decode_exact(state, data, len, reinterpret_cast<std::uint8_t *>(mem), true);
        if (result.code != HpackHuffmanCode::Ok || result.written != decoded_len) {
            return common::IoErr::Invalid;
        }
        out = std::string_view(mem, decoded_len);
    }
    name_hash = http_header_name_hash(out);
    return common::IoErr::None;
}

common::IoErr materialize_name_huffman_and_classify(mem::BufPool &pool, const std::uint8_t *data, std::size_t len,
                                                    std::size_t decoded_len, std::string_view &out,
                                                    std::uint64_t &name_hash, std::uint8_t &name_flags) noexcept {
    if (decoded_len == 0) {
        out = {};
        name_hash = 0;
        name_flags = 0;
        return common::IoErr::None;
    }
    auto *mem = static_cast<char *>(pool.alloc(decoded_len));
    if (!mem) {
        out = {};
        name_hash = 0;
        name_flags = 0;
        return common::IoErr::NoMem;
    }
    HpackHuffmanDecodeState state;
    const HpackHuffmanDecodeResult result =
            hpack_huffman_decode_exact(state, data, len, reinterpret_cast<std::uint8_t *>(mem), true);
    if (result.code != HpackHuffmanCode::Ok || result.written != decoded_len) {
        out = {};
        name_hash = 0;
        name_flags = 0;
        return common::IoErr::Invalid;
    }
    std::uint32_t hash = 0;
    std::uint8_t valid_lower = 1;
    for (std::size_t i = 0; i < decoded_len; ++i) {
        const auto ch = static_cast<std::uint8_t>(mem[i]);
        valid_lower &= kLowercaseTcharTable[ch];
        hash = (hash * 31U) + kAsciiLowerByteTable[ch];
    }
    out = std::string_view(mem, decoded_len);
    name_hash = static_cast<std::uint64_t>(hash);
    name_flags = classify_http2_header_name_prevalidated(out, name_hash, valid_lower != 0);
    return common::IoErr::None;
}

common::IoErr materialize_value_raw(mem::BufPool &pool, const std::uint8_t *data, std::size_t len,
                                    std::string_view &out) noexcept {
    out = copy_to_pool(pool, data, len);
    if (!out.data() && len != 0) {
        return common::IoErr::NoMem;
    }
    return common::IoErr::None;
}

common::IoErr materialize_value_huffman(mem::BufPool &pool, const std::uint8_t *data, std::size_t len,
                                        std::string_view &out) noexcept {
    out = {};
    bool ok = false;
    std::size_t decoded_len = hpack_huffman_decoded_length(data, len, &ok);
    if (!ok) {
        return common::IoErr::Invalid;
    }
    return materialize_value_huffman(pool, data, len, decoded_len, out);
}

common::IoErr materialize_value_huffman(mem::BufPool &pool, const std::uint8_t *data, std::size_t len,
                                        std::size_t decoded_len, std::string_view &out) noexcept {
    out = {};
    if (decoded_len == 0) {
        return common::IoErr::None;
    }
    auto *mem = static_cast<char *>(pool.alloc(decoded_len));
    if (!mem) {
        return common::IoErr::NoMem;
    }
    HpackHuffmanDecodeState state;
    HpackHuffmanDecodeResult result =
            hpack_huffman_decode_exact(state, data, len, reinterpret_cast<std::uint8_t *>(mem), true);
    if (result.code != HpackHuffmanCode::Ok || result.written != decoded_len) {
        return common::IoErr::Invalid;
    }
    out = std::string_view(mem, decoded_len);
    return common::IoErr::None;
}

} // namespace fiber::http::detail
