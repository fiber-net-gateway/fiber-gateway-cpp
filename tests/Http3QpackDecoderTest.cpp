#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <fiber/common/IoError.h>
#include <fiber/http/Http3QpackDecoder.h>
#include <fiber/http/HttpHeaderHash.h>
#include "http/Huffman.h"
#include "support/AllocFailure.h"

namespace {

using fiber::common::IoErr;
using fiber::http::Http3QpackDecoder;

struct DecodeRecorder {
    static IoErr on_indexed_field(void *ctx, Http3QpackDecoder::TableEntryView entry) noexcept {
        auto *self = static_cast<DecodeRecorder *>(ctx);
        self->fields.emplace_back(std::string(entry.name) + "=" + std::string(entry.value));
        return IoErr::None;
    }

    static IoErr on_indexed_name(void *ctx, Http3QpackDecoder::TableEntryView entry) noexcept {
        auto *self = static_cast<DecodeRecorder *>(ctx);
        self->pending_name = std::string(entry.name);
        self->pending_name_hash = entry.name_hash;
        self->last_indexed_name_flags = entry.flags;
        return IoErr::None;
    }

    static IoErr on_name_raw(void *ctx, const std::uint8_t *data, std::size_t len) noexcept {
        auto *self = static_cast<DecodeRecorder *>(ctx);
        self->pending_name.assign(reinterpret_cast<const char *>(data), len);
        self->pending_name_hash = fiber::http::http_header_name_hash(self->pending_name);
        return IoErr::None;
    }

    static IoErr on_name_huffman(void *ctx, const std::uint8_t *data, std::size_t len) noexcept {
        auto *self = static_cast<DecodeRecorder *>(ctx);
        bool ok = false;
        const std::size_t decoded_len = fiber::http::hpack_huffman_decoded_length(data, len, &ok);
        if (!ok) {
            return IoErr::Invalid;
        }
        self->pending_name.assign(decoded_len, '\0');
        fiber::http::HpackHuffmanDecodeState state;
        const fiber::http::HpackHuffmanDecodeResult result = fiber::http::hpack_huffman_decode_exact(
                state, data, len, reinterpret_cast<std::uint8_t *>(self->pending_name.data()), true);
        if (result.code != fiber::http::HpackHuffmanCode::Ok || result.written != decoded_len) {
            return IoErr::Invalid;
        }
        self->pending_name_hash = fiber::http::http_header_name_hash(self->pending_name);
        return IoErr::None;
    }

    static IoErr on_value_raw(void *ctx, const std::uint8_t *data, std::size_t len) noexcept {
        auto *self = static_cast<DecodeRecorder *>(ctx);
        self->fields.emplace_back(self->pending_name + "=" + std::string(reinterpret_cast<const char *>(data), len));
        self->pending_name.clear();
        self->pending_name_hash = 0;
        return IoErr::None;
    }

    static IoErr on_value_huffman(void *ctx, const std::uint8_t *data, std::size_t len) noexcept {
        auto *self = static_cast<DecodeRecorder *>(ctx);
        bool ok = false;
        const std::size_t decoded_len = fiber::http::hpack_huffman_decoded_length(data, len, &ok);
        if (!ok) {
            return IoErr::Invalid;
        }
        std::string value(decoded_len, '\0');
        fiber::http::HpackHuffmanDecodeState state;
        const fiber::http::HpackHuffmanDecodeResult result = fiber::http::hpack_huffman_decode_exact(
                state, data, len, reinterpret_cast<std::uint8_t *>(value.data()), true);
        if (result.code != fiber::http::HpackHuffmanCode::Ok || result.written != decoded_len) {
            return IoErr::Invalid;
        }
        self->fields.emplace_back(self->pending_name + "=" + value);
        self->pending_name.clear();
        self->pending_name_hash = 0;
        return IoErr::None;
    }

    static const Http3QpackDecoder::Ops &ops() noexcept {
        static const Http3QpackDecoder::Ops kOps{
                .on_indexed_field = &DecodeRecorder::on_indexed_field,
                .on_indexed_name = &DecodeRecorder::on_indexed_name,
                .on_name_raw = &DecodeRecorder::on_name_raw,
                .on_name_huffman = &DecodeRecorder::on_name_huffman,
                .on_value_raw = &DecodeRecorder::on_value_raw,
                .on_value_huffman = &DecodeRecorder::on_value_huffman,
        };
        return kOps;
    }

    std::vector<std::string> fields;
    std::string pending_name;
    std::uint64_t pending_name_hash = 0;
    std::uint8_t last_indexed_name_flags = 0;
};

void append_prefixed_integer(std::vector<std::uint8_t> &out, std::uint8_t prefix_mask, std::uint8_t prefix_bits,
                             std::uint64_t value) {
    const std::uint8_t prefix_max = static_cast<std::uint8_t>((1U << prefix_bits) - 1U);
    if (value < prefix_max) {
        out.push_back(static_cast<std::uint8_t>(prefix_mask | value));
        return;
    }
    out.push_back(static_cast<std::uint8_t>(prefix_mask | prefix_max));
    value -= prefix_max;
    while (value >= 0x80U) {
        out.push_back(static_cast<std::uint8_t>((value & 0x7fU) | 0x80U));
        value >>= 7U;
    }
    out.push_back(static_cast<std::uint8_t>(value));
}

void append_raw_string(std::vector<std::uint8_t> &out, std::string_view value) {
    append_prefixed_integer(out, 0, 7, value.size());
    out.insert(out.end(), value.begin(), value.end());
}

std::vector<std::uint8_t> huffman_encode(std::string_view value) {
    const auto *data = reinterpret_cast<const std::uint8_t *>(value.data());
    const std::size_t encoded_len = fiber::http::hpack_huffman_encoded_length(data, value.size());
    std::vector<std::uint8_t> out(encoded_len);
    const std::size_t written = fiber::http::hpack_huffman_encode_exact(data, value.size(), out.data());
    out.resize(written);
    return out;
}

void append_huffman_string(std::vector<std::uint8_t> &out, std::string_view value) {
    const std::vector<std::uint8_t> encoded = huffman_encode(value);
    append_prefixed_integer(out, 0x80, 7, encoded.size());
    out.insert(out.end(), encoded.begin(), encoded.end());
}

void append_literal_name_header(std::vector<std::uint8_t> &out, std::string_view name, bool huffman) {
    if (!huffman) {
        append_prefixed_integer(out, 0x20, 3, name.size());
        out.insert(out.end(), name.begin(), name.end());
        return;
    }

    const std::vector<std::uint8_t> encoded = huffman_encode(name);
    append_prefixed_integer(out, 0x28, 3, encoded.size());
    out.insert(out.end(), encoded.begin(), encoded.end());
}

void decode_all(const std::vector<std::uint8_t> &bytes, DecodeRecorder &recorder, IoErr expected = IoErr::None) {
    Http3QpackDecoder decoder;
    ASSERT_TRUE(decoder.init());
    decoder.begin_block(&recorder, &DecodeRecorder::ops());
    ASSERT_EQ(decoder.decode(bytes.data(), bytes.size(), true), expected);
}

} // namespace

TEST(Http3QpackDecoderTest, DecodesStaticIndexedField) {
    DecodeRecorder recorder;
    decode_all({0x00, 0x00, 0xd1}, recorder);

    ASSERT_EQ(recorder.fields.size(), 1U);
    EXPECT_EQ(recorder.fields[0], ":method=GET");
}

TEST(Http3QpackDecoderTest, DecodesStaticIndexedFieldWithContinuationIndex) {
    DecodeRecorder recorder;
    decode_all({0x00, 0x00, 0xff, 0x23}, recorder);

    ASSERT_EQ(recorder.fields.size(), 1U);
    EXPECT_EQ(recorder.fields[0], "x-frame-options=sameorigin");
}

TEST(Http3QpackDecoderTest, DecodesLiteralWithStaticNameReference) {
    std::vector<std::uint8_t> bytes{0x00, 0x00, 0x51};
    append_raw_string(bytes, "/index.html");

    DecodeRecorder recorder;
    decode_all(bytes, recorder);

    ASSERT_EQ(recorder.fields.size(), 1U);
    EXPECT_EQ(recorder.fields[0], ":path=/index.html");
}

TEST(Http3QpackDecoderTest, DecodesLiteralWithLiteralName) {
    std::vector<std::uint8_t> bytes{0x00, 0x00};
    append_literal_name_header(bytes, "x-test", false);
    append_raw_string(bytes, "ok");

    DecodeRecorder recorder;
    decode_all(bytes, recorder);

    ASSERT_EQ(recorder.fields.size(), 1U);
    EXPECT_EQ(recorder.fields[0], "x-test=ok");
}

TEST(Http3QpackDecoderTest, DecodesHuffmanNameAndValue) {
    std::vector<std::uint8_t> bytes{0x00, 0x00};
    append_literal_name_header(bytes, "x-test", true);
    append_huffman_string(bytes, "ok");

    DecodeRecorder recorder;
    decode_all(bytes, recorder);

    ASSERT_EQ(recorder.fields.size(), 1U);
    EXPECT_EQ(recorder.fields[0], "x-test=ok");
}

TEST(Http3QpackDecoderTest, SupportsSplitInput) {
    const std::vector<std::uint8_t> bytes{0x00, 0x00, 0xff, 0x23};
    DecodeRecorder recorder;
    Http3QpackDecoder decoder;
    ASSERT_TRUE(decoder.init());
    decoder.begin_block(&recorder, &DecodeRecorder::ops());

    ASSERT_EQ(decoder.decode(bytes.data(), 1, false), IoErr::None);
    ASSERT_EQ(decoder.decode(bytes.data() + 1, 1, false), IoErr::None);
    ASSERT_EQ(decoder.decode(bytes.data() + 2, 1, false), IoErr::None);
    ASSERT_EQ(decoder.decode(bytes.data() + 3, 1, true), IoErr::None);

    ASSERT_EQ(recorder.fields.size(), 1U);
    EXPECT_EQ(recorder.fields[0], "x-frame-options=sameorigin");
}

TEST(Http3QpackDecoderTest, RejectsNonzeroRequiredInsertCount) {
    DecodeRecorder recorder;
    decode_all({0x01, 0x00}, recorder, IoErr::Invalid);
}

TEST(Http3QpackDecoderTest, RejectsIntegerAboveQpackLimit) {
    DecodeRecorder recorder;
    decode_all({0x00, 0x7f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f}, recorder, IoErr::Invalid);
}

TEST(Http3QpackDecoderTest, RejectsDynamicIndexedField) {
    DecodeRecorder recorder;
    decode_all({0x00, 0x00, 0x80}, recorder, IoErr::Invalid);
}

TEST(Http3QpackDecoderTest, RejectsDynamicNameReference) {
    std::vector<std::uint8_t> bytes{0x00, 0x00, 0x40};
    append_raw_string(bytes, "value");

    DecodeRecorder recorder;
    decode_all(bytes, recorder, IoErr::Invalid);
}

TEST(Http3QpackDecoderTest, RejectsPostBaseRepresentations) {
    DecodeRecorder indexed_recorder;
    decode_all({0x00, 0x00, 0x10}, indexed_recorder, IoErr::Invalid);

    DecodeRecorder literal_recorder;
    decode_all({0x00, 0x00, 0x00}, literal_recorder, IoErr::Invalid);
}

TEST(Http3QpackDecoderTest, RejectsIncompleteBlockAtEnd) {
    DecodeRecorder recorder;
    decode_all({0x00}, recorder, IoErr::Invalid);
}

TEST(Http3QpackDecoderTest, RejectsStaticIndexOutOfRange) {
    DecodeRecorder recorder;
    decode_all({0x00, 0x00, 0xff, 0x24}, recorder, IoErr::Invalid);
}

TEST(Http3QpackDecoderTest, CompactLayoutMatchesTargetSize) {
    if constexpr (sizeof(void *) == 8) {
        static_assert(sizeof(Http3QpackDecoder) <= 56U);
    }
    SUCCEED();
}

TEST(Http3QpackDecoderTest, ZeroCopyFastPathAvoidsScratchAndHeapAllocations) {
    struct SpanEvent {
        const std::uint8_t *data = nullptr;
        std::size_t len = 0;
        bool is_name = false;
        bool is_huffman = false;
    };

    struct ZeroAllocRecorder {
        std::array<SpanEvent, 16> events{};
        std::size_t count = 0;

        static IoErr on_indexed_field(void * /*ctx*/, Http3QpackDecoder::TableEntryView /*entry*/) noexcept {
            return IoErr::None;
        }
        static IoErr on_indexed_name(void * /*ctx*/, Http3QpackDecoder::TableEntryView /*entry*/) noexcept {
            return IoErr::None;
        }

        static IoErr record(void *ctx, const std::uint8_t *data, std::size_t len, bool is_name,
                            bool is_huffman) noexcept {
            auto *self = static_cast<ZeroAllocRecorder *>(ctx);
            if (self->count >= self->events.size()) {
                return IoErr::Invalid;
            }
            self->events[self->count++] = SpanEvent{
                    .data = data,
                    .len = len,
                    .is_name = is_name,
                    .is_huffman = is_huffman,
            };
            return IoErr::None;
        }

        static IoErr on_name_raw(void *ctx, const std::uint8_t *data, std::size_t len) noexcept {
            return record(ctx, data, len, true, false);
        }
        static IoErr on_name_huffman(void *ctx, const std::uint8_t *data, std::size_t len) noexcept {
            return record(ctx, data, len, true, true);
        }
        static IoErr on_value_raw(void *ctx, const std::uint8_t *data, std::size_t len) noexcept {
            return record(ctx, data, len, false, false);
        }
        static IoErr on_value_huffman(void *ctx, const std::uint8_t *data, std::size_t len) noexcept {
            return record(ctx, data, len, false, true);
        }

        static const Http3QpackDecoder::Ops &ops() noexcept {
            static const Http3QpackDecoder::Ops kOps{
                    .on_indexed_field = &ZeroAllocRecorder::on_indexed_field,
                    .on_indexed_name = &ZeroAllocRecorder::on_indexed_name,
                    .on_name_raw = &ZeroAllocRecorder::on_name_raw,
                    .on_name_huffman = &ZeroAllocRecorder::on_name_huffman,
                    .on_value_raw = &ZeroAllocRecorder::on_value_raw,
                    .on_value_huffman = &ZeroAllocRecorder::on_value_huffman,
            };
            return kOps;
        }
    };

    std::vector<std::uint8_t> bytes{0x00, 0x00};
    append_literal_name_header(bytes, "x-raw-header", false);
    append_raw_string(bytes, "raw-value-payload");
    append_literal_name_header(bytes, "x-huff-header", true);
    append_huffman_string(bytes, "huffman-value-payload");
    // Static indexed name (:path) with empty raw value and empty Huffman value.
    bytes.push_back(0x51);
    append_raw_string(bytes, "");
    bytes.push_back(0x51);
    append_huffman_string(bytes, "");

    Http3QpackDecoder decoder;
    ASSERT_TRUE(decoder.init());
    ZeroAllocRecorder recorder;
    decoder.begin_block(&recorder, &ZeroAllocRecorder::ops());

    {
        fiber::test::ScopedAllocFailure no_throwing_alloc(0);
        fiber::test::ScopedNothrowAllocFailure no_nothrow_alloc(0);
        ASSERT_EQ(decoder.decode(bytes.data(), bytes.size(), true), IoErr::None);
    }

    EXPECT_EQ(decoder.scratch_capacity(), 0U);
    ASSERT_EQ(recorder.count, 6U);

    const std::uint8_t *buf_begin = bytes.data();
    const std::uint8_t *buf_end = bytes.data() + bytes.size();
    for (std::size_t i = 0; i < 4U; ++i) {
        EXPECT_GE(recorder.events[i].data, buf_begin);
        EXPECT_LE(recorder.events[i].data + recorder.events[i].len, buf_end);
        EXPECT_GT(recorder.events[i].len, 0U);
    }
    EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(recorder.events[0].data), recorder.events[0].len),
              "x-raw-header");
    EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(recorder.events[1].data), recorder.events[1].len),
              "raw-value-payload");
    EXPECT_TRUE(recorder.events[2].is_name && recorder.events[2].is_huffman);
    EXPECT_TRUE(!recorder.events[3].is_name && recorder.events[3].is_huffman);
    // Empty values must pass non-null pointer with zero length and allocate nothing.
    EXPECT_NE(recorder.events[4].data, nullptr);
    EXPECT_EQ(recorder.events[4].len, 0U);
    EXPECT_NE(recorder.events[5].data, nullptr);
    EXPECT_EQ(recorder.events[5].len, 0U);
}

TEST(Http3QpackDecoderTest, ChunkBoundaryBeforeStringPayloadStillUsesZeroCopyFastPath) {
    struct PtrRecorder {
        const std::uint8_t *name_ptr = nullptr;
        std::size_t name_len = 0;
        const std::uint8_t *value_ptr = nullptr;
        std::size_t value_len = 0;

        static IoErr on_indexed_field(void * /*ctx*/, Http3QpackDecoder::TableEntryView /*entry*/) noexcept {
            return IoErr::None;
        }
        static IoErr on_indexed_name(void * /*ctx*/, Http3QpackDecoder::TableEntryView /*entry*/) noexcept {
            return IoErr::None;
        }
        static IoErr on_name_raw(void *ctx, const std::uint8_t *data, std::size_t len) noexcept {
            auto *self = static_cast<PtrRecorder *>(ctx);
            self->name_ptr = data;
            self->name_len = len;
            return IoErr::None;
        }
        static IoErr on_name_huffman(void * /*ctx*/, const std::uint8_t * /*data*/, std::size_t /*len*/) noexcept {
            return IoErr::Invalid;
        }
        static IoErr on_value_raw(void *ctx, const std::uint8_t *data, std::size_t len) noexcept {
            auto *self = static_cast<PtrRecorder *>(ctx);
            self->value_ptr = data;
            self->value_len = len;
            return IoErr::None;
        }
        static IoErr on_value_huffman(void * /*ctx*/, const std::uint8_t * /*data*/, std::size_t /*len*/) noexcept {
            return IoErr::Invalid;
        }

        static const Http3QpackDecoder::Ops &ops() noexcept {
            static const Http3QpackDecoder::Ops kOps{
                    .on_indexed_field = &PtrRecorder::on_indexed_field,
                    .on_indexed_name = &PtrRecorder::on_indexed_name,
                    .on_name_raw = &PtrRecorder::on_name_raw,
                    .on_name_huffman = &PtrRecorder::on_name_huffman,
                    .on_value_raw = &PtrRecorder::on_value_raw,
                    .on_value_huffman = &PtrRecorder::on_value_huffman,
            };
            return kOps;
        }
    };

    // Prefix + literal name length (6) in chunk 1; name bytes + value length (5) in chunk 2; value bytes in chunk 3.
    const std::array<std::uint8_t, 3> chunk1{0x00, 0x00, 0x26};
    const std::array<std::uint8_t, 7> chunk2{'x', '-', 't', 'e', 's', 't', 0x05};
    const std::array<std::uint8_t, 5> chunk3{'h', 'e', 'l', 'l', 'o'};

    Http3QpackDecoder decoder;
    ASSERT_TRUE(decoder.init());
    PtrRecorder recorder;
    decoder.begin_block(&recorder, &PtrRecorder::ops());

    {
        fiber::test::ScopedAllocFailure no_throwing_alloc(0);
        fiber::test::ScopedNothrowAllocFailure no_nothrow_alloc(0);
        ASSERT_EQ(decoder.decode(chunk1.data(), chunk1.size(), false), IoErr::None);
        ASSERT_EQ(decoder.decode(chunk2.data(), chunk2.size(), false), IoErr::None);
        ASSERT_EQ(decoder.decode(chunk3.data(), chunk3.size(), true), IoErr::None);
    }

    EXPECT_EQ(decoder.scratch_capacity(), 0U);
    EXPECT_EQ(recorder.name_ptr, chunk2.data());
    EXPECT_EQ(recorder.name_len, 6U);
    EXPECT_EQ(recorder.value_ptr, chunk3.data());
    EXPECT_EQ(recorder.value_len, 5U);
}

TEST(Http3QpackDecoderTest, SplitStringsGrowScratchExponentiallyWithoutChurn) {
    struct CountingRecorder {
        std::size_t values_seen = 0;
        std::size_t last_value_len = 0;
        std::uint8_t last_value_byte = 0;

        static IoErr on_indexed_field(void * /*ctx*/, Http3QpackDecoder::TableEntryView /*entry*/) noexcept {
            return IoErr::None;
        }
        static IoErr on_indexed_name(void * /*ctx*/, Http3QpackDecoder::TableEntryView /*entry*/) noexcept {
            return IoErr::None;
        }
        static IoErr on_name_raw(void * /*ctx*/, const std::uint8_t * /*data*/, std::size_t /*len*/) noexcept {
            return IoErr::None;
        }
        static IoErr on_name_huffman(void * /*ctx*/, const std::uint8_t * /*data*/, std::size_t /*len*/) noexcept {
            return IoErr::None;
        }
        static IoErr on_value_raw(void *ctx, const std::uint8_t *data, std::size_t len) noexcept {
            auto *self = static_cast<CountingRecorder *>(ctx);
            self->values_seen++;
            self->last_value_len = len;
            self->last_value_byte = len != 0 ? data[len - 1] : 0;
            return IoErr::None;
        }
        static IoErr on_value_huffman(void * /*ctx*/, const std::uint8_t * /*data*/, std::size_t /*len*/) noexcept {
            return IoErr::Invalid;
        }

        static const Http3QpackDecoder::Ops &ops() noexcept {
            static const Http3QpackDecoder::Ops kOps{
                    .on_indexed_field = &CountingRecorder::on_indexed_field,
                    .on_indexed_name = &CountingRecorder::on_indexed_name,
                    .on_name_raw = &CountingRecorder::on_name_raw,
                    .on_name_huffman = &CountingRecorder::on_name_huffman,
                    .on_value_raw = &CountingRecorder::on_value_raw,
                    .on_value_huffman = &CountingRecorder::on_value_huffman,
            };
            return kOps;
        }
    };

    const auto make_field = [](std::size_t value_len, char fill) {
        std::vector<std::uint8_t> out;
        out.push_back(0x51); // static name :path
        append_raw_string(out, std::string(value_len, fill));
        return out;
    };

    Http3QpackDecoder decoder;
    ASSERT_TRUE(decoder.init(4096));
    CountingRecorder recorder;
    decoder.begin_block(&recorder, &CountingRecorder::ops());

    const std::array<std::uint8_t, 2> prefix{0x00, 0x00};
    ASSERT_EQ(decoder.decode(prefix.data(), prefix.size(), false), IoErr::None);

    // First split string (6 B) allocates minimum scratch floor of 256 B.
    const std::vector<std::uint8_t> field6 = make_field(6, 'a');
    {
        fiber::test::ScopedNothrowAllocFailure allow_one(1);
        ASSERT_EQ(decoder.decode(field6.data(), field6.size() - 3, false), IoErr::None);
        ASSERT_EQ(decoder.decode(field6.data() + (field6.size() - 3), 3, false), IoErr::None);
    }
    EXPECT_EQ(decoder.scratch_capacity(), 256U);
    EXPECT_EQ(recorder.last_value_len, 6U);
    EXPECT_EQ(recorder.last_value_byte, static_cast<std::uint8_t>('a'));

    // Subsequent split strings up to 256 B trigger zero reallocations.
    const std::array<std::size_t, 4> mid_sizes{14U, 24U, 64U, 180U};
    for (std::size_t len: mid_sizes) {
        const std::vector<std::uint8_t> field = make_field(len, 'b');
        const std::size_t split = field.size() - (len / 2);
        fiber::test::ScopedNothrowAllocFailure no_realloc(0);
        ASSERT_EQ(decoder.decode(field.data(), split, false), IoErr::None);
        ASSERT_EQ(decoder.decode(field.data() + split, field.size() - split, false), IoErr::None);
        EXPECT_EQ(decoder.scratch_capacity(), 256U);
        EXPECT_EQ(recorder.last_value_len, len);
    }

    // 400 B split string grows scratch to 512 B with a single allocation.
    const std::vector<std::uint8_t> field400 = make_field(400, 'c');
    {
        const std::size_t split = field400.size() - 200;
        fiber::test::ScopedNothrowAllocFailure allow_one(1);
        ASSERT_EQ(decoder.decode(field400.data(), split, false), IoErr::None);
        ASSERT_EQ(decoder.decode(field400.data() + split, field400.size() - split, false), IoErr::None);
    }
    EXPECT_EQ(decoder.scratch_capacity(), 512U);
    EXPECT_EQ(recorder.last_value_len, 400U);

    // 600 B split string grows scratch to 1024 B with a single allocation.
    const std::vector<std::uint8_t> field600 = make_field(600, 'd');
    {
        const std::size_t split = field600.size() - 300;
        fiber::test::ScopedNothrowAllocFailure allow_one(1);
        ASSERT_EQ(decoder.decode(field600.data(), split, false), IoErr::None);
        ASSERT_EQ(decoder.decode(field600.data() + split, field600.size() - split, true), IoErr::None);
    }
    EXPECT_EQ(decoder.scratch_capacity(), 1024U);
    EXPECT_EQ(recorder.values_seen, 7U);
    EXPECT_EQ(recorder.last_value_len, 600U);
    EXPECT_EQ(recorder.last_value_byte, static_cast<std::uint8_t>('d'));
}

TEST(Http3QpackDecoderTest, SplitStringGrowthClampsToMaxStringSize) {
    const auto decode_split_value = [](Http3QpackDecoder &decoder, DecodeRecorder &recorder, std::size_t len,
                                       bool end_block) {
        std::vector<std::uint8_t> field{0x51};
        append_raw_string(field, std::string(len, 'x'));
        const std::size_t split = field.size() - (len / 2);
        ASSERT_EQ(decoder.decode(field.data(), split, false), IoErr::None);
        ASSERT_EQ(decoder.decode(field.data() + split, field.size() - split, end_block), IoErr::None);
        EXPECT_EQ(recorder.fields.back(), ":path=" + std::string(len, 'x'));
    };

    // max_string_size_ below minimum floor (64 < 256): clamps to 64.
    {
        Http3QpackDecoder decoder;
        ASSERT_TRUE(decoder.init(64));
        DecodeRecorder recorder;
        decoder.begin_block(&recorder, &DecodeRecorder::ops());
        const std::array<std::uint8_t, 2> prefix{0x00, 0x00};
        ASSERT_EQ(decoder.decode(prefix.data(), prefix.size(), false), IoErr::None);
        decode_split_value(decoder, recorder, 10, true);
        EXPECT_EQ(decoder.scratch_capacity(), 64U);
    }

    // max_string_size_ between powers of two (400): 256 -> 400.
    {
        Http3QpackDecoder decoder;
        ASSERT_TRUE(decoder.init(400));
        DecodeRecorder recorder;
        decoder.begin_block(&recorder, &DecodeRecorder::ops());
        const std::array<std::uint8_t, 2> prefix{0x00, 0x00};
        ASSERT_EQ(decoder.decode(prefix.data(), prefix.size(), false), IoErr::None);
        decode_split_value(decoder, recorder, 10, false);
        EXPECT_EQ(decoder.scratch_capacity(), 256U);
        decode_split_value(decoder, recorder, 300, true);
        EXPECT_EQ(decoder.scratch_capacity(), 400U);
    }
}

TEST(Http3QpackDecoderTest, ContiguousStringAfterSplitStringDoesNotGrowScratch) {
    struct VerifyRecorder {
        std::size_t count = 0;
        std::size_t last_len = 0;

        static IoErr on_indexed_field(void * /*ctx*/, Http3QpackDecoder::TableEntryView /*entry*/) noexcept {
            return IoErr::None;
        }
        static IoErr on_indexed_name(void * /*ctx*/, Http3QpackDecoder::TableEntryView /*entry*/) noexcept {
            return IoErr::None;
        }
        static IoErr on_name_raw(void * /*ctx*/, const std::uint8_t * /*data*/, std::size_t /*len*/) noexcept {
            return IoErr::None;
        }
        static IoErr on_name_huffman(void * /*ctx*/, const std::uint8_t * /*data*/, std::size_t /*len*/) noexcept {
            return IoErr::None;
        }
        static IoErr on_value_raw(void *ctx, const std::uint8_t * /*data*/, std::size_t len) noexcept {
            auto *self = static_cast<VerifyRecorder *>(ctx);
            self->count++;
            self->last_len = len;
            return IoErr::None;
        }
        static IoErr on_value_huffman(void * /*ctx*/, const std::uint8_t * /*data*/, std::size_t /*len*/) noexcept {
            return IoErr::Invalid;
        }

        static const Http3QpackDecoder::Ops &ops() noexcept {
            static const Http3QpackDecoder::Ops kOps{
                    .on_indexed_field = &VerifyRecorder::on_indexed_field,
                    .on_indexed_name = &VerifyRecorder::on_indexed_name,
                    .on_name_raw = &VerifyRecorder::on_name_raw,
                    .on_name_huffman = &VerifyRecorder::on_name_huffman,
                    .on_value_raw = &VerifyRecorder::on_value_raw,
                    .on_value_huffman = &VerifyRecorder::on_value_huffman,
            };
            return kOps;
        }
    };

    Http3QpackDecoder decoder;
    ASSERT_TRUE(decoder.init(4096));
    VerifyRecorder recorder;
    decoder.begin_block(&recorder, &VerifyRecorder::ops());

    std::vector<std::uint8_t> first{0x00, 0x00, 0x51};
    append_raw_string(first, std::string(20, 'a'));
    ASSERT_EQ(decoder.decode(first.data(), first.size() - 10, false), IoErr::None);
    ASSERT_EQ(decoder.decode(first.data() + (first.size() - 10), 10, false), IoErr::None);
    EXPECT_EQ(decoder.scratch_capacity(), 256U);

    // Contiguous 500 B value should hit zero-copy fast path without growing scratch_.
    std::vector<std::uint8_t> second{0x51};
    append_raw_string(second, std::string(500, 'b'));
    {
        fiber::test::ScopedAllocFailure no_throwing_alloc(0);
        fiber::test::ScopedNothrowAllocFailure no_nothrow_alloc(0);
        ASSERT_EQ(decoder.decode(second.data(), second.size(), true), IoErr::None);
    }
    EXPECT_EQ(decoder.scratch_capacity(), 256U);
    EXPECT_EQ(recorder.count, 2U);
    EXPECT_EQ(recorder.last_len, 500U);
}

TEST(Http3QpackDecoderTest, SplitStringReturnsNoMemOnScratchAllocationFailure) {
    if constexpr (!fiber::test::kAllocFailureAvailable) {
        GTEST_SKIP() << "operator new replacement unavailable under sanitizer";
    }

    std::vector<std::uint8_t> bytes{0x00, 0x00, 0x51};
    append_raw_string(bytes, std::string(20, 'z'));

    Http3QpackDecoder decoder;
    ASSERT_TRUE(decoder.init());
    DecodeRecorder recorder;
    decoder.begin_block(&recorder, &DecodeRecorder::ops());

    fiber::test::ScopedNothrowAllocFailure fail_alloc(0);
    EXPECT_EQ(decoder.decode(bytes.data(), bytes.size() - 10, false), IoErr::NoMem);
    EXPECT_EQ(decoder.scratch_capacity(), 0U);
}

TEST(Http3QpackDecoderTest, RetryingDecodeAfterCallbackFailureReturnsInvalid) {
    struct FailingRecorder {
        std::size_t calls = 0;

        static IoErr on_indexed_field(void * /*ctx*/, Http3QpackDecoder::TableEntryView /*entry*/) noexcept {
            return IoErr::None;
        }
        static IoErr on_indexed_name(void * /*ctx*/, Http3QpackDecoder::TableEntryView /*entry*/) noexcept {
            return IoErr::None;
        }
        static IoErr on_name_raw(void *ctx, const std::uint8_t *data, std::size_t len) noexcept {
            auto *self = static_cast<FailingRecorder *>(ctx);
            self->calls++;
            EXPECT_NE(data, nullptr);
            EXPECT_GT(len, 0U);
            return IoErr::Invalid;
        }
        static IoErr on_name_huffman(void * /*ctx*/, const std::uint8_t * /*data*/, std::size_t /*len*/) noexcept {
            return IoErr::Invalid;
        }
        static IoErr on_value_raw(void * /*ctx*/, const std::uint8_t * /*data*/, std::size_t /*len*/) noexcept {
            return IoErr::None;
        }
        static IoErr on_value_huffman(void * /*ctx*/, const std::uint8_t * /*data*/, std::size_t /*len*/) noexcept {
            return IoErr::None;
        }

        static const Http3QpackDecoder::Ops &ops() noexcept {
            static const Http3QpackDecoder::Ops kOps{
                    .on_indexed_field = &FailingRecorder::on_indexed_field,
                    .on_indexed_name = &FailingRecorder::on_indexed_name,
                    .on_name_raw = &FailingRecorder::on_name_raw,
                    .on_name_huffman = &FailingRecorder::on_name_huffman,
                    .on_value_raw = &FailingRecorder::on_value_raw,
                    .on_value_huffman = &FailingRecorder::on_value_huffman,
            };
            return kOps;
        }
    };

    std::vector<std::uint8_t> bytes{0x00, 0x00};
    append_literal_name_header(bytes, "x-bad", false);
    append_raw_string(bytes, "value");

    Http3QpackDecoder decoder;
    ASSERT_TRUE(decoder.init());
    FailingRecorder recorder;
    decoder.begin_block(&recorder, &FailingRecorder::ops());

    EXPECT_EQ(decoder.decode(bytes.data(), bytes.size(), false), IoErr::Invalid);
    EXPECT_EQ(recorder.calls, 1U);
    const std::uint8_t trailing = 0x00;
    EXPECT_EQ(decoder.decode(&trailing, 1, true), IoErr::Invalid);
    EXPECT_EQ(recorder.calls, 1U);
}

TEST(Http3QpackDecoderTest, StaticTableCompileTimeIndexAndPrecomputedFlags) {
    using fiber::http::Http3QpackStaticTable;
    using fiber::http::Http3QpackTableEntryView;

    for (std::uint32_t i = 0; i < Http3QpackStaticTable::kEntryCount; ++i) {
        Http3QpackTableEntryView entry;
        ASSERT_TRUE(Http3QpackStaticTable::get_by_index(i, entry)) << i;
        EXPECT_EQ(entry.name_hash, fiber::http::http_header_name_hash(entry.name)) << i;
        EXPECT_TRUE(entry.valid_value()) << i;
        EXPECT_NE(entry.is_pseudo_header(), entry.valid_regular_name()) << i;

        const auto exact = Http3QpackStaticTable::find(entry.name, entry.name_hash, entry.value);
        EXPECT_EQ(exact.kind, Http3QpackStaticTable::FindKind::EntryMatch) << i;
        EXPECT_EQ(exact.index, i) << i;
        EXPECT_EQ(exact.entry.flags, entry.flags) << i;

        // Non-matching value must return the lowest static index with the same name.
        std::uint32_t first_for_name = i;
        for (std::uint32_t j = 0; j < i; ++j) {
            Http3QpackTableEntryView earlier;
            ASSERT_TRUE(Http3QpackStaticTable::get_by_index(j, earlier));
            if (earlier.name == entry.name) {
                first_for_name = j;
                break;
            }
        }
        const auto name_only =
                Http3QpackStaticTable::find(entry.name, entry.name_hash, "__fiber_nonexistent_static_value__");
        EXPECT_EQ(name_only.kind, Http3QpackStaticTable::FindKind::NameMatch) << i;
        EXPECT_EQ(name_only.index, first_for_name) << i;
    }

    // Explicitly verify non-contiguous repeated names (:status @24..28,63..71 and
    // access-control-allow-headers @33..34,75) plus special content-length flag (@4).
    const auto status_miss =
            Http3QpackStaticTable::find(":status", fiber::http::http_header_name_hash(":status"), "418");
    EXPECT_EQ(status_miss.kind, Http3QpackStaticTable::FindKind::NameMatch);
    EXPECT_EQ(status_miss.index, 24U);
    EXPECT_TRUE(status_miss.entry.is_pseudo_header());

    const auto status_500 =
            Http3QpackStaticTable::find(":status", fiber::http::http_header_name_hash(":status"), "500");
    EXPECT_EQ(status_500.kind, Http3QpackStaticTable::FindKind::EntryMatch);
    EXPECT_EQ(status_500.index, 71U);

    const auto acah_star = Http3QpackStaticTable::find(
            "access-control-allow-headers", fiber::http::http_header_name_hash("access-control-allow-headers"), "*");
    EXPECT_EQ(acah_star.kind, Http3QpackStaticTable::FindKind::EntryMatch);
    EXPECT_EQ(acah_star.index, 75U);
    EXPECT_TRUE(acah_star.entry.is_plain_regular_field());

    const auto acah_miss = Http3QpackStaticTable::find(
            "access-control-allow-headers", fiber::http::http_header_name_hash("access-control-allow-headers"), "x-a");
    EXPECT_EQ(acah_miss.kind, Http3QpackStaticTable::FindKind::NameMatch);
    EXPECT_EQ(acah_miss.index, 33U);

    Http3QpackTableEntryView content_length_entry;
    ASSERT_TRUE(Http3QpackStaticTable::get_by_index(4, content_length_entry));
    EXPECT_EQ(content_length_entry.name, "content-length");
    EXPECT_EQ(content_length_entry.value, "0");
    EXPECT_TRUE(content_length_entry.valid_regular_name());
    EXPECT_TRUE(content_length_entry.valid_value());
    EXPECT_TRUE(content_length_entry.is_content_length());
    EXPECT_FALSE(content_length_entry.is_plain_regular_name());
    EXPECT_FALSE(content_length_entry.is_plain_regular_field());

    // Decoder must forward precomputed static flags through on_indexed_name.
    std::vector<std::uint8_t> bytes{0x00, 0x00, 0x54}; // literal with static name index 4 (content-length)
    append_raw_string(bytes, "42");
    DecodeRecorder recorder;
    decode_all(bytes, recorder);
    ASSERT_EQ(recorder.fields.size(), 1U);
    EXPECT_EQ(recorder.fields[0], "content-length=42");
    EXPECT_NE(recorder.last_indexed_name_flags & Http3QpackTableEntryView::kFlagIsContentLength, 0U);
}
