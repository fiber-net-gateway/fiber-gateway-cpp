#include <gtest/gtest.h>

#include <cstdint>
#include <deque>
#include <string>
#include <string_view>
#include <vector>

#include <fiber/common/IoError.h>
#include <fiber/http/Http2HpackDecoder.h>
#include <fiber/http/HttpHeaderHash.h>
#include "http/Huffman.h"

namespace {

struct DecodedEvent {
    enum class Kind : std::uint8_t {
        IndexedField,
        IndexedName,
        NameRaw,
        NameHuffman,
        ValueRaw,
        ValueHuffman,
    };

    Kind kind = Kind::IndexedField;
    std::string name;
    std::string value;
    std::uint64_t name_hash = 0;
    fiber::http::Http2HpackEntryStorage storage = fiber::http::Http2HpackEntryStorage::Dynamic;
};

using DecodeStatus = fiber::http::Http2HpackDecoder::DecodeStatus;

struct DecoderRecorder {
    static DecodeStatus on_indexed_field(void *ctx,
                                         const fiber::http::Http2HpackDecoder::TableEntryView &entry) noexcept {
        auto *self = static_cast<DecoderRecorder *>(ctx);
        self->events.push_back({DecodedEvent::Kind::IndexedField, std::string(entry.name), std::string(entry.value),
                                entry.name_hash, entry.storage});
        return DecodeStatus::Ok;
    }

    static DecodeStatus on_indexed_name(void *ctx,
                                        const fiber::http::Http2HpackDecoder::TableEntryView &entry) noexcept {
        auto *self = static_cast<DecoderRecorder *>(ctx);
        self->names.emplace_back(entry.name);
        self->pending_name = self->names.back();
        self->pending_name_hash = entry.name_hash;
        self->events.push_back(
                {DecodedEvent::Kind::IndexedName, std::string(entry.name), {}, entry.name_hash, entry.storage});
        return DecodeStatus::Ok;
    }

    static DecodeStatus on_name_raw(void *ctx, const std::uint8_t *data, std::size_t len) noexcept {
        auto *self = static_cast<DecoderRecorder *>(ctx);
        self->names.emplace_back(reinterpret_cast<const char *>(data), len);
        self->pending_name = self->names.back();
        self->pending_name_hash = fiber::http::http_header_name_hash(self->pending_name);
        self->events.push_back(
                {DecodedEvent::Kind::NameRaw, std::string(self->pending_name), {}, self->pending_name_hash});
        return DecodeStatus::Ok;
    }

    static DecodeStatus on_name_huffman(void *ctx, const std::uint8_t *data, std::size_t len) noexcept {
        auto *self = static_cast<DecoderRecorder *>(ctx);
        bool ok = false;
        const std::size_t decoded_len = fiber::http::hpack_huffman_decoded_length(data, len, &ok);
        if (!ok) {
            return DecodeStatus::CompressionError;
        }

        self->names.emplace_back(decoded_len, '\0');
        fiber::http::HpackHuffmanDecodeState state;
        fiber::http::HpackHuffmanDecodeResult result = fiber::http::hpack_huffman_decode(
                state, data, len, reinterpret_cast<std::uint8_t *>(self->names.back().data()), decoded_len, true);
        if (result.code != fiber::http::HpackHuffmanCode::Ok || result.written != decoded_len) {
            return DecodeStatus::CompressionError;
        }

        self->pending_name = self->names.back();
        self->pending_name_hash = fiber::http::http_header_name_hash(self->pending_name);
        self->events.push_back(
                {DecodedEvent::Kind::NameHuffman, std::string(self->pending_name), {}, self->pending_name_hash});
        return DecodeStatus::Ok;
    }

    static DecodeStatus on_value_raw(void *ctx, const std::uint8_t *data, std::size_t len,
                                     fiber::http::Http2HpackDecoder::FieldView *out) noexcept {
        auto *self = static_cast<DecoderRecorder *>(ctx);
        self->values.emplace_back(reinterpret_cast<const char *>(data), len);
        std::string_view value = self->values.back();
        if (out != nullptr) {
            out->name = self->pending_name;
            out->name_hash = self->pending_name_hash;
            out->value = value;
        }
        self->events.push_back({DecodedEvent::Kind::ValueRaw, {}, std::string(value), 0});
        return DecodeStatus::Ok;
    }

    static DecodeStatus on_value_huffman(void *ctx, const std::uint8_t *data, std::size_t len,
                                         fiber::http::Http2HpackDecoder::FieldView *out) noexcept {
        auto *self = static_cast<DecoderRecorder *>(ctx);
        bool ok = false;
        const std::size_t decoded_len = fiber::http::hpack_huffman_decoded_length(data, len, &ok);
        if (!ok) {
            return DecodeStatus::CompressionError;
        }

        self->values.emplace_back(decoded_len, '\0');
        fiber::http::HpackHuffmanDecodeState state;
        fiber::http::HpackHuffmanDecodeResult result = fiber::http::hpack_huffman_decode(
                state, data, len, reinterpret_cast<std::uint8_t *>(self->values.back().data()), decoded_len, true);
        if (result.code != fiber::http::HpackHuffmanCode::Ok || result.written != decoded_len) {
            return DecodeStatus::CompressionError;
        }

        std::string_view value = self->values.back();
        if (out != nullptr) {
            out->name = self->pending_name;
            out->name_hash = self->pending_name_hash;
            out->value = value;
        }
        self->events.push_back({DecodedEvent::Kind::ValueHuffman, {}, std::string(value), 0});
        return DecodeStatus::Ok;
    }

    static const fiber::http::Http2HpackDecoder::Ops &ops() noexcept {
        static const fiber::http::Http2HpackDecoder::Ops kOps{
                .on_indexed_field = &DecoderRecorder::on_indexed_field,
                .on_indexed_name = &DecoderRecorder::on_indexed_name,
                .on_name_raw = &DecoderRecorder::on_name_raw,
                .on_name_huffman = &DecoderRecorder::on_name_huffman,
                .on_value_raw = &DecoderRecorder::on_value_raw,
                .on_value_huffman = &DecoderRecorder::on_value_huffman,
        };
        return kOps;
    }

    std::vector<DecodedEvent> events;
    std::deque<std::string> names;
    std::deque<std::string> values;
    std::string_view pending_name;
    std::uint64_t pending_name_hash = 0;
};

} // namespace

TEST(Http2HpackDecoderTest, DecodesIndexedFieldFromStaticTable) {
    fiber::http::Http2HpackDecoder decoder;
    ASSERT_TRUE(decoder.init());

    DecoderRecorder recorder;
    decoder.begin_block(&recorder, &DecoderRecorder::ops());

    const std::uint8_t block[] = {0x82};
    EXPECT_EQ(decoder.decode(block, sizeof(block), true), DecodeStatus::Ok);
    ASSERT_EQ(recorder.events.size(), 1U);
    EXPECT_EQ(recorder.events[0].kind, DecodedEvent::Kind::IndexedField);
    EXPECT_EQ(recorder.events[0].name, ":method");
    EXPECT_EQ(recorder.events[0].value, "GET");
    EXPECT_EQ(recorder.events[0].storage, fiber::http::Http2HpackEntryStorage::Static);
}

TEST(Http2HpackDecoderTest, DecodesLiteralFieldAcrossFragmentsAndReusesDynamicTableEntry) {
    fiber::http::Http2HpackDecoder decoder;
    ASSERT_TRUE(decoder.init());

    DecoderRecorder recorder;
    decoder.begin_block(&recorder, &DecoderRecorder::ops());

    const std::uint8_t literal_block[] = {0x40, 0x03, 'f', 'o', 'o', 0x03, 'b', 'a', 'r'};
    EXPECT_EQ(decoder.decode(literal_block, 2, false), DecodeStatus::Ok);
    EXPECT_TRUE(recorder.events.empty());
    EXPECT_EQ(decoder.decode(literal_block + 2, 3, false), DecodeStatus::Ok);
    ASSERT_EQ(recorder.events.size(), 1U);
    EXPECT_EQ(recorder.events[0].kind, DecodedEvent::Kind::NameRaw);
    EXPECT_EQ(recorder.events[0].name, "foo");
    EXPECT_EQ(decoder.decode(literal_block + 5, sizeof(literal_block) - 5, true), DecodeStatus::Ok);

    ASSERT_EQ(recorder.events.size(), 2U);
    EXPECT_EQ(recorder.events[1].kind, DecodedEvent::Kind::ValueRaw);
    EXPECT_EQ(recorder.events[1].value, "bar");

    recorder.events.clear();
    decoder.begin_block(&recorder, &DecoderRecorder::ops());
    const std::uint8_t indexed_block[] = {0xbe};
    EXPECT_EQ(decoder.decode(indexed_block, sizeof(indexed_block), true), DecodeStatus::Ok);
    ASSERT_EQ(recorder.events.size(), 1U);
    EXPECT_EQ(recorder.events[0].kind, DecodedEvent::Kind::IndexedField);
    EXPECT_EQ(recorder.events[0].name, "foo");
    EXPECT_EQ(recorder.events[0].value, "bar");
    EXPECT_EQ(recorder.events[0].storage, fiber::http::Http2HpackEntryStorage::Dynamic);
}

TEST(Http2HpackDecoderTest, ReportsStorageForIndexedNames) {
    fiber::http::Http2HpackDecoder decoder;
    ASSERT_TRUE(decoder.init());

    DecoderRecorder recorder;
    decoder.begin_block(&recorder, &DecoderRecorder::ops());
    const std::uint8_t static_name_block[] = {0x02, 0x03, 'P', 'U', 'T'};
    ASSERT_EQ(decoder.decode(static_name_block, sizeof(static_name_block), true), DecodeStatus::Ok);
    ASSERT_EQ(recorder.events.size(), 2U);
    EXPECT_EQ(recorder.events[0].kind, DecodedEvent::Kind::IndexedName);
    EXPECT_EQ(recorder.events[0].name, ":method");
    EXPECT_EQ(recorder.events[0].storage, fiber::http::Http2HpackEntryStorage::Static);

    recorder.events.clear();
    decoder.begin_block(&recorder, &DecoderRecorder::ops());
    const std::uint8_t inserted_field[] = {0x40, 0x03, 'f', 'o', 'o', 0x03, 'b', 'a', 'r'};
    ASSERT_EQ(decoder.decode(inserted_field, sizeof(inserted_field), true), DecodeStatus::Ok);

    recorder.events.clear();
    decoder.begin_block(&recorder, &DecoderRecorder::ops());
    const std::uint8_t dynamic_name_block[] = {0x0f, 0x2f, 0x01, 'x'};
    ASSERT_EQ(decoder.decode(dynamic_name_block, sizeof(dynamic_name_block), true), DecodeStatus::Ok);
    ASSERT_EQ(recorder.events.size(), 2U);
    EXPECT_EQ(recorder.events[0].kind, DecodedEvent::Kind::IndexedName);
    EXPECT_EQ(recorder.events[0].name, "foo");
    EXPECT_EQ(recorder.events[0].storage, fiber::http::Http2HpackEntryStorage::Dynamic);
}

TEST(Http2HpackDecoderTest, DecodesHuffmanLiteralFieldViaOwnerCallbacks) {
    fiber::http::Http2HpackDecoder decoder;
    ASSERT_TRUE(decoder.init());

    const std::string name = "foo";
    const std::string value = "bar";
    const std::size_t encoded_name_len =
            fiber::http::hpack_huffman_encoded_length(reinterpret_cast<const std::uint8_t *>(name.data()), name.size());
    const std::size_t encoded_value_len = fiber::http::hpack_huffman_encoded_length(
            reinterpret_cast<const std::uint8_t *>(value.data()), value.size());
    std::vector<std::uint8_t> encoded_name(encoded_name_len);
    std::vector<std::uint8_t> encoded_value(encoded_value_len);
    fiber::http::HpackHuffmanEncodeResult name_result = fiber::http::hpack_huffman_encode(
            reinterpret_cast<const std::uint8_t *>(name.data()), name.size(), encoded_name.data(), encoded_name.size());
    fiber::http::HpackHuffmanEncodeResult value_result =
            fiber::http::hpack_huffman_encode(reinterpret_cast<const std::uint8_t *>(value.data()), value.size(),
                                              encoded_value.data(), encoded_value.size());
    ASSERT_EQ(name_result.code, fiber::http::HpackHuffmanCode::Ok);
    ASSERT_EQ(value_result.code, fiber::http::HpackHuffmanCode::Ok);

    std::vector<std::uint8_t> block;
    block.push_back(0x40);
    block.push_back(static_cast<std::uint8_t>(0x80U | encoded_name.size()));
    block.insert(block.end(), encoded_name.begin(), encoded_name.end());
    block.push_back(static_cast<std::uint8_t>(0x80U | encoded_value.size()));
    block.insert(block.end(), encoded_value.begin(), encoded_value.end());

    DecoderRecorder recorder;
    decoder.begin_block(&recorder, &DecoderRecorder::ops());
    EXPECT_EQ(decoder.decode(block.data(), block.size(), true), DecodeStatus::Ok);

    ASSERT_EQ(recorder.events.size(), 2U);
    EXPECT_EQ(recorder.events[0].kind, DecodedEvent::Kind::NameHuffman);
    EXPECT_EQ(recorder.events[0].name, "foo");
    EXPECT_EQ(recorder.events[1].kind, DecodedEvent::Kind::ValueHuffman);
    EXPECT_EQ(recorder.events[1].value, "bar");
}

TEST(Http2HpackDecoderTest, RejectsLiteralStringLongerThanConfiguredLimit) {
    fiber::http::Http2HpackDecoder decoder;
    ASSERT_TRUE(decoder.init(4096U, 2U));

    DecoderRecorder recorder;
    decoder.begin_block(&recorder, &DecoderRecorder::ops());

    const std::uint8_t block[] = {0x40, 0x03, 'f', 'o', 'o', 0x01, 'x'};
    EXPECT_EQ(decoder.decode(block, sizeof(block), true), DecodeStatus::LimitExceeded);
}

TEST(Http2HpackDecoderTest, RejectsIndexedNameLongerThanConfiguredLimit) {
    fiber::http::Http2HpackDecoder decoder;
    ASSERT_TRUE(decoder.init(4096U, 2U));

    DecoderRecorder recorder;
    decoder.begin_block(&recorder, &DecoderRecorder::ops());

    const std::uint8_t block[] = {0x01, 0x01, 'x'};
    EXPECT_EQ(decoder.decode(block, sizeof(block), true), DecodeStatus::LimitExceeded);
}

TEST(Http2HpackDecoderTest, RejectsFifthIntegerContinuationByte) {
    fiber::http::Http2HpackDecoder decoder;
    ASSERT_TRUE(decoder.init());

    DecoderRecorder recorder;
    decoder.begin_block(&recorder, &DecoderRecorder::ops());

    // A saturated table-size prefix enters integer continuation parsing.
    // Five zero-payload continuations would advance the shift to 35 before
    // the terminator, causing UB without the continuation-length guard.
    const std::uint8_t block[] = {0x3f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00};
    EXPECT_EQ(decoder.decode(block, sizeof(block), true), DecodeStatus::CompressionError);
}

TEST(Http2HpackDecoderTest, RejectsFifthIntegerContinuationByteAcrossCalls) {
    fiber::http::Http2HpackDecoder decoder;
    ASSERT_TRUE(decoder.init());

    DecoderRecorder recorder;
    decoder.begin_block(&recorder, &DecoderRecorder::ops());

    const std::uint8_t prefix[] = {0x3f, 0x80, 0x80, 0x80, 0x80};
    EXPECT_EQ(decoder.decode(prefix, sizeof(prefix), false), DecodeStatus::Ok);
    const std::uint8_t fifth[] = {0x80};
    EXPECT_EQ(decoder.decode(fifth, sizeof(fifth), false), DecodeStatus::CompressionError);
}

TEST(Http2HpackDecoderTest, AcceptsIntegerTerminatedInFourthContinuationByte) {
    fiber::http::Http2HpackDecoder decoder;
    ASSERT_TRUE(decoder.init());

    DecoderRecorder recorder;
    decoder.begin_block(&recorder, &DecoderRecorder::ops());

    // The same table size (31) fits within the supported continuation length.
    const std::uint8_t block[] = {0x3f, 0x80, 0x80, 0x80, 0x00};
    EXPECT_EQ(decoder.decode(block, sizeof(block), true), DecodeStatus::Ok);
}

TEST(Http2HpackDecoderTest, ClearsSinkAfterEndBlockAndFatalError) {
    fiber::http::Http2HpackDecoder decoder;
    ASSERT_TRUE(decoder.init());

    DecoderRecorder recorder;
    decoder.begin_block(&recorder, &DecoderRecorder::ops());
    const std::uint8_t valid_block[] = {0x82};
    ASSERT_EQ(decoder.decode(valid_block, sizeof(valid_block), true), DecodeStatus::Ok);
    EXPECT_TRUE(decoder.block_complete());
    ASSERT_EQ(recorder.events.size(), 1U);

    // Subsequent decode without begin_block must fail without touching the old sink.
    EXPECT_EQ(decoder.decode(valid_block, sizeof(valid_block), true), DecodeStatus::CompressionError);
    EXPECT_EQ(recorder.events.size(), 1U);

    // Fatal error also clears the sink.
    decoder.begin_block(&recorder, &DecoderRecorder::ops());
    const std::uint8_t invalid_index[] = {0x80};
    EXPECT_EQ(decoder.decode(invalid_index, sizeof(invalid_index), false), DecodeStatus::CompressionError);
    EXPECT_EQ(decoder.decode(valid_block, sizeof(valid_block), true), DecodeStatus::CompressionError);
    EXPECT_EQ(recorder.events.size(), 1U);
}

TEST(Http2HpackDecoderTest, ReleaseResetsMaxDynamicTableSize) {
    fiber::http::Http2HpackDecoder decoder;
    ASSERT_TRUE(decoder.init(2048U));
    EXPECT_EQ(decoder.max_dynamic_table_size(), 2048U);

    decoder.release();
    EXPECT_EQ(decoder.max_dynamic_table_size(), 0U);
}

TEST(Http2HpackDecoderTest, ContiguousLiteralSkipsScratchAndOversizedScratchShrinks) {
    fiber::http::Http2HpackDecoder decoder;
    ASSERT_TRUE(decoder.init(4096U, 16384U));
    EXPECT_FALSE(decoder.dynamic_table_allocated());
    EXPECT_EQ(decoder.scratch_capacity(), 0U);

    DecoderRecorder recorder;
    decoder.begin_block(&recorder, &DecoderRecorder::ops());
    const std::uint8_t contiguous[] = {0x00, 0x03, 'f', 'o', 'o', 0x03, 'b', 'a', 'r'};
    ASSERT_EQ(decoder.decode(contiguous, sizeof(contiguous), true), DecodeStatus::Ok);
    EXPECT_EQ(decoder.scratch_capacity(), 0U);
    EXPECT_FALSE(decoder.dynamic_table_allocated());
    ASSERT_EQ(recorder.events.size(), 2U);
    EXPECT_EQ(recorder.events[0].name, "foo");
    EXPECT_EQ(recorder.events[1].value, "bar");

    // Fragmented small string allocates initial scratch (<= 4096) and retains it.
    recorder.events.clear();
    decoder.begin_block(&recorder, &DecoderRecorder::ops());
    ASSERT_EQ(decoder.decode(contiguous, 3, false), DecodeStatus::Ok);
    ASSERT_EQ(decoder.decode(contiguous + 3, sizeof(contiguous) - 3, true), DecodeStatus::Ok);
    EXPECT_GT(decoder.scratch_capacity(), 0U);
    EXPECT_LE(decoder.scratch_capacity(), 4096U);

    // Fragmented large string (> 4096) grows scratch and releases it at block end.
    recorder.events.clear();
    std::vector<std::uint8_t> large_block;
    large_block.push_back(0x00);
    large_block.push_back(0x01);
    large_block.push_back('x');
    // 5000 = 127 + 4873; 4873 = 0x1309 -> 0x09 | 0x80 = 0x89, 0x26
    large_block.push_back(0x7f);
    large_block.push_back(0x89);
    large_block.push_back(0x26);
    large_block.insert(large_block.end(), 5000U, static_cast<std::uint8_t>('a'));

    decoder.begin_block(&recorder, &DecoderRecorder::ops());
    ASSERT_EQ(decoder.decode(large_block.data(), 100U, false), DecodeStatus::Ok);
    EXPECT_GE(decoder.scratch_capacity(), 5000U);
    ASSERT_EQ(decoder.decode(large_block.data() + 100U, large_block.size() - 100U, true), DecodeStatus::Ok);
    EXPECT_EQ(decoder.scratch_capacity(), 0U);
    ASSERT_EQ(recorder.events.size(), 2U);
    EXPECT_EQ(recorder.events[1].value.size(), 5000U);
}
