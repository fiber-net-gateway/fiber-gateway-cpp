#include <gtest/gtest.h>
#include <string>
#include <utility>
#include <vector>
#include "http/Http2HpackDiscardSink.h"
#include "http/Huffman.h"

namespace {
using namespace fiber;
using DecodeStatus = http::Http2HpackDecoder::DecodeStatus;

DecodeStatus decode(http::Http2HpackDecoder &decoder, std::string_view block) {
    return decoder.decode(reinterpret_cast<const std::uint8_t *>(block.data()), block.size(), true);
}
} // namespace

TEST(Http2HpackDiscardSinkTest, DiscardedLiteralIsAvailableToNextHeaderBlock) {
    http::Http2HpackDecoder decoder;
    ASSERT_TRUE(decoder.init());
    http::Http2HpackDiscardSink sink(65536);
    decoder.begin_block(&sink, &fiber::http::Http2HpackDiscardSink::ops());
    const std::string literal = std::string("\x40\x06x-test\x05value", 14);
    for (std::size_t i = 0; i < literal.size(); ++i) {
        ASSERT_EQ(
                decoder.decode(reinterpret_cast<const std::uint8_t *>(literal.data() + i), 1, i + 1 == literal.size()),
                DecodeStatus::Ok);
    }
    sink.finish_block();
    auto ops = fiber::http::Http2HpackDiscardSink::ops();
    ops.on_indexed_field = [](void *, const http::Http2HpackDecoder::TableEntryView &field) noexcept {
        EXPECT_EQ(field.name, "x-test");
        EXPECT_EQ(field.value, "value");
        return DecodeStatus::Ok;
    };
    decoder.begin_block(&sink, &ops);
    EXPECT_EQ(decode(decoder, "\xbe"), DecodeStatus::Ok);
}

TEST(Http2HpackDiscardSinkTest, IndexedNameAndHuffmanValueUpdateDynamicTable) {
    http::Http2HpackDecoder decoder;
    ASSERT_TRUE(decoder.init());
    http::Http2HpackDiscardSink sink(65536);
    decoder.begin_block(&sink, &fiber::http::Http2HpackDiscardSink::ops());
    // RFC HPACK example: :authority: www.example.com, Huffman encoded.
    const unsigned char bytes[]{0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff};
    ASSERT_EQ(decoder.decode(bytes, sizeof(bytes), true), DecodeStatus::Ok);
    auto ops = fiber::http::Http2HpackDiscardSink::ops();
    ops.on_indexed_field = [](void *, const http::Http2HpackDecoder::TableEntryView &field) noexcept {
        EXPECT_EQ(field.name, ":authority");
        EXPECT_EQ(field.value, "www.example.com");
        return DecodeStatus::Ok;
    };
    decoder.begin_block(&sink, &ops);
    EXPECT_EQ(decode(decoder, "\xbe"), DecodeStatus::Ok);
}

// An empty value is legal HPACK and reaches the sink with a zero-length
// string. The buffer it materializes into must still be backed: the decoder
// indexes the field from the FieldView the sink fills in.
TEST(Http2HpackDiscardSinkTest, EmptyNameAndValueAreIndexedWithoutCrashing) {
    http::Http2HpackDecoder decoder;
    ASSERT_TRUE(decoder.init());
    http::Http2HpackDiscardSink sink(65536);
    decoder.begin_block(&sink, &fiber::http::Http2HpackDiscardSink::ops());
    // Literal with incremental indexing: ("x-empty", "") then ("", "v").
    ASSERT_EQ(decode(decoder, std::string("\x40\x07x-empty\x00\x40\x00\x01v", 14)), DecodeStatus::Ok);
    sink.finish_block();

    struct Seen {
        std::vector<std::pair<std::string, std::string>> fields;
    } seen;
    auto ops = fiber::http::Http2HpackDiscardSink::ops();
    ops.on_indexed_field = [](void *ctx, const http::Http2HpackDecoder::TableEntryView &field) noexcept {
        static_cast<Seen *>(ctx)->fields.emplace_back(field.name, field.value);
        return DecodeStatus::Ok;
    };
    // Newest entry is index 62, so ("", "v") comes back before ("x-empty", "").
    decoder.begin_block(&seen, &ops);
    EXPECT_EQ(decode(decoder, "\xbe\xbf"), DecodeStatus::Ok);
    ASSERT_EQ(seen.fields.size(), 2U);
    EXPECT_EQ(seen.fields[0], std::make_pair(std::string(""), std::string("v")));
    EXPECT_EQ(seen.fields[1], std::make_pair(std::string("x-empty"), std::string("")));
}

TEST(Http2HpackDiscardSinkTest, RejectsInvalidHuffmanAndDecodedSizeLimit) {
    http::Http2HpackDecoder decoder;
    ASSERT_TRUE(decoder.init());
    http::Http2HpackDiscardSink sink(4);
    decoder.begin_block(&sink, &fiber::http::Http2HpackDiscardSink::ops());
    const unsigned char invalid[]{0x00, 0x01, 'a', 0x81, 0xff};
    EXPECT_EQ(decoder.decode(invalid, sizeof(invalid), true), DecodeStatus::CompressionError);
    decoder.begin_block(&sink, &fiber::http::Http2HpackDiscardSink::ops());
    EXPECT_EQ(decode(decoder, std::string("\x00\x05hello\x00", 8)), DecodeStatus::LimitExceeded);
}

TEST(Http2HpackDiscardSinkTest, StaticNameAndNonIndexedLiteralsAvoidAllocations) {
    http::Http2HpackDecoder decoder;
    ASSERT_TRUE(decoder.init());
    http::Http2HpackDiscardSink sink(65536);

    // Without indexing: static name (:authority, index 1) + Huffman value ("www.example.com").
    decoder.begin_block(&sink, &fiber::http::Http2HpackDiscardSink::ops());
    const unsigned char non_indexed[]{0x01, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2,
                                      0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff};
    ASSERT_EQ(decoder.decode(non_indexed, sizeof(non_indexed), true), DecodeStatus::Ok);
    EXPECT_EQ(sink.name_buffer_capacity(), 0U);
    EXPECT_EQ(sink.value_buffer_capacity(), 0U);

    // With incremental indexing: static name (:authority) + raw value -> still zero IoBuf allocations.
    decoder.begin_block(&sink, &fiber::http::Http2HpackDiscardSink::ops());
    ASSERT_EQ(decode(decoder, std::string("\x41\x04host", 6)), DecodeStatus::Ok);
    EXPECT_EQ(sink.name_buffer_capacity(), 0U);
    EXPECT_EQ(sink.value_buffer_capacity(), 0U);

    auto ops = fiber::http::Http2HpackDiscardSink::ops();
    ops.on_indexed_field = [](void *, const http::Http2HpackDecoder::TableEntryView &field) noexcept {
        EXPECT_EQ(field.name, ":authority");
        EXPECT_EQ(field.value, "host");
        return DecodeStatus::Ok;
    };
    decoder.begin_block(&sink, &ops);
    EXPECT_EQ(decode(decoder, "\xbe"), DecodeStatus::Ok);
}

TEST(Http2HpackDiscardSinkTest, DynamicIndexedNameSurvivesSelfEviction) {
    http::Http2HpackDecoder decoder;
    // Small table so inserting the second entry evicts the first one whose name it references.
    ASSERT_TRUE(decoder.init(64));
    http::Http2HpackDiscardSink sink(65536);

    decoder.begin_block(&sink, &fiber::http::Http2HpackDiscardSink::ops());
    ASSERT_EQ(decode(decoder, std::string("\x40\x06"
                                          "x-name"
                                          "\x05"
                                          "first",
                                          14)),
              DecodeStatus::Ok);
    // Incremental indexing referencing dynamic index 62 (6-bit prefix 62 = 0x7e).
    decoder.begin_block(&sink, &fiber::http::Http2HpackDiscardSink::ops());
    ASSERT_EQ(decode(decoder, std::string("\x7e\x14"
                                          "01234567890123456789",
                                          22)),
              DecodeStatus::Ok);

    auto ops = fiber::http::Http2HpackDiscardSink::ops();
    ops.on_indexed_field = [](void *, const http::Http2HpackDecoder::TableEntryView &field) noexcept {
        EXPECT_EQ(field.name, "x-name");
        EXPECT_EQ(field.value, "01234567890123456789");
        return DecodeStatus::Ok;
    };
    decoder.begin_block(&sink, &ops);
    EXPECT_EQ(decode(decoder, "\xbe"), DecodeStatus::Ok);
}
