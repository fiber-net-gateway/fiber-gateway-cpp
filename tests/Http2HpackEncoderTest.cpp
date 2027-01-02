#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <fiber/common/mem/IoBuf.h>
#include <fiber/http/Http2HpackDecoder.h>
#include <fiber/http/Http2HpackEncoder.h>
#include <fiber/http/HttpHeaderHash.h>
#include "LoopTestSupport.h"
#include "http/Http2HpackEncoderIoBufWriter.h"
#include "http/Huffman.h"

namespace {

using fiber::common::IoErr;
using fiber::http::Http2HpackDecoder;
using fiber::http::Http2HpackEncoder;
using fiber::http::Http2HpackEncoderIoBufWriter;
using fiber::mem::IoBufChain;
using fiber::mem::IoBufNodePool;

std::vector<std::uint8_t> chain_to_bytes(IoBufChain chain) {
    std::vector<std::uint8_t> out;
    out.reserve(chain.readable_bytes());
    while (auto *front = chain.front()) {
        if (front->readable() == 0) {
            chain.drop_empty_front();
            continue;
        }
        const std::uint8_t *data = front->readable_data();
        out.insert(out.end(), data, data + front->readable());
        chain.consume_and_compact(front->readable());
    }
    return out;
}

struct FixedEncoderOutput {
    static IoErr acquire(void *ctx, std::size_t min_bytes, std::uint8_t *&dst, std::size_t &len) noexcept {
        auto *self = static_cast<FixedEncoderOutput *>(ctx);
        len = self->bytes.size() - self->used;
        if (len < min_bytes) {
            dst = nullptr;
            len = 0;
            return IoErr::NoMem;
        }
        dst = self->bytes.data() + self->used;
        return IoErr::None;
    }

    static void commit(void *ctx, std::size_t written) noexcept {
        auto *self = static_cast<FixedEncoderOutput *>(ctx);
        self->used += written;
    }

    static const Http2HpackEncoder::OutputOps &ops() noexcept {
        static const Http2HpackEncoder::OutputOps kOps{.acquire = &FixedEncoderOutput::acquire,
                                                       .commit = &FixedEncoderOutput::commit};
        return kOps;
    }

    std::array<std::uint8_t, 64> bytes{};
    std::size_t used = 0;
};

struct DecodeRecorder {
    using DecodeStatus = Http2HpackDecoder::DecodeStatus;

    static DecodeStatus on_indexed_field(void *ctx, const Http2HpackDecoder::TableEntryView &entry) noexcept {
        auto *self = static_cast<DecodeRecorder *>(ctx);
        self->fields.emplace_back(std::string(entry.name) + "=" + std::string(entry.value));
        return DecodeStatus::Ok;
    }

    static DecodeStatus on_indexed_name(void *ctx, const Http2HpackDecoder::TableEntryView &entry) noexcept {
        auto *self = static_cast<DecodeRecorder *>(ctx);
        self->pending_name = std::string(entry.name);
        self->pending_name_hash = entry.name_hash;
        return DecodeStatus::Ok;
    }

    static DecodeStatus on_name_raw(void *ctx, const std::uint8_t *data, std::size_t len) noexcept {
        auto *self = static_cast<DecodeRecorder *>(ctx);
        self->pending_name.assign(reinterpret_cast<const char *>(data), len);
        self->pending_name_hash = fiber::http::http_header_name_hash(self->pending_name);
        return DecodeStatus::Ok;
    }

    static DecodeStatus on_name_huffman(void *ctx, const std::uint8_t *data, std::size_t len) noexcept {
        auto *self = static_cast<DecodeRecorder *>(ctx);
        bool ok = false;
        const std::size_t decoded_len = fiber::http::hpack_huffman_decoded_length(data, len, &ok);
        if (!ok) {
            return DecodeStatus::CompressionError;
        }
        self->pending_name.assign(decoded_len, '\0');
        fiber::http::HpackHuffmanDecodeState state;
        auto result = fiber::http::hpack_huffman_decode_exact(
                state, data, len, reinterpret_cast<std::uint8_t *>(self->pending_name.data()), true);
        if (result.code != fiber::http::HpackHuffmanCode::Ok || result.written != decoded_len) {
            return DecodeStatus::CompressionError;
        }
        self->pending_name_hash = fiber::http::http_header_name_hash(self->pending_name);
        return DecodeStatus::Ok;
    }

    static DecodeStatus on_value_raw(void *ctx, const std::uint8_t *data, std::size_t len,
                                     Http2HpackDecoder::FieldView * /*unused*/) noexcept {
        auto *self = static_cast<DecodeRecorder *>(ctx);
        self->fields.emplace_back(self->pending_name + "=" + std::string(reinterpret_cast<const char *>(data), len));
        self->pending_name.clear();
        self->pending_name_hash = 0;
        self->raw_value_count++;
        return DecodeStatus::Ok;
    }

    static DecodeStatus on_value_huffman(void *ctx, const std::uint8_t *data, std::size_t len,
                                         Http2HpackDecoder::FieldView * /*unused*/) noexcept {
        auto *self = static_cast<DecodeRecorder *>(ctx);
        bool ok = false;
        const std::size_t decoded_len = fiber::http::hpack_huffman_decoded_length(data, len, &ok);
        if (!ok) {
            return DecodeStatus::CompressionError;
        }
        std::string value(decoded_len, '\0');
        fiber::http::HpackHuffmanDecodeState state;
        auto result = fiber::http::hpack_huffman_decode_exact(state, data, len,
                                                              reinterpret_cast<std::uint8_t *>(value.data()), true);
        if (result.code != fiber::http::HpackHuffmanCode::Ok || result.written != decoded_len) {
            return DecodeStatus::CompressionError;
        }
        self->fields.emplace_back(self->pending_name + "=" + value);
        self->pending_name.clear();
        self->pending_name_hash = 0;
        self->huff_value_count++;
        return DecodeStatus::Ok;
    }

    static const Http2HpackDecoder::Ops &ops() noexcept {
        static const Http2HpackDecoder::Ops kOps{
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
    std::size_t raw_value_count = 0;
    std::size_t huff_value_count = 0;
};

TEST(Http2HpackEncoderTest, EncodesStaticExactAsIndexedField) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http2HpackEncoder encoder({});
        Http2HpackEncoderIoBufWriter writer(encoder);
        ASSERT_EQ(writer.begin(), IoErr::None);
        ASSERT_EQ(writer.encode_status(200), IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        EXPECT_EQ(chain_to_bytes(std::move(block)), (std::vector<std::uint8_t>{0x20, 0x88}));
    });
}

TEST(Http2HpackEncoderTest, EncodesCommonPseudoHeadersAsFixedStaticIndexes) {
    Http2HpackEncoder encoder({});
    FixedEncoderOutput output;
    ASSERT_EQ(encoder.begin_block(&output, &FixedEncoderOutput::ops()), IoErr::None);

    ASSERT_EQ(encoder.encode_method(fiber::http::HttpMethod::Get), IoErr::None);
    ASSERT_EQ(encoder.encode_method(fiber::http::HttpMethod::Post), IoErr::None);
    ASSERT_EQ(encoder.encode_scheme("http"), IoErr::None);
    ASSERT_EQ(encoder.encode_scheme("https"), IoErr::None);
    ASSERT_EQ(encoder.encode_authority({}), IoErr::None);
    ASSERT_EQ(encoder.encode_path("/"), IoErr::None);
    ASSERT_EQ(encoder.encode_path("/index.html"), IoErr::None);
    ASSERT_EQ(encoder.encode_status(200), IoErr::None);
    ASSERT_EQ(encoder.encode_status(204), IoErr::None);
    ASSERT_EQ(encoder.encode_status(206), IoErr::None);
    ASSERT_EQ(encoder.encode_status(304), IoErr::None);
    ASSERT_EQ(encoder.encode_status(400), IoErr::None);
    ASSERT_EQ(encoder.encode_status(404), IoErr::None);
    ASSERT_EQ(encoder.encode_status(500), IoErr::None);
    ASSERT_EQ(encoder.finish_block(), IoErr::None);

    const std::vector<std::uint8_t> bytes(output.bytes.begin(), output.bytes.begin() + output.used);
    EXPECT_EQ(bytes, (std::vector<std::uint8_t>{
                             0x20,
                             0x82,
                             0x83,
                             0x86,
                             0x87,
                             0x81,
                             0x84,
                             0x85,
                             0x88,
                             0x89,
                             0x8a,
                             0x8b,
                             0x8c,
                             0x8d,
                             0x8e,
                     }));
}

TEST(Http2HpackEncoderTest, EncodesNonStaticStatusUsingIndexedName) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http2HpackEncoder encoder({.huffman_threshold = 1024});
        Http2HpackEncoderIoBufWriter writer(encoder);
        ASSERT_EQ(writer.begin(), IoErr::None);
        ASSERT_EQ(writer.encode_status(418), IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));
        EXPECT_EQ(bytes, (std::vector<std::uint8_t>{0x20, 0x08, 0x03, '4', '1', '8'}));

        Http2HpackDecoder decoder;
        ASSERT_TRUE(decoder.init());
        DecodeRecorder recorder;
        decoder.begin_block(&recorder, &DecodeRecorder::ops());
        ASSERT_EQ(decoder.decode(bytes.data(), bytes.size(), true), Http2HpackDecoder::DecodeStatus::Ok);
        ASSERT_EQ(recorder.fields.size(), 1U);
        EXPECT_EQ(recorder.fields[0], ":status=418");
    });
}

TEST(Http2HpackEncoderTest, EncodesStaticNameMatchWithoutIndexingAndDecodesBack) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http2HpackEncoder encoder({.huffman_threshold = 1024});
        Http2HpackEncoderIoBufWriter writer(encoder);
        ASSERT_EQ(writer.begin(), IoErr::None);
        ASSERT_EQ(writer.encode_field("content-type", fiber::http::http_header_name_hash("content-type"), "text/plain"),
                  IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));
        ASSERT_FALSE(bytes.empty());
        ASSERT_GE(bytes.size(), 2U);
        EXPECT_EQ(bytes[0], 0x20);
        EXPECT_EQ(bytes[1], 0x0f);

        Http2HpackDecoder decoder;
        ASSERT_TRUE(decoder.init());
        DecodeRecorder recorder;
        decoder.begin_block(&recorder, &DecodeRecorder::ops());
        ASSERT_EQ(decoder.decode(bytes.data(), bytes.size(), true), Http2HpackDecoder::DecodeStatus::Ok);
        ASSERT_EQ(recorder.fields.size(), 1U);
        EXPECT_EQ(recorder.fields[0], "content-type=text/plain");
    });
}

TEST(Http2HpackEncoderTest, RepeatedFieldsNeverUseDynamicIndexes) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http2HpackEncoder encoder({.huffman_threshold = 1024});

        Http2HpackEncoderIoBufWriter first_writer(encoder);
        ASSERT_EQ(first_writer.begin(), IoErr::None);
        ASSERT_EQ(first_writer.encode_field("server", fiber::http::http_header_name_hash("server"), "nginx-1.25.1"),
                  IoErr::None);
        IoBufChain first_block;
        ASSERT_EQ(first_writer.finish(first_block), IoErr::None);
        EXPECT_EQ(chain_to_bytes(std::move(first_block)),
                  (std::vector<std::uint8_t>{0x20, 0x0f, 0x27, 0x0c, 'n', 'g', 'i', 'n', 'x', '-', '1', '.', '2', '5',
                                             '.', '1'}));

        Http2HpackEncoderIoBufWriter second_writer(encoder);
        ASSERT_EQ(second_writer.begin(), IoErr::None);
        ASSERT_EQ(second_writer.encode_field("server", fiber::http::http_header_name_hash("server"), "nginx-1.25.1"),
                  IoErr::None);
        IoBufChain second_block;
        ASSERT_EQ(second_writer.finish(second_block), IoErr::None);
        EXPECT_EQ(chain_to_bytes(std::move(second_block)),
                  (std::vector<std::uint8_t>{0x20, 0x0f, 0x27, 0x0c, 'n', 'g', 'i', 'n', 'x', '-', '1', '.', '2', '5',
                                             '.', '1'}));
    });
}

TEST(Http2HpackEncoderTest, UsesRawOrHuffmanStringEncodingBasedOnThreshold) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http2HpackEncoder raw_encoder({.huffman_threshold = 1024});
        Http2HpackEncoderIoBufWriter raw_writer(raw_encoder);
        ASSERT_EQ(raw_writer.begin(), IoErr::None);
        ASSERT_EQ(raw_writer.encode_field("x-test", fiber::http::http_header_name_hash("x-test"), "abc"), IoErr::None);
        IoBufChain raw_block;
        ASSERT_EQ(raw_writer.finish(raw_block), IoErr::None);
        const std::vector<std::uint8_t> raw_bytes = chain_to_bytes(std::move(raw_block));
        ASSERT_GE(raw_bytes.size(), 3U);
        EXPECT_EQ(raw_bytes[0], 0x20);
        EXPECT_EQ(raw_bytes[1], 0x00);
        EXPECT_EQ(raw_bytes[2] & 0x80U, 0x00U);

        Http2HpackEncoder huffman_encoder({.huffman_threshold = 1});
        Http2HpackEncoderIoBufWriter huffman_writer(huffman_encoder);
        ASSERT_EQ(huffman_writer.begin(), IoErr::None);
        ASSERT_EQ(huffman_writer.encode_field("x-test", fiber::http::http_header_name_hash("x-test"), "abc"),
                  IoErr::None);
        IoBufChain huffman_block;
        ASSERT_EQ(huffman_writer.finish(huffman_block), IoErr::None);
        const std::vector<std::uint8_t> huffman_bytes = chain_to_bytes(std::move(huffman_block));
        ASSERT_GE(huffman_bytes.size(), 3U);
        EXPECT_EQ(huffman_bytes[0], 0x20);
        EXPECT_EQ(huffman_bytes[1], 0x00);
        EXPECT_EQ(huffman_bytes[2] & 0x80U, 0x80U);
    });
}

TEST(Http2HpackEncoderTest, DoesNotHuffmanEncodeValueThatWouldExpand) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        // RFC 7541 §6.2: Huffman must only be used when it shortens the string.
        // "!!!" expands under Huffman (3 -> 4 bytes), so it must be sent raw even
        // though the threshold gate (here 1) would otherwise permit Huffman.

        Http2HpackEncoder encoder({.huffman_threshold = 1});
        Http2HpackEncoderIoBufWriter writer(encoder);
        ASSERT_EQ(writer.begin(), IoErr::None);
        ASSERT_EQ(writer.encode_field("content-type", fiber::http::http_header_name_hash("content-type"), "!!!"),
                  IoErr::None);
        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));

        Http2HpackDecoder decoder;
        ASSERT_TRUE(decoder.init());
        DecodeRecorder recorder;
        decoder.begin_block(&recorder, &DecodeRecorder::ops());
        ASSERT_EQ(decoder.decode(bytes.data(), bytes.size(), true), Http2HpackDecoder::DecodeStatus::Ok);
        ASSERT_EQ(recorder.fields.size(), 1U);
        EXPECT_EQ(recorder.fields[0], "content-type=!!!");
        EXPECT_EQ(recorder.huff_value_count, 0U);
        EXPECT_EQ(recorder.raw_value_count, 1U);
    });
}

TEST(Http2HpackEncoderTest, FillsRemainingTailroomBeforeAllocatingNewNode) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http2HpackEncoder encoder({.huffman_threshold = 1});
        Http2HpackEncoderIoBufWriter writer(encoder, 4);
        ASSERT_EQ(writer.begin(), IoErr::None);
        ASSERT_EQ(writer.encode_field("x-test", fiber::http::http_header_name_hash("x-test"), "abc"), IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        ASSERT_GT(block.size(), 1U);
        ASSERT_NE(block.front(), nullptr);
        EXPECT_EQ(block.front()->writable(), 0U);

        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));
        Http2HpackDecoder decoder;
        ASSERT_TRUE(decoder.init());
        DecodeRecorder recorder;
        decoder.begin_block(&recorder, &DecodeRecorder::ops());
        ASSERT_EQ(decoder.decode(bytes.data(), bytes.size(), true), Http2HpackDecoder::DecodeStatus::Ok);
        ASSERT_EQ(recorder.fields.size(), 1U);
        EXPECT_EQ(recorder.fields[0], "x-test=abc");
    });
}

TEST(Http2HpackEncoderTest, EmitsTableSizeZeroOnEveryBlock) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http2HpackEncoder encoder({});

        Http2HpackEncoderIoBufWriter first_writer(encoder);
        ASSERT_EQ(first_writer.begin(), IoErr::None);
        IoBufChain first_block;
        ASSERT_EQ(first_writer.finish(first_block), IoErr::None);
        const std::vector<std::uint8_t> first_bytes = chain_to_bytes(std::move(first_block));
        EXPECT_EQ(first_bytes, (std::vector<std::uint8_t>{0x20}));

        Http2HpackEncoderIoBufWriter second_writer(encoder);
        ASSERT_EQ(second_writer.begin(), IoErr::None);
        IoBufChain second_block;
        ASSERT_EQ(second_writer.finish(second_block), IoErr::None);
        const std::vector<std::uint8_t> second_bytes = chain_to_bytes(std::move(second_block));
        EXPECT_EQ(second_bytes, (std::vector<std::uint8_t>{0x20}));

        Http2HpackDecoder decoder;
        ASSERT_TRUE(decoder.init());
        DecodeRecorder recorder;
        decoder.begin_block(&recorder, &DecodeRecorder::ops());
        ASSERT_EQ(decoder.decode(first_bytes.data(), first_bytes.size(), true), Http2HpackDecoder::DecodeStatus::Ok);
        decoder.begin_block(&recorder, &DecodeRecorder::ops());
        ASSERT_EQ(decoder.decode(second_bytes.data(), second_bytes.size(), true), Http2HpackDecoder::DecodeStatus::Ok);
    });
}

TEST(Http2HpackEncoderTest, CanceledBlockDoesNotAffectNextBlock) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http2HpackEncoder encoder({});

        Http2HpackEncoderIoBufWriter canceled_writer(encoder);
        ASSERT_EQ(canceled_writer.begin(), IoErr::None);
        canceled_writer.abort();

        Http2HpackEncoderIoBufWriter writer(encoder);
        ASSERT_EQ(writer.begin(), IoErr::None);
        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        EXPECT_EQ(chain_to_bytes(std::move(block)), (std::vector<std::uint8_t>{0x20}));
    });
}

// Set-Cookie must never be comma-merged across field lines (RFC 9110 §5.7);
// these cases pin the HPACK forms a repeated set-cookie response depends on.

TEST(Http2HpackEncoderTest, EncodesSetCookieUsingStaticNameReference) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http2HpackEncoder encoder({.huffman_threshold = 1024});
        Http2HpackEncoderIoBufWriter writer(encoder);
        ASSERT_EQ(writer.begin(), IoErr::None);
        ASSERT_EQ(writer.encode_field("set-cookie", fiber::http::http_header_name_hash("set-cookie"), "a=b"),
                  IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        // set-cookie -> HPACK static index 55; without-indexing literal with a
        // static name reference: 4-bit prefix saturates at 15 (0x0f), then
        // 55-15=40 (0x28), then the raw value length 0x03 (H=0).
        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));
        EXPECT_EQ(bytes, (std::vector<std::uint8_t>{0x20, 0x0f, 0x28, 0x03, 'a', '=', 'b'}));

        Http2HpackDecoder decoder;
        ASSERT_TRUE(decoder.init());
        DecodeRecorder recorder;
        decoder.begin_block(&recorder, &DecodeRecorder::ops());
        ASSERT_EQ(decoder.decode(bytes.data(), bytes.size(), true), Http2HpackDecoder::DecodeStatus::Ok);
        ASSERT_EQ(recorder.fields.size(), 1U);
        EXPECT_EQ(recorder.fields[0], "set-cookie=a=b");
    });
}

TEST(Http2HpackEncoderTest, EncodesEmptySetCookieAsIndexedStaticField) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http2HpackEncoder encoder({.huffman_threshold = 1024});
        Http2HpackEncoderIoBufWriter writer(encoder);
        ASSERT_EQ(writer.begin(), IoErr::None);
        ASSERT_EQ(writer.encode_field("set-cookie", fiber::http::http_header_name_hash("set-cookie"), ""), IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        // RFC 7541 Appendix A gives static entry 55 ("set-cookie") the empty
        // value, so an empty set-cookie is an exact match and indexes directly:
        // 0x80|55 = 0xb7.
        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));
        EXPECT_EQ(bytes, (std::vector<std::uint8_t>{0x20, 0xb7}));

        Http2HpackDecoder decoder;
        ASSERT_TRUE(decoder.init());
        DecodeRecorder recorder;
        decoder.begin_block(&recorder, &DecodeRecorder::ops());
        ASSERT_EQ(decoder.decode(bytes.data(), bytes.size(), true), Http2HpackDecoder::DecodeStatus::Ok);
        ASSERT_EQ(recorder.fields.size(), 1U);
        EXPECT_EQ(recorder.fields[0], "set-cookie=");
    });
}

TEST(Http2HpackEncoderTest, EncodesRepeatedSetCookieAsSeparateFieldLines) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http2HpackEncoder encoder({.huffman_threshold = 1024});
        Http2HpackEncoderIoBufWriter writer(encoder);
        ASSERT_EQ(writer.begin(), IoErr::None);
        ASSERT_EQ(writer.encode_field("set-cookie", fiber::http::http_header_name_hash("set-cookie"),
                                      "a=1; Path=/; HttpOnly"),
                  IoErr::None);
        ASSERT_EQ(writer.encode_field("set-cookie", fiber::http::http_header_name_hash("set-cookie"),
                                      "b=2; Path=/; Secure"),
                  IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        // Two independent field lines, one per cookie; no dynamic-table
        // insertion anywhere, so both blocks and both lines are byte-stable.
        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));
        std::vector<std::uint8_t> expected{0x20};
        expected.push_back(0x0f);
        expected.push_back(0x28);
        expected.push_back(0x15);
        for (const char c: std::string_view{"a=1; Path=/; HttpOnly"}) {
            expected.push_back(static_cast<std::uint8_t>(c));
        }
        expected.push_back(0x0f);
        expected.push_back(0x28);
        expected.push_back(0x13);
        for (const char c: std::string_view{"b=2; Path=/; Secure"}) {
            expected.push_back(static_cast<std::uint8_t>(c));
        }
        EXPECT_EQ(bytes, expected);

        Http2HpackDecoder decoder;
        ASSERT_TRUE(decoder.init());
        DecodeRecorder recorder;
        decoder.begin_block(&recorder, &DecodeRecorder::ops());
        ASSERT_EQ(decoder.decode(bytes.data(), bytes.size(), true), Http2HpackDecoder::DecodeStatus::Ok);
        ASSERT_EQ(recorder.fields.size(), 2U);
        EXPECT_EQ(recorder.fields[0], "set-cookie=a=1; Path=/; HttpOnly");
        EXPECT_EQ(recorder.fields[1], "set-cookie=b=2; Path=/; Secure");
    });
}

TEST(Http2HpackEncoderTest, UnbegunWriterAbortDoesNotCancelSharedEncoderBlock) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        Http2HpackEncoder encoder({});
        Http2HpackEncoderIoBufWriter active_writer(encoder);
        Http2HpackEncoderIoBufWriter idle_writer(encoder);

        ASSERT_EQ(active_writer.begin(), IoErr::None);
        // Aborting an idle writer sharing the encoder must not cancel active_writer's block.
        idle_writer.abort();

        ASSERT_EQ(active_writer.encode_status(200), IoErr::None);
        IoBufChain block;
        ASSERT_EQ(active_writer.finish(block), IoErr::None);
        EXPECT_EQ(chain_to_bytes(std::move(block)), (std::vector<std::uint8_t>{0x20, 0x88}));
    });
}

TEST(Http2HpackEncoderTest, AppendNullNonEmptyFieldReturnsInvalid) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        Http2HpackEncoder encoder({.huffman_threshold = 64});
        Http2HpackEncoderIoBufWriter writer(encoder);
        ASSERT_EQ(writer.begin(), IoErr::None);

        const std::string_view null_non_empty(nullptr, 4);
        EXPECT_EQ(writer.encode_field("x-null", fiber::http::http_header_name_hash("x-null"), null_non_empty),
                  IoErr::Invalid);
        writer.abort();
    });
}

TEST(Http2HpackEncoderTest, BatchesOutputCommitsAcrossHeaderBlock) {
    struct CountingOutput {
        std::array<std::uint8_t, 512> buf{};
        std::size_t used = 0;
        std::size_t acquire_calls = 0;
        std::size_t commit_calls = 0;

        static IoErr acquire(void *ctx, std::size_t min_bytes, std::uint8_t *&dst, std::size_t &len) noexcept {
            auto *self = static_cast<CountingOutput *>(ctx);
            ++self->acquire_calls;
            if (self->buf.size() - self->used < min_bytes) {
                return IoErr::NoMem;
            }
            dst = self->buf.data() + self->used;
            len = self->buf.size() - self->used;
            return IoErr::None;
        }

        static void commit(void *ctx, std::size_t written) noexcept {
            auto *self = static_cast<CountingOutput *>(ctx);
            ++self->commit_calls;
            self->used += written;
        }

        static const Http2HpackEncoder::OutputOps &ops() noexcept {
            static const Http2HpackEncoder::OutputOps kOps{.acquire = &CountingOutput::acquire,
                                                           .commit = &CountingOutput::commit};
            return kOps;
        }
    };

    Http2HpackEncoder encoder({.huffman_threshold = 8});
    CountingOutput out;
    ASSERT_EQ(encoder.begin_block(&out, &CountingOutput::ops()), IoErr::None);
    ASSERT_EQ(encoder.encode_status(200), IoErr::None);
    ASSERT_EQ(encoder.encode_field("content-type", fiber::http::http_header_name_hash("content-type"),
                                   "application/json"),
              IoErr::None);
    ASSERT_EQ(encoder.encode_field("x-request-id", fiber::http::http_header_name_hash("x-request-id"),
                                   "req-1234567890-abcdef"),
              IoErr::None);
    ASSERT_EQ(encoder.encode_field("cache-control", fiber::http::http_header_name_hash("cache-control"), "no-cache"),
              IoErr::None);
    // Nothing committed yet until finish_block() flushes the buffer once.
    EXPECT_EQ(out.commit_calls, 0U);
    ASSERT_EQ(encoder.finish_block(), IoErr::None);
    EXPECT_EQ(out.acquire_calls, 1U);
    EXPECT_EQ(out.commit_calls, 1U);
    EXPECT_GT(out.used, 0U);

    Http2HpackDecoder decoder;
    ASSERT_TRUE(decoder.init());
    DecodeRecorder recorder;
    decoder.begin_block(&recorder, &DecodeRecorder::ops());
    ASSERT_EQ(decoder.decode(out.buf.data(), out.used, true), Http2HpackDecoder::DecodeStatus::Ok);
    ASSERT_EQ(recorder.fields.size(), 4U);
    EXPECT_EQ(recorder.fields[0], ":status=200");
    EXPECT_EQ(recorder.fields[1], "content-type=application/json");
    EXPECT_EQ(recorder.fields[2], "x-request-id=req-1234567890-abcdef");
    EXPECT_EQ(recorder.fields[3], "cache-control=no-cache");
}

} // namespace
