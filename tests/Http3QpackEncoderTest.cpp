#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <fiber/common/IoError.h>
#include <fiber/common/mem/IoBuf.h>
#include <fiber/http/Http3Protocol.h>
#include <fiber/http/Http3QpackDecoder.h>
#include <fiber/http/Http3QpackEncoder.h>
#include <fiber/http/HttpHeaderHash.h>
#include <fiber/quic/QuicCursor.h>
#include "LoopTestSupport.h"
#include "http/Http3QpackEncoderIoBufWriter.h"
#include "http/Huffman.h"
#include "quic/QuicTransportCodec.h"

namespace {

using fiber::common::IoErr;
using fiber::http::Http3QpackDecoder;
using fiber::http::Http3QpackEncoder;
using fiber::http::Http3QpackEncoderIoBufWriter;
using fiber::http::HttpMethod;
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
        self->raw_value_count++;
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
        self->huff_value_count++;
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
    std::size_t raw_value_count = 0;
    std::size_t huff_value_count = 0;
};

void decode_all(const std::vector<std::uint8_t> &bytes, DecodeRecorder &recorder) {
    Http3QpackDecoder decoder;
    ASSERT_TRUE(decoder.init());
    decoder.begin_block(&recorder, &DecodeRecorder::ops());
    ASSERT_EQ(decoder.decode(bytes.data(), bytes.size(), true), IoErr::None);
}

} // namespace

TEST(Http3QpackEncoderTest, EmitsEmptyBlockPrefix) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http3QpackEncoderIoBufWriter writer;

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        EXPECT_EQ(chain_to_bytes(std::move(block)), (std::vector<std::uint8_t>{0x00, 0x00}));
    });
}

TEST(Http3QpackEncoderTest, EncodesStaticExactMethodAsIndexedField) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.huffman_threshold = 1024});
        ASSERT_EQ(writer.encode_method(HttpMethod::Get), IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));
        EXPECT_EQ(bytes, (std::vector<std::uint8_t>{0x00, 0x00, 0xd1}));

        DecodeRecorder recorder;
        decode_all(bytes, recorder);
        ASSERT_EQ(recorder.fields.size(), 1U);
        EXPECT_EQ(recorder.fields[0], ":method=GET");
    });
}

TEST(Http3QpackEncoderTest, EncodesStaticExactStatusAsIndexedField) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.huffman_threshold = 1024});
        ASSERT_EQ(writer.encode_status(200), IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        EXPECT_EQ(chain_to_bytes(std::move(block)), (std::vector<std::uint8_t>{0x00, 0x00, 0xd9}));
    });
}

TEST(Http3QpackEncoderTest, EncodesNonStaticStatusUsingStaticNameReference) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.huffman_threshold = 1024});
        ASSERT_EQ(writer.encode_status(418), IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));
        EXPECT_EQ(bytes, (std::vector<std::uint8_t>{0x00, 0x00, 0x5f, 0x09, 0x03, '4', '1', '8'}));

        DecodeRecorder recorder;
        decode_all(bytes, recorder);
        ASSERT_EQ(recorder.fields.size(), 1U);
        EXPECT_EQ(recorder.fields[0], ":status=418");
    });
}

TEST(Http3QpackEncoderTest, EncodesPathUsingStaticNameReference) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.huffman_threshold = 1024});
        ASSERT_EQ(writer.encode_path("/index.html"), IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));
        EXPECT_EQ(bytes, (std::vector<std::uint8_t>{0x00, 0x00, 0x51, 0x0b, '/', 'i', 'n', 'd', 'e', 'x', '.', 'h', 't',
                                                    'm', 'l'}));
    });
}

TEST(Http3QpackEncoderTest, EncodesAuthorityUsingStaticNameIndexZero) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.huffman_threshold = 1024});
        ASSERT_EQ(writer.encode_authority("example.com"), IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));
        ASSERT_GE(bytes.size(), 4U);
        EXPECT_EQ(bytes[0], 0x00);
        EXPECT_EQ(bytes[1], 0x00);
        EXPECT_EQ(bytes[2], 0x50);

        DecodeRecorder recorder;
        decode_all(bytes, recorder);
        ASSERT_EQ(recorder.fields.size(), 1U);
        EXPECT_EQ(recorder.fields[0], ":authority=example.com");
    });
}

TEST(Http3QpackEncoderTest, EncodesLiteralNameAndDecodesBack) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.huffman_threshold = 1024});
        ASSERT_EQ(writer.encode_field("x-test", fiber::http::http_header_name_hash("x-test"), "ok"), IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));
        EXPECT_EQ(bytes, (std::vector<std::uint8_t>{0x00, 0x00, 0x26, 'x', '-', 't', 'e', 's', 't', 0x02, 'o', 'k'}));

        DecodeRecorder recorder;
        decode_all(bytes, recorder);
        ASSERT_EQ(recorder.fields.size(), 1U);
        EXPECT_EQ(recorder.fields[0], "x-test=ok");
    });
}

TEST(Http3QpackEncoderTest, EncodesHuffmanNameAndValue) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.huffman_threshold = 1});
        ASSERT_EQ(writer.encode_field("x-test", fiber::http::http_header_name_hash("x-test"), "ok"), IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));
        ASSERT_GE(bytes.size(), 3U);
        EXPECT_EQ(bytes[0], 0x00);
        EXPECT_EQ(bytes[1], 0x00);
        EXPECT_EQ(bytes[2] & 0xf8U, 0x28U);

        DecodeRecorder recorder;
        decode_all(bytes, recorder);
        ASSERT_EQ(recorder.fields.size(), 1U);
        EXPECT_EQ(recorder.fields[0], "x-test=ok");
    });
}

TEST(Http3QpackEncoderTest, DoesNotHuffmanEncodeValueThatWouldExpand) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        // RFC 9204 §4.5: Huffman must only be used when it shortens the string.
        // "!!!" expands under Huffman (3 -> 4 bytes), so it must be sent raw even
        // though the threshold gate (here 1) would otherwise permit Huffman.

        Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.huffman_threshold = 1});
        ASSERT_EQ(writer.encode_field("content-type", fiber::http::http_header_name_hash("content-type"), "!!!"),
                  IoErr::None);
        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));

        DecodeRecorder recorder;
        decode_all(bytes, recorder);
        ASSERT_EQ(recorder.fields.size(), 1U);
        EXPECT_EQ(recorder.fields[0], "content-type=!!!");
        EXPECT_EQ(recorder.huff_value_count, 0U);
        EXPECT_EQ(recorder.raw_value_count, 1U);
    });
}

TEST(Http3QpackEncoderTest, SupportsSmallWriterChunks) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.huffman_threshold = 1024}, 1);
        ASSERT_EQ(writer.encode_field("x-test", fiber::http::http_header_name_hash("x-test"), "chunked"), IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));

        DecodeRecorder recorder;
        decode_all(bytes, recorder);
        ASSERT_EQ(recorder.fields.size(), 1U);
        EXPECT_EQ(recorder.fields[0], "x-test=chunked");
    });
}

TEST(Http3QpackEncoderTest, UsesNewTailWhenContiguousHuffmanOutputDoesNotFit) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.huffman_threshold = 1}, 4);
        ASSERT_EQ(writer.encode_field("x-test", fiber::http::http_header_name_hash("x-test"), "abc"), IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        ASSERT_GT(block.size(), 1U);
        ASSERT_NE(block.front(), nullptr);
        EXPECT_GT(block.front()->writable(), 0U);

        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));
        DecodeRecorder recorder;
        decode_all(bytes, recorder);
        ASSERT_EQ(recorder.fields.size(), 1U);
        EXPECT_EQ(recorder.fields[0], "x-test=abc");
    });
}

TEST(Http3QpackEncoderTest, SupportsReservedPrefixForHttp3HeadersFrame) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        constexpr std::size_t kReserve = 16;

        Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.huffman_threshold = 1024}, 4, kReserve);
        ASSERT_EQ(writer.encode_status(204), IoErr::None);
        ASSERT_EQ(writer.encode_field("server", fiber::http::http_header_name_hash("server"), "fiber"), IoErr::None);

        IoBufChain frame;
        ASSERT_EQ(writer.finish(frame), IoErr::None);
        ASSERT_NE(writer.prefix_reserved_data(), nullptr);
        ASSERT_EQ(writer.prefix_reserved_size(), kReserve);
        ASSERT_GE(frame.readable_bytes(), kReserve);

        const std::size_t payload_len = frame.readable_bytes() - kReserve;
        const std::size_t header_len =
                fiber::quic::quic_varint_len(static_cast<std::uint64_t>(fiber::http::Http3FrameType::Headers)) +
                fiber::quic::quic_varint_len(payload_len);
        ASSERT_LE(header_len, kReserve);

        const std::size_t gap = kReserve - header_len;
        fiber::quic::QuicWriteCursor cursor(writer.prefix_reserved_data() + gap, header_len);
        ASSERT_TRUE(
                fiber::quic::quic_write_varint(cursor, static_cast<std::uint64_t>(fiber::http::Http3FrameType::Headers))
                        .has_value());
        ASSERT_TRUE(fiber::quic::quic_write_varint(cursor, payload_len).has_value());
        ASSERT_EQ(cursor.offset(), header_len);
        frame.consume_and_compact(gap);

        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(frame));
        ASSERT_EQ(bytes.size(), header_len + payload_len);
        ASSERT_EQ(bytes[0], static_cast<std::uint8_t>(fiber::http::Http3FrameType::Headers));
        ASSERT_EQ(bytes[1], payload_len);
        ASSERT_GE(bytes.size(), header_len + 2U);
        EXPECT_EQ(bytes[header_len], 0x00);
        EXPECT_EQ(bytes[header_len + 1], 0x00);

        std::vector<std::uint8_t> payload(bytes.begin() + static_cast<std::ptrdiff_t>(header_len), bytes.end());
        DecodeRecorder recorder;
        decode_all(payload, recorder);
        ASSERT_EQ(recorder.fields.size(), 2U);
        EXPECT_EQ(recorder.fields[0], ":status=204");
        EXPECT_EQ(recorder.fields[1], "server=fiber");
    });
}

TEST(Http3QpackEncoderTest, RejectsStringsAboveLimit) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http3QpackEncoderIoBufWriter writer(
                Http3QpackEncoder::Options{.max_string_size = 2, .huffman_threshold = 1024});
        EXPECT_EQ(writer.encode_field("x", fiber::http::http_header_name_hash("x"), "abc"), IoErr::Invalid);
        writer.abort();
    });
}

// The following cases exercise the O(1) pseudo-header fast path (scheme a): an
// in-table value must emit a single indexed byte for its exact static index, and a
// non-in-table value must fall back to a static name reference at the first
// same-name index. Both paths must stay byte-identical to the general find() route.

TEST(Http3QpackEncoderTest, EncodesStatus500AsIndexedField) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.huffman_threshold = 1024});
        ASSERT_EQ(writer.encode_status(500), IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        // 500 -> QPACK static index 71; 71 >= 6-bit prefix max (63) -> 0xff, 71-63=8 -> 0x08.
        EXPECT_EQ(chain_to_bytes(std::move(block)), (std::vector<std::uint8_t>{0x00, 0x00, 0xff, 0x08}));
    });
}

TEST(Http3QpackEncoderTest, EncodesStatus502UsingStaticNameReference) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.huffman_threshold = 1024});
        ASSERT_EQ(writer.encode_status(502), IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        // 502 not in static table -> name ref @24 (first :status), literal "502".
        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));
        EXPECT_EQ(bytes, (std::vector<std::uint8_t>{0x00, 0x00, 0x5f, 0x09, 0x03, '5', '0', '2'}));

        DecodeRecorder recorder;
        decode_all(bytes, recorder);
        ASSERT_EQ(recorder.fields.size(), 1U);
        EXPECT_EQ(recorder.fields[0], ":status=502");
    });
}

TEST(Http3QpackEncoderTest, EncodesPostAsIndexedField) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.huffman_threshold = 1024});
        ASSERT_EQ(writer.encode_method(HttpMethod::Post), IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        // POST -> QPACK static index 20; 0xc0 | 20 = 0xd4.
        EXPECT_EQ(chain_to_bytes(std::move(block)), (std::vector<std::uint8_t>{0x00, 0x00, 0xd4}));
    });
}

TEST(Http3QpackEncoderTest, EncodesNonStaticMethodUsingStaticNameReference) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.huffman_threshold = 1024});
        ASSERT_EQ(writer.encode_method(HttpMethod::MKCOL), IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        // MKCOL not in static table -> name ref @15 (first :method); 15 == 4-bit prefix
        // max -> 0x5f, 15-15=0 -> 0x00, then literal "MKCOL".
        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));
        EXPECT_EQ(bytes, (std::vector<std::uint8_t>{0x00, 0x00, 0x5f, 0x00, 0x05, 'M', 'K', 'C', 'O', 'L'}));

        DecodeRecorder recorder;
        decode_all(bytes, recorder);
        ASSERT_EQ(recorder.fields.size(), 1U);
        EXPECT_EQ(recorder.fields[0], ":method=MKCOL");
    });
}

TEST(Http3QpackEncoderTest, EncodesSchemeHttpsAndHttpAsIndexedField) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http3QpackEncoderIoBufWriter w_https(Http3QpackEncoder::Options{.huffman_threshold = 1024});
        ASSERT_EQ(w_https.encode_scheme("https"), IoErr::None);
        IoBufChain b_https;
        ASSERT_EQ(w_https.finish(b_https), IoErr::None);
        // https -> index 23; 0xc0 | 23 = 0xd7.
        EXPECT_EQ(chain_to_bytes(std::move(b_https)), (std::vector<std::uint8_t>{0x00, 0x00, 0xd7}));

        Http3QpackEncoderIoBufWriter w_http(Http3QpackEncoder::Options{.huffman_threshold = 1024});
        ASSERT_EQ(w_http.encode_scheme("http"), IoErr::None);
        IoBufChain b_http;
        ASSERT_EQ(w_http.finish(b_http), IoErr::None);
        // http -> index 22; 0xc0 | 22 = 0xd6.
        EXPECT_EQ(chain_to_bytes(std::move(b_http)), (std::vector<std::uint8_t>{0x00, 0x00, 0xd6}));
    });
}

TEST(Http3QpackEncoderTest, EncodesNonStaticSchemeUsingStaticNameReference) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.huffman_threshold = 1024});
        ASSERT_EQ(writer.encode_scheme("ftp"), IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        // ftp not in static table -> name ref @22; 22 >= 15 -> 0x5f, 22-15=7 -> 0x07, "ftp".
        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));
        EXPECT_EQ(bytes, (std::vector<std::uint8_t>{0x00, 0x00, 0x5f, 0x07, 0x03, 'f', 't', 'p'}));

        DecodeRecorder recorder;
        decode_all(bytes, recorder);
        ASSERT_EQ(recorder.fields.size(), 1U);
        EXPECT_EQ(recorder.fields[0], ":scheme=ftp");
    });
}

// Set-Cookie is the one response header that must never be comma-merged
// (RFC 9110 §5.7: field lines with the same name are ordered lists only when
// comma-joining is defined, and Set-Cookie defines none). The cases below pin
// the QPACK wire forms a repeated set-cookie response depends on.

TEST(Http3QpackEncoderTest, EncodesSetCookieUsingStaticNameReference) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.huffman_threshold = 1024});
        ASSERT_EQ(writer.encode_field("set-cookie", fiber::http::http_header_name_hash("set-cookie"), "a=b"),
                  IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        // set-cookie -> QPACK static index 14 (0-based), non-empty value has no
        // entry -> Literal Field Line with Static Name Reference: 0x50|14 = 0x5E,
        // then raw value length 0x03 (H=0).
        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));
        EXPECT_EQ(bytes, (std::vector<std::uint8_t>{0x00, 0x00, 0x5e, 0x03, 'a', '=', 'b'}));

        DecodeRecorder recorder;
        decode_all(bytes, recorder);
        ASSERT_EQ(recorder.fields.size(), 1U);
        EXPECT_EQ(recorder.fields[0], "set-cookie=a=b");
    });
}

TEST(Http3QpackEncoderTest, EncodesEmptySetCookieAsIndexedStaticField) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.huffman_threshold = 1024});
        ASSERT_EQ(writer.encode_field("set-cookie", fiber::http::http_header_name_hash("set-cookie"), ""), IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        // The static entry at index 14 carries the empty value, so an empty
        // set-cookie is an exact match: Indexed Field Line, 0xc0|14 = 0xce.
        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));
        EXPECT_EQ(bytes, (std::vector<std::uint8_t>{0x00, 0x00, 0xce}));

        DecodeRecorder recorder;
        decode_all(bytes, recorder);
        ASSERT_EQ(recorder.fields.size(), 1U);
        EXPECT_EQ(recorder.fields[0], "set-cookie=");
    });
}

TEST(Http3QpackEncoderTest, EncodesRepeatedSetCookieAsSeparateFieldLines) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.huffman_threshold = 1024});
        ASSERT_EQ(writer.encode_field("set-cookie", fiber::http::http_header_name_hash("set-cookie"),
                                      "a=1; Path=/; HttpOnly"),
                  IoErr::None);
        ASSERT_EQ(writer.encode_field("set-cookie", fiber::http::http_header_name_hash("set-cookie"),
                                      "b=2; Path=/; Secure"),
                  IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        // Two independent field lines, one per cookie: neither merged with a
        // comma nor collapsed to the first value.
        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));
        std::vector<std::uint8_t> expected{0x00, 0x00};
        expected.push_back(0x5e);
        expected.push_back(0x15);
        for (const char c: std::string_view{"a=1; Path=/; HttpOnly"}) {
            expected.push_back(static_cast<std::uint8_t>(c));
        }
        expected.push_back(0x5e);
        expected.push_back(0x13);
        for (const char c: std::string_view{"b=2; Path=/; Secure"}) {
            expected.push_back(static_cast<std::uint8_t>(c));
        }
        EXPECT_EQ(bytes, expected);

        DecodeRecorder recorder;
        decode_all(bytes, recorder);
        ASSERT_EQ(recorder.fields.size(), 2U);
        EXPECT_EQ(recorder.fields[0], "set-cookie=a=1; Path=/; HttpOnly");
        EXPECT_EQ(recorder.fields[1], "set-cookie=b=2; Path=/; Secure");
    });
}

TEST(Http3QpackEncoderTest, RoundTripsHuffmanEncodedSetCookieValue) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        // Typical session-id cookie: "sid=" plus 60 hex characters.
        std::string value = "sid=";
        for (std::size_t i = 0; i < 60; ++i) {
            value.push_back("0123456789abcdef"[i % 16]);
        }

        Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.huffman_threshold = 1});
        ASSERT_EQ(writer.encode_field("set-cookie", fiber::http::http_header_name_hash("set-cookie"), value),
                  IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        const std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(block));
        ASSERT_GT(bytes.size(), 4U);
        EXPECT_EQ(bytes[2], 0x5e);
        // Huffman bit set on the value length prefix, and the encoded length
        // (fits one prefix byte here) must be shorter than the raw value.
        EXPECT_NE(bytes[3] & 0x80U, 0U);
        EXPECT_LT(bytes[3] & 0x7fU, value.size());

        DecodeRecorder recorder;
        decode_all(bytes, recorder);
        ASSERT_EQ(recorder.fields.size(), 1U);
        EXPECT_EQ(recorder.fields[0], "set-cookie=" + value);
        EXPECT_EQ(recorder.huff_value_count, 1U);
        EXPECT_EQ(recorder.raw_value_count, 0U);
    });
}

TEST(Http3QpackEncoderTest, EncodesRootPathAsIndexedField) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.huffman_threshold = 1024});
        ASSERT_EQ(writer.encode_path("/"), IoErr::None);

        IoBufChain block;
        ASSERT_EQ(writer.finish(block), IoErr::None);
        // "/" -> QPACK static index 1; 0xc0 | 1 = 0xc1.
        EXPECT_EQ(chain_to_bytes(std::move(block)), (std::vector<std::uint8_t>{0x00, 0x00, 0xc1}));
    });
}

TEST(Http3QpackEncoderTest, BatchesOutputCommitsPerChunkAndOnFinish) {
    struct CountingSink {
        std::size_t chunk_size = 256;
        std::size_t acquire_calls = 0;
        std::size_t commit_calls = 0;
        std::vector<std::uint8_t> staging;
        std::vector<std::uint8_t> committed;

        static IoErr acquire(void *ctx, std::size_t min_bytes, std::uint8_t *&dst, std::size_t &len) noexcept {
            auto *self = static_cast<CountingSink *>(ctx);
            self->acquire_calls++;
            self->staging.resize(std::max(self->chunk_size, min_bytes));
            dst = self->staging.data();
            len = self->staging.size();
            return IoErr::None;
        }

        static void commit(void *ctx, std::size_t written) noexcept {
            auto *self = static_cast<CountingSink *>(ctx);
            self->commit_calls++;
            self->committed.insert(self->committed.end(), self->staging.begin(),
                                   self->staging.begin() + static_cast<std::ptrdiff_t>(written));
        }

        static const Http3QpackEncoder::OutputOps &ops() noexcept {
            static constexpr Http3QpackEncoder::OutputOps kOps{
                    .acquire = &CountingSink::acquire,
                    .commit = &CountingSink::commit,
            };
            return kOps;
        }
    };

    // Single chunk covering 10 headers: must acquire once and commit once at finish().
    {
        CountingSink sink{.chunk_size = 512};
        Http3QpackEncoder encoder(&sink, CountingSink::ops(), Http3QpackEncoder::Options{.huffman_threshold = 8});
        ASSERT_EQ(encoder.encode_status(200), IoErr::None);
        ASSERT_EQ(encoder.encode_field("content-type", fiber::http::http_header_name_hash("content-type"),
                                       "application/json"),
                  IoErr::None);
        ASSERT_EQ(encoder.encode_field("server", fiber::http::http_header_name_hash("server"), "fiber-h3-test"),
                  IoErr::None);
        ASSERT_EQ(
                encoder.encode_field("cache-control", fiber::http::http_header_name_hash("cache-control"), "no-cache"),
                IoErr::None);
        ASSERT_EQ(encoder.encode_field("x-custom-one", fiber::http::http_header_name_hash("x-custom-one"),
                                       "value-number-one"),
                  IoErr::None);
        ASSERT_EQ(encoder.encode_field("x-custom-two", fiber::http::http_header_name_hash("x-custom-two"), "short"),
                  IoErr::None);
        EXPECT_EQ(sink.acquire_calls, 1U);
        EXPECT_EQ(sink.commit_calls, 0U);
        ASSERT_EQ(encoder.finish(), IoErr::None);
        EXPECT_EQ(sink.acquire_calls, 1U);
        EXPECT_EQ(sink.commit_calls, 1U);

        DecodeRecorder recorder;
        decode_all(sink.committed, recorder);
        ASSERT_EQ(recorder.fields.size(), 6U);
        EXPECT_EQ(recorder.fields[0], ":status=200");
        EXPECT_EQ(recorder.fields[1], "content-type=application/json");
        EXPECT_EQ(recorder.fields[2], "server=fiber-h3-test");
        EXPECT_EQ(recorder.fields[3], "cache-control=no-cache");
        EXPECT_EQ(recorder.fields[4], "x-custom-one=value-number-one");
        EXPECT_EQ(recorder.fields[5], "x-custom-two=short");
    }

    // Small chunks (4 B) forcing flushes before re-acquire on both raw and Huffman output.
    {
        CountingSink sink{.chunk_size = 4};
        Http3QpackEncoder encoder(&sink, CountingSink::ops(), Http3QpackEncoder::Options{.huffman_threshold = 1});
        ASSERT_EQ(encoder.encode_field("x-long-header-name", fiber::http::http_header_name_hash("x-long-header-name"),
                                       "a-long-compressible-header-value"),
                  IoErr::None);
        ASSERT_EQ(encoder.finish(), IoErr::None);
        EXPECT_GT(sink.acquire_calls, 1U);
        EXPECT_EQ(sink.commit_calls, sink.acquire_calls);

        DecodeRecorder recorder;
        decode_all(sink.committed, recorder);
        ASSERT_EQ(recorder.fields.size(), 1U);
        EXPECT_EQ(recorder.fields[0], "x-long-header-name=a-long-compressible-header-value");
    }
}
