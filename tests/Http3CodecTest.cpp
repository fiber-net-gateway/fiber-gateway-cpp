#include <array>
#include <cstdint>
#include <cstring>
#include <vector>

#include <gtest/gtest.h>

#include <fiber/common/mem/IoBuf.h>
#include <fiber/common/mem/IoBufChain.h>
#include <fiber/http/Http3Codec.h>
#include <fiber/http/Http3Protocol.h>
#include <fiber/quic/QuicCursor.h>
#include "LoopTestSupport.h"
#include "http/Http3FrameWriter.h"
#include "quic/QuicTransportCodec.h"
#include "support/AllocFailure.h"

namespace {

void append_bytes(fiber::mem::IoBufChain &chain, const std::vector<std::uint8_t> &bytes, std::size_t offset,
                  std::size_t len) {
    fiber::mem::IoBuf buf = fiber::mem::IoBuf::allocate(len);
    ASSERT_TRUE(buf);
    if (len != 0) {
        std::memcpy(buf.writable_data(), bytes.data() + offset, len);
        buf.commit(len);
    }
    ASSERT_TRUE(chain.append(std::move(buf)));
}

void append_varint(std::vector<std::uint8_t> &out, std::uint64_t value) {
    std::array<std::uint8_t, 8> buf{};
    fiber::quic::QuicWriteCursor cursor(buf.data(), buf.size());
    ASSERT_TRUE(fiber::quic::quic_write_varint(cursor, value).has_value());
    out.insert(out.end(), buf.data(), buf.data() + cursor.offset());
}

} // namespace

TEST(Http3CodecTest, VarintParserSupportsSplitInput) {
    static_assert(sizeof(fiber::http::Http3VarintParser) <= 16);
    static_assert(sizeof(fiber::http::Http3FrameHeaderParser) <= 24);
    static_assert(sizeof(fiber::http::Http3PayloadSkipParser) <= 16);
    static_assert(sizeof(fiber::http::Http3FrameVarintParser) <= 24);
    static_assert(sizeof(fiber::http::Http3SettingsParser) <= 64);
    static_assert(sizeof(fiber::http::Http3QpackPrefixIntParser) <= 16);
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        std::vector<std::uint8_t> bytes;
        append_varint(bytes, 15293);


        fiber::mem::IoBufChain chain;
        fiber::http::Http3VarintParser parser;

        append_bytes(chain, bytes, 0, 1);
        EXPECT_EQ(parser.parse(chain), fiber::http::Http3ParseStatus::NeedMore);

        append_bytes(chain, bytes, 1, bytes.size() - 1);
        EXPECT_EQ(parser.parse(chain), fiber::http::Http3ParseStatus::Done);
        EXPECT_EQ(parser.value(), 15293U);
        EXPECT_EQ(chain.readable_bytes(), 0U);
    });
}

TEST(Http3CodecTest, FrameHeaderParserSupportsSplitTypeAndLengthAcrossBufs) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        constexpr std::uint64_t kGreaseType = (0x1fULL * 3U) + 0x21ULL;
        std::vector<std::uint8_t> bytes;
        append_varint(bytes, kGreaseType);
        append_varint(bytes, 1073741824ULL);

        fiber::mem::IoBufChain chain;
        fiber::http::Http3FrameHeaderParser parser;
        for (std::size_t i = 0; i + 1 < bytes.size(); ++i) {
            append_bytes(chain, bytes, i, 1);
            EXPECT_EQ(parser.parse(chain), fiber::http::Http3ParseStatus::NeedMore);
        }
        append_bytes(chain, bytes, bytes.size() - 1, 1);
        EXPECT_EQ(parser.parse(chain), fiber::http::Http3ParseStatus::Done);
        EXPECT_EQ(parser.header().type, kGreaseType);
        EXPECT_EQ(parser.header().length, 1073741824ULL);
        EXPECT_EQ(chain.readable_bytes(), 0U);

        // Reuse after reset() via contiguous fast path.
        parser.reset();
        bytes.clear();
        append_varint(bytes, static_cast<std::uint64_t>(fiber::http::Http3FrameType::Data));
        append_varint(bytes, 42);
        append_bytes(chain, bytes, 0, bytes.size());
        EXPECT_EQ(parser.parse(chain), fiber::http::Http3ParseStatus::Done);
        EXPECT_EQ(parser.header().type, static_cast<std::uint64_t>(fiber::http::Http3FrameType::Data));
        EXPECT_EQ(parser.header().length, 42U);
        EXPECT_EQ(chain.readable_bytes(), 0U);
    });
}

TEST(Http3CodecTest, SettingsParserRejectsDuplicateParameter) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        std::vector<std::uint8_t> payload;
        append_varint(payload, static_cast<std::uint64_t>(fiber::http::Http3SettingId::QpackBlockedStreams));
        append_varint(payload, 1);
        append_varint(payload, static_cast<std::uint64_t>(fiber::http::Http3SettingId::QpackBlockedStreams));
        append_varint(payload, 2);


        fiber::mem::IoBufChain chain;
        append_bytes(chain, payload, 0, payload.size());

        fiber::http::Http3SettingsParser parser;
        parser.start(payload.size());
        EXPECT_EQ(parser.parse(chain), fiber::http::Http3ParseStatus::Error);
        EXPECT_EQ(parser.error().h3_error, fiber::http::Http3ErrorCode::SettingsError);
        EXPECT_EQ(parser.error().io_error, fiber::common::IoErr::Already);
    });
}

TEST(Http3CodecTest, SettingsParserWaitsForSplitValue) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        std::vector<std::uint8_t> payload;
        append_varint(payload, static_cast<std::uint64_t>(fiber::http::Http3SettingId::QpackBlockedStreams));
        append_varint(payload, 128);


        fiber::mem::IoBufChain chain;
        fiber::http::Http3SettingsParser parser;
        parser.start(payload.size());

        append_bytes(chain, payload, 0, payload.size() - 1);
        EXPECT_EQ(parser.parse(chain), fiber::http::Http3ParseStatus::NeedMore);

        append_bytes(chain, payload, payload.size() - 1, 1);
        EXPECT_EQ(parser.parse(chain), fiber::http::Http3ParseStatus::Done);
        EXPECT_EQ(parser.settings().qpack_blocked_streams, 128U);
    });
}

TEST(Http3CodecTest, SettingsParserRejectsReservedHttp2Identifiers) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        for (std::uint64_t id = 0x02; id <= 0x05; ++id) {
            std::vector<std::uint8_t> payload;
            append_varint(payload, id);
            append_varint(payload, 0);

            fiber::mem::IoBufChain chain;
            append_bytes(chain, payload, 0, payload.size());

            fiber::http::Http3SettingsParser parser;
            parser.start(payload.size());
            EXPECT_EQ(parser.parse(chain), fiber::http::Http3ParseStatus::Error) << id;
            EXPECT_EQ(parser.error().h3_error, fiber::http::Http3ErrorCode::SettingsError) << id;
        }
    });
}

TEST(Http3CodecTest, SettingsParserIgnoresUnknownIdentifiers) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        std::vector<std::uint8_t> payload;
        append_varint(payload, (0x1fU * 3U) + 0x21U); // GREASE setting identifier
        append_varint(payload, 7);
        append_varint(payload, static_cast<std::uint64_t>(fiber::http::Http3SettingId::MaxFieldSectionSize));
        append_varint(payload, 4096);

        fiber::mem::IoBufChain chain;
        append_bytes(chain, payload, 0, payload.size());

        fiber::http::Http3SettingsParser parser;
        parser.start(payload.size());
        EXPECT_EQ(parser.parse(chain), fiber::http::Http3ParseStatus::Done);
        EXPECT_EQ(parser.settings().max_field_section_size, 4096U);
    });
}

TEST(Http3CodecTest, SettingsParserReportsFrameErrorForMissingValue) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        std::vector<std::uint8_t> payload;
        append_varint(payload, static_cast<std::uint64_t>(fiber::http::Http3SettingId::QpackBlockedStreams));

        fiber::mem::IoBufChain chain;
        append_bytes(chain, payload, 0, payload.size());

        fiber::http::Http3SettingsParser parser;
        parser.start(payload.size());
        EXPECT_EQ(parser.parse(chain), fiber::http::Http3ParseStatus::Error);
        EXPECT_EQ(parser.error().h3_error, fiber::http::Http3ErrorCode::FrameError);
    });
}

TEST(Http3CodecTest, SettingsParserReportsFrameErrorForTruncatedVarint) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        std::vector<std::uint8_t> payload;
        append_varint(payload, static_cast<std::uint64_t>(fiber::http::Http3SettingId::QpackBlockedStreams));
        append_varint(payload, 128); // two-byte varint

        fiber::mem::IoBufChain chain;
        append_bytes(chain, payload, 0, payload.size());

        fiber::http::Http3SettingsParser parser;
        parser.start(payload.size() - 1); // frame length cuts the value varint
        EXPECT_EQ(parser.parse(chain), fiber::http::Http3ParseStatus::Error);
        EXPECT_EQ(parser.error().h3_error, fiber::http::Http3ErrorCode::FrameError);
    });
}

TEST(Http3CodecTest, PrepareDataFrameUsesUniqueViewHeadroomWithoutAllocation) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        fiber::mem::IoBuf buf = fiber::mem::IoBuf::allocate(32);
        ASSERT_TRUE(buf);
        std::memcpy(buf.writable_data(), "01234567hello", 13);
        buf.commit(13);
        buf.consume(8);

        fiber::mem::IoBufChain chain;
        ASSERT_TRUE(chain.append(std::move(buf)));
        ASSERT_EQ(chain.size(), 1U);

        fiber::common::IoResult<void> prepared;
        {
            fiber::test::ScopedNothrowAllocFailure no_alloc(0);
            prepared = fiber::http::http3_prepare_data_frame(chain);
        }
        ASSERT_TRUE(prepared.has_value());
        EXPECT_EQ(chain.size(), 1U);
        EXPECT_EQ(chain.readable_bytes(), 7U);

        fiber::http::Http3FrameHeaderParser parser;
        EXPECT_EQ(parser.parse(chain), fiber::http::Http3ParseStatus::Done);
        EXPECT_EQ(parser.header().type, static_cast<std::uint64_t>(fiber::http::Http3FrameType::Data));
        EXPECT_EQ(parser.header().length, 5U);
        ASSERT_NE(chain.front(), nullptr);
        EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(chain.front()->readable_data()),
                                   chain.front()->readable()),
                  "hello");
    });
}

TEST(Http3CodecTest, PrepareDataFrameUsesUniqueSliceStorageHeadroomWithoutAllocation) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        fiber::mem::IoBuf slice;
        {
            fiber::mem::IoBuf backing = fiber::mem::IoBuf::allocate(128);
            ASSERT_TRUE(backing);
            std::memset(backing.writable_data(), 'h', 16);
            std::memset(backing.writable_data() + 16, 'p', 70);
            backing.commit(86);
            slice = backing.retain_slice(16, 70);
            ASSERT_TRUE(slice);
        }
        ASSERT_TRUE(slice.unique());
        EXPECT_EQ(slice.headroom(), 0U);
        EXPECT_EQ(slice.storage_headroom(), 16U);

        fiber::mem::IoBufChain chain;
        ASSERT_TRUE(chain.append(std::move(slice)));
        ASSERT_EQ(chain.size(), 1U);

        fiber::common::IoResult<void> prepared;
        {
            fiber::test::ScopedNothrowAllocFailure no_alloc(0);
            prepared = fiber::http::http3_prepare_data_frame(chain);
        }
        ASSERT_TRUE(prepared.has_value());
        EXPECT_EQ(chain.size(), 1U);
        // 70 requires a 2-byte varint length + 1-byte Data frame type = 3-byte frame header.
        EXPECT_EQ(chain.readable_bytes(), 73U);

        fiber::http::Http3FrameHeaderParser parser;
        EXPECT_EQ(parser.parse(chain), fiber::http::Http3ParseStatus::Done);
        EXPECT_EQ(parser.header().type, static_cast<std::uint64_t>(fiber::http::Http3FrameType::Data));
        EXPECT_EQ(parser.header().length, 70U);
        EXPECT_EQ(chain.readable_bytes(), 70U);
    });
}

TEST(Http3CodecTest, PrepareDataFrameFallsBackToPrependWhenSharedOrNoHeadroom) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        fiber::mem::IoBuf buf = fiber::mem::IoBuf::allocate(16);
        ASSERT_TRUE(buf);
        std::memcpy(buf.writable_data(), "0123body", 8);
        buf.commit(8);
        buf.consume(4);
        fiber::mem::IoBuf shared(buf);

        fiber::mem::IoBufChain chain;
        ASSERT_TRUE(chain.append(std::move(buf)));
        ASSERT_TRUE(fiber::http::http3_prepare_data_frame(chain).has_value());
        EXPECT_EQ(chain.size(), 2U);
        EXPECT_EQ(chain.readable_bytes(), 6U);
        EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(shared.readable_data()), shared.readable()), "body");

        fiber::http::Http3FrameHeaderParser parser;
        EXPECT_EQ(parser.parse(chain), fiber::http::Http3ParseStatus::Done);
        EXPECT_EQ(parser.header().type, static_cast<std::uint64_t>(fiber::http::Http3FrameType::Data));
        EXPECT_EQ(parser.header().length, 4U);
    });
}

TEST(Http3CodecTest, BuildDataFrameSingleAllocationSupportsFullAndPartialCopy) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        const std::string payload(100, 'z');
        fiber::common::IoResult<fiber::mem::IoBuf> full;
        {
            fiber::test::ScopedNothrowAllocFailure one_alloc(1);
            full = fiber::http::http3_build_data_frame(reinterpret_cast<const std::uint8_t *>(payload.data()),
                                                       payload.size());
        }
        ASSERT_TRUE(full.has_value());
        EXPECT_EQ(full->readable(), 103U);

        fiber::mem::IoBufChain chain;
        ASSERT_TRUE(chain.append(std::move(*full)));
        fiber::http::Http3FrameHeaderParser parser;
        EXPECT_EQ(parser.parse(chain), fiber::http::Http3ParseStatus::Done);
        EXPECT_EQ(parser.header().type, static_cast<std::uint64_t>(fiber::http::Http3FrameType::Data));
        EXPECT_EQ(parser.header().length, 100U);
        EXPECT_EQ(chain.readable_bytes(), 100U);

        fiber::common::IoResult<fiber::mem::IoBuf> partial;
        {
            fiber::test::ScopedNothrowAllocFailure one_alloc(1);
            partial = fiber::http::http3_build_data_frame(reinterpret_cast<const std::uint8_t *>(payload.data()), 25,
                                                          100);
        }
        ASSERT_TRUE(partial.has_value());
        EXPECT_EQ(partial->readable(), 28U);
        fiber::mem::IoBufChain partial_chain;
        ASSERT_TRUE(partial_chain.append(std::move(*partial)));
        parser.reset();
        EXPECT_EQ(parser.parse(partial_chain), fiber::http::Http3ParseStatus::Done);
        EXPECT_EQ(parser.header().type, static_cast<std::uint64_t>(fiber::http::Http3FrameType::Data));
        EXPECT_EQ(parser.header().length, 100U);
        EXPECT_EQ(partial_chain.readable_bytes(), 25U);
    });
}

TEST(Http3CodecTest, BatchVarintAndFrameHeaderParsersMatchSplitInputAcrossAllWidths) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        constexpr std::array<std::uint64_t, 8> kValues{0ULL,     63ULL,         64ULL,         16383ULL,
                                                       16384ULL, 1073741823ULL, 1073741824ULL, (1ULL << 62U) - 1ULL};

        // 1) Http3VarintParser: contiguous fast path vs 1-byte split slow path.
        for (std::uint64_t v: kValues) {
            std::vector<std::uint8_t> encoded;
            append_varint(encoded, v);

            fiber::mem::IoBufChain single;
            append_bytes(single, encoded, 0, encoded.size());
            fiber::http::Http3VarintParser fast_parser;
            EXPECT_EQ(fast_parser.parse(single), fiber::http::Http3ParseStatus::Done) << v;
            EXPECT_EQ(fast_parser.value(), v);
            EXPECT_EQ(single.readable_bytes(), 0U);

            fiber::mem::IoBufChain split;
            fiber::http::Http3VarintParser split_parser;
            for (std::size_t i = 0; i < encoded.size(); ++i) {
                append_bytes(split, encoded, i, 1);
                const auto status = split_parser.parse(split);
                if (i + 1 < encoded.size()) {
                    EXPECT_EQ(status, fiber::http::Http3ParseStatus::NeedMore) << v;
                } else {
                    EXPECT_EQ(status, fiber::http::Http3ParseStatus::Done) << v;
                }
            }
            EXPECT_EQ(split_parser.value(), v);
            EXPECT_EQ(split.readable_bytes(), 0U);
        }

        // 2) Http3FrameHeaderParser: single-buf both-varints fast path, split between type and length, and 1-byte
        // split.
        for (std::uint64_t type: {0ULL, 1ULL, 16384ULL, (1ULL << 30U) + 7ULL}) {
            for (std::uint64_t length: {0ULL, 63ULL, 16383ULL, (1ULL << 30U) + 19ULL}) {
                std::vector<std::uint8_t> encoded;
                append_varint(encoded, type);
                const std::size_t type_len = encoded.size();
                append_varint(encoded, length);
                encoded.push_back(0xaa); // trailing payload byte must remain untouched

                // Contiguous single IoBuf.
                fiber::mem::IoBufChain single;
                append_bytes(single, encoded, 0, encoded.size());
                fiber::http::Http3FrameHeaderParser fast_parser;
                EXPECT_EQ(fast_parser.parse(single), fiber::http::Http3ParseStatus::Done);
                EXPECT_EQ(fast_parser.header().type, type);
                EXPECT_EQ(fast_parser.header().length, length);
                EXPECT_EQ(single.readable_bytes(), 1U);

                // Split right between type and length across two IoBufs in one chain.
                fiber::mem::IoBufChain boundary;
                append_bytes(boundary, encoded, 0, type_len);
                append_bytes(boundary, encoded, type_len, encoded.size() - type_len);
                fiber::http::Http3FrameHeaderParser boundary_parser;
                EXPECT_EQ(boundary_parser.parse(boundary), fiber::http::Http3ParseStatus::Done);
                EXPECT_EQ(boundary_parser.header().type, type);
                EXPECT_EQ(boundary_parser.header().length, length);
                EXPECT_EQ(boundary.readable_bytes(), 1U);

                // Incremental 1-byte delivery.
                fiber::mem::IoBufChain inc;
                fiber::http::Http3FrameHeaderParser inc_parser;
                for (std::size_t i = 0; i < encoded.size() - 1; ++i) {
                    append_bytes(inc, encoded, i, 1);
                    const auto status = inc_parser.parse(inc);
                    if (i + 1 < encoded.size() - 1) {
                        EXPECT_EQ(status, fiber::http::Http3ParseStatus::NeedMore);
                    } else {
                        EXPECT_EQ(status, fiber::http::Http3ParseStatus::Done);
                    }
                }
                EXPECT_EQ(inc_parser.header().type, type);
                EXPECT_EQ(inc_parser.header().length, length);
            }
        }

        // 3) Http3FrameVarintParser: contiguous vs split and mismatched payload_length error.
        {
            std::vector<std::uint8_t> encoded;
            append_varint(encoded, 1073741824ULL); // 8-byte varint

            fiber::mem::IoBufChain single;
            append_bytes(single, encoded, 0, encoded.size());
            fiber::http::Http3FrameVarintParser fast;
            fast.start(encoded.size());
            EXPECT_EQ(fast.parse(single), fiber::http::Http3ParseStatus::Done);
            EXPECT_EQ(fast.value(), 1073741824ULL);
            EXPECT_EQ(single.readable_bytes(), 0U);

            fiber::mem::IoBufChain split;
            append_bytes(split, encoded, 0, 3);
            append_bytes(split, encoded, 3, 5);
            fiber::http::Http3FrameVarintParser chunked;
            chunked.start(encoded.size());
            EXPECT_EQ(chunked.parse(split), fiber::http::Http3ParseStatus::Done);
            EXPECT_EQ(chunked.value(), 1073741824ULL);

            fiber::mem::IoBufChain bad;
            append_bytes(bad, encoded, 0, encoded.size());
            fiber::http::Http3FrameVarintParser bad_parser;
            bad_parser.start(4);
            EXPECT_EQ(bad_parser.parse(bad), fiber::http::Http3ParseStatus::Error);
            EXPECT_EQ(bad_parser.error().h3_error, fiber::http::Http3ErrorCode::FrameError);
        }

        // 4) Http3QpackPrefixIntParser: contiguous multi-byte continuation vs split and overflow.
        {
            const std::vector<std::uint8_t> cont{0x81, 0x02}; // 1 + (2 << 7) = 257; + 31 prefix = 288
            fiber::mem::IoBufChain single;
            append_bytes(single, cont, 0, cont.size());
            fiber::http::Http3QpackPrefixIntParser fast;
            fast.start(0x1f, 5);
            EXPECT_EQ(fast.parse(single), fiber::http::Http3ParseStatus::Done);
            EXPECT_EQ(fast.value(), 288U);
            EXPECT_EQ(single.readable_bytes(), 0U);

            fiber::mem::IoBufChain split;
            fiber::http::Http3QpackPrefixIntParser split_parser;
            split_parser.start(0x1f, 5);
            append_bytes(split, cont, 0, 1);
            EXPECT_EQ(split_parser.parse(split), fiber::http::Http3ParseStatus::NeedMore);
            append_bytes(split, cont, 1, 1);
            EXPECT_EQ(split_parser.parse(split), fiber::http::Http3ParseStatus::Done);
            EXPECT_EQ(split_parser.value(), 288U);
        }
    });
}
