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
