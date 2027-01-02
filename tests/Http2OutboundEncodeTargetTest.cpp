#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>

#include <fiber/common/mem/IoBuf.h>
#include <fiber/common/mem/IoBufChain.h>
#include <fiber/http/Http2Outbound.h>
#include <fiber/http/Http2Protocol.h>
#include "http/Http2DataFrameEncoder.h"

#include "LoopTestSupport.h"

namespace {

using fiber::common::IoErr;
using fiber::http::Http2OutboundEncodeTarget;
using fiber::mem::IoBuf;
using fiber::mem::IoBufChain;

// A buffer of `capacity` holding `readable` bytes of `fill`, with the rest
// of its room set to 'z' so stray writes show up.
IoBuf make_buf(std::size_t capacity, std::size_t readable, char fill) {
    IoBuf buf = IoBuf::allocate(capacity);
    std::memset(buf.writable_data(), 'z', capacity);
    std::memset(buf.writable_data(), fill, readable);
    buf.commit(readable);
    return buf;
}

std::string chain_bytes(const IoBufChain &chain) {
    std::string out;
    for (const fiber::mem::IoBufNode *node = chain.front_node(); node != nullptr; node = node->next) {
        out.append(reinterpret_cast<const char *>(node->buf.readable_data()), node->buf.readable());
    }
    return out;
}

TEST(Http2OutboundEncodeTargetTest, PacksIntoUniqueTailRoom) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        IoBufChain chain;
        ASSERT_TRUE(chain.append(make_buf(64, 4, 'a')));
        Http2OutboundEncodeTarget target(chain);

        EXPECT_EQ(target.append_copy("bcd", 3), IoErr::None);

        EXPECT_EQ(chain.size(), 1U);
        EXPECT_EQ(target.total_bytes(), 3U);
        EXPECT_EQ(chain_bytes(chain), "aaaabcd");
    });
}

TEST(Http2OutboundEncodeTargetTest, LeavesSharedTailUntouched) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        IoBufChain chain;
        IoBuf tail = make_buf(64, 4, 'a');
        const IoBuf other_view = tail;
        ASSERT_TRUE(chain.append(std::move(tail)));
        Http2OutboundEncodeTarget target(chain);

        EXPECT_EQ(target.append_copy("bcd", 3), IoErr::None);

        EXPECT_EQ(chain.size(), 2U);
        EXPECT_EQ(chain_bytes(chain), "aaaabcd");
        EXPECT_EQ(other_view.readable_data()[other_view.readable()], 'z');
    });
}

TEST(Http2OutboundEncodeTargetTest, SliceTailHasNoRoom) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        IoBuf whole = make_buf(64, 8, 'a');
        IoBuf slice = whole.retain_slice(0, 4);
        whole = {};
        ASSERT_TRUE(slice.unique());
        IoBufChain chain;
        ASSERT_TRUE(chain.append(std::move(slice)));
        Http2OutboundEncodeTarget target(chain);

        EXPECT_EQ(target.append_copy("bcd", 3), IoErr::None);

        EXPECT_EQ(chain.size(), 2U);
        EXPECT_EQ(chain_bytes(chain), "aaaabcd");
    });
}

TEST(Http2OutboundEncodeTargetTest, FreshBufferTakesCapacityHintAndJoinsOnCommit) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        IoBufChain chain;
        Http2OutboundEncodeTarget target(chain);

        std::uint8_t *dst = nullptr;
        std::size_t room = 0;
        ASSERT_EQ(target.acquire(3, 256, dst, room), IoErr::None);
        EXPECT_GE(room, 256U);
        EXPECT_TRUE(chain.empty());
        std::memcpy(dst, "abc", 3); // NOLINT(bugprone-not-null-terminated-result) raw binary region, not a C string
        target.commit(3);
        ASSERT_EQ(chain.size(), 1U);

        // The next small write packs behind it.
        EXPECT_EQ(target.append_copy("de", 2), IoErr::None);
        EXPECT_EQ(chain.size(), 1U);
        EXPECT_EQ(chain_bytes(chain), "abcde");
    });
}

TEST(Http2OutboundEncodeTargetTest, UncommittedRoomNeverReachesTheChain) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        IoBufChain chain;
        {
            Http2OutboundEncodeTarget target(chain);
            std::uint8_t *dst = nullptr;
            std::size_t room = 0;
            ASSERT_EQ(target.acquire(8, 64, dst, room), IoErr::None);
        }
        // An empty node would make the chain look non-empty with nothing to write.
        EXPECT_TRUE(chain.empty());
    });
}

TEST(Http2OutboundEncodeTargetTest, RollbackRestoresBorrowedTailAndDropsNewNodes) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        IoBufChain chain;
        ASSERT_TRUE(chain.append(make_buf(64, 4, 'a')));
        Http2OutboundEncodeTarget target(chain);

        ASSERT_EQ(target.append_copy("bcd", 3), IoErr::None);
        IoBufChain payload;
        ASSERT_TRUE(payload.append(make_buf(16, 16, 'p')));
        ASSERT_TRUE(payload.append(make_buf(16, 16, 'q')));
        ASSERT_EQ(target.append_chain(std::move(payload)), IoErr::None);
        std::uint8_t *dst = nullptr;
        std::size_t room = 0;
        ASSERT_EQ(target.acquire(4, 4, dst, room), IoErr::None);

        target.rollback();

        EXPECT_EQ(target.total_bytes(), 0U);
        ASSERT_EQ(chain.size(), 1U);
        EXPECT_EQ(chain_bytes(chain), "aaaa");
        EXPECT_EQ(chain.back()->writable(), 60U);
    });
}

TEST(Http2OutboundEncodeTargetTest, AppendChainDropsCompletionMarker) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        IoBufChain chain;
        Http2OutboundEncodeTarget target(chain);
        IoBufChain payload;
        ASSERT_TRUE(payload.append(make_buf(8, 8, 'p')));
        payload.mark_complete();

        ASSERT_EQ(target.append_chain(std::move(payload)), IoErr::None);

        EXPECT_FALSE(chain.complete());
        EXPECT_EQ(chain_bytes(chain), "pppppppp");
    });
}

TEST(Http2OutboundEncodeTargetTest, DataFrameEncoderRawPointerPacksIntoTailroom) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        IoBufChain chain;
        ASSERT_TRUE(chain.append(make_buf(128, 4, 'h')));
        Http2OutboundEncodeTarget target(chain);

        const std::string body = "hello-raw-data";
        fiber::http::Http2DataFrameEncoder encoder({.stream_id = 3, .max_frame_size = 16384, .end_stream = true});
        ASSERT_EQ(encoder.encode(target, reinterpret_cast<const std::uint8_t *>(body.data()), body.size()),
                  IoErr::None);

        // Entire DATA frame (9B header + 14B payload) coalesces into existing tail node.
        EXPECT_EQ(chain.size(), 1U);
        EXPECT_EQ(target.total_bytes(), 9U + body.size());
        const std::string wire = chain_bytes(chain);
        ASSERT_EQ(wire.size(), 4U + 9U + body.size());
        EXPECT_EQ(wire.substr(0, 4), "hhhh");
        EXPECT_EQ(wire.substr(13), body);
    });
}

TEST(Http2OutboundEncodeTargetTest, DataFrameEncoderPrependsHeadroomAndSharesHeaderSlab) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        // Case 1: payload has >= 9B headroom -> zero extra header node.
        IoBuf buf = IoBuf::allocate(64);
        buf.commit(16);
        buf.consume(9);
        std::memcpy(buf.readable_data(), "payload", 7);
        IoBufChain payload;
        ASSERT_TRUE(payload.append(std::move(buf)));
        payload.mark_complete();

        IoBufChain chain;
        Http2OutboundEncodeTarget target(chain);
        fiber::http::Http2DataFrameEncoder single_enc({.stream_id = 5, .max_frame_size = 16384, .end_stream = true});
        ASSERT_EQ(single_enc.encode(target, payload, 7), IoErr::None);
        EXPECT_EQ(chain.size(), 1U);
        EXPECT_FALSE(chain.complete());
        EXPECT_EQ(chain_bytes(chain).substr(9), "payload");

        // Case 2: multi-frame without headroom shares one header slab across frames.
        IoBufChain multi_payload;
        ASSERT_TRUE(multi_payload.append(make_buf(20, 20, 'x')));
        IoBufChain multi_chain;
        Http2OutboundEncodeTarget multi_target(multi_chain);
        fiber::http::Http2DataFrameEncoder multi_enc({.stream_id = 7, .max_frame_size = 8, .end_stream = true});
        ASSERT_EQ(multi_enc.encode(multi_target, multi_payload, 20), IoErr::None);
        // 3 frames: (hdr0, pay0), (hdr1, pay1), (hdr2, pay2). All 3 headers share one slab!
        ASSERT_EQ(multi_chain.size(), 6U);
        const fiber::mem::IoBufNode *n0 = multi_chain.front_node();
        const fiber::mem::IoBufNode *n2 = n0->next->next;
        const fiber::mem::IoBufNode *n4 = n2->next->next;
        EXPECT_TRUE(n0->buf.same_storage(n2->buf));
        EXPECT_TRUE(n0->buf.same_storage(n4->buf));
        EXPECT_EQ(multi_target.total_bytes(), (3U * 9U) + 20U);
    });
}

} // namespace
