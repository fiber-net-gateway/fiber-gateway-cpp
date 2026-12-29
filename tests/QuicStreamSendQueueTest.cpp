#include <gtest/gtest.h>

#include <array>
#include <cstring>
#include <string_view>
#include <vector>

#include <fiber/quic/QuicStreamSendQueue.h>
#include "LoopTestSupport.h"

namespace fiber::quic {

struct QuicStreamSendQueueTestAccess {
    static common::IoResult<QuicStreamSendQueue::EncodedFrameResult>
    encode_stream_frame(QuicStreamSendQueue &queue, std::uint64_t stream_id, std::uint8_t *dst,
                        std::size_t capacity) noexcept {
        return queue.encode_stream_frame(stream_id, dst, capacity);
    }

    static common::IoResult<void> mark_acked(QuicStreamSendQueue &queue, std::size_t offset, std::size_t length,
                                             bool encoded_fin) noexcept {
        return queue.mark_acked(offset, length, encoded_fin);
    }

    static common::IoResult<void> mark_failed(QuicStreamSendQueue &queue, std::size_t offset, std::size_t length,
                                              bool encoded_fin) noexcept {
        return queue.mark_failed(offset, length, encoded_fin);
    }
};

} // namespace fiber::quic

namespace {

fiber::mem::IoBuf iobuf_of(std::string_view value) {
    fiber::mem::IoBuf buf = fiber::mem::IoBuf::allocate(value.size());
    if (!buf) {
        return {};
    }
    if (!value.empty()) {
        std::memcpy(buf.writable_data(), value.data(), value.size());
        buf.commit(value.size());
    }
    return buf;
}

} // namespace

TEST(QuicStreamSendQueueTest, FinOnlyFrameEncodesWhileBodyInflight) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue queue(pool);

        // Body extent encoded into a packet: no ready bytes remain, body still inflight.
        ASSERT_TRUE(queue.try_append(iobuf_of("hello")).has_value());
        std::array<std::uint8_t, 64> out{};
        auto body = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), out.size());
        ASSERT_TRUE(body.has_value());
        ASSERT_TRUE(body->encoded);
        ASSERT_FALSE(body->fin);
        ASSERT_EQ(queue.ready_bytes(), 0U);
        ASSERT_EQ(queue.inflight_bytes(), 5U);

        // Terminal write: zero-length append carrying the FIN (final_size = 5).
        fiber::mem::IoBuf fin_chunk;
        ASSERT_TRUE(queue.try_append(fin_chunk, true).has_value());
        ASSERT_EQ(queue.final_size(), 5U);

        // The FIN-only frame must be encodable while the body is still inflight:
        // offsets are absolute and the peer reassembles out of order. The old
        // buffered_bytes() > 0 guard refused this and stranded the FIN until some
        // unrelated send activity bailed it out.
        auto fin = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), out.size());
        ASSERT_TRUE(fin.has_value());
        EXPECT_TRUE(fin->encoded);
        EXPECT_TRUE(fin->fin);
        EXPECT_EQ(fin->offset, 5U);
        EXPECT_EQ(fin->data_len, 0U);
        EXPECT_GT(fin->encoded_len, 0U);

        // Loss of the FIN-only frame: mark_failed resets fin_inflight_ so it re-encodes.
        ASSERT_TRUE(fiber::quic::QuicStreamSendQueueTestAccess::mark_failed(queue, fin->offset, fin->data_len, fin->fin)
                            .has_value());
        auto retransmit =
                fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), out.size());
        ASSERT_TRUE(retransmit.has_value());
        EXPECT_TRUE(retransmit->encoded);
        EXPECT_TRUE(retransmit->fin);
        EXPECT_EQ(retransmit->offset, 5U);

        // ACK of body and FIN clears the queue.
        ASSERT_TRUE(
                fiber::quic::QuicStreamSendQueueTestAccess::mark_acked(queue, body->offset, body->data_len, body->fin)
                        .has_value());
        ASSERT_TRUE(fiber::quic::QuicStreamSendQueueTestAccess::mark_acked(queue, retransmit->offset,
                                                                           retransmit->data_len, retransmit->fin)
                            .has_value());
        EXPECT_EQ(queue.buffered_bytes(), 0U);
        EXPECT_TRUE(queue.fin_acked());
        EXPECT_TRUE(queue.empty());
    });
}

TEST(QuicStreamSendQueueTest, AppendReturnsWouldBlockWhenBufferFull) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue queue(pool, {.buffer_limit = 5});

        ASSERT_TRUE(queue.try_append(iobuf_of("hello")).has_value());
        EXPECT_EQ(queue.buffer_available(), 0U);

        auto result = queue.try_append(iobuf_of("!"));
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), fiber::common::IoErr::WouldBlock);
    });
}

TEST(QuicStreamSendQueueTest, AckReleasesBufferedBytes) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue queue(pool, {.buffer_limit = 5});

        ASSERT_TRUE(queue.try_append(iobuf_of("hello")).has_value());

        std::array<std::uint8_t, 64> out{};
        auto encoded =
                fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), out.size());
        ASSERT_TRUE(encoded.has_value());
        ASSERT_TRUE(encoded->encoded);
        ASSERT_EQ(encoded->data_len, 5U);

        auto acked = fiber::quic::QuicStreamSendQueueTestAccess::mark_acked(queue, encoded->offset, encoded->data_len,
                                                                            encoded->fin);
        ASSERT_TRUE(acked.has_value());

        EXPECT_EQ(queue.buffer_available(), 5U);
        EXPECT_EQ(queue.inflight_bytes(), 0U);
        EXPECT_EQ(queue.ready_bytes(), 0U);
    });
}

TEST(QuicStreamSendQueueTest, AppendLargerThanBufferLimitFailsImmediately) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue queue(pool, {.buffer_limit = 2});

        auto result = queue.try_append(iobuf_of("abc"));
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), fiber::common::IoErr::MessageTooLarge);
    });
}

TEST(QuicStreamSendQueueTest, ResetClearsBufferedDataAndRejectsFurtherAppend) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue queue(pool, {.buffer_limit = 5});

        ASSERT_TRUE(queue.try_append(iobuf_of("hello")).has_value());

        auto reset = queue.reset(42);
        ASSERT_TRUE(reset.has_value());
        EXPECT_EQ(*reset, 5U);
        EXPECT_TRUE(queue.reset_sent());
        EXPECT_EQ(queue.final_size(), 5U);
        EXPECT_EQ(queue.reset_error_code(), 42U);
        EXPECT_EQ(queue.buffer_available(), 5U);

        auto append_after_reset = queue.try_append(iobuf_of("x"));
        ASSERT_FALSE(append_after_reset.has_value());
        EXPECT_EQ(append_after_reset.error(), fiber::common::IoErr::BrokenPipe);
    });
}

TEST(QuicStreamSendQueueTest, MarkFailedContinuesPastMergedNextExtent) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue queue(pool);

        ASSERT_TRUE(queue.try_append(iobuf_of("abcdef")).has_value());

        // Split one backing IoBuf into three inflight extents: [0..2], [2..4], [4..6].
        std::array<std::uint8_t, 64> out{};
        auto f1 = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), 4);
        ASSERT_TRUE(f1.has_value());
        ASSERT_TRUE(f1->encoded);
        ASSERT_EQ(f1->offset, 0U);
        ASSERT_EQ(f1->data_len, 2U);

        auto f2 = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), 5);
        ASSERT_TRUE(f2.has_value());
        ASSERT_TRUE(f2->encoded);
        ASSERT_EQ(f2->offset, 2U);
        ASSERT_EQ(f2->data_len, 2U);

        auto f3 = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), 5);
        ASSERT_TRUE(f3.has_value());
        ASSERT_TRUE(f3->encoded);
        ASSERT_EQ(f3->offset, 4U);
        ASSERT_EQ(f3->data_len, 2U);

        // Return middle extent to Ready: Inflight[0..2] -> Ready[2..4] -> Inflight[4..6].
        ASSERT_TRUE(fiber::quic::QuicStreamSendQueueTestAccess::mark_failed(queue, 2, 2, false).has_value());
        ASSERT_EQ(queue.inflight_bytes(), 4U);
        ASSERT_EQ(queue.ready_bytes(), 2U);
        ASSERT_EQ(queue.active_extent_count(), 3U);

        // Failing [0..6] merges [0..2] with Ready [2..4] (releasing node 2), and must still
        // visit and fail Inflight [4..6] rather than following released node 2 into pool free-list.
        ASSERT_TRUE(fiber::quic::QuicStreamSendQueueTestAccess::mark_failed(queue, 0, 6, false).has_value());
        EXPECT_EQ(queue.inflight_bytes(), 0U);
        EXPECT_EQ(queue.ready_bytes(), 6U);
        EXPECT_LE(queue.active_extent_count(), 2U);
    });
}

TEST(QuicStreamSendQueueTest, MarkFailedAfterMergeWithFullPoolDoesNotUseAfterFree) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue queue(pool);

        ASSERT_TRUE(queue.try_append(iobuf_of("abcdefgh")).has_value());

        // Split into Inflight[0..4] -> Ready[4..8] sharing the same backing IoBuf.
        std::array<std::uint8_t, 64> out{};
        auto f1 = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), 6);
        ASSERT_TRUE(f1.has_value());
        ASSERT_TRUE(f1->encoded);
        ASSERT_EQ(f1->offset, 0U);
        ASSERT_EQ(f1->data_len, 4U);
        ASSERT_EQ(queue.active_extent_count(), 2U);

        // Fill the node pool cache so pool.release(next) deletes the merged node immediately.
        std::vector<fiber::mem::IoBufNode *> fillers;
        fillers.reserve(fiber::mem::kIoBufNodePoolMaxCached);
        while (fillers.size() < fiber::mem::kIoBufNodePoolMaxCached) {
            auto *node = pool.alloc();
            ASSERT_NE(node, nullptr);
            fillers.push_back(node);
        }
        for (auto *node: fillers) {
            pool.release(node);
        }
        ASSERT_EQ(pool.cached_count(), fiber::mem::kIoBufNodePoolMaxCached);

        ASSERT_TRUE(fiber::quic::QuicStreamSendQueueTestAccess::mark_failed(queue, 0, 4, false).has_value());
        EXPECT_EQ(queue.inflight_bytes(), 0U);
        EXPECT_EQ(queue.ready_bytes(), 8U);
        EXPECT_EQ(queue.active_extent_count(), 1U);
    });
}

TEST(QuicStreamSendQueueTest, MarkFailedMergesBackwardAndForwardIntoSingleExtent) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue queue(pool);
        ASSERT_TRUE(queue.try_append(iobuf_of("abcdef")).has_value());

        std::array<std::uint8_t, 64> out{};
        auto f1 = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), 4);
        ASSERT_TRUE(f1.has_value());
        ASSERT_TRUE(f1->encoded);
        ASSERT_EQ(f1->offset, 0U);
        ASSERT_EQ(f1->data_len, 2U);

        auto f2 = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), 5);
        ASSERT_TRUE(f2.has_value());
        ASSERT_TRUE(f2->encoded);
        ASSERT_EQ(f2->offset, 2U);
        ASSERT_EQ(f2->data_len, 2U);

        auto f3 = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), 5);
        ASSERT_TRUE(f3.has_value());
        ASSERT_TRUE(f3->encoded);
        ASSERT_EQ(f3->offset, 4U);
        ASSERT_EQ(f3->data_len, 2U);

        // Ready[0..2] -> Inflight[2..4] -> Ready[4..6]
        ASSERT_TRUE(fiber::quic::QuicStreamSendQueueTestAccess::mark_failed(queue, 0, 2, false).has_value());
        ASSERT_TRUE(fiber::quic::QuicStreamSendQueueTestAccess::mark_failed(queue, 4, 2, false).has_value());
        ASSERT_EQ(queue.active_extent_count(), 3U);
        ASSERT_EQ(queue.inflight_bytes(), 2U);
        ASSERT_EQ(queue.ready_bytes(), 4U);

        // Failing the middle extent must merge backward with [0..2] and forward with [4..6].
        ASSERT_TRUE(fiber::quic::QuicStreamSendQueueTestAccess::mark_failed(queue, 2, 2, false).has_value());
        EXPECT_EQ(queue.active_extent_count(), 1U);
        EXPECT_EQ(queue.inflight_bytes(), 0U);
        EXPECT_EQ(queue.ready_bytes(), 6U);

        auto retry = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), out.size());
        ASSERT_TRUE(retry.has_value());
        ASSERT_TRUE(retry->encoded);
        EXPECT_EQ(retry->offset, 0U);
        EXPECT_EQ(retry->data_len, 6U);
    });
}

TEST(QuicStreamSendQueueTest, MarkFailedUpdatesReadyHeadWhenMergingWithOldReadyHead) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue queue(pool);
        ASSERT_TRUE(queue.try_append(iobuf_of("abcdef")).has_value());

        std::array<std::uint8_t, 64> out{};
        auto f1 = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), 4);
        ASSERT_TRUE(f1.has_value());
        ASSERT_TRUE(f1->encoded);
        ASSERT_EQ(f1->offset, 0U);
        ASSERT_EQ(f1->data_len, 2U);

        auto f2 = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), 5);
        ASSERT_TRUE(f2.has_value());
        ASSERT_TRUE(f2->encoded);
        ASSERT_EQ(f2->offset, 2U);
        ASSERT_EQ(f2->data_len, 2U);

        // Inflight[0..2] -> Inflight[2..4] -> Ready[4..6] (ready_head_ == [4..6]).
        ASSERT_EQ(queue.active_extent_count(), 3U);
        ASSERT_EQ(queue.inflight_bytes(), 4U);
        ASSERT_EQ(queue.ready_bytes(), 2U);

        // Failing [2..4] merges with old ready_head_ [4..6] (releasing [4..6]) and must update ready_head_ to [2..6].
        ASSERT_TRUE(fiber::quic::QuicStreamSendQueueTestAccess::mark_failed(queue, 2, 2, false).has_value());
        EXPECT_EQ(queue.active_extent_count(), 2U);
        EXPECT_EQ(queue.inflight_bytes(), 2U);
        EXPECT_EQ(queue.ready_bytes(), 4U);

        auto retry = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), out.size());
        ASSERT_TRUE(retry.has_value());
        ASSERT_TRUE(retry->encoded);
        EXPECT_EQ(retry->offset, 2U);
        EXPECT_EQ(retry->data_len, 4U);
    });
}

TEST(QuicStreamSendQueueTest, MarkAckedPreservesReadyHeadAcrossInterleavedExtents) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue queue(pool);
        ASSERT_TRUE(queue.try_append(iobuf_of("aa")).has_value());
        ASSERT_TRUE(queue.try_append(iobuf_of("bb")).has_value());
        ASSERT_TRUE(queue.try_append(iobuf_of("cc")).has_value());
        ASSERT_TRUE(queue.try_append(iobuf_of("dd")).has_value());

        std::array<std::uint8_t, 64> out{};
        auto f1 = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), 4);
        auto f2 = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), 5);
        auto f3 = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), 5);
        ASSERT_TRUE(f1.has_value() && f2.has_value() && f3.has_value());

        // Inflight[0..2] -> Ready[2..4] -> Inflight[4..6] -> Ready[6..8]
        ASSERT_TRUE(fiber::quic::QuicStreamSendQueueTestAccess::mark_failed(queue, 2, 2, false).has_value());
        ASSERT_EQ(queue.inflight_bytes(), 4U);
        ASSERT_EQ(queue.ready_bytes(), 4U);

        // Acking [0..2] and [4..6] must preserve ready_head_ at [2..4].
        ASSERT_TRUE(fiber::quic::QuicStreamSendQueueTestAccess::mark_acked(queue, 0, 2, false).has_value());
        ASSERT_TRUE(fiber::quic::QuicStreamSendQueueTestAccess::mark_acked(queue, 4, 2, false).has_value());
        EXPECT_EQ(queue.inflight_bytes(), 0U);
        EXPECT_EQ(queue.ready_bytes(), 4U);
        EXPECT_EQ(queue.active_extent_count(), 2U);

        auto next1 = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), out.size());
        auto next2 = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), out.size());
        ASSERT_TRUE(next1.has_value() && next1->encoded);
        ASSERT_TRUE(next2.has_value() && next2->encoded);
        EXPECT_EQ(next1->offset, 2U);
        EXPECT_EQ(next1->data_len, 2U);
        EXPECT_EQ(next2->offset, 6U);
        EXPECT_EQ(next2->data_len, 2U);
    });
}

TEST(QuicStreamSendQueueTest, CoalescesContiguousReadyExtentsAndSplitsFinalExtent) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue queue(pool);
        ASSERT_TRUE(queue.try_append(iobuf_of("ab")).has_value());
        ASSERT_TRUE(queue.try_append(iobuf_of("cd")).has_value());
        ASSERT_TRUE(queue.try_append(iobuf_of("efgh"), true).has_value());
        ASSERT_EQ(queue.active_extent_count(), 3U);

        // Capacity 8 at offset 0: type(1) + sid(1) + 6 bytes (no LEN) spans "ab"+"cd"+"ef".
        std::array<std::uint8_t, 64> out{};
        auto f1 = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), 8);
        ASSERT_TRUE(f1.has_value());
        ASSERT_TRUE(f1->encoded);
        EXPECT_EQ(f1->offset, 0U);
        EXPECT_EQ(f1->data_len, 6U);
        EXPECT_FALSE(f1->fin);
        EXPECT_FALSE(f1->has_length);
        EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(out.data() + 2), 6), "abcdef");
        EXPECT_EQ(queue.inflight_bytes(), 6U);
        EXPECT_EQ(queue.ready_bytes(), 2U);

        auto f2 = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), out.size());
        ASSERT_TRUE(f2.has_value());
        ASSERT_TRUE(f2->encoded);
        EXPECT_EQ(f2->offset, 6U);
        EXPECT_EQ(f2->data_len, 2U);
        EXPECT_TRUE(f2->fin);

        // Failing f1 must restore all 3 coalesced extents to Ready and allow re-encoding.
        ASSERT_TRUE(fiber::quic::QuicStreamSendQueueTestAccess::mark_failed(queue, f1->offset, f1->data_len, f1->fin)
                            .has_value());
        EXPECT_EQ(queue.ready_bytes(), 6U);
        EXPECT_EQ(queue.inflight_bytes(), 2U);

        auto retry = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), out.size());
        ASSERT_TRUE(retry.has_value());
        ASSERT_TRUE(retry->encoded);
        EXPECT_EQ(retry->offset, 0U);
        EXPECT_EQ(retry->data_len, 6U);
        EXPECT_FALSE(retry->fin);

        ASSERT_TRUE(fiber::quic::QuicStreamSendQueueTestAccess::mark_acked(queue, retry->offset, retry->data_len,
                                                                           retry->fin)
                            .has_value());
        ASSERT_TRUE(fiber::quic::QuicStreamSendQueueTestAccess::mark_acked(queue, f2->offset, f2->data_len, f2->fin)
                            .has_value());
        EXPECT_TRUE(queue.empty());
        EXPECT_EQ(queue.active_extent_count(), 0U);
    });
}

TEST(QuicStreamSendQueueTest, TryAppendBytesCoalescesIntoUniqueTailAndPreservesOffsetAfterGapAck) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue queue(pool);

        ASSERT_TRUE(queue.try_append_bytes("hel", 3).has_value());
        ASSERT_TRUE(queue.try_append_bytes("lo ", 3).has_value());
        ASSERT_TRUE(queue.try_append_bytes("world", 5).has_value());
        EXPECT_EQ(queue.active_extent_count(), 1U);
        EXPECT_EQ(queue.ready_bytes(), 11U);

        // Split [0..4] and [4..11], ACK [4..11] and fail [0..4] so tail_ ends at 4 while total_appended_bytes_ == 11.
        std::array<std::uint8_t, 64> out{};
        auto f1 = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), 6);
        ASSERT_TRUE(f1.has_value() && f1->encoded && f1->data_len == 4U);
        auto f2 = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), out.size());
        ASSERT_TRUE(f2.has_value() && f2->encoded && f2->offset == 4U && f2->data_len == 7U);
        ASSERT_TRUE(fiber::quic::QuicStreamSendQueueTestAccess::mark_acked(queue, 4, 7, false).has_value());
        ASSERT_TRUE(fiber::quic::QuicStreamSendQueueTestAccess::mark_failed(queue, 0, 4, false).has_value());
        ASSERT_EQ(queue.active_extent_count(), 1U);

        // Appending new bytes at offset 11 must NOT coalesce onto tail_ [0..4].
        ASSERT_TRUE(queue.try_append_bytes("!", 1, true).has_value());
        EXPECT_EQ(queue.active_extent_count(), 2U);

        auto r1 = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), out.size());
        ASSERT_TRUE(r1.has_value() && r1->encoded);
        EXPECT_EQ(r1->offset, 0U);
        EXPECT_EQ(r1->data_len, 4U);
        EXPECT_FALSE(r1->fin);

        auto r2 = fiber::quic::QuicStreamSendQueueTestAccess::encode_stream_frame(queue, 4, out.data(), out.size());
        ASSERT_TRUE(r2.has_value() && r2->encoded);
        EXPECT_EQ(r2->offset, 11U);
        EXPECT_EQ(r2->data_len, 1U);
        EXPECT_TRUE(r2->fin);
    });
}

TEST(QuicStreamSendQueueTest, TryAppendRvalueLeavesInputIntactOnWouldBlock) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue queue(pool, {.buffer_limit = 4});
        ASSERT_TRUE(queue.try_append(iobuf_of("abcd")).has_value());

        fiber::mem::IoBuf extra = iobuf_of("ef");
        auto blocked = queue.try_append(std::move(extra));
        ASSERT_FALSE(blocked.has_value());
        EXPECT_EQ(blocked.error(), fiber::common::IoErr::WouldBlock);
        // NOLINTNEXTLINE(bugprone-use-after-move)
        EXPECT_EQ(extra.readable(), 2U);
    });
}
