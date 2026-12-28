#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include <fiber/quic/QuicStreamSendQueue.h>
#include "LoopTestSupport.h"
#include "quic/QuicTransportCodec.h"

namespace fiber::quic {

struct QuicStreamSendQueueFrameTestAccess {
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

constexpr std::size_t kStreamDataBlockSize = static_cast<const std::size_t>(64 * 1024);

using QueueAccess = fiber::quic::QuicStreamSendQueueFrameTestAccess;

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

fiber::quic::QuicInputFrame parse_stream_frame(const std::uint8_t *data, std::size_t len) {
    fiber::quic::QuicReadCursor cursor(data, len);
    auto parsed = fiber::quic::quic_parse_frame(fiber::quic::QuicEncryptionLevel::Application, cursor);
    EXPECT_TRUE(parsed.has_value());
    EXPECT_EQ(cursor.remaining(), 0U);
    return parsed->frame;
}

std::string_view frame_data_view(const fiber::quic::QuicInputFrame &frame) {
    return {reinterpret_cast<const char *>(frame.data.data), frame.data.len};
}

TEST(QuicStreamSendQueueFrameTest, EncodesAppendedDataAsInflightAndAckReleasesIt) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue buffer(pool, {.buffer_limit = static_cast<std::size_t>(128 * 1024)});

        auto appended = buffer.try_append(iobuf_of("hello"));
        ASSERT_TRUE(appended.has_value());
        EXPECT_EQ(*appended, 5U);
        EXPECT_EQ(buffer.ready_bytes(), 5U);

        std::array<std::uint8_t, 64> out{};
        auto encoded = QueueAccess::encode_stream_frame(buffer, 4, out.data(), out.size());
        ASSERT_TRUE(encoded.has_value());
        ASSERT_TRUE(encoded->encoded);
        EXPECT_EQ(encoded->offset, 0U);
        EXPECT_EQ(encoded->data_len, 5U);
        EXPECT_FALSE(encoded->fin);
        EXPECT_EQ(buffer.ready_bytes(), 0U);
        EXPECT_EQ(buffer.inflight_bytes(), 5U);

        fiber::quic::QuicInputFrame frame = parse_stream_frame(out.data(), encoded->encoded_len);
        EXPECT_EQ(frame.u.stream.stream_id, 4U);
        EXPECT_EQ(frame.u.stream.offset, 0U);
        EXPECT_EQ(frame.u.stream.length, 5U);
        EXPECT_FALSE(frame.u.stream.fin);
        EXPECT_EQ(frame_data_view(frame), "hello");

        auto acked = QueueAccess::mark_acked(buffer, encoded->offset, encoded->data_len, encoded->fin);
        ASSERT_TRUE(acked.has_value());
        EXPECT_TRUE(buffer.empty());
        EXPECT_EQ(buffer.buffered_bytes(), 0U);
        EXPECT_EQ(buffer.active_extent_count(), 0U);
    });
}

TEST(QuicStreamSendQueueFrameTest, FailedRangeReturnsToReadyAndCanBeEncodedAgain) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue buffer(pool, {.buffer_limit = static_cast<std::size_t>(128 * 1024)});

        ASSERT_TRUE(buffer.try_append(iobuf_of("abcdef")).has_value());

        std::array<std::uint8_t, 6> out{};
        auto encoded = QueueAccess::encode_stream_frame(buffer, 4, out.data(), out.size());
        ASSERT_TRUE(encoded.has_value());
        ASSERT_TRUE(encoded->encoded);
        EXPECT_EQ(encoded->data_len, 4U);
        EXPECT_EQ(buffer.ready_bytes(), 2U);
        EXPECT_EQ(buffer.inflight_bytes(), 4U);

        auto failed = QueueAccess::mark_failed(buffer, encoded->offset, encoded->data_len, encoded->fin);
        ASSERT_TRUE(failed.has_value());
        EXPECT_EQ(buffer.ready_bytes(), 6U);
        EXPECT_EQ(buffer.inflight_bytes(), 0U);
        EXPECT_EQ(buffer.active_extent_count(), 1U);

        std::array<std::uint8_t, 64> retry{};
        auto retried = QueueAccess::encode_stream_frame(buffer, 4, retry.data(), retry.size());
        ASSERT_TRUE(retried.has_value());
        ASSERT_TRUE(retried->encoded);
        EXPECT_EQ(retried->offset, 0U);
        EXPECT_EQ(retried->data_len, 6U);

        fiber::quic::QuicInputFrame frame = parse_stream_frame(retry.data(), retried->encoded_len);
        EXPECT_EQ(frame_data_view(frame), "abcdef");
    });
}

TEST(QuicStreamSendQueueFrameTest, EncodeFrameMarksInflightAndFailedRangeReturnsReady) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue buffer(pool, {.buffer_limit = static_cast<std::size_t>(128 * 1024)});

        ASSERT_TRUE(buffer.try_append(iobuf_of("abcdef")).has_value());

        std::array<std::uint8_t, 6> out{};
        auto encoded = QueueAccess::encode_stream_frame(buffer, 4, out.data(), out.size());
        ASSERT_TRUE(encoded.has_value());
        ASSERT_TRUE(encoded->encoded);
        EXPECT_EQ(encoded->offset, 0U);
        EXPECT_EQ(encoded->data_len, 4U);
        EXPECT_FALSE(encoded->has_length);
        EXPECT_EQ(buffer.ready_bytes(), 2U);
        EXPECT_EQ(buffer.inflight_bytes(), 4U);

        fiber::quic::QuicInputFrame frame = parse_stream_frame(out.data(), encoded->encoded_len);
        EXPECT_EQ(frame_data_view(frame), "abcd");

        auto failed = QueueAccess::mark_failed(buffer, encoded->offset, encoded->data_len, encoded->fin);
        ASSERT_TRUE(failed.has_value());
        EXPECT_EQ(buffer.ready_bytes(), 6U);
        EXPECT_EQ(buffer.inflight_bytes(), 0U);
    });
}

TEST(QuicStreamSendQueueFrameTest, InsufficientCapacityDoesNotChangeState) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue buffer(pool, {.buffer_limit = static_cast<std::size_t>(128 * 1024)});

        ASSERT_TRUE(buffer.try_append(iobuf_of("abc")).has_value());

        std::array<std::uint8_t, 2> out{};
        auto encoded = QueueAccess::encode_stream_frame(buffer, 4, out.data(), out.size());
        ASSERT_TRUE(encoded.has_value());
        EXPECT_FALSE(encoded->encoded);
        EXPECT_EQ(buffer.ready_bytes(), 3U);
        EXPECT_EQ(buffer.inflight_bytes(), 0U);
    });
}

TEST(QuicStreamSendQueueFrameTest, LargeIoBufAppendsAsSingleExtent) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue buffer(pool, {.buffer_limit = static_cast<std::size_t>(128 * 1024)});

        std::string payload(kStreamDataBlockSize + 17, 'x');
        auto appended = buffer.try_append(iobuf_of(payload));
        ASSERT_TRUE(appended.has_value());
        EXPECT_EQ(*appended, payload.size());
        EXPECT_EQ(buffer.active_extent_count(), 1U);
        EXPECT_EQ(buffer.ready_bytes(), payload.size());
    });
}

TEST(QuicStreamSendQueueFrameTest, FailedPartialEncodeMergesReadySlicesFromSameIoBuf) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue buffer(pool, {.buffer_limit = static_cast<std::size_t>(128 * 1024)});

        ASSERT_TRUE(buffer.try_append(iobuf_of("abcdef")).has_value());

        std::array<std::uint8_t, 5> out{};
        auto encoded = QueueAccess::encode_stream_frame(buffer, 4, out.data(), out.size());
        ASSERT_TRUE(encoded.has_value());
        ASSERT_TRUE(encoded->encoded);
        EXPECT_EQ(encoded->data_len, 3U);
        EXPECT_EQ(buffer.active_extent_count(), 2U);

        auto failed = QueueAccess::mark_failed(buffer, encoded->offset, encoded->data_len, encoded->fin);
        ASSERT_TRUE(failed.has_value());
        EXPECT_EQ(buffer.active_extent_count(), 1U);
        EXPECT_EQ(buffer.ready_bytes(), 6U);
    });
}

TEST(QuicStreamSendQueueFrameTest, SeparateIoBufAppendsRemainSeparateReadyExtents) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue buffer(pool, {.buffer_limit = static_cast<std::size_t>(128 * 1024)});

        ASSERT_TRUE(buffer.try_append(iobuf_of("abc")).has_value());
        ASSERT_TRUE(buffer.try_append(iobuf_of("def")).has_value());

        EXPECT_EQ(buffer.buffered_bytes(), 6U);
        EXPECT_EQ(buffer.ready_bytes(), 6U);
        EXPECT_EQ(buffer.active_extent_count(), 2U);
    });
}

TEST(QuicStreamSendQueueFrameTest, AdjacentAppendAfterTailBecameInflightRemainsEncodable) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue buffer(pool, {.buffer_limit = static_cast<std::size_t>(128 * 1024)});
        fiber::mem::IoBuf storage = iobuf_of("abcdef");
        ASSERT_TRUE(storage);

        fiber::mem::IoBuf first_slice = storage.retain_slice(0, 3);
        fiber::mem::IoBuf second_slice = storage.retain_slice(3, 3);
        ASSERT_TRUE(buffer.try_append(first_slice).has_value());

        std::array<std::uint8_t, 64> out{};
        auto first = QueueAccess::encode_stream_frame(buffer, 4, out.data(), out.size());
        ASSERT_TRUE(first.has_value());
        ASSERT_TRUE(first->encoded);
        EXPECT_EQ(first->data_len, 3U);
        EXPECT_EQ(buffer.ready_bytes(), 0U);
        EXPECT_EQ(buffer.inflight_bytes(), 3U);

        ASSERT_TRUE(buffer.try_append(second_slice, true).has_value());
        EXPECT_EQ(buffer.ready_bytes(), 3U);
        EXPECT_EQ(buffer.inflight_bytes(), 3U);
        EXPECT_EQ(buffer.active_extent_count(), 2U);

        auto second = QueueAccess::encode_stream_frame(buffer, 4, out.data(), out.size());
        ASSERT_TRUE(second.has_value());
        ASSERT_TRUE(second->encoded);
        EXPECT_EQ(second->offset, 3U);
        EXPECT_EQ(second->data_len, 3U);
        EXPECT_TRUE(second->fin);

        ASSERT_TRUE(QueueAccess::mark_acked(buffer, first->offset, first->data_len, first->fin).has_value());
        ASSERT_TRUE(QueueAccess::mark_acked(buffer, second->offset, second->data_len, second->fin).has_value());
        EXPECT_TRUE(buffer.empty());
    });
}

TEST(QuicStreamSendQueueFrameTest, AdjacentChainAppendAfterTailBecameInflightRemainsEncodable) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue buffer(pool, {.buffer_limit = static_cast<std::size_t>(128 * 1024)});
        fiber::mem::IoBuf storage = iobuf_of("abcdef");
        ASSERT_TRUE(storage);

        fiber::mem::IoBufChain first_chain;
        ASSERT_TRUE(first_chain.append(storage.retain_slice(0, 3)));
        ASSERT_TRUE(buffer.try_append_chain(first_chain).has_value());

        std::array<std::uint8_t, 64> out{};
        auto first = QueueAccess::encode_stream_frame(buffer, 4, out.data(), out.size());
        ASSERT_TRUE(first.has_value());
        ASSERT_TRUE(first->encoded);
        EXPECT_EQ(first->data_len, 3U);
        EXPECT_EQ(buffer.ready_bytes(), 0U);
        EXPECT_EQ(buffer.inflight_bytes(), 3U);

        fiber::mem::IoBufChain second_chain;
        ASSERT_TRUE(second_chain.append(storage.retain_slice(3, 3)));
        second_chain.mark_complete();
        ASSERT_TRUE(buffer.try_append_chain(second_chain).has_value());
        EXPECT_EQ(buffer.ready_bytes(), 3U);
        EXPECT_EQ(buffer.inflight_bytes(), 3U);
        EXPECT_EQ(buffer.active_extent_count(), 2U);

        auto second = QueueAccess::encode_stream_frame(buffer, 4, out.data(), out.size());
        ASSERT_TRUE(second.has_value());
        ASSERT_TRUE(second->encoded);
        EXPECT_EQ(second->offset, 3U);
        EXPECT_EQ(second->data_len, 3U);
        EXPECT_TRUE(second->fin);

        ASSERT_TRUE(QueueAccess::mark_acked(buffer, first->offset, first->data_len, first->fin).has_value());
        ASSERT_TRUE(QueueAccess::mark_acked(buffer, second->offset, second->data_len, second->fin).has_value());
        EXPECT_TRUE(buffer.empty());
    });
}

TEST(QuicStreamSendQueueFrameTest, FinalDataCarriesFinUntilAcked) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue buffer(pool, {.buffer_limit = static_cast<std::size_t>(128 * 1024)});

        auto appended = buffer.try_append(iobuf_of("done"), true);
        ASSERT_TRUE(appended.has_value());
        EXPECT_TRUE(buffer.has_final_size());
        EXPECT_EQ(buffer.final_size(), 4U);

        std::array<std::uint8_t, 64> out{};
        auto encoded = QueueAccess::encode_stream_frame(buffer, 8, out.data(), out.size());
        ASSERT_TRUE(encoded.has_value());
        ASSERT_TRUE(encoded->encoded);
        EXPECT_EQ(encoded->offset, 0U);
        EXPECT_EQ(encoded->data_len, 4U);
        EXPECT_TRUE(encoded->fin);

        fiber::quic::QuicInputFrame frame = parse_stream_frame(out.data(), encoded->encoded_len);
        EXPECT_TRUE(frame.u.stream.fin);
        EXPECT_EQ(frame_data_view(frame), "done");

        auto acked = QueueAccess::mark_acked(buffer, encoded->offset, encoded->data_len, encoded->fin);
        ASSERT_TRUE(acked.has_value());
        EXPECT_TRUE(buffer.has_final_size());
        EXPECT_EQ(buffer.final_size(), 4U);
        EXPECT_TRUE(buffer.empty());
    });
}

TEST(QuicStreamSendQueueFrameTest, RetransmittedPrefixDoesNotCarryFinForLargerFinalSize) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue buffer(pool, {.buffer_limit = static_cast<std::size_t>(128 * 1024)});

        ASSERT_TRUE(buffer.try_append(iobuf_of("abcdef")).has_value());

        std::array<std::uint8_t, 5> prefix_out{};
        auto prefix = QueueAccess::encode_stream_frame(buffer, 4, prefix_out.data(), prefix_out.size());
        ASSERT_TRUE(prefix.has_value());
        ASSERT_TRUE(prefix->encoded);
        EXPECT_EQ(prefix->offset, 0U);
        EXPECT_EQ(prefix->data_len, 3U);
        EXPECT_FALSE(prefix->fin);

        std::array<std::uint8_t, 64> suffix_out{};
        auto suffix = QueueAccess::encode_stream_frame(buffer, 4, suffix_out.data(), suffix_out.size());
        ASSERT_TRUE(suffix.has_value());
        ASSERT_TRUE(suffix->encoded);
        EXPECT_EQ(suffix->offset, 3U);
        EXPECT_EQ(suffix->data_len, 3U);
        EXPECT_FALSE(suffix->fin);

        ASSERT_TRUE(buffer.try_append(fiber::mem::IoBuf{}, true).has_value());
        EXPECT_EQ(buffer.final_size(), 6U);

        ASSERT_TRUE(QueueAccess::mark_acked(buffer, suffix->offset, suffix->data_len, suffix->fin).has_value());
        ASSERT_TRUE(QueueAccess::mark_failed(buffer, prefix->offset, prefix->data_len, prefix->fin).has_value());

        std::array<std::uint8_t, 64> retry_out{};
        auto retry = QueueAccess::encode_stream_frame(buffer, 4, retry_out.data(), retry_out.size());
        ASSERT_TRUE(retry.has_value());
        ASSERT_TRUE(retry->encoded);
        EXPECT_EQ(retry->offset, 0U);
        EXPECT_EQ(retry->data_len, 3U);
        EXPECT_FALSE(retry->fin);

        ASSERT_TRUE(QueueAccess::mark_acked(buffer, retry->offset, retry->data_len, retry->fin).has_value());

        auto fin = QueueAccess::encode_stream_frame(buffer, 4, retry_out.data(), retry_out.size());
        ASSERT_TRUE(fin.has_value());
        ASSERT_TRUE(fin->encoded);
        EXPECT_EQ(fin->offset, 6U);
        EXPECT_EQ(fin->data_len, 0U);
        EXPECT_TRUE(fin->fin);
    });
}

TEST(QuicStreamSendQueueFrameTest, AppendChainTakesReadableNodesAndUsesCompleteAsFin) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue buffer(pool, {.buffer_limit = static_cast<std::size_t>(128 * 1024)});
        fiber::mem::IoBufChain chain;

        ASSERT_TRUE(chain.append(iobuf_of("ab")));
        ASSERT_TRUE(chain.append(iobuf_of("cd")));
        chain.mark_complete();

        auto appended = buffer.try_append_chain(chain);
        ASSERT_TRUE(appended.has_value());
        EXPECT_EQ(*appended, 4U);
        EXPECT_TRUE(chain.empty());
        EXPECT_FALSE(chain.complete());
        EXPECT_EQ(buffer.ready_bytes(), 4U);
        EXPECT_TRUE(buffer.has_final_size());
        EXPECT_EQ(buffer.final_size(), 4U);

        std::array<std::uint8_t, 64> out{};
        auto encoded = QueueAccess::encode_stream_frame(buffer, 8, out.data(), out.size());
        ASSERT_TRUE(encoded.has_value());
        ASSERT_TRUE(encoded->encoded);
        EXPECT_EQ(encoded->data_len, 4U);
        EXPECT_TRUE(encoded->fin);

        fiber::quic::QuicInputFrame frame = parse_stream_frame(out.data(), encoded->encoded_len);
        EXPECT_EQ(frame_data_view(frame), "abcd");
        EXPECT_TRUE(frame.u.stream.fin);

        ASSERT_TRUE(QueueAccess::mark_acked(buffer, encoded->offset, encoded->data_len, encoded->fin).has_value());
        EXPECT_TRUE(buffer.empty());
        EXPECT_TRUE(buffer.fin_acked());
    });
}

TEST(QuicStreamSendQueueFrameTest, AppendCompleteEmptyChainProducesFinOnlyFrame) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue buffer(pool, {.buffer_limit = static_cast<std::size_t>(128 * 1024)});
        fiber::mem::IoBufChain chain;
        chain.mark_complete();

        auto appended = buffer.try_append_chain(chain);
        ASSERT_TRUE(appended.has_value());
        EXPECT_EQ(*appended, 0U);
        EXPECT_FALSE(chain.complete());
        EXPECT_TRUE(buffer.has_final_size());
        EXPECT_EQ(buffer.final_size(), 0U);

        std::array<std::uint8_t, 64> out{};
        auto encoded = QueueAccess::encode_stream_frame(buffer, 12, out.data(), out.size());
        ASSERT_TRUE(encoded.has_value());
        ASSERT_TRUE(encoded->encoded);
        EXPECT_EQ(encoded->data_len, 0U);
        EXPECT_TRUE(encoded->fin);
        EXPECT_TRUE(encoded->has_length);
        const auto frame = parse_stream_frame(out.data(), encoded->encoded_len);
        EXPECT_TRUE(frame.u.stream.has_length);
        EXPECT_EQ(frame.u.stream.length, 0U);
    });
}

TEST(QuicStreamSendQueueFrameTest, FinOnlyRequiresCapacityForExplicitZeroLength) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        for (const std::uint64_t stream_id: {0ULL, 64ULL}) {
            for (const std::size_t body_size: {0U, 64U}) {
                fiber::quic::QuicStreamSendQueue buffer(pool);
                std::array<std::uint8_t, 128> out{};
                if (body_size != 0) {
                    ASSERT_TRUE(buffer.try_append(iobuf_of(std::string(body_size, 'x'))));
                    auto body = QueueAccess::encode_stream_frame(buffer, stream_id, out.data(), out.size());
                    ASSERT_TRUE(body.has_value());
                    ASSERT_TRUE(body->encoded);
                    ASSERT_EQ(body->data_len, body_size);
                }
                ASSERT_TRUE(buffer.try_append(fiber::mem::IoBuf{}, true));
                const std::size_t capacity = 1 + fiber::quic::quic_varint_len(stream_id) + 1 +
                                             (body_size == 0 ? 0 : fiber::quic::quic_varint_len(body_size));
                auto short_frame = QueueAccess::encode_stream_frame(buffer, stream_id, out.data(), capacity - 1);
                ASSERT_TRUE(short_frame.has_value());
                EXPECT_FALSE(short_frame->encoded);
                EXPECT_EQ(buffer.final_size(), body_size);
                EXPECT_EQ(buffer.inflight_bytes(), body_size);
                EXPECT_FALSE(buffer.fin_acked());

                auto encoded = QueueAccess::encode_stream_frame(buffer, stream_id, out.data(), capacity);
                ASSERT_TRUE(encoded.has_value());
                ASSERT_TRUE(encoded->encoded);
                EXPECT_EQ(encoded->encoded_len, capacity);
                const auto frame = parse_stream_frame(out.data(), encoded->encoded_len);
                EXPECT_TRUE(frame.u.stream.has_length);
                EXPECT_TRUE(frame.u.stream.fin);
                EXPECT_EQ(frame.u.stream.offset, body_size);
                EXPECT_EQ(frame.u.stream.length, 0U);
            }
        }
    });
}

TEST(QuicStreamSendQueueFrameTest, FinOnlyFrameCanFailAndRetry) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue buffer(pool, {.buffer_limit = static_cast<std::size_t>(128 * 1024)});

        ASSERT_TRUE(buffer.try_append(fiber::mem::IoBuf{}, true).has_value());

        std::array<std::uint8_t, 64> out{};
        auto encoded = QueueAccess::encode_stream_frame(buffer, 12, out.data(), out.size());
        ASSERT_TRUE(encoded.has_value());
        ASSERT_TRUE(encoded->encoded);
        EXPECT_EQ(encoded->offset, 0U);
        EXPECT_EQ(encoded->data_len, 0U);
        EXPECT_TRUE(encoded->fin);
        EXPECT_FALSE(buffer.empty());

        fiber::quic::QuicInputFrame frame = parse_stream_frame(out.data(), encoded->encoded_len);
        EXPECT_TRUE(frame.u.stream.fin);
        EXPECT_TRUE(frame.u.stream.has_length);
        EXPECT_EQ(frame.u.stream.length, 0U);

        ASSERT_TRUE(QueueAccess::mark_failed(buffer, encoded->offset, encoded->data_len, encoded->fin).has_value());
        auto retried = QueueAccess::encode_stream_frame(buffer, 12, out.data(), out.size());
        ASSERT_TRUE(retried.has_value());
        ASSERT_TRUE(retried->encoded);
        EXPECT_TRUE(retried->fin);
        const auto retry_frame = parse_stream_frame(out.data(), retried->encoded_len);
        EXPECT_TRUE(retry_frame.u.stream.has_length);
        EXPECT_EQ(retry_frame.u.stream.offset + retry_frame.u.stream.length,
                  frame.u.stream.offset + frame.u.stream.length);

        ASSERT_TRUE(QueueAccess::mark_acked(buffer, retried->offset, retried->data_len, retried->fin).has_value());
        EXPECT_TRUE(buffer.has_final_size());
        EXPECT_EQ(buffer.final_size(), 0U);
        EXPECT_TRUE(buffer.empty());
    });
}

TEST(QuicStreamSendQueueFrameTest, OmitsLengthFieldWhenPayloadFillsBuffer) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue buffer(pool, {.buffer_limit = static_cast<std::size_t>(128 * 1024)});

        // 20 bytes of data — more than any reasonable header, so the buffer-filling path triggers.
        ASSERT_TRUE(buffer.try_append(iobuf_of("01234567890123456789")).has_value());

        // capacity = 22: header (type=1 + stream_id=1) = 2, so remaining = 20 = available → no LEN.
        constexpr std::size_t capacity = 22;
        std::array<std::uint8_t, capacity> out{};
        auto encoded = QueueAccess::encode_stream_frame(buffer, 4, out.data(), out.size());
        ASSERT_TRUE(encoded.has_value());
        ASSERT_TRUE(encoded->encoded);
        EXPECT_EQ(encoded->data_len, 20U);
        EXPECT_EQ(encoded->encoded_len, capacity); // fills buffer exactly

        // Verify LEN bit (0x02) is NOT set in the type byte.
        EXPECT_EQ(out[0] & 0x02, 0U);

        // Parser must reconstruct the frame correctly using remaining bytes as length.
        fiber::quic::QuicInputFrame frame = parse_stream_frame(out.data(), encoded->encoded_len);
        EXPECT_EQ(frame.u.stream.stream_id, 4U);
        EXPECT_EQ(frame.u.stream.offset, 0U);
        EXPECT_EQ(frame.u.stream.length, 20U);
        EXPECT_FALSE(frame.u.stream.fin);
        EXPECT_FALSE(frame.u.stream.has_length);
        EXPECT_EQ(frame_data_view(frame), "01234567890123456789");
    });
}

TEST(QuicStreamSendQueueFrameTest, IncludesLengthFieldWhenPayloadDoesNotFillBuffer) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue buffer(pool, {.buffer_limit = static_cast<std::size_t>(128 * 1024)});

        ASSERT_TRUE(buffer.try_append(iobuf_of("hi")).has_value());

        // capacity = 64 but only 2 bytes of data → cannot fill → LEN must be set.
        std::array<std::uint8_t, 64> out{};
        auto encoded = QueueAccess::encode_stream_frame(buffer, 4, out.data(), out.size());
        ASSERT_TRUE(encoded.has_value());
        ASSERT_TRUE(encoded->encoded);
        EXPECT_EQ(encoded->data_len, 2U);

        // Verify LEN bit (0x02) IS set in the type byte.
        EXPECT_EQ(out[0] & 0x02, 0x02U);

        fiber::quic::QuicInputFrame frame = parse_stream_frame(out.data(), encoded->encoded_len);
        EXPECT_TRUE(frame.u.stream.has_length);
        EXPECT_EQ(frame.u.stream.length, 2U);
        EXPECT_EQ(frame_data_view(frame), "hi");
    });
}

// A length-prefixed STREAM frame stops short of the packet, and at a varint
// boundary the payload's own encoded size decides whether it fits: with 65
// bytes of room 64 needs two length bytes (2 + 64 > 65) while 63 needs one.
// Solving that by stepping the payload against its encoded size has no fixed
// point there and settled on 64, a frame one byte wider than the packet.
TEST(QuicStreamSendQueueFrameTest, ShortFrameTakesTheWidestPayloadThatFitsAtAVarintBoundary) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        // ready bytes, packet capacity, expected payload, length-field size. The
        // header is the type byte plus the one-byte stream id.
        struct Case {
            std::size_t ready;
            std::size_t capacity;
            std::size_t payload;
            std::size_t len_bytes;
        };
        constexpr Case kCases[]{
                // 64 ready, one byte short of the room: the boundary.
                Case{.ready = 64, .capacity = 67, .payload = 63, .len_bytes = 1},
                // 64 ready with room for a two-byte length.
                Case{.ready = 64, .capacity = 68, .payload = 64, .len_bytes = 2},
                // 16384 ready, one byte short of the room: the next boundary.
                Case{.ready = 16384, .capacity = 16387, .payload = 16383, .len_bytes = 2},
                // 16384 ready with room for a four-byte length.
                Case{.ready = 16384, .capacity = 16390, .payload = 16384, .len_bytes = 4},
        };
        for (const Case &item: kCases) {
            SCOPED_TRACE("ready=" + std::to_string(item.ready) + " capacity=" + std::to_string(item.capacity));
            fiber::quic::QuicStreamSendQueue buffer(pool, {.buffer_limit = static_cast<std::size_t>(256 * 1024)});
            const std::string bytes(item.ready, 'x');
            ASSERT_TRUE(buffer.try_append(iobuf_of(bytes)).has_value());

            std::vector<std::uint8_t> out(item.capacity);
            auto encoded = QueueAccess::encode_stream_frame(buffer, 4, out.data(), out.size());
            ASSERT_TRUE(encoded.has_value());
            ASSERT_TRUE(encoded->encoded);
            EXPECT_TRUE(encoded->has_length);
            EXPECT_EQ(encoded->data_len, item.payload);
            EXPECT_EQ(encoded->encoded_len, 2 + item.len_bytes + item.payload);
            EXPECT_LE(encoded->encoded_len, out.size());
            EXPECT_EQ(buffer.ready_bytes(), item.ready - item.payload);
            EXPECT_EQ(buffer.inflight_bytes(), item.payload);

            fiber::quic::QuicInputFrame frame = parse_stream_frame(out.data(), encoded->encoded_len);
            EXPECT_TRUE(frame.u.stream.has_length);
            EXPECT_EQ(frame.u.stream.length, item.payload);
            EXPECT_EQ(frame_data_view(frame), bytes.substr(0, item.payload));

            // Whatever did not fit stays ready for the next packet.
            if (item.ready > item.payload) {
                auto rest = QueueAccess::encode_stream_frame(buffer, 4, out.data(), out.size());
                ASSERT_TRUE(rest.has_value());
                ASSERT_TRUE(rest->encoded);
                EXPECT_EQ(rest->offset, item.payload);
                EXPECT_EQ(rest->data_len, item.ready - item.payload);
            }
        }
    });
}

TEST(QuicStreamSendQueueFrameTest, OmitsLengthWithOffsetAndFin) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue buffer(pool, {.buffer_limit = static_cast<std::size_t>(128 * 1024)});

        // Append first 5 bytes without FIN, encode it, then append 5 more bytes with FIN.
        ASSERT_TRUE(buffer.try_append(iobuf_of("abcde")).has_value());

        // First frame: encode 5 bytes at offset 0 with large capacity → uses LEN.
        std::array<std::uint8_t, 64> out1{};
        auto enc1 = QueueAccess::encode_stream_frame(buffer, 4, out1.data(), out1.size());
        ASSERT_TRUE(enc1.has_value());
        ASSERT_TRUE(enc1->encoded);
        EXPECT_EQ(enc1->offset, 0U);
        EXPECT_EQ(enc1->data_len, 5U);
        EXPECT_FALSE(enc1->fin);
        ASSERT_TRUE(QueueAccess::mark_acked(buffer, enc1->offset, enc1->data_len, enc1->fin).has_value());

        ASSERT_TRUE(buffer.try_append(iobuf_of("fghij"), true).has_value());

        // Second frame: 5 bytes at offset 5 with FIN.
        // capacity=8: header(type=1 + sid=1 + off=1)=3, remaining=5=available → no LEN.
        std::array<std::uint8_t, 8> out2{};
        auto enc2 = QueueAccess::encode_stream_frame(buffer, 4, out2.data(), out2.size());
        ASSERT_TRUE(enc2.has_value());
        ASSERT_TRUE(enc2->encoded);
        EXPECT_EQ(enc2->offset, 5U);
        EXPECT_EQ(enc2->data_len, 5U);
        EXPECT_TRUE(enc2->fin);
        EXPECT_EQ(enc2->encoded_len, 8U); // fills buffer exactly

        // LEN bit must not be set, but OFF and FIN bits must be set.
        EXPECT_EQ(out2[0] & 0x02, 0U); // no LEN
        EXPECT_NE(out2[0] & 0x04, 0U); // has OFF
        EXPECT_NE(out2[0] & 0x01, 0U); // has FIN

        fiber::quic::QuicInputFrame frame = parse_stream_frame(out2.data(), enc2->encoded_len);
        EXPECT_EQ(frame.u.stream.offset, 5U);
        EXPECT_EQ(frame.u.stream.length, 5U);
        EXPECT_TRUE(frame.u.stream.fin);
        EXPECT_FALSE(frame.u.stream.has_length);
        EXPECT_EQ(frame_data_view(frame), "fghij");
    });
}

TEST(QuicStreamSendQueueFrameTest, ResetBeforeFinRecordsFinalSizeAndReleasesBufferedData) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue buffer(pool, {.buffer_limit = static_cast<std::size_t>(128 * 1024)});

        ASSERT_TRUE(buffer.try_append(iobuf_of("abcdef")).has_value());

        std::array<std::uint8_t, 6> out{};
        auto encoded = QueueAccess::encode_stream_frame(buffer, 4, out.data(), out.size());
        ASSERT_TRUE(encoded.has_value());
        ASSERT_TRUE(encoded->encoded);
        EXPECT_EQ(buffer.ready_bytes(), 2U);
        EXPECT_EQ(buffer.inflight_bytes(), 4U);

        auto final_size = buffer.reset(42);
        ASSERT_TRUE(final_size.has_value());
        EXPECT_EQ(*final_size, 6U);
        EXPECT_TRUE(buffer.reset_sent());
        EXPECT_TRUE(buffer.has_final_size());
        EXPECT_EQ(buffer.final_size(), 6U);
        EXPECT_EQ(buffer.reset_error_code(), 42U);
        EXPECT_TRUE(buffer.empty());
        EXPECT_EQ(buffer.buffered_bytes(), 0U);
        EXPECT_EQ(buffer.active_extent_count(), 0U);

        auto append_after_reset = buffer.try_append(iobuf_of("x"));
        ASSERT_FALSE(append_after_reset.has_value());
        EXPECT_EQ(append_after_reset.error(), fiber::common::IoErr::BrokenPipe);

        std::array<std::uint8_t, 64> retry{};
        auto after_reset = QueueAccess::encode_stream_frame(buffer, 4, retry.data(), retry.size());
        ASSERT_TRUE(after_reset.has_value());
        EXPECT_FALSE(after_reset->encoded);

        EXPECT_TRUE(QueueAccess::mark_acked(buffer, encoded->offset, encoded->data_len, encoded->fin).has_value());
        EXPECT_TRUE(QueueAccess::mark_failed(buffer, encoded->offset, encoded->data_len, encoded->fin).has_value());
    });
}

TEST(QuicStreamSendQueueFrameTest, ResetAfterUnackedFinTransitionsToReset) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue buffer(pool, {.buffer_limit = static_cast<std::size_t>(128 * 1024)});

        ASSERT_TRUE(buffer.try_append(iobuf_of("done"), true).has_value());

        std::array<std::uint8_t, 64> out{};
        auto encoded = QueueAccess::encode_stream_frame(buffer, 4, out.data(), out.size());
        ASSERT_TRUE(encoded.has_value());
        ASSERT_TRUE(encoded->encoded);
        ASSERT_TRUE(encoded->fin);

        auto reset = buffer.reset(42);
        ASSERT_TRUE(reset.has_value());
        EXPECT_EQ(*reset, 4U);
        EXPECT_TRUE(buffer.reset_sent());
        EXPECT_TRUE(buffer.has_final_size());
        EXPECT_EQ(buffer.final_size(), 4U);
        EXPECT_EQ(buffer.reset_error_code(), 42U);
        EXPECT_TRUE(buffer.empty());

        EXPECT_TRUE(QueueAccess::mark_acked(buffer, encoded->offset, encoded->data_len, encoded->fin).has_value());
        EXPECT_TRUE(QueueAccess::mark_failed(buffer, encoded->offset, encoded->data_len, encoded->fin).has_value());
    });
}

TEST(QuicStreamSendQueueFrameTest, TryAppendChainRespectsMaxBytesAndPreservesChainOnInvalid) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamSendQueue buffer(pool, {.buffer_limit = static_cast<std::size_t>(128 * 1024)});
        fiber::mem::IoBufChain chain;
        ASSERT_TRUE(chain.append(iobuf_of("ab")));
        ASSERT_TRUE(chain.append(iobuf_of("cdef")));
        chain.mark_complete();

        auto first = buffer.try_append_chain(chain, 4);
        ASSERT_TRUE(first.has_value());
        EXPECT_EQ(*first, 4U);
        EXPECT_EQ(buffer.ready_bytes(), 4U);
        EXPECT_FALSE(buffer.has_final_size());
        EXPECT_EQ(chain.readable_bytes(), 2U);
        EXPECT_TRUE(chain.complete());

        auto second = buffer.try_append_chain(chain, 10);
        ASSERT_TRUE(second.has_value());
        EXPECT_EQ(*second, 2U);
        EXPECT_EQ(buffer.ready_bytes(), 6U);
        EXPECT_TRUE(buffer.has_final_size());
        EXPECT_EQ(buffer.final_size(), 6U);
        EXPECT_TRUE(chain.empty());
        EXPECT_FALSE(chain.complete());

        fiber::mem::IoBufChain trailing;
        ASSERT_TRUE(trailing.append(iobuf_of("late")));
        trailing.mark_complete();
        auto rejected = buffer.try_append_chain(trailing, 2);
        ASSERT_FALSE(rejected.has_value());
        EXPECT_EQ(rejected.error(), fiber::common::IoErr::Invalid);
        EXPECT_EQ(trailing.readable_bytes(), 4U);
        EXPECT_TRUE(trailing.complete());
    });
}

} // namespace
