#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>

#include "LoopTestSupport.h"

#define private public
#include <fiber/quic/QuicStreamTable.h>
#undef private

namespace {

std::array<std::uint64_t, 3> find_colliding_stream_ids(std::size_t bucket_count) {
    std::array<std::uint64_t, 3> out{};
    const std::size_t target_bucket = fiber::quic::QuicStreamTable::hash_stream_id(0) & (bucket_count - 1U);
    std::size_t found = 0;

    for (std::uint64_t stream_id = 0; stream_id < 100000 && found < out.size(); ++stream_id) {
        if ((fiber::quic::QuicStreamTable::hash_stream_id(stream_id) & (bucket_count - 1U)) == target_bucket) {
            out[found++] = stream_id;
        }
    }

    EXPECT_EQ(found, out.size());
    return out;
}

void destroy_heap_stream(void * /*unused*/, fiber::quic::QuicStream &stream) noexcept { delete &stream; }

void noop_destroy_stream(void * /*unused*/, fiber::quic::QuicStream & /*unused*/) noexcept {}

fiber::quic::QuicStream::Lease make_stream(std::uint64_t stream_id, fiber::mem::IoBufNodePool & /*unused*/) {
    auto *stream = new fiber::quic::QuicStream(nullptr, destroy_heap_stream);
    stream->stream_id_ = stream_id;
    return fiber::quic::QuicStream::Lease::adopt(stream);
}

} // namespace

TEST(QuicStreamTest, ExposesStreamIdTypeAndSequence) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        fiber::quic::QuicStream client_bidi(nullptr, noop_destroy_stream);
        fiber::quic::QuicStream server_uni(nullptr, noop_destroy_stream);
        fiber::quic::QuicStream later_client_bidi(nullptr, noop_destroy_stream);
        client_bidi.stream_id_ = 0;
        server_uni.stream_id_ = 3;
        later_client_bidi.stream_id_ = 20;

        EXPECT_EQ(client_bidi.stream_id(), 0U);
        EXPECT_EQ(client_bidi.sequence(), 0U);
        EXPECT_EQ(client_bidi.type(), fiber::quic::QuicStreamType::Bidirectional);
        EXPECT_TRUE(client_bidi.bidirectional());
        EXPECT_FALSE(client_bidi.unidirectional());

        EXPECT_EQ(server_uni.sequence(), 0U);
        EXPECT_EQ(server_uni.type(), fiber::quic::QuicStreamType::Unidirectional);
        EXPECT_FALSE(server_uni.bidirectional());
        EXPECT_TRUE(server_uni.unidirectional());

        EXPECT_EQ(later_client_bidi.sequence(), 5U);
    });
}

TEST(QuicStreamTableTest, InitializesGrowableCapacityFromInitialStreamCapacity) {
    fiber::quic::QuicStreamTable table;

    ASSERT_TRUE(table.init(3));
    EXPECT_EQ(table.bucket_count(), 8U);
    EXPECT_TRUE(table.empty());
}

TEST(QuicStreamTableTest, InsertsFindsAndRejectsDuplicateStreamIds) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamTable table;
        ASSERT_TRUE(table.init(4));


        auto stream0 = make_stream(0, pool);
        auto stream4 = make_stream(4, pool);
        auto duplicate0 = make_stream(0, pool);
        auto *stream0_ptr = stream0.get();
        auto *stream4_ptr = stream4.get();

        EXPECT_TRUE(table.insert(std::move(stream0)));
        EXPECT_TRUE(table.insert(std::move(stream4)));
        EXPECT_FALSE(table.insert(std::move(duplicate0)));
        EXPECT_EQ(table.size(), 2U);
        EXPECT_EQ(table.find(0), stream0_ptr);
        EXPECT_EQ(table.find(4), stream4_ptr);
        EXPECT_EQ(table.find(8), nullptr);
    });
}

TEST(QuicStreamTableTest, GrowsWhenLoadFactorWouldExceedHalf) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamTable table;
        ASSERT_TRUE(table.init(1));


        auto stream0 = make_stream(0, pool);
        auto stream4 = make_stream(4, pool);
        auto stream8 = make_stream(8, pool);
        auto stream12 = make_stream(12, pool);
        auto stream16 = make_stream(16, pool);
        auto *stream0_ptr = stream0.get();
        auto *stream4_ptr = stream4.get();
        auto *stream8_ptr = stream8.get();
        auto *stream12_ptr = stream12.get();
        auto *stream16_ptr = stream16.get();
        const std::size_t initial_bucket_count = table.bucket_count();

        EXPECT_TRUE(table.insert(std::move(stream0)));
        EXPECT_TRUE(table.insert(std::move(stream4)));
        EXPECT_TRUE(table.insert(std::move(stream8)));
        EXPECT_TRUE(table.insert(std::move(stream12)));
        EXPECT_TRUE(table.insert(std::move(stream16)));

        EXPECT_GT(table.bucket_count(), initial_bucket_count);
        EXPECT_EQ(table.find(0), stream0_ptr);
        EXPECT_EQ(table.find(4), stream4_ptr);
        EXPECT_EQ(table.find(8), stream8_ptr);
        EXPECT_EQ(table.find(12), stream12_ptr);
        EXPECT_EQ(table.find(16), stream16_ptr);
    });
}

TEST(QuicStreamTableTest, EraseKeepsLaterCollisionsReachable) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamTable table;
        ASSERT_TRUE(table.init(4));


        const auto ids = find_colliding_stream_ids(table.bucket_count());
        auto stream_a = make_stream(ids[0], pool);
        auto stream_b = make_stream(ids[1], pool);
        auto stream_c = make_stream(ids[2], pool);
        auto *stream_a_ptr = stream_a.get();
        auto *stream_b_ptr = stream_b.get();
        auto *stream_c_ptr = stream_c.get();

        ASSERT_TRUE(table.insert(std::move(stream_a)));
        ASSERT_TRUE(table.insert(std::move(stream_b)));
        ASSERT_TRUE(table.insert(std::move(stream_c)));

        auto erased_a = table.erase(stream_a_ptr->stream_id());
        EXPECT_EQ(erased_a.get(), stream_a_ptr);
        EXPECT_EQ(table.find(stream_b_ptr->stream_id()), stream_b_ptr);
        EXPECT_EQ(table.find(stream_c_ptr->stream_id()), stream_c_ptr);

        auto erased_b = table.erase(stream_b_ptr->stream_id());
        EXPECT_EQ(erased_b.get(), stream_b_ptr);
        EXPECT_EQ(table.find(stream_c_ptr->stream_id()), stream_c_ptr);
        EXPECT_EQ(table.size(), 1U);
    });
}

TEST(QuicStreamTableTest, SupportsLargeStreamIds) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamTable table;
        ASSERT_TRUE(table.init(2));


        constexpr std::uint64_t large_stream_id = (1ULL << 62U) - 4U;
        auto stream = make_stream(large_stream_id, pool);
        auto *stream_ptr = stream.get();

        EXPECT_TRUE(table.insert(std::move(stream)));
        EXPECT_EQ(table.find(large_stream_id), stream_ptr);
        auto erased = table.erase(large_stream_id);
        EXPECT_EQ(erased.get(), stream_ptr);
        EXPECT_TRUE(table.empty());
    });
}

TEST(QuicStreamTableTest, ClearEmptiesTableBeforeDestroyCallbackRuns) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        struct ObserveState {
            fiber::quic::QuicStreamTable *table = nullptr;
            std::size_t callbacks = 0;
            bool saw_empty = true;
            std::size_t max_observed_size = 0;
            std::size_t visited_in_for_each = 0;
        };

        auto on_destroy = [](void *owner, fiber::quic::QuicStream &stream) noexcept {
            auto *state = static_cast<ObserveState *>(owner);
            ++state->callbacks;
            state->saw_empty =
                    state->saw_empty && state->table->empty() && state->table->find(stream.stream_id()) == nullptr;
            state->max_observed_size = std::max(state->max_observed_size, state->table->size());
            state->table->for_each([&](fiber::quic::QuicStream &) noexcept { ++state->visited_in_for_each; });
            delete &stream;
        };

        fiber::quic::QuicStreamTable table;
        ASSERT_TRUE(table.init(4));
        ObserveState state{.table = &table};

        for (std::uint64_t id: {0ULL, 4ULL, 8ULL}) {
            auto *stream = new fiber::quic::QuicStream(&state, on_destroy);
            stream->stream_id_ = id;
            ASSERT_TRUE(table.insert(fiber::quic::QuicStream::Lease::adopt(stream)));
        }

        table.clear();
        EXPECT_EQ(state.callbacks, 3U);
        EXPECT_TRUE(state.saw_empty);
        EXPECT_EQ(state.max_observed_size, 0U);
        EXPECT_EQ(state.visited_in_for_each, 0U);
        EXPECT_TRUE(table.empty());
    });
}

TEST(QuicStreamTest, CompactLayoutSizes) {
    static_assert(sizeof(fiber::quic::QuicStreamRecvQueue) == 136);
    static_assert(sizeof(fiber::quic::QuicStreamSendQueue) == 80);
    static_assert(sizeof(fiber::quic::QuicStream) == 352);
}

TEST(QuicStreamTest, EmbeddedCallerOwnedStreamRetainsAndDetachesWithoutDestroyCallback) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        fiber::quic::QuicStream embedded;
        EXPECT_EQ(embedded.destroy_callback(), nullptr);
        EXPECT_EQ(embedded.owner(), nullptr);
        EXPECT_EQ(embedded.ref_count(), 1U);

        fiber::quic::QuicStreamTable table;
        ASSERT_TRUE(table.init(4));
        {
            fiber::quic::QuicStream::Lease lease = embedded.lease();
            EXPECT_EQ(embedded.ref_count(), 2U);
            ASSERT_TRUE(table.insert(std::move(lease)));
        }
        EXPECT_EQ(embedded.ref_count(), 2U);
        EXPECT_EQ(table.find(embedded.stream_id()), &embedded);

        table.clear();
        EXPECT_TRUE(table.empty());
        EXPECT_FALSE(embedded.attached_to_connection());
        EXPECT_EQ(embedded.ref_count(), 1U);
    });
}

TEST(QuicStreamTableTest, ShrinksWithHysteresisAndKeepsRemainingStreamsReachable) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamTable table;
        ASSERT_TRUE(table.init(1));

        constexpr std::size_t kTotal = 100;
        std::array<fiber::quic::QuicStream *, kTotal> ptrs{};
        for (std::size_t i = 0; i < kTotal; ++i) {
            auto lease = make_stream(i * 4U, pool);
            ptrs[i] = lease.get();
            ASSERT_TRUE(table.insert(std::move(lease)));
        }
        EXPECT_EQ(table.bucket_count(), 256U);

        // Erase down to 33 streams (33 * 8 > 256): hysteresis prevents shrinking yet.
        for (std::size_t i = 33; i < kTotal; ++i) {
            auto erased = table.erase(i * 4U);
            EXPECT_EQ(erased.get(), ptrs[i]);
        }
        EXPECT_EQ(table.size(), 33U);
        EXPECT_EQ(table.bucket_count(), 256U);

        // Erasing one more hits 32 * 8 <= 256 -> shrinks to 128.
        EXPECT_EQ(table.erase(32ULL * 4ULL).get(), ptrs[32]);
        EXPECT_EQ(table.size(), 32U);
        EXPECT_EQ(table.bucket_count(), 128U);
        for (std::size_t i = 0; i < 32; ++i) {
            EXPECT_EQ(table.find(i * 4U), ptrs[i]);
        }

        // Erase remaining streams down to 0 -> shrinks all the way back to kMinBucketCount (8).
        for (std::size_t i = 0; i < 32; ++i) {
            EXPECT_EQ(table.erase(i * 4U).get(), ptrs[i]);
        }
        EXPECT_TRUE(table.empty());
        EXPECT_EQ(table.bucket_count(), 8U);
    });
}

TEST(QuicStreamTableTest, ForEachSupportsEarlyStopAndEraseIfRemovesSinglePass) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicStreamTable table;
        ASSERT_TRUE(table.init(4));

        // Insert colliding streams plus additional streams so clusters wrap around.
        const auto colliding = find_colliding_stream_ids(8U);
        for (std::uint64_t id: colliding) {
            ASSERT_TRUE(table.insert(make_stream(id, pool)));
        }
        for (std::uint64_t i = 1; i <= 60; ++i) {
            const std::uint64_t id = 1000000ULL + (i * 4U);
            ASSERT_TRUE(table.insert(make_stream(id, pool)));
        }
        EXPECT_GE(table.bucket_count(), 128U);

        // Early stop on bool-returning callback.
        std::size_t visited = 0;
        table.for_each([&](fiber::quic::QuicStream &) noexcept {
            ++visited;
            return visited < 5U;
        });
        EXPECT_EQ(visited, 5U);

        // Const early stop overload.
        const auto &const_table = table;
        std::size_t const_visited = 0;
        const_table.for_each([&](const fiber::quic::QuicStream &) noexcept {
            ++const_visited;
            return const_visited < 3U;
        });
        EXPECT_EQ(const_visited, 3U);

        // Single-pass erase_if visits every stream once, erases matching ones, and shrinks once.
        const std::size_t total_before = table.size();
        std::size_t predicate_calls = 0;
        std::size_t erased_count = 0;
        table.erase_if(
                [&](const fiber::quic::QuicStream &stream) noexcept {
                    ++predicate_calls;
                    return stream.stream_id() >= 1000000ULL || stream.stream_id() == colliding[0] ||
                           stream.stream_id() == colliding[1];
                },
                [&](fiber::quic::QuicStream::Lease lease) noexcept {
                    ASSERT_TRUE(lease);
                    ++erased_count;
                });

        EXPECT_EQ(predicate_calls, total_before);
        EXPECT_EQ(erased_count, total_before - 1U);
        EXPECT_EQ(table.size(), 1U);
        EXPECT_EQ(table.bucket_count(), 8U);
        EXPECT_NE(table.find(colliding[2]), nullptr);
        EXPECT_EQ(table.find(colliding[0]), nullptr);
        EXPECT_EQ(table.find(colliding[1]), nullptr);
    });
}
