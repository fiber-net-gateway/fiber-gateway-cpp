#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>

#include <fiber/quic/QuicDataReassembler.h>
#include "LoopTestSupport.h"

namespace {

fiber::mem::IoBuf slice_of(std::string_view value) {
    fiber::mem::IoBuf buf = fiber::mem::IoBuf::allocate(value.size());
    if (buf) {
        std::memcpy(buf.writable_data(), value.data(), value.size());
        buf.commit(value.size());
    }
    return buf;
}

fiber::mem::IoBuf trackable_slice_of(std::string_view value, std::size_t capacity) {
    fiber::mem::IoBuf buf = fiber::mem::IoBuf::allocate_trackable(capacity);
    if (buf && value.size() <= buf.writable()) {
        std::memcpy(buf.writable_data(), value.data(), value.size());
        buf.commit(value.size());
    }
    return buf;
}

std::string chain_to_string(const fiber::mem::IoBufChain &chain) {
    std::array<iovec, 32> iov{};
    int count = chain.fill_write_iov(iov.data(), static_cast<int>(iov.size()));
    std::string out;
    for (int i = 0; i < count; ++i) {
        out.append(static_cast<const char *>(iov[i].iov_base), iov[i].iov_len);
    }
    return out;
}

} // namespace

TEST(QuicDataReassemblerTest, SequentialInsertCanBeTakenImmediately) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicDataReassembler reassembler;
        reassembler.init(pool);

        auto inserted = reassembler.insert(0, slice_of("abc"));
        ASSERT_TRUE(inserted.has_value());
        EXPECT_EQ(*inserted, 3U);

        fiber::mem::IoBufChain out;
        auto taken = reassembler.take_contiguous(out);
        ASSERT_TRUE(taken.has_value());
        EXPECT_EQ(*taken, 3U);
        EXPECT_EQ(chain_to_string(out), "abc");
        EXPECT_EQ(reassembler.next_offset(), 3U);
        EXPECT_EQ(reassembler.buffered_bytes(), 0U);
    });
}

TEST(QuicDataReassemblerTest, OutOfOrderDataWaitsForGapThenTakesAllContiguousBytes) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicDataReassembler reassembler;
        reassembler.init(pool);

        auto inserted = reassembler.insert(3, slice_of("def"));
        ASSERT_TRUE(inserted.has_value());
        EXPECT_EQ(*inserted, 3U);

        fiber::mem::IoBufChain out;
        auto taken = reassembler.take_contiguous(out);
        ASSERT_TRUE(taken.has_value());
        EXPECT_EQ(*taken, 0U);
        EXPECT_TRUE(out.empty());

        inserted = reassembler.insert(0, slice_of("abc"));
        ASSERT_TRUE(inserted.has_value());
        EXPECT_EQ(*inserted, 3U);

        taken = reassembler.take_contiguous(out);
        ASSERT_TRUE(taken.has_value());
        EXPECT_EQ(*taken, 6U);
        EXPECT_EQ(chain_to_string(out), "abcdef");
        EXPECT_EQ(reassembler.next_offset(), 6U);
    });
}

TEST(QuicDataReassemblerTest, OverlapAcrossGapRetainsOnlyMissingBytes) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicDataReassembler reassembler;
        reassembler.init(pool);

        auto inserted = reassembler.insert(2, slice_of("cdef"));
        ASSERT_TRUE(inserted.has_value());
        EXPECT_EQ(*inserted, 4U);

        inserted = reassembler.insert(0, slice_of("abcd"));
        ASSERT_TRUE(inserted.has_value());
        EXPECT_EQ(*inserted, 2U);

        fiber::mem::IoBufChain out;
        auto taken = reassembler.take_contiguous(out);
        ASSERT_TRUE(taken.has_value());
        EXPECT_EQ(*taken, 6U);
        EXPECT_EQ(chain_to_string(out), "abcdef");
        EXPECT_EQ(reassembler.buffered_bytes(), 0U);
    });
}

TEST(QuicDataReassemblerTest, OnePacketCanFillMultipleHolesWithoutCopyingStorage) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicDataReassembler reassembler(pool);

        ASSERT_TRUE(reassembler.insert(2, slice_of("cd")).has_value());
        fiber::mem::IoBuf source = slice_of("abcdef");
        fiber::mem::IoBuf storage_witness = source;
        auto inserted = reassembler.insert(0, std::move(source));
        ASSERT_TRUE(inserted.has_value());
        EXPECT_EQ(*inserted, 4U);
        EXPECT_EQ(reassembler.active_extent_count(), 3U);

        fiber::mem::IoBufChain out;
        auto taken = reassembler.take_contiguous(out);
        ASSERT_TRUE(taken.has_value());
        ASSERT_NE(out.front(), nullptr);
        ASSERT_NE(out.back(), nullptr);
        EXPECT_TRUE(out.front()->same_storage(storage_witness));
        EXPECT_TRUE(out.back()->same_storage(storage_witness));
        EXPECT_EQ(chain_to_string(out), "abcdef");
    });
}

TEST(QuicDataReassemblerTest, DeliveredDuplicateIsIgnored) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicDataReassembler reassembler;
        reassembler.init(pool);

        ASSERT_TRUE(reassembler.insert(0, slice_of("abc")).has_value());
        fiber::mem::IoBufChain out;
        ASSERT_TRUE(reassembler.take_contiguous(out).has_value());
        out.clear();

        auto duplicate = reassembler.insert(0, slice_of("abc"));
        ASSERT_TRUE(duplicate.has_value());
        EXPECT_EQ(*duplicate, 0U);

        auto inserted = reassembler.insert(3, slice_of("de"));
        ASSERT_TRUE(inserted.has_value());
        EXPECT_EQ(*inserted, 2U);

        auto taken = reassembler.take_contiguous(out);
        ASSERT_TRUE(taken.has_value());
        EXPECT_EQ(*taken, 2U);
        EXPECT_EQ(chain_to_string(out), "de");
        EXPECT_EQ(reassembler.next_offset(), 5U);
    });
}

TEST(QuicDataReassemblerTest, BufferedDuplicateIsIgnored) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicDataReassembler reassembler;
        reassembler.init(pool);

        auto first = reassembler.insert(4, slice_of("ef"));
        ASSERT_TRUE(first.has_value());
        EXPECT_EQ(*first, 2U);

        auto duplicate = reassembler.insert(4, slice_of("ef"));
        ASSERT_TRUE(duplicate.has_value());
        EXPECT_EQ(*duplicate, 0U);
        EXPECT_EQ(reassembler.buffered_bytes(), 2U);
    });
}

TEST(QuicDataReassemblerTest, FrameCrossingFormerBlockBoundaryStaysInOneExtentAndIsTakenInOrder) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicDataReassembler reassembler;
        reassembler.init(pool);

        constexpr std::size_t block = static_cast<const std::size_t>(4 * 1024);
        std::string payload(32, 'x');
        payload.replace(0, 4, "abcd");
        payload.replace(payload.size() - 4, 4, "wxyz");

        auto inserted = reassembler.insert(block - 16, slice_of(payload));
        ASSERT_TRUE(inserted.has_value());
        EXPECT_EQ(*inserted, payload.size());
        EXPECT_EQ(reassembler.active_extent_count(), 1U);

        std::string prefix(block - 16, 'p');
        inserted = reassembler.insert(0, slice_of(prefix));
        ASSERT_TRUE(inserted.has_value());
        EXPECT_EQ(*inserted, prefix.size());

        fiber::mem::IoBufChain out;
        auto taken = reassembler.take_contiguous(out);
        ASSERT_TRUE(taken.has_value());
        EXPECT_EQ(*taken, block + 16U);

        std::string expected = prefix + payload;
        EXPECT_EQ(chain_to_string(out), expected);
        EXPECT_EQ(reassembler.next_offset(), expected.size());
    });
}

TEST(QuicDataReassemblerTest, BufferLimitRejectsAdditionalBufferedBytesWithoutConsumingExistingData) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicDataReassembler reassembler;
        reassembler.init(pool, {.buffer_limit = 8});

        auto inserted = reassembler.insert(4, slice_of("abcdefgh"));
        ASSERT_TRUE(inserted.has_value());
        EXPECT_EQ(*inserted, 8U);
        EXPECT_EQ(reassembler.buffered_bytes(), 8U);

        inserted = reassembler.insert(12, slice_of("x"));
        ASSERT_FALSE(inserted.has_value());
        EXPECT_EQ(inserted.error(), fiber::common::IoErr::MessageTooLarge);
        EXPECT_EQ(reassembler.buffered_bytes(), 8U);

        inserted = reassembler.insert(0, slice_of("0123"));
        ASSERT_TRUE(inserted.has_value());

        fiber::mem::IoBufChain out;
        auto taken = reassembler.take_contiguous(out);
        ASSERT_TRUE(taken.has_value());
        EXPECT_EQ(*taken, 12U);
        EXPECT_EQ(chain_to_string(out), "0123abcdefgh");
    });
}

TEST(QuicDataReassemblerTest, ExtentLimitRejectsInsertWithoutChangingBufferedData) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicDataReassembler reassembler(
                pool, {
                              .buffer_limit = 64,
                              .max_active_extents = 1,
                              .buffer_accounting = fiber::quic::QuicDataReassembler::BufferAccounting::AllRetained,
                      });

        ASSERT_TRUE(reassembler.insert(4, slice_of("a")).has_value());
        auto rejected = reassembler.insert(6, slice_of("b"));
        ASSERT_FALSE(rejected.has_value());
        EXPECT_EQ(rejected.error(), fiber::common::IoErr::MessageTooLarge);
        EXPECT_EQ(reassembler.buffered_bytes(), 1U);
        EXPECT_EQ(reassembler.active_extent_count(), 1U);
    });
}

TEST(QuicDataReassemblerTest, ExtentLimitCompactsAdjacentRunsBeforeRejecting) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::mem::IoBufStorageBudget budget(1024);
        fiber::quic::QuicDataReassembler reassembler(
                pool, {
                              .buffer_limit = 64,
                              .max_active_extents = 4,
                              .buffer_accounting = fiber::quic::QuicDataReassembler::BufferAccounting::AllRetained,
                              .storage_budget = &budget,
                              .compact_min_backing_capacity = std::numeric_limits<std::size_t>::max(),
                      });

        // Four contiguous extents from distinct buffers saturate max_active_extents.
        ASSERT_TRUE(reassembler.insert(0, trackable_slice_of("aa", 2)).has_value());
        ASSERT_TRUE(reassembler.insert(2, trackable_slice_of("bb", 2)).has_value());
        ASSERT_TRUE(reassembler.insert(4, trackable_slice_of("cc", 2)).has_value());
        ASSERT_TRUE(reassembler.insert(6, trackable_slice_of("dd", 2)).has_value());
        EXPECT_EQ(reassembler.active_extent_count(), 4U);

        // Fifth insert triggers compaction of the 4 adjacent extents into 1 before inserting.
        auto fifth = reassembler.insert(8, trackable_slice_of("ee", 2));
        ASSERT_TRUE(fifth.has_value()) << static_cast<int>(fifth.error());
        EXPECT_EQ(*fifth, 2U);
        EXPECT_EQ(reassembler.active_extent_count(), 2U);
        EXPECT_EQ(reassembler.buffered_bytes(), 10U);
        EXPECT_EQ(budget.retained_capacity(), 10U);

        fiber::mem::IoBufChain out;
        auto taken = reassembler.take_contiguous(out);
        ASSERT_TRUE(taken.has_value());
        EXPECT_EQ(*taken, 10U);
        EXPECT_EQ(chain_to_string(out), "aabbccddee");
        EXPECT_EQ(reassembler.active_extent_count(), 0U);
        EXPECT_EQ(budget.retained_capacity(), 0U);
    });
}

TEST(QuicDataReassemblerTest, ClearDropsBufferedDataAndResetsOffset) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicDataReassembler reassembler;
        reassembler.init(pool);

        ASSERT_TRUE(reassembler.insert(4, slice_of("late")).has_value());
        EXPECT_EQ(reassembler.buffered_bytes(), 4U);
        reassembler.clear();

        EXPECT_EQ(reassembler.buffered_bytes(), 0U);
        EXPECT_EQ(reassembler.next_offset(), 0U);
        EXPECT_EQ(reassembler.active_extent_count(), 0U);
    });
}

TEST(QuicDataReassemblerTest, SequentialDataRetainsOriginalIoBufStorage) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicDataReassembler reassembler(pool);

        fiber::mem::IoBuf source = slice_of("zero-copy");
        fiber::mem::IoBuf storage_witness = source;
        ASSERT_TRUE(reassembler.insert(0, std::move(source)).has_value());

        fiber::mem::IoBufChain out;
        auto taken = reassembler.take_contiguous(out);
        ASSERT_TRUE(taken.has_value());
        ASSERT_NE(out.front(), nullptr);
        EXPECT_TRUE(out.front()->same_storage(storage_witness));
        EXPECT_EQ(chain_to_string(out), "zero-copy");
    });
}

TEST(QuicDataReassemblerTest, OneBackingAcrossMultipleHolesCountsCapacityOnce) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::mem::IoBufStorageBudget budget(128);
        fiber::quic::QuicDataReassembler reassembler(
                pool, {
                              .buffer_limit = 64,
                              .buffer_accounting = fiber::quic::QuicDataReassembler::BufferAccounting::AllRetained,
                              .storage_budget = &budget,
                              .compact_min_backing_capacity = std::numeric_limits<std::size_t>::max(),
                      });

        ASSERT_TRUE(reassembler.insert(2, trackable_slice_of("cd", 2)).has_value());
        EXPECT_EQ(budget.retained_capacity(), 2U);

        fiber::mem::IoBuf source = trackable_slice_of("abcdef", 64);
        auto inserted = reassembler.insert(0, std::move(source));
        ASSERT_TRUE(inserted.has_value());
        EXPECT_EQ(*inserted, 4U);
        EXPECT_EQ(budget.retained_capacity(), 66U);

        fiber::mem::IoBufChain out;
        ASSERT_TRUE(reassembler.take_contiguous(out).has_value());
        EXPECT_EQ(chain_to_string(out), "abcdef");
        EXPECT_EQ(budget.retained_capacity(), 0U);
    });
}

TEST(QuicDataReassemblerTest, SharedBackingAcrossReassemblersCountsOnce) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::mem::IoBufStorageBudget budget(64);
        fiber::quic::QuicDataReassembler first(
                pool,
                {.storage_budget = &budget, .compact_min_backing_capacity = std::numeric_limits<std::size_t>::max()});
        fiber::quic::QuicDataReassembler second(
                pool,
                {.storage_budget = &budget, .compact_min_backing_capacity = std::numeric_limits<std::size_t>::max()});

        fiber::mem::IoBuf packet = trackable_slice_of("ab", 64);
        ASSERT_TRUE(first.insert(4, packet.retain_slice(0, 1)).has_value());
        ASSERT_TRUE(second.insert(8, packet.retain_slice(1, 1)).has_value());
        EXPECT_EQ(budget.retained_capacity(), 64U);

        first.clear();
        EXPECT_EQ(budget.retained_capacity(), 64U);
        second.clear();
        EXPECT_EQ(budget.retained_capacity(), 0U);
    });
}

TEST(QuicDataReassemblerTest, PhysicalBudgetRejectionDoesNotMutateQueue) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::mem::IoBufStorageBudget budget(16);
        fiber::quic::QuicDataReassembler reassembler(
                pool, {
                              .buffer_limit = 64,
                              .buffer_accounting = fiber::quic::QuicDataReassembler::BufferAccounting::AllRetained,
                              .storage_budget = &budget,
                              .compact_min_backing_capacity = std::numeric_limits<std::size_t>::max(),
                      });

        std::string payload(32, 'x');
        auto rejected = reassembler.insert(1, trackable_slice_of(payload, payload.size()));
        ASSERT_FALSE(rejected.has_value());
        EXPECT_EQ(rejected.error(), fiber::common::IoErr::NoMem);
        EXPECT_EQ(reassembler.buffered_bytes(), 0U);
        EXPECT_EQ(reassembler.active_extent_count(), 0U);
        EXPECT_EQ(budget.retained_capacity(), 0U);
        EXPECT_EQ(budget.rejected_count(), 1U);
    });
}

TEST(QuicDataReassemblerTest, SmallSliceFromLargeBackingIsCompacted) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::mem::IoBufStorageBudget budget(64);
        fiber::quic::QuicDataReassembler reassembler(
                pool, {
                              .buffer_limit = 64,
                              .buffer_accounting = fiber::quic::QuicDataReassembler::BufferAccounting::AllRetained,
                              .storage_budget = &budget,
                      });

        fiber::mem::IoBuf packet = trackable_slice_of("x", static_cast<std::size_t>(64 * 1024));
        auto inserted = reassembler.insert(4, std::move(packet));
        ASSERT_TRUE(inserted.has_value());
        EXPECT_EQ(*inserted, 1U);
        EXPECT_EQ(budget.retained_capacity(), 1U);

        reassembler.clear();
        EXPECT_EQ(budget.retained_capacity(), 0U);
    });
}

TEST(QuicDataReassemblerTest, PartialTakeKeepsBackingChargedUntilExtentLeavesQueue) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::mem::IoBufStorageBudget budget(32);
        fiber::quic::QuicDataReassembler reassembler(
                pool, {
                              .buffer_limit = 32,
                              .buffer_accounting = fiber::quic::QuicDataReassembler::BufferAccounting::AllRetained,
                              .storage_budget = &budget,
                              .compact_min_backing_capacity = std::numeric_limits<std::size_t>::max(),
                      });

        ASSERT_TRUE(reassembler.insert(0, trackable_slice_of("abcd", 32)).has_value());
        EXPECT_EQ(budget.retained_capacity(), 32U);

        fiber::mem::IoBufChain out;
        auto taken = reassembler.take_contiguous(out, 2);
        ASSERT_TRUE(taken.has_value());
        EXPECT_EQ(*taken, 2U);
        EXPECT_EQ(budget.retained_capacity(), 32U);

        taken = reassembler.take_contiguous(out, 2);
        ASSERT_TRUE(taken.has_value());
        EXPECT_EQ(*taken, 2U);
        EXPECT_EQ(budget.retained_capacity(), 0U);
    });
}

TEST(QuicDataReassemblerTest, MergingExtentsBalancesStorageReferences) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::mem::IoBufStorageBudget budget(32);
        fiber::quic::QuicDataReassembler reassembler(
                pool,
                {.storage_budget = &budget, .compact_min_backing_capacity = std::numeric_limits<std::size_t>::max()});

        fiber::mem::IoBuf packet = trackable_slice_of("abcd", 32);
        ASSERT_TRUE(reassembler.insert(2, packet.retain_slice(0, 2)).has_value());
        ASSERT_TRUE(reassembler.insert(4, packet.retain_slice(2, 2)).has_value());
        EXPECT_EQ(reassembler.active_extent_count(), 1U);
        EXPECT_EQ(budget.retained_capacity(), 32U);

        reassembler.clear();
        EXPECT_EQ(budget.retained_capacity(), 0U);
    });
}

TEST(QuicDataReassemblerTest, PrependBeforeHeadMergesAdjacentSameBacking) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::mem::IoBufStorageBudget budget(32);
        fiber::quic::QuicDataReassembler reassembler(
                pool,
                {.storage_budget = &budget, .compact_min_backing_capacity = std::numeric_limits<std::size_t>::max()});

        fiber::mem::IoBuf packet = trackable_slice_of("abcdefgh", 32);
        ASSERT_TRUE(reassembler.insert(4, packet.retain_slice(4, 4)).has_value());
        auto inserted = reassembler.insert(0, packet.retain_slice(0, 4));
        ASSERT_TRUE(inserted.has_value());
        EXPECT_EQ(*inserted, 4U);
        EXPECT_EQ(reassembler.active_extent_count(), 1U);
        EXPECT_EQ(budget.retained_capacity(), 32U);

        fiber::mem::IoBufChain out;
        auto taken = reassembler.take_contiguous(out);
        ASSERT_TRUE(taken.has_value());
        EXPECT_EQ(*taken, 8U);
        EXPECT_EQ(chain_to_string(out), "abcdefgh");
        EXPECT_EQ(budget.retained_capacity(), 0U);
    });
}

TEST(QuicDataReassemblerTest, SameBackingMultiHoleFillMergesWithoutDuplicatingMiddle) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::mem::IoBufStorageBudget budget(32);
        fiber::quic::QuicDataReassembler reassembler(
                pool,
                {.storage_budget = &budget, .compact_min_backing_capacity = std::numeric_limits<std::size_t>::max()});

        fiber::mem::IoBuf packet = trackable_slice_of("abcdef", 32);
        ASSERT_TRUE(reassembler.insert(2, packet.retain_slice(2, 2)).has_value());

        auto inserted = reassembler.insert(0, packet.retain_slice(0, 6));
        ASSERT_TRUE(inserted.has_value());
        EXPECT_EQ(*inserted, 4U);
        EXPECT_EQ(reassembler.buffered_bytes(), 6U);
        EXPECT_EQ(reassembler.active_extent_count(), 1U);
        EXPECT_EQ(budget.retained_capacity(), 32U);

        fiber::mem::IoBufChain out;
        auto taken = reassembler.take_contiguous(out);
        ASSERT_TRUE(taken.has_value());
        EXPECT_EQ(*taken, 6U);
        EXPECT_EQ(chain_to_string(out), "abcdef");
        EXPECT_EQ(budget.retained_capacity(), 0U);
    });
}

TEST(QuicDataReassemblerTest, LeftMergeFailureStillMergesWithRightSameBacking) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicDataReassembler reassembler(pool);

        fiber::mem::IoBuf buf_a = slice_of("ab");
        fiber::mem::IoBuf buf_b = slice_of("cdef");
        ASSERT_TRUE(reassembler.insert(0, std::move(buf_a)).has_value());
        ASSERT_TRUE(reassembler.insert(4, buf_b.retain_slice(2, 2)).has_value());

        auto inserted = reassembler.insert(2, buf_b.retain_slice(0, 2));
        ASSERT_TRUE(inserted.has_value());
        EXPECT_EQ(*inserted, 2U);
        EXPECT_EQ(reassembler.active_extent_count(), 2U);

        fiber::mem::IoBufChain out;
        auto taken = reassembler.take_contiguous(out);
        ASSERT_TRUE(taken.has_value());
        EXPECT_EQ(*taken, 6U);
        EXPECT_EQ(chain_to_string(out), "abcdef");
    });
}

TEST(QuicDataReassemblerTest, HighOutOfOrderExtentsUseIndexWithPartialTakeAndReuse) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        fiber::quic::QuicDataReassembler reassembler(
                pool, {
                              .buffer_limit = static_cast<std::size_t>(64) * 1024,
                              .max_active_extents = 2048,
                              .buffer_accounting = fiber::quic::QuicDataReassembler::BufferAccounting::AllRetained,
                      });

        constexpr std::size_t kChunks = 200;
        constexpr std::size_t kChunkLen = 4;
        std::string expected;
        expected.resize(kChunks * kChunkLen);
        for (std::size_t i = 0; i < expected.size(); ++i) {
            expected[i] = static_cast<char>('a' + (i % 26));
        }

        // Insert odd-indexed chunks in descending order to build > 32 non-adjacent extents
        // (triggering RB-tree index construction and multiple 64-entry slabs).
        for (std::size_t k = kChunks / 2; k > 0; --k) {
            const std::size_t idx = (k * 2) - 1;
            const std::size_t off = idx * kChunkLen;
            auto res = reassembler.insert(off, slice_of(std::string_view(expected).substr(off, kChunkLen)));
            ASSERT_TRUE(res.has_value());
            EXPECT_EQ(*res, kChunkLen);
        }
        EXPECT_EQ(reassembler.active_extent_count(), kChunks / 2);

        // Insert duplicates while index is active.
        auto dup = reassembler.insert(51 * kChunkLen,
                                      slice_of(std::string_view(expected).substr(51 * kChunkLen, kChunkLen)));
        ASSERT_TRUE(dup.has_value());
        EXPECT_EQ(*dup, 0U);

        // Insert chunk 0 so head_ starts at next_offset_, then partially take 2 bytes while index is active.
        auto first = reassembler.insert(0, slice_of(std::string_view(expected).substr(0, kChunkLen)));
        ASSERT_TRUE(first.has_value());
        EXPECT_EQ(*first, kChunkLen);

        std::string collected;
        {
            fiber::mem::IoBufChain partial;
            auto taken = reassembler.take_contiguous(partial, 2);
            ASSERT_TRUE(taken.has_value());
            EXPECT_EQ(*taken, 2U);
            collected.append(chain_to_string(partial));
            EXPECT_EQ(reassembler.next_offset(), 2U);
        }

        // Fill remaining even chunks in ping-pong order (some overlapping existing chunks).
        std::size_t lo = 2;
        std::size_t hi = kChunks - 2;
        while (lo <= hi) {
            const std::size_t lo_off = lo * kChunkLen;
            auto r_lo = reassembler.insert(lo_off - 1,
                                           slice_of(std::string_view(expected).substr(lo_off - 1, kChunkLen + 2)));
            ASSERT_TRUE(r_lo.has_value());
            EXPECT_EQ(*r_lo, kChunkLen);
            if (hi != lo) {
                const std::size_t hi_off = hi * kChunkLen;
                auto r_hi = reassembler.insert(hi_off, slice_of(std::string_view(expected).substr(hi_off, kChunkLen)));
                ASSERT_TRUE(r_hi.has_value());
                EXPECT_EQ(*r_hi, kChunkLen);
            }
            lo += 2;
            if (hi >= 2) {
                hi -= 2;
            } else {
                break;
            }
        }

        while (reassembler.has_contiguous_data()) {
            fiber::mem::IoBufChain out;
            auto taken = reassembler.take_contiguous(out, 64);
            ASSERT_TRUE(taken.has_value());
            ASSERT_GT(*taken, 0U);
            collected.append(chain_to_string(out));
        }

        EXPECT_EQ(collected, expected);
        EXPECT_EQ(reassembler.active_extent_count(), 0U);
        EXPECT_EQ(reassembler.buffered_bytes(), 0U);
        EXPECT_EQ(reassembler.next_offset(), expected.size());

        // Second wave after index teardown: verify reuse works cleanly.
        const std::uint64_t base = expected.size();
        for (std::size_t i = 80; i > 0; --i) {
            const std::uint64_t off = base + (i * 2);
            auto r = reassembler.insert(off, slice_of("x"));
            ASSERT_TRUE(r.has_value());
            EXPECT_EQ(*r, 1U);
        }
        auto tail_dup = reassembler.insert(base + 40, slice_of("x"));
        ASSERT_TRUE(tail_dup.has_value());
        EXPECT_EQ(*tail_dup, 0U);
        reassembler.clear();
        EXPECT_EQ(reassembler.active_extent_count(), 0U);
        EXPECT_EQ(reassembler.buffered_bytes(), 0U);
    });
}

TEST(QuicDataReassemblerTest, HighOutOfOrderSameBackingMergesKeepIndexConsistent) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &pool) {
        constexpr std::size_t kCount = 128;
        std::string payload(kCount, 'a');
        for (std::size_t i = 0; i < kCount; ++i) {
            payload[i] = static_cast<char>('a' + (i % 26));
        }

        fiber::mem::IoBufStorageBudget budget(kCount * 2);
        fiber::quic::QuicDataReassembler reassembler(
                pool, {
                              .buffer_limit = kCount * 2,
                              .max_active_extents = 512,
                              .buffer_accounting = fiber::quic::QuicDataReassembler::BufferAccounting::AllRetained,
                              .storage_budget = &budget,
                              .compact_min_backing_capacity = std::numeric_limits<std::size_t>::max(),
                      });

        fiber::mem::IoBuf backing = trackable_slice_of(payload, kCount);
        ASSERT_TRUE(backing);

        // Insert even positions in descending order (64 non-adjacent extents -> builds index_).
        for (std::size_t i = kCount; i > 0; i -= 2) {
            const std::size_t off = i - 2;
            auto r = reassembler.insert(off, backing.retain_slice(off, 1));
            ASSERT_TRUE(r.has_value());
            EXPECT_EQ(*r, 1U);
        }
        EXPECT_EQ(reassembler.active_extent_count(), kCount / 2);

        // Fill odd positions in descending order: every odd byte merges left and right into one extent!
        for (std::size_t i = kCount; i > 0; i -= 2) {
            const std::size_t off = i - 1;
            auto r = reassembler.insert(off, backing.retain_slice(off, 1));
            ASSERT_TRUE(r.has_value());
            EXPECT_EQ(*r, 1U);
        }
        EXPECT_EQ(reassembler.active_extent_count(), 1U);
        EXPECT_EQ(reassembler.buffered_bytes(), kCount);
        EXPECT_EQ(budget.retained_capacity(), kCount);

        fiber::mem::IoBufChain out;
        auto taken = reassembler.take_contiguous(out);
        ASSERT_TRUE(taken.has_value());
        EXPECT_EQ(*taken, kCount);
        EXPECT_EQ(chain_to_string(out), payload);
        EXPECT_EQ(reassembler.active_extent_count(), 0U);
        EXPECT_EQ(budget.retained_capacity(), 0U);
    });
}
