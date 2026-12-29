#include <gtest/gtest.h>

#include <cstring>
#include <string_view>
#include <type_traits>

#include <fiber/common/mem/IoBuf.h>

namespace {

using fiber::mem::IoBuf;
using fiber::mem::IoBufStorageBudget;

std::string_view readable_view(const IoBuf &buf) {
    return {reinterpret_cast<const char *>(buf.readable_data()), buf.readable()};
}

static_assert(std::is_copy_constructible_v<IoBuf>);
static_assert(std::is_copy_assignable_v<IoBuf>);
static_assert(std::is_move_constructible_v<IoBuf>);
static_assert(std::is_move_assignable_v<IoBuf>);

TEST(IoBufTest, AllocateCommitConsumeCopyAndMove) {
    IoBuf buf = IoBuf::allocate(32);
    ASSERT_TRUE(buf);
    EXPECT_EQ(buf.capacity(), 32U);
    EXPECT_EQ(buf.readable(), 0U);
    EXPECT_EQ(buf.writable(), 32U);
    EXPECT_TRUE(buf.unique());
    EXPECT_EQ(buf.use_count(), 1U);

    std::memcpy(buf.writable_data(), "hello", 5);
    buf.commit(5);
    EXPECT_EQ(readable_view(buf), "hello");
    EXPECT_EQ(buf.readable(), 5U);
    EXPECT_EQ(buf.writable(), 27U);

    IoBuf copy(buf);
    ASSERT_TRUE(copy);
    EXPECT_EQ(copy.use_count(), 2U);
    EXPECT_EQ(copy.data(), buf.data());
    EXPECT_EQ(copy.readable_data(), buf.readable_data());
    EXPECT_EQ(readable_view(copy), "hello");

    buf.consume(2);
    EXPECT_EQ(readable_view(buf), "llo");
    EXPECT_EQ(buf.headroom(), 2U);
    EXPECT_EQ(readable_view(copy), "hello");

    IoBuf assigned;
    assigned = buf;
    ASSERT_TRUE(assigned);
    EXPECT_EQ(buf.use_count(), 3U);
    EXPECT_EQ(assigned.data(), buf.data());
    EXPECT_EQ(assigned.readable_data(), buf.readable_data());
    EXPECT_EQ(readable_view(assigned), "llo");

    buf.clear();
    EXPECT_EQ(buf.readable(), 0U);
    EXPECT_EQ(buf.writable(), 32U);

    IoBuf moved = std::move(buf);
    // NOLINTNEXTLINE(bugprone-use-after-move, clang-analyzer-cplusplus.Move) moved-from inspection is the point
    EXPECT_FALSE(buf.valid());
    ASSERT_TRUE(moved);
    EXPECT_EQ(moved.capacity(), 32U);
    EXPECT_EQ(moved.use_count(), 3U);
}

TEST(IoBufTest, RetainSliceSharesStorageWithoutCopy) {
    IoBuf buf = IoBuf::allocate(32);
    ASSERT_TRUE(buf);

    std::memcpy(buf.writable_data(), "abcdef", 6);
    buf.commit(6);

    IoBuf slice = buf.retain_slice(1, 3);
    ASSERT_TRUE(slice);
    EXPECT_EQ(buf.use_count(), 2U);
    EXPECT_EQ(slice.use_count(), 2U);
    EXPECT_FALSE(buf.unique());
    EXPECT_EQ(readable_view(slice), "bcd");
    EXPECT_EQ(slice.writable(), 0U);

    slice.consume(1);
    EXPECT_EQ(readable_view(slice), "cd");
    EXPECT_EQ(readable_view(buf), "abcdef");
}

TEST(IoBufTest, UnsafeRetainSliceUsesSameStorage) {
    IoBuf buf = IoBuf::allocate(16);
    ASSERT_TRUE(buf);

    std::memcpy(buf.writable_data(), "payload", 7);
    buf.commit(7);

    IoBuf slice = buf.unsafe_retain_slice(2, 4);
    ASSERT_TRUE(slice);
    EXPECT_EQ(buf.use_count(), 2U);
    EXPECT_EQ(readable_view(slice), "yloa");
    EXPECT_EQ(slice.data(), buf.data());
}

TEST(IoBufTest, RetainStorageSliceBuildsReadableViewAtAbsoluteOffset) {
    IoBuf storage = IoBuf::allocate(16);
    ASSERT_TRUE(storage);

    std::memcpy(storage.data() + 5, "abc", 3);
    IoBuf slice = storage.retain_storage_slice(5, 3);

    ASSERT_TRUE(slice);
    EXPECT_TRUE(storage.same_storage(slice));
    EXPECT_EQ(readable_view(slice), "abc");
    EXPECT_EQ(slice.writable(), 0U);
    EXPECT_EQ(slice.readable_data(), storage.data() + 5);
}

TEST(IoBufTest, TryMergeAdjacentExtendsSameStorageReadableView) {
    IoBuf storage = IoBuf::allocate(16);
    ASSERT_TRUE(storage);

    std::memcpy(storage.data() + 4, "abcd", 4);
    IoBuf first = storage.retain_storage_slice(4, 2);
    IoBuf second = storage.retain_storage_slice(6, 2);

    ASSERT_TRUE(first.try_merge_adjacent(std::move(second)));
    EXPECT_EQ(readable_view(first), "abcd");
    // NOLINTNEXTLINE(bugprone-use-after-move) moved-from inspection is the test subject
    EXPECT_FALSE(second.valid());

    IoBuf other = IoBuf::allocate(4);
    ASSERT_TRUE(other);
    std::memcpy(other.writable_data(), "zz", 2);
    other.commit(2);
    EXPECT_FALSE(first.try_merge_adjacent(std::move(other)));
    // NOLINTNEXTLINE(bugprone-use-after-move) moved-from inspection is the test subject
    EXPECT_TRUE(other.valid());
}

TEST(IoBufTest, TrackableStorageCountsCapacityOnceUntilLastRetentionRelease) {
    IoBufStorageBudget budget(64);
    IoBuf storage = IoBuf::allocate_trackable(32);
    ASSERT_TRUE(storage);
    EXPECT_TRUE(storage.storage_trackable());

    IoBuf first = storage.retain_storage_slice(0, 1);
    IoBuf second = storage.retain_storage_slice(8, 1);
    ASSERT_TRUE(budget.try_retain(first));
    ASSERT_TRUE(budget.try_retain(second));
    EXPECT_TRUE(budget.retains(storage));
    EXPECT_EQ(budget.retained_capacity(), 32U);
    EXPECT_EQ(budget.high_water(), 32U);

    budget.release(first);
    EXPECT_EQ(budget.retained_capacity(), 32U);
    budget.release(second);
    EXPECT_EQ(budget.retained_capacity(), 0U);
    EXPECT_FALSE(budget.retains(storage));
}

TEST(IoBufTest, ChildAndParentBudgetsReserveAndReleaseTogether) {
    IoBufStorageBudget parent(64);
    IoBufStorageBudget child(48, &parent);
    IoBuf storage = IoBuf::allocate_trackable(32);
    ASSERT_TRUE(child.try_retain(storage));
    EXPECT_EQ(child.retained_capacity(), 32U);
    EXPECT_EQ(parent.retained_capacity(), 32U);

    child.release(storage);
    EXPECT_EQ(child.retained_capacity(), 0U);
    EXPECT_EQ(parent.retained_capacity(), 0U);
}

TEST(IoBufTest, ParentBudgetRejectionLeavesBothBudgetsUnchanged) {
    IoBufStorageBudget parent(16);
    IoBufStorageBudget child(64, &parent);
    IoBuf storage = IoBuf::allocate_trackable(32);

    EXPECT_FALSE(child.try_retain(storage));
    EXPECT_EQ(child.retained_capacity(), 0U);
    EXPECT_EQ(parent.retained_capacity(), 0U);
    EXPECT_EQ(child.rejected_count(), 1U);
    EXPECT_EQ(parent.rejected_count(), 1U);
}

TEST(IoBufTest, OrdinaryStorageCannotBeAttachedToStorageBudget) {
    IoBufStorageBudget budget(64);
    IoBuf storage = IoBuf::allocate(32);
    ASSERT_TRUE(storage);
    EXPECT_FALSE(storage.storage_trackable());
    EXPECT_FALSE(budget.try_retain(storage));
    EXPECT_EQ(budget.retained_capacity(), 0U);
}

TEST(IoBufTest, UncommitShrinksReadableTailRestoringWritable) {
    IoBuf buf = IoBuf::allocate(32);
    std::memcpy(buf.writable_data(), "hello world", 11);
    buf.commit(11);

    buf.uncommit(6); // peel a fake 6-byte trailer
    EXPECT_EQ(readable_view(buf), "hello");
    EXPECT_EQ(buf.readable(), 5U);
    EXPECT_EQ(buf.writable(), 27U);

    // The peeled tail is writable again: rewrite and re-commit.
    std::memcpy(buf.writable_data(), "!!!", 3);
    buf.commit(3);
    EXPECT_EQ(readable_view(buf), "hello!!!");
}

TEST(IoBufTest, PrependHeadroomReusesViewHeadroomWhenUnique) {
    IoBuf buf = IoBuf::allocate(32);
    ASSERT_TRUE(buf);
    std::memcpy(buf.writable_data(), "012345payload", 13);
    buf.commit(13);
    buf.consume(6);

    EXPECT_EQ(buf.headroom(), 6U);
    EXPECT_EQ(buf.storage_headroom(), 6U);
    EXPECT_EQ(buf.writable(), 19U);

    std::uint8_t *dst = buf.prepend_headroom(4);
    ASSERT_NE(dst, nullptr);
    constexpr std::string_view kHdr = "HDR:";
    std::memcpy(dst, kHdr.data(), kHdr.size());

    EXPECT_EQ(readable_view(buf), "HDR:payload");
    EXPECT_EQ(buf.headroom(), 2U);
    EXPECT_EQ(buf.storage_headroom(), 2U);
    EXPECT_EQ(buf.writable(), 19U);
}

TEST(IoBufTest, PrependHeadroomExpandsSliceStorageHeadroomWhenUnique) {
    IoBuf slice;
    {
        IoBuf backing = IoBuf::allocate(32);
        ASSERT_TRUE(backing);
        std::memcpy(backing.writable_data(), "0123456789body", 14);
        backing.commit(14);
        slice = backing.retain_slice(10, 4);
        ASSERT_TRUE(slice);
        EXPECT_FALSE(slice.unique());
        EXPECT_EQ(slice.prepend_headroom(2), nullptr);
    }

    ASSERT_TRUE(slice.unique());
    EXPECT_EQ(slice.headroom(), 0U);
    EXPECT_EQ(slice.storage_headroom(), 10U);
    EXPECT_EQ(slice.writable(), 0U);

    std::uint8_t *dst = slice.prepend_headroom(9);
    ASSERT_NE(dst, nullptr);
    constexpr std::string_view kPrefix = "123456789";
    std::memcpy(dst, kPrefix.data(), kPrefix.size());

    EXPECT_EQ(readable_view(slice), "123456789body");
    EXPECT_EQ(slice.headroom(), 0U);
    EXPECT_EQ(slice.storage_headroom(), 1U);
    EXPECT_EQ(slice.writable(), 0U);
    EXPECT_EQ(slice.prepend_headroom(2), nullptr);
    EXPECT_EQ(readable_view(slice), "123456789body");
}

TEST(IoBufTest, PrependHeadroomRejectsSharedOrInsufficientStorage) {
    IoBuf empty;
    EXPECT_EQ(empty.prepend_headroom(1), nullptr);
    EXPECT_EQ(empty.storage_headroom(), 0U);

    IoBuf buf = IoBuf::allocate(16);
    ASSERT_TRUE(buf);
    std::memcpy(buf.writable_data(), "abcd", 4);
    buf.commit(4);
    buf.consume(2);

    EXPECT_EQ(buf.prepend_headroom(3), nullptr);
    EXPECT_EQ(readable_view(buf), "cd");

    IoBuf copy(buf);
    EXPECT_EQ(buf.prepend_headroom(2), nullptr);
    EXPECT_EQ(readable_view(buf), "cd");
    EXPECT_EQ(readable_view(copy), "cd");
}

} // namespace
