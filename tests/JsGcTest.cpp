#include <gtest/gtest.h>

#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <utility>

#include <fiber/script/gc/GcInternal.h>

namespace {

using fiber::script::GcArray;
using fiber::script::GcException;
using fiber::script::GcHeap;
using fiber::script::GcHeapKind;
using fiber::script::GcIterator;
using fiber::script::GcIterStep;
using fiber::script::GcObject;
using fiber::script::GcRootRegistration;
using fiber::script::GcRootSource;
using fiber::script::GcRootVisitor;
using fiber::script::GcString;
using fiber::script::GcStringUtf8Boundary;
using fiber::script::GcStringUtf8Buffer;
using fiber::script::GcStringUtf8Cursor;
using fiber::script::GcStringUtf8Status;
using fiber::script::JsNodeType;
using fiber::script::JsValue;
using fiber::script::ValueHandle;

static_assert(noexcept(fiber::script::gc_new_string(nullptr, nullptr, 0)));
static_assert(noexcept(std::declval<const GcHeap &>().stats()));

std::string to_utf8(const GcString *str) {
    std::string_view out;
    EXPECT_TRUE(fiber::script::gc_string_utf8_view(str, out));
    return std::string(out);
}

bool copy_byte_units(std::uint8_t *dst, std::size_t len, void *ctx) noexcept {
    if (len > 0) {
        std::memcpy(dst, ctx, len);
    }
    return true;
}

bool copy_utf16_units(char16_t *dst, std::size_t len, void *ctx) noexcept {
    if (len > 0) {
        std::memcpy(dst, ctx, len * sizeof(char16_t));
    }
    return true;
}

TEST(JsGcTest, StatsStartEmptyAndExcludeRootHandleStorage) {
    GcHeap heap;
    const auto initial = heap.stats();
    EXPECT_EQ(initial.allocated_bytes_total, 0U);
    EXPECT_EQ(initial.freed_bytes_total, 0U);
    EXPECT_EQ(initial.allocation_count, 0U);
    EXPECT_EQ(initial.free_count, 0U);
    EXPECT_EQ(initial.current_bytes, 0U);
    EXPECT_EQ(initial.peak_bytes, 0U);
    EXPECT_EQ(initial.gc_count, 0U);
    EXPECT_EQ(initial.gc_freed_bytes_total, 0U);

    {
        GcHeap::LocalMark mark(heap);
        for (int i = 0; i < 16; ++i) {
            ASSERT_TRUE(heap.local_value());
            ASSERT_TRUE(heap.global_value());
        }
    }
    heap.collect();
    const auto after = heap.stats();
    EXPECT_EQ(after.allocated_bytes_total, 0U);
    EXPECT_EQ(after.freed_bytes_total, 0U);
    EXPECT_EQ(after.allocation_count, 0U);
    EXPECT_EQ(after.free_count, 0U);
    EXPECT_EQ(after.current_bytes, 0U);
    EXPECT_EQ(after.peak_bytes, 0U);
    EXPECT_EQ(after.gc_count, 1U);
    EXPECT_EQ(after.gc_freed_bytes_total, 0U);
    EXPECT_EQ(initial.gc_count, 0U);
}

TEST(JsGcTest, EnsureCanAllocIsUnlimitedByDefault) {
    GcHeap heap;
    EXPECT_EQ(heap.max_bytes(), 0U);
    EXPECT_TRUE(heap.ensure_can_alloc(std::numeric_limits<std::size_t>::max()));
    EXPECT_EQ(heap.stats().gc_count, 0U);
}

TEST(JsGcTest, EnsureCanAllocOnlyCollectsWhenItWouldHelp) {
    GcHeap heap;
    heap.set_max_bytes(1024);
    EXPECT_TRUE(heap.ensure_can_alloc(1024));
    EXPECT_FALSE(heap.ensure_can_alloc(1025));
    EXPECT_FALSE(heap.ensure_can_alloc(std::numeric_limits<std::size_t>::max()));
    EXPECT_EQ(heap.stats().gc_count, 0U);
}

TEST(JsGcTest, EnsureCanAllocReclaimsGarbageMadeJustBefore) {
    GcHeap heap;
    const std::string text(4096, 'g');
    {
        GcHeap::LocalMark mark(heap);
        ValueHandle garbage = heap.local_value();
        ASSERT_TRUE(garbage);
        *garbage = JsValue::make_string(heap, text.data(), text.size());
        ASSERT_EQ(js_value_type(*garbage), JsNodeType::String);
    }
    const std::size_t held = heap.stats().current_bytes;
    ASSERT_GE(held, text.size());

    // The string is still inside its first-collection protection: one pass is not enough.
    heap.set_max_bytes(held + 16);
    EXPECT_TRUE(heap.ensure_can_alloc(text.size()));
    EXPECT_EQ(heap.stats().gc_count, 2U);
    EXPECT_EQ(heap.stats().current_bytes, 0U);
}

TEST(JsGcTest, EnsureCanAllocRefusesWhenLiveDataFillsTheHeap) {
    GcHeap heap;
    const std::string text(4096, 'l');
    ValueHandle live = heap.global_value();
    ASSERT_TRUE(live);
    *live = JsValue::make_string(heap, text.data(), text.size());
    ASSERT_EQ(js_value_type(*live), JsNodeType::String);

    heap.set_max_bytes(heap.stats().current_bytes + 16);
    EXPECT_FALSE(heap.ensure_can_alloc(1024));
    EXPECT_EQ(heap.stats().gc_count, 2U);
    EXPECT_EQ(js_value_type(*live), JsNodeType::String);
    EXPECT_TRUE(heap.ensure_can_alloc(16));
}

TEST(JsGcTest, EnsureCanAllocAlwaysFitsNothing) {
    GcHeap heap;
    const std::string text(4096, 'l');
    ValueHandle live = heap.global_value();
    ASSERT_TRUE(live);
    *live = JsValue::make_string(heap, text.data(), text.size());
    heap.set_max_bytes(16);
    EXPECT_TRUE(heap.ensure_can_alloc(0));
    EXPECT_EQ(heap.stats().gc_count, 0U);
}

TEST(JsGcTest, AllocationsPastTheLimitFailLikeTheAllocatorDid) {
    GcHeap heap;
    heap.set_max_bytes(1024);
    const std::string large(2048, 'x');
    const std::string small(64, 'y');
    GcHeap::LocalMark mark(heap);
    ValueHandle value = heap.local_value();
    ASSERT_TRUE(value);

    *value = JsValue::make_string(heap, large.data(), large.size());
    EXPECT_NE(js_value_type(*value), JsNodeType::String);
    EXPECT_LE(heap.stats().current_bytes, heap.max_bytes());

    *value = JsValue::make_string(heap, small.data(), small.size());
    EXPECT_EQ(js_value_type(*value), JsNodeType::String);
}

TEST(JsGcTest, LimitKeepsTheCollectionThresholdBelowIt) {
    GcHeap heap;
    constexpr std::size_t kLimit = std::size_t{64} * 1024;
    heap.set_max_bytes(kLimit);
    EXPECT_LE(heap.threshold, kLimit);
    heap.collect();
    EXPECT_LE(heap.threshold, kLimit);
}

// Live data stays tiny here, so a refusal would be garbage taking memory it need not hold.
TEST(JsGcTest, GarbageAloneNeverReachesTheLimit) {
    GcHeap heap;
    constexpr std::size_t kLimit = std::size_t{64} * 1024;
    heap.set_max_bytes(kLimit);
    const std::string text(4096, 'g');
    for (int i = 0; i < 2000; ++i) {
        GcHeap::LocalMark mark(heap);
        ValueHandle garbage = heap.local_value();
        ASSERT_TRUE(garbage);
        *garbage = JsValue::make_string(heap, text.data(), text.size());
        ASSERT_EQ(js_value_type(*garbage), JsNodeType::String) << i;
    }
    EXPECT_GT(heap.stats().gc_count, 0U);
    EXPECT_LE(heap.stats().peak_bytes, kLimit);
}

TEST(JsGcTest, StatsCountObjectStorageAndCompletedCollections) {
    GcHeap heap;
    constexpr std::uint8_t payload[] = {1, 2, 3};
    const std::size_t expected_bytes = sizeof(GcString) + 4 + sizeof(fiber::script::GcBinary) + sizeof(payload) +
                                       sizeof(GcArray) + (4 * sizeof(JsValue)) + sizeof(GcObject) +
                                       (2 * sizeof(fiber::script::GcObjectEntry)) + (8 * sizeof(std::int32_t));
    {
        GcHeap::NoGcScope no_gc(heap);
        ASSERT_NE(fiber::script::gc_new_string(&heap, "abc", 3), nullptr);
        ASSERT_NE(fiber::script::gc_new_binary(&heap, payload, sizeof(payload)), nullptr);
        ASSERT_NE(fiber::script::gc_new_array(&heap, 4), nullptr);
        ASSERT_NE(fiber::script::gc_new_object(&heap, 2), nullptr);
    }
    const auto allocated = heap.stats();
    EXPECT_EQ(allocated.allocated_bytes_total, expected_bytes);
    EXPECT_EQ(allocated.freed_bytes_total, 0U);
    EXPECT_EQ(allocated.allocation_count, 8U);
    EXPECT_EQ(allocated.free_count, 0U);
    EXPECT_EQ(allocated.current_bytes, expected_bytes);
    EXPECT_EQ(allocated.current_bytes, heap.bytes);
    EXPECT_EQ(allocated.peak_bytes, expected_bytes);
    EXPECT_EQ(allocated.gc_count, 0U);
    EXPECT_EQ(allocated.gc_freed_bytes_total, 0U);
    ASSERT_NE(heap.string_intern_buckets, nullptr);

    // Newly linked objects survive their first collection even without roots.
    EXPECT_EQ(heap.collect().freed, 0U);
    EXPECT_EQ(heap.stats().gc_count, 1U);
    EXPECT_EQ(heap.stats().gc_freed_bytes_total, 0U);
    const auto collected = heap.collect();
    EXPECT_EQ(collected.total, 0U);
    EXPECT_EQ(collected.freed, expected_bytes);
    const auto after = heap.stats();
    EXPECT_EQ(after.allocated_bytes_total, expected_bytes);
    EXPECT_EQ(after.freed_bytes_total, expected_bytes);
    EXPECT_EQ(after.allocation_count, 8U);
    EXPECT_EQ(after.free_count, 8U);
    EXPECT_EQ(after.current_bytes, 0U);
    EXPECT_EQ(after.peak_bytes, expected_bytes);
    EXPECT_EQ(after.gc_count, 2U);
    EXPECT_EQ(after.gc_freed_bytes_total, expected_bytes);
    EXPECT_EQ(heap.string_intern_buckets, nullptr);
}

TEST(JsGcTest, StatsSeparateArrayGrowthReleasesFromGcReclamation) {
    GcHeap heap;
    const std::size_t old_storage = sizeof(JsValue);
    const std::size_t new_storage = 8 * sizeof(JsValue);
    const std::size_t allocated_bytes = sizeof(GcArray) + old_storage + new_storage;
    {
        GcHeap::NoGcScope no_gc(heap);
        auto *array = fiber::script::gc_new_array(&heap, 1);
        ASSERT_NE(array, nullptr);
        ASSERT_TRUE(fiber::script::gc_array_reserve(&heap, array, 8));
    }
    const auto grown = heap.stats();
    EXPECT_EQ(grown.allocated_bytes_total, allocated_bytes);
    EXPECT_EQ(grown.freed_bytes_total, old_storage);
    EXPECT_EQ(grown.allocation_count, 3U);
    EXPECT_EQ(grown.free_count, 1U);
    EXPECT_EQ(grown.current_bytes, sizeof(GcArray) + new_storage);
    // Both old and new storage are present before reserve releases the old one.
    EXPECT_EQ(grown.peak_bytes, allocated_bytes);
    EXPECT_EQ(grown.gc_count, 0U);
    EXPECT_EQ(grown.gc_freed_bytes_total, 0U);

    heap.collect();
    heap.collect();
    const auto after = heap.stats();
    EXPECT_EQ(after.allocated_bytes_total, allocated_bytes);
    EXPECT_EQ(after.freed_bytes_total, allocated_bytes);
    EXPECT_EQ(after.free_count, 3U);
    EXPECT_EQ(after.current_bytes, 0U);
    EXPECT_EQ(after.peak_bytes, grown.peak_bytes);
    EXPECT_EQ(after.gc_freed_bytes_total, grown.current_bytes);
}

TEST(JsGcTest, StatsIncludeConstructionRollbackBeforeLinking) {
    GcHeap heap;
    GcHeap::NoGcScope no_gc(heap);
    // Binary construction allocates its header before rejecting missing data.
    ASSERT_EQ(fiber::script::gc_new_binary(&heap, nullptr, 1), nullptr);
    // Rejected string sizes never allocate storage.
    ASSERT_EQ(fiber::script::gc_new_string_wtf8_uninit(&heap, std::numeric_limits<std::uint32_t>::max(), 1, true),
              nullptr);
    const auto after = heap.stats();
    EXPECT_EQ(after.allocated_bytes_total, sizeof(fiber::script::GcBinary));
    EXPECT_EQ(after.freed_bytes_total, sizeof(fiber::script::GcBinary));
    EXPECT_EQ(after.allocation_count, 1U);
    EXPECT_EQ(after.free_count, 1U);
    EXPECT_EQ(after.current_bytes, 0U);
    EXPECT_EQ(after.peak_bytes, 0U);
    EXPECT_EQ(after.gc_count, 0U);
    EXPECT_EQ(after.gc_freed_bytes_total, 0U);
    EXPECT_EQ(heap.head, nullptr);
}

TEST(JsGcTest, StatsDistinguishInternHitsFromDuplicateStorageReleases) {
    GcHeap heap;
    const std::size_t string_bytes = sizeof(GcString) + 4;
    {
        GcHeap::NoGcScope no_gc(heap);
        auto *first = fiber::script::gc_new_string(&heap, "abc", 3);
        ASSERT_NE(first, nullptr);
        ASSERT_EQ(fiber::script::gc_new_string(&heap, "abc", 3), first);
        EXPECT_EQ(heap.stats().allocation_count, 1U);
        EXPECT_EQ(heap.stats().allocated_bytes_total, string_bytes);

        auto *duplicate = fiber::script::gc_new_string_wtf8_uninit(&heap, 3, 3, true);
        ASSERT_NE(duplicate, nullptr);
        std::memcpy(fiber::script::gc_string_wtf8_data(duplicate), "abc", 3);
        ASSERT_EQ(fiber::script::gc_detail::gc_string_intern_final(&heap, duplicate), first);
    }
    const auto deduplicated = heap.stats();
    EXPECT_EQ(deduplicated.allocated_bytes_total, 2 * string_bytes);
    EXPECT_EQ(deduplicated.freed_bytes_total, string_bytes);
    EXPECT_EQ(deduplicated.allocation_count, 2U);
    EXPECT_EQ(deduplicated.free_count, 1U);
    EXPECT_EQ(deduplicated.current_bytes, string_bytes);
    EXPECT_EQ(deduplicated.peak_bytes, 2 * string_bytes);
    EXPECT_EQ(deduplicated.gc_count, 0U);
    EXPECT_EQ(deduplicated.gc_freed_bytes_total, 0U);

    heap.collect();
    heap.collect();
    EXPECT_EQ(heap.stats().freed_bytes_total, 2 * string_bytes);
    EXPECT_EQ(heap.stats().free_count, 2U);
    EXPECT_EQ(heap.stats().gc_freed_bytes_total, string_bytes);
}

TEST(JsGcTest, BytesAccountForTailStringStorage) {
    GcHeap heap;
    GcHeap::NoGcScope no_gc(heap);

    std::size_t base = heap.bytes;
    GcString *short_str = fiber::script::gc_new_string_bytes(&heap, reinterpret_cast<const std::uint8_t *>("abc"), 3);
    ASSERT_NE(short_str, nullptr);
    std::size_t after_short = heap.bytes;
    EXPECT_EQ(after_short - base, sizeof(GcString) + 4);

    GcString *long_str =
            fiber::script::gc_new_string_bytes(&heap, reinterpret_cast<const std::uint8_t *>("0123456789"), 10);
    ASSERT_NE(long_str, nullptr);
    std::size_t after_long = heap.bytes;
    EXPECT_EQ(after_long - after_short, sizeof(GcString) + 11);

    GcArray *arr = fiber::script::gc_new_array(&heap, 4);
    ASSERT_NE(arr, nullptr);
    std::size_t after_array = heap.bytes;
    EXPECT_GT(after_array, after_long);

    GcObject *obj = fiber::script::gc_new_object(&heap, 2);
    ASSERT_NE(obj, nullptr);
    EXPECT_GT(heap.bytes, after_array);
}

TEST(JsGcTest, ShortStringsAreInternedInHeap) {
    GcHeap heap;
    GcHeap::NoGcScope no_gc(heap);

    GcString *first = fiber::script::gc_new_string(&heap, "repeat", 6);
    GcString *second = fiber::script::gc_new_string(&heap, "repeat", 6);
    ASSERT_NE(first, nullptr);
    ASSERT_NE(second, nullptr);
    EXPECT_EQ(first, second);
    EXPECT_EQ(heap.string_intern_size, 1U);
}

TEST(JsGcTest, LongStringsBypassInternCache) {
    GcHeap heap;
    GcHeap::NoGcScope no_gc(heap);

    std::string payload(65, 'x');
    GcString *first = fiber::script::gc_new_string(&heap, payload.data(), payload.size());
    GcString *second = fiber::script::gc_new_string(&heap, payload.data(), payload.size());
    ASSERT_NE(first, nullptr);
    ASSERT_NE(second, nullptr);
    EXPECT_NE(first, second);
    EXPECT_EQ(heap.string_intern_size, 0U);
}

TEST(JsGcTest, InternCacheUsesStringCodeUnitSemantics) {
    GcHeap heap;
    GcHeap::NoGcScope no_gc(heap);

    const std::uint8_t byte = 0xE9U;
    const char utf8[] = {static_cast<char>(0xC3), static_cast<char>(0xA9)};
    GcString *byte_str = fiber::script::gc_new_string_bytes(&heap, &byte, 1);
    GcString *utf8_str = fiber::script::gc_new_string(&heap, utf8, sizeof(utf8));
    ASSERT_NE(byte_str, nullptr);
    ASSERT_NE(utf8_str, nullptr);
    EXPECT_EQ(byte_str, utf8_str);

    const char16_t wide[] = {static_cast<char16_t>(0x20AC)};
    GcString *wide_str = fiber::script::gc_new_string_utf16(&heap, wide, 1);
    GcString *wide_str2 = fiber::script::gc_new_string(&heap, "\xE2\x82\xAC", 3);
    ASSERT_NE(wide_str, nullptr);
    ASSERT_NE(wide_str2, nullptr);
    EXPECT_EQ(wide_str, wide_str2);

    const char16_t emoji_units[] = {static_cast<char16_t>(0xD83D), static_cast<char16_t>(0xDE00)};
    GcString *emoji_utf16 = fiber::script::gc_new_string_utf16(&heap, emoji_units, 2);
    GcString *emoji_utf8 = fiber::script::gc_new_string(&heap, "\xF0\x9F\x98\x80", 4);
    ASSERT_NE(emoji_utf16, nullptr);
    ASSERT_NE(emoji_utf8, nullptr);
    EXPECT_EQ(emoji_utf16, emoji_utf8);
}

TEST(JsGcTest, InternCacheDropsSweptStrings) {
    GcHeap heap;

    {
        GcHeap::NoGcScope no_gc(heap);
        GcString *str = fiber::script::gc_new_string(&heap, "gone", 4);
        ASSERT_NE(str, nullptr);
        EXPECT_EQ(heap.string_intern_size, 1U);
    }

    heap.collect();
    heap.collect();
    EXPECT_EQ(heap.bytes, 0U);
    EXPECT_EQ(heap.string_intern_size, 0U);
    EXPECT_EQ(heap.string_intern_buckets, nullptr);

    {
        GcHeap::NoGcScope no_gc(heap);
        GcString *fresh = fiber::script::gc_new_string(&heap, "gone", 4);
        ASSERT_NE(fresh, nullptr);
        EXPECT_EQ(to_utf8(fresh), "gone");
        EXPECT_EQ(heap.string_intern_size, 1U);
    }
}

TEST(JsGcTest, InternHitRefreshesFirstCollectProtection) {
    GcHeap heap;
    GcString *str = nullptr;

    {
        GcHeap::NoGcScope no_gc(heap);
        str = fiber::script::gc_new_string(&heap, "keep", 4);
        ASSERT_NE(str, nullptr);
    }

    heap.collect();
    ASSERT_EQ(heap.string_intern_size, 1U);

    {
        GcHeap::NoGcScope no_gc(heap);
        GcString *again = fiber::script::gc_new_string(&heap, "keep", 4);
        ASSERT_NE(again, nullptr);
        EXPECT_EQ(again, str);
    }

    heap.collect();
    EXPECT_EQ(heap.string_intern_size, 1U);
    heap.collect();
    EXPECT_EQ(heap.string_intern_size, 0U);
}

TEST(JsGcTest, IteratorMutationIsDetectedWithoutAllocation) {
    GcHeap heap;
    GcHeap::NoGcScope no_gc(heap);

    GcObject *obj = fiber::script::gc_new_object(&heap, 4);
    ASSERT_NE(obj, nullptr);
    GcString *key_a = fiber::script::gc_new_string(&heap, "a", 1);
    GcString *key_b = fiber::script::gc_new_string(&heap, "b", 1);
    GcString *key_c = fiber::script::gc_new_string(&heap, "c", 1);
    ASSERT_NE(key_a, nullptr);
    ASSERT_NE(key_b, nullptr);
    ASSERT_NE(key_c, nullptr);
    ASSERT_TRUE(fiber::script::gc_object_set(&heap, obj, key_a, JsValue::make_integer(1)));
    ASSERT_TRUE(fiber::script::gc_object_set(&heap, obj, key_b, JsValue::make_integer(2)));

    GcIterator *iter = fiber::script::gc_new_object_iterator(&heap, obj);
    ASSERT_NE(iter, nullptr);

    ASSERT_EQ(fiber::script::gc_iterator_next(&heap, iter), GcIterStep::Item);

    std::size_t before_mutation = heap.bytes;
    ASSERT_TRUE(fiber::script::gc_object_set(&heap, obj, key_c, JsValue::make_integer(3)));

    // Fail-fast: mutation is detected and advancing never allocates (no snapshot).
    EXPECT_EQ(fiber::script::gc_iterator_next(&heap, iter), GcIterStep::Mutated);
    EXPECT_EQ(heap.bytes - before_mutation, 0U);
}

class SingleValueSource final : public GcRootSource {
public:
    explicit SingleValueSource(JsValue &value) : value_(&value) {}

    void visit_roots(GcRootVisitor &visitor) noexcept override { visitor.visit(value_); }

private:
    JsValue *value_ = nullptr;
};

TEST(JsGcTest, RootSourcesMarkValuesWithoutTemporaryRootVector) {
    GcHeap heap;

    JsValue rooted = JsValue::make_undefined();
    GcString *live = nullptr;
    {
        GcHeap::NoGcScope no_gc(heap);
        live = fiber::script::gc_new_string(&heap, "live", 4);
        GcString *garbage = fiber::script::gc_new_string(&heap, "dead", 4);
        ASSERT_NE(live, nullptr);
        ASSERT_NE(garbage, nullptr);
        rooted = js_make_heap_ref(&live->hdr, GcHeapKind::String);
    }

    SingleValueSource source(rooted);
    GcRootRegistration reg(heap.roots(), source);

    std::size_t before_collect = heap.bytes;
    heap.collect();
    heap.collect();
    std::size_t after_collect = heap.bytes;

    EXPECT_EQ(js_value_type(rooted), JsNodeType::String);
    EXPECT_EQ(js_value_heap_header(rooted), &live->hdr);
    EXPECT_LT(after_collect, before_collect);
    EXPECT_GT(after_collect, 0U);
    // The live set is stable: a follow-up collect reclaims nothing.
    EXPECT_EQ(heap.collect().freed, 0U);
}

TEST(JsGcTest, GcHeapGlobalSlotsAreCollectedAsRoots) {
    GcHeap heap;

    GcString *live = nullptr;
    {
        GcHeap::NoGcScope no_gc(heap);
        live = fiber::script::gc_new_string(&heap, "live", 4);
        GcString *garbage = fiber::script::gc_new_string(&heap, "dead", 4);
        ASSERT_NE(live, nullptr);
        ASSERT_NE(garbage, nullptr);
    }

    ValueHandle root = heap.global_value();
    ASSERT_NE(root, nullptr);
    *root = js_make_heap_ref(&live->hdr, GcHeapKind::String);

    std::size_t before_collect = heap.bytes;
    heap.collect();
    auto second = heap.collect();

    EXPECT_EQ(js_value_heap_header(*root), &live->hdr);
    EXPECT_LT(heap.bytes, before_collect);
    EXPECT_GT(heap.bytes, 0U);
    // Freshly allocated objects are pre-marked, so the unreachable one survives the first collect
    // and is only reclaimed on the second.
    EXPECT_GT(second.freed, 0U);
}

TEST(JsGcTest, GcHeapLocalMarkReleasesLocalRoots) {
    GcHeap heap;

    {
        GcHeap::LocalMark mark(heap);
        ValueHandle root = nullptr;
        GcString *live = nullptr;
        {
            GcHeap::NoGcScope no_gc(heap);
            live = fiber::script::gc_new_string(&heap, "live", 4);
            ASSERT_NE(live, nullptr);
            root = heap.local_value();
            ASSERT_NE(root, nullptr);
            *root = js_make_heap_ref(&live->hdr, GcHeapKind::String);
        }

        heap.collect();
        EXPECT_EQ(js_value_heap_header(*root), &live->hdr);
        EXPECT_GT(heap.bytes, 0U);
    }

    // Local roots are released when LocalMark drops; a collect now sweeps the live string.
    heap.collect();
    EXPECT_EQ(heap.bytes, 0U);
}

TEST(JsGcTest, NewStringSurvivesFirstCollectionWithTailStorage) {
    GcHeap heap;
    heap.threshold = 1;

    std::string payload(1 << 20, 'x');
    {
        GcHeap::NoGcScope no_gc(heap);
        GcString *str = fiber::script::gc_new_string(&heap, payload.data(), payload.size());
        ASSERT_NE(str, nullptr);
        ASSERT_GT(heap.bytes, payload.size());
    }
    ASSERT_GT(heap.bytes, payload.size());

    auto second = heap.collect();
    EXPECT_GT(second.freed, 0U);
    EXPECT_EQ(heap.bytes, 0U);
}

TEST(JsGcTest, NoGcScopeDefersThresholdCollectionUntilExit) {
    GcHeap heap;

    {
        GcHeap::NoGcScope no_gc(heap);
        GcString *garbage = fiber::script::gc_new_string(&heap, "dead", 4);
        ASSERT_NE(garbage, nullptr);
    }
    heap.collect();
    std::size_t old_bytes = heap.bytes;
    ASSERT_GT(old_bytes, 0U);

    heap.threshold = 1;
    std::size_t during_scope = 0;
    {
        GcHeap::NoGcScope no_gc(heap);
        std::string payload(1 << 20, 'x');
        GcString *fresh = fiber::script::gc_new_string(&heap, payload.data(), payload.size());
        ASSERT_NE(fresh, nullptr);
        EXPECT_TRUE(heap.no_gc_active());
        EXPECT_GT(heap.bytes, old_bytes);
        during_scope = heap.bytes;
    }

    EXPECT_FALSE(heap.no_gc_active());
    EXPECT_LT(heap.bytes, during_scope);
    EXPECT_GT(heap.bytes, 0U);
}

TEST(JsGcTest, NestedNoGcScopeCollectsOnlyAfterOuterExit) {
    GcHeap heap;

    {
        GcHeap::NoGcScope no_gc(heap);
        GcString *garbage = fiber::script::gc_new_string(&heap, "dead", 4);
        ASSERT_NE(garbage, nullptr);
    }
    heap.collect();
    ASSERT_EQ(heap.stats().gc_count, 1U);
    std::size_t old_bytes = heap.bytes;
    ASSERT_GT(old_bytes, 0U);

    heap.threshold = 1;
    std::size_t after_inner_exit = 0;
    {
        GcHeap::NoGcScope outer(heap);
        {
            GcHeap::NoGcScope inner(heap);
            GcString *fresh = fiber::script::gc_new_string(&heap, "fresh", 5);
            ASSERT_NE(fresh, nullptr);
        }
        EXPECT_TRUE(heap.no_gc_active());
        EXPECT_EQ(heap.stats().gc_count, 1U);
        after_inner_exit = heap.bytes;
        EXPECT_GT(after_inner_exit, old_bytes);
    }

    EXPECT_FALSE(heap.no_gc_active());
    EXPECT_EQ(heap.stats().gc_count, 2U);
    EXPECT_EQ(heap.stats().gc_freed_bytes_total, old_bytes);
    EXPECT_LT(heap.bytes, after_inner_exit);
    EXPECT_GT(heap.bytes, 0U);
}

TEST(JsGcTest, NoGcScopeDefersExplicitCollectUntilExit) {
    GcHeap heap;

    {
        GcHeap::NoGcScope no_gc(heap);
        GcString *garbage = fiber::script::gc_new_string(&heap, "dead", 4);
        ASSERT_NE(garbage, nullptr);
    }
    heap.collect();
    ASSERT_EQ(heap.stats().gc_count, 1U);
    std::size_t before_scope = heap.bytes;
    ASSERT_GT(before_scope, 0U);

    {
        GcHeap::NoGcScope no_gc(heap);
        auto stats = heap.collect();
        EXPECT_EQ(stats.total, before_scope);
        EXPECT_EQ(stats.freed, 0U);
        EXPECT_EQ(heap.bytes, before_scope);
        EXPECT_EQ(heap.stats().gc_count, 1U);
        EXPECT_EQ(heap.stats().gc_freed_bytes_total, 0U);
        heap.collect();
        EXPECT_EQ(heap.stats().gc_count, 1U);
    }

    EXPECT_EQ(heap.bytes, 0U);
    EXPECT_EQ(heap.stats().gc_count, 2U);
    EXPECT_EQ(heap.stats().gc_freed_bytes_total, before_scope);
}

TEST(JsGcTest, NoGcScopeDeferCollectSkipsExitCollection) {
    GcHeap heap;

    // With threshold=1, any allocation crosses the limit and requests a
    // collection. defer_collect=true must drop that request on exit instead of
    // running it. A collection raises threshold to >= 1MiB (next_threshold), so
    // observing threshold still at 1 proves the exit collect was skipped.
    heap.threshold = 1;
    std::size_t bytes_in_scope = 0;
    {
        GcHeap::NoGcScope no_gc(heap, /*defer_collect=*/true);
        ASSERT_NE(fiber::script::gc_new_string(&heap, "x", 1), nullptr);
        EXPECT_GT(heap.bytes, heap.threshold);
        bytes_in_scope = heap.bytes;
    }

    EXPECT_FALSE(heap.no_gc_active());
    EXPECT_EQ(heap.threshold, 1U);
    EXPECT_EQ(heap.bytes, bytes_in_scope);
    EXPECT_EQ(heap.stats().gc_count, 0U);
    EXPECT_EQ(heap.stats().gc_freed_bytes_total, 0U);

    // The dropped request does not linger: a later explicit collect still runs
    // and raises the threshold.
    heap.collect();
    EXPECT_GE(heap.threshold, 1U << 20);
    EXPECT_EQ(heap.stats().gc_count, 1U);
    EXPECT_EQ(heap.stats().gc_freed_bytes_total, 0U);
}

TEST(JsGcTest, ValueApiBuildsObjectWithNativeKeyUnderLowThreshold) {
    GcHeap heap;
    heap.threshold = 1;

    ValueHandle obj = heap.global_value();
    ValueHandle out = heap.global_value();
    ASSERT_NE(obj, nullptr);
    ASSERT_NE(out, nullptr);

    ASSERT_TRUE(fiber::script::gc_make_object(&heap, obj, 0));
    ASSERT_TRUE(fiber::script::gc_object_set_key(&heap, obj, "answer", 6, JsValue::make_integer(42)));
    ASSERT_TRUE(fiber::script::gc_object_get_key(&heap, obj, "answer", 6, out));

    EXPECT_EQ(fiber::script::js_value_type(*out), JsNodeType::Integer);
    EXPECT_EQ(fiber::script::js_value_int64(*out), 42);
}

TEST(JsGcTest, ValueApiArrayKeepsPushedHeapValueAlive) {
    GcHeap heap;
    heap.threshold = 1;

    ValueHandle arr = heap.global_value();
    ValueHandle str = heap.global_value();
    ValueHandle out = heap.global_value();
    ASSERT_NE(arr, nullptr);
    ASSERT_NE(str, nullptr);
    ASSERT_NE(out, nullptr);

    ASSERT_TRUE(fiber::script::gc_make_array(&heap, arr, 0));
    ASSERT_TRUE(fiber::script::gc_make_string(&heap, str, "value", 5));
    ASSERT_TRUE(fiber::script::gc_array_push(&heap, arr, *str));
    *str = JsValue::make_undefined();

    heap.collect();
    ASSERT_TRUE(fiber::script::gc_array_get(arr, 0, out));

    std::string_view utf8;
    ASSERT_TRUE(fiber::script::gc_string_utf8_view(out, utf8));
    EXPECT_EQ(utf8, "value");
}

TEST(JsGcTest, ValueApiIteratorNextExposesCurrentValueAcrossGc) {
    GcHeap heap;
    heap.threshold = 1;

    ValueHandle arr = heap.global_value();
    ValueHandle iter = heap.global_value();
    ASSERT_NE(arr, nullptr);
    ASSERT_NE(iter, nullptr);

    ASSERT_TRUE(fiber::script::gc_make_array(&heap, arr, 0));
    ASSERT_TRUE(fiber::script::gc_array_push(&heap, arr, JsValue::make_integer(9)));
    ASSERT_TRUE(fiber::script::gc_make_array_iterator(&heap, iter, arr));

    EXPECT_EQ(fiber::script::gc_iterator_next(&heap, iter), GcIterStep::Item);

    // The iterator carries the current value inside its own GC object, so a forced
    // collection between advancing and reading must not invalidate it.
    heap.collect();
    auto *raw = fiber::script::js_value_heap_ptr<fiber::script::GcIterator>(*iter);
    ASSERT_NE(raw, nullptr);
    ASSERT_TRUE(raw->has_current);
    EXPECT_EQ(fiber::script::js_value_int64(raw->current_value), 9);

    EXPECT_EQ(fiber::script::gc_iterator_next(&heap, iter), GcIterStep::Done);
}

TEST(JsGcTest, NewExceptionRootsHeapInputsDuringAllocationCollection) {
    GcHeap heap;

    GcString *name = nullptr;
    GcString *message = nullptr;
    GcObject *meta_obj = nullptr;
    std::size_t rooted_bytes = 0;
    {
        GcHeap::LocalMark mark(heap);
        ValueHandle name_root = heap.local_value();
        ValueHandle message_root = heap.local_value();
        ValueHandle meta_root = heap.local_value();
        ASSERT_NE(name_root, nullptr);
        ASSERT_NE(message_root, nullptr);
        ASSERT_NE(meta_root, nullptr);

        {
            GcHeap::NoGcScope no_gc(heap);
            name = fiber::script::gc_new_string(&heap, "TypeError", 9);
            message = fiber::script::gc_new_string(&heap, "boom", 4);
            meta_obj = fiber::script::gc_new_object(&heap, 0);
            ASSERT_NE(name, nullptr);
            ASSERT_NE(message, nullptr);
            ASSERT_NE(meta_obj, nullptr);
            *name_root = js_make_heap_ref(&name->hdr, GcHeapKind::String);
            *message_root = js_make_heap_ref(&message->hdr, GcHeapKind::String);
            *meta_root = js_make_heap_ref(&meta_obj->hdr, GcHeapKind::Object);
        }

        heap.collect();
        rooted_bytes = heap.bytes;
    }

    heap.threshold = 1;
    JsValue meta = js_make_heap_ref(&meta_obj->hdr, GcHeapKind::Object);
    GcException *exc = nullptr;
    {
        GcHeap::NoGcScope no_gc(heap);
        exc = fiber::script::gc_new_exception(&heap, 12, name, message, meta);
    }
    ASSERT_NE(exc, nullptr);
    ASSERT_GE(heap.bytes, rooted_bytes + sizeof(GcException));
    EXPECT_EQ(exc->name, name);
    EXPECT_EQ(exc->message, message);
    EXPECT_EQ(fiber::script::js_value_heap_header(exc->meta), &meta_obj->hdr);
    EXPECT_EQ(to_utf8(exc->name), "TypeError");
    EXPECT_EQ(to_utf8(exc->message), "boom");
}

TEST(JsGcTest, NewExceptionFromNativeMetaRootsMetaDuringAllocationCollection) {
    GcHeap heap;

    GcObject *meta_obj = nullptr;
    std::size_t rooted_bytes = 0;
    {
        GcHeap::LocalMark mark(heap);
        ValueHandle meta_root = heap.local_value();
        ASSERT_NE(meta_root, nullptr);
        {
            GcHeap::NoGcScope no_gc(heap);
            meta_obj = fiber::script::gc_new_object(&heap, 0);
            ASSERT_NE(meta_obj, nullptr);
            *meta_root = js_make_heap_ref(&meta_obj->hdr, GcHeapKind::Object);
        }
        heap.collect();
        rooted_bytes = heap.bytes;
    }

    heap.threshold = 1;
    JsValue meta = js_make_heap_ref(&meta_obj->hdr, GcHeapKind::Object);
    GcException *exc = nullptr;
    {
        GcHeap::NoGcScope no_gc(heap);
        exc = fiber::script::gc_new_exception(&heap, 18, nullptr, 0, nullptr, 0, meta);
    }
    ASSERT_NE(exc, nullptr);
    ASSERT_GE(heap.bytes, rooted_bytes + sizeof(GcException));
    EXPECT_EQ(fiber::script::js_value_heap_header(exc->meta), &meta_obj->hdr);
}

TEST(JsGcTest, NewExceptionFromNativeStringsRootsTemporaryStrings) {
    GcHeap heap;
    heap.threshold = 1;

    std::string name(1 << 20, 'n');
    std::string message(1 << 20, 'm');
    GcException *exc = nullptr;
    {
        GcHeap::NoGcScope no_gc(heap);
        exc = fiber::script::gc_new_exception(&heap, 21, name.data(), name.size(), message.data(), message.size());
    }
    ASSERT_NE(exc, nullptr);
    ASSERT_GT(heap.bytes, name.size() + message.size());
    ASSERT_NE(exc->name, nullptr);
    ASSERT_NE(exc->message, nullptr);
    EXPECT_EQ(exc->name->utf16_len, name.size());
    EXPECT_EQ(exc->message->utf16_len, message.size());
    EXPECT_EQ(fiber::script::gc_string_wtf8_data(exc->name)[0], 'n');
    EXPECT_EQ(fiber::script::gc_string_wtf8_data(exc->message)[0], 'm');
}

TEST(JsGcTest, NewStringStoresCanonicalWtf8) {
    GcHeap heap;
    GcHeap::NoGcScope no_gc(heap);

    GcString *ascii = fiber::script::gc_new_string(&heap, "abc", 3);
    ASSERT_NE(ascii, nullptr);
    EXPECT_EQ(ascii->utf16_len, 3U);
    EXPECT_EQ(fiber::script::gc_string_byte_len(ascii), 3U);
    EXPECT_TRUE(fiber::script::gc_string_is_ascii(ascii));
    EXPECT_EQ(std::string_view(fiber::script::gc_string_wtf8_data(ascii), 3), "abc");
    EXPECT_EQ(to_utf8(ascii), "abc");

    const char latin1[] = {static_cast<char>(0xC3), static_cast<char>(0xA9)};
    GcString *latin1_str = fiber::script::gc_new_string(&heap, latin1, sizeof(latin1));
    ASSERT_NE(latin1_str, nullptr);
    EXPECT_EQ(latin1_str->utf16_len, 1U);
    EXPECT_EQ(fiber::script::gc_string_byte_len(latin1_str), 2U);
    EXPECT_FALSE(fiber::script::gc_string_is_ascii(latin1_str));
    EXPECT_EQ(std::string_view(fiber::script::gc_string_wtf8_data(latin1_str), 2),
              std::string_view(latin1, sizeof(latin1)));
    EXPECT_EQ(to_utf8(latin1_str), std::string(latin1, sizeof(latin1)));

    const char emoji[] = {static_cast<char>(0xF0), static_cast<char>(0x9F), static_cast<char>(0x98),
                          static_cast<char>(0x80)};
    GcString *emoji_str = fiber::script::gc_new_string(&heap, emoji, sizeof(emoji));
    ASSERT_NE(emoji_str, nullptr);
    EXPECT_EQ(emoji_str->utf16_len, 2U);
    EXPECT_EQ(fiber::script::gc_string_byte_len(emoji_str), 4U);
    EXPECT_EQ(std::string_view(fiber::script::gc_string_wtf8_data(emoji_str), 4),
              std::string_view(emoji, sizeof(emoji)));
    EXPECT_EQ(to_utf8(emoji_str), std::string(emoji, sizeof(emoji)));

    const char embedded_null[] = {'a', '\0', 'b'};
    GcString *with_null = fiber::script::gc_new_string(&heap, embedded_null, sizeof(embedded_null));
    ASSERT_NE(with_null, nullptr);
    EXPECT_EQ(with_null->utf16_len, 3U);
    EXPECT_EQ(fiber::script::gc_string_byte_len(with_null), 3U);
    EXPECT_EQ(to_utf8(with_null), std::string(embedded_null, sizeof(embedded_null)));
}

TEST(JsGcTest, Utf16SubstringCanSplitSurrogatePair) {
    GcHeap heap;
    GcHeap::NoGcScope no_gc(heap);

    GcString *emoji = fiber::script::gc_new_string(&heap, "\xF0\x9F\x98\x80", 4);
    ASSERT_NE(emoji, nullptr);
    GcString *high = fiber::script::gc_new_string_substring_utf16(&heap, emoji, 0, 1);
    GcString *low = fiber::script::gc_new_string_substring_utf16(&heap, emoji, 1, 2);
    ASSERT_NE(high, nullptr);
    ASSERT_NE(low, nullptr);
    EXPECT_EQ(high->utf16_len, 1U);
    EXPECT_EQ(low->utf16_len, 1U);
    EXPECT_EQ(fiber::script::gc_string_byte_len(high), 3U);
    EXPECT_EQ(fiber::script::gc_string_byte_len(low), 3U);
    EXPECT_FALSE(fiber::script::gc_string_can_encode_utf8(high));
    EXPECT_FALSE(fiber::script::gc_string_can_encode_utf8(low));

    const char16_t high_unit = static_cast<char16_t>(0xD83D);
    const char16_t low_unit = static_cast<char16_t>(0xDE00);
    EXPECT_EQ(high, fiber::script::gc_new_string_utf16(&heap, &high_unit, 1));
    EXPECT_EQ(low, fiber::script::gc_new_string_utf16(&heap, &low_unit, 1));

    const char16_t malformed[] = {high_unit, u'A'};
    GcString *malformed_source = fiber::script::gc_new_string_utf16(&heap, malformed, 2);
    ASSERT_NE(malformed_source, nullptr);
    GcString *ascii_tail = fiber::script::gc_new_string_substring_utf16(&heap, malformed_source, 1, 2);
    ASSERT_NE(ascii_tail, nullptr);
    EXPECT_TRUE(fiber::script::gc_string_can_encode_utf8(ascii_tail));
    EXPECT_EQ(to_utf8(ascii_tail), "A");
}

TEST(JsGcTest, UninitializedCompatibilityWritersProduceWtf8Strings) {
    GcHeap heap;
    GcHeap::LocalMark mark(heap);
    ValueHandle latin_out = heap.local_value();
    ValueHandle emoji_out = heap.local_value();
    ASSERT_NE(latin_out, nullptr);
    ASSERT_NE(emoji_out, nullptr);

    std::uint8_t latin_unit = 0xE9;
    ASSERT_TRUE(fiber::script::gc_make_string_bytes_uninit(&heap, latin_out, 1, copy_byte_units, &latin_unit));
    const GcString *latin = fiber::script::js_value_heap_ptr<const GcString>(*latin_out);
    ASSERT_NE(latin, nullptr);
    EXPECT_EQ(to_utf8(latin), "\xC3\xA9");

    char16_t emoji_units[] = {static_cast<char16_t>(0xD83D), static_cast<char16_t>(0xDE00)};
    ASSERT_TRUE(fiber::script::gc_make_string_utf16_uninit(&heap, emoji_out, 2, copy_utf16_units, emoji_units));
    const GcString *emoji = fiber::script::js_value_heap_ptr<const GcString>(*emoji_out);
    ASSERT_NE(emoji, nullptr);
    EXPECT_EQ(to_utf8(emoji), "\xF0\x9F\x98\x80");
}

TEST(JsGcTest, StringUtf8CursorPreservesCodePointWhenBufferIsTooSmall) {
    GcHeap heap;
    GcHeap::NoGcScope no_gc(heap);

    const std::uint8_t byte = 0xE9U;
    GcString *str = fiber::script::gc_new_string_bytes(&heap, &byte, 1);
    ASSERT_NE(str, nullptr);

    GcStringUtf8Cursor cursor;
    char buf[2] = {};
    auto result = fiber::script::gc_string_to_utf8(str, cursor, GcStringUtf8Buffer{.ptr = buf, .capacity = 1},
                                                   GcStringUtf8Boundary::PreserveCodePoint);
    EXPECT_EQ(result.status, GcStringUtf8Status::NeedMore);
    EXPECT_EQ(result.written, 0U);
    EXPECT_EQ(result.needed, 2U);
    EXPECT_EQ(cursor.index, 0U);

    result = fiber::script::gc_string_to_utf8(str, cursor, GcStringUtf8Buffer{.ptr = buf, .capacity = sizeof(buf)},
                                              GcStringUtf8Boundary::PreserveCodePoint);
    EXPECT_EQ(result.status, GcStringUtf8Status::Done);
    EXPECT_EQ(result.written, 2U);
    EXPECT_EQ(static_cast<unsigned char>(buf[0]), 0xC3U);
    EXPECT_EQ(static_cast<unsigned char>(buf[1]), 0xA9U);
}

TEST(JsGcTest, StringUtf8CursorCanSplitCodePointWhenAllowed) {
    GcHeap heap;
    GcHeap::NoGcScope no_gc(heap);

    const char16_t data[] = {static_cast<char16_t>(0x4E2D)};
    GcString *str = fiber::script::gc_new_string_utf16(&heap, data, 1);
    ASSERT_NE(str, nullptr);

    GcStringUtf8Cursor cursor;
    char first[2] = {};
    auto result = fiber::script::gc_string_to_utf8(str, cursor, GcStringUtf8Buffer{.ptr = first, .capacity = 2},
                                                   GcStringUtf8Boundary::AllowSplitCodePoint);
    EXPECT_EQ(result.status, GcStringUtf8Status::NeedMore);
    EXPECT_EQ(result.written, 2U);
    EXPECT_EQ(result.needed, 1U);
    EXPECT_EQ(static_cast<unsigned char>(first[0]), 0xE4U);
    EXPECT_EQ(static_cast<unsigned char>(first[1]), 0xB8U);

    char second = 0;
    result = fiber::script::gc_string_to_utf8(str, cursor, GcStringUtf8Buffer{.ptr = &second, .capacity = 1},
                                              GcStringUtf8Boundary::AllowSplitCodePoint);
    EXPECT_EQ(result.status, GcStringUtf8Status::Done);
    EXPECT_EQ(result.written, 1U);
    EXPECT_EQ(static_cast<unsigned char>(second), 0xADU);
}

TEST(JsGcTest, StringUtf8CursorPreservesSurrogatePair) {
    GcHeap heap;
    GcHeap::NoGcScope no_gc(heap);

    const char16_t emoji[] = {static_cast<char16_t>(0xD83D), static_cast<char16_t>(0xDE00)};
    GcString *str = fiber::script::gc_new_string_utf16(&heap, emoji, 2);
    ASSERT_NE(str, nullptr);

    GcStringUtf8Cursor cursor;
    char buf[4] = {};
    auto result = fiber::script::gc_string_to_utf8(str, cursor, GcStringUtf8Buffer{.ptr = buf, .capacity = 3},
                                                   GcStringUtf8Boundary::PreserveCodePoint);
    EXPECT_EQ(result.status, GcStringUtf8Status::NeedMore);
    EXPECT_EQ(result.written, 0U);
    EXPECT_EQ(result.needed, 4U);
    EXPECT_EQ(cursor.index, 0U);

    result = fiber::script::gc_string_to_utf8(str, cursor, GcStringUtf8Buffer{.ptr = buf, .capacity = sizeof(buf)},
                                              GcStringUtf8Boundary::PreserveCodePoint);
    EXPECT_EQ(result.status, GcStringUtf8Status::Done);
    EXPECT_EQ(result.written, 4U);
    EXPECT_EQ(static_cast<unsigned char>(buf[0]), 0xF0U);
    EXPECT_EQ(static_cast<unsigned char>(buf[1]), 0x9FU);
    EXPECT_EQ(static_cast<unsigned char>(buf[2]), 0x98U);
    EXPECT_EQ(static_cast<unsigned char>(buf[3]), 0x80U);
}

TEST(JsGcTest, StringUtf8CursorRejectsMalformedUtf16) {
    GcHeap heap;
    GcHeap::NoGcScope no_gc(heap);

    const char16_t bad[] = {static_cast<char16_t>(0xD800)};
    GcString *str = fiber::script::gc_new_string_utf16(&heap, bad, 1);
    ASSERT_NE(str, nullptr);
    EXPECT_FALSE(fiber::script::gc_string_can_encode_utf8(str));

    GcStringUtf8Cursor cursor;
    char buf[4] = {};
    auto result = fiber::script::gc_string_to_utf8(str, cursor, GcStringUtf8Buffer{.ptr = buf, .capacity = sizeof(buf)},
                                                   GcStringUtf8Boundary::PreserveCodePoint);
    EXPECT_EQ(result.status, GcStringUtf8Status::Invalid);
    EXPECT_EQ(result.written, 0U);

    cursor = {};
    cursor.index = 2;
    result = fiber::script::gc_string_to_utf8(str, cursor, GcStringUtf8Buffer{.ptr = buf, .capacity = sizeof(buf)},
                                              GcStringUtf8Boundary::PreserveCodePoint);
    EXPECT_EQ(result.status, GcStringUtf8Status::Invalid);
}

TEST(JsGcTest, NewStringRejectsMalformedUtf8) {
    GcHeap heap;
    GcHeap::NoGcScope no_gc(heap);

    const char overlong[] = {static_cast<char>(0xC0), static_cast<char>(0x80)};
    EXPECT_EQ(fiber::script::gc_new_string(&heap, overlong, sizeof(overlong)), nullptr);

    const char truncated[] = {static_cast<char>(0xE2), static_cast<char>(0x82)};
    EXPECT_EQ(fiber::script::gc_new_string(&heap, truncated, sizeof(truncated)), nullptr);

    const char surrogate[] = {static_cast<char>(0xED), static_cast<char>(0xA0), static_cast<char>(0x80)};
    EXPECT_EQ(fiber::script::gc_new_string(&heap, surrogate, sizeof(surrogate)), nullptr);
}

} // namespace
