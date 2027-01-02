#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <fiber/http/Http1ConnectionPoolEntry.h>
#include <fiber/http/Http2ConnectionPoolEntry.h>
#include <string>
#include <type_traits>

#include <fiber/http/HttpConnectionBucketIndex.h>

static_assert(
        std::is_base_of_v<fiber::http::HttpConnectionPoolBucketBase, fiber::http::Http1ConnectionPoolGroupBucket>);
static_assert(
        std::is_base_of_v<fiber::http::HttpConnectionPoolBucketBase, fiber::http::Http2ConnectionPoolGroupBucket>);
static_assert(!std::is_polymorphic_v<fiber::http::HttpConnectionPoolBucketBase>);

namespace {

using fiber::common::IoErr;
using fiber::http::HttpConnectionBucketIndex;
using fiber::http::HttpConnectionGroupKey;
using fiber::http::HttpConnectionPoolBucketBase;

// One distinct group per octet: a name pinned to 127.0.0.<octet>.
HttpConnectionGroupKey make_key(std::uint8_t last_octet, std::uint16_t port = 80,
                                HttpConnectionGroupKey::Scheme scheme = HttpConnectionGroupKey::Scheme::Http) {
    const std::string host = "peer" + std::to_string(last_octet) + ".test";
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access) ASSERT guard is opaque to the checker
    return *HttpConnectionGroupKey::make(host, port, scheme, fiber::net::IpAddress::v4({127, 0, 0, last_octet}));
}

std::size_t home_bucket(const HttpConnectionGroupKey &key, std::size_t slot_capacity) {
    return static_cast<std::size_t>(key.hash()) & (slot_capacity - 1U);
}

std::array<std::uint8_t, 3> find_colliding_ip_suffixes(std::size_t slot_capacity) {
    std::array<std::uint8_t, 3> out{};
    const std::size_t target_bucket = home_bucket(make_key(1), slot_capacity);
    std::size_t found = 0;

    for (std::uint16_t octet = 1; octet <= 255 && found < out.size(); ++octet) {
        const auto key = make_key(static_cast<std::uint8_t>(octet));
        if (home_bucket(key, slot_capacity) == target_bucket) {
            out[found++] = static_cast<std::uint8_t>(octet);
        }
    }

    EXPECT_EQ(found, out.size());
    return out;
}

} // namespace

TEST(HttpConnectionBucketIndexTest, InitializesRequestedCapacityAsPowerOfTwo) {
    HttpConnectionBucketIndex index;

    ASSERT_TRUE(index.init(3));
    EXPECT_EQ(index.slot_capacity(), 8U);
    EXPECT_TRUE(index.empty());
}

TEST(HttpConnectionBucketIndexTest, InsertsFindsAndRejectsDuplicateKeys) {
    HttpConnectionPoolBucketBase bucket1;
    HttpConnectionPoolBucketBase bucket2;
    HttpConnectionPoolBucketBase duplicate_bucket;
    HttpConnectionBucketIndex index;
    ASSERT_TRUE(index.init(2));

    const auto key1 = make_key(1, 80, HttpConnectionGroupKey::Scheme::Http);
    const auto key2 = make_key(2, 443, HttpConnectionGroupKey::Scheme::Https);

    EXPECT_EQ(index.insert(key1, bucket1), IoErr::None);
    EXPECT_EQ(index.insert(key2, bucket2), IoErr::None);
    EXPECT_EQ(index.insert(key1, duplicate_bucket), IoErr::Already);

    auto entry1 = index.find(key1);
    auto entry2 = index.find(key2);
    EXPECT_TRUE(entry1);
    EXPECT_TRUE(entry2);
    EXPECT_EQ(entry1.bucket, &bucket1);
    EXPECT_EQ(entry2.bucket, &bucket2);
    EXPECT_EQ(bucket1.slot_index(), entry1.slot_index);
    EXPECT_EQ(bucket2.slot_index(), entry2.slot_index);
    EXPECT_FALSE(index.find(make_key(3)));
}

TEST(HttpConnectionBucketIndexTest, EraseKeepsLaterCollisionsReachableAndUpdatesSlotIndices) {
    HttpConnectionPoolBucketBase bucket_a;
    HttpConnectionPoolBucketBase bucket_b;
    HttpConnectionPoolBucketBase bucket_c;
    HttpConnectionBucketIndex index;
    ASSERT_TRUE(index.init(4));

    const auto octets = find_colliding_ip_suffixes(index.slot_capacity());
    const auto key_a = make_key(octets[0]);
    const auto key_b = make_key(octets[1]);
    const auto key_c = make_key(octets[2]);

    ASSERT_EQ(index.insert(key_a, bucket_a), IoErr::None);
    ASSERT_EQ(index.insert(key_b, bucket_b), IoErr::None);
    ASSERT_EQ(index.insert(key_c, bucket_c), IoErr::None);

    const std::uint32_t removed_slot = bucket_a.slot_index();
    index.erase(removed_slot);

    EXPECT_EQ(bucket_a.slot_index(), HttpConnectionPoolBucketBase::kInvalidSlotIndex);

    auto entry_b = index.find(key_b);
    auto entry_c = index.find(key_c);
    ASSERT_TRUE(entry_b);
    ASSERT_TRUE(entry_c);
    EXPECT_EQ(entry_b.bucket, &bucket_b);
    EXPECT_EQ(entry_c.bucket, &bucket_c);
    EXPECT_EQ(entry_b.slot_index, bucket_b.slot_index());
    EXPECT_EQ(entry_c.slot_index, bucket_c.slot_index());
    EXPECT_LT(bucket_b.slot_index(), index.slot_capacity());
    EXPECT_LT(bucket_c.slot_index(), index.slot_capacity());
    EXPECT_EQ(index.size(), 2U);
}

TEST(HttpConnectionBucketIndexTest, GrowsAndRewritesBucketSlotIndices) {
    std::array<HttpConnectionPoolBucketBase, 5> buckets{};
    HttpConnectionBucketIndex index;
    ASSERT_TRUE(index.init(0));
    EXPECT_EQ(index.slot_capacity(), 0U);

    const auto key1 = make_key(1);
    const auto key2 = make_key(2);
    const auto key3 = make_key(3);
    const auto key4 = make_key(4);
    const auto key5 = make_key(5);

    ASSERT_EQ(index.insert(key1, buckets[0]), IoErr::None);
    ASSERT_EQ(index.insert(key2, buckets[1]), IoErr::None);
    ASSERT_EQ(index.insert(key3, buckets[2]), IoErr::None);
    ASSERT_EQ(index.insert(key4, buckets[3]), IoErr::None);
    EXPECT_EQ(index.slot_capacity(), 8U);

    ASSERT_EQ(index.insert(key5, buckets[4]), IoErr::None);
    EXPECT_EQ(index.slot_capacity(), 16U);
    EXPECT_EQ(index.size(), 5U);

    const std::array<HttpConnectionGroupKey, 5> keys = {key1, key2, key3, key4, key5};
    for (std::size_t i = 0; i < keys.size(); ++i) {
        auto entry = index.find(keys[i]);
        ASSERT_TRUE(entry);
        EXPECT_EQ(entry.bucket, &buckets[i]);
        EXPECT_EQ(entry.slot_index, buckets[i].slot_index());
    }
}

TEST(HttpConnectionBucketIndexTest, ShrinksBackToInitialCapacityWhenDrained) {
    std::array<HttpConnectionPoolBucketBase, 5> buckets{};
    HttpConnectionBucketIndex index;
    ASSERT_TRUE(index.init(0));

    for (std::size_t i = 0; i < buckets.size(); ++i) {
        ASSERT_EQ(index.insert(make_key(static_cast<std::uint8_t>(i + 1U)), buckets[i]), IoErr::None);
    }
    EXPECT_EQ(index.slot_capacity(), 16U);

    for (auto &bucket: buckets) {
        index.erase(bucket.slot_index());
    }
    EXPECT_TRUE(index.empty());
    EXPECT_EQ(index.slot_capacity(), 0U);

    // Re-inserting after shrink works cleanly.
    ASSERT_EQ(index.insert(make_key(1), buckets[0]), IoErr::None);
    EXPECT_EQ(index.slot_capacity(), 8U);
    index.erase(buckets[0].slot_index());
    EXPECT_EQ(index.slot_capacity(), 0U);

    // Pre-sized index shrinks back to its initial slot capacity rather than 0.
    ASSERT_TRUE(index.init(4));
    EXPECT_EQ(index.slot_capacity(), 8U);
    for (std::size_t i = 0; i < buckets.size(); ++i) {
        ASSERT_EQ(index.insert(make_key(static_cast<std::uint8_t>(i + 10U)), buckets[i]), IoErr::None);
    }
    EXPECT_EQ(index.slot_capacity(), 16U);
    for (auto &bucket: buckets) {
        index.erase(bucket.slot_index());
    }
    EXPECT_TRUE(index.empty());
    EXPECT_EQ(index.slot_capacity(), 8U);
}
