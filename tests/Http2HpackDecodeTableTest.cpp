#include <gtest/gtest.h>

#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <fiber/http/Http2HpackDecodeTable.h>
#include <fiber/http/Http2HpackTableEntryView.h>
#include <fiber/http/HttpHeaderHash.h>

namespace {

using fiber::http::Http2HpackDecodeTable;

// NOLINTNEXTLINE(modernize-return-braced-init-list) braced form narrows size_t into the initializer_list<char> ctor
std::string repeated(char ch, std::size_t count) { return std::string(count, ch); }

} // namespace

TEST(Http2HpackDecodeTableTest, InsertsAndGetsNewestFirstWithNameHash) {
    Http2HpackDecodeTable table;
    ASSERT_TRUE(table.init(4096));

    ASSERT_TRUE(table.insert("content-type", "text/plain"));
    ASSERT_TRUE(table.insert("accept", "*/*"));

    fiber::http::Http2HpackTableEntryView view;
    ASSERT_TRUE(table.get_by_index(1, view));
    EXPECT_EQ(view.name, "accept");
    EXPECT_EQ(view.value, "*/*");
    EXPECT_EQ(view.name_hash, fiber::http::http_header_name_hash("accept"));

    ASSERT_TRUE(table.get_by_index(2, view));
    EXPECT_EQ(view.name, "content-type");
    EXPECT_EQ(view.value, "text/plain");
    EXPECT_EQ(view.name_hash, fiber::http::http_header_name_hash("content-type"));
}

TEST(Http2HpackDecodeTableTest, EvictsOldestEntryWhenCapacityWouldBeExceeded) {
    Http2HpackDecodeTable table;
    ASSERT_TRUE(table.init(70));

    ASSERT_TRUE(table.insert("a", "1"));
    ASSERT_TRUE(table.insert("b", "2"));
    ASSERT_TRUE(table.insert("c", "3"));

    EXPECT_EQ(table.entry_count(), 2U);

    fiber::http::Http2HpackTableEntryView view;
    ASSERT_TRUE(table.get_by_index(1, view));
    EXPECT_EQ(view.name, "c");
    EXPECT_EQ(view.value, "3");
    ASSERT_TRUE(table.get_by_index(2, view));
    EXPECT_EQ(view.name, "b");
    EXPECT_EQ(view.value, "2");
    EXPECT_FALSE(table.get_by_index(3, view));
}

TEST(Http2HpackDecodeTableTest, CompactsBytesWhenTailSpaceIsInsufficient) {
    Http2HpackDecodeTable table;
    ASSERT_TRUE(table.init(205));

    const std::string name_a = repeated('a', 10);
    const std::string name_b = repeated('b', 10);
    const std::string name_c = repeated('c', 10);
    const std::string value_a = repeated('x', 60);
    const std::string value_b = repeated('y', 60);
    const std::string value_c = repeated('z', 60);

    ASSERT_TRUE(table.insert(name_a, value_a));
    ASSERT_TRUE(table.insert(name_b, value_b));
    ASSERT_TRUE(table.insert(name_c, value_c));

    EXPECT_EQ(table.entry_count(), 2U);

    fiber::http::Http2HpackTableEntryView view;
    ASSERT_TRUE(table.get_by_index(1, view));
    EXPECT_EQ(view.name, name_c);
    EXPECT_EQ(view.value, value_c);

    ASSERT_TRUE(table.get_by_index(2, view));
    EXPECT_EQ(view.name, name_b);
    EXPECT_EQ(view.value, value_b);
}

TEST(Http2HpackDecodeTableTest, SetMaxSizeShrinksAndOversizedInsertClearsTable) {
    Http2HpackDecodeTable table;
    ASSERT_TRUE(table.init(128));

    ASSERT_TRUE(table.insert("alpha", "1"));
    ASSERT_TRUE(table.insert("beta", "2"));
    table.set_max_size(40);

    EXPECT_LE(table.current_size(), 40U);
    EXPECT_EQ(table.entry_count(), 1U);

    const std::string large_name = repeated('n', 16);
    const std::string large_value = repeated('v', 40);
    EXPECT_FALSE(table.insert(large_name, large_value));
    EXPECT_TRUE(table.empty());
}

TEST(Http2HpackDecodeTableTest, LazyAllocatesOnFirstValidInsert) {
    Http2HpackDecodeTable table;
    ASSERT_TRUE(table.init(4096));
    EXPECT_FALSE(table.allocated());

    const std::string oversized_value = repeated('x', 4096);
    EXPECT_FALSE(table.insert("big", oversized_value));
    EXPECT_FALSE(table.allocated());

    ASSERT_TRUE(table.insert("k", "v"));
    EXPECT_TRUE(table.allocated());

    fiber::http::Http2HpackTableEntryView view;
    ASSERT_TRUE(table.get_by_index(1, view));
    EXPECT_EQ(view.name, "k");
    EXPECT_EQ(view.value, "v");

    table.release();
    EXPECT_FALSE(table.allocated());
}

TEST(Http2HpackDecodeTableTest, WrapAroundRingHandlesRepeatedEvictionsWithoutCompaction) {
    Http2HpackDecodeTable table;
    ASSERT_TRUE(table.init(256));

    // Repeatedly insert entries of varying sizes across many wrap-arounds of
    // the 2x ring buffer and verify every retained entry stays intact.
    std::vector<std::pair<std::string, std::string>> expected;
    std::size_t expected_size = 0;

    for (std::size_t i = 0; i < 64; ++i) {
        const std::string name = "x-hdr-" + std::to_string(i);
        const std::string value = repeated(static_cast<char>('a' + (i % 26)), 20 + ((i * 17) % 90));
        const std::size_t entry_size = name.size() + value.size() + 32U;

        ASSERT_TRUE(table.insert(name, value));
        while (expected_size + entry_size > 256U && !expected.empty()) {
            const auto &oldest = expected.back();
            expected_size -= oldest.first.size() + oldest.second.size() + 32U;
            expected.pop_back();
        }
        expected.insert(expected.begin(), {name, value});
        expected_size += entry_size;

        ASSERT_EQ(table.entry_count(), expected.size());
        ASSERT_EQ(table.current_size(), expected_size);
        for (std::size_t idx = 0; idx < expected.size(); ++idx) {
            fiber::http::Http2HpackTableEntryView view;
            ASSERT_TRUE(table.get_by_index(static_cast<std::uint32_t>(idx + 1), view));
            EXPECT_EQ(view.name, expected[idx].first);
            EXPECT_EQ(view.value, expected[idx].second);
            EXPECT_EQ(view.name_hash, fiber::http::http_header_name_hash(expected[idx].first));
            EXPECT_EQ(view.storage, fiber::http::Http2HpackEntryStorage::Dynamic);
            EXPECT_TRUE(view.valid_regular_field());
        }
    }

    // Shrink max_size while the ring is wrapped and verify surviving entries.
    table.set_max_size(128);
    while (expected_size > 128U && !expected.empty()) {
        const auto &oldest = expected.back();
        expected_size -= oldest.first.size() + oldest.second.size() + 32U;
        expected.pop_back();
    }
    ASSERT_EQ(table.entry_count(), expected.size());
    for (std::size_t idx = 0; idx < expected.size(); ++idx) {
        fiber::http::Http2HpackTableEntryView view;
        ASSERT_TRUE(table.get_by_index(static_cast<std::uint32_t>(idx + 1), view));
        EXPECT_EQ(view.name, expected[idx].first);
        EXPECT_EQ(view.value, expected[idx].second);
    }
}

TEST(Http2HpackDecodeTableTest, PrecomputedMetaInsertMatchesComputedMeta) {
    Http2HpackDecodeTable table;
    ASSERT_TRUE(table.init(512));

    const std::uint64_t hash = fiber::http::http_header_name_hash("x-custom");
    constexpr std::uint8_t kFlags = fiber::http::Http2HpackTableEntryView::kFlagValidRegularName |
                                    fiber::http::Http2HpackTableEntryView::kFlagValidValue |
                                    fiber::http::Http2HpackTableEntryView::kFlagValidRegularField;
    ASSERT_EQ(table.insert_with_status("x-custom", hash, "hello", kFlags),
              Http2HpackDecodeTable::InsertStatus::Inserted);

    fiber::http::Http2HpackTableEntryView view;
    ASSERT_TRUE(table.get_by_index(1, view));
    EXPECT_EQ(view.name, "x-custom");
    EXPECT_EQ(view.value, "hello");
    EXPECT_EQ(view.name_hash, hash);
    EXPECT_EQ(view.flags, kFlags);
    EXPECT_EQ(view.storage, fiber::http::Http2HpackEntryStorage::Dynamic);
}
