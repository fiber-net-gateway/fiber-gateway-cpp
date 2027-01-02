#include <gtest/gtest.h>

#include <string>
#include <string_view>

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
