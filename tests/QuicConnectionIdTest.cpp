#include <gtest/gtest.h>

#include <array>
#include <cstring>
#include <type_traits>

#include <fiber/quic/QuicConnectionId.h>

namespace {

using fiber::quic::QuicConnectionId;

static_assert(std::is_trivially_copyable_v<QuicConnectionId>);
static_assert(sizeof(QuicConnectionId) == fiber::quic::kMaxConnectionIdLength + 1);
static_assert(std::is_standard_layout_v<fiber::quic::QuicConnectionIdIndex>);
static_assert(std::is_standard_layout_v<fiber::quic::QuicStatelessResetTokenIndex>);
static_assert(std::is_standard_layout_v<fiber::quic::QuicRemoteConnectionIdSlot>);

TEST(QuicConnectionIdTest, EmptyConstructionAndResetAreEqual) {
    const QuicConnectionId empty{};
    const auto parsed = QuicConnectionId::from_bytes(nullptr, 0);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_TRUE(parsed->empty());
    EXPECT_EQ(*parsed, empty);

    const std::array<std::uint8_t, 1> bytes{0x42};
    auto populated = QuicConnectionId::from_bytes(bytes.data(), bytes.size());
    ASSERT_TRUE(populated.has_value());
    populated->clear();
    EXPECT_TRUE(populated->empty());
    EXPECT_EQ(*populated, empty);
}

TEST(QuicConnectionIdTest, CopiesOwnTheirBytesAndCompareEqual) {
    std::array<std::uint8_t, fiber::quic::kMaxConnectionIdLength> bytes{};
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        bytes[i] = static_cast<std::uint8_t>(i + 1);
    }
    const auto first = QuicConnectionId::from_bytes(bytes.data(), bytes.size());
    const auto second = QuicConnectionId::from_bytes(bytes.data(), bytes.size());
    ASSERT_TRUE(first.has_value());
    ASSERT_TRUE(second.has_value());
    const QuicConnectionId copy = *first;
    QuicConnectionId assigned{};
    assigned = *first;
    bytes.fill(0);

    EXPECT_EQ(first->size(), bytes.size());
    EXPECT_EQ(first->data()[0], 1);
    EXPECT_EQ(first->data()[bytes.size() - 1], bytes.size());
    EXPECT_EQ(*first, *second);
    EXPECT_EQ(copy, *first);
    EXPECT_EQ(assigned, *first);
    EXPECT_EQ(std::memcmp(copy.data(), first->data(), first->size()), 0);
    EXPECT_EQ(std::memcmp(assigned.data(), first->data(), first->size()), 0);
}

TEST(QuicConnectionIdTest, EqualityIncludesLengthAndEmbeddedZeros) {
    const std::array<std::uint8_t, 3> bytes{1, 0, 2};
    const auto prefix = QuicConnectionId::from_bytes(bytes.data(), 1);
    const auto with_zero = QuicConnectionId::from_bytes(bytes.data(), 2);
    const auto full = QuicConnectionId::from_bytes(bytes.data(), bytes.size());
    ASSERT_TRUE(prefix.has_value());
    ASSERT_TRUE(with_zero.has_value());
    ASSERT_TRUE(full.has_value());
    EXPECT_FALSE(*prefix == *with_zero);
    EXPECT_FALSE(*with_zero == *full);
    EXPECT_FALSE(*prefix == *full);

    const std::array<std::uint8_t, 8> eight_a{1, 2, 3, 4, 5, 6, 7, 8};
    const std::array<std::uint8_t, 8> eight_b{1, 2, 3, 4, 5, 6, 7, 9};
    const auto cid_a = QuicConnectionId::from_bytes(eight_a.data(), eight_a.size());
    const auto cid_a2 = QuicConnectionId::from_bytes(eight_a.data(), eight_a.size());
    const auto cid_b = QuicConnectionId::from_bytes(eight_b.data(), eight_b.size());
    ASSERT_TRUE(cid_a.has_value());
    ASSERT_TRUE(cid_a2.has_value());
    ASSERT_TRUE(cid_b.has_value());
    EXPECT_EQ(*cid_a, *cid_a2);
    EXPECT_FALSE(*cid_a == *cid_b);
}

TEST(QuicConnectionIdTest, RejectsInvalidBytes) {
    const std::array<std::uint8_t, fiber::quic::kMaxConnectionIdLength + 1> bytes{};
    EXPECT_FALSE(QuicConnectionId::from_bytes(nullptr, 1).has_value());
    EXPECT_FALSE(QuicConnectionId::from_bytes(bytes.data(), bytes.size()).has_value());
}

TEST(QuicConnectionIdTest, IssuedLengthStaysBelowDissectorGuessCeiling) {
    // QIR connectionmigration vs quic-go: Wireshark's QUIC dissector guesses
    // the DCID length of an unknown short header as MIN(20, payload-18). At
    // exactly 20 the guess hits the real length, the packet resolves straight
    // through the connection-ID map, and the migration conversation attach is
    // skipped — a zero-length-SCID peer (quic-go) then cannot be associated
    // on the migrated path at all, and the interop runner's rebind checks see
    // no decrypted frames. The issued length must stay strictly below 20.
    // 8 remains the floor: the initial DCID and the stateless-reset detection
    // heuristic both want at least 8 bytes (RFC 9000 §10.3.1).
    EXPECT_LT(fiber::quic::kQuicConnectionIdLength, fiber::quic::kMaxConnectionIdLength);
    EXPECT_GE(fiber::quic::kQuicConnectionIdLength, 8U);
}

} // namespace
