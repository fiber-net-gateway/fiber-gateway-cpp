#include <gtest/gtest.h>

#include <utility>
#include <vector>

#include <fiber/quic/QuicPacketNumberSpace.h>
#include <fiber/quic/QuicProtocol.h>
#include "quic/QuicTransportCodec.h"

namespace {

std::vector<std::pair<std::uint64_t, std::uint64_t>>
decode_ack_ranges(const fiber::quic::QuicPacketNumberSpace &space) {
    std::vector<std::pair<std::uint64_t, std::uint64_t>> result;
    if (space.largest_range == fiber::quic::kUnsetPacketNumber) {
        return result;
    }

    std::uint64_t largest = space.largest_range;
    std::uint64_t smallest = largest - space.first_range;
    result.emplace_back(smallest, largest);

    for (std::uint32_t i = 0; i < space.ack_range_count; ++i) {
        const auto &r = space.ack_ranges[i];
        largest = smallest - r.gap - 2;
        smallest = largest - r.range;
        result.emplace_back(smallest, largest);
    }

    return result;
}

} // namespace

TEST(QuicPacketNumberSpaceTest, RecordsEcnCountersForReceivedPackets) {
    fiber::quic::QuicPacketNumberSpace space{};
    space.reset(fiber::quic::QuicEncryptionLevel::Application);

    space.on_packet_received(1, fiber::quic::QuicTime{1}, true, fiber::net::UdpEcn::Ect0);
    space.on_packet_received(2, fiber::quic::QuicTime{2}, true, fiber::net::UdpEcn::Ect1);
    space.on_packet_received(3, fiber::quic::QuicTime{3}, true, fiber::net::UdpEcn::Ce);
    space.on_packet_received(4, fiber::quic::QuicTime{4}, true, fiber::net::UdpEcn::NonEct);
    space.on_packet_received(5, fiber::quic::QuicTime{5}, true, fiber::net::UdpEcn::Unspecified);

    EXPECT_EQ(space.ecn_counters.ect0, 1U);
    EXPECT_EQ(space.ecn_counters.ect1, 1U);
    EXPECT_EQ(space.ecn_counters.ce, 1U);
}

TEST(QuicPacketNumberSpaceTest, DoesNotCountEcnForDuplicatePackets) {
    fiber::quic::QuicPacketNumberSpace space{};
    space.reset(fiber::quic::QuicEncryptionLevel::Application);

    space.on_packet_received(1, fiber::quic::QuicTime{1}, true, fiber::net::UdpEcn::Ect0);
    space.on_packet_received(1, fiber::quic::QuicTime{2}, true, fiber::net::UdpEcn::Ce);

    EXPECT_EQ(space.ecn_counters.ect0, 1U);
    EXPECT_EQ(space.ecn_counters.ect1, 0U);
    EXPECT_EQ(space.ecn_counters.ce, 0U);
}

TEST(QuicPacketNumberSpaceTest, PreparesAckEcnFrameWhenCountersArePresent) {
    fiber::quic::QuicOutputFrame frame{};
    fiber::quic::QuicEcnCounters counters{};
    counters.ect0 = 2;
    counters.ce = 1;

    auto prepared = fiber::quic::quic_prepare_ack_frame(frame, 9, 3, 0, 0, nullptr, counters);

    ASSERT_TRUE(prepared.has_value());
    EXPECT_EQ(frame.type, fiber::quic::QuicFrameType::AckEcn);
    EXPECT_EQ(frame.u.ack.largest, 9U);
    EXPECT_EQ(frame.u.ack.delay, 3U);
    EXPECT_EQ(frame.u.ack.ect0, 2U);
    EXPECT_EQ(frame.u.ack.ect1, 0U);
    EXPECT_EQ(frame.u.ack.ce, 1U);

    auto encoded_len = fiber::quic::quic_output_frame_encoded_len(frame);
    ASSERT_TRUE(encoded_len.has_value());
    EXPECT_GT(*encoded_len, 0U);
}

TEST(QuicPacketNumberSpaceTest, PreparesPlainAckFrameWhenCountersAreEmpty) {
    fiber::quic::QuicOutputFrame frame{};
    fiber::quic::QuicEcnCounters counters{};

    auto prepared = fiber::quic::quic_prepare_ack_frame(frame, 7, 0, 0, 0, nullptr, counters);

    ASSERT_TRUE(prepared.has_value());
    EXPECT_EQ(frame.type, fiber::quic::QuicFrameType::Ack);
    EXPECT_EQ(frame.u.ack.largest, 7U);
}

TEST(QuicPacketNumberSpaceTest, DropAckRangesDoesNotResetEcnCounters) {
    fiber::quic::QuicPacketNumberSpace space{};
    space.reset(fiber::quic::QuicEncryptionLevel::Application);

    space.on_packet_received(1, fiber::quic::QuicTime{1}, true, fiber::net::UdpEcn::Ect0);
    space.on_packet_received(2, fiber::quic::QuicTime{2}, true, fiber::net::UdpEcn::Ce);
    space.drop_ack_ranges(2);

    EXPECT_EQ(space.ecn_counters.ect0, 1U);
    EXPECT_EQ(space.ecn_counters.ce, 1U);

    space.reset(fiber::quic::QuicEncryptionLevel::Application);
    EXPECT_EQ(space.ecn_counters.ect0, 0U);
    EXPECT_EQ(space.ecn_counters.ect1, 0U);
    EXPECT_EQ(space.ecn_counters.ce, 0U);
}

TEST(QuicPacketNumberSpaceTest, ForcedAckUsesEcnCountersBeforeOverflowPacket) {
    fiber::quic::QuicPacketNumberSpace space{};
    space.reset(fiber::quic::QuicEncryptionLevel::Application);

    space.on_packet_received(100, fiber::quic::QuicTime{100}, true, fiber::net::UdpEcn::Ect0);
    for (std::uint64_t pn = 98; space.ack_range_count < fiber::quic::kQuicMaxAckRanges; pn -= 2) {
        space.on_packet_received(pn, fiber::quic::QuicTime{100}, false, fiber::net::UdpEcn::NonEct);
    }

    space.on_packet_received(200, fiber::quic::QuicTime{200}, true, fiber::net::UdpEcn::Ect1);

    ASSERT_NE(space.pending_frames.front(), nullptr);
    EXPECT_EQ(space.pending_frames.front()->type, fiber::quic::QuicFrameType::AckEcn);
    EXPECT_EQ(space.pending_frames.front()->u.ack.ect0, 1U);
    EXPECT_EQ(space.pending_frames.front()->u.ack.ect1, 0U);
    EXPECT_EQ(space.ecn_counters.ect1, 1U);
}

TEST(QuicPacketNumberSpaceTest, SplitGapInsertsNewRangeBeforeShiftedLowerRange) {
    fiber::quic::QuicPacketNumberSpace space{};
    space.reset(fiber::quic::QuicEncryptionLevel::Application);

    space.on_packet_received(10, fiber::quic::QuicTime{10}, true, fiber::net::UdpEcn::Ect0);
    space.on_packet_received(2, fiber::quic::QuicTime{11}, true, fiber::net::UdpEcn::Ect0);
    space.on_packet_received(1, fiber::quic::QuicTime{12}, true, fiber::net::UdpEcn::Ect0);

    // Split gap [3, 9] at pn=7: ranges must be [10, 10], [7, 7], [1, 2].
    space.on_packet_received(7, fiber::quic::QuicTime{13}, true, fiber::net::UdpEcn::Ect1);

    EXPECT_EQ(space.largest_range, 10U);
    EXPECT_EQ(space.first_range, 0U);
    EXPECT_EQ(space.ack_range_count, 2U);
    EXPECT_EQ(space.ack_ranges[0].gap, 1U);
    EXPECT_EQ(space.ack_ranges[0].range, 0U);
    EXPECT_EQ(space.ack_ranges[1].gap, 3U);
    EXPECT_EQ(space.ack_ranges[1].range, 1U);
    EXPECT_EQ(decode_ack_ranges(space),
              (std::vector<std::pair<std::uint64_t, std::uint64_t>>{{10, 10}, {7, 7}, {1, 2}}));

    // Duplicates of the split and shifted ranges must be recognized as already received.
    space.on_packet_received(7, fiber::quic::QuicTime{14}, true, fiber::net::UdpEcn::Ce);
    space.on_packet_received(2, fiber::quic::QuicTime{15}, true, fiber::net::UdpEcn::Ce);
    space.on_packet_received(1, fiber::quic::QuicTime{16}, true, fiber::net::UdpEcn::Ce);
    EXPECT_EQ(space.ecn_counters.ect0, 3U);
    EXPECT_EQ(space.ecn_counters.ect1, 1U);
    EXPECT_EQ(space.ecn_counters.ce, 0U);

    // Split the lower gap [3, 6] at pn=5: ranges must be [10, 10], [7, 7], [5, 5], [1, 2].
    space.on_packet_received(5, fiber::quic::QuicTime{17}, true, fiber::net::UdpEcn::Ce);
    EXPECT_EQ(space.ack_range_count, 3U);
    EXPECT_EQ(decode_ack_ranges(space),
              (std::vector<std::pair<std::uint64_t, std::uint64_t>>{{10, 10}, {7, 7}, {5, 5}, {1, 2}}));
    EXPECT_EQ(space.ecn_counters.ce, 1U);
}

TEST(QuicPacketNumberSpaceTest, SplitMiddleGapPreservesSurroundingRanges) {
    fiber::quic::QuicPacketNumberSpace space{};
    space.reset(fiber::quic::QuicEncryptionLevel::Application);

    space.on_packet_received(30, fiber::quic::QuicTime{1}, true);
    space.on_packet_received(20, fiber::quic::QuicTime{2}, true);
    space.on_packet_received(19, fiber::quic::QuicTime{3}, true);
    space.on_packet_received(10, fiber::quic::QuicTime{4}, true);
    space.on_packet_received(9, fiber::quic::QuicTime{5}, true);
    space.on_packet_received(2, fiber::quic::QuicTime{6}, true);

    // Split middle gap [11, 18] (index 1) at pn=15.
    space.on_packet_received(15, fiber::quic::QuicTime{7}, true);

    EXPECT_EQ(decode_ack_ranges(space),
              (std::vector<std::pair<std::uint64_t, std::uint64_t>>{{30, 30}, {19, 20}, {15, 15}, {9, 10}, {2, 2}}));
}

TEST(QuicPacketNumberSpaceTest, SplitLastGapWhenFullDoesNotOverflowAndPreservesEcnCounters) {
    fiber::quic::QuicPacketNumberSpace space{};
    space.reset(fiber::quic::QuicEncryptionLevel::Application);

    // Populate first_range = [200, 200] and 32 ack_ranges:
    // [196, 196], [192, 192], ..., [72, 72] (each gap has 3 missing packets).
    space.on_packet_received(200, fiber::quic::QuicTime{100}, true, fiber::net::UdpEcn::Ect0);
    for (std::uint32_t i = 1; i <= fiber::quic::kQuicMaxAckRanges; ++i) {
        const std::uint64_t pn = 200 - (static_cast<std::uint64_t>(i) * 4);
        const auto ecn = (i == 1) ? fiber::net::UdpEcn::Ect1 : fiber::net::UdpEcn::NonEct;
        space.on_packet_received(pn, fiber::quic::QuicTime{100}, false, ecn);
    }

    ASSERT_EQ(space.ack_range_count, fiber::quic::kQuicMaxAckRanges);
    ASSERT_EQ(space.ecn_counters.ect0, 1U);
    ASSERT_EQ(space.ecn_counters.ect1, 1U);
    ASSERT_EQ(space.ecn_counters.ce, 0U);

    // Last gap (index 31) is [73, 75] before range [72, 72]. Split strictly inside at pn=74.
    space.on_packet_received(74, fiber::quic::QuicTime{200}, true, fiber::net::UdpEcn::Ce);

    // Forced ACK must have captured the pre-split state and ECN counters.
    ASSERT_NE(space.pending_frames.front(), nullptr);
    EXPECT_EQ(space.pending_frames.front()->type, fiber::quic::QuicFrameType::AckEcn);
    EXPECT_EQ(space.pending_frames.front()->u.ack.range_count, fiber::quic::kQuicMaxAckRanges);
    EXPECT_EQ(space.pending_frames.front()->u.ack.ect0, 1U);
    EXPECT_EQ(space.pending_frames.front()->u.ack.ect1, 1U);
    EXPECT_EQ(space.pending_frames.front()->u.ack.ce, 0U);

    // ECN counters immediately following ack_ranges[] must not be overwritten.
    EXPECT_EQ(space.ack_range_count, fiber::quic::kQuicMaxAckRanges);
    EXPECT_EQ(space.ecn_counters.ect0, 1U);
    EXPECT_EQ(space.ecn_counters.ect1, 1U);
    EXPECT_EQ(space.ecn_counters.ce, 1U);

    // The oldest range [72, 72] was evicted and slot 31 now tracks [74, 74].
    const auto decoded = decode_ack_ranges(space);
    ASSERT_EQ(decoded.size(), fiber::quic::kQuicMaxAckRanges + 1);
    EXPECT_EQ(decoded.front(), (std::pair<std::uint64_t, std::uint64_t>{200, 200}));
    EXPECT_EQ(decoded[fiber::quic::kQuicMaxAckRanges - 1], (std::pair<std::uint64_t, std::uint64_t>{76, 76}));
    EXPECT_EQ(decoded.back(), (std::pair<std::uint64_t, std::uint64_t>{74, 74}));
}

TEST(QuicPacketNumberSpaceTest, SplitNonLastGapWhenFullShiftsAndDropsOldestRange) {
    fiber::quic::QuicPacketNumberSpace space{};
    space.reset(fiber::quic::QuicEncryptionLevel::Application);

    space.on_packet_received(200, fiber::quic::QuicTime{100}, true, fiber::net::UdpEcn::Ect0);
    for (std::uint32_t i = 1; i <= fiber::quic::kQuicMaxAckRanges; ++i) {
        const std::uint64_t pn = 200 - (static_cast<std::uint64_t>(i) * 4);
        space.on_packet_received(pn, fiber::quic::QuicTime{100}, false, fiber::net::UdpEcn::NonEct);
    }

    ASSERT_EQ(space.ack_range_count, fiber::quic::kQuicMaxAckRanges);

    // Gap at index 30 is [77, 79] before range [76, 76]; range 31 is [72, 72].
    // Splitting at pn=78 inserts [78, 78] at index 30, shifts [76, 76] to index 31, and drops [72, 72].
    space.on_packet_received(78, fiber::quic::QuicTime{200}, true, fiber::net::UdpEcn::Ect1);

    ASSERT_NE(space.pending_frames.front(), nullptr);
    EXPECT_EQ(space.ack_range_count, fiber::quic::kQuicMaxAckRanges);
    EXPECT_EQ(space.ecn_counters.ect0, 1U);
    EXPECT_EQ(space.ecn_counters.ect1, 1U);

    const auto decoded = decode_ack_ranges(space);
    ASSERT_EQ(decoded.size(), fiber::quic::kQuicMaxAckRanges + 1);
    EXPECT_EQ(decoded[fiber::quic::kQuicMaxAckRanges - 2], (std::pair<std::uint64_t, std::uint64_t>{80, 80}));
    EXPECT_EQ(decoded[fiber::quic::kQuicMaxAckRanges - 1], (std::pair<std::uint64_t, std::uint64_t>{78, 78}));
    EXPECT_EQ(decoded[fiber::quic::kQuicMaxAckRanges], (std::pair<std::uint64_t, std::uint64_t>{76, 76}));
}
