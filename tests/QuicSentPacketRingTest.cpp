#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <vector>

#include <fiber/net/UdpSocket.h>
#include <fiber/quic/QuicConnection.h>
#include <fiber/quic/QuicSendScheduler.h>
#include <fiber/quic/QuicSentPacket.h>
#include "quic/QuicAckHandler.h"
#include "quic/QuicCrypto.h"
#include "quic/QuicLossRecovery.h"
#include "quic/QuicTransportCodec.h"
#include "quic/QuicTransportParamsCodec.h"

#include "QuicTestLoop.h"

namespace {

using namespace fiber::quic;

QuicSentPacket make_packet(std::uint64_t pn, std::uint16_t len = 1200) noexcept {
    QuicSentPacket pkt{};
    pkt.packet_number = pn;
    pkt.send_time = QuicTime{static_cast<std::int64_t>((pn * 2) + 10)};
    pkt.packet_len = len;
    pkt.set_ack_eliciting(true);
    pkt.set_stream(4, pn * 1000, 1000, false);
    return pkt;
}

TEST(QuicSentPacketTest, LayoutAndBitfields) {
    static_assert(sizeof(QuicSentPacket) == 64);
    static_assert(alignof(QuicSentPacket) == 8);
    static_assert(std::is_trivially_copyable_v<QuicSentPacket>);

    QuicSentPacket pkt{};
    pkt.set_live(true);
    pkt.set_ack_eliciting(true);
    pkt.set_ignore_loss(true);
    pkt.set_zero_rtt(true);
    pkt.set_mtu_probe(true);
    pkt.set_ecn_validation_probe(true);
    pkt.set_ack(42);
    pkt.set_stream(8, 1024, 512, true);
    pkt.set_ecn(fiber::net::UdpEcn::Ect0);

    EXPECT_TRUE(pkt.is_live());
    EXPECT_TRUE(pkt.is_ack_eliciting());
    EXPECT_TRUE(pkt.is_ignore_loss());
    EXPECT_TRUE(pkt.is_zero_rtt());
    EXPECT_TRUE(pkt.is_mtu_probe());
    EXPECT_TRUE(pkt.is_ecn_validation_probe());
    EXPECT_TRUE(pkt.has_ack());
    EXPECT_EQ(pkt.ack_largest, 42U);
    EXPECT_TRUE(pkt.has_stream());
    EXPECT_TRUE(pkt.stream_fin());
    EXPECT_EQ(pkt.stream_id, 8U);
    EXPECT_EQ(pkt.stream_offset, 1024U);
    EXPECT_EQ(pkt.stream_length, 512U);
    EXPECT_EQ(pkt.ecn(), fiber::net::UdpEcn::Ect0);

    pkt.set_ecn(fiber::net::UdpEcn::Ce);
    EXPECT_EQ(pkt.ecn(), fiber::net::UdpEcn::Ce);
    EXPECT_TRUE(pkt.stream_fin());
    EXPECT_TRUE(pkt.has_ack());
}

TEST(QuicSentPacketRingTest, LazyAllocationGrowAndAlignment) {
    QuicSentPacketRing ring;
    EXPECT_TRUE(ring.empty());
    EXPECT_EQ(ring.capacity(), 0U);
    EXPECT_EQ(ring.front(), nullptr);
    EXPECT_EQ(ring.back(), nullptr);

    ASSERT_TRUE(ring.push_back(make_packet(10)));
    EXPECT_EQ(ring.capacity(), kQuicSentPacketRingInitialCapacity);
    EXPECT_EQ(reinterpret_cast<std::uintptr_t>(ring.front()) % kQuicSentPacketRingAlignment, 0U);
    EXPECT_EQ(ring.front()->packet_number, 10U);
    EXPECT_EQ(ring.back()->packet_number, 10U);

    for (std::uint64_t pn = 11; pn < 11 + 100; ++pn) {
        ASSERT_TRUE(ring.push_back(make_packet(pn)));
    }
    EXPECT_EQ(ring.live_count(), 101U);
    EXPECT_GE(ring.capacity(), 128U);
    EXPECT_EQ(ring.front()->packet_number, 10U);
    EXPECT_EQ(ring.back()->packet_number, 110U);

    QuicSentPacket popped{};
    ASSERT_TRUE(ring.pop_front(popped));
    EXPECT_EQ(popped.packet_number, 10U);
    EXPECT_EQ(ring.front()->packet_number, 11U);
    EXPECT_EQ(ring.live_count(), 100U);
}

TEST(QuicSentPacketRingTest, TombstoneBinarySearchAndEndpointTrimming) {
    QuicSentPacketRing ring;
    // Sparse packet numbers (e.g. skipped by pure ACKs or rollbacks).
    const std::uint64_t pns[] = {5, 6, 9, 10, 14, 20, 21, 30};
    for (std::uint64_t pn: pns) {
        ASSERT_TRUE(ring.push_back(make_packet(pn)));
    }

    // Retire interior slots 9, 10, 20.
    const std::uint32_t idx9 = ring.lower_bound_abs(9, ring.tail_index());
    ASSERT_EQ(ring.at_abs(idx9).packet_number, 9U);
    EXPECT_TRUE(ring.retire_at(idx9).empty());
    EXPECT_EQ(ring.at_abs(idx9).packet_number, 9U);
    EXPECT_FALSE(ring.at_abs(idx9).is_live());

    const std::uint32_t idx10 = ring.lower_bound_abs(10, ring.tail_index());
    ASSERT_EQ(ring.at_abs(idx10).packet_number, 10U);
    EXPECT_TRUE(ring.retire_at(idx10).empty());

    const std::uint32_t idx20 = ring.lower_bound_abs(20, ring.tail_index());
    ASSERT_EQ(ring.at_abs(idx20).packet_number, 20U);
    EXPECT_TRUE(ring.retire_at(idx20).empty());

    // Endpoints stay live and binary search still works across tombstones.
    EXPECT_EQ(ring.front()->packet_number, 5U);
    EXPECT_EQ(ring.back()->packet_number, 30U);
    EXPECT_EQ(ring.live_count(), 5U);
    EXPECT_EQ(ring.at_abs(ring.lower_bound_abs(14, ring.tail_index())).packet_number, 14U);
    EXPECT_EQ(ring.at_abs(ring.lower_bound_abs(15, ring.tail_index())).packet_number, 20U);
    EXPECT_EQ(ring.lower_bound_abs(99, ring.tail_index()), ring.tail_index());

    // Retiring front (5 then 6) trims tombstones 9 and 10 automatically -> new front is 14.
    EXPECT_TRUE(ring.retire_at(ring.head_index()).empty());
    EXPECT_EQ(ring.front()->packet_number, 6U);
    EXPECT_TRUE(ring.retire_at(ring.head_index()).empty());
    EXPECT_EQ(ring.front()->packet_number, 14U);

    // Retiring back (30 then 21) trims tombstone 20 automatically -> new back is 14.
    EXPECT_TRUE(ring.retire_at(ring.tail_index() - 1U).empty());
    EXPECT_EQ(ring.back()->packet_number, 21U);
    EXPECT_TRUE(ring.retire_at(ring.tail_index() - 1U).empty());
    EXPECT_EQ(ring.back()->packet_number, 14U);
    EXPECT_EQ(ring.live_count(), 1U);
    EXPECT_EQ(ring.span(), 1U);

    EXPECT_TRUE(ring.retire_at(ring.head_index()).empty());
    EXPECT_TRUE(ring.empty());
    EXPECT_EQ(ring.span(), 0U);
}

TEST(QuicSentPacketRingTest, InPlaceCompactionPreventsTombstoneGrowth) {
    QuicSentPacketRing ring;
    ASSERT_TRUE(ring.reserve_additional(64));
    const std::uint32_t cap = ring.capacity();
    ASSERT_EQ(cap, 64U);

    for (std::uint64_t pn = 0; pn < cap; ++pn) {
        ring.push_back_reserved(make_packet(pn));
    }
    // Retire middle 48 packets so live_count == 16 <= cap/2 while span == 64.
    for (std::uint32_t i = 1; i <= 48; ++i) {
        EXPECT_TRUE(ring.retire_at(ring.head_index() + i).empty());
    }
    EXPECT_EQ(ring.span(), 64U);
    EXPECT_EQ(ring.live_count(), 16U);

    // Reserving 16 more slots should compact in place without growing capacity.
    ASSERT_TRUE(ring.reserve_additional(16));
    EXPECT_EQ(ring.capacity(), cap);
    EXPECT_EQ(ring.span(), 16U);
    EXPECT_EQ(ring.live_count(), 16U);
    EXPECT_EQ(ring.front()->packet_number, 0U);
    EXPECT_EQ(ring.back()->packet_number, 63U);
}

TEST(QuicSentPacketRingTest, HysteresisAutoShrinkAndSidecarOwnership) {
    QuicOutputFramePool pool;
    QuicSentPacketRing ring;

    constexpr std::uint32_t kPeak = 512;
    for (std::uint64_t pn = 0; pn < kPeak; ++pn) {
        QuicSentPacket pkt = make_packet(pn);
        if (pn % 64 == 0) {
            QuicOutputFrame *ctrl = pool.alloc();
            ASSERT_NE(ctrl, nullptr);
            ctrl->type = QuicFrameType::MaxData;
            ctrl->u.max_data.max_data = pn;
            pkt.sidecar.push_back(*ctrl);
        }
        ASSERT_TRUE(ring.push_back(pkt));
    }
    EXPECT_GE(ring.capacity(), 512U);
    EXPECT_EQ(ring.sidecar_packet_count(), 8U);

    // Drain down to 16 live packets (< 512 / 8 == 64).
    for (std::uint32_t i = 0; i < kPeak - 16; ++i) {
        QuicSentPacket popped{};
        ASSERT_TRUE(ring.pop_front(popped));
        while (QuicOutputFrame *f = popped.sidecar.pop_front()) {
            pool.release(f);
        }
    }
    EXPECT_EQ(ring.live_count(), 16U);
    const std::uint32_t cap_before = ring.capacity();

    // Hysteresis prevents immediate shrink on the first few calls.
    for (std::uint32_t i = 0; i + 1 < kQuicSentPacketRingShrinkStreak; ++i) {
        ring.maybe_shrink();
        EXPECT_EQ(ring.capacity(), cap_before);
    }
    // Reaching threshold shrinks capacity by half while preserving remaining packets.
    ring.maybe_shrink();
    EXPECT_EQ(ring.capacity(), cap_before / 2U);
    EXPECT_EQ(ring.live_count(), 16U);
    EXPECT_EQ(ring.front()->packet_number, kPeak - 16);

    // Drain remaining packets -> empty fast-shrink drops to idle retain capacity.
    QuicSentPacket popped{};
    while (ring.pop_front(popped)) {
        while (QuicOutputFrame *f = popped.sidecar.pop_front()) {
            pool.release(f);
        }
    }
    EXPECT_EQ(ring.sidecar_packet_count(), 0U);
    ring.maybe_shrink();
    EXPECT_EQ(ring.capacity(), kQuicSentPacketRingIdleRetainCapacity);

    ring.clear_and_release();
    EXPECT_EQ(ring.capacity(), 0U);
    EXPECT_EQ(pool.active_count(), 0U);
}

TEST(QuicSentPacketRingTest, HighBdpOutOfOrderSackLossAndAutoShrink) {
    QuicConnection::Options options = fiber::test::quic_options();
    options.role = QuicConnectionRole::Server;
    QuicConnection connection(fiber::test::quic_endpoint(), options);
    QuicPacketNumberSpace &space = connection.application_space();

    constexpr std::uint64_t kTotalPackets = 10000;
    ASSERT_TRUE(space.sent_packets.reserve_additional(static_cast<std::uint32_t>(kTotalPackets)));
    for (std::uint64_t pn = 0; pn < kTotalPackets; ++pn) {
        QuicSentPacket pkt{};
        pkt.packet_number = pn;
        pkt.packet_len = 1200;
        pkt.send_time = QuicTime{100 + static_cast<std::int64_t>(pn / 100)};
        pkt.set_ack_eliciting(true);
        if (pn == 0) {
            QuicOutputFrame *ctrl = space.alloc_frame();
            ASSERT_NE(ctrl, nullptr);
            ctrl->type = QuicFrameType::MaxData;
            ctrl->u.max_data = QuicMaxDataFrame{.max_data = 4096};
            pkt.sidecar.push_back(*ctrl);
        }
        space.sent_packets.push_back_reserved(pkt);
        quic_congestion_on_packet_sent(connection.congestion(), 1200, true, false);
    }
    space.next_packet_number = kTotalPackets;
    const std::uint32_t peak_capacity = space.sent_packets.capacity();
    EXPECT_GE(peak_capacity, 16384U);

    // Construct a descending multi-range ACK:
    //   [9000..9999] (first_range = 999), gap = 998 -> [7000..7999] (range = 999),
    //   gap = 998 -> [5000..5999] (range = 999).
    std::array<std::uint8_t, 64> range_bytes{};
    QuicWriteCursor rc(range_bytes.data(), range_bytes.size());
    ASSERT_TRUE(quic_write_varint(rc, 998).has_value());
    ASSERT_TRUE(quic_write_varint(rc, 999).has_value());
    ASSERT_TRUE(quic_write_varint(rc, 998).has_value());
    ASSERT_TRUE(quic_write_varint(rc, 999).has_value());

    QuicInputFrame ack{};
    ack.type = QuicFrameType::Ack;
    ack.level = QuicEncryptionLevel::Application;
    ack.u.ack.largest = 9999;
    ack.u.ack.first_range = 999;
    ack.u.ack.range_count = 2;
    ack.data = {.data = range_bytes.data(), .len = rc.offset()};

    auto handled = quic_handle_ack_frame(connection, QuicEncryptionLevel::Application, ack, QuicTime{500});
    ASSERT_TRUE(handled.has_value()) << static_cast<int>(handled.error());
    EXPECT_TRUE(handled->acked_frames);
    EXPECT_TRUE(handled->lost_frames);
    // All packets below 9999 - packet_threshold are either acked or declared lost;
    // the ring drains completely and fast-shrinks back to idle retain capacity.
    EXPECT_TRUE(space.sent_packets.empty());
    EXPECT_EQ(connection.congestion().in_flight, 0U);
    EXPECT_EQ(space.sent_packets.capacity(), kQuicSentPacketRingIdleRetainCapacity);
    EXPECT_LT(space.sent_packets.capacity(), peak_capacity);
}

TEST(QuicSentPacketRingTest, PureAckFloodDoesNotAllocateOrGrowSentPacketRing) {
    QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    QuicPacketNumberSpace &space = connection.application_space();

    space.on_packet_received(10, QuicTime{1}, true);
    space.on_packet_received(2, QuicTime{2}, true);
    ASSERT_EQ(space.ack_range_count, 1U);

    // Simulate 1,000 pure-ACK packets on a receive-only flow with no peer ACKs.
    for (std::uint64_t pn = 0; pn < 1000; ++pn) {
        space.record_pure_sent_ack(pn, 10);
    }
    space.next_packet_number = 1000;
    EXPECT_TRUE(space.sent_packets.empty());
    EXPECT_EQ(space.sent_packets.capacity(), 0U);
    EXPECT_EQ(space.pure_sent_ack_count, kQuicTrackedPureAckPackets);

    space.on_packet_received(15, QuicTime{3}, true);
    ASSERT_EQ(space.ack_range_count, 2U);

    // When the peer eventually acknowledges one of the most recent pure ACKs,
    // ACK ranges up to 10 are dropped cleanly.
    QuicInputFrame ack{};
    ack.type = QuicFrameType::Ack;
    ack.level = QuicEncryptionLevel::Application;
    ack.u.ack.largest = 999;
    ack.u.ack.first_range = 0;
    auto handled = quic_handle_ack_frame(connection, QuicEncryptionLevel::Application, ack, QuicTime{20});
    ASSERT_TRUE(handled.has_value()) << static_cast<int>(handled.error());
    EXPECT_EQ(space.largest_range, 15U);
    EXPECT_EQ(space.first_range, 0U);
    EXPECT_EQ(space.ack_range_count, 0U);
    EXPECT_EQ(space.sent_packets.capacity(), 0U);
}

TEST(QuicSentPacketRingTest, LostPiggybackedAckTriggersForceSend) {
    QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    QuicPacketNumberSpace &space = connection.application_space();
    space.on_packet_received(7, QuicTime{1}, true);
    space.send_ack = false;
    space.send_ack_count = 0;

    QuicSentPacket pkt{};
    pkt.packet_number = 0;
    pkt.packet_len = 1200;
    pkt.send_time = QuicTime{10};
    pkt.set_ack_eliciting(true);
    pkt.set_ack(7);
    ASSERT_TRUE(space.sent_packets.push_back(pkt));
    space.next_packet_number = 5;
    space.largest_acked_packet_number = 4;
    quic_congestion_on_packet_sent(connection.congestion(), 1200, true, false);

    auto lost = quic_detect_lost(connection, QuicTime{500}, nullptr);
    ASSERT_TRUE(lost.has_value()) << static_cast<int>(lost.error());
    EXPECT_TRUE(lost->force_send);
    EXPECT_TRUE(space.send_ack);
    EXPECT_EQ(space.send_ack_count, kQuicMaxAckGap);
    EXPECT_EQ(connection.congestion().in_flight, 0U);
}

void destroy_test_stream(void *owner, QuicStream &stream) noexcept {
    (void) owner;
    delete &stream;
}

QuicStream::Lease make_test_stream() noexcept {
    return QuicStream::Lease::adopt(new (std::nothrow) QuicStream(nullptr, destroy_test_stream));
}

TEST(QuicSentPacketRingTest, MultiStreamAndSidecarPacketAckAndLossLifecycle) {
    fiber::test::run_in_quic_loop([](fiber::mem::IoBufNodePool &) {
        fiber::net::UdpSocket sink(fiber::test::quic_loop());
        ASSERT_TRUE(sink.bind(fiber::net::SocketAddress::any_v4(0), {}).has_value());
        fiber::net::UdpSocket sender(fiber::test::quic_loop());
        ASSERT_TRUE(sender.bind(fiber::net::SocketAddress::any_v4(0), {}).has_value());

        QuicSendScheduler scheduler(fiber::test::quic_endpoint());
        QuicSendScheduler::Options sched_opts{};
        sched_opts.enable_gso = false;
        ASSERT_TRUE(scheduler.init(sender, sched_opts).has_value());

        QuicConnection::Options options = fiber::test::quic_options();
        options.role = QuicConnectionRole::Server;
        options.local_addr =
                fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), sender.local_addr().port());
        options.remote_addr = fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), sink.local_addr().port());
        QuicConnection connection(fiber::test::quic_endpoint(), options);
        ASSERT_NE(connection.active_path(), nullptr);
        connection.active_path()->validated = true;

        QuicTransportParams peer_params{};
        peer_params.has_initial_source_connection_id = true;
        peer_params.initial_source_connection_id = options.remote_connection_id;
        peer_params.max_udp_payload_size = 1472;
        peer_params.active_connection_id_limit = 2;
        peer_params.initial_max_data = 65536;
        peer_params.initial_max_stream_data_bidi_remote = 65536;
        peer_params.initial_max_streams_bidi = 16;
        ASSERT_TRUE(connection.apply_peer_transport_params(peer_params).has_value());

        std::array<std::uint8_t, 32> secret{};
        secret.fill(0x5AU);
        ASSERT_TRUE(connection
                            .install_encryption_secret(QuicEncryptionLevel::Application, true,
                                                       QuicCryptoSuite::Aes128GcmSha256, secret.data(), secret.size())
                            .has_value());
        ASSERT_TRUE(connection.mark_established().has_value());

        auto s0 = connection.try_attach_local_stream(make_test_stream(), QuicStreamType::Bidirectional);
        auto s4 = connection.try_attach_local_stream(make_test_stream(), QuicStreamType::Bidirectional);
        ASSERT_TRUE(s0.has_value());
        ASSERT_TRUE(s4.has_value());
        const std::uint64_t id0 = (*s0)->stream_id();
        const std::uint64_t id1 = (*s4)->stream_id();

        auto make_buf = [](const char *text, std::size_t len) {
            fiber::mem::IoBuf buf = fiber::mem::IoBuf::allocate(len);
            EXPECT_TRUE(buf);
            std::memcpy(buf.writable_data(), text, len);
            buf.commit(len);
            return buf;
        };
        ASSERT_TRUE((*s0)->try_write(make_buf("hello", 5), true).has_value());
        ASSERT_TRUE((*s4)->try_write(make_buf("world", 5), true).has_value());
        QuicPacketNumberSpace &space = connection.application_space();
        QuicOutputFrame *ctrl = space.alloc_frame();
        ASSERT_NE(ctrl, nullptr);
        ctrl->type = QuicFrameType::MaxData;
        ctrl->u.max_data = QuicMaxDataFrame{.max_data = 123456};
        space.pending_frames.push_back(*ctrl);

        // Real send path: packs first stream inline in QuicSentPacket, second stream + MAX_DATA in sidecar.
        scheduler.submit(connection);
        const auto first_pump = scheduler.pump();
        ASSERT_EQ(first_pump.packets_sent, 1U);

        ASSERT_EQ(space.sent_packets.live_count(), 1U);
        const QuicSentPacket *sent = space.sent_packets.front();
        ASSERT_NE(sent, nullptr);
        EXPECT_TRUE(sent->has_stream());
        EXPECT_EQ(sent->stream_id, id0);
        EXPECT_EQ(sent->stream_length, 5U);
        EXPECT_TRUE(sent->stream_fin());
        EXPECT_FALSE(sent->sidecar.empty());
        EXPECT_EQ(space.sent_packets.sidecar_packet_count(), 1U);
        EXPECT_TRUE(space.pending_frames.empty());

        // Declare packet 0 lost -> both streams and MAX_DATA must be requeued.
        space.largest_acked_packet_number = 4;
        space.next_packet_number = 5;
        auto lost = quic_detect_lost(connection, QuicTime{5000}, nullptr);
        ASSERT_TRUE(lost.has_value()) << static_cast<int>(lost.error());
        EXPECT_TRUE(lost->lost_frames);
        EXPECT_TRUE(space.sent_packets.empty());
        EXPECT_EQ(space.sent_packets.sidecar_packet_count(), 0U);

        bool saw_s0 = false;
        bool saw_s4 = false;
        bool saw_max_data = false;
        for (const QuicOutputFrame *pending = space.pending_frames.front(); pending != nullptr;
             pending = space.pending_frames.next_of(*pending)) {
            if (pending->type == QuicFrameType::Stream && pending->u.stream.stream_id == id0) {
                saw_s0 = true;
            } else if (pending->type == QuicFrameType::Stream && pending->u.stream.stream_id == id1) {
                saw_s4 = true;
            } else if (pending->type == QuicFrameType::MaxData && pending->u.max_data.max_data == 123456U) {
                saw_max_data = true;
            }
        }
        EXPECT_TRUE(saw_s0);
        EXPECT_TRUE(saw_s4);
        EXPECT_TRUE(saw_max_data);

        // Retransmit and ACK the retransmitted packet (PN 5).
        scheduler.submit(connection);
        const auto second_pump = scheduler.pump();
        ASSERT_EQ(second_pump.packets_sent, 1U);
        ASSERT_EQ(space.sent_packets.live_count(), 1U);
        EXPECT_EQ(space.sent_packets.front()->packet_number, 5U);

        QuicInputFrame ack{};
        ack.type = QuicFrameType::Ack;
        ack.level = QuicEncryptionLevel::Application;
        ack.u.ack.largest = 5;
        ack.u.ack.first_range = 0;
        auto acked = quic_handle_ack_frame(connection, QuicEncryptionLevel::Application, ack, QuicTime{5100});
        ASSERT_TRUE(acked.has_value()) << static_cast<int>(acked.error());
        EXPECT_TRUE(acked->acked_frames);
        EXPECT_TRUE(space.sent_packets.empty());
        EXPECT_EQ(space.sent_packets.sidecar_packet_count(), 0U);
        EXPECT_EQ(connection.congestion().in_flight, 0U);

        scheduler.close();
        sender.close();
        sink.close();
    });
}

} // namespace
