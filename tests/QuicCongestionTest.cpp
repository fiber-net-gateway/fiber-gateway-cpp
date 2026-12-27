#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <limits>
#include <ranges>

#include <fiber/quic/QuicCongestion.h>
#include <fiber/quic/QuicConnection.h>
#include <fiber/quic/QuicVersion.h>
#include "quic/QuicAckHandler.h"
#include "quic/QuicCrypto.h"
#include "quic/QuicLossRecovery.h"

#include "QuicCubicVectors.h"
#include "QuicTestLoop.h"

namespace cubickat = fiber::quic::cubickat;

namespace {

fiber::quic::QuicPacketNumberSpace &ensure_space(fiber::quic::QuicConnection &connection,
                                                 fiber::quic::QuicEncryptionLevel level) {
    auto res = connection.ensure_packet_number_space(level);
    EXPECT_TRUE(res.has_value());
    return **res;
}

void prepare_persistent_congestion_loss(fiber::quic::QuicConnection &connection) {
    fiber::quic::QuicRttState &rtt = connection.rtt();
    rtt.latest_rtt = fiber::quic::QuicTime{10};
    rtt.avg_rtt = fiber::quic::QuicTime{10};
    rtt.min_rtt = fiber::quic::QuicTime{10};
    rtt.rttvar = fiber::quic::QuicTime{1};
    rtt.first_rtt = fiber::quic::QuicTime{50};

    auto &space = connection.application_space();
    constexpr std::array send_times{fiber::quic::QuicTime{100}, fiber::quic::QuicTime{300}};
    for (std::size_t i = 0; i < send_times.size(); ++i) {
        fiber::quic::QuicSentPacket pkt{};
        pkt.packet_number = i;
        pkt.packet_len = 1200;
        pkt.send_time = send_times[i];
        pkt.set_ack_eliciting(true);
        ASSERT_TRUE(space.sent_packets.push_back(pkt));
    }
    space.next_packet_number = 5;
    space.largest_acked_packet_number = 4;

    // Keep the ordinary CUBIC loss response above the minimum window so the
    // tests can distinguish it from persistent-congestion collapse.
    connection.congestion().in_flight = 12000;
}

void detect_loss_with_ack_interval(fiber::quic::QuicConnection &connection, fiber::quic::QuicTime oldest_acked,
                                   fiber::quic::QuicTime newest_acked) {
    const fiber::quic::QuicLossAckStat stat{
            .oldest = oldest_acked,
            .newest = newest_acked,
    };
    auto lost = fiber::quic::quic_detect_lost(connection, fiber::quic::QuicTime{500}, &stat);
    ASSERT_TRUE(lost.has_value()) << static_cast<int>(lost.error());
}

// The canonical post-loss state shared by the CUBIC KAT vectors: init at t=0,
// 12000 bytes in flight, one 1200-byte packet lost at t=100. Leaves
// window = ssthresh = 7560, w_max = w_prior = 12000, cg.k = 100 + K.
void canonical_post_loss(fiber::quic::QuicCongestionState &cg) {
    fiber::quic::quic_congestion_init(cg, fiber::quic::QuicTime{0});
    fiber::quic::quic_congestion_on_packet_sent(cg, 12000, true, false);
    (void) fiber::quic::quic_congestion_on_loss(cg,
                                                fiber::quic::QuicLossSample{.packet_len = 1200,
                                                                            .packet_number = 0,
                                                                            .send_time = fiber::quic::QuicTime{0},
                                                                            .ignore_loss = false},
                                                0, fiber::quic::QuicTime{100}, 1200);
}

} // namespace

TEST(QuicCongestionTest, InitializesLikeNginx) {
    fiber::quic::QuicCongestionState cg{};
    fiber::quic::quic_congestion_init(cg, fiber::quic::QuicTime{0});

    EXPECT_EQ(cg.window, 12000U);
    EXPECT_EQ(cg.ssthresh, std::numeric_limits<std::size_t>::max());
    EXPECT_EQ(cg.mtu, fiber::quic::kQuicCongestionMinInitialSize);
    EXPECT_EQ(cg.recovery_start, fiber::quic::QuicTime{-1});
}

TEST(QuicCongestionTest, SlowStartAddsAckedPacketLength) {
    fiber::quic::QuicCongestionState cg{};
    fiber::quic::quic_congestion_init(cg, fiber::quic::QuicTime{0});

    fiber::quic::quic_congestion_on_packet_sent(cg, 1200, true, false);
    const bool unblocked = fiber::quic::quic_congestion_on_ack(
            cg,
            fiber::quic::QuicAckSample{.packet_len = 1200, .packet_number = 0, .send_time = fiber::quic::QuicTime{0}},
            0, fiber::quic::QuicTime{50}, fiber::quic::QuicTime{0});

    EXPECT_FALSE(unblocked);
    EXPECT_EQ(cg.in_flight, 0U);
    EXPECT_EQ(cg.window, 13200U);
}

TEST(QuicCongestionTest, LossUsesNginxMultiplicativeDecrease) {
    fiber::quic::QuicCongestionState cg{};
    fiber::quic::quic_congestion_init(cg, fiber::quic::QuicTime{0});
    fiber::quic::quic_congestion_on_packet_sent(cg, 12000, true, false);

    const bool unblocked =
            fiber::quic::quic_congestion_on_loss(cg,
                                                 fiber::quic::QuicLossSample{.packet_len = 1200,
                                                                             .packet_number = 0,
                                                                             .send_time = fiber::quic::QuicTime{0},
                                                                             .ignore_loss = false},
                                                 0, fiber::quic::QuicTime{100}, 1200);

    EXPECT_FALSE(unblocked);
    EXPECT_EQ(cg.in_flight, 10800U);
    EXPECT_EQ(cg.ssthresh, 7560U);
    EXPECT_EQ(cg.window, 7560U);
    EXPECT_EQ(cg.w_max, 12000U);
    EXPECT_EQ(cg.recovery_start, fiber::quic::QuicTime{100});
}

TEST(QuicCongestionTest, RttSampleMatchesQuicEstimatorShape) {
    fiber::quic::QuicRttState rtt{};
    fiber::quic::quic_rtt_init(rtt);

    fiber::quic::quic_rtt_sample(rtt, fiber::quic::QuicTime{100}, fiber::quic::QuicTime{20}, 0, 3,
                                 fiber::quic::QuicTime{25}, false);

    EXPECT_EQ(rtt.latest_rtt, fiber::quic::QuicTime{80});
    EXPECT_EQ(rtt.min_rtt, fiber::quic::QuicTime{80});
    EXPECT_EQ(rtt.avg_rtt, fiber::quic::QuicTime{80});
    EXPECT_EQ(rtt.rttvar, fiber::quic::QuicTime{40});
}

TEST(QuicCongestionTest, RttSampleClampsAckDelayAfterHandshakeConfirmation) {
    fiber::quic::QuicRttState rtt{};
    fiber::quic::quic_rtt_init(rtt);

    fiber::quic::quic_rtt_sample(rtt, fiber::quic::QuicTime{40}, fiber::quic::QuicTime{0}, 0, 3,
                                 fiber::quic::QuicTime{25}, false);
    fiber::quic::quic_rtt_sample(rtt, fiber::quic::QuicTime{100}, fiber::quic::QuicTime{0}, 60000, 0,
                                 fiber::quic::QuicTime{25}, true);

    EXPECT_EQ(rtt.latest_rtt, fiber::quic::QuicTime{100});
    EXPECT_EQ(rtt.min_rtt, fiber::quic::QuicTime{40});
    EXPECT_EQ(rtt.avg_rtt, fiber::quic::QuicTime{44});
    EXPECT_EQ(rtt.rttvar, fiber::quic::QuicTime{23});
}

TEST(QuicCongestionTest, RttSampleSubtractsAckDelayAtMinRttBoundary) {
    fiber::quic::QuicRttState rtt{};
    fiber::quic::quic_rtt_init(rtt);

    fiber::quic::quic_rtt_sample(rtt, fiber::quic::QuicTime{40}, fiber::quic::QuicTime{0}, 0, 3,
                                 fiber::quic::QuicTime{25}, false);
    fiber::quic::quic_rtt_sample(rtt, fiber::quic::QuicTime{65}, fiber::quic::QuicTime{0}, 25000, 0,
                                 fiber::quic::QuicTime{25}, true);

    EXPECT_EQ(rtt.latest_rtt, fiber::quic::QuicTime{65});
    EXPECT_EQ(rtt.min_rtt, fiber::quic::QuicTime{40});
    EXPECT_EQ(rtt.avg_rtt, fiber::quic::QuicTime{40});
    EXPECT_EQ(rtt.rttvar, fiber::quic::QuicTime{15});
}

TEST(QuicCongestionTest, RttEwmaConvergesWithoutBucketFreezeAndDecaysRttvarToZero) {
    // Previously (adjusted / 8) - (avg_rtt / 8) stalled whenever avg_rtt and
    // adjusted fell in the same 8 ms bucket, and rttvar could never decay
    // below 3 ms.
    fiber::quic::QuicRttState rtt{};
    fiber::quic::quic_rtt_init(rtt);

    // Start at 15 ms (rttvar = 7.5 ms), then feed steady 10 ms samples.
    fiber::quic::quic_rtt_sample(rtt, fiber::quic::QuicTime{15}, fiber::quic::QuicTime{0}, 0, 3,
                                 fiber::quic::QuicTime{25}, false);
    ASSERT_EQ(rtt.avg_rtt, fiber::quic::QuicTime{15});
    for (int i = 0; i < 120; ++i) {
        fiber::quic::quic_rtt_sample(rtt, fiber::quic::QuicTime{100 + (i * 10)}, fiber::quic::QuicTime{90 + (i * 10)},
                                     0, 3, fiber::quic::QuicTime{25}, true);
    }
    EXPECT_EQ(rtt.avg_rtt, fiber::quic::QuicTime{10});
    EXPECT_EQ(rtt.rttvar, fiber::quic::QuicTime{0});

    // Now feed steady 15 ms samples (same 8 ms bucket [8, 15] going upward).
    for (int i = 0; i < 120; ++i) {
        fiber::quic::quic_rtt_sample(rtt, fiber::quic::QuicTime{2000 + (i * 15)},
                                     fiber::quic::QuicTime{1985 + (i * 15)}, 0, 3, fiber::quic::QuicTime{25}, true);
    }
    EXPECT_EQ(rtt.avg_rtt, fiber::quic::QuicTime{15});
    EXPECT_EQ(rtt.rttvar, fiber::quic::QuicTime{0});
}

TEST(QuicCongestionTest, CubicWEstDoesNotFreezeAtLargeWindow) {
    // At cwnd > 762 KB (1200 B MTU), integer mtu*len*9/17/cwnd previously
    // truncated to 0 on every ACK, freezing the TCP-friendly estimator.
    fiber::quic::QuicCongestionState cg{};
    fiber::quic::quic_congestion_init(cg, fiber::quic::QuicTime{0});
    cg.mtu = 1200;
    cg.w_prior = std::size_t{4} * 1024 * 1024;
    cg.w_max = std::size_t{4} * 1024 * 1024;
    cg.ssthresh = std::size_t{2} * 1024 * 1024;
    cg.window = std::size_t{2} * 1024 * 1024;
    cg.w_est = cg.window;
    cg.recovery_start = fiber::quic::QuicTime{0};
    cg.k = fiber::quic::QuicTime{100000}; // far ahead so W_cubic stays below w_est

    const std::size_t initial_w_est = cg.w_est;
    // 100 full-MTU ACKs at 2 MiB cwnd should add ~100 * 1200 * 1200 * 9 / (17 * 2 MiB) ~= 36 bytes.
    for (std::uint64_t pn = 1; pn <= 100; ++pn) {
        fiber::quic::quic_congestion_on_packet_sent(cg, 1200, true, false);
        (void) fiber::quic::quic_congestion_on_ack(cg,
                                                   fiber::quic::QuicAckSample{.packet_len = 1200,
                                                                              .packet_number = pn,
                                                                              .send_time = fiber::quic::QuicTime{10}},
                                                   0, fiber::quic::QuicTime{50}, fiber::quic::QuicTime{0});
    }
    EXPECT_GE(cg.w_est, initial_w_est + 35U);
    EXPECT_LE(cg.w_est, initial_w_est + 38U);
    EXPECT_EQ(cg.window, cg.w_est);
}

TEST(QuicCongestionTest, CubicAckCacheMatchesUncachedAndInvalidatesOnMtuChange) {
    fiber::quic::QuicCongestionState uncached{};
    fiber::quic::QuicCongestionState cached{};
    canonical_post_loss(uncached);
    canonical_post_loss(cached);

    fiber::quic::QuicCubicAckCache ack_cache{};
    const fiber::quic::QuicTime now = uncached.k + fiber::quic::QuicTime{500};
    for (std::uint64_t pn = 1; pn <= 16; ++pn) {
        if (pn == 9) {
            // Simulate MTU increase between ranges within the same ACK.
            uncached.mtu = 1400;
            cached.mtu = 1400;
        }
        fiber::quic::quic_congestion_on_packet_sent(uncached, 1200, true, false);
        fiber::quic::quic_congestion_on_packet_sent(cached, 1200, true, false);
        const fiber::quic::QuicAckSample sample{
                .packet_len = 1200, .packet_number = pn, .send_time = now - fiber::quic::QuicTime{50}};
        (void) fiber::quic::quic_congestion_on_ack(uncached, sample, 0, now, fiber::quic::QuicTime{0});
        (void) fiber::quic::quic_congestion_on_ack(cached, sample, 0, now, fiber::quic::QuicTime{0}, &ack_cache);
        EXPECT_EQ(cached.window, uncached.window) << "pn " << pn;
        EXPECT_EQ(cached.w_est, uncached.w_est) << "pn " << pn;
        EXPECT_EQ(cached.w_est_frac, uncached.w_est_frac) << "pn " << pn;
    }
}

TEST(QuicCongestionTest, CubicTimeHandlesHighBdpAndHugeDeltaWithoutOvershootOrOverflow) {
    // 100 MB window loss (30 MB drop): exact K = cbrt(30e6 / (0.4 * 1200)) * 1000 = 39685.026 ms.
    fiber::quic::QuicCongestionState cg{};
    cg.mtu = 1200;
    cg.w_max = 100000000U;
    cg.window = 70000000U;
    EXPECT_EQ(fiber::quic::quic_congestion_cubic_time(cg).count(), 39685);

    // Extreme delta exceeding INT64_MAX / cc must not trigger signed overflow.
    cg.w_max = std::numeric_limits<std::size_t>::max();
    cg.window = 0;
    EXPECT_GT(fiber::quic::quic_congestion_cubic_time(cg).count(), 0);
}

TEST(QuicCongestionTest, CubicWindowMatchesRfc9438Curve) {
    // KAT against RFC 9438 4.1: W_cubic(t) = C*(t-K)^3 + W_max with C = 0.4 in
    // byte units, t in ms. Vectors are generated and cross-checked against the
    // closed form by tests/quic_kat/gen_cubic_kat.py before emission.
    fiber::quic::QuicCongestionState cg{};
    canonical_post_loss(cg);

    EXPECT_EQ(cg.k.count(), 100 + cubickat::kCanonicalKMs);

    for (const cubickat::CubicCurvePoint &point: cubickat::kCurveA) {
        const std::size_t window =
                fiber::quic::quic_congestion_cubic_window(cg, cg.k + fiber::quic::QuicTime{point.t_ms});
        EXPECT_EQ(window, point.window) << "curve at t offset " << point.t_ms << " ms";
    }
}

TEST(QuicCongestionTest, CubicWindowScalesWithMtuAndWmax) {
    fiber::quic::QuicCongestionState cg{};
    cg.mtu = 1500;
    cg.w_max = 90000;
    cg.ssthresh = 63000;
    cg.window = 63000;
    cg.k = fiber::quic::QuicTime{cubickat::kCurveBEpochMs};

    for (const cubickat::CubicCurvePoint &point: cubickat::kCurveB) {
        const std::size_t window =
                fiber::quic::quic_congestion_cubic_window(cg, cg.k + fiber::quic::QuicTime{point.t_ms});
        EXPECT_EQ(window, point.window) << "curve at t offset " << point.t_ms << " ms";
    }
}

TEST(QuicCongestionTest, CubicTimeSolvesRfc9438K) {
    // RFC 9438 4.2: K = cbrt(W_max*(1-beta)/C). Cases with w_max <= window
    // (no epoch offset) solve to 0.
    for (const cubickat::CubicKCase &kase: cubickat::kKSolves) {
        fiber::quic::QuicCongestionState cg{};
        cg.mtu = kase.mtu;
        cg.w_max = kase.w_max;
        cg.window = kase.window;
        EXPECT_EQ(fiber::quic::quic_congestion_cubic_time(cg).count(), kase.k_ms)
                << "K for w_max " << kase.w_max << " window " << kase.window;
    }
}

TEST(QuicCongestionTest, CubicWindowFastRampCapsIncrementWhenCurveFarAhead) {
    // A single ack long after the loss sees W_cubic >= 1.5 * window, so the
    // avoidance increase is capped at mtu/2 instead of scaling with the gap.
    fiber::quic::QuicCongestionState cg{};
    canonical_post_loss(cg);

    const fiber::quic::QuicTime now = cg.k + fiber::quic::QuicTime{cubickat::kFastRampOffsetMs};
    fiber::quic::quic_congestion_on_packet_sent(cg, 1200, true, false);
    (void) fiber::quic::quic_congestion_on_ack(cg,
                                               fiber::quic::QuicAckSample{.packet_len = 1200,
                                                                          .packet_number = 1,
                                                                          .send_time = now - fiber::quic::QuicTime{50}},
                                               0, now, now - fiber::quic::QuicTime{50});

    EXPECT_EQ(cg.window, cubickat::kFastRampWindow); // 7560 + mtu/2
    EXPECT_EQ(cg.w_est, cubickat::kFastRampWEst);
}

TEST(QuicCongestionTest, CubicWindowClampsOutsideTimeDomain) {
    fiber::quic::QuicCongestionState cg{};
    cg.mtu = 1200;
    cg.w_max = 12000;
    cg.ssthresh = 7560;
    cg.window = 7560;

    EXPECT_EQ(fiber::quic::quic_congestion_cubic_window(cg, fiber::quic::QuicTime{1000001}),
              std::numeric_limits<std::size_t>::max());
    EXPECT_EQ(fiber::quic::quic_congestion_cubic_window(cg, fiber::quic::QuicTime{-1000001}), 0U);
}

TEST(QuicCongestionTest, CongestionAvoidanceTrickleRidesCubicChaseAndRampCap) {
    // One 1200 B packet acked per 50 ms, in_flight never refilled: the Reno
    // estimate stays behind the curve, so the window rides the cubic chase
    // branch and finally the mtu/2 fast-ramp cap.
    fiber::quic::QuicCongestionState cg{};
    canonical_post_loss(cg);
    const fiber::quic::QuicTime epoch_start = cg.k;

    std::size_t checkpoint = 0;
    for (std::uint32_t acks = 1; acks <= cubickat::kTrickleAcks; ++acks) {
        const fiber::quic::QuicTime now{cubickat::kTrickleFirstNowMs + (cubickat::kTrickleCadenceMs * (acks - 1))};
        fiber::quic::quic_congestion_on_packet_sent(cg, 1200, true, false);
        (void) fiber::quic::quic_congestion_on_ack(
                cg,
                fiber::quic::QuicAckSample{
                        .packet_len = 1200, .packet_number = acks, .send_time = now - fiber::quic::QuicTime{50}},
                0, now, now - fiber::quic::QuicTime{50});
        if (acks % 10 != 0) {
            continue;
        }
        ASSERT_LT(checkpoint, cubickat::kTrickleRun.size());
        const cubickat::CubicAvoidCheckpoint &cp = cubickat::kTrickleRun[checkpoint++];
        EXPECT_EQ(cg.window, cp.window) << "window after " << acks << " acks";
        EXPECT_EQ(cg.w_est, cp.w_est) << "w_est after " << acks << " acks";
        EXPECT_EQ(cg.window == cg.w_est, cp.window_is_w_est) << "region after " << acks << " acks";
    }
    EXPECT_EQ(checkpoint, cubickat::kTrickleRun.size());
    EXPECT_EQ(cg.k, epoch_start); // idle == false must never shift the epoch
    EXPECT_GT(cg.window, cg.w_max); // past K the window exceeds W_max
}

TEST(QuicCongestionTest, CongestionAvoidanceSaturatingVisitsTcpFriendlyRegion) {
    // in_flight refilled to the window before each 10 ms ack: the Reno slope
    // now exceeds the curve slope around t=0, so the run enters the
    // TCP-friendly region (window == w_est, RFC 9438 4.1.2) and crosses back
    // onto the cubic curve past K.
    fiber::quic::QuicCongestionState cg{};
    canonical_post_loss(cg);
    const fiber::quic::QuicTime epoch_start = cg.k;

    std::size_t checkpoint = 0;
    for (std::uint32_t acks = 1; acks <= cubickat::kSaturatingAcks; ++acks) {
        const fiber::quic::QuicTime now{cubickat::kSaturatingFirstNowMs +
                                        (cubickat::kSaturatingCadenceMs * (acks - 1))};
        while (cg.in_flight + 1200 <= cg.window) {
            fiber::quic::quic_congestion_on_packet_sent(cg, 1200, true, false);
        }
        (void) fiber::quic::quic_congestion_on_ack(
                cg,
                fiber::quic::QuicAckSample{
                        .packet_len = 1200, .packet_number = acks, .send_time = now - fiber::quic::QuicTime{50}},
                0, now, now - fiber::quic::QuicTime{50});
        if (acks % 50 != 0) {
            continue;
        }
        ASSERT_LT(checkpoint, cubickat::kSaturatingRun.size());
        const cubickat::CubicAvoidCheckpoint &cp = cubickat::kSaturatingRun[checkpoint++];
        EXPECT_EQ(cg.window, cp.window) << "window after " << acks << " acks";
        EXPECT_EQ(cg.w_est, cp.w_est) << "w_est after " << acks << " acks";
        EXPECT_EQ(cg.window == cg.w_est, cp.window_is_w_est) << "region after " << acks << " acks";
    }
    EXPECT_EQ(checkpoint, cubickat::kSaturatingRun.size());
    EXPECT_EQ(cg.k, epoch_start); // idle == false must never shift the epoch
    EXPECT_EQ(cg.w_max, 12000U);
    EXPECT_EQ(cg.w_prior, 12000U);
    EXPECT_GT(cg.window, cg.w_max); // past K the window exceeds W_max
}

TEST(QuicCongestionTest, IdleShiftsCubicEpochAcrossTheIdleSpan) {
    // App-limited epoch anchoring: while the connection idles in congestion
    // avoidance, every cubic_window() evaluation (and the idle->active
    // transition) advances k by the idle time elapsed, so the curve freezes at
    // the value it had when the idle period began. Idle time never advances
    // the CUBIC clock.
    fiber::quic::QuicCongestionState cg{};
    canonical_post_loss(cg); // window == ssthresh == 7560: avoidance
    const fiber::quic::QuicTime epoch = cg.k;

    fiber::quic::quic_congestion_on_idle(cg, true, fiber::quic::QuicTime{300});
    EXPECT_TRUE(cg.idle);
    EXPECT_EQ(cg.k, epoch); // entering idle shifts nothing by itself
    EXPECT_EQ(cg.idle_start, fiber::quic::QuicTime{300});

    const std::size_t frozen = fiber::quic::quic_congestion_cubic_window(cg, fiber::quic::QuicTime{500});
    EXPECT_EQ(cg.k, epoch + fiber::quic::QuicTime{200}); // shifted by the idle chunk
    // The frozen value is the mirror curve of a never-idle state at the
    // moment the idle period began.
    fiber::quic::QuicCongestionState mirror{};
    canonical_post_loss(mirror);
    EXPECT_EQ(frozen, fiber::quic::quic_congestion_cubic_window(mirror, fiber::quic::QuicTime{300}));

    // Still idle: each evaluation re-anchors to its own idle_start.
    EXPECT_EQ(fiber::quic::quic_congestion_cubic_window(cg, fiber::quic::QuicTime{800}), frozen);
    EXPECT_EQ(cg.k, epoch + fiber::quic::QuicTime{500});

    // Going active closes out the final idle chunk...
    fiber::quic::quic_congestion_on_idle(cg, false, fiber::quic::QuicTime{1000});
    EXPECT_EQ(cg.k, epoch + fiber::quic::QuicTime{700}); // the full 700 ms idle span
    EXPECT_FALSE(cg.idle);
    EXPECT_EQ(fiber::quic::quic_congestion_cubic_window(cg, fiber::quic::QuicTime{1000}), frozen);

    // ...and active evaluations never shift again.
    (void) fiber::quic::quic_congestion_cubic_window(cg, fiber::quic::QuicTime{2000});
    EXPECT_EQ(cg.k, epoch + fiber::quic::QuicTime{700});
}

TEST(QuicCongestionTest, IdleDuringSlowStartDoesNotAnchorEpoch) {
    // The epoch shift only applies in avoidance (window >= ssthresh): during
    // slow start there is no CUBIC epoch to protect, so idle_start is not
    // even tracked. enter_recovery() re-anchors it at the first loss.
    fiber::quic::QuicCongestionState cg{};
    fiber::quic::quic_congestion_init(cg, fiber::quic::QuicTime{0});

    fiber::quic::quic_congestion_on_idle(cg, true, fiber::quic::QuicTime{500});
    EXPECT_TRUE(cg.idle);
    EXPECT_EQ(cg.idle_start, fiber::quic::QuicTime{0}); // guard: window < ssthresh
    EXPECT_EQ(cg.k, fiber::quic::QuicTime{0});

    (void) fiber::quic::quic_congestion_cubic_window(cg, fiber::quic::QuicTime{700});
    EXPECT_EQ(cg.k, fiber::quic::QuicTime{0});
    EXPECT_EQ(cg.idle_start, fiber::quic::QuicTime{0});
}

TEST(QuicCongestionTest, AckWhileIdleLeavesWindowUntouched) {
    // quic_congestion_on_ack() early-outs while idle: the accounting still
    // lands, but neither the slow-start nor the avoidance branch may grow the
    // window from an ack observed during an idle period.
    fiber::quic::QuicCongestionState cg{};
    canonical_post_loss(cg);
    fiber::quic::quic_congestion_on_packet_sent(cg, 1200, true, false);
    fiber::quic::quic_congestion_on_idle(cg, true, fiber::quic::QuicTime{300});

    (void) fiber::quic::quic_congestion_on_ack(
            cg,
            fiber::quic::QuicAckSample{.packet_len = 1200, .packet_number = 1, .send_time = fiber::quic::QuicTime{250}},
            0, fiber::quic::QuicTime{400}, fiber::quic::QuicTime{250});

    EXPECT_EQ(cg.in_flight, 10800U); // the ack still lands in the accounting
    EXPECT_EQ(cg.window, 7560U); // but no branch grew the window
    EXPECT_EQ(cg.w_est, 7560U);
}

TEST(QuicCongestionTest, ResetForPathRestoresInitialWindowAndRtt) {
    // quic_congestion_reset_for_path (path migration / rebind): the whole
    // CUBIC epoch, the negotiated MTU and the RTT estimate are dropped; the
    // path starts over in slow start at the initial window. The connection
    // wrapper re-counts in-flight bytes for packets above the reset threshold
    // afterwards (pinned by PathResetKeepsOtherSpacesInFlightForTheirAcks).
    fiber::quic::QuicCongestionState cg{};
    fiber::quic::QuicRttState rtt{};
    fiber::quic::quic_congestion_init(cg, fiber::quic::QuicTime{0});
    fiber::quic::quic_rtt_sample(rtt, fiber::quic::QuicTime{100}, fiber::quic::QuicTime{20}, 0, 3,
                                 fiber::quic::QuicTime{25}, false);
    fiber::quic::quic_congestion_on_packet_sent(cg, 12000, true, false);
    (void) fiber::quic::quic_congestion_on_loss(cg,
                                                fiber::quic::QuicLossSample{.packet_len = 1200,
                                                                            .packet_number = 0,
                                                                            .send_time = fiber::quic::QuicTime{0},
                                                                            .ignore_loss = false},
                                                0, fiber::quic::QuicTime{100}, 1200);
    // Leave avoidance-shaped state behind: negotiated MTU, in-flight bytes,
    // idle epoch anchor.
    cg.mtu = 1500;
    cg.in_flight = 6000;
    cg.idle = true;
    cg.idle_start = fiber::quic::QuicTime{500};

    fiber::quic::quic_congestion_reset_for_path(cg, rtt, fiber::quic::QuicTime{1000});

    EXPECT_EQ(cg.window, 12000U); // initial_window(): back to slow start
    EXPECT_EQ(cg.ssthresh, std::numeric_limits<std::size_t>::max());
    EXPECT_EQ(cg.mtu, fiber::quic::kQuicCongestionMinInitialSize); // MTU is re-discovered per path
    EXPECT_EQ(cg.in_flight, 0U);
    EXPECT_EQ(cg.w_max, 0U);
    EXPECT_EQ(cg.w_est, 0U);
    EXPECT_EQ(cg.w_prior, 0U);
    EXPECT_EQ(cg.k, fiber::quic::QuicTime{0});
    EXPECT_EQ(cg.idle_start, fiber::quic::QuicTime{0});
    EXPECT_FALSE(cg.idle);
    EXPECT_EQ(cg.recovery_start, fiber::quic::QuicTime{999});

    EXPECT_EQ(rtt.latest_rtt, fiber::quic::QuicTime{0});
    EXPECT_EQ(rtt.avg_rtt, fiber::quic::QuicTime{fiber::quic::kQuicCongestionInitialRttMs});
    EXPECT_EQ(rtt.min_rtt, fiber::quic::QuicTime::max());
    EXPECT_EQ(rtt.rttvar, fiber::quic::QuicTime{fiber::quic::kQuicCongestionInitialRttMs / 2});
    EXPECT_EQ(rtt.first_rtt, fiber::quic::QuicTime::max());
}

TEST(QuicOutputFrameListTest, MaintainsReverseLinksAcrossMutations) {
    fiber::quic::QuicOutputFrameList queue{};
    fiber::quic::QuicOutputFrameList prefix{};
    fiber::quic::QuicOutputFrame first{};
    fiber::quic::QuicOutputFrame second{};
    fiber::quic::QuicOutputFrame third{};
    fiber::quic::QuicOutputFrame fourth{};
    fiber::quic::QuicOutputFrame fifth{};

    queue.push_back(first);
    queue.push_back(second);
    queue.push_front(third);
    queue.insert_after(first, fourth);
    queue.erase(fourth);

    prefix.push_back(fourth);
    prefix.push_back(fifth);
    queue.splice_front(prefix);

    const std::array expected{&fourth, &fifth, &third, &first, &second};
    fiber::quic::QuicOutputFrame *previous = nullptr;
    fiber::quic::QuicOutputFrame *frame = queue.front();
    for (fiber::quic::QuicOutputFrame *item: expected) {
        ASSERT_EQ(frame, item);
        EXPECT_EQ(queue.prev_of(*frame), previous);
        previous = frame;
        frame = queue.next_of(*frame);
    }
    EXPECT_EQ(frame, nullptr);
    EXPECT_EQ(queue.back(), expected.back());

    fiber::quic::QuicOutputFrame *next = nullptr;
    frame = queue.back();
    for (auto *it: std::ranges::reverse_view(expected)) {
        ASSERT_EQ(frame, it);
        EXPECT_EQ(queue.next_of(*frame), next);
        next = frame;
        frame = queue.prev_of(*frame);
    }
    EXPECT_EQ(frame, nullptr);

    fiber::quic::QuicOutputFrame *removed_tail = queue.pop_back();
    ASSERT_EQ(removed_tail, &second);
    EXPECT_EQ(queue.back(), &first);
    EXPECT_EQ(queue.next_of(first), nullptr);
    EXPECT_EQ(removed_tail->hook.next, &removed_tail->hook);
    EXPECT_EQ(removed_tail->hook.prev, &removed_tail->hook);
    EXPECT_FALSE(removed_tail->hook.linked());
    queue.push_back(*removed_tail);

    for (auto *i: expected) {
        fiber::quic::QuicOutputFrame *removed = queue.pop_front();
        ASSERT_EQ(removed, i);
        EXPECT_EQ(removed->hook.next, &removed->hook);
        EXPECT_EQ(removed->hook.prev, &removed->hook);
        EXPECT_FALSE(removed->hook.linked());
    }
    EXPECT_TRUE(queue.empty());
}

TEST(QuicAckHandlerTest, AckedSentFrameUpdatesCongestionAndRtt) {
    fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
    options.role = fiber::quic::QuicConnectionRole::Server;
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), options);
    auto &space = ensure_space(connection, fiber::quic::QuicEncryptionLevel::Initial);

    fiber::quic::QuicSentPacket pkt{};
    pkt.packet_number = 0;
    pkt.packet_len = 1200;
    pkt.send_time = fiber::quic::QuicTime{10};
    pkt.set_ack_eliciting(true);
    space.next_packet_number = 1;
    ASSERT_TRUE(space.sent_packets.push_back(pkt));
    fiber::quic::quic_congestion_on_packet_sent(connection.congestion(), 1200, true, false);

    fiber::quic::QuicInputFrame ack{};
    ack.type = fiber::quic::QuicFrameType::Ack;
    ack.level = fiber::quic::QuicEncryptionLevel::Initial;
    ack.u.ack.largest = 0;
    ack.u.ack.delay = 0;
    ack.u.ack.range_count = 0;
    ack.u.ack.first_range = 0;

    auto result = fiber::quic::quic_handle_ack_frame(connection, fiber::quic::QuicEncryptionLevel::Initial, ack,
                                                     fiber::quic::QuicTime{90});

    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    EXPECT_TRUE(result->acked_frames);
    EXPECT_TRUE(space.sent_packets.empty());
    EXPECT_EQ(connection.congestion().in_flight, 0U);
    EXPECT_EQ(connection.congestion().window, 13200U);
    EXPECT_EQ(connection.rtt().latest_rtt, fiber::quic::QuicTime{80});
}

// A path reset (migration) during the handshake sets an independent
// reset_packet_number per packet number space. Pre-reset Handshake packets
// below Handshake's threshold are ignored on ACK (no underflow), while
// post-reset Handshake packets sent with smaller packet numbers than
// Application.next_packet_number are properly subtracted on ACK (no in_flight leak).
TEST(QuicAckHandlerTest, PathResetKeepsOtherSpacesInFlightForTheirAcks) {
    fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
    options.role = fiber::quic::QuicConnectionRole::Server;
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), options);
    auto &handshake = ensure_space(connection, fiber::quic::QuicEncryptionLevel::Handshake);
    for (std::uint64_t pn = 0; pn < 6; ++pn) {
        fiber::quic::QuicSentPacket pkt{};
        pkt.packet_number = pn;
        pkt.packet_len = 100;
        pkt.send_time = fiber::quic::QuicTime{10};
        pkt.set_ack_eliciting(true);
        ASSERT_TRUE(handshake.sent_packets.push_back(pkt));
        fiber::quic::quic_congestion_on_packet_sent(connection.congestion(), 100, true, false);
    }
    handshake.next_packet_number = 6;
    connection.application_space().next_packet_number = 50;

    connection.reset_congestion_for_path(fiber::quic::QuicTime{20});
    ASSERT_EQ(connection.reset_packet_number(fiber::quic::QuicEncryptionLevel::Application), 50U);
    ASSERT_EQ(connection.reset_packet_number(fiber::quic::QuicEncryptionLevel::Handshake), 6U);
    EXPECT_EQ(connection.congestion().in_flight, 0U);

    // Send a new Handshake packet (PN=6 < Application.reset_packet_number=50) after reset.
    fiber::quic::QuicSentPacket post_reset{};
    post_reset.packet_number = 6;
    post_reset.packet_len = 150;
    post_reset.send_time = fiber::quic::QuicTime{25};
    post_reset.set_ack_eliciting(true);
    ASSERT_TRUE(handshake.sent_packets.push_back(post_reset));
    handshake.next_packet_number = 7;
    fiber::quic::quic_congestion_on_packet_sent(connection.congestion(), 150, true, false);
    EXPECT_EQ(connection.congestion().in_flight, 150U);

    // ACKing 0..6 must not underflow on 0..5 and must deduct post-reset packet 6 back to 0.
    fiber::quic::QuicInputFrame ack{};
    ack.type = fiber::quic::QuicFrameType::Ack;
    ack.level = fiber::quic::QuicEncryptionLevel::Handshake;
    ack.u.ack.largest = 6;
    ack.u.ack.first_range = 6;
    auto result = fiber::quic::quic_handle_ack_frame(connection, fiber::quic::QuicEncryptionLevel::Handshake, ack,
                                                     fiber::quic::QuicTime{30});
    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    EXPECT_TRUE(handshake.sent_packets.empty());
    EXPECT_EQ(connection.congestion().in_flight, 0U);
}

TEST(QuicAckHandlerTest, AckOfTrackedSentAckDropsRangesWithoutAckFrameInSentFrames) {
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    auto &space = connection.application_space();

    space.on_packet_received(10, fiber::quic::QuicTime{1}, true);
    space.on_packet_received(2, fiber::quic::QuicTime{2}, true);
    ASSERT_EQ(space.ack_range_count, 1U);

    // Simulate commit_send_datagram recording a pure ACK packet and releasing the frame.
    space.record_pure_sent_ack(50, 10);
    space.next_packet_number = 51;

    space.on_packet_received(12, fiber::quic::QuicTime{3}, true);
    ASSERT_EQ(space.ack_range_count, 2U);

    fiber::quic::QuicInputFrame ack{};
    ack.type = fiber::quic::QuicFrameType::Ack;
    ack.level = fiber::quic::QuicEncryptionLevel::Application;
    ack.u.ack.largest = 50;
    ack.u.ack.first_range = 0;

    auto result = fiber::quic::quic_handle_ack_frame(connection, fiber::quic::QuicEncryptionLevel::Application, ack,
                                                     fiber::quic::QuicTime{20});
    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    EXPECT_EQ(space.largest_range, 12U);
    EXPECT_EQ(space.first_range, 0U);
    EXPECT_EQ(space.ack_range_count, 0U);
}

TEST(QuicAckHandlerTest, AckOfAckDropsRangesThroughSentAckLargest) {
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    auto &space = ensure_space(connection, fiber::quic::QuicEncryptionLevel::Initial);

    space.on_packet_received(10, fiber::quic::QuicTime{1}, true);

    fiber::quic::QuicSentPacket sent_ack{};
    sent_ack.packet_number = 100;
    sent_ack.send_time = fiber::quic::QuicTime{10};
    sent_ack.set_ack_eliciting(true);
    sent_ack.set_ack(10);
    ASSERT_TRUE(space.sent_packets.push_back(sent_ack));
    space.next_packet_number = 101;

    // This packet arrived after the ACK above was sent and must remain tracked
    // when the peer acknowledges local packet 100.
    space.on_packet_received(11, fiber::quic::QuicTime{2}, true);
    space.send_ack = true;
    ASSERT_EQ(space.largest_range, 11U);
    ASSERT_EQ(space.first_range, 1U);
    ASSERT_EQ(space.pending_ack, 11U);

    fiber::quic::QuicInputFrame ack_of_ack{};
    ack_of_ack.type = fiber::quic::QuicFrameType::Ack;
    ack_of_ack.level = fiber::quic::QuicEncryptionLevel::Initial;
    ack_of_ack.u.ack.largest = 100;
    ack_of_ack.u.ack.first_range = 0;

    auto result = fiber::quic::quic_handle_ack_frame(connection, fiber::quic::QuicEncryptionLevel::Initial, ack_of_ack,
                                                     fiber::quic::QuicTime{20});

    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    EXPECT_TRUE(result->acked_frames);
    EXPECT_EQ(space.largest_range, 11U);
    EXPECT_EQ(space.first_range, 0U);
    EXPECT_EQ(space.ack_range_count, 0U);
    EXPECT_EQ(space.pending_ack, 11U);
}

TEST(QuicAckHandlerTest, HandlesDescendingAckRangesWithSingleReverseScan) {
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    auto &space = ensure_space(connection, fiber::quic::QuicEncryptionLevel::Initial);

    for (std::uint64_t packet_number = 0; packet_number <= 6; ++packet_number) {
        fiber::quic::QuicSentPacket pkt{};
        pkt.packet_number = packet_number;
        pkt.packet_len = 100;
        pkt.send_time = fiber::quic::QuicTime{10 + static_cast<std::int64_t>(packet_number)};
        pkt.set_ack_eliciting(true);
        ASSERT_TRUE(space.sent_packets.push_back(pkt));
        fiber::quic::quic_congestion_on_packet_sent(connection.congestion(), pkt.packet_len, true, false);
    }
    // Model a long-lived packet number space so the interleaved unacknowledged
    // packets are not immediately declared lost by the packet threshold.
    space.next_packet_number = 100;

    constexpr std::uint8_t ranges[]{0, 0, 0, 0}; // ACK singleton packet ranges 4 and 2 after 6.
    fiber::quic::QuicInputFrame ack{};
    ack.type = fiber::quic::QuicFrameType::Ack;
    ack.level = fiber::quic::QuicEncryptionLevel::Initial;
    ack.u.ack.largest = 6;
    ack.u.ack.range_count = 2;
    ack.u.ack.first_range = 0;
    ack.data = {.data = ranges, .len = sizeof(ranges)};

    auto result = fiber::quic::quic_handle_ack_frame(connection, fiber::quic::QuicEncryptionLevel::Initial, ack,
                                                     fiber::quic::QuicTime{100});

    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    EXPECT_TRUE(result->acked_frames);
    EXPECT_EQ(connection.congestion().in_flight, 400U);

    constexpr std::array<std::uint64_t, 4> remaining{0, 1, 3, 5};
    std::array<std::uint64_t, 4> actual{};
    std::size_t idx = 0;
    space.sent_packets.for_each_live([&](const fiber::quic::QuicSentPacket &pkt) noexcept {
        ASSERT_LT(idx, actual.size());
        actual[idx++] = pkt.packet_number;
    });
    EXPECT_EQ(idx, remaining.size());
    EXPECT_EQ(actual, remaining);
    ASSERT_NE(space.sent_packets.back(), nullptr);
    EXPECT_EQ(space.sent_packets.back()->packet_number, 5U);
}

TEST(QuicAckHandlerTest, MissingAckEcnDisablesPathEcn) {
    fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
    options.role = fiber::quic::QuicConnectionRole::Server;
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), options);
    auto *path = connection.active_path();
    ASSERT_NE(path, nullptr);
    path->ecn_state = fiber::quic::QuicEcnState::Testing;
    path->ecn_validation_sent = 1;

    auto &space = connection.application_space();
    space.ecn_sent_counters.ect0 = 1;
    fiber::quic::QuicSentPacket pkt{};
    pkt.packet_number = 0;
    pkt.packet_len = 1200;
    pkt.send_time = fiber::quic::QuicTime{10};
    pkt.set_ack_eliciting(true);
    pkt.set_ecn(fiber::net::UdpEcn::Ect0);
    pkt.path_seqnum = path->seqnum;
    pkt.set_ecn_validation_probe(true);
    space.next_packet_number = 1;
    ASSERT_TRUE(space.sent_packets.push_back(pkt));
    fiber::quic::quic_congestion_on_packet_sent(connection.congestion(), 1200, true, false);

    fiber::quic::QuicInputFrame ack{};
    ack.type = fiber::quic::QuicFrameType::Ack;
    ack.level = fiber::quic::QuicEncryptionLevel::Application;
    ack.u.ack.largest = 0;
    ack.u.ack.first_range = 0;

    auto result = fiber::quic::quic_handle_ack_frame(connection, fiber::quic::QuicEncryptionLevel::Application, ack,
                                                     fiber::quic::QuicTime{90});

    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    EXPECT_EQ(path->ecn_state, fiber::quic::QuicEcnState::Failed);
}

TEST(QuicAckHandlerTest, AckEcnValidatesTestingPath) {
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    auto *path = connection.active_path();
    ASSERT_NE(path, nullptr);
    path->ecn_state = fiber::quic::QuicEcnState::Testing;
    path->ecn_validation_sent = 1;

    auto &space = connection.application_space();
    space.ecn_sent_counters.ect0 = 1;
    fiber::quic::QuicSentPacket pkt{};
    pkt.packet_number = 0;
    pkt.packet_len = 1200;
    pkt.send_time = fiber::quic::QuicTime{10};
    pkt.set_ack_eliciting(true);
    pkt.set_ecn(fiber::net::UdpEcn::Ect0);
    pkt.path_seqnum = path->seqnum;
    pkt.set_ecn_validation_probe(true);
    space.next_packet_number = 1;
    ASSERT_TRUE(space.sent_packets.push_back(pkt));
    fiber::quic::quic_congestion_on_packet_sent(connection.congestion(), 1200, true, false);

    fiber::quic::QuicInputFrame ack{};
    ack.type = fiber::quic::QuicFrameType::AckEcn;
    ack.level = fiber::quic::QuicEncryptionLevel::Application;
    ack.u.ack.largest = 0;
    ack.u.ack.first_range = 0;
    ack.u.ack.ect0 = 1;

    auto result = fiber::quic::quic_handle_ack_frame(connection, fiber::quic::QuicEncryptionLevel::Application, ack,
                                                     fiber::quic::QuicTime{90});

    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    EXPECT_EQ(path->ecn_state, fiber::quic::QuicEcnState::Capable);
    EXPECT_EQ(path->ecn_validation_acked, 1U);
    EXPECT_EQ(space.peer_ecn_counters.ect0, 1U);
}

TEST(QuicAckHandlerTest, AckEcnCeTriggersCongestionResponse) {
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    auto *path = connection.active_path();
    ASSERT_NE(path, nullptr);
    path->ecn_state = fiber::quic::QuicEcnState::Testing;
    path->ecn_validation_sent = 1;

    auto &space = connection.application_space();
    space.ecn_sent_counters.ect0 = 1;
    fiber::quic::QuicSentPacket pkt{};
    pkt.packet_number = 0;
    pkt.packet_len = 1200;
    pkt.send_time = fiber::quic::QuicTime{10};
    pkt.set_ack_eliciting(true);
    pkt.set_ecn(fiber::net::UdpEcn::Ect0);
    pkt.path_seqnum = path->seqnum;
    pkt.set_ecn_validation_probe(true);
    space.next_packet_number = 1;
    ASSERT_TRUE(space.sent_packets.push_back(pkt));
    fiber::quic::quic_congestion_on_packet_sent(connection.congestion(), 1200, true, false);

    fiber::quic::QuicInputFrame ack{};
    ack.type = fiber::quic::QuicFrameType::AckEcn;
    ack.level = fiber::quic::QuicEncryptionLevel::Application;
    ack.u.ack.largest = 0;
    ack.u.ack.first_range = 0;
    ack.u.ack.ce = 1;

    auto result = fiber::quic::quic_handle_ack_frame(connection, fiber::quic::QuicEncryptionLevel::Application, ack,
                                                     fiber::quic::QuicTime{90});

    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    EXPECT_EQ(path->ecn_state, fiber::quic::QuicEcnState::Capable);
    EXPECT_LT(connection.congestion().window, 13200U);
    EXPECT_EQ(connection.congestion().recovery_start, fiber::quic::QuicTime{90});
    EXPECT_EQ(space.peer_ecn_counters.ce, 1U);
}

TEST(QuicLossRecoveryTest, LostEcnValidationProbeDisablesPathEcn) {
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    auto *path = connection.active_path();
    ASSERT_NE(path, nullptr);
    path->ecn_state = fiber::quic::QuicEcnState::Testing;
    path->ecn_validation_sent = 1;

    auto &space = connection.application_space();
    fiber::quic::QuicSentPacket pkt{};
    pkt.packet_number = 0;
    pkt.packet_len = 1200;
    pkt.send_time = fiber::quic::QuicTime{0};
    pkt.set_ack_eliciting(true);
    pkt.set_ecn(fiber::net::UdpEcn::Ect0);
    pkt.path_seqnum = path->seqnum;
    pkt.set_ecn_validation_probe(true);
    space.next_packet_number = 4;
    space.largest_acked_packet_number = 3;
    ASSERT_TRUE(space.sent_packets.push_back(pkt));
    fiber::quic::quic_congestion_on_packet_sent(connection.congestion(), 1200, true, false);

    auto result = fiber::quic::quic_detect_lost(connection, fiber::quic::QuicTime{400}, nullptr);

    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    EXPECT_EQ(path->ecn_state, fiber::quic::QuicEcnState::Failed);
}

TEST(QuicLossRecoveryTest, AckedIntervalBeforeLostIntervalCanEstablishPersistentCongestion) {
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    prepare_persistent_congestion_loss(connection);

    detect_loss_with_ack_interval(connection, fiber::quic::QuicTime{10}, fiber::quic::QuicTime{20});

    EXPECT_EQ(connection.congestion().window, 2 * connection.congestion().mtu);
}

TEST(QuicLossRecoveryTest, AckedIntervalAfterLostIntervalCanEstablishPersistentCongestion) {
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    prepare_persistent_congestion_loss(connection);

    detect_loss_with_ack_interval(connection, fiber::quic::QuicTime{400}, fiber::quic::QuicTime{450});

    EXPECT_EQ(connection.congestion().window, 2 * connection.congestion().mtu);
}

TEST(QuicLossRecoveryTest, AckedPacketInsideLostIntervalPreventsPersistentCongestion) {
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    prepare_persistent_congestion_loss(connection);

    detect_loss_with_ack_interval(connection, fiber::quic::QuicTime{200}, fiber::quic::QuicTime{200});

    EXPECT_GT(connection.congestion().window, 2 * connection.congestion().mtu);
}

TEST(QuicLossRecoveryTest, SelectsPtoTimerFromLatestSentPacket) {
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    auto &space = ensure_space(connection, fiber::quic::QuicEncryptionLevel::Initial);

    fiber::quic::QuicSentPacket pkt{};
    pkt.packet_number = 0;
    pkt.send_time = fiber::quic::QuicTime{10};
    pkt.set_ack_eliciting(true);
    space.next_packet_number = 1;
    ASSERT_TRUE(space.sent_packets.push_back(pkt));

    const auto timer = fiber::quic::quic_loss_detection_timer(connection, fiber::quic::QuicTime{10}, 0);

    EXPECT_EQ(timer.mode, fiber::quic::QuicLossTimerMode::Pto);
    EXPECT_EQ(timer.delay, fiber::quic::QuicTime{997});
}

TEST(QuicLossRecoveryTest, LossTimerTakesPriorityOverPto) {
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    auto &space = ensure_space(connection, fiber::quic::QuicEncryptionLevel::Initial);

    fiber::quic::QuicSentPacket pkt{};
    pkt.packet_number = 0;
    pkt.send_time = fiber::quic::QuicTime{10};
    pkt.set_ack_eliciting(true);
    space.next_packet_number = 4;
    space.largest_acked_packet_number = 3;
    ASSERT_TRUE(space.sent_packets.push_back(pkt));

    const auto timer = fiber::quic::quic_loss_detection_timer(connection, fiber::quic::QuicTime{10}, 0);

    EXPECT_EQ(timer.mode, fiber::quic::QuicLossTimerMode::Lost);
    EXPECT_EQ(timer.delay, fiber::quic::QuicTime{0});
}

TEST(QuicLossRecoveryTest, PtoQueuesTwoCongestionIgnoringPingProbes) {
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    auto &space = ensure_space(connection, fiber::quic::QuicEncryptionLevel::Initial);

    fiber::quic::QuicSentPacket sent{};
    sent.packet_number = 0;
    sent.send_time = fiber::quic::QuicTime{0};
    sent.set_ack_eliciting(true);
    space.next_packet_number = 1;
    ASSERT_TRUE(space.sent_packets.push_back(sent));

    fiber::quic::QuicOutputFrame *normal = space.alloc_frame();
    ASSERT_NE(normal, nullptr);
    normal->type = fiber::quic::QuicFrameType::MaxData;
    normal->u.max_data.max_data = 1024;
    space.pending_frames.push_back(*normal);

    auto queued = fiber::quic::quic_queue_pto_probe_frames(connection, fiber::quic::QuicTime{997}, 0);

    ASSERT_TRUE(queued.has_value()) << static_cast<int>(queued.error());
    EXPECT_TRUE(*queued);

    std::size_t count = 0;
    std::size_t ping_count = 0;
    for (fiber::quic::QuicOutputFrame *frame = space.pending_frames.front(); frame != nullptr;
         frame = space.pending_frames.next_of(*frame)) {
        if (count < 2) {
            EXPECT_EQ(frame->type, fiber::quic::QuicFrameType::Ping);
            EXPECT_TRUE(frame->ignore_congestion);
            EXPECT_TRUE(frame->pto_probe);
            ++ping_count;
        }
        ++count;
    }
    EXPECT_EQ(ping_count, 2U);
    EXPECT_EQ(count, 3U);
}

TEST(QuicLossRecoveryTest, HandshakePtoRequeueReleasesInFlightBytes) {
    // A handshake-crypto PTO requeue retires the original packet from
    // sent_packets and requeues its CRYPTO frame for retransmission under a new
    // packet number; an ACK for the old number then finds nothing left to erase,
    // so the original's bytes must leave in_flight at retirement time.
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    auto &space = ensure_space(connection, fiber::quic::QuicEncryptionLevel::Initial);

    fiber::quic::QuicOutputFrame *crypto = space.alloc_frame();
    ASSERT_NE(crypto, nullptr);
    crypto->type = fiber::quic::QuicFrameType::Crypto;
    fiber::quic::QuicSentPacket pkt{};
    pkt.packet_number = 0;
    pkt.packet_len = 1200;
    pkt.send_time = fiber::quic::QuicTime{0};
    pkt.set_ack_eliciting(true);
    pkt.sidecar.push_back(*crypto);
    space.next_packet_number = 1;
    ASSERT_TRUE(space.sent_packets.push_back(pkt));
    fiber::quic::quic_congestion_on_packet_sent(connection.congestion(), 1200, true, false);
    ASSERT_EQ(connection.congestion().in_flight, 1200U);

    // PTO expired at the un-backed-off deadline (997 ms with the default
    // RTT state), Initial level, the CRYPTO frame unacknowledged: the
    // requeue branch runs and requeues the frame for retransmission.
    auto queued = fiber::quic::quic_queue_pto_probe_frames(connection, fiber::quic::QuicTime{997}, 0);

    ASSERT_TRUE(queued.has_value()) << static_cast<int>(queued.error());
    EXPECT_TRUE(*queued);
    EXPECT_TRUE(space.sent_packets.empty());
    // The requeued frame is uncommitted, so nothing is charged for it yet.
    EXPECT_EQ(connection.congestion().in_flight, 0U);
}

namespace {

// One unacknowledged Initial packet sent at t=0: the PTO arm of the loss
// detection timer. With the default (sampled-never) RTT state the base PTO
// duration is 333 + 4*166 = 997 ms (quic_pto).
void arm_initial_pto(fiber::quic::QuicConnection &connection) {
    auto &space = ensure_space(connection, fiber::quic::QuicEncryptionLevel::Initial);

    fiber::quic::QuicSentPacket pkt{};
    pkt.packet_number = 0;
    pkt.send_time = fiber::quic::QuicTime{0};
    pkt.set_ack_eliciting(true);
    space.next_packet_number = 1;
    ASSERT_TRUE(space.sent_packets.push_back(pkt));
}

} // namespace

TEST(QuicLossRecoveryTest, PtoDelayDoublesWithEachBackoffRound) {
    // RFC 9002 6.2.1: each consecutive PTO doubles the timer. send_time = 0
    // and now = 0 expose the raw backed-off duration as the timer delay.
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    arm_initial_pto(connection);

    for (std::uint32_t count = 0; count <= 3; ++count) {
        const auto timer = fiber::quic::quic_loss_detection_timer(connection, fiber::quic::QuicTime{0}, count);
        EXPECT_EQ(timer.mode, fiber::quic::QuicLossTimerMode::Pto) << "pto_count " << count;
        EXPECT_EQ(timer.delay, fiber::quic::QuicTime{997LL << count}) << "pto_count " << count;
    }

    // Doubling caps at 24h to prevent signed-overflow UB when added to non-zero
    // timestamps or steady_clock::now(). 997 * 2^16 = 65,339,392 ms < 86,400,000 ms;
    // every round from 17 onward clamps at 24h.
    constexpr auto kMaxBackoff = std::chrono::duration_cast<fiber::quic::QuicTime>(std::chrono::hours{24});
    const auto last_exact = fiber::quic::quic_loss_detection_timer(connection, fiber::quic::QuicTime{0}, 16);
    EXPECT_EQ(last_exact.mode, fiber::quic::QuicLossTimerMode::Pto);
    EXPECT_EQ(last_exact.delay, fiber::quic::QuicTime{997LL << 16});
    for (const std::uint32_t count: {17U, 53U, 54U, 100U, 1000U}) {
        const auto clamped = fiber::quic::quic_loss_detection_timer(connection, fiber::quic::QuicTime{0}, count);
        EXPECT_EQ(clamped.mode, fiber::quic::QuicLossTimerMode::Pto) << "pto_count " << count;
        EXPECT_EQ(clamped.delay, kMaxBackoff) << "pto_count " << count;
    }

    // With a realistic non-zero send_time and now, high pto_count must stay
    // capped at 24h rather than overflowing anchor + backoff to a 0 ms spin.
    auto &space = ensure_space(connection, fiber::quic::QuicEncryptionLevel::Initial);
    fiber::quic::QuicSentPacket discarded{};
    while (space.sent_packets.pop_front(discarded)) {
    }
    fiber::quic::QuicSentPacket later{};
    later.packet_number = 1;
    later.send_time = fiber::quic::QuicTime{1000000000LL};
    later.set_ack_eliciting(true);
    space.next_packet_number = 2;
    ASSERT_TRUE(space.sent_packets.push_back(later));

    const auto nonzero_clamped =
            fiber::quic::quic_loss_detection_timer(connection, fiber::quic::QuicTime{1000000000LL}, 100U);
    EXPECT_EQ(nonzero_clamped.mode, fiber::quic::QuicLossTimerMode::Pto);
    EXPECT_EQ(nonzero_clamped.delay, kMaxBackoff);
}

TEST(QuicLossRecoveryTest, PtoProbesWaitForBackedOffDeadline) {
    // The probe path and the timer must agree on the backed-off deadline: one
    // round of backoff moves it from 997 to 2*997 ms, and no probe frames may
    // be queued a millisecond early (audit #2 regression domain).
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    arm_initial_pto(connection);
    auto &space = ensure_space(connection, fiber::quic::QuicEncryptionLevel::Initial);

    auto early = fiber::quic::quic_queue_pto_probe_frames(connection, fiber::quic::QuicTime{1993}, 1);
    ASSERT_TRUE(early.has_value()) << static_cast<int>(early.error());
    EXPECT_FALSE(*early);
    EXPECT_TRUE(space.pending_frames.empty());
    EXPECT_EQ(fiber::quic::quic_loss_detection_timer(connection, fiber::quic::QuicTime{1993}, 1).delay,
              fiber::quic::QuicTime{1});

    auto at_deadline = fiber::quic::quic_queue_pto_probe_frames(connection, fiber::quic::QuicTime{1994}, 1);
    ASSERT_TRUE(at_deadline.has_value()) << static_cast<int>(at_deadline.error());
    EXPECT_TRUE(*at_deadline);

    std::size_t probes = 0;
    for (const fiber::quic::QuicOutputFrame *frame = space.pending_frames.front(); frame != nullptr;
         frame = space.pending_frames.next_of(*frame)) {
        EXPECT_EQ(frame->type, fiber::quic::QuicFrameType::Ping);
        EXPECT_TRUE(frame->ignore_congestion);
        EXPECT_TRUE(frame->pto_probe);
        ++probes;
    }
    EXPECT_EQ(probes, 2U);
}

TEST(QuicLossRecoveryTest, PtoRetransmitsUnackedHandshakeCryptoAsTheProbe) {
    // RFC 9002 §6.2.2: a handshake PTO probe SHOULD carry retransmitted
    // CRYPTO. QIR longrtt: the first ClientHello sat unacknowledged for a
    // full long-RTT while the probes carried only PINGs, so the server's
    // retransmission bookkeeping saw one ClientHello ever and the test
    // failed. The requeue reuses the loss-detection mechanics: pop, clear
    // the packet stamps, requeue as a congestion-exempt probe.
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    auto &space = ensure_space(connection, fiber::quic::QuicEncryptionLevel::Initial);

    fiber::quic::QuicOutputFrame *hello = space.alloc_frame();
    ASSERT_NE(hello, nullptr);
    hello->type = fiber::quic::QuicFrameType::Crypto;
    hello->u.crypto.offset = 0;
    fiber::quic::QuicSentPacket pkt{};
    pkt.packet_number = 0;
    pkt.send_time = fiber::quic::QuicTime{0};
    pkt.packet_len = 1200;
    pkt.set_ack_eliciting(true);
    pkt.sidecar.push_back(*hello);
    space.next_packet_number = 1;
    ASSERT_TRUE(space.sent_packets.push_back(pkt));
    // Packets tracked in sent_packets carry their in-flight charge (the commit
    // path always pairs the two); the requeue releases it on retirement.
    fiber::quic::quic_congestion_on_packet_sent(connection.congestion(), 1200, true, false);

    auto queued = fiber::quic::quic_queue_pto_probe_frames(connection, fiber::quic::QuicTime{997}, 0);

    ASSERT_TRUE(queued.has_value()) << static_cast<int>(queued.error());
    EXPECT_TRUE(*queued);

    EXPECT_TRUE(space.sent_packets.empty());
    fiber::quic::QuicOutputFrame *probe = space.pending_frames.front();
    ASSERT_NE(probe, nullptr);
    EXPECT_EQ(probe->type, fiber::quic::QuicFrameType::Crypto);
    EXPECT_EQ(probe->u.crypto.offset, 0U);
    EXPECT_TRUE(probe->ignore_congestion);
    EXPECT_TRUE(probe->pto_probe);
    // The retransmitted CRYPTO is the probe: no bare PING stacks on top.
    EXPECT_EQ(space.pending_frames.next_of(*probe), nullptr);
}

namespace {

// A client mid-handshake with Handshake write keys installed: the
// anti-deadlock empty-space PTO needs both the role and key readiness.
void install_client_handshake_write_keys(fiber::quic::QuicConnection &connection) {
    constexpr std::array<std::uint8_t, 32> secret{};
    auto installed = connection.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Handshake, true,
                                                          fiber::quic::QuicCryptoSuite::Aes128GcmSha256, secret.data(),
                                                          secret.size());
    EXPECT_TRUE(installed.has_value());
}

fiber::quic::QuicConnection::Options client_options() {
    auto options = fiber::test::quic_options();
    options.role = fiber::quic::QuicConnectionRole::Client;
    return options;
}

} // namespace

TEST(QuicLossRecoveryTest, EmptyClientHandshakeSpaceArmsAntiDeadlockPto) {
    // QIR amplificationlimit: the client's Finished was blocked on an
    // incomplete server flight, the Handshake sent-queue was empty, and the
    // loss timer skipped empty spaces — so the client went silent forever
    // and the amplification-limited server had no received bytes to grow
    // its 3x budget. RFC 9002 §6.2.2.1 keeps the PTO armed with nothing in
    // flight; the arm restarts from the current time.
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), client_options());
    install_client_handshake_write_keys(connection);
    auto &handshake = ensure_space(connection, fiber::quic::QuicEncryptionLevel::Handshake);

    const auto timer = fiber::quic::quic_loss_detection_timer(connection, fiber::quic::QuicTime{100}, 0);
    EXPECT_EQ(timer.mode, fiber::quic::QuicLossTimerMode::Pto);
    EXPECT_EQ(timer.delay, fiber::quic::QuicTime{997});

    // The queueing half follows the timer firing — Appendix A.9 sends the
    // anti-deadlock probe unconditionally on the timeout, so the queue does
    // not recompute a deadline. Two PING probes land in the empty Handshake
    // space without waiting for a recorded receive in it (the client's only
    // way to feed the server's amplification budget).
    auto queued = fiber::quic::quic_queue_pto_probe_frames(connection, fiber::quic::QuicTime{1096}, 0);
    ASSERT_TRUE(queued.has_value()) << static_cast<int>(queued.error());
    EXPECT_TRUE(*queued);

    std::size_t probes = 0;
    for (const fiber::quic::QuicOutputFrame *frame = handshake.pending_frames.front(); frame != nullptr;
         frame = handshake.pending_frames.next_of(*frame)) {
        EXPECT_EQ(frame->type, fiber::quic::QuicFrameType::Ping);
        EXPECT_TRUE(frame->ignore_congestion);
        EXPECT_TRUE(frame->pto_probe);
        ++probes;
    }
    EXPECT_EQ(probes, 2U);
}

TEST(QuicLossRecoveryTest, AntiDeadlockProbesInitialSpaceWhileServerHelloMissing) {
    // QIR handshakeloss/corruption vs quiche and quic-go: the server's flight
    // is split by loss — an ACK-only Initial packet arrives and acknowledges
    // the last requeued ClientHello, while the ServerHello itself (and every
    // Handshake-space packet, undecodable without its keys) is lost or
    // corrupted. Nothing is in flight anywhere, no Handshake keys exist, and
    // no packet was ever recorded in the Handshake space, so the former arm
    // conditions all failed: the timer disarmed and the client waited out
    // the server's backed-off retransmissions for the whole connect budget.
    // RFC 9002 §6.2.2.1 keeps the PTO armed in that state too, probing the
    // Initial space with padded datagrams until Handshake keys arrive.
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), client_options());
    auto &initial = ensure_space(connection, fiber::quic::QuicEncryptionLevel::Initial);
    auto &handshake = ensure_space(connection, fiber::quic::QuicEncryptionLevel::Handshake);
    initial.largest_acked_packet_number = 3;

    const auto timer = fiber::quic::quic_loss_detection_timer(connection, fiber::quic::QuicTime{100}, 0);
    EXPECT_EQ(timer.mode, fiber::quic::QuicLossTimerMode::Pto);
    EXPECT_EQ(timer.delay, fiber::quic::QuicTime{997});

    auto queued = fiber::quic::quic_queue_pto_probe_frames(connection, fiber::quic::QuicTime{100}, 0);
    ASSERT_TRUE(queued.has_value()) << static_cast<int>(queued.error());
    EXPECT_TRUE(*queued);

    // Probes land in the Initial space — the only one with keys installed.
    std::size_t probes = 0;
    for (const fiber::quic::QuicOutputFrame *frame = initial.pending_frames.front(); frame != nullptr;
         frame = initial.pending_frames.next_of(*frame)) {
        EXPECT_EQ(frame->type, fiber::quic::QuicFrameType::Ping);
        EXPECT_TRUE(frame->ignore_congestion);
        EXPECT_TRUE(frame->pto_probe);
        ++probes;
    }
    EXPECT_EQ(probes, 2U);
    EXPECT_TRUE(handshake.pending_frames.empty());

    // Once the ServerHello is processed the probe level moves to the
    // Handshake space; the arm keeps the same cadence.
    install_client_handshake_write_keys(connection);
    const auto moved = fiber::quic::quic_loss_detection_timer(connection, fiber::quic::QuicTime{1000}, 0);
    EXPECT_EQ(moved.mode, fiber::quic::QuicLossTimerMode::Pto);
    EXPECT_EQ(moved.delay, fiber::quic::QuicTime{997});

    auto queued_hs = fiber::quic::quic_queue_pto_probe_frames(connection, fiber::quic::QuicTime{1000}, 0);
    ASSERT_TRUE(queued_hs.has_value()) << static_cast<int>(queued_hs.error());
    EXPECT_TRUE(*queued_hs);

    probes = 0;
    for (const fiber::quic::QuicOutputFrame *frame = handshake.pending_frames.front(); frame != nullptr;
         frame = handshake.pending_frames.next_of(*frame)) {
        EXPECT_EQ(frame->type, fiber::quic::QuicFrameType::Ping);
        EXPECT_TRUE(frame->pto_probe);
        ++probes;
    }
    EXPECT_EQ(probes, 2U);
}

TEST(QuicLossRecoveryTest, ClientHandshakePtoBacksOffUpToCap) {
    // Clients in Initial/Handshake keep RFC 9002 §6.2.1 exponential backoff
    // (avoiding a low-RTT packet storm when a peer stalls mid-handshake) while
    // capping the per-round delay at max(base, 1000 ms) so dormant servers in
    // lossy handshakes (QIR L1/C1) still receive ~1 probe/s.
    fiber::quic::QuicConnection client(fiber::test::quic_endpoint(), client_options());
    arm_initial_pto(client);

    // Unsampled RTT (997 ms base): round 0 uses base, later rounds clamp to 1000 ms.
    EXPECT_EQ(fiber::quic::quic_loss_detection_timer(client, fiber::quic::QuicTime{0}, 0).delay,
              fiber::quic::QuicTime{997});
    for (const std::uint32_t count: {1U, 2U, 3U, 53U, 100U, 1000U}) {
        const auto timer = fiber::quic::quic_loss_detection_timer(client, fiber::quic::QuicTime{0}, count);
        EXPECT_EQ(timer.mode, fiber::quic::QuicLossTimerMode::Pto) << "pto_count " << count;
        EXPECT_EQ(timer.delay, fiber::quic::QuicTime{1000}) << "pto_count " << count;
    }

    // The queueing half agrees on the capped deadline: a millisecond early
    // nothing is queued, at the deadline the probes go out.
    auto early = fiber::quic::quic_queue_pto_probe_frames(client, fiber::quic::QuicTime{999}, 5);
    ASSERT_TRUE(early.has_value()) << static_cast<int>(early.error());
    EXPECT_FALSE(*early);

    auto at_deadline = fiber::quic::quic_queue_pto_probe_frames(client, fiber::quic::QuicTime{1000}, 5);
    ASSERT_TRUE(at_deadline.has_value()) << static_cast<int>(at_deadline.error());
    EXPECT_TRUE(*at_deadline);

    // Low RTT sample (1 ms avg, 0 ms var -> 2 ms base): real exponential
    // doubling until the 1000 ms cap instead of hammering at 2 ms.
    fiber::quic::QuicConnection low_rtt_client(fiber::test::quic_endpoint(), client_options());
    arm_initial_pto(low_rtt_client);
    low_rtt_client.rtt().latest_rtt = fiber::quic::QuicTime{1};
    low_rtt_client.rtt().avg_rtt = fiber::quic::QuicTime{1};
    low_rtt_client.rtt().min_rtt = fiber::quic::QuicTime{1};
    low_rtt_client.rtt().rttvar = fiber::quic::QuicTime{0};
    low_rtt_client.rtt().first_rtt = fiber::quic::QuicTime{1};

    constexpr std::array expected_low_rtt{2, 4, 8, 16, 32, 64, 128, 256, 512, 1000, 1000};
    for (std::uint32_t count = 0; count < expected_low_rtt.size(); ++count) {
        const auto timer = fiber::quic::quic_loss_detection_timer(low_rtt_client, fiber::quic::QuicTime{0}, count);
        EXPECT_EQ(timer.mode, fiber::quic::QuicLossTimerMode::Pto) << "pto_count " << count;
        EXPECT_EQ(timer.delay, fiber::quic::QuicTime{expected_low_rtt[count]}) << "pto_count " << count;
    }

    // High RTT sample (base > 1000 ms): cap yields to base so probes never
    // fire faster than one un-backed-off PTO.
    fiber::quic::QuicConnection high_rtt_client(fiber::test::quic_endpoint(), client_options());
    arm_initial_pto(high_rtt_client);
    high_rtt_client.rtt().latest_rtt = fiber::quic::QuicTime{1500};
    high_rtt_client.rtt().avg_rtt = fiber::quic::QuicTime{1500};
    high_rtt_client.rtt().min_rtt = fiber::quic::QuicTime{1500};
    high_rtt_client.rtt().rttvar = fiber::quic::QuicTime{0};
    high_rtt_client.rtt().first_rtt = fiber::quic::QuicTime{1};
    for (const std::uint32_t count: {0U, 1U, 5U}) {
        EXPECT_EQ(fiber::quic::quic_loss_detection_timer(high_rtt_client, fiber::quic::QuicTime{0}, count).delay,
                  fiber::quic::QuicTime{1501})
                << "pto_count " << count;
    }

    // A server on the same shape and a client in the Application space keep
    // uncapped exponential doubling.
    fiber::quic::QuicConnection server(fiber::test::quic_endpoint(), fiber::test::quic_options());
    arm_initial_pto(server);
    EXPECT_EQ(fiber::quic::quic_loss_detection_timer(server, fiber::quic::QuicTime{0}, 2).delay,
              fiber::quic::QuicTime{997LL << 2});

    fiber::quic::QuicConnection app_client(fiber::test::quic_endpoint(), client_options());
    app_client.confirm_handshake();
    auto &app = app_client.application_space();
    fiber::quic::QuicSentPacket ping{};
    ping.packet_number = 0;
    ping.packet_len = 64;
    ping.send_time = fiber::quic::QuicTime{0};
    ping.set_ack_eliciting(true);
    app.next_packet_number = 1;
    ASSERT_TRUE(app.sent_packets.push_back(ping));
    const std::int64_t expected_app_pto = 997LL + app_client.peer_transport().params.max_ack_delay.count();
    EXPECT_EQ(fiber::quic::quic_loss_detection_timer(app_client, fiber::quic::QuicTime{0}, 2).delay,
              fiber::quic::QuicTime{expected_app_pto << 2});
}

TEST(QuicLossRecoveryTest, AntiDeadlockPtoRespectsMinimumFloorAtLowRtt) {
    // Even if a stalled peer keeps ACKing anti-deadlock PINGs (resetting
    // pto_count to 0 every RTT), the quiescent anti-deadlock path floors its
    // base PTO at 200 ms and backs off up to the 1000 ms cap when silent.
    fiber::quic::QuicConnection client(fiber::test::quic_endpoint(), client_options());
    client.rtt().latest_rtt = fiber::quic::QuicTime{1};
    client.rtt().avg_rtt = fiber::quic::QuicTime{1};
    client.rtt().min_rtt = fiber::quic::QuicTime{1};
    client.rtt().rttvar = fiber::quic::QuicTime{0};
    client.rtt().first_rtt = fiber::quic::QuicTime{1};

    constexpr std::array expected{200, 400, 800, 1000, 1000};
    for (std::uint32_t count = 0; count < expected.size(); ++count) {
        const auto timer = fiber::quic::quic_loss_detection_timer(client, fiber::quic::QuicTime{5000}, count);
        ASSERT_EQ(timer.mode, fiber::quic::QuicLossTimerMode::Pto) << "pto_count " << count;
        EXPECT_EQ(timer.delay, fiber::quic::QuicTime{expected[count]}) << "pto_count " << count;
    }
}

TEST(QuicLossRecoveryTest, AntiDeadlockPtoProbeEventReArmsAFullPtoLater) {
    // QIR handshakeloss/corruption (L1/C1) OOM wedge: the client's Finished
    // and request were both dropped, the server went dormant, and the
    // anti-deadlock PTO — anchored at a largest_received_time frozen in the
    // past — re-armed at delay 0. run_due_timers walks every due entry
    // against the batch's frozen now, so the timer re-fired in the same
    // batch forever: the event loop starved (nothing sent or received, no
    // timeout ever fired) while each pass allocated two more PING probes
    // and the frame pool grew until the OOM killer took the process. The
    // probe event must stamp the space: every PTO arm folds the stamp into
    // its anchor, so the next probe lands a full PTO out even while its
    // other anchors are frozen, and a stalled datagram path caps the
    // pending probes at one batch instead of stacking PINGs.
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), client_options());
    install_client_handshake_write_keys(connection);
    auto &handshake = ensure_space(connection, fiber::quic::QuicEncryptionLevel::Handshake);
    handshake.largest_received_time = fiber::quic::QuicTime{100};

    // Deadline round: two PING probes queue, exactly as before.
    auto at_deadline = fiber::quic::quic_queue_pto_probe_frames(connection, fiber::quic::QuicTime{1097}, 1);
    ASSERT_TRUE(at_deadline.has_value()) << static_cast<int>(at_deadline.error());
    EXPECT_TRUE(*at_deadline);

    // The re-arm after the probe event is the capped handshake PTO out, not delay 0.
    const auto rearmed = fiber::quic::quic_loss_detection_timer(connection, fiber::quic::QuicTime{1097}, 1);
    ASSERT_EQ(rearmed.mode, fiber::quic::QuicLossTimerMode::Pto);
    EXPECT_EQ(rearmed.delay, fiber::quic::QuicTime{1000});

    // A datagram path stalled from here on: every deadline round is
    // satisfied by the probes already sitting in pending_frames, so nothing
    // stacks and every re-arm stays a full capped PTO out.
    fiber::quic::QuicTime now{1097};
    for (int round = 0; round < 5; ++round) {
        now += fiber::quic::QuicTime{1000};
        auto queued = fiber::quic::quic_queue_pto_probe_frames(connection, now, 1);
        ASSERT_TRUE(queued.has_value()) << static_cast<int>(queued.error()) << "round " << round;
        EXPECT_TRUE(*queued) << "round " << round;
        const auto timer = fiber::quic::quic_loss_detection_timer(connection, now, 1);
        ASSERT_EQ(timer.mode, fiber::quic::QuicLossTimerMode::Pto) << "round " << round;
        EXPECT_EQ(timer.delay, fiber::quic::QuicTime{1000}) << "round " << round;
    }

    std::size_t probes = 0;
    for (const fiber::quic::QuicOutputFrame *frame = handshake.pending_frames.front(); frame != nullptr;
         frame = handshake.pending_frames.next_of(*frame)) {
        EXPECT_EQ(frame->type, fiber::quic::QuicFrameType::Ping);
        EXPECT_TRUE(frame->pto_probe);
        ++probes;
    }
    EXPECT_EQ(probes, 2U);
}

TEST(QuicLossRecoveryTest, RequeuedHandshakeCryptoAdvancesTheNextArm) {
    // The same wedge one step earlier: the first PTO after a lost Finished
    // requeues the CRYPTO as the probe and empties the Handshake sent-queue,
    // after which the anti-deadlock arm anchors at the last received packet
    // — frozen once the server goes dormant. The requeue must stamp the
    // space so the next arm lands a full PTO out, and the pending CRYPTO
    // probe must satisfy later rounds so PINGs do not stack behind it.
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), client_options());
    install_client_handshake_write_keys(connection);
    auto &handshake = ensure_space(connection, fiber::quic::QuicEncryptionLevel::Handshake);
    handshake.largest_received_time = fiber::quic::QuicTime{100};

    fiber::quic::QuicOutputFrame *fin = handshake.alloc_frame();
    ASSERT_NE(fin, nullptr);
    fin->type = fiber::quic::QuicFrameType::Crypto;
    fin->u.crypto.offset = 0;
    fiber::quic::QuicSentPacket fin_pkt{};
    fin_pkt.packet_number = 0;
    fin_pkt.send_time = fiber::quic::QuicTime{101};
    fin_pkt.packet_len = 221;
    fin_pkt.set_ack_eliciting(true);
    fin_pkt.sidecar.push_back(*fin);
    handshake.next_packet_number = 1;
    ASSERT_TRUE(handshake.sent_packets.push_back(fin_pkt));
    // Packets tracked in sent_packets carry their in-flight charge; the
    // requeue releases it on retirement.
    fiber::quic::quic_congestion_on_packet_sent(connection.congestion(), 221, true, false);

    auto queued = fiber::quic::quic_queue_pto_probe_frames(connection, fiber::quic::QuicTime{1101}, 1);
    ASSERT_TRUE(queued.has_value()) << static_cast<int>(queued.error());
    EXPECT_TRUE(*queued);
    EXPECT_TRUE(handshake.sent_packets.empty());
    ASSERT_NE(handshake.pending_frames.front(), nullptr);
    EXPECT_EQ(handshake.pending_frames.front()->type, fiber::quic::QuicFrameType::Crypto);

    // The re-arm lands a full capped PTO past the requeue, not at delay 0.
    const auto rearmed = fiber::quic::quic_loss_detection_timer(connection, fiber::quic::QuicTime{1101}, 1);
    ASSERT_EQ(rearmed.mode, fiber::quic::QuicLossTimerMode::Pto);
    EXPECT_EQ(rearmed.delay, fiber::quic::QuicTime{1000});

    // Stalled rounds after the requeue: the pending CRYPTO probe satisfies
    // each deadline, so no PINGs stack behind it.
    fiber::quic::QuicTime now{1101};
    for (int round = 0; round < 3; ++round) {
        now += fiber::quic::QuicTime{1000};
        auto stalled = fiber::quic::quic_queue_pto_probe_frames(connection, now, 1);
        ASSERT_TRUE(stalled.has_value()) << static_cast<int>(stalled.error()) << "round " << round;
        EXPECT_TRUE(*stalled) << "round " << round;
    }

    std::size_t frames = 0;
    for (const fiber::quic::QuicOutputFrame *frame = handshake.pending_frames.front(); frame != nullptr;
         frame = handshake.pending_frames.next_of(*frame)) {
        ++frames;
    }
    EXPECT_EQ(frames, 1U);
}

TEST(QuicLossRecoveryTest, EmptyHandshakeSpaceAntiDeadlockPtoRequiresClientAndUnconfirmed) {
    // The two gates of the RFC 9002 §6.2.2.1 arm that remain hard: only a
    // client (a server always has its own flight in progress or times out at
    // the handshake timeout) and only before handshake confirmation. Key
    // readiness and a recorded receive in the Handshake space no longer gate
    // the arm — they select the probe level
    // (AntiDeadlockProbesInitialSpaceWhileServerHelloMissing): a server gone
    // dormant after its flight was lost or corrupted cannot be waited out
    // passively.
    fiber::quic::QuicConnection server(fiber::test::quic_endpoint(), fiber::test::quic_options());
    ensure_space(server, fiber::quic::QuicEncryptionLevel::Handshake).largest_received_time =
            fiber::quic::QuicTime{100};
    const auto server_timer = fiber::quic::quic_loss_detection_timer(server, fiber::quic::QuicTime{5000}, 0);
    EXPECT_EQ(server_timer.mode, fiber::quic::QuicLossTimerMode::None);

    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), client_options());
    install_client_handshake_write_keys(connection);
    connection.confirm_handshake();
    const auto confirmed = fiber::quic::quic_loss_detection_timer(connection, fiber::quic::QuicTime{5000}, 0);
    EXPECT_EQ(confirmed.mode, fiber::quic::QuicLossTimerMode::None);
}

TEST(QuicLossRecoveryTest, ApplicationPtoIsGatedUntilHandshakeConfirmed) {
    // RFC 9002 §6.2.1 & Appendix A.8: Application Data PTO must not be armed
    // or queued before handshake confirmation.
    fiber::quic::QuicConnection server(fiber::test::quic_endpoint(), fiber::test::quic_options());
    auto &app = server.application_space();
    fiber::quic::QuicSentPacket pkt{};
    pkt.packet_number = 0;
    pkt.packet_len = 1200;
    pkt.send_time = fiber::quic::QuicTime{0};
    pkt.set_ack_eliciting(true);
    app.next_packet_number = 1;
    ASSERT_TRUE(app.sent_packets.push_back(pkt));

    // Before handshake confirmation: neither timer nor probe queueing fires for Application space.
    const auto before_confirm = fiber::quic::quic_loss_detection_timer(server, fiber::quic::QuicTime{0}, 0);
    EXPECT_EQ(before_confirm.mode, fiber::quic::QuicLossTimerMode::None);

    auto queued_before = fiber::quic::quic_queue_pto_probe_frames(server, fiber::quic::QuicTime{5000}, 0);
    ASSERT_TRUE(queued_before.has_value());
    EXPECT_FALSE(*queued_before);
    EXPECT_TRUE(app.pending_frames.empty());

    // Once handshake is confirmed, Application PTO arms (with max_ack_delay) and queues probes.
    server.confirm_handshake();
    const auto after_confirm = fiber::quic::quic_loss_detection_timer(server, fiber::quic::QuicTime{0}, 0);
    EXPECT_EQ(after_confirm.mode, fiber::quic::QuicLossTimerMode::Pto);
    EXPECT_EQ(after_confirm.delay, fiber::quic::QuicTime{997} + server.peer_transport().params.max_ack_delay);

    auto queued_after = fiber::quic::quic_queue_pto_probe_frames(server, fiber::quic::QuicTime{5000}, 0);
    ASSERT_TRUE(queued_after.has_value());
    EXPECT_TRUE(*queued_after);
    EXPECT_FALSE(app.pending_frames.empty());
}

TEST(QuicLossRecoveryTest, DetectLostRecomputesPacketThresholdAsFrontAdvances) {
    // With next_pn = 14, largest_acked = 10, unacked packets at PN 0 and PN 4:
    // - For PN 0: packet_threshold = (14 - 0) / 2 = 7, gap = 10 - 0 = 10 >= 7 -> lost.
    // - For PN 4: if threshold stayed stale at 7, gap = 10 - 4 = 6 < 7 would be missed;
    //   recomputing inside the loop gives (14 - 4) / 2 = 5, gap = 6 >= 5 -> lost in same pass!
    fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), fiber::test::quic_options());
    auto &space = connection.application_space();
    for (const std::uint64_t pn: {0ULL, 4ULL}) {
        fiber::quic::QuicSentPacket pkt{};
        pkt.packet_number = pn;
        pkt.packet_len = 1200;
        pkt.send_time = fiber::quic::QuicTime{100};
        pkt.set_ack_eliciting(true);
        ASSERT_TRUE(space.sent_packets.push_back(pkt));
        fiber::quic::quic_congestion_on_packet_sent(connection.congestion(), 1200, true, false);
    }
    space.next_packet_number = 14;
    space.largest_acked_packet_number = 10;

    auto lost = fiber::quic::quic_detect_lost(connection, fiber::quic::QuicTime{100}, nullptr);
    ASSERT_TRUE(lost.has_value()) << static_cast<int>(lost.error());
    EXPECT_TRUE(space.sent_packets.empty());
    EXPECT_EQ(connection.congestion().in_flight, 0U);
}
