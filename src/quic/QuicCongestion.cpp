#include <fiber/quic/QuicCongestion.h>

#include <algorithm>
#include <bit>
#include <cstdlib>
#include <utility>

#include <fiber/common/Assert.h>

namespace fiber::quic {

namespace {

using Uint128 = unsigned __int128;

inline constexpr std::int64_t kMaxUsSafeMs = std::numeric_limits<std::int64_t>::max() / 16000;

[[nodiscard]] std::size_t initial_window() noexcept {
    return std::min<std::size_t>(10 * kQuicCongestionMinInitialSize,
                                 std::max<std::size_t>(2 * kQuicCongestionMinInitialSize, 14720));
}

[[nodiscard]] std::int64_t abs_i64(std::int64_t value) noexcept { return value < 0 ? -value : value; }

[[nodiscard]] QuicTime max_time(QuicTime a, QuicTime b) noexcept { return a > b ? a : b; }

[[nodiscard]] std::int64_t cubic_cc(std::size_t mtu) noexcept {
    constexpr std::uint64_t kScale = 10000000000ULL / kQuicCongestionCubicC;
    const std::uint64_t denom = std::max<std::uint64_t>(mtu, 1);
    return static_cast<std::int64_t>(std::max<std::uint64_t>(kScale / denom, 1));
}

[[nodiscard]] std::uint64_t icbrt_u64(std::uint64_t v) noexcept {
    if (v == 0) {
        return 0;
    }
    const unsigned bits = std::bit_width(v);
    std::uint64_t x = 1ULL << ((bits + 2U) / 3U);
    for (;;) {
        const std::uint64_t x_next = ((2ULL * x) + (v / (x * x))) / 3ULL;
        if (x_next >= x) {
            return x;
        }
        x = x_next;
    }
}

[[nodiscard]] std::uint64_t icbrt_u128(Uint128 v) noexcept {
    if (v <= std::numeric_limits<std::uint64_t>::max()) {
        return icbrt_u64(static_cast<std::uint64_t>(v));
    }
    const unsigned bits = 64U + std::bit_width(static_cast<std::uint64_t>(v >> 64));
    Uint128 x = Uint128{1} << ((bits + 2U) / 3U);
    for (;;) {
        const Uint128 x_next = ((2U * x) + (v / (x * x))) / 3U;
        if (x_next >= x) {
            return static_cast<std::uint64_t>(x);
        }
        x = x_next;
    }
}

[[nodiscard]] Uint128 compute_w_est_delta_q32(std::size_t mtu, std::size_t packet_len, std::size_t window,
                                              bool below_prior) noexcept {
    const std::uint64_t denom_window = std::max<std::uint64_t>(window, 1);
    const Uint128 base = static_cast<Uint128>(mtu) * static_cast<Uint128>(packet_len);
    if (below_prior) {
        constexpr std::uint64_t kNumScale = 3ULL * (10ULL - kQuicCongestionCubicBeta);
        constexpr std::uint64_t kDenScale = 10ULL + kQuicCongestionCubicBeta;
        const Uint128 num = base * kNumScale;
        const Uint128 den = static_cast<Uint128>(denom_window) * kDenScale;
        if (num <= 0xFFFFFFFFULL && den <= std::numeric_limits<std::uint64_t>::max()) {
            return (static_cast<std::uint64_t>(num) << 32) / static_cast<std::uint64_t>(den);
        }
        return (num << 32) / den;
    }
    if (base <= 0xFFFFFFFFULL) {
        return (static_cast<std::uint64_t>(base) << 32) / denom_window;
    }
    return (base << 32) / static_cast<Uint128>(denom_window);
}

void subtract_in_flight(QuicCongestionState &cg, std::size_t packet_len) noexcept {
    FIBER_ASSERT(cg.in_flight >= packet_len);
    cg.in_flight -= packet_len;
}

void enter_recovery(QuicCongestionState &cg, std::size_t reduction_basis, QuicTime now, std::size_t path_mtu) noexcept {
    cg.mtu = path_mtu;
    cg.recovery_start = now;
    cg.w_prior = cg.window;
    cg.w_max = (cg.window < cg.w_max) ? cg.window * (10 + kQuicCongestionCubicBeta) / 20 : cg.window;
    cg.ssthresh = reduction_basis * kQuicCongestionCubicBeta / 10;
    cg.window = std::max(cg.ssthresh, cg.mtu * 2);
    cg.w_est = cg.window;
    cg.w_est_frac = 0;
    cg.k = now + quic_congestion_cubic_time(cg);
    cg.idle_start = now;
}

} // namespace


void quic_rtt_init(QuicRttState &rtt) noexcept {
    rtt.latest_rtt = QuicTime{0};
    rtt.avg_rtt = QuicTime{static_cast<std::int64_t>(kQuicCongestionInitialRttMs)};
    rtt.min_rtt = QuicTime::max();
    rtt.rttvar = QuicTime{static_cast<std::int64_t>(kQuicCongestionInitialRttMs / 2)};
    rtt.first_rtt = QuicTime::max();
    rtt.avg_rtt_rem_us = 0;
    rtt.rttvar_rem_us = 0;
}

void quic_rtt_sample(QuicRttState &rtt, QuicTime now, QuicTime send_time, std::uint64_t ack_delay_raw,
                     std::uint64_t ack_delay_exponent, QuicTime max_ack_delay, bool handshake_confirmed) noexcept {
    QuicTime latest = now - send_time;
    if (latest < QuicTime{0}) {
        latest = QuicTime{0};
    }
    rtt.latest_rtt = latest;

    if (rtt.min_rtt == QuicTime::max()) {
        rtt.min_rtt = latest;
        rtt.avg_rtt = latest;
        rtt.avg_rtt_rem_us = 0;
        const std::int64_t latest_ms = latest.count();
        rtt.rttvar = QuicTime{latest_ms / 2};
        rtt.rttvar_rem_us = (latest_ms & 1) != 0 ? 500U : 0U;
        rtt.first_rtt = now;
        return;
    }

    rtt.min_rtt = std::min(rtt.min_rtt, latest);

    std::uint64_t ack_delay_us = ack_delay_raw;
    if (ack_delay_exponent < 64) {
        if (ack_delay_raw > (std::numeric_limits<std::uint64_t>::max() >> ack_delay_exponent)) {
            ack_delay_us = std::numeric_limits<std::uint64_t>::max();
        } else {
            ack_delay_us <<= ack_delay_exponent;
        }
    } else {
        ack_delay_us = std::numeric_limits<std::uint64_t>::max();
    }
    if (handshake_confirmed) {
        const std::int64_t clamped_max_ms = std::clamp<std::int64_t>(max_ack_delay.count(), 0, kMaxUsSafeMs);
        const std::uint64_t max_ack_delay_us = static_cast<std::uint64_t>(clamped_max_ms) * 1000ULL;
        ack_delay_us = std::min(ack_delay_us, max_ack_delay_us);
    }

    const std::int64_t latest_us = std::clamp<std::int64_t>(latest.count(), 0, kMaxUsSafeMs) * 1000;
    const std::int64_t min_rtt_us = std::clamp<std::int64_t>(rtt.min_rtt.count(), 0, kMaxUsSafeMs) * 1000;
    std::int64_t adjusted_us = latest_us;
    if (latest_us >= min_rtt_us && std::cmp_less_equal(ack_delay_us, latest_us - min_rtt_us)) {
        adjusted_us -= static_cast<std::int64_t>(ack_delay_us);
    }

    const std::int64_t avg_rem = std::min<std::uint16_t>(rtt.avg_rtt_rem_us, 999U);
    const std::int64_t var_rem = std::min<std::uint16_t>(rtt.rttvar_rem_us, 999U);
    const std::int64_t avg_us = (std::clamp<std::int64_t>(rtt.avg_rtt.count(), 0, kMaxUsSafeMs) * 1000) + avg_rem;
    const std::int64_t var_us = (std::clamp<std::int64_t>(rtt.rttvar.count(), 0, kMaxUsSafeMs) * 1000) + var_rem;

    const std::int64_t var_sample_us = abs_i64(avg_us - adjusted_us);
    const std::int64_t new_var_us = ((3 * var_us) + var_sample_us + (var_sample_us > var_us ? 3 : 0)) / 4;
    const std::int64_t new_avg_us = ((7 * avg_us) + adjusted_us + (adjusted_us > avg_us ? 7 : 0)) / 8;

    rtt.rttvar = QuicTime{new_var_us / 1000};
    rtt.rttvar_rem_us = static_cast<std::uint16_t>(new_var_us % 1000);
    rtt.avg_rtt = QuicTime{new_avg_us / 1000};
    rtt.avg_rtt_rem_us = static_cast<std::uint16_t>(new_avg_us % 1000);
}

void quic_congestion_init(QuicCongestionState &cg, QuicTime now) noexcept {
    cg = QuicCongestionState{};
    cg.window = initial_window();
    cg.ssthresh = std::numeric_limits<std::size_t>::max();
    cg.mtu = kQuicCongestionMinInitialSize;
    cg.recovery_start = now - QuicTime{1};
}

void quic_congestion_reset_for_path(QuicCongestionState &cg, QuicRttState &rtt, QuicTime now) noexcept {
    quic_congestion_init(cg, now);
    quic_rtt_init(rtt);
}

bool quic_congestion_can_send(const QuicCongestionState &cg, bool ignore_congestion) noexcept {
    return ignore_congestion || cg.in_flight < cg.window;
}

void quic_congestion_on_packet_sent(QuicCongestionState &cg, std::size_t packet_len, bool ack_eliciting,
                                    bool closing) noexcept {
    if (ack_eliciting && !closing) {
        cg.in_flight += packet_len;
    }
}

void quic_congestion_on_packet_discarded(QuicCongestionState &cg, std::uint64_t packet_number, std::size_t packet_len,
                                         std::uint64_t reset_packet_number) noexcept {
    if (packet_len == 0 || packet_number < reset_packet_number) {
        return;
    }
    subtract_in_flight(cg, packet_len);
}

bool quic_congestion_on_ack(QuicCongestionState &cg, const QuicAckSample &sample, std::uint64_t reset_packet_number,
                            QuicTime now, QuicTime oldest_sent_time, QuicCubicAckCache *cubic_cache) noexcept {
    if (sample.packet_len == 0 || sample.packet_number < reset_packet_number) {
        return false;
    }

    const bool blocked = cg.in_flight >= cg.window;
    subtract_in_flight(cg, sample.packet_len);

    if (now < cg.recovery_start) {
        cg.recovery_start = oldest_sent_time - QuicTime{1};
    }

    if (sample.send_time <= cg.recovery_start || cg.idle) {
        return blocked && cg.in_flight < cg.window;
    }

    if (cg.window < cg.ssthresh) {
        cg.window += sample.packet_len;
        return blocked && cg.in_flight < cg.window;
    }

    std::size_t w_cubic = 0;
    if (cubic_cache != nullptr && cubic_cache->valid && cubic_cache->mtu == cg.mtu) {
        w_cubic = cubic_cache->w_cubic;
    } else {
        w_cubic = quic_congestion_cubic_window(cg, now);
        if (cubic_cache != nullptr) {
            cubic_cache->mtu = cg.mtu;
            cubic_cache->w_cubic = w_cubic;
            cubic_cache->valid = true;
        }
    }

    const Uint128 delta_q32 = compute_w_est_delta_q32(cg.mtu, sample.packet_len, cg.window, cg.window < cg.w_prior);
    const Uint128 total_q32 = static_cast<Uint128>(cg.w_est_frac) + delta_q32;
    const Uint128 whole = total_q32 >> 32;
    if (whole >= std::numeric_limits<std::size_t>::max() - cg.w_est) {
        cg.w_est = std::numeric_limits<std::size_t>::max();
        cg.w_est_frac = 0;
    } else {
        cg.w_est += static_cast<std::size_t>(whole);
        cg.w_est_frac = static_cast<std::uint32_t>(total_q32);
    }

    if (w_cubic < cg.w_est) {
        cg.window = cg.w_est;
    } else if (w_cubic > cg.window) {
        const std::size_t gap = w_cubic - cg.window;
        if (gap >= cg.window / 2) {
            cg.window += cg.mtu / 2;
        } else {
            const std::uint64_t denom = std::max<std::uint64_t>(cg.window, 1);
            const std::uint64_t inc =
                    cg.mtu != 0 && gap <= std::numeric_limits<std::uint64_t>::max() / cg.mtu
                            ? (static_cast<std::uint64_t>(cg.mtu) * gap) / denom
                            : static_cast<std::uint64_t>((static_cast<Uint128>(cg.mtu) * gap) / denom);
            cg.window += static_cast<std::size_t>(inc);
        }
    }

    return blocked && cg.in_flight < cg.window;
}

bool quic_congestion_on_loss(QuicCongestionState &cg, const QuicLossSample &sample, std::uint64_t reset_packet_number,
                             QuicTime now, std::size_t path_mtu) noexcept {
    if (sample.packet_len == 0 || sample.packet_number < reset_packet_number) {
        return false;
    }

    const bool blocked = cg.in_flight >= cg.window;
    subtract_in_flight(cg, sample.packet_len);

    if (sample.send_time <= cg.recovery_start || sample.ignore_loss) {
        return blocked && cg.in_flight < cg.window;
    }

    enter_recovery(cg, cg.in_flight, now, path_mtu);

    return blocked && cg.in_flight < cg.window;
}

bool quic_congestion_on_ecn_ce(QuicCongestionState &cg, QuicTime sent_time, QuicTime now,
                               std::size_t path_mtu) noexcept {
    const bool blocked = cg.in_flight >= cg.window;
    if (sent_time <= cg.recovery_start) {
        return false;
    }

    enter_recovery(cg, cg.window, now, path_mtu);
    return blocked && cg.in_flight < cg.window;
}

void quic_congestion_on_persistent_congestion(QuicCongestionState &cg, QuicTime oldest_sent_time,
                                              std::size_t path_mtu) noexcept {
    cg.mtu = path_mtu;
    cg.recovery_start = oldest_sent_time - QuicTime{1};
    cg.window = cg.mtu * 2;
}

void quic_congestion_on_idle(QuicCongestionState &cg, bool idle, QuicTime now) noexcept {
    if (cg.window >= cg.ssthresh) {
        if (cg.idle) {
            cg.k += now - cg.idle_start;
        }
        cg.idle_start = now;
    }
    cg.idle = idle;
}

std::size_t quic_congestion_cubic_window(QuicCongestionState &cg, QuicTime now) noexcept {
    quic_congestion_on_idle(cg, cg.idle, now);

    const std::int64_t t = (now - cg.k).count();
    if (t > 1000000) {
        return std::numeric_limits<std::size_t>::max();
    }
    if (t < -1000000) {
        return 0;
    }

    const std::int64_t cc = cubic_cc(cg.mtu);
    const std::int64_t delta = (t * t * t) / cc;
    if (delta < 0) {
        const std::uint64_t mag = static_cast<std::uint64_t>(-delta);
        return mag >= cg.w_max ? 0 : static_cast<std::size_t>(cg.w_max - mag);
    }
    const std::uint64_t add = static_cast<std::uint64_t>(delta);
    if (add > std::numeric_limits<std::size_t>::max() - cg.w_max) {
        return std::numeric_limits<std::size_t>::max();
    }
    return static_cast<std::size_t>(cg.w_max + add);
}

QuicTime quic_congestion_cubic_time(const QuicCongestionState &cg) noexcept {
    if (cg.w_max <= cg.window) {
        return QuicTime{0};
    }

    const std::uint64_t cc = static_cast<std::uint64_t>(cubic_cc(cg.mtu));
    const Uint128 v = static_cast<Uint128>(cg.w_max - cg.window) * cc;
    return QuicTime{static_cast<std::int64_t>(icbrt_u128(v))};
}

QuicTime quic_loss_time_threshold(const QuicRttState &rtt) noexcept {
    QuicTime threshold = max_time(rtt.latest_rtt, rtt.avg_rtt);
    threshold += threshold / 8;
    return max_time(threshold, QuicTime{1});
}

std::uint64_t quic_loss_packet_threshold(std::uint64_t next_packet_number,
                                         std::uint64_t oldest_sent_packet_number) noexcept {
    std::uint64_t threshold = 0;
    if (next_packet_number >= oldest_sent_packet_number) {
        threshold = (next_packet_number - oldest_sent_packet_number) / 2;
    }
    return threshold <= kQuicCongestionPacketThreshold ? kQuicCongestionPacketThreshold : threshold;
}

QuicTime quic_persistent_congestion_duration(const QuicRttState &rtt, QuicTime max_ack_delay) noexcept {
    return (rtt.avg_rtt + max_time(4 * rtt.rttvar, QuicTime{1}) + max_ack_delay) * kQuicCongestionPersistentThreshold;
}

QuicTime quic_pto(const QuicRttState &rtt, QuicTime max_ack_delay, bool application_level,
                  bool handshake_confirmed) noexcept {
    QuicTime duration = rtt.avg_rtt + max_time(4 * rtt.rttvar, QuicTime{1});
    if (application_level && handshake_confirmed) {
        duration += max_ack_delay;
    }
    return duration;
}

} // namespace fiber::quic
