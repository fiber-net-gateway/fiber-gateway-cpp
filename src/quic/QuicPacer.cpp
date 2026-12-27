#include <fiber/quic/QuicPacer.h>

#include <algorithm>
#include <limits>

namespace fiber::quic {

namespace {

using Uint128 = unsigned __int128;

inline constexpr std::uint64_t kNanosPerSecond = 1000000000ULL;
inline constexpr std::int64_t kMinPacingRttMs = 1;
inline constexpr std::int64_t kMaxPacingRttMs = 60000;

[[nodiscard]] std::uint64_t saturating_mul(std::uint64_t left, std::uint64_t right) noexcept {
    std::uint64_t result = 0;
    if (__builtin_mul_overflow(left, right, &result)) {
        return std::numeric_limits<std::uint64_t>::max();
    }
    return result;
}

[[nodiscard]] std::uint64_t ceil_div(std::uint64_t numerator, std::uint64_t denominator) noexcept {
    if (denominator == 0) {
        return std::numeric_limits<std::uint64_t>::max();
    }
    return (numerator / denominator) + static_cast<std::uint64_t>(numerator % denominator != 0);
}

[[nodiscard]] std::uint64_t pacing_rate(const QuicPacingOptions &options, const QuicCongestionState &congestion,
                                        std::size_t path_mtu, const QuicRttState &rtt) noexcept {
    if (options.rate_denominator == 0) {
        return 1;
    }
    const std::uint64_t mtu = std::max<std::uint64_t>(path_mtu, 1);
    const std::uint64_t window = std::max<std::uint64_t>(congestion.window, mtu);
    const std::int64_t rtt_ms = std::clamp<std::int64_t>(rtt.avg_rtt.count(), kMinPacingRttMs, kMaxPacingRttMs);

    const Uint128 numerator =
            static_cast<Uint128>(window) * static_cast<std::uint64_t>(options.rate_numerator) * 1000ULL;
    const std::uint64_t denominator =
            static_cast<std::uint64_t>(rtt_ms) * static_cast<std::uint64_t>(options.rate_denominator);
    const Uint128 rate = numerator / denominator;
    if (rate >= std::numeric_limits<std::uint64_t>::max()) {
        return std::numeric_limits<std::uint64_t>::max();
    }
    return std::max<std::uint64_t>(static_cast<std::uint64_t>(rate), 1);
}

[[nodiscard]] std::size_t pacing_capacity(const QuicPacingOptions &options, const QuicCongestionState &congestion,
                                          std::size_t path_mtu) noexcept {
    const std::uint64_t mtu = std::max<std::uint64_t>(path_mtu, 1);
    const std::uint64_t burst = saturating_mul(mtu, options.max_burst_packets);
    const std::uint64_t window = std::max<std::uint64_t>(congestion.window, mtu);
    const std::uint64_t capacity = std::max<std::uint64_t>(mtu, std::min(window, burst));
    return static_cast<std::size_t>(std::min<std::uint64_t>(capacity, std::numeric_limits<std::int64_t>::max()));
}

void refill_budget(QuicPacerState &state, std::chrono::steady_clock::time_point now) noexcept {
    if (now <= state.updated_at) {
        return;
    }
    if (state.budget_bytes >= state.capacity_bytes) {
        state.updated_at = now;
        state.refill_remainder = 0;
        return;
    }

    const std::int64_t elapsed_signed =
            std::chrono::duration_cast<std::chrono::nanoseconds>(now - state.updated_at).count();
    state.updated_at = now;
    if (elapsed_signed <= 0) {
        return;
    }

    const std::uint64_t elapsed = static_cast<std::uint64_t>(elapsed_signed);
    const std::size_t needed = state.capacity_bytes - state.budget_bytes;
    // elapsed <= INT64_MAX, rate <= UINT64_MAX, refill_remainder < 10^9 => sum < 2^127.
    const Uint128 total_nanos = (static_cast<Uint128>(elapsed) * state.rate_bytes_per_second) + state.refill_remainder;
    const Uint128 needed_nanos = static_cast<Uint128>(needed) * kNanosPerSecond;
    if (total_nanos >= needed_nanos) {
        state.budget_bytes = state.capacity_bytes;
        state.refill_remainder = 0;
        return;
    }

    if (total_nanos <= std::numeric_limits<std::uint64_t>::max()) {
        const std::uint64_t small = static_cast<std::uint64_t>(total_nanos);
        state.budget_bytes += static_cast<std::size_t>(small / kNanosPerSecond);
        state.refill_remainder = small % kNanosPerSecond;
        return;
    }

    state.budget_bytes += static_cast<std::size_t>(total_nanos / kNanosPerSecond);
    state.refill_remainder = static_cast<std::uint64_t>(total_nanos % kNanosPerSecond);
}

[[nodiscard]] std::uint64_t round_wait(std::uint64_t wait_ns, std::chrono::microseconds granularity) noexcept {
    if (granularity.count() <= 0) {
        return wait_ns;
    }
    const auto granularity_signed = std::chrono::duration_cast<std::chrono::nanoseconds>(granularity).count();
    if (granularity_signed <= 0) {
        return wait_ns;
    }
    const std::uint64_t quantum = static_cast<std::uint64_t>(granularity_signed);
    return saturating_mul(ceil_div(wait_ns, quantum), quantum);
}

} // namespace

void quic_pacer_reset(QuicPacerState &state) noexcept { state = QuicPacerState{}; }

void quic_pacer_prepare_batch(QuicPacerState &state, const QuicPacingOptions &options,
                              const QuicCongestionState &congestion, const QuicRttState &rtt, std::size_t path_mtu,
                              std::chrono::steady_clock::time_point now) noexcept {
    if (!options.enabled) {
        return;
    }

    const std::size_t mtu = std::max<std::size_t>(path_mtu, 1);
    const std::size_t capacity = pacing_capacity(options, congestion, mtu);
    const std::uint64_t rate = pacing_rate(options, congestion, mtu, rtt);

    if (!state.initialized) {
        state.updated_at = now;
        state.budget_bytes = capacity;
        state.rate_bytes_per_second = rate;
        state.refill_remainder = 0;
        state.capacity_bytes = capacity;
        state.initialized = true;
    } else {
        refill_budget(state, now);
        state.capacity_bytes = capacity;
        state.rate_bytes_per_second = rate;
        state.budget_bytes = std::min(state.budget_bytes, capacity);
    }
}

QuicPacingDecision quic_pacer_batch_decision(const QuicPacerState &state, const QuicPacingOptions &options,
                                             std::size_t path_mtu, std::chrono::steady_clock::time_point now) noexcept {
    if (!options.enabled) {
        return QuicPacingDecision{.ready = true, .deadline = now};
    }

    const std::size_t mtu = std::max<std::size_t>(path_mtu, 1);
    if (state.budget_bytes >= mtu) {
        return QuicPacingDecision{.ready = true, .deadline = now};
    }

    const std::uint64_t deficit = mtu - state.budget_bytes;
    Uint128 wait_numerator = static_cast<Uint128>(deficit) * kNanosPerSecond;
    if (wait_numerator > state.refill_remainder) {
        wait_numerator -= state.refill_remainder;
    } else {
        wait_numerator = 1;
    }
    const std::uint64_t rate = std::max<std::uint64_t>(state.rate_bytes_per_second, 1);
    const Uint128 wait_ns_wide = (wait_numerator + rate - 1U) / rate;
    std::uint64_t wait_ns = wait_ns_wide >= std::numeric_limits<std::uint64_t>::max()
                                    ? std::numeric_limits<std::uint64_t>::max()
                                    : static_cast<std::uint64_t>(wait_ns_wide);
    wait_ns = std::max<std::uint64_t>(wait_ns, 1);
    wait_ns = round_wait(wait_ns, options.timer_granularity);
    const std::uint64_t max_duration = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
    wait_ns = std::min(wait_ns, max_duration);
    return QuicPacingDecision{.ready = false,
                              .deadline = now + std::chrono::nanoseconds{static_cast<std::int64_t>(wait_ns)}};
}

QuicPacingDecision quic_pacer_check(QuicPacerState &state, const QuicPacingOptions &options,
                                    const QuicCongestionState &congestion, const QuicRttState &rtt,
                                    std::size_t path_mtu, std::chrono::steady_clock::time_point now) noexcept {
    quic_pacer_prepare_batch(state, options, congestion, rtt, path_mtu, now);
    return quic_pacer_batch_decision(state, options, path_mtu, now);
}

void quic_pacer_on_datagram_sent(QuicPacerState &state, std::size_t wire_bytes) noexcept {
    if (!state.initialized || wire_bytes == 0) {
        return;
    }
    state.budget_bytes = wire_bytes >= state.budget_bytes ? 0 : state.budget_bytes - wire_bytes;
}

} // namespace fiber::quic
