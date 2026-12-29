#ifndef FIBER_QUIC_QUIC_SENT_PACKET_H
#define FIBER_QUIC_QUIC_SENT_PACKET_H

#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "../common/Assert.h"
#include "../common/NonCopyable.h"
#include "../common/NonMovable.h"
#include "../net/UdpPacket.h"
#include "QuicCongestion.h"
#include "QuicFrame.h"

namespace fiber::quic {

inline constexpr std::uint64_t kQuicSentPacketNoAck = UINT64_MAX;

inline constexpr std::uint32_t kQuicSentPacketRingInitialCapacity = 16U;
inline constexpr std::uint32_t kQuicSentPacketRingIdleRetainCapacity = 64U;
inline constexpr std::uint32_t kQuicSentPacketRingMinShrinkCapacity = 64U;
inline constexpr std::uint32_t kQuicSentPacketRingShrinkStreak = 16U;
inline constexpr std::uint32_t kQuicSentPacketRingMaxCapacity = std::uint32_t{1} << 20;
inline constexpr std::size_t kQuicSentPacketRingAlignment = 64U;

// Compact 64-byte (single L1 cache line) in-flight packet metadata stored in
// QuicSentPacketRing. Covers 99% of 1-RTT packets inline (metadata + optional
// piggybacked ACK largest + optional first STREAM range); additional STREAM
// ranges or retransmittable control/CRYPTO frames attach via `sidecar`.
struct QuicSentPacket {
    static constexpr std::uint16_t kFlagLive = std::uint16_t{1} << 0;
    static constexpr std::uint16_t kFlagAckEliciting = std::uint16_t{1} << 1;
    static constexpr std::uint16_t kFlagIgnoreLoss = std::uint16_t{1} << 2;
    static constexpr std::uint16_t kFlagZeroRtt = std::uint16_t{1} << 3;
    static constexpr std::uint16_t kFlagMtuProbe = std::uint16_t{1} << 4;
    static constexpr std::uint16_t kFlagEcnValidationProbe = std::uint16_t{1} << 5;
    static constexpr std::uint16_t kFlagHasAck = std::uint16_t{1} << 6;
    static constexpr std::uint16_t kFlagHasStream = std::uint16_t{1} << 7;
    static constexpr std::uint16_t kFlagStreamFin = std::uint16_t{1} << 8;
    static constexpr std::uint16_t kEcnShift = 9U;
    static constexpr std::uint16_t kEcnMask = std::uint16_t{0x7U} << kEcnShift;

    std::uint64_t packet_number = 0;
    QuicTime send_time{0};
    std::uint64_t stream_id = 0;
    std::uint64_t stream_offset = 0;
    std::uint64_t ack_largest = kQuicSentPacketNoAck;
    QuicSidecarFrameList sidecar{};
    std::uint64_t path_seqnum = kQuicNoPathSeqnum;
    std::uint16_t packet_len = 0;
    std::uint16_t stream_length = 0;
    std::uint16_t flags = 0;
    std::uint16_t reserved = 0;

    [[nodiscard]] bool is_live() const noexcept { return (flags & kFlagLive) != 0; }
    void set_live(bool value) noexcept { set_flag(kFlagLive, value); }

    [[nodiscard]] bool is_ack_eliciting() const noexcept { return (flags & kFlagAckEliciting) != 0; }
    void set_ack_eliciting(bool value) noexcept { set_flag(kFlagAckEliciting, value); }

    [[nodiscard]] bool is_ignore_loss() const noexcept { return (flags & kFlagIgnoreLoss) != 0; }
    void set_ignore_loss(bool value) noexcept { set_flag(kFlagIgnoreLoss, value); }

    [[nodiscard]] bool is_zero_rtt() const noexcept { return (flags & kFlagZeroRtt) != 0; }
    void set_zero_rtt(bool value) noexcept { set_flag(kFlagZeroRtt, value); }

    [[nodiscard]] bool is_mtu_probe() const noexcept { return (flags & kFlagMtuProbe) != 0; }
    void set_mtu_probe(bool value) noexcept { set_flag(kFlagMtuProbe, value); }

    [[nodiscard]] bool is_ecn_validation_probe() const noexcept { return (flags & kFlagEcnValidationProbe) != 0; }
    void set_ecn_validation_probe(bool value) noexcept { set_flag(kFlagEcnValidationProbe, value); }

    [[nodiscard]] bool has_ack() const noexcept { return (flags & kFlagHasAck) != 0; }
    void set_ack(std::uint64_t largest) noexcept {
        ack_largest = largest;
        set_flag(kFlagHasAck, largest != kQuicSentPacketNoAck);
    }

    [[nodiscard]] bool has_stream() const noexcept { return (flags & kFlagHasStream) != 0; }
    [[nodiscard]] bool stream_fin() const noexcept { return (flags & kFlagStreamFin) != 0; }
    void set_stream(std::uint64_t id, std::uint64_t offset, std::uint16_t length, bool fin) noexcept {
        stream_id = id;
        stream_offset = offset;
        stream_length = length;
        set_flag(kFlagHasStream, true);
        set_flag(kFlagStreamFin, fin);
    }

    [[nodiscard]] net::UdpEcn ecn() const noexcept { return static_cast<net::UdpEcn>((flags & kEcnMask) >> kEcnShift); }
    void set_ecn(net::UdpEcn value) noexcept {
        const auto bits = static_cast<std::uint16_t>(static_cast<std::uint8_t>(value) & 0x7U);
        flags = static_cast<std::uint16_t>((flags & ~kEcnMask) | (bits << kEcnShift));
    }

private:
    void set_flag(std::uint16_t bit, bool value) noexcept {
        if (value) {
            flags = static_cast<std::uint16_t>(flags | bit);
        } else {
            flags = static_cast<std::uint16_t>(flags & ~bit);
        }
    }
};
static_assert(sizeof(QuicSentPacket) == 64);
static_assert(alignof(QuicSentPacket) == 8);
static_assert(std::is_trivially_copyable_v<QuicSentPacket>);

// Power-of-two 64-byte-aligned contiguous ring buffer of in-flight packets.
//
// Invariants:
// - All slots in [head_, tail_) (live or retired tombstone) hold strictly
//   increasing packet_number values, enabling O(log N) binary search without
//   tombstone skipping.
// - Whenever live_count_ > 0, both front() and back() are guaranteed live
//   (endpoint tombstones are trimmed immediately on retirement).
// - live_count_ == 0 iff head_ == tail_ (empty()).
// - sidecar_packets_ tracks the exact count of live slots with non-empty
//   sidecar lists; callers must drain all sidecars before clear_and_release()
//   or destruction.
class QuicSentPacketRing : public common::NonCopyable, public common::NonMovable {
public:
    QuicSentPacketRing() noexcept = default;
    ~QuicSentPacketRing();

    [[nodiscard]] bool empty() const noexcept { return live_count_ == 0; }
    [[nodiscard]] std::uint32_t live_count() const noexcept { return live_count_; }
    [[nodiscard]] std::uint32_t span() const noexcept { return tail_ - head_; }
    [[nodiscard]] std::uint32_t capacity() const noexcept { return capacity_; }
    [[nodiscard]] std::uint32_t sidecar_packet_count() const noexcept { return sidecar_packets_; }
    [[nodiscard]] std::uint32_t head_index() const noexcept { return head_; }
    [[nodiscard]] std::uint32_t tail_index() const noexcept { return tail_; }

    [[nodiscard]] QuicSentPacket *front() noexcept { return empty() ? nullptr : &slots_[head_ & (capacity_ - 1U)]; }
    [[nodiscard]] const QuicSentPacket *front() const noexcept {
        return empty() ? nullptr : &slots_[head_ & (capacity_ - 1U)];
    }
    [[nodiscard]] QuicSentPacket *back() noexcept {
        return empty() ? nullptr : &slots_[(tail_ - 1U) & (capacity_ - 1U)];
    }
    [[nodiscard]] const QuicSentPacket *back() const noexcept {
        return empty() ? nullptr : &slots_[(tail_ - 1U) & (capacity_ - 1U)];
    }

    [[nodiscard]] QuicSentPacket &at_abs(std::uint32_t abs_index) noexcept {
        FIBER_ASSERT(abs_index - head_ < span());
        return slots_[abs_index & (capacity_ - 1U)];
    }
    [[nodiscard]] const QuicSentPacket &at_abs(std::uint32_t abs_index) const noexcept {
        FIBER_ASSERT(abs_index - head_ < span());
        return slots_[abs_index & (capacity_ - 1U)];
    }

    // Ensures at least `additional` slots can be pushed via push_back_reserved()
    // without allocating. May compact tombstones in place or grow capacity.
    [[nodiscard]] bool reserve_additional(std::uint32_t additional) noexcept;

    // Appends a packet using pre-reserved capacity. Allocation-free and
    // infallible; packet.packet_number must exceed back()->packet_number.
    void push_back_reserved(QuicSentPacket packet) noexcept;

    // Convenience helper combining reserve_additional(1) and push_back_reserved().
    [[nodiscard]] bool push_back(QuicSentPacket packet) noexcept;

    // Retires a live slot at `abs_index`, returning ownership of its sidecar
    // frames and trimming any newly exposed endpoint tombstones. Does not move
    // remaining slots or reallocate storage.
    [[nodiscard]] QuicSidecarFrameList retire_at(std::uint32_t abs_index) noexcept;

    // Pops the oldest live packet into `out` (moving its sidecar into `out.sidecar`)
    // and trims exposed front tombstones.
    [[nodiscard]] bool pop_front(QuicSentPacket &out) noexcept;

    // Finds the smallest absolute index in [head_, abs_hi) whose packet_number
    // is >= `packet_number`, or returns `abs_hi` if none exists. `abs_hi` must
    // lie within [head_, tail_].
    [[nodiscard]] std::uint32_t lower_bound_abs(std::uint64_t packet_number, std::uint32_t abs_hi) const noexcept;

    // Best-effort hysteresis shrink. Must be called outside active index scans.
    void maybe_shrink() noexcept;

    // Releases backing storage. Caller must have retired/drained all sidecars.
    void clear_and_release() noexcept;

    template<typename Fn>
    void for_each_live(Fn &&fn) const noexcept {
        const std::uint32_t end = tail_;
        for (std::uint32_t idx = head_; idx != end; ++idx) {
            const QuicSentPacket &pkt = slots_[idx & (capacity_ - 1U)];
            if (pkt.is_live()) {
                fn(pkt);
            }
        }
    }

private:
    void trim_front() noexcept;
    void trim_back() noexcept;
    void compact_in_place() noexcept;
    [[nodiscard]] bool reallocate(std::uint32_t new_capacity) noexcept;

    QuicSentPacket *slots_ = nullptr;
    std::uint32_t capacity_ = 0;
    std::uint32_t head_ = 0;
    std::uint32_t tail_ = 0;
    std::uint32_t live_count_ = 0;
    std::uint32_t sidecar_packets_ = 0;
    std::uint32_t low_water_streak_ = 0;
};

} // namespace fiber::quic

#endif // FIBER_QUIC_QUIC_SENT_PACKET_H
