#include <fiber/quic/QuicSentPacket.h>

#include <algorithm>
#include <bit>
#include <new>

namespace fiber::quic {

QuicSentPacketRing::~QuicSentPacketRing() {
    FIBER_ASSERT(sidecar_packets_ == 0);
    if (slots_ != nullptr) {
        ::operator delete(slots_, std::align_val_t{kQuicSentPacketRingAlignment});
        slots_ = nullptr;
    }
}

void QuicSentPacketRing::trim_front() noexcept {
    while (head_ != tail_ && !slots_[head_ & (capacity_ - 1U)].is_live()) {
        ++head_;
    }
    FIBER_ASSERT((live_count_ == 0) == (head_ == tail_));
}

void QuicSentPacketRing::trim_back() noexcept {
    while (head_ != tail_ && !slots_[(tail_ - 1U) & (capacity_ - 1U)].is_live()) {
        --tail_;
    }
    FIBER_ASSERT((live_count_ == 0) == (head_ == tail_));
}

void QuicSentPacketRing::compact_in_place() noexcept {
    FIBER_ASSERT(slots_ != nullptr && capacity_ != 0);
    if (live_count_ == 0) {
        head_ = 0;
        tail_ = 0;
        return;
    }
    const std::uint32_t mask = capacity_ - 1U;
    std::uint32_t write = head_;
    for (std::uint32_t read = head_; read != tail_; ++read) {
        const QuicSentPacket &pkt = slots_[read & mask];
        if (!pkt.is_live()) {
            continue;
        }
        if (write != read) {
            slots_[write & mask] = pkt;
        }
        ++write;
    }
    tail_ = write;
    FIBER_ASSERT(tail_ - head_ == live_count_);
}

bool QuicSentPacketRing::reallocate(std::uint32_t new_capacity) noexcept {
    FIBER_ASSERT(std::has_single_bit(new_capacity));
    FIBER_ASSERT(new_capacity >= live_count_);
    FIBER_ASSERT(new_capacity <= kQuicSentPacketRingMaxCapacity);

    void *raw = ::operator new(static_cast<std::size_t>(new_capacity) * sizeof(QuicSentPacket),
                               std::align_val_t{kQuicSentPacketRingAlignment}, std::nothrow);
    if (raw == nullptr) {
        return false;
    }
    auto *next_slots = static_cast<QuicSentPacket *>(raw);

    std::uint32_t written = 0;
    if (slots_ != nullptr && live_count_ != 0) {
        const std::uint32_t old_mask = capacity_ - 1U;
        for (std::uint32_t idx = head_; idx != tail_; ++idx) {
            const QuicSentPacket &pkt = slots_[idx & old_mask];
            if (pkt.is_live()) {
                next_slots[written++] = pkt;
            }
        }
    }
    FIBER_ASSERT(written == live_count_);

    if (slots_ != nullptr) {
        ::operator delete(slots_, std::align_val_t{kQuicSentPacketRingAlignment});
    }
    slots_ = next_slots;
    capacity_ = new_capacity;
    head_ = 0;
    tail_ = written;
    low_water_streak_ = 0;
    return true;
}

bool QuicSentPacketRing::reserve_additional(std::uint32_t additional) noexcept {
    if (additional == 0) {
        return true;
    }
    if (capacity_ != 0 && capacity_ - span() >= additional) {
        return true;
    }
    if (additional > kQuicSentPacketRingMaxCapacity || live_count_ > kQuicSentPacketRingMaxCapacity - additional) {
        return false;
    }
    const std::uint32_t needed = live_count_ + additional;
    if (capacity_ != 0 && needed <= capacity_ && live_count_ * 2U <= capacity_) {
        compact_in_place();
        if (capacity_ - span() >= additional) {
            return true;
        }
    }

    const std::uint32_t target = std::max(kQuicSentPacketRingInitialCapacity, std::bit_ceil(needed));
    if (target > kQuicSentPacketRingMaxCapacity) {
        return false;
    }
    return reallocate(target);
}

void QuicSentPacketRing::push_back_reserved(QuicSentPacket packet) noexcept {
    FIBER_ASSERT(slots_ != nullptr && span() < capacity_);
    FIBER_ASSERT(empty() || packet.packet_number > back()->packet_number);

    packet.set_live(true);
    slots_[tail_ & (capacity_ - 1U)] = packet;
    ++tail_;
    ++live_count_;
    if (!packet.sidecar.empty()) {
        ++sidecar_packets_;
    }
    low_water_streak_ = 0;
}

bool QuicSentPacketRing::push_back(QuicSentPacket packet) noexcept {
    if (!reserve_additional(1U)) {
        return false;
    }
    push_back_reserved(packet);
    return true;
}

QuicSidecarFrameList QuicSentPacketRing::retire_at(std::uint32_t abs_index) noexcept {
    FIBER_ASSERT(abs_index - head_ < span());
    const std::uint32_t mask = capacity_ - 1U;
    QuicSentPacket &pkt = slots_[abs_index & mask];
    FIBER_ASSERT(pkt.is_live());

    QuicSidecarFrameList taken = pkt.sidecar.take();
    if (!taken.empty()) {
        FIBER_ASSERT(sidecar_packets_ > 0);
        --sidecar_packets_;
    }
    pkt.set_live(false);
    FIBER_ASSERT(live_count_ > 0);
    --live_count_;

    if (abs_index == head_) {
        trim_front();
    } else if (abs_index == tail_ - 1U) {
        trim_back();
    }
    return taken;
}

bool QuicSentPacketRing::pop_front(QuicSentPacket &out) noexcept {
    if (empty()) {
        return false;
    }
    QuicSentPacket &pkt = slots_[head_ & (capacity_ - 1U)];
    FIBER_ASSERT(pkt.is_live());
    out = pkt;
    out.sidecar = retire_at(head_);
    return true;
}

std::uint32_t QuicSentPacketRing::lower_bound_abs(std::uint64_t packet_number, std::uint32_t abs_hi) const noexcept {
    FIBER_ASSERT(abs_hi - head_ <= span());
    const std::uint32_t count = abs_hi - head_;
    if (count == 0) {
        return abs_hi;
    }

    const std::uint32_t mask = capacity_ - 1U;
    const std::uint64_t first_pn = slots_[head_ & mask].packet_number;
    if (packet_number <= first_pn) {
        return head_;
    }

    // Packet numbers are strictly increasing, so any matching index satisfies
    // rel <= packet_number - first_pn.
    const std::uint64_t delta = packet_number - first_pn;
    if (delta < count && slots_[(head_ + static_cast<std::uint32_t>(delta)) & mask].packet_number == packet_number) {
        return head_ + static_cast<std::uint32_t>(delta);
    }

    std::uint32_t lo = 1U;
    std::uint32_t hi = delta < count ? static_cast<std::uint32_t>(delta) + 1U : count;
    while (lo < hi) {
        const std::uint32_t mid = lo + ((hi - lo) >> 1U);
        if (slots_[(head_ + mid) & mask].packet_number < packet_number) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }
    return head_ + lo;
}

void QuicSentPacketRing::maybe_shrink() noexcept {
    if (slots_ == nullptr) {
        return;
    }
    if (empty()) {
        if (capacity_ > kQuicSentPacketRingIdleRetainCapacity) {
            (void) reallocate(kQuicSentPacketRingIdleRetainCapacity);
        }
        return;
    }
    if (capacity_ > kQuicSentPacketRingMinShrinkCapacity && span() <= (capacity_ >> 3U)) {
        if (++low_water_streak_ >= kQuicSentPacketRingShrinkStreak) {
            low_water_streak_ = 0;
            const std::uint32_t target = std::max(kQuicSentPacketRingMinShrinkCapacity, capacity_ >> 1U);
            (void) reallocate(target);
        }
        return;
    }
    low_water_streak_ = 0;
}

void QuicSentPacketRing::clear_and_release() noexcept {
    FIBER_ASSERT(sidecar_packets_ == 0);
    if (slots_ != nullptr) {
        ::operator delete(slots_, std::align_val_t{kQuicSentPacketRingAlignment});
        slots_ = nullptr;
    }
    capacity_ = 0;
    head_ = 0;
    tail_ = 0;
    live_count_ = 0;
    sidecar_packets_ = 0;
    low_water_streak_ = 0;
}

} // namespace fiber::quic
