#include <fiber/quic/QuicFrame.h>

#include <bit>
#include <cstring>
#include <expected>
#include <memory>
#include <new>
#include <utility>

namespace fiber::quic {

void QuicOutputFrame::reset() noexcept {
    FIBER_ASSERT(!hook.linked());
    if (data) [[unlikely]] {
        data = mem::IoBuf{};
    }
    path = nullptr;
    encoded_len = 0;
    min_packet_len = 0;
    type = QuicFrameType::Padding;
    ignore_loss = false;
    ignore_congestion = false;
    pto_probe = false;
    mtu_probe = false;
    zero_rtt = false;
    // Skip zeroing the 56-byte Payload union: every producer initializes the
    // active union member corresponding to the chosen frame type.
}

QuicOutputFramePool::~QuicOutputFramePool() { clear(); }

QuicOutputFramePool::Slab *QuicOutputFramePool::allocate_slab() noexcept {
    void *raw = ::operator new(sizeof(Slab), std::align_val_t{alignof(Slab)}, std::nothrow);
    if (raw == nullptr) {
        return nullptr;
    }
    auto *slab = static_cast<Slab *>(raw);
    std::construct_at(&slab->hook);
    slab->free_mask = kAllSlotsMask;
    slab->init_mask = 0;
    slab->free_count = static_cast<std::uint16_t>(kFramesPerSlab);
    slab->owner = this;
    return slab;
}

void QuicOutputFramePool::destroy_slab(Slab *slab) noexcept {
    FIBER_ASSERT(slab != nullptr);
    FIBER_ASSERT(!slab->hook.linked());
    FIBER_ASSERT(slab->free_count == kFramesPerSlab);
    std::uint32_t mask = slab->init_mask;
    while (mask != 0) {
        const std::size_t slot = static_cast<std::size_t>(std::countr_zero(mask));
        mask &= mask - 1U;
        auto *frame =
                std::launder(reinterpret_cast<QuicOutputFrame *>(slab->storage + (slot * sizeof(QuicOutputFrame))));
        std::destroy_at(frame);
    }
    std::destroy_at(&slab->hook);
    ::operator delete(slab, std::align_val_t{alignof(Slab)});
}

QuicOutputFramePool::Slab *QuicOutputFramePool::slab_from_frame(QuicOutputFrame *frame) noexcept {
    const auto addr = reinterpret_cast<std::uintptr_t>(frame);
    return reinterpret_cast<Slab *>(addr & ~(kQuicOutputFrameSlabBytes - 1U));
}

QuicOutputFrame *QuicOutputFramePool::alloc() noexcept {
    Slab *slab = partial_slabs_.front();
    if (slab == nullptr) {
        slab = empty_slabs_.pop_front();
        if (slab != nullptr) {
            --empty_slab_count_;
            partial_slabs_.push_front(*slab);
        } else {
            slab = allocate_slab();
            if (slab == nullptr) {
                return nullptr;
            }
            ++total_slab_count_;
            partial_slabs_.push_front(*slab);
        }
    }

    FIBER_ASSERT(slab->free_mask != 0);
    const std::size_t slot = static_cast<std::size_t>(std::countr_zero(slab->free_mask));
    const std::uint32_t bit = std::uint32_t{1} << slot;
    slab->free_mask &= ~bit;
    --slab->free_count;
    ++active_count_;

    if (slab->free_mask == 0) {
        partial_slabs_.erase(*slab);
        full_slabs_.push_front(*slab);
    }

    std::byte *slot_ptr = slab->storage + (slot * sizeof(QuicOutputFrame));
    if ((slab->init_mask & bit) == 0) {
        slab->init_mask |= bit;
        return std::construct_at(reinterpret_cast<QuicOutputFrame *>(slot_ptr));
    }
    return std::launder(reinterpret_cast<QuicOutputFrame *>(slot_ptr));
}

void QuicOutputFramePool::release(QuicOutputFrame *frame) noexcept {
    if (frame == nullptr || frame->hook.linked()) {
        return;
    }

    Slab *slab = slab_from_frame(frame);
    FIBER_ASSERT(slab->owner == this);
    const auto byte_offset = static_cast<std::size_t>(reinterpret_cast<const std::byte *>(frame) - slab->storage);
    FIBER_ASSERT(byte_offset < sizeof(slab->storage) && (byte_offset % sizeof(QuicOutputFrame)) == 0);
    const std::size_t slot = byte_offset / sizeof(QuicOutputFrame);
    const std::uint32_t bit = std::uint32_t{1} << slot;
    if ((slab->free_mask & bit) != 0) {
        return;
    }

    frame->reset();

    const bool was_full = slab->free_mask == 0;
    slab->free_mask |= bit;
    ++slab->free_count;
    FIBER_ASSERT(active_count_ > 0);
    --active_count_;

    if (was_full) {
        full_slabs_.erase(*slab);
        partial_slabs_.push_front(*slab);
        return;
    }

    if (slab->free_count == kFramesPerSlab) {
        partial_slabs_.erase(*slab);
        if (empty_slab_count_ < kQuicOutputFramePoolMaxEmptySlabs) {
            empty_slabs_.push_front(*slab);
            ++empty_slab_count_;
        } else {
            --total_slab_count_;
            destroy_slab(slab);
        }
    }
}

void QuicOutputFramePool::trim_empty() noexcept {
    while (Slab *slab = empty_slabs_.pop_front()) {
        --empty_slab_count_;
        --total_slab_count_;
        destroy_slab(slab);
    }
    FIBER_ASSERT(empty_slab_count_ == 0);
}

void QuicOutputFramePool::clear() noexcept {
    FIBER_ASSERT(partial_slabs_.empty());
    FIBER_ASSERT(full_slabs_.empty());
    FIBER_ASSERT(active_count_ == 0);
    trim_empty();
    FIBER_ASSERT(total_slab_count_ == 0);
}

common::IoResult<void> quic_output_frame_set_owned_data(QuicOutputFrame &frame, const std::uint8_t *data,
                                                        std::size_t len) noexcept {
    if ((data == nullptr && len != 0) || len > UINT32_MAX) {
        return std::unexpected(common::IoErr::Invalid);
    }

    switch (frame.type) {
        case QuicFrameType::Ack:
        case QuicFrameType::AckEcn:
        case QuicFrameType::Crypto:
        case QuicFrameType::NewToken:
        case QuicFrameType::ConnectionClose:
        case QuicFrameType::ConnectionCloseApp:
            break;
        default:
            return std::unexpected(common::IoErr::Invalid);
    }

    if (frame.data) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (len == 0) {
        frame.encoded_len = 0;
        return {};
    }

    mem::IoBuf buf = mem::IoBuf::allocate(len);
    if (!buf) {
        return std::unexpected(common::IoErr::NoMem);
    }
    std::memcpy(buf.writable_data(), data, len);
    buf.commit(len);
    frame.data = std::move(buf);
    frame.encoded_len = 0;
    return {};
}

bool quic_output_frame_ack_eliciting(QuicFrameType type) noexcept {
    return type != QuicFrameType::Padding && type != QuicFrameType::Ack && type != QuicFrameType::AckEcn &&
           type != QuicFrameType::ConnectionClose && type != QuicFrameType::ConnectionCloseApp;
}

bool quic_output_frame_retransmittable_on_loss(QuicFrameType type) noexcept {
    switch (type) {
        case QuicFrameType::Ack:
        case QuicFrameType::AckEcn:
        case QuicFrameType::Padding:
        case QuicFrameType::Ping:
        case QuicFrameType::PathChallenge:
        case QuicFrameType::PathResponse:
        case QuicFrameType::ConnectionClose:
        case QuicFrameType::ConnectionCloseApp:
            return false;

        case QuicFrameType::Crypto:
        case QuicFrameType::ResetStream:
        case QuicFrameType::StopSending:
        case QuicFrameType::NewToken:
        case QuicFrameType::Stream:
        case QuicFrameType::Stream1:
        case QuicFrameType::Stream2:
        case QuicFrameType::Stream3:
        case QuicFrameType::Stream4:
        case QuicFrameType::Stream5:
        case QuicFrameType::Stream6:
        case QuicFrameType::Stream7:
        case QuicFrameType::MaxData:
        case QuicFrameType::MaxStreamData:
        case QuicFrameType::MaxStreamsBidi:
        case QuicFrameType::MaxStreamsUni:
        case QuicFrameType::DataBlocked:
        case QuicFrameType::StreamDataBlocked:
        case QuicFrameType::StreamsBlockedBidi:
        case QuicFrameType::StreamsBlockedUni:
        case QuicFrameType::NewConnectionId:
        case QuicFrameType::RetireConnectionId:
        case QuicFrameType::HandshakeDone:
            return true;
    }
    return false;
}

} // namespace fiber::quic
