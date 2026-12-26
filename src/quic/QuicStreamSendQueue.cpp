#include <fiber/quic/QuicStreamSendQueue.h>

#include <algorithm>
#include <expected>

#include <fiber/common/Assert.h>
#include <fiber/quic/QuicCursor.h>
#include "quic/QuicTransportCodec.h"

namespace fiber::quic {

namespace {

constexpr std::uint8_t kStreamFrameFin = 0x01;
constexpr std::uint8_t kStreamFrameLen = 0x02;
constexpr std::uint8_t kStreamFrameOff = 0x04;

} // namespace
QuicStreamSendQueue::QuicStreamSendQueue(mem::IoBufNodePool &pool) noexcept : QuicStreamSendQueue(pool, Options{}) {}

QuicStreamSendQueue::QuicStreamSendQueue(mem::IoBufNodePool &pool, Options options) noexcept :
    pool_(&pool), buffer_limit_(options.buffer_limit) {}

void QuicStreamSendQueue::init(mem::IoBufNodePool &pool) noexcept { init(pool, Options{}); }

void QuicStreamSendQueue::init(mem::IoBufNodePool &pool, Options options) noexcept {
    FIBER_ASSERT(pool_ == nullptr);
    FIBER_ASSERT(head_ == nullptr);
    FIBER_ASSERT(tail_ == nullptr);
    FIBER_ASSERT(ready_head_ == nullptr);
    FIBER_ASSERT(ready_bytes_ == 0);
    FIBER_ASSERT(inflight_bytes_ == 0);
    FIBER_ASSERT(active_extent_count_ == 0);
    pool_ = &pool;
    buffer_limit_ = options.buffer_limit;
}

QuicStreamSendQueue::~QuicStreamSendQueue() { clear_extents(); }

common::IoResult<std::size_t> QuicStreamSendQueue::try_append(const mem::IoBuf &buf, bool fin) noexcept {
    const std::size_t bytes = buf.readable();
    auto checked = check_append_preconditions(bytes);
    if (!checked) {
        return std::unexpected(checked.error());
    }

    if (fin_acked_) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (fin_appended_ && (bytes > 0 || fin)) {
        return std::unexpected(common::IoErr::Invalid);
    }

    if (bytes > 0) {
        mem::IoBuf slice = buf.retain_slice(0, bytes);
        if (!slice) {
            return std::unexpected(common::IoErr::NoMem);
        }

        mem::IoBufNode *extent = pool_->alloc();
        if (extent == nullptr) {
            return std::unexpected(common::IoErr::NoMem);
        }

        extent->offset = total_appended_bytes_;
        extent->state = static_cast<std::uint8_t>(QuicSendExtentState::Ready);

        if (tail_ != nullptr && tail_->state == static_cast<std::uint8_t>(QuicSendExtentState::Ready) && tail_->buf &&
            slice.same_storage(tail_->buf) && tail_->buf.try_merge_adjacent(std::move(slice))) {
            pool_->release(extent);
        } else {
            // try_merge_adjacent consumes its rvalue only on success; on the
            // false path here slice is intact for the extent to take.
            // NOLINTNEXTLINE(bugprone-use-after-move)
            extent->buf = std::move(slice);
            extent->next = nullptr;
            if (tail_ != nullptr) {
                tail_->next = extent;
            } else {
                head_ = extent;
            }
            tail_ = extent;
            if (ready_head_ == nullptr) {
                ready_head_ = extent;
            }
            ++active_extent_count_;
        }

        ready_bytes_ += bytes;
        total_appended_bytes_ += bytes;
    }

    if (fin) {
        fin_appended_ = true;
        final_size_ = total_appended_bytes_;
    }

    return bytes;
}

common::IoResult<std::size_t> QuicStreamSendQueue::try_append_chain(mem::IoBufChain &chain,
                                                                    std::size_t max_bytes) noexcept {
    const std::size_t total_bytes = chain.readable_bytes();
    const std::size_t append_bytes = std::min(total_bytes, max_bytes);
    const bool append_fin = chain.complete() && append_bytes == total_bytes;
    auto checked = check_append_preconditions(append_bytes);
    if (!checked) {
        return std::unexpected(checked.error());
    }

    if (fin_acked_) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (fin_appended_ && (append_bytes > 0 || append_fin)) {
        return std::unexpected(common::IoErr::Invalid);
    }

    mem::IoBufNode *split_node = nullptr;
    if (append_bytes > 0 && append_bytes < total_bytes) {
        split_node = pool_->alloc();
        if (split_node == nullptr) {
            return std::unexpected(common::IoErr::NoMem);
        }
    }

    auto append_extent = [this](mem::IoBufNode *extent, std::size_t readable) noexcept {
        extent->offset = total_appended_bytes_;
        extent->state = static_cast<std::uint8_t>(QuicSendExtentState::Ready);
        extent->next = nullptr;

        if (tail_ != nullptr && tail_->state == static_cast<std::uint8_t>(QuicSendExtentState::Ready) && tail_->buf &&
            extent->buf.same_storage(tail_->buf) && tail_->buf.try_merge_adjacent(std::move(extent->buf))) {
            pool_->release(extent);
        } else {
            if (tail_ != nullptr) {
                tail_->next = extent;
            } else {
                head_ = extent;
            }
            tail_ = extent;
            if (ready_head_ == nullptr) {
                ready_head_ = extent;
            }
            ++active_extent_count_;
        }

        ready_bytes_ += readable;
        total_appended_bytes_ += readable;
    };

    std::size_t appended = 0;
    std::size_t remaining = append_bytes;
    while (remaining > 0) {
        mem::IoBuf *front = chain.front();
        if (front == nullptr) {
            break;
        }
        const std::size_t readable = front->readable();
        if (readable == 0) {
            mem::IoBufNode *empty_node = chain.pop_front_node();
            pool_->release(empty_node);
            continue;
        }
        if (readable <= remaining) {
            mem::IoBufNode *extent = chain.pop_front_node();
            append_extent(extent, readable);
            remaining -= readable;
            appended += readable;
        } else {
            FIBER_ASSERT(split_node != nullptr);
            split_node->buf = front->retain_slice(0, remaining);
            chain.consume(remaining);
            append_extent(split_node, remaining);
            split_node = nullptr;
            appended += remaining;
            remaining = 0;
        }
    }

    if (split_node != nullptr) {
        pool_->release(split_node);
    }

    if (append_bytes == total_bytes) {
        chain.drop_empty_front();
    }

    if (append_fin) {
        fin_appended_ = true;
        final_size_ = total_appended_bytes_;
        chain.clear_complete();
    }

    return appended;
}

common::IoResult<QuicStreamSendQueue::EncodedFrameResult>
QuicStreamSendQueue::encode_stream_frame(std::uint64_t stream_id, std::uint8_t *dst, std::size_t capacity) noexcept {
    EncodedFrameResult result{};
    if (reset_sent_) {
        return result;
    }

    mem::IoBufNode *cur = ready_head_;

    if (cur == nullptr) {
        // A fin-only STREAM frame at offset = final_size is deliverable while earlier
        // extents are still inflight: offsets are absolute and the peer reassembles
        // out of order, so the FIN must not wait for the body's ACK. Requiring
        // buffered_bytes() == 0 stranded the terminal frame on connections with no
        // further send activity after that ACK (response body never ends for the
        // client). Pending *ready* data still holds the FIN back so the final
        // extent can carry it instead (encode path below).
        if (!has_pending_fin() || ready_bytes_ > 0) {
            return result;
        }

        const std::uint64_t offset = final_size_;
        std::size_t base_hdr = 1 + quic_varint_len(stream_id) + quic_varint_len(0);
        if (offset > 0) {
            base_hdr += quic_varint_len(offset);
        }
        if (capacity < base_hdr) {
            return result;
        }

        QuicWriteCursor wc(dst, capacity);
        std::uint8_t type_byte = 0x08;
        if (offset > 0) {
            type_byte |= kStreamFrameOff;
        }
        // An omitted LEN consumes the rest of the packet, including any
        // following frames or padding. FIN-only must explicitly carry LEN=0.
        type_byte |= kStreamFrameFin | kStreamFrameLen;
        auto r = wc.write_u8(type_byte);
        if (!r) {
            return std::unexpected(r.error());
        }
        r = quic_write_varint(wc, stream_id);
        if (!r) {
            return std::unexpected(r.error());
        }
        if (offset > 0) {
            r = quic_write_varint(wc, offset);
            if (!r) {
                return std::unexpected(r.error());
            }
        }

        r = quic_write_varint(wc, 0);
        if (!r) {
            return std::unexpected(r.error());
        }

        result.offset = static_cast<std::size_t>(offset);
        result.data_len = 0;
        result.encoded_len = wc.offset();
        result.has_length = true;
        result.fin = true;
        result.encoded = true;
        fin_inflight_ = true;
        return result;
    }

    const std::size_t data_len = cur->buf.readable();
    std::size_t base_hdr = 1 + quic_varint_len(stream_id);
    if (cur->offset > 0) {
        base_hdr += quic_varint_len(cur->offset);
    }

    bool use_len = false;
    // Total under the if/else-if chain below: every path either assigns
    // actual_data or returns, so no initializer is needed.
    std::size_t actual_data;

    if (base_hdr < capacity) {
        const std::size_t remaining = capacity - base_hdr;
        const std::size_t len_bytes = quic_varint_len(data_len);

        if (len_bytes + data_len <= remaining) {
            use_len = true;
            actual_data = data_len;
        } else if (data_len >= remaining) {
            use_len = false;
            actual_data = remaining;
        } else if (remaining >= 2) {
            use_len = true;
            std::size_t max_data = remaining - 1;
            for (int i = 0; i < 2; ++i) {
                std::size_t revised = remaining - quic_varint_len(max_data);
                if (revised == max_data) {
                    break;
                }
                max_data = revised;
            }
            if (max_data == 0) {
                return result;
            }
            actual_data = std::min(max_data, data_len);
        } else {
            return result;
        }
    } else {
        return result;
    }

    const bool encode_fin =
            fin_appended_ && !fin_inflight_ && cur->offset <= final_size_ && actual_data == final_size_ - cur->offset;

    if (actual_data < data_len) {
        mem::IoBufNode *remainder = pool_->alloc();
        if (remainder == nullptr) {
            return std::unexpected(common::IoErr::NoMem);
        }
        remainder->offset = cur->offset + actual_data;
        remainder->state = static_cast<std::uint8_t>(QuicSendExtentState::Ready);
        remainder->buf = cur->buf.retain_slice(actual_data, data_len - actual_data);
        remainder->next = cur->next;
        cur->buf = cur->buf.retain_slice(0, actual_data);
        cur->next = remainder;
        if (cur == tail_) {
            tail_ = remainder;
        }
        ++active_extent_count_;
    }

    QuicWriteCursor wc(dst, capacity);
    std::uint8_t type_byte = 0x08;
    if (cur->offset > 0) {
        type_byte |= kStreamFrameOff;
    }
    if (use_len) {
        type_byte |= kStreamFrameLen;
    }
    if (encode_fin) {
        type_byte |= kStreamFrameFin;
    }

    auto r = wc.write_u8(type_byte);
    if (!r) {
        return std::unexpected(r.error());
    }
    r = quic_write_varint(wc, stream_id);
    if (!r) {
        return std::unexpected(r.error());
    }
    if (cur->offset > 0) {
        r = quic_write_varint(wc, cur->offset);
        if (!r) {
            return std::unexpected(r.error());
        }
    }
    if (use_len) {
        r = quic_write_varint(wc, actual_data);
        if (!r) {
            return std::unexpected(r.error());
        }
    }
    r = wc.write_bytes(cur->buf.readable_data(), actual_data);
    if (!r) {
        return std::unexpected(r.error());
    }

    cur->state = static_cast<std::uint8_t>(QuicSendExtentState::Inflight);
    ready_bytes_ -= actual_data;
    inflight_bytes_ += actual_data;

    while (ready_head_ != nullptr && ready_head_->state == static_cast<std::uint8_t>(QuicSendExtentState::Inflight)) {
        ready_head_ = ready_head_->next;
    }

    if (encode_fin) {
        fin_inflight_ = true;
    }

    result.offset = static_cast<std::size_t>(cur->offset);
    result.data_len = actual_data;
    result.encoded_len = wc.offset();
    result.has_length = use_len;
    result.fin = encode_fin;
    result.encoded = true;
    return result;
}

common::IoResult<void> QuicStreamSendQueue::mark_acked(std::size_t offset, std::size_t length,
                                                       bool encoded_fin) noexcept {
    if (reset_sent_) {
        return {};
    }

    if (length > 0) {
        const std::size_t end = offset + length;
        mem::IoBufNode *prev = nullptr;
        mem::IoBufNode *cur = head_;

        while (cur != nullptr) {
            if (static_cast<std::size_t>(cur->offset) >= end) {
                break;
            }
            mem::IoBufNode *next = cur->next;
            const std::size_t extent_end = static_cast<std::size_t>(cur->offset) + cur->buf.readable();

            if (cur->state == static_cast<std::uint8_t>(QuicSendExtentState::Inflight) &&
                static_cast<std::size_t>(cur->offset) >= offset && extent_end <= end) {

                if (prev != nullptr) {
                    prev->next = next;
                } else {
                    head_ = next;
                }
                if (cur == tail_) {
                    tail_ = prev;
                }

                inflight_bytes_ -= cur->buf.readable();
                pool_->release(cur);
                --active_extent_count_;
            } else {
                prev = cur;
            }

            cur = next;
        }
    }

    FIBER_ASSERT(ready_head_ == nullptr || ready_head_->state == static_cast<std::uint8_t>(QuicSendExtentState::Ready));

    if (encoded_fin) {
        fin_acked_ = true;
        fin_inflight_ = false;
    }

    return {};
}

common::IoResult<void> QuicStreamSendQueue::mark_failed(std::size_t offset, std::size_t length,
                                                        bool encoded_fin) noexcept {
    if (reset_sent_) {
        return {};
    }

    if (length > 0) {
        const std::size_t end = offset + length;
        mem::IoBufNode *prev = nullptr;
        mem::IoBufNode *cur = head_;
        mem::IoBufNode *first_ready = nullptr;

        while (cur != nullptr) {
            if (static_cast<std::size_t>(cur->offset) >= end) {
                break;
            }
            const std::size_t extent_end = static_cast<std::size_t>(cur->offset) + cur->buf.readable();

            if (cur->state == static_cast<std::uint8_t>(QuicSendExtentState::Inflight) &&
                static_cast<std::size_t>(cur->offset) >= offset && extent_end <= end) {

                cur->state = static_cast<std::uint8_t>(QuicSendExtentState::Ready);
                const std::size_t bytes = cur->buf.readable();
                inflight_bytes_ -= bytes;
                ready_bytes_ += bytes;

                if (prev != nullptr && try_merge_with_next(prev)) {
                    cur = prev;
                }
                try_merge_with_next(cur);
                if (first_ready == nullptr) {
                    first_ready = cur;
                }
            } else if (first_ready == nullptr && cur->state == static_cast<std::uint8_t>(QuicSendExtentState::Ready)) {
                first_ready = cur;
            }

            prev = cur;
            cur = cur->next;
        }

        if (first_ready != nullptr) {
            ready_head_ = first_ready;
        }
    }

    FIBER_ASSERT(ready_head_ == nullptr || ready_head_->state == static_cast<std::uint8_t>(QuicSendExtentState::Ready));

    if (encoded_fin) {
        fin_inflight_ = false;
    }

    return {};
}

common::IoResult<std::uint64_t> QuicStreamSendQueue::reset(std::uint64_t error_code) noexcept {
    if (reset_sent_) {
        return final_size_;
    }

    final_size_ = total_appended_bytes_;
    reset_error_code_ = error_code;
    reset_sent_ = true;
    fin_inflight_ = false;
    fin_acked_ = false;
    clear_extents();
    return final_size_;
}

std::size_t QuicStreamSendQueue::buffer_available() const noexcept {
    if (buffered_bytes() >= buffer_limit_) {
        return 0;
    }
    return buffer_limit_ - buffered_bytes();
}

common::IoErr QuicStreamSendQueue::terminal_append_error() const noexcept {
    if (reset_sent_) {
        return common::IoErr::BrokenPipe;
    }
    return common::IoErr::None;
}

common::IoResult<void> QuicStreamSendQueue::check_append_preconditions(std::size_t bytes) const noexcept {
    const common::IoErr terminal = terminal_append_error();
    if (terminal != common::IoErr::None) {
        return std::unexpected(terminal);
    }
    if (bytes > buffer_limit_) {
        return std::unexpected(common::IoErr::MessageTooLarge);
    }
    if (buffer_available() < bytes) {
        return std::unexpected(common::IoErr::WouldBlock);
    }
    return {};
}

void QuicStreamSendQueue::clear_extents() noexcept {
    if (pool_ == nullptr) {
        return;
    }
    mem::IoBufNode *cur = head_;
    while (cur != nullptr) {
        mem::IoBufNode *next = cur->next;
        pool_->release(cur);
        cur = next;
    }
    head_ = nullptr;
    tail_ = nullptr;
    ready_head_ = nullptr;
    ready_bytes_ = 0;
    inflight_bytes_ = 0;
    active_extent_count_ = 0;
}

bool QuicStreamSendQueue::try_merge_with_next(mem::IoBufNode *extent) noexcept {
    mem::IoBufNode *next = extent->next;
    if (next == nullptr) {
        return false;
    }
    if (extent->state != static_cast<std::uint8_t>(QuicSendExtentState::Ready) ||
        next->state != static_cast<std::uint8_t>(QuicSendExtentState::Ready)) {
        return false;
    }
    if (static_cast<std::size_t>(extent->offset) + extent->buf.readable() != static_cast<std::size_t>(next->offset)) {
        return false;
    }
    if (!extent->buf.same_storage(next->buf)) {
        return false;
    }
    if (!extent->buf.try_merge_adjacent(std::move(next->buf))) {
        return false;
    }

    extent->next = next->next;
    if (next == tail_) {
        tail_ = extent;
    }
    pool_->release(next);
    --active_extent_count_;
    return true;
}

} // namespace fiber::quic
