#include <fiber/quic/QuicStreamRecvQueue.h>

#include <algorithm>
#include <expected>
#include <limits>
#include <utility>

#include <fiber/common/Assert.h>

namespace fiber::quic {

namespace {

constexpr std::uint64_t kQuicMaxFlowControlLimit = (1ULL << 62U) - 1U;

QuicDataReassembler::Options reassembler_options(QuicStreamRecvQueue::Options options) noexcept {
    return {
            .buffer_limit = options.buffer_limit,
            .max_active_extents = kQuicStreamRecvMaxActiveExtents,
            .buffer_accounting = QuicDataReassembler::BufferAccounting::AllRetained,
            .storage_budget = options.storage_budget,
    };
}

} // namespace

QuicStreamRecvQueue::QuicStreamRecvQueue(mem::IoBufNodePool &pool) noexcept : QuicStreamRecvQueue(pool, Options{}) {}

QuicStreamRecvQueue::QuicStreamRecvQueue(mem::IoBufNodePool &pool, Options options) noexcept :
    low_water_(std::min(options.low_water, options.buffer_limit)), reassembler_(pool, reassembler_options(options)),
    max_stream_data_(options.max_stream_data) {}

void QuicStreamRecvQueue::init(mem::IoBufNodePool &pool) noexcept { init(pool, Options{}); }

void QuicStreamRecvQueue::init(mem::IoBufNodePool &pool, Options options) noexcept {
    FIBER_ASSERT(!initialized());
    reassembler_.init(pool, reassembler_options(options));
    low_water_ = std::min(options.low_water, options.buffer_limit);
    max_stream_data_ = options.max_stream_data;
}

QuicStreamRecvQueue::~QuicStreamRecvQueue() = default;

common::IoResult<std::size_t> QuicStreamRecvQueue::recv_stream_data(std::uint64_t offset, mem::IoBuf data,
                                                                    bool fin) noexcept {
    const std::size_t data_len = data.readable();
    if ((data_len != 0 && !data) || offset > std::numeric_limits<std::uint64_t>::max() - data_len) [[unlikely]] {
        return std::unexpected(common::IoErr::Invalid);
    }

    const std::uint64_t end = offset + data_len;
    if (end > max_stream_data_) [[unlikely]] {
        return std::unexpected(common::IoErr::MessageTooLarge);
    }

    if (has_final_size_ && (end > received_end_offset_ || (fin && end != received_end_offset_))) [[unlikely]] {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (fin && end < received_end_offset_) [[unlikely]] {
        return std::unexpected(common::IoErr::Invalid);
    }

    if (reset_received_ || stop_sending_) {
        received_end_offset_ = std::max(received_end_offset_, end);
        if (fin) {
            auto fixed = set_final_size_from_fin(end);
            if (!fixed) [[unlikely]] {
                return std::unexpected(fixed.error());
            }
        }
        return 0;
    }

    auto inserted = reassembler_.insert(offset, std::move(data));
    if (!inserted) [[unlikely]] {
        return std::unexpected(inserted.error());
    }
    if (fin) {
        auto fixed = set_final_size_from_fin(end);
        if (!fixed) [[unlikely]] {
            return std::unexpected(fixed.error());
        }
    }
    received_end_offset_ = std::max(received_end_offset_, end);
    return *inserted;
}

common::IoResult<void> QuicStreamRecvQueue::recv_reset(std::uint64_t error_code, std::uint64_t final_size) noexcept {
    if (received_end_offset_ > final_size) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (!has_final_size_ && final_size > max_stream_data_) [[unlikely]] {
        return std::unexpected(common::IoErr::MessageTooLarge);
    }
    auto fixed = set_final_size_from_reset(final_size);
    if (!fixed) {
        return std::unexpected(fixed.error());
    }
    reset_error_code_ = error_code;
    reset_received_ = true;
    reassembler_.discard_buffered();
    return {};
}

void QuicStreamRecvQueue::stop_receiving(std::uint64_t error_code, common::IoErr terminal) noexcept {
    if (stop_sending_) {
        return;
    }
    stop_error_code_ = error_code;
    stop_terminal_ = terminal;
    stop_sending_ = true;
    reassembler_.discard_buffered();
}

common::IoResult<std::size_t> QuicStreamRecvQueue::try_take(std::size_t max_bytes, mem::IoBufChain &out) noexcept {
    const common::IoErr terminal = terminal_read_error();
    if (terminal != common::IoErr::None) {
        return std::unexpected(terminal);
    }
    if (max_bytes == 0) {
        return 0;
    }

    auto taken = reassembler_.take_contiguous(out, max_bytes);
    if (!taken) [[unlikely]] {
        return std::unexpected(taken.error());
    }
    if (finished()) {
        out.mark_complete();
    }
    if (*taken == 0 && !out.complete()) {
        return std::unexpected(common::IoErr::WouldBlock);
    }
    return *taken;
}

void QuicStreamRecvQueue::update_max_stream_data(std::uint64_t limit) noexcept {
    max_stream_data_ = std::max(limit, max_stream_data_);
}

std::uint64_t QuicStreamRecvQueue::next_max_stream_data_limit() const noexcept {
    if (next_read_offset() >= kQuicMaxFlowControlLimit ||
        buffer_limit() > kQuicMaxFlowControlLimit - next_read_offset()) {
        return kQuicMaxFlowControlLimit;
    }
    return next_read_offset() + buffer_limit();
}

bool QuicStreamRecvQueue::should_extend_max_stream_data() const noexcept {
    if (reset_received_ || stop_sending_ || has_final_size_) {
        return false;
    }
    return max_stream_data_ <= next_read_offset() || max_stream_data_ - next_read_offset() < low_water_;
}

common::IoResult<void> QuicStreamRecvQueue::set_final_size_from_fin(std::uint64_t final_size) noexcept {
    if (has_final_size_ && received_end_offset_ != final_size) {
        return std::unexpected(common::IoErr::Invalid);
    }
    received_end_offset_ = final_size;
    has_final_size_ = true;
    fin_received_ = true;
    return {};
}

common::IoResult<void> QuicStreamRecvQueue::set_final_size_from_reset(std::uint64_t final_size) noexcept {
    if (has_final_size_ && received_end_offset_ != final_size) {
        return std::unexpected(common::IoErr::Invalid);
    }
    received_end_offset_ = final_size;
    has_final_size_ = true;
    return {};
}

bool QuicStreamRecvQueue::can_take_now() const noexcept {
    return terminal_read_error() != common::IoErr::None || reassembler_.has_contiguous_data() || finished();
}

common::IoErr QuicStreamRecvQueue::terminal_read_error() const noexcept {
    if (stop_sending_) {
        return stop_terminal_;
    }
    if (reset_received_) {
        return common::IoErr::ConnReset;
    }
    return common::IoErr::None;
}

} // namespace fiber::quic
