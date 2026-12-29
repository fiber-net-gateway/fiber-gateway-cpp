#ifndef FIBER_QUIC_QUIC_DATA_REASSEMBLER_H
#define FIBER_QUIC_QUIC_DATA_REASSEMBLER_H

#include <cstddef>
#include <cstdint>
#include <limits>

#include "../common/IoError.h"
#include "../common/NonCopyable.h"
#include "../common/NonMovable.h"
#include "../common/mem/IoBufChain.h"

namespace fiber::quic {

inline constexpr std::size_t kQuicMaxCryptoBuffered =
        static_cast<const std::size_t>(static_cast<const std::size_t>(static_cast<const std::size_t>(64 * 1024)));
inline constexpr std::size_t kQuicCryptoRecvMaxActiveExtents = 1024;
inline constexpr std::size_t kQuicRecvCompactMinBackingCapacity =
        static_cast<const std::size_t>(static_cast<const std::size_t>(static_cast<const std::size_t>(4 * 1024)));
inline constexpr std::uint8_t kQuicRecvCompactRatio = 4;

class QuicDataReassembler : public common::NonCopyable, public common::NonMovable {
public:
    enum class BufferAccounting : std::uint8_t {
        AllRetained,
        OutOfOrderOnly,
    };

    struct Options {
        std::size_t buffer_limit = kQuicMaxCryptoBuffered;
        std::size_t max_active_extents = kQuicCryptoRecvMaxActiveExtents;
        BufferAccounting buffer_accounting = BufferAccounting::OutOfOrderOnly;
        mem::IoBufStorageBudget *storage_budget = nullptr;
        std::size_t compact_min_backing_capacity = kQuicRecvCompactMinBackingCapacity;
        std::uint8_t compact_ratio = kQuicRecvCompactRatio;
    };

    QuicDataReassembler() noexcept = default;
    explicit QuicDataReassembler(mem::IoBufNodePool &pool) noexcept;
    QuicDataReassembler(mem::IoBufNodePool &pool, Options options) noexcept;
    ~QuicDataReassembler();

    void init(mem::IoBufNodePool &pool) noexcept;
    void init(mem::IoBufNodePool &pool, Options options) noexcept;
    void discard_buffered() noexcept;
    void clear() noexcept;

    [[nodiscard]] common::IoResult<std::size_t> insert(std::uint64_t offset, mem::IoBuf data) noexcept;
    [[nodiscard]] common::IoResult<std::size_t>
    take_contiguous(mem::IoBufChain &out, std::size_t max_bytes = std::numeric_limits<std::size_t>::max()) noexcept;

    [[nodiscard]] std::uint64_t next_offset() const noexcept { return next_offset_; }
    [[nodiscard]] std::size_t buffered_bytes() const noexcept { return buffered_bytes_; }
    [[nodiscard]] std::size_t buffer_limit() const noexcept { return buffer_limit_; }
    [[nodiscard]] std::size_t active_extent_count() const noexcept { return active_extent_count_; }
    [[nodiscard]] std::size_t retained_storage_capacity() const noexcept {
        return storage_budget_ != nullptr ? storage_budget_->retained_capacity() : 0;
    }
    [[nodiscard]] bool has_contiguous_data() const noexcept {
        return head_ != nullptr && head_->offset == next_offset_ && head_->buf.readable() != 0;
    }
    [[nodiscard]] bool initialized() const noexcept { return pool_ != nullptr; }

private:
    struct OutOfOrderIndex;

    struct InsertCost {
        std::size_t bytes = 0;
        std::size_t extents = 0;
    };

    struct LocateResult {
        mem::IoBufNode *prev = nullptr;
        mem::IoBufNode *cur = nullptr;
    };

    [[nodiscard]] LocateResult locate(std::uint64_t offset) const noexcept;
    [[nodiscard]] common::IoResult<InsertCost> insert_cost(std::uint64_t offset, std::size_t len,
                                                           LocateResult start) const noexcept;
    [[nodiscard]] common::IoResult<mem::IoBuf> compact_missing(std::uint64_t offset, const mem::IoBuf &data,
                                                               std::size_t retained_bytes,
                                                               LocateResult start) const noexcept;
    [[nodiscard]] mem::IoBufNode *reserve_nodes(std::size_t count) noexcept;
    void release_nodes(mem::IoBufNode *nodes) noexcept;
    void insert_after(mem::IoBufNode *prev, mem::IoBufNode &extent) noexcept;
    bool try_merge_with_next(mem::IoBufNode *extent) noexcept;
    bool compact_adjacent_extents() noexcept;
    void unlink_after(mem::IoBufNode *prev, mem::IoBufNode &extent) noexcept;
    void destroy_index() noexcept;
    void maybe_build_index() noexcept;
    void index_insert(mem::IoBufNode &extent) noexcept;
    void index_erase(std::uint64_t offset) noexcept;
    void index_update_head_offset(std::uint64_t old_offset, std::uint64_t new_offset) noexcept;

    mem::IoBufNodePool *pool_ = nullptr;
    mem::IoBufNode *head_ = nullptr;
    mem::IoBufNode *tail_ = nullptr;
    mem::IoBufNode *last_insert_ = nullptr;
    OutOfOrderIndex *index_ = nullptr;
    mem::IoBufStorageBudget *storage_budget_ = nullptr;
    std::size_t buffer_limit_ = kQuicMaxCryptoBuffered;
    std::size_t buffered_bytes_ = 0;
    std::uint64_t next_offset_ = 0;
    std::uint32_t max_active_extents_ = static_cast<std::uint32_t>(kQuicCryptoRecvMaxActiveExtents);
    std::uint32_t active_extent_count_ = 0;
    std::uint32_t compact_min_backing_capacity_ = static_cast<std::uint32_t>(kQuicRecvCompactMinBackingCapacity);
    BufferAccounting buffer_accounting_ = BufferAccounting::OutOfOrderOnly;
    std::uint8_t compact_ratio_ = kQuicRecvCompactRatio;
};

} // namespace fiber::quic

#endif // FIBER_QUIC_QUIC_DATA_REASSEMBLER_H
