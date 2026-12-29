#include <fiber/quic/QuicDataReassembler.h>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <expected>
#include <limits>
#include <new>
#include <utility>

#include <fiber/common/Assert.h>
#include <fiber/common/IntrusiveRbTree.h>

namespace fiber::quic {

namespace {

constexpr std::size_t kIndexBuildThreshold = 32;
constexpr std::size_t kIndexSlabCapacity = 64;

} // namespace

struct QuicDataReassembler::OutOfOrderIndex {
    struct Entry {
        common::IntrusiveRbTreeHook hook{};
        mem::IoBufNode *extent = nullptr;
        std::uint64_t offset = 0;
        Entry *next_free = nullptr;
    };

    struct Slab {
        Slab *next = nullptr;
        Entry entries[kIndexSlabCapacity]{};
    };

    struct EntryLess {
        [[nodiscard]] bool operator()(const Entry *lhs, const Entry *rhs) const noexcept {
            return lhs->offset < rhs->offset;
        }
    };

    using Tree = common::IntrusiveRbTree<Entry, offsetof(Entry, hook), EntryLess>;

    Tree tree{};
    Entry *free_head = nullptr;
    Slab *slabs = nullptr;

    ~OutOfOrderIndex() {
        while (Entry *root = tree.root()) {
            tree.erase(*root);
        }
        Slab *slab = slabs;
        while (slab != nullptr) {
            Slab *next = slab->next;
            delete slab;
            slab = next;
        }
        slabs = nullptr;
        free_head = nullptr;
    }

    [[nodiscard]] static Entry *entry_from_hook(common::IntrusiveRbTreeHook *hook) noexcept {
        if (hook == nullptr || !hook->linked()) {
            return nullptr;
        }
        return reinterpret_cast<Entry *>(reinterpret_cast<std::uint8_t *>(hook) - offsetof(Entry, hook));
    }

    [[nodiscard]] static const Entry *entry_from_hook(const common::IntrusiveRbTreeHook *hook) noexcept {
        if (hook == nullptr || !hook->linked()) {
            return nullptr;
        }
        return reinterpret_cast<const Entry *>(reinterpret_cast<const std::uint8_t *>(hook) - offsetof(Entry, hook));
    }

    [[nodiscard]] Entry *alloc_entry() noexcept {
        if (free_head == nullptr) {
            auto *slab = new (std::nothrow) Slab();
            if (slab == nullptr) [[unlikely]] {
                return nullptr;
            }
            slab->next = slabs;
            slabs = slab;
            for (std::size_t i = kIndexSlabCapacity; i > 0; --i) {
                Entry &entry = slab->entries[i - 1];
                entry.next_free = free_head;
                free_head = &entry;
            }
        }
        Entry *entry = free_head;
        free_head = entry->next_free;
        entry->next_free = nullptr;
        return entry;
    }

    void release_entry(Entry *entry) noexcept {
        entry->extent = nullptr;
        entry->offset = 0;
        entry->next_free = free_head;
        free_head = entry;
    }

    [[nodiscard]] bool insert(mem::IoBufNode &extent) noexcept {
        Entry *entry = alloc_entry();
        if (entry == nullptr) [[unlikely]] {
            return false;
        }
        entry->extent = &extent;
        entry->offset = extent.offset;
        tree.insert(*entry);
        return true;
    }

    [[nodiscard]] Entry *find_exact(std::uint64_t offset) noexcept {
        Entry *node = tree.root();
        while (node != nullptr) {
            if (offset == node->offset) {
                return node;
            }
            node = offset < node->offset ? entry_from_hook(node->hook.left) : entry_from_hook(node->hook.right);
        }
        return nullptr;
    }

    void erase(std::uint64_t offset) noexcept {
        Entry *entry = find_exact(offset);
        FIBER_ASSERT(entry != nullptr);
        tree.erase(*entry);
        release_entry(entry);
    }

    [[nodiscard]] mem::IoBufNode *find_predecessor(std::uint64_t target) const noexcept {
        const Entry *node = tree.root();
        const Entry *best = nullptr;
        while (node != nullptr) {
            if (node->offset <= target) {
                best = node;
                if (node->offset == target) {
                    break;
                }
                node = entry_from_hook(node->hook.right);
            } else {
                node = entry_from_hook(node->hook.left);
            }
        }
        return best != nullptr ? best->extent : nullptr;
    }

    void update_min_offset(std::uint64_t old_offset, std::uint64_t new_offset) noexcept {
        Entry *min_entry = tree.minimum();
        FIBER_ASSERT(min_entry != nullptr);
        FIBER_ASSERT(min_entry->offset == old_offset);
        min_entry->offset = new_offset;
    }
};

QuicDataReassembler::QuicDataReassembler(mem::IoBufNodePool &pool) noexcept : QuicDataReassembler(pool, Options{}) {}

QuicDataReassembler::QuicDataReassembler(mem::IoBufNodePool &pool, Options options) noexcept { init(pool, options); }

QuicDataReassembler::~QuicDataReassembler() { discard_buffered(); }

void QuicDataReassembler::init(mem::IoBufNodePool &pool) noexcept { init(pool, Options{}); }

void QuicDataReassembler::init(mem::IoBufNodePool &pool, Options options) noexcept {
    FIBER_ASSERT(pool_ == nullptr || pool_ == &pool);
    clear();
    pool_ = &pool;
    buffer_limit_ = options.buffer_limit;
    max_active_extents_ = static_cast<std::uint32_t>(
            std::min<std::size_t>(options.max_active_extents, std::numeric_limits<std::uint32_t>::max()));
    buffer_accounting_ = options.buffer_accounting;
    storage_budget_ = options.storage_budget;
    compact_min_backing_capacity_ = static_cast<std::uint32_t>(
            std::min<std::size_t>(options.compact_min_backing_capacity, std::numeric_limits<std::uint32_t>::max()));
    compact_ratio_ = std::max<std::uint8_t>(options.compact_ratio, 1);
}

void QuicDataReassembler::discard_buffered() noexcept {
    destroy_index();
    if (pool_ == nullptr) {
        return;
    }
    while (head_ != nullptr) {
        mem::IoBufNode *next = head_->next;
        if (storage_budget_ != nullptr) {
            storage_budget_->release(head_->buf);
        }
        pool_->release(head_);
        head_ = next;
    }
    tail_ = nullptr;
    last_insert_ = nullptr;
    buffered_bytes_ = 0;
    active_extent_count_ = 0;
}

void QuicDataReassembler::clear() noexcept {
    discard_buffered();
    next_offset_ = 0;
}

common::IoResult<std::size_t> QuicDataReassembler::insert(std::uint64_t offset, mem::IoBuf data) noexcept {
    FIBER_ASSERT(pool_ != nullptr);

    const std::size_t data_len = data.readable();
    if ((data_len != 0 && !data) || offset > std::numeric_limits<std::uint64_t>::max() - data_len) [[unlikely]] {
        return std::unexpected(common::IoErr::Invalid);
    }

    const std::uint64_t original_end = offset + data_len;
    if (original_end <= next_offset_ || data_len == 0) {
        return 0;
    }

    if (offset < next_offset_) {
        const auto skip = static_cast<std::size_t>(next_offset_ - offset);
        data.consume(skip);
        offset = next_offset_;
    }

    const std::size_t retained_len = data.readable();
    const std::uint64_t data_end = offset + retained_len;
    const bool starts_at_next_offset = offset == next_offset_;

    LocateResult start{};
    InsertCost cost{};
    bool fast_single_hole = false;

    if (tail_ == nullptr || offset >= tail_->offset + tail_->buf.readable()) [[likely]] {
        start = {.prev = tail_, .cur = nullptr};
        cost = {.bytes = retained_len, .extents = 1};
        fast_single_hole = true;
    } else if (data_end <= head_->offset) {
        start = {.prev = nullptr, .cur = head_};
        cost = {.bytes = retained_len, .extents = 1};
        fast_single_hole = true;
    } else {
        start = locate(offset);
        auto computed = insert_cost(offset, retained_len, start);
        if (!computed) [[unlikely]] {
            return std::unexpected(computed.error());
        }
        cost = *computed;
    }

    if (cost.bytes > std::numeric_limits<std::size_t>::max() - buffered_bytes_) [[unlikely]] {
        return std::unexpected(common::IoErr::MessageTooLarge);
    }
    const std::size_t immediately_takeable_bytes =
            (buffer_accounting_ == BufferAccounting::OutOfOrderOnly && starts_at_next_offset) ? cost.bytes : 0;
    const std::size_t retained_after_insert = buffered_bytes_ + cost.bytes;
    if (immediately_takeable_bytes > retained_after_insert ||
        retained_after_insert - immediately_takeable_bytes > buffer_limit_) [[unlikely]] {
        return std::unexpected(common::IoErr::MessageTooLarge);
    }
    if ((!starts_at_next_offset || buffer_accounting_ == BufferAccounting::AllRetained) &&
        cost.extents > max_active_extents_ - std::min(active_extent_count_, max_active_extents_)) [[unlikely]] {
        if (cost.extents > max_active_extents_ || !compact_adjacent_extents() ||
            cost.extents > max_active_extents_ - std::min(active_extent_count_, max_active_extents_)) {
            return std::unexpected(common::IoErr::MessageTooLarge);
        }
        if (tail_ == nullptr || offset >= tail_->offset + tail_->buf.readable()) {
            start = {.prev = tail_, .cur = nullptr};
            fast_single_hole = true;
        } else if (data_end <= head_->offset) {
            start = {.prev = nullptr, .cur = head_};
            fast_single_hole = true;
        } else {
            start = locate(offset);
            fast_single_hole = false;
        }
    }
    if (cost.extents == 0) {
        return 0;
    }

    mem::IoBuf compacted;
    bool use_compacted = false;
    if (storage_budget_ != nullptr) {
        const bool amplified = compact_min_backing_capacity_ != std::numeric_limits<std::uint32_t>::max() &&
                               !storage_budget_->retains(data) && data.capacity() >= compact_min_backing_capacity_ &&
                               cost.bytes <= data.capacity() / compact_ratio_;
        if (!storage_budget_->compatible(data) || amplified) {
            auto compact = compact_missing(offset, data, cost.bytes, start);
            if (!compact) [[unlikely]] {
                return std::unexpected(compact.error());
            }
            compacted = std::move(*compact);
            use_compacted = true;
        }
    }

    mem::IoBufNode *reserved = reserve_nodes(cost.extents);
    if (reserved == nullptr) [[unlikely]] {
        return std::unexpected(common::IoErr::NoMem);
    }

    if (storage_budget_ != nullptr) {
        mem::IoBuf *backing = use_compacted ? &compacted : &data;
        const auto refs = static_cast<std::uint32_t>(cost.extents);
        bool retained_storage = storage_budget_->try_retain(*backing, refs);
        if (!retained_storage && !use_compacted && cost.bytes < data.capacity()) [[unlikely]] {
            auto compact = compact_missing(offset, data, cost.bytes, start);
            if (compact) {
                compacted = std::move(*compact);
                use_compacted = true;
                backing = &compacted;
                retained_storage = storage_budget_->try_retain(*backing, refs);
            }
        }
        if (!retained_storage) [[unlikely]] {
            release_nodes(reserved);
            return std::unexpected(common::IoErr::NoMem);
        }
    }

    if (fast_single_hole) [[likely]] {
        mem::IoBufNode *new_ext = reserved;
        new_ext->next = nullptr;
        new_ext->offset = offset;
        new_ext->buf = use_compacted ? std::move(compacted) : std::move(data);

        insert_after(start.prev, *new_ext);
        ++active_extent_count_;
        buffered_bytes_ += retained_len;

        mem::IoBufNode *inserted = new_ext;
        if (start.prev != nullptr && start.prev->offset + start.prev->buf.readable() == new_ext->offset &&
            try_merge_with_next(start.prev)) {
            inserted = start.prev;
        }
        try_merge_with_next(inserted);
        last_insert_ = inserted;
        maybe_build_index();
        return retained_len;
    }

    const std::uint64_t base_offset = offset;
    std::uint64_t cursor = offset;
    std::size_t retained = 0;
    std::size_t compacted_offset = 0;
    mem::IoBufNode *prev = start.prev;
    mem::IoBufNode *cur = start.cur;

    if (prev != nullptr) {
        const std::uint64_t prev_end = prev->offset + prev->buf.readable();
        if (prev_end > cursor) {
            cursor = std::min(prev_end, data_end);
        }
    }

    while (cursor < data_end) {
        while (cur != nullptr && cur->offset <= cursor) {
            const std::uint64_t cur_end = cur->offset + cur->buf.readable();
            if (cur_end > cursor) {
                cursor = std::min(cur_end, data_end);
                if (cursor >= data_end) {
                    break;
                }
            }
            prev = cur;
            cur = cur->next;
        }
        if (cursor >= data_end) {
            break;
        }

        const std::uint64_t next_start = cur != nullptr ? cur->offset : data_end;
        const std::uint64_t hole_end = std::min(next_start, data_end);
        FIBER_ASSERT(hole_end > cursor);
        FIBER_ASSERT(reserved != nullptr);

        mem::IoBufNode *new_ext = reserved;
        reserved = reserved->next;
        new_ext->next = nullptr;
        new_ext->offset = cursor;

        const std::size_t source_offset = static_cast<std::size_t>(cursor - base_offset);
        const std::size_t hole_len = static_cast<std::size_t>(hole_end - cursor);
        // The whole-buffer moves are confined to cost.extents == 1, which
        // makes this the loop's single (terminal) iteration; the retain_slice
        // arms only run in multi-extent flows where the source was never
        // moved from.
        // NOLINTBEGIN(bugprone-use-after-move)
        if (use_compacted && cost.extents == 1) {
            new_ext->buf = std::move(compacted);
        } else if (use_compacted) {
            new_ext->buf = compacted.retain_slice(compacted_offset, hole_len);
            compacted_offset += hole_len;
        } else if (cost.extents == 1 && source_offset == 0 && hole_len == data.readable()) {
            new_ext->buf = std::move(data);
        } else {
            new_ext->buf = data.retain_slice(source_offset, hole_len);
        }
        // NOLINTEND(bugprone-use-after-move)

        insert_after(prev, *new_ext);
        ++active_extent_count_;
        buffered_bytes_ += hole_len;
        retained += hole_len;

        mem::IoBufNode *inserted = new_ext;
        if (prev != nullptr && prev->offset + prev->buf.readable() == new_ext->offset && try_merge_with_next(prev)) {
            inserted = prev;
        }
        try_merge_with_next(inserted);
        prev = inserted;
        cur = prev->next;
        cursor = std::min(prev->offset + prev->buf.readable(), data_end);
        last_insert_ = prev;
    }

    FIBER_ASSERT(reserved == nullptr);
    maybe_build_index();
    return retained;
}

common::IoResult<std::size_t> QuicDataReassembler::take_contiguous(mem::IoBufChain &out,
                                                                   std::size_t max_bytes) noexcept {
    std::size_t taken = 0;
    while (max_bytes != 0 && head_ != nullptr && head_->offset == next_offset_) {
        mem::IoBufNode *extent = head_;
        const std::size_t readable = extent->buf.readable();
        const std::size_t take_bytes = std::min(readable, max_bytes);

        if (take_bytes == readable) [[likely]] {
            const std::uint64_t next_read = extent->offset + readable;
            buffered_bytes_ -= readable;
            max_bytes -= readable;
            taken += readable;
            unlink_after(nullptr, *extent);
            next_offset_ = next_read;
            if (storage_budget_ != nullptr) {
                storage_budget_->release(extent->buf);
            }
            if (!out.append_node(extent)) [[unlikely]] {
                return std::unexpected(common::IoErr::NoMem);
            }
            continue;
        }

        mem::IoBuf piece = extent->buf.retain_slice(0, take_bytes);
        if (!piece || !out.append(std::move(piece))) [[unlikely]] {
            return std::unexpected(common::IoErr::NoMem);
        }
        const std::uint64_t old_offset = extent->offset;
        extent->buf.consume(take_bytes);
        extent->offset += take_bytes;
        index_update_head_offset(old_offset, extent->offset);
        next_offset_ += take_bytes;
        buffered_bytes_ -= take_bytes;
        taken += take_bytes;
        break;
    }

    return taken;
}

QuicDataReassembler::LocateResult QuicDataReassembler::locate(std::uint64_t offset) const noexcept {
    if (head_ == nullptr) {
        return {};
    }
    if (offset < head_->offset) {
        return {.prev = nullptr, .cur = head_};
    }
    if (offset >= tail_->offset) {
        return {.prev = tail_, .cur = nullptr};
    }
    if (last_insert_ != nullptr && last_insert_->offset <= offset) {
        mem::IoBufNode *next = last_insert_->next;
        if (next == nullptr || next->offset > offset) {
            return {.prev = last_insert_, .cur = next};
        }
    }
    if (index_ != nullptr) {
        mem::IoBufNode *prev = index_->find_predecessor(offset);
        return {.prev = prev, .cur = prev != nullptr ? prev->next : head_};
    }

    mem::IoBufNode *prev = nullptr;
    mem::IoBufNode *cur = head_;
    if (last_insert_ != nullptr && last_insert_->offset <= offset) {
        prev = last_insert_;
        cur = last_insert_->next;
    }
    while (cur != nullptr && cur->offset <= offset) {
        prev = cur;
        cur = cur->next;
    }
    return {.prev = prev, .cur = cur};
}

common::IoResult<QuicDataReassembler::InsertCost>
QuicDataReassembler::insert_cost(std::uint64_t offset, std::size_t len, LocateResult start) const noexcept {
    if (offset > std::numeric_limits<std::uint64_t>::max() - len) [[unlikely]] {
        return std::unexpected(common::IoErr::Invalid);
    }

    const std::uint64_t data_end = offset + len;
    if (data_end <= next_offset_ || len == 0) {
        return InsertCost{};
    }

    InsertCost cost{};
    std::uint64_t cursor = offset;
    mem::IoBufNode *cur = start.cur;

    if (start.prev != nullptr) {
        const std::uint64_t prev_end = start.prev->offset + start.prev->buf.readable();
        if (prev_end > cursor) {
            cursor = std::min(prev_end, data_end);
        }
    }

    while (cursor < data_end) {
        while (cur != nullptr && cur->offset <= cursor) {
            const std::uint64_t cur_end = cur->offset + cur->buf.readable();
            if (cur_end > cursor) {
                cursor = std::min(cur_end, data_end);
                if (cursor >= data_end) {
                    return cost;
                }
            }
            cur = cur->next;
        }

        const std::uint64_t next_start = cur != nullptr ? cur->offset : data_end;
        const std::uint64_t hole_end = std::min(next_start, data_end);
        if (hole_end <= cursor) [[unlikely]] {
            return std::unexpected(common::IoErr::Invalid);
        }
        cost.bytes += static_cast<std::size_t>(hole_end - cursor);
        ++cost.extents;
        cursor = hole_end;
    }

    return cost;
}

common::IoResult<mem::IoBuf> QuicDataReassembler::compact_missing(std::uint64_t offset, const mem::IoBuf &data,
                                                                  std::size_t retained_bytes,
                                                                  LocateResult start) const noexcept {
    if (retained_bytes == 0 || offset > std::numeric_limits<std::uint64_t>::max() - data.readable()) [[unlikely]] {
        return std::unexpected(common::IoErr::Invalid);
    }

    mem::IoBuf compacted = mem::IoBuf::allocate_trackable(retained_bytes);
    if (!compacted) [[unlikely]] {
        return std::unexpected(common::IoErr::NoMem);
    }

    const std::uint64_t base_offset = offset;
    const std::uint64_t data_end = offset + data.readable();
    std::uint64_t cursor = offset;
    mem::IoBufNode *cur = start.cur;

    if (start.prev != nullptr) {
        const std::uint64_t prev_end = start.prev->offset + start.prev->buf.readable();
        if (prev_end > cursor) {
            cursor = std::min(prev_end, data_end);
        }
    }

    while (cursor < data_end) {
        while (cur != nullptr && cur->offset <= cursor) {
            const std::uint64_t cur_end = cur->offset + cur->buf.readable();
            if (cur_end > cursor) {
                cursor = std::min(cur_end, data_end);
                if (cursor >= data_end) {
                    break;
                }
            }
            cur = cur->next;
        }
        if (cursor >= data_end) {
            break;
        }

        const std::uint64_t next_start = cur != nullptr ? cur->offset : data_end;
        const std::uint64_t hole_end = std::min(next_start, data_end);
        if (hole_end <= cursor) [[unlikely]] {
            return std::unexpected(common::IoErr::Invalid);
        }

        const std::size_t source_offset = static_cast<std::size_t>(cursor - base_offset);
        const std::size_t hole_len = static_cast<std::size_t>(hole_end - cursor);
        std::memcpy(compacted.writable_data(), data.readable_data() + source_offset, hole_len);
        compacted.commit(hole_len);
        cursor = hole_end;
    }

    FIBER_ASSERT(compacted.readable() == retained_bytes);
    return compacted;
}

mem::IoBufNode *QuicDataReassembler::reserve_nodes(std::size_t count) noexcept {
    mem::IoBufNode *nodes = nullptr;
    for (std::size_t i = 0; i < count; ++i) {
        mem::IoBufNode *node = pool_->alloc();
        if (node == nullptr) [[unlikely]] {
            release_nodes(nodes);
            return nullptr;
        }
        node->next = nodes;
        nodes = node;
    }
    return nodes;
}

void QuicDataReassembler::release_nodes(mem::IoBufNode *nodes) noexcept {
    while (nodes != nullptr) {
        mem::IoBufNode *next = nodes->next;
        pool_->release(nodes);
        nodes = next;
    }
}

void QuicDataReassembler::insert_after(mem::IoBufNode *prev, mem::IoBufNode &extent) noexcept {
    if (prev == nullptr) {
        extent.next = head_;
        head_ = &extent;
        if (tail_ == nullptr) {
            tail_ = &extent;
        }
    } else {
        extent.next = prev->next;
        prev->next = &extent;
        if (tail_ == prev) {
            tail_ = &extent;
        }
    }
    index_insert(extent);
}

bool QuicDataReassembler::try_merge_with_next(mem::IoBufNode *extent) noexcept {
    if (extent == nullptr || extent->next == nullptr) {
        return false;
    }

    mem::IoBufNode *right = extent->next;
    if (extent->offset + extent->buf.readable() != right->offset ||
        !extent->buf.try_merge_adjacent(std::move(right->buf))) {
        return false;
    }

    index_erase(right->offset);
    extent->next = right->next;
    if (tail_ == right) {
        tail_ = extent;
    }
    if (last_insert_ == right) {
        last_insert_ = extent;
    }
    if (storage_budget_ != nullptr) {
        storage_budget_->release(extent->buf);
    }
    --active_extent_count_;
    pool_->release(right);
    return true;
}

bool QuicDataReassembler::compact_adjacent_extents() noexcept {
    if (head_ == nullptr || active_extent_count_ < 2) {
        return false;
    }

    bool compacted_any = false;
    mem::IoBufNode *node = head_;
    while (node != nullptr && node->next != nullptr) {
        std::size_t run_count = 1;
        std::size_t run_bytes = node->buf.readable();
        std::uint64_t expected_next = node->offset + run_bytes;
        mem::IoBufNode *end = node->next;
        while (end != nullptr && end->offset == expected_next) {
            const std::size_t len = end->buf.readable();
            if (len > std::numeric_limits<std::size_t>::max() - run_bytes) {
                break;
            }
            run_bytes += len;
            expected_next += len;
            ++run_count;
            end = end->next;
        }
        if (run_count < 2) {
            node = node->next;
            continue;
        }

        mem::IoBuf merged = storage_budget_ != nullptr ? mem::IoBuf::allocate_trackable(run_bytes)
                                                       : mem::IoBuf::allocate(run_bytes);
        if (!merged) [[unlikely]] {
            node = end;
            continue;
        }
        if (storage_budget_ != nullptr && !storage_budget_->try_retain(merged, 1)) [[unlikely]] {
            node = end;
            continue;
        }

        for (mem::IoBufNode *cur = node; cur != end; cur = cur->next) {
            const std::size_t len = cur->buf.readable();
            if (len != 0) {
                std::memcpy(merged.writable_data(), cur->buf.readable_data(), len);
                merged.commit(len);
            }
        }
        FIBER_ASSERT(merged.readable() == run_bytes);

        if (storage_budget_ != nullptr) {
            storage_budget_->release(node->buf);
        }
        node->buf = std::move(merged);

        mem::IoBufNode *cur = node->next;
        node->next = end;
        while (cur != end) {
            mem::IoBufNode *next = cur->next;
            index_erase(cur->offset);
            if (tail_ == cur) {
                tail_ = node;
            }
            if (last_insert_ == cur) {
                last_insert_ = node;
            }
            if (storage_budget_ != nullptr) {
                storage_budget_->release(cur->buf);
            }
            --active_extent_count_;
            pool_->release(cur);
            cur = next;
        }

        compacted_any = true;
        node = end;
    }

    return compacted_any;
}

void QuicDataReassembler::unlink_after(mem::IoBufNode *prev, mem::IoBufNode &extent) noexcept {
    index_erase(extent.offset);
    if (prev == nullptr) {
        head_ = extent.next;
    } else {
        prev->next = extent.next;
    }
    if (tail_ == &extent) {
        tail_ = prev;
    }
    if (last_insert_ == &extent) {
        last_insert_ = prev;
    }
    --active_extent_count_;
    if (active_extent_count_ == 0 && index_ != nullptr) {
        destroy_index();
    }
}

void QuicDataReassembler::destroy_index() noexcept {
    delete index_;
    index_ = nullptr;
}

void QuicDataReassembler::maybe_build_index() noexcept {
    if (index_ != nullptr || active_extent_count_ < kIndexBuildThreshold) {
        return;
    }
    auto *idx = new (std::nothrow) OutOfOrderIndex();
    if (idx == nullptr) [[unlikely]] {
        return;
    }
    for (mem::IoBufNode *node = head_; node != nullptr; node = node->next) {
        if (!idx->insert(*node)) [[unlikely]] {
            delete idx;
            return;
        }
    }
    index_ = idx;
}

void QuicDataReassembler::index_insert(mem::IoBufNode &extent) noexcept {
    if (index_ == nullptr) {
        return;
    }
    if (!index_->insert(extent)) [[unlikely]] {
        destroy_index();
    }
}

void QuicDataReassembler::index_erase(std::uint64_t offset) noexcept {
    if (index_ != nullptr) {
        index_->erase(offset);
    }
}

void QuicDataReassembler::index_update_head_offset(std::uint64_t old_offset, std::uint64_t new_offset) noexcept {
    if (index_ != nullptr) {
        index_->update_min_offset(old_offset, new_offset);
    }
}

} // namespace fiber::quic
