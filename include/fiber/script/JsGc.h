//
// Created by dear on 2025/12/30.
//

#ifndef FIBER_JSGC_H
#define FIBER_JSGC_H

#include <cstddef>
#include <cstdint>
#include <string_view>

#include "../common/mem/Allocator.h"
#include "../common/mem/BufPool.h"
#include "GcRootSet.h"
#include "JsValue.h"

namespace fiber::script {

struct GcHeader;
struct GcString;
class GcHeap;

namespace gc_detail {
void *gc_alloc_storage(GcHeap *heap, std::size_t bytes) noexcept;
void gc_free_storage(GcHeap *heap, void *ptr, std::size_t bytes) noexcept;
void gc_account_add(GcHeap *heap, std::size_t bytes) noexcept;
} // namespace gc_detail

enum class GcIterStep : std::uint8_t {
    Item,
    Done,
    Mutated,
};

class ConstValueHandle {
public:
    constexpr ConstValueHandle() noexcept = default;
    constexpr ConstValueHandle(std::nullptr_t) noexcept {}
    constexpr ConstValueHandle(fiber::script::JsValue *value) noexcept : value_(value) {}

    [[nodiscard]] const fiber::script::JsValue *get() const noexcept { return value_; }
    [[nodiscard]] const fiber::script::JsValue &operator*() const noexcept { return *value_; }
    [[nodiscard]] const fiber::script::JsValue *operator->() const noexcept { return value_; }
    [[nodiscard]] const fiber::script::JsValue &operator[](std::size_t index) const noexcept { return value_[index]; }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return value_ != nullptr; }

private:
    fiber::script::JsValue *value_ = nullptr;
};

class ValueHandle {
public:
    constexpr ValueHandle() noexcept = default;
    constexpr ValueHandle(std::nullptr_t) noexcept {}
    constexpr ValueHandle(fiber::script::JsValue *value) noexcept : value_(value) {}

    [[nodiscard]] fiber::script::JsValue *get() const noexcept { return value_; }
    [[nodiscard]] fiber::script::JsValue &operator*() const noexcept { return *value_; }
    [[nodiscard]] fiber::script::JsValue *operator->() const noexcept { return value_; }
    [[nodiscard]] fiber::script::JsValue &operator[](std::size_t index) const noexcept { return value_[index]; }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return value_ != nullptr; }
    [[nodiscard]] ConstValueHandle as_constant() const noexcept { return {value_}; }
    [[nodiscard]] operator ConstValueHandle() const noexcept { return as_constant(); }

private:
    fiber::script::JsValue *value_ = nullptr;
};

static_assert(sizeof(ConstValueHandle) == sizeof(fiber::script::JsValue *));
static_assert(sizeof(ValueHandle) == sizeof(fiber::script::JsValue *));

constexpr bool operator==(ConstValueHandle handle, std::nullptr_t) noexcept { return !handle; }
constexpr bool operator==(std::nullptr_t, ConstValueHandle handle) noexcept { return !handle; }
constexpr bool operator!=(ConstValueHandle handle, std::nullptr_t) noexcept { return static_cast<bool>(handle); }
constexpr bool operator!=(std::nullptr_t, ConstValueHandle handle) noexcept { return static_cast<bool>(handle); }
constexpr bool operator==(ValueHandle handle, std::nullptr_t) noexcept { return !handle; }
constexpr bool operator==(std::nullptr_t, ValueHandle handle) noexcept { return !handle; }
constexpr bool operator!=(ValueHandle handle, std::nullptr_t) noexcept { return static_cast<bool>(handle); }
constexpr bool operator!=(std::nullptr_t, ValueHandle handle) noexcept { return static_cast<bool>(handle); }

struct GcCollectStats {
    // Bytes remaining after collection, and bytes reclaimed by this collection.
    std::size_t total = 0;
    std::size_t freed = 0;
};

// Per-heap lifetime counters for GC objects and their backing storage, measured
// in requested bytes. Excludes string intern buckets, root handle pools, and
// allocator overhead. Counts memory blocks, not script objects. Successful
// allocations later rolled back are included; failed allocations are not.
struct GcHeapStats {
    std::uint64_t allocated_bytes_total = 0;
    std::uint64_t freed_bytes_total = 0;
    std::uint64_t allocation_count = 0;
    std::uint64_t free_count = 0;
    // GC-accounted bytes: object headers enter accounting when linked. During
    // construction, unlinked headers are included only in allocation counters.
    std::size_t current_bytes = 0;
    std::size_t peak_bytes = 0;
    // Completed mark/sweep cycles only, including cycles reclaiming zero bytes.
    // Deferred requests and heap destruction do not count as collections.
    std::uint64_t gc_count = 0;
    std::uint64_t gc_freed_bytes_total = 0;
};

class GcHeap final : public GcRootSource {
public:
    class LocalMark;
    class NoGcScope;

    GcHeap() noexcept;
    explicit GcHeap(fiber::mem::BufPool &pool) noexcept;
    ~GcHeap() override;
    GcHeap(const GcHeap &) = delete;
    GcHeap &operator=(const GcHeap &) = delete;
    GcHeap(GcHeap &&) = delete;
    GcHeap &operator=(GcHeap &&) = delete;

    [[nodiscard]] GcHeap &heap() noexcept { return *this; }
    [[nodiscard]] const GcHeap &heap() const noexcept { return *this; }
    [[nodiscard]] GcRootSet &roots() noexcept { return roots_; }
    [[nodiscard]] const GcRootSet &roots() const noexcept { return roots_; }

    [[nodiscard]] ValueHandle local_value() noexcept;
    [[nodiscard]] ValueHandle global_value() noexcept;

    void visit_roots(fiber::script::GcRootVisitor &visitor) noexcept override;

    GcCollectStats collect() noexcept;
    // Read on the heap's owning thread; returns an independent value snapshot.
    [[nodiscard]] GcHeapStats stats() const noexcept;
    void maybe_collect_for_alloc(std::size_t bytes) noexcept;
    [[nodiscard]] bool no_gc_active() const noexcept { return no_gc_depth_ != 0; }

    // Limit on GC-accounted bytes; 0 means unlimited. An allocation past it fails as if the
    // allocator were out of memory.
    void set_max_bytes(std::size_t max_bytes) noexcept;
    [[nodiscard]] std::size_t max_bytes() const noexcept { return max_bytes_; }
    // Whether size more bytes fit under max_bytes(), collecting first when they do not and
    // collecting could help. An allocation cannot collect for itself (it runs inside a
    // NoGcScope), so a large one should ask first, outside any scope and with every live
    // value rooted, or garbage may get it refused. True is not a promise that the allocator
    // will succeed.
    [[nodiscard]] bool ensure_can_alloc(std::size_t size) noexcept;

    GcHeader *head = nullptr;
    std::size_t bytes = 0;
    std::size_t threshold = 1 << 20;
    GcMark live_mark = GcMark::GcMark_0;
    mem::Allocator alloc;
    GcString **string_intern_buckets = nullptr;
    std::size_t string_intern_bucket_count = 0;
    std::size_t string_intern_size = 0;

private:
    struct ValueBlock {
        ValueBlock *next = nullptr;
        fiber::script::JsValue slots[8];
    };

    struct LocalState {
        ValueBlock *block = nullptr;
        fiber::script::JsValue *top = nullptr;
    };

    friend class LocalMark;
    friend void *gc_detail::gc_alloc_storage(GcHeap *heap, std::size_t bytes) noexcept;
    friend void gc_detail::gc_free_storage(GcHeap *heap, void *ptr, std::size_t bytes) noexcept;
    friend void gc_detail::gc_account_add(GcHeap *heap, std::size_t bytes) noexcept;

    void limit_threshold() noexcept;
    [[nodiscard]] LocalState mark_local() const noexcept;
    void restore_local(LocalState state) noexcept;
    void enter_no_gc() noexcept;
    void leave_no_gc(bool defer_collect) noexcept;
    [[nodiscard]] ValueBlock *alloc_value_block() noexcept;
    [[nodiscard]] ValueBlock *acquire_local_block() noexcept;
    [[nodiscard]] ValueBlock *acquire_global_block() noexcept;
    static void reset_block(ValueBlock *block) noexcept;
    void recycle_local_blocks(ValueBlock *first) noexcept;

    fiber::script::GcRootSet roots_;
    fiber::mem::BufPool owned_pool_;
    fiber::mem::BufPool *pool_ = nullptr;

    ValueBlock *local_head_ = nullptr;
    ValueBlock *local_current_ = nullptr;
    ValueBlock *local_free_ = nullptr;
    fiber::script::JsValue *local_top_ = nullptr;
    fiber::script::JsValue *local_end_ = nullptr;

    ValueBlock *global_head_ = nullptr;
    ValueBlock *global_current_ = nullptr;
    fiber::script::JsValue *global_top_ = nullptr;
    fiber::script::JsValue *global_end_ = nullptr;

    std::uint32_t no_gc_depth_ = 0;
    bool gc_pending_ = false;
    bool collecting_ = false;

    std::uint64_t allocated_bytes_total_ = 0;
    std::uint64_t freed_bytes_total_ = 0;
    std::uint64_t allocation_count_ = 0;
    std::uint64_t free_count_ = 0;
    std::size_t peak_bytes_ = 0;
    std::size_t max_bytes_ = 0;
    std::uint64_t gc_count_ = 0;
    std::uint64_t gc_freed_bytes_total_ = 0;
};

class GcHeap::LocalMark {
public:
    explicit LocalMark(GcHeap &heap) noexcept;
    LocalMark(const LocalMark &) = delete;
    LocalMark &operator=(const LocalMark &) = delete;
    LocalMark(LocalMark &&other) noexcept;
    LocalMark &operator=(LocalMark &&other) noexcept;
    ~LocalMark();

    void reset() noexcept;

private:
    GcHeap *heap_ = nullptr;
    LocalState state_{};
};

class GcHeap::NoGcScope {
public:
    // defer_collect: when exiting the outermost scope, drop a pending collection
    // instead of running it. Use for regions whose allocations are guaranteed to
    // stay rooted (so a collection in/after the region reclaims nothing); the next
    // threshold-driven allocation re-evaluates naturally. Default keeps the
    // historical "collect on exit if pending" behavior.
    explicit NoGcScope(GcHeap &heap, bool defer_collect = false) noexcept;
    NoGcScope(const NoGcScope &) = delete;
    NoGcScope &operator=(const NoGcScope &) = delete;
    NoGcScope(NoGcScope &&other) noexcept;
    NoGcScope &operator=(NoGcScope &&other) noexcept;
    ~NoGcScope();

    void reset() noexcept;

private:
    GcHeap *heap_ = nullptr;
    bool defer_collect_ = false;
};

using GcByteStringWriter = bool (*)(std::uint8_t *dst, std::size_t len, void *ctx) noexcept;
using GcUtf16StringWriter = bool (*)(char16_t *dst, std::size_t len, void *ctx) noexcept;

bool gc_make_string(GcHeap *heap, ValueHandle out, const char *data, std::size_t len) noexcept;
// Byte-string inputs are Latin-1 code units and are transcoded to the heap's
// canonical WTF-8 representation.
bool gc_make_string_bytes(GcHeap *heap, ValueHandle out, const std::uint8_t *data, std::size_t len) noexcept;
bool gc_make_string_bytes_uninit(GcHeap *heap, ValueHandle out, std::size_t len, GcByteStringWriter writer,
                                 void *ctx) noexcept;
// UTF-16 inputs preserve isolated surrogate code units internally; strict
// UTF-8 output APIs reject strings that still contain them.
bool gc_make_string_utf16(GcHeap *heap, ValueHandle out, const char16_t *data, std::size_t len) noexcept;
bool gc_make_string_utf16_uninit(GcHeap *heap, ValueHandle out, std::size_t len, GcUtf16StringWriter writer,
                                 void *ctx) noexcept;
bool gc_make_binary(GcHeap *heap, ValueHandle out, const std::uint8_t *data, std::size_t len) noexcept;
bool gc_make_array(GcHeap *heap, ValueHandle out, std::size_t capacity) noexcept;
bool gc_make_object(GcHeap *heap, ValueHandle out, std::size_t capacity) noexcept;
bool gc_make_exception(GcHeap *heap, ValueHandle out, std::int64_t position, const char *name, std::size_t name_len,
                       const char *message, std::size_t message_len, JsValue meta) noexcept;
bool gc_make_exception(GcHeap *heap, ValueHandle out, std::int64_t position, const char *name, std::size_t name_len,
                       const char *message, std::size_t message_len) noexcept;
bool gc_make_empty_iterator(GcHeap *heap, ValueHandle out) noexcept;
bool gc_make_array_iterator(GcHeap *heap, ValueHandle out, ConstValueHandle array) noexcept;
bool gc_make_object_iterator(GcHeap *heap, ValueHandle out, ConstValueHandle object) noexcept;

// Zero-copy UTF-8 view into a well-formed heap string; remains valid until the string can be collected.
bool gc_string_utf8_view(ConstValueHandle value, std::string_view &out) noexcept;
bool gc_array_get(ConstValueHandle array, std::size_t index, ValueHandle out) noexcept;
bool gc_array_set(GcHeap *heap, ValueHandle array, std::size_t index, JsValue value) noexcept;
bool gc_array_push(GcHeap *heap, ValueHandle array, JsValue value) noexcept;
bool gc_array_pop(ValueHandle array, ValueHandle out) noexcept;
bool gc_array_insert(GcHeap *heap, ValueHandle array, std::size_t index, JsValue value) noexcept;
bool gc_array_remove(ValueHandle array, std::size_t index, ValueHandle out) noexcept;
bool gc_object_set(GcHeap *heap, ValueHandle object, JsValue key, JsValue value) noexcept;
bool gc_object_set_key(GcHeap *heap, ValueHandle object, const char *key, std::size_t key_len, JsValue value) noexcept;
bool gc_object_get(GcHeap *heap, ConstValueHandle object, JsValue key, ValueHandle out) noexcept;
bool gc_object_get_key(GcHeap *heap, ConstValueHandle object, const char *key, std::size_t key_len,
                       ValueHandle out) noexcept;
bool gc_object_remove(GcHeap *heap, ValueHandle object, JsValue key) noexcept;
bool gc_object_remove_key(GcHeap *heap, ValueHandle object, const char *key, std::size_t key_len) noexcept;
GcIterStep gc_iterator_next(GcHeap *heap, ValueHandle iter) noexcept;

} // namespace fiber::script

#endif // FIBER_JSGC_H
