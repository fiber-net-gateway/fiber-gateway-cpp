//
// Created by dear on 2025/12/30.
//

#include <fiber/script/gc/GcInternal.h>

#include <fiber/common/Assert.h>

#include <algorithm>
#include <cstring>
#include <new>
#include <utility>

namespace fiber::script {

using namespace gc_detail;

GcBinary *gc_new_binary(GcHeap *heap, const std::uint8_t *data, std::size_t len) noexcept {
    FIBER_ASSERT(heap->no_gc_active());
    auto *hdr = gc_alloc_raw(heap, sizeof(GcBinary), GcHeapKind::Binary);
    if (!hdr) {
        return nullptr;
    }
    auto *bin = reinterpret_cast<GcBinary *>(hdr);
    bin->len = len;
    bin->data = nullptr;
    if (len > 0 && !data) {
        gc_free_storage(heap, bin, sizeof(GcBinary));
        return nullptr;
    }
    if (len > 0) {
        bin->data = static_cast<std::uint8_t *>(gc_alloc_extra(heap, len));
        if (!bin->data) {
            gc_free_storage(heap, bin, sizeof(GcBinary));
            return nullptr;
        }
        std::memcpy(bin->data, data, len);
    }
    gc_link(heap, hdr);
    return bin;
}

// Two-phase companion to gc_new_binary (mirrors gc_new_string_wtf8_uninit): the
// caller fills bin->data afterwards. len == 0 yields a data-less binary.
GcBinary *gc_new_binary_uninit(GcHeap *heap, std::size_t len) noexcept {
    FIBER_ASSERT(heap->no_gc_active());
    auto *hdr = gc_alloc_raw(heap, sizeof(GcBinary), GcHeapKind::Binary);
    if (!hdr) {
        return nullptr;
    }
    auto *bin = reinterpret_cast<GcBinary *>(hdr);
    bin->len = len;
    bin->data = nullptr;
    if (len > 0) {
        bin->data = static_cast<std::uint8_t *>(gc_alloc_extra(heap, len));
        if (!bin->data) {
            gc_free_storage(heap, bin, sizeof(GcBinary));
            return nullptr;
        }
    }
    gc_link(heap, hdr);
    return bin;
}

GcArray *gc_new_array(GcHeap *heap, std::size_t capacity) noexcept {
    FIBER_ASSERT(heap->no_gc_active());
    auto *hdr = gc_alloc_raw(heap, sizeof(GcArray), GcHeapKind::Array);
    if (!hdr) {
        return nullptr;
    }
    auto *arr = reinterpret_cast<GcArray *>(hdr);
    arr->size = 0;
    arr->capacity = capacity;
    arr->version = 0;
    arr->elems = nullptr;
    if (capacity > 0) {
        arr->elems = static_cast<JsValue *>(gc_alloc_extra(heap, array_storage_bytes(capacity)));
        if (!arr->elems) {
            gc_free_storage(heap, arr, sizeof(GcArray));
            return nullptr;
        }
        for (std::size_t i = 0; i < capacity; ++i) {
            std::construct_at(&arr->elems[i]);
        }
    }
    gc_link(heap, hdr);
    return arr;
}

bool gc_array_reserve(GcHeap *heap, GcArray *arr, std::size_t expected) noexcept {
    if (!arr) {
        return false;
    }
    FIBER_ASSERT(heap->no_gc_active());
    if (expected <= arr->capacity) {
        return true;
    }
    std::size_t new_capacity = arr->capacity ? arr->capacity * 2 : 1;
    while (new_capacity < expected) {
        new_capacity *= 2;
    }
    auto *new_elems = static_cast<JsValue *>(gc_alloc_extra(heap, array_storage_bytes(new_capacity)));
    if (!new_elems) {
        return false;
    }
    for (std::size_t i = 0; i < new_capacity; ++i) {
        std::construct_at(&new_elems[i]);
    }
    for (std::size_t i = 0; i < arr->size; ++i) {
        new_elems[i] = arr->elems[i];
    }
    if (arr->elems) {
        for (std::size_t i = 0; i < arr->capacity; ++i) {
            std::destroy_at(&arr->elems[i]);
        }
        gc_free_extra(heap, arr->elems, array_storage_bytes(arr->capacity));
    }
    arr->elems = new_elems;
    arr->capacity = new_capacity;
    return true;
}

const JsValue *gc_array_get(const GcArray *arr, std::size_t index) noexcept {
    if (!arr || index >= arr->size) {
        return nullptr;
    }
    return &arr->elems[index];
}

bool gc_array_set(GcHeap *heap, GcArray *arr, std::size_t index, JsValue value) noexcept {
    if (!arr) {
        return false;
    }
    FIBER_ASSERT(heap->no_gc_active());
    if (index < arr->size) {
        arr->elems[index] = value;
        return true;
    }
    if (!gc_array_reserve(heap, arr, index + 1)) {
        return false;
    }
    while (arr->size < index) {
        arr->elems[arr->size] = JsValue::make_undefined();
        arr->size += 1;
    }
    arr->elems[arr->size] = value;
    arr->size += 1;
    arr->version += 1;
    return true;
}

bool gc_array_push(GcHeap *heap, GcArray *arr, JsValue value) noexcept {
    if (!arr) {
        return false;
    }
    FIBER_ASSERT(heap->no_gc_active());
    if (!gc_array_reserve(heap, arr, arr->size + 1)) {
        return false;
    }
    arr->elems[arr->size] = value;
    arr->size += 1;
    arr->version += 1;
    return true;
}

bool gc_array_pop(GcArray *arr, JsValue *out) noexcept {
    if (!arr || arr->size == 0) {
        return false;
    }
    std::size_t idx = arr->size - 1;
    JsValue removed = arr->elems[idx];
    arr->elems[idx] = JsValue::make_undefined();
    arr->size -= 1;
    arr->version += 1;
    if (out) {
        *out = removed;
    }
    return true;
}

bool gc_array_insert(GcHeap *heap, GcArray *arr, std::size_t index, JsValue value) noexcept {
    if (!arr) {
        return false;
    }
    FIBER_ASSERT(heap->no_gc_active());
    index = std::min(index, arr->size);
    if (!gc_array_reserve(heap, arr, arr->size + 1)) {
        return false;
    }
    for (std::size_t i = arr->size; i > index; --i) {
        arr->elems[i] = arr->elems[i - 1];
    }
    arr->elems[index] = value;
    arr->size += 1;
    arr->version += 1;
    return true;
}

bool gc_array_remove(GcArray *arr, std::size_t index, JsValue *out) noexcept {
    if (!arr || index >= arr->size) {
        return false;
    }
    if (out) {
        *out = arr->elems[index];
    }
    for (std::size_t i = index + 1; i < arr->size; ++i) {
        arr->elems[i - 1] = arr->elems[i];
    }
    arr->elems[arr->size - 1] = JsValue::make_undefined();
    arr->size -= 1;
    arr->version += 1;
    return true;
}

} // namespace fiber::script
