//
// Created by dear on 2025/12/29.
//

#include <fiber/common/mem/Allocator.h>

namespace fiber::mem {

void *Allocator::alloc(size_t size) noexcept { return std::malloc(size); }

void Allocator::free(void *ptr) noexcept { std::free(ptr); }

void *Allocator::realloc(void *ptr, size_t size) noexcept { return std::realloc(ptr, size); }

} // namespace fiber::mem
