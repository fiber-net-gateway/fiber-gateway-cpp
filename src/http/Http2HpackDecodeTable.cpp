#include <fiber/http/Http2HpackDecodeTable.h>

#include <cstring>
#include <limits>
#include <new>

#include <fiber/http/HttpHeaderHash.h>
#include "http/detail/Http2HeaderDecodeUtil.h"

namespace fiber::http {

bool Http2HpackDecodeTable::init(std::uint32_t storage_cap_bytes) noexcept {
    release();

    storage_cap_bytes_ = storage_cap_bytes;
    max_size_ = storage_cap_bytes;
    entry_cap_ = storage_cap_bytes / kEntryOverhead;
    return true;
}

bool Http2HpackDecodeTable::ensure_storage() noexcept {
    if (bytes_ && entries_) {
        return true;
    }
    if (storage_cap_bytes_ == 0 || entry_cap_ == 0) {
        return false;
    }
    std::unique_ptr<char[]> bytes(new (std::nothrow) char[storage_cap_bytes_]);
    if (!bytes) {
        return false;
    }
    std::unique_ptr<DynamicEntry[]> entries(new (std::nothrow) DynamicEntry[entry_cap_]);
    if (!entries) {
        return false;
    }
    bytes_ = std::move(bytes);
    entries_ = std::move(entries);
    return true;
}

void Http2HpackDecodeTable::release() noexcept {
    entries_.reset();
    bytes_.reset();
    entry_cap_ = 0;
    storage_cap_bytes_ = 0;
    max_size_ = 0;
    current_size_ = 0;
    count_ = 0;
    head_ = 0;
    bytes_begin_ = 0;
    bytes_end_ = 0;
}

void Http2HpackDecodeTable::clear() noexcept {
    current_size_ = 0;
    count_ = 0;
    head_ = 0;
    bytes_begin_ = 0;
    bytes_end_ = 0;
}

void Http2HpackDecodeTable::set_max_size(std::uint32_t max_size) noexcept {
    max_size_ = max_size < storage_cap_bytes_ ? max_size : storage_cap_bytes_;
    while (current_size_ > max_size_ && count_ != 0) {
        evict_oldest();
    }
    if (count_ == 0) {
        bytes_begin_ = 0;
        bytes_end_ = 0;
    }
}

Http2HpackDecodeTable::InsertStatus Http2HpackDecodeTable::insert_with_status(std::string_view name,
                                                                              std::string_view value) noexcept {
    if (name.size() > std::numeric_limits<std::uint32_t>::max() ||
        value.size() > std::numeric_limits<std::uint32_t>::max()) {
        return InsertStatus::EvictedAll;
    }

    const std::uint64_t value_bytes64 =
            static_cast<std::uint64_t>(name.size()) + static_cast<std::uint64_t>(value.size());
    if (value_bytes64 > std::numeric_limits<std::uint32_t>::max()) {
        return InsertStatus::EvictedAll;
    }

    const std::uint32_t value_bytes = static_cast<std::uint32_t>(value_bytes64);
    const std::uint64_t entry_size64 = value_bytes64 + kEntryOverhead;
    if (entry_size64 > std::numeric_limits<std::uint32_t>::max()) {
        return InsertStatus::EvictedAll;
    }

    const std::uint32_t entry_size = static_cast<std::uint32_t>(entry_size64);
    if (entry_size > max_size_) {
        clear();
        return InsertStatus::EvictedAll;
    }

    if (!ensure_storage()) {
        return InsertStatus::NoMem;
    }

    while (current_size_ + entry_size > max_size_ && count_ != 0) {
        evict_oldest();
    }

    if (storage_cap_bytes_ - bytes_end_ < value_bytes) {
        compact_bytes();
    }
    if (storage_cap_bytes_ - bytes_end_ < value_bytes) {
        return InsertStatus::EvictedAll;
    }

    const std::uint32_t slot = count_ == 0 ? 0U : (head_ + entry_cap_ - 1U) % entry_cap_;
    char *dst = bytes_.get() + bytes_end_;
    if (!name.empty()) {
        std::memcpy(dst, name.data(), name.size());
    }
    if (!value.empty()) {
        std::memcpy(dst + name.size(), value.data(), value.size());
    }

    const std::uint64_t name_hash = http_header_name_hash(name);
    DynamicEntry &entry = entries_[slot];
    entry.data_off = bytes_end_;
    entry.name_len = static_cast<std::uint32_t>(name.size());
    entry.value_len = static_cast<std::uint32_t>(value.size());
    entry.name_hash = static_cast<std::uint32_t>(name_hash);
    entry.flags = detail::classify_http2_header_field(name, name_hash, value);

    bytes_end_ += value_bytes;
    head_ = slot;
    ++count_;
    current_size_ += entry_size;
    return InsertStatus::Inserted;
}

bool Http2HpackDecodeTable::insert(std::string_view name, std::string_view value) noexcept {
    return insert_with_status(name, value) == InsertStatus::Inserted;
}

bool Http2HpackDecodeTable::get_by_index(std::uint32_t dynamic_index, TableEntryView &view) const noexcept {
    view = TableEntryView{};
    if (dynamic_index == 0 || dynamic_index > count_ || !entries_ || !bytes_) {
        return false;
    }

    const DynamicEntry &entry = entries_[dynamic_index_to_slot(dynamic_index)];
    const char *base = bytes_.get() + entry.data_off;
    view.name = std::string_view(base, entry.name_len);
    view.value = std::string_view(base + entry.name_len, entry.value_len);
    view.name_hash = static_cast<std::uint64_t>(entry.name_hash);
    view.flags = entry.flags;
    return true;
}

std::uint32_t Http2HpackDecodeTable::dynamic_index_to_slot(std::uint32_t dynamic_index) const noexcept {
    return (head_ + dynamic_index - 1U) % entry_cap_;
}

std::uint32_t Http2HpackDecodeTable::oldest_slot() const noexcept { return dynamic_index_to_slot(count_); }

void Http2HpackDecodeTable::compact_bytes() noexcept {
    if (count_ == 0) {
        bytes_begin_ = 0;
        bytes_end_ = 0;
        return;
    }
    if (bytes_begin_ == 0) {
        return;
    }

    const std::uint32_t delta = bytes_begin_;
    const std::uint32_t live_bytes = bytes_end_ - bytes_begin_;
    std::memmove(bytes_.get(), bytes_.get() + bytes_begin_, live_bytes);
    for (std::uint32_t i = 1; i <= count_; ++i) {
        DynamicEntry &entry = entries_[dynamic_index_to_slot(i)];
        entry.data_off -= delta;
    }
    bytes_begin_ = 0;
    bytes_end_ = live_bytes;
}

void Http2HpackDecodeTable::evict_oldest() noexcept {
    if (count_ == 0 || !entries_) {
        return;
    }

    const std::uint32_t slot = oldest_slot();
    const DynamicEntry &entry = entries_[slot];
    const std::uint32_t value_bytes = entry.name_len + entry.value_len;
    current_size_ -= value_bytes + kEntryOverhead;
    bytes_begin_ += value_bytes;

    --count_;
    if (count_ == 0) {
        current_size_ = 0;
        head_ = 0;
        bytes_begin_ = 0;
        bytes_end_ = 0;
    }
}

} // namespace fiber::http
