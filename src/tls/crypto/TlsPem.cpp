#include "TlsPem.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <utility>

#include <fiber/common/util/Base64.h>

#include "TlsCryptoPrimitives.h"

namespace fiber::tls {

namespace {

constexpr std::string_view kBeginPrefix = "-----BEGIN ";
constexpr std::string_view kEndPrefix = "-----END ";
constexpr std::string_view kDashes = "-----";

[[nodiscard]] constexpr bool is_pem_space(char c) noexcept { return c == '\n' || c == '\r' || c == ' ' || c == '\t'; }

// Offset of the first "<prefix><label>-----" at or after |from|, or npos.
// Composes the marker in place instead of concatenating std::strings. Neither
// kBeginPrefix nor kEndPrefix can overlap itself, so advancing by prefix.size()
// on a mismatch cannot skip a later match.
[[nodiscard]] std::size_t find_marker(std::string_view text, std::size_t from, std::string_view prefix,
                                      std::string_view label) noexcept {
    while (from < text.size()) {
        const std::size_t pos = text.find(prefix, from);
        if (pos == std::string_view::npos) {
            return std::string_view::npos;
        }
        const std::string_view rest = text.substr(pos + prefix.size());
        if (rest.starts_with(label) && rest.substr(label.size()).starts_with(kDashes)) {
            return pos;
        }
        from = pos + prefix.size();
    }
    return std::string_view::npos;
}

} // namespace

TlsPemScratch::~TlsPemScratch() noexcept {
    if (inline_high_water_ > 0) {
        tls_secure_wipe(inline_buf_, inline_high_water_);
        inline_high_water_ = 0;
    }
    release_heap();
}

void TlsPemScratch::release_heap() noexcept {
    if (heap_buf_ != nullptr) {
        tls_secure_wipe(heap_buf_, heap_cap_);
        std::free(heap_buf_);
        heap_buf_ = nullptr;
        heap_cap_ = 0;
    }
}

bool TlsPemScratch::ensure(std::size_t len) noexcept {
    if (heap_buf_ == nullptr && len <= kInlineCapacity) {
        inline_high_water_ = std::max(inline_high_water_, len);
        return true;
    }
    if (heap_buf_ != nullptr && len <= heap_cap_) {
        return true;
    }
    if (len > kMaxCapacity) {
        return false;
    }
    const std::size_t base = heap_buf_ != nullptr ? heap_cap_ : kInlineCapacity;
    const std::size_t cap = std::min(kMaxCapacity, std::max(base * 2, len));
    if (inline_high_water_ > 0) {
        tls_secure_wipe(inline_buf_, inline_high_water_);
        inline_high_water_ = 0;
    }
    release_heap();
    heap_buf_ = static_cast<std::uint8_t *>(std::malloc(cap));
    if (heap_buf_ == nullptr) {
        return false;
    }
    heap_cap_ = cap;
    return true;
}

bool TlsPemScratch::ensure_preserve(std::size_t len, std::size_t keep) noexcept {
    if (heap_buf_ == nullptr && len <= kInlineCapacity) {
        inline_high_water_ = std::max(inline_high_water_, len);
        return true;
    }
    if (heap_buf_ != nullptr && len <= heap_cap_) {
        return true;
    }
    if (len > kMaxCapacity) {
        return false;
    }
    const std::size_t base = heap_buf_ != nullptr ? heap_cap_ : kInlineCapacity;
    const std::size_t cap = std::min(kMaxCapacity, std::max(base * 2, len));
    auto *grown = static_cast<std::uint8_t *>(std::malloc(cap));
    if (grown == nullptr) {
        return false;
    }
    const std::uint8_t *old = data();
    if (keep > 0) {
        std::memcpy(grown, old, keep);
    }
    if (inline_high_water_ > 0) {
        tls_secure_wipe(inline_buf_, inline_high_water_);
        inline_high_water_ = 0;
    }
    release_heap();
    heap_buf_ = grown;
    heap_cap_ = cap;
    return true;
}

TlsPemFind tls_pem_find(std::string_view text, std::size_t from, std::string_view label, TlsPemBlock &out) noexcept {
    const std::size_t begin = find_marker(text, from, kBeginPrefix, label);
    if (begin == std::string_view::npos) {
        return TlsPemFind::NotFound;
    }
    const std::size_t body = begin + kBeginPrefix.size() + label.size() + kDashes.size();
    const std::size_t end = find_marker(text, body, kEndPrefix, label);
    if (end == std::string_view::npos) {
        return TlsPemFind::Malformed;
    }
    out.body = text.substr(body, end - body);
    out.next = end + kEndPrefix.size() + label.size() + kDashes.size();
    return TlsPemFind::Found;
}

common::IoResult<std::span<const std::uint8_t>> tls_pem_decode(std::string_view body, TlsPemScratch &scratch,
                                                               std::size_t max_der_len) noexcept {
    std::size_t b64_len = 0;
    for (const char c: body) {
        b64_len += is_pem_space(c) ? 0U : 1U;
    }
    if (b64_len == 0) {
        return std::span<const std::uint8_t>{};
    }
    if (b64_len % 4 != 0) {
        return std::unexpected(common::IoErr::Invalid);
    }
    // b64_len >= 4 and divisible by 4, so der_cap >= 3 and actual decoded size
    // is in [der_cap - 2, der_cap]. Reject obviously oversized blocks before
    // sizing |scratch|.
    const std::size_t der_cap = (b64_len / 4) * 3;
    if (der_cap - 2U > max_der_len) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (!scratch.ensure(der_cap)) {
        return std::unexpected(common::IoErr::NoMem);
    }

    std::uint8_t *dst = scratch.data();
    char chunk[256];
    std::size_t chunk_len = 0;
    std::size_t out_len = 0;
    bool saw_pad = false;
    bool ok = true;

    auto flush_chunk = [&]() noexcept -> bool {
        if (chunk_len == 0) {
            return true;
        }
        if (!util::base64_decode_into({chunk, chunk_len}, dst + out_len)) {
            return false;
        }
        std::size_t pad = 0;
        if (chunk[chunk_len - 1] == '=') {
            pad = chunk[chunk_len - 2] == '=' ? 2U : 1U;
            saw_pad = true;
        }
        out_len += ((chunk_len / 4) * 3) - pad;
        chunk_len = 0;
        return true;
    };

    for (const char c: body) {
        if (is_pem_space(c)) {
            continue;
        }
        if (saw_pad) {
            ok = false;
            break;
        }
        chunk[chunk_len++] = c;
        if (chunk_len == sizeof(chunk)) {
            if (!flush_chunk()) {
                ok = false;
                break;
            }
        }
    }
    if (ok && !flush_chunk()) {
        ok = false;
    }
    tls_secure_wipe(chunk, sizeof(chunk));

    if (!ok || out_len > max_der_len) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return std::span<const std::uint8_t>{dst, out_len};
}

common::IoResult<std::span<const char>> tls_pem_read_file(const char *path, TlsPemScratch &scratch,
                                                          std::size_t max_bytes) noexcept {
    if (path == nullptr || path[0] == '\0' || max_bytes == 0) {
        return std::unexpected(common::IoErr::Invalid);
    }
    std::FILE *file = std::fopen(path, "rb");
    if (file == nullptr) {
        return std::unexpected(common::IoErr::NotFound);
    }

    // Fast path for regular seekable files: one exact sizing + single fread.
    if (std::fseek(file, 0, SEEK_END) == 0) {
        const long size = std::ftell(file);
        if (size > 0) {
            if (std::cmp_greater(size, max_bytes) || std::fseek(file, 0, SEEK_SET) != 0) {
                std::fclose(file);
                return std::unexpected(common::IoErr::Invalid);
            }
            const auto len = static_cast<std::size_t>(size);
            if (!scratch.ensure(len)) {
                std::fclose(file);
                return std::unexpected(common::IoErr::NoMem);
            }
            const std::size_t got = std::fread(scratch.data(), 1, len, file);
            const bool read_ok = got == len && std::ferror(file) == 0;
            std::fclose(file);
            if (!read_ok) {
                return std::unexpected(common::IoErr::Invalid);
            }
            return std::span<const char>{reinterpret_cast<const char *>(scratch.data()), len};
        }
        if (size == 0) {
            if (std::fseek(file, 0, SEEK_SET) != 0) {
                std::fclose(file);
                return std::unexpected(common::IoErr::Invalid);
            }
        }
    }

    // Streaming fallback for non-seekable descriptors (pipes, /dev/fd/*, procfs).
    constexpr std::size_t kChunk = 4096;
    std::size_t total = 0;
    // Read-all loop; the analyzer models a re-entry after EOF that the loop
    // condition prevents.
    // NOLINTBEGIN(clang-analyzer-unix.Stream)
    while (true) {
        const std::size_t remaining = max_bytes - total;
        const std::size_t want = remaining >= kChunk ? kChunk : remaining + 1U;
        if (!scratch.ensure_preserve(total + want, total)) {
            std::fclose(file);
            return std::unexpected(common::IoErr::NoMem);
        }
        const std::size_t got = std::fread(scratch.data() + total, 1, want, file);
        if (got == 0) {
            break;
        }
        total += got;
        if (total > max_bytes) {
            std::fclose(file);
            return std::unexpected(common::IoErr::Invalid);
        }
    }
    const bool ok = std::ferror(file) == 0 && total > 0;
    // NOLINTEND(clang-analyzer-unix.Stream)
    std::fclose(file);
    if (!ok) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return std::span<const char>{reinterpret_cast<const char *>(scratch.data()), total};
}

} // namespace fiber::tls
