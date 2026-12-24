#ifndef FIBER_TLS_CRYPTO_TLS_PEM_H
#define FIBER_TLS_CRYPTO_TLS_PEM_H

// Allocation-controlled PEM scanning and file loading shared by the private
// key, certificate, trust-store and net credential loaders (audit #21).
// Everything here is noexcept and never touches a throwing allocator: block
// discovery works on borrowed string_views, base64 bodies stream-decode in
// stack chunks directly into one caller-owned TlsPemScratch (4 KiB inline SBO
// so typical keys and certificates do zero heap allocations, spilling to
// nothrow malloc only for larger blocks or bundles), and all touched bytes
// are wiped before release or growth so decoded private key material never
// lingers in stack or heap memory.

#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string_view>

#include <fiber/common/IoError.h>
#include <fiber/common/NonCopyable.h>
#include <fiber/common/NonMovable.h>

namespace fiber::tls {

inline constexpr std::size_t kTlsMaxPemFileBytes = 1U << 22; // 4 MiB sanity ceiling

class TlsPemScratch : public common::NonCopyable, public common::NonMovable {
public:
    static constexpr std::size_t kInlineCapacity = 4096;
    static constexpr std::size_t kMaxCapacity = kTlsMaxPemFileBytes + kInlineCapacity;

    TlsPemScratch() noexcept = default;
    ~TlsPemScratch() noexcept;

    // Ensures at least |len| bytes of capacity. Prior contents are wiped and
    // discarded on growth (callers decode one block at a time).
    [[nodiscard]] bool ensure(std::size_t len) noexcept;
    // Ensures at least |len| bytes of capacity while preserving the first
    // |keep| bytes across heap growth (used by streaming file reads).
    [[nodiscard]] bool ensure_preserve(std::size_t len, std::size_t keep) noexcept;

    [[nodiscard]] std::uint8_t *data() noexcept { return heap_buf_ != nullptr ? heap_buf_ : inline_buf_; }
    [[nodiscard]] const std::uint8_t *data() const noexcept { return heap_buf_ != nullptr ? heap_buf_ : inline_buf_; }
    [[nodiscard]] std::size_t capacity() const noexcept { return heap_buf_ != nullptr ? heap_cap_ : kInlineCapacity; }
    [[nodiscard]] bool is_heap_allocated() const noexcept { return heap_buf_ != nullptr; }

private:
    void release_heap() noexcept;

    std::uint8_t *heap_buf_ = nullptr; // malloc'd when > kInlineCapacity; wiped then freed
    std::size_t heap_cap_ = 0;
    std::size_t inline_high_water_ = 0; // bytes of inline_buf_ exposed via ensure*(), wiped on release
    std::uint8_t inline_buf_[kInlineCapacity];
};

enum class TlsPemFind : std::uint8_t {
    Found,
    NotFound,
    Malformed, // BEGIN marker without the matching END marker
};

struct TlsPemBlock {
    std::string_view body; // raw text between the BEGIN and END lines
    std::size_t next = 0; // offset just past the END marker
};

// Finds the first "-----BEGIN <label>-----" at or after |from| and its
// matching "-----END <label>-----".
[[nodiscard]] TlsPemFind tls_pem_find(std::string_view text, std::size_t from, std::string_view label,
                                      TlsPemBlock &out) noexcept;

// Stream-decodes a block body (base64 with CR/LF/space/tab ignored) directly
// into |scratch| using a small wiped stack chunk, never copying the base64
// text to the heap. The returned span points into |scratch| and stays valid
// until the next ensure*(). Invalid = malformed base64 or decoded length >
// |max_der_len|; NoMem = scratch allocation failure.
[[nodiscard]] common::IoResult<std::span<const std::uint8_t>>
tls_pem_decode(std::string_view body, TlsPemScratch &scratch,
               std::size_t max_der_len = std::numeric_limits<std::size_t>::max()) noexcept;

// Reads a non-empty PEM file (<= |max_bytes|) into |scratch| without touching
// throwing allocators. The returned span points into |scratch| and stays valid
// until |scratch| is reused or destroyed (wiped on destruction). NotFound =
// open failed, NoMem = scratch allocation failure, Invalid = empty/oversized/
// read error.
[[nodiscard]] common::IoResult<std::span<const char>>
tls_pem_read_file(const char *path, TlsPemScratch &scratch, std::size_t max_bytes = kTlsMaxPemFileBytes) noexcept;

} // namespace fiber::tls

#endif // FIBER_TLS_CRYPTO_TLS_PEM_H
