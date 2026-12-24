#ifndef FIBER_TLS_CRYPTO_TLS_PEM_H
#define FIBER_TLS_CRYPTO_TLS_PEM_H

// Allocation-controlled PEM scanning shared by the private key and the
// certificate / trust-store loaders (audit #21). Everything here is noexcept
// and never touches a throwing allocator: block discovery works on borrowed
// string_views, and base64 bodies decode into one caller-owned TlsPemScratch
// that grows through nothrow malloc and is reused block after block (a
// system root bundle decodes hundreds of certificates through a single
// few-KiB buffer instead of hundreds of std::string copies). The scratch is
// wiped before it is freed or regrown, so decoded private key material never
// lingers in freed heap memory.

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

#include <fiber/common/IoError.h>
#include <fiber/common/NonCopyable.h>
#include <fiber/common/NonMovable.h>

namespace fiber::tls {

class TlsPemScratch : public common::NonCopyable, public common::NonMovable {
public:
    TlsPemScratch() noexcept = default;
    ~TlsPemScratch() noexcept;

    // Ensures at least |len| bytes of capacity. Prior contents are wiped and
    // discarded on growth (callers decode one block at a time).
    [[nodiscard]] bool ensure(std::size_t len) noexcept;
    [[nodiscard]] std::uint8_t *data() const noexcept { return buf_; }
    [[nodiscard]] std::size_t capacity() const noexcept { return cap_; }

private:
    void release() noexcept;

    std::uint8_t *buf_ = nullptr; // malloc'd; wiped then freed
    std::size_t cap_ = 0;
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

// Decodes a block body (base64 with CR/LF/space/tab ignored) into |scratch|.
// The returned span points into the scratch and stays valid until the next
// ensure(). Invalid = malformed base64, NoMem = scratch allocation failure.
[[nodiscard]] common::IoResult<std::span<const std::uint8_t>> tls_pem_decode(std::string_view body,
                                                                             TlsPemScratch &scratch) noexcept;

} // namespace fiber::tls

#endif // FIBER_TLS_CRYPTO_TLS_PEM_H
