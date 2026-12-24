#include "TlsPem.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>

#include <fiber/common/util/Base64.h>

#include "TlsCryptoPrimitives.h"

namespace fiber::tls {

namespace {

constexpr std::string_view kBeginPrefix = "-----BEGIN ";
constexpr std::string_view kEndPrefix = "-----END ";
constexpr std::string_view kDashes = "-----";

[[nodiscard]] constexpr bool is_pem_space(char c) noexcept { return c == '\n' || c == '\r' || c == ' ' || c == '\t'; }

// Offset of the first "<prefix><label>-----" at or after |from|, or npos.
// Composes the marker in place instead of concatenating std::strings.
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
        from = pos + 1;
    }
    return std::string_view::npos;
}

} // namespace

TlsPemScratch::~TlsPemScratch() noexcept { release(); }

void TlsPemScratch::release() noexcept {
    if (buf_ != nullptr) {
        tls_secure_wipe(buf_, cap_);
        std::free(buf_);
        buf_ = nullptr;
        cap_ = 0;
    }
}

bool TlsPemScratch::ensure(std::size_t len) noexcept {
    if (len <= cap_) {
        return true;
    }
    // Geometric growth keeps a bundle of growing blocks at O(log n) mallocs.
    const std::size_t cap = std::max(cap_ * 2, len);
    release();
    buf_ = static_cast<std::uint8_t *>(std::malloc(cap));
    if (buf_ == nullptr) {
        return false;
    }
    cap_ = cap;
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

common::IoResult<std::span<const std::uint8_t>> tls_pem_decode(std::string_view body, TlsPemScratch &scratch) noexcept {
    std::size_t b64_len = 0;
    for (const char c: body) {
        b64_len += is_pem_space(c) ? 0U : 1U;
    }
    if (b64_len == 0) {
        return std::span<const std::uint8_t>{};
    }
    // One region for the squashed base64 text, one for the decoded bytes
    // (decoded <= 3/4 of the text); base64_decode_into needs them disjoint.
    const std::size_t der_cap = (b64_len / 4 * 3) + 3;
    if (!scratch.ensure(b64_len + der_cap)) {
        return std::unexpected(common::IoErr::NoMem);
    }
    auto *b64 = reinterpret_cast<char *>(scratch.data());
    std::size_t o = 0;
    for (const char c: body) {
        if (!is_pem_space(c)) {
            b64[o++] = c;
        }
    }
    const std::string_view squashed(b64, b64_len);
    bool ok = false;
    const std::size_t der_len = util::base64_decoded_size(squashed, ok);
    if (!ok || der_len > der_cap) {
        return std::unexpected(common::IoErr::Invalid);
    }
    std::uint8_t *der = scratch.data() + b64_len;
    if (der_len > 0 && !util::base64_decode_into(squashed, der)) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return std::span<const std::uint8_t>{der, der_len};
}

} // namespace fiber::tls
