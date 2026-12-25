#ifndef FIBER_TLS_TLS_INFO_H
#define FIBER_TLS_TLS_INFO_H

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <new>
#include <span>
#include <string_view>

#include "../common/NonCopyable.h"
#include "TlsVersion.h"
#include "handshake/TlsCipherSuites.h"

namespace fiber::tls {

// RFC 6066 §3 DNS host_name upper bound.
inline constexpr std::size_t kTlsMaxSniLen = 255;

// Compact steady-state storage for negotiated ALPN (<=255 B) + SNI (<=255 B).
// Typical connections carry ~2-8 B ALPN + ~15-40 B SNI, so a shared 56-byte
// inline buffer avoids heap allocation on the common path while fitting the
// entire storage object into one 64-byte cache line (saving ~452 B per
// steady-state TlsConnection and QuicTlsSession). Longer names spill into a
// single exact-sized heap allocation.
class TlsMetadataStorage final : public common::NonCopyable {
public:
    static constexpr std::size_t kInlineCap = 56;
    static constexpr std::size_t kMaxAlpnLen = 255;

    TlsMetadataStorage() noexcept : inline_buf_{} {}

    TlsMetadataStorage(TlsMetadataStorage &&other) noexcept :
        inline_buf_{}, alpn_len_(other.alpn_len_), sni_len_(other.sni_len_), on_heap_(other.on_heap_) {
        if (on_heap_) {
            heap_buf_ = other.heap_buf_;
            other.heap_buf_ = nullptr;
            other.on_heap_ = false;
        } else {
            const std::size_t total = static_cast<std::size_t>(alpn_len_) + sni_len_;
            if (total > 0) {
                std::memcpy(inline_buf_.data(), other.inline_buf_.data(), total);
            }
        }
        other.alpn_len_ = 0;
        other.sni_len_ = 0;
    }

    TlsMetadataStorage &operator=(TlsMetadataStorage &&other) noexcept {
        if (this == &other) {
            return *this;
        }
        release_heap();
        alpn_len_ = other.alpn_len_;
        sni_len_ = other.sni_len_;
        on_heap_ = other.on_heap_;
        if (on_heap_) {
            heap_buf_ = other.heap_buf_;
            other.heap_buf_ = nullptr;
            other.on_heap_ = false;
        } else {
            const std::size_t total = static_cast<std::size_t>(alpn_len_) + sni_len_;
            if (total > 0) {
                std::memcpy(inline_buf_.data(), other.inline_buf_.data(), total);
            }
        }
        other.alpn_len_ = 0;
        other.sni_len_ = 0;
        return *this;
    }

    ~TlsMetadataStorage() noexcept { release_heap(); }

    // Stores `alpn` and `sni` (clamped to RFC 255-byte bounds). Safe even when
    // either view aliases this storage. Returns false only on OOM for >56 B
    // combined metadata (leaving previous contents intact).
    [[nodiscard]] bool set(std::string_view alpn, std::string_view sni) noexcept {
        const std::size_t alpn_n = std::min(alpn.size(), kMaxAlpnLen);
        const std::size_t sni_n = std::min(sni.size(), kTlsMaxSniLen);
        const std::size_t total = alpn_n + sni_n;
        if (total <= kInlineCap) {
            std::array<char, kInlineCap> tmp{};
            if (alpn_n > 0) {
                std::memcpy(tmp.data(), alpn.data(), alpn_n);
            }
            if (sni_n > 0) {
                std::memcpy(tmp.data() + alpn_n, sni.data(), sni_n);
            }
            release_heap();
            if (total > 0) {
                std::memcpy(inline_buf_.data(), tmp.data(), total);
            }
            alpn_len_ = static_cast<std::uint8_t>(alpn_n);
            sni_len_ = static_cast<std::uint8_t>(sni_n);
            return true;
        }
        char *fresh = new (std::nothrow) char[total];
        if (fresh == nullptr) {
            return false;
        }
        if (alpn_n > 0) {
            std::memcpy(fresh, alpn.data(), alpn_n);
        }
        if (sni_n > 0) {
            std::memcpy(fresh + alpn_n, sni.data(), sni_n);
        }
        release_heap();
        heap_buf_ = fresh;
        on_heap_ = true;
        alpn_len_ = static_cast<std::uint8_t>(alpn_n);
        sni_len_ = static_cast<std::uint8_t>(sni_n);
        return true;
    }

    [[nodiscard]] bool set_sni(std::string_view sni) noexcept { return set(alpn(), sni); }

    void clear() noexcept {
        release_heap();
        alpn_len_ = 0;
        sni_len_ = 0;
    }

    [[nodiscard]] std::string_view alpn() const noexcept { return {data_ptr(), alpn_len_}; }

    [[nodiscard]] std::span<const std::uint8_t> alpn_bytes() const noexcept {
        return {reinterpret_cast<const std::uint8_t *>(data_ptr()), alpn_len_};
    }

    [[nodiscard]] std::string_view sni() const noexcept { return {data_ptr() + alpn_len_, sni_len_}; }

    [[nodiscard]] bool on_heap() const noexcept { return on_heap_; }

private:
    [[nodiscard]] const char *data_ptr() const noexcept { return on_heap_ ? heap_buf_ : inline_buf_.data(); }

    void release_heap() noexcept {
        if (on_heap_) {
            delete[] heap_buf_;
            heap_buf_ = nullptr;
            on_heap_ = false;
        }
    }

    union {
        std::array<char, kInlineCap> inline_buf_;
        char *heap_buf_;
    };
    std::uint8_t alpn_len_ = 0;
    std::uint8_t sni_len_ = 0;
    bool on_heap_ = false;
};

static_assert(sizeof(TlsMetadataStorage) == 64);

// Borrowed metadata view of a completed (or QUIC early-data) TLS handshake.
// String views are owned by the underlying TLS connection or session.
struct TlsInfoView {
    TlsProtocolVersion version = TlsProtocolVersion::Tls13;
    TlsCipherSuiteId cipher = TlsCipherSuiteId::TlsAes128GcmSha256;
    std::string_view sni;
    std::string_view alpn;
    bool session_resumed = false;
    bool early_data_accepted = false;

    [[nodiscard]] constexpr std::string_view version_name() const noexcept {
        return tls_protocol_version_name(version);
    }

    [[nodiscard]] constexpr std::string_view cipher_name() const noexcept { return tls_cipher_suite_name(cipher); }
};

} // namespace fiber::tls

#endif // FIBER_TLS_TLS_INFO_H
