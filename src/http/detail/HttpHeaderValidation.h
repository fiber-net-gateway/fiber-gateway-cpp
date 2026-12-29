#ifndef FIBER_HTTP_DETAIL_HTTP_HEADER_VALIDATION_H
#define FIBER_HTTP_DETAIL_HTTP_HEADER_VALIDATION_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>

#if defined(__SSE2__)
#include <emmintrin.h>
#elif defined(__aarch64__) && (defined(__ARM_NEON) || defined(__ARM_NEON__))
#include <arm_neon.h>
#endif

namespace fiber::http::detail {

// RFC 9110 section 5.6.2 token character table (77 ASCII tchar bytes):
// maps every valid tchar to its lowercase ASCII byte (A-Z -> a-z, others -> self),
// and every non-tchar byte to 0.
inline constexpr std::array<std::uint8_t, 256> kHeaderNameTcharLowerTable = []() consteval {
    std::array<std::uint8_t, 256> table{};
    for (unsigned char ch = 'a'; ch <= 'z'; ++ch) {
        table[ch] = ch;
    }
    for (unsigned char ch = 'A'; ch <= 'Z'; ++ch) {
        table[ch] = static_cast<unsigned char>(ch + ('a' - 'A'));
    }
    for (unsigned char ch = '0'; ch <= '9'; ++ch) {
        table[ch] = ch;
    }
    constexpr std::string_view kExtra = "!#$%&'*+-.^_`|~";
    for (char ch: kExtra) {
        const auto uch = static_cast<unsigned char>(ch);
        table[uch] = uch;
    }
    return table;
}();

// RFC 9113 section 8.2.1 / RFC 9114 section 4.2: lowercase HTTP token table
// (no uppercase A-Z, no ':').
inline constexpr std::array<std::uint8_t, 256> kLowercaseTcharTable = []() consteval {
    std::array<std::uint8_t, 256> table{};
    for (unsigned char ch = 'a'; ch <= 'z'; ++ch) {
        table[ch] = 1;
    }
    for (unsigned char ch = '0'; ch <= '9'; ++ch) {
        table[ch] = 1;
    }
    constexpr std::string_view kExtra = "!#$%&'*+-.^_`|~";
    for (char ch: kExtra) {
        table[static_cast<unsigned char>(ch)] = 1;
    }
    return table;
}();

[[nodiscard]] constexpr bool is_valid_lowercase_tchar_name(std::string_view name) noexcept {
    if (name.empty()) {
        return false;
    }
    for (char ch: name) {
        if (kLowercaseTcharTable[static_cast<unsigned char>(ch)] == 0) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] constexpr bool is_valid_token(std::string_view token) noexcept {
    if (token.empty()) {
        return false;
    }
    for (char ch: token) {
        if (kHeaderNameTcharLowerTable[static_cast<unsigned char>(ch)] == 0) {
            return false;
        }
    }
    return true;
}

// RFC 3986 section 3.1: scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ).
[[nodiscard]] constexpr bool is_valid_scheme(std::string_view value) noexcept {
    if (value == "https" || value == "http") {
        return true;
    }
    if (value.empty()) {
        return false;
    }
    const auto first = static_cast<unsigned char>(value[0]);
    const auto first_lower = static_cast<unsigned char>(first | 0x20U);
    if (first_lower < 'a' || first_lower > 'z') {
        return false;
    }
    for (std::size_t i = 1; i < value.size(); ++i) {
        const auto ch = static_cast<unsigned char>(value[i]);
        const auto lower = static_cast<unsigned char>(ch | 0x20U);
        if ((lower >= 'a' && lower <= 'z') || (ch >= '0' && ch <= '9') || ch == '+' || ch == '-' || ch == '.') {
            continue;
        }
        return false;
    }
    return true;
}

// Nginx 1.31.3 ngx_http_v2_validate_header / ngx_http_v3_validate_header
// field-value character rule: reject NUL (0x00), CR (0x0D), and LF (0x0A),
// preserving Nginx's permissive handling of leading/trailing SP/HTAB, other
// control bytes, and obs-text (0x80-0xFF).
[[nodiscard]] constexpr bool is_valid_header_value_nginx(std::string_view value) noexcept {
    if consteval {
        for (char ch: value) {
            if (ch == '\0' || ch == '\r' || ch == '\n') {
                return false;
            }
        }
        return true;
    } else {
        const auto *p = reinterpret_cast<const std::uint8_t *>(value.data());
        std::size_t len = value.size();
#if defined(__SSE2__)
        const __m128i zero = _mm_setzero_si128();
        const __m128i cr = _mm_set1_epi8('\r');
        const __m128i lf = _mm_set1_epi8('\n');
        while (len >= 16U) {
            const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i *>(p));
            const __m128i bad =
                    _mm_or_si128(_mm_cmpeq_epi8(v, zero), _mm_or_si128(_mm_cmpeq_epi8(v, cr), _mm_cmpeq_epi8(v, lf)));
            if (_mm_movemask_epi8(bad) != 0) {
                return false;
            }
            p += 16U;
            len -= 16U;
        }
#elif defined(__aarch64__) && (defined(__ARM_NEON) || defined(__ARM_NEON__))
        const uint8x16_t zero = vdupq_n_u8(0U);
        const uint8x16_t cr = vdupq_n_u8(static_cast<std::uint8_t>('\r'));
        const uint8x16_t lf = vdupq_n_u8(static_cast<std::uint8_t>('\n'));
        while (len >= 16U) {
            const uint8x16_t v = vld1q_u8(p);
            const uint8x16_t bad = vorrq_u8(vceqq_u8(v, zero), vorrq_u8(vceqq_u8(v, cr), vceqq_u8(v, lf)));
            if (vmaxvq_u8(bad) != 0U) {
                return false;
            }
            p += 16U;
            len -= 16U;
        }
#endif
        while (len >= 8U) {
            std::uint64_t word = 0;
            std::memcpy(&word, p, sizeof(word));
            constexpr std::uint64_t kOnes = 0x0101010101010101ULL;
            constexpr std::uint64_t kHigh = 0x8080808080808080ULL;
            constexpr std::uint64_t kLfMask = 0x0a0a0a0a0a0a0a0aULL;
            constexpr std::uint64_t kCrMask = 0x0d0d0d0d0d0d0d0dULL;
            const std::uint64_t w_lf = word ^ kLfMask;
            const std::uint64_t w_cr = word ^ kCrMask;
            const std::uint64_t bad =
                    (((word - kOnes) & ~word) | ((w_lf - kOnes) & ~w_lf) | ((w_cr - kOnes) & ~w_cr)) & kHigh;
            if (bad != 0ULL) {
                return false;
            }
            p += 8U;
            len -= 8U;
        }
        while (len != 0U) {
            const std::uint8_t ch = *p++;
            if (ch == 0U || ch == static_cast<std::uint8_t>('\r') || ch == static_cast<std::uint8_t>('\n')) {
                return false;
            }
            --len;
        }
        return true;
    }
}

// Strict RFC 9110 section 5.5 / RFC 9113 section 8.2.1 field-value check:
// rejects leading/trailing SP/HTAB, DEL (0x7F), and CTL (< 0x20 except HTAB).
[[nodiscard]] constexpr bool is_valid_header_value_strict(std::string_view value) noexcept {
    if (!value.empty() &&
        (value.front() == ' ' || value.front() == '\t' || value.back() == ' ' || value.back() == '\t')) {
        return false;
    }
    if consteval {
        for (char ch: value) {
            const auto c = static_cast<unsigned char>(ch);
            if (c == 0x7fU || (c < 0x20U && c != '\t')) {
                return false;
            }
        }
        return true;
    } else {
        const auto *p = reinterpret_cast<const std::uint8_t *>(value.data());
        std::size_t len = value.size();
#if defined(__SSE2__)
        // Map unsigned byte c to signed (c ^ 0x80):
        //   c < 0x20  <=>  signed(c ^ 0x80) < signed(0x20 ^ 0x80 = -96).
        const __m128i sign_bit = _mm_set1_epi8(static_cast<char>(0x80));
        const __m128i low_limit = _mm_set1_epi8(static_cast<char>(0x20 ^ 0x80));
        const __m128i tab = _mm_set1_epi8('\t');
        const __m128i del = _mm_set1_epi8(0x7f);
        while (len >= 16U) {
            const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i *>(p));
            const __m128i lt_sp = _mm_cmplt_epi8(_mm_xor_si128(v, sign_bit), low_limit);
            const __m128i is_tab = _mm_cmpeq_epi8(v, tab);
            const __m128i bad_ctl = _mm_andnot_si128(is_tab, lt_sp);
            const __m128i bad = _mm_or_si128(bad_ctl, _mm_cmpeq_epi8(v, del));
            if (_mm_movemask_epi8(bad) != 0) {
                return false;
            }
            p += 16U;
            len -= 16U;
        }
#elif defined(__aarch64__) && (defined(__ARM_NEON) || defined(__ARM_NEON__))
        const uint8x16_t sp = vdupq_n_u8(0x20U);
        const uint8x16_t tab = vdupq_n_u8(static_cast<std::uint8_t>('\t'));
        const uint8x16_t del = vdupq_n_u8(0x7fU);
        while (len >= 16U) {
            const uint8x16_t v = vld1q_u8(p);
            const uint8x16_t bad_ctl = vbicq_u8(vcltq_u8(v, sp), vceqq_u8(v, tab));
            const uint8x16_t bad = vorrq_u8(bad_ctl, vceqq_u8(v, del));
            if (vmaxvq_u8(bad) != 0U) {
                return false;
            }
            p += 16U;
            len -= 16U;
        }
#endif
        while (len != 0U) {
            const std::uint8_t c = *p++;
            if (c == 0x7fU || (c < 0x20U && c != static_cast<std::uint8_t>('\t'))) {
                return false;
            }
            --len;
        }
        return true;
    }
}

} // namespace fiber::http::detail

#endif // FIBER_HTTP_DETAIL_HTTP_HEADER_VALIDATION_H
