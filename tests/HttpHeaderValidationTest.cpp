#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "http/detail/HttpHeaderValidation.h"

namespace {

using fiber::http::detail::is_valid_header_value_nginx;
using fiber::http::detail::is_valid_header_value_strict;
using fiber::http::detail::is_valid_lowercase_tchar_name;
using fiber::http::detail::is_valid_scheme;
using fiber::http::detail::is_valid_token;
using fiber::http::detail::kHeaderNameTcharLowerTable;
using fiber::http::detail::kLowercaseTcharTable;

static_assert(is_valid_header_value_nginx(""));
static_assert(is_valid_header_value_nginx(" normal value \t\x7f\x80\xff "));
static_assert(!is_valid_header_value_nginx(std::string_view("a\0b", 3)));
static_assert(!is_valid_header_value_nginx("a\rb"));
static_assert(!is_valid_header_value_nginx("a\nb"));

static_assert(is_valid_header_value_strict(""));
static_assert(is_valid_header_value_strict("a b\tc\x80\xff"));
static_assert(!is_valid_header_value_strict(" leading"));
static_assert(!is_valid_header_value_strict("trailing "));
static_assert(!is_valid_header_value_strict("\tleading"));
static_assert(!is_valid_header_value_strict("trailing\t"));
static_assert(!is_valid_header_value_strict("a\x7f"
                                            "b"));
static_assert(!is_valid_header_value_strict("a\x01"
                                            "b"));

bool reference_is_tchar(unsigned char ch) {
    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')) {
        return true;
    }
    constexpr std::string_view kExtra = "!#$%&'*+-.^_`|~";
    return kExtra.find(static_cast<char>(ch)) != std::string_view::npos;
}

TEST(HttpHeaderValidationTest, TokenAndLowercaseTablesMatchRfc9110) {
    for (int i = 0; i < 256; ++i) {
        const auto ch = static_cast<unsigned char>(i);
        const bool is_tchar = reference_is_tchar(ch);
        const bool is_upper = ch >= 'A' && ch <= 'Z';
        unsigned char expected_lower = 0U;
        if (is_tchar) {
            expected_lower = is_upper ? static_cast<unsigned char>(ch + ('a' - 'A')) : ch;
        }

        EXPECT_EQ(kHeaderNameTcharLowerTable[ch], expected_lower) << "byte=" << i;
        EXPECT_EQ(kLowercaseTcharTable[ch] != 0, is_tchar && !is_upper) << "byte=" << i;

        const char byte_ch = static_cast<char>(ch);
        const std::string_view single(&byte_ch, 1);
        EXPECT_EQ(is_valid_token(single), is_tchar) << "byte=" << i;
        EXPECT_EQ(is_valid_lowercase_tchar_name(single), is_tchar && !is_upper) << "byte=" << i;
    }

    EXPECT_FALSE(is_valid_token(""));
    EXPECT_FALSE(is_valid_lowercase_tchar_name(""));
}

TEST(HttpHeaderValidationTest, SchemeValidationMatchesRfc3986) {
    EXPECT_TRUE(is_valid_scheme("http"));
    EXPECT_TRUE(is_valid_scheme("https"));
    EXPECT_TRUE(is_valid_scheme("HTTP"));
    EXPECT_TRUE(is_valid_scheme("coap+tcp"));
    EXPECT_TRUE(is_valid_scheme("a0+.-Z"));

    EXPECT_FALSE(is_valid_scheme(""));
    EXPECT_FALSE(is_valid_scheme("1http"));
    EXPECT_FALSE(is_valid_scheme("+http"));
    EXPECT_FALSE(is_valid_scheme("ht_tp"));
    EXPECT_FALSE(is_valid_scheme("http:"));
    EXPECT_FALSE(is_valid_scheme("http "));
}

TEST(HttpHeaderValidationTest, NginxValueValidationAcrossSimdAndSwarBoundaries) {
    EXPECT_TRUE(is_valid_header_value_nginx(""));

    // All bytes except NUL, CR, LF must be accepted regardless of position/length.
    std::string all_allowed;
    for (int i = 0; i < 256; ++i) {
        if (i == 0x00 || i == 0x0a || i == 0x0d) {
            continue;
        }
        all_allowed.push_back(static_cast<char>(i));
    }
    EXPECT_TRUE(is_valid_header_value_nginx(all_allowed));

    // Leading/trailing whitespace and non-NUL/CR/LF CTLs are allowed under Nginx semantics.
    EXPECT_TRUE(is_valid_header_value_nginx("  \tvalue\t  "));
    EXPECT_TRUE(is_valid_header_value_nginx("\x01\x08\x0b\x0c\x1f\x7f\x80\xff"));

    for (std::size_t len = 1; len <= 65; ++len) {
        const std::string clean(len, 'a');
        EXPECT_TRUE(is_valid_header_value_nginx(clean)) << "len=" << len;

        for (const char bad_ch: {'\0', '\r', '\n'}) {
            for (std::size_t pos = 0; pos < len; ++pos) {
                std::string mutated = clean;
                mutated[pos] = bad_ch;
                EXPECT_FALSE(is_valid_header_value_nginx(mutated))
                        << "len=" << len << " pos=" << pos << " bad=" << static_cast<int>(bad_ch);
            }
        }
    }
}

TEST(HttpHeaderValidationTest, StrictValueValidationAcrossSimdBoundaries) {
    EXPECT_TRUE(is_valid_header_value_strict(""));
    EXPECT_FALSE(is_valid_header_value_strict(" "));
    EXPECT_FALSE(is_valid_header_value_strict("\t"));
    EXPECT_FALSE(is_valid_header_value_strict(" abc"));
    EXPECT_FALSE(is_valid_header_value_strict("abc "));
    EXPECT_FALSE(is_valid_header_value_strict("\tabc"));
    EXPECT_FALSE(is_valid_header_value_strict("abc\t"));

    for (std::size_t len = 1; len <= 65; ++len) {
        std::string clean(len, 'x');
        if (len >= 3) {
            clean[1] = ' ';
            clean[len - 2] = '\t';
        }
        EXPECT_TRUE(is_valid_header_value_strict(clean)) << "len=" << len;

        for (const unsigned char bad_byte: {0x00U, 0x01U, 0x08U, 0x0aU, 0x0bU, 0x0dU, 0x1fU, 0x7fU}) {
            for (std::size_t pos = 0; pos < len; ++pos) {
                std::string mutated = clean;
                mutated[pos] = static_cast<char>(bad_byte);
                EXPECT_FALSE(is_valid_header_value_strict(mutated))
                        << "len=" << len << " pos=" << pos << " byte=" << static_cast<unsigned>(bad_byte);
            }
        }
    }
}

} // namespace
