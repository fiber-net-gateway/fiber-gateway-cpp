#include <gtest/gtest.h>

#include <cstdint>
#include <string_view>

#include <fiber/common/IoError.h>
#include <fiber/common/mem/BufPool.h>
#include <fiber/http/HttpHost.h>

namespace {

using fiber::common::IoErr;
using fiber::http::http_normalize_host;

TEST(HttpHostTest, LowercaseHostBorrowsZeroCopy) {
    fiber::mem::BufPool pool;
    std::string_view raw = "api.example.com";
    std::string_view normalized;
    std::uint16_t port = 99;

    EXPECT_EQ(http_normalize_host(raw, normalized, &pool, &port), IoErr::None);
    EXPECT_EQ(normalized, "api.example.com");
    EXPECT_EQ(normalized.data(), raw.data());
    EXPECT_EQ(port, 0);
}

TEST(HttpHostTest, StripsPortAndPreservesZeroCopyWhenLowercase) {
    std::string_view raw = "example.com:8080";
    std::string_view normalized;
    std::uint16_t port = 0;

    // Lowercase inputs need no pool at all.
    EXPECT_EQ(http_normalize_host(raw, normalized, nullptr, &port), IoErr::None);
    EXPECT_EQ(normalized, "example.com");
    EXPECT_EQ(normalized.data(), raw.data());
    EXPECT_EQ(port, 8080);

    std::string_view empty_port = "example.com:";
    EXPECT_EQ(http_normalize_host(empty_port, normalized, nullptr, &port), IoErr::None);
    EXPECT_EQ(normalized, "example.com");
    EXPECT_EQ(port, 0);

    std::string_view max_port = "example.com:65535";
    EXPECT_EQ(http_normalize_host(max_port, normalized, nullptr, &port), IoErr::None);
    EXPECT_EQ(normalized, "example.com");
    EXPECT_EQ(port, 65535);
}

TEST(HttpHostTest, LowercasesUppercaseHostIntoPool) {
    fiber::mem::BufPool pool;
    std::string_view raw = "Api.Example.COM:8443";
    std::string_view normalized;
    std::uint16_t port = 0;

    EXPECT_EQ(http_normalize_host(raw, normalized, &pool, &port), IoErr::None);
    EXPECT_EQ(normalized, "api.example.com");
    EXPECT_NE(normalized.data(), raw.data());
    EXPECT_EQ(port, 8443);

    // Without a pool, uppercase normalization reports NoMem and clears outputs.
    EXPECT_EQ(http_normalize_host(raw, normalized, nullptr, &port), IoErr::NoMem);
    EXPECT_TRUE(normalized.empty());
    EXPECT_EQ(port, 0);
}

TEST(HttpHostTest, StripsSingleTrailingDot) {
    fiber::mem::BufPool pool;
    std::string_view normalized;
    std::uint16_t port = 0;

    std::string_view lower = "example.com.";
    EXPECT_EQ(http_normalize_host(lower, normalized, &pool, &port), IoErr::None);
    EXPECT_EQ(normalized, "example.com");
    EXPECT_EQ(normalized.data(), lower.data());
    EXPECT_EQ(port, 0);

    std::string_view upper_with_port = "Example.COM.:443";
    EXPECT_EQ(http_normalize_host(upper_with_port, normalized, &pool, &port), IoErr::None);
    EXPECT_EQ(normalized, "example.com");
    EXPECT_EQ(port, 443);
}

TEST(HttpHostTest, PreservesIpv6BracketsAndLowercasesHex) {
    fiber::mem::BufPool pool;
    std::string_view normalized;
    std::uint16_t port = 0;

    std::string_view lower_v6 = "[::1]:8080";
    EXPECT_EQ(http_normalize_host(lower_v6, normalized, nullptr, &port), IoErr::None);
    EXPECT_EQ(normalized, "[::1]");
    EXPECT_EQ(normalized.data(), lower_v6.data());
    EXPECT_EQ(port, 8080);

    std::string_view upper_v6 = "[2001:DB8::1]:443";
    EXPECT_EQ(http_normalize_host(upper_v6, normalized, &pool, &port), IoErr::None);
    EXPECT_EQ(normalized, "[2001:db8::1]");
    EXPECT_EQ(port, 443);

    std::string_view mapped_v6 = "[::ffff:127.0.0.1]";
    EXPECT_EQ(http_normalize_host(mapped_v6, normalized, nullptr, &port), IoErr::None);
    EXPECT_EQ(normalized, "[::ffff:127.0.0.1]");
    EXPECT_EQ(port, 0);
}

TEST(HttpHostTest, AcceptsRfc3986RegNameSubDelimsAndPctEncoded) {
    std::string_view raw = "a_b~c!$&'()*+,;=%20.example:80";
    std::string_view normalized;
    std::uint16_t port = 0;

    EXPECT_EQ(http_normalize_host(raw, normalized, nullptr, &port), IoErr::None);
    EXPECT_EQ(normalized, "a_b~c!$&'()*+,;=%20.example");
    EXPECT_EQ(port, 80);
}

TEST(HttpHostTest, RejectsInvalidHosts) {
    fiber::mem::BufPool pool;
    constexpr std::string_view kInvalid[] = {
            "",
            ".",
            "..",
            ".:8080",
            ":8080",
            "a..b",
            "example.com..",
            "[]",
            "[]:8080",
            "[::1",
            "[::1]extra",
            "[::1]:80a",
            "example.com:65536",
            "example.com:99999",
            "example.com:abc",
            "example.com:80:90",
            "bad host",
            "host/path",
            "host\\path",
            "user@example.com",
            "example.com?q=1",
            "example.com#frag",
            "host\r\n",
            "host\x80",
    };

    for (std::string_view input: kInvalid) {
        std::string_view normalized = "stale";
        std::uint16_t port = 1234;
        EXPECT_EQ(http_normalize_host(input, normalized, &pool, &port), IoErr::Invalid) << "input=" << input;
        EXPECT_FALSE(fiber::http::http_validate_host(input)) << "input=" << input;
        EXPECT_TRUE(normalized.empty()) << "input=" << input;
        EXPECT_EQ(port, 0) << "input=" << input;
    }
}

TEST(HttpHostTest, ValidateHostAcceptsValidHostsWithoutAllocation) {
    constexpr std::string_view kValid[] = {
            "example.com",        "Api.Example.COM:8443",
            "example.com.",       "Example.COM.:443",
            "example.com:",       "example.com:65535",
            "[::1]:8080",         "[2001:DB8::1]:443",
            "[::ffff:127.0.0.1]", "a_b~c!$&'()*+,;=%20.example:80",
    };

    for (std::string_view input: kValid) {
        EXPECT_TRUE(fiber::http::http_validate_host(input)) << "input=" << input;
    }
}

} // namespace
