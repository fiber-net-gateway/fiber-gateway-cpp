#include <gtest/gtest.h>

#include <string>

#include "interop/InteropCommon.h"

namespace {

TEST(InteropCommonTest, ParsesHostnameAndIpv4RequestUrls) {
    interop::RequestTarget target{};
    std::string error;

    ASSERT_TRUE(interop::parse_request_url("https://server4:443/index.bin", target, error)) << error;
    EXPECT_EQ(target.url, "https://server4:443/index.bin");
    EXPECT_EQ(target.host, "server4");
    EXPECT_EQ(target.authority, "server4:443");
    EXPECT_EQ(target.path, "/index.bin");
    EXPECT_EQ(target.port, 443U);

    ASSERT_TRUE(interop::parse_request_url("https://server4/a/b", target, error)) << error;
    EXPECT_EQ(target.host, "server4");
    EXPECT_EQ(target.authority, "server4");
    EXPECT_EQ(target.path, "/a/b");
    EXPECT_EQ(target.port, 443U);

    ASSERT_TRUE(interop::parse_request_url("https://193.167.100.100:65535", target, error)) << error;
    EXPECT_EQ(target.host, "193.167.100.100");
    EXPECT_EQ(target.authority, "193.167.100.100:65535");
    EXPECT_EQ(target.path, "/");
    EXPECT_EQ(target.port, 65535U);

    ASSERT_TRUE(interop::parse_request_url("https://server4:1/min-port", target, error)) << error;
    EXPECT_EQ(target.port, 1U);
}

TEST(InteropCommonTest, ParsesBracketedIpv6RequestUrlsWithAndWithoutPort) {
    interop::RequestTarget target{};
    std::string error;

    ASSERT_TRUE(interop::parse_request_url("https://[::1]:443/hello", target, error)) << error;
    EXPECT_EQ(target.host, "::1");
    EXPECT_EQ(target.authority, "[::1]:443");
    EXPECT_EQ(target.path, "/hello");
    EXPECT_EQ(target.port, 443U);

    ASSERT_TRUE(interop::parse_request_url("https://[fd00:cafe:cafe:100::100]:8443/a/b", target, error)) << error;
    EXPECT_EQ(target.host, "fd00:cafe:cafe:100::100");
    EXPECT_EQ(target.authority, "[fd00:cafe:cafe:100::100]:8443");
    EXPECT_EQ(target.path, "/a/b");
    EXPECT_EQ(target.port, 8443U);

    // Bracketed IPv6 without a port must succeed without reading past the authority end.
    ASSERT_TRUE(interop::parse_request_url("https://[::1]/no-port", target, error)) << error;
    EXPECT_EQ(target.host, "::1");
    EXPECT_EQ(target.authority, "[::1]");
    EXPECT_EQ(target.path, "/no-port");
    EXPECT_EQ(target.port, 443U);

    ASSERT_TRUE(interop::parse_request_url("https://[fd00:cafe:cafe:100::100]", target, error)) << error;
    EXPECT_EQ(target.host, "fd00:cafe:cafe:100::100");
    EXPECT_EQ(target.authority, "[fd00:cafe:cafe:100::100]");
    EXPECT_EQ(target.path, "/");
    EXPECT_EQ(target.port, 443U);
}

TEST(InteropCommonTest, RejectsMalformedBracketedIpv6Authorities) {
    interop::RequestTarget target{};
    std::string error;

    EXPECT_FALSE(interop::parse_request_url("https://[::1/missing-bracket", target, error));
    EXPECT_FALSE(interop::parse_request_url("https://[::1]extra/file", target, error));
    EXPECT_FALSE(interop::parse_request_url("https://[]/empty-host", target, error));
    EXPECT_FALSE(interop::parse_request_url("https://[]:443/empty-host", target, error));
    EXPECT_FALSE(interop::parse_request_url("https://[::1]:/empty-port", target, error));
    EXPECT_FALSE(interop::parse_request_url("https://[::1]:443:80/extra-colon", target, error));
}

TEST(InteropCommonTest, RejectsInvalidAndOverflowingPorts) {
    interop::RequestTarget target{};
    std::string error;

    for (const char *url: {
                 "https://server4:0/zero",
                 "https://server4:65536/overflow-wrap-zero",
                 "https://server4:65537/overflow",
                 "https://server4:99999/overflow-five-digits",
                 "https://server4:100000/six-digits",
                 "https://server4:/empty",
                 "https://server4:abc/non-digit",
                 "https://[::1]:0/zero",
                 "https://[::1]:65536/overflow",
                 "https://[::1]:99999/overflow",
                 "http://server4:443/wrong-scheme",
                 "https:///empty-authority",
         }) {
        EXPECT_FALSE(interop::parse_request_url(url, target, error)) << "url=" << url;
    }
}

TEST(InteropCommonTest, SplitHostPortSupportsBareIpv6AndWildcardsWhenEnabled) {
    std::string_view host;
    std::uint16_t port = 443;
    std::string error;

    ASSERT_TRUE(interop::split_host_port("", host, port, true, true, error)) << error;
    EXPECT_TRUE(host.empty());
    EXPECT_EQ(port, 443U);

    port = 443;
    ASSERT_TRUE(interop::split_host_port("::", host, port, true, true, error)) << error;
    EXPECT_EQ(host, "::");
    EXPECT_EQ(port, 443U);

    port = 443;
    ASSERT_TRUE(interop::split_host_port("[::]:8443", host, port, true, true, error)) << error;
    EXPECT_EQ(host, "::");
    EXPECT_EQ(port, 8443U);

    EXPECT_FALSE(interop::split_host_port("", host, port, false, false, error));
    EXPECT_FALSE(interop::split_host_port("::", host, port, false, false, error));
}

TEST(InteropCommonTest, SanitizeWwwPathRejectsNulByte) {
    std::string out;
    std::string error;
    const std::string with_nul("/abc\0def", 8);
    EXPECT_FALSE(interop::sanitize_www_path(with_nul, out, error));
    EXPECT_TRUE(interop::sanitize_www_path("/safe/file.bin", out, error)) << error;
    EXPECT_EQ(out, "safe/file.bin");
}

} // namespace
