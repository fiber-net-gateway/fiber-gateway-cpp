#include <gtest/gtest.h>

#include <cstdint>
#include <span>
#include <string_view>
#include <type_traits>

#include <fiber/quic/QuicVersion.h>

namespace {

using fiber::quic::kQuicSupportedVersions;
using fiber::quic::kQuicV1Spec;
using fiber::quic::kQuicVersion1;
using fiber::quic::QuicVersionSpec;

static_assert(std::is_aggregate_v<QuicVersionSpec>);

TEST(QuicVersionTest, LookupFindsV1) {
    const QuicVersionSpec *spec = fiber::quic::quic_version_spec(kQuicVersion1);
    ASSERT_NE(spec, nullptr);
    EXPECT_EQ(spec->version, kQuicVersion1);
    EXPECT_EQ(spec, &kQuicV1Spec);
}

TEST(QuicVersionTest, LookupRejectsUnknownVersions) {
    // The version-negotiation sentinel, a grease pattern, and arbitrary bits.
    EXPECT_EQ(fiber::quic::quic_version_spec(0), nullptr);
    EXPECT_EQ(fiber::quic::quic_version_spec(0x0a0a0a0aU), nullptr);
    EXPECT_EQ(fiber::quic::quic_version_spec(0xffffffffU), nullptr);
    EXPECT_FALSE(fiber::quic::quic_is_supported_version(0));
}

TEST(QuicVersionTest, V1SpecMatchesRfc9001Constants) {
    // RFC 9001 §5.2 salt.
    const std::uint8_t salt[] = {0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
                                 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a};
    EXPECT_EQ(kQuicV1Spec.initial_salt.size(), sizeof(salt));
    EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(kQuicV1Spec.initial_salt.data()),
                               kQuicV1Spec.initial_salt.size()),
              std::string_view(reinterpret_cast<const char *>(salt), sizeof(salt)));

    // RFC 9001 §5.1 labels; "client in"/"server in" stay version-invariant and
    // live in QuicCrypto.cpp, not in the spec.
    EXPECT_EQ(std::string_view(kQuicV1Spec.key_label), "quic key");
    EXPECT_EQ(std::string_view(kQuicV1Spec.iv_label), "quic iv");
    EXPECT_EQ(std::string_view(kQuicV1Spec.hp_label), "quic hp");
    EXPECT_EQ(std::string_view(kQuicV1Spec.ku_label), "quic ku");

    // RFC 9001 §5.8 retry integrity statics.
    EXPECT_EQ(kQuicV1Spec.retry_key.size(), 16U);
    EXPECT_EQ(kQuicV1Spec.retry_nonce.size(), 12U);
    EXPECT_EQ(kQuicV1Spec.retry_key.front(), 0xbe);

    // RFC 9001 §7.4 transport-parameters extension.
    EXPECT_EQ(kQuicV1Spec.transport_params_ext, 0x39);
}

TEST(QuicVersionTest, SupportedVersionsListIsNonEmptyAndSupported) {
    static_assert(!kQuicSupportedVersions.empty());
    for (const std::uint32_t version: kQuicSupportedVersions) {
        EXPECT_TRUE(fiber::quic::quic_is_supported_version(version)) << std::hex << version;
    }
}

} // namespace
