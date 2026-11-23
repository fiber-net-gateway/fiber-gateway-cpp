#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <span>
#include <string_view>
#include <type_traits>

#include <fiber/quic/QuicVersion.h>

namespace {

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

    // RFC 9000 §17 long-header Type bits.
    EXPECT_EQ(kQuicV1Spec.initial_type_bits, 0x00);
    EXPECT_EQ(kQuicV1Spec.zero_rtt_type_bits, 0x10);
    EXPECT_EQ(kQuicV1Spec.handshake_type_bits, 0x20);
    EXPECT_EQ(kQuicV1Spec.retry_type_bits, 0x30);
}

TEST(QuicVersionTest, LookupFindsV2) {
    const QuicVersionSpec *spec = fiber::quic::quic_version_spec(fiber::quic::kQuicVersion2);
    ASSERT_NE(spec, nullptr);
    EXPECT_EQ(spec->version, fiber::quic::kQuicVersion2);
    EXPECT_EQ(spec, &fiber::quic::kQuicV2Spec);
}

TEST(QuicVersionTest, V2SpecMatchesRfc9369Constants) {
    using fiber::quic::kQuicV2Spec;
    // RFC 9369 §3.3.1: first 20 bytes of sha256("QUICv2 salt").
    const std::uint8_t salt[] = {0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
                                 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9};
    EXPECT_EQ(kQuicV2Spec.initial_salt.size(), sizeof(salt));
    EXPECT_TRUE(std::equal(salt, salt + sizeof(salt), kQuicV2Spec.initial_salt.begin()));

    // RFC 9369 §3.3.2 labels.
    EXPECT_EQ(std::string_view(kQuicV2Spec.key_label), "quicv2 key");
    EXPECT_EQ(std::string_view(kQuicV2Spec.iv_label), "quicv2 iv");
    EXPECT_EQ(std::string_view(kQuicV2Spec.hp_label), "quicv2 hp");
    EXPECT_EQ(std::string_view(kQuicV2Spec.ku_label), "quicv2 ku");

    // RFC 9369 §3.3.3 retry integrity statics, derived from
    // sha256("QUICv2 retry secret") via the quicv2 key/iv labels.
    const std::uint8_t retry_key[] = {0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2,
                                      0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92};
    const std::uint8_t retry_nonce[] = {0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a};
    EXPECT_EQ(kQuicV2Spec.retry_key.size(), sizeof(retry_key));
    EXPECT_TRUE(std::equal(retry_key, retry_key + sizeof(retry_key), kQuicV2Spec.retry_key.begin()));
    EXPECT_EQ(kQuicV2Spec.retry_nonce.size(), sizeof(retry_nonce));
    EXPECT_TRUE(std::equal(retry_nonce, retry_nonce + sizeof(retry_nonce), kQuicV2Spec.retry_nonce.begin()));

    // RFC 9369 §3.2: v2 permutes all four long-header Type bits.
    EXPECT_EQ(kQuicV2Spec.initial_type_bits, 0x10);
    EXPECT_EQ(kQuicV2Spec.zero_rtt_type_bits, 0x20);
    EXPECT_EQ(kQuicV2Spec.handshake_type_bits, 0x30);
    EXPECT_EQ(kQuicV2Spec.retry_type_bits, 0x00);
}

TEST(QuicVersionTest, SelectsNegotiatedVersionByPreference) {
    using fiber::quic::kQuicVersion1;
    using fiber::quic::kQuicVersion2;
    const std::uint32_t prefer_v2_first[] = {kQuicVersion2, kQuicVersion1};
    const std::uint32_t offers_v1_only[] = {kQuicVersion1};
    const std::uint32_t offers_both[] = {kQuicVersion1, kQuicVersion2};
    const std::uint32_t offers_garbage[] = {0x709a50c4U, 0x0a0a0a0aU};

    // After a failed v2 attempt, a v1-only server falls back to v1.
    EXPECT_EQ(fiber::quic::quic_select_negotiated_version(prefer_v2_first, offers_v1_only, kQuicVersion2),
              kQuicVersion1);
    // Nothing new on offer — the sequence ends.
    EXPECT_EQ(fiber::quic::quic_select_negotiated_version(prefer_v2_first, offers_garbage, kQuicVersion2), 0U);
    EXPECT_EQ(fiber::quic::quic_select_negotiated_version(prefer_v2_first, {&kQuicVersion2, 1}, kQuicVersion2), 0U);
    // The attempted version is skipped even if listed first.
    EXPECT_EQ(fiber::quic::quic_select_negotiated_version(prefer_v2_first, offers_both, kQuicVersion2), kQuicVersion1);
}

} // namespace

TEST(QuicVersionTest, VersionNegotiationConsistencyMatrix) {
    using fiber::quic::kQuicVersion1;
    using fiber::quic::kQuicVersion2;
    const std::uint32_t prefer_v2_first[] = {kQuicVersion2, kQuicVersion1};
    const std::uint32_t v1_only[] = {kQuicVersion1};
    const std::uint32_t both[] = {kQuicVersion1, kQuicVersion2};

    // Benign fallback: a v1-only server's list vouches for the negotiated v1.
    EXPECT_TRUE(fiber::quic::quic_version_negotiation_consistent(prefer_v2_first, kQuicVersion1, v1_only, true, true));
    // Downgrade attack (RFC 9368 §4 example): the forged VN hid v2, but the
    // authenticated list shows the server still offers it — v2 would win.
    EXPECT_FALSE(fiber::quic::quic_version_negotiation_consistent(prefer_v2_first, kQuicVersion1, both, true, true));
    // §8: a v1 connection to a server without the parameter defaults to
    // Chosen=v1, Available=[v1].
    EXPECT_TRUE(fiber::quic::quic_version_negotiation_consistent(prefer_v2_first, kQuicVersion1, {}, false, true));
    // §4: any other version without the parameter fails.
    EXPECT_FALSE(fiber::quic::quic_version_negotiation_consistent(prefer_v2_first, kQuicVersion2, {}, false, true));
    // §4: a present-but-empty list vouches for nothing.
    EXPECT_FALSE(fiber::quic::quic_version_negotiation_consistent(prefer_v2_first, kQuicVersion1, {}, true, true));
    // A non-reacted client is never validated here.
    EXPECT_TRUE(fiber::quic::quic_version_negotiation_consistent(prefer_v2_first, kQuicVersion1, both, true, false));
    // A v2-only preference cannot be behind a v1 fallback (§8 default).
    const std::uint32_t prefer_v2_only[] = {kQuicVersion2};
    EXPECT_FALSE(fiber::quic::quic_version_negotiation_consistent(prefer_v2_only, kQuicVersion1, {}, false, true));
    // No preference recorded: "only this version" is always consistent.
    EXPECT_TRUE(fiber::quic::quic_version_negotiation_consistent({}, kQuicVersion1, v1_only, true, true));
}
