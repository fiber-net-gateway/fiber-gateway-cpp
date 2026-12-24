#include <gtest/gtest.h>

// Regression tests for feature/tls_audit.md #21: allocation-controlled PEM
// scanning behind the noexcept PEM loaders, the leaf-only verify path, the
// empty-span TlsSecret / transcript edges and the allocation-free
// TlsAlpnList move.

#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>

#include "TlsCertFixtures.h"
#include "tls/crypto/TlsCryptoPrimitives.h"
#include "tls/crypto/TlsPem.h"
#include "tls/handshake/TlsTranscript.h"

#include <fiber/net/TlsParams.h>
#include <fiber/tls/crypto/TlsCertificate.h>
#include <fiber/tls/crypto/TlsSecret.h>
#include <fiber/tls/crypto/TlsSignature.h>

namespace common = fiber::common;
using namespace fiber::tls;

namespace {

std::span<const char> text_span(std::string_view s) { return {s.data(), s.size()}; }

} // namespace

TEST(TlsPem, FindMatchesExactLabelAndSkipsForeignEndMarkers) {
    // "RSA PRIVATE KEY" must not satisfy a "PRIVATE KEY" lookup, and an END
    // marker of another label inside the body is skipped.
    constexpr std::string_view text = "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n"
                                      "-----BEGIN PRIVATE KEY-----\nQUJD\n-----END OTHER-----\n"
                                      "-----END PRIVATE KEY-----\ntrailer";
    TlsPemBlock block;
    ASSERT_EQ(TlsPemFind::Found, tls_pem_find(text, 0, "PRIVATE KEY", block));
    EXPECT_EQ("\nQUJD\n-----END OTHER-----\n", block.body);
    EXPECT_EQ("\ntrailer", text.substr(block.next));

    ASSERT_EQ(TlsPemFind::Found, tls_pem_find(text, 0, "RSA PRIVATE KEY", block));
    EXPECT_EQ("\nAAAA\n", block.body);

    EXPECT_EQ(TlsPemFind::NotFound, tls_pem_find(text, 0, "CERTIFICATE", block));
    EXPECT_EQ(TlsPemFind::Malformed, tls_pem_find("-----BEGIN CERTIFICATE-----\nQUJD\n", 0, "CERTIFICATE", block));
}

TEST(TlsPem, DecodeIgnoresWhitespaceAndReusesScratch) {
    TlsPemScratch scratch;
    auto der = tls_pem_decode(" QUJD\r\n\tREVG \n", scratch);
    ASSERT_TRUE(der.has_value());
    ASSERT_EQ(6U, der->size());
    EXPECT_EQ(0, std::memcmp(der->data(), "ABCDEF", 6));
    const std::size_t cap = scratch.capacity();
    EXPECT_GT(cap, 0U);

    // A smaller follow-up block decodes in the same buffer.
    auto again = tls_pem_decode("QQ==", scratch);
    ASSERT_TRUE(again.has_value());
    ASSERT_EQ(1U, again->size());
    EXPECT_EQ('A', static_cast<char>((*again)[0]));
    EXPECT_EQ(cap, scratch.capacity());

    auto empty = tls_pem_decode(" \r\n", scratch);
    ASSERT_TRUE(empty.has_value());
    EXPECT_TRUE(empty->empty());

    EXPECT_EQ(common::IoErr::Invalid, tls_pem_decode("QUJ", scratch).error());
    EXPECT_EQ(common::IoErr::Invalid, tls_pem_decode("QU*D", scratch).error());
}

TEST(TlsPem, PemLoadersStayNoexceptAndKeepErrorContracts) {
    static_assert(noexcept(TlsPrivateKey::parse_pem({})));
    static_assert(noexcept(TlsCertificateChain::parse_pem_bundle({})));
    static_assert(noexcept(TlsTrustStore::from_pem_bundle({})));

    auto key = TlsPrivateKey::parse_pem(text_span(certfix::kRsa2048KeyPem));
    ASSERT_TRUE(key.has_value());

    // Unterminated certificate block inside an otherwise valid bundle.
    const std::string broken = std::string(certfix::kRootRsaPem) + "-----BEGIN CERTIFICATE-----\nQUJD\n";
    EXPECT_EQ(common::IoErr::Invalid, TlsCertificateChain::parse_pem_bundle(text_span(broken)).error());
    EXPECT_EQ(common::IoErr::Invalid, TlsTrustStore::from_pem_bundle(text_span(broken)).error());

    // A trust store bundle of many roots streams through the single scratch.
    std::string many;
    for (int i = 0; i < 64; ++i) {
        many += certfix::kRootRsaPem;
    }
    EXPECT_TRUE(TlsTrustStore::from_pem_bundle(text_span(many)).has_value());
}

TEST(TlsVerifyChainLeafOnly, NullUntrustedStackStillVerifies) {
    // A leaf-only chain no longer allocates an empty intermediates stack; the
    // result must match the previous behaviour (the anchor is the issuer of
    // the intermediate, so the leaf alone cannot chain).
    auto chain = TlsCertificateChain::parse_pem_bundle(text_span(certfix::kLeafRsaPem));
    ASSERT_TRUE(chain.has_value());
    ASSERT_TRUE(chain->intermediates().empty());
    auto anchors = TlsTrustStore::from_pem_bundle(text_span(certfix::kRootRsaPem));
    ASSERT_TRUE(anchors.has_value());
    auto result = tls_verify_chain(*chain, *anchors, TlsCertPurpose::SslServer, {}, {}, certfix::kRefNowMs);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(TlsCertVerification::Status::NotTrusted, result->status);
    EXPECT_EQ(TlsAlertDesc::UnknownCa, result->alert);
}

TEST(TlsSecretEdges, FromEmptySpanIsEmpty) {
    const TlsSecret secret = TlsSecret::from_bytes(std::span<const std::uint8_t>{});
    EXPECT_EQ(0U, secret.len());
}

TEST(TlsTranscriptEdges, EmptyUpdatesAreNoOps) {
    TlsTranscript12 t12;
    ASSERT_TRUE(t12.init(TlsHashAlgorithm::Sha256, true));
    EXPECT_TRUE(t12.update({}));
    EXPECT_TRUE(t12.buffer().empty());
    EXPECT_EQ(0U, t12.buffer_capacity());

    TlsTranscript13 t13;
    EXPECT_FALSE(t13.update({})); // not initialised
    ASSERT_TRUE(t13.init(TlsHashAlgorithm::Sha256));
    EXPECT_TRUE(t13.update({}));
}

TEST(TlsAlpnListMove, TransfersViewsWithoutRebinding) {
    static_assert(std::is_nothrow_move_constructible_v<fiber::net::TlsAlpnList>);
    static_assert(std::is_nothrow_move_assignable_v<fiber::net::TlsAlpnList>);

    fiber::net::TlsAlpnList src{"h2", "http/1.1", "a-much-longer-protocol-name-beyond-sso"};
    const std::string_view *views = src.view().data();
    fiber::net::TlsAlpnList moved(std::move(src));
    ASSERT_EQ(3U, moved.size());
    EXPECT_EQ(views, moved.view().data()); // same storage, no reallocation
    EXPECT_EQ("h2", moved.view()[0]);
    EXPECT_EQ("http/1.1", moved.view()[1]);
    EXPECT_EQ("a-much-longer-protocol-name-beyond-sso", moved.view()[2]);
    EXPECT_TRUE(src.empty()); // NOLINT(bugprone-use-after-move,clang-analyzer-cplusplus.Move)

    fiber::net::TlsAlpnList assigned{"h3"};
    assigned = std::move(moved);
    ASSERT_EQ(3U, assigned.size());
    EXPECT_EQ(views, assigned.view().data());
    EXPECT_EQ("h2", assigned.view()[0]);
    EXPECT_TRUE(moved.empty()); // NOLINT(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
}
