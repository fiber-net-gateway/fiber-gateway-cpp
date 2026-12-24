#include <gtest/gtest.h>

// Regression tests for feature/tls_audit.md #21: allocation-controlled PEM
// scanning behind the noexcept PEM loaders, the leaf-only verify path, the
// empty-span TlsSecret / transcript edges and the allocation-free
// TlsAlpnList move.

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#include <unistd.h>

#include "TlsCertFixtures.h"
#include "tls/crypto/TlsCryptoPrimitives.h"
#include "tls/crypto/TlsPem.h"
#include "tls/handshake/TlsTranscript.h"

#include <fiber/common/util/Base64.h>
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
    EXPECT_FALSE(scratch.is_heap_allocated());
}

TEST(TlsPem, DecodeStreamingChunkBoundaryMaxLenAndHeapSpill) {
    TlsPemScratch scratch;
    EXPECT_FALSE(scratch.is_heap_allocated());
    EXPECT_EQ(TlsPemScratch::kInlineCapacity, scratch.capacity());

    // Padding right at the end of a 256-char streaming chunk followed only by
    // whitespace is valid; any non-whitespace character after padding is not.
    const std::string chunk_valid = std::string(252, 'A') + "QQ==\r\n  ";
    auto at_boundary = tls_pem_decode(chunk_valid, scratch);
    ASSERT_TRUE(at_boundary.has_value());
    EXPECT_EQ(190U, at_boundary->size());
    EXPECT_EQ('A', static_cast<char>((*at_boundary)[189]));
    EXPECT_FALSE(scratch.is_heap_allocated());

    const std::string chunk_trailing = std::string(252, 'A') + "QQ==QUJD";
    EXPECT_EQ(common::IoErr::Invalid, tls_pem_decode(chunk_trailing, scratch).error());

    // Exact max_der_len enforcement (including padded final quads) without
    // spilling to the heap on rejected oversized blocks.
    EXPECT_TRUE(tls_pem_decode("QUJD", scratch, 3).has_value());
    EXPECT_EQ(common::IoErr::Invalid, tls_pem_decode("QUJD", scratch, 2).error());
    EXPECT_TRUE(tls_pem_decode("QQ==", scratch, 1).has_value());
    EXPECT_EQ(common::IoErr::Invalid, tls_pem_decode("QQ==", scratch, 0).error());

    const std::string oversized_b64(8192, 'A'); // 6144 DER bytes
    EXPECT_EQ(common::IoErr::Invalid, tls_pem_decode(oversized_b64, scratch, 4096).error());
    EXPECT_FALSE(scratch.is_heap_allocated());

    // A large valid block (> inline SBO) spills cleanly to heap and reuses it.
    std::vector<std::uint8_t> raw(5000);
    for (std::size_t i = 0; i < raw.size(); ++i) {
        raw[i] = static_cast<std::uint8_t>((i * 37U + 13U) & 0xFFU);
    }
    std::string encoded(fiber::util::base64_encoded_size(raw.size()), '\0');
    fiber::util::base64_encode_into(raw.data(), raw.size(), encoded.data());
    auto spilled = tls_pem_decode(encoded, scratch);
    ASSERT_TRUE(spilled.has_value());
    ASSERT_EQ(raw.size(), spilled->size());
    EXPECT_EQ(0, std::memcmp(raw.data(), spilled->data(), raw.size()));
    EXPECT_TRUE(scratch.is_heap_allocated());
    const std::size_t heap_cap = scratch.capacity();
    EXPECT_GE(heap_cap, raw.size());

    auto reused = tls_pem_decode("QUJD", scratch);
    ASSERT_TRUE(reused.has_value());
    EXPECT_EQ(heap_cap, scratch.capacity());
}

TEST(TlsPem, ReadFileUsesInlineSboAndEnforcesBounds) {
    char path[] = "/tmp/fiber-tls-pem-test-XXXXXX";
    const int fd = ::mkstemp(path);
    ASSERT_GE(fd, 0);
    constexpr std::string_view kPayload = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n";
    ASSERT_EQ(static_cast<ssize_t>(kPayload.size()), ::write(fd, kPayload.data(), kPayload.size()));
    ::close(fd);

    TlsPemScratch scratch;
    auto read = tls_pem_read_file(path, scratch);
    ASSERT_TRUE(read.has_value());
    EXPECT_EQ(kPayload, std::string_view(read->data(), read->size()));
    EXPECT_FALSE(scratch.is_heap_allocated());

    EXPECT_EQ(common::IoErr::Invalid, tls_pem_read_file(path, scratch, kPayload.size() - 1).error());
    EXPECT_EQ(common::IoErr::NotFound, tls_pem_read_file("/does-not-exist/fiber-pem-test.pem", scratch).error());
    EXPECT_EQ(common::IoErr::Invalid, tls_pem_read_file("", scratch).error());

    ::unlink(path);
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

TEST(TlsTranscriptEdges, UpdateMessageIsAtomicAtMaxBufferLimit) {
    TlsTranscript12 t12;
    ASSERT_TRUE(t12.init(TlsHashAlgorithm::Sha256, true));
    // Fill to 10 bytes below kMaxBuffer: a 4-byte handshake header alone would
    // fit, but header + 100-byte body must fail atomically without leaking the
    // header into either the raw buffer or the running hash.
    const std::vector<std::uint8_t> chunk(1U << 20, 0x5AU);
    std::size_t remaining = TlsTranscript12::kMaxBuffer - 10U;
    while (remaining > 0) {
        const std::size_t take = std::min(remaining, chunk.size());
        ASSERT_TRUE(t12.update({chunk.data(), take}));
        remaining -= take;
    }
    ASSERT_EQ(TlsTranscript12::kMaxBuffer - 10U, t12.buffer().size());
    std::array<std::uint8_t, 32> digest_before{};
    ASSERT_TRUE(t12.snapshot_digest(digest_before));

    const std::array<std::uint8_t, 100> body{};
    EXPECT_FALSE(t12.update_message(TlsHandshakeType::Certificate, body));
    EXPECT_EQ(TlsTranscript12::kMaxBuffer - 10U, t12.buffer().size());
    std::array<std::uint8_t, 32> digest_after{};
    ASSERT_TRUE(t12.snapshot_digest(digest_after));
    EXPECT_EQ(digest_before, digest_after);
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
