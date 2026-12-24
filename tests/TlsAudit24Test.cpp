#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include <fiber/net/TlsParams.h>
#include <fiber/net/TrustStore.h>
#include <fiber/net/detail/TlsClientStaging.h>
#include <fiber/tls/crypto/TlsCertificate.h>
#include <fiber/tls/detail/TlsCursor.h>
#include <fiber/tls/handshake/TlsHandshakeCodec.h>
#include <fiber/tls/handshake/TlsHandshakeMessage.h>
#include <fiber/tls/record/TlsRecordCipher.h>

#include "TlsCertFixtures.h"
#include "tls/crypto/TlsCryptoPrimitives.h"
#include "tls/handshake/TlsSuitePreference.h"
#include "tls/handshake/TlsTranscript.h"

namespace {

using namespace fiber::tls;

// ---- #24.3: struct layout & padding regression guards (64-bit ABI) ----
#if UINTPTR_MAX == 0xFFFFFFFFFFFFFFFFULL
static_assert(sizeof(TlsClientHello) == 304);
static_assert(sizeof(TlsServerHello) == 136);
static_assert(sizeof(TlsEncryptedExtensions) == 56);
static_assert(sizeof(TlsCertificateRequest13) == 48);
static_assert(sizeof(TlsServerKeyExchange) == 40);
static_assert(sizeof(TlsCertificate) == 16);
static_assert(sizeof(TlsCertificateChain) == 168);
static_assert(sizeof(TlsReadCursor) == 16);
static_assert(sizeof(TlsTranscript13) == sizeof(TlsHash));
static_assert(sizeof(fiber::net::TlsServerParam) == 80);
#endif

// ---- #24.4: compile-time ChaCha-first suite table ----
static_assert(kTlsSuitePreferenceChaChaFirst ==
              std::array<std::uint16_t, 9>{0x1303, 0x1301, 0x1302, 0xCCA8, 0xCCA9, 0xC02F, 0xC030, 0xC02B, 0xC02C});

TEST(TlsAudit24LayoutAndMove, RecordCipherMoveAssignReplacesLiveCipherCleanly) {
    const std::array<std::uint8_t, 16> key1{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    const std::array<std::uint8_t, 12> iv1{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1};
    const std::array<std::uint8_t, 16> key2{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1};
    const std::array<std::uint8_t, 12> iv2{2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2};

    TlsRecordCipher a;
    TlsRecordCipher b;
    ASSERT_TRUE(a.init(TlsCipherSuiteId::TlsAes128GcmSha256, TlsRecordProtectionKind::Tls13, key1, iv1).has_value());
    ASSERT_TRUE(b.init(TlsCipherSuiteId::TlsAes128GcmSha256, TlsRecordProtectionKind::Tls13, key2, iv2).has_value());

    std::array<std::uint8_t, 4> plain{'t', 'e', 's', 't'};
    std::array<std::uint8_t, 64> ct{};
    const auto s1 = b.seal(TlsContentType::ApplicationData, plain, ct);
    ASSERT_EQ(s1.status, TlsRecordCipher::Status::Ok);
    EXPECT_EQ(b.sequence(), 1U);

    // Move-assign over an already-initialized cipher (must cleanup without explicit dtor UB).
    a = std::move(b);
    EXPECT_TRUE(a.initialized());
    // NOLINTNEXTLINE(bugprone-use-after-move,clang-analyzer-cplusplus.Move) verifying moved-from invariant
    EXPECT_FALSE(b.initialized());
    EXPECT_EQ(a.sequence(), 1U);

    // Verify `a` opens/seals with `b`'s key at sequence 1.
    TlsRecordCipher opener;
    ASSERT_TRUE(
            opener.init(TlsCipherSuiteId::TlsAes128GcmSha256, TlsRecordProtectionKind::Tls13, key2, iv2).has_value());
    std::array<std::uint8_t, 64> pt{};
    const auto o1 = opener.open(TlsContentType::ApplicationData, kTlsRecordVersionTls12,
                                static_cast<std::uint16_t>(s1.out_len), {ct.data(), s1.out_len}, pt);
    ASSERT_EQ(o1.status, TlsRecordCipher::Status::Ok);
    ASSERT_EQ(o1.plain_len, plain.size());

    const auto s2 = a.seal(TlsContentType::ApplicationData, plain, ct);
    ASSERT_EQ(s2.status, TlsRecordCipher::Status::Ok);
    EXPECT_EQ(a.sequence(), 2U);
    const auto o2 = opener.open(TlsContentType::ApplicationData, kTlsRecordVersionTls12,
                                static_cast<std::uint16_t>(s2.out_len), {ct.data(), s2.out_len}, pt);
    ASSERT_EQ(o2.status, TlsRecordCipher::Status::Ok);
    EXPECT_EQ(std::memcmp(pt.data(), plain.data(), plain.size()), 0);
}

TEST(TlsAudit24LayoutAndMove, CertificateAndTrustStoreMoveAssignAndDerView) {
    auto chain1 = TlsCertificateChain::parse_pem_bundle({certfix::kLeafRsaPem, sizeof(certfix::kLeafRsaPem) - 1});
    auto chain2 = TlsCertificateChain::parse_pem_bundle(
            {certfix::kIntermediateRsaPem, sizeof(certfix::kIntermediateRsaPem) - 1});
    ASSERT_TRUE(chain1.has_value());
    ASSERT_TRUE(chain2.has_value());

    const std::vector<std::uint8_t> der2(chain2->leaf().der().begin(), chain2->leaf().der().end());
    ASSERT_FALSE(der2.empty());

    auto cert1 = TlsCertificate::parse_der(chain1->leaf().der());
    auto cert2 = TlsCertificate::parse_der(der2);
    ASSERT_TRUE(cert1.has_value());
    ASSERT_TRUE(cert2.has_value());

    // Move-assign live TlsCertificate over live TlsCertificate.
    *cert1 = std::move(*cert2);
    ASSERT_EQ(cert1->der().size(), der2.size());
    EXPECT_EQ(std::memcmp(cert1->der().data(), der2.data(), der2.size()), 0);

    // Move-assign live TlsTrustStore over live TlsTrustStore.
    auto store1 = TlsTrustStore::from_pem_bundle({certfix::kRootRsaPem, sizeof(certfix::kRootRsaPem) - 1});
    auto store2 = TlsTrustStore::from_pem_bundle({certfix::kRootRsaPem, sizeof(certfix::kRootRsaPem) - 1});
    ASSERT_TRUE(store1.has_value());
    ASSERT_TRUE(store2.has_value());
    void *expected_handle = store2->x509_store_handle();
    *store1 = std::move(*store2);
    EXPECT_EQ(store1->x509_store_handle(), expected_handle);
    EXPECT_EQ(store2->x509_store_handle(), nullptr);
}

TEST(TlsAudit24Primitives, TlsHashFinalClearsInitialized) {
    TlsHash h;
    EXPECT_FALSE(h.initialized());
    ASSERT_TRUE(h.init(TlsHashAlgorithm::Sha256));
    EXPECT_TRUE(h.initialized());
    EXPECT_EQ(h.algorithm(), TlsHashAlgorithm::Sha256);

    const std::array<std::uint8_t, 3> msg{'a', 'b', 'c'};
    ASSERT_TRUE(h.update(msg));
    std::array<std::uint8_t, 32> digest{};
    ASSERT_TRUE(h.final(digest));
    EXPECT_FALSE(h.initialized());

    // Re-init after final works cleanly.
    ASSERT_TRUE(h.init(TlsHashAlgorithm::Sha384));
    EXPECT_TRUE(h.initialized());
    EXPECT_EQ(h.algorithm(), TlsHashAlgorithm::Sha384);
}

TEST(TlsAudit24Primitives, SuitePreferenceUsesPrecomputedTables) {
    const auto &effective = tls_effective_suite_order();
    if (tls_has_aes_hardware()) {
        EXPECT_EQ(&effective, &kTlsSuitePreference);
    } else {
        EXPECT_EQ(&effective, &kTlsSuitePreferenceChaChaFirst);
    }
}

TEST(TlsAudit24Codec, DirectQuicTransportParamsExtraction) {
    // ClientHello round-trip with quic_transport_parameters (0x39).
    const std::array<std::uint8_t, 32> random{};
    const std::array<std::uint16_t, 1> suites{0x1301};
    const std::array<std::uint16_t, 1> groups{0x001D};
    const std::array<std::uint16_t, 1> sigalgs{0x0403};
    const std::array<std::uint8_t, 32> share{};
    const std::array<std::uint8_t, 5> qtp{0x01, 0x02, 0x03, 0x04, 0x05};

    TlsClientHelloInput in{};
    in.random = random;
    in.cipher_suites = suites;
    in.supported_groups = groups;
    in.signature_algorithms = sigalgs;
    in.key_share_group = 0x001D;
    in.key_share = share;
    in.quic_transport_params = qtp;

    const auto size = tls_client_hello_size(in);
    ASSERT_TRUE(size.has_value());
    std::vector<std::uint8_t> buf(*size);
    const auto enc = tls_encode_client_hello(in, buf);
    ASSERT_TRUE(enc.has_value());
    ASSERT_EQ(enc->len, buf.size());

    TlsClientHello ch{};
    ASSERT_TRUE(tls_decode_client_hello(buf.data() + 4, buf.size() - 4, ch).has_value());
    EXPECT_TRUE(ch.has_quic_transport_params);
    ASSERT_EQ(ch.quic_transport_params.size(), qtp.size());
    EXPECT_EQ(std::memcmp(ch.quic_transport_params.data(), qtp.data(), qtp.size()), 0);

    // EncryptedExtensions round-trip with quic_transport_parameters (0x39).
    TlsEncryptedExtensionsInput ee_in{};
    ee_in.alpn = "h3";
    ee_in.quic_transport_params = qtp;
    std::array<std::uint8_t, 128> ee_buf{};
    const auto ee_len = tls_encode_encrypted_extensions(ee_in, ee_buf);
    ASSERT_TRUE(ee_len.has_value());

    TlsEncryptedExtensions ee{};
    ASSERT_TRUE(tls_decode_encrypted_extensions(ee_buf.data() + 4, *ee_len - 4, ee).has_value());
    EXPECT_TRUE(ee.has_alpn);
    EXPECT_EQ(ee.alpn, "h3");
    EXPECT_TRUE(ee.has_quic_transport_params);
    ASSERT_EQ(ee.quic_transport_params.size(), qtp.size());
    EXPECT_EQ(std::memcmp(ee.quic_transport_params.data(), qtp.data(), qtp.size()), 0);
}

TEST(TlsAudit24Staging, ClientStagerReusesServerIpAndRespectsVerifyNameOverride) {
    auto trust = fiber::net::TrustStore::create(fiber::net::TrustStoreOptions::from_content(certfix::kRootRsaPem));
    ASSERT_TRUE(trust.has_value());

    // Case 1: IP server_name with empty verify_name -> no SNI, verify_ip populated from server_name.
    {
        fiber::net::TlsClientParam param{};
        param.server_name = "127.0.0.1";
        param.security.verify_peer = true;
        param.security.trust_store = trust->get();

        TlsClientConfig cfg{};
        std::array<std::uint8_t, 16> ip_bytes{};
        ASSERT_TRUE(fiber::net::detail::TlsClientStager::stage(param, cfg, ip_bytes).has_value());
        EXPECT_TRUE(cfg.sni_host.empty());
        EXPECT_TRUE(cfg.check_host.empty());
        ASSERT_EQ(cfg.verify_ip.size(), 4U);
        EXPECT_EQ(cfg.verify_ip[0], 127U);
        EXPECT_EQ(cfg.verify_ip[3], 1U);
    }

    // Case 2: DNS server_name with explicit IP verify_name -> SNI set, verify_ip populated from verify_name.
    {
        fiber::net::TlsClientParam param{};
        param.server_name = "example.com";
        param.verify_name = "10.0.0.1";
        param.security.verify_peer = true;
        param.security.trust_store = trust->get();

        TlsClientConfig cfg{};
        std::array<std::uint8_t, 16> ip_bytes{};
        ASSERT_TRUE(fiber::net::detail::TlsClientStager::stage(param, cfg, ip_bytes).has_value());
        EXPECT_EQ(cfg.sni_host, "example.com");
        EXPECT_TRUE(cfg.check_host.empty());
        ASSERT_EQ(cfg.verify_ip.size(), 4U);
        EXPECT_EQ(cfg.verify_ip[0], 10U);
        EXPECT_EQ(cfg.verify_ip[3], 1U);
    }
}

} // namespace
