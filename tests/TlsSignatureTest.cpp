#include <gtest/gtest.h>

#include <openssl/bytestring.h>
#include <openssl/evp.h>
#include <openssl/mem.h>

#include <array>
#include <cstddef>
#include <cstring>
#include <span>
#include <string>
#include <vector>

// TlsSignatureVectors.h references certfix:: constants but does not include
// their home — fixtures must come first.
#include "TlsCertFixtures.h"
#include "TlsSignatureVectors.h"

#include <fiber/tls/crypto/TlsCertificate.h>
#include <fiber/tls/crypto/TlsSignature.h>

using namespace fiber::tls;

namespace {

// All key/certificate material and every signature below is machine-generated
// by tests/tls_certs/gen_tls_certs.py and verified once in Python before
// emission (the 02 §12.2 pipeline discipline); the supports() matrix is the
// independently hand-pinned §3.2 oracle.

template<typename T, std::size_t N>
std::span<const T> as_span(const std::array<T, N> &a) {
    return {a.data(), a.size()};
}

std::span<const char> pem_span(const char *pem) { return {pem, std::strlen(pem)}; }

// The view borrows the certificate's cached public key, so the owning chain
// must outlive it — |out_chain| is where the parsed chain lands.
TlsPublicKeyView cert_public_key(const char *cert_pem, TlsCertificateChain &out_chain) {
    auto chain = TlsCertificateChain::parse_pem_bundle(pem_span(cert_pem));
    EXPECT_TRUE(chain.has_value());
    if (!chain.has_value()) {
        return {};
    }
    out_chain = std::move(*chain);
    auto key = out_chain.leaf().public_key();
    EXPECT_TRUE(key.has_value());
    return key.has_value() ? *key : TlsPublicKeyView{};
}

const char *scheme_name(TlsSignatureScheme scheme) {
    switch (scheme) {
        case TlsSignatureScheme::RsaPkcs1Sha256:
            return "rsa_pkcs1_sha256";
        case TlsSignatureScheme::RsaPkcs1Sha384:
            return "rsa_pkcs1_sha384";
        case TlsSignatureScheme::RsaPkcs1Sha512:
            return "rsa_pkcs1_sha512";
        case TlsSignatureScheme::EcdsaSecp256r1Sha256:
            return "ecdsa_secp256r1_sha256";
        case TlsSignatureScheme::EcdsaSecp384r1Sha384:
            return "ecdsa_secp384r1_sha384";
        case TlsSignatureScheme::EcdsaSecp521r1Sha512:
            return "ecdsa_secp521r1_sha512";
        case TlsSignatureScheme::Ed25519:
            return "ed25519";
        case TlsSignatureScheme::RsaPssRsaeSha256:
            return "rsa_pss_rsae_sha256";
        case TlsSignatureScheme::RsaPssRsaeSha384:
            return "rsa_pss_rsae_sha384";
        case TlsSignatureScheme::RsaPssRsaeSha512:
            return "rsa_pss_rsae_sha512";
    }
    return "?";
}

} // namespace

// ---------------------------------------------------------------------------
// Private-key loading
// ---------------------------------------------------------------------------

TEST(TlsPrivateKeyParse, PemFormatsAndKinds) {
    struct Case {
        const char *pem;
        TlsKeyKind kind;
    };
    const Case cases[] = {
            {.pem = certfix::kRsa2048KeyPem, .kind = TlsKeyKind::Rsa}, // PKCS#8
            {.pem = certfix::kRsa1024KeyPem, .kind = TlsKeyKind::Rsa}, // PKCS#8
            {.pem = certfix::kP256KeyPem, .kind = TlsKeyKind::Ec}, // PKCS#8
            {.pem = certfix::kP384KeyPem, .kind = TlsKeyKind::Ec}, // PKCS#8
            {.pem = certfix::kP521KeyPem, .kind = TlsKeyKind::Ec}, // PKCS#8
            {.pem = certfix::kEd25519KeyPem, .kind = TlsKeyKind::Ed25519}, // PKCS#8
            {.pem = certfix::kRsa2048KeyPkcs1Pem, .kind = TlsKeyKind::Rsa}, // traditional PKCS#1
            {.pem = certfix::kP256KeySec1Pem, .kind = TlsKeyKind::Ec}, // traditional sec1
    };
    for (const Case &c: cases) {
        auto key = TlsPrivateKey::parse_pem(pem_span(c.pem));
        ASSERT_TRUE(key.has_value()) << "parse failed";
        EXPECT_FALSE(key->empty());
        EXPECT_EQ(c.kind, key->key_kind());
        EXPECT_GT(key->max_signature_len(), 0U);
    }
}

TEST(TlsPrivateKeyParse, RejectsBadInput) {
    EXPECT_EQ(TlsPrivateKey::parse_pem(pem_span("")).error(), fiber::common::IoErr::Invalid);
    EXPECT_EQ(TlsPrivateKey::parse_pem(pem_span("not a pem at all")).error(), fiber::common::IoErr::Invalid);
    // Encrypted PKCS#8 ("ENCRYPTED PRIVATE KEY" label) is not one of our labels.
    EXPECT_EQ(TlsPrivateKey::parse_pem(pem_span(certfix::kRsa2048KeyEncryptedPem)).error(),
              fiber::common::IoErr::Invalid);
    // Truncated armor.
    const std::string truncated(certfix::kRsa2048KeyPem, std::strlen(certfix::kRsa2048KeyPem) / 2);
    EXPECT_EQ(TlsPrivateKey::parse_pem({truncated.data(), truncated.size()}).error(), fiber::common::IoErr::Invalid);

    const std::uint8_t garbage[] = {0xde, 0xad, 0xbe, 0xef};
    EXPECT_EQ(TlsPrivateKey::parse_der(garbage).error(), fiber::common::IoErr::Invalid);
    EXPECT_EQ(TlsPrivateKey::parse_der({}).error(), fiber::common::IoErr::Invalid);
}

TEST(TlsPrivateKeyParse, MoveTransfersOwnership) {
    auto a = TlsPrivateKey::parse_pem(pem_span(certfix::kRsa2048KeyPem));
    ASSERT_TRUE(a.has_value());
    TlsPrivateKey moved = std::move(*a);
    EXPECT_TRUE(a->empty());
    EXPECT_FALSE(moved.empty());
    EXPECT_EQ(TlsKeyKind::Rsa, moved.key_kind());
    // The moved-to key still signs.
    std::array<std::uint8_t, 512> out{};
    auto len = moved.sign(TlsSignatureScheme::RsaPssRsaeSha256, TlsProtocolVersion::Tls13, as_span(sigvec::kContentA),
                          out);
    ASSERT_TRUE(len.has_value());
    EXPECT_GT(*len, 0U);
}

TEST(TlsPrivateKeyApi, MaxSignatureLen) {
    auto rsa = TlsPrivateKey::parse_pem(pem_span(certfix::kRsa2048KeyPem));
    ASSERT_TRUE(rsa.has_value());
    EXPECT_EQ(256U, rsa->max_signature_len()); // 2048-bit modulus
    auto ed = TlsPrivateKey::parse_pem(pem_span(certfix::kEd25519KeyPem));
    ASSERT_TRUE(ed.has_value());
    EXPECT_EQ(64U, ed->max_signature_len());
}

// ---------------------------------------------------------------------------
// supports() matrix (02b §3.2) — the hand-pinned oracle
// ---------------------------------------------------------------------------

constexpr TlsSignatureScheme kSchemeOrder[] = {
        TlsSignatureScheme::RsaPkcs1Sha256, // 0
        TlsSignatureScheme::RsaPkcs1Sha384, // 1
        TlsSignatureScheme::RsaPkcs1Sha512, // 2
        TlsSignatureScheme::EcdsaSecp256r1Sha256, // 3
        TlsSignatureScheme::EcdsaSecp384r1Sha384, // 4
        TlsSignatureScheme::EcdsaSecp521r1Sha512, // 5
        TlsSignatureScheme::Ed25519, // 6
        TlsSignatureScheme::RsaPssRsaeSha256, // 7
        TlsSignatureScheme::RsaPssRsaeSha384, // 8
        TlsSignatureScheme::RsaPssRsaeSha512, // 9
};

struct KeySupport {
    const char *key_pem;
    const char *cert_pem; // public half, for the view side of the matrix
    TlsKeyKind kind;
    bool tls12[10];
    bool tls13[10];
};

// Pinned expectations, mirroring ssl_pkey_supports_algorithm: rsa_pkcs1_* is
// TLS 1.2-only; RSA-PSS needs modulus >= 2*hash+2 (1024-bit fails SHA-512);
// TLS 1.3 requires the scheme's exact EC curve while TLS 1.2 accepts any EC
// curve for any ECDSA scheme (the 1.2 scheme id carries no curve semantics).
const KeySupport kKeyMatrix[] = {
        {.key_pem = certfix::kRsa2048KeyPem,
         .cert_pem = certfix::kLeafRsaPem,
         .kind = TlsKeyKind::Rsa,
         .tls12 = {true, true, true, false, false, false, false, true, true, true},
         .tls13 = {false, false, false, false, false, false, false, true, true, true}},
        {.key_pem = certfix::kRsa1024KeyPem,
         .cert_pem = certfix::kCertRsa1024Pem,
         .kind = TlsKeyKind::Rsa,
         .tls12 = {true, true, true, false, false, false, false, true, true, false},
         .tls13 = {false, false, false, false, false, false, false, true, true, false}},
        {.key_pem = certfix::kP256KeyPem,
         .cert_pem = certfix::kLeafEcP256Pem,
         .kind = TlsKeyKind::Ec,
         .tls12 = {false, false, false, true, true, true, false, false, false, false},
         .tls13 = {false, false, false, true, false, false, false, false, false, false}},
        {.key_pem = certfix::kP384KeyPem,
         .cert_pem = certfix::kLeafEcP384Pem,
         .kind = TlsKeyKind::Ec,
         .tls12 = {false, false, false, true, true, true, false, false, false, false},
         .tls13 = {false, false, false, false, true, false, false, false, false, false}},
        {.key_pem = certfix::kP521KeyPem,
         .cert_pem = certfix::kCertP521Pem,
         .kind = TlsKeyKind::Ec,
         .tls12 = {false, false, false, true, true, true, false, false, false, false},
         .tls13 = {false, false, false, false, false, true, false, false, false, false}},
        {.key_pem = certfix::kEd25519KeyPem,
         .cert_pem = certfix::kLeafEd25519Pem,
         .kind = TlsKeyKind::Ed25519,
         .tls12 = {false, false, false, false, false, false, true, false, false, false},
         .tls13 = {false, false, false, false, false, false, true, false, false, false}},
};

TEST(TlsSignatureSupport, SchemeKeyMatrix) {
    for (const KeySupport &row: kKeyMatrix) {
        auto key = TlsPrivateKey::parse_pem(pem_span(row.key_pem));
        ASSERT_TRUE(key.has_value());
        EXPECT_EQ(row.kind, key->key_kind());
        TlsCertificateChain holder;
        const TlsPublicKeyView view = cert_public_key(row.cert_pem, holder);
        ASSERT_FALSE(view.empty());
        for (std::size_t i = 0; i < std::size(kSchemeOrder); ++i) {
            const char *name = scheme_name(kSchemeOrder[i]);
            EXPECT_EQ(row.tls12[i], key->supports(kSchemeOrder[i], TlsProtocolVersion::Tls12))
                    << name << " tls12 (private)";
            EXPECT_EQ(row.tls13[i], key->supports(kSchemeOrder[i], TlsProtocolVersion::Tls13))
                    << name << " tls13 (private)";
            EXPECT_EQ(row.tls12[i], view.supports(kSchemeOrder[i], TlsProtocolVersion::Tls12))
                    << name << " tls12 (public view)";
            EXPECT_EQ(row.tls13[i], view.supports(kSchemeOrder[i], TlsProtocolVersion::Tls13))
                    << name << " tls13 (public view)";
        }
    }
}

TEST(TlsSignatureSupport, DefaultViewSupportsNothing) {
    const TlsPublicKeyView view;
    EXPECT_TRUE(view.empty());
    for (auto i: kSchemeOrder) {
        EXPECT_FALSE(view.supports(i, TlsProtocolVersion::Tls12));
        EXPECT_FALSE(view.supports(i, TlsProtocolVersion::Tls13));
    }
    // Verify with the empty view reports the mismatch instead of asserting.
    auto res = tls_verify(TlsSignatureScheme::RsaPssRsaeSha256, TlsProtocolVersion::Tls13, view,
                          as_span(sigvec::kContentB), {});
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(fiber::common::IoErr::Invalid, res.error());
}

// ---------------------------------------------------------------------------
// KAT vectors
// ---------------------------------------------------------------------------

TEST(TlsSignatureKat, FixedVectorsVerify) {
    for (const sigvec::KatVector &vec: sigvec::kVectors) {
        TlsCertificateChain holder;
        const TlsPublicKeyView view = cert_public_key(vec.cert_pem, holder);
        ASSERT_FALSE(view.empty());
        auto ok = tls_verify(vec.scheme, vec.version, view, vec.content, vec.signature);
        ASSERT_TRUE(ok.has_value()) << scheme_name(vec.scheme);
        EXPECT_TRUE(*ok) << scheme_name(vec.scheme);
    }
}

TEST(TlsSignatureKat, TamperedAndTruncatedSignaturesFail) {
    for (const sigvec::KatVector &vec: sigvec::kVectors) {
        TlsCertificateChain holder;
        const TlsPublicKeyView view = cert_public_key(vec.cert_pem, holder);
        ASSERT_FALSE(view.empty());

        std::vector<std::uint8_t> bad(vec.signature.begin(), vec.signature.end());
        ASSERT_FALSE(bad.empty());
        bad[bad.size() / 2] ^= 0xA5;
        auto tampered = tls_verify(vec.scheme, vec.version, view, vec.content, bad);
        ASSERT_TRUE(tampered.has_value()) << scheme_name(vec.scheme);
        EXPECT_FALSE(*tampered) << scheme_name(vec.scheme);

        auto truncated = tls_verify(vec.scheme, vec.version, view, vec.content, {bad.data(), bad.size() - 1});
        ASSERT_TRUE(truncated.has_value()) << scheme_name(vec.scheme);
        EXPECT_FALSE(*truncated) << scheme_name(vec.scheme);
    }
}

TEST(TlsSignatureKat, SchemeNotMatchingKeyIsInvalid) {
    // RSA signature (kVectors[0] = rsa_pkcs1_sha256/TLS 1.2) under an EC cert.
    const sigvec::KatVector &rsa = sigvec::kVectors[0];
    TlsCertificateChain ec_holder;
    const TlsPublicKeyView ec = cert_public_key(certfix::kLeafEcP256Pem, ec_holder);
    auto res = tls_verify(rsa.scheme, rsa.version, ec, rsa.content, rsa.signature);
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(fiber::common::IoErr::Invalid, res.error());

    // ECDSA signature under an RSA cert.
    const sigvec::KatVector *ecdsa = nullptr;
    const sigvec::KatVector *ed25519 = nullptr;
    for (const sigvec::KatVector &vec: sigvec::kVectors) {
        if (ecdsa == nullptr && vec.scheme == TlsSignatureScheme::EcdsaSecp256r1Sha256 &&
            vec.version == TlsProtocolVersion::Tls13) {
            ecdsa = &vec;
        }
        if (ed25519 == nullptr && vec.scheme == TlsSignatureScheme::Ed25519) {
            ed25519 = &vec;
        }
    }
    ASSERT_NE(nullptr, ecdsa);
    ASSERT_NE(nullptr, ed25519);

    TlsCertificateChain rsa_holder;
    const TlsPublicKeyView rsa_cert = cert_public_key(certfix::kLeafRsaPem, rsa_holder);
    auto res2 = tls_verify(ecdsa->scheme, ecdsa->version, rsa_cert, ecdsa->content, ecdsa->signature);
    ASSERT_FALSE(res2.has_value());
    EXPECT_EQ(fiber::common::IoErr::Invalid, res2.error());

    // Ed25519 signature under the same EC cert.
    auto res3 = tls_verify(ed25519->scheme, ed25519->version, ec, ed25519->content, ed25519->signature);
    ASSERT_FALSE(res3.has_value());
    EXPECT_EQ(fiber::common::IoErr::Invalid, res3.error());
}

TEST(TlsSignatureKat, SignatureUnderWrongKeyOfSameFamilyFails) {
    // kVectors[0] was signed by rsa2048; cert_rsa1024 holds a different RSA
    // key, so supports() passes and the failure is a genuine verify false.
    const sigvec::KatVector &vec = sigvec::kVectors[0];
    TlsCertificateChain other_holder;
    const TlsPublicKeyView other = cert_public_key(certfix::kCertRsa1024Pem, other_holder);
    auto res = tls_verify(vec.scheme, vec.version, other, vec.content, vec.signature);
    ASSERT_TRUE(res.has_value());
    EXPECT_FALSE(*res);
}

// ---------------------------------------------------------------------------
// Round trip
// ---------------------------------------------------------------------------

TEST(TlsSignatureRoundtrip, SignThenVerifyEverySupportedPair) {
    for (const KeySupport &row: kKeyMatrix) {
        auto key = TlsPrivateKey::parse_pem(pem_span(row.key_pem));
        ASSERT_TRUE(key.has_value());
        TlsCertificateChain holder;
        const TlsPublicKeyView view = cert_public_key(row.cert_pem, holder);
        ASSERT_FALSE(view.empty());

        std::array<std::uint8_t, 512> out{};
        for (auto scheme: kSchemeOrder) {
            for (const TlsProtocolVersion version: {TlsProtocolVersion::Tls12, TlsProtocolVersion::Tls13}) {
                if (!key->supports(scheme, version)) {
                    continue;
                }
                auto len = key->sign(scheme, version, as_span(sigvec::kContentA), out);
                ASSERT_TRUE(len.has_value()) << scheme_name(scheme);
                EXPECT_LE(*len, key->max_signature_len()) << scheme_name(scheme);
                auto ok = tls_verify(scheme, version, view, as_span(sigvec::kContentA), {out.data(), *len});
                ASSERT_TRUE(ok.has_value()) << scheme_name(scheme);
                EXPECT_TRUE(*ok) << scheme_name(scheme);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Contract violations are engine bugs — FIBER_ASSERT
// ---------------------------------------------------------------------------

TEST(TlsSignatureDeath, ContractViolations) {
    auto key = TlsPrivateKey::parse_pem(pem_span(certfix::kRsa2048KeyPem));
    ASSERT_TRUE(key.has_value());
    std::array<std::uint8_t, 512> out{};

    // Scheme the key cannot produce at all.
    EXPECT_DEATH(
            (void) key->sign(TlsSignatureScheme::Ed25519, TlsProtocolVersion::Tls13, as_span(sigvec::kContentA), out),
            "FIBER_ASSERT failed");
    // rsa_pkcs1_* never signs a 1.3 handshake (version gate).
    EXPECT_DEATH((void) key->sign(TlsSignatureScheme::RsaPkcs1Sha256, TlsProtocolVersion::Tls13,
                                  as_span(sigvec::kContentA), out),
                 "FIBER_ASSERT failed");
    // Unloaded key.
    const TlsPrivateKey empty_key;
    EXPECT_DEATH((void) empty_key.sign(TlsSignatureScheme::RsaPssRsaeSha256, TlsProtocolVersion::Tls12,
                                       as_span(sigvec::kContentA), out),
                 "FIBER_ASSERT failed");
}

TEST(TlsSignatureParse, RejectsUnsupportedKeyTypesAndTrailingDerBytes) {
    // X25519 private key is accepted by BoringSSL's d2i_AutoPrivateKey, but
    // TLS signatures only support RSA / EC / Ed25519; parse_der must reject it
    // instead of letting key_kind() panic later.
    const std::array<std::uint8_t, 32> raw_seed{1, 2, 3, 4, 5, 6, 7, 8};
    EVP_PKEY *x25519 = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, raw_seed.data(), raw_seed.size());
    ASSERT_NE(nullptr, x25519);

    bssl::ScopedCBB cbb;
    ASSERT_EQ(1, CBB_init(cbb.get(), 64));
    ASSERT_EQ(1, EVP_marshal_private_key(cbb.get(), x25519));
    std::uint8_t *x25519_der = nullptr;
    std::size_t x25519_der_len = 0;
    ASSERT_EQ(1, CBB_finish(cbb.get(), &x25519_der, &x25519_der_len));
    EVP_PKEY_free(x25519);

    auto parsed_x25519 = TlsPrivateKey::parse_der({x25519_der, x25519_der_len});
    OPENSSL_free(x25519_der);
    ASSERT_FALSE(parsed_x25519.has_value());
    EXPECT_EQ(fiber::common::IoErr::Invalid, parsed_x25519.error());

    // Valid Ed25519 key DER succeeds, while appending trailing garbage fails.
    EVP_PKEY *ed25519 = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, raw_seed.data(), raw_seed.size());
    ASSERT_NE(nullptr, ed25519);
    bssl::ScopedCBB ed_cbb;
    ASSERT_EQ(1, CBB_init(ed_cbb.get(), 64));
    ASSERT_EQ(1, EVP_marshal_private_key(ed_cbb.get(), ed25519));
    std::uint8_t *ed_der = nullptr;
    std::size_t ed_der_len = 0;
    ASSERT_EQ(1, CBB_finish(ed_cbb.get(), &ed_der, &ed_der_len));
    EVP_PKEY_free(ed25519);

    std::vector<std::uint8_t> with_trailing(ed_der, ed_der + ed_der_len);
    auto parsed_ed = TlsPrivateKey::parse_der(with_trailing);
    ASSERT_TRUE(parsed_ed.has_value());
    EXPECT_EQ(TlsKeyKind::Ed25519, parsed_ed->key_kind());

    with_trailing.push_back(0x00);
    auto parsed_trailing = TlsPrivateKey::parse_der(with_trailing);
    OPENSSL_free(ed_der);
    ASSERT_FALSE(parsed_trailing.has_value());
    EXPECT_EQ(fiber::common::IoErr::Invalid, parsed_trailing.error());
}

// Regression test for #17: direct RSA/ECDSA/Ed25519 sign/verify must handle
// empty content/signature safely and reject undersized output buffers cleanly.
TEST(TlsSignatureRoundtrip, DirectPrimitivesHandleEmptyInputsAndUndersizedBuffers) {
    struct Case {
        const char *key_pem;
        const char *cert_pem;
        TlsSignatureScheme scheme;
        TlsProtocolVersion version;
    };
    const Case cases[] = {
            {.key_pem = certfix::kRsa2048KeyPem,
             .cert_pem = certfix::kLeafRsaPem,
             .scheme = TlsSignatureScheme::RsaPssRsaeSha256,
             .version = TlsProtocolVersion::Tls13},
            {.key_pem = certfix::kRsa2048KeyPem,
             .cert_pem = certfix::kLeafRsaPem,
             .scheme = TlsSignatureScheme::RsaPkcs1Sha384,
             .version = TlsProtocolVersion::Tls12},
            {.key_pem = certfix::kP256KeyPem,
             .cert_pem = certfix::kLeafEcP256Pem,
             .scheme = TlsSignatureScheme::EcdsaSecp256r1Sha256,
             .version = TlsProtocolVersion::Tls13},
            {.key_pem = certfix::kEd25519KeyPem,
             .cert_pem = certfix::kLeafEd25519Pem,
             .scheme = TlsSignatureScheme::Ed25519,
             .version = TlsProtocolVersion::Tls13},
    };
    for (const Case &c: cases) {
        auto key = TlsPrivateKey::parse_pem(pem_span(c.key_pem));
        ASSERT_TRUE(key.has_value());
        TlsCertificateChain holder;
        const TlsPublicKeyView view = cert_public_key(c.cert_pem, holder);
        ASSERT_FALSE(view.empty());

        // Undersized output buffer fails cleanly without writing out of bounds.
        std::array<std::uint8_t, 8> tiny{};
        auto too_small = key->sign(c.scheme, c.version, as_span(sigvec::kContentA), tiny);
        EXPECT_FALSE(too_small.has_value()) << scheme_name(c.scheme);

        // Empty content ({nullptr, 0}) signs and verifies cleanly.
        std::array<std::uint8_t, 512> sig{};
        auto len = key->sign(c.scheme, c.version, {}, sig);
        ASSERT_TRUE(len.has_value()) << scheme_name(c.scheme);
        auto ok = tls_verify(c.scheme, c.version, view, {}, {sig.data(), *len});
        ASSERT_TRUE(ok.has_value()) << scheme_name(c.scheme);
        EXPECT_TRUE(*ok) << scheme_name(c.scheme);

        // Empty signature fails verification as false (not an error).
        auto empty_sig = tls_verify(c.scheme, c.version, view, as_span(sigvec::kContentA), {});
        ASSERT_TRUE(empty_sig.has_value()) << scheme_name(c.scheme);
        EXPECT_FALSE(*empty_sig) << scheme_name(c.scheme);
    }
}
