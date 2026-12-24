#include <fiber/tls/crypto/TlsSignature.h>

// BoringSSL adapter for the TLS signature primitives (feature/tls/02b §3).
// The scheme table and direct RSA/ECDSA/Ed25519 dispatch mirror BoringSSL's
// ssl_privkey.cc (PSS salt length = digest length, Ed25519 raw-message mode,
// TLS 1.3 EC curve gate, RSA-PSS modulus bound) while avoiding EVP_DigestSign
// / EVP_DigestVerify's per-call EVP_PKEY_CTX heap allocations and context dups.

#include <openssl/curve25519.h>
#include <openssl/digest.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/obj_mac.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>

#include <array>
#include <iterator>
#include <limits>
#include <string>

#include <fiber/common/Assert.h>
#include <fiber/common/util/Base64.h>

namespace fiber::tls {
namespace {

enum class SigHash : std::uint8_t { None, Sha256, Sha384, Sha512 };

// One row per implemented scheme (02b §3.2). hash == SigHash::None means
// Ed25519's raw-input mode (no pre-hashing).
struct SchemeInfo {
    TlsSignatureScheme scheme;
    int pkey_type; // EVP_PKEY_RSA | EVP_PKEY_EC | EVP_PKEY_ED25519
    int curve_nid; // checked in TLS 1.3 only; 0 = any/no curve constraint
    int hash_nid; // NID_sha256 | NID_sha384 | NID_sha512 | NID_undef
    const EVP_MD *(*digest)();
    std::uint8_t digest_len; // 0 | 32 | 48 | 64
    SigHash hash;
    bool is_rsa_pss;
    bool tls12_ok;
    bool tls13_ok;
};

constexpr SchemeInfo kSchemeTable[] = {
        // rsa_pkcs1_*: TLS 1.2 only (never signs a 1.3 handshake).
        {.scheme = TlsSignatureScheme::RsaPkcs1Sha256,
         .pkey_type = EVP_PKEY_RSA,
         .curve_nid = 0,
         .hash_nid = NID_sha256,
         .digest = &EVP_sha256,
         .digest_len = 32,
         .hash = SigHash::Sha256,
         .is_rsa_pss = false,
         .tls12_ok = true,
         .tls13_ok = false},
        {.scheme = TlsSignatureScheme::RsaPkcs1Sha384,
         .pkey_type = EVP_PKEY_RSA,
         .curve_nid = 0,
         .hash_nid = NID_sha384,
         .digest = &EVP_sha384,
         .digest_len = 48,
         .hash = SigHash::Sha384,
         .is_rsa_pss = false,
         .tls12_ok = true,
         .tls13_ok = false},
        {.scheme = TlsSignatureScheme::RsaPkcs1Sha512,
         .pkey_type = EVP_PKEY_RSA,
         .curve_nid = 0,
         .hash_nid = NID_sha512,
         .digest = &EVP_sha512,
         .digest_len = 64,
         .hash = SigHash::Sha512,
         .is_rsa_pss = false,
         .tls12_ok = true,
         .tls13_ok = false},
        {.scheme = TlsSignatureScheme::EcdsaSecp256r1Sha256,
         .pkey_type = EVP_PKEY_EC,
         .curve_nid = NID_X9_62_prime256v1,
         .hash_nid = NID_sha256,
         .digest = &EVP_sha256,
         .digest_len = 32,
         .hash = SigHash::Sha256,
         .is_rsa_pss = false,
         .tls12_ok = true,
         .tls13_ok = true},
        {.scheme = TlsSignatureScheme::EcdsaSecp384r1Sha384,
         .pkey_type = EVP_PKEY_EC,
         .curve_nid = NID_secp384r1,
         .hash_nid = NID_sha384,
         .digest = &EVP_sha384,
         .digest_len = 48,
         .hash = SigHash::Sha384,
         .is_rsa_pss = false,
         .tls12_ok = true,
         .tls13_ok = true},
        {.scheme = TlsSignatureScheme::EcdsaSecp521r1Sha512,
         .pkey_type = EVP_PKEY_EC,
         .curve_nid = NID_secp521r1,
         .hash_nid = NID_sha512,
         .digest = &EVP_sha512,
         .digest_len = 64,
         .hash = SigHash::Sha512,
         .is_rsa_pss = false,
         .tls12_ok = true,
         .tls13_ok = true},
        {.scheme = TlsSignatureScheme::Ed25519,
         .pkey_type = EVP_PKEY_ED25519,
         .curve_nid = 0,
         .hash_nid = NID_undef,
         .digest = nullptr,
         .digest_len = 0,
         .hash = SigHash::None,
         .is_rsa_pss = false,
         .tls12_ok = true,
         .tls13_ok = true},
        {.scheme = TlsSignatureScheme::RsaPssRsaeSha256,
         .pkey_type = EVP_PKEY_RSA,
         .curve_nid = 0,
         .hash_nid = NID_sha256,
         .digest = &EVP_sha256,
         .digest_len = 32,
         .hash = SigHash::Sha256,
         .is_rsa_pss = true,
         .tls12_ok = true,
         .tls13_ok = true},
        {.scheme = TlsSignatureScheme::RsaPssRsaeSha384,
         .pkey_type = EVP_PKEY_RSA,
         .curve_nid = 0,
         .hash_nid = NID_sha384,
         .digest = &EVP_sha384,
         .digest_len = 48,
         .hash = SigHash::Sha384,
         .is_rsa_pss = true,
         .tls12_ok = true,
         .tls13_ok = true},
        {.scheme = TlsSignatureScheme::RsaPssRsaeSha512,
         .pkey_type = EVP_PKEY_RSA,
         .curve_nid = 0,
         .hash_nid = NID_sha512,
         .digest = &EVP_sha512,
         .digest_len = 64,
         .hash = SigHash::Sha512,
         .is_rsa_pss = true,
         .tls12_ok = true,
         .tls13_ok = true},
};

const SchemeInfo *scheme_info(TlsSignatureScheme scheme) noexcept {
    switch (scheme) {
        case TlsSignatureScheme::RsaPkcs1Sha256:
            return &kSchemeTable[0];
        case TlsSignatureScheme::RsaPkcs1Sha384:
            return &kSchemeTable[1];
        case TlsSignatureScheme::RsaPkcs1Sha512:
            return &kSchemeTable[2];
        case TlsSignatureScheme::EcdsaSecp256r1Sha256:
            return &kSchemeTable[3];
        case TlsSignatureScheme::EcdsaSecp384r1Sha384:
            return &kSchemeTable[4];
        case TlsSignatureScheme::EcdsaSecp521r1Sha512:
            return &kSchemeTable[5];
        case TlsSignatureScheme::Ed25519:
            return &kSchemeTable[6];
        case TlsSignatureScheme::RsaPssRsaeSha256:
            return &kSchemeTable[7];
        case TlsSignatureScheme::RsaPssRsaeSha384:
            return &kSchemeTable[8];
        case TlsSignatureScheme::RsaPssRsaeSha512:
            return &kSchemeTable[9];
    }
    return nullptr;
}

// Stack one-shot digest (0 heap allocations) for RSA / ECDSA sign and verify.
std::size_t hash_content(SigHash hash, std::span<const std::uint8_t> content, std::uint8_t out[64]) noexcept {
    static constexpr std::uint8_t kEmpty = 0;
    const std::uint8_t *ptr = content.empty() ? &kEmpty : content.data();
    switch (hash) {
        case SigHash::Sha256:
            SHA256(ptr, content.size(), out);
            return 32;
        case SigHash::Sha384:
            SHA384(ptr, content.size(), out);
            return 48;
        case SigHash::Sha512:
            SHA512(ptr, content.size(), out);
            return 64;
        case SigHash::None:
            return 0;
    }
    return 0;
}

// The shared matching core behind TlsPrivateKey::supports and
// TlsPublicKeyView::supports (ssl_pkey_supports_algorithm semantics for the
// ten in-scope schemes: pkey type, PSS modulus bound, the TLS 1.3 EC curve
// NID, version gates). TLS 1.2 deliberately does not check the curve — the
// 1.2 scheme carries no curve semantics and the peer owns that choice.
bool pkey_supports(const void *impl, const SchemeInfo *info, TlsProtocolVersion version) noexcept {
    if (impl == nullptr || info == nullptr) {
        return false;
    }
    const auto *pkey = static_cast<const EVP_PKEY *>(impl);
    if (EVP_PKEY_id(pkey) != info->pkey_type) {
        return false;
    }
    // RSASSA-PSS needs emLen >= hLen + sLen + 2; both are the hash size in
    // TLS, so 1024-bit RSA is too small for SHA-512 (the reason this check
    // exists at all — test credentials).
    if (info->is_rsa_pss && static_cast<std::size_t>(EVP_PKEY_size(pkey)) < (2U * info->digest_len) + 2U) {
        return false;
    }
    if (version >= TlsProtocolVersion::Tls13) {
        if (!info->tls13_ok) {
            return false;
        }
        if (info->pkey_type == EVP_PKEY_EC &&
            (info->curve_nid == 0 || EVP_PKEY_get_ec_curve_nid(pkey) != info->curve_nid)) {
            return false;
        }
    } else if (!info->tls12_ok) {
        return false;
    }
    return true;
}

bool pkey_supports(const void *impl, TlsSignatureScheme scheme, TlsProtocolVersion version) noexcept {
    return pkey_supports(impl, scheme_info(scheme), version);
}

[[nodiscard]] bool is_supported_pkey(const EVP_PKEY *pkey) noexcept {
    if (pkey == nullptr) {
        return false;
    }
    switch (EVP_PKEY_id(pkey)) {
        case EVP_PKEY_RSA:
        case EVP_PKEY_EC:
        case EVP_PKEY_ED25519:
            return true;
        default:
            return false;
    }
}

TlsKeyKind pkey_kind(const void *impl) noexcept {
    const auto *pkey = static_cast<const EVP_PKEY *>(impl);
    switch (EVP_PKEY_id(pkey)) {
        case EVP_PKEY_RSA:
            return TlsKeyKind::Rsa;
        case EVP_PKEY_EC:
            return TlsKeyKind::Ec;
        case EVP_PKEY_ED25519:
            return TlsKeyKind::Ed25519;
        default:
            FIBER_PANIC("unsupported private key type");
    }
}

// PEM block extraction without BIO: finds the first "-----BEGIN <LABEL>-----"
// ... "-----END <LABEL>-----" run among |labels|, gathering the base64 body
// (whitespace skipped) and decoding it. Configuration-path code — the
// std::string scratch is fine here (once per credential, not per handshake).
common::IoResult<std::string> extract_pem_block(std::span<const char> pem, const char *const *labels,
                                                std::size_t num_labels) {
    const std::string_view text(pem.data(), pem.size());
    for (std::size_t i = 0; i < num_labels; ++i) {
        const std::string begin = std::string("-----BEGIN ") + labels[i] + "-----";
        const std::string end = std::string("-----END ") + labels[i] + "-----";
        const std::size_t begin_pos = text.find(begin);
        if (begin_pos == std::string_view::npos) {
            continue;
        }
        const std::size_t body_start = begin_pos + begin.size();
        const std::size_t end_pos = text.find(end, body_start);
        if (end_pos == std::string_view::npos) {
            return std::unexpected(common::IoErr::Invalid);
        }
        // Reject encrypted PEM ("Proc-Type: 4,ENCRYPTED" header lines) before
        // squashing whitespace: an encrypted body would otherwise surface as
        // an opaque DER failure.
        std::string header(text.substr(body_start, std::min<std::size_t>(64, end_pos - body_start)));
        if (header.find("Proc-Type") != std::string::npos) {
            return std::unexpected(common::IoErr::Invalid);
        }
        std::string b64;
        b64.reserve(end_pos - body_start);
        for (std::size_t j = body_start; j < end_pos; ++j) {
            const char c = text[j];
            if (c == '\n' || c == '\r' || c == ' ' || c == '\t') {
                continue;
            }
            b64.push_back(c);
        }
        bool b64_ok = false;
        const std::size_t der_len = util::base64_decoded_size(b64, b64_ok);
        if (!b64_ok) {
            return std::unexpected(common::IoErr::Invalid);
        }
        std::string der(der_len, '\0');
        if (der_len > 0 && !util::base64_decode_into(b64, reinterpret_cast<std::uint8_t *>(der.data()))) {
            return std::unexpected(common::IoErr::Invalid);
        }
        return der;
    }
    return std::unexpected(common::IoErr::Invalid);
}

} // namespace

TlsKeyKind TlsPublicKeyView::key_kind() const noexcept {
    FIBER_ASSERT(impl_ != nullptr);
    return pkey_kind(impl_);
}

bool TlsPublicKeyView::supports(TlsSignatureScheme scheme, TlsProtocolVersion version) const noexcept {
    return pkey_supports(impl_, scheme, version);
}

TlsPrivateKey::TlsPrivateKey(TlsPrivateKey &&other) noexcept : impl_(other.impl_) { other.impl_ = nullptr; }

TlsPrivateKey &TlsPrivateKey::operator=(TlsPrivateKey &&other) noexcept {
    if (this != &other) {
        if (impl_ != nullptr) {
            EVP_PKEY_free(static_cast<EVP_PKEY *>(impl_));
        }
        impl_ = other.impl_;
        other.impl_ = nullptr;
    }
    return *this;
}

TlsPrivateKey::~TlsPrivateKey() {
    if (impl_ != nullptr) {
        EVP_PKEY_free(static_cast<EVP_PKEY *>(impl_));
    }
}

common::IoResult<TlsPrivateKey> TlsPrivateKey::parse_der(std::span<const std::uint8_t> der) noexcept {
    if (der.empty() || der.size() > static_cast<std::size_t>(std::numeric_limits<long>::max())) {
        return std::unexpected(common::IoErr::Invalid);
    }
    const std::uint8_t *cursor = der.data();
    EVP_PKEY *pkey = d2i_AutoPrivateKey(nullptr, &cursor, static_cast<long>(der.size()));
    if (pkey == nullptr || cursor != der.data() + der.size() || !is_supported_pkey(pkey)) {
        EVP_PKEY_free(pkey);
        ERR_clear_error();
        return std::unexpected(common::IoErr::Invalid);
    }
    TlsPrivateKey key;
    key.impl_ = pkey;
    return key;
}

common::IoResult<TlsPrivateKey> TlsPrivateKey::parse_pem(std::span<const char> pem) noexcept {
    static const char *const kLabels[] = {"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"};
    auto der = extract_pem_block(pem, kLabels, std::size(kLabels));
    if (!der.has_value()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return parse_der({reinterpret_cast<const std::uint8_t *>(der->data()), der->size()});
}

TlsKeyKind TlsPrivateKey::key_kind() const noexcept {
    FIBER_ASSERT(impl_ != nullptr);
    return pkey_kind(impl_);
}

bool TlsPrivateKey::supports(TlsSignatureScheme scheme, TlsProtocolVersion version) const noexcept {
    return pkey_supports(impl_, scheme, version);
}

std::size_t TlsPrivateKey::max_signature_len() const noexcept {
    FIBER_ASSERT(impl_ != nullptr);
    return static_cast<std::size_t>(EVP_PKEY_size(static_cast<EVP_PKEY *>(impl_)));
}

common::IoResult<std::size_t> TlsPrivateKey::sign(TlsSignatureScheme scheme, TlsProtocolVersion version,
                                                  std::span<const std::uint8_t> content,
                                                  std::span<std::uint8_t> out) const noexcept {
    FIBER_ASSERT(impl_ != nullptr);
    const SchemeInfo *info = scheme_info(scheme);
    // The engine selected the scheme through supports(); a mismatch here is
    // an engine bug, not a protocol event.
    FIBER_ASSERT(pkey_supports(impl_, info, version));

    auto *pkey = static_cast<EVP_PKEY *>(impl_);
    if (info->pkey_type == EVP_PKEY_ED25519) {
        if (out.size() < ED25519_SIGNATURE_LEN) {
            return std::unexpected(common::IoErr::Unknown);
        }
        std::array<std::uint8_t, ED25519_PRIVATE_KEY_LEN> priv{};
        std::size_t seed_len = 32;
        std::size_t pub_len = 32;
        if (EVP_PKEY_get_raw_private_key(pkey, priv.data(), &seed_len) != 1 || seed_len != 32 ||
            EVP_PKEY_get_raw_public_key(pkey, priv.data() + 32, &pub_len) != 1 || pub_len != 32) {
            OPENSSL_cleanse(priv.data(), priv.size());
            ERR_clear_error();
            return std::unexpected(common::IoErr::Unknown);
        }
        static constexpr std::uint8_t kEmpty = 0;
        const std::uint8_t *msg = content.empty() ? &kEmpty : content.data();
        const int ok = ED25519_sign(out.data(), msg, content.size(), priv.data());
        OPENSSL_cleanse(priv.data(), priv.size());
        if (ok != 1) {
            ERR_clear_error();
            return std::unexpected(common::IoErr::Unknown);
        }
        return std::size_t{ED25519_SIGNATURE_LEN};
    }

    std::array<std::uint8_t, 64> digest{};
    const std::size_t digest_len = hash_content(info->hash, content, digest.data());
    if (info->pkey_type == EVP_PKEY_RSA) {
        RSA *rsa = EVP_PKEY_get0_RSA(pkey);
        if (rsa == nullptr) {
            ERR_clear_error();
            return std::unexpected(common::IoErr::Unknown);
        }
        if (info->is_rsa_pss) {
            std::size_t sig_len = 0;
            const EVP_MD *md = info->digest();
            if (RSA_sign_pss_mgf1(rsa, &sig_len, out.data(), out.size(), digest.data(), digest_len, md, md,
                                  RSA_PSS_SALTLEN_DIGEST) != 1) {
                ERR_clear_error();
                return std::unexpected(common::IoErr::Unknown);
            }
            return sig_len;
        }
        if (out.size() < static_cast<std::size_t>(RSA_size(rsa))) {
            return std::unexpected(common::IoErr::Unknown);
        }
        unsigned sig_len = 0;
        if (RSA_sign(info->hash_nid, digest.data(), digest_len, out.data(), &sig_len, rsa) != 1) {
            ERR_clear_error();
            return std::unexpected(common::IoErr::Unknown);
        }
        return static_cast<std::size_t>(sig_len);
    }

    const EC_KEY *ec = EVP_PKEY_get0_EC_KEY(pkey);
    if (ec == nullptr || out.size() < ECDSA_size(ec)) {
        ERR_clear_error();
        return std::unexpected(common::IoErr::Unknown);
    }
    unsigned sig_len = 0;
    if (ECDSA_sign(0, digest.data(), digest_len, out.data(), &sig_len, ec) != 1) {
        ERR_clear_error();
        return std::unexpected(common::IoErr::Unknown);
    }
    return static_cast<std::size_t>(sig_len);
}

common::IoResult<bool> tls_verify(TlsSignatureScheme scheme, TlsProtocolVersion version,
                                  const TlsPublicKeyView &public_key, std::span<const std::uint8_t> content,
                                  std::span<const std::uint8_t> signature) noexcept {
    const SchemeInfo *info = scheme_info(scheme);
    if (!pkey_supports(public_key.impl_, info, version)) {
        // The peer picked a scheme that cannot match the certificate's key:
        // illegal_parameter, not decrypt_error.
        return std::unexpected(common::IoErr::Invalid);
    }
    FIBER_ASSERT(public_key.impl_ != nullptr);

    const auto *pkey = static_cast<const EVP_PKEY *>(public_key.impl_);
    static constexpr std::uint8_t kEmpty = 0;
    const std::uint8_t *sig_ptr = signature.empty() ? &kEmpty : signature.data();

    if (info->pkey_type == EVP_PKEY_ED25519) {
        if (signature.size() != ED25519_SIGNATURE_LEN) {
            return false;
        }
        std::array<std::uint8_t, ED25519_PUBLIC_KEY_LEN> pub{};
        std::size_t pub_len = pub.size();
        if (EVP_PKEY_get_raw_public_key(pkey, pub.data(), &pub_len) != 1 || pub_len != ED25519_PUBLIC_KEY_LEN) {
            ERR_clear_error();
            return std::unexpected(common::IoErr::Unknown);
        }
        const std::uint8_t *msg = content.empty() ? &kEmpty : content.data();
        const int ok = ED25519_verify(msg, content.size(), sig_ptr, pub.data());
        ERR_clear_error();
        return ok == 1;
    }

    std::array<std::uint8_t, 64> digest{};
    const std::size_t digest_len = hash_content(info->hash, content, digest.data());
    int ok = 0;
    if (info->pkey_type == EVP_PKEY_RSA) {
        RSA *rsa = EVP_PKEY_get0_RSA(const_cast<EVP_PKEY *>(pkey));
        if (rsa == nullptr) {
            ERR_clear_error();
            return std::unexpected(common::IoErr::Unknown);
        }
        if (info->is_rsa_pss) {
            const EVP_MD *md = info->digest();
            ok = RSA_verify_pss_mgf1(rsa, digest.data(), digest_len, md, md, RSA_PSS_SALTLEN_DIGEST, sig_ptr,
                                     signature.size());
        } else {
            ok = RSA_verify(info->hash_nid, digest.data(), digest_len, sig_ptr, signature.size(), rsa);
        }
    } else {
        const EC_KEY *ec = EVP_PKEY_get0_EC_KEY(pkey);
        if (ec == nullptr) {
            ERR_clear_error();
            return std::unexpected(common::IoErr::Unknown);
        }
        ok = ECDSA_verify(0, digest.data(), digest_len, sig_ptr, signature.size(), ec);
    }
    ERR_clear_error();
    // 1 = valid; 0 = wrong signature OR malformed signature encoding — both
    // are the same protocol event for the engine (decrypt_error).
    return ok == 1;
}

} // namespace fiber::tls
