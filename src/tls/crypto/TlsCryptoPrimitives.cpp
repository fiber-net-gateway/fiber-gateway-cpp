#include "TlsCryptoPrimitives.h"

#include <openssl/curve25519.h>
#include <openssl/digest.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/ecdh.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hkdf.h>
#include <openssl/mem.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>

#include <cstring>

#include <fiber/common/Assert.h>

namespace fiber::tls {

namespace {

// Every false return below flows through here so the OpenSSL error queue is
// always drained: stale error state must never leak into the next call.
void drain_errors() noexcept { ERR_clear_error(); }

[[nodiscard]] const EVP_MD *evp_md(TlsHashAlgorithm hash) noexcept {
    return hash == TlsHashAlgorithm::Sha256 ? EVP_sha256() : EVP_sha384();
}

} // namespace

std::size_t tls_hash_len(TlsHashAlgorithm hash) noexcept { return hash == TlsHashAlgorithm::Sha256 ? 32 : 48; }

bool tls_hkdf_extract(std::span<std::uint8_t> prk_out, TlsHashAlgorithm hash, std::span<const std::uint8_t> ikm,
                      std::span<const std::uint8_t> salt) noexcept {
    FIBER_ASSERT(prk_out.size() >= 64); // EVP_MAX_MD_SIZE
    size_t out_len = 0;
    if (HKDF_extract(prk_out.data(), &out_len, evp_md(hash), ikm.data(), ikm.size(), salt.data(), salt.size()) != 1) {
        drain_errors();
        return false;
    }
    FIBER_ASSERT(out_len == tls_hash_len(hash));
    return true;
}

bool tls_hkdf_expand(std::span<std::uint8_t> out, TlsHashAlgorithm hash, std::span<const std::uint8_t> prk,
                     std::span<const std::uint8_t> info) noexcept {
    FIBER_ASSERT(prk.size() == tls_hash_len(hash));
    if (HKDF_expand(out.data(), out.size(), evp_md(hash), prk.data(), prk.size(), info.data(), info.size()) != 1) {
        drain_errors();
        return false;
    }
    return true;
}

std::span<const std::uint8_t> tls_empty_hash(TlsHashAlgorithm hash) noexcept {
    static constexpr std::array<std::uint8_t, 32> kEmptySha256 = {
            0xE3, 0xB0, 0xC4, 0x42, 0x98, 0xFC, 0x1C, 0x14, 0x9A, 0xFB, 0xF4, 0xC8, 0x99, 0x6F, 0xB9, 0x24,
            0x27, 0xAE, 0x41, 0xE4, 0x64, 0x9B, 0x93, 0x4C, 0xA4, 0x95, 0x99, 0x1B, 0x78, 0x52, 0xB8, 0x55};
    static constexpr std::array<std::uint8_t, 48> kEmptySha384 = {
            0x38, 0xB0, 0x60, 0xA7, 0x51, 0xAC, 0x96, 0x38, 0x4C, 0xD9, 0x32, 0x7E, 0xB1, 0xB1, 0xE3, 0x6A,
            0x21, 0xFD, 0xB7, 0x11, 0x14, 0xBE, 0x07, 0x43, 0x4C, 0x0C, 0xC7, 0xBF, 0x63, 0xF6, 0xE1, 0xDA,
            0x27, 0x4E, 0xDE, 0xBF, 0xE7, 0x6F, 0x65, 0xFB, 0xD5, 0x1A, 0xD2, 0xF1, 0x48, 0x98, 0xB9, 0x5B};
    return hash == TlsHashAlgorithm::Sha256 ? std::span<const std::uint8_t>{kEmptySha256}
                                            : std::span<const std::uint8_t>{kEmptySha384};
}

bool tls_digest_empty(std::span<std::uint8_t> out, TlsHashAlgorithm hash) noexcept {
    const std::span<const std::uint8_t> digest = tls_empty_hash(hash);
    FIBER_ASSERT(out.size() >= digest.size());
    std::memcpy(out.data(), digest.data(), digest.size());
    return true;
}

TlsHmac::~TlsHmac() { HMAC_CTX_cleanup(&ctx_); }

bool TlsHmac::init(TlsHashAlgorithm hash, std::span<const std::uint8_t> key) noexcept {
    // Non-null pointer for empty keys: BoringSSL treats key == nullptr on a
    // non-initial call as "reuse previous key", whereas non-null with len 0
    // explicitly keys with the empty byte string.
    static constexpr std::uint8_t kEmpty = 0;
    const void *key_ptr = key.empty() ? &kEmpty : key.data();
    if (HMAC_Init_ex(&ctx_, key_ptr, key.size(), evp_md(hash), nullptr) != 1) {
        drain_errors();
        return false;
    }
    return true;
}

bool TlsHmac::reset() noexcept {
    if (HMAC_Init_ex(&ctx_, nullptr, 0, nullptr, nullptr) != 1) {
        drain_errors();
        return false;
    }
    return true;
}

bool TlsHmac::copy_from(const TlsHmac &src) noexcept {
    if (HMAC_CTX_copy_ex(&ctx_, &src.ctx_) != 1) {
        drain_errors();
        return false;
    }
    return true;
}

bool TlsHmac::update(std::span<const std::uint8_t> data) noexcept {
    if (data.empty()) {
        return true;
    }
    if (HMAC_Update(&ctx_, data.data(), data.size()) != 1) {
        drain_errors();
        return false;
    }
    return true;
}

bool TlsHmac::final(std::span<std::uint8_t> out) noexcept {
    const std::size_t expected = HMAC_size(&ctx_);
    FIBER_ASSERT(expected > 0 && out.size() >= expected);
    unsigned out_len = 0;
    if (HMAC_Final(&ctx_, out.data(), &out_len) != 1) {
        drain_errors();
        return false;
    }
    FIBER_ASSERT(out_len == expected);
    return true;
}

bool TlsHash::init(TlsHashAlgorithm hash) noexcept {
    inited_ = false;
    if (hash == TlsHashAlgorithm::Sha256) {
        if (SHA256_Init(&ctx_.sha256) != 1) {
            drain_errors();
            return false;
        }
    } else {
        // SHA-384 shares SHA512_CTX (different IV / truncated output).
        if (SHA384_Init(&ctx_.sha384) != 1) {
            drain_errors();
            return false;
        }
    }
    hash_ = hash;
    inited_ = true;
    return true;
}

bool TlsHash::update(std::span<const std::uint8_t> data) noexcept {
    FIBER_ASSERT(inited_);
    if (data.empty()) {
        return true;
    }
    const int ok = hash_ == TlsHashAlgorithm::Sha256 ? SHA256_Update(&ctx_.sha256, data.data(), data.size())
                                                     : SHA384_Update(&ctx_.sha384, data.data(), data.size());
    if (ok != 1) {
        drain_errors();
        return false;
    }
    return true;
}

bool TlsHash::final(std::span<std::uint8_t> out) noexcept {
    FIBER_ASSERT(inited_);
    FIBER_ASSERT(out.size() >= tls_hash_len(hash_));
    const int ok = hash_ == TlsHashAlgorithm::Sha256 ? SHA256_Final(out.data(), &ctx_.sha256)
                                                     : SHA384_Final(out.data(), &ctx_.sha384);
    if (ok != 1) {
        drain_errors();
        return false;
    }
    return true;
}

bool tls_random_bytes(std::span<std::uint8_t> out) noexcept {
    if (RAND_bytes(out.data(), out.size()) != 1) {
        drain_errors();
        return false;
    }
    return true;
}

void tls_secure_wipe(void *ptr, std::size_t len) noexcept { OPENSSL_cleanse(ptr, len); }

bool tls_constant_time_equal(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b) noexcept {
    return a.size() == b.size() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

void tls_x25519_keypair(std::uint8_t out_public[32], std::uint8_t out_private[32]) noexcept {
    X25519_keypair(out_public, out_private);
}

bool tls_x25519_shared(std::uint8_t out_shared[32], const std::uint8_t private_key[32],
                       const std::uint8_t peer_public[32]) noexcept {
    if (X25519(out_shared, private_key, peer_public) != 1) {
        return false;
    }
    // RFC 7748 §6.1: an all-zero shared secret means the peer's public key is
    // a small-order point. BoringSSL's X25519 reports success for those, so
    // the rejection lives here, in constant time.
    static const std::uint8_t kZero[32] = {};
    if (tls_constant_time_equal(std::span<const std::uint8_t>(out_shared, 32),
                                std::span<const std::uint8_t>(kZero, 32))) {
        tls_secure_wipe(out_shared, 32);
        return false;
    }
    return true;
}

namespace {

[[nodiscard]] int ec_nid(TlsEcCurve curve) noexcept {
    return curve == TlsEcCurve::P256 ? NID_X9_62_prime256v1 : NID_secp384r1;
}

} // namespace

void tls_ec_free(TlsEcKey &key) noexcept {
    if (key.impl != nullptr) {
        EC_KEY_free(static_cast<EC_KEY *>(key.impl));
        key.impl = nullptr;
    }
}

bool tls_ec_generate(TlsEcKey &key, TlsEcCurve curve) noexcept {
    tls_ec_free(key);
    EC_KEY *ec = EC_KEY_new_by_curve_name(ec_nid(curve));
    if (ec == nullptr || EC_KEY_generate_key(ec) != 1) {
        EC_KEY_free(ec);
        drain_errors();
        return false;
    }
    key.impl = ec;
    return true;
}

bool tls_ec_public(const TlsEcKey &key, TlsEcCurve curve, std::uint8_t *out_uncompressed) noexcept {
    FIBER_ASSERT(key.impl != nullptr);
    const auto *ec = static_cast<const EC_KEY *>(key.impl);
    const std::size_t point_len = tls_ec_point_len(curve);
    const size_t len = EC_POINT_point2oct(EC_KEY_get0_group(ec), EC_KEY_get0_public_key(ec),
                                          POINT_CONVERSION_UNCOMPRESSED, out_uncompressed, point_len, nullptr);
    if (len != point_len) {
        drain_errors();
        return false;
    }
    return true;
}

TlsEcSharedStatus tls_ec_encap(TlsEcKey &key, TlsEcCurve curve, std::span<const std::uint8_t> peer_uncompressed,
                               std::uint8_t *out_public, std::uint8_t *out_shared) noexcept {
    tls_ec_free(key);
    const std::size_t point_len = tls_ec_point_len(curve);
    const std::size_t field_len = tls_ec_field_len(curve);
    if (peer_uncompressed.size() != point_len || peer_uncompressed[0] != 0x04) {
        return TlsEcSharedStatus::BadPeerData;
    }
    // BoringSSL's EC_GROUP_new_by_curve_name returns a static built-in group
    // (zero allocation). Validate the peer point on-curve BEFORE generating our
    // own ephemeral keypair so malformed shares never burn EC scalar mult.
    EC_GROUP *group = EC_GROUP_new_by_curve_name(ec_nid(curve));
    if (group == nullptr) {
        drain_errors();
        return TlsEcSharedStatus::PrimitiveFail;
    }
    EC_POINT *peer_point = EC_POINT_new(group);
    if (peer_point == nullptr) {
        EC_GROUP_free(group);
        drain_errors();
        return TlsEcSharedStatus::PrimitiveFail;
    }
    if (EC_POINT_oct2point(group, peer_point, peer_uncompressed.data(), point_len, nullptr) != 1) {
        EC_POINT_free(peer_point);
        EC_GROUP_free(group);
        drain_errors();
        return TlsEcSharedStatus::BadPeerData;
    }

    EC_KEY *ec = EC_KEY_new_by_curve_name(ec_nid(curve));
    if (ec == nullptr || EC_KEY_generate_key(ec) != 1) {
        EC_KEY_free(ec);
        EC_POINT_free(peer_point);
        EC_GROUP_free(group);
        drain_errors();
        return TlsEcSharedStatus::PrimitiveFail;
    }
    const int n = ECDH_compute_key(out_shared, field_len, peer_point, ec, nullptr);
    EC_POINT_free(peer_point);
    if (n != static_cast<int>(field_len)) {
        EC_KEY_free(ec);
        EC_GROUP_free(group);
        drain_errors();
        return TlsEcSharedStatus::PrimitiveFail;
    }
    const size_t pub_len = EC_POINT_point2oct(group, EC_KEY_get0_public_key(ec), POINT_CONVERSION_UNCOMPRESSED,
                                              out_public, point_len, nullptr);
    EC_GROUP_free(group);
    if (pub_len != point_len) {
        EC_KEY_free(ec);
        tls_secure_wipe(out_shared, field_len);
        drain_errors();
        return TlsEcSharedStatus::PrimitiveFail;
    }
    key.impl = ec;
    return TlsEcSharedStatus::Ok;
}

TlsEcSharedStatus tls_ec_shared(const TlsEcKey &key, TlsEcCurve curve, std::span<const std::uint8_t> peer_uncompressed,
                                std::uint8_t *out_shared) noexcept {
    FIBER_ASSERT(key.impl != nullptr);
    const std::size_t point_len = tls_ec_point_len(curve);
    const std::size_t field_len = tls_ec_field_len(curve);
    if (peer_uncompressed.size() != point_len || peer_uncompressed[0] != 0x04) {
        return TlsEcSharedStatus::BadPeerData;
    }
    const auto *ec = static_cast<const EC_KEY *>(key.impl);
    const EC_GROUP *group = EC_KEY_get0_group(ec);
    EC_POINT *point = EC_POINT_new(group);
    if (point == nullptr) {
        drain_errors();
        return TlsEcSharedStatus::PrimitiveFail;
    }
    if (EC_POINT_oct2point(group, point, peer_uncompressed.data(), point_len, nullptr) != 1) {
        EC_POINT_free(point);
        drain_errors();
        return TlsEcSharedStatus::BadPeerData;
    }
    const int n = ECDH_compute_key(out_shared, field_len, point, ec, nullptr);
    EC_POINT_free(point);
    if (n != static_cast<int>(field_len)) {
        drain_errors();
        return TlsEcSharedStatus::PrimitiveFail;
    }
    return TlsEcSharedStatus::Ok;
}

} // namespace fiber::tls
