#include <fiber/tls/crypto/TlsKeyExchange.h>

#include <cstring>

#include <fiber/common/Assert.h>

#include "TlsCryptoPrimitives.h"

namespace fiber::tls {

namespace {

[[nodiscard]] constexpr TlsEcCurve ec_curve_of(TlsNamedGroup group) noexcept {
    return group == TlsNamedGroup::Secp256r1 ? TlsEcCurve::P256 : TlsEcCurve::P384;
}

[[nodiscard]] constexpr TlsKxStatus map_ec_status(TlsEcSharedStatus status) noexcept {
    switch (status) {
        case TlsEcSharedStatus::Ok:
            return TlsKxStatus::Ok;
        case TlsEcSharedStatus::BadPeerData:
            return TlsKxStatus::BadPeerData;
        case TlsEcSharedStatus::PrimitiveFail:
            return TlsKxStatus::PrimitiveFail;
    }
    return TlsKxStatus::PrimitiveFail;
}

} // namespace

void TlsKxShared::wipe() noexcept {
    tls_secure_wipe(z.data(), z.size());
    len = 0;
}

TlsKeyExchange::TlsKeyExchange(TlsNamedGroup group) noexcept : group_(group), has_group_(true) {
    FIBER_ASSERT(group == TlsNamedGroup::X25519 || group == TlsNamedGroup::Secp256r1 ||
                 group == TlsNamedGroup::Secp384r1);
    if (group == TlsNamedGroup::X25519) {
        x25519_scalar_.fill(0);
    } else {
        ec_key_ = nullptr;
    }
}

TlsKeyExchange::TlsKeyExchange(TlsKeyExchange &&other) noexcept :
    pub_(other.pub_), group_(other.group_), has_group_(other.has_group_), generated_(other.generated_) {
    if (has_group_) {
        if (group_ == TlsNamedGroup::X25519) {
            x25519_scalar_ = other.x25519_scalar_;
            tls_secure_wipe(other.x25519_scalar_.data(), other.x25519_scalar_.size());
        } else {
            ec_key_ = other.ec_key_;
            other.ec_key_ = nullptr;
        }
    } else {
        x25519_scalar_.fill(0);
    }
    tls_secure_wipe(other.pub_.buf.data(), other.pub_.buf.size());
    other.pub_.len = 0;
    other.has_group_ = false;
    other.generated_ = false;
}

TlsKeyExchange &TlsKeyExchange::operator=(TlsKeyExchange &&other) noexcept {
    if (this != &other) {
        reset();
        pub_ = other.pub_;
        group_ = other.group_;
        has_group_ = other.has_group_;
        generated_ = other.generated_;
        if (has_group_) {
            if (group_ == TlsNamedGroup::X25519) {
                x25519_scalar_ = other.x25519_scalar_;
                tls_secure_wipe(other.x25519_scalar_.data(), other.x25519_scalar_.size());
            } else {
                ec_key_ = other.ec_key_;
                other.ec_key_ = nullptr;
            }
        }
        tls_secure_wipe(other.pub_.buf.data(), other.pub_.buf.size());
        other.pub_.len = 0;
        other.has_group_ = false;
        other.generated_ = false;
    }
    return *this;
}

TlsKeyExchange::~TlsKeyExchange() noexcept { reset(); }

TlsKeyExchange TlsKeyExchange::create(TlsNamedGroup group) noexcept { return TlsKeyExchange(group); }

void TlsKeyExchange::reset() noexcept {
    if (has_group_) {
        if (group_ == TlsNamedGroup::X25519) {
            tls_secure_wipe(x25519_scalar_.data(), x25519_scalar_.size());
        } else {
            TlsEcKey key{ec_key_};
            tls_ec_free(key);
            ec_key_ = nullptr;
        }
    }
    tls_secure_wipe(pub_.buf.data(), pub_.buf.size());
    pub_.len = 0;
    has_group_ = false;
    generated_ = false;
}

TlsNamedGroup TlsKeyExchange::group() const noexcept {
    FIBER_ASSERT(has_group_);
    return group_;
}

common::IoResult<void> TlsKeyExchange::generate() noexcept {
    FIBER_ASSERT(has_group_ && !generated_);
    if (group_ == TlsNamedGroup::X25519) {
        tls_x25519_keypair(pub_.buf.data(), x25519_scalar_.data());
        pub_.len = 32;
        generated_ = true;
        return {};
    }
    const TlsEcCurve curve = ec_curve_of(group_);
    TlsEcKey key{ec_key_};
    if (!tls_ec_generate(key, curve)) {
        ec_key_ = nullptr;
        return std::unexpected(common::IoErr::NoMem);
    }
    if (!tls_ec_public(key, curve, pub_.buf.data())) {
        tls_ec_free(key);
        ec_key_ = nullptr;
        return std::unexpected(common::IoErr::Unknown);
    }
    ec_key_ = key.impl;
    pub_.len = static_cast<std::uint8_t>(tls_ec_point_len(curve));
    generated_ = true;
    return {};
}

const TlsKeySharePub &TlsKeyExchange::public_value() const noexcept {
    FIBER_ASSERT(has_group_ && generated_);
    return pub_;
}

TlsKxShared TlsKeyExchange::encap(std::span<const std::uint8_t> peer_public) noexcept {
    FIBER_ASSERT(has_group_ && !generated_);
    TlsKxShared out;
    if (group_ == TlsNamedGroup::X25519) {
        if (peer_public.size() != 32) {
            out.status = TlsKxStatus::BadPeerData;
            return out;
        }
        tls_x25519_keypair(pub_.buf.data(), x25519_scalar_.data());
        if (!tls_x25519_shared(out.z.data(), x25519_scalar_.data(), peer_public.data())) {
            // Rejected peer (small-order / zero): discard the pair we just drew
            // and stay ungenerated.
            tls_secure_wipe(x25519_scalar_.data(), x25519_scalar_.size());
            tls_secure_wipe(pub_.buf.data(), pub_.buf.size());
            out.status = TlsKxStatus::BadPeerData;
            return out;
        }
        out.len = 32;
        pub_.len = 32;
        generated_ = true;
        return out;
    }

    const TlsEcCurve curve = ec_curve_of(group_);
    TlsEcKey key{ec_key_};
    const TlsEcSharedStatus status = tls_ec_encap(key, curve, peer_public, pub_.buf.data(), out.z.data());
    ec_key_ = key.impl;
    out.status = map_ec_status(status);
    if (status != TlsEcSharedStatus::Ok) {
        return out;
    }
    out.len = static_cast<std::uint8_t>(tls_ec_field_len(curve));
    pub_.len = static_cast<std::uint8_t>(tls_ec_point_len(curve));
    generated_ = true;
    return out;
}

TlsKxShared TlsKeyExchange::decap(std::span<const std::uint8_t> peer_public) noexcept {
    FIBER_ASSERT(has_group_ && generated_);
    TlsKxShared out;
    if (group_ == TlsNamedGroup::X25519) {
        if (peer_public.size() != 32) {
            out.status = TlsKxStatus::BadPeerData;
            return out;
        }
        if (!tls_x25519_shared(out.z.data(), x25519_scalar_.data(), peer_public.data())) {
            out.status = TlsKxStatus::BadPeerData; // rejected peer (small-order / zero)
            return out;
        }
        out.len = 32;
        return out;
    }

    const TlsEcCurve curve = ec_curve_of(group_);
    const TlsEcKey key{ec_key_};
    const TlsEcSharedStatus status = tls_ec_shared(key, curve, peer_public, out.z.data());
    out.status = map_ec_status(status);
    if (status != TlsEcSharedStatus::Ok) {
        return out;
    }
    out.len = static_cast<std::uint8_t>(tls_ec_field_len(curve));
    return out;
}

} // namespace fiber::tls
