#include <fiber/net/TlsCredential.h>

#include <new>
#include <span>
#include <utility>

#include "tls/crypto/TlsPem.h"

namespace fiber::net {

namespace {

// Resolves a PEM source as a borrowed span: Content sources borrow the caller's
// string directly (zero copy, no unwiped plaintext key clone), while File
// sources read into |storage| (nothrow, wiped on scope exit).
common::IoResult<std::span<const char>> resolve_pem_source(const TlsPemSource &source,
                                                           tls::TlsPemScratch &storage) noexcept {
    switch (source.kind) {
        case TlsPemSourceKind::Content:
            if (source.value.empty() || source.value.size() > tls::kTlsMaxPemFileBytes) {
                return std::unexpected(common::IoErr::Invalid);
            }
            return std::span<const char>{source.value.data(), source.value.size()};
        case TlsPemSourceKind::File: {
            auto pem = tls::tls_pem_read_file(source.value.c_str(), storage);
            if (!pem.has_value()) {
                return std::unexpected(pem.error() == common::IoErr::NoMem ? common::IoErr::NoMem
                                                                           : common::IoErr::Invalid);
            }
            return *pem;
        }
        case TlsPemSourceKind::None:
            return std::unexpected(common::IoErr::Invalid);
    }
    return std::unexpected(common::IoErr::Invalid);
}

} // namespace

TlsCredential::TlsCredential(const TlsCredential &other) noexcept : impl_(other.impl_) {
    if (impl_ != nullptr) {
        impl_->refs.fetch_add(1, std::memory_order_relaxed);
    }
}

// Retain-before-release keeps self-assignment balanced without a this==&other guard.
// NOLINTNEXTLINE(bugprone-unhandled-self-assignment)
TlsCredential &TlsCredential::operator=(const TlsCredential &other) noexcept {
    // Retain before releasing: self-assignment and two handles to the same
    // material both stay balanced.
    if (other.impl_ != nullptr) {
        other.impl_->refs.fetch_add(1, std::memory_order_relaxed);
    }
    release();
    impl_ = other.impl_;
    return *this;
}

TlsCredential &TlsCredential::operator=(TlsCredential &&other) noexcept {
    if (this != &other) {
        release();
        impl_ = other.impl_;
        other.impl_ = nullptr;
    }
    return *this;
}

std::size_t TlsCredential::use_count() const noexcept {
    return impl_ == nullptr ? 0 : impl_->refs.load(std::memory_order_relaxed);
}

void TlsCredential::reset() noexcept {
    release();
    impl_ = nullptr;
}

void TlsCredential::release() noexcept {
    // acq_rel: the last owner sees every other owner's reads of the material
    // before it frees it.
    if (impl_ != nullptr && impl_->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
        delete impl_;
    }
}

common::IoResult<TlsCredential> TlsCredential::create(const TlsCredentialOptions &options) noexcept {
    if (options.certificate_chain.empty() || options.private_key.empty()) {
        return std::unexpected(common::IoErr::Invalid);
    }

    tls::TlsPemScratch pem_storage;
    auto chain_pem = resolve_pem_source(options.certificate_chain, pem_storage);
    if (!chain_pem.has_value()) {
        return std::unexpected(chain_pem.error());
    }
    auto chain = tls::TlsCertificateChain::parse_pem_bundle(*chain_pem);
    if (!chain) {
        return std::unexpected(chain.error());
    }
    auto key_pem = resolve_pem_source(options.private_key, pem_storage);
    if (!key_pem.has_value()) {
        return std::unexpected(key_pem.error());
    }
    auto key = tls::TlsPrivateKey::parse_pem(*key_pem);
    if (!key) {
        return std::unexpected(key.error());
    }
    // The tls setters do not check key/chain pairing, so validate here —
    // BoringSSL's SSL_CREDENTIAL_set1_private_key rejects a key that does not
    // match the chain; same create-time rejection.
    auto paired = chain->leaf().matches_private_key(*key);
    if (!paired || !*paired) {
        return std::unexpected(common::IoErr::Invalid);
    }

    auto *impl = new (std::nothrow) Impl();
    if (impl == nullptr) {
        return std::unexpected(common::IoErr::NoMem);
    }
    impl->chain = std::move(*chain);
    impl->key = std::move(*key);
    return TlsCredential(impl);
}

} // namespace fiber::net
