#include <fiber/net/TrustStore.h>

#include <cstdlib>
#include <new>
#include <string>
#include <unistd.h>

#include "tls/crypto/TlsPem.h"

namespace fiber::net {

TrustStore::~TrustStore() = default;

common::IoResult<std::unique_ptr<TrustStore>> TrustStore::create(const TrustStoreOptions &options) noexcept {
    if ((options.kind == TrustStoreSourceKind::System && !options.value.empty()) ||
        (options.kind != TrustStoreSourceKind::System && options.value.empty())) {
        return std::unexpected(common::IoErr::Invalid);
    }

    std::unique_ptr<TrustStore> result(new (std::nothrow) TrustStore());
    if (!result) {
        return std::unexpected(common::IoErr::NoMem);
    }

    switch (options.kind) {
        case TrustStoreSourceKind::System:
            // Borrow the tls layer's process-wide cache: env override →
            // distribution bundles → OpenSSL default paths, resolved once,
            // failures cached. A null result means this host has no usable
            // system roots at all.
            result->shared_ = tls::TlsTrustStore::system_default();
            if (result->shared_ == nullptr) {
                return std::unexpected(common::IoErr::NotFound);
            }
            return result;
        case TrustStoreSourceKind::File: {
            tls::TlsPemScratch pem_storage;
            auto pem = tls::tls_pem_read_file(options.value.c_str(), pem_storage);
            if (!pem.has_value()) {
                return std::unexpected(pem.error() == common::IoErr::NoMem ? common::IoErr::NoMem
                                                                           : common::IoErr::Invalid);
            }
            auto store = tls::TlsTrustStore::from_pem_bundle(*pem);
            if (!store) {
                return std::unexpected(store.error());
            }
            result->owned_ = std::move(*store);
            return result;
        }
        case TrustStoreSourceKind::Content: {
            if (options.value.empty() || options.value.size() > tls::kTlsMaxPemFileBytes) {
                return std::unexpected(common::IoErr::Invalid);
            }
            auto store = tls::TlsTrustStore::from_pem_bundle({options.value.data(), options.value.size()});
            if (!store) {
                return std::unexpected(store.error());
            }
            result->owned_ = std::move(*store);
            return result;
        }
    }
    return std::unexpected(common::IoErr::Invalid);
}

// Static-init lambda builds std::strings that may throw bad_alloc; fatal by house policy.
// NOLINTNEXTLINE(bugprone-exception-escape)
const std::string &TrustStore::system_ca_bundle_path() noexcept {
    static const std::string cached = []() -> std::string {
        if (const char *env = std::getenv("SSL_CERT_FILE")) {
            if (env[0] != '\0' && ::access(env, R_OK) == 0) {
                return {env};
            }
        }
        static constexpr const char *kCandidates[] = {
                "/etc/ssl/certs/ca-certificates.crt",     "/etc/pki/tls/cert.pem",
                "/etc/ssl/certs/ca-bundle.crt",           "/etc/ssl/cert.pem",
                "/usr/local/share/certs/ca-root-nss.crt", "/etc/openssl/certs/ca-certificates.crt",
        };
        for (const char *candidate: kCandidates) {
            if (::access(candidate, R_OK) == 0) {
                return {candidate};
            }
        }
        return {};
    }();
    return cached;
}

common::IoResult<const TrustStore *> TrustStore::system_default() noexcept {
    struct SystemStoreHolder {
        const TrustStore *store = nullptr;
        common::IoErr error = common::IoErr::None;

        SystemStoreHolder() noexcept {
            TrustStore *created = new (std::nothrow) TrustStore();
            if (created == nullptr) {
                error = common::IoErr::NoMem;
                return;
            }
            created->shared_ = tls::TlsTrustStore::system_default();
            if (created->shared_ == nullptr) {
                error = common::IoErr::NotFound;
            }
            store = created; // never destroyed, success or failure
        }
    };
    // Function-local static init is thread-safe; the holder caches both the
    // resolved store and the failure so neither the filesystem nor the PEM
    // parser runs more than once per process.
    static const SystemStoreHolder holder{};
    if (holder.store == nullptr || holder.error != common::IoErr::None) {
        return std::unexpected(holder.error);
    }
    return holder.store;
}

} // namespace fiber::net
