#ifndef FIBER_TLS_CRYPTO_TLS_KEY_EXCHANGE_H
#define FIBER_TLS_CRYPTO_TLS_KEY_EXCHANGE_H

// (EC)DHE / KEM key exchange for the TLS handshake. Inline tagged-union value
// type (136 B, zero heap allocation for X25519, zero virtual dispatch): the
// API follows BoringSSL's KEM-unified shape (Generate/Encap/Decap). Classical
// DH groups implement encap as the composite "validate peer + keygen + shared
// secret" and decap as pure shared-secret recovery. One instance per
// handshake; the client discards and rebuilds across a HelloRetryRequest / a
// 1.2 SKE group switch. The server's long-term signing key is NOT this type —
// it belongs to TlsSignature's credential material (02 §5).

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "../../common/IoError.h"
#include "../../common/NonCopyable.h"
#include "../handshake/TlsCipherSuites.h"

namespace fiber::tls {

// Wire key_share public value: X25519 = 32 raw bytes; P-256 / P-384 = 65 /
// 97 bytes uncompressed (0x04 || X || Y). Fixed capacity + live length.
struct TlsKeySharePub {
    std::array<std::uint8_t, 97> buf{};
    std::uint8_t len = 0;

    [[nodiscard]] std::span<const std::uint8_t> bytes() const noexcept { return {buf.data(), len}; }
};

enum class TlsKxStatus : std::uint8_t {
    Ok,
    BadPeerData, // invalid peer public value -> engine maps illegal_parameter/decode_error
    PrimitiveFail, // crypto-library failure on our side -> internal error
};

// Shared secret: the group's fixed-length value the key schedule consumes —
// 32 bytes for X25519 and P-256, 48 for P-384 (the x-coordinate with leading
// zeros kept). Fixed capacity + live length.
struct TlsKxShared {
    TlsKxStatus status = TlsKxStatus::Ok;
    std::array<std::uint8_t, 48> z{};
    std::uint8_t len = 0;

    [[nodiscard]] std::span<const std::uint8_t> bytes() const noexcept { return {z.data(), len}; }
    void wipe() noexcept;
};

class TlsKeyExchange final : public common::NonCopyable {
public:
    TlsKeyExchange() noexcept = default;
    TlsKeyExchange(TlsKeyExchange &&other) noexcept;
    TlsKeyExchange &operator=(TlsKeyExchange &&other) noexcept;
    ~TlsKeyExchange() noexcept; // wipes private material / frees EC_KEY

    // Factory. A group outside {X25519, Secp256r1, Secp384r1} is an engine bug
    // (FIBER_ASSERT — the negotiated set; FFDHE is out of scope, negotiation
    // skips it). Infallible, zero heap allocation. The returned instance has
    // NOT yet run generate().
    [[nodiscard]] static TlsKeyExchange create(TlsNamedGroup group) noexcept;

    [[nodiscard]] bool valid() const noexcept { return has_group_; }
    [[nodiscard]] explicit operator bool() const noexcept { return valid(); }

    // Wipes private material / frees any EC_KEY and returns to the empty state.
    void reset() noexcept;

    [[nodiscard]] TlsNamedGroup group() const noexcept;

    // Client CH: generates a fresh ephemeral keypair; public_value() becomes
    // available afterwards. X25519 cannot fail; P-256/P-384 fail only on
    // allocation.
    [[nodiscard]] common::IoResult<void> generate() noexcept;
    [[nodiscard]] const TlsKeySharePub &public_value() const noexcept; // asserts generated

    // Server side (consumed by 07): validates peer_public, generates our own
    // share (public_value() becomes available), and computes the shared secret.
    // Requires the instance has NOT run generate(); on failure the instance
    // stays ungenerated.
    [[nodiscard]] TlsKxShared encap(std::span<const std::uint8_t> peer_public) noexcept;

    // Client receiving the peer share (1.3 SH / 1.2 SKE): recovers the
    // shared secret. Length/encoding violations and off-curve points are
    // BadPeerData. Requires generate() has run.
    [[nodiscard]] TlsKxShared decap(std::span<const std::uint8_t> peer_public) noexcept;

private:
    explicit TlsKeyExchange(TlsNamedGroup group) noexcept;

    union {
        std::array<std::uint8_t, 32> x25519_scalar_{};
        void *ec_key_; // EC_KEY* for P-256 / P-384
    };
    TlsKeySharePub pub_{};
    TlsNamedGroup group_ = TlsNamedGroup::X25519;
    bool has_group_ = false;
    bool generated_ = false;
};

static_assert(sizeof(TlsKeyExchange) <= 144);

} // namespace fiber::tls

#endif // FIBER_TLS_CRYPTO_TLS_KEY_EXCHANGE_H
