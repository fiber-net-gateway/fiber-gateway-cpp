#ifndef FIBER_QUIC_QUIC_VERSION_H
#define FIBER_QUIC_QUIC_VERSION_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace fiber::quic {

// Wire version identifiers (RFC 9000 §15, RFC 9369 §3).
inline constexpr std::uint32_t kQuicVersion1 = 0x00000001;

// Everything that differs between QUIC versions. RFC 9369 keeps v2 a
// constants-only delta over v1, so a version is fully described by this row:
// there is no per-packet protocol dispatch. Rows are frozen; a connection
// resolves its row once at construction (QuicConnection::version_spec()) and
// threads it explicitly through the crypto entry points.
struct QuicVersionSpec {
    std::uint32_t version = kQuicVersion1;
    // Initial-secret salt, 20 bytes (RFC 9001 §5.2 / RFC 9369 §3.2).
    std::span<const std::uint8_t> initial_salt{};
    // Packet-protection labels (RFC 9001 §5.1 / RFC 9369 §3.3). They apply to
    // every packet number space — the traffic secrets of each space are mapped
    // to key/iv/hp through these — not just to Initial.
    const char *key_label = nullptr;
    const char *iv_label = nullptr;
    const char *hp_label = nullptr;
    // Key-update secret label (RFC 9001 §6.1 / RFC 9369 §3.3).
    const char *ku_label = nullptr;
    // Retry integrity static AEAD key (16 bytes) and nonce (12 bytes)
    // (RFC 9001 §5.8 / RFC 9369 §4).
    std::span<const std::uint8_t> retry_key{};
    std::span<const std::uint8_t> retry_nonce{};
    // TLS extension carrying the transport parameters (RFC 9001 §7.4 /
    // RFC 9369 §5): 0x39 for v1, 0x3a for v2.
    std::uint16_t transport_params_ext = 0x39;
};

namespace detail {

inline constexpr std::uint8_t kQuicV1InitialSalt[] = {
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
        0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
};

inline constexpr std::uint8_t kQuicV1RetryIntegrityKey[] = {
        0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
};

inline constexpr std::uint8_t kQuicV1RetryIntegrityNonce[] = {
        0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
};

inline constexpr QuicVersionSpec kQuicVersionSpecs[] = {
        {
                .version = kQuicVersion1,
                .initial_salt = kQuicV1InitialSalt,
                .key_label = "quic key",
                .iv_label = "quic iv",
                .hp_label = "quic hp",
                .ku_label = "quic ku",
                .retry_key = kQuicV1RetryIntegrityKey,
                .retry_nonce = kQuicV1RetryIntegrityNonce,
                .transport_params_ext = 0x39,
        },
};

} // namespace detail

// Versions a server advertises in Version Negotiation packets, most preferred
// first. Version negotiation wiring (feature/quic_v2.md S3) will source this
// from endpoint configuration.
inline constexpr std::array<std::uint32_t, 1> kQuicSupportedVersions{kQuicVersion1};

// Returns nullptr for versions this build cannot speak (including grease and
// the version-negotiation sentinel 0).
[[nodiscard]] constexpr const QuicVersionSpec *quic_version_spec(std::uint32_t version) noexcept {
    for (const QuicVersionSpec &candidate: detail::kQuicVersionSpecs) {
        if (candidate.version == version) {
            return &candidate;
        }
    }
    return nullptr;
}

[[nodiscard]] constexpr bool quic_is_supported_version(std::uint32_t version) noexcept {
    return quic_version_spec(version) != nullptr;
}

// Direct handle on the v1 row — test harnesses and fixtures that do not model
// a versioned connection pass this to the crypto entry points. Production
// paths resolve through QuicConnection::version_spec() instead.
inline constexpr const QuicVersionSpec &kQuicV1Spec = *quic_version_spec(kQuicVersion1);

} // namespace fiber::quic

#endif // FIBER_QUIC_QUIC_VERSION_H
