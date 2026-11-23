#ifndef FIBER_QUIC_QUIC_VERSION_H
#define FIBER_QUIC_QUIC_VERSION_H

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>

namespace fiber::quic {

// Wire version identifiers (RFC 9000 §15, RFC 9369 §3.1). The v2 number is
// the first four bytes of sha256("QUICv2 version number"); every other v2
// constant below derives the same way (see feature/quic_v2_kat.py).
inline constexpr std::uint32_t kQuicVersion1 = 0x00000001;
inline constexpr std::uint32_t kQuicVersion2 = 0x6b3343cf;

// Capacity of the per-endpoint supported/preference lists. Grease entries a
// server may add to Version Negotiation (RFC 9000 §6.3) do not count — they
// never enter a negotiation decision.
inline constexpr std::size_t kQuicMaxEndpointVersions = 4;

// Everything that differs between QUIC versions. RFC 9369 keeps v2 a
// constants-only delta over v1, so a version is fully described by this row:
// there is no per-packet protocol dispatch. Rows are frozen; a connection
// resolves its row once at construction (QuicConnection::version_spec()) and
// threads it explicitly through the crypto entry points.
struct QuicVersionSpec {
    std::uint32_t version = kQuicVersion1;
    // Initial-secret salt, 20 bytes (RFC 9001 §5.2 / RFC 9369 §3.3.1).
    std::span<const std::uint8_t> initial_salt{};
    // Packet-protection labels (RFC 9001 §5.1 / RFC 9369 §3.3.2). They apply
    // to every packet number space — the traffic secrets of each space are
    // mapped to key/iv/hp through these — not just to Initial.
    const char *key_label = nullptr;
    const char *iv_label = nullptr;
    const char *hp_label = nullptr;
    // Key-update secret label (RFC 9001 §6.1 / RFC 9369 §3.3.2).
    const char *ku_label = nullptr;
    // Retry integrity static AEAD key (16 bytes) and nonce (12 bytes)
    // (RFC 9001 §5.8 / RFC 9369 §3.3.3).
    std::span<const std::uint8_t> retry_key{};
    std::span<const std::uint8_t> retry_nonce{};
    // Long-header Type bits (the 0x30 mask) for each packet type. v2 permutes
    // all four (RFC 9369 §3.2); the header layout itself is unchanged.
    std::uint8_t initial_type_bits = 0x00;
    std::uint8_t zero_rtt_type_bits = 0x00;
    std::uint8_t handshake_type_bits = 0x00;
    std::uint8_t retry_type_bits = 0x00;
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

// sha256("QUICv2 salt"), first 20 bytes (RFC 9369 §3.3.1).
inline constexpr std::uint8_t kQuicV2InitialSalt[] = {
        0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
        0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
};

// Static key/nonce for the v2 Retry Integrity Tag (RFC 9369 §3.3.3), derived
// from sha256("QUICv2 retry secret") via the quicv2 key/iv labels.
inline constexpr std::uint8_t kQuicV2RetryIntegrityKey[] = {
        0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92,
};

inline constexpr std::uint8_t kQuicV2RetryIntegrityNonce[] = {
        0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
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
                // RFC 9000 §17: Initial 0b00, 0-RTT 0b01, Handshake 0b10, Retry 0b11.
                .initial_type_bits = 0x00,
                .zero_rtt_type_bits = 0x10,
                .handshake_type_bits = 0x20,
                .retry_type_bits = 0x30,
        },
        {
                .version = kQuicVersion2,
                .initial_salt = kQuicV2InitialSalt,
                .key_label = "quicv2 key",
                .iv_label = "quicv2 iv",
                .hp_label = "quicv2 hp",
                .ku_label = "quicv2 ku",
                .retry_key = kQuicV2RetryIntegrityKey,
                .retry_nonce = kQuicV2RetryIntegrityNonce,
                // RFC 9369 §3.2: Initial 0b01, 0-RTT 0b10, Handshake 0b11, Retry 0b00.
                .initial_type_bits = 0x10,
                .zero_rtt_type_bits = 0x20,
                .handshake_type_bits = 0x30,
                .retry_type_bits = 0x00,
        },
};

} // namespace detail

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

// First preference that a Version Negotiation packet's list offers, skipping
// the version the failed attempt already used (RFC 9368 §2.1: select a
// mutually supported version and send a new first flight). Returns 0 — never
// a valid wire version — when the list offers nothing new: the attempt
// sequence ends and the connect fails.
[[nodiscard]] constexpr std::uint32_t quic_select_negotiated_version(std::span<const std::uint32_t> preference,
                                                                     std::span<const std::uint32_t> offered,
                                                                     std::uint32_t attempted) noexcept {
    for (const std::uint32_t preferred: preference) {
        if (preferred == attempted) {
            continue;
        }
        for (const std::uint32_t version: offered) {
            if (version == preferred) {
                return preferred;
            }
        }
    }
    return 0;
}

// RFC 9368 §4 downgrade check for a client connection. Only a client that
// acted on a Version Negotiation packet is validated: with the server's
// Available Versions (plus the negotiated version) in hand, the client must
// still select the version it is connected with. `server_vi_present == false`
// uses the §8 v1-only-server default (Chosen=v1, Available=[v1]) and fails
// every other version. An empty present list vouches for nothing (§4).
[[nodiscard]] constexpr bool quic_version_negotiation_consistent(std::span<const std::uint32_t> preference,
                                                                 std::uint32_t negotiated,
                                                                 std::span<const std::uint32_t> server_available,
                                                                 bool server_vi_present, bool reacted) noexcept {
    if (!reacted) {
        return true;
    }
    if (!server_vi_present) {
        if (negotiated != kQuicVersion1) {
            return false;
        }
        return preference.empty() || std::find(preference.begin(), preference.end(), kQuicVersion1) != preference.end();
    }
    if (server_available.empty()) {
        return false;
    }
    const auto offered = [&](std::uint32_t version) noexcept {
        return version == negotiated ||
               std::find(server_available.begin(), server_available.end(), version) != server_available.end();
    };
    if (preference.empty()) {
        return true; // "only this version" — nothing better could have been picked
    }
    for (const std::uint32_t preferred: preference) {
        if (offered(preferred)) {
            return preferred == negotiated;
        }
    }
    return false;
}

// A random reserved 0x?a?a?a?a version (RFC 9000 §6.3 / §15): valid in
// version lists to exercise a peer's discard logic, never selected.
[[nodiscard]] std::uint32_t quic_random_grease_version() noexcept;

// Direct handles on the rows — test harnesses and fixtures that do not model
// a versioned connection pass these to the crypto entry points. Production
// paths resolve through QuicConnection::version_spec() instead.
inline constexpr const QuicVersionSpec &kQuicV1Spec = *quic_version_spec(kQuicVersion1);
inline constexpr const QuicVersionSpec &kQuicV2Spec = *quic_version_spec(kQuicVersion2);

} // namespace fiber::quic

#endif // FIBER_QUIC_QUIC_VERSION_H
