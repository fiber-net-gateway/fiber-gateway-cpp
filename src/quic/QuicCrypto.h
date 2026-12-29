#ifndef FIBER_QUIC_QUIC_CRYPTO_H
#define FIBER_QUIC_QUIC_CRYPTO_H

#include <array>
#include <cstddef>
#include <cstdint>

#include <fiber/common/IoError.h>
#include <fiber/quic/QuicProtocol.h>
#include <fiber/quic/QuicVersion.h>

namespace fiber::quic {

struct QuicInitialSecrets {
    std::array<std::uint8_t, kQuicInitialSecretLength> initial{};
    std::array<std::uint8_t, kQuicInitialSecretLength> client{};
    std::array<std::uint8_t, kQuicInitialSecretLength> server{};
};

[[nodiscard]] common::IoResult<QuicInitialSecrets>
quic_derive_initial_secrets(const QuicVersionSpec &version, const QuicConnectionId &original_dcid) noexcept;

// Derives a single direction's Initial packet/header protection keys (client-in
// when server_secret == false, server-in when server_secret == true). When
// initial_secret_out is non-null, writes the intermediate HKDF-Extract secret
// so a subsequent quic_derive_initial_key_from_secret() can derive the opposite
// direction without repeating HKDF-Extract.
[[nodiscard]] common::IoResult<void>
quic_derive_initial_key_slot(const QuicVersionSpec &version, const QuicConnectionId &destination_cid,
                             bool server_secret, QuicProtectionKeySlot &out,
                             std::array<std::uint8_t, kQuicInitialSecretLength> *initial_secret_out = nullptr) noexcept;

[[nodiscard]] common::IoResult<void>
quic_derive_initial_key_from_secret(const QuicVersionSpec &version,
                                    const std::array<std::uint8_t, kQuicInitialSecretLength> &initial_secret,
                                    bool server_secret, QuicProtectionKeySlot &out) noexcept;

[[nodiscard]] common::IoResult<void> quic_init_initial_crypto(QuicHandshakeCrypto &crypto, QuicConnectionRole role,
                                                              const QuicConnectionId &original_dcid,
                                                              const QuicVersionSpec &version) noexcept;

[[nodiscard]] common::IoResult<void> quic_reinit_initial_crypto(QuicHandshakeCrypto &crypto, QuicConnectionRole role,
                                                                const QuicConnectionId &destination_cid,
                                                                const QuicVersionSpec &version) noexcept;

[[nodiscard]] common::IoResult<void>
quic_create_retry_integrity_tag(const QuicVersionSpec &version, const QuicConnectionId &original_dcid,
                                const std::uint8_t *retry_packet, std::size_t retry_packet_len, std::uint8_t *tag_out,
                                std::size_t tag_len) noexcept;

[[nodiscard]] common::IoResult<bool> quic_validate_retry_integrity_tag(const QuicVersionSpec &version,
                                                                       const QuicConnectionId &original_dcid,
                                                                       const std::uint8_t *retry_packet,
                                                                       std::size_t retry_packet_len) noexcept;

[[nodiscard]] common::IoResult<void>
quic_set_packet_protection_secret(QuicPacketProtectionKeyView keys, QuicCryptoSuite suite, const std::uint8_t *secret,
                                  std::size_t secret_len, const QuicVersionSpec &version) noexcept;

[[nodiscard]] common::IoResult<void> quic_set_handshake_secret(QuicHandshakeCrypto &crypto, QuicEncryptionLevel level,
                                                               bool write_secret, QuicCryptoSuite suite,
                                                               const std::uint8_t *secret, std::size_t secret_len,
                                                               const QuicVersionSpec &version) noexcept;

[[nodiscard]] common::IoResult<void> quic_set_application_secret(QuicApplicationCrypto &crypto, bool write_secret,
                                                                 QuicCryptoSuite suite, const std::uint8_t *secret,
                                                                 std::size_t secret_len,
                                                                 const QuicVersionSpec &version) noexcept;

// Advance the Application read secret in place (RFC 9001 §6.5 forward secrecy)
// without eagerly allocating or initializing the next-epoch AEAD context.
[[nodiscard]] common::IoResult<void> quic_advance_next_read_secret(QuicApplicationCrypto &crypto,
                                                                   const QuicVersionSpec &version) noexcept;

// Lazily materialize and cache the next-epoch Application read AEAD context
// from the already-advanced read secret. Idempotent once cached.
[[nodiscard]] common::IoResult<void> quic_ensure_next_read_key(QuicApplicationCrypto &crypto,
                                                               const QuicVersionSpec &version) noexcept;

// Advance the read secret and materialize the next-generation Application read
// key in one call. Application header-protection state is shared across every
// epoch because RFC 9001 §5.4.3 does not rotate HP keys.
[[nodiscard]] common::IoResult<void> quic_derive_next_read_key(QuicApplicationCrypto &crypto,
                                                               const QuicVersionSpec &version) noexcept;

// Promote Application read/write keys to the next generation: derives the next
// write key on the fly from the current write secret, moves the old read key
// into on-demand previous_read storage, and installs the cached (or lazily
// derived) next read key as current.
[[nodiscard]] common::IoResult<void> quic_promote_application_keys(QuicApplicationCrypto &crypto,
                                                                   const QuicVersionSpec &version) noexcept;

[[nodiscard]] QuicPacketProtectionKeyView
quic_handshake_packet_keys(QuicHandshakeCrypto &crypto, QuicEncryptionLevel level, bool write_keys) noexcept;

[[nodiscard]] common::IoResult<void>
quic_header_protection_mask(QuicPacketProtectionKeyView keys, const std::uint8_t *sample, std::size_t sample_len,
                            std::uint8_t (&mask)[kQuicHeaderProtectionMaskLength]) noexcept;

[[nodiscard]] common::IoResult<void> quic_apply_header_protection(QuicPacketHeader &packet,
                                                                  QuicPacketProtectionKeyView keys,
                                                                  std::uint8_t *datagram,
                                                                  std::size_t datagram_len) noexcept;

[[nodiscard]] common::IoResult<void> quic_remove_header_protection(QuicPacketHeader &packet,
                                                                   QuicPacketProtectionKeyView keys,
                                                                   std::uint8_t *datagram,
                                                                   std::size_t datagram_len) noexcept;

[[nodiscard]] common::IoResult<std::size_t> quic_encrypt_packet_payload(const QuicPacketHeader &packet,
                                                                        QuicPacketProtectionKeyView keys,
                                                                        const std::uint8_t *plaintext,
                                                                        std::size_t plaintext_len, std::uint8_t *out,
                                                                        std::size_t out_cap) noexcept;

[[nodiscard]] common::IoResult<QuicSlice>
quic_decrypt_packet_payload(QuicPacketHeader &packet, QuicPacketNumberSpace &space, QuicPacketProtectionKeyView keys,
                            std::uint8_t *datagram, std::size_t datagram_len, std::uint8_t *plaintext,
                            std::size_t plaintext_cap) noexcept;

// AEAD-only decrypt — assumes header protection has already been removed and the
// packet number has already been decoded into packet.packet_number and
// packet.ciphertext / packet.ciphertext_len. This is the lower half of the
// decrypt pipeline, separated so the key_phase bit can be inspected between HP
// removal and AEAD open (RFC 9001 §6.3).
[[nodiscard]] common::IoResult<QuicSlice> quic_decrypt_aead_payload(const QuicPacketHeader &packet,
                                                                    QuicPacketProtectionKeyView keys,
                                                                    std::uint8_t *plaintext,
                                                                    std::size_t plaintext_cap) noexcept;

[[nodiscard]] std::uint64_t quic_confidentiality_limit(QuicCryptoSuite suite) noexcept;
[[nodiscard]] std::uint64_t quic_integrity_limit(QuicCryptoSuite suite) noexcept;

[[nodiscard]] common::IoResult<QuicSlice> quic_decrypt_initial_packet(QuicConnection &connection,
                                                                      QuicPacketHeader &packet, std::uint8_t *datagram,
                                                                      std::size_t datagram_len, std::uint8_t *plaintext,
                                                                      std::size_t plaintext_cap) noexcept;

} // namespace fiber::quic

#endif // FIBER_QUIC_QUIC_CRYPTO_H
