#ifndef FIBER_QUIC_QUIC_TOKEN_H
#define FIBER_QUIC_QUIC_TOKEN_H

#include <array>
#include <cstddef>
#include <cstdint>

#include <openssl/aead.h>

#include "../common/IoError.h"
#include "../common/NonCopyable.h"
#include "../common/NonMovable.h"
#include "../net/SocketAddress.h"
#include "QuicConnectionId.h"
#include "QuicProtocol.h"

namespace fiber::quic {

inline constexpr std::size_t kQuicAddressValidationKeyLength = 32;
inline constexpr std::size_t kQuicAddressTokenIvLength = 12;
// Plaintext: addr_family(1) + ip(4|16) + [port(2) for Retry] + expires(8) +
// kind(1) + version(4) + odcid_len(1) + odcid(0..20). The AEAD ciphertext
// already protects the address bytes, so raw IP(+Port) avoids hashing overhead
// and shrinks IPv4 tokens by 13-15 bytes. The version binding (RFC 9369 §5)
// makes cross-version token replay fail validation.
inline constexpr std::size_t kQuicAddressTokenPlaintextMinLength =
        1 + net::IpAddress::kV4Size + sizeof(std::uint64_t) + 1 + sizeof(std::uint32_t) + 1;
inline constexpr std::size_t kQuicAddressTokenPlaintextMaxLength = 1 + net::IpAddress::kV6Size + sizeof(std::uint16_t) +
                                                                   sizeof(std::uint64_t) + 1 + sizeof(std::uint32_t) +
                                                                   1 + kMaxConnectionIdLength;
inline constexpr std::size_t kQuicAddressTokenMinLength =
        kQuicAddressTokenIvLength + kQuicAddressTokenPlaintextMinLength + kAeadTagLength;
inline constexpr std::size_t kQuicAddressTokenMaxLength =
        kQuicAddressTokenIvLength + kQuicAddressTokenPlaintextMaxLength + kAeadTagLength;

enum class QuicAddressTokenKind : std::uint8_t {
    NewToken = 0,
    Retry = 1,
};

enum class QuicAddressTokenValidationStatus : std::uint8_t {
    Valid,
    Invalid,
    Expired,
    Garbage,
};

struct QuicAddressToken {
    std::array<std::uint8_t, kQuicAddressTokenMaxLength> bytes{};
    std::size_t len = 0;

    [[nodiscard]] QuicSlice slice() const noexcept { return {.data = bytes.data(), .len = len}; }
};

struct QuicAddressTokenValidation {
    QuicAddressTokenValidationStatus status = QuicAddressTokenValidationStatus::Garbage;
    QuicAddressTokenKind kind = QuicAddressTokenKind::NewToken;
    QuicConnectionId original_destination_connection_id{};
};

class QuicAddressTokenCodec : public common::NonCopyable, public common::NonMovable {
public:
    QuicAddressTokenCodec() noexcept;
    ~QuicAddressTokenCodec();

    [[nodiscard]] common::IoResult<void>
    init(const std::array<std::uint8_t, kQuicAddressValidationKeyLength> &key) noexcept;
    void reset() noexcept;
    [[nodiscard]] bool ready() const noexcept { return initialized_; }

    [[nodiscard]] common::IoResult<QuicAddressToken>
    create(const net::SocketAddress &peer, std::uint64_t expires_unix_seconds, QuicAddressTokenKind kind,
           std::uint32_t version, const QuicConnectionId *original_dcid = nullptr) const noexcept;

    [[nodiscard]] common::IoResult<QuicAddressTokenValidation> validate(const net::SocketAddress &peer,
                                                                        std::uint64_t now_unix_seconds,
                                                                        std::uint32_t version,
                                                                        QuicSlice token) const noexcept;

private:
    EVP_AEAD_CTX aead_{};
    bool initialized_ = false;
};

[[nodiscard]] common::IoResult<QuicAddressToken>
quic_create_address_token(const std::array<std::uint8_t, kQuicAddressValidationKeyLength> &key,
                          const net::SocketAddress &peer, std::uint64_t expires_unix_seconds, QuicAddressTokenKind kind,
                          std::uint32_t version, const QuicConnectionId *original_dcid = nullptr) noexcept;

[[nodiscard]] common::IoResult<QuicAddressTokenValidation>
quic_validate_address_token(const std::array<std::uint8_t, kQuicAddressValidationKeyLength> &key,
                            const net::SocketAddress &peer, std::uint64_t now_unix_seconds, std::uint32_t version,
                            QuicSlice token) noexcept;

[[nodiscard]] std::uint64_t quic_unix_seconds_now() noexcept;

} // namespace fiber::quic

#endif // FIBER_QUIC_QUIC_TOKEN_H
