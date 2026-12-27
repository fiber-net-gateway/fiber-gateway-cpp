#include <fiber/quic/QuicToken.h>

#include <chrono>
#include <cstring>
#include <expected>

#include <openssl/aead.h>
#include <openssl/rand.h>

namespace fiber::quic {

namespace {

inline constexpr std::uint8_t kAddressFamilyV4 = 4;
inline constexpr std::uint8_t kAddressFamilyV6 = 6;

void write_be16(std::uint8_t *out, std::uint16_t value) noexcept {
    out[0] = static_cast<std::uint8_t>(value >> 8U);
    out[1] = static_cast<std::uint8_t>(value);
}

void write_be32(std::uint8_t *out, std::uint32_t value) noexcept {
    out[0] = static_cast<std::uint8_t>(value >> 24U);
    out[1] = static_cast<std::uint8_t>(value >> 16U);
    out[2] = static_cast<std::uint8_t>(value >> 8U);
    out[3] = static_cast<std::uint8_t>(value);
}

void write_be64(std::uint8_t *out, std::uint64_t value) noexcept {
    for (std::size_t i = 0; i < sizeof(value); ++i) {
        out[i] = static_cast<std::uint8_t>(value >> ((sizeof(value) - 1 - i) * 8U));
    }
}

[[nodiscard]] std::uint16_t read_be16(const std::uint8_t *in) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(in[0]) << 8U) | in[1]);
}

[[nodiscard]] std::uint32_t read_be32(const std::uint8_t *in) noexcept {
    return (static_cast<std::uint32_t>(in[0]) << 24U) | (static_cast<std::uint32_t>(in[1]) << 16U) |
           (static_cast<std::uint32_t>(in[2]) << 8U) | static_cast<std::uint32_t>(in[3]);
}

[[nodiscard]] std::uint64_t read_be64(const std::uint8_t *in) noexcept {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < sizeof(value); ++i) {
        value = (value << 8U) | in[i];
    }
    return value;
}

[[nodiscard]] common::IoResult<void> seal_token(const EVP_AEAD_CTX &ctx, const std::uint8_t *plaintext,
                                                std::size_t plaintext_len, QuicAddressToken &out) noexcept {
    if ((plaintext == nullptr && plaintext_len != 0) || plaintext_len > kQuicAddressTokenPlaintextMaxLength) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (RAND_bytes(out.bytes.data(), kQuicAddressTokenIvLength) != 1) {
        return std::unexpected(common::IoErr::Invalid);
    }

    std::size_t sealed_len = 0;
    const std::size_t sealed_cap = out.bytes.size() - kQuicAddressTokenIvLength;
    const int ok = EVP_AEAD_CTX_seal(&ctx, out.bytes.data() + kQuicAddressTokenIvLength, &sealed_len, sealed_cap,
                                     out.bytes.data(), kQuicAddressTokenIvLength, plaintext, plaintext_len, nullptr, 0);
    if (!ok) {
        return std::unexpected(common::IoErr::Invalid);
    }

    out.len = kQuicAddressTokenIvLength + sealed_len;
    return {};
}

[[nodiscard]] common::IoResult<std::size_t>
open_token(const EVP_AEAD_CTX &ctx, QuicSlice token,
           std::uint8_t (&plaintext)[kQuicAddressTokenPlaintextMaxLength]) noexcept {
    if (token.data == nullptr || token.len < kQuicAddressTokenMinLength || token.len > kQuicAddressTokenMaxLength) {
        return std::unexpected(common::IoErr::Invalid);
    }

    std::size_t plaintext_len = 0;
    const int ok = EVP_AEAD_CTX_open(&ctx, plaintext, &plaintext_len, sizeof(plaintext), token.data,
                                     kQuicAddressTokenIvLength, token.data + kQuicAddressTokenIvLength,
                                     token.len - kQuicAddressTokenIvLength, nullptr, 0);
    if (!ok) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return plaintext_len;
}

} // namespace

QuicAddressTokenCodec::QuicAddressTokenCodec() noexcept { EVP_AEAD_CTX_zero(&aead_); }

QuicAddressTokenCodec::~QuicAddressTokenCodec() { reset(); }

common::IoResult<void>
QuicAddressTokenCodec::init(const std::array<std::uint8_t, kQuicAddressValidationKeyLength> &key) noexcept {
    reset();
    if (!EVP_AEAD_CTX_init(&aead_, EVP_aead_aes_256_gcm(), key.data(), key.size(), kAeadTagLength, nullptr)) {
        EVP_AEAD_CTX_zero(&aead_);
        return std::unexpected(common::IoErr::Invalid);
    }
    initialized_ = true;
    return {};
}

void QuicAddressTokenCodec::reset() noexcept {
    if (initialized_) {
        EVP_AEAD_CTX_cleanup(&aead_);
        initialized_ = false;
    }
    EVP_AEAD_CTX_zero(&aead_);
}

common::IoResult<QuicAddressToken> QuicAddressTokenCodec::create(const net::SocketAddress &peer,
                                                                 std::uint64_t expires_unix_seconds,
                                                                 QuicAddressTokenKind kind, std::uint32_t version,
                                                                 const QuicConnectionId *original_dcid) const noexcept {
    if (!initialized_) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (kind == QuicAddressTokenKind::Retry && (original_dcid == nullptr || original_dcid->empty())) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (original_dcid != nullptr && original_dcid->size() > kMaxConnectionIdLength) {
        return std::unexpected(common::IoErr::Invalid);
    }

    const net::IpAddress &ip = peer.ip();
    const bool is_v4 = ip.is_v4();
    const bool is_v6 = ip.is_v6();
    if (!is_v4 && !is_v6) {
        return std::unexpected(common::IoErr::Invalid);
    }

    std::uint8_t plaintext[kQuicAddressTokenPlaintextMaxLength];
    std::size_t offset = 0;

    plaintext[offset++] = static_cast<std::uint8_t>(kind);
    plaintext[offset++] = is_v4 ? kAddressFamilyV4 : kAddressFamilyV6;
    const std::size_t ip_len = is_v4 ? net::IpAddress::kV4Size : net::IpAddress::kV6Size;
    std::memcpy(plaintext + offset, ip.data(), ip_len);
    offset += ip_len;
    if (kind == QuicAddressTokenKind::Retry) {
        write_be16(plaintext + offset, peer.port());
        offset += sizeof(std::uint16_t);
    }

    write_be64(plaintext + offset, expires_unix_seconds);
    offset += sizeof(std::uint64_t);

    write_be32(plaintext + offset, version);
    offset += sizeof(std::uint32_t);

    const std::uint8_t odcid_len = original_dcid == nullptr ? 0 : static_cast<std::uint8_t>(original_dcid->size());
    plaintext[offset++] = odcid_len;
    if (odcid_len != 0) {
        std::memcpy(plaintext + offset, original_dcid->data(), odcid_len);
        offset += odcid_len;
    }

    QuicAddressToken token{};
    auto sealed = seal_token(aead_, plaintext, offset, token);
    if (!sealed) {
        return std::unexpected(sealed.error());
    }
    return token;
}

common::IoResult<QuicAddressTokenValidation> QuicAddressTokenCodec::validate(const net::SocketAddress &peer,
                                                                             std::uint64_t now_unix_seconds,
                                                                             std::uint32_t version,
                                                                             QuicSlice token) const noexcept {
    if (!initialized_) {
        return std::unexpected(common::IoErr::Invalid);
    }

    QuicAddressTokenValidation result{};
    std::uint8_t plaintext[kQuicAddressTokenPlaintextMaxLength];
    auto opened = open_token(aead_, token, plaintext);
    if (!opened) {
        result.status = QuicAddressTokenValidationStatus::Garbage;
        return result;
    }

    const std::size_t plaintext_len = *opened;
    if (plaintext_len < kQuicAddressTokenPlaintextMinLength) {
        result.status = QuicAddressTokenValidationStatus::Garbage;
        return result;
    }

    std::size_t offset = 0;
    const auto kind = static_cast<QuicAddressTokenKind>(plaintext[offset++]);
    if (kind != QuicAddressTokenKind::NewToken && kind != QuicAddressTokenKind::Retry) {
        result.status = QuicAddressTokenValidationStatus::Garbage;
        return result;
    }
    result.kind = kind;

    const std::uint8_t addr_family = plaintext[offset++];
    std::size_t ip_len = 0;
    if (addr_family == kAddressFamilyV4) {
        ip_len = net::IpAddress::kV4Size;
    } else if (addr_family == kAddressFamilyV6) {
        ip_len = net::IpAddress::kV6Size;
    } else {
        result.status = QuicAddressTokenValidationStatus::Garbage;
        return result;
    }

    const std::size_t port_len = kind == QuicAddressTokenKind::Retry ? sizeof(std::uint16_t) : 0;
    const std::size_t fixed_tail = sizeof(std::uint64_t) + sizeof(std::uint32_t) + 1;
    if (plaintext_len < offset + ip_len + port_len + fixed_tail) {
        result.status = QuicAddressTokenValidationStatus::Garbage;
        return result;
    }

    const std::uint8_t *embedded_ip = plaintext + offset;
    offset += ip_len;
    std::uint16_t embedded_port = 0;
    if (port_len != 0) {
        embedded_port = read_be16(plaintext + offset);
        offset += port_len;
    }

    const std::uint64_t expires = read_be64(plaintext + offset);
    offset += sizeof(std::uint64_t);

    const std::uint32_t embedded_version = read_be32(plaintext + offset);
    offset += sizeof(std::uint32_t);
    if (embedded_version != version) {
        // RFC 9369 §5: tokens never cross QUIC versions.
        result.status = QuicAddressTokenValidationStatus::Invalid;
        return result;
    }

    const std::uint8_t odcid_len = plaintext[offset++];
    if (odcid_len > kMaxConnectionIdLength || plaintext_len - offset != odcid_len) {
        result.status = QuicAddressTokenValidationStatus::Garbage;
        return result;
    }
    if (kind == QuicAddressTokenKind::Retry && odcid_len == 0) {
        result.status = QuicAddressTokenValidationStatus::Garbage;
        return result;
    }
    if (odcid_len != 0) {
        auto cid = QuicConnectionId::from_bytes(plaintext + offset, odcid_len);
        if (!cid) {
            result.status = QuicAddressTokenValidationStatus::Garbage;
            return result;
        }
        result.original_destination_connection_id = *cid;
    }

    const net::IpAddress &peer_ip = peer.ip();
    if (!peer_ip.is_v4() && !peer_ip.is_v6()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    const bool family_match = (addr_family == kAddressFamilyV4 && peer_ip.is_v4()) ||
                              (addr_family == kAddressFamilyV6 && peer_ip.is_v6());
    if (!family_match || std::memcmp(embedded_ip, peer_ip.data(), ip_len) != 0) {
        result.status = QuicAddressTokenValidationStatus::Invalid;
        return result;
    }
    if (kind == QuicAddressTokenKind::Retry && embedded_port != peer.port()) {
        result.status = QuicAddressTokenValidationStatus::Invalid;
        return result;
    }

    if (now_unix_seconds > expires) {
        result.status = QuicAddressTokenValidationStatus::Expired;
        return result;
    }

    result.status = QuicAddressTokenValidationStatus::Valid;
    return result;
}

common::IoResult<QuicAddressToken>
quic_create_address_token(const std::array<std::uint8_t, kQuicAddressValidationKeyLength> &key,
                          const net::SocketAddress &peer, std::uint64_t expires_unix_seconds, QuicAddressTokenKind kind,
                          std::uint32_t version, const QuicConnectionId *original_dcid) noexcept {
    QuicAddressTokenCodec codec{};
    auto initialized = codec.init(key);
    if (!initialized) {
        return std::unexpected(initialized.error());
    }
    return codec.create(peer, expires_unix_seconds, kind, version, original_dcid);
}

common::IoResult<QuicAddressTokenValidation>
quic_validate_address_token(const std::array<std::uint8_t, kQuicAddressValidationKeyLength> &key,
                            const net::SocketAddress &peer, std::uint64_t now_unix_seconds, std::uint32_t version,
                            QuicSlice token) noexcept {
    QuicAddressTokenCodec codec{};
    auto initialized = codec.init(key);
    if (!initialized) {
        return std::unexpected(initialized.error());
    }
    return codec.validate(peer, now_unix_seconds, version, token);
}

std::uint64_t quic_unix_seconds_now() noexcept {
    return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
                    .count());
}

} // namespace fiber::quic
