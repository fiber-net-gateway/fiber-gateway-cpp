#include "TlsTranscript.h"

#include <cstdlib>
#include <cstring>

#include <fiber/tls/handshake/TlsHandshakeMessage.h>

namespace fiber::tls {

namespace {

constexpr std::size_t kMaxHandshakeBodyLen = 0xFFFFFFU;

[[nodiscard]] std::array<std::uint8_t, kTlsHandshakeHeaderSize> encode_handshake_header(TlsHandshakeType type,
                                                                                        std::size_t body_len) noexcept {
    return {static_cast<std::uint8_t>(type), static_cast<std::uint8_t>(body_len >> 16),
            static_cast<std::uint8_t>(body_len >> 8), static_cast<std::uint8_t>(body_len)};
}

} // namespace

bool TlsTranscript13::init(TlsHashAlgorithm hash) noexcept { return hash_.init(hash); }

bool TlsTranscript13::update(std::span<const std::uint8_t> message) noexcept {
    if (!hash_.initialized()) {
        return false;
    }
    if (message.empty()) {
        return true;
    }
    return hash_.update(message);
}

bool TlsTranscript13::update_message(TlsHandshakeType type, std::span<const std::uint8_t> body) noexcept {
    if (body.size() > kMaxHandshakeBodyLen) {
        return false;
    }
    const auto header = encode_handshake_header(type, body.size());
    return update(header) && (body.empty() || update(body));
}

bool TlsTranscript13::snapshot_digest(std::span<std::uint8_t> out) const noexcept {
    if (!hash_.initialized() || out.size() != tls_hash_len(hash_.algorithm())) {
        return false;
    }
    TlsHash snapshot = hash_; // final() is destructive; copy keeps the running state
    return snapshot.final(out);
}

TlsTranscript13 TlsTranscript13::fork() const noexcept { return *this; }

bool TlsTranscript13::restart_message_hash() noexcept {
    if (!hash_.initialized()) {
        return false;
    }
    const TlsHashAlgorithm algo = hash_.algorithm();
    std::array<std::uint8_t, 64> digest{}; // EVP_MAX_MD_SIZE
    if (!hash_.final(digest)) {
        return false;
    }
    const std::size_t len = tls_hash_len(algo);
    if (!hash_.init(algo)) {
        return false;
    }
    const std::uint8_t header[kTlsHandshakeHeaderSize] = {static_cast<std::uint8_t>(TlsHandshakeType::MessageHash),
                                                          0x00, 0x00, static_cast<std::uint8_t>(len)};
    if (!hash_.update(header) || !hash_.update({digest.data(), len})) {
        hash_.reset();
        return false;
    }
    return true;
}

TlsTranscript12::TlsTranscript12(TlsTranscript12 &&other) noexcept :
    hash_(other.hash_), buf_(other.buf_), buf_cap_(other.buf_cap_), buf_len_(other.buf_len_),
    keep_buffer_(other.keep_buffer_) {
    other.hash_.reset();
    other.buf_ = nullptr;
    other.buf_cap_ = 0;
    other.buf_len_ = 0;
    other.keep_buffer_ = false;
}

TlsTranscript12 &TlsTranscript12::operator=(TlsTranscript12 &&other) noexcept {
    if (this != &other) {
        release();
        hash_ = other.hash_;
        buf_ = other.buf_;
        buf_cap_ = other.buf_cap_;
        buf_len_ = other.buf_len_;
        keep_buffer_ = other.keep_buffer_;
        other.hash_.reset();
        other.buf_ = nullptr;
        other.buf_cap_ = 0;
        other.buf_len_ = 0;
        other.keep_buffer_ = false;
    }
    return *this;
}

TlsTranscript12::~TlsTranscript12() noexcept { release(); }

void TlsTranscript12::release() noexcept {
    if (buf_ != nullptr) {
        tls_secure_wipe(buf_, buf_len_);
        std::free(buf_);
        buf_ = nullptr;
        buf_cap_ = 0;
        buf_len_ = 0;
    }
}

void TlsTranscript12::release_buffer() noexcept {
    release();
    keep_buffer_ = false;
}

bool TlsTranscript12::reserve(std::size_t needed) noexcept {
    if (needed <= buf_cap_) {
        return true;
    }
    if (needed > kMaxBuffer) {
        return false;
    }
    std::size_t cap = buf_cap_ == 0 ? kInitialBuffer : buf_cap_;
    while (cap < needed) {
        const std::size_t doubled = cap * 2;
        if (doubled < cap || doubled > kMaxBuffer) { // overflow / clamp to the cap
            cap = kMaxBuffer;
            break;
        }
        cap = doubled;
    }
    auto *grown = static_cast<std::uint8_t *>(std::malloc(cap));
    if (grown == nullptr) {
        return false;
    }
    if (buf_ != nullptr) {
        if (buf_len_ > 0) {
            std::memcpy(grown, buf_, buf_len_);
            tls_secure_wipe(buf_, buf_len_);
        }
        std::free(buf_);
    }
    buf_ = grown;
    buf_cap_ = cap;
    return true;
}

bool TlsTranscript12::init(TlsHashAlgorithm hash, bool keep_buffer) noexcept {
    release();
    if (!hash_.init(hash)) {
        keep_buffer_ = false;
        return false;
    }
    keep_buffer_ = keep_buffer;
    return true;
}

bool TlsTranscript12::update(std::span<const std::uint8_t> message) noexcept {
    if (!hash_.initialized()) {
        return false;
    }
    if (message.empty()) {
        return true;
    }
    // Size and grow the raw buffer BEFORE touching the hash so a rejected or
    // failed append leaves hash and buffer in step. buf_len_ <= kMaxBuffer is
    // an invariant, so the subtraction cannot wrap and the sum cannot
    // overflow.
    if (keep_buffer_ && (message.size() > kMaxBuffer - buf_len_ || !reserve(buf_len_ + message.size()))) {
        return false;
    }
    if (!hash_.update(message)) {
        // TlsHash::update poisons hash_ on failure so later update/snapshot
        // calls fail instead of digesting a silently truncated transcript.
        return false;
    }
    if (keep_buffer_) {
        std::memcpy(buf_ + buf_len_, message.data(), message.size());
        buf_len_ += message.size();
    }
    return true;
}

bool TlsTranscript12::update_message(TlsHandshakeType type, std::span<const std::uint8_t> body) noexcept {
    if (!hash_.initialized() || body.size() > kMaxHandshakeBodyLen) {
        return false;
    }
    const std::size_t total = kTlsHandshakeHeaderSize + body.size();
    if (keep_buffer_ && (total > kMaxBuffer - buf_len_ || !reserve(buf_len_ + total))) {
        return false;
    }
    const auto header = encode_handshake_header(type, body.size());
    if (!hash_.update(header) || (!body.empty() && !hash_.update(body))) {
        hash_.reset();
        return false;
    }
    if (keep_buffer_) {
        std::memcpy(buf_ + buf_len_, header.data(), header.size());
        buf_len_ += header.size();
        if (!body.empty()) {
            std::memcpy(buf_ + buf_len_, body.data(), body.size());
            buf_len_ += body.size();
        }
    }
    return true;
}

bool TlsTranscript12::snapshot_digest(std::span<std::uint8_t> out) const noexcept {
    if (!hash_.initialized() || out.size() != tls_hash_len(hash_.algorithm())) {
        return false;
    }
    TlsHash snapshot = hash_;
    return snapshot.final(out);
}

} // namespace fiber::tls
