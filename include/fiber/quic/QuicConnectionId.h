#ifndef FIBER_QUIC_QUIC_CONNECTION_ID_H
#define FIBER_QUIC_QUIC_CONNECTION_ID_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include "../common/Assert.h"
#include "../common/IntrusiveList.h"
#include "../common/IoError.h"
#include "QuicFrame.h"

namespace fiber::quic {

class QuicConnection;

// Length of the Connection IDs this stack issues (server SCID, NEW_CONNECTION_ID,
// Retry SCID). 8 is the de-facto convention (picoquic, s2n-quic; ngtcp2 stays
// below 20 as well) and deliberately NOT the RFC maximum: Wireshark's QUIC
// dissector guesses the DCID length of an unknown short header as
// MIN(20, payload-18) and, when that guess lands exactly on the real length,
// resolves the packet straight through the connection-ID map — which skips the
// migration attach (conversation_add_proto_data) it otherwise performs while
// decrementing the guess to a known length. With 20-byte CIDs a migrated flow
// from a zero-length-SCID peer (quic-go) then cannot be associated at all on
// the new path, and the interop runner's rebind checks — which read
// PATH_CHALLENGE frames off the server-side trace — see no decrypted frames.
// Any length strictly below 20 routes the first new-path packet through the
// decrement loop and attaches the conversation.
inline constexpr std::size_t kQuicConnectionIdLength = 8;
inline constexpr std::size_t kQuicLocalConnectionIdSlotCount = 3;
// Capacity for peer-issued CIDs we track per connection (RFC 9000 §5.1.1).
// Sized larger than the advertised active_connection_id_limit so that a peer
// NEW_CONNECTION_ID frame which adds one CID and only later retires others
// can be processed without temporarily exceeding the slot array (cf. nginx
// NGX_QUIC_MAX_SERVER_IDS = 8). We advertise 4 and reserve 8 slots.
inline constexpr std::size_t kQuicRemoteConnectionIdSlotCount = 8;

class QuicConnectionId {
public:
    QuicConnectionId() noexcept = default;

    [[nodiscard]] bool empty() const noexcept { return length_ == 0; }
    [[nodiscard]] const std::uint8_t *data() const noexcept { return bytes_.data(); }
    [[nodiscard]] std::size_t size() const noexcept { return length_; }
    void clear() noexcept { length_ = 0; }

    [[nodiscard]] bool equals(const QuicConnectionId &other) const noexcept {
        if (length_ != other.length_) {
            return false;
        }
        if (length_ == kQuicConnectionIdLength) [[likely]] {
            std::uint64_t lhs = 0;
            std::uint64_t rhs = 0;
            std::memcpy(&lhs, bytes_.data(), sizeof(lhs));
            std::memcpy(&rhs, other.bytes_.data(), sizeof(rhs));
            return lhs == rhs;
        }
        return length_ == 0 || std::memcmp(bytes_.data(), other.bytes_.data(), length_) == 0;
    }

    [[nodiscard]] friend bool operator==(const QuicConnectionId &lhs, const QuicConnectionId &rhs) noexcept {
        return lhs.equals(rhs);
    }

    [[nodiscard]] static common::IoResult<QuicConnectionId> from_bytes(const std::uint8_t *data,
                                                                       std::size_t len) noexcept {
        if (len > kMaxConnectionIdLength || (len > 0 && data == nullptr)) {
            return std::unexpected(common::IoErr::Invalid);
        }
        QuicConnectionId out(NoInit{});
        out.length_ = static_cast<std::uint8_t>(len);
        if (len > 0) {
            std::memcpy(out.bytes_.data(), data, len);
        }
        return out;
    }

private:
    struct NoInit {};
    explicit QuicConnectionId(NoInit /*unused*/) noexcept {}

    std::array<std::uint8_t, kMaxConnectionIdLength> bytes_{};
    std::uint8_t length_ = 0;
};

struct QuicConnectionIdIndex {
    common::IntrusiveListHook cid_hook{};
    QuicConnection *connection = nullptr;
    QuicConnectionId cid_key{};
};

struct QuicLocalConnectionIdSlot {
    QuicConnectionIdIndex endpoint_index{};
    std::uint64_t sequence_number = 0;
    bool used = false;
    bool advertised = false;
};

struct QuicStatelessResetTokenIndex {
    common::IntrusiveListHook hook{};
    QuicConnection *connection = nullptr;
    std::uint64_t token_hash = 0;

    void reset() noexcept {
        FIBER_ASSERT(!hook.linked());
        connection = nullptr;
        token_hash = 0;
    }
};

// Peer-issued Connection ID held in the connection's remote-CID pool. Created
// either at handshake time from the peer's initial Source Connection ID
// (sequence_number = 0) or in response to a NEW_CONNECTION_ID frame.
//
// in_use marks the slot as populated with a valid CID still active in the pool.
// used marks the slot as bound to a QuicPath; per RFC 9000 §9.5 a CID MUST NOT
// be sent to more than one local address, so once used the slot stays sticky
// until the peer retires it via retire_prior_to (whereupon the slot is wiped
// and becomes available for a future NEW_CONNECTION_ID).
struct QuicRemoteConnectionIdSlot {
    QuicStatelessResetTokenIndex reset_token_index{};
    std::uint64_t sequence_number = 0;
    QuicConnectionId cid{};
    std::uint8_t stateless_reset_token[kStatelessResetTokenLength]{};
    bool in_use = false;
    bool used = false;
    bool has_stateless_reset_token = false;

    void reset() noexcept {
        reset_token_index.reset();
        sequence_number = 0;
        cid.clear();
        std::memset(stateless_reset_token, 0, sizeof(stateless_reset_token));
        in_use = false;
        used = false;
        has_stateless_reset_token = false;
    }
};

} // namespace fiber::quic

#endif // FIBER_QUIC_QUIC_CONNECTION_ID_H
