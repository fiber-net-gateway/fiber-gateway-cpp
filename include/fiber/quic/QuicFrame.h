#ifndef FIBER_QUIC_QUIC_FRAME_H
#define FIBER_QUIC_QUIC_FRAME_H

#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <fiber/common/IntrusiveList.h>

#include "../common/IoError.h"
#include "../common/NonCopyable.h"
#include "../common/NonMovable.h"
#include "../common/mem/IoBuf.h"
#include "../net/UdpPacket.h"

namespace fiber::quic {

struct QuicPath;

inline constexpr std::size_t kMaxConnectionIdLength = 20;
inline constexpr std::size_t kStatelessResetTokenLength = 16;
inline constexpr std::uint64_t kQuicNoPathSeqnum = UINT64_MAX;

enum class QuicEncryptionLevel : std::uint8_t {
    Initial = 0,
    EarlyData = 1,
    Handshake = 2,
    Application = 3,
};

enum class QuicFrameType : std::uint8_t {
    Padding = 0x00,
    Ping = 0x01,
    Ack = 0x02,
    AckEcn = 0x03,
    ResetStream = 0x04,
    StopSending = 0x05,
    Crypto = 0x06,
    NewToken = 0x07,
    Stream = 0x08,
    Stream1 = 0x09,
    Stream2 = 0x0A,
    Stream3 = 0x0B,
    Stream4 = 0x0C,
    Stream5 = 0x0D,
    Stream6 = 0x0E,
    Stream7 = 0x0F,
    MaxData = 0x10,
    MaxStreamData = 0x11,
    MaxStreamsBidi = 0x12,
    MaxStreamsUni = 0x13,
    DataBlocked = 0x14,
    StreamDataBlocked = 0x15,
    StreamsBlockedBidi = 0x16,
    StreamsBlockedUni = 0x17,
    NewConnectionId = 0x18,
    RetireConnectionId = 0x19,
    PathChallenge = 0x1A,
    PathResponse = 0x1B,
    ConnectionClose = 0x1C,
    ConnectionCloseApp = 0x1D,
    HandshakeDone = 0x1E,
};

inline constexpr std::uint64_t kLastFrameType = static_cast<std::uint64_t>(QuicFrameType::HandshakeDone);

struct QuicSlice {
    const std::uint8_t *data = nullptr;
    std::size_t len = 0;

    [[nodiscard]] bool empty() const noexcept { return len == 0; }
};

struct QuicPaddingFrame {
    std::uint64_t length = 1;
};

struct QuicAckFrame {
    std::uint64_t largest = 0;
    std::uint64_t delay = 0;
    std::uint64_t range_count = 0;
    std::uint64_t first_range = 0;
    std::uint64_t ect0 = 0;
    std::uint64_t ect1 = 0;
    std::uint64_t ce = 0;
    std::uint64_t ranges_length = 0;
};

struct QuicCryptoFrame {
    std::uint64_t offset = 0;
    std::uint64_t length = 0;
};

struct QuicNewTokenFrame {
    std::uint64_t length = 0;
};

struct QuicStreamFrame {
    std::uint64_t offset = 0;
    std::uint64_t length = 0;
    std::uint64_t stream_id = 0;
    bool has_offset = false;
    bool has_length = false;
    bool fin = false;
};

struct QuicCloseFrame {
    std::uint64_t error_code = 0;
    std::uint64_t frame_type = 0;
    QuicSlice reason{};
};

struct QuicOutputAckFrame {
    std::uint64_t largest = 0;
    std::uint64_t delay = 0;
    std::uint64_t range_count = 0;
    std::uint64_t first_range = 0;
    std::uint64_t ect0 = 0;
    std::uint64_t ect1 = 0;
    std::uint64_t ce = 0;
};

struct QuicOutputCryptoFrame {
    std::uint64_t offset = 0;
};

struct QuicOutputStreamFrame {
    std::uint64_t stream_id = 0;
    std::uint64_t offset = 0;
    std::uint32_t length = 0;
    bool has_length = false;
    bool fin = false;
};

struct QuicOutputCloseFrame {
    std::uint64_t error_code = 0;
    std::uint64_t frame_type = 0;
};

struct QuicOutputMaxStreamsFrame {
    std::uint64_t limit = 0;
};

struct QuicOutputStreamsBlockedFrame {
    std::uint64_t limit = 0;
};

struct QuicResetStreamFrame {
    std::uint64_t id = 0;
    std::uint64_t error_code = 0;
    std::uint64_t final_size = 0;
};

struct QuicStopSendingFrame {
    std::uint64_t id = 0;
    std::uint64_t error_code = 0;
};

struct QuicMaxDataFrame {
    std::uint64_t max_data = 0;
};

struct QuicMaxStreamDataFrame {
    std::uint64_t id = 0;
    std::uint64_t limit = 0;
};

struct QuicMaxStreamsFrame {
    std::uint64_t limit = 0;
    bool bidirectional = true;
};

struct QuicDataBlockedFrame {
    std::uint64_t limit = 0;
};

struct QuicStreamDataBlockedFrame {
    std::uint64_t id = 0;
    std::uint64_t limit = 0;
};

struct QuicStreamsBlockedFrame {
    std::uint64_t limit = 0;
    bool bidirectional = true;
};

struct QuicNewConnectionIdFrame {
    std::uint64_t sequence_number = 0;
    std::uint64_t retire_prior_to = 0;
    std::uint8_t cid_len = 0;
    std::uint8_t cid[kMaxConnectionIdLength]{};
    std::uint8_t stateless_reset_token[kStatelessResetTokenLength]{};
};

struct QuicRetireConnectionIdFrame {
    std::uint64_t sequence_number = 0;
};

struct QuicPathChallengeFrame {
    std::uint8_t data[8]{};
};

struct QuicInputFrame {
    struct NoInit {};

    QuicInputFrame() noexcept : u(NoInit{}) { std::memset(&u, 0, sizeof(u)); }
    explicit QuicInputFrame(NoInit /*unused*/) noexcept : u(NoInit{}) {}

    QuicFrameType type = QuicFrameType::Padding;
    QuicEncryptionLevel level = QuicEncryptionLevel::Initial;
    bool ack_eliciting = false;
    QuicSlice data{};

    union Payload {
        explicit Payload(NoInit /*unused*/) noexcept {}
        QuicPaddingFrame padding;
        QuicAckFrame ack;
        QuicCryptoFrame crypto;
        QuicNewTokenFrame new_token;
        QuicStreamFrame stream;
        QuicCloseFrame close;
        QuicResetStreamFrame reset_stream;
        QuicStopSendingFrame stop_sending;
        QuicMaxDataFrame max_data;
        QuicMaxStreamDataFrame max_stream_data;
        QuicMaxStreamsFrame max_streams;
        QuicDataBlockedFrame data_blocked;
        QuicStreamDataBlockedFrame stream_data_blocked;
        QuicStreamsBlockedFrame streams_blocked;
        QuicNewConnectionIdFrame new_connection_id;
        QuicRetireConnectionIdFrame retire_connection_id;
        QuicPathChallengeFrame path_challenge;
        QuicPathChallengeFrame path_response;
    } u;
};

struct QuicOutputFrame {
    QuicOutputFrame() noexcept : u{} {}

    // Reset only after removal from the sending lists or frame pool.
    void reset() noexcept;

    QuicPath *path = nullptr;
    std::uint32_t encoded_len = 0;
    std::uint16_t min_packet_len = 0;
    QuicFrameType type = QuicFrameType::Padding;
    bool ignore_loss : 1 = false;
    bool ignore_congestion : 1 = false;
    bool pto_probe : 1 = false;
    bool mtu_probe : 1 = false;
    bool zero_rtt : 1 = false;

    union Payload {
        QuicPaddingFrame padding;
        QuicOutputAckFrame ack;
        QuicOutputCryptoFrame crypto;
        QuicOutputStreamFrame stream;
        QuicOutputCloseFrame close;
        QuicResetStreamFrame reset_stream;
        QuicStopSendingFrame stop_sending;
        QuicMaxDataFrame max_data;
        QuicMaxStreamDataFrame max_stream_data;
        QuicOutputMaxStreamsFrame max_streams;
        QuicDataBlockedFrame data_blocked;
        QuicStreamDataBlockedFrame stream_data_blocked;
        QuicOutputStreamsBlockedFrame streams_blocked;
        QuicNewConnectionIdFrame new_connection_id;
        QuicRetireConnectionIdFrame retire_connection_id;
        QuicPathChallengeFrame path_challenge;
        QuicPathChallengeFrame path_response;
    } u;

    // Owned ACK ranges, CRYPTO bytes, NEW_TOKEN bytes, or CONNECTION_CLOSE reason.
    // STREAM payload remains in the stream send buffer.
    mem::IoBuf data{};

    // Shared by pending lists, sidecar lists, and staged lists; membership is exclusive.
    common::IntrusiveListHook hook{};
};
static_assert(sizeof(QuicOutputFrame) == 128);

using QuicOutputFrameList = common::IntrusiveList<QuicOutputFrame, offsetof(QuicOutputFrame, hook)>;

// Anchorless circular intrusive list of QuicOutputFrame nodes (8 B).
// Holds no internal pointer to itself, so owning structs (such as
// QuicSentPacket inside a resizable ring buffer) can be trivially relocated
// via memcpy without breaking list links.
class QuicSidecarFrameList {
public:
    QuicSidecarFrameList() noexcept = default;

    [[nodiscard]] bool empty() const noexcept { return head_ == nullptr; }
    [[nodiscard]] const QuicOutputFrame *front() const noexcept { return head_; }

    void push_back(QuicOutputFrame &frame) noexcept {
        FIBER_ASSERT(!frame.hook.linked());
        if (head_ == nullptr) {
            head_ = &frame;
            return;
        }
        frame.hook.insert_before(head_->hook);
    }

    [[nodiscard]] QuicOutputFrame *pop_front() noexcept {
        if (head_ == nullptr) {
            return nullptr;
        }
        QuicOutputFrame *cur = head_;
        if (!cur->hook.linked()) {
            head_ = nullptr;
            return cur;
        }
        head_ = owner_from_hook(cur->hook.next);
        cur->hook.unlink_self();
        return cur;
    }

    [[nodiscard]] QuicOutputFrame *pop_back() noexcept {
        if (head_ == nullptr) {
            return nullptr;
        }
        if (!head_->hook.linked()) {
            QuicOutputFrame *cur = head_;
            head_ = nullptr;
            return cur;
        }
        QuicOutputFrame *tail = owner_from_hook(head_->hook.prev);
        tail->hook.unlink_self();
        return tail;
    }

    [[nodiscard]] QuicSidecarFrameList take() noexcept {
        QuicSidecarFrameList taken;
        taken.head_ = head_;
        head_ = nullptr;
        return taken;
    }

    template<typename Fn>
    void for_each(Fn &&fn) const noexcept {
        if (head_ == nullptr) {
            return;
        }
        const QuicOutputFrame *cur = head_;
        do {
            const QuicOutputFrame *next = owner_from_hook(cur->hook.next);
            fn(*cur);
            cur = next;
        } while (cur != head_);
    }

private:
    [[nodiscard]] static QuicOutputFrame *owner_from_hook(common::IntrusiveListHook *hook) noexcept {
        return reinterpret_cast<QuicOutputFrame *>(reinterpret_cast<std::uint8_t *>(hook) -
                                                   offsetof(QuicOutputFrame, hook));
    }

    [[nodiscard]] static const QuicOutputFrame *owner_from_hook(const common::IntrusiveListHook *hook) noexcept {
        return reinterpret_cast<const QuicOutputFrame *>(reinterpret_cast<const std::uint8_t *>(hook) -
                                                         offsetof(QuicOutputFrame, hook));
    }

    QuicOutputFrame *head_ = nullptr;
};
static_assert(sizeof(QuicSidecarFrameList) == sizeof(void *));
static_assert(std::is_trivially_copyable_v<QuicSidecarFrameList>);

inline constexpr std::size_t kQuicOutputFrameSlabBytes = 4096;
inline constexpr std::size_t kQuicOutputFrameSlabHeaderBytes = 128;
inline constexpr std::size_t kQuicOutputFramePoolMaxEmptySlabs = 4;

class QuicOutputFramePool : public common::NonCopyable, public common::NonMovable {
public:
    static constexpr std::size_t kFramesPerSlab =
            (kQuicOutputFrameSlabBytes - kQuicOutputFrameSlabHeaderBytes) / sizeof(QuicOutputFrame);
    static_assert(kFramesPerSlab == 31);

    QuicOutputFramePool() noexcept = default;
    ~QuicOutputFramePool();

    [[nodiscard]] QuicOutputFrame *alloc() noexcept;
    void release(QuicOutputFrame *frame) noexcept;
    void trim_empty() noexcept;
    void clear() noexcept;

    [[nodiscard]] std::size_t cached_count() const noexcept {
        return (total_slab_count_ * kFramesPerSlab) - active_count_;
    }
    [[nodiscard]] std::size_t active_count() const noexcept { return active_count_; }
    [[nodiscard]] std::size_t cached_empty_slabs() const noexcept { return empty_slab_count_; }
    [[nodiscard]] std::size_t total_slab_count() const noexcept { return total_slab_count_; }

private:
    struct alignas(kQuicOutputFrameSlabBytes) Slab {
        common::IntrusiveListHook hook{};
        std::uint32_t free_mask = 0;
        std::uint32_t init_mask = 0;
        std::uint16_t free_count = 0;
        QuicOutputFramePool *owner = nullptr;

        alignas(kQuicOutputFrameSlabHeaderBytes) std::byte storage[kFramesPerSlab * sizeof(QuicOutputFrame)];
    };
    static_assert(sizeof(Slab) == kQuicOutputFrameSlabBytes);
    static_assert(alignof(Slab) == kQuicOutputFrameSlabBytes);
    static_assert(offsetof(Slab, storage) == kQuicOutputFrameSlabHeaderBytes);

    using SlabList = common::IntrusiveList<Slab, offsetof(Slab, hook)>;

    static constexpr std::uint32_t kAllSlotsMask =
            kFramesPerSlab == 32 ? UINT32_MAX : ((std::uint32_t{1} << kFramesPerSlab) - 1U);

    [[nodiscard]] Slab *allocate_slab() noexcept;
    static void destroy_slab(Slab *slab) noexcept;
    [[nodiscard]] static Slab *slab_from_frame(QuicOutputFrame *frame) noexcept;

    SlabList partial_slabs_{};
    SlabList full_slabs_{};
    SlabList empty_slabs_{};
    std::size_t active_count_ = 0;
    std::size_t empty_slab_count_ = 0;
    std::size_t total_slab_count_ = 0;
};

struct QuicInputFrameParseResult {
    QuicInputFrame frame{};
    std::size_t consumed = 0;
};

[[nodiscard]] inline bool quic_is_stream_frame_type(std::uint64_t type) noexcept {
    return type >= static_cast<std::uint64_t>(QuicFrameType::Stream) &&
           type <= static_cast<std::uint64_t>(QuicFrameType::Stream7);
}

[[nodiscard]] common::IoResult<void> quic_output_frame_set_owned_data(QuicOutputFrame &frame, const std::uint8_t *data,
                                                                      std::size_t len) noexcept;
[[nodiscard]] bool quic_output_frame_ack_eliciting(QuicFrameType type) noexcept;
[[nodiscard]] bool quic_output_frame_retransmittable_on_loss(QuicFrameType type) noexcept;

} // namespace fiber::quic

#endif // FIBER_QUIC_QUIC_FRAME_H
