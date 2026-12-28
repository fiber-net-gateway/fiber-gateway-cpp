#ifndef FIBER_QUIC_QUIC_STREAM_H
#define FIBER_QUIC_QUIC_STREAM_H

#include <cstddef>
#include <cstdint>

#include "../common/IntrusiveList.h"
#include "../common/IoError.h"
#include "../common/NonCopyable.h"
#include "../common/NonMovable.h"
#include "../common/mem/IoBufChain.h"
#include "QuicFrame.h"
#include "QuicStreamRecvQueue.h"
#include "QuicStreamSendQueue.h"

namespace fiber::quic {

enum class QuicStreamEarlyDataMode : std::uint8_t {
    OneRttOnly,
    ReplaySafe,
};

class QuicConnection;
class QuicUdpEndpoint;

enum class QuicStreamType : std::uint8_t {
    Bidirectional,
    Unidirectional,
};

enum class QuicStreamRecvState : std::uint8_t {
    Open,
    SizeKnown,
    ResetRecvd,
    Stopped,
    Closed,
};

enum class QuicStreamFrameEncodeStatus : std::uint8_t {
    Encoded,
    Skipped,
    Blocked,
};

inline constexpr std::uint64_t kQuicUnassignedStreamId = UINT64_MAX;

class QuicStream : public common::NonCopyable, public common::NonMovable {
public:
    using DestroyCallback = void (*)(void *owner, QuicStream &stream) noexcept;
    using ReadyCallback = void (*)(void *ctx, common::IoErr err) noexcept;
    using SendAbortedCallback = void (*)(void *ctx) noexcept;

    class Lease {
    public:
        Lease() noexcept = default;
        explicit Lease(QuicStream *stream) noexcept : stream_(stream) {
            if (stream_) {
                stream_->retain();
            }
        }

        Lease(const Lease &) = delete;
        Lease &operator=(const Lease &) = delete;

        Lease(Lease &&other) noexcept : stream_(other.stream_) { other.stream_ = nullptr; }

        Lease &operator=(Lease &&other) noexcept {
            if (this == &other) {
                return *this;
            }
            reset();
            stream_ = other.stream_;
            other.stream_ = nullptr;
            return *this;
        }

        ~Lease() { reset(); }

        void reset() noexcept;
        [[nodiscard]] QuicStream *release_raw() noexcept {
            QuicStream *stream = stream_;
            stream_ = nullptr;
            return stream;
        }
        [[nodiscard]] QuicStream *get() const noexcept { return stream_; }
        [[nodiscard]] QuicStream &operator*() const noexcept { return *stream_; }
        [[nodiscard]] QuicStream *operator->() const noexcept { return stream_; }
        [[nodiscard]] explicit operator bool() const noexcept { return stream_ != nullptr; }

        [[nodiscard]] static Lease adopt(QuicStream *stream) noexcept {
            Lease lease;
            lease.stream_ = stream;
            return lease;
        }

    private:
        QuicStream *stream_ = nullptr;
    };

    // Caller-owned embedded storage leaves `on_destroy` null (and must keep
    // `destroy_owner` null): the owner holds the initial implicit ref_count_ == 1,
    // hands out Lease via lease(), and destroys the stream only after it has
    // detached from the connection and every external lease has been released.
    QuicStream(void *destroy_owner = nullptr, DestroyCallback on_destroy = nullptr) noexcept;
    ~QuicStream();

    [[nodiscard]] std::uint64_t stream_id() const noexcept { return stream_id_; }
    [[nodiscard]] bool stream_id_assigned() const noexcept { return stream_id_ != kQuicUnassignedStreamId; }
    [[nodiscard]] std::uint64_t sequence() const noexcept;
    [[nodiscard]] QuicStreamType type() const noexcept;
    [[nodiscard]] bool bidirectional() const noexcept;
    [[nodiscard]] bool unidirectional() const noexcept;
    [[nodiscard]] QuicStreamRecvState recv_state() const noexcept {
        if (recv_queue_.reset_received()) {
            return QuicStreamRecvState::ResetRecvd;
        }
        if (recv_queue_.stop_sending()) {
            return QuicStreamRecvState::Stopped;
        }
        if (recv_queue_.finished()) {
            return QuicStreamRecvState::Closed;
        }
        return recv_queue_.has_final_size() ? QuicStreamRecvState::SizeKnown : QuicStreamRecvState::Open;
    }
    [[nodiscard]] bool has_final_size() const noexcept { return recv_queue_.has_final_size(); }
    [[nodiscard]] std::uint64_t final_size() const noexcept { return recv_queue_.final_size(); }
    [[nodiscard]] std::uint64_t reset_error_code() const noexcept { return recv_queue_.reset_error_code(); }
    [[nodiscard]] std::uint64_t stop_error_code() const noexcept { return recv_queue_.stop_error_code(); }
    [[nodiscard]] bool reset_received() const noexcept { return recv_queue_.reset_received(); }
    [[nodiscard]] bool stop_sending() const noexcept { return recv_queue_.stop_sending(); }
    [[nodiscard]] bool recv_closed() const noexcept { return recv_queue_.finished(); }
    [[nodiscard]] bool send_aborted() const noexcept { return send_aborted_; }
    [[nodiscard]] bool attached_to_connection() const noexcept { return attached_to_connection_; }
    [[nodiscard]] QuicConnection *connection() const noexcept { return conn_; }
    [[nodiscard]] std::uint32_t ref_count() const noexcept { return ref_count_; }
    // NOLINTNEXTLINE(readability-make-member-function-const) non-const twin returns a mutable pointer
    [[nodiscard]] void *owner() noexcept { return destroy_owner_; }
    [[nodiscard]] const void *owner() const noexcept { return destroy_owner_; }
    [[nodiscard]] DestroyCallback destroy_callback() const noexcept { return on_destroy_; }
    [[nodiscard]] Lease lease() noexcept { return Lease(this); }
    [[nodiscard]] QuicStreamEarlyDataMode early_data_mode() const noexcept { return early_data_mode_; }
    [[nodiscard]] bool created_during_early_data() const noexcept { return created_during_early_data_; }

    [[nodiscard]] bool read_ready() const noexcept;
    [[nodiscard]] bool write_ready() const noexcept;
    [[nodiscard]] std::size_t write_available() const noexcept;
    [[nodiscard]] common::IoErr terminal_read_error() const noexcept;
    [[nodiscard]] common::IoErr terminal_write_error() const noexcept;

    [[nodiscard]] common::IoResult<std::size_t> try_read(std::size_t max_bytes, mem::IoBufChain &out) noexcept;
    [[nodiscard]] common::IoResult<std::size_t> try_write(const void *buf, std::size_t len, bool fin = false) noexcept;
    [[nodiscard]] common::IoResult<std::size_t> try_write(const mem::IoBuf &buf, bool fin = false) noexcept;
    [[nodiscard]] common::IoResult<std::size_t> try_write(mem::IoBuf &&buf, bool fin = false) noexcept;
    [[nodiscard]] common::IoResult<std::size_t> try_write(mem::IoBufChain &chain) noexcept;
    [[nodiscard]] common::IoResult<void> stop_read(std::uint64_t error_code = 0) noexcept;
    [[nodiscard]] common::IoResult<void> reset(std::uint64_t error_code = 0) noexcept;

    // Persistent readiness callbacks, never invoked inline by the setters.
    // Callbacks may be pre-registered before the stream attaches; on an
    // attached stream callers advance ready directions with try_read/try_write
    // first (or check read_ready/write_ready). Terminal outcomes (err != None)
    // auto-clear the slot before invoking the callback (at-most-once).
    common::IoErr set_read_callback(ReadyCallback callback, void *ctx) noexcept;
    common::IoErr clear_read_callback(ReadyCallback callback, void *ctx) noexcept;
    [[nodiscard]] bool has_read_callback() const noexcept { return read_callback_ != nullptr; }
    void reset_read_callback() noexcept {
        read_callback_ = nullptr;
        read_callback_ctx_ = nullptr;
    }

    common::IoErr set_write_callback(ReadyCallback callback, void *ctx) noexcept;
    common::IoErr clear_write_callback(ReadyCallback callback, void *ctx) noexcept;
    [[nodiscard]] bool has_write_callback() const noexcept { return write_callback_ != nullptr; }
    void reset_write_callback() noexcept;

    // Runs inline, including while the connection is closing all streams.
    // Observe or defer work; do not destroy or mutate the connection/stream.
    common::IoErr set_send_aborted_callback(SendAbortedCallback callback, void *ctx) noexcept;
    common::IoErr clear_send_aborted_callback(SendAbortedCallback callback, void *ctx) noexcept;
    [[nodiscard]] bool has_send_aborted_callback() const noexcept { return send_aborted_callback_ != nullptr; }
    void reset_send_aborted_callback() noexcept {
        send_aborted_callback_ = nullptr;
        send_aborted_callback_ctx_ = nullptr;
    }
    void close(std::uint64_t error_code = 0, common::IoErr terminal = common::IoErr::Canceled) noexcept;

    // Compatibility shim for callers that still use the old connection-close
    // notification name.
    void notify_connection_closing() noexcept { close(); }

    [[nodiscard]] bool ready_for_connection_release() const noexcept;
    [[nodiscard]] bool ready_for_destruction() const noexcept;

    [[nodiscard]] static std::uint64_t stream_sequence(std::uint64_t stream_id) noexcept;
    [[nodiscard]] static bool is_bidirectional_stream_id(std::uint64_t stream_id) noexcept;
    [[nodiscard]] static bool is_unidirectional_stream_id(std::uint64_t stream_id) noexcept;

private:
    void assign_conn_ctx(QuicConnection &conn, std::uint64_t stream_id, QuicStreamRecvQueue::Options recv_options,
                         bool local_initiated,
                         QuicStreamEarlyDataMode early_data_mode = QuicStreamEarlyDataMode::OneRttOnly) noexcept;
    void detach_from_connection() noexcept;
    [[nodiscard]] common::IoResult<std::uint64_t> on_stream_data_recv(mem::IoBuf data, std::uint64_t offset,
                                                                      bool fin) noexcept;
    [[nodiscard]] common::IoResult<std::uint64_t> on_remote_reset(std::uint64_t error_code,
                                                                  std::uint64_t final_size) noexcept;
    [[nodiscard]] common::IoResult<void> on_remote_stop_sending(std::uint64_t error_code) noexcept;
    void update_max_stream_data(std::uint64_t limit) noexcept;
    void on_max_stream_data(std::uint64_t limit) noexcept;
    [[nodiscard]] bool has_send_work() const noexcept;
    [[nodiscard]] common::IoResult<QuicStreamFrameEncodeStatus>
    encode_stream_frame(QuicOutputFrame &frame, std::uint8_t *dst, std::size_t capacity) noexcept;
    [[nodiscard]] common::IoResult<void> mark_send_acked(std::size_t offset, std::size_t length, bool fin) noexcept;
    [[nodiscard]] common::IoResult<void> mark_send_failed(std::size_t offset, std::size_t length, bool fin) noexcept;
    void maybe_extend_recv_flow_control() noexcept;
    void sync_conn_recv_data_consumed(std::uint64_t target_offset) noexcept;
    void retain() noexcept;
    void release() noexcept;
    [[nodiscard]] std::uint64_t stream_data_available() const noexcept;
    [[nodiscard]] bool blocked_by_connection_window() const noexcept;
    void maybe_report_write_flow_blocked() noexcept;
    [[nodiscard]] bool should_retransmit_stream_data_blocked(std::uint64_t limit) const noexcept;
    void mark_send_aborted() noexcept;
    void notify_readable(common::IoErr err = common::IoErr::None) noexcept;
    void notify_writable(common::IoErr err = common::IoErr::None) noexcept;
    void sync_peer_data_wait() noexcept;
    void unlink_peer_data_wait() noexcept;
    [[nodiscard]] static QuicStream *from_peer_data_wait_link(common::IntrusiveListHook *hook) noexcept;
#if defined(FIBER_ENABLE_QLOG) && FIBER_ENABLE_QLOG
    void sync_recv_state_from_queue() noexcept;
    void transition_qlog_send_state(std::uint8_t next_state) noexcept;
#else
    void sync_recv_state_from_queue() noexcept {}
#endif

    std::uint64_t stream_id_ = kQuicUnassignedStreamId;
    QuicConnection *conn_ = nullptr;
    QuicStreamRecvQueue recv_queue_;
    QuicStreamSendQueue send_queue_;
    std::uint64_t max_stream_data_ = 0;
    std::uint64_t conn_recv_consumed_offset_ = 0;
    std::uint64_t last_stream_data_blocked_limit_ = 0;
    ReadyCallback read_callback_ = nullptr;
    void *read_callback_ctx_ = nullptr;
    ReadyCallback write_callback_ = nullptr;
    void *write_callback_ctx_ = nullptr;
    common::IntrusiveListHook peer_data_wait_link_{};
    SendAbortedCallback send_aborted_callback_ = nullptr;
    void *send_aborted_callback_ctx_ = nullptr;
    void *destroy_owner_ = nullptr;
    DestroyCallback on_destroy_ = nullptr;
    std::uint32_t ref_count_ = 1;
    common::IoErr terminal_error_ = common::IoErr::None;
    bool attached_to_connection_ = false;
    bool local_initiated_ = false;
    QuicStreamEarlyDataMode early_data_mode_ = QuicStreamEarlyDataMode::OneRttOnly;
    bool created_during_early_data_ = false;
    bool closed_ = false;
    bool send_aborted_ = false;
    bool stream_send_pending_ = false;
    bool stream_data_blocked_reported_ = false;
#if defined(FIBER_ENABLE_QLOG) && FIBER_ENABLE_QLOG
    QuicStreamRecvState qlog_recv_state_ = QuicStreamRecvState::Open;
    std::uint8_t qlog_send_state_ = 0;
#endif

    friend class QuicConnection;
    friend class QuicUdpEndpoint;
    friend class QuicStreamTable;
};

} // namespace fiber::quic

#endif // FIBER_QUIC_QUIC_STREAM_H
