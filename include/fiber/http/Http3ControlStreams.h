#ifndef FIBER_HTTP_HTTP3_CONTROL_STREAMS_H
#define FIBER_HTTP_HTTP3_CONTROL_STREAMS_H

#include <cstddef>
#include <cstdint>

#include <fiber/async/Task.h>
#include <fiber/common/IntrusiveList.h>
#include <fiber/common/IoError.h>
#include <fiber/common/NonCopyable.h>
#include <fiber/common/NonMovable.h>
#include <fiber/quic/QuicConnection.h>
#include <fiber/quic/QuicLocalStreamGate.h>
#include "Http3ControlStreamDecoder.h"

namespace fiber::http {

// Protocol streams only. The owner controls admission, requests and shutdown.
class Http3ControlStreams : public common::NonCopyable, public common::NonMovable {
public:
    struct Ops {
        Http3ErrorCode (*on_control_event)(void *, const Http3ControlStreamEvent &) noexcept;
        Http3ErrorCode (*on_push_stream)(void *) noexcept;
        void (*on_error)(void *, Http3ErrorCode) noexcept;
    };

    // QPACK dynamic table settings are forced to zero (static table only).
    Http3ControlStreams(quic::QuicConnection &quic, quic::QuicLocalStreamGate &gate, Http3Settings settings,
                        void *owner, const Ops &ops) noexcept;
    ~Http3ControlStreams();

    static quic::QuicStream::Lease create_stream() noexcept;
    [[nodiscard]] quic::QuicPeerStreamResult create_peer_stream(std::uint64_t stream_id) noexcept;
    async::Task<common::IoResult<void>> start() noexcept;
    async::Task<common::IoResult<void>> send_goaway(std::uint64_t id) noexcept;
    void stop(Http3ErrorCode error) noexcept;
    common::IoResult<void> apply_peer_settings(const Http3Settings &settings) noexcept;

    [[nodiscard]] const Http3Settings &local_settings() const noexcept { return local_settings_; }
    [[nodiscard]] const Http3Settings &peer_settings() const noexcept { return peer_settings_; }
    [[nodiscard]] bool peer_settings_received() const noexcept { return peer_settings_received_; }
    [[nodiscard]] bool local_control_stream_available() const noexcept {
        return static_cast<bool>(local_control_stream_);
    }
    [[nodiscard]] bool peer_control_stream_seen() const noexcept { return peer_control_seen_; }
    [[nodiscard]] bool peer_qpack_encoder_stream_seen() const noexcept { return peer_qpack_encoder_stream_seen_; }
    [[nodiscard]] bool peer_qpack_decoder_stream_seen() const noexcept { return peer_qpack_decoder_stream_seen_; }

private:
    struct PeerUniStreamBase {
        common::IntrusiveListHook link{};
    };
    class PeerUniStream;

    using PeerUniStreamList = common::IntrusiveList<PeerUniStreamBase, offsetof(PeerUniStreamBase, link)>;

    static void destroy_stream(void * /*unused*/, quic::QuicStream &stream) noexcept;
    static Http3Settings sanitize_local_settings(Http3Settings settings) noexcept;
    common::IoResult<Http3StreamKind> register_peer_stream_type(std::uint64_t type) noexcept;
    void fail(Http3ErrorCode error) noexcept;

    quic::QuicConnection &quic_;
    quic::QuicLocalStreamGate &local_stream_gate_;
    const Http3Settings local_settings_;
    void *owner_;
    Ops ops_;
    Http3Settings peer_settings_{};
    quic::QuicStream::Lease local_control_stream_{};
    PeerUniStreamList peer_streams_{};
    bool peer_settings_received_ = false;
    bool peer_control_seen_ = false;
    bool peer_qpack_encoder_stream_seen_ = false;
    bool peer_qpack_decoder_stream_seen_ = false;
    bool stopping_readers_ = false;
};

} // namespace fiber::http

#endif // FIBER_HTTP_HTTP3_CONTROL_STREAMS_H
