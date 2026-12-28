#include <fiber/http/Http3ControlStreams.h>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <new>
#include <utility>

#include <fiber/async/ReadyAwaiter.h>
#include <fiber/common/Assert.h>
#include <fiber/common/mem/IoBufChain.h>
#include <fiber/http/Http3Codec.h>
#include <fiber/http/Http3ControlStreamDecoder.h>
#if FIBER_ENABLE_QLOG
#include <fiber/quic/QuicQlog.h>
#endif
#include "http/Http3ControlStreamEncoder.h"
#include "http/Http3QpackControlStreamDecoder.h"
#include "quic/QuicTransportCodec.h"

namespace fiber::http {

namespace {

constexpr std::size_t kHttp3ReadChunkSize = 4096;

#if FIBER_ENABLE_QLOG
[[nodiscard]] quic::QuicQlogHttp3Settings to_qlog_settings(const Http3Settings &settings) noexcept {
    return quic::QuicQlogHttp3Settings{
            .qpack_max_table_capacity = settings.qpack_max_table_capacity,
            .qpack_blocked_streams = settings.qpack_blocked_streams,
            .max_field_section_size = settings.max_field_section_size,
            .enable_connect_protocol = settings.enable_connect_protocol,
    };
}
#endif

[[nodiscard]] std::uint64_t error_value(Http3ErrorCode error) noexcept { return static_cast<std::uint64_t>(error); }

[[nodiscard]] bool is_terminal_reader_error(common::IoErr err) noexcept {
    return err == common::IoErr::Canceled || err == common::IoErr::ConnReset || err == common::IoErr::BrokenPipe;
}

} // namespace

class Http3ControlStreams::PeerUniStream final : public PeerUniStreamBase,
                                                 public common::NonCopyable,
                                                 public common::NonMovable {
public:
    explicit PeerUniStream(Http3ControlStreams &owner) noexcept :
        owner_(&owner), stream_(this, &PeerUniStream::destroy_owner) {
        decoder_.varint = Http3VarintParser{};
    }

    ~PeerUniStream() { detach_from_owner(); }

    [[nodiscard]] quic::QuicStream &stream() noexcept { return stream_; }

    void detach_from_owner() noexcept {
        stream_.reset_read_callback();
        if (owner_ != nullptr && link.linked()) {
            owner_->peer_streams_.erase(*this);
        }
        owner_ = nullptr;
        input_.clear();
    }

    static void on_readable(void *ctx, common::IoErr err) noexcept {
        auto *self = static_cast<PeerUniStream *>(ctx);
        quic::QuicStream::Lease pin = self->stream_.lease();
        Http3ControlStreams *owner = self->owner_;
        if (owner == nullptr || owner->stopping_readers_) {
            self->detach_from_owner();
            return;
        }
        if (err != common::IoErr::None) {
            self->handle_read_error(err);
            return;
        }
        self->drain_readable();
    }

private:
    union DecoderStorage {
        Http3VarintParser varint;
        Http3ControlStreamDecoder control;
        Http3QpackEncoderStreamDecoder qpack_encoder;
        Http3QpackDecoderStreamDecoder qpack_decoder;

        DecoderStorage() noexcept : varint() {}
    };

    static void destroy_owner(void *owner, quic::QuicStream & /*unused*/) noexcept {
        delete static_cast<PeerUniStream *>(owner);
    }

    void handle_read_error(common::IoErr err) noexcept {
        Http3ControlStreams *owner = owner_;
        const Http3StreamKind kind = kind_;
        detach_from_owner();
        if (owner == nullptr || owner->stopping_readers_) {
            return;
        }
        switch (kind) {
            case Http3StreamKind::Unclassified:
                if (!is_terminal_reader_error(err)) {
                    owner->fail(Http3ErrorCode::InternalError);
                }
                return;
            case Http3StreamKind::Control:
                owner->fail(is_terminal_reader_error(err) ? Http3ErrorCode::ClosedCriticalStream
                                                          : Http3ErrorCode::FrameError);
                return;
            case Http3StreamKind::QpackEncoder:
                owner->fail(is_terminal_reader_error(err) ? Http3ErrorCode::ClosedCriticalStream
                                                          : Http3ErrorCode::QpackEncoderStreamError);
                return;
            case Http3StreamKind::QpackDecoder:
                owner->fail(is_terminal_reader_error(err) ? Http3ErrorCode::ClosedCriticalStream
                                                          : Http3ErrorCode::QpackDecoderStreamError);
                return;
            default:
                return;
        }
    }

    void drain_readable() noexcept {
        for (;;) {
            auto read = stream_.try_read(kHttp3ReadChunkSize, input_);
            if (!read) {
                if (read.error() == common::IoErr::WouldBlock) {
                    return;
                }
                handle_read_error(read.error());
                return;
            }
            const bool eof = (*read == 0 && input_.complete());
            if (!process_input(eof)) {
                return;
            }
            if (owner_ == nullptr || owner_->stopping_readers_) {
                detach_from_owner();
                return;
            }
            if (eof) {
                return;
            }
        }
    }

    [[nodiscard]] bool process_input(bool eof) noexcept {
        if (kind_ == Http3StreamKind::Unclassified) {
            if (!classify_stream(eof)) {
                return false;
            }
        }
        switch (kind_) {
            case Http3StreamKind::Control:
                return process_control(eof);
            case Http3StreamKind::QpackEncoder:
                return process_qpack_encoder(eof);
            case Http3StreamKind::QpackDecoder:
                return process_qpack_decoder(eof);
            default:
                return false;
        }
    }

    [[nodiscard]] bool classify_stream(bool eof) noexcept {
        Http3ControlStreams *owner = owner_;
        if (owner == nullptr) {
            return false;
        }
        const Http3ParseStatus status = decoder_.varint.parse(input_);
        if (status == Http3ParseStatus::NeedMore) {
            if (eof) {
                // RFC 9114 section 6.2: tolerate unidirectional streams closed
                // prior to the reception of the unidirectional stream header.
                detach_from_owner();
            }
            return false;
        }
        if (status == Http3ParseStatus::Error) {
            detach_from_owner();
            owner->fail(Http3ErrorCode::StreamCreationError);
            return false;
        }

        const std::uint64_t stream_type = decoder_.varint.value();
        if (stream_type == static_cast<std::uint64_t>(Http3StreamType::Push)) {
            const Http3ErrorCode accepted = owner->ops_.on_push_stream(owner->owner_);
            detach_from_owner();
            if (accepted != Http3ErrorCode::NoError) {
                owner->fail(accepted);
            }
            return false;
        }

        auto registered = owner->register_peer_stream_type(stream_type);
        if (!registered) {
            detach_from_owner();
            if (registered.error() != common::IoErr::NotSupported) {
                owner->fail(Http3ErrorCode::StreamCreationError);
            } else {
                (void) stream_.stop_read(error_value(Http3ErrorCode::NoError));
            }
            return false;
        }

        kind_ = *registered;
        switch (kind_) {
            case Http3StreamKind::Control:
                decoder_.control = Http3ControlStreamDecoder{};
                return true;
            case Http3StreamKind::QpackEncoder:
                decoder_.qpack_encoder = Http3QpackEncoderStreamDecoder{};
                return true;
            case Http3StreamKind::QpackDecoder:
                decoder_.qpack_decoder = Http3QpackDecoderStreamDecoder{};
                return true;
            default:
                detach_from_owner();
                return false;
        }
    }

    [[nodiscard]] bool process_control(bool eof) noexcept {
        Http3ControlStreams *owner = owner_;
        if (owner == nullptr) {
            return false;
        }
        for (;;) {
            Http3ControlStreamEvent event;
            const Http3ParseStatus status = decoder_.control.parse(input_, event);
            if (status == Http3ParseStatus::Error) {
                const Http3ErrorCode h3_error = decoder_.control.error().h3_error;
                detach_from_owner();
                owner->fail(h3_error);
                return false;
            }
            if (status == Http3ParseStatus::Done) {
#if FIBER_ENABLE_QLOG
                if (quic::QuicQlogTrace *qlog = owner->quic_.qlog(); qlog != nullptr) {
                    const Http3FrameHeader &hdr = decoder_.control.last_frame_header();
                    (void) qlog->emit_http_frame_parsed(owner->quic_.loop().now(), stream_.stream_id(), hdr.type,
                                                        hdr.length);
                }
#endif
                if (event.type == Http3ControlStreamEventType::Settings) {
                    auto applied = owner->apply_peer_settings(event.settings);
                    if (!applied) {
                        detach_from_owner();
                        owner->fail(Http3ErrorCode::SettingsError);
                        return false;
                    }
                } else {
                    const Http3ErrorCode error = owner->ops_.on_control_event(owner->owner_, event);
                    if (error != Http3ErrorCode::NoError) {
                        detach_from_owner();
                        owner->fail(error);
                        return false;
                    }
                }
                if (owner_ == nullptr || owner->stopping_readers_) {
                    detach_from_owner();
                    return false;
                }
                continue;
            }
            input_.drop_empty_front();
            if (eof) {
                detach_from_owner();
                owner->fail(Http3ErrorCode::ClosedCriticalStream);
                return false;
            }
            return true;
        }
    }

    [[nodiscard]] bool process_qpack_encoder(bool eof) noexcept {
        Http3ControlStreams *owner = owner_;
        if (owner == nullptr) {
            return false;
        }
        const Http3ParseStatus status = decoder_.qpack_encoder.parse(input_);
        if (status == Http3ParseStatus::Error) {
            const Http3ErrorCode h3_error = decoder_.qpack_encoder.error().h3_error;
            detach_from_owner();
            owner->fail(h3_error);
            return false;
        }
        input_.drop_empty_front();
        if (eof) {
            detach_from_owner();
            owner->fail(Http3ErrorCode::ClosedCriticalStream);
            return false;
        }
        return true;
    }

    [[nodiscard]] bool process_qpack_decoder(bool eof) noexcept {
        Http3ControlStreams *owner = owner_;
        if (owner == nullptr) {
            return false;
        }
        for (;;) {
            Http3QpackDecoderStreamEvent event;
            const Http3ParseStatus status = decoder_.qpack_decoder.parse(input_, event);
            if (status == Http3ParseStatus::Error) {
                const Http3ErrorCode h3_error = decoder_.qpack_decoder.error().h3_error;
                detach_from_owner();
                owner->fail(h3_error);
                return false;
            }
            if (status == Http3ParseStatus::Done) {
                continue;
            }
            input_.drop_empty_front();
            if (eof) {
                detach_from_owner();
                owner->fail(Http3ErrorCode::ClosedCriticalStream);
                return false;
            }
            return true;
        }
    }

    Http3ControlStreams *owner_ = nullptr;
    quic::QuicStream stream_;
    mem::IoBufChain input_{};
    DecoderStorage decoder_{};
    Http3StreamKind kind_ = Http3StreamKind::Unclassified;
};

Http3Settings Http3ControlStreams::sanitize_local_settings(Http3Settings settings) noexcept {
    // Only the QPACK static table is implemented: advertising a dynamic table would let the
    // peer encoder reference entries this endpoint can never decode (RFC 9204 section 3.2.3).
    settings.qpack_max_table_capacity = 0;
    settings.qpack_blocked_streams = 0;
    return settings;
}

Http3ControlStreams::Http3ControlStreams(quic::QuicConnection &quic, quic::QuicLocalStreamGate &gate,
                                         Http3Settings settings, void *owner, const Ops &ops) noexcept :
    quic_(quic), local_stream_gate_(gate), local_settings_(sanitize_local_settings(settings)), owner_(owner),
    ops_(ops) {
    FIBER_ASSERT(owner_ != nullptr && ops_.on_control_event != nullptr && ops_.on_push_stream != nullptr &&
                 ops_.on_error != nullptr);
}

Http3ControlStreams::~Http3ControlStreams() { FIBER_ASSERT(peer_streams_.empty()); }

quic::QuicStream::Lease Http3ControlStreams::create_stream() noexcept {
    auto *stream = new (std::nothrow) quic::QuicStream(nullptr, &Http3ControlStreams::destroy_stream);
    return quic::QuicStream::Lease::adopt(stream);
}

quic::QuicPeerStreamResult Http3ControlStreams::create_peer_stream(std::uint64_t stream_id) noexcept {
    FIBER_ASSERT(quic::QuicStream::is_unidirectional_stream_id(stream_id));
    (void) stream_id;
    if (stopping_readers_) {
        return quic::QuicPeerStreamResult::reject(error_value(Http3ErrorCode::RequestCancelled));
    }
    auto *peer = new (std::nothrow) PeerUniStream(*this);
    if (peer == nullptr) {
        return quic::QuicPeerStreamResult::fail_no_mem();
    }
    quic::QuicStream::Lease lease = quic::QuicStream::Lease::adopt(&peer->stream());
    const common::IoErr registered = peer->stream().set_read_callback(&PeerUniStream::on_readable, peer);
    FIBER_ASSERT(registered == common::IoErr::None);
    (void) registered;
    peer_streams_.push_back(*peer);
    return quic::QuicPeerStreamResult::accept(std::move(lease));
}

async::Task<common::IoResult<void>> Http3ControlStreams::start() noexcept {
    // A closing transport reports Canceled without an H3 close so the owners can
    // let the QUIC teardown path drive the cleanup, matching the shared
    // connection start behavior this component replaced.
    if (stopping_readers_ || quic_.closing()) {
        co_return std::unexpected(common::IoErr::Canceled);
    }
    FIBER_ASSERT(!local_control_stream_);
    auto preface = encode_http3_control_stream_preface(local_settings_);
    if (!preface) {
        co_return std::unexpected(preface.error());
    }

    quic::QuicStream::Lease control_stream = create_stream();
    if (!control_stream) {
        fail(Http3ErrorCode::InternalError);
        co_return std::unexpected(common::IoErr::NoMem);
    }

    auto attached = co_await local_stream_gate_.attach(std::move(control_stream), quic::QuicStreamType::Unidirectional);
    if (!attached) {
        fail(Http3ErrorCode::StreamCreationError);
        co_return std::unexpected(attached.error());
    }
    if (stopping_readers_) {
        co_return std::unexpected(common::IoErr::Canceled);
    }

    // Hold a local lease across co_await writes so a concurrent stop() can
    // clear local_control_stream_ without destroying the stream under the write.
    quic::QuicStream::Lease local_stream = (*attached)->lease();
    local_control_stream_ = local_stream->lease();
    mem::IoBufChain control_preface = std::move(*preface);
    while (!control_preface.empty()) {
        auto written = local_stream->try_write(control_preface);
        if (!written) {
            if (written.error() == common::IoErr::WouldBlock) {
                auto ready = co_await async::WritableAwaiter<quic::QuicStream>(*local_stream);
                if (!ready) {
                    local_control_stream_.reset();
                    fail(Http3ErrorCode::ClosedCriticalStream);
                    co_return std::unexpected(ready.error());
                }
                continue;
            }
            local_control_stream_.reset();
            fail(Http3ErrorCode::ClosedCriticalStream);
            co_return std::unexpected(written.error());
        }
        if (*written == 0 && !control_preface.empty()) {
            local_control_stream_.reset();
            fail(Http3ErrorCode::ClosedCriticalStream);
            co_return std::unexpected(common::IoErr::WouldBlock);
        }
    }
#if FIBER_ENABLE_QLOG
    if (quic::QuicQlogTrace *qlog = quic_.qlog(); qlog != nullptr) {
        const auto now = quic_.loop().now();
        (void) qlog->emit_http_parameters_set(now, true, to_qlog_settings(local_settings_));
        (void) qlog->emit_http_frame_created(now, local_stream->stream_id(),
                                             static_cast<std::uint64_t>(Http3FrameType::Settings),
                                             http3_settings_payload_len(local_settings_));
    }
#endif

    co_return common::IoResult<void>{};
}

common::IoResult<void> Http3ControlStreams::apply_peer_settings(const Http3Settings &settings) noexcept {
    if (stopping_readers_) {
        return std::unexpected(common::IoErr::Canceled);
    }
    if (peer_settings_received_) {
        return std::unexpected(common::IoErr::Already);
    }
    peer_settings_ = settings;
    peer_settings_received_ = true;
#if FIBER_ENABLE_QLOG
    if (quic::QuicQlogTrace *qlog = quic_.qlog(); qlog != nullptr) {
        (void) qlog->emit_http_parameters_set(quic_.loop().now(), false, to_qlog_settings(settings));
    }
#endif
    return {};
}

common::IoResult<Http3StreamKind> Http3ControlStreams::register_peer_stream_type(std::uint64_t stream_type) noexcept {
    switch (static_cast<Http3StreamType>(stream_type)) {
        case Http3StreamType::Control:
            if (peer_control_seen_) {
                return std::unexpected(common::IoErr::Already);
            }
            peer_control_seen_ = true;
            return Http3StreamKind::Control;
        case Http3StreamType::QpackEncoder:
            if (peer_qpack_encoder_stream_seen_) {
                return std::unexpected(common::IoErr::Already);
            }
            peer_qpack_encoder_stream_seen_ = true;
            return Http3StreamKind::QpackEncoder;
        case Http3StreamType::QpackDecoder:
            if (peer_qpack_decoder_stream_seen_) {
                return std::unexpected(common::IoErr::Already);
            }
            peer_qpack_decoder_stream_seen_ = true;
            return Http3StreamKind::QpackDecoder;
        default:
            return std::unexpected(common::IoErr::NotSupported);
    }
}

void Http3ControlStreams::stop(Http3ErrorCode error) noexcept {
    stopping_readers_ = true;
    local_control_stream_.reset();
    PeerUniStreamBase *node = peer_streams_.front();
    while (node != nullptr) {
        PeerUniStreamBase *next = peer_streams_.next_of(*node);
        auto *peer = static_cast<PeerUniStream *>(node);
        quic::QuicStream::Lease pin = peer->stream().lease();
        peer->detach_from_owner();
        (void) peer->stream().stop_read(error_value(error));
        node = next;
    }
}

void Http3ControlStreams::fail(Http3ErrorCode error) noexcept {
    if (!stopping_readers_) {
        ops_.on_error(owner_, error);
    }
}

async::Task<common::IoResult<void>> Http3ControlStreams::send_goaway(std::uint64_t id) noexcept {
    if (stopping_readers_ || !local_control_stream_) {
        co_return std::unexpected(common::IoErr::Canceled);
    }
    quic::QuicStream::Lease stream = local_control_stream_->lease();
    auto frame = encode_http3_goaway_frame(id);
    if (!frame) {
        fail(Http3ErrorCode::InternalError);
        co_return std::unexpected(frame.error());
    }
    while (!frame->empty()) {
        auto written = stream->try_write(*frame);
        if (!written) {
            if (written.error() == common::IoErr::WouldBlock) {
                auto ready = co_await async::WritableAwaiter<quic::QuicStream>(*stream);
                if (!ready) {
                    local_control_stream_.reset();
                    fail(Http3ErrorCode::ClosedCriticalStream);
                    co_return std::unexpected(ready.error());
                }
                continue;
            }
            local_control_stream_.reset();
            fail(Http3ErrorCode::ClosedCriticalStream);
            co_return std::unexpected(written.error());
        }
        if (*written == 0 && !frame->empty()) {
            local_control_stream_.reset();
            fail(Http3ErrorCode::ClosedCriticalStream);
            co_return std::unexpected(common::IoErr::WouldBlock);
        }
    }
#if FIBER_ENABLE_QLOG
    if (quic::QuicQlogTrace *qlog = quic_.qlog(); qlog != nullptr) {
        (void) qlog->emit_http_frame_created(quic_.loop().now(), stream->stream_id(),
                                             static_cast<std::uint64_t>(Http3FrameType::Goaway),
                                             quic::quic_varint_len(id));
    }
#endif
    co_return common::IoResult<void>{};
}

void Http3ControlStreams::destroy_stream(void * /*unused*/, quic::QuicStream &stream) noexcept { delete &stream; }

} // namespace fiber::http
