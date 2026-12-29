#include <fiber/http/Http3ControlStreams.h>

#include <chrono>
#include <coroutine>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <new>
#include <utility>

#include <fiber/async/ReadyAwaiter.h>
#include <fiber/async/WaitAwaiter.h>
#include <fiber/common/Assert.h>
#include <fiber/common/mem/IoBufChain.h>
#include <fiber/http/Http3Codec.h>
#include <fiber/http/Http3ControlStreamDecoder.h>
#include <fiber/http/Http3QpackControlStreamDecoder.h>
#if FIBER_ENABLE_QLOG
#include <fiber/quic/QuicQlog.h>
#endif
#include "http/Http3ControlStreamEncoder.h"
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

Http3ControlStreams::PeerUniStream::PeerUniStream(Http3ControlStreams &owner) noexcept :
    owner_(&owner), stream_(this, &PeerUniStream::on_detached) {}

Http3ControlStreams::PeerUniStream::~PeerUniStream() { detach_from_owner(); }

void Http3ControlStreams::PeerUniStream::activate(Http3ControlStreams &owner) noexcept {
    FIBER_ASSERT(owner_ == nullptr);
    FIBER_ASSERT(!link.linked());
    FIBER_ASSERT(!stream_.attached_to_connection());
    FIBER_ASSERT(stream_.detach_callback() == nullptr);
    owner_ = &owner;
}

void Http3ControlStreams::PeerUniStream::detach_from_owner() noexcept {
    stream_.reset_read_callback();
    if (owner_ != nullptr && link.linked()) {
        owner_->peer_streams_.erase(*this);
    }
    owner_ = nullptr;
    input_.clear();
}

void Http3ControlStreams::PeerUniStream::on_readable(void *ctx, common::IoErr err) noexcept {
    auto *self = static_cast<PeerUniStream *>(ctx);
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

void Http3ControlStreams::PeerUniStream::on_detached(void *owner, quic::QuicStream & /*unused*/) noexcept {
    delete static_cast<PeerUniStream *>(owner);
}

void Http3ControlStreams::PeerUniStream::handle_read_error(common::IoErr err) noexcept {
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

void Http3ControlStreams::PeerUniStream::drain_readable() noexcept {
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

bool Http3ControlStreams::PeerUniStream::process_input(bool eof) noexcept {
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

bool Http3ControlStreams::PeerUniStream::classify_stream(bool eof) noexcept {
    Http3ControlStreams *owner = owner_;
    if (owner == nullptr) {
        return false;
    }
    const Http3ParseStatus status = stream_type_parser_.parse(input_);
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

    const std::uint64_t stream_type = stream_type_parser_.value();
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
            owner->control_decoder_.reset();
            return true;
        case Http3StreamKind::QpackEncoder:
            owner->qpack_encoder_decoder_.reset();
            return true;
        case Http3StreamKind::QpackDecoder:
            owner->qpack_decoder_decoder_.reset();
            return true;
        default:
            detach_from_owner();
            return false;
    }
}

bool Http3ControlStreams::PeerUniStream::process_control(bool eof) noexcept {
    Http3ControlStreams *owner = owner_;
    if (owner == nullptr) {
        return false;
    }
    for (;;) {
        Http3ControlStreamEvent event;
        const Http3ParseStatus status = owner->control_decoder_.parse(input_, event);
        if (status == Http3ParseStatus::Error) {
            const Http3ErrorCode h3_error = owner->control_decoder_.error().h3_error;
            detach_from_owner();
            owner->fail(h3_error);
            return false;
        }
        if (status == Http3ParseStatus::Done) {
#if FIBER_ENABLE_QLOG
            if (quic::QuicQlogTrace *qlog = owner->quic_.qlog(); qlog != nullptr) {
                const Http3FrameHeader &hdr = owner->control_decoder_.last_frame_header();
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

bool Http3ControlStreams::PeerUniStream::process_qpack_encoder(bool eof) noexcept {
    Http3ControlStreams *owner = owner_;
    if (owner == nullptr) {
        return false;
    }
    const Http3ParseStatus status = owner->qpack_encoder_decoder_.parse(input_);
    if (status == Http3ParseStatus::Error) {
        const Http3ErrorCode h3_error = owner->qpack_encoder_decoder_.error().h3_error;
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

bool Http3ControlStreams::PeerUniStream::process_qpack_decoder(bool eof) noexcept {
    Http3ControlStreams *owner = owner_;
    if (owner == nullptr) {
        return false;
    }
    for (;;) {
        Http3QpackDecoderStreamEvent event;
        const Http3ParseStatus status = owner->qpack_decoder_decoder_.parse(input_, event);
        if (status == Http3ParseStatus::Error) {
            const Http3ErrorCode h3_error = owner->qpack_decoder_decoder_.error().h3_error;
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

class Http3ControlStreams::StartWaiter final : public async::WaitAwaiter {
public:
    explicit StartWaiter(Http3ControlStreams &owner) noexcept :
        WaitAwaiter(std::chrono::steady_clock::time_point::max(), &StartWaiter::detach_from_owner), owner_(owner) {
        FIBER_ASSERT(owner_.start_waiter_ == nullptr);
        owner_.start_waiter_ = this;
        linked_ = true;
        begin_wait({}, owner_.quic_.loop());
    }

    ~StartWaiter() { detach(); }

    [[nodiscard]] bool await_ready() const noexcept { return result() != common::IoErr::None || signaled_; }

    bool await_suspend(std::coroutine_handle<> handle) noexcept {
        begin_wait(handle, *loop());
        return true;
    }

    [[nodiscard]] common::IoErr await_resume() noexcept { return result(); }

    void retry_blocked() noexcept { signaled_ = false; }

    void signal_available() noexcept {
        if (signaled_ || result() != common::IoErr::None) {
            return;
        }
        signaled_ = true;
        post_resume();
    }

private:
    static void detach_from_owner(async::WaitAwaiter &base) noexcept {
        auto &self = static_cast<StartWaiter &>(base);
        if (self.linked_) {
            FIBER_ASSERT(self.owner_.start_waiter_ == &self);
            self.owner_.start_waiter_ = nullptr;
            self.linked_ = false;
        }
    }

    Http3ControlStreams &owner_;
    bool linked_ = false;
    bool signaled_ = false;
};

Http3ControlStreams::Http3ControlStreams(quic::QuicConnection &quic, Http3Settings settings, void *owner,
                                         const Ops &ops) noexcept :
    quic_(quic), owner_(owner), ops_(ops), local_max_field_section_size_(settings.max_field_section_size),
    local_enable_connect_protocol_(settings.enable_connect_protocol) {
    FIBER_ASSERT(owner_ != nullptr && ops_.on_control_event != nullptr && ops_.on_push_stream != nullptr &&
                 ops_.on_error != nullptr);
}

Http3ControlStreams::~Http3ControlStreams() {
    FIBER_ASSERT(start_waiter_ == nullptr);
    FIBER_ASSERT(peer_streams_.empty());
    FIBER_ASSERT(local_control_stream_.detached());
    FIBER_ASSERT(inline_peer_stream_.stream().detached());
}

void Http3ControlStreams::handle_start_waiter_change() noexcept {
    StartWaiter *waiter = start_waiter_;
    if (waiter == nullptr) {
        return;
    }
    const common::IoErr status = quic_.local_stream_attach_status(quic::QuicStreamType::Unidirectional);
    if (status == common::IoErr::None) {
        waiter->signal_available();
    } else if (status != common::IoErr::Busy) {
        waiter->complete(status);
    }
}

async::Task<common::IoResult<void>> Http3ControlStreams::wait_local_control_stream_attach() noexcept {
    if (stopping_readers_) {
        co_return std::unexpected(common::IoErr::Canceled);
    }
    StartWaiter waiter(*this);
    for (;;) {
        const common::IoErr wait_result = co_await waiter;
        if (wait_result != common::IoErr::None) {
            co_return std::unexpected(wait_result);
        }
        if (stopping_readers_) {
            co_return std::unexpected(common::IoErr::Canceled);
        }
        auto attached = quic_.try_attach_local_stream(local_control_stream_, quic::QuicStreamType::Unidirectional);
        if (attached) {
            FIBER_ASSERT(*attached == &local_control_stream_);
            co_return common::IoResult<void>{};
        }
        if (attached.error() != common::IoErr::Busy) {
            co_return std::unexpected(attached.error());
        }
        waiter.retry_blocked();
    }
}

quic::QuicPeerStreamResult Http3ControlStreams::create_peer_stream(std::uint64_t stream_id) noexcept {
    FIBER_ASSERT(quic::QuicStream::is_unidirectional_stream_id(stream_id));
    (void) stream_id;
    if (stopping_readers_) {
        return quic::QuicPeerStreamResult::reject(error_value(Http3ErrorCode::RequestCancelled));
    }
    PeerUniStream *peer = nullptr;
    if (!inline_peer_stream_used_) {
        inline_peer_stream_used_ = true;
        inline_peer_stream_.activate(*this);
        peer = &inline_peer_stream_;
    } else {
        peer = new (std::nothrow) PeerUniStream(*this);
        if (peer == nullptr) {
            return quic::QuicPeerStreamResult::fail_no_mem();
        }
    }
    const common::IoErr registered = peer->stream().set_read_callback(&PeerUniStream::on_readable, peer);
    FIBER_ASSERT(registered == common::IoErr::None);
    (void) registered;
    peer_streams_.push_back(*peer);
    return quic::QuicPeerStreamResult::accept(peer->stream());
}

async::Task<common::IoResult<void>> Http3ControlStreams::start() noexcept {
    // A closing transport reports Canceled without an H3 close so the owners can
    // let the QUIC teardown path drive the cleanup, matching the shared
    // connection start behavior this component replaced.
    if (stopping_readers_ || quic_.closing()) {
        co_return std::unexpected(common::IoErr::Canceled);
    }
    FIBER_ASSERT(!local_control_stream_active_);
    FIBER_ASSERT(!local_control_stream_.attached_to_connection() && !local_control_stream_.stream_id_assigned());
    auto preface = encode_http3_control_stream_preface(local_settings());
    if (!preface) {
        co_return std::unexpected(preface.error());
    }

    auto attached = quic_.try_attach_local_stream(local_control_stream_, quic::QuicStreamType::Unidirectional);
    if (!attached) {
        if (attached.error() != common::IoErr::Busy) {
            fail(Http3ErrorCode::StreamCreationError);
            co_return std::unexpected(attached.error());
        }
        auto waited = co_await wait_local_control_stream_attach();
        if (!waited) {
            fail(Http3ErrorCode::StreamCreationError);
            co_return std::unexpected(waited.error());
        }
    } else {
        FIBER_ASSERT(*attached == &local_control_stream_);
    }
    if (stopping_readers_) {
        co_return std::unexpected(common::IoErr::Canceled);
    }

    local_control_stream_active_ = true;
    mem::IoBufChain control_preface = std::move(*preface);
    while (!control_preface.empty()) {
        auto written = local_control_stream_.try_write(control_preface);
        if (!written) {
            if (written.error() == common::IoErr::WouldBlock) {
                auto ready = co_await async::WritableAwaiter<quic::QuicStream>(local_control_stream_);
                if (!ready) {
                    local_control_stream_active_ = false;
                    fail(Http3ErrorCode::ClosedCriticalStream);
                    co_return std::unexpected(ready.error());
                }
                if (stopping_readers_) {
                    co_return std::unexpected(common::IoErr::Canceled);
                }
                continue;
            }
            local_control_stream_active_ = false;
            fail(Http3ErrorCode::ClosedCriticalStream);
            co_return std::unexpected(written.error());
        }
        if (*written == 0 && !control_preface.empty()) {
            local_control_stream_active_ = false;
            fail(Http3ErrorCode::ClosedCriticalStream);
            co_return std::unexpected(common::IoErr::WouldBlock);
        }
    }
#if FIBER_ENABLE_QLOG
    if (quic::QuicQlogTrace *qlog = quic_.qlog(); qlog != nullptr) {
        const auto now = quic_.loop().now();
        const Http3Settings settings = local_settings();
        (void) qlog->emit_http_parameters_set(now, true, to_qlog_settings(settings));
        (void) qlog->emit_http_frame_created(now, local_control_stream_.stream_id(),
                                             static_cast<std::uint64_t>(Http3FrameType::Settings),
                                             http3_settings_payload_len(settings));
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
    local_control_stream_active_ = false;
    if (StartWaiter *waiter = start_waiter_; waiter != nullptr) {
        waiter->complete(common::IoErr::Canceled);
    }
    PeerUniStreamBase *node = peer_streams_.front();
    while (node != nullptr) {
        PeerUniStreamBase *next = peer_streams_.next_of(*node);
        auto *peer = static_cast<PeerUniStream *>(node);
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
    if (stopping_readers_ || !local_control_stream_active_) {
        co_return std::unexpected(common::IoErr::Canceled);
    }
    auto frame = encode_http3_goaway_frame(id);
    if (!frame) {
        fail(Http3ErrorCode::InternalError);
        co_return std::unexpected(frame.error());
    }
    while (!frame->empty()) {
        auto written = local_control_stream_.try_write(*frame);
        if (!written) {
            if (written.error() == common::IoErr::WouldBlock) {
                auto ready = co_await async::WritableAwaiter<quic::QuicStream>(local_control_stream_);
                if (!ready) {
                    local_control_stream_active_ = false;
                    fail(Http3ErrorCode::ClosedCriticalStream);
                    co_return std::unexpected(ready.error());
                }
                if (stopping_readers_) {
                    co_return std::unexpected(common::IoErr::Canceled);
                }
                continue;
            }
            local_control_stream_active_ = false;
            fail(Http3ErrorCode::ClosedCriticalStream);
            co_return std::unexpected(written.error());
        }
        if (*written == 0 && !frame->empty()) {
            local_control_stream_active_ = false;
            fail(Http3ErrorCode::ClosedCriticalStream);
            co_return std::unexpected(common::IoErr::WouldBlock);
        }
    }
#if FIBER_ENABLE_QLOG
    if (quic::QuicQlogTrace *qlog = quic_.qlog(); qlog != nullptr) {
        (void) qlog->emit_http_frame_created(quic_.loop().now(), local_control_stream_.stream_id(),
                                             static_cast<std::uint64_t>(Http3FrameType::Goaway),
                                             quic::quic_varint_len(id));
    }
#endif
    co_return common::IoResult<void>{};
}

} // namespace fiber::http
