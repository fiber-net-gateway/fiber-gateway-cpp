#include "http/Http3ServerConnection.h"
#include <algorithm>
#include <fiber/async/Spawn.h>
#include <fiber/common/Assert.h>
#include <new>
#include <utility>
#include "http/ServerHttp3Request.h"
namespace fiber::http {
namespace {

[[nodiscard]] std::chrono::steady_clock::time_point idle_deadline_after(std::chrono::steady_clock::time_point now,
                                                                        std::chrono::milliseconds timeout) noexcept {
    constexpr auto kMax = std::chrono::steady_clock::time_point::max();
    const auto max_delta = std::chrono::duration_cast<std::chrono::milliseconds>(kMax - now);
    if (timeout >= max_delta) {
        return kMax;
    }
    return now + timeout;
}

} // namespace

Http3ServerConnection::Http3ServerConnection(quic::QuicUdpEndpoint &endpoint,
                                             const quic::QuicConnection::Options &quic_options,
                                             const HttpHandler &handler,
                                             std::shared_ptr<const HttpHandler> handler_owner,
                                             const Http3ServerOptions &options, void *owner, const Ops &ops) noexcept :
    handler_(&handler), handler_owner_(std::move(handler_owner)), options_(options), owner_(owner), ops_(ops),
    quic_(endpoint, make_quic_options(quic_options, this)), local_stream_gate_(quic_),
    control_(quic_, local_stream_gate_, make_settings(options), this, control_ops()) {}
Http3ServerConnection::~Http3ServerConnection() {
    FIBER_ASSERT(live_server_requests_ == 0 && server_request_group_.empty());
    FIBER_ASSERT(start_tasks_.empty() && drain_tasks_.empty());
    FIBER_ASSERT(wait_closed_joiners_.empty());
    FIBER_ASSERT(!idle_timer_.is_in_heap());
    FIBER_ASSERT(idle_deadline_ == std::chrono::steady_clock::time_point{});
}
Http3ServerConnection *Http3ServerConnection::create(quic::QuicUdpEndpoint &endpoint,
                                                     const quic::QuicConnection::Options &quic_options,
                                                     const HttpHandler &handler, const Http3ServerOptions &options,
                                                     void *owner, const Ops &ops) noexcept {
    if (ops.on_closed == nullptr || quic_options.role != quic::QuicConnectionRole::Server) {
        return nullptr;
    }
    return new (std::nothrow) Http3ServerConnection(endpoint, quic_options, handler, {}, options, owner, ops);
}
Http3ServerConnection *Http3ServerConnection::create(quic::QuicUdpEndpoint &endpoint,
                                                     const quic::QuicConnection::Options &quic_options,
                                                     std::shared_ptr<const HttpHandler> handler,
                                                     const Http3ServerOptions &options, void *owner,
                                                     const Ops &ops) noexcept {
    if (!handler || ops.on_closed == nullptr || quic_options.role != quic::QuicConnectionRole::Server) {
        return nullptr;
    }
    const HttpHandler &handler_ref = *handler;
    return new (std::nothrow)
            Http3ServerConnection(endpoint, quic_options, handler_ref, std::move(handler), options, owner, ops);
}
quic::QuicConnection::Options Http3ServerConnection::make_quic_options(const quic::QuicConnection::Options &base,
                                                                       Http3ServerConnection *owner) noexcept {
    auto options = base;
    const std::uint64_t configured_uni =
            base.max_peer_unidirectional_streams != quic::kQuicDefaultMaxUnidirectionalStreams
                    ? base.max_peer_unidirectional_streams
                    : base.transport.initial_max_streams_uni;
    const std::uint64_t peer_uni_limit = normalize_http3_peer_unidirectional_stream_limit(configured_uni);
    options.transport.initial_max_streams_uni = peer_uni_limit;
    options.max_peer_unidirectional_streams = peer_uni_limit;
    options.detach_owner = owner;
    options.on_detached = &on_quic_detached;
    options.owner = owner;
    options.ops = {.create_peer_stream = &create_peer_stream,
                   .on_state_change = &on_quic_state_change,
                   .on_capacity_change = &on_quic_capacity_change};
    return options;
}
Http3Settings Http3ServerConnection::make_settings(const Http3ServerOptions &options) noexcept {
    auto settings = options.settings;
    if (settings.max_field_section_size == 0 && options.max_header_list_size != 0) {
        settings.max_field_section_size = options.max_header_list_size;
    }
    settings.enable_connect_protocol = settings.enable_connect_protocol || options.enable_connect_protocol;
    return settings;
}
const Http3ControlStreams::Ops &Http3ServerConnection::control_ops() noexcept {
    static const Http3ControlStreams::Ops ops{
            .on_control_event =
                    [](void *owner, const Http3ControlStreamEvent &event) noexcept {
                        return static_cast<Http3ServerConnection *>(owner)->on_peer_control_event(event);
                    },
            .on_push_stream = [](void *) noexcept { return Http3ErrorCode::StreamCreationError; },
            .on_error =
                    [](void *owner, Http3ErrorCode error) noexcept {
                        static_cast<Http3ServerConnection *>(owner)->close(error);
                    }};
    return ops;
}
Http3ErrorCode Http3ServerConnection::on_peer_control_event(const Http3ControlStreamEvent &event) noexcept {
    switch (event.type) {
        case Http3ControlStreamEventType::Goaway:
            // A client GOAWAY carries a push ID that MUST NOT increase (RFC 9114 section 5.2).
            if (peer_goaway_received_ && event.id > peer_goaway_push_id_) {
                return Http3ErrorCode::IdError;
            }
            peer_goaway_received_ = true;
            peer_goaway_push_id_ = event.id;
            return Http3ErrorCode::NoError;
        case Http3ControlStreamEventType::MaxPushId:
            // MAX_PUSH_ID MUST NOT be reduced (RFC 9114 section 7.2.7).
            if (peer_max_push_id_received_ && event.id < peer_max_push_id_) {
                return Http3ErrorCode::IdError;
            }
            peer_max_push_id_received_ = true;
            peer_max_push_id_ = event.id;
            return Http3ErrorCode::NoError;
        default:
            return Http3ErrorCode::NoError;
    }
}
quic::QuicPeerStreamResult Http3ServerConnection::create_peer_stream(void *owner, std::uint64_t id,
                                                                     quic::QuicConnection & /*quic*/) noexcept {
    auto &self = *static_cast<Http3ServerConnection *>(owner);
    if (!quic::QuicStream::is_bidirectional_stream_id(id)) {
        return self.control_.create_peer_stream(id);
    }
    if (self.closing()) {
        return quic::QuicPeerStreamResult::reject(static_cast<std::uint64_t>(Http3ErrorCode::RequestRejected));
    }
    ServerHttp3Request *request = self.handler_owner_
                                          ? ServerHttp3Request::create(id, self, self.options_, self.handler_owner_)
                                          : ServerHttp3Request::create(id, self, self.options_, *self.handler_);
    if (request == nullptr) {
        return quic::QuicPeerStreamResult::fail_no_mem();
    }
    self.next_rejected_request_id_ = std::max(self.next_rejected_request_id_, id + 4);
    self.server_request_group_.add();
    ++self.live_server_requests_;
    self.update_idle_timer();
    request->start_read_loop(self.quic_.loop(), self);
    return quic::QuicPeerStreamResult::accept(request->stream());
}
void Http3ServerConnection::on_quic_state_change(void *owner, quic::QuicConnection &quic) noexcept {
    auto &self = *static_cast<Http3ServerConnection *>(owner);
    self.local_stream_gate_.on_state_change();
    if (self.start_on_established_ && self.state_ == Http3ConnectionState::Prepared &&
        quic.state() == quic::QuicConnectionState::Established) {
        self.start_on_established_ = false;
        self.start();
    }
    if (!quic.accepting_new_streams()) {
        self.cancel_idle_timer();
    }
}
void Http3ServerConnection::on_quic_capacity_change(void *owner, quic::QuicConnection & /*unused*/) noexcept {
    static_cast<Http3ServerConnection *>(owner)->local_stream_gate_.on_capacity_change();
}
void Http3ServerConnection::start() noexcept {
    if (state_ != Http3ConnectionState::Prepared) {
        return;
    }
    start_on_established_ = false;
    state_ = Http3ConnectionState::Starting;
    start_tasks_.add();
    async::spawn(quic_.loop(), [this]() { return run_start(); });
    update_idle_timer();
}
void Http3ServerConnection::start_on_established() noexcept {
    if (state_ != Http3ConnectionState::Prepared) {
        return;
    }
    if (quic_.state() == quic::QuicConnectionState::Established) {
        start();
        return;
    }
    start_on_established_ = true;
}
async::DetachedTask Http3ServerConnection::run_start() noexcept {
    auto result = co_await control_.start();
    if (!result && result.error() != common::IoErr::Canceled) {
        close(Http3ErrorCode::InternalError);
    } else if (result && state_ == Http3ConnectionState::Starting) {
        state_ = Http3ConnectionState::Running;
    }
    start_tasks_.done();
}
async::Task<void> Http3ServerConnection::wait_started() noexcept { co_await start_tasks_.join(); }
void Http3ServerConnection::end_server_request() noexcept {
    FIBER_ASSERT(live_server_requests_ != 0);
    --live_server_requests_;
    server_request_group_.done();
    update_idle_timer();
}
void Http3ServerConnection::graceful_shutdown() noexcept {
    if (closing()) {
        return;
    }
    const bool unstarted = state_ == Http3ConnectionState::Prepared;
    start_on_established_ = false;
    state_ = Http3ConnectionState::Draining;
    cancel_idle_timer();
    if (unstarted && live_server_requests_ == 0) {
        close();
        return;
    }
    drain_tasks_.add();
    async::spawn(quic_.loop(), [this]() { return run_graceful_shutdown(); });
}
async::DetachedTask Http3ServerConnection::run_graceful_shutdown() noexcept {
    co_await start_tasks_.join();
    if (state_ == Http3ConnectionState::Draining) {
        if (control_.local_control_stream_available()) {
            if (co_await control_.send_goaway(next_rejected_request_id_)) {
                co_await server_request_group_.join();
            }
        } else if (live_server_requests_ != 0) {
            co_await server_request_group_.join();
        }
        close();
    }
    drain_tasks_.done();
}
void Http3ServerConnection::close(Http3ErrorCode error) noexcept {
    if (state_ == Http3ConnectionState::Closing || state_ == Http3ConnectionState::Closed) {
        return;
    }
    start_on_established_ = false;
    state_ = Http3ConnectionState::Closing;
    close_error_ = error;
    cancel_idle_timer();
    local_stream_gate_.cancel_all(common::IoErr::Canceled);
    control_.stop(error);
    quic_.close_application(static_cast<std::uint64_t>(error));
}
async::Task<void> Http3ServerConnection::join_protocol_tasks() noexcept {
    co_await start_tasks_.join();
    co_await drain_tasks_.join();
    state_ = Http3ConnectionState::Closed;
}
async::Task<void> Http3ServerConnection::wait_closed() noexcept {
    struct JoinerGuard {
        async::LocalWaitGroup *group = nullptr;
        ~JoinerGuard() {
            if (group != nullptr) {
                group->done();
            }
        }
    };
    wait_closed_joiners_.add();
    JoinerGuard guard{&wait_closed_joiners_};
    co_await join_protocol_tasks();
}
void Http3ServerConnection::on_quic_detached(void *owner, quic::QuicConnection &quic) noexcept {
    auto *self = static_cast<Http3ServerConnection *>(owner);
    FIBER_ASSERT(!self->cleanup_started_);
    self->cleanup_started_ = true;
    self->start_on_established_ = false;
    if (self->state_ != Http3ConnectionState::Closing && self->state_ != Http3ConnectionState::Closed) {
        self->state_ = Http3ConnectionState::Closing;
    }
    self->cancel_idle_timer();
    self->local_stream_gate_.cancel_all(common::IoErr::Canceled);
    self->control_.stop(self->close_error_);
    async::spawn(quic.loop(), [self]() -> async::DetachedTask {
        co_await self->join_protocol_tasks();
        co_await self->server_request_group_.join();
        co_await self->wait_closed_joiners_.join();
        self->ops_.on_closed(self->owner_, *self);
        delete self;
    });
}
void Http3ServerConnection::update_idle_timer() noexcept {
    if (cleanup_started_ || options_.idle_connection_timeout.count() <= 0) {
        return;
    }
    // Already on the way out means there is nothing to reclaim; a GOAWAY has
    // been sent in the draining case and shutdown runs on its own schedule.
    if (closing() || !quic_.accepting_new_streams()) {
        cancel_idle_timer();
        return;
    }
    if (active_server_request_count() != 0) {
        // Disarm logically without touching the timer heap so per-request
        // churn avoids remove + re-insert. If the parked heap entry fires while
        // requests are still live, on_idle_timeout() drops it cleanly.
        idle_deadline_ = {};
        return;
    }
    // Refresh the lazy deadline from the moment the active count reaches zero;
    // keep any earlier heap entry in place and let on_idle_timeout() re-arm
    // once if it fires before the extended deadline.
    event::EventLoop &loop = quic_.loop();
    idle_deadline_ = idle_deadline_after(loop.now(), options_.idle_connection_timeout);
    if (!idle_timer_.is_in_heap()) {
        loop.post_at<Http3ServerConnection, &Http3ServerConnection::idle_timer_,
                     &Http3ServerConnection::on_idle_timeout>(idle_deadline_, *this);
    }
}

void Http3ServerConnection::cancel_idle_timer() noexcept {
    idle_deadline_ = {};
    if (idle_timer_.is_in_heap()) {
        quic_.loop().cancel<Http3ServerConnection, &Http3ServerConnection::idle_timer_>(*this);
    }
}

void Http3ServerConnection::on_idle_timeout(Http3ServerConnection *connection) noexcept {
    FIBER_ASSERT(connection != nullptr);
    constexpr std::chrono::steady_clock::time_point kUnset{};
    if (connection->cleanup_started_ || connection->closing() || !connection->quic_.accepting_new_streams() ||
        connection->options_.idle_connection_timeout.count() <= 0 || connection->active_server_request_count() != 0 ||
        connection->idle_deadline_ == kUnset) {
        connection->idle_deadline_ = kUnset;
        return;
    }
    event::EventLoop &loop = connection->quic_.loop();
    if (loop.now() < connection->idle_deadline_) {
        loop.post_at<Http3ServerConnection, &Http3ServerConnection::idle_timer_,
                     &Http3ServerConnection::on_idle_timeout>(connection->idle_deadline_, *connection);
        return;
    }
    connection->idle_deadline_ = kUnset;
    // Retire politely: GOAWAY, then let anything that raced in finish. A request
    // arriving between the timer firing and this running is exactly that race,
    // and graceful_shutdown() waits it out.
    connection->graceful_shutdown();
}


} // namespace fiber::http
