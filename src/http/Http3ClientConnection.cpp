#include <fiber/http/Http3ClientConnection.h>

#include <algorithm>
#include <cstring>
#include <limits>
#include <new>
#include <string_view>
#include <utility>

#include <fiber/async/Timeout.h>
#include <fiber/common/Assert.h>
#include <fiber/http/ClientHttp3Exchange.h>
#include <fiber/http/Http3Client.h>

namespace fiber::http {

namespace {

constexpr std::string_view kHttp3Alpn = "h3";

std::uint32_t effective_qpack_string_limit(std::size_t max_header_field_size) noexcept {
    if (max_header_field_size == 0) {
        return std::numeric_limits<std::uint32_t>::max();
    }
    return static_cast<std::uint32_t>(
            std::min<std::size_t>(max_header_field_size, std::numeric_limits<std::uint32_t>::max()));
}

} // namespace

Http3ClientConnection::Http3ClientConnection(Http3Client &client, const Http3ClientConnectOptions &options) noexcept :
    client_(client), remote_addr_(options.remote_addr), handshake_timeout_(options.handshake_timeout),
    keylog_(options.keylog), keylog_ctx_(options.keylog_ctx), allow_insecure_(options.allow_insecure),
    quic_(client.endpoint(), own_quic_options(make_quic_options(client, options, identity_error_), this)),
    local_stream_gate_(quic_), control_(quic_, client.options().local_settings, this, control_ops()) {
    if (!init_names(options.server_name, options.verify_name)) {
        init_error_ = common::IoErr::NoMem;
    }
}

Http3ClientConnection::Http3ClientConnection(Http3Client &client, const quic::QuicConnection::Options &quic_options,
                                             const Http3ClientConnectOptions &options) noexcept :
    client_(client), remote_addr_(options.remote_addr), handshake_timeout_(options.handshake_timeout),
    keylog_(options.keylog), keylog_ctx_(options.keylog_ctx), allow_insecure_(options.allow_insecure),
    quic_(client.endpoint(), own_quic_options(quic_options, this)), local_stream_gate_(quic_),
    control_(quic_, client.options().local_settings, this, control_ops()) {
    if (!init_names(options.server_name, options.verify_name)) {
        init_error_ = common::IoErr::NoMem;
    }
}

const Http3Settings &Http3ClientConnection::local_settings() const noexcept { return client_.options().local_settings; }

std::size_t Http3ClientConnection::max_header_field_size() const noexcept {
    return client_.options().max_header_field_size;
}

std::size_t Http3ClientConnection::max_header_list_size() const noexcept {
    return client_.options().max_header_list_size;
}

std::uint32_t Http3ClientConnection::max_qpack_string_size() const noexcept {
    return effective_qpack_string_limit(client_.options().max_header_field_size);
}

bool Http3ClientConnection::init_names(std::string_view server_name, std::string_view verify_name) noexcept {
    if (server_name.empty() && verify_name.empty()) {
        return true;
    }
    if (server_name.size() > std::numeric_limits<std::uint32_t>::max() ||
        verify_name.size() > std::numeric_limits<std::uint32_t>::max() ||
        server_name.size() > std::numeric_limits<std::size_t>::max() - verify_name.size()) {
        return false;
    }
    const std::size_t total = server_name.size() + verify_name.size();
    auto *storage = new (std::nothrow) char[total];
    if (storage == nullptr) {
        return false;
    }
    if (!server_name.empty()) {
        std::memcpy(storage, server_name.data(), server_name.size());
    }
    if (!verify_name.empty()) {
        std::memcpy(storage + server_name.size(), verify_name.data(), verify_name.size());
    }
    name_storage_.reset(storage);
    server_name_len_ = static_cast<std::uint32_t>(server_name.size());
    verify_name_len_ = static_cast<std::uint32_t>(verify_name.size());
    return true;
}

Http3ClientConnection::~Http3ClientConnection() {
    FIBER_ASSERT(!quic_.attached_to_endpoint());
    FIBER_ASSERT(client_requests_.empty() && client_request_group_.empty());
    FIBER_ASSERT(start_tasks_.empty() && drain_tasks_.empty());
}

quic::QuicConnection::Options Http3ClientConnection::make_quic_options(Http3Client &client,
                                                                       const Http3ClientConnectOptions &options,
                                                                       common::IoErr &identity_error) noexcept {
    quic::QuicConnection::Options quic_options{};
    quic_options.role = quic::QuicConnectionRole::Client;
    quic_options.version = options.quic_version;
    quic_options.version_preference = options.quic_version_preference;
    quic_options.version_preference_count = options.quic_version_preference_count;
    quic_options.version_negotiation_reacted = options.quic_version_negotiation_reacted;
    quic_options.remote_addr = options.remote_addr;
    quic_options.transport = options.transport;
    quic_options.transport.initial_max_streams_bidi = 0;
    const std::uint64_t peer_uni_limit =
            normalize_http3_peer_unidirectional_stream_limit(quic_options.transport.initial_max_streams_uni);
    quic_options.transport.initial_max_streams_uni = peer_uni_limit;
    quic_options.keepalive_interval = options.keepalive_interval;
    quic_options.recv_flow = options.recv_flow;
    quic_options.max_peer_bidirectional_streams = 0;
    quic_options.max_peer_unidirectional_streams = peer_uni_limit;
    // A client opens no local stream until the peer's transport parameters
    // arrive; HTTP/3 does not attempt 0-RTT, so nothing seeds these earlier.
    quic_options.max_local_bidirectional_streams = 0;
    quic_options.max_local_unidirectional_streams = 0;

    quic::QuicUdpEndpoint &endpoint = client.endpoint();
    FIBER_ASSERT(endpoint.loop().in_loop());
    if (!endpoint.valid()) {
        identity_error = common::IoErr::Invalid;
        return quic_options;
    }
    quic_options.local_addr = endpoint.local_addr();
    auto identity = endpoint.allocate_client_identity();
    if (!identity) {
        identity_error = identity.error();
        return quic_options;
    }
    quic_options.original_destination_connection_id = identity->original_destination_connection_id;
    quic_options.initial_destination_connection_id = identity->original_destination_connection_id;
    quic_options.remote_connection_id = identity->original_destination_connection_id;
    quic_options.local_connection_id = identity->local_connection_id;
    return quic_options;
}

quic::QuicConnection::Options Http3ClientConnection::own_quic_options(const quic::QuicConnection::Options &base,
                                                                      Http3ClientConnection *owner) noexcept {
    auto options = base;
    // Caller-owned storage: no detach callback, the endpoint counts the
    // connection only while attached.
    options.detach_owner = nullptr;
    options.on_detached = nullptr;
    options.owner = owner;
    options.ops = {.create_peer_stream = &create_peer_stream,
                   .on_state_change = &on_quic_state_change,
                   .on_capacity_change = &on_quic_capacity_change,
                   .on_new_tls_session = &on_new_tls_session,
                   .on_new_token = &on_new_token};
    return options;
}

quic::QuicPeerStreamResult Http3ClientConnection::create_peer_stream(void *owner, std::uint64_t stream_id,
                                                                     quic::QuicConnection & /*quic*/) noexcept {
    auto &self = *static_cast<Http3ClientConnection *>(owner);
    if (quic::QuicStream::is_bidirectional_stream_id(stream_id)) {
        self.close(Http3ErrorCode::StreamCreationError);
        return quic::QuicPeerStreamResult::reject(static_cast<std::uint64_t>(Http3ErrorCode::StreamCreationError));
    }
    return self.control_.create_peer_stream(stream_id);
}

void Http3ClientConnection::on_quic_state_change(void *owner, quic::QuicConnection &quic) noexcept {
    auto &self = *static_cast<Http3ClientConnection *>(owner);
    self.local_stream_gate_.on_state_change();
    self.control_.on_local_stream_change();
    if (quic.closing() && self.state_ != Http3ConnectionState::Closing && self.state_ != Http3ConnectionState::Closed) {
        const auto &info = quic.close_info();
        Http3ErrorCode error =
                self.state_ == Http3ConnectionState::Draining ? self.close_error_ : Http3ErrorCode::NoError;
        if (info.frame_kind == quic::QuicCloseFrameKind::Application) {
            error = static_cast<Http3ErrorCode>(info.error_code);
        }
        (void) self.enter_closing_state(error);
    }
}

void Http3ClientConnection::on_quic_capacity_change(void *owner, quic::QuicConnection & /*unused*/) noexcept {
    auto &self = *static_cast<Http3ClientConnection *>(owner);
    self.local_stream_gate_.on_capacity_change();
    self.control_.on_local_stream_change();
}

quic::QuicClientCacheKey Http3ClientConnection::cache_key() const noexcept {
    return quic::QuicClientCacheKey{
            .server_name = server_name(),
            .verify_name = verify_name(),
            .credential = client_.tls_credential(),
            .trust_store = client_.trust_store(),
            .remote_addr = remote_addr_,
            .version = quic_.version(),
    };
}

bool Http3ClientConnection::on_new_tls_session(void *owner, quic::QuicConnection &quic,
                                               tls::TlsSessionState &&session) noexcept {
    auto &self = *static_cast<Http3ClientConnection *>(owner);
    const quic::QuicClientCacheOps &cache = self.client_.options().cache;
    if (cache.store_session == nullptr) {
        return false;
    }
    return cache.store_session(cache.owner, self.cache_key(), std::move(session), quic.peer_transport().params);
}

void Http3ClientConnection::on_new_token(void *owner, quic::QuicConnection & /*unused*/, const std::uint8_t *token,
                                         std::size_t token_len) noexcept {
    auto &self = *static_cast<Http3ClientConnection *>(owner);
    const quic::QuicClientCacheOps &cache = self.client_.options().cache;
    if (cache.store_token == nullptr) {
        return;
    }
    cache.store_token(cache.owner, self.cache_key(), token, token_len);
}

const Http3ControlStreams::Ops &Http3ClientConnection::control_ops() noexcept {
    static const Http3ControlStreams::Ops ops{
            .on_control_event =
                    [](void *owner, const Http3ControlStreamEvent &event) noexcept {
                        if (event.type == Http3ControlStreamEventType::MaxPushId) {
                            return Http3ErrorCode::FrameUnexpected;
                        }
                        if (event.type == Http3ControlStreamEventType::Goaway &&
                            !static_cast<Http3ClientConnection *>(owner)->apply_peer_goaway(event.id)) {
                            return Http3ErrorCode::IdError;
                        }
                        return Http3ErrorCode::NoError;
                    },
            .on_push_stream = [](void *) noexcept { return Http3ErrorCode::IdError; },
            .on_error =
                    [](void *owner, Http3ErrorCode error) noexcept {
                        static_cast<Http3ClientConnection *>(owner)->close(error);
                    }};
    return ops;
}

void Http3ClientConnection::abort_connect(Http3ErrorCode close_code) noexcept {
    // No closing or draining period for a connection that never served a
    // request: the peer has either already closed it or will never hear
    // from it again. One that never attached has nothing on the wire at all,
    // so it is marked Closed in place. Record the HTTP/3 closing state first
    // so the synchronous QUIC state-change callback cannot overwrite close_code.
    (void) enter_closing_state(close_code);
    if (quic_.attached_to_endpoint()) {
        quic_.close_immediately(quic::QuicErrorCode::NoError);
    } else {
        quic_.mark_closed();
    }
}

async::Task<Http3ClientConnectResult> Http3ClientConnection::fail_connect(Http3ClientConnectError error,
                                                                          Http3ErrorCode close_code) noexcept {
    abort_connect(close_code);
    co_await wait_closed();
    co_return std::unexpected(error);
}

async::Task<Http3ClientConnectResult> Http3ClientConnection::connect() noexcept {
    quic::QuicUdpEndpoint &endpoint = client_.endpoint();
    FIBER_ASSERT(endpoint.loop().in_loop());
    if (state_ != Http3ConnectionState::Prepared) {
        co_return std::unexpected(Http3ClientConnectError{.phase = Http3ClientConnectPhase::ClientInit,
                                                          .io_error = common::IoErr::Already});
    }
    // Every exit but success ends in abort_connect(): a failure through
    // fail(), which also waits for the teardown; task cancellation -- the
    // frame destroyed at an await -- through this guard, which cannot wait and
    // leaves that to the caller's wait_closed().
    struct Scope {
        Http3ClientConnection &self;
        bool settled = false;
        ~Scope() {
            if (!settled) {
                self.abort_connect(Http3ErrorCode::RequestCancelled);
            }
        }
    } scope{.self = *this};
    auto fail = [&scope, this](Http3ClientConnectError error, Http3ErrorCode close_code) noexcept {
        scope.settled = true;
        return fail_connect(error, close_code);
    };
    auto quic_error = [](quic::QuicConnectError error) noexcept {
        return Http3ClientConnectError{
                .phase = Http3ClientConnectPhase::Quic, .io_error = error.io_error, .quic_error = error};
    };
    if (init_error_ != common::IoErr::None) {
        co_return co_await fail({.phase = Http3ClientConnectPhase::ClientInit, .io_error = init_error_},
                                Http3ErrorCode::InternalError);
    }
    if (identity_error_ != common::IoErr::None) {
        co_return co_await fail(quic_error({.phase = quic::QuicConnectPhase::Connection, .io_error = identity_error_}),
                                Http3ErrorCode::InternalError);
    }
    if (!endpoint.running() || remote_addr_.port() == 0 || remote_addr_.ip().is_unspecified() ||
        handshake_timeout_ < std::chrono::milliseconds::zero()) {
        co_return co_await fail(
                quic_error({.phase = quic::QuicConnectPhase::Endpoint, .io_error = common::IoErr::Invalid}),
                Http3ErrorCode::InternalError);
    }

    // The token is validated by QuicConnection::set_initial_token().
    const quic::QuicClientCacheOps &cache = client_.options().cache;
    quic::QuicClientCachedState cached{};
    if (cache.load != nullptr && !cache.load(cache.owner, cache_key(), cached)) {
        cached = {};
    }

    // QUIC requires TLS 1.3; min/max are fixed here rather than caller-configurable.
    quic::QuicClientConnectParams params{};
    params.tls.security = client_.options().tls;
    params.tls.min_version = 0x0304;
    params.tls.max_version = 0x0304;
    params.tls.alpn = client_.alpn();
    params.tls.server_name = server_name();
    params.tls.verify_name = verify_name();
    params.tls.keylog = keylog_;
    params.tls.keylog_ctx = keylog_ctx_;
    params.allow_insecure = allow_insecure_;
    params.resumption_session = &cached.session;
    params.token = cached.token;
    params.token_len = cached.token_len;
    auto connected = quic_.connect(params);
    if (!connected) {
        co_return co_await fail(quic_error(quic_.connect_error(connected.error())), Http3ErrorCode::InternalError);
    }
    auto established = co_await quic_.wait_established(handshake_timeout_);
    if (!established) {
        co_return co_await fail(quic_error(quic_.connect_error(established.error())), Http3ErrorCode::InternalError);
    }
    if (quic_.tls().selected_alpn() != kHttp3Alpn) {
        co_return co_await fail({.phase = Http3ClientConnectPhase::Alpn, .io_error = common::IoErr::NotSupported},
                                Http3ErrorCode::VersionFallback);
    }
    auto started = co_await start();
    if (!started) {
        co_return co_await fail({.phase = Http3ClientConnectPhase::Http3, .io_error = started.error()},
                                Http3ErrorCode::InternalError);
    }
    if (cache.store_session == nullptr && cache.store_token == nullptr) {
        name_storage_.reset();
        server_name_len_ = 0;
        verify_name_len_ = 0;
    }
    scope.settled = true;
    co_return Http3ClientConnectResult{};
}

async::Task<common::IoResult<void>> Http3ClientConnection::start() noexcept {
    if (state_ != Http3ConnectionState::Prepared) {
        co_return std::unexpected(common::IoErr::Already);
    }
    if (quic_.closing()) {
        co_return std::unexpected(common::IoErr::Canceled);
    }
    state_ = Http3ConnectionState::Starting;
    start_tasks_.add();
    struct Scope {
        Http3ClientConnection &self;
        bool completed = false;
        ~Scope() {
            if (!completed) {
                self.close(Http3ErrorCode::RequestCancelled);
            }
            self.start_tasks_.done();
        }
    } scope{.self = *this};
    auto result = co_await control_.start();
    if (!result) {
        close(Http3ErrorCode::InternalError);
    } else if (state_ == Http3ConnectionState::Starting) {
        state_ = Http3ConnectionState::Running;
    }
    scope.completed = true;
    co_return result;
}

ClientHttp3Exchange Http3ClientConnection::open_exchange(mem::BufPool &pool) noexcept { return {*this, pool}; }

void Http3ClientConnection::shutdown(Http3ErrorCode error) noexcept { close(error); }

void Http3ClientConnection::graceful_shutdown(Http3ErrorCode error) noexcept {
    if (state_ == Http3ConnectionState::Closing || state_ == Http3ConnectionState::Closed || !drain_tasks_.empty()) {
        return;
    }
    const bool unstarted = state_ == Http3ConnectionState::Prepared;
    close_error_ = error;
    state_ = Http3ConnectionState::Draining;
    local_stream_gate_.cancel_all(quic::QuicStreamType::Bidirectional, common::IoErr::Canceled);
    if (unstarted) {
        close(error);
        return;
    }
    drain_tasks_.add();
    async::spawn(quic_.loop(), [this, error]() { return run_graceful_shutdown(error); });
}

async::DetachedTask Http3ClientConnection::run_graceful_shutdown(Http3ErrorCode error) noexcept {
    co_await start_tasks_.join();
    if (state_ == Http3ConnectionState::Draining) {
        if (control_.local_control_stream_available() && co_await control_.send_goaway(0)) {
            (void) co_await async::timeout_for([this]() { return client_request_group_.join(); },
                                               client_.options().drain_timeout);
        }
        close(error);
    }
    drain_tasks_.done();
}

bool Http3ClientConnection::enter_closing_state(Http3ErrorCode error) noexcept {
    if (state_ == Http3ConnectionState::Closing || state_ == Http3ConnectionState::Closed) {
        return false;
    }
    close_error_ = error;
    state_ = Http3ConnectionState::Closing;
    local_stream_gate_.cancel_all(common::IoErr::Canceled);
    detach_client_requests(error);
    control_.stop(error);
    return true;
}

void Http3ClientConnection::close(Http3ErrorCode error) noexcept {
    if (!enter_closing_state(error)) {
        return;
    }
    quic_.close_application(static_cast<std::uint64_t>(error));
}

async::Task<void> Http3ClientConnection::join_protocol_tasks() noexcept {
    co_await start_tasks_.join();
    co_await drain_tasks_.join();
    state_ = Http3ConnectionState::Closed;
}


// Incompatible version negotiation (RFC 9368 §2.1, feature/quic_v2.md S4):
// the loop owns one connection per attempt. fail_connect() tears every
// failed attempt down to wait_closed(), so destroying the slot between
// attempts is safe.
async::Task<Http3ClientConnectResult>
Http3ClientConnection::connect_negotiating(std::optional<Http3ClientConnection> &slot, Http3Client &client,
                                           const Http3ClientConnectOptions &options) noexcept {
    Http3ClientConnectOptions attempt = options;
    const std::span<const std::uint32_t> preference{
            attempt.quic_version_preference.data(),
            std::min(attempt.quic_version_preference_count, attempt.quic_version_preference.size())};
    Http3ClientConnectError last_error{.phase = Http3ClientConnectPhase::ClientInit,
                                       .io_error = common::IoErr::Unknown};
    // C1 (feature/quic_v2.md §11.1, RFC 9368 §2.5): the ORIGINAL version is
    // the OLDEST in the preference set — universally parseable, so a dual
    // server switches it compatibly with no round trip and a v1-only server
    // completes it as-is. The preference order remains the advertisement and
    // the incompatible-fallback ranking (a Version Negotiation reply selects
    // the next entry).
    std::uint32_t version = preference.empty() ? attempt.quic_version : preference.back();
    bool reacted = false;
    for (std::size_t attempt_index = 0; attempt_index <= preference.size(); ++attempt_index) {
        attempt.quic_version = version;
        attempt.quic_version_negotiation_reacted = reacted;
        slot.emplace(client, attempt);
        auto result = co_await slot->connect();
        if (result.has_value()) {
            co_return result;
        }
        last_error = result.error();
        if (last_error.quic_error.phase != quic::QuicConnectPhase::VersionNegotiation) {
            co_return std::unexpected(last_error);
        }
        // The failed attempt carries the server's offered versions.
        const std::uint32_t next =
                quic::quic_select_negotiated_version(preference, slot->quic().version_negotiation_list(), version);
        slot.reset();
        if (next == 0U) {
            break;
        }
        version = next;
        reacted = true;
    }
    co_return std::unexpected(last_error);
}

async::Task<void> Http3ClientConnection::wait_closed() noexcept {
    co_await quic_.wait_closed();
    co_await join_protocol_tasks();
}

common::IoResult<void> Http3ClientConnection::register_client_request(Http3ClientRequestEntry &entry) noexcept {
    if (!accepting_requests() || entry.link.linked() || entry.owner == nullptr || entry.on_rejected == nullptr ||
        entry.on_connection_close == nullptr || entry.stream_id == quic::kQuicUnassignedStreamId ||
        !quic::QuicStream::is_bidirectional_stream_id(entry.stream_id)) {
        return std::unexpected(accepting_requests() ? common::IoErr::Invalid : common::IoErr::Canceled);
    }
    client_requests_.push_back(entry);
    client_request_group_.add();
    return {};
}

void Http3ClientConnection::unregister_client_request(Http3ClientRequestEntry &entry) noexcept {
    if (!entry.link.linked()) {
        return;
    }
    client_requests_.erase(entry);
    client_request_group_.done();
}

common::IoResult<void> Http3ClientConnection::apply_peer_goaway(std::uint64_t id) noexcept {
    if ((id & 0x03U) != 0 || (peer_goaway_received_ && id > peer_goaway_id_)) {
        return std::unexpected(common::IoErr::Invalid);
    }

    peer_goaway_received_ = true;
    peer_goaway_id_ = id;
    if (state_ != Http3ConnectionState::Closing && state_ != Http3ConnectionState::Closed) {
        state_ = Http3ConnectionState::Draining;
    }
    reject_client_requests(id);
    return {};
}

void Http3ClientConnection::reject_client_requests(std::uint64_t goaway_id) noexcept {
    // Requests still queued for a stream id have not been sent, and any id they
    // would get is above the GOAWAY point. QUIC has no idea the peer stopped
    // accepting requests, so its credit alone would keep them waiting.
    local_stream_gate_.cancel_all(quic::QuicStreamType::Bidirectional, common::IoErr::Canceled);
    Http3ClientRequestEntry *entry = client_requests_.front();
    while (entry != nullptr) {
        Http3ClientRequestEntry *next = client_requests_.next_of(*entry);
        if (entry->stream_id >= goaway_id) {
            client_requests_.erase(*entry);
            client_request_group_.done();
            entry->on_rejected(entry->owner, goaway_id);
        }
        entry = next;
    }
}

void Http3ClientConnection::detach_client_requests(Http3ErrorCode error) noexcept {
    Http3ClientRequestEntry *entry = client_requests_.front();
    while (entry != nullptr) {
        Http3ClientRequestEntry *next = client_requests_.next_of(*entry);
        client_requests_.erase(*entry);
        client_request_group_.done();
        entry->on_connection_close(entry->owner, error);
        entry = next;
    }
}

} // namespace fiber::http
