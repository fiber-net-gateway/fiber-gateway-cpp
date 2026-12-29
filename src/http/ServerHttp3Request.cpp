#include "http/ServerHttp3Request.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <expected>
#include <limits>
#include <new>
#include <utility>

#include <fiber/async/ReadyAwaiter.h>
#include <fiber/async/Spawn.h>
#include <fiber/common/Assert.h>
#include <fiber/event/EventLoop.h>
#include <fiber/http/HeaderMap.h>
#include <fiber/http/Http3Codec.h>
#include <fiber/http/Http3QpackDecoder.h>
#include <fiber/http/HttpHeaderHash.h>
#include <fiber/http/HttpHeaderLimits.h>
#include <fiber/http/HttpUriParse.h>
#if FIBER_ENABLE_QLOG
#include <fiber/quic/QuicQlog.h>
#endif
#include "http/Http3FrameWriter.h"
#include "http/Http3HeaderRules.h"
#include "http/Http3QpackEncoderIoBufWriter.h"
#include "http/Http3ServerConnection.h"
#include "http/Huffman.h"
#include "http/detail/Http2HeaderDecodeUtil.h"

namespace fiber::http {

namespace {

constexpr std::size_t kHttp3RequestReadChunkSize = 128 << 10;

#if FIBER_ENABLE_QLOG
void emit_h3_qlog_frame(quic::QuicConnection *quic, quic::QuicStream &stream, bool created, std::uint64_t frame_type,
                        std::uint64_t payload_length) noexcept {
    if (!stream.stream_id_assigned()) {
        return;
    }
    if (quic == nullptr) {
        quic = stream.connection();
    }
    if (quic == nullptr) {
        return;
    }
    if (quic::QuicQlogTrace *qlog = quic->qlog(); qlog != nullptr) {
        const auto now = quic->loop().now();
        if (created) {
            (void) qlog->emit_http_frame_created(now, stream.stream_id(), frame_type, payload_length);
        } else {
            (void) qlog->emit_http_frame_parsed(now, stream.stream_id(), frame_type, payload_length);
        }
    }
}
#endif

using TimePoint = std::chrono::steady_clock::time_point;

[[nodiscard]] TimePoint deadline_after(std::chrono::milliseconds timeout) noexcept {
    if (timeout == std::chrono::milliseconds::max()) {
        return TimePoint::max();
    }
    const TimePoint now = event::EventLoop::current().now();
    if (timeout <= std::chrono::milliseconds::zero()) {
        return now;
    }
    const auto max_delta = std::chrono::duration_cast<std::chrono::milliseconds>(TimePoint::max() - now);
    if (timeout >= max_delta) {
        return TimePoint::max();
    }
    return now + timeout;
}

[[nodiscard]] TimePoint header_deadline(std::chrono::milliseconds timeout) noexcept {
    if (timeout <= std::chrono::milliseconds::zero() || timeout == std::chrono::milliseconds::max()) {
        return TimePoint::max();
    }
    return deadline_after(timeout);
}

[[nodiscard]] std::uint64_t error_value(Http3ErrorCode error) noexcept { return static_cast<std::uint64_t>(error); }

HttpMethod parse_method(std::string_view method) noexcept {
    if (method == "GET") {
        return HttpMethod::Get;
    }
    if (method == "POST") {
        return HttpMethod::Post;
    }
    if (method == "PUT") {
        return HttpMethod::Put;
    }
    if (method == "DELETE") {
        return HttpMethod::Delete;
    }
    if (method == "MKCOL") {
        return HttpMethod::MKCOL;
    }
    if (method == "COPY") {
        return HttpMethod::Copy;
    }
    if (method == "MOVE") {
        return HttpMethod::Move;
    }
    if (method == "PROPFIND") {
        return HttpMethod::PropFind;
    }
    if (method == "PROPPATCH") {
        return HttpMethod::PropPatch;
    }
    if (method == "LOCK") {
        return HttpMethod::Lock;
    }
    if (method == "UNLOCK") {
        return HttpMethod::Unlock;
    }
    if (method == "HEAD") {
        return HttpMethod::Head;
    }
    if (method == "OPTIONS") {
        return HttpMethod::Options;
    }
    if (method == "PATCH") {
        return HttpMethod::Patch;
    }
    if (method == "CONNECT") {
        return HttpMethod::Connect;
    }
    if (method == "TRACE") {
        return HttpMethod::Trace;
    }
    return HttpMethod::Unknown;
}

bool is_pseudo_header(std::string_view name) noexcept { return !name.empty() && name.front() == ':'; }

bool is_valid_header_name_char(unsigned char ch) noexcept { return detail::kHttp2RegularHeaderNameTable[ch] != 0; }

bool is_valid_method_char(unsigned char ch) noexcept {
    return detail::kHttp2RegularHeaderNameTable[ch] != 0 || (ch >= 'A' && ch <= 'Z');
}

bool is_valid_scheme(std::string_view value) noexcept {
    if (value.empty()) {
        return false;
    }
    for (std::size_t i = 0; i < value.size(); ++i) {
        const auto ch = static_cast<unsigned char>(value[i]);
        const auto lower = static_cast<unsigned char>(ch | 0x20U);
        if (lower >= 'a' && lower <= 'z') {
            continue;
        }
        if (i != 0 && ((ch >= '0' && ch <= '9') || ch == '+' || ch == '-' || ch == '.')) {
            continue;
        }
        return false;
    }
    return true;
}

bool equals_ascii_ci(std::string_view left, std::string_view right) noexcept {
    if (left.size() != right.size()) {
        return false;
    }
    for (std::size_t i = 0; i < left.size(); ++i) {
        auto a = static_cast<unsigned char>(left[i]);
        auto b = static_cast<unsigned char>(right[i]);
        if (a >= 'A' && a <= 'Z') {
            a = static_cast<unsigned char>(a - 'A' + 'a');
        }
        if (b >= 'A' && b <= 'Z') {
            b = static_cast<unsigned char>(b - 'A' + 'a');
        }
        if (a != b) {
            return false;
        }
    }
    return true;
}

bool is_forbidden_request_stream_frame(std::uint64_t type) noexcept {
    if (is_http2_reserved_frame_type(type)) {
        return true;
    }
    switch (static_cast<Http3FrameType>(type)) {
        case Http3FrameType::CancelPush:
        case Http3FrameType::Settings:
        case Http3FrameType::PushPromise:
        case Http3FrameType::Goaway:
        case Http3FrameType::MaxPushId:
            return true;
        case Http3FrameType::Data:
        case Http3FrameType::Headers:
            return false;
    }
    return false;
}

// RFC 9114 section 4.4: only a 2xx answering CONNECT turns the stream into a tunnel.
bool response_opens_tunnel(const HttpExchange &exchange, int status_code) noexcept {
    return exchange.method() == HttpMethod::Connect && status_code >= 200 && status_code < 300;
}

} // namespace

enum class ServerHttp3Request::HeaderBlockTarget : std::uint8_t {
    Request,
    Trailer,
};

enum class ServerHttp3Request::BodyRecvState : std::uint8_t {
    FrameHeader,
    DataPayload,
    TrailerPayload,
    WaitFin,
    Complete,
    Error,
};

enum class ServerHttp3Request::RequestHeaderResume : std::uint8_t {
    FrameHeader,
    HeaderBlock,
    SkipPayload,
};

ServerHttp3Request::ServerHttp3Request(std::uint64_t stream_id, Http3ServerConnection &conn,
                                       const Http3ServerOptions &http_options, const HttpHandler &handler) noexcept :
    stream_(this, &ServerHttp3Request::on_stream_detached), exchange_(conn.quic().remote_addr()), handler_(&handler),
    max_header_field_size_(http_options.max_header_field_size),
    max_header_list_size_(http_options.max_header_list_size),
    max_qpack_string_size_(
            http_options.max_header_field_size == 0
                    ? std::numeric_limits<std::uint32_t>::max()
                    : static_cast<std::uint32_t>(std::min<std::size_t>(http_options.max_header_field_size,
                                                                       std::numeric_limits<std::uint32_t>::max()))),
    header_timeout_(http_options.header_timeout), body_recv_state_(BodyRecvState::FrameHeader),
    extended_connect_enabled_(conn.local_settings().enable_connect_protocol) {
    // HTTP/3 request bodies are stream-delimited when Content-Length is absent.
    exchange_.request_body_spec_ = HttpBodySpec::Stream();

    HttpConnectionInfo conn_info{};
    conn_info.local_addr = conn.quic().local_addr();
    conn_info.remote_addr = conn.quic().remote_addr();
    conn_info.connection_id = conn.connection_id();
    conn_info.transport = HttpTransportKind::Quic;
    if (auto tls = conn.quic().tls().tls_info(); tls.has_value()) {
        conn_info.has_tls = true;
        conn_info.tls = HttpTlsInfo{
                .version = tls->version,
                .cipher = tls->cipher,
                .sni = tls->sni,
                .alpn = tls->alpn,
                .session_resumed = tls->session_resumed,
                .early_data_accepted = tls->early_data_accepted,
        };
    }
    (void) exchange_.init_connection_info(conn_info, conn.next_request_number(), stream_id);
}

ServerHttp3Request *ServerHttp3Request::create(std::uint64_t stream_id, Http3ServerConnection &conn,
                                               const Http3ServerOptions &http_options,
                                               const HttpHandler &handler) noexcept {
    return new (std::nothrow) ServerHttp3Request(stream_id, conn, http_options, handler);
}

ServerHttp3Request *ServerHttp3Request::from_stream(quic::QuicStream &stream) noexcept {
    if (stream.detach_callback() != &ServerHttp3Request::on_stream_detached) {
        return nullptr;
    }
    auto *request = static_cast<ServerHttp3Request *>(stream.owner());
    if (request == nullptr || &request->stream_ != &stream) {
        return nullptr;
    }
    return request;
}

const ServerHttp3Request *ServerHttp3Request::from_stream(const quic::QuicStream &stream) noexcept {
    if (stream.detach_callback() != &ServerHttp3Request::on_stream_detached) {
        return nullptr;
    }
    const auto *request = static_cast<const ServerHttp3Request *>(stream.owner());
    if (request == nullptr || &request->stream_ != &stream) {
        return nullptr;
    }
    return request;
}

void ServerHttp3Request::start_read_loop(event::EventLoop &loop, Http3ServerConnection &conn) noexcept {
    if (read_loop_started_) {
        return;
    }
    read_loop_started_ = true;
    conn_ = &conn;
    async::spawn(loop, [this]() { return run_read_loop(); });
}

ServerHttp3Request::~ServerHttp3Request() {
    // Balances the connection's accounting from start_read_loop(). Deliberately
    // here rather than at the end of the read loop: the loop returns once the
    // response has been handed to the stream, while the stream is retired only
    // after QUIC has actually delivered it. A draining connection that closed
    // at the earlier point would discard the response it just produced.
    if (conn_ != nullptr) {
        conn_->end_server_request();
    }
}

void ServerHttp3Request::on_stream_detached(void *owner, quic::QuicStream & /*unused*/) noexcept {
    auto *self = static_cast<ServerHttp3Request *>(owner);
    self->stream_detached_ = true;
    self->maybe_destroy();
}

void ServerHttp3Request::maybe_destroy() noexcept {
    if (stream_detached_ && (!read_loop_started_ || read_loop_done_)) {
        delete this;
    }
}

class ServerHttp3Request::HeaderBlockParser final : public common::NonCopyable, public common::NonMovable {
public:
    HeaderBlockParser(ServerHttp3Request &request, HeaderBlockTarget target) noexcept :
        request_(request), target_(target) {}

    [[nodiscard]] bool init() noexcept;
    [[nodiscard]] common::IoErr decode(const std::uint8_t *data, std::size_t len, bool end_block) noexcept;

private:
    enum PseudoHeaderSeen : std::uint8_t {
        MethodSeen = 1U << 0U,
        PathSeen = 1U << 1U,
        SchemeSeen = 1U << 2U,
        AuthoritySeen = 1U << 3U,
        ProtocolSeen = 1U << 4U,
    };

    using PseudoHeaderHandler = common::IoErr (HeaderBlockParser::*)(std::string_view value) noexcept;
    using RegularHeaderHandler = common::IoErr (HeaderBlockParser::*)(std::string_view value) noexcept;

    struct PseudoHeaderRule {
        std::uint8_t seen_bit = 0;
        PseudoHeaderHandler handler = nullptr;
    };

    [[nodiscard]] static const Http3QpackDecoder::Ops &decoder_ops() noexcept;
    [[nodiscard]] static const HeaderMap<PseudoHeaderRule> &pseudo_header_map() noexcept;
    [[nodiscard]] static const HeaderMap<RegularHeaderHandler> &regular_header_handler_map() noexcept;
    static common::IoErr on_indexed_field(void *owner, Http3QpackDecoder::TableEntryView entry) noexcept;
    static common::IoErr on_indexed_name(void *owner, Http3QpackDecoder::TableEntryView entry) noexcept;
    static common::IoErr on_name_raw(void *owner, const std::uint8_t *data, std::size_t len) noexcept;
    static common::IoErr on_name_huffman(void *owner, const std::uint8_t *data, std::size_t len) noexcept;
    static common::IoErr on_value_raw(void *owner, const std::uint8_t *data, std::size_t len) noexcept;
    static common::IoErr on_value_huffman(void *owner, const std::uint8_t *data, std::size_t len) noexcept;

    [[nodiscard]] common::IoErr complete_header_block() noexcept;
    [[nodiscard]] common::IoErr fail(Http3ErrorCode error, common::IoErr reason = common::IoErr::Invalid) noexcept;
    [[nodiscard]] common::IoErr qpack_decode_failed(common::IoErr reason) noexcept;
    [[nodiscard]] common::IoErr account_field(std::string_view name, std::string_view value) noexcept;
    [[nodiscard]] common::IoErr validate_field(std::string_view name, std::string_view value) noexcept;
    [[nodiscard]] common::IoErr validate_value(std::string_view value) noexcept;
    [[nodiscard]] common::IoErr finalize_pseudo_headers() noexcept;
    [[nodiscard]] common::IoErr materialize_name_raw(const std::uint8_t *data, std::size_t len, std::string_view &out,
                                                     std::uint64_t &name_hash) noexcept;
    [[nodiscard]] common::IoErr materialize_name_huffman(const std::uint8_t *data, std::size_t len,
                                                         std::string_view &out, std::uint64_t &name_hash) noexcept;
    [[nodiscard]] common::IoErr materialize_value_raw(const std::uint8_t *data, std::size_t len,
                                                      std::string_view &out) noexcept;
    [[nodiscard]] common::IoErr materialize_value_huffman(const std::uint8_t *data, std::size_t len,
                                                          std::string_view &out) noexcept;
    // name/value must remain valid for the HttpExchange lifetime. They either
    // reference static storage or memory owned by exchange_.pool_.
    [[nodiscard]] common::IoErr commit_field(std::string_view name, std::uint64_t name_hash, std::string_view value,
                                             std::uint8_t field_flags = 0) noexcept;
    [[nodiscard]] common::IoErr commit_regular_header(std::string_view name, std::uint64_t name_hash,
                                                      std::string_view value, std::uint8_t field_flags = 0) noexcept;
    [[nodiscard]] common::IoErr store_regular_header(std::string_view name, std::uint64_t name_hash,
                                                     std::string_view value) noexcept;
    [[nodiscard]] common::IoErr apply_regular_header_policy(std::string_view name, std::uint64_t name_hash,
                                                            std::string_view value) noexcept;
    [[nodiscard]] common::IoErr handle_pseudo_header(std::string_view name, std::string_view value) noexcept;
    [[nodiscard]] common::IoErr handle_method(std::string_view value) noexcept;
    [[nodiscard]] common::IoErr handle_path(std::string_view value) noexcept;
    [[nodiscard]] common::IoErr handle_scheme(std::string_view value) noexcept;
    [[nodiscard]] common::IoErr handle_authority(std::string_view value) noexcept;
    [[nodiscard]] common::IoErr handle_protocol(std::string_view value) noexcept;
    [[nodiscard]] common::IoErr handle_content_length(std::string_view value) noexcept;
    [[nodiscard]] common::IoErr handle_forbidden_regular_header(std::string_view value) noexcept;
    [[nodiscard]] common::IoErr handle_te(std::string_view value) noexcept;

    ServerHttp3Request &request_;
    HeaderBlockTarget target_ = HeaderBlockTarget::Request;
    Http3QpackDecoder qpack_decoder_;
    std::string_view pending_name_;
    std::uint64_t pending_name_hash_ = 0;
    std::size_t current_field_section_size_ = 0;
    bool saw_regular_header_in_block_ = false;
    bool te_seen_ = false;
    std::uint8_t pseudo_seen_ = 0;
    std::uint8_t pending_name_flags_ = 0;
    std::string_view path_;
    std::string_view authority_;
    HttpUriParseState uri_state_{};
};

const Http3QpackDecoder::Ops &ServerHttp3Request::HeaderBlockParser::decoder_ops() noexcept {
    static const Http3QpackDecoder::Ops kOps{
            .on_indexed_field = &HeaderBlockParser::on_indexed_field,
            .on_indexed_name = &HeaderBlockParser::on_indexed_name,
            .on_name_raw = &HeaderBlockParser::on_name_raw,
            .on_name_huffman = &HeaderBlockParser::on_name_huffman,
            .on_value_raw = &HeaderBlockParser::on_value_raw,
            .on_value_huffman = &HeaderBlockParser::on_value_huffman,
    };
    return kOps;
}

const HeaderMap<ServerHttp3Request::HeaderBlockParser::PseudoHeaderRule> &
ServerHttp3Request::HeaderBlockParser::pseudo_header_map() noexcept {
    static HeaderMap<PseudoHeaderRule> handlers = []() {
        HeaderMap<PseudoHeaderRule>::Builder builder(5);
        builder.insert(":method",
                       PseudoHeaderRule{.seen_bit = MethodSeen, .handler = &HeaderBlockParser::handle_method});
        builder.insert(":path", PseudoHeaderRule{.seen_bit = PathSeen, .handler = &HeaderBlockParser::handle_path});
        builder.insert(":scheme",
                       PseudoHeaderRule{.seen_bit = SchemeSeen, .handler = &HeaderBlockParser::handle_scheme});
        builder.insert(":authority",
                       PseudoHeaderRule{.seen_bit = AuthoritySeen, .handler = &HeaderBlockParser::handle_authority});
        builder.insert(":protocol",
                       PseudoHeaderRule{.seen_bit = ProtocolSeen, .handler = &HeaderBlockParser::handle_protocol});
        return std::move(builder).build();
    }();
    return handlers;
}

const HeaderMap<ServerHttp3Request::HeaderBlockParser::RegularHeaderHandler> &
ServerHttp3Request::HeaderBlockParser::regular_header_handler_map() noexcept {
    static HeaderMap<RegularHeaderHandler> handlers = []() {
        HeaderMap<RegularHeaderHandler>::Builder builder(7);
        builder.insert("content-length", &HeaderBlockParser::handle_content_length);
        builder.insert("connection", &HeaderBlockParser::handle_forbidden_regular_header);
        builder.insert("keep-alive", &HeaderBlockParser::handle_forbidden_regular_header);
        builder.insert("proxy-connection", &HeaderBlockParser::handle_forbidden_regular_header);
        builder.insert("transfer-encoding", &HeaderBlockParser::handle_forbidden_regular_header);
        builder.insert("upgrade", &HeaderBlockParser::handle_forbidden_regular_header);
        builder.insert("te", &HeaderBlockParser::handle_te);
        return std::move(builder).build();
    }();
    return handlers;
}

bool ServerHttp3Request::HeaderBlockParser::init() noexcept {
    if (!qpack_decoder_.init(request_.max_qpack_string_size_)) {
        return false;
    }
    pending_name_ = {};
    pending_name_hash_ = 0;
    pending_name_flags_ = 0;
    current_field_section_size_ = 0;
    saw_regular_header_in_block_ = false;
    qpack_decoder_.begin_block(this, &decoder_ops());
    return true;
}

common::IoErr ServerHttp3Request::HeaderBlockParser::decode(const std::uint8_t *data, std::size_t len,
                                                            bool end_block) noexcept {
    common::IoErr err = qpack_decoder_.decode(data, len, end_block);
    if (err != common::IoErr::None) {
        return qpack_decode_failed(err);
    }
    if (!end_block) {
        return common::IoErr::None;
    }
    return complete_header_block();
}

common::IoErr ServerHttp3Request::HeaderBlockParser::complete_header_block() noexcept {
    if (pending_name_.data() != nullptr) {
        return fail(Http3ErrorCode::MessageError);
    }
    if (target_ == HeaderBlockTarget::Trailer) {
        request_.exchange_.request_trailers_complete_ = true;
        return common::IoErr::None;
    }

    if (request_.request_head_received_) {
        return fail(Http3ErrorCode::MessageError);
    }
    common::IoErr err = finalize_pseudo_headers();
    if (err != common::IoErr::None) {
        return err;
    }

    request_.request_head_received_ = true;
    return common::IoErr::None;
}

common::IoErr ServerHttp3Request::HeaderBlockParser::fail(Http3ErrorCode error, common::IoErr reason) noexcept {
    request_.request_parse_error_ = error;
    return reason == common::IoErr::None ? common::IoErr::Invalid : reason;
}

common::IoErr ServerHttp3Request::HeaderBlockParser::qpack_decode_failed(common::IoErr reason) noexcept {
    if (qpack_decoder_.string_limit_exceeded()) {
        return fail(Http3ErrorCode::ExcessiveLoad, common::IoErr::MessageTooLarge);
    }
    if (request_.request_parse_error_ == Http3ErrorCode::GeneralProtocolError) {
        return fail(Http3ErrorCode::QpackDecompressionFailed, reason);
    }
    return reason == common::IoErr::None ? common::IoErr::Invalid : reason;
}

common::IoErr ServerHttp3Request::HeaderBlockParser::account_field(std::string_view name,
                                                                   std::string_view value) noexcept {
    const std::size_t max_field = request_.max_header_field_size_;
    const std::size_t max_list = request_.max_header_list_size_;
    if (value.size() > std::numeric_limits<std::size_t>::max() - kHttpHeaderFieldOverhead ||
        name.size() > std::numeric_limits<std::size_t>::max() - kHttpHeaderFieldOverhead - value.size()) {
        return fail(Http3ErrorCode::ExcessiveLoad, common::IoErr::MessageTooLarge);
    }
    const std::size_t field_bytes = name.size() + value.size();
    if (max_field != 0 && field_bytes > max_field) {
        return fail(Http3ErrorCode::ExcessiveLoad, common::IoErr::MessageTooLarge);
    }
    const std::size_t field_size = field_bytes + kHttpHeaderFieldOverhead;
    if (current_field_section_size_ > std::numeric_limits<std::size_t>::max() - field_size ||
        (max_list != 0 && current_field_section_size_ + field_size > max_list)) {
        return fail(Http3ErrorCode::ExcessiveLoad, common::IoErr::MessageTooLarge);
    }
    current_field_section_size_ += field_size;
    return common::IoErr::None;
}

common::IoErr ServerHttp3Request::HeaderBlockParser::validate_value(std::string_view value) noexcept {
    for (char ch: value) {
        if (ch == '\0' || ch == '\r' || ch == '\n') {
            return fail(Http3ErrorCode::MessageError);
        }
    }
    return common::IoErr::None;
}

common::IoErr ServerHttp3Request::HeaderBlockParser::validate_field(std::string_view name,
                                                                    std::string_view value) noexcept {
    if (name.empty()) {
        return fail(Http3ErrorCode::MessageError);
    }

    const std::size_t start = is_pseudo_header(name) ? 1U : 0U;
    if (start == name.size()) {
        return fail(Http3ErrorCode::MessageError);
    }
    for (std::size_t i = start; i < name.size(); ++i) {
        if (!is_valid_header_name_char(static_cast<unsigned char>(name[i]))) {
            return fail(Http3ErrorCode::MessageError);
        }
    }

    return validate_value(value);
}

common::IoErr ServerHttp3Request::HeaderBlockParser::finalize_pseudo_headers() noexcept {
    if ((pseudo_seen_ & MethodSeen) == 0) {
        return fail(Http3ErrorCode::MessageError);
    }
    const bool connect = request_.exchange_.method_ == HttpMethod::Connect;
    const bool extended_connect = (pseudo_seen_ & ProtocolSeen) != 0;
    // RFC 9220 section 3: :protocol only extends CONNECT, and then keeps :scheme and :path.
    if (extended_connect && !connect) {
        return fail(Http3ErrorCode::MessageError);
    }

    common::IoErr err = common::IoErr::None;
    if (connect && !extended_connect) {
        // RFC 9114 section 4.4: a classic CONNECT names only the :authority to tunnel to.
        if ((pseudo_seen_ & (PathSeen | SchemeSeen)) != 0 || (pseudo_seen_ & AuthoritySeen) == 0) {
            return fail(Http3ErrorCode::MessageError);
        }
    } else {
        // RFC 9114 section 4.3.1: every other request carries :method, :scheme and :path.
        if ((pseudo_seen_ & (PathSeen | SchemeSeen)) != (PathSeen | SchemeSeen)) {
            return fail(Http3ErrorCode::MessageError);
        }
        err = http_process_uri(path_, uri_state_, request_.exchange_.uri_, &request_.exchange_.pool());
        if (err != common::IoErr::None) {
            return fail(Http3ErrorCode::MessageError, err);
        }
    }

    const HttpHeaders::HeaderField *host = request_.exchange_.host_header();
    if ((pseudo_seen_ & AuthoritySeen) != 0) {
        // RFC 9114 section 4.3.1: :authority must not include deprecated userinfo for http/https (or classic CONNECT).
        const bool forbid_userinfo = (connect && !extended_connect) ||
                                     equals_ascii_ci(request_.exchange_.scheme_view_, "http") ||
                                     equals_ascii_ci(request_.exchange_.scheme_view_, "https");
        if (forbid_userinfo && authority_.contains('@')) {
            return fail(Http3ErrorCode::MessageError);
        }
        if (host != nullptr) {
            if (host->value_view() != authority_) {
                return fail(Http3ErrorCode::MessageError);
            }
        } else {
            static constexpr std::uint64_t kHostHeaderHash = http_header_name_hash("host");
            err = store_regular_header("host", kHostHeaderHash, authority_);
            if (err != common::IoErr::None) {
                return err;
            }
            host = request_.exchange_.host_header();
        }
    }

    if (host == nullptr || host->value_len == 0) {
        return fail(Http3ErrorCode::MessageError);
    }

    if (connect) {
        // RFC 9110 section 9.3.6: a CONNECT request has no content; its stream carries tunnel bytes.
        request_.exchange_.request_body_spec_ = HttpBodySpec::Raw();
    }
    request_.exchange_.version_ = HttpVersion::HTTP_3_0;
    return common::IoErr::None;
}

common::IoErr
ServerHttp3Request::HeaderBlockParser::on_indexed_field(void *owner, Http3QpackDecoder::TableEntryView entry) noexcept {
    auto *parser = static_cast<HeaderBlockParser *>(owner);
    return parser->commit_field(entry.name, entry.name_hash, entry.value, entry.flags);
}

common::IoErr ServerHttp3Request::HeaderBlockParser::on_indexed_name(void *owner,
                                                                     Http3QpackDecoder::TableEntryView entry) noexcept {
    auto *parser = static_cast<HeaderBlockParser *>(owner);
    parser->pending_name_ = entry.name;
    parser->pending_name_hash_ = entry.name_hash;
    // The value for a static-name reference is literal, so only the name flags carry over.
    parser->pending_name_flags_ = static_cast<std::uint8_t>(entry.flags & ~Http3QpackTableEntryView::kFlagValidValue);
    return common::IoErr::None;
}

common::IoErr ServerHttp3Request::HeaderBlockParser::on_name_raw(void *owner, const std::uint8_t *data,
                                                                 std::size_t len) noexcept {
    auto *parser = static_cast<HeaderBlockParser *>(owner);
    std::string_view name;
    std::uint64_t name_hash = 0;
    common::IoErr err = parser->materialize_name_raw(data, len, name, name_hash);
    if (err != common::IoErr::None) {
        return err;
    }
    parser->pending_name_ = name;
    parser->pending_name_hash_ = name_hash;
    parser->pending_name_flags_ = 0;
    return common::IoErr::None;
}

common::IoErr ServerHttp3Request::HeaderBlockParser::on_name_huffman(void *owner, const std::uint8_t *data,
                                                                     std::size_t len) noexcept {
    auto *parser = static_cast<HeaderBlockParser *>(owner);
    std::string_view name;
    std::uint64_t name_hash = 0;
    common::IoErr err = parser->materialize_name_huffman(data, len, name, name_hash);
    if (err != common::IoErr::None) {
        return err;
    }
    parser->pending_name_ = name;
    parser->pending_name_hash_ = name_hash;
    parser->pending_name_flags_ = 0;
    return common::IoErr::None;
}

common::IoErr ServerHttp3Request::HeaderBlockParser::on_value_raw(void *owner, const std::uint8_t *data,
                                                                  std::size_t len) noexcept {
    auto *parser = static_cast<HeaderBlockParser *>(owner);
    std::string_view value;
    common::IoErr err = parser->materialize_value_raw(data, len, value);
    if (err != common::IoErr::None) {
        return err;
    }
    if (parser->pending_name_.data() == nullptr) {
        return common::IoErr::Invalid;
    }
    std::string_view pending_name = parser->pending_name_;
    std::uint64_t pending_name_hash = parser->pending_name_hash_;
    const std::uint8_t pending_flags = parser->pending_name_flags_;
    parser->pending_name_ = {};
    parser->pending_name_hash_ = 0;
    parser->pending_name_flags_ = 0;
    return parser->commit_field(pending_name, pending_name_hash, value, pending_flags);
}

common::IoErr ServerHttp3Request::HeaderBlockParser::on_value_huffman(void *owner, const std::uint8_t *data,
                                                                      std::size_t len) noexcept {
    auto *parser = static_cast<HeaderBlockParser *>(owner);
    std::string_view value;
    common::IoErr err = parser->materialize_value_huffman(data, len, value);
    if (err != common::IoErr::None) {
        return err;
    }
    if (parser->pending_name_.data() == nullptr) {
        return common::IoErr::Invalid;
    }
    std::string_view pending_name = parser->pending_name_;
    std::uint64_t pending_name_hash = parser->pending_name_hash_;
    const std::uint8_t pending_flags = parser->pending_name_flags_;
    parser->pending_name_ = {};
    parser->pending_name_hash_ = 0;
    parser->pending_name_flags_ = 0;
    return parser->commit_field(pending_name, pending_name_hash, value, pending_flags);
}

common::IoErr ServerHttp3Request::HeaderBlockParser::materialize_name_raw(const std::uint8_t *data, std::size_t len,
                                                                          std::string_view &out,
                                                                          std::uint64_t &name_hash) noexcept {
    return detail::materialize_name_raw(request_.exchange_.pool_, data, len, out, name_hash);
}

common::IoErr ServerHttp3Request::HeaderBlockParser::materialize_name_huffman(const std::uint8_t *data, std::size_t len,
                                                                              std::string_view &out,
                                                                              std::uint64_t &name_hash) noexcept {
    out = {};
    bool ok = false;
    const std::size_t decoded_len = hpack_huffman_decoded_length(data, len, &ok);
    if (!ok) {
        return common::IoErr::Invalid;
    }
    if (request_.max_header_field_size_ != 0 && decoded_len > request_.max_header_field_size_) {
        return fail(Http3ErrorCode::ExcessiveLoad, common::IoErr::MessageTooLarge);
    }
    return detail::materialize_name_huffman(request_.exchange_.pool_, data, len, decoded_len, out, name_hash);
}

common::IoErr ServerHttp3Request::HeaderBlockParser::materialize_value_raw(const std::uint8_t *data, std::size_t len,
                                                                           std::string_view &out) noexcept {
    return detail::materialize_value_raw(request_.exchange_.pool_, data, len, out);
}

common::IoErr ServerHttp3Request::HeaderBlockParser::materialize_value_huffman(const std::uint8_t *data,
                                                                               std::size_t len,
                                                                               std::string_view &out) noexcept {
    out = {};
    bool ok = false;
    const std::size_t decoded_len = hpack_huffman_decoded_length(data, len, &ok);
    if (!ok) {
        return common::IoErr::Invalid;
    }
    if (request_.max_header_field_size_ != 0 && decoded_len > request_.max_header_field_size_) {
        return fail(Http3ErrorCode::ExcessiveLoad, common::IoErr::MessageTooLarge);
    }
    return detail::materialize_value_huffman(request_.exchange_.pool_, data, len, decoded_len, out);
}

common::IoErr ServerHttp3Request::HeaderBlockParser::commit_field(std::string_view name, std::uint64_t name_hash,
                                                                  std::string_view value,
                                                                  std::uint8_t field_flags) noexcept {
    common::IoErr err = account_field(name, value);
    if (err != common::IoErr::None) {
        return err;
    }

    if ((field_flags & Http3QpackTableEntryView::kFlagValidRegularName) != 0) {
        if ((field_flags & Http3QpackTableEntryView::kFlagValidValue) == 0) {
            err = validate_value(value);
            if (err != common::IoErr::None) {
                return err;
            }
        }
        saw_regular_header_in_block_ = true;
        return commit_regular_header(name, name_hash, value, field_flags);
    }

    if ((field_flags & Http3QpackTableEntryView::kFlagPseudoHeader) != 0) {
        if ((field_flags & Http3QpackTableEntryView::kFlagValidValue) == 0) {
            err = validate_value(value);
            if (err != common::IoErr::None) {
                return err;
            }
        }
        if (target_ == HeaderBlockTarget::Trailer || saw_regular_header_in_block_) {
            return fail(Http3ErrorCode::MessageError);
        }
        return handle_pseudo_header(name, value);
    }

    err = validate_field(name, value);
    if (err != common::IoErr::None) {
        return err;
    }

    if (is_pseudo_header(name)) {
        if (target_ == HeaderBlockTarget::Trailer || saw_regular_header_in_block_) {
            return fail(Http3ErrorCode::MessageError);
        }
        return handle_pseudo_header(name, value);
    }

    saw_regular_header_in_block_ = true;
    return commit_regular_header(name, name_hash, value, 0);
}

common::IoErr ServerHttp3Request::HeaderBlockParser::commit_regular_header(std::string_view name,
                                                                           std::uint64_t name_hash,
                                                                           std::string_view value,
                                                                           std::uint8_t field_flags) noexcept {
    if ((field_flags & Http3QpackTableEntryView::kFlagValidRegularName) != 0) {
        constexpr std::uint8_t kPolicyMask = Http3QpackTableEntryView::kFlagForbiddenConnectionName |
                                             Http3QpackTableEntryView::kFlagIsTeName |
                                             Http3QpackTableEntryView::kFlagIsContentLength;
        const std::uint8_t policy_flags = field_flags & kPolicyMask;
        if (policy_flags != 0) {
            common::IoErr err = common::IoErr::None;
            if ((policy_flags & Http3QpackTableEntryView::kFlagIsContentLength) != 0) {
                err = handle_content_length(value);
            } else if ((policy_flags & Http3QpackTableEntryView::kFlagForbiddenConnectionName) != 0) {
                err = handle_forbidden_regular_header(value);
            } else {
                err = handle_te(value);
            }
            if (err != common::IoErr::None) {
                return err;
            }
        }
    } else {
        common::IoErr err = apply_regular_header_policy(name, name_hash, value);
        if (err != common::IoErr::None) {
            return err;
        }
    }

    return store_regular_header(name, name_hash, value);
}

common::IoErr ServerHttp3Request::HeaderBlockParser::store_regular_header(std::string_view name,
                                                                          std::uint64_t name_hash,
                                                                          std::string_view value) noexcept {
    HttpHeaders &target = target_ == HeaderBlockTarget::Trailer ? request_.exchange_.request_trailers_
                                                                : request_.exchange_.request_headers_;
    char *lowcase_name = name.empty() ? nullptr : const_cast<char *>(name.data());
    auto *field = target.add_view(name, value, lowcase_name, name_hash);
    if (!field) {
        return common::IoErr::NoMem;
    }
    if (target_ == HeaderBlockTarget::Request) {
        request_.exchange_.cache_request_header_field(*field);
    }
    return common::IoErr::None;
}

common::IoErr ServerHttp3Request::HeaderBlockParser::apply_regular_header_policy(std::string_view name,
                                                                                 std::uint64_t name_hash,
                                                                                 std::string_view value) noexcept {
    const auto *handler = regular_header_handler_map().get(name, name_hash);
    if (handler == nullptr) {
        return common::IoErr::None;
    }
    return (this->*(*handler))(value);
}

common::IoErr ServerHttp3Request::HeaderBlockParser::handle_pseudo_header(std::string_view name,
                                                                          std::string_view value) noexcept {
    const auto *rule = pseudo_header_map().get(name);
    if (rule == nullptr || rule->handler == nullptr) {
        return fail(Http3ErrorCode::MessageError);
    }
    if ((pseudo_seen_ & rule->seen_bit) != 0) {
        return fail(Http3ErrorCode::MessageError);
    }
    pseudo_seen_ |= rule->seen_bit;
    return (this->*rule->handler)(value);
}

common::IoErr ServerHttp3Request::HeaderBlockParser::handle_method(std::string_view value) noexcept {
    if (value.empty()) {
        return fail(Http3ErrorCode::MessageError);
    }
    for (char ch: value) {
        if (!is_valid_method_char(static_cast<unsigned char>(ch))) {
            return fail(Http3ErrorCode::MessageError);
        }
    }
    request_.exchange_.method_view_ = value;
    request_.exchange_.method_ = parse_method(value);
    return common::IoErr::None;
}

common::IoErr ServerHttp3Request::HeaderBlockParser::handle_path(std::string_view value) noexcept {
    if (value.empty()) {
        return fail(Http3ErrorCode::MessageError);
    }
    HttpUriParseState uri_state{};
    common::IoErr err = http_parse_uri(value, uri_state);
    if (err != common::IoErr::None) {
        return fail(Http3ErrorCode::MessageError, err);
    }
    path_ = value;
    uri_state_ = uri_state;
    return common::IoErr::None;
}

common::IoErr ServerHttp3Request::HeaderBlockParser::handle_scheme(std::string_view value) noexcept {
    if (!is_valid_scheme(value)) {
        return fail(Http3ErrorCode::MessageError);
    }
    request_.exchange_.scheme_view_ = value;
    return common::IoErr::None;
}

common::IoErr ServerHttp3Request::HeaderBlockParser::handle_authority(std::string_view value) noexcept {
    authority_ = value;
    return common::IoErr::None;
}

common::IoErr ServerHttp3Request::HeaderBlockParser::handle_protocol(std::string_view value) noexcept {
    if (!request_.extended_connect_enabled_) {
        return fail(Http3ErrorCode::MessageError);
    }
    request_.exchange_.protocol_view_ = value;
    return common::IoErr::None;
}

common::IoErr ServerHttp3Request::HeaderBlockParser::handle_content_length(std::string_view value) noexcept {
    if (target_ == HeaderBlockTarget::Trailer) {
        return fail(Http3ErrorCode::MessageError);
    }
    unsigned long long parsed = 0;
    const auto *first = value.data();
    const auto *last = value.data() + value.size();
    auto result = std::from_chars(first, last, parsed, 10);
    if (result.ec != std::errc() || result.ptr != last ||
        parsed > static_cast<unsigned long long>(std::numeric_limits<std::size_t>::max())) {
        return fail(Http3ErrorCode::MessageError);
    }

    const std::size_t length = static_cast<std::size_t>(parsed);
    HttpExchange &exchange = request_.exchange_;
    if (exchange.request_body_spec_.is_content_length() && exchange.request_body_spec_.content_length() != length) {
        return fail(Http3ErrorCode::MessageError);
    }
    exchange.request_body_spec_ = HttpBodySpec::ContentLength(length);
    return common::IoErr::None;
}

common::IoErr
ServerHttp3Request::HeaderBlockParser::handle_forbidden_regular_header(std::string_view /*unused*/) noexcept {
    return fail(Http3ErrorCode::MessageError);
}

common::IoErr ServerHttp3Request::HeaderBlockParser::handle_te(std::string_view value) noexcept {
    if (target_ == HeaderBlockTarget::Trailer || te_seen_ || !equals_ascii_ci(value, "trailers")) {
        return fail(Http3ErrorCode::MessageError);
    }
    te_seen_ = true;
    return common::IoErr::None;
}

void ServerHttp3Request::release_after_read_loop() noexcept {
    FIBER_ASSERT(!stream_.has_send_aborted_callback());
    stream_.reset_send_aborted_callback();
    inbound_buf_.clear();
    handler_ = nullptr;
    exchange_.release_request_memory();
}

void ServerHttp3Request::finish_read_loop() noexcept {
    release_after_read_loop();
    read_loop_done_ = true;
    maybe_destroy();
}

async::DetachedTask ServerHttp3Request::run_read_loop() noexcept {
    RequestHeaderResume resume = RequestHeaderResume::FrameHeader;
    std::uint64_t resume_remaining = 0;
    common::IoErr header_err = try_parse_request_header_sync(resume, resume_remaining);
    if (header_err == common::IoErr::WouldBlock) {
        auto parsed = co_await parse_request_header_slow(resume, resume_remaining);
        header_err = parsed ? common::IoErr::None : parsed.error();
    }
    if (header_err != common::IoErr::None) {
        stream_.close(error_value(request_parse_error_));
        if (conn_ != nullptr && is_http3_connection_error(request_parse_error_)) {
            conn_->close(request_parse_error_);
        }
        finish_read_loop();
        co_return;
    }
    if (exchange_.request_body_spec_.is_stream() && inbound_buf_.complete() && inbound_buf_.readable_bytes() == 0) {
        exchange_.request_body_spec_ = HttpBodySpec::None();
    }

    if (handler_ == nullptr) {
        stream_.close(error_value(Http3ErrorCode::InternalError));
        finish_read_loop();
        co_return;
    }

    if (conn_ != nullptr && !exchange_.is_tls()) {
        if (auto tls = conn_->quic().tls().tls_info(); tls.has_value()) {
            HttpConnectionInfo conn_info = exchange_.connection_info();
            conn_info.has_tls = true;
            conn_info.tls = HttpTlsInfo{
                    .version = tls->version,
                    .cipher = tls->cipher,
                    .sni = tls->sni,
                    .alpn = tls->alpn,
                    .session_resumed = tls->session_resumed,
                    .early_data_accepted = tls->early_data_accepted,
            };
            (void) exchange_.init_connection_info(conn_info, exchange_.connection_requests(), exchange_.stream_id());
        }
    }

    exchange_.set_io(this);
    handler_started_ = true;
    co_await (*handler_)(exchange_);
    handler_done_ = true;
    if (response_finished_ && !stream_.recv_closed() && !stream_.stop_sending()) {
        // RFC 9114 section 4.1: preserve the complete response while stopping the remaining request body.
        (void) stream_.stop_read(error_value(Http3ErrorCode::NoError));
    }
    exchange_.set_io(nullptr);

    if (!response_finished_) {
        stream_.close(error_value(Http3ErrorCode::RequestCancelled));
    }
    finish_read_loop();
    co_return;
}

common::IoErr ServerHttp3Request::set_response_channel_closed_callback(ResponseChannelClosedCallback callback,
                                                                       void *ctx) noexcept {
    return stream_.set_send_aborted_callback(callback, ctx);
}

common::IoErr ServerHttp3Request::clear_response_channel_closed_callback(ResponseChannelClosedCallback callback,
                                                                         void *ctx) noexcept {
    return stream_.clear_send_aborted_callback(callback, ctx);
}

Http3ParseStatus ServerHttp3Request::parse_frame_header_once() noexcept {
    const std::size_t before = inbound_buf_.readable_bytes();
    Http3ParseStatus status = frame_parser_.parse(inbound_buf_);
    if (before != inbound_buf_.readable_bytes()) {
        frame_header_in_progress_ = true;
    }
    if (status == Http3ParseStatus::Done) {
        current_frame_ = frame_parser_.header();
        frame_parser_.reset();
        frame_header_in_progress_ = false;
#if FIBER_ENABLE_QLOG
        emit_h3_qlog_frame(conn_ != nullptr ? &conn_->quic() : nullptr, stream_, false, current_frame_.type,
                           current_frame_.length);
#endif
    }
    return status;
}

common::IoErr ServerHttp3Request::fail_request(Http3ErrorCode error, common::IoErr reason) noexcept {
    request_parse_error_ = error;
    body_recv_state_ = BodyRecvState::Error;
    return reason == common::IoErr::None ? common::IoErr::Invalid : reason;
}

common::IoResult<mem::IoBufChain> ServerHttp3Request::fail_read_body(Http3ErrorCode error,
                                                                     common::IoErr reason) noexcept {
    const common::IoErr err = fail_request(error, reason);
    stream_.close(error_value(error));
    if (conn_ != nullptr && is_http3_connection_error(error)) {
        conn_->close(error);
    }
    return std::unexpected(err);
}

common::IoErr ServerHttp3Request::try_read_more_input() noexcept {
    if (inbound_buf_.complete()) {
        return common::IoErr::None;
    }
    auto read = stream_.try_read(kHttp3RequestReadChunkSize, inbound_buf_);
    if (read) {
        return common::IoErr::None;
    }
    return read.error();
}

bool ServerHttp3Request::try_skip_buffered_payload(std::uint64_t &remaining) noexcept {
    if (remaining == 0) {
        return true;
    }
    const std::uint64_t available = static_cast<std::uint64_t>(inbound_buf_.readable_bytes());
    if (available == 0) {
        return false;
    }
    const std::uint64_t take = std::min(available, remaining);
    inbound_buf_.consume_and_compact(static_cast<std::size_t>(take));
    remaining -= take;
    return remaining == 0;
}

async::Task<common::IoResult<void>>
ServerHttp3Request::skip_frame_payload_slow(std::uint64_t payload_length,
                                            std::chrono::steady_clock::time_point deadline) noexcept {
    std::uint64_t remaining = payload_length;
    while (!try_skip_buffered_payload(remaining)) {
        if (inbound_buf_.complete()) {
            const common::IoErr err = fail_request(Http3ErrorCode::RequestIncomplete);
            co_return std::unexpected(err);
        }
        common::IoErr read_err = try_read_more_input();
        while (read_err == common::IoErr::WouldBlock) {
            auto ready = co_await async::ReadableAwaiter<quic::QuicStream>(stream_, deadline);
            if (!ready) {
                read_err = ready.error();
                break;
            }
            read_err = try_read_more_input();
        }
        if (read_err != common::IoErr::None) {
            (void) fail_request(Http3ErrorCode::RequestIncomplete, read_err);
            co_return std::unexpected(read_err);
        }
    }
    co_return common::IoResult<void>{};
}

common::IoResult<void> ServerHttp3Request::parse_header_block_sync(HeaderBlockTarget target,
                                                                   std::uint64_t payload_length) noexcept {
    FIBER_ASSERT(inbound_buf_.readable_bytes() >= payload_length);
    HeaderBlockParser parser(*this, target);
    if (!parser.init()) {
        const common::IoErr err = fail_request(Http3ErrorCode::InternalError, common::IoErr::NoMem);
        return std::unexpected(err);
    }

    std::uint64_t remaining = payload_length;
    if (remaining == 0) {
        common::IoErr err = parser.decode(nullptr, 0, true);
        if (err != common::IoErr::None) {
            return std::unexpected(err);
        }
        return {};
    }

    while (remaining != 0) {
        mem::IoBuf *buf = inbound_buf_.first_readable();
        FIBER_ASSERT(buf != nullptr && buf->readable() != 0);
        const std::size_t take = std::min<std::uint64_t>(buf->readable(), remaining);
        const bool end_block = static_cast<std::uint64_t>(take) == remaining;
        common::IoErr err = parser.decode(buf->readable_data(), take, end_block);
        if (err != common::IoErr::None) {
            return std::unexpected(err);
        }
        inbound_buf_.consume_and_compact(take);
        remaining -= take;
    }

    return {};
}

async::Task<common::IoResult<void>>
ServerHttp3Request::parse_header_block_slow(HeaderBlockTarget target, std::uint64_t payload_length,
                                            std::chrono::steady_clock::time_point deadline) noexcept {
    HeaderBlockParser parser(*this, target);
    if (!parser.init()) {
        const common::IoErr err = fail_request(Http3ErrorCode::InternalError, common::IoErr::NoMem);
        co_return std::unexpected(err);
    }

    std::uint64_t remaining = payload_length;
    if (remaining == 0) {
        common::IoErr err = parser.decode(nullptr, 0, true);
        if (err != common::IoErr::None) {
            co_return std::unexpected(err);
        }
        co_return common::IoResult<void>{};
    }

    while (remaining != 0) {
        mem::IoBuf *buf = inbound_buf_.first_readable();
        if (buf == nullptr || buf->readable() == 0) {
            if (inbound_buf_.complete()) {
                const common::IoErr err = fail_request(Http3ErrorCode::RequestIncomplete);
                co_return std::unexpected(err);
            }
            common::IoErr read_err = try_read_more_input();
            while (read_err == common::IoErr::WouldBlock) {
                auto ready = co_await async::ReadableAwaiter<quic::QuicStream>(stream_, deadline);
                if (!ready) {
                    read_err = ready.error();
                    break;
                }
                read_err = try_read_more_input();
            }
            if (read_err != common::IoErr::None) {
                (void) fail_request(Http3ErrorCode::RequestIncomplete, read_err);
                co_return std::unexpected(read_err);
            }
            continue;
        }

        const std::size_t take = std::min<std::uint64_t>(buf->readable(), remaining);
        const bool end_block = static_cast<std::uint64_t>(take) == remaining;
        common::IoErr err = parser.decode(buf->readable_data(), take, end_block);
        if (err != common::IoErr::None) {
            co_return std::unexpected(err);
        }
        inbound_buf_.consume_and_compact(take);
        remaining -= take;
    }

    co_return common::IoResult<void>{};
}

common::IoResult<void> ServerHttp3Request::take_body_payload(mem::IoBufChain &out, std::size_t bytes) noexcept {
    if (bytes == 0) {
        return common::IoResult<void>{};
    }

    if (!inbound_buf_.take_prefix(bytes, out)) {
        return std::unexpected(common::IoErr::NoMem);
    }
    return common::IoResult<void>{};
}

common::IoErr ServerHttp3Request::try_parse_request_header_sync(RequestHeaderResume &resume,
                                                                std::uint64_t &resume_remaining) noexcept {
    while (!request_head_received_) {
        Http3ParseStatus status = parse_frame_header_once();
        if (status == Http3ParseStatus::NeedMore) {
            if (inbound_buf_.complete()) {
                return fail_request(Http3ErrorCode::RequestIncomplete);
            }
            const common::IoErr read_err = try_read_more_input();
            if (read_err == common::IoErr::None) {
                continue;
            }
            if (read_err == common::IoErr::WouldBlock) {
                resume = RequestHeaderResume::FrameHeader;
                resume_remaining = 0;
                return common::IoErr::WouldBlock;
            }
            return fail_request(Http3ErrorCode::RequestIncomplete, read_err);
        }
        if (status == Http3ParseStatus::Error) {
            return fail_request(frame_parser_.error().h3_error, frame_parser_.error().io_error);
        }

        const Http3FrameHeader header = current_frame_;
        if (header.type == static_cast<std::uint64_t>(Http3FrameType::Headers)) {
            if (inbound_buf_.readable_bytes() < header.length && !inbound_buf_.complete() &&
                inbound_buf_.readable_bytes() < kHttp3RequestReadChunkSize) {
                const common::IoErr read_err = try_read_more_input();
                if (read_err != common::IoErr::None && read_err != common::IoErr::WouldBlock &&
                    inbound_buf_.readable_bytes() == 0) {
                    return fail_request(Http3ErrorCode::RequestIncomplete, read_err);
                }
            }
            if (inbound_buf_.readable_bytes() < header.length) {
                resume = RequestHeaderResume::HeaderBlock;
                resume_remaining = header.length;
                return common::IoErr::WouldBlock;
            }
            auto parsed = parse_header_block_sync(HeaderBlockTarget::Request, header.length);
            if (!parsed) {
                return parsed.error();
            }
            body_recv_state_ = BodyRecvState::FrameHeader;
            return common::IoErr::None;
        }

        if (header.type == static_cast<std::uint64_t>(Http3FrameType::Data) ||
            is_forbidden_request_stream_frame(header.type)) {
            return fail_request(Http3ErrorCode::FrameUnexpected);
        }

        std::uint64_t skip_remaining = header.length;
        if (!try_skip_buffered_payload(skip_remaining)) {
            resume = RequestHeaderResume::SkipPayload;
            resume_remaining = skip_remaining;
            return common::IoErr::WouldBlock;
        }
    }

    return common::IoErr::None;
}

async::Task<common::IoResult<void>>
ServerHttp3Request::parse_request_header_slow(RequestHeaderResume resume, std::uint64_t resume_remaining) noexcept {
    const TimePoint deadline = header_deadline(header_timeout_);
    if (resume == RequestHeaderResume::HeaderBlock) {
        auto parsed = co_await parse_header_block_slow(HeaderBlockTarget::Request, resume_remaining, deadline);
        if (!parsed) {
            co_return std::unexpected(parsed.error());
        }
        body_recv_state_ = BodyRecvState::FrameHeader;
        co_return common::IoResult<void>{};
    }
    if (resume == RequestHeaderResume::SkipPayload) {
        auto skipped = co_await skip_frame_payload_slow(resume_remaining, deadline);
        if (!skipped) {
            if (request_parse_error_ == Http3ErrorCode::GeneralProtocolError) {
                (void) fail_request(Http3ErrorCode::RequestIncomplete, skipped.error());
            }
            co_return std::unexpected(skipped.error());
        }
    }

    while (!request_head_received_) {
        Http3ParseStatus status = parse_frame_header_once();
        if (status == Http3ParseStatus::NeedMore) {
            if (inbound_buf_.complete()) {
                const common::IoErr err = fail_request(Http3ErrorCode::RequestIncomplete);
                co_return std::unexpected(err);
            }
            common::IoErr read_err = try_read_more_input();
            while (read_err == common::IoErr::WouldBlock) {
                auto ready = co_await async::ReadableAwaiter<quic::QuicStream>(stream_, deadline);
                if (!ready) {
                    read_err = ready.error();
                    break;
                }
                read_err = try_read_more_input();
            }
            if (read_err != common::IoErr::None) {
                const common::IoErr err = fail_request(Http3ErrorCode::RequestIncomplete, read_err);
                co_return std::unexpected(err);
            }
            continue;
        }
        if (status == Http3ParseStatus::Error) {
            common::IoErr err = fail_request(frame_parser_.error().h3_error, frame_parser_.error().io_error);
            co_return std::unexpected(err);
        }

        const Http3FrameHeader header = current_frame_;
        if (header.type == static_cast<std::uint64_t>(Http3FrameType::Headers)) {
            common::IoResult<void> parsed;
            if (inbound_buf_.readable_bytes() >= header.length) {
                parsed = parse_header_block_sync(HeaderBlockTarget::Request, header.length);
            } else {
                parsed = co_await parse_header_block_slow(HeaderBlockTarget::Request, header.length, deadline);
            }
            if (!parsed) {
                co_return std::unexpected(parsed.error());
            }
            body_recv_state_ = BodyRecvState::FrameHeader;
            co_return common::IoResult<void>{};
        }

        if (header.type == static_cast<std::uint64_t>(Http3FrameType::Data) ||
            is_forbidden_request_stream_frame(header.type)) {
            const common::IoErr err = fail_request(Http3ErrorCode::FrameUnexpected);
            co_return std::unexpected(err);
        }

        std::uint64_t skip_remaining = header.length;
        if (!try_skip_buffered_payload(skip_remaining)) {
            auto skipped = co_await skip_frame_payload_slow(skip_remaining, deadline);
            if (!skipped) {
                if (request_parse_error_ == Http3ErrorCode::GeneralProtocolError) {
                    (void) fail_request(Http3ErrorCode::RequestIncomplete, skipped.error());
                }
                co_return std::unexpected(skipped.error());
            }
        }
    }

    co_return common::IoResult<void>{};
}

common::IoErr ServerHttp3Request::begin_body_frame(const Http3FrameHeader &header) noexcept {
    if (header.type == static_cast<std::uint64_t>(Http3FrameType::Data)) {
        if (exchange_.request_trailers_complete_) {
            return fail_request(Http3ErrorCode::MessageError);
        }
        if (exchange_.request_body_spec_.is_content_length()) {
            const std::size_t expected = exchange_.request_body_spec_.content_length();
            if (request_body_received_ > expected ||
                header.length > static_cast<std::uint64_t>(expected - request_body_received_)) {
                return fail_request(Http3ErrorCode::MessageError);
            }
        }
        frame_payload_remaining_ = header.length;
        body_recv_state_ = BodyRecvState::DataPayload;
        return common::IoErr::None;
    }

    if (header.type == static_cast<std::uint64_t>(Http3FrameType::Headers)) {
        // RFC 9114 section 4.4: a CONNECT stream carries only DATA after its HEADERS, never trailers.
        if (exchange_.request_body_spec_.is_raw()) {
            return fail_request(Http3ErrorCode::FrameUnexpected);
        }
        if (exchange_.request_trailers_complete_) {
            return fail_request(Http3ErrorCode::MessageError);
        }
        if (exchange_.request_body_spec_.is_content_length() &&
            request_body_received_ != exchange_.request_body_spec_.content_length()) {
            return fail_request(Http3ErrorCode::MessageError);
        }
        frame_payload_remaining_ = header.length;
        body_recv_state_ = BodyRecvState::TrailerPayload;
        return common::IoErr::None;
    }

    if (is_forbidden_request_stream_frame(header.type)) {
        return fail_request(Http3ErrorCode::FrameUnexpected);
    }

    frame_payload_remaining_ = header.length;
    return common::IoErr::None;
}

async::Task<common::IoResult<mem::IoBufChain>>
ServerHttp3Request::read_body(HttpExchange &exchange, std::size_t max_bytes,
                              std::chrono::milliseconds timeout) noexcept {
    mem::IoBufChain out;
    if (&exchange != &exchange_) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (body_recv_state_ == BodyRecvState::Error) {
        co_return std::unexpected(common::IoErr::Canceled);
    }
    if (max_bytes == 0) {
        if (body_recv_state_ == BodyRecvState::Complete) {
            out.mark_complete();
        }
        co_return out;
    }
    if (body_recv_state_ == BodyRecvState::Complete) {
        out.mark_complete();
        co_return out;
    }

    const TimePoint deadline = deadline_after(timeout);
    for (;;) {
        switch (body_recv_state_) {
            case BodyRecvState::FrameHeader: {
                Http3ParseStatus status = parse_frame_header_once();
                if (status == Http3ParseStatus::NeedMore) {
                    if (inbound_buf_.complete()) {
                        if (frame_header_in_progress_) {
                            co_return fail_read_body(Http3ErrorCode::RequestIncomplete);
                        }
                        if (exchange_.request_body_spec_.is_content_length() &&
                            request_body_received_ != exchange_.request_body_spec_.content_length()) {
                            co_return fail_read_body(Http3ErrorCode::MessageError);
                        }
                        exchange_.request_trailers_complete_ = true;
                        body_recv_state_ = BodyRecvState::Complete;
                        out.mark_complete();
                        co_return out;
                    }
                    common::IoErr read_err = try_read_more_input();
                    while (read_err == common::IoErr::WouldBlock) {
                        auto ready = co_await async::ReadableAwaiter<quic::QuicStream>(stream_, deadline);
                        if (!ready) {
                            co_return std::unexpected(ready.error());
                        }
                        read_err = try_read_more_input();
                    }
                    if (read_err != common::IoErr::None) {
                        co_return std::unexpected(read_err);
                    }
                    continue;
                }
                if (status == Http3ParseStatus::Error) {
                    co_return fail_read_body(frame_parser_.error().h3_error, frame_parser_.error().io_error);
                }

                common::IoErr err = begin_body_frame(current_frame_);
                if (err != common::IoErr::None) {
                    co_return fail_read_body(request_parse_error_, err);
                }
                if (body_recv_state_ == BodyRecvState::FrameHeader) {
                    std::uint64_t skip_remaining = frame_payload_remaining_;
                    if (!try_skip_buffered_payload(skip_remaining)) {
                        auto skipped = co_await skip_frame_payload_slow(skip_remaining, deadline);
                        if (!skipped) {
                            if (request_parse_error_ == Http3ErrorCode::GeneralProtocolError) {
                                co_return std::unexpected(skipped.error());
                            }
                            co_return fail_read_body(request_parse_error_, skipped.error());
                        }
                    }
                }
                break;
            }

            case BodyRecvState::DataPayload: {
                if (frame_payload_remaining_ == 0) {
                    body_recv_state_ = BodyRecvState::FrameHeader;
                    continue;
                }

                const std::size_t readable = inbound_buf_.readable_bytes();
                if (readable == 0) {
                    if (inbound_buf_.complete()) {
                        co_return fail_read_body(Http3ErrorCode::RequestIncomplete);
                    }
                    common::IoErr read_err = try_read_more_input();
                    while (read_err == common::IoErr::WouldBlock) {
                        auto ready = co_await async::ReadableAwaiter<quic::QuicStream>(stream_, deadline);
                        if (!ready) {
                            co_return std::unexpected(ready.error());
                        }
                        read_err = try_read_more_input();
                    }
                    if (read_err != common::IoErr::None) {
                        co_return std::unexpected(read_err);
                    }
                    continue;
                }

                const std::size_t take = std::min<std::size_t>({max_bytes, readable, frame_payload_remaining_});
                auto taken = take_body_payload(out, take);
                if (!taken) {
                    co_return std::unexpected(taken.error());
                }
                frame_payload_remaining_ -= take;
                request_body_received_ += take;
                if (exchange_.request_body_spec_.is_content_length() &&
                    request_body_received_ > exchange_.request_body_spec_.content_length()) {
                    co_return fail_read_body(Http3ErrorCode::MessageError);
                }
                // take_prefix transfers the QUIC FIN only when this read consumed all buffered input.
                // It completes the HTTP body with this DATA chunk only when the DATA frame also ended.
                if (out.complete()) {
                    if (frame_payload_remaining_ != 0) {
                        co_return fail_read_body(Http3ErrorCode::RequestIncomplete);
                    }
                    if (exchange_.request_body_spec_.is_content_length() &&
                        request_body_received_ != exchange_.request_body_spec_.content_length()) {
                        co_return fail_read_body(Http3ErrorCode::MessageError);
                    }
                    exchange_.request_trailers_complete_ = true;
                    body_recv_state_ = BodyRecvState::Complete;
                    co_return out;
                }
                if (frame_payload_remaining_ == 0) {
                    body_recv_state_ = BodyRecvState::FrameHeader;
                }
                if (out.readable_bytes() != 0) {
                    co_return out;
                }
                break;
            }

            case BodyRecvState::TrailerPayload: {
                common::IoResult<void> parsed;
                if (inbound_buf_.readable_bytes() >= frame_payload_remaining_) {
                    parsed = parse_header_block_sync(HeaderBlockTarget::Trailer, frame_payload_remaining_);
                } else {
                    parsed = co_await parse_header_block_slow(HeaderBlockTarget::Trailer, frame_payload_remaining_,
                                                              deadline);
                }
                if (!parsed) {
                    if (request_parse_error_ == Http3ErrorCode::GeneralProtocolError) {
                        co_return std::unexpected(parsed.error());
                    }
                    co_return fail_read_body(request_parse_error_, parsed.error());
                }
                frame_payload_remaining_ = 0;
                body_recv_state_ = BodyRecvState::WaitFin;
                break;
            }

            case BodyRecvState::WaitFin: {
                if (inbound_buf_.readable_bytes() == 0 && inbound_buf_.complete() && !frame_header_in_progress_) {
                    if (exchange_.request_body_spec_.is_content_length() &&
                        request_body_received_ != exchange_.request_body_spec_.content_length()) {
                        co_return fail_read_body(Http3ErrorCode::MessageError);
                    }
                    body_recv_state_ = BodyRecvState::Complete;
                    out.mark_complete();
                    co_return out;
                }

                Http3ParseStatus status = parse_frame_header_once();
                if (status == Http3ParseStatus::NeedMore) {
                    if (inbound_buf_.complete()) {
                        if (frame_header_in_progress_) {
                            co_return fail_read_body(Http3ErrorCode::RequestIncomplete);
                        }
                        if (exchange_.request_body_spec_.is_content_length() &&
                            request_body_received_ != exchange_.request_body_spec_.content_length()) {
                            co_return fail_read_body(Http3ErrorCode::MessageError);
                        }
                        body_recv_state_ = BodyRecvState::Complete;
                        out.mark_complete();
                        co_return out;
                    }
                    common::IoErr read_err = try_read_more_input();
                    while (read_err == common::IoErr::WouldBlock) {
                        auto ready = co_await async::ReadableAwaiter<quic::QuicStream>(stream_, deadline);
                        if (!ready) {
                            co_return std::unexpected(ready.error());
                        }
                        read_err = try_read_more_input();
                    }
                    if (read_err != common::IoErr::None) {
                        co_return std::unexpected(read_err);
                    }
                    continue;
                }
                if (status == Http3ParseStatus::Error) {
                    co_return fail_read_body(frame_parser_.error().h3_error, frame_parser_.error().io_error);
                }

                const Http3FrameHeader header = current_frame_;
                if (header.type == static_cast<std::uint64_t>(Http3FrameType::Data) ||
                    header.type == static_cast<std::uint64_t>(Http3FrameType::Headers)) {
                    co_return fail_read_body(Http3ErrorCode::MessageError);
                }
                if (is_forbidden_request_stream_frame(header.type)) {
                    co_return fail_read_body(Http3ErrorCode::FrameUnexpected);
                }
                std::uint64_t skip_remaining = header.length;
                if (!try_skip_buffered_payload(skip_remaining)) {
                    auto skipped = co_await skip_frame_payload_slow(skip_remaining, deadline);
                    if (!skipped) {
                        if (request_parse_error_ == Http3ErrorCode::GeneralProtocolError) {
                            co_return std::unexpected(skipped.error());
                        }
                        co_return fail_read_body(request_parse_error_, skipped.error());
                    }
                }
                break;
            }

            case BodyRecvState::Complete:
                out.mark_complete();
                co_return out;
            case BodyRecvState::Error:
                co_return std::unexpected(common::IoErr::Canceled);
        }
    }
}

common::IoResult<bool> ServerHttp3Request::try_write_chain_all(mem::IoBufChain &frame) noexcept {
    while (frame.readable_bytes() != 0 || frame.complete()) {
        auto written = stream_.try_write(frame);
        if (!written) {
            if (written.error() == common::IoErr::WouldBlock) {
                return false;
            }
            return std::unexpected(written.error());
        }
        if (*written == 0 && (frame.readable_bytes() != 0 || frame.complete())) {
            return std::unexpected(common::IoErr::WouldBlock);
        }
    }
    return true;
}

common::IoResult<bool> ServerHttp3Request::try_write_bytes_all(const std::uint8_t *data, std::size_t len,
                                                               std::size_t &offset, bool end_stream) noexcept {
    while (offset < len) {
        auto written = stream_.try_write(data + offset, len - offset, end_stream);
        if (!written) {
            if (written.error() == common::IoErr::WouldBlock) {
                return false;
            }
            return std::unexpected(written.error());
        }
        if (*written == 0) {
            return std::unexpected(common::IoErr::WouldBlock);
        }
        offset += *written;
    }
    if (len == 0 && end_stream) {
        auto written = stream_.try_write(nullptr, 0, true);
        if (!written) {
            return std::unexpected(written.error());
        }
    }
    return true;
}

common::IoResult<void> ServerHttp3Request::prepare_response_header(HttpExchange &exchange,
                                                                   const OutgoingHeaderBlockView &header,
                                                                   HttpBodySpec &final_body_spec,
                                                                   mem::IoBufChain &frame) noexcept {
    if (&exchange != &exchange_) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (!handler_started_) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (response_finished_) {
        return std::unexpected(common::IoErr::Already);
    }

    final_body_spec = HttpBodySpec::Auto();
    switch (header.kind) {
        case OutgoingHeaderKind::Informational:
            if (response_headers_sent_ || header.end_stream || header.status_code < 100 || header.status_code >= 200) {
                return std::unexpected(common::IoErr::Invalid);
            }
            break;
        case OutgoingHeaderKind::Final:
            if (response_headers_sent_) {
                return std::unexpected(common::IoErr::Already);
            }
            if (header.status_code < 200 || header.status_code > 999) {
                return std::unexpected(common::IoErr::Invalid);
            }
            final_body_spec = header.body;
            if (final_body_spec.is_raw() &&
                (header.end_stream || !response_opens_tunnel(exchange, header.status_code))) {
                return std::unexpected(common::IoErr::Invalid);
            }
            if (!final_body_spec.is_raw() && !exchange.response_has_body(header.status_code)) {
                final_body_spec = HttpBodySpec::None();
            } else {
                if (final_body_spec.is_none()) {
                    return std::unexpected(common::IoErr::Invalid);
                }
                if (header.end_stream) {
                    if (final_body_spec.is_content_length() && final_body_spec.content_length() != 0) {
                        return std::unexpected(common::IoErr::Invalid);
                    }
                    if (final_body_spec.is_stream()) {
                        final_body_spec = HttpBodySpec::Auto();
                    }
                }
            }
            break;
        case OutgoingHeaderKind::Trailer:
            FIBER_ASSERT(response_headers_sent_);
            FIBER_ASSERT(!response_data_frame_active_);
            // RFC 9114 section 4.4: once CONNECT completes, only DATA frames may be sent on the stream.
            if (response_body_spec_.is_raw()) {
                return std::unexpected(common::IoErr::Invalid);
            }
            if (response_body_spec_.is_content_length() && response_body_sent_ != response_content_length_) {
                return std::unexpected(common::IoErr::Invalid);
            }
            break;
    }

    // handler_started_ implies start_read_loop() attached the connection.
    FIBER_ASSERT(conn_ != nullptr);
    const std::uint64_t peer_field_limit = conn_->peer_max_field_section_size();
    std::uint64_t field_section_size = 0;
    if (header.kind != OutgoingHeaderKind::Trailer &&
        !h3_rules::account_outgoing_field(field_section_size, ":status", "000", peer_field_limit)) {
        return std::unexpected(common::IoErr::MessageTooLarge);
    }
    if (header.headers != nullptr) {
        for (const auto &field: *header.headers) {
            if (field.name_len == 0) {
                continue;
            }
            const std::string_view name = field.lowcase_view();
            const std::string_view value = field.value_view();
            if (!h3_rules::is_valid_header_name(name) || !h3_rules::is_valid_header_value(value) ||
                h3_rules::is_forbidden_connection_header(name) || name == "te") {
                return std::unexpected(common::IoErr::Invalid);
            }
            if (!h3_rules::account_outgoing_field(field_section_size, name, value, peer_field_limit)) {
                return std::unexpected(common::IoErr::MessageTooLarge);
            }
        }
    }

    Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.max_string_size = max_qpack_string_size_}, 512,
                                        kHttp3FrameHeaderReserve);

    if (header.kind != OutgoingHeaderKind::Trailer) {
        common::IoErr err = writer.encode_status(header.status_code);
        if (err != common::IoErr::None) {
            writer.abort();
            return std::unexpected(err);
        }
    }

    if (header.headers != nullptr) {
        for (const auto &field: *header.headers) {
            if (field.name_len == 0) {
                continue;
            }
            const std::string_view name = field.lowcase_view();
            common::IoErr err = writer.encode_field(name, field.name_hash, field.value_view());
            if (err != common::IoErr::None) {
                writer.abort();
                return std::unexpected(err);
            }
        }
    }

#if FIBER_ENABLE_QLOG
    std::size_t payload_len = 0;
    auto finished_frame = http3_finish_headers_frame(writer, frame, header.end_stream, &payload_len);
#else
    auto finished_frame = http3_finish_headers_frame(writer, frame, header.end_stream);
#endif
    if (!finished_frame) {
        return std::unexpected(finished_frame.error());
    }
#if FIBER_ENABLE_QLOG
    emit_h3_qlog_frame(conn_ != nullptr ? &conn_->quic() : nullptr, stream_, true,
                       static_cast<std::uint64_t>(Http3FrameType::Headers), payload_len);
#endif
    return {};
}

async::Task<common::IoResult<void>> ServerHttp3Request::send_header(HttpExchange &exchange,
                                                                    const OutgoingHeaderBlockView &header,
                                                                    std::chrono::milliseconds timeout) {
    HttpBodySpec final_body_spec = HttpBodySpec::Auto();
    mem::IoBufChain frame;
    if (auto prepared = prepare_response_header(exchange, header, final_body_spec, frame); !prepared) {
        co_return std::unexpected(prepared.error());
    }

    const TimePoint deadline = deadline_after(timeout);
    for (;;) {
        auto step = try_write_chain_all(frame);
        if (!step) {
            co_return std::unexpected(step.error());
        }
        if (*step) {
            break;
        }
        auto ready = co_await async::WritableAwaiter<quic::QuicStream>(stream_, deadline);
        if (!ready) {
            co_return std::unexpected(ready.error());
        }
    }

    if (header.kind == OutgoingHeaderKind::Final) {
        response_headers_sent_ = true;
        response_body_spec_ = final_body_spec;
        response_content_length_ = final_body_spec.is_content_length() ? final_body_spec.content_length() : 0;
        response_body_sent_ = 0;
    }
    if (header.end_stream) {
        response_finished_ = true;
    }
    co_return common::IoResult<void>{};
}

common::IoResult<void> ServerHttp3Request::validate_write_body(HttpExchange &exchange, std::size_t body_len,
                                                               bool end_stream) noexcept {
    if (&exchange != &exchange_ || !handler_started_ || !response_headers_sent_) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (response_finished_) {
        return std::unexpected(common::IoErr::Already);
    }
    if (static_cast<std::uint64_t>(body_len) > kMaxHttp3FramePayloadLength) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (response_body_spec_.is_none()) {
        if (body_len != 0 || end_stream) {
            return std::unexpected(common::IoErr::Invalid);
        }
        return {};
    }
    if (response_body_spec_.is_content_length()) {
        if (response_body_sent_ > response_content_length_) {
            return std::unexpected(common::IoErr::Invalid);
        }
        const std::size_t remaining = response_content_length_ - response_body_sent_;
        if (body_len > remaining || (end_stream && body_len != remaining)) {
            return std::unexpected(common::IoErr::Invalid);
        }
    }
    if (response_data_frame_active_ &&
        (body_len != response_data_frame_remaining_ || end_stream != response_data_frame_end_)) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return {};
}

async::Task<common::IoResult<std::size_t>> ServerHttp3Request::write_all(HttpExchange &exchange, mem::IoBufChain chunk,
                                                                         std::chrono::milliseconds timeout) noexcept {
    const std::size_t body_len = chunk.readable_bytes();
    const bool end_stream = chunk.complete();
    if (auto valid = validate_write_body(exchange, body_len, end_stream); !valid) {
        co_return std::unexpected(valid.error());
    }
    if (response_body_spec_.is_none()) {
        co_return body_len;
    }

    const TimePoint deadline = deadline_after(timeout);
    if (response_data_frame_active_) {
        for (;;) {
            const std::size_t before = chunk.readable_bytes();
            auto step = try_write_chain_all(chunk);
            const std::size_t delta = before - chunk.readable_bytes();
            response_data_frame_remaining_ -= delta;
            response_body_sent_ += delta;
            if (!step) {
                co_return std::unexpected(step.error());
            }
            if (*step) {
                break;
            }
            auto ready = co_await async::WritableAwaiter<quic::QuicStream>(stream_, deadline);
            if (!ready) {
                co_return std::unexpected(ready.error());
            }
        }
        response_data_frame_active_ = false;
        response_data_frame_end_ = false;
        if (end_stream) {
            chunk.clear_complete();
            response_finished_ = true;
        }
        co_return body_len;
    }

    if (body_len == 0 && !end_stream) {
        co_return body_len;
    }

    auto prepared_frame = http3_prepare_data_frame(chunk);
    if (!prepared_frame) {
        co_return std::unexpected(prepared_frame.error());
    }
#if FIBER_ENABLE_QLOG
    if (body_len > 0) {
        emit_h3_qlog_frame(conn_ != nullptr ? &conn_->quic() : nullptr, stream_, true,
                           static_cast<std::uint64_t>(Http3FrameType::Data), body_len);
    }
#endif

    for (;;) {
        auto step = try_write_chain_all(chunk);
        if (!step) {
            co_return std::unexpected(step.error());
        }
        if (*step) {
            break;
        }
        auto ready = co_await async::WritableAwaiter<quic::QuicStream>(stream_, deadline);
        if (!ready) {
            co_return std::unexpected(ready.error());
        }
    }

    response_body_sent_ += body_len;
    if (end_stream) {
        response_finished_ = true;
    }
    co_return body_len;
}

async::Task<common::IoResult<std::size_t>> ServerHttp3Request::write_all(HttpExchange &exchange,
                                                                         const std::uint8_t *buf, std::size_t len,
                                                                         bool end,
                                                                         std::chrono::milliseconds timeout) noexcept {
    if (len != 0 && buf == nullptr) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (auto valid = validate_write_body(exchange, len, end); !valid) {
        co_return std::unexpected(valid.error());
    }
    if (response_body_spec_.is_none()) {
        co_return len;
    }

    const TimePoint deadline = deadline_after(timeout);
    if (response_data_frame_active_) {
        std::size_t offset = 0;
        for (;;) {
            const std::size_t before = offset;
            auto step = try_write_bytes_all(buf, len, offset, end);
            const std::size_t delta = offset - before;
            response_data_frame_remaining_ -= delta;
            response_body_sent_ += delta;
            if (!step) {
                co_return std::unexpected(step.error());
            }
            if (*step) {
                break;
            }
            auto ready = co_await async::WritableAwaiter<quic::QuicStream>(stream_, deadline);
            if (!ready) {
                co_return std::unexpected(ready.error());
            }
        }
        response_data_frame_active_ = false;
        response_data_frame_end_ = false;
        if (end) {
            response_finished_ = true;
        }
        co_return len;
    }

    if (len == 0) {
        if (!end) {
            co_return 0;
        }
        auto written = stream_.try_write(nullptr, 0, true);
        if (!written) {
            co_return std::unexpected(written.error());
        }
        response_finished_ = true;
        co_return 0;
    }

    auto inline_written = http3_try_write_small_data_frame(stream_, buf, len, end);
    if (!inline_written) {
        co_return std::unexpected(inline_written.error());
    }
    if (*inline_written) {
#if FIBER_ENABLE_QLOG
        emit_h3_qlog_frame(conn_ != nullptr ? &conn_->quic() : nullptr, stream_, true,
                           static_cast<std::uint64_t>(Http3FrameType::Data), len);
#endif
        response_body_sent_ += len;
        if (end) {
            response_finished_ = true;
        }
        co_return len;
    }

    auto frame = http3_build_data_frame(buf, len);
    if (!frame) {
        co_return std::unexpected(frame.error());
    }
    mem::IoBufChain chunk;
    if (!chunk.append(std::move(*frame))) {
        co_return std::unexpected(common::IoErr::NoMem);
    }
    if (end) {
        chunk.mark_complete();
    }
#if FIBER_ENABLE_QLOG
    emit_h3_qlog_frame(conn_ != nullptr ? &conn_->quic() : nullptr, stream_, true,
                       static_cast<std::uint64_t>(Http3FrameType::Data), len);
#endif

    for (;;) {
        auto step = try_write_chain_all(chunk);
        if (!step) {
            co_return std::unexpected(step.error());
        }
        if (*step) {
            break;
        }
        auto ready = co_await async::WritableAwaiter<quic::QuicStream>(stream_, deadline);
        if (!ready) {
            co_return std::unexpected(ready.error());
        }
    }

    response_body_sent_ += len;
    if (end) {
        response_finished_ = true;
    }
    co_return len;
}

async::Task<common::IoResult<std::size_t>> ServerHttp3Request::write(HttpExchange &exchange, mem::IoBufChain &chunk,
                                                                     std::chrono::milliseconds timeout) noexcept {
    const std::size_t body_len = chunk.readable_bytes();
    const bool end_stream = chunk.complete();
    if (auto valid = validate_write_body(exchange, body_len, end_stream); !valid) {
        co_return std::unexpected(valid.error());
    }
    if (response_body_spec_.is_none()) {
        co_return 0;
    }

    const TimePoint deadline = deadline_after(timeout);
    if (!response_data_frame_active_) {
        if (body_len == 0) {
            if (!end_stream) {
                co_return 0;
            }
            auto written = stream_.try_write(nullptr, 0, true);
            if (!written) {
                co_return std::unexpected(written.error());
            }
            chunk.clear_complete();
            response_finished_ = true;
            co_return 0;
        }
        auto header_len_res = http3_data_frame_header_len(body_len);
        if (!header_len_res) {
            co_return std::unexpected(header_len_res.error());
        }
        const std::size_t frame_header_len = *header_len_res;
        if (stream_.attached_to_connection() && stream_.terminal_write_error() == common::IoErr::None &&
            stream_.write_available() > frame_header_len) {
            if (std::uint8_t *hdr_dst = chunk.try_prepend_headroom(frame_header_len); hdr_dst != nullptr) {
                auto encoded = http3_encode_data_frame_header(body_len, hdr_dst, frame_header_len);
                if (!encoded) {
                    chunk.consume(frame_header_len);
                    co_return std::unexpected(encoded.error());
                }
                auto written = stream_.try_write(chunk);
                if (written) {
                    FIBER_ASSERT(*written > frame_header_len);
                    const std::size_t accepted = *written - frame_header_len;
#if FIBER_ENABLE_QLOG
                    emit_h3_qlog_frame(conn_ != nullptr ? &conn_->quic() : nullptr, stream_, true,
                                       static_cast<std::uint64_t>(Http3FrameType::Data), body_len);
#endif
                    response_body_sent_ += accepted;
                    if (accepted < body_len) {
                        response_data_frame_active_ = true;
                        response_data_frame_remaining_ = body_len - accepted;
                        response_data_frame_end_ = end_stream;
                    } else if (end_stream) {
                        chunk.clear_complete();
                        response_finished_ = true;
                    }
                    co_return accepted;
                }
                chunk.consume(frame_header_len);
                if (written.error() != common::IoErr::WouldBlock) {
                    co_return std::unexpected(written.error());
                }
            }
        }

        std::array<std::uint8_t, kHttp3FrameHeaderReserve> header_buf{};
        auto header_len = http3_encode_data_frame_header(body_len, header_buf.data(), header_buf.size());
        if (!header_len) {
            co_return std::unexpected(header_len.error());
        }
#if FIBER_ENABLE_QLOG
        emit_h3_qlog_frame(conn_ != nullptr ? &conn_->quic() : nullptr, stream_, true,
                           static_cast<std::uint64_t>(Http3FrameType::Data), body_len);
#endif
        std::size_t header_offset = 0;
        for (;;) {
            auto step = try_write_bytes_all(header_buf.data(), *header_len, header_offset);
            if (!step) {
                co_return std::unexpected(step.error());
            }
            if (*step) {
                break;
            }
            auto ready = co_await async::WritableAwaiter<quic::QuicStream>(stream_, deadline);
            if (!ready) {
                co_return std::unexpected(ready.error());
            }
        }
        response_data_frame_active_ = true;
        response_data_frame_remaining_ = body_len;
        response_data_frame_end_ = end_stream;
    }

    std::size_t accepted = 0;
    for (;;) {
        auto written = stream_.try_write(chunk);
        if (written) {
            accepted = *written;
            break;
        }
        if (written.error() != common::IoErr::WouldBlock) {
            co_return std::unexpected(written.error());
        }
        auto ready = co_await async::WritableAwaiter<quic::QuicStream>(stream_, deadline);
        if (!ready) {
            co_return std::unexpected(ready.error());
        }
    }
    if (accepted == 0) {
        co_return std::unexpected(common::IoErr::WouldBlock);
    }

    response_data_frame_remaining_ -= accepted;
    response_body_sent_ += accepted;
    if (response_data_frame_remaining_ == 0) {
        response_data_frame_active_ = false;
        response_data_frame_end_ = false;
        if (end_stream) {
            chunk.clear_complete();
            response_finished_ = true;
        }
    }
    co_return accepted;
}

async::Task<common::IoResult<std::size_t>> ServerHttp3Request::write(HttpExchange &exchange, const std::uint8_t *buf,
                                                                     std::size_t len, bool end,
                                                                     std::chrono::milliseconds timeout) noexcept {
    if (len != 0 && buf == nullptr) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (auto valid = validate_write_body(exchange, len, end); !valid) {
        co_return std::unexpected(valid.error());
    }
    if (response_body_spec_.is_none()) {
        co_return 0;
    }

    const TimePoint deadline = deadline_after(timeout);
    if (!response_data_frame_active_) {
        if (len == 0) {
            if (!end) {
                co_return 0;
            }
            auto written = stream_.try_write(nullptr, 0, true);
            if (!written) {
                co_return std::unexpected(written.error());
            }
            response_finished_ = true;
            co_return 0;
        }

        auto inline_written = http3_try_write_small_data_frame(stream_, buf, len, end);
        if (!inline_written) {
            co_return std::unexpected(inline_written.error());
        }
        if (*inline_written) {
#if FIBER_ENABLE_QLOG
            emit_h3_qlog_frame(conn_ != nullptr ? &conn_->quic() : nullptr, stream_, true,
                               static_cast<std::uint64_t>(Http3FrameType::Data), len);
#endif
            response_body_sent_ += len;
            if (end) {
                response_finished_ = true;
            }
            co_return len;
        }

        auto header_len_res = http3_data_frame_header_len(len);
        if (!header_len_res) {
            co_return std::unexpected(header_len_res.error());
        }
        const std::size_t frame_header_len = *header_len_res;
        const std::size_t available = stream_.write_available();
        if (stream_.attached_to_connection() && stream_.terminal_write_error() == common::IoErr::None &&
            available > frame_header_len) {
            const std::size_t write_body_len = std::min(len, available - frame_header_len);
            auto frame = http3_build_data_frame(buf, write_body_len, len);
            if (!frame) {
                co_return std::unexpected(frame.error());
            }
            const bool frame_fin = end && write_body_len == len;
            auto written = stream_.try_write(std::move(*frame), frame_fin);
            if (written) {
                FIBER_ASSERT(*written == frame_header_len + write_body_len);
#if FIBER_ENABLE_QLOG
                emit_h3_qlog_frame(conn_ != nullptr ? &conn_->quic() : nullptr, stream_, true,
                                   static_cast<std::uint64_t>(Http3FrameType::Data), len);
#endif
                response_body_sent_ += write_body_len;
                if (write_body_len < len) {
                    response_data_frame_active_ = true;
                    response_data_frame_remaining_ = len - write_body_len;
                    response_data_frame_end_ = end;
                } else if (end) {
                    response_finished_ = true;
                }
                co_return write_body_len;
            }
            if (written.error() != common::IoErr::WouldBlock) {
                co_return std::unexpected(written.error());
            }
        }

        std::array<std::uint8_t, kHttp3FrameHeaderReserve> header_buf{};
        auto header_len = http3_encode_data_frame_header(len, header_buf.data(), header_buf.size());
        if (!header_len) {
            co_return std::unexpected(header_len.error());
        }
#if FIBER_ENABLE_QLOG
        emit_h3_qlog_frame(conn_ != nullptr ? &conn_->quic() : nullptr, stream_, true,
                           static_cast<std::uint64_t>(Http3FrameType::Data), len);
#endif
        std::size_t header_offset = 0;
        for (;;) {
            auto step = try_write_bytes_all(header_buf.data(), *header_len, header_offset);
            if (!step) {
                co_return std::unexpected(step.error());
            }
            if (*step) {
                break;
            }
            auto ready = co_await async::WritableAwaiter<quic::QuicStream>(stream_, deadline);
            if (!ready) {
                co_return std::unexpected(ready.error());
            }
        }
        response_data_frame_active_ = true;
        response_data_frame_remaining_ = len;
        response_data_frame_end_ = end;
    }

    std::size_t accepted = 0;
    for (;;) {
        auto written = stream_.try_write(buf, len, end);
        if (written) {
            accepted = *written;
            break;
        }
        if (written.error() != common::IoErr::WouldBlock) {
            co_return std::unexpected(written.error());
        }
        auto ready = co_await async::WritableAwaiter<quic::QuicStream>(stream_, deadline);
        if (!ready) {
            co_return std::unexpected(ready.error());
        }
    }
    if (accepted == 0) {
        co_return std::unexpected(common::IoErr::WouldBlock);
    }
    response_data_frame_remaining_ -= accepted;
    response_body_sent_ += accepted;
    if (response_data_frame_remaining_ == 0) {
        response_data_frame_active_ = false;
        response_data_frame_end_ = false;
        if (end) {
            response_finished_ = true;
        }
    }
    co_return accepted;
}

common::IoResult<void> ServerHttp3Request::abort(HttpExchange &exchange, common::IoErr /*reason*/) noexcept {
    if (&exchange != &exchange_ || !handler_started_) {
        return std::unexpected(common::IoErr::Invalid);
    }
    stream_.close(error_value(Http3ErrorCode::RequestCancelled));
    response_finished_ = true;
    return {};
}

} // namespace fiber::http
