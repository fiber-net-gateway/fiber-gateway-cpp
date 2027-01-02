#include "http/ServerHttp2Request.h"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstring>
#include <limits>
#include <new>
#include <utility>

#include <fiber/common/Assert.h>
#include <fiber/common/IoError.h>
#include <fiber/event/EventLoop.h>
#include <fiber/http/Http2Connection.h>
#include <fiber/http/HttpHeaderLimits.h>
#include <fiber/http/HttpHost.h>
#include <fiber/http/HttpUriParse.h>
#include "http/Http2HeadersFrameEncoder.h"
#include "http/Huffman.h"
#include "http/detail/Http2DataSendOps.h"
#include "http/detail/Http2HeaderDecodeUtil.h"
#include "http/detail/HttpHeaderValidation.h"

namespace fiber::http {

namespace {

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
    return HttpMethod::Unknown;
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

bool is_pseudo_header(std::string_view name) noexcept { return !name.empty() && name.front() == ':'; }

// RFC 9113 section 8.5: only a 2xx answering CONNECT turns the stream into a tunnel.
bool response_opens_tunnel(const HttpExchange &exchange, int status_code) noexcept {
    return exchange.method() == HttpMethod::Connect && status_code >= 200 && status_code < 300;
}

} // namespace

struct ServerHttp2Request::SendResponseHeaderOp {
    static constexpr Http2OutboundKind kOutboundKind = Http2OutboundKind::Headers;

    SendResponseHeaderOp(const OutgoingHeaderBlockView &header) noexcept :
        kind_(header.kind), headers_(header.headers), status_code_(header.status_code), end_stream_(header.end_stream) {
    }

    common::IoErr on_encode(const Http2OutboundEncodeRequest &req, Http2OutboundEncodeTarget &target,
                            Http2OutboundEncodeResult &result) noexcept;

    OutgoingHeaderKind kind_ = OutgoingHeaderKind::Final;
    const HttpHeaders *headers_ = nullptr;
    int status_code_ = 0;
    bool end_stream_ = false;
};

const Http2Stream::Ops &ServerHttp2Request::stream_ops() noexcept {
    static const Http2Stream::Ops kOps{
            .on_destroy = &ServerHttp2Request::destroy_owner,
            .on_header_block_start = &ServerHttp2Request::on_header_block_start,
            .on_header_block_complete = &ServerHttp2Request::on_header_block_complete,
            .on_body = &ServerHttp2Request::on_body,
            .on_abort = &ServerHttp2Request::on_stream_abort,
    };
    return kOps;
}

const Http2HpackDecoder::Ops &ServerHttp2Request::decoder_ops() noexcept {
    static const Http2HpackDecoder::Ops kOps{
            .on_indexed_field = &ServerHttp2Request::on_indexed_field,
            .on_indexed_name = &ServerHttp2Request::on_indexed_name,
            .on_name_raw = &ServerHttp2Request::on_name_raw,
            .on_name_huffman = &ServerHttp2Request::on_name_huffman,
            .on_value_raw = &ServerHttp2Request::on_value_raw,
            .on_value_huffman = &ServerHttp2Request::on_value_huffman,
    };
    return kOps;
}

ServerHttp2Request::ServerHttp2Request(std::uint32_t stream_id, Http2Connection &conn, const HttpHandler &handler,
                                       detail::SharedHttpHandler handler_owner) noexcept :
    handler_(&handler), handler_owner_(std::move(handler_owner)), stream_(this, stream_ops()),
    exchange_(conn.transport().remote_addr()), request_body_recv_() {
    FIBER_ASSERT(handler_ != nullptr);
    exchange_.version_ = HttpVersion::HTTP_2_0;
    exchange_.request_body_spec_ = HttpBodySpec::Stream();

    const HttpTransport &transport = conn.transport();
    HttpConnectionInfo conn_info{};
    conn_info.local_addr = transport.local_addr();
    conn_info.remote_addr = transport.remote_addr();
    conn_info.connection_id = conn.connection_id();
    conn_info.transport = transport.is_tls() ? HttpTransportKind::Tls : HttpTransportKind::Tcp;
    if (auto tls = transport.tls_info(); tls.has_value()) {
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
    (void) exchange_.init_connection_info(conn_info, conn.next_peer_request_number(), stream_id);
}

ServerHttp2Request::~ServerHttp2Request() { FIBER_ASSERT(!handler_start_entry_.is_in_queue()); }

Http2Stream::Lease ServerHttp2Request::create(std::uint32_t stream_id, Http2Connection &conn,
                                              const HttpHandler &handler) noexcept {
    auto *owner = new (std::nothrow) ServerHttp2Request(stream_id, conn, handler);
    if (!owner) {
        return {};
    }
    return Http2Stream::Lease::adopt(&owner->stream_);
}

Http2Stream::Lease ServerHttp2Request::create(std::uint32_t stream_id, Http2Connection &conn,
                                              detail::SharedHttpHandler handler) noexcept {
    if (!handler) {
        return {};
    }
    const HttpHandler *handler_ptr = handler.get();
    auto *owner = new (std::nothrow) ServerHttp2Request(stream_id, conn, *handler_ptr, std::move(handler));
    if (!owner) {
        return {};
    }
    return Http2Stream::Lease::adopt(&owner->stream_);
}

common::IoErr ServerHttp2Request::on_header_block_start(void *owner, Http2HpackDecoder::Sink &sink) noexcept {
    auto *request = static_cast<ServerHttp2Request *>(owner);
    if (request->reading_trailers_ || request->exchange_.request_trailers_complete_ ||
        request->stream_.conn_ == nullptr) {
        return common::IoErr::Invalid;
    }
    request->stream_.conn_->inbound_header_decode_state().reset_block();
    if (request->request_head_received_) {
        // RFC 9113 section 8.5: a CONNECT stream carries only DATA after its HEADERS, never trailers.
        if (request->exchange_.request_body_spec_.is_raw()) {
            return common::IoErr::Invalid;
        }
        request->reading_trailers_ = true;
    }
    sink.ctx = request;
    sink.ops = &decoder_ops();
    return common::IoErr::None;
}

common::IoErr ServerHttp2Request::on_header_block_complete(void *owner, bool end_stream) noexcept {
    auto *request = static_cast<ServerHttp2Request *>(owner);
    if (request->stream_.conn_ == nullptr) {
        return common::IoErr::Invalid;
    }
    auto &decode_state = request->stream_.conn_->inbound_header_decode_state();
    if (decode_state.reject != HeaderBlockReject::None) {
        const HeaderBlockReject reject = decode_state.reject;
        decode_state.clear_pending_name();
        if (request->discard_request_body_) {
            request->exchange_.release_request_memory();
        }
        return reject == HeaderBlockReject::TooLarge ? common::IoErr::MessageTooLarge : common::IoErr::Invalid;
    }
    if (!request->request_head_received_) {
        common::IoErr err = request->finalize_pseudo_headers();
        if (err != common::IoErr::None) {
            return err;
        }
        if (end_stream && request->exchange_.request_body_spec_.is_content_length() &&
            request->exchange_.request_body_spec_.content_length() != 0) {
            return common::IoErr::Invalid;
        }
        request->request_head_received_ = true;
        if (end_stream && request->exchange_.request_body_spec_.is_stream()) {
            request->exchange_.request_body_spec_ = HttpBodySpec::None();
        }
        request->exchange_.set_io(request);
        request->schedule_handler_start();
        if (end_stream) {
            request->exchange_.request_trailers_complete_ = true;
            request->request_body_recv_.close_input();
        }
        return common::IoErr::None;
    }

    if (!request->reading_trailers_ || !end_stream) {
        if (request->discard_request_body_) {
            request->exchange_.release_request_memory();
        }
        return common::IoErr::Invalid;
    }
    if (request->exchange_.request_body_spec_.is_content_length() &&
        request->request_body_received_ != request->exchange_.request_body_spec_.content_length()) {
        if (request->discard_request_body_) {
            request->exchange_.release_request_memory();
        }
        return common::IoErr::Invalid;
    }

    request->reading_trailers_ = true;
    request->exchange_.request_trailers_complete_ = true;
    request->request_body_recv_.close_input();
    if (request->discard_request_body_) {
        request->exchange_.release_request_memory();
    }
    return common::IoErr::None;
}

common::IoErr ServerHttp2Request::on_body(void *owner, mem::IoBuf &&buf, bool end_stream) noexcept {
    auto *request = static_cast<ServerHttp2Request *>(owner);
    if (!request->request_head_received_ || request->reading_trailers_ ||
        request->exchange_.request_trailers_complete_) {
        return common::IoErr::Invalid;
    }
    if (request->exchange_.request_body_spec_.is_content_length()) {
        const std::size_t chunk_len = buf.readable();
        const std::size_t expected = request->exchange_.request_body_spec_.content_length();
        if (chunk_len > expected || request->request_body_received_ > expected - chunk_len) {
            return common::IoErr::Invalid;
        }
        request->request_body_received_ += chunk_len;
        if (end_stream && request->request_body_received_ != expected) {
            return common::IoErr::Invalid;
        }
    }
    if (request->discard_request_body_) {
        if (end_stream) {
            request->exchange_.request_trailers_complete_ = true;
            return common::IoErr::None;
        }
        return request->stream_.maybe_replenish_recv_window(0);
    }
    common::IoErr err = request->request_body_recv_.push_body(std::move(buf), end_stream);
    if (err != common::IoErr::None) {
        return err;
    }
    if (end_stream) {
        request->exchange_.request_trailers_complete_ = true;
    }
    return common::IoErr::None;
}

void ServerHttp2Request::on_stream_abort(void *owner, common::IoErr reason) noexcept {
    auto *request = static_cast<ServerHttp2Request *>(owner);
    request->on_stream_aborted(reason);
}

void ServerHttp2Request::destroy_owner(void *owner) noexcept { delete static_cast<ServerHttp2Request *>(owner); }

void ServerHttp2Request::schedule_handler_start() noexcept {
    event::EventLoop *loop = event::EventLoop::current_or_null();
    FIBER_ASSERT(loop != nullptr);
    FIBER_ASSERT(!handler_start_entry_.is_in_queue());
    stream_.retain();
    loop->post_local<ServerHttp2Request, &ServerHttp2Request::handler_start_entry_,
                     &ServerHttp2Request::on_handler_start>(*this);
}

void ServerHttp2Request::on_handler_start(ServerHttp2Request *request) noexcept {
    FIBER_ASSERT(request != nullptr);
    run_handler_task(request, Http2Stream::Lease::adopt(&request->stream_)).start();
}

fiber::async::DetachedTask ServerHttp2Request::run_handler_task(ServerHttp2Request *request,
                                                                Http2Stream::Lease lease) noexcept {
    if (!request || !request->handler_) {
        co_return;
    }

    co_await (*request->handler_)(request->exchange_);

    if (request->stream_.local_end_stream() && !request->stream_.remote_end_stream() && !request->stream_.local_rst() &&
        !request->stream_.remote_rst()) {
        request->discard_request_body_ = true;
        request->request_body_recv_.discard_buffered();
        const common::IoErr err = request->stream_.maybe_replenish_recv_window(0);
        if (err != common::IoErr::None) {
            (void) request->stream_.close_rst(Http2ErrorCode::InternalError, err);
        }
    }
    request->exchange_.set_io(nullptr);
    if (request->discard_request_body_) {
        request->exchange_.release_request_memory();
    }

    if (!request->stream_.local_end_stream() && !request->stream_.local_rst() && !request->stream_.remote_rst() &&
        request->stream_.close_reason() == common::IoErr::None) {
        (void) request->stream_.close_rst(Http2ErrorCode::Cancel, common::IoErr::NotSupported);
    }

    (void) lease;
    co_return;
}

common::IoErr ServerHttp2Request::SendResponseHeaderOp::on_encode(const Http2OutboundEncodeRequest &req,
                                                                  Http2OutboundEncodeTarget &target,
                                                                  Http2OutboundEncodeResult &result) noexcept {
    Http2HeadersFrameEncoder frame_encoder({
            .stream_id = req.stream_id,
            .max_frame_size = req.max_frame_size,
            .end_stream = end_stream_,
            .hpack = {.max_string_size = req.max_hpack_string_size},
    });
    common::IoErr err = frame_encoder.begin(target);
    if (err != common::IoErr::None) {
        return err;
    }

    if (kind_ != OutgoingHeaderKind::Trailer) {
        err = frame_encoder.encode_status(status_code_);
        if (err != common::IoErr::None) {
            frame_encoder.abort();
            return err;
        }
    }

    if (headers_ != nullptr) {
        for (const auto &field: *headers_) {
            if (field.name_len == 0) {
                continue;
            }
            const std::string_view lowcase_name = field.lowcase_view();
            err = frame_encoder.encode_field(lowcase_name, field.name_hash, field.value_view());
            if (err != common::IoErr::None) {
                frame_encoder.abort();
                return err;
            }
        }
    }

    err = frame_encoder.finish();
    if (err != common::IoErr::None) {
        return err;
    }

    result.flow_controlled_bytes = 0;
    result.operation_final_batch = true;
    result.end_stream = end_stream_;
    return common::IoErr::None;
}

void ServerHttp2Request::on_stream_aborted(common::IoErr reason) noexcept {
    if (abort_reason_ == common::IoErr::None) {
        abort_reason_ = reason;
    }
    mark_response_channel_closed();
    request_body_recv_.abort(abort_reason_);
}

common::IoErr ServerHttp2Request::set_response_channel_closed_callback(ResponseChannelClosedCallback callback,
                                                                       void *ctx) noexcept {
    if (callback == nullptr) {
        return common::IoErr::Invalid;
    }
    if (response_channel_closed_callback_ != nullptr) {
        return common::IoErr::Busy;
    }
    if (response_channel_closed_) {
        callback(ctx);
        return common::IoErr::None;
    }
    response_channel_closed_callback_ = callback;
    response_channel_closed_callback_ctx_ = ctx;
    return common::IoErr::None;
}

common::IoErr ServerHttp2Request::clear_response_channel_closed_callback(ResponseChannelClosedCallback callback,
                                                                         void *ctx) noexcept {
    if (callback == nullptr) {
        return common::IoErr::Invalid;
    }
    if (response_channel_closed_callback_ == callback && response_channel_closed_callback_ctx_ == ctx) {
        response_channel_closed_callback_ = nullptr;
        response_channel_closed_callback_ctx_ = nullptr;
    }
    return common::IoErr::None;
}

void ServerHttp2Request::mark_response_channel_closed() noexcept {
    if (response_channel_closed_) {
        return;
    }
    response_channel_closed_ = true;
    ResponseChannelClosedCallback callback = response_channel_closed_callback_;
    void *ctx = response_channel_closed_callback_ctx_;
    response_channel_closed_callback_ = nullptr;
    response_channel_closed_callback_ctx_ = nullptr;
    if (callback != nullptr) {
        callback(ctx);
    }
}

fiber::async::Task<common::IoResult<mem::IoBufChain>>
ServerHttp2Request::read_body(HttpExchange & /*exchange*/, std::size_t max_bytes,
                              std::chrono::milliseconds timeout) noexcept {
    return request_body_recv_.read_body(stream_, max_bytes, timeout);
}

fiber::async::Task<common::IoResult<void>> ServerHttp2Request::send_header(HttpExchange &exchange,
                                                                           const OutgoingHeaderBlockView &header,
                                                                           std::chrono::milliseconds timeout) {
    if (&exchange != &exchange_) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (abort_reason_ != common::IoErr::None) {
        co_return std::unexpected(abort_reason_);
    }
    if (!request_head_received_ || stream_.local_rst() || stream_.remote_rst()) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (stream_.local_end_stream()) {
        co_return std::unexpected(common::IoErr::Already);
    }
    if (stream_.conn_ == nullptr) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (header.kind == OutgoingHeaderKind::Trailer && response_raw_) {
        // RFC 9113 section 8.5: a connected stream carries only DATA and stream management frames.
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (header.kind != OutgoingHeaderKind::Trailer) {
        const bool informational = header.kind == OutgoingHeaderKind::Informational;
        if (header.status_code < 100 || header.status_code > 999) {
            co_return std::unexpected(common::IoErr::Invalid);
        }
        if (informational && (header.status_code < 100 || header.status_code >= 200)) {
            co_return std::unexpected(common::IoErr::Invalid);
        }
        if (!informational && header.status_code >= 100 && header.status_code < 200) {
            co_return std::unexpected(common::IoErr::Invalid);
        }
        if (!informational && header.body.is_raw() &&
            (header.end_stream || !response_opens_tunnel(exchange, header.status_code))) {
            co_return std::unexpected(common::IoErr::Invalid);
        }
    }

    auto result = co_await HeaderSendAwaiter(stream_, timeout, header);
    if (result && header.kind == OutgoingHeaderKind::Final) {
        response_raw_ = header.body.is_raw();
    }
    co_return result;
}

fiber::async::Task<common::IoResult<size_t>> ServerHttp2Request::write_all(HttpExchange &exchange,
                                                                           mem::IoBufChain chunk,
                                                                           std::chrono::milliseconds timeout) noexcept {
    if (&exchange != &exchange_) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (stream_.local_end_stream()) {
        co_return std::unexpected(common::IoErr::Already);
    }
    if (abort_reason_ != common::IoErr::None) {
        co_return std::unexpected(abort_reason_);
    }
    if (stream_.local_rst() || stream_.remote_rst()) {
        co_return std::unexpected(common::IoErr::Canceled);
    }
    if (stream_.conn_ == nullptr) {
        co_return std::unexpected(common::IoErr::Invalid);
    }

    co_return co_await BodyWriteAllAwaiter(stream_, timeout, std::move(chunk));
}

fiber::async::Task<common::IoResult<size_t>> ServerHttp2Request::write_all(HttpExchange &exchange,
                                                                           const std::uint8_t *buf, std::size_t len,
                                                                           bool end,
                                                                           std::chrono::milliseconds timeout) noexcept {
    if (len != 0 && buf == nullptr) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (&exchange != &exchange_) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (stream_.local_end_stream()) {
        co_return std::unexpected(common::IoErr::Already);
    }
    if (abort_reason_ != common::IoErr::None) {
        co_return std::unexpected(abort_reason_);
    }
    if (stream_.local_rst() || stream_.remote_rst()) {
        co_return std::unexpected(common::IoErr::Canceled);
    }
    if (stream_.conn_ == nullptr) {
        co_return std::unexpected(common::IoErr::Invalid);
    }

    co_return co_await BodyWriteAllAwaiter(stream_, timeout, buf, len, end);
}

fiber::async::Task<common::IoResult<size_t>> ServerHttp2Request::write(HttpExchange &exchange, mem::IoBufChain &chunk,
                                                                       std::chrono::milliseconds timeout) noexcept {
    if (&exchange != &exchange_) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (stream_.local_end_stream()) {
        co_return std::unexpected(common::IoErr::Already);
    }
    if (abort_reason_ != common::IoErr::None) {
        co_return std::unexpected(abort_reason_);
    }
    if (stream_.local_rst() || stream_.remote_rst()) {
        co_return std::unexpected(common::IoErr::Canceled);
    }
    if (stream_.conn_ == nullptr) {
        co_return std::unexpected(common::IoErr::Invalid);
    }

    co_return co_await BodyWriteSomeAwaiter(stream_, timeout, chunk);
}

fiber::async::Task<common::IoResult<size_t>> ServerHttp2Request::write(HttpExchange &exchange, const std::uint8_t *buf,
                                                                       std::size_t len, bool end,
                                                                       std::chrono::milliseconds timeout) noexcept {
    if (len != 0 && buf == nullptr) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (&exchange != &exchange_) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (stream_.local_end_stream()) {
        co_return std::unexpected(common::IoErr::Already);
    }
    if (abort_reason_ != common::IoErr::None) {
        co_return std::unexpected(abort_reason_);
    }
    if (stream_.local_rst() || stream_.remote_rst()) {
        co_return std::unexpected(common::IoErr::Canceled);
    }
    if (stream_.conn_ == nullptr) {
        co_return std::unexpected(common::IoErr::Invalid);
    }

    co_return co_await BodyWriteSomeAwaiter(stream_, timeout, buf, len, end);
}

common::IoResult<void> ServerHttp2Request::abort(HttpExchange &exchange, common::IoErr reason) noexcept {
    if (&exchange != &exchange_) {
        return std::unexpected(common::IoErr::Invalid);
    }
    const common::IoErr err = stream_.close_rst(Http2ErrorCode::Cancel, reason);
    if (err != common::IoErr::None && err != common::IoErr::Canceled) {
        return std::unexpected(err);
    }
    return {};
}

void ServerHttp2Request::reject_header_block(HeaderBlockReject reason) noexcept {
    if (stream_.conn_ != nullptr) {
        stream_.conn_->inbound_header_decode_state().set_reject(reason);
    }
}

ServerHttp2Request::DecodeStatus ServerHttp2Request::account_field(std::size_t name_len,
                                                                   std::size_t value_len) noexcept {
    Http2Connection *conn = stream_.conn_;
    if (conn == nullptr) {
        return DecodeStatus::CompressionError;
    }
    auto &decode_state = conn->inbound_header_decode_state();
    const std::size_t max_field = conn->local_max_header_field_size();
    const std::size_t max_list = conn->local_max_header_list_size();
    if (value_len > std::numeric_limits<std::size_t>::max() - kHttpHeaderFieldOverhead ||
        name_len > std::numeric_limits<std::size_t>::max() - kHttpHeaderFieldOverhead - value_len) {
        return DecodeStatus::LimitExceeded;
    }
    const std::size_t field_bytes = name_len + value_len;
    const std::size_t field_size = field_bytes + kHttpHeaderFieldOverhead;
    if (decode_state.current_header_list_size > std::numeric_limits<std::size_t>::max() - field_size) {
        return DecodeStatus::LimitExceeded;
    }
    decode_state.current_header_list_size += field_size;

    if (max_list != 0) {
        const std::size_t hard_list_limit = max_list > std::numeric_limits<std::size_t>::max() / 2
                                                    ? std::numeric_limits<std::size_t>::max()
                                                    : max_list * 2;
        if (decode_state.current_header_list_size > hard_list_limit) {
            return DecodeStatus::LimitExceeded;
        }
        if (decode_state.current_header_list_size > max_list) {
            decode_state.set_reject(HeaderBlockReject::TooLarge);
        }
    }
    if (max_field != 0) {
        const std::size_t hard_field_limit = max_field > std::numeric_limits<std::size_t>::max() / 2
                                                     ? std::numeric_limits<std::size_t>::max()
                                                     : max_field * 2;
        if (field_bytes > hard_field_limit) {
            return DecodeStatus::LimitExceeded;
        }
        if (field_bytes > max_field) {
            decode_state.set_reject(HeaderBlockReject::TooLarge);
        }
    }
    return DecodeStatus::Ok;
}

ServerHttp2Request::DecodeStatus ServerHttp2Request::handle_literal_name(const std::uint8_t *data, std::size_t len,
                                                                         bool huffman) noexcept {
    Http2Connection *conn = stream_.conn_;
    if (conn == nullptr) {
        return DecodeStatus::CompressionError;
    }
    auto &decode_state = conn->inbound_header_decode_state();
    std::uint8_t stack_buf[detail::kHuffmanStackBufferSize];
    bool decoded_on_stack = false;
    std::size_t decoded_len = len;
    if (huffman) {
        if (len <= detail::kHuffmanStackInputLimit) {
            if (!detail::decode_huffman_to_stack(data, len, stack_buf, decoded_len)) {
                return DecodeStatus::CompressionError;
            }
            decoded_on_stack = true;
        } else {
            bool ok = false;
            decoded_len = hpack_huffman_decoded_length(data, len, &ok);
            if (!ok) {
                return DecodeStatus::CompressionError;
            }
        }
    }
    const std::size_t max_field = conn->local_max_header_field_size();
    if (max_field != 0) {
        const std::size_t hard_field_limit = max_field > std::numeric_limits<std::size_t>::max() / 2
                                                     ? std::numeric_limits<std::size_t>::max()
                                                     : max_field * 2;
        if (decoded_len > hard_field_limit) {
            return DecodeStatus::LimitExceeded;
        }
        if (decoded_len > max_field) {
            decode_state.set_reject(HeaderBlockReject::TooLarge);
        }
    }

    const std::size_t max_table = conn->inbound_hpack_decoder().max_dynamic_table_size();
    if (decode_state.reject != HeaderBlockReject::None && decoded_len > max_table) {
        decode_state.clear_pending_name();
        decode_state.pending_name_len = decoded_len;
        decode_state.pending_name_discarded = true;
        return DecodeStatus::Ok;
    }

    std::string_view name;
    std::uint64_t name_hash = 0;
    std::uint8_t name_flags = 0;
    DecodeStatus status = DecodeStatus::Ok;
    if (decoded_on_stack) {
        status = materialize_name_raw(stack_buf, decoded_len, name, name_hash, name_flags);
    } else if (huffman) {
        status = materialize_name_huffman(data, len, decoded_len, name, name_hash, name_flags);
    } else {
        status = materialize_name_raw(data, len, name, name_hash, name_flags);
    }
    if (status != DecodeStatus::Ok) {
        return status;
    }
    decode_state.pending_name = name;
    decode_state.pending_name_hash = name_hash;
    decode_state.pending_name_len = name.size();
    decode_state.pending_name_stable = true;
    decode_state.pending_name_discarded = false;
    decode_state.pending_name_flags = name_flags;
    return DecodeStatus::Ok;
}

ServerHttp2Request::DecodeStatus ServerHttp2Request::handle_literal_value(const std::uint8_t *data, std::size_t len,
                                                                          bool huffman,
                                                                          Http2HpackDecoder::FieldView *out) noexcept {
    Http2Connection *conn = stream_.conn_;
    if (conn == nullptr) {
        return DecodeStatus::CompressionError;
    }
    auto &decode_state = conn->inbound_header_decode_state();
    if (!decode_state.pending_name_discarded && decode_state.pending_name.data() == nullptr) {
        return DecodeStatus::CompressionError;
    }
    std::uint8_t stack_buf[detail::kHuffmanStackBufferSize];
    bool decoded_on_stack = false;
    std::size_t decoded_len = len;
    if (huffman) {
        if (len <= detail::kHuffmanStackInputLimit) {
            if (!detail::decode_huffman_to_stack(data, len, stack_buf, decoded_len)) {
                return DecodeStatus::CompressionError;
            }
            decoded_on_stack = true;
        } else {
            bool ok = false;
            decoded_len = hpack_huffman_decoded_length(data, len, &ok);
            if (!ok) {
                return DecodeStatus::CompressionError;
            }
        }
    }

    const std::uint64_t pending_name_hash = decode_state.pending_name_hash;
    std::string_view pending_name = decode_state.pending_name;
    const std::size_t pending_name_len = decode_state.pending_name_len;
    bool pending_name_stable = decode_state.pending_name_stable;
    const bool pending_name_discarded = decode_state.pending_name_discarded;
    const std::uint8_t pending_name_flags = decode_state.pending_name_flags;
    decode_state.clear_pending_name();

    const DecodeStatus limit_status = account_field(pending_name_len, decoded_len);
    if (limit_status != DecodeStatus::Ok) {
        return limit_status;
    }

    if (decode_state.reject != HeaderBlockReject::None) {
        if (out == nullptr) {
            return DecodeStatus::Ok;
        }
        const std::size_t max_table = conn->inbound_hpack_decoder().max_dynamic_table_size();
        if (pending_name_discarded || pending_name_len + decoded_len + kHttpHeaderFieldOverhead > max_table) {
            out->clear_dynamic_table = true;
            return DecodeStatus::Ok;
        }
        std::string_view value;
        DecodeStatus status = DecodeStatus::Ok;
        if (decoded_on_stack) {
            status = materialize_value_raw(stack_buf, decoded_len, value);
        } else if (huffman) {
            status = materialize_value_huffman(data, len, decoded_len, value);
        } else {
            status = materialize_value_raw(data, len, value);
        }
        if (status != DecodeStatus::Ok) {
            return status;
        }
        if (!pending_name_stable) {
            pending_name = copy_to_pool(pending_name);
            if (!pending_name.data() && pending_name_len != 0) {
                return DecodeStatus::NoMem;
            }
        }
        out->name = pending_name;
        out->name_hash = pending_name_hash;
        out->value = value;
        out->flags = detail::classify_http2_header_field_with_name_flags(pending_name_flags, value);
        out->has_precomputed_meta = true;
        return DecodeStatus::Ok;
    }

    std::string_view value;
    DecodeStatus status = DecodeStatus::Ok;
    if (decoded_on_stack) {
        status = materialize_value_raw(stack_buf, decoded_len, value);
    } else if (huffman) {
        status = materialize_value_huffman(data, len, decoded_len, value);
    } else {
        status = materialize_value_raw(data, len, value);
    }
    if (status != DecodeStatus::Ok) {
        return status;
    }
    bool regular_field_valid = false;
    if (out != nullptr) {
        if (!pending_name_stable) {
            pending_name = copy_to_pool(pending_name);
            if (!pending_name.data() && pending_name_len != 0) {
                return DecodeStatus::NoMem;
            }
            pending_name_stable = true;
        }
        const std::uint8_t field_flags = detail::classify_http2_header_field_with_name_flags(pending_name_flags, value);
        out->name = pending_name;
        out->name_hash = pending_name_hash;
        out->value = value;
        out->flags = field_flags;
        out->has_precomputed_meta = true;
        regular_field_valid = (field_flags & Http2HpackTableEntryView::kFlagValidRegularField) != 0;
    } else {
        regular_field_valid = detail::is_valid_http2_regular_field_with_name_flags(pending_name_flags, value);
    }
    const common::IoErr err =
            commit_field(pending_name, pending_name_hash, value, pending_name_stable, true, regular_field_valid);
    if (err == common::IoErr::NoMem) {
        return DecodeStatus::NoMem;
    }
    if (err != common::IoErr::None) {
        decode_state.set_reject(HeaderBlockReject::ProtocolError);
    }
    return DecodeStatus::Ok;
}

ServerHttp2Request::DecodeStatus
ServerHttp2Request::on_indexed_field(void *owner, const Http2HpackDecoder::TableEntryView &entry) noexcept {
    auto *request = static_cast<ServerHttp2Request *>(owner);
    if (request->stream_.conn_ == nullptr) {
        return DecodeStatus::CompressionError;
    }
    auto &decode_state = request->stream_.conn_->inbound_header_decode_state();
    const DecodeStatus limit_status = request->account_field(entry.name.size(), entry.value.size());
    if (limit_status != DecodeStatus::Ok) {
        return limit_status;
    }
    if (decode_state.reject != HeaderBlockReject::None) {
        return DecodeStatus::Ok;
    }
    const bool stable = entry.stable_for_exchange();
    const common::IoErr err = request->commit_field(entry.name, entry.name_hash, entry.value, stable, stable,
                                                    entry.valid_regular_field());
    if (err == common::IoErr::NoMem) {
        return DecodeStatus::NoMem;
    }
    if (err != common::IoErr::None) {
        decode_state.set_reject(HeaderBlockReject::ProtocolError);
    }
    return DecodeStatus::Ok;
}

ServerHttp2Request::DecodeStatus
ServerHttp2Request::on_indexed_name(void *owner, const Http2HpackDecoder::TableEntryView &entry) noexcept {
    auto *request = static_cast<ServerHttp2Request *>(owner);
    if (request->stream_.conn_ == nullptr) {
        return DecodeStatus::CompressionError;
    }
    auto &decode_state = request->stream_.conn_->inbound_header_decode_state();
    decode_state.pending_name = entry.name;
    decode_state.pending_name_hash = entry.name_hash;
    decode_state.pending_name_len = entry.name.size();
    decode_state.pending_name_stable = entry.stable_for_exchange();
    decode_state.pending_name_discarded = false;
    decode_state.pending_name_flags = entry.flags;
    return DecodeStatus::Ok;
}

ServerHttp2Request::DecodeStatus ServerHttp2Request::on_name_raw(void *owner, const std::uint8_t *data,
                                                                 std::size_t len) noexcept {
    return static_cast<ServerHttp2Request *>(owner)->handle_literal_name(data, len, false);
}

ServerHttp2Request::DecodeStatus ServerHttp2Request::on_name_huffman(void *owner, const std::uint8_t *data,
                                                                     std::size_t len) noexcept {
    return static_cast<ServerHttp2Request *>(owner)->handle_literal_name(data, len, true);
}

ServerHttp2Request::DecodeStatus ServerHttp2Request::on_value_raw(void *owner, const std::uint8_t *data,
                                                                  std::size_t len,
                                                                  Http2HpackDecoder::FieldView *out) noexcept {
    return static_cast<ServerHttp2Request *>(owner)->handle_literal_value(data, len, false, out);
}

ServerHttp2Request::DecodeStatus ServerHttp2Request::on_value_huffman(void *owner, const std::uint8_t *data,
                                                                      std::size_t len,
                                                                      Http2HpackDecoder::FieldView *out) noexcept {
    return static_cast<ServerHttp2Request *>(owner)->handle_literal_value(data, len, true, out);
}

ServerHttp2Request::DecodeStatus ServerHttp2Request::materialize_name_raw(const std::uint8_t *data, std::size_t len,
                                                                          std::string_view &out,
                                                                          std::uint64_t &name_hash,
                                                                          std::uint8_t &name_flags) noexcept {
    const common::IoErr err =
            detail::materialize_name_raw_and_classify(exchange_.pool_, data, len, out, name_hash, name_flags);
    return err == common::IoErr::None ? DecodeStatus::Ok : DecodeStatus::NoMem;
}

ServerHttp2Request::DecodeStatus ServerHttp2Request::materialize_name_huffman(const std::uint8_t *data, std::size_t len,
                                                                              std::size_t decoded_len,
                                                                              std::string_view &out,
                                                                              std::uint64_t &name_hash,
                                                                              std::uint8_t &name_flags) noexcept {
    const common::IoErr err = detail::materialize_name_huffman_and_classify(exchange_.pool_, data, len, decoded_len,
                                                                            out, name_hash, name_flags);
    if (err == common::IoErr::None) {
        return DecodeStatus::Ok;
    }
    return err == common::IoErr::NoMem ? DecodeStatus::NoMem : DecodeStatus::CompressionError;
}

ServerHttp2Request::DecodeStatus ServerHttp2Request::materialize_value_raw(const std::uint8_t *data, std::size_t len,
                                                                           std::string_view &out) noexcept {
    const common::IoErr err = detail::materialize_value_raw(exchange_.pool_, data, len, out);
    return err == common::IoErr::None ? DecodeStatus::Ok : DecodeStatus::NoMem;
}

ServerHttp2Request::DecodeStatus ServerHttp2Request::materialize_value_huffman(const std::uint8_t *data,
                                                                               std::size_t len, std::size_t decoded_len,
                                                                               std::string_view &out) noexcept {
    const common::IoErr err = detail::materialize_value_huffman(exchange_.pool_, data, len, decoded_len, out);
    if (err == common::IoErr::None) {
        return DecodeStatus::Ok;
    }
    return err == common::IoErr::NoMem ? DecodeStatus::NoMem : DecodeStatus::CompressionError;
}

common::IoErr ServerHttp2Request::commit_field(std::string_view name, std::uint64_t name_hash, std::string_view value,
                                               bool name_stable, bool value_stable, bool regular_field_valid) noexcept {
    auto &decode_state = stream_.conn_->inbound_header_decode_state();
    if (is_pseudo_header(name)) {
        if (reading_trailers_ || decode_state.saw_regular_header) {
            return common::IoErr::Invalid;
        }

        static constexpr std::uint32_t kMethodHash = static_cast<std::uint32_t>(http_header_name_hash(":method"));
        static constexpr std::uint32_t kPathHash = static_cast<std::uint32_t>(http_header_name_hash(":path"));
        static constexpr std::uint32_t kSchemeHash = static_cast<std::uint32_t>(http_header_name_hash(":scheme"));
        static constexpr std::uint32_t kAuthorityHash = static_cast<std::uint32_t>(http_header_name_hash(":authority"));
        static constexpr std::uint32_t kProtocolHash = static_cast<std::uint32_t>(http_header_name_hash(":protocol"));

        switch (static_cast<std::uint32_t>(name_hash)) {
            case kMethodHash:
                if (name != ":method" || (pseudo_seen_ & MethodSeen) != 0) {
                    return common::IoErr::Invalid;
                }
                pseudo_seen_ |= MethodSeen;
                return handle_method(*this, value, value_stable);
            case kPathHash:
                if (name != ":path" || (pseudo_seen_ & PathSeen) != 0) {
                    return common::IoErr::Invalid;
                }
                pseudo_seen_ |= PathSeen;
                return handle_path(*this, value, value_stable);
            case kSchemeHash:
                if (name != ":scheme" || (pseudo_seen_ & SchemeSeen) != 0) {
                    return common::IoErr::Invalid;
                }
                pseudo_seen_ |= SchemeSeen;
                return handle_scheme(*this, value, value_stable);
            case kAuthorityHash:
                if (name != ":authority" || (pseudo_seen_ & AuthoritySeen) != 0) {
                    return common::IoErr::Invalid;
                }
                pseudo_seen_ |= AuthoritySeen;
                return handle_authority(*this, value, value_stable);
            case kProtocolHash:
                if (name != ":protocol" || (pseudo_seen_ & ProtocolSeen) != 0) {
                    return common::IoErr::Invalid;
                }
                pseudo_seen_ |= ProtocolSeen;
                return handle_protocol(*this, value, value_stable);
            default:
                return common::IoErr::Invalid;
        }
    }

    decode_state.saw_regular_header = true;
    return commit_regular_header(name, name_hash, value, name_stable, value_stable, regular_field_valid);
}

common::IoErr ServerHttp2Request::finalize_pseudo_headers() noexcept {
    if ((pseudo_seen_ & MethodSeen) == 0) {
        return common::IoErr::Invalid;
    }
    if (path_is_asterisk_ && exchange_.method_ != HttpMethod::Options) {
        return common::IoErr::Invalid;
    }
    const bool connect = exchange_.method_ == HttpMethod::Connect;
    const bool extended_connect = (pseudo_seen_ & ProtocolSeen) != 0;
    // RFC 8441 section 4: :protocol only extends CONNECT, and then keeps :scheme and :path.
    if (extended_connect && !connect) {
        return common::IoErr::Invalid;
    }
    if (connect && !extended_connect) {
        // RFC 9113 section 8.5: a classic CONNECT names only the :authority to tunnel to.
        if ((pseudo_seen_ & (SchemeSeen | PathSeen)) != 0 || (pseudo_seen_ & AuthoritySeen) == 0) {
            return common::IoErr::Invalid;
        }
    } else if ((pseudo_seen_ & (SchemeSeen | PathSeen)) != (SchemeSeen | PathSeen)) {
        // RFC 9113 section 8.3.1: every other request carries :method, :scheme and :path.
        return common::IoErr::Invalid;
    }

    if ((pseudo_seen_ & AuthoritySeen) != 0) {
        const bool validate_http_host = (connect && !extended_connect) ||
                                        equals_ascii_ci(exchange_.scheme_view_, "http") ||
                                        equals_ascii_ci(exchange_.scheme_view_, "https");
        if (validate_http_host) {
            if (!http_validate_host(authority_)) {
                return common::IoErr::Invalid;
            }
        } else if (!detail::is_valid_header_value_nginx(authority_)) {
            return common::IoErr::Invalid;
        }

        const HttpHeaders::HeaderField *host = exchange_.host_header();
        if (host != nullptr) {
            if (host->value_view() != authority_) {
                return common::IoErr::Invalid;
            }
        } else {
            static constexpr std::uint64_t kHostHeaderHash = http_header_name_hash("host");
            common::IoErr err = commit_regular_header("host", kHostHeaderHash, authority_, true, true, true);
            if (err != common::IoErr::None) {
                return err;
            }
        }
    }

    if (connect) {
        // RFC 9110 section 9.3.6: a CONNECT request has no content; its stream carries tunnel bytes.
        exchange_.request_body_spec_ = HttpBodySpec::Raw();
    }
    return common::IoErr::None;
}

common::IoErr ServerHttp2Request::commit_regular_header(std::string_view name, std::uint64_t name_hash,
                                                        std::string_view value, bool name_stable, bool value_stable,
                                                        bool regular_field_valid) noexcept {
    if (!regular_field_valid) {
        return common::IoErr::Invalid;
    }
    if (discard_request_body_) {
        return common::IoErr::None;
    }
    if (!reading_trailers_) {
        common::IoErr err = apply_regular_header_policy(name, name_hash, value);
        if (err != common::IoErr::None) {
            return err;
        }
    }

    std::string_view name_copy = name_stable ? name : copy_to_pool(name);
    std::string_view value_copy = value_stable ? value : copy_to_pool(value);
    if ((!name_copy.data() && !name.empty()) || (!value_copy.data() && !value.empty())) {
        return common::IoErr::NoMem;
    }

    HttpHeaders &target = reading_trailers_ ? exchange_.request_trailers_ : exchange_.request_headers_;
    char *lowcase_name = name_copy.empty() ? nullptr : const_cast<char *>(name_copy.data());
    auto *field = target.add_view(name_copy, value_copy, lowcase_name, name_hash);
    if (!field) {
        return common::IoErr::NoMem;
    }
    if (!reading_trailers_) {
        exchange_.cache_request_header_field(*field);
    }
    return common::IoErr::None;
}

common::IoErr ServerHttp2Request::apply_regular_header_policy(std::string_view name, std::uint64_t name_hash,
                                                              std::string_view value) noexcept {
    static constexpr std::uint64_t kContentLengthHash = http_header_name_hash("content-length");
    if (name_hash != kContentLengthHash || name != "content-length") {
        return common::IoErr::None;
    }

    unsigned long long parsed = 0;
    const char *first = value.data();
    const char *last = value.data() + value.size();
    const auto result = std::from_chars(first, last, parsed, 10);
    if (result.ec != std::errc() || result.ptr != last ||
        parsed > static_cast<unsigned long long>(std::numeric_limits<std::size_t>::max())) {
        return common::IoErr::Invalid;
    }

    const std::size_t length = static_cast<std::size_t>(parsed);
    if (exchange_.request_body_spec_.is_content_length() && exchange_.request_body_spec_.content_length() != length) {
        return common::IoErr::Invalid;
    }
    exchange_.request_body_spec_ = HttpBodySpec::ContentLength(length);
    return common::IoErr::None;
}

common::IoErr ServerHttp2Request::handle_method(ServerHttp2Request &request, std::string_view value,
                                                bool value_stable) noexcept {
    const HttpMethod parsed = parse_method(value);
    if (parsed == HttpMethod::Unknown && !detail::is_valid_token(value)) {
        return common::IoErr::Invalid;
    }
    std::string_view method = value_stable ? value : request.copy_to_pool(value);
    if (method.data() == nullptr && !method.empty()) {
        return common::IoErr::NoMem;
    }
    request.exchange_.method_view_ = method;
    request.exchange_.method_ = parsed;
    return common::IoErr::None;
}

common::IoErr ServerHttp2Request::handle_path(ServerHttp2Request &request, std::string_view value,
                                              bool value_stable) noexcept {
    if (value == "*") {
        request.path_is_asterisk_ = true;
        request.exchange_.uri_.unparsed_uri = "*";
        request.exchange_.uri_.path = "*";
        request.exchange_.uri_.query = {};
        request.exchange_.uri_.exten = {};
        return common::IoErr::None;
    }
    std::string_view path = value_stable ? value : request.copy_to_pool(value);
    if (path.data() == nullptr && !path.empty()) {
        return common::IoErr::NoMem;
    }
    HttpUriParseState uri_state{};
    common::IoErr err = http_parse_uri(path, uri_state);
    if (err != common::IoErr::None) {
        return err;
    }
    err = http_process_uri(path, uri_state, request.exchange_.uri_, &request.exchange_.pool());
    if (err != common::IoErr::None) {
        return err;
    }
    return common::IoErr::None;
}

common::IoErr ServerHttp2Request::handle_scheme(ServerHttp2Request &request, std::string_view value,
                                                bool value_stable) noexcept {
    if (!detail::is_valid_scheme(value)) {
        return common::IoErr::Invalid;
    }
    std::string_view scheme = value_stable ? value : request.copy_to_pool(value);
    if (scheme.data() == nullptr && !scheme.empty()) {
        return common::IoErr::NoMem;
    }
    request.exchange_.scheme_view_ = scheme;
    return common::IoErr::None;
}

common::IoErr ServerHttp2Request::handle_authority(ServerHttp2Request &request, std::string_view value,
                                                   bool value_stable) noexcept {
    std::string_view authority = value_stable ? value : request.copy_to_pool(value);
    if (authority.data() == nullptr && !value.empty()) {
        return common::IoErr::NoMem;
    }
    request.authority_ = authority;
    return common::IoErr::None;
}

common::IoErr ServerHttp2Request::handle_protocol(ServerHttp2Request &request, std::string_view value,
                                                  bool value_stable) noexcept {
    const Http2Connection *conn = request.stream_.conn_;
    if (conn == nullptr || !conn->local_enable_connect_protocol()) {
        return common::IoErr::Invalid;
    }
    if (!detail::is_valid_token(value)) {
        return common::IoErr::Invalid;
    }
    std::string_view protocol = value_stable ? value : request.copy_to_pool(value);
    if (protocol.data() == nullptr && !protocol.empty()) {
        return common::IoErr::NoMem;
    }
    request.exchange_.protocol_view_ = protocol;
    return common::IoErr::None;
}

std::string_view ServerHttp2Request::copy_to_pool(const std::uint8_t *data, std::size_t len) noexcept {
    if (len == 0) {
        return {};
    }
    auto *mem = static_cast<char *>(exchange_.pool_.alloc(len));
    if (!mem) {
        return {};
    }
    std::memcpy(mem, data, len);
    return {mem, len};
}

std::string_view ServerHttp2Request::copy_to_pool(std::string_view value) noexcept {
    return copy_to_pool(reinterpret_cast<const std::uint8_t *>(value.data()), value.size());
}

} // namespace fiber::http
