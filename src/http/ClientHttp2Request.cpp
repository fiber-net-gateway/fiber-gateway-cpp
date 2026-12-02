#include <fiber/http/ClientHttp2Request.h>

#include <algorithm>
#include <coroutine>
#include <cstring>
#include <limits>
#include <new>

#include <fiber/common/Assert.h>
#include <fiber/event/EventLoop.h>
#include <fiber/http/ClientHttp2Exchange.h>
#include <fiber/http/Http2Connection.h>
#include <fiber/http/HttpHeaderLimits.h>
#include "http/Http2HeadersFrameEncoder.h"
#include "http/Huffman.h"
#include "http/detail/Http2DataSendOps.h"
#include "http/detail/Http2HeaderDecodeUtil.h"

namespace fiber::http {

namespace {

bool is_status_informational(int status_code) noexcept { return status_code >= 100 && status_code < 200; }

bool is_valid_status_code(int status_code) noexcept { return status_code >= 100 && status_code <= 999; }

bool is_terminal_request_write_error(common::IoErr error) noexcept {
    switch (error) {
        case common::IoErr::None:
        case common::IoErr::Invalid:
        case common::IoErr::Busy:
        case common::IoErr::Already:
        case common::IoErr::NoMem:
        case common::IoErr::MessageTooLarge:
        case common::IoErr::NotSupported:
            return false;
        default:
            return true;
    }
}

} // namespace

struct ClientHttp2Request::SendRequestHeaderOp {
    static constexpr Http2OutboundKind kOutboundKind = Http2OutboundKind::Headers;

    SendRequestHeaderOp(const Http2RequestHead &head, bool end_stream) noexcept :
        method_(head.method), scheme_(head.scheme), authority_(head.authority), path_(head.path),
        protocol_(head.protocol), headers_(head.headers), end_stream_(end_stream) {}

    common::IoErr on_encode(const Http2OutboundEncodeRequest &req, Http2OutboundEncodeTarget &target,
                            Http2OutboundEncodeResult &result) noexcept;

    HttpMethod method_ = HttpMethod::Unknown;
    std::string_view scheme_{};
    std::string_view authority_{};
    std::string_view path_{};
    std::string_view protocol_{};
    const HttpHeaders *headers_ = nullptr;
    bool end_stream_ = false;
};

struct ClientHttp2Request::SendRequestTrailerOp {
    static constexpr Http2OutboundKind kOutboundKind = Http2OutboundKind::Headers;

    explicit SendRequestTrailerOp(const HttpHeaders &headers) noexcept : headers_(&headers) {}

    common::IoErr on_encode(const Http2OutboundEncodeRequest &req, Http2OutboundEncodeTarget &target,
                            Http2OutboundEncodeResult &result) const noexcept;

    const HttpHeaders *headers_ = nullptr;
};

const Http2Stream::Ops &ClientHttp2Request::stream_ops() noexcept {
    static const Http2Stream::Ops kOps{
            .on_destroy = &ClientHttp2Request::destroy_owner,
            .on_header_block_start = &ClientHttp2Request::on_header_block_start,
            .on_header_block_complete = &ClientHttp2Request::on_header_block_complete,
            .on_body = &ClientHttp2Request::on_body,
            .on_abort = &ClientHttp2Request::on_stream_abort,
    };
    return kOps;
}

const Http2HpackDecoder::Ops &ClientHttp2Request::decoder_ops() noexcept {
    static const Http2HpackDecoder::Ops kOps{
            .on_indexed_field = &ClientHttp2Request::on_indexed_field,
            .on_indexed_name = &ClientHttp2Request::on_indexed_name,
            .on_name_raw = &ClientHttp2Request::on_name_raw,
            .on_name_huffman = &ClientHttp2Request::on_name_huffman,
            .on_value_raw = &ClientHttp2Request::on_value_raw,
            .on_value_huffman = &ClientHttp2Request::on_value_huffman,
    };
    return kOps;
}

ClientHttp2Request::ClientHttp2Request(Http2Connection &conn, mem::BufPool &pool) noexcept :
    conn_(&conn), stream_(this, stream_ops()), pool_(&pool), response_header_recv_(pool) {}

ClientHttp2Request *ClientHttp2Request::create(Http2Connection &conn, mem::BufPool &pool) noexcept {
    return new (std::nothrow) ClientHttp2Request(conn, pool);
}

Http2ExtendedConnectSupport ClientHttp2Request::extended_connect_support() const noexcept {
    if (!conn_ || !conn_->peer_settings_received()) {
        return Http2ExtendedConnectSupport::Unknown;
    }
    return conn_->peer_enable_connect_protocol() ? Http2ExtendedConnectSupport::Enabled
                                                 : Http2ExtendedConnectSupport::Disabled;
}

fiber::async::Task<common::IoResult<void>>
ClientHttp2Request::send_request_header(const Http2RequestHead &head, bool end_stream,
                                        std::chrono::milliseconds timeout) noexcept {
    if (conn_ == nullptr) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (request_headers_sent_ || stream_.local_end_stream()) {
        co_return std::unexpected(common::IoErr::Already);
    }
    if (abort_reason_ != common::IoErr::None) {
        co_return std::unexpected(abort_reason_);
    }
    if (stream_.local_rst() || stream_.remote_rst()) {
        co_return std::unexpected(common::IoErr::Canceled);
    }

    auto result = co_await HeaderSendAwaiter(stream_, timeout, head, end_stream);
    if (result) {
        request_headers_sent_ = true;
    }
    co_return result;
}

fiber::async::Task<common::IoResult<std::size_t>>
ClientHttp2Request::write_all(mem::IoBufChain chunk, std::chrono::milliseconds timeout) noexcept {
    if (conn_ == nullptr) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (!request_headers_sent_) {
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

    auto result = co_await BodyWriteAllAwaiter(stream_, timeout, std::move(chunk));
    if (!result) {
        record_request_write_error(result.error());
    }
    co_return result;
}

fiber::async::Task<common::IoResult<std::size_t>>
ClientHttp2Request::write(mem::IoBufChain &chunk, std::chrono::milliseconds timeout) noexcept {
    if (conn_ == nullptr) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (!request_headers_sent_) {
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

    auto result = co_await BodyWriteSomeAwaiter(stream_, timeout, chunk);
    if (!result) {
        record_request_write_error(result.error());
    }
    co_return result;
}

fiber::async::Task<common::IoResult<std::size_t>>
ClientHttp2Request::write(const std::uint8_t *buf, std::size_t len, bool end_stream,
                          std::chrono::milliseconds timeout) noexcept {
    if (len != 0 && buf == nullptr) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (conn_ == nullptr) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (!request_headers_sent_) {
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

    auto result = co_await BodyWriteSomeAwaiter(stream_, timeout, buf, len, end_stream);
    if (!result) {
        record_request_write_error(result.error());
    }
    co_return result;
}

fiber::async::Task<common::IoResult<void>>
ClientHttp2Request::write_trailer(const HttpHeaders &headers, std::chrono::milliseconds timeout) noexcept {
    if (conn_ == nullptr) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (!request_headers_sent_) {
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

    co_return co_await TrailerSendAwaiter(stream_, timeout, headers);
}

fiber::async::Task<common::IoResult<mem::IoBufChain>>
ClientHttp2Request::read_body(std::size_t max_bytes, std::chrono::milliseconds timeout) noexcept {
    if (conn_ == nullptr) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    co_return co_await response_body_recv_.read_body(stream_, max_bytes, timeout);
}

fiber::async::Task<common::IoResult<const Http2ResponseHead *>>
ClientHttp2Request::read_header(std::chrono::milliseconds timeout) noexcept {
    if (conn_ == nullptr) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    co_return co_await response_header_recv_.read_header(timeout);
}

common::IoErr ClientHttp2Request::on_header_block_start(void *owner, Http2HpackDecoder::Sink &sink) noexcept {
    if (!owner) {
        return common::IoErr::Invalid;
    }
    auto *request = static_cast<ClientHttp2Request *>(owner);
    if (request->current_header_node_ != nullptr) {
        return common::IoErr::Invalid;
    }
    if (request->response_head_received_) {
        if (request->stream_.remote_end_stream() || request->stream_.remote_rst()) {
            return common::IoErr::Invalid;
        }
        request->reading_trailers_ = true;
    } else {
        request->reading_trailers_ = false;
    }
    request->current_header_node_ = request->response_header_recv_.allocate_node();
    if (!request->current_header_node_) {
        return common::IoErr::NoMem;
    }
    request->pending_name_ = {};
    request->pending_name_hash_ = 0;
    request->pending_name_len_ = 0;
    request->pending_name_stable_ = false;
    request->pending_name_discarded_ = false;
    request->current_header_list_size_ = 0;
    request->header_block_too_large_ = false;
    request->current_block_has_status_ = false;
    request->saw_regular_header_in_block_ = false;
    sink.ctx = request;
    sink.ops = &decoder_ops();
    return common::IoErr::None;
}

common::IoErr ClientHttp2Request::on_header_block_complete(void *owner, bool end_stream) noexcept {
    if (!owner) {
        return common::IoErr::Invalid;
    }
    auto *request = static_cast<ClientHttp2Request *>(owner);
    if (request->header_block_too_large_) {
        request->current_header_node_ = nullptr;
        request->pending_name_ = {};
        request->pending_name_hash_ = 0;
        request->pending_name_len_ = 0;
        request->pending_name_stable_ = false;
        request->pending_name_discarded_ = false;
        return common::IoErr::MessageTooLarge;
    }
    auto *node = request->current_header_node_;
    if (!node) {
        return common::IoErr::Invalid;
    }

    if (request->reading_trailers_) {
        if (request->current_block_has_status_ || !end_stream) {
            return common::IoErr::Invalid;
        }
        node->head.kind = OutgoingHeaderKind::Trailer;
        node->head.end_stream = end_stream;
        common::IoErr err = request->response_header_recv_.push_header_block(node);
        request->current_header_node_ = nullptr;
        request->pending_name_ = {};
        request->pending_name_hash_ = 0;
        request->pending_name_stable_ = false;
        if (err != common::IoErr::None) {
            return err;
        }
        if (end_stream) {
            request->response_body_recv_.close_input();
            request->response_header_recv_.close_input();
        }
        return common::IoErr::None;
    }

    if (!request->current_block_has_status_ || !is_valid_status_code(node->head.status_code)) {
        return common::IoErr::Invalid;
    }
    node->head.kind = is_status_informational(node->head.status_code) ? OutgoingHeaderKind::Informational
                                                                      : OutgoingHeaderKind::Final;
    if (end_stream && node->head.kind == OutgoingHeaderKind::Informational) {
        return common::IoErr::Invalid;
    }
    node->head.end_stream = end_stream;
    common::IoErr err = request->response_header_recv_.push_header_block(node);
    request->current_header_node_ = nullptr;
    request->pending_name_ = {};
    request->pending_name_hash_ = 0;
    request->pending_name_stable_ = false;
    if (err != common::IoErr::None) {
        return err;
    }
    if (node->head.kind == OutgoingHeaderKind::Final) {
        request->response_head_received_ = true;
    }
    if (end_stream) {
        request->response_body_recv_.close_input();
        request->response_header_recv_.close_input();
    }
    return common::IoErr::None;
}

common::IoErr ClientHttp2Request::on_body(void *owner, mem::IoBuf &&buf, bool end_stream) noexcept {
    if (!owner) {
        return common::IoErr::Invalid;
    }
    auto *request = static_cast<ClientHttp2Request *>(owner);
    if (!request->response_head_received_ || request->reading_trailers_) {
        return common::IoErr::Invalid;
    }
    common::IoErr err = request->response_body_recv_.push_body(std::move(buf), end_stream);
    if (err != common::IoErr::None) {
        return err;
    }
    if (end_stream) {
        request->response_header_recv_.close_input();
    }
    return common::IoErr::None;
}

common::IoErr ClientHttp2Request::account_field(std::size_t name_len, std::size_t value_len) noexcept {
    const std::size_t max_field = conn_ != nullptr ? conn_->local_max_header_field_size() : 0;
    const std::size_t max_list = conn_ != nullptr ? conn_->local_max_header_list_size() : 0;
    if (value_len > std::numeric_limits<std::size_t>::max() - kHttpHeaderFieldOverhead ||
        name_len > std::numeric_limits<std::size_t>::max() - kHttpHeaderFieldOverhead - value_len) {
        return common::IoErr::MessageTooLarge;
    }
    const std::size_t field_bytes = name_len + value_len;
    const std::size_t field_size = field_bytes + kHttpHeaderFieldOverhead;
    if (current_header_list_size_ > std::numeric_limits<std::size_t>::max() - field_size) {
        return common::IoErr::MessageTooLarge;
    }
    current_header_list_size_ += field_size;

    if (max_list != 0) {
        const std::size_t hard_list_limit = max_list > std::numeric_limits<std::size_t>::max() / 2
                                                    ? std::numeric_limits<std::size_t>::max()
                                                    : max_list * 2;
        if (current_header_list_size_ > hard_list_limit) {
            return common::IoErr::MessageTooLarge;
        }
        if (current_header_list_size_ > max_list) {
            header_block_too_large_ = true;
        }
    }
    if (max_field != 0) {
        const std::size_t hard_field_limit = max_field > std::numeric_limits<std::size_t>::max() / 2
                                                     ? std::numeric_limits<std::size_t>::max()
                                                     : max_field * 2;
        if (field_bytes > hard_field_limit) {
            return common::IoErr::MessageTooLarge;
        }
        if (field_bytes > max_field) {
            header_block_too_large_ = true;
        }
    }
    return common::IoErr::None;
}

common::IoErr ClientHttp2Request::handle_literal_name(const std::uint8_t *data, std::size_t len,
                                                      bool huffman) noexcept {
    std::size_t decoded_len = len;
    if (huffman) {
        bool ok = false;
        decoded_len = hpack_huffman_decoded_length(data, len, &ok);
        if (!ok) {
            if (conn_ != nullptr) {
                conn_->inbound_hpack_decoder().mark_compression_error();
            }
            return common::IoErr::Invalid;
        }
    }
    const std::size_t max_field = conn_ != nullptr ? conn_->local_max_header_field_size() : 0;
    if (max_field != 0) {
        const std::size_t hard_field_limit = max_field > std::numeric_limits<std::size_t>::max() / 2
                                                     ? std::numeric_limits<std::size_t>::max()
                                                     : max_field * 2;
        if (decoded_len > hard_field_limit) {
            return common::IoErr::MessageTooLarge;
        }
        if (decoded_len > max_field) {
            header_block_too_large_ = true;
        }
    }

    const std::size_t max_table = conn_ != nullptr ? conn_->inbound_hpack_decoder().max_dynamic_table_size() : 0;
    if (header_block_too_large_ && decoded_len > max_table) {
        pending_name_ = {};
        pending_name_hash_ = 0;
        pending_name_len_ = decoded_len;
        pending_name_stable_ = false;
        pending_name_discarded_ = true;
        return common::IoErr::None;
    }

    std::string_view name;
    std::uint64_t name_hash = 0;
    common::IoErr err = huffman ? materialize_name_huffman(data, len, name, name_hash)
                                : materialize_name_raw(data, len, name, name_hash);
    if (err != common::IoErr::None) {
        return err;
    }
    pending_name_ = name;
    pending_name_hash_ = name_hash;
    pending_name_len_ = name.size();
    pending_name_stable_ = true;
    pending_name_discarded_ = false;
    return common::IoErr::None;
}

common::IoErr ClientHttp2Request::handle_literal_value(const std::uint8_t *data, std::size_t len, bool huffman,
                                                       Http2HpackDecoder::FieldView *out) noexcept {
    if (!pending_name_discarded_ && pending_name_.data() == nullptr) {
        return common::IoErr::Invalid;
    }
    std::size_t decoded_len = len;
    if (huffman) {
        bool ok = false;
        decoded_len = hpack_huffman_decoded_length(data, len, &ok);
        if (!ok) {
            if (conn_ != nullptr) {
                conn_->inbound_hpack_decoder().mark_compression_error();
            }
            return common::IoErr::Invalid;
        }
    }

    const std::uint64_t pending_name_hash = pending_name_hash_;
    std::string_view pending_name = pending_name_;
    const std::size_t pending_name_len = pending_name_len_;
    bool pending_name_stable = pending_name_stable_;
    const bool pending_name_discarded = pending_name_discarded_;
    pending_name_ = {};
    pending_name_hash_ = 0;
    pending_name_len_ = 0;
    pending_name_stable_ = false;
    pending_name_discarded_ = false;

    const common::IoErr limit_err = account_field(pending_name_len, decoded_len);
    if (limit_err != common::IoErr::None) {
        return limit_err;
    }

    if (header_block_too_large_) {
        if (out == nullptr) {
            return common::IoErr::None;
        }
        const std::size_t max_table = conn_ != nullptr ? conn_->inbound_hpack_decoder().max_dynamic_table_size() : 0;
        if (pending_name_discarded || pending_name_len + decoded_len + kHttpHeaderFieldOverhead > max_table) {
            out->clear_dynamic_table = true;
            return common::IoErr::None;
        }
        std::string_view value;
        common::IoErr err =
                huffman ? materialize_value_huffman(data, len, value) : materialize_value_raw(data, len, value);
        if (err != common::IoErr::None) {
            return err;
        }
        if (!pending_name_stable) {
            pending_name = copy_to_pool(pending_name);
            if (!pending_name.data() && pending_name_len != 0) {
                return common::IoErr::NoMem;
            }
        }
        out->name = pending_name;
        out->name_hash = pending_name_hash;
        out->value = value;
        return common::IoErr::None;
    }

    std::string_view value;
    common::IoErr err = huffman ? materialize_value_huffman(data, len, value) : materialize_value_raw(data, len, value);
    if (err != common::IoErr::None) {
        return err;
    }
    if (out != nullptr && !pending_name_stable) {
        pending_name = copy_to_pool(pending_name);
        if (!pending_name.data() && pending_name_len != 0) {
            return common::IoErr::NoMem;
        }
        pending_name_stable = true;
        out->name = pending_name;
        out->name_hash = pending_name_hash;
        out->value = value;
    } else if (out != nullptr) {
        out->name = pending_name;
        out->name_hash = pending_name_hash;
        out->value = value;
    }
    return commit_field(pending_name, pending_name_hash, value, pending_name_stable, true);
}

common::IoErr ClientHttp2Request::on_indexed_field(void *owner, Http2HpackDecoder::TableEntryView entry) noexcept {
    if (!owner) {
        return common::IoErr::Invalid;
    }
    auto *request = static_cast<ClientHttp2Request *>(owner);
    const common::IoErr limit_err = request->account_field(entry.name.size(), entry.value.size());
    if (limit_err != common::IoErr::None) {
        return limit_err;
    }
    if (request->header_block_too_large_) {
        return common::IoErr::None;
    }
    const bool stable = entry.stable_for_exchange();
    return request->commit_field(entry.name, entry.name_hash, entry.value, stable, stable);
}

common::IoErr ClientHttp2Request::on_indexed_name(void *owner, Http2HpackDecoder::TableEntryView entry) noexcept {
    if (!owner) {
        return common::IoErr::Invalid;
    }
    auto *request = static_cast<ClientHttp2Request *>(owner);
    request->pending_name_ = entry.name;
    request->pending_name_hash_ = entry.name_hash;
    request->pending_name_len_ = entry.name.size();
    request->pending_name_stable_ = entry.stable_for_exchange();
    request->pending_name_discarded_ = false;
    return common::IoErr::None;
}

common::IoErr ClientHttp2Request::on_name_raw(void *owner, const std::uint8_t *data, std::size_t len) noexcept {
    if (!owner) {
        return common::IoErr::Invalid;
    }
    return static_cast<ClientHttp2Request *>(owner)->handle_literal_name(data, len, false);
}

common::IoErr ClientHttp2Request::on_name_huffman(void *owner, const std::uint8_t *data, std::size_t len) noexcept {
    if (!owner) {
        return common::IoErr::Invalid;
    }
    return static_cast<ClientHttp2Request *>(owner)->handle_literal_name(data, len, true);
}

common::IoErr ClientHttp2Request::on_value_raw(void *owner, const std::uint8_t *data, std::size_t len,
                                               Http2HpackDecoder::FieldView *out) noexcept {
    if (!owner) {
        return common::IoErr::Invalid;
    }
    return static_cast<ClientHttp2Request *>(owner)->handle_literal_value(data, len, false, out);
}

common::IoErr ClientHttp2Request::on_value_huffman(void *owner, const std::uint8_t *data, std::size_t len,
                                                   Http2HpackDecoder::FieldView *out) noexcept {
    if (!owner) {
        return common::IoErr::Invalid;
    }
    return static_cast<ClientHttp2Request *>(owner)->handle_literal_value(data, len, true, out);
}

common::IoErr ClientHttp2Request::SendRequestHeaderOp::on_encode(const Http2OutboundEncodeRequest &req,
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

    err = frame_encoder.encode_method(method_);
    if (err == common::IoErr::None && !scheme_.empty()) {
        err = frame_encoder.encode_scheme(scheme_);
    }
    if (err == common::IoErr::None && !authority_.empty()) {
        err = frame_encoder.encode_authority(authority_);
    }
    if (err == common::IoErr::None && !path_.empty()) {
        err = frame_encoder.encode_path(path_);
    }
    if (err == common::IoErr::None && !protocol_.empty()) {
        err = frame_encoder.encode_protocol(protocol_);
    }
    if (err != common::IoErr::None) {
        frame_encoder.abort();
        return err;
    }

    if (headers_ != nullptr) {
        for (const auto &field: *headers_) {
            if (field.name_len == 0) {
                continue;
            }
            std::string_view lowcase_name = field.lowcase_view();
            if (lowcase_name.empty()) {
                lowcase_name = field.name_view();
            }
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

common::IoErr ClientHttp2Request::SendRequestTrailerOp::on_encode(const Http2OutboundEncodeRequest &req,
                                                                  Http2OutboundEncodeTarget &target,
                                                                  Http2OutboundEncodeResult &result) const noexcept {
    Http2HeadersFrameEncoder frame_encoder({
            .stream_id = req.stream_id,
            .max_frame_size = req.max_frame_size,
            .end_stream = true,
            .hpack = {.max_string_size = req.max_hpack_string_size},
    });
    common::IoErr err = frame_encoder.begin(target);
    if (err != common::IoErr::None) {
        return err;
    }

    if (headers_ != nullptr) {
        for (const auto &field: *headers_) {
            if (field.name_len == 0) {
                continue;
            }
            std::string_view lowcase_name = field.lowcase_view();
            if (lowcase_name.empty()) {
                lowcase_name = field.name_view();
            }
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
    result.end_stream = true;
    return common::IoErr::None;
}

void ClientHttp2Request::on_stream_abort(void *owner, common::IoErr reason) noexcept {
    if (!owner) {
        return;
    }
    static_cast<ClientHttp2Request *>(owner)->on_stream_aborted(reason);
}

void ClientHttp2Request::record_request_write_error(common::IoErr error) noexcept {
    if (!is_terminal_request_write_error(error) || abort_reason_ != common::IoErr::None) {
        return;
    }
    (void) stream_.close_rst(Http2ErrorCode::Cancel, error);
    if (abort_reason_ == common::IoErr::None) {
        on_stream_aborted(error);
    }
}

common::IoErr ClientHttp2Request::handle_status(std::string_view value) noexcept {
    if (reading_trailers_ || current_block_has_status_ || value.size() != 3) {
        return common::IoErr::Invalid;
    }
    int status_code = 0;
    for (char ch: value) {
        if (ch < '0' || ch > '9') {
            return common::IoErr::Invalid;
        }
        status_code = (status_code * 10) + (ch - '0');
    }
    current_header_node_->head.status_code = status_code;
    current_block_has_status_ = true;
    return common::IoErr::None;
}

common::IoErr ClientHttp2Request::commit_field(std::string_view name, std::uint64_t name_hash, std::string_view value,
                                               bool name_stable, bool value_stable) noexcept {
    if (current_header_node_ == nullptr) {
        return common::IoErr::Invalid;
    }
    if (!name.empty() && name.front() == ':') {
        if (saw_regular_header_in_block_) {
            return common::IoErr::Invalid;
        }
        if (name == ":status") {
            return handle_status(value);
        }
        return common::IoErr::Invalid;
    }
    return commit_regular_header(name, name_hash, value, name_stable, value_stable);
}

common::IoErr ClientHttp2Request::commit_regular_header(std::string_view name, std::uint64_t name_hash,
                                                        std::string_view value, bool name_stable,
                                                        bool value_stable) noexcept {
    if (!current_header_node_) {
        return common::IoErr::Invalid;
    }
    if (!detail::is_valid_http2_regular_header_name(name) ||
        detail::is_forbidden_http2_connection_header(name, name_hash, value)) {
        return common::IoErr::Invalid;
    }
    std::string_view name_copy = name_stable ? name : copy_to_pool(name);
    if (!name_copy.data() && !name.empty()) {
        return common::IoErr::NoMem;
    }
    std::string_view value_copy = value_stable ? value : copy_to_pool(value);
    if (!value_copy.data() && !value.empty()) {
        return common::IoErr::NoMem;
    }
    // The third argument intentionally passes data() as the stable-copy
    // pointer (not a NUL-terminated C string); the size travels in the view.
    // NOLINTNEXTLINE(bugprone-suspicious-stringview-data-usage)
    if (current_header_node_->head.headers.add_view(name_copy, value_copy, name_copy.data(), name_hash) == nullptr) {
        return common::IoErr::NoMem;
    }
    saw_regular_header_in_block_ = true;
    return common::IoErr::None;
}

common::IoErr ClientHttp2Request::materialize_name_raw(const std::uint8_t *data, std::size_t len, std::string_view &out,
                                                       std::uint64_t &name_hash) noexcept {
    FIBER_ASSERT(pool_ != nullptr);
    return detail::materialize_name_raw(*pool_, data, len, out, name_hash);
}

common::IoErr ClientHttp2Request::materialize_name_huffman(const std::uint8_t *data, std::size_t len,
                                                           std::string_view &out, std::uint64_t &name_hash) noexcept {
    FIBER_ASSERT(pool_ != nullptr);
    const common::IoErr err = detail::materialize_name_huffman(*pool_, data, len, out, name_hash);
    if (err == common::IoErr::Invalid && conn_ != nullptr) {
        conn_->inbound_hpack_decoder().mark_compression_error();
    }
    return err;
}

common::IoErr ClientHttp2Request::materialize_value_raw(const std::uint8_t *data, std::size_t len,
                                                        std::string_view &out) noexcept {
    FIBER_ASSERT(pool_ != nullptr);
    return detail::materialize_value_raw(*pool_, data, len, out);
}

common::IoErr ClientHttp2Request::materialize_value_huffman(const std::uint8_t *data, std::size_t len,
                                                            std::string_view &out) noexcept {
    FIBER_ASSERT(pool_ != nullptr);
    const common::IoErr err = detail::materialize_value_huffman(*pool_, data, len, out);
    if (err == common::IoErr::Invalid && conn_ != nullptr) {
        conn_->inbound_hpack_decoder().mark_compression_error();
    }
    return err;
}

std::string_view ClientHttp2Request::copy_to_pool(std::string_view value) noexcept {
    FIBER_ASSERT(pool_ != nullptr);
    return detail::copy_to_pool(*pool_, value);
}

void ClientHttp2Request::on_stream_aborted(common::IoErr reason) noexcept {
    if (abort_reason_ == common::IoErr::None) {
        abort_reason_ = reason;
    }
    response_body_recv_.abort(abort_reason_);
    response_header_recv_.abort(abort_reason_);
}

void ClientHttp2Request::destroy_owner(void *owner) noexcept { delete static_cast<ClientHttp2Request *>(owner); }

} // namespace fiber::http
