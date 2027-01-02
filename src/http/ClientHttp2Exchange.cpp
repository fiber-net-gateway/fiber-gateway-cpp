#include <fiber/http/ClientHttp2Exchange.h>

#include <algorithm>
#include <coroutine>
#include <cstring>
#include <limits>
#include <memory>
#include <new>
#include <string_view>
#include <utility>

#include <fiber/common/Assert.h>
#include <fiber/common/NonMovable.h>
#include <fiber/common/mem/BufPool.h>
#include <fiber/event/EventLoop.h>
#include <fiber/http/Http2ClientConnection.h>
#include <fiber/http/Http2Connection.h>
#include <fiber/http/Http2HpackDecoder.h>
#include <fiber/http/Http2LocalStreamGate.h>
#include <fiber/http/HttpHeaderLimits.h>
#include <fiber/http/detail/Http2BodyRecvState.h>
#include <fiber/http/detail/Http2HeaderBlockQueue.h>
#include <fiber/http/detail/Http2SendAwaiter.h>
#include "http/Http2HeadersFrameEncoder.h"
#include "http/Huffman.h"
#include "http/detail/Http2DataSendOps.h"
#include "http/detail/Http2HeaderDecodeUtil.h"

namespace fiber::http {

namespace {

using TimePoint = std::chrono::steady_clock::time_point;

TimePoint deadline_after(std::chrono::milliseconds timeout) noexcept {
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

std::chrono::milliseconds remaining_timeout(TimePoint deadline) noexcept {
    if (deadline == TimePoint::max()) {
        return std::chrono::milliseconds::max();
    }
    const TimePoint now = event::EventLoop::current().now();
    if (now >= deadline) {
        return std::chrono::milliseconds::zero();
    }
    return std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
}

template<typename T>
fiber::async::Task<common::IoResult<T>> make_error_task(common::IoErr err) noexcept {
    co_return std::unexpected(err);
}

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

class ClientHttp2Exchange::State : public common::NonCopyable, public common::NonMovable {
public:
    struct SendRequestHeaderOp {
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

    struct SendRequestTrailerOp {
        static constexpr Http2OutboundKind kOutboundKind = Http2OutboundKind::Headers;

        explicit SendRequestTrailerOp(const HttpHeaders &headers) noexcept : headers_(&headers) {}

        common::IoErr on_encode(const Http2OutboundEncodeRequest &req, Http2OutboundEncodeTarget &target,
                                Http2OutboundEncodeResult &result) const noexcept;

        const HttpHeaders *headers_ = nullptr;
    };

    using HeaderSendAwaiter = detail::Http2SendAwaiter<SendRequestHeaderOp>;
    using BodyWriteAllAwaiter = detail::Http2SendAwaiter<detail::Http2DataSendAllOp>;
    using BodyWriteSomeAwaiter = detail::Http2SendAwaiter<detail::Http2DataSendSomeOp>;
    using TrailerSendAwaiter = detail::Http2SendAwaiter<SendRequestTrailerOp>;

    ~State() = default;

    [[nodiscard]] static State *create() noexcept { return new (std::nothrow) State(); }

    [[nodiscard]] common::IoErr check_can_send_request_header() const noexcept {
        if (request_headers_sent_ || stream_.local_end_stream()) {
            return common::IoErr::Already;
        }
        if (abort_reason_ != common::IoErr::None) {
            return abort_reason_;
        }
        if (stream_.local_rst() || stream_.remote_rst()) {
            return common::IoErr::Canceled;
        }
        if (stream_.conn_ == nullptr) {
            return common::IoErr::Invalid;
        }
        return common::IoErr::None;
    }

    void mark_request_headers_sent() noexcept { request_headers_sent_ = true; }

    fiber::async::Task<common::IoResult<std::size_t>> write_all(mem::IoBufChain chunk,
                                                                std::chrono::milliseconds timeout) noexcept;
    fiber::async::Task<common::IoResult<std::size_t>>
    write_all(const std::uint8_t *buf, std::size_t len, bool end_stream, std::chrono::milliseconds timeout) noexcept;
    fiber::async::Task<common::IoResult<std::size_t>> write(mem::IoBufChain &chunk,
                                                            std::chrono::milliseconds timeout) noexcept;
    fiber::async::Task<common::IoResult<std::size_t>> write(const std::uint8_t *buf, std::size_t len, bool end_stream,
                                                            std::chrono::milliseconds timeout) noexcept;
    fiber::async::Task<common::IoResult<void>> write_trailer(const HttpHeaders &headers,
                                                             std::chrono::milliseconds timeout) noexcept;
    fiber::async::Task<common::IoResult<const Http2ResponseHead *>>
    read_header(std::chrono::milliseconds timeout) noexcept;
    fiber::async::Task<common::IoResult<mem::IoBufChain>> read_body(std::size_t max_bytes,
                                                                    std::chrono::milliseconds timeout) noexcept;

    [[nodiscard]] Http2Stream &stream() noexcept { return stream_; }
    [[nodiscard]] const Http2Stream &stream() const noexcept { return stream_; }

private:
    using HeaderBlockReject = Http2Connection::InboundHeaderDecodeState::Reject;
    using DecodeStatus = Http2HpackDecoder::DecodeStatus;

    State() noexcept : stream_(this, stream_ops()), response_header_recv_(pool_) {}

    static const Http2Stream::Ops &stream_ops() noexcept;
    static const Http2HpackDecoder::Ops &decoder_ops() noexcept;
    static common::IoErr on_header_block_start(void *owner, Http2HpackDecoder::Sink &sink) noexcept;
    static common::IoErr on_header_block_complete(void *owner, bool end_stream) noexcept;
    static common::IoErr on_body(void *owner, mem::IoBuf &&buf, bool end_stream) noexcept;
    static DecodeStatus on_indexed_field(void *owner, const Http2HpackDecoder::TableEntryView &entry) noexcept;
    static DecodeStatus on_indexed_name(void *owner, const Http2HpackDecoder::TableEntryView &entry) noexcept;
    static DecodeStatus on_name_raw(void *owner, const std::uint8_t *data, std::size_t len) noexcept;
    static DecodeStatus on_name_huffman(void *owner, const std::uint8_t *data, std::size_t len) noexcept;
    static DecodeStatus on_value_raw(void *owner, const std::uint8_t *data, std::size_t len,
                                     Http2HpackDecoder::FieldView *out) noexcept;
    static DecodeStatus on_value_huffman(void *owner, const std::uint8_t *data, std::size_t len,
                                         Http2HpackDecoder::FieldView *out) noexcept;
    static void on_stream_abort(void *owner, common::IoErr reason) noexcept;
    static void destroy_owner(void *owner) noexcept;

    [[nodiscard]] common::IoErr check_can_write_body() const noexcept;
    void record_request_write_error(common::IoErr error) noexcept;
    void on_stream_aborted(common::IoErr reason) noexcept;
    void reject_header_block(HeaderBlockReject reason) noexcept {
        if (stream_.conn_ != nullptr) {
            stream_.conn_->inbound_header_decode_state().set_reject(reason);
        }
    }
    [[nodiscard]] DecodeStatus account_field(std::size_t name_len, std::size_t value_len) noexcept;
    [[nodiscard]] DecodeStatus handle_literal_name(const std::uint8_t *data, std::size_t len, bool huffman) noexcept;
    [[nodiscard]] DecodeStatus handle_literal_value(const std::uint8_t *data, std::size_t len, bool huffman,
                                                    Http2HpackDecoder::FieldView *out) noexcept;
    [[nodiscard]] common::IoErr handle_status(std::string_view value) noexcept;
    [[nodiscard]] common::IoErr commit_field(std::string_view name, std::uint64_t name_hash, std::string_view value,
                                             bool name_stable, bool value_stable, bool regular_field_valid) noexcept;
    [[nodiscard]] common::IoErr commit_regular_header(std::string_view name, std::uint64_t name_hash,
                                                      std::string_view value, bool name_stable, bool value_stable,
                                                      bool regular_field_valid) noexcept;
    [[nodiscard]] DecodeStatus materialize_name_raw(const std::uint8_t *data, std::size_t len, std::string_view &out,
                                                    std::uint64_t &name_hash, std::uint8_t &name_flags) noexcept;
    [[nodiscard]] DecodeStatus materialize_name_huffman(const std::uint8_t *data, std::size_t len,
                                                        std::size_t decoded_len, std::string_view &out,
                                                        std::uint64_t &name_hash, std::uint8_t &name_flags) noexcept;
    [[nodiscard]] DecodeStatus materialize_value_raw(const std::uint8_t *data, std::size_t len,
                                                     std::string_view &out) noexcept;
    [[nodiscard]] DecodeStatus materialize_value_huffman(const std::uint8_t *data, std::size_t len,
                                                         std::size_t decoded_len, std::string_view &out) noexcept;
    [[nodiscard]] std::string_view copy_to_pool(std::string_view value) noexcept;

    // Declared before response_header_recv_ so the arena outlives queued
    // response header nodes during construction and destruction.
    mem::BufPool pool_{};
    Http2Stream stream_;
    detail::Http2BodyRecvState response_body_recv_;
    detail::Http2HeaderBlockQueue response_header_recv_;
    detail::Http2HeaderBlockQueue::HeaderNode *current_header_node_ = nullptr;
    common::IoErr abort_reason_ = common::IoErr::None;
    bool request_headers_sent_ = false;
    bool response_head_received_ = false;
    bool reading_trailers_ = false;
};

const Http2Stream::Ops &ClientHttp2Exchange::State::stream_ops() noexcept {
    static const Http2Stream::Ops kOps{
            .on_destroy = &State::destroy_owner,
            .on_header_block_start = &State::on_header_block_start,
            .on_header_block_complete = &State::on_header_block_complete,
            .on_body = &State::on_body,
            .on_abort = &State::on_stream_abort,
    };
    return kOps;
}

const Http2HpackDecoder::Ops &ClientHttp2Exchange::State::decoder_ops() noexcept {
    static const Http2HpackDecoder::Ops kOps{
            .on_indexed_field = &State::on_indexed_field,
            .on_indexed_name = &State::on_indexed_name,
            .on_name_raw = &State::on_name_raw,
            .on_name_huffman = &State::on_name_huffman,
            .on_value_raw = &State::on_value_raw,
            .on_value_huffman = &State::on_value_huffman,
    };
    return kOps;
}

common::IoErr ClientHttp2Exchange::State::check_can_write_body() const noexcept {
    if (!request_headers_sent_) {
        return common::IoErr::Invalid;
    }
    if (stream_.local_end_stream()) {
        return common::IoErr::Already;
    }
    if (abort_reason_ != common::IoErr::None) {
        return abort_reason_;
    }
    if (stream_.local_rst() || stream_.remote_rst()) {
        return common::IoErr::Canceled;
    }
    if (stream_.conn_ == nullptr) {
        return common::IoErr::Invalid;
    }
    return common::IoErr::None;
}

fiber::async::Task<common::IoResult<std::size_t>>
ClientHttp2Exchange::State::write_all(mem::IoBufChain chunk, std::chrono::milliseconds timeout) noexcept {
    if (const common::IoErr err = check_can_write_body(); err != common::IoErr::None) {
        co_return std::unexpected(err);
    }

    auto result = co_await BodyWriteAllAwaiter(stream_, timeout, std::move(chunk));
    if (!result) {
        record_request_write_error(result.error());
    }
    co_return result;
}

fiber::async::Task<common::IoResult<std::size_t>>
ClientHttp2Exchange::State::write_all(const std::uint8_t *buf, std::size_t len, bool end_stream,
                                      std::chrono::milliseconds timeout) noexcept {
    if (len != 0 && buf == nullptr) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (const common::IoErr err = check_can_write_body(); err != common::IoErr::None) {
        co_return std::unexpected(err);
    }

    auto result = co_await BodyWriteAllAwaiter(stream_, timeout, buf, len, end_stream);
    if (!result) {
        record_request_write_error(result.error());
    }
    co_return result;
}

fiber::async::Task<common::IoResult<std::size_t>>
ClientHttp2Exchange::State::write(mem::IoBufChain &chunk, std::chrono::milliseconds timeout) noexcept {
    if (const common::IoErr err = check_can_write_body(); err != common::IoErr::None) {
        co_return std::unexpected(err);
    }

    auto result = co_await BodyWriteSomeAwaiter(stream_, timeout, chunk);
    if (!result) {
        record_request_write_error(result.error());
    }
    co_return result;
}

fiber::async::Task<common::IoResult<std::size_t>>
ClientHttp2Exchange::State::write(const std::uint8_t *buf, std::size_t len, bool end_stream,
                                  std::chrono::milliseconds timeout) noexcept {
    if (len != 0 && buf == nullptr) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (const common::IoErr err = check_can_write_body(); err != common::IoErr::None) {
        co_return std::unexpected(err);
    }

    auto result = co_await BodyWriteSomeAwaiter(stream_, timeout, buf, len, end_stream);
    if (!result) {
        record_request_write_error(result.error());
    }
    co_return result;
}

fiber::async::Task<common::IoResult<void>>
ClientHttp2Exchange::State::write_trailer(const HttpHeaders &headers, std::chrono::milliseconds timeout) noexcept {
    if (const common::IoErr err = check_can_write_body(); err != common::IoErr::None) {
        co_return std::unexpected(err);
    }

    co_return co_await TrailerSendAwaiter(stream_, timeout, headers);
}

fiber::async::Task<common::IoResult<mem::IoBufChain>>
ClientHttp2Exchange::State::read_body(std::size_t max_bytes, std::chrono::milliseconds timeout) noexcept {
    return response_body_recv_.read_body(stream_, max_bytes, timeout);
}

fiber::async::Task<common::IoResult<const Http2ResponseHead *>>
ClientHttp2Exchange::State::read_header(std::chrono::milliseconds timeout) noexcept {
    return response_header_recv_.read_header(timeout);
}

common::IoErr ClientHttp2Exchange::State::on_header_block_start(void *owner, Http2HpackDecoder::Sink &sink) noexcept {
    if (!owner) {
        return common::IoErr::Invalid;
    }
    auto *request = static_cast<State *>(owner);
    if (request->current_header_node_ != nullptr || request->stream_.conn_ == nullptr) {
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
    request->stream_.conn_->inbound_header_decode_state().reset_block();
    sink.ctx = request;
    sink.ops = &decoder_ops();
    return common::IoErr::None;
}

common::IoErr ClientHttp2Exchange::State::on_header_block_complete(void *owner, bool end_stream) noexcept {
    if (!owner) {
        return common::IoErr::Invalid;
    }
    auto *request = static_cast<State *>(owner);
    if (request->stream_.conn_ == nullptr) {
        return common::IoErr::Invalid;
    }
    auto &decode_state = request->stream_.conn_->inbound_header_decode_state();
    if (decode_state.reject != HeaderBlockReject::None) {
        const HeaderBlockReject reject = decode_state.reject;
        request->current_header_node_ = nullptr;
        decode_state.clear_pending_name();
        return reject == HeaderBlockReject::TooLarge ? common::IoErr::MessageTooLarge : common::IoErr::Invalid;
    }
    auto *node = request->current_header_node_;
    if (!node) {
        return common::IoErr::Invalid;
    }

    if (request->reading_trailers_) {
        if (decode_state.has_status || !end_stream) {
            return common::IoErr::Invalid;
        }
        node->head.kind = OutgoingHeaderKind::Trailer;
        node->head.end_stream = end_stream;
        common::IoErr err = request->response_header_recv_.push_header_block(node);
        request->current_header_node_ = nullptr;
        decode_state.clear_pending_name();
        if (err != common::IoErr::None) {
            return err;
        }
        if (end_stream) {
            request->response_body_recv_.close_input();
            request->response_header_recv_.close_input();
        }
        return common::IoErr::None;
    }

    if (!decode_state.has_status || !is_valid_status_code(node->head.status_code)) {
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
    decode_state.clear_pending_name();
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

common::IoErr ClientHttp2Exchange::State::on_body(void *owner, mem::IoBuf &&buf, bool end_stream) noexcept {
    if (!owner) {
        return common::IoErr::Invalid;
    }
    auto *request = static_cast<State *>(owner);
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

ClientHttp2Exchange::State::DecodeStatus ClientHttp2Exchange::State::account_field(std::size_t name_len,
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

ClientHttp2Exchange::State::DecodeStatus
ClientHttp2Exchange::State::handle_literal_name(const std::uint8_t *data, std::size_t len, bool huffman) noexcept {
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

ClientHttp2Exchange::State::DecodeStatus
ClientHttp2Exchange::State::handle_literal_value(const std::uint8_t *data, std::size_t len, bool huffman,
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

ClientHttp2Exchange::State::DecodeStatus
ClientHttp2Exchange::State::on_indexed_field(void *owner, const Http2HpackDecoder::TableEntryView &entry) noexcept {
    if (!owner) {
        return DecodeStatus::CompressionError;
    }
    auto *request = static_cast<State *>(owner);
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

ClientHttp2Exchange::State::DecodeStatus
ClientHttp2Exchange::State::on_indexed_name(void *owner, const Http2HpackDecoder::TableEntryView &entry) noexcept {
    if (!owner) {
        return DecodeStatus::CompressionError;
    }
    auto *request = static_cast<State *>(owner);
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

ClientHttp2Exchange::State::DecodeStatus ClientHttp2Exchange::State::on_name_raw(void *owner, const std::uint8_t *data,
                                                                                 std::size_t len) noexcept {
    if (!owner) {
        return DecodeStatus::CompressionError;
    }
    return static_cast<State *>(owner)->handle_literal_name(data, len, false);
}

ClientHttp2Exchange::State::DecodeStatus
ClientHttp2Exchange::State::on_name_huffman(void *owner, const std::uint8_t *data, std::size_t len) noexcept {
    if (!owner) {
        return DecodeStatus::CompressionError;
    }
    return static_cast<State *>(owner)->handle_literal_name(data, len, true);
}

ClientHttp2Exchange::State::DecodeStatus
ClientHttp2Exchange::State::on_value_raw(void *owner, const std::uint8_t *data, std::size_t len,
                                         Http2HpackDecoder::FieldView *out) noexcept {
    if (!owner) {
        return DecodeStatus::CompressionError;
    }
    return static_cast<State *>(owner)->handle_literal_value(data, len, false, out);
}

ClientHttp2Exchange::State::DecodeStatus
ClientHttp2Exchange::State::on_value_huffman(void *owner, const std::uint8_t *data, std::size_t len,
                                             Http2HpackDecoder::FieldView *out) noexcept {
    if (!owner) {
        return DecodeStatus::CompressionError;
    }
    return static_cast<State *>(owner)->handle_literal_value(data, len, true, out);
}

common::IoErr ClientHttp2Exchange::State::SendRequestHeaderOp::on_encode(const Http2OutboundEncodeRequest &req,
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

common::IoErr
ClientHttp2Exchange::State::SendRequestTrailerOp::on_encode(const Http2OutboundEncodeRequest &req,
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
    result.end_stream = true;
    return common::IoErr::None;
}

void ClientHttp2Exchange::State::on_stream_abort(void *owner, common::IoErr reason) noexcept {
    if (!owner) {
        return;
    }
    static_cast<State *>(owner)->on_stream_aborted(reason);
}

void ClientHttp2Exchange::State::record_request_write_error(common::IoErr error) noexcept {
    if (!is_terminal_request_write_error(error) || abort_reason_ != common::IoErr::None) {
        return;
    }
    (void) stream_.close_rst(Http2ErrorCode::Cancel, error);
    if (abort_reason_ == common::IoErr::None) {
        on_stream_aborted(error);
    }
}

common::IoErr ClientHttp2Exchange::State::handle_status(std::string_view value) noexcept {
    auto &decode_state = stream_.conn_->inbound_header_decode_state();
    if (reading_trailers_ || decode_state.has_status || value.size() != 3) {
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
    decode_state.has_status = true;
    return common::IoErr::None;
}

common::IoErr ClientHttp2Exchange::State::commit_field(std::string_view name, std::uint64_t name_hash,
                                                       std::string_view value, bool name_stable, bool value_stable,
                                                       bool regular_field_valid) noexcept {
    if (current_header_node_ == nullptr || stream_.conn_ == nullptr) {
        return common::IoErr::Invalid;
    }
    auto &decode_state = stream_.conn_->inbound_header_decode_state();
    if (!name.empty() && name.front() == ':') {
        if (decode_state.saw_regular_header) {
            return common::IoErr::Invalid;
        }
        if (name == ":status") {
            return handle_status(value);
        }
        return common::IoErr::Invalid;
    }
    return commit_regular_header(name, name_hash, value, name_stable, value_stable, regular_field_valid);
}

common::IoErr ClientHttp2Exchange::State::commit_regular_header(std::string_view name, std::uint64_t name_hash,
                                                                std::string_view value, bool name_stable,
                                                                bool value_stable, bool regular_field_valid) noexcept {
    if (!current_header_node_ || stream_.conn_ == nullptr) {
        return common::IoErr::Invalid;
    }
    if (!regular_field_valid) {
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
    stream_.conn_->inbound_header_decode_state().saw_regular_header = true;
    return common::IoErr::None;
}

ClientHttp2Exchange::State::DecodeStatus
ClientHttp2Exchange::State::materialize_name_raw(const std::uint8_t *data, std::size_t len, std::string_view &out,
                                                 std::uint64_t &name_hash, std::uint8_t &name_flags) noexcept {
    const common::IoErr err = detail::materialize_name_raw_and_classify(pool_, data, len, out, name_hash, name_flags);
    return err == common::IoErr::None ? DecodeStatus::Ok : DecodeStatus::NoMem;
}

ClientHttp2Exchange::State::DecodeStatus
ClientHttp2Exchange::State::materialize_name_huffman(const std::uint8_t *data, std::size_t len, std::size_t decoded_len,
                                                     std::string_view &out, std::uint64_t &name_hash,
                                                     std::uint8_t &name_flags) noexcept {
    const common::IoErr err =
            detail::materialize_name_huffman_and_classify(pool_, data, len, decoded_len, out, name_hash, name_flags);
    if (err == common::IoErr::None) {
        return DecodeStatus::Ok;
    }
    return err == common::IoErr::NoMem ? DecodeStatus::NoMem : DecodeStatus::CompressionError;
}

ClientHttp2Exchange::State::DecodeStatus
ClientHttp2Exchange::State::materialize_value_raw(const std::uint8_t *data, std::size_t len,
                                                  std::string_view &out) noexcept {
    const common::IoErr err = detail::materialize_value_raw(pool_, data, len, out);
    return err == common::IoErr::None ? DecodeStatus::Ok : DecodeStatus::NoMem;
}

ClientHttp2Exchange::State::DecodeStatus
ClientHttp2Exchange::State::materialize_value_huffman(const std::uint8_t *data, std::size_t len,
                                                      std::size_t decoded_len, std::string_view &out) noexcept {
    const common::IoErr err = detail::materialize_value_huffman(pool_, data, len, decoded_len, out);
    if (err == common::IoErr::None) {
        return DecodeStatus::Ok;
    }
    return err == common::IoErr::NoMem ? DecodeStatus::NoMem : DecodeStatus::CompressionError;
}

std::string_view ClientHttp2Exchange::State::copy_to_pool(std::string_view value) noexcept {
    return detail::copy_to_pool(pool_, value);
}

void ClientHttp2Exchange::State::on_stream_aborted(common::IoErr reason) noexcept {
    if (abort_reason_ == common::IoErr::None) {
        abort_reason_ = reason;
    }
    response_body_recv_.abort(abort_reason_);
    response_header_recv_.abort(abort_reason_);
}

void ClientHttp2Exchange::State::destroy_owner(void *owner) noexcept { delete static_cast<State *>(owner); }

ClientHttp2Exchange::ClientHttp2Exchange(Http2LocalStreamGate &gate) noexcept : gate_(&gate) {}

ClientHttp2Exchange::ClientHttp2Exchange(Http2ClientConnection &conn) noexcept :
    ClientHttp2Exchange(conn.stream_gate()) {}

ClientHttp2Exchange::ClientHttp2Exchange(ClientHttp2Exchange &&other) noexcept :
    gate_(std::exchange(other.gate_, nullptr)), stream_(std::move(other.stream_)) {}

ClientHttp2Exchange &ClientHttp2Exchange::operator=(ClientHttp2Exchange &&other) noexcept {
    if (this == &other) {
        return *this;
    }
    release_stream();
    gate_ = std::exchange(other.gate_, nullptr);
    stream_ = std::move(other.stream_);
    return *this;
}

ClientHttp2Exchange::~ClientHttp2Exchange() { release_stream(); }

void ClientHttp2Exchange::release_stream() noexcept {
    if (stream_ && stream_->attached_to_connection() &&
        !(stream_->local_end_stream() && stream_->remote_end_stream()) && !stream_->local_rst() &&
        !stream_->remote_rst()) {
        (void) stream_->close_rst(Http2ErrorCode::Cancel, common::IoErr::Canceled);
    }
    stream_.reset();
    gate_ = nullptr;
}

fiber::async::Task<common::IoResult<void>>
ClientHttp2Exchange::send_request_header(const Http2RequestHead &head, bool end_stream,
                                         std::chrono::milliseconds timeout) noexcept {
    const TimePoint deadline = deadline_after(timeout);
    State *req = state();
    if (req == nullptr) {
        if (gate_ == nullptr) {
            co_return std::unexpected(common::IoErr::Invalid);
        }
        std::unique_ptr<State> pending(State::create());
        if (!pending) {
            co_return std::unexpected(common::IoErr::NoMem);
        }
        auto attach_result = gate_->try_attach(pending->stream());
        if (!attach_result && attach_result.error() == common::IoErr::Busy) {
            const std::chrono::milliseconds wait_timeout = remaining_timeout(deadline);
            if (wait_timeout <= std::chrono::milliseconds::zero()) {
                co_return std::unexpected(common::IoErr::TimedOut);
            }
            attach_result = co_await gate_->attach(pending->stream(), wait_timeout);
        }
        if (!attach_result) {
            co_return std::unexpected(attach_result.error());
        }
        stream_ = std::move(*attach_result);
        req = pending.release();
    }

    if (const common::IoErr err = req->check_can_send_request_header(); err != common::IoErr::None) {
        co_return std::unexpected(err);
    }
    auto result = co_await State::HeaderSendAwaiter(req->stream(), remaining_timeout(deadline), head, end_stream);
    if (result) {
        req->mark_request_headers_sent();
    }
    co_return result;
}

fiber::async::Task<common::IoResult<std::size_t>>
ClientHttp2Exchange::write_all(mem::IoBufChain chunk, std::chrono::milliseconds timeout) noexcept {
    State *req = state();
    if (req == nullptr) {
        return make_error_task<std::size_t>(common::IoErr::Invalid);
    }
    return req->write_all(std::move(chunk), timeout);
}

fiber::async::Task<common::IoResult<std::size_t>>
ClientHttp2Exchange::write_all(const std::uint8_t *buf, std::size_t len, bool end_stream,
                               std::chrono::milliseconds timeout) noexcept {
    if (len != 0 && buf == nullptr) {
        return make_error_task<std::size_t>(common::IoErr::Invalid);
    }
    State *req = state();
    if (req == nullptr) {
        return make_error_task<std::size_t>(common::IoErr::Invalid);
    }
    return req->write_all(buf, len, end_stream, timeout);
}

fiber::async::Task<common::IoResult<std::size_t>>
ClientHttp2Exchange::write(mem::IoBufChain &chunk, std::chrono::milliseconds timeout) noexcept {
    State *req = state();
    if (req == nullptr) {
        return make_error_task<std::size_t>(common::IoErr::Invalid);
    }
    return req->write(chunk, timeout);
}

fiber::async::Task<common::IoResult<std::size_t>>
ClientHttp2Exchange::write(const std::uint8_t *buf, std::size_t len, bool end_stream,
                           std::chrono::milliseconds timeout) noexcept {
    if (len != 0 && buf == nullptr) {
        return make_error_task<std::size_t>(common::IoErr::Invalid);
    }
    State *req = state();
    if (req == nullptr) {
        return make_error_task<std::size_t>(common::IoErr::Invalid);
    }
    return req->write(buf, len, end_stream, timeout);
}

fiber::async::Task<common::IoResult<void>>
ClientHttp2Exchange::write_trailer(const HttpHeaders &headers, std::chrono::milliseconds timeout) noexcept {
    State *req = state();
    if (req == nullptr) {
        return make_error_task<void>(common::IoErr::Invalid);
    }
    return req->write_trailer(headers, timeout);
}

fiber::async::Task<common::IoResult<const Http2ResponseHead *>>
ClientHttp2Exchange::read_header(std::chrono::milliseconds timeout) noexcept {
    State *req = state();
    if (req == nullptr) {
        return make_error_task<const Http2ResponseHead *>(common::IoErr::Invalid);
    }
    return req->read_header(timeout);
}

fiber::async::Task<common::IoResult<mem::IoBufChain>>
ClientHttp2Exchange::read_body(std::size_t max_bytes, std::chrono::milliseconds timeout) noexcept {
    State *req = state();
    if (req == nullptr) {
        return make_error_task<mem::IoBufChain>(common::IoErr::Invalid);
    }
    return req->read_body(max_bytes, timeout);
}

common::IoResult<void> ClientHttp2Exchange::abort(common::IoErr reason) noexcept {
    if (!stream_) {
        gate_ = nullptr;
        return std::unexpected(common::IoErr::Invalid);
    }
    const common::IoErr err = stream_->close_rst(Http2ErrorCode::Cancel, reason);
    if (err != common::IoErr::None && err != common::IoErr::Canceled) {
        return std::unexpected(err);
    }
    return {};
}

void ClientHttp2Exchange::cancel(common::IoErr reason) noexcept { (void) abort(reason); }

Http2ExtendedConnectSupport ClientHttp2Exchange::extended_connect_support() const noexcept {
    const Http2Connection *conn = nullptr;
    if (stream_ && stream_->conn_) {
        conn = stream_->conn_;
    } else if (gate_) {
        conn = &gate_->connection();
    }
    if (!conn || !conn->peer_settings_received()) {
        return Http2ExtendedConnectSupport::Unknown;
    }
    return conn->peer_enable_connect_protocol() ? Http2ExtendedConnectSupport::Enabled
                                                : Http2ExtendedConnectSupport::Disabled;
}

ClientHttp2Exchange::State *ClientHttp2Exchange::state() noexcept {
    return stream_ ? static_cast<State *>(stream_->owner()) : nullptr;
}

const ClientHttp2Exchange::State *ClientHttp2Exchange::state() const noexcept {
    return stream_ ? static_cast<const State *>(stream_->owner()) : nullptr;
}

} // namespace fiber::http
