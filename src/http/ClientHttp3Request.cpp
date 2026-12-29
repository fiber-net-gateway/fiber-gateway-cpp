#include "http/ClientHttp3Request.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstring>
#include <expected>
#include <limits>
#include <new>
#include <utility>

#include <fiber/async/ReadyAwaiter.h>
#include <fiber/common/Assert.h>
#include <fiber/event/EventLoop.h>
#include <fiber/http/Http3QpackDecoder.h>
#include <fiber/http/HttpHeaderHash.h>
#include <fiber/http/HttpHeaderLimits.h>
#if FIBER_ENABLE_QLOG
#include <fiber/quic/QuicQlog.h>
#endif
#include "http/Http3FrameWriter.h"
#include "http/Http3HeaderRules.h"
#include "http/Http3QpackEncoderIoBufWriter.h"
#include "http/Huffman.h"
#include "http/detail/Http2HeaderDecodeUtil.h"

namespace fiber::http {

namespace {

using h3_rules::account_outgoing_field;
using h3_rules::is_forbidden_connection_header;
using h3_rules::is_valid_header_name;
using h3_rules::is_valid_header_value;

constexpr std::size_t kHttp3MinReadChunkSize = static_cast<std::size_t>(16 << 10);
constexpr std::size_t kHttp3ReadChunkSize = static_cast<std::size_t>(128 << 10);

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

[[nodiscard]] std::uint64_t error_value(Http3ErrorCode error) noexcept { return static_cast<std::uint64_t>(error); }

[[nodiscard]] bool is_informational(int status) noexcept { return status >= 100 && status < 200; }

[[nodiscard]] bool is_forbidden_request_stream_frame(std::uint64_t type) noexcept {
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

[[nodiscard]] common::IoResult<std::size_t> parse_content_length(std::string_view value) noexcept {
    if (value.empty()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    std::size_t parsed = 0;
    const char *begin = value.data();
    const char *end = begin + value.size();
    auto result = std::from_chars(begin, end, parsed);
    if (result.ec != std::errc{} || result.ptr != end) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return parsed;
}

[[nodiscard]] bool response_must_not_have_body(HttpMethod method, int status) noexcept {
    return method == HttpMethod::Head || status == 204 || status == 304;
}

[[nodiscard]] std::string_view method_value(HttpMethod method) noexcept {
    switch (method) {
        case HttpMethod::Get:
            return "GET";
        case HttpMethod::Head:
            return "HEAD";
        case HttpMethod::Post:
            return "POST";
        case HttpMethod::Put:
            return "PUT";
        case HttpMethod::Delete:
            return "DELETE";
        case HttpMethod::MKCOL:
            return "MKCOL";
        case HttpMethod::Copy:
            return "COPY";
        case HttpMethod::Move:
            return "MOVE";
        case HttpMethod::Options:
            return "OPTIONS";
        case HttpMethod::PropFind:
            return "PROPFIND";
        case HttpMethod::PropPatch:
            return "PROPPATCH";
        case HttpMethod::Lock:
            return "LOCK";
        case HttpMethod::Unlock:
            return "UNLOCK";
        case HttpMethod::Patch:
            return "PATCH";
        case HttpMethod::Trace:
            return "TRACE";
        case HttpMethod::Connect:
            return "CONNECT";
        case HttpMethod::Unknown:
            return {};
    }
    return {};
}

class BoolOperationGuard {
public:
    explicit BoolOperationGuard(bool &active) noexcept : active_(&active) { active = true; }
    ~BoolOperationGuard() {
        if (active_ != nullptr) {
            *active_ = false;
        }
    }

    void release() noexcept {
        if (active_ != nullptr) {
            *active_ = false;
            active_ = nullptr;
        }
    }

private:
    bool *active_ = nullptr;
};

} // namespace

ClientHttp3Request::ClientHttp3Request(Http3ClientConnection &conn, mem::BufPool &pool) noexcept :
    conn_(&conn), stream_(this, &ClientHttp3Request::on_stream_detached), pool_(&pool),
    request_entry_{.owner = this,
                   .on_rejected = &ClientHttp3Request::on_rejected,
                   .on_connection_close = &ClientHttp3Request::on_connection_close} {}

ClientHttp3Request::~ClientHttp3Request() { finish_observation(); }

ClientHttp3Request *ClientHttp3Request::create(Http3ClientConnection &conn, mem::BufPool &pool) noexcept {
    return new (std::nothrow) ClientHttp3Request(conn, pool);
}

ClientHttp3Request *ClientHttp3Request::from_stream(quic::QuicStream &stream) noexcept {
    if (stream.detach_callback() != &ClientHttp3Request::on_stream_detached) {
        return nullptr;
    }
    auto *request = static_cast<ClientHttp3Request *>(stream.owner());
    return request != nullptr && &request->stream_ == &stream ? request : nullptr;
}

const ClientHttp3Request *ClientHttp3Request::from_stream(const quic::QuicStream &stream) noexcept {
    if (stream.detach_callback() != &ClientHttp3Request::on_stream_detached) {
        return nullptr;
    }
    const auto *request = static_cast<const ClientHttp3Request *>(stream.owner());
    return request != nullptr && &request->stream_ == &stream ? request : nullptr;
}

void ClientHttp3Request::on_stream_detached(void *owner, quic::QuicStream & /*unused*/) noexcept {
    auto *self = static_cast<ClientHttp3Request *>(owner);
    self->stream_detached_ = true;
    self->maybe_destroy();
}

void ClientHttp3Request::maybe_destroy() noexcept {
    if (stream_detached_ && exchange_detached_) {
        delete this;
    }
}

common::IoResult<void> ClientHttp3Request::register_attached() noexcept {
    if (conn_ == nullptr || !stream_.stream_id_assigned()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    request_entry_.stream_id = stream_.stream_id();
    return conn_->register_client_request(request_entry_);
}

Http3ExtendedConnectSupport ClientHttp3Request::extended_connect_support() const noexcept {
    if (conn_ == nullptr || !conn_->peer_settings_received()) {
        return Http3ExtendedConnectSupport::Unknown;
    }
    return conn_->peer_settings().enable_connect_protocol ? Http3ExtendedConnectSupport::Enabled
                                                          : Http3ExtendedConnectSupport::Disabled;
}

common::IoResult<bool> ClientHttp3Request::try_write_chain_all(mem::IoBufChain &frame) noexcept {
    while (frame.readable_bytes() != 0 || frame.complete()) {
        auto written = stream_.try_write(frame);
        if (!written) {
            if (written.error() == common::IoErr::WouldBlock) {
                return false;
            }
            handle_write_error(written.error());
            return std::unexpected(written.error());
        }
        if (*written == 0 && (frame.readable_bytes() != 0 || frame.complete())) {
            handle_write_error(common::IoErr::WouldBlock);
            return std::unexpected(common::IoErr::WouldBlock);
        }
    }
    return true;
}

common::IoResult<bool> ClientHttp3Request::try_write_bytes_all(const std::uint8_t *data, std::size_t len,
                                                               std::size_t &offset, bool end_stream) noexcept {
    while (offset < len) {
        auto written = stream_.try_write(data + offset, len - offset, end_stream);
        if (!written) {
            if (written.error() == common::IoErr::WouldBlock) {
                return false;
            }
            handle_write_error(written.error());
            return std::unexpected(written.error());
        }
        if (*written == 0) {
            handle_write_error(common::IoErr::WouldBlock);
            return std::unexpected(common::IoErr::WouldBlock);
        }
        offset += *written;
    }
    if (len == 0 && end_stream) {
        auto written = stream_.try_write(nullptr, 0, true);
        if (!written) {
            handle_write_error(written.error());
            return std::unexpected(written.error());
        }
    }
    return true;
}

common::IoResult<void> ClientHttp3Request::prepare_request_header(const Http3RequestHead &head, bool end_stream,
                                                                  mem::IoBufChain &frame,
                                                                  WriteOperationGuard &guard) noexcept {
    if (terminal_error_ != common::IoErr::None) {
        return std::unexpected(terminal_error_);
    }
    if (stream_.send_aborted()) {
        return std::unexpected(common::IoErr::BrokenPipe);
    }
    if (conn_ == nullptr || !stream_.stream_id_assigned() || !request_entry_.link.linked()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (writing_) {
        return std::unexpected(common::IoErr::Busy);
    }
    guard.acquire(writing_);
    if (request_headers_sent_ || request_finished_) {
        return std::unexpected(common::IoErr::Already);
    }
    if (head.method == HttpMethod::Unknown) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (head.protocol.empty()) {
        if (head.method == HttpMethod::Connect) {
            if (head.authority.empty() || !head.scheme.empty() || !head.path.empty()) {
                return std::unexpected(common::IoErr::Invalid);
            }
        } else if (head.scheme.empty() || head.path.empty()) {
            return std::unexpected(common::IoErr::Invalid);
        }
    } else if (head.method != HttpMethod::Connect || head.scheme.empty() || head.authority.empty() ||
               head.path.empty()) {
        return std::unexpected(common::IoErr::Invalid);
    } else if (extended_connect_support() == Http3ExtendedConnectSupport::Unknown) {
        return std::unexpected(common::IoErr::WouldBlock);
    } else if (extended_connect_support() == Http3ExtendedConnectSupport::Disabled) {
        return std::unexpected(common::IoErr::NotSupported);
    }

    bool content_length_seen = false;
    std::size_t content_length = 0;
    const std::uint64_t peer_field_limit =
            conn_->peer_settings_received() ? conn_->peer_settings().max_field_section_size : 0;
    std::uint64_t field_section_size = 0;
    if (!account_outgoing_field(field_section_size, ":method", method_value(head.method), peer_field_limit) ||
        (!head.scheme.empty() &&
         !account_outgoing_field(field_section_size, ":scheme", head.scheme, peer_field_limit)) ||
        (!head.authority.empty() &&
         !account_outgoing_field(field_section_size, ":authority", head.authority, peer_field_limit)) ||
        (!head.path.empty() && !account_outgoing_field(field_section_size, ":path", head.path, peer_field_limit)) ||
        (!head.protocol.empty() &&
         !account_outgoing_field(field_section_size, ":protocol", head.protocol, peer_field_limit))) {
        return std::unexpected(common::IoErr::MessageTooLarge);
    }
    Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.max_string_size = conn_->max_qpack_string_size()},
                                        512, kHttp3FrameHeaderReserve);
    common::IoErr err = writer.encode_method(head.method);
    if (err == common::IoErr::None && !head.scheme.empty()) {
        err = writer.encode_scheme(head.scheme);
    }
    if (err == common::IoErr::None && !head.authority.empty()) {
        err = writer.encode_authority(head.authority);
    }
    if (err == common::IoErr::None && !head.path.empty()) {
        err = writer.encode_path(head.path);
    }
    if (err == common::IoErr::None && !head.protocol.empty()) {
        static constexpr std::uint64_t kProtocolHeaderHash = http_header_name_hash(":protocol");
        err = writer.encode_field(":protocol", kProtocolHeaderHash, head.protocol);
    }
    if (err != common::IoErr::None) {
        writer.abort();
        return std::unexpected(err);
    }

    if (head.headers != nullptr) {
        for (const auto &field: *head.headers) {
            const std::string_view name = field.lowcase_view();
            const std::string_view value = field.value_view();
            if (!is_valid_header_name(name) || !is_valid_header_value(value) || name.front() == ':' ||
                is_forbidden_connection_header(name) ||
                (name == "te" && !http_header_name_equals_ci(value, "trailers"))) {
                writer.abort();
                return std::unexpected(common::IoErr::Invalid);
            }
            if (!account_outgoing_field(field_section_size, name, value, peer_field_limit)) {
                writer.abort();
                return std::unexpected(common::IoErr::MessageTooLarge);
            }
            if (name == "content-length") {
                auto parsed = parse_content_length(value);
                if (!parsed || (content_length_seen && content_length != *parsed)) {
                    writer.abort();
                    return std::unexpected(common::IoErr::Invalid);
                }
                content_length_seen = true;
                content_length = *parsed;
            }
            err = writer.encode_field(name, field.name_hash, value);
            if (err != common::IoErr::None) {
                writer.abort();
                return std::unexpected(err);
            }
        }
    }
    if (end_stream && content_length_seen && content_length != 0) {
        writer.abort();
        return std::unexpected(common::IoErr::Invalid);
    }

#if FIBER_ENABLE_QLOG
    std::size_t payload_len = 0;
    auto finished = http3_finish_headers_frame(writer, frame, end_stream, &payload_len);
#else
    auto finished = http3_finish_headers_frame(writer, frame, end_stream);
#endif
    if (!finished) {
        return std::unexpected(finished.error());
    }
#if FIBER_ENABLE_QLOG
    emit_h3_qlog_frame(conn_ != nullptr ? &conn_->quic() : nullptr, stream_, true,
                       static_cast<std::uint64_t>(Http3FrameType::Headers), payload_len);
#endif

    request_method_ = head.method;
    request_content_length_seen_ = content_length_seen;
    request_content_length_ = content_length;
    outcome_ = Http3RequestOutcome::PossiblyProcessed;
    return {};
}

void ClientHttp3Request::finish_request_header_send(bool end_stream) noexcept {
    request_headers_sent_ = true;
    request_finished_ = end_stream;
}

common::IoResult<void> ClientHttp3Request::validate_write_body(std::size_t body_len, bool end_stream,
                                                               WriteOperationGuard &guard) noexcept {
    if (terminal_error_ != common::IoErr::None) {
        return std::unexpected(terminal_error_);
    }
    if (stream_.send_aborted()) {
        return std::unexpected(common::IoErr::BrokenPipe);
    }
    if (conn_ == nullptr || !request_headers_sent_) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (writing_) {
        return std::unexpected(common::IoErr::Busy);
    }
    guard.acquire(writing_);
    if (request_finished_) {
        return std::unexpected(common::IoErr::Already);
    }
    if (static_cast<std::uint64_t>(body_len) > kMaxHttp3FramePayloadLength) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (request_content_length_seen_) {
        if (request_body_sent_ > request_content_length_ || body_len > request_content_length_ - request_body_sent_ ||
            (end_stream && body_len != request_content_length_ - request_body_sent_)) {
            return std::unexpected(common::IoErr::Invalid);
        }
    }
    if (request_data_frame_active_ &&
        (body_len != request_data_frame_remaining_ || end_stream != request_data_frame_end_)) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return {};
}

async::Task<common::IoResult<std::size_t>> ClientHttp3Request::write_all(mem::IoBufChain chunk,
                                                                         std::chrono::milliseconds timeout) noexcept {
    const std::size_t body_len = chunk.readable_bytes();
    const bool end_stream = chunk.complete();
    WriteOperationGuard guard;
    if (auto valid = validate_write_body(body_len, end_stream, guard); !valid) {
        co_return std::unexpected(valid.error());
    }

    const TimePoint deadline = deadline_after(timeout);
    if (request_data_frame_active_) {
        for (;;) {
            const std::size_t before = chunk.readable_bytes();
            auto step = try_write_chain_all(chunk);
            const std::size_t delta = before - chunk.readable_bytes();
            request_data_frame_remaining_ -= delta;
            request_body_sent_ += delta;
            if (!step) {
                co_return std::unexpected(step.error());
            }
            if (*step) {
                break;
            }
            auto ready = co_await async::WritableAwaiter<quic::QuicStream>(stream_, deadline);
            if (!ready) {
                handle_write_error(ready.error());
                co_return std::unexpected(ready.error());
            }
        }
        request_data_frame_active_ = false;
        request_data_frame_end_ = false;
        if (end_stream) {
            request_finished_ = true;
        }
        co_return body_len;
    }

    if (body_len == 0) {
        if (!end_stream) {
            co_return 0;
        }
        auto written = stream_.try_write(nullptr, 0, true);
        if (!written) {
            handle_write_error(written.error());
            co_return std::unexpected(written.error());
        }
        chunk.clear_complete();
        request_finished_ = true;
        co_return 0;
    }

    auto prepared = http3_prepare_data_frame(chunk);
    if (!prepared) {
        co_return std::unexpected(prepared.error());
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
            handle_write_error(ready.error());
            co_return std::unexpected(ready.error());
        }
    }
    request_body_sent_ += body_len;
    request_finished_ = end_stream;
    co_return body_len;
}

async::Task<common::IoResult<std::size_t>> ClientHttp3Request::write_all(const std::uint8_t *buf, std::size_t len,
                                                                         bool end_stream,
                                                                         std::chrono::milliseconds timeout) noexcept {
    if (len != 0 && buf == nullptr) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    WriteOperationGuard guard;
    if (auto valid = validate_write_body(len, end_stream, guard); !valid) {
        co_return std::unexpected(valid.error());
    }

    const TimePoint deadline = deadline_after(timeout);
    if (request_data_frame_active_) {
        std::size_t offset = 0;
        for (;;) {
            const std::size_t before = offset;
            auto step = try_write_bytes_all(buf, len, offset, end_stream);
            const std::size_t delta = offset - before;
            request_data_frame_remaining_ -= delta;
            request_body_sent_ += delta;
            if (!step) {
                co_return std::unexpected(step.error());
            }
            if (*step) {
                break;
            }
            auto ready = co_await async::WritableAwaiter<quic::QuicStream>(stream_, deadline);
            if (!ready) {
                handle_write_error(ready.error());
                co_return std::unexpected(ready.error());
            }
        }
        request_data_frame_active_ = false;
        request_data_frame_end_ = false;
        if (end_stream) {
            request_finished_ = true;
        }
        co_return len;
    }

    if (len == 0) {
        if (!end_stream) {
            co_return 0;
        }
        auto written = stream_.try_write(nullptr, 0, true);
        if (!written) {
            handle_write_error(written.error());
            co_return std::unexpected(written.error());
        }
        request_finished_ = true;
        co_return 0;
    }

    auto inline_written = http3_try_write_small_data_frame(stream_, buf, len, end_stream);
    if (!inline_written) {
        handle_write_error(inline_written.error());
        co_return std::unexpected(inline_written.error());
    }
    if (*inline_written) {
#if FIBER_ENABLE_QLOG
        emit_h3_qlog_frame(conn_ != nullptr ? &conn_->quic() : nullptr, stream_, true,
                           static_cast<std::uint64_t>(Http3FrameType::Data), len);
#endif
        request_body_sent_ += len;
        request_finished_ = end_stream;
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
    if (end_stream) {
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
            handle_write_error(ready.error());
            co_return std::unexpected(ready.error());
        }
    }
    request_body_sent_ += len;
    request_finished_ = end_stream;
    co_return len;
}

async::Task<common::IoResult<std::size_t>> ClientHttp3Request::write(mem::IoBufChain &chunk,
                                                                     std::chrono::milliseconds timeout) noexcept {
    const std::size_t body_len = chunk.readable_bytes();
    const bool end_stream = chunk.complete();
    WriteOperationGuard guard;
    if (auto valid = validate_write_body(body_len, end_stream, guard); !valid) {
        co_return std::unexpected(valid.error());
    }

    const TimePoint deadline = deadline_after(timeout);
    if (!request_data_frame_active_) {
        if (body_len == 0) {
            if (!end_stream) {
                co_return 0;
            }
            auto written = stream_.try_write(nullptr, 0, true);
            if (!written) {
                handle_write_error(written.error());
                co_return std::unexpected(written.error());
            }
            chunk.clear_complete();
            request_finished_ = true;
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
                    request_body_sent_ += accepted;
                    if (accepted < body_len) {
                        request_data_frame_active_ = true;
                        request_data_frame_remaining_ = body_len - accepted;
                        request_data_frame_end_ = end_stream;
                    } else if (end_stream) {
                        chunk.clear_complete();
                        request_finished_ = true;
                    }
                    co_return accepted;
                }
                chunk.consume(frame_header_len);
                if (written.error() != common::IoErr::WouldBlock) {
                    handle_write_error(written.error());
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
                handle_write_error(ready.error());
                co_return std::unexpected(ready.error());
            }
        }
        request_data_frame_active_ = true;
        request_data_frame_remaining_ = body_len;
        request_data_frame_end_ = end_stream;
    }

    std::size_t accepted = 0;
    for (;;) {
        auto written = stream_.try_write(chunk);
        if (written) {
            accepted = *written;
            break;
        }
        if (written.error() != common::IoErr::WouldBlock) {
            handle_write_error(written.error());
            co_return std::unexpected(written.error());
        }
        auto ready = co_await async::WritableAwaiter<quic::QuicStream>(stream_, deadline);
        if (!ready) {
            handle_write_error(ready.error());
            co_return std::unexpected(ready.error());
        }
    }
    if (accepted == 0) {
        handle_write_error(common::IoErr::WouldBlock);
        co_return std::unexpected(common::IoErr::WouldBlock);
    }
    if (accepted == body_len && end_stream) {
        chunk.clear_complete();
    }

    request_data_frame_remaining_ -= accepted;
    request_body_sent_ += accepted;
    if (request_data_frame_remaining_ == 0) {
        request_data_frame_active_ = false;
        request_data_frame_end_ = false;
        if (end_stream) {
            request_finished_ = true;
        }
    }
    co_return accepted;
}

async::Task<common::IoResult<std::size_t>> ClientHttp3Request::write(const std::uint8_t *buf, std::size_t len,
                                                                     bool end_stream,
                                                                     std::chrono::milliseconds timeout) noexcept {
    if (len != 0 && buf == nullptr) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    WriteOperationGuard guard;
    if (auto valid = validate_write_body(len, end_stream, guard); !valid) {
        co_return std::unexpected(valid.error());
    }

    const TimePoint deadline = deadline_after(timeout);
    if (!request_data_frame_active_) {
        if (len == 0) {
            if (!end_stream) {
                co_return 0;
            }
            auto written = stream_.try_write(nullptr, 0, true);
            if (!written) {
                handle_write_error(written.error());
                co_return std::unexpected(written.error());
            }
            request_finished_ = true;
            co_return 0;
        }

        auto inline_written = http3_try_write_small_data_frame(stream_, buf, len, end_stream);
        if (!inline_written) {
            handle_write_error(inline_written.error());
            co_return std::unexpected(inline_written.error());
        }
        if (*inline_written) {
#if FIBER_ENABLE_QLOG
            emit_h3_qlog_frame(conn_ != nullptr ? &conn_->quic() : nullptr, stream_, true,
                               static_cast<std::uint64_t>(Http3FrameType::Data), len);
#endif
            request_body_sent_ += len;
            request_finished_ = end_stream;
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
            const bool frame_fin = end_stream && write_body_len == len;
            auto written = stream_.try_write(std::move(*frame), frame_fin);
            if (written) {
                FIBER_ASSERT(*written == frame_header_len + write_body_len);
#if FIBER_ENABLE_QLOG
                emit_h3_qlog_frame(conn_ != nullptr ? &conn_->quic() : nullptr, stream_, true,
                                   static_cast<std::uint64_t>(Http3FrameType::Data), len);
#endif
                request_body_sent_ += write_body_len;
                if (write_body_len < len) {
                    request_data_frame_active_ = true;
                    request_data_frame_remaining_ = len - write_body_len;
                    request_data_frame_end_ = end_stream;
                } else if (end_stream) {
                    request_finished_ = true;
                }
                co_return write_body_len;
            }
            if (written.error() != common::IoErr::WouldBlock) {
                handle_write_error(written.error());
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
                handle_write_error(ready.error());
                co_return std::unexpected(ready.error());
            }
        }
        request_data_frame_active_ = true;
        request_data_frame_remaining_ = len;
        request_data_frame_end_ = end_stream;
    }

    std::size_t accepted = 0;
    for (;;) {
        auto written = stream_.try_write(buf, len, end_stream);
        if (written) {
            accepted = *written;
            break;
        }
        if (written.error() != common::IoErr::WouldBlock) {
            handle_write_error(written.error());
            co_return std::unexpected(written.error());
        }
        auto ready = co_await async::WritableAwaiter<quic::QuicStream>(stream_, deadline);
        if (!ready) {
            handle_write_error(ready.error());
            co_return std::unexpected(ready.error());
        }
    }
    if (accepted == 0) {
        handle_write_error(common::IoErr::WouldBlock);
        co_return std::unexpected(common::IoErr::WouldBlock);
    }
    request_data_frame_remaining_ -= accepted;
    request_body_sent_ += accepted;
    if (request_data_frame_remaining_ == 0) {
        request_data_frame_active_ = false;
        request_data_frame_end_ = false;
        if (end_stream) {
            request_finished_ = true;
        }
    }
    co_return accepted;
}

common::IoResult<void> ClientHttp3Request::prepare_trailer_frame(const HttpHeaders &headers, mem::IoBufChain &frame,
                                                                 WriteOperationGuard &guard) noexcept {
    if (terminal_error_ != common::IoErr::None) {
        return std::unexpected(terminal_error_);
    }
    if (stream_.send_aborted()) {
        return std::unexpected(common::IoErr::BrokenPipe);
    }
    if (conn_ == nullptr || !request_headers_sent_) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (writing_) {
        return std::unexpected(common::IoErr::Busy);
    }
    guard.acquire(writing_);
    if (request_finished_) {
        return std::unexpected(common::IoErr::Already);
    }
    if (request_data_frame_active_) {
        return std::unexpected(common::IoErr::Busy);
    }
    if (request_content_length_seen_ && request_body_sent_ != request_content_length_) {
        return std::unexpected(common::IoErr::Invalid);
    }

    Http3QpackEncoderIoBufWriter writer(Http3QpackEncoder::Options{.max_string_size = conn_->max_qpack_string_size()},
                                        512, kHttp3FrameHeaderReserve);
    const std::uint64_t peer_field_limit =
            conn_->peer_settings_received() ? conn_->peer_settings().max_field_section_size : 0;
    std::uint64_t field_section_size = 0;
    for (const auto &field: headers) {
        const std::string_view name = field.lowcase_view();
        const std::string_view value = field.value_view();
        if (!is_valid_header_name(name) || !is_valid_header_value(value) || name.front() == ':' ||
            is_forbidden_connection_header(name) || name == "content-length" || name == "te") {
            writer.abort();
            return std::unexpected(common::IoErr::Invalid);
        }
        if (!account_outgoing_field(field_section_size, name, value, peer_field_limit)) {
            writer.abort();
            return std::unexpected(common::IoErr::MessageTooLarge);
        }
        common::IoErr err = writer.encode_field(name, field.name_hash, value);
        if (err != common::IoErr::None) {
            writer.abort();
            return std::unexpected(err);
        }
    }

#if FIBER_ENABLE_QLOG
    std::size_t payload_len = 0;
    auto finished = http3_finish_headers_frame(writer, frame, true, &payload_len);
#else
    auto finished = http3_finish_headers_frame(writer, frame, true);
#endif
    if (!finished) {
        return std::unexpected(finished.error());
    }
#if FIBER_ENABLE_QLOG
    emit_h3_qlog_frame(conn_ != nullptr ? &conn_->quic() : nullptr, stream_, true,
                       static_cast<std::uint64_t>(Http3FrameType::Headers), payload_len);
#endif
    return {};
}

async::Task<common::IoResult<void>> ClientHttp3Request::write_trailer(const HttpHeaders &headers,
                                                                      std::chrono::milliseconds timeout) noexcept {
    WriteOperationGuard guard;
    mem::IoBufChain frame;
    if (auto prepared = prepare_trailer_frame(headers, frame, guard); !prepared) {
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
            handle_write_error(ready.error());
            co_return std::unexpected(ready.error());
        }
    }
    request_finished_ = true;
    co_return common::IoResult<void>{};
}

class ClientHttp3Request::HeaderBlockParser final : public common::NonCopyable, public common::NonMovable {
public:
    HeaderBlockParser(ClientHttp3Request &request, bool trailer) noexcept : request_(request), trailer_(trailer) {}

    [[nodiscard]] common::IoErr init() noexcept;
    [[nodiscard]] common::IoErr decode(const std::uint8_t *data, std::size_t len, bool end_block) noexcept;

private:
    [[nodiscard]] static const Http3QpackDecoder::Ops &decoder_ops() noexcept;
    static common::IoErr on_indexed_field(void *owner, Http3QpackDecoder::TableEntryView entry) noexcept;
    static common::IoErr on_indexed_name(void *owner, Http3QpackDecoder::TableEntryView entry) noexcept;
    static common::IoErr on_name_raw(void *owner, const std::uint8_t *data, std::size_t len) noexcept;
    static common::IoErr on_name_huffman(void *owner, const std::uint8_t *data, std::size_t len) noexcept;
    static common::IoErr on_value_raw(void *owner, const std::uint8_t *data, std::size_t len) noexcept;
    static common::IoErr on_value_huffman(void *owner, const std::uint8_t *data, std::size_t len) noexcept;

    [[nodiscard]] common::IoErr complete() noexcept;
    [[nodiscard]] common::IoErr commit_field(std::string_view name, std::uint64_t name_hash, std::string_view value,
                                             std::uint8_t field_flags = 0) noexcept;
    [[nodiscard]] common::IoErr commit_regular_header(std::string_view name, std::uint64_t name_hash,
                                                      std::string_view value, std::uint8_t field_flags = 0) noexcept;
    [[nodiscard]] common::IoErr handle_status(std::string_view value) noexcept;
    [[nodiscard]] common::IoErr handle_content_length(std::string_view value) noexcept;
    [[nodiscard]] common::IoErr account_field(std::string_view name, std::string_view value) noexcept;

    ClientHttp3Request &request_;
    Http3QpackDecoder qpack_decoder_{};
    Http3ResponseHead *head_ = nullptr;
    std::string_view pending_name_{};
    std::uint64_t pending_name_hash_ = 0;
    std::size_t current_field_section_size_ = 0;
    std::size_t content_length_ = 0;
    std::uint8_t pending_name_flags_ = 0;
    bool trailer_ = false;
    bool has_status_ = false;
    bool saw_regular_header_ = false;
    bool content_length_seen_ = false;
};

Http3ParseStatus ClientHttp3Request::parse_frame_header_once(Http3FrameHeader &header) noexcept {
    const std::size_t before = inbound_buf_.readable_bytes();
    Http3ParseStatus status = frame_parser_.parse(inbound_buf_);
    if (before != inbound_buf_.readable_bytes()) {
        frame_header_in_progress_ = true;
    }
    if (status == Http3ParseStatus::Done) {
        header = frame_parser_.header();
        frame_parser_.reset();
        frame_header_in_progress_ = false;
#if FIBER_ENABLE_QLOG
        emit_h3_qlog_frame(conn_ != nullptr ? &conn_->quic() : nullptr, stream_, false, header.type, header.length);
#endif
    }
    return status;
}

common::IoErr ClientHttp3Request::try_read_more_input(std::size_t max_read) noexcept {
    if (inbound_buf_.complete()) {
        return common::IoErr::None;
    }
    auto read = stream_.try_read(max_read, inbound_buf_);
    if (read) {
        return common::IoErr::None;
    }
    if (read.error() != common::IoErr::WouldBlock) {
        handle_io_error(read.error());
    }
    return read.error();
}

bool ClientHttp3Request::try_skip_buffered_payload(std::uint64_t &remaining) noexcept {
    if (remaining == 0) {
        return true;
    }
    const std::uint64_t available = inbound_buf_.readable_bytes();
    if (available == 0) {
        return false;
    }
    const std::uint64_t take = std::min(available, remaining);
    inbound_buf_.consume_and_compact(static_cast<std::size_t>(take));
    remaining -= take;
    return remaining == 0;
}

async::Task<common::IoResult<void>> ClientHttp3Request::skip_frame_payload_slow(std::uint64_t payload_length,
                                                                                TimePoint deadline) noexcept {
    std::uint64_t remaining = payload_length;
    while (!try_skip_buffered_payload(remaining)) {
        if (inbound_buf_.complete() && inbound_buf_.readable_bytes() == 0) {
            co_return std::unexpected(fail_response(Http3ErrorCode::RequestIncomplete));
        }
        common::IoErr read_err = try_read_more_input();
        while (read_err == common::IoErr::WouldBlock) {
            auto ready = co_await async::ReadableAwaiter<quic::QuicStream>(stream_, deadline);
            if (!ready) {
                handle_io_error(ready.error());
                co_return std::unexpected(ready.error());
            }
            read_err = try_read_more_input();
        }
        if (read_err != common::IoErr::None) {
            co_return std::unexpected(read_err);
        }
    }
    co_return common::IoResult<void>{};
}

common::IoErr ClientHttp3Request::HeaderBlockParser::init() noexcept {
    if (request_.pool_ == nullptr || request_.conn_ == nullptr) {
        return request_.fail_response(Http3ErrorCode::InternalError);
    }
    if (!qpack_decoder_.init(request_.conn_->max_qpack_string_size())) {
        return request_.fail_response(Http3ErrorCode::InternalError, common::IoErr::NoMem);
    }
    void *storage = request_.pool_->alloc(sizeof(Http3ResponseHead), alignof(Http3ResponseHead));
    if (storage == nullptr) {
        return request_.fail_response(Http3ErrorCode::InternalError, common::IoErr::NoMem);
    }
    head_ = new (storage) Http3ResponseHead(*request_.pool_);
    request_.response_parse_error_ = Http3ErrorCode::GeneralProtocolError;
    qpack_decoder_.begin_block(this, &decoder_ops());
    return common::IoErr::None;
}

common::IoErr ClientHttp3Request::HeaderBlockParser::decode(const std::uint8_t *data, std::size_t len,
                                                            bool end_block) noexcept {
    common::IoErr err = qpack_decoder_.decode(data, len, end_block);
    if (err != common::IoErr::None) {
        if (qpack_decoder_.string_limit_exceeded()) {
            return request_.fail_response(Http3ErrorCode::ExcessiveLoad, common::IoErr::MessageTooLarge);
        }
        if (request_.response_parse_error_ == Http3ErrorCode::GeneralProtocolError) {
            (void) request_.fail_response(Http3ErrorCode::QpackDecompressionFailed, err);
        }
        return err;
    }
    if (!end_block) {
        return common::IoErr::None;
    }
    return complete();
}

common::IoResult<void> ClientHttp3Request::parse_header_block_sync(bool trailer,
                                                                   std::uint64_t payload_length) noexcept {
    FIBER_ASSERT(inbound_buf_.readable_bytes() >= payload_length);
    HeaderBlockParser parser(*this, trailer);
    common::IoErr err = parser.init();
    if (err != common::IoErr::None) {
        return std::unexpected(err);
    }

    std::uint64_t remaining = payload_length;
    if (remaining == 0) {
        err = parser.decode(nullptr, 0, true);
        if (err != common::IoErr::None) {
            return std::unexpected(err);
        }
        return {};
    }
    while (remaining != 0) {
        mem::IoBuf *buf = inbound_buf_.first_readable();
        FIBER_ASSERT(buf != nullptr && buf->readable() != 0);
        const std::size_t take = std::min<std::uint64_t>(buf->readable(), remaining);
        err = parser.decode(buf->readable_data(), take, static_cast<std::uint64_t>(take) == remaining);
        if (err != common::IoErr::None) {
            return std::unexpected(err);
        }
        inbound_buf_.consume_and_compact(take);
        remaining -= take;
    }
    return {};
}

async::Task<common::IoResult<void>>
ClientHttp3Request::parse_header_block_slow(bool trailer, std::uint64_t payload_length, TimePoint deadline) noexcept {
    HeaderBlockParser parser(*this, trailer);
    common::IoErr err = parser.init();
    if (err != common::IoErr::None) {
        co_return std::unexpected(err);
    }

    std::uint64_t remaining = payload_length;
    if (remaining == 0) {
        err = parser.decode(nullptr, 0, true);
        if (err != common::IoErr::None) {
            co_return std::unexpected(err);
        }
        co_return common::IoResult<void>{};
    }
    while (remaining != 0) {
        mem::IoBuf *buf = inbound_buf_.first_readable();
        if (buf == nullptr || buf->readable() == 0) {
            if (inbound_buf_.complete() && inbound_buf_.readable_bytes() == 0) {
                err = fail_response(Http3ErrorCode::RequestIncomplete);
                co_return std::unexpected(err);
            }
            common::IoErr read_err = try_read_more_input();
            while (read_err == common::IoErr::WouldBlock) {
                auto ready = co_await async::ReadableAwaiter<quic::QuicStream>(stream_, deadline);
                if (!ready) {
                    handle_io_error(ready.error());
                    read_err = ready.error();
                    break;
                }
                read_err = try_read_more_input();
            }
            if (read_err != common::IoErr::None) {
                // Not a protocol violation: the caller resets the stream as a cancelled request.
                response_parse_error_ = Http3ErrorCode::RequestCancelled;
                co_return std::unexpected(read_err);
            }
            continue;
        }
        const std::size_t take = std::min<std::uint64_t>(buf->readable(), remaining);
        err = parser.decode(buf->readable_data(), take, static_cast<std::uint64_t>(take) == remaining);
        if (err != common::IoErr::None) {
            co_return std::unexpected(err);
        }
        inbound_buf_.consume_and_compact(take);
        remaining -= take;
    }
    co_return common::IoResult<void>{};
}

common::IoErr ClientHttp3Request::HeaderBlockParser::complete() noexcept {
    if (head_ == nullptr || pending_name_.data() != nullptr) {
        return request_.fail_response(Http3ErrorCode::MessageError);
    }
    if (trailer_) {
        if (has_status_) {
            return request_.fail_response(Http3ErrorCode::MessageError);
        }
        head_->kind = OutgoingHeaderKind::Trailer;
        head_->status_code = 0;
        request_.trailer_received_ = true;
    } else {
        if (!has_status_ || head_->status_code < 100 || head_->status_code > 999 || head_->status_code == 101) {
            return request_.fail_response(Http3ErrorCode::MessageError);
        }
        head_->kind =
                is_informational(head_->status_code) ? OutgoingHeaderKind::Informational : OutgoingHeaderKind::Final;
        if (head_->kind == OutgoingHeaderKind::Final) {
            request_.final_head_received_ = true;
            request_.response_content_length_seen_ = content_length_seen_;
            request_.expected_content_length_ = content_length_seen_ ? content_length_ : 0;
            request_.response_no_body_ = response_must_not_have_body(request_.request_method_, head_->status_code);
            if (head_->status_code == 204 && request_.response_content_length_seen_) {
                return request_.fail_response(Http3ErrorCode::MessageError);
            }
        } else if (content_length_seen_) {
            // RFC 9110 section 8.6: a server MUST NOT send Content-Length in any 1xx response.
            return request_.fail_response(Http3ErrorCode::MessageError);
        }
    }
    request_.pending_head_ = head_;
    head_ = nullptr;
    pending_name_ = {};
    pending_name_flags_ = 0;
    return common::IoErr::None;
}

const Http3QpackDecoder::Ops &ClientHttp3Request::HeaderBlockParser::decoder_ops() noexcept {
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

common::IoErr
ClientHttp3Request::HeaderBlockParser::on_indexed_field(void *owner, Http3QpackDecoder::TableEntryView entry) noexcept {
    auto *parser = static_cast<HeaderBlockParser *>(owner);
    return parser == nullptr ? common::IoErr::Invalid
                             : parser->commit_field(entry.name, entry.name_hash, entry.value, entry.flags);
}

common::IoErr ClientHttp3Request::HeaderBlockParser::on_indexed_name(void *owner,
                                                                     Http3QpackDecoder::TableEntryView entry) noexcept {
    auto *parser = static_cast<HeaderBlockParser *>(owner);
    if (parser == nullptr) {
        return common::IoErr::Invalid;
    }
    parser->pending_name_ = entry.name;
    parser->pending_name_hash_ = entry.name_hash;
    parser->pending_name_flags_ = static_cast<std::uint8_t>(entry.flags & ~Http3QpackTableEntryView::kFlagValidValue);
    return common::IoErr::None;
}

common::IoErr ClientHttp3Request::HeaderBlockParser::on_name_raw(void *owner, const std::uint8_t *data,
                                                                 std::size_t len) noexcept {
    auto *parser = static_cast<HeaderBlockParser *>(owner);
    if (parser == nullptr || parser->request_.pool_ == nullptr) {
        return common::IoErr::Invalid;
    }
    std::string_view name;
    std::uint64_t hash = 0;
    common::IoErr err = detail::materialize_name_raw(*parser->request_.pool_, data, len, name, hash);
    if (err == common::IoErr::None) {
        parser->pending_name_ = name;
        parser->pending_name_hash_ = hash;
        parser->pending_name_flags_ = 0;
    }
    return err;
}

common::IoErr ClientHttp3Request::HeaderBlockParser::on_name_huffman(void *owner, const std::uint8_t *data,
                                                                     std::size_t len) noexcept {
    auto *parser = static_cast<HeaderBlockParser *>(owner);
    if (parser == nullptr || parser->request_.pool_ == nullptr) {
        return common::IoErr::Invalid;
    }
    bool ok = false;
    const std::size_t decoded_len = hpack_huffman_decoded_length(data, len, &ok);
    if (!ok) {
        return common::IoErr::Invalid;
    }
    const std::size_t max_field =
            parser->request_.conn_ == nullptr ? 0 : parser->request_.conn_->max_header_field_size();
    if (max_field != 0 && decoded_len > max_field) {
        return parser->request_.fail_response(Http3ErrorCode::ExcessiveLoad, common::IoErr::MessageTooLarge);
    }
    std::string_view name;
    std::uint64_t hash = 0;
    common::IoErr err = detail::materialize_name_huffman(*parser->request_.pool_, data, len, decoded_len, name, hash);
    if (err == common::IoErr::None) {
        parser->pending_name_ = name;
        parser->pending_name_hash_ = hash;
        parser->pending_name_flags_ = 0;
    }
    return err;
}

common::IoErr ClientHttp3Request::HeaderBlockParser::on_value_raw(void *owner, const std::uint8_t *data,
                                                                  std::size_t len) noexcept {
    auto *parser = static_cast<HeaderBlockParser *>(owner);
    if (parser == nullptr || parser->request_.pool_ == nullptr || parser->pending_name_.data() == nullptr) {
        return common::IoErr::Invalid;
    }
    std::string_view value;
    common::IoErr err = detail::materialize_value_raw(*parser->request_.pool_, data, len, value);
    if (err != common::IoErr::None) {
        return err;
    }
    std::string_view name = parser->pending_name_;
    const std::uint64_t hash = parser->pending_name_hash_;
    const std::uint8_t field_flags = parser->pending_name_flags_;
    parser->pending_name_ = {};
    parser->pending_name_hash_ = 0;
    parser->pending_name_flags_ = 0;
    return parser->commit_field(name, hash, value, field_flags);
}

common::IoErr ClientHttp3Request::HeaderBlockParser::on_value_huffman(void *owner, const std::uint8_t *data,
                                                                      std::size_t len) noexcept {
    auto *parser = static_cast<HeaderBlockParser *>(owner);
    if (parser == nullptr || parser->request_.pool_ == nullptr || parser->pending_name_.data() == nullptr) {
        return common::IoErr::Invalid;
    }
    bool ok = false;
    const std::size_t decoded_len = hpack_huffman_decoded_length(data, len, &ok);
    if (!ok) {
        return common::IoErr::Invalid;
    }
    const std::size_t max_field =
            parser->request_.conn_ == nullptr ? 0 : parser->request_.conn_->max_header_field_size();
    if (max_field != 0 && decoded_len > max_field) {
        return parser->request_.fail_response(Http3ErrorCode::ExcessiveLoad, common::IoErr::MessageTooLarge);
    }
    std::string_view value;
    common::IoErr err = detail::materialize_value_huffman(*parser->request_.pool_, data, len, decoded_len, value);
    if (err != common::IoErr::None) {
        return err;
    }
    std::string_view name = parser->pending_name_;
    const std::uint64_t hash = parser->pending_name_hash_;
    const std::uint8_t field_flags = parser->pending_name_flags_;
    parser->pending_name_ = {};
    parser->pending_name_hash_ = 0;
    parser->pending_name_flags_ = 0;
    return parser->commit_field(name, hash, value, field_flags);
}

common::IoErr ClientHttp3Request::HeaderBlockParser::commit_field(std::string_view name, std::uint64_t name_hash,
                                                                  std::string_view value,
                                                                  std::uint8_t field_flags) noexcept {
    if (head_ == nullptr || name.empty() ||
        ((field_flags & Http3QpackTableEntryView::kFlagValidValue) == 0 && !is_valid_header_value(value))) {
        return request_.fail_response(Http3ErrorCode::MessageError);
    }
    common::IoErr accounted = account_field(name, value);
    if (accounted != common::IoErr::None) {
        return accounted;
    }
    if ((field_flags & Http3QpackTableEntryView::kFlagValidRegularName) != 0) {
        return commit_regular_header(name, name_hash, value, field_flags);
    }
    if ((field_flags & Http3QpackTableEntryView::kFlagPseudoHeader) != 0 || name.front() == ':') {
        if (name != ":status" || saw_regular_header_ || trailer_) {
            return request_.fail_response(Http3ErrorCode::MessageError);
        }
        return handle_status(value);
    }
    return commit_regular_header(name, name_hash, value, 0);
}

common::IoErr ClientHttp3Request::HeaderBlockParser::commit_regular_header(std::string_view name,
                                                                           std::uint64_t name_hash,
                                                                           std::string_view value,
                                                                           std::uint8_t field_flags) noexcept {
    if ((field_flags & Http3QpackTableEntryView::kFlagValidRegularName) != 0) {
        constexpr std::uint8_t kForbiddenMask =
                Http3QpackTableEntryView::kFlagForbiddenConnectionName | Http3QpackTableEntryView::kFlagIsTeName;
        if ((field_flags & kForbiddenMask) != 0) {
            return request_.fail_response(Http3ErrorCode::MessageError);
        }
        if ((field_flags & Http3QpackTableEntryView::kFlagIsContentLength) != 0) {
            common::IoErr err = handle_content_length(value);
            if (err != common::IoErr::None) {
                return err;
            }
        }
    } else {
        if (!is_valid_header_name(name) || is_forbidden_connection_header(name) || name == "te") {
            return request_.fail_response(Http3ErrorCode::MessageError);
        }
        if (name == "content-length") {
            common::IoErr err = handle_content_length(value);
            if (err != common::IoErr::None) {
                return err;
            }
        }
    }

    // The third argument intentionally passes data() as the stable-copy
    // pointer (not a NUL-terminated C string); the size travels in the view.
    // NOLINTNEXTLINE(bugprone-suspicious-stringview-data-usage)
    if (head_->headers.add_view(name, value, name.data(), name_hash) == nullptr) {
        return request_.fail_response(Http3ErrorCode::InternalError, common::IoErr::NoMem);
    }
    saw_regular_header_ = true;
    return common::IoErr::None;
}

common::IoErr ClientHttp3Request::HeaderBlockParser::handle_status(std::string_view value) noexcept {
    if (has_status_ || value.size() != 3) {
        return request_.fail_response(Http3ErrorCode::MessageError);
    }
    int status = 0;
    for (char ch: value) {
        if (ch < '0' || ch > '9') {
            return request_.fail_response(Http3ErrorCode::MessageError);
        }
        status = status * 10 + (ch - '0');
    }
    head_->status_code = status;
    has_status_ = true;
    return common::IoErr::None;
}

common::IoErr ClientHttp3Request::HeaderBlockParser::handle_content_length(std::string_view value) noexcept {
    if (trailer_) {
        return request_.fail_response(Http3ErrorCode::MessageError);
    }
    auto parsed = parse_content_length(value);
    if (!parsed || (content_length_seen_ && content_length_ != *parsed)) {
        return request_.fail_response(Http3ErrorCode::MessageError);
    }
    content_length_seen_ = true;
    content_length_ = *parsed;
    return common::IoErr::None;
}

common::IoErr ClientHttp3Request::HeaderBlockParser::account_field(std::string_view name,
                                                                   std::string_view value) noexcept {
    const std::size_t max_field = request_.conn_ == nullptr ? 0 : request_.conn_->max_header_field_size();
    const std::size_t max_list = request_.conn_ == nullptr ? 0 : request_.conn_->max_header_list_size();
    if (value.size() > std::numeric_limits<std::size_t>::max() - kHttpHeaderFieldOverhead ||
        name.size() > std::numeric_limits<std::size_t>::max() - kHttpHeaderFieldOverhead - value.size()) {
        return request_.fail_response(Http3ErrorCode::ExcessiveLoad, common::IoErr::MessageTooLarge);
    }
    const std::size_t field_bytes = name.size() + value.size();
    if (max_field != 0 && field_bytes > max_field) {
        return request_.fail_response(Http3ErrorCode::ExcessiveLoad, common::IoErr::MessageTooLarge);
    }
    const std::size_t field_size = field_bytes + kHttpHeaderFieldOverhead;
    if (current_field_section_size_ > std::numeric_limits<std::size_t>::max() - field_size ||
        (max_list != 0 && current_field_section_size_ + field_size > max_list)) {
        return request_.fail_response(Http3ErrorCode::ExcessiveLoad, common::IoErr::MessageTooLarge);
    }
    current_field_section_size_ += field_size;
    return common::IoErr::None;
}

async::Task<common::IoResult<const Http3ResponseHead *>>
ClientHttp3Request::read_header(std::chrono::milliseconds timeout) noexcept {
    if (conn_ == nullptr) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (reading_) {
        co_return std::unexpected(common::IoErr::Busy);
    }
    BoolOperationGuard guard(reading_);
    if (pending_head_ != nullptr) {
        const Http3ResponseHead *head = pending_head_;
        pending_head_ = nullptr;
        co_return head;
    }
    if (recv_state_ == RecvState::Complete) {
        co_return static_cast<const Http3ResponseHead *>(nullptr);
    }
    if (recv_state_ == RecvState::Error) {
        co_return std::unexpected(terminal_error_ == common::IoErr::None ? common::IoErr::Canceled : terminal_error_);
    }
    if (recv_state_ == RecvState::DataPayload) {
        co_return std::unexpected(common::IoErr::Invalid);
    }

    const TimePoint deadline = deadline_after(timeout);
    for (;;) {
        Http3FrameHeader header{};
        Http3ParseStatus status = parse_frame_header_once(header);
        if (status == Http3ParseStatus::NeedMore) {
            if (inbound_buf_.complete() && inbound_buf_.readable_bytes() == 0) {
                if (frame_header_in_progress_ || !final_head_received_) {
                    co_return std::unexpected(fail_response(Http3ErrorCode::RequestIncomplete));
                }
                auto finished = finish_response();
                if (!finished) {
                    co_return std::unexpected(finished.error());
                }
                co_return static_cast<const Http3ResponseHead *>(nullptr);
            }
            common::IoErr read_err = try_read_more_input();
            while (read_err == common::IoErr::WouldBlock) {
                auto ready = co_await async::ReadableAwaiter<quic::QuicStream>(stream_, deadline);
                if (!ready) {
                    handle_io_error(ready.error());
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
            co_return std::unexpected(fail_response(frame_parser_.error().h3_error, frame_parser_.error().io_error));
        }

        if (header.type == static_cast<std::uint64_t>(Http3FrameType::Headers)) {
            // RFC 9114 section 4.1: nothing but unknown frames may follow the trailer section.
            if (trailer_received_) {
                co_return std::unexpected(fail_response(Http3ErrorCode::FrameUnexpected));
            }
            const bool trailer = final_head_received_;
            common::IoResult<void> parsed;
            if (inbound_buf_.readable_bytes() >= header.length) {
                parsed = parse_header_block_sync(trailer, header.length);
            } else {
                parsed = co_await parse_header_block_slow(trailer, header.length, deadline);
            }
            if (!parsed) {
                stream_.close(error_value(response_parse_error_));
                co_return std::unexpected(parsed.error());
            }
            if (pending_head_ == nullptr) {
                co_return std::unexpected(fail_response(Http3ErrorCode::InternalError));
            }
            if (inbound_buf_.complete() && inbound_buf_.readable_bytes() == 0) {
                if (pending_head_->kind == OutgoingHeaderKind::Informational) {
                    co_return std::unexpected(fail_response(Http3ErrorCode::MessageError));
                }
                pending_head_->end_stream = true;
                auto finished = finish_response();
                if (!finished) {
                    co_return std::unexpected(finished.error());
                }
            }
            const Http3ResponseHead *head = pending_head_;
            pending_head_ = nullptr;
            co_return head;
        }
        if (header.type == static_cast<std::uint64_t>(Http3FrameType::Data)) {
            if (!final_head_received_ || trailer_received_) {
                co_return std::unexpected(fail_response(Http3ErrorCode::FrameUnexpected));
            }
            frame_payload_remaining_ = header.length;
            recv_state_ = RecvState::DataPayload;
            co_return std::unexpected(common::IoErr::Invalid);
        }
        if (is_forbidden_request_stream_frame(header.type)) {
            co_return std::unexpected(
                    fail_response(header.type == static_cast<std::uint64_t>(Http3FrameType::PushPromise)
                                          ? Http3ErrorCode::IdError
                                          : Http3ErrorCode::FrameUnexpected));
        }
        std::uint64_t skip_remaining = header.length;
        if (!try_skip_buffered_payload(skip_remaining)) {
            auto skipped = co_await skip_frame_payload_slow(skip_remaining, deadline);
            if (!skipped) {
                co_return std::unexpected(skipped.error());
            }
        }
    }
}

async::Task<common::IoResult<mem::IoBufChain>>
ClientHttp3Request::read_body(std::size_t max_bytes, std::chrono::milliseconds timeout) noexcept {
    mem::IoBufChain out;
    if (conn_ == nullptr || !final_head_received_) {
        co_return std::unexpected(common::IoErr::Invalid);
    }
    if (reading_) {
        co_return std::unexpected(common::IoErr::Busy);
    }
    BoolOperationGuard guard(reading_);
    if (recv_state_ == RecvState::Complete) {
        out.mark_complete();
        co_return out;
    }
    if (recv_state_ == RecvState::Error) {
        co_return std::unexpected(terminal_error_ == common::IoErr::None ? common::IoErr::Canceled : terminal_error_);
    }
    if (max_bytes == 0) {
        co_return out;
    }

    const TimePoint deadline = deadline_after(timeout);
    const std::size_t read_chunk_size = std::clamp(max_bytes, kHttp3MinReadChunkSize, kHttp3ReadChunkSize);
    for (;;) {
        if (recv_state_ == RecvState::DataPayload) {
            const std::size_t available = inbound_buf_.readable_bytes();
            if (available != 0 && frame_payload_remaining_ != 0) {
                const std::size_t take = std::min<std::uint64_t>(
                        {available, max_bytes - out.readable_bytes(), frame_payload_remaining_});
                if (response_no_body_ && take != 0) {
                    co_return std::unexpected(fail_response(Http3ErrorCode::MessageError));
                }
                if (!inbound_buf_.take_prefix(take, out)) {
                    co_return std::unexpected(fail_response(Http3ErrorCode::InternalError, common::IoErr::NoMem));
                }
                frame_payload_remaining_ -= take;
                response_body_received_ += take;
                if (response_content_length_seen_ && response_body_received_ > expected_content_length_) {
                    co_return std::unexpected(fail_response(Http3ErrorCode::MessageError));
                }
                // take_prefix transfers the QUIC FIN only when this read consumed all buffered input.
                // It completes the HTTP body with this DATA chunk only when the DATA frame also ended.
                if (out.complete()) {
                    if (frame_payload_remaining_ != 0) {
                        co_return std::unexpected(fail_response(Http3ErrorCode::RequestIncomplete));
                    }
                    auto finished = finish_response();
                    if (!finished) {
                        co_return std::unexpected(finished.error());
                    }
                    co_return out;
                }
                if (frame_payload_remaining_ == 0) {
                    recv_state_ = RecvState::FrameHeader;
                }
                if (out.readable_bytes() != 0) {
                    co_return out;
                }
            }
            if (frame_payload_remaining_ == 0) {
                recv_state_ = RecvState::FrameHeader;
                continue;
            }
            if (inbound_buf_.complete()) {
                co_return std::unexpected(fail_response(Http3ErrorCode::RequestIncomplete));
            }
            common::IoErr read_err = try_read_more_input(read_chunk_size);
            while (read_err == common::IoErr::WouldBlock) {
                auto ready = co_await async::ReadableAwaiter<quic::QuicStream>(stream_, deadline);
                if (!ready) {
                    handle_io_error(ready.error());
                    co_return std::unexpected(ready.error());
                }
                read_err = try_read_more_input(read_chunk_size);
            }
            if (read_err != common::IoErr::None) {
                co_return std::unexpected(read_err);
            }
            continue;
        }

        Http3FrameHeader header{};
        Http3ParseStatus status = parse_frame_header_once(header);
        if (status == Http3ParseStatus::NeedMore) {
            if (inbound_buf_.complete()) {
                if (frame_header_in_progress_) {
                    co_return std::unexpected(fail_response(Http3ErrorCode::RequestIncomplete));
                }
                auto finished = finish_response();
                if (!finished) {
                    co_return std::unexpected(finished.error());
                }
                out.mark_complete();
                co_return out;
            }
            common::IoErr read_err = try_read_more_input(read_chunk_size);
            while (read_err == common::IoErr::WouldBlock) {
                auto ready = co_await async::ReadableAwaiter<quic::QuicStream>(stream_, deadline);
                if (!ready) {
                    handle_io_error(ready.error());
                    co_return std::unexpected(ready.error());
                }
                read_err = try_read_more_input(read_chunk_size);
            }
            if (read_err != common::IoErr::None) {
                co_return std::unexpected(read_err);
            }
            continue;
        }
        if (status == Http3ParseStatus::Error) {
            co_return std::unexpected(fail_response(frame_parser_.error().h3_error, frame_parser_.error().io_error));
        }

        if (header.type == static_cast<std::uint64_t>(Http3FrameType::Data)) {
            if (trailer_received_) {
                co_return std::unexpected(fail_response(Http3ErrorCode::FrameUnexpected));
            }
            frame_payload_remaining_ = header.length;
            recv_state_ = RecvState::DataPayload;
            continue;
        }
        if (header.type == static_cast<std::uint64_t>(Http3FrameType::Headers)) {
            if (trailer_received_) {
                co_return std::unexpected(fail_response(Http3ErrorCode::FrameUnexpected));
            }
            common::IoResult<void> parsed;
            if (inbound_buf_.readable_bytes() >= header.length) {
                parsed = parse_header_block_sync(true, header.length);
            } else {
                parsed = co_await parse_header_block_slow(true, header.length, deadline);
            }
            if (!parsed) {
                stream_.close(error_value(response_parse_error_));
                co_return std::unexpected(parsed.error());
            }
            if (inbound_buf_.complete() && inbound_buf_.readable_bytes() == 0) {
                pending_head_->end_stream = true;
                auto finished = finish_response();
                if (!finished) {
                    co_return std::unexpected(finished.error());
                }
                out.mark_complete();
                co_return out;
            }
            // Keep parsing frames: unknown/GREASE frames may still precede the FIN (RFC 9114 section 7.2.8).
            continue;
        }
        if (is_forbidden_request_stream_frame(header.type)) {
            co_return std::unexpected(
                    fail_response(header.type == static_cast<std::uint64_t>(Http3FrameType::PushPromise)
                                          ? Http3ErrorCode::IdError
                                          : Http3ErrorCode::FrameUnexpected));
        }
        std::uint64_t skip_remaining = header.length;
        if (!try_skip_buffered_payload(skip_remaining)) {
            auto skipped = co_await skip_frame_payload_slow(skip_remaining, deadline);
            if (!skipped) {
                co_return std::unexpected(skipped.error());
            }
        }
    }
}

common::IoErr ClientHttp3Request::fail_response(Http3ErrorCode error, common::IoErr reason) noexcept {
    response_parse_error_ = error;
    terminal_error_ = reason == common::IoErr::None ? common::IoErr::Invalid : reason;
    recv_state_ = RecvState::Error;
    if (outcome_ != Http3RequestOutcome::Rejected && outcome_ != Http3RequestOutcome::PossiblyProcessed) {
        outcome_ = request_headers_sent_ ? Http3RequestOutcome::PossiblyProcessed : Http3RequestOutcome::NotSent;
    }
    finish_observation();
    stream_.close(error_value(error));
    release_response_buffers();
    if (conn_ != nullptr && is_http3_connection_error(error)) {
        conn_->close(error);
    }
    return terminal_error_;
}

common::IoResult<void> ClientHttp3Request::finish_response() noexcept {
    if (!final_head_received_ ||
        (!response_no_body_ && response_content_length_seen_ && response_body_received_ != expected_content_length_)) {
        return std::unexpected(fail_response(Http3ErrorCode::MessageError));
    }
    recv_state_ = RecvState::Complete;
    outcome_ = Http3RequestOutcome::Complete;
    terminal_error_ = common::IoErr::None;
    finish_observation();
    release_response_buffers();
    return {};
}

void ClientHttp3Request::handle_write_error(common::IoErr error) noexcept {
    // A send reset (including a peer STOP_SENDING) only terminates the upload.
    // Keep receiving so an early response can still be consumed in full.
    if (error == common::IoErr::BrokenPipe && stream_.send_aborted()) {
        return;
    }
    if (recv_state_ == RecvState::Complete) {
        (void) stream_.reset(error_value(Http3ErrorCode::RequestCancelled));
        return;
    }
    handle_io_error(error);
    (void) abort(error);
}

void ClientHttp3Request::handle_io_error(common::IoErr error) noexcept {
    terminal_error_ = error;
    recv_state_ = RecvState::Error;
    if (stream_.reset_received() && stream_.reset_error_code() == error_value(Http3ErrorCode::RequestRejected)) {
        outcome_ = Http3RequestOutcome::Rejected;
    } else if (outcome_ != Http3RequestOutcome::Rejected && outcome_ != Http3RequestOutcome::Complete) {
        outcome_ = request_headers_sent_ ? Http3RequestOutcome::PossiblyProcessed : outcome_;
    }
    finish_observation();
    release_response_buffers();
}

common::IoResult<void> ClientHttp3Request::abort(common::IoErr reason) noexcept {
    if (recv_state_ == RecvState::Complete) {
        return std::unexpected(common::IoErr::Already);
    }
    terminal_error_ = reason;
    recv_state_ = RecvState::Error;
    if (outcome_ != Http3RequestOutcome::Rejected && outcome_ != Http3RequestOutcome::PossiblyProcessed) {
        outcome_ = request_headers_sent_ ? Http3RequestOutcome::PossiblyProcessed : Http3RequestOutcome::NotSent;
    }
    auto reset = stream_.reset(error_value(Http3ErrorCode::RequestCancelled));
    auto stopped = stream_.stop_read(error_value(Http3ErrorCode::RequestCancelled));
    finish_observation();
    release_response_buffers();
    if (!reset && reset.error() != common::IoErr::Canceled) {
        return std::unexpected(reset.error());
    }
    if (!stopped && stopped.error() != common::IoErr::Canceled) {
        return std::unexpected(stopped.error());
    }
    return {};
}

void ClientHttp3Request::detach_exchange() noexcept {
    if (recv_state_ != RecvState::Complete && recv_state_ != RecvState::Error) {
        (void) abort(common::IoErr::Canceled);
    } else {
        if (recv_state_ == RecvState::Complete) {
            if (!request_finished_ && !stream_.send_aborted()) {
                (void) stream_.reset(error_value(Http3ErrorCode::NoError));
            }
        } else {
            if (!request_finished_ && !stream_.send_aborted()) {
                (void) stream_.reset(error_value(Http3ErrorCode::RequestCancelled));
            }
            (void) stream_.stop_read(error_value(Http3ErrorCode::RequestCancelled));
        }
        finish_observation();
        release_response_buffers();
    }
    pool_ = nullptr;
    pending_head_ = nullptr;
    exchange_detached_ = true;
    maybe_destroy();
}

void ClientHttp3Request::finish_observation() noexcept {
    if (conn_ != nullptr && request_entry_.link.linked()) {
        conn_->unregister_client_request(request_entry_);
    }
}

void ClientHttp3Request::release_response_buffers() noexcept { inbound_buf_.clear(); }

void ClientHttp3Request::on_rejected(void *owner, std::uint64_t goaway_id) noexcept {
    auto *request = static_cast<ClientHttp3Request *>(owner);
    if (request != nullptr) {
        request->reject_from_goaway(goaway_id);
    }
}

void ClientHttp3Request::on_connection_close(void *owner, Http3ErrorCode error) noexcept {
    auto *request = static_cast<ClientHttp3Request *>(owner);
    if (request != nullptr) {
        request->handle_connection_close(error);
    }
}

void ClientHttp3Request::reject_from_goaway(std::uint64_t /*unused*/) noexcept {
    outcome_ = Http3RequestOutcome::Rejected;
    terminal_error_ = common::IoErr::Canceled;
    recv_state_ = RecvState::Error;
    (void) stream_.reset(error_value(Http3ErrorCode::RequestCancelled));
    (void) stream_.stop_read(error_value(Http3ErrorCode::RequestCancelled));
    release_response_buffers();
}

void ClientHttp3Request::handle_connection_close(Http3ErrorCode /*unused*/) noexcept {
    if (outcome_ != Http3RequestOutcome::Complete && outcome_ != Http3RequestOutcome::Rejected &&
        outcome_ != Http3RequestOutcome::PossiblyProcessed) {
        outcome_ = request_headers_sent_ ? Http3RequestOutcome::PossiblyProcessed : Http3RequestOutcome::NotSent;
    }
    terminal_error_ = common::IoErr::Canceled;
    recv_state_ = RecvState::Error;
    release_response_buffers();
}

} // namespace fiber::http
