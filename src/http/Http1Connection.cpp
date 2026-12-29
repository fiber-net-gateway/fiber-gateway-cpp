#include <fiber/http/Http1Connection.h>

#include <algorithm>
#include <charconv>
#include <cstring>
#include <limits>
#include <system_error>
#include <utility>

#include <fiber/http/HeaderMap.h>
#include <fiber/http/Http1HeaderParseBuffer.h>
#include <fiber/http/HttpTransport.h>
#include <fiber/http/HttpUriParse.h>
#include "http/Http1ExchangeIo.h"

namespace fiber::http {

namespace {

unsigned char ascii_lower(unsigned char ch) {
    if (ch >= 'A' && ch <= 'Z') {
        return static_cast<unsigned char>(ch + ('a' - 'A'));
    }
    return ch;
}

bool equals_ascii_ci(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (ascii_lower(static_cast<unsigned char>(a[i])) != ascii_lower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

std::string_view trim_lws(std::string_view value) {
    while (!value.empty()) {
        char ch = value.front();
        if (ch != ' ' && ch != '\t') {
            break;
        }
        value.remove_prefix(1);
    }
    while (!value.empty()) {
        char ch = value.back();
        if (ch != ' ' && ch != '\t') {
            break;
        }
        value.remove_suffix(1);
    }
    return value;
}

template<typename F>
void for_each_token(std::string_view value, F &&fn) {
    size_t start = 0;
    while (start < value.size()) {
        size_t comma = value.find(',', start);
        size_t end = comma == std::string_view::npos ? value.size() : comma;
        std::string_view token = trim_lws(value.substr(start, end - start));
        if (!token.empty()) {
            fn(token);
        }
        if (comma == std::string_view::npos) {
            break;
        }
        start = comma + 1;
    }
}

Http1HeaderParseBufferOptions header_parse_buffer_options(const Http1ServerOptions &options) noexcept {
    return Http1HeaderParseBufferOptions{
            .init_size = options.header_init_size,
            .large_size = options.header_large_size,
            .large_num = options.header_large_num,
    };
}

constexpr std::string_view kBadRequestResponse =
        "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
constexpr std::string_view kHeaderTooLargeResponse =
        "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

fiber::async::Task<void> send_parse_error_response(HttpTransport *transport, ParseCode code,
                                                   std::chrono::milliseconds timeout) noexcept {
    if (!transport || !transport->valid()) {
        co_return;
    }
    const std::string_view response = code == ParseCode::HeaderTooLarge ? kHeaderTooLargeResponse : kBadRequestResponse;
    mem::IoBuf buf = mem::IoBuf::allocate(response.size());
    if (!buf) {
        co_return;
    }
    std::memcpy(buf.writable_data(), response.data(), response.size());
    buf.commit(response.size());
    mem::IoBufChain chain;
    if (!chain.append(std::move(buf))) {
        co_return;
    }
    while (chain.readable_bytes() > 0) {
        auto write_result = co_await transport->writev(chain, timeout);
        if (!write_result || *write_result == 0) {
            co_return;
        }
    }
}

} // namespace

Http1Connection::Http1Connection(std::unique_ptr<HttpTransport> transport, const HttpHandler &handler,
                                 Http1ServerOptions options, std::shared_ptr<const HttpHandler> handler_owner) :
    loop_(event::EventLoop::current()), transport_(std::move(transport)), handler_(&handler),
    handler_owner_(std::move(handler_owner)), options_(options), connection_id_(next_http_connection_id()) {}

Http1Connection::~Http1Connection() {
    if (transport_ && transport_->valid() && loop_.in_loop()) {
        transport_->close();
    }
}

bool Http1Connection::handle_content_length(HttpExchange &exchange, const HttpHeaders::HeaderField &header) {
    std::string_view value = header.value_view();
    unsigned long long parsed = 0;
    auto result = std::from_chars(value.data(), value.data() + value.size(), parsed, 10);
    if (result.ec != std::errc() || result.ptr != value.data() + value.size()) {
        return false;
    }
    if (parsed > static_cast<unsigned long long>(std::numeric_limits<size_t>::max())) {
        return false;
    }
    size_t length = static_cast<size_t>(parsed);
    if (exchange.request_body_spec_.is_content_length() && exchange.request_body_spec_.content_length() != length) {
        return false;
    }
    if (!exchange.request_body_spec_.is_stream()) {
        exchange.request_body_spec_ = HttpBodySpec::ContentLength(length);
    }
    return true;
}

bool Http1Connection::handle_transfer_encoding(HttpExchange &exchange, const HttpHeaders::HeaderField &header) {
    std::string_view value = header.value_view();
    bool chunked = false;
    for_each_token(value, [&](std::string_view token) {
        if (equals_ascii_ci(token, "chunked")) {
            chunked = true;
        }
    });
    if (chunked) {
        exchange.request_body_spec_ = HttpBodySpec::Stream();
    }
    return true;
}

bool Http1Connection::handle_connection(HttpExchange &exchange, const HttpHeaders::HeaderField &header) {
    std::string_view value = header.value_view();
    for_each_token(value, [&](std::string_view token) {
        if (equals_ascii_ci(token, "close")) {
            exchange.request_close_ = true;
        } else if (equals_ascii_ci(token, "keep-alive")) {
            exchange.request_keep_alive_ = true;
        }
    });
    return true;
}

const HeaderMap<Http1Connection::HeaderHandler> &Http1Connection::header_handler_map() {
    static HeaderMap<HeaderHandler> handlers = []() {
        HeaderMap<HeaderHandler>::Builder builder(3);
        builder.insert("content-length", &Http1Connection::handle_content_length);
        builder.insert("transfer-encoding", &Http1Connection::handle_transfer_encoding);
        builder.insert("connection", &Http1Connection::handle_connection);
        return std::move(builder).build();
    }();
    return handlers;
}

std::size_t Http1Connection::drain_inbound(mem::IoBuf &buffer) noexcept {
    std::size_t copied = 0;
    while (buffer.writable() > 0) {
        mem::IoBuf *front = inbound_bufs_.front();
        if (!front || front->readable() == 0) {
            break;
        }
        std::size_t take = std::min(front->readable(), buffer.writable());
        std::memcpy(buffer.writable_data(), front->readable_data(), take);
        buffer.commit(take);
        inbound_bufs_.consume_and_compact(take);
        copied += take;
    }
    return copied;
}

fiber::async::Task<fiber::common::IoResult<ParseCode>>
Http1Connection::parse_request(HttpExchange &exchange, mem::IoBufChain &header_bufs,
                               std::chrono::steady_clock::time_point idle_deadline) {
    Http1HeaderParseBuffer header_buffer(header_parse_buffer_options(options_));
    auto init_result = header_buffer.ensure_init();
    if (!init_result) {
        co_return std::unexpected(init_result.error());
    }

    // The header budget starts with the first byte of the request. Until then
    // the connection is still idle: readiness hints can be stale under
    // edge-triggered I/O, so an empty read keeps waiting on the keep-alive
    // deadline instead of the (much shorter) header timeout.
    auto head_timeout = [&](bool received_any) noexcept -> std::chrono::milliseconds {
        if (received_any) {
            return options_.header_timeout;
        }
        const auto now = loop_.now();
        return idle_deadline > now ? std::chrono::duration_cast<std::chrono::milliseconds>(idle_deadline - now)
                                   : std::chrono::milliseconds::zero();
    };

    {
        RequestLineParser req_parser;
        bool received_any = false;
        for (;;) {
            ParseCode code = req_parser.execute(&header_buffer.buf());
            if (code == ParseCode::Again) {
                if (header_buffer.buf().writable() == 0) {
                    if (!header_buffer.can_grow()) {
                        co_return ParseCode::HeaderTooLarge;
                    }
                    auto grow_result = header_buffer.grow_and_replace(req_parser);
                    if (!grow_result) {
                        if (grow_result.error() == common::IoErr::MessageTooLarge) {
                            co_return ParseCode::HeaderTooLarge;
                        }
                        co_return std::unexpected(grow_result.error());
                    }
                }
                std::size_t copied = drain_inbound(header_buffer.buf());
                if (copied == 0) {
                    auto result = co_await transport_->readv(header_buffer.buf().writable(), inbound_bufs_,
                                                             head_timeout(received_any));
                    if (!result) {
                        co_return std::unexpected(result.error());
                    }
                    if (*result == 0) {
                        co_return std::unexpected(common::IoErr::ConnReset);
                    }
                    drain_inbound(header_buffer.buf());
                }
                received_any = true;
                continue;
            }
            if (code != ParseCode::Ok) {
                co_return code;
            }

            const auto &line = req_parser.state();
            exchange.method_ = line.method;
            if (line.request_start && line.method_end && line.method_end >= line.request_start) {
                std::size_t method_len = static_cast<size_t>(line.method_end - line.request_start + 1);
                exchange.method_view_ = std::string_view(reinterpret_cast<char *>(line.request_start), method_len);
            } else {
                exchange.method_view_ = {};
            }

            exchange.version_ = static_cast<HttpVersion>(line.http_version);
            if (line.http_protocol_start && line.request_end && line.request_end >= line.http_protocol_start) {
                std::size_t version_len = static_cast<size_t>(line.request_end - line.http_protocol_start);
                exchange.version_view_ =
                        std::string_view(reinterpret_cast<char *>(line.http_protocol_start), version_len);
            } else {
                exchange.version_view_ = {};
            }

            if (line.uri_start && line.uri_end && line.uri_end >= line.uri_start) {
                std::size_t uri_len = static_cast<std::size_t>(line.uri_end - line.uri_start);
                std::string_view raw_uri(reinterpret_cast<char *>(line.uri_start), uri_len);
                common::IoErr uri_err = http_process_uri(raw_uri, line.uri_parse, exchange.uri_, &exchange.pool());
                if (uri_err != common::IoErr::None) {
                    if (uri_err == common::IoErr::NoMem) {
                        co_return std::unexpected(uri_err);
                    }
                    co_return ParseCode::InvalidRequest;
                }
            }
            // method/version/uri views now point into the current storage.
            header_buffer.note_view();
            break;
        }
    }

    {
        HeaderLineParser hdr_parser;
        for (;;) {
            ParseCode code = hdr_parser.execute(&header_buffer.buf());
            if (code == ParseCode::Again) {
                if (header_buffer.buf().writable() == 0) {
                    auto pin_result = header_buffer.pin_viewed_storage(header_bufs);
                    if (!pin_result) {
                        co_return std::unexpected(pin_result.error());
                    }
                    if (!header_buffer.can_grow()) {
                        co_return ParseCode::HeaderTooLarge;
                    }
                    // A line may end exactly at the buffer boundary: nothing is
                    // in flight then, so plain grow() applies (no line to restage).
                    common::IoResult<void> grow_result =
                            hdr_parser.started() ? header_buffer.grow_and_replace(hdr_parser) : header_buffer.grow();
                    if (!grow_result) {
                        if (grow_result.error() == common::IoErr::MessageTooLarge) {
                            co_return ParseCode::HeaderTooLarge;
                        }
                        co_return std::unexpected(grow_result.error());
                    }
                }
                std::size_t copied = drain_inbound(header_buffer.buf());
                if (copied == 0) {
                    auto result = co_await transport_->readv(header_buffer.buf().writable(), inbound_bufs_,
                                                             options_.header_timeout);
                    if (!result) {
                        co_return std::unexpected(result.error());
                    }
                    if (*result == 0) {
                        co_return std::unexpected(common::IoErr::ConnReset);
                    }
                    drain_inbound(header_buffer.buf());
                }
                continue;
            }
            if (code == ParseCode::Ok) {
                const auto &line = hdr_parser.state();
                if (!line.header_name_start || !line.header_name_end || line.header_name_end < line.header_name_start) {
                    co_return ParseCode::InvalidHeader;
                }
                std::size_t name_len = static_cast<std::size_t>(line.header_name_end - line.header_name_start);
                std::string_view name(reinterpret_cast<char *>(line.header_name_start), name_len);
                std::string_view value;
                if (line.header_start && line.header_end && line.header_end >= line.header_start) {
                    std::size_t value_len = static_cast<std::size_t>(line.header_end - line.header_start);
                    value = std::string_view(reinterpret_cast<char *>(line.header_start), value_len);
                }
                char *lowercase = static_cast<char *>(exchange.pool_.alloc(name_len));
                if (lowercase == nullptr) {
                    co_return std::unexpected(common::IoErr::NoMem);
                }
                if (line.lowcase_index == name_len) {
                    ::memcpy(lowercase, line.lowcase_header, name_len);
                } else {
                    to_lowercase(name, lowercase);
                }

                uint32_t hash = line.header_hash;
                HttpHeaders::HeaderField *field = exchange.request_headers_.add_view(name, value, lowercase, hash);
                if (!field) {
                    co_return std::unexpected(common::IoErr::NoMem);
                }
                exchange.cache_request_header_field(*field);
                header_buffer.note_view();
                if (const auto *handler = header_handler_map().get(std::string_view(lowercase, name_len), hash)) {
                    if (!(*handler)(exchange, *field)) {
                        co_return ParseCode::InvalidHeader;
                    }
                }
                continue;
            }
            if (code == ParseCode::HeaderDone) {
                auto pin_result = header_buffer.pin_viewed_storage(header_bufs);
                if (!pin_result) {
                    co_return std::unexpected(pin_result.error());
                }
                if (header_buffer.buf().readable() > 0) {
                    auto trailing_result = header_buffer.retain_suffix();
                    if (!trailing_result) {
                        co_return std::unexpected(trailing_result.error());
                    }
                    mem::IoBuf trailing = std::move(*trailing_result);
                    if (!inbound_bufs_.prepend(std::move(trailing))) {
                        co_return std::unexpected(common::IoErr::NoMem);
                    }
                }
                co_return ParseCode::Ok;
            }
            if (code != ParseCode::Again) {
                co_return code;
            }
        }
    }
}

fiber::async::Task<void> Http1Connection::run() {
    struct FinishGuard {
        Http1Connection *conn = nullptr;
        ~FinishGuard() {
            if (conn) {
                conn->finish();
            }
        }
    } finish_guard{this};

    if (!transport_ || !transport_->valid()) {
        co_return;
    }


    for (;;) {
        if (stopping()) {
            break;
        }

        std::chrono::steady_clock::time_point idle_deadline = loop_.now();
        if (inbound_bufs_.readable_bytes() == 0) {
            // Between requests: request_drain() may close the transport from
            // under this wait, which is exactly how an idle keep-alive
            // connection is woken during shutdown.
            idle_ = true;
            idle_deadline = idle_deadline + options_.keep_alive_timeout;
            auto wait_result = co_await transport_->wait_readable(options_.keep_alive_timeout);
            idle_ = false;
            if (!wait_result) {
                break;
            }
        }

        mem::IoBufChain header_bufs;
        HttpExchange exchange(transport_->remote_addr());
        auto parse_result = co_await parse_request(exchange, header_bufs, idle_deadline);
        if (!parse_result) {
            break;
        }
        if (*parse_result != ParseCode::Ok) {
            co_await send_parse_error_response(transport_.get(), *parse_result, options_.write_timeout);
            break;
        }

        HttpConnectionInfo conn_info{};
        conn_info.local_addr = transport_->local_addr();
        conn_info.remote_addr = transport_->remote_addr();
        conn_info.connection_id = connection_id_;
        conn_info.transport = transport_->is_tls() ? HttpTransportKind::Tls : HttpTransportKind::Tcp;
        if (auto tls = transport_->tls_info(); tls.has_value()) {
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
        if (!exchange.init_connection_info(conn_info, ++request_count_, 0)) {
            break;
        }

        {
            Http1ExchangeIo io(*this, exchange);
            exchange.set_io(&io);

            co_await (*handler_)(exchange);

            if (io.raw_stream_active()) {
                exchange.set_io(nullptr);
                break;
            }

            if (!io.response_complete() || !io.should_keep_alive(exchange)) {
                exchange.set_io(nullptr);
                break;
            }

            if (!io.request_body_complete()) {
                if (options_.drain_unread_body) {
                    // Draining the unread remainder is bounded by header_timeout: a client that
                    // never finishes sending must not pin the connection indefinitely (nginx
                    // bounds this with lingering_timeout).
                    auto discard_result = co_await exchange.discard_body(options_.header_timeout);
                    if (!discard_result) {
                        exchange.set_io(nullptr);
                        break;
                    }
                } else {
                    exchange.set_io(nullptr);
                    break;
                }
            }

            if (stopping()) {
                exchange.set_io(nullptr);
                break;
            }

            exchange.set_io(nullptr);
        }
    }

    if (transport_) {
        auto shutdown_result = co_await transport_->shutdown(options_.write_timeout);
        (void) shutdown_result;
    }
    co_return;
}

void Http1Connection::shutdown() noexcept {
    FIBER_ASSERT(loop_.in_loop());
    finish();
}

void Http1Connection::request_drain() noexcept {
    FIBER_ASSERT(loop_.in_loop());
    if (draining_) {
        return;
    }
    draining_ = true;
    if (idle_) {
        // Nothing in flight to protect: closing the transport wakes the
        // pending keep-alive read and run() unwinds.
        finish();
    }
    // Otherwise run() sees stopping() once the current exchange completes.
}

bool Http1Connection::stopping() const noexcept { return draining_; }

void Http1Connection::finish() noexcept {
    if (finished_) {
        return;
    }
    finished_ = true;
    if (transport_) {
        transport_->close();
    }
}

} // namespace fiber::http
