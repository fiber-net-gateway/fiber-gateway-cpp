#ifndef FIBER_HTTP_SERVER_HTTP3_REQUEST_H
#define FIBER_HTTP_SERVER_HTTP3_REQUEST_H

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>

#include <fiber/async/Spawn.h>
#include <fiber/async/Task.h>
#include <fiber/common/NonCopyable.h>
#include <fiber/common/NonMovable.h>
#include <fiber/http/Http3Codec.h>
#include <fiber/http/Http3Protocol.h>
#include <fiber/http/Http3ServerOptions.h>
#include <fiber/http/HttpExchange.h>
#include <fiber/http/HttpExchangeIo.h>
#include <fiber/quic/QuicConnection.h>

namespace fiber::event {
class EventLoop;
}

namespace fiber::http {

class Http3ServerConnection;

class ServerHttp3Request final : public HttpExchangeIo, public common::NonCopyable, public common::NonMovable {
public:
    [[nodiscard]] static ServerHttp3Request *create(std::uint64_t stream_id, Http3ServerConnection &conn,
                                                    const Http3ServerOptions &http_options,
                                                    const HttpHandler &handler) noexcept;
    [[nodiscard]] static ServerHttp3Request *create(std::uint64_t stream_id, Http3ServerConnection &conn,
                                                    const Http3ServerOptions &http_options,
                                                    std::shared_ptr<const HttpHandler> handler) noexcept;

    [[nodiscard]] static ServerHttp3Request *from_stream(quic::QuicStream &stream) noexcept;
    [[nodiscard]] static const ServerHttp3Request *from_stream(const quic::QuicStream &stream) noexcept;

    ~ServerHttp3Request() override;

    [[nodiscard]] quic::QuicStream &stream() noexcept { return stream_; }
    [[nodiscard]] const quic::QuicStream &stream() const noexcept { return stream_; }
    [[nodiscard]] HttpExchange &exchange() noexcept { return exchange_; }
    [[nodiscard]] const HttpExchange &exchange() const noexcept { return exchange_; }
    [[nodiscard]] std::size_t buffered_inbound_bytes() const noexcept { return inbound_buf_.readable_bytes(); }
    [[nodiscard]] bool has_handler_owner() const noexcept { return handler_owner_ != nullptr; }

    void start_read_loop(event::EventLoop &loop, Http3ServerConnection &conn) noexcept;

    [[nodiscard]] bool response_channel_closed() const noexcept override { return stream_.send_aborted(); }
    common::IoErr set_response_channel_closed_callback(ResponseChannelClosedCallback callback,
                                                       void *ctx) noexcept override;
    common::IoErr clear_response_channel_closed_callback(ResponseChannelClosedCallback callback,
                                                         void *ctx) noexcept override;

    fiber::async::Task<common::IoResult<mem::IoBufChain>>
    read_body(HttpExchange &exchange, std::size_t max_bytes, std::chrono::milliseconds timeout) noexcept override;
    fiber::async::Task<common::IoResult<void>> send_header(HttpExchange &exchange,
                                                           const OutgoingHeaderBlockView &header,
                                                           std::chrono::milliseconds timeout) override;
    fiber::async::Task<common::IoResult<std::size_t>> write_all(HttpExchange &exchange, mem::IoBufChain chunk,
                                                                std::chrono::milliseconds timeout) noexcept override;
    fiber::async::Task<common::IoResult<std::size_t>> write_all(HttpExchange &exchange, const std::uint8_t *buf,
                                                                std::size_t len, bool end,
                                                                std::chrono::milliseconds timeout) noexcept override;
    fiber::async::Task<common::IoResult<std::size_t>> write(HttpExchange &exchange, mem::IoBufChain &chunk,
                                                            std::chrono::milliseconds timeout) noexcept override;
    fiber::async::Task<common::IoResult<std::size_t>> write(HttpExchange &exchange, const std::uint8_t *buf,
                                                            std::size_t len, bool end,
                                                            std::chrono::milliseconds timeout) noexcept override;
    common::IoResult<void> abort(HttpExchange &exchange, common::IoErr reason) noexcept override;

private:
    enum class HeaderBlockTarget : std::uint8_t;
    enum class BodyRecvState : std::uint8_t;
    class HeaderBlockParser;

    ServerHttp3Request(std::uint64_t stream_id, Http3ServerConnection &conn, const Http3ServerOptions &http_options,
                       const HttpHandler &handler, std::shared_ptr<const HttpHandler> handler_owner = {}) noexcept;

    static void on_stream_detached(void *owner, quic::QuicStream &stream) noexcept;
    void maybe_destroy() noexcept;

    async::DetachedTask run_read_loop() noexcept;
    void finish_read_loop() noexcept;
    void release_after_read_loop() noexcept;
    async::Task<common::IoResult<void>> parse_request_header() noexcept;
    async::Task<common::IoResult<void>> parse_header_block(HeaderBlockTarget target, std::uint64_t payload_length,
                                                           std::chrono::steady_clock::time_point deadline) noexcept;
    async::Task<common::IoResult<void>> skip_frame_payload(std::uint64_t payload_length,
                                                           std::chrono::steady_clock::time_point deadline) noexcept;
    async::Task<common::IoResult<void>> read_more_input(std::chrono::milliseconds timeout) noexcept;
    [[nodiscard]] Http3ParseStatus parse_frame_header_once() noexcept;
    [[nodiscard]] common::IoErr begin_body_frame(const Http3FrameHeader &header) noexcept;
    [[nodiscard]] common::IoErr fail_request(Http3ErrorCode error,
                                             common::IoErr reason = common::IoErr::Invalid) noexcept;
    [[nodiscard]] common::IoResult<mem::IoBufChain>
    fail_read_body(Http3ErrorCode error, common::IoErr reason = common::IoErr::Invalid) noexcept;
    [[nodiscard]] common::IoResult<void> take_body_payload(mem::IoBufChain &out, std::size_t bytes) noexcept;
    async::Task<common::IoResult<void>>
    write_data_frame_header(std::size_t payload_len, std::chrono::steady_clock::time_point deadline) noexcept;

    // Set when the read loop starts; the request's stream lease keeps the
    // connection alive for as long as the loop runs.
    Http3ServerConnection *conn_ = nullptr;
    quic::QuicConnection::Lease quic_lease_{};
    quic::QuicStream stream_;
    mem::IoBufChain inbound_buf_;
    HttpExchange exchange_;
    const HttpHandler *handler_ = nullptr;
    std::shared_ptr<const HttpHandler> handler_owner_{};
    std::size_t max_header_field_size_ = 0;
    std::size_t max_header_list_size_ = 0;
    std::uint32_t max_qpack_string_size_ = 0;
    std::chrono::milliseconds header_timeout_{};
    Http3FrameHeaderParser frame_parser_;
    Http3FrameHeader current_frame_{};
    std::uint64_t frame_payload_remaining_ = 0;
    std::size_t request_body_received_ = 0;
    Http3ErrorCode request_parse_error_ = Http3ErrorCode::GeneralProtocolError;
    BodyRecvState body_recv_state_{};
    HttpBodySpec response_body_spec_{HttpBodySpec::Auto()};
    std::size_t response_content_length_ = 0;
    std::size_t response_body_sent_ = 0;
    std::size_t response_data_frame_remaining_ = 0;
    bool read_loop_started_ = false;
    bool read_loop_done_ = false;
    bool stream_detached_ = false;
    bool request_head_received_ = false;
    bool handler_started_ = false;
    bool handler_done_ = false;
    bool frame_header_in_progress_ = false;
    bool response_headers_sent_ = false;
    bool response_finished_ = false;
    bool response_data_frame_active_ = false;
    bool response_data_frame_end_ = false;
    bool extended_connect_enabled_ = false;
};

} // namespace fiber::http

#endif // FIBER_HTTP_SERVER_HTTP3_REQUEST_H
