#ifndef FIBER_HTTP_SERVER_HTTP2_REQUEST_H
#define FIBER_HTTP_SERVER_HTTP2_REQUEST_H

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string_view>

#include <fiber/async/Spawn.h>
#include <fiber/common/NonCopyable.h>
#include <fiber/common/NonMovable.h>
#include <fiber/http/HeaderMap.h>
#include <fiber/http/Http2Stream.h>
#include <fiber/http/HttpExchange.h>
#include <fiber/http/HttpExchangeIo.h>
#include <fiber/http/HttpHeaderHash.h>
#include <fiber/http/detail/Http2BodyRecvState.h>
#include <fiber/http/detail/Http2SendAwaiter.h>

namespace fiber::http {

class Http2Connection;

namespace detail {

struct Http2DataSendAllOp;
struct Http2DataSendSomeOp;

} // namespace detail

class ServerHttp2Request final : public HttpExchangeIo, public common::NonCopyable, public common::NonMovable {
public:
    [[nodiscard]] static Http2Stream::Lease create(std::uint32_t stream_id, Http2Connection &conn,
                                                   const HttpHandler &handler) noexcept;
    [[nodiscard]] static Http2Stream::Lease create(std::uint32_t stream_id, Http2Connection &conn,
                                                   std::shared_ptr<const HttpHandler> handler) noexcept;

    [[nodiscard]] Http2Stream &stream() noexcept { return stream_; }
    [[nodiscard]] const Http2Stream &stream() const noexcept { return stream_; }
    [[nodiscard]] HttpExchange &exchange() noexcept { return exchange_; }
    [[nodiscard]] const HttpExchange &exchange() const noexcept { return exchange_; }

    [[nodiscard]] bool response_channel_closed() const noexcept override { return response_channel_closed_; }
    common::IoErr set_response_channel_closed_callback(ResponseChannelClosedCallback callback,
                                                       void *ctx) noexcept override;
    common::IoErr clear_response_channel_closed_callback(ResponseChannelClosedCallback callback,
                                                         void *ctx) noexcept override;

    fiber::async::Task<common::IoResult<mem::IoBufChain>>
    read_body(HttpExchange &exchange, std::size_t max_bytes, std::chrono::milliseconds timeout) noexcept override;
    fiber::async::Task<common::IoResult<void>> send_header(HttpExchange &exchange,
                                                           const OutgoingHeaderBlockView &header,
                                                           std::chrono::milliseconds timeout) override;
    fiber::async::Task<common::IoResult<size_t>> write_all(HttpExchange &exchange, mem::IoBufChain chunk,
                                                           std::chrono::milliseconds timeout) noexcept override;
    fiber::async::Task<common::IoResult<size_t>> write_all(HttpExchange &exchange, const std::uint8_t *buf,
                                                           std::size_t len, bool end,
                                                           std::chrono::milliseconds timeout) noexcept override;
    fiber::async::Task<common::IoResult<size_t>> write(HttpExchange &exchange, mem::IoBufChain &chunk,
                                                       std::chrono::milliseconds timeout) noexcept override;
    fiber::async::Task<common::IoResult<size_t>> write(HttpExchange &exchange, const std::uint8_t *buf, std::size_t len,
                                                       bool end, std::chrono::milliseconds timeout) noexcept override;
    common::IoResult<void> abort(HttpExchange &exchange, common::IoErr reason) noexcept override;

private:
    enum class HeaderBlockReject : std::uint8_t {
        None = 0,
        ProtocolError,
        TooLarge,
    };

    using DecodeStatus = Http2HpackDecoder::DecodeStatus;

    enum PseudoHeaderSeen : std::uint8_t {
        MethodSeen = 1U << 0U,
        PathSeen = 1U << 1U,
        SchemeSeen = 1U << 2U,
        AuthoritySeen = 1U << 3U,
        ProtocolSeen = 1U << 4U,
    };

    using PseudoHeaderHandler = common::IoErr (*)(ServerHttp2Request &, std::string_view value,
                                                  bool value_stable) noexcept;

    struct PseudoHeaderRule {
        std::uint8_t seen_bit = 0;
        PseudoHeaderHandler handler = nullptr;
    };

    struct SendResponseHeaderOp;
    using HeaderSendAwaiter = detail::Http2SendAwaiter<SendResponseHeaderOp>;
    using BodyWriteAllAwaiter = detail::Http2SendAwaiter<detail::Http2DataSendAllOp>;
    using BodyWriteSomeAwaiter = detail::Http2SendAwaiter<detail::Http2DataSendSomeOp>;

    static const Http2Stream::Ops &stream_ops() noexcept;
    static const Http2HpackDecoder::Ops &decoder_ops() noexcept;
    static const HeaderMap<PseudoHeaderRule> &pseudo_header_map() noexcept;
    ServerHttp2Request(std::uint32_t stream_id, Http2Connection &conn, const HttpHandler &handler,
                       std::shared_ptr<const HttpHandler> handler_owner = {}) noexcept;
    static common::IoErr on_header_block_start(void *owner, Http2HpackDecoder::Sink &sink) noexcept;
    static common::IoErr on_header_block_complete(void *owner, bool end_stream) noexcept;
    static common::IoErr on_body(void *owner, mem::IoBuf &&buf, bool end_stream) noexcept;
    static void on_stream_abort(void *owner, common::IoErr reason) noexcept;
    static void destroy_owner(void *owner) noexcept;
    static fiber::async::DetachedTask run_handler_task(ServerHttp2Request *request, Http2Stream::Lease lease) noexcept;
    static DecodeStatus on_indexed_field(void *owner, Http2HpackDecoder::TableEntryView entry) noexcept;
    static DecodeStatus on_indexed_name(void *owner, Http2HpackDecoder::TableEntryView entry) noexcept;
    static DecodeStatus on_name_raw(void *owner, const std::uint8_t *data, std::size_t len) noexcept;
    static DecodeStatus on_name_huffman(void *owner, const std::uint8_t *data, std::size_t len) noexcept;
    static DecodeStatus on_value_raw(void *owner, const std::uint8_t *data, std::size_t len,
                                     Http2HpackDecoder::FieldView *out) noexcept;
    static DecodeStatus on_value_huffman(void *owner, const std::uint8_t *data, std::size_t len,
                                         Http2HpackDecoder::FieldView *out) noexcept;
    static common::IoErr handle_method(ServerHttp2Request &request, std::string_view value, bool value_stable) noexcept;
    static common::IoErr handle_path(ServerHttp2Request &request, std::string_view value, bool value_stable) noexcept;
    static common::IoErr handle_scheme(ServerHttp2Request &request, std::string_view value, bool value_stable) noexcept;
    static common::IoErr handle_authority(ServerHttp2Request &request, std::string_view value,
                                          bool value_stable) noexcept;
    static common::IoErr handle_protocol(ServerHttp2Request &request, std::string_view value,
                                         bool value_stable) noexcept;
    void reject_header_block(HeaderBlockReject reason) noexcept {
        if (header_block_reject_ == HeaderBlockReject::None) {
            header_block_reject_ = reason;
        }
    }
    [[nodiscard]] DecodeStatus account_field(std::size_t name_len, std::size_t value_len) noexcept;
    [[nodiscard]] DecodeStatus handle_literal_name(const std::uint8_t *data, std::size_t len, bool huffman) noexcept;
    [[nodiscard]] DecodeStatus handle_literal_value(const std::uint8_t *data, std::size_t len, bool huffman,
                                                    Http2HpackDecoder::FieldView *out) noexcept;
    [[nodiscard]] DecodeStatus materialize_name_raw(const std::uint8_t *data, std::size_t len, std::string_view &out,
                                                    std::uint64_t &name_hash) noexcept;
    [[nodiscard]] DecodeStatus materialize_name_huffman(const std::uint8_t *data, std::size_t len,
                                                        std::size_t decoded_len, std::string_view &out,
                                                        std::uint64_t &name_hash) noexcept;
    [[nodiscard]] DecodeStatus materialize_value_raw(const std::uint8_t *data, std::size_t len,
                                                     std::string_view &out) noexcept;
    [[nodiscard]] DecodeStatus materialize_value_huffman(const std::uint8_t *data, std::size_t len,
                                                         std::size_t decoded_len, std::string_view &out) noexcept;
    [[nodiscard]] common::IoErr commit_field(std::string_view name, std::uint64_t name_hash, std::string_view value,
                                             bool name_stable, bool value_stable, bool regular_field_valid) noexcept;
    [[nodiscard]] common::IoErr finalize_pseudo_headers() noexcept;
    [[nodiscard]] common::IoErr apply_regular_header_policy(std::string_view name, std::uint64_t name_hash,
                                                            std::string_view value) noexcept;
    [[nodiscard]] common::IoErr commit_regular_header(std::string_view name, std::uint64_t name_hash,
                                                      std::string_view value, bool name_stable, bool value_stable,
                                                      bool regular_field_valid) noexcept;
    [[nodiscard]] std::string_view copy_to_pool(const std::uint8_t *data, std::size_t len) noexcept;
    [[nodiscard]] std::string_view copy_to_pool(std::string_view value) noexcept;
    void on_stream_aborted(common::IoErr reason) noexcept;
    void mark_response_channel_closed() noexcept;

    [[maybe_unused]] Http2Connection *conn_ = nullptr;
    const HttpHandler *handler_ = nullptr;
    std::shared_ptr<const HttpHandler> handler_owner_{};
    Http2Stream stream_;
    HttpExchange exchange_;
    detail::Http2BodyRecvState request_body_recv_;
    common::IoErr abort_reason_ = common::IoErr::None;
    ResponseChannelClosedCallback response_channel_closed_callback_ = nullptr;
    void *response_channel_closed_callback_ctx_ = nullptr;
    bool reading_trailers_ = false;
    bool saw_regular_header_in_block_ = false;
    bool request_head_received_ = false;
    bool handler_started_ = false;
    bool handler_done_ = false;
    bool discard_request_body_ = false;
    bool response_channel_closed_ = false;
    std::uint8_t pseudo_seen_ = 0;
    bool path_is_asterisk_ = false;
    bool response_raw_ = false;
    ResponseConnectionMode response_connection_mode_ = ResponseConnectionMode::Auto;
    std::string_view authority_;
    std::string_view pending_name_;
    std::uint64_t pending_name_hash_ = 0;
    std::size_t pending_name_len_ = 0;
    std::size_t current_header_list_size_ = 0;
    std::size_t request_body_received_ = 0;
    bool pending_name_stable_ = false;
    bool pending_name_discarded_ = false;
    std::uint8_t pending_name_flags_ = 0;
    HeaderBlockReject header_block_reject_ = HeaderBlockReject::None;
};

} // namespace fiber::http

#endif // FIBER_HTTP_SERVER_HTTP2_REQUEST_H
