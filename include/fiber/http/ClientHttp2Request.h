#ifndef FIBER_HTTP_CLIENT_HTTP2_REQUEST_H
#define FIBER_HTTP_CLIENT_HTTP2_REQUEST_H

#include <chrono>
#include <cstdint>

#include "../async/Task.h"
#include "../common/IoError.h"
#include "../common/NonCopyable.h"
#include "../common/NonMovable.h"
#include "../common/mem/BufPool.h"
#include "../common/mem/IoBufChain.h"
#include "ClientHttp2Types.h"
#include "Http2HpackDecoder.h"
#include "Http2Stream.h"
#include "detail/Http2BodyRecvState.h"
#include "detail/Http2HeaderBlockQueue.h"
#include "detail/Http2SendAwaiter.h"

namespace fiber::http {

class Http2Connection;
class HttpHeaders;

namespace detail {

struct Http2DataSendAllOp;
struct Http2DataSendSomeOp;

} // namespace detail

class ClientHttp2Request : public common::NonCopyable, public common::NonMovable {
public:
    ~ClientHttp2Request() = default;

    [[nodiscard]] static ClientHttp2Request *create(Http2Connection &conn, mem::BufPool &pool) noexcept;

    fiber::async::Task<common::IoResult<void>> send_request_header(const Http2RequestHead &head, bool end_stream,
                                                                   std::chrono::milliseconds timeout) noexcept;
    fiber::async::Task<common::IoResult<std::size_t>> write_all(mem::IoBufChain chunk,
                                                                std::chrono::milliseconds timeout) noexcept;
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
    [[nodiscard]] Http2ExtendedConnectSupport extended_connect_support() const noexcept;

private:
    enum class HeaderBlockReject : std::uint8_t {
        None = 0,
        ProtocolError,
        TooLarge,
    };

    using DecodeStatus = Http2HpackDecoder::DecodeStatus;

    struct SendRequestHeaderOp;
    struct SendRequestTrailerOp;
    using HeaderSendAwaiter = detail::Http2SendAwaiter<SendRequestHeaderOp>;
    using BodyWriteAllAwaiter = detail::Http2SendAwaiter<detail::Http2DataSendAllOp>;
    using BodyWriteSomeAwaiter = detail::Http2SendAwaiter<detail::Http2DataSendSomeOp>;
    using TrailerSendAwaiter = detail::Http2SendAwaiter<SendRequestTrailerOp>;

    explicit ClientHttp2Request(Http2Connection &conn, mem::BufPool &pool) noexcept;
    static const Http2Stream::Ops &stream_ops() noexcept;
    static const Http2HpackDecoder::Ops &decoder_ops() noexcept;
    static common::IoErr on_header_block_start(void *owner, Http2HpackDecoder::Sink &sink) noexcept;
    static common::IoErr on_header_block_complete(void *owner, bool end_stream) noexcept;
    static common::IoErr on_body(void *owner, mem::IoBuf &&buf, bool end_stream) noexcept;
    static DecodeStatus on_indexed_field(void *owner, Http2HpackDecoder::TableEntryView entry) noexcept;
    static DecodeStatus on_indexed_name(void *owner, Http2HpackDecoder::TableEntryView entry) noexcept;
    static DecodeStatus on_name_raw(void *owner, const std::uint8_t *data, std::size_t len) noexcept;
    static DecodeStatus on_name_huffman(void *owner, const std::uint8_t *data, std::size_t len) noexcept;
    static DecodeStatus on_value_raw(void *owner, const std::uint8_t *data, std::size_t len,
                                     Http2HpackDecoder::FieldView *out) noexcept;
    static DecodeStatus on_value_huffman(void *owner, const std::uint8_t *data, std::size_t len,
                                         Http2HpackDecoder::FieldView *out) noexcept;
    static void on_stream_abort(void *owner, common::IoErr reason) noexcept;
    static void destroy_owner(void *owner) noexcept;
    void record_request_write_error(common::IoErr error) noexcept;
    void on_stream_aborted(common::IoErr reason) noexcept;
    void reject_header_block(HeaderBlockReject reason) noexcept {
        if (header_block_reject_ == HeaderBlockReject::None) {
            header_block_reject_ = reason;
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
                                                    std::uint64_t &name_hash) noexcept;
    [[nodiscard]] DecodeStatus materialize_name_huffman(const std::uint8_t *data, std::size_t len,
                                                        std::size_t decoded_len, std::string_view &out,
                                                        std::uint64_t &name_hash) noexcept;
    [[nodiscard]] DecodeStatus materialize_value_raw(const std::uint8_t *data, std::size_t len,
                                                     std::string_view &out) noexcept;
    [[nodiscard]] DecodeStatus materialize_value_huffman(const std::uint8_t *data, std::size_t len,
                                                         std::size_t decoded_len, std::string_view &out) noexcept;
    [[nodiscard]] std::string_view copy_to_pool(std::string_view value) noexcept;

    Http2Connection *conn_ = nullptr;
    Http2Stream stream_;
    mem::BufPool *pool_ = nullptr;
    detail::Http2BodyRecvState response_body_recv_;
    detail::Http2HeaderBlockQueue response_header_recv_;
    common::IoErr abort_reason_ = common::IoErr::None;
    bool request_headers_sent_ = false;
    bool response_head_received_ = false;
    bool reading_trailers_ = false;
    bool current_block_has_status_ = false;
    bool saw_regular_header_in_block_ = false;
    detail::Http2HeaderBlockQueue::HeaderNode *current_header_node_ = nullptr;
    std::string_view pending_name_{};
    std::uint64_t pending_name_hash_ = 0;
    std::size_t pending_name_len_ = 0;
    std::size_t current_header_list_size_ = 0;
    bool pending_name_stable_ = false;
    bool pending_name_discarded_ = false;
    std::uint8_t pending_name_flags_ = 0;
    HeaderBlockReject header_block_reject_ = HeaderBlockReject::None;
};

} // namespace fiber::http

#endif // FIBER_HTTP_CLIENT_HTTP2_REQUEST_H
