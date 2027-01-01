#ifndef FIBER_HTTP_HTTP2_HEADERS_FRAME_ENCODER_H
#define FIBER_HTTP_HTTP2_HEADERS_FRAME_ENCODER_H

#include <cstddef>
#include <cstdint>
#include <string_view>

#include <fiber/common/IoError.h>
#include <fiber/common/NonCopyable.h>
#include <fiber/common/NonMovable.h>
#include <fiber/http/Http2HpackEncoder.h>
#include <fiber/http/HttpCommon.h>

namespace fiber::http {

class Http2OutboundEncodeTarget;

class Http2HeadersFrameEncoder : public common::NonCopyable, public common::NonMovable {
public:
    struct Options {
        std::uint32_t stream_id = 0;
        std::uint32_t max_frame_size = 16384;
        std::uint16_t first_frame_payload_cap = 1024;
        bool end_stream = false;
        std::uint8_t pad_length = 0;
        bool has_priority = false;
        bool exclusive = false;
        std::uint32_t stream_dependency = 0;
        std::uint8_t weight = 16;
        Http2HpackEncoder::Options hpack{};
    };

    explicit Http2HeadersFrameEncoder(Options options) noexcept;
    ~Http2HeadersFrameEncoder();

    [[nodiscard]] common::IoErr begin(Http2OutboundEncodeTarget &target) noexcept;
    [[nodiscard]] common::IoErr encode_status(int status_code) noexcept;
    [[nodiscard]] common::IoErr encode_method(HttpMethod method) noexcept;
    [[nodiscard]] common::IoErr encode_scheme(std::string_view scheme) noexcept;
    [[nodiscard]] common::IoErr encode_authority(std::string_view authority) noexcept;
    [[nodiscard]] common::IoErr encode_path(std::string_view path) noexcept;
    [[nodiscard]] common::IoErr encode_protocol(std::string_view protocol) noexcept;
    [[nodiscard]] common::IoErr encode_field(std::string_view name, std::uint64_t name_hash,
                                             std::string_view value) noexcept;
    [[nodiscard]] common::IoErr finish() noexcept;
    // Leaves what was already appended to the target in place: the caller
    // rolls the target back.
    void abort() noexcept;

private:
    enum class State : std::uint8_t {
        Idle,
        Active,
        Finished,
    };

    struct FrameOptions {
        std::uint32_t stream_id = 0;
        std::uint32_t max_frame_size = 16384;
        std::uint32_t stream_dependency = 0;
        std::uint16_t first_frame_payload_cap = 1024;
        std::uint8_t pad_length = 0;
        std::uint8_t weight = 16;
        bool end_stream = false;
        bool has_priority = false;
        bool exclusive = false;
    };

    static const Http2HpackEncoder::OutputOps kOutputOps;

    [[nodiscard]] common::IoErr open_frame(bool first_frame) noexcept;
    [[nodiscard]] common::IoErr seal_current_frame(bool end_headers) noexcept;
    [[nodiscard]] common::IoErr validate_options() const noexcept;
    [[nodiscard]] std::size_t current_frame_hpack_remaining() const noexcept;
    [[nodiscard]] std::size_t fresh_buf_payload_cap() const noexcept;
    [[nodiscard]] std::uint32_t first_frame_buf_payload_cap() const noexcept;
    [[nodiscard]] std::uint32_t next_buf_payload_cap() const noexcept;
    void reset_state() noexcept;
    void commit_to_output(std::size_t bytes) noexcept;

    static common::IoErr acquire_output(void *ctx, std::size_t min_bytes, std::uint8_t *&dst,
                                        std::size_t &len) noexcept;
    static void commit_output(void *ctx, std::size_t written) noexcept;

    Http2HpackEncoder encoder_;
    FrameOptions options_{};

    Http2OutboundEncodeTarget *target_ = nullptr;
    // Reserved in the target by open_frame() and written by
    // seal_current_frame() once the payload length is known.
    std::uint8_t *current_frame_header_ = nullptr;
    std::uint32_t current_payload_written_ = 0;
    std::uint32_t current_suffix_len_ = 0;
    bool current_first_frame_ = false;
    State state_ = State::Idle;
};

} // namespace fiber::http

#endif // FIBER_HTTP_HTTP2_HEADERS_FRAME_ENCODER_H
