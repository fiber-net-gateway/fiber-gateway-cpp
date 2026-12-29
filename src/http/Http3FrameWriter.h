#ifndef FIBER_HTTP_HTTP3_FRAME_WRITER_H
#define FIBER_HTTP_HTTP3_FRAME_WRITER_H

#include <cstddef>
#include <cstdint>

#include <fiber/common/IoError.h>
#include <fiber/common/mem/IoBuf.h>
#include <fiber/common/mem/IoBufChain.h>

namespace fiber::quic {
class QuicStream;
}

namespace fiber::http {

class Http3QpackEncoderIoBufWriter;

inline constexpr std::size_t kHttp3FrameHeaderReserve = 16;
inline constexpr std::size_t kHttp3SmallInlineDataFrameBytes = 512;
inline constexpr std::uint64_t kMaxHttp3FramePayloadLength = (1ULL << 62U) - 1U;

#if defined(FIBER_ENABLE_QLOG) && FIBER_ENABLE_QLOG
[[nodiscard]] common::IoResult<void> http3_finish_headers_frame(Http3QpackEncoderIoBufWriter &writer,
                                                                mem::IoBufChain &frame, bool end_stream,
                                                                std::size_t *payload_len_out = nullptr) noexcept;
#else
[[nodiscard]] common::IoResult<void> http3_finish_headers_frame(Http3QpackEncoderIoBufWriter &writer,
                                                                mem::IoBufChain &frame, bool end_stream) noexcept;
#endif

[[nodiscard]] common::IoResult<std::size_t> http3_data_frame_header_len(std::size_t payload_len) noexcept;

[[nodiscard]] common::IoResult<std::size_t> http3_encode_data_frame_header(std::size_t payload_len, std::uint8_t *dst,
                                                                           std::size_t capacity) noexcept;

[[nodiscard]] common::IoResult<mem::IoBuf> http3_build_data_frame_header(std::size_t payload_len) noexcept;

[[nodiscard]] common::IoResult<mem::IoBuf> http3_build_data_frame(const std::uint8_t *buf, std::size_t copy_len,
                                                                  std::size_t declared_payload_len) noexcept;

[[nodiscard]] common::IoResult<mem::IoBuf> http3_build_data_frame(const std::uint8_t *buf, std::size_t len) noexcept;

#if defined(__clang__) || defined(__GNUC__)
[[gnu::noinline]]
#endif
[[nodiscard]] common::IoResult<bool>
http3_try_write_small_data_frame(quic::QuicStream &stream, const std::uint8_t *buf, std::size_t len,
                                 bool end_stream) noexcept;

[[nodiscard]] common::IoResult<void> http3_prepare_data_frame(mem::IoBufChain &chunk) noexcept;

} // namespace fiber::http

#endif // FIBER_HTTP_HTTP3_FRAME_WRITER_H
