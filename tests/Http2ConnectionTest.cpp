#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <future>
#include <memory>
#include <new>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <fiber/async/Sleep.h>
#include <fiber/async/Spawn.h>
#include <fiber/async/Timeout.h>
#include <fiber/async/WaitGroup.h>
#include <fiber/common/IoError.h>
#include <fiber/event/EventLoopGroup.h>

#define private public
#include <fiber/http/Http2Connection.h>
#undef private

#include <fiber/http/ClientHttp2Exchange.h>
#include <fiber/http/Http2CloseGate.h>
#include <fiber/http/Http2HpackDecoder.h>
#include <fiber/http/Http2HpackStaticTable.h>
#include <fiber/http/Http2LocalStreamGate.h>
#include <fiber/http/Http2Stream.h>
#include <fiber/http/ServerRequestFactory.h>
#include <fiber/http/detail/Http2SendAwaiter.h>
#include "Http2TestSupport.h"
#include "HttpTransportStub.h"
#include "LoopTestSupport.h"
#include "http/Http2HeadersFrameEncoder.h"
#include "http/Huffman.h"

namespace {

using fiber::async::DetachedTask;

constexpr std::string_view kClientConnectionPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

class FakeHttpTransport final : public fiber::test::HttpTransportStub {
public:
    explicit FakeHttpTransport(std::vector<std::string> chunks, std::vector<size_t> write_steps = {},
                               bool block_reads = false, bool hold_eof = false) :
        chunks_(std::move(chunks)), write_steps_(std::move(write_steps)), reads_blocked_(block_reads),
        hold_eof_(hold_eof) {}

    fiber::async::Task<fiber::common::IoResult<void>> shutdown(std::chrono::milliseconds /*timeout*/) override {
        ++shutdown_count_;
        co_return fiber::common::IoResult<void>{};
    }

    fiber::async::Task<fiber::common::IoResult<void>> wait_readable(std::chrono::milliseconds /*timeout*/) override {
        ++wait_readable_call_count_;
        while ((reads_blocked_ || (hold_eof_ && next_chunk_ >= chunks_.size())) && !closed_) {
            co_await fiber::async::sleep(std::chrono::milliseconds(1));
        }
        co_return fiber::common::IoResult<void>{};
    }

    [[nodiscard]] bool read_ready() const noexcept override {
        return !reads_blocked_ && (!hold_eof_ || next_chunk_ < chunks_.size());
    }

    fiber::common::IoResult<size_t> try_readv(size_t size, fiber::mem::IoBufChain &out) noexcept override {
        ++read_into_call_count_;
        if (closed_) {
            return std::unexpected(fiber::common::IoErr::ConnReset);
        }
        if (reads_blocked_ || (hold_eof_ && next_chunk_ >= chunks_.size())) {
            return std::unexpected(fiber::common::IoErr::WouldBlock);
        }
        if (next_chunk_ >= chunks_.size()) {
            return static_cast<size_t>(0);
        }
        const std::string &chunk = chunks_[next_chunk_++];
        const size_t take = std::min(size, chunk.size());
        fiber::mem::IoBuf node = fiber::mem::IoBuf::allocate(take);
        if (!node) {
            return std::unexpected(fiber::common::IoErr::NoMem);
        }
        std::memcpy(node.writable_data(), chunk.data(), take);
        node.commit(take);
        if (!out.append(std::move(node))) {
            return std::unexpected(fiber::common::IoErr::NoMem);
        }
        return take;
    }

    fiber::common::IoResult<size_t> try_writev(fiber::mem::IoBufChain &buf) noexcept override {
        if (closed_) {
            return std::unexpected(fiber::common::IoErr::ConnReset);
        }
        size_t take = next_write_size(buf.readable_bytes());
        if (write_limit_) {
            if (*write_limit_ == 0) {
                return std::unexpected(fiber::common::IoErr::WouldBlock);
            }
            take = std::min(take, *write_limit_);
            *write_limit_ -= take;
        }
        std::array<iovec, 16> iov{};
        const int count = buf.fill_write_iov(iov.data(), static_cast<int>(iov.size()));
        size_t remaining = take;
        for (int i = 0; i < count && remaining > 0; ++i) {
            const size_t chunk = std::min<std::size_t>(iov[i].iov_len, remaining);
            const char *ptr = static_cast<const char *>(iov[i].iov_base);
            written_.append(ptr, ptr + chunk);
            remaining -= chunk;
        }
        buf.consume_and_compact(take);
        ++write_call_count_;
        return take;
    }

    fiber::async::Task<fiber::common::IoResult<size_t>> writev(fiber::mem::IoBufChain &buf,
                                                               std::chrono::milliseconds /*unused*/) override {
        if (closed_) {
            co_return std::unexpected(fiber::common::IoErr::ConnReset);
        }

        size_t take = next_write_size(buf.readable_bytes());
        std::array<iovec, 16> iov{};
        int count = buf.fill_write_iov(iov.data(), static_cast<int>(iov.size()));
        size_t remaining = take;
        for (int i = 0; i < count && remaining > 0; ++i) {
            size_t chunk = std::min<std::size_t>(iov[i].iov_len, remaining);
            const char *ptr = static_cast<const char *>(iov[i].iov_base);
            written_.append(ptr, ptr + chunk);
            remaining -= chunk;
        }
        buf.consume_and_compact(take);
        ++write_call_count_;
        co_return take;
    }

    void close() override {
        closed_ = true;
        ++close_count_;
    }
    void release_reads() noexcept {
        reads_blocked_ = false;
        notify_read_ready();
    }
    void release_eof() noexcept {
        hold_eof_ = false;
        notify_read_ready();
    }
    void append_read_chunk(std::string chunk) {
        chunks_.push_back(std::move(chunk));
        notify_read_ready();
    }
    // Later writes take at most `bytes` in total, then report WouldBlock until
    // release_writes() lifts the cap and signals write readiness.
    void limit_writes(size_t bytes) noexcept { write_limit_ = bytes; }
    [[nodiscard]] bool write_ready() const noexcept override { return !write_limit_ || *write_limit_ > 0; }
    void release_writes() noexcept {
        write_limit_.reset();
        notify_write_ready();
    }

    [[nodiscard]] bool valid() const noexcept override { return !closed_; }
    [[nodiscard]] int fd() const noexcept override { return -1; }
    [[nodiscard]] std::string_view negotiated_alpn() const noexcept override { return "h2"; }
    [[nodiscard]] const fiber::net::SocketAddress &remote_addr() const noexcept override { return remote_addr_; }
    [[nodiscard]] fiber::event::EventLoop &loop() const noexcept override { return loop_ ? *loop_ : fallback_loop_; }
    [[nodiscard]] const std::string &written() const noexcept { return written_; }
    [[nodiscard]] std::size_t close_count() const noexcept { return close_count_; }
    [[nodiscard]] std::size_t shutdown_count() const noexcept { return shutdown_count_; }
    [[nodiscard]] std::size_t wait_readable_call_count() const noexcept { return wait_readable_call_count_; }
    [[nodiscard]] std::size_t read_into_call_count() const noexcept { return read_into_call_count_; }

private:
    size_t next_write_size(size_t available) noexcept {
        if (available == 0) {
            return 0;
        }
        if (write_call_count_ < write_steps_.size()) {
            return std::min(available, write_steps_[write_call_count_]);
        }
        return available;
    }

    std::vector<std::string> chunks_;
    std::vector<size_t> write_steps_;
    std::optional<size_t> write_limit_;
    size_t next_chunk_ = 0;
    size_t write_call_count_ = 0;
    bool closed_ = false;
    bool reads_blocked_ = false;
    bool hold_eof_ = false;
    std::size_t close_count_ = 0;
    std::size_t shutdown_count_ = 0;
    std::size_t wait_readable_call_count_ = 0;
    std::size_t read_into_call_count_ = 0;
    std::string written_;
    fiber::net::SocketAddress remote_addr_{};
    fiber::event::EventLoop *loop_ = fiber::event::EventLoop::current_or_null();
    mutable fiber::event::EventLoop fallback_loop_{};
};

class ScriptedReadTransport final : public fiber::test::HttpTransportStub {
public:
    enum class ReadActionKind : std::uint8_t {
        Chunk,
        TimedOut,
        Eof,
    };

    struct ReadAction {
        ReadActionKind kind = ReadActionKind::Eof;
        std::string data{};
    };

    explicit ScriptedReadTransport(std::vector<ReadAction> actions) : actions_(std::move(actions)) {}

    fiber::async::Task<fiber::common::IoResult<void>> shutdown(std::chrono::milliseconds /*timeout*/) override {
        ++shutdown_count_;
        co_return fiber::common::IoResult<void>{};
    }

    fiber::async::Task<fiber::common::IoResult<void>> wait_readable(std::chrono::milliseconds /*timeout*/) override {
        ++wait_readable_call_count_;
        if (closed_) {
            co_return std::unexpected(fiber::common::IoErr::Canceled);
        }
        if (next_action_ < actions_.size() && actions_[next_action_].kind == ReadActionKind::TimedOut) {
            ++next_action_;
            co_return std::unexpected(fiber::common::IoErr::TimedOut);
        }
        co_return fiber::common::IoResult<void>{};
    }

    // A TimedOut step leaves the peer silent until the connection writes —
    // its keepalive PING — which the peer answers with the next step.
    [[nodiscard]] bool read_ready() const noexcept override { return !read_blocked_ && next_action_ < actions_.size(); }

    fiber::common::IoResult<size_t> try_readv(size_t size, fiber::mem::IoBufChain &out) noexcept override {
        ++read_into_call_count_;
        if (closed_) {
            return std::unexpected(fiber::common::IoErr::ConnReset);
        }
        if (next_action_ >= actions_.size()) {
            return static_cast<size_t>(0);
        }

        ReadAction &action = actions_[next_action_++];
        switch (action.kind) {
            case ReadActionKind::Chunk: {
                const size_t take = std::min(size, action.data.size());
                fiber::mem::IoBuf node = fiber::mem::IoBuf::allocate(take);
                if (!node) {
                    return std::unexpected(fiber::common::IoErr::NoMem);
                }
                std::memcpy(node.writable_data(), action.data.data(), take);
                node.commit(take);
                if (!out.append(std::move(node))) {
                    return std::unexpected(fiber::common::IoErr::NoMem);
                }
                return take;
            }
            case ReadActionKind::TimedOut:
                read_blocked_ = true;
                return std::unexpected(fiber::common::IoErr::WouldBlock);
            case ReadActionKind::Eof:
                return static_cast<size_t>(0);
        }
        return std::unexpected(fiber::common::IoErr::Invalid);
    }

    fiber::common::IoResult<size_t> try_writev(fiber::mem::IoBufChain &buf) noexcept override {
        if (closed_) {
            return std::unexpected(fiber::common::IoErr::ConnReset);
        }
        std::array<iovec, 16> iov{};
        const int count = buf.fill_write_iov(iov.data(), static_cast<int>(iov.size()));
        size_t out = 0;
        for (int i = 0; i < count; ++i) {
            const char *ptr = static_cast<const char *>(iov[i].iov_base);
            written_.append(ptr, ptr + iov[i].iov_len);
            out += iov[i].iov_len;
        }
        buf.consume_and_compact(out);
        if (read_blocked_ && out > 0) {
            read_blocked_ = false;
            notify_read_ready();
        }
        return out;
    }

    fiber::async::Task<fiber::common::IoResult<size_t>> writev(fiber::mem::IoBufChain &buf,
                                                               std::chrono::milliseconds /*unused*/) override {
        if (closed_) {
            co_return std::unexpected(fiber::common::IoErr::ConnReset);
        }

        std::array<iovec, 16> iov{};
        const int count = buf.fill_write_iov(iov.data(), static_cast<int>(iov.size()));
        size_t total = 0;
        for (int i = 0; i < count; ++i) {
            const char *ptr = static_cast<const char *>(iov[i].iov_base);
            written_.append(ptr, ptr + iov[i].iov_len);
            total += iov[i].iov_len;
        }
        buf.consume_and_compact(total);
        co_return total;
    }

    void close() override {
        closed_ = true;
        ++close_count_;
    }

    [[nodiscard]] bool valid() const noexcept override { return !closed_; }
    [[nodiscard]] int fd() const noexcept override { return -1; }
    [[nodiscard]] std::string_view negotiated_alpn() const noexcept override { return "h2"; }
    [[nodiscard]] const fiber::net::SocketAddress &remote_addr() const noexcept override { return remote_addr_; }
    [[nodiscard]] fiber::event::EventLoop &loop() const noexcept override { return loop_ ? *loop_ : fallback_loop_; }
    [[nodiscard]] const std::string &written() const noexcept { return written_; }
    [[nodiscard]] std::size_t close_count() const noexcept { return close_count_; }
    [[nodiscard]] std::size_t wait_readable_call_count() const noexcept { return wait_readable_call_count_; }
    [[nodiscard]] std::size_t read_into_call_count() const noexcept { return read_into_call_count_; }

private:
    std::vector<ReadAction> actions_;
    size_t next_action_ = 0;
    bool read_blocked_ = false;
    bool closed_ = false;
    std::size_t close_count_ = 0;
    std::size_t shutdown_count_ = 0;
    std::size_t wait_readable_call_count_ = 0;
    std::size_t read_into_call_count_ = 0;
    std::string written_;
    fiber::net::SocketAddress remote_addr_{};
    fiber::event::EventLoop *loop_ = fiber::event::EventLoop::current_or_null();
    mutable fiber::event::EventLoop fallback_loop_{};
};

struct ObservedChunk {
    fiber::http::Http2Connection::FrameHeader header{};
    std::size_t offset = 0;
    std::size_t length = 0;
    fiber::mem::IoBuf payload{};
};

class RecordingHttp2Connection final : public TestHttp2Connection {
public:
    RecordingHttp2Connection(std::unique_ptr<fiber::http::HttpTransport> transport, Options options) :
        TestHttp2Connection(options, &test_http2_stream_factory(), TestHttp2StreamFactory::ops()) {
        observe_close_gate(close_gate_);
        set_frame_payload_hook(&RecordingHttp2Connection::record_payload, this);
        FIBER_ASSERT(start(std::move(transport)) == fiber::common::IoErr::None);
    }

    // Closure is reported through one callback; everyone joins this gate.
    [[nodiscard]] fiber::http::Http2CloseGate &close_gate() noexcept { return close_gate_; }

    const std::vector<ObservedChunk> &chunks() const noexcept { return chunks_; }
    fiber::async::Task<void> stop_and_join() noexcept {
        shutdown();
        (void) co_await close_gate_.join();
    }

    void set_payload_error(fiber::common::IoErr err) noexcept { payload_error_ = err; }

private:
    // Hooked in for unimplemented frame types: records each payload chunk
    // instead of letting the connection ignore it.
    static fiber::common::IoErr record_payload(void *ctx, const FrameHeader &fhr, const fiber::mem::IoBuf &buf,
                                               std::size_t offset, std::size_t length) noexcept {
        auto *self = static_cast<RecordingHttp2Connection *>(ctx);
        ObservedChunk chunk;
        chunk.header = fhr;
        chunk.offset = offset;
        chunk.length = length;
        if (length != 0) {
            chunk.payload = buf.retain_slice(0, length);
            if (!chunk.payload) {
                return fiber::common::IoErr::NoMem;
            }
        }
        self->chunks_.push_back(std::move(chunk));
        return self->payload_error_;
    }

    std::vector<ObservedChunk> chunks_;
    fiber::common::IoErr payload_error_ = fiber::common::IoErr::None;
    fiber::http::Http2CloseGate close_gate_{fiber::event::EventLoop::current(), *this};
};

struct RunOutcome {
    fiber::common::IoResult<void> result;
    std::vector<ObservedChunk> chunks;
    std::size_t wait_readable_call_count = 0;
    std::size_t read_into_call_count = 0;
};

struct SendOutcome {
    fiber::common::IoErr submit_error = fiber::common::IoErr::None;
    std::string written;
};

struct ServerHeaderRunOutcome {
    fiber::common::IoResult<void> result;
    fiber::common::IoResult<void> header_result{};
    std::string written;
};

struct ServerDelayedSendAfterCloseOutcome {
    fiber::common::IoResult<void> run_result;
    fiber::common::IoResult<void> delayed_send_result;
    bool delayed_send_completed = false;
};

struct ClientRequestHeaderRunOutcome {
    fiber::common::IoResult<void> result;
    std::string written;
    std::uint32_t stream_id = 0;
};

struct ClientAbortRunOutcome {
    fiber::common::IoResult<void> header_result;
    fiber::common::IoResult<void> abort_result;
    std::string written;
    std::uint32_t stream_id = 0;
    bool local_rst = false;
};

struct ClientExtendedConnectRunOutcome {
    fiber::common::IoResult<void> header_result;
    fiber::common::IoResult<void> run_result;
    fiber::http::Http2ExtendedConnectSupport support_before = fiber::http::Http2ExtendedConnectSupport::Unknown;
    fiber::http::Http2ExtendedConnectSupport support_after = fiber::http::Http2ExtendedConnectSupport::Unknown;
    std::string written;
    std::uint32_t stream_id = 0;
};

struct ClientRequestBodyRunOutcome {
    fiber::common::IoResult<void> header_result;
    fiber::common::IoResult<std::size_t> body_result;
    std::string written;
    std::uint32_t stream_id = 0;
    std::int32_t conn_send_window = 0;
};

struct ClientBodyCancelRunOutcome {
    fiber::common::IoResult<void> header_result;
    fiber::common::IoResult<std::size_t> canceled_body_result;
    fiber::common::IoResult<std::size_t> retried_body_result;
    std::int32_t conn_window_after_cancel = 0;
    std::int32_t stream_window_after_cancel = 0;
    std::string written;
};

struct ClientPartialBodyRunOutcome {
    fiber::common::IoResult<void> header_result;
    fiber::common::IoResult<std::size_t> first_body_result;
    fiber::common::IoResult<std::size_t> second_body_result;
    std::string written;
};

struct ClientConnWindowWaitRunOutcome {
    fiber::common::IoResult<void> header_result;
    fiber::common::IoResult<std::size_t> body_result;
    std::int32_t conn_send_window = 0;
    std::int32_t stream_send_window = 0;
    std::string written;
};

struct ClientRequestTrailerRunOutcome {
    fiber::common::IoResult<void> header_result;
    fiber::common::IoResult<std::size_t> body_result;
    fiber::common::IoResult<void> trailer_result;
    std::string written;
    std::uint32_t stream_id = 0;
};

struct ClientResponseBodyRunOutcome {
    fiber::common::IoResult<void> header_result;
    fiber::common::IoResult<void> run_result;
    fiber::common::IoResult<fiber::mem::IoBufChain> body_result;
    std::string written;
    std::uint32_t stream_id = 0;
};

struct ResponseHeadSnapshot {
    bool present = false;
    fiber::http::OutgoingHeaderKind kind = fiber::http::OutgoingHeaderKind::Final;
    int status_code = 0;
    bool end_stream = false;
    std::vector<std::pair<std::string, std::string>> headers;
};

struct ClientResponseHeaderRunOutcome {
    fiber::common::IoResult<void> header_result;
    fiber::common::IoResult<void> run_result;
    fiber::common::IoResult<const fiber::http::Http2ResponseHead *> informational_result;
    fiber::common::IoResult<const fiber::http::Http2ResponseHead *> final_result;
    fiber::common::IoResult<fiber::mem::IoBufChain> body_result;
    fiber::common::IoResult<const fiber::http::Http2ResponseHead *> trailer_result;
    fiber::common::IoResult<const fiber::http::Http2ResponseHead *> end_result;
    ResponseHeadSnapshot informational;
    ResponseHeadSnapshot final;
    ResponseHeadSnapshot trailer;
    std::string written;
    std::uint32_t stream_id = 0;
};

struct ClientResponseAbortRunOutcome {
    fiber::common::IoResult<void> header_result;
    fiber::common::IoResult<void> run_result;
    fiber::common::IoResult<const fiber::http::Http2ResponseHead *> read_header_result;
    fiber::common::IoResult<fiber::mem::IoBufChain> read_body_result;
    std::string written;
    std::uint32_t stream_id = 0;
};

struct ClientGoawayRunOutcome {
    fiber::common::IoResult<void> send_result;
    fiber::common::IoResult<void> run_result;
    fiber::http::Http2Connection::State state = fiber::http::Http2Connection::State::Init;
    std::string written;
};

DetachedTask run_http2_connection_capture_task(fiber::http::Http2CloseGate *close_gate,
                                               std::shared_ptr<fiber::common::IoResult<void>> result,
                                               std::shared_ptr<std::atomic_bool> done) {
    if (close_gate) {
        *result = co_await close_gate->join();
    }
    if (done) {
        done->store(true, std::memory_order_release);
    }
    co_return;
}

struct ControlRunOutcome {
    fiber::common::IoResult<void> result;
    std::string written;
    fiber::http::Http2Connection::State state = fiber::http::Http2Connection::State::Init;
    std::size_t transport_close_count = 0;
    std::int32_t conn_send_window = 0;
    std::uint32_t peer_max_frame_size = 0;
    std::uint32_t peer_max_concurrent_streams = 0;
    bool peer_enable_push = true;
    std::int32_t stream1_send_window = 0;
    std::int32_t stream3_send_window = 0;
    bool stream1_registered = false;
    bool stream1_remote_end_stream = false;
    bool stream1_remote_rst = false;
    bool peer_stream_remote_end_stream = false;
    bool peer_stream_registered = false;
    bool stream3_registered = false;
};

struct RetainedStreamOutcome {
    fiber::common::IoResult<void> result;
    bool stream_opened = false;
    bool stream_registered_after_run = false;
    bool lease_valid_after_run = false;
    bool attached_after_run = true;
    fiber::common::IoErr close_reason = fiber::common::IoErr::None;
};

struct KeepaliveRunOutcome {
    fiber::common::IoResult<void> result;
    std::string written;
    fiber::http::Http2Connection::State state = fiber::http::Http2Connection::State::Init;
    std::size_t transport_close_count = 0;
    std::size_t wait_readable_call_count = 0;
    std::size_t read_into_call_count = 0;
    bool read_buffer_released = false;
};

std::string iobuf_to_string(const fiber::mem::IoBuf &buf) {
    return {reinterpret_cast<const char *>(buf.readable_data()), buf.readable()};
}

ResponseHeadSnapshot snapshot_response_head(const fiber::http::Http2ResponseHead *head) {
    ResponseHeadSnapshot snapshot;
    if (!head) {
        return snapshot;
    }
    snapshot.present = true;
    snapshot.kind = head->kind;
    snapshot.status_code = head->status_code;
    snapshot.end_stream = head->end_stream;
    for (const auto &header: head->headers) {
        snapshot.headers.emplace_back(std::string(header.name_view()), std::string(header.value_view()));
    }
    return snapshot;
}

std::vector<std::uint8_t> chain_to_bytes(fiber::mem::IoBufChain chain) {
    std::vector<std::uint8_t> out;
    out.reserve(chain.readable_bytes());
    while (auto *front = chain.front()) {
        if (front->readable() == 0) {
            chain.drop_empty_front();
            continue;
        }
        const std::uint8_t *data = front->readable_data();
        out.insert(out.end(), data, data + front->readable());
        chain.consume_and_compact(front->readable());
    }
    return out;
}

struct HeaderEncodeCase final {
    std::uint32_t stream_id = 0;
    bool end_stream = false;
    std::vector<std::pair<std::string_view, std::string_view>> headers;

    fiber::common::IoErr on_encode(const fiber::http::Http2OutboundEncodeRequest &req,
                                   fiber::http::Http2OutboundEncodeTarget &target,
                                   fiber::http::Http2OutboundEncodeResult &result) noexcept;
};

fiber::common::IoErr HeaderEncodeCase::on_encode(const fiber::http::Http2OutboundEncodeRequest &req,
                                                 fiber::http::Http2OutboundEncodeTarget &target,
                                                 fiber::http::Http2OutboundEncodeResult &result) noexcept {
    fiber::http::Http2HeadersFrameEncoder frame_encoder({
            .stream_id = stream_id,
            .max_frame_size = req.max_frame_size,
            .first_frame_payload_cap = 1024,
            .end_stream = end_stream,
            .hpack = {.huffman_threshold = 1024},
    });
    fiber::common::IoErr err = frame_encoder.begin(target);
    if (err != fiber::common::IoErr::None) {
        return err;
    }
    for (const auto &[name, value]: headers) {
        err = frame_encoder.encode_field(name, fiber::http::http_header_name_hash(name), value);
        if (err != fiber::common::IoErr::None) {
            frame_encoder.abort();
            return err;
        }
    }
    err = frame_encoder.finish();
    if (err != fiber::common::IoErr::None) {
        return err;
    }

    result.flow_controlled_bytes = 0;
    result.operation_final_batch = true;
    return fiber::common::IoErr::None;
}

std::string build_headers_frame_bytes(std::uint32_t stream_id,
                                      std::initializer_list<std::pair<std::string_view, std::string_view>> headers,
                                      bool end_stream = false) {
    HeaderEncodeCase test_case;
    test_case.stream_id = stream_id;
    test_case.end_stream = end_stream;
    test_case.headers.assign(headers.begin(), headers.end());
    auto &node_pool = ::fiber::event::EventLoop::current().io_buf_node_pool();
    fiber::mem::IoBufChain chain;
    fiber::http::Http2OutboundEncodeTarget target(chain);
    fiber::http::Http2OutboundEncodeRequest request{.max_frame_size = 16384};
    fiber::http::Http2OutboundEncodeResult encode_result;
    if (test_case.on_encode(request, target, encode_result) != fiber::common::IoErr::None) {
        return {};
    }
    std::vector<std::uint8_t> bytes = chain_to_bytes(std::move(chain));
    return {reinterpret_cast<const char *>(bytes.data()), bytes.size()};
}

struct DecodedHeaderBlock {
    std::vector<std::pair<std::string, std::string>> fields;
    std::string pending_name;
    std::uint64_t pending_name_hash = 0;

    using DecodeStatus = fiber::http::Http2HpackDecoder::DecodeStatus;

    static DecodeStatus on_indexed_field(void *ctx,
                                         const fiber::http::Http2HpackDecoder::TableEntryView &entry) noexcept {
        auto *self = static_cast<DecodedHeaderBlock *>(ctx);
        self->fields.emplace_back(std::string(entry.name), std::string(entry.value));
        return DecodeStatus::Ok;
    }

    static DecodeStatus on_indexed_name(void *ctx,
                                        const fiber::http::Http2HpackDecoder::TableEntryView &entry) noexcept {
        auto *self = static_cast<DecodedHeaderBlock *>(ctx);
        self->pending_name.assign(entry.name.data(), entry.name.size());
        self->pending_name_hash = entry.name_hash;
        return DecodeStatus::Ok;
    }

    static DecodeStatus on_name_raw(void *ctx, const std::uint8_t *data, std::size_t len) noexcept {
        auto *self = static_cast<DecodedHeaderBlock *>(ctx);
        self->pending_name.assign(reinterpret_cast<const char *>(data), len);
        self->pending_name_hash = fiber::http::http_header_name_hash(self->pending_name);
        return DecodeStatus::Ok;
    }

    static DecodeStatus on_name_huffman(void *ctx, const std::uint8_t *data, std::size_t len) noexcept {
        auto *self = static_cast<DecodedHeaderBlock *>(ctx);
        bool ok = false;
        const std::size_t decoded_len = fiber::http::hpack_huffman_decoded_length(data, len, &ok);
        if (!ok) {
            return DecodeStatus::CompressionError;
        }
        self->pending_name.assign(decoded_len, '\0');
        fiber::http::HpackHuffmanDecodeState state;
        auto result = fiber::http::hpack_huffman_decode(
                state, data, len, reinterpret_cast<std::uint8_t *>(self->pending_name.data()), decoded_len, true);
        if (result.code != fiber::http::HpackHuffmanCode::Ok || result.written != decoded_len) {
            return DecodeStatus::CompressionError;
        }
        self->pending_name_hash = fiber::http::http_header_name_hash(self->pending_name);
        return DecodeStatus::Ok;
    }

    static DecodeStatus on_value_raw(void *ctx, const std::uint8_t *data, std::size_t len,
                                     fiber::http::Http2HpackDecoder::FieldView *out) noexcept {
        auto *self = static_cast<DecodedHeaderBlock *>(ctx);
        std::string value(reinterpret_cast<const char *>(data), len);
        self->fields.emplace_back(self->pending_name, std::move(value));
        if (out) {
            out->name = self->fields.back().first;
            out->name_hash = self->pending_name_hash;
            out->value = self->fields.back().second;
        }
        self->pending_name.clear();
        self->pending_name_hash = 0;
        return DecodeStatus::Ok;
    }

    static DecodeStatus on_value_huffman(void *ctx, const std::uint8_t *data, std::size_t len,
                                         fiber::http::Http2HpackDecoder::FieldView *out) noexcept {
        auto *self = static_cast<DecodedHeaderBlock *>(ctx);
        bool ok = false;
        const std::size_t decoded_len = fiber::http::hpack_huffman_decoded_length(data, len, &ok);
        if (!ok) {
            return DecodeStatus::CompressionError;
        }
        std::string value(decoded_len, '\0');
        fiber::http::HpackHuffmanDecodeState state;
        auto result = fiber::http::hpack_huffman_decode(
                state, data, len, reinterpret_cast<std::uint8_t *>(value.data()), decoded_len, true);
        if (result.code != fiber::http::HpackHuffmanCode::Ok || result.written != decoded_len) {
            return DecodeStatus::CompressionError;
        }
        self->fields.emplace_back(self->pending_name, std::move(value));
        if (out) {
            out->name = self->fields.back().first;
            out->name_hash = self->pending_name_hash;
            out->value = self->fields.back().second;
        }
        self->pending_name.clear();
        self->pending_name_hash = 0;
        return DecodeStatus::Ok;
    }

    static const fiber::http::Http2HpackDecoder::Ops &ops() noexcept {
        static const fiber::http::Http2HpackDecoder::Ops kOps{
                .on_indexed_field = &DecodedHeaderBlock::on_indexed_field,
                .on_indexed_name = &DecodedHeaderBlock::on_indexed_name,
                .on_name_raw = &DecodedHeaderBlock::on_name_raw,
                .on_name_huffman = &DecodedHeaderBlock::on_name_huffman,
                .on_value_raw = &DecodedHeaderBlock::on_value_raw,
                .on_value_huffman = &DecodedHeaderBlock::on_value_huffman,
        };
        return kOps;
    }
};

struct ParsedHeadersFrames {
    std::uint8_t first_flags = 0;
    std::vector<std::uint8_t> header_block;
};

std::vector<ParsedHeadersFrames> collect_stream_header_blocks(std::string_view bytes, std::uint32_t stream_id) {
    std::vector<ParsedHeadersFrames> blocks;
    ParsedHeadersFrames current;
    bool collecting = false;
    for (std::size_t pos = 0; pos + 9 <= bytes.size();) {
        const auto *frame = reinterpret_cast<const std::uint8_t *>(bytes.data() + pos);
        const std::uint32_t length = (static_cast<std::uint32_t>(frame[0]) << 16) |
                                     (static_cast<std::uint32_t>(frame[1]) << 8) | static_cast<std::uint32_t>(frame[2]);
        if (pos + 9 + length > bytes.size()) {
            break;
        }
        const std::uint8_t type = frame[3];
        const std::uint8_t flags = frame[4];
        const std::uint32_t frame_stream_id =
                ((static_cast<std::uint32_t>(frame[5]) & 0x7fU) << 24) | (static_cast<std::uint32_t>(frame[6]) << 16) |
                (static_cast<std::uint32_t>(frame[7]) << 8) | static_cast<std::uint32_t>(frame[8]);
        if (frame_stream_id == stream_id &&
            (type == static_cast<std::uint8_t>(fiber::http::Http2FrameType::Headers) ||
             type == static_cast<std::uint8_t>(fiber::http::Http2FrameType::Continuation))) {
            if (!collecting && type == static_cast<std::uint8_t>(fiber::http::Http2FrameType::Headers)) {
                current = {};
                current.first_flags = flags;
                collecting = true;
            }
            if (collecting) {
                const auto *payload = frame + 9;
                current.header_block.insert(current.header_block.end(), payload, payload + length);
                if ((flags & 0x4U) != 0) {
                    blocks.push_back(std::move(current));
                    current = {};
                    collecting = false;
                }
            }
        }
        pos += 9 + length;
    }
    return blocks;
}

ParsedHeadersFrames collect_stream_headers_frames(std::string_view bytes, std::uint32_t stream_id) {
    ParsedHeadersFrames parsed;
    const auto blocks = collect_stream_header_blocks(bytes, stream_id);
    if (!blocks.empty()) {
        parsed = blocks.front();
    }
    return parsed;
}

std::vector<std::pair<std::string, std::string>> decode_header_block(const std::vector<std::uint8_t> &header_block) {
    fiber::http::Http2HpackDecoder decoder;
    EXPECT_TRUE(decoder.init(4096, 64 * 1024));

    DecodedHeaderBlock decoded;
    decoder.begin_block(&decoded, &DecodedHeaderBlock::ops());
    EXPECT_EQ(decoder.decode(header_block.data(), header_block.size(), true),
              fiber::http::Http2HpackDecoder::DecodeStatus::Ok);
    return decoded.fields;
}

std::string make_frame(std::uint32_t length, std::uint8_t type, std::uint8_t flags, std::uint32_t stream_id,
                       std::string_view payload) {
    EXPECT_EQ(length, payload.size());

    std::string out;
    out.resize(9 + payload.size());
    out[0] = static_cast<char>((length >> 16) & 0xffU);
    out[1] = static_cast<char>((length >> 8) & 0xffU);
    out[2] = static_cast<char>(length & 0xffU);
    out[3] = static_cast<char>(type);
    out[4] = static_cast<char>(flags);
    out[5] = static_cast<char>((stream_id >> 24) & 0x7fU);
    out[6] = static_cast<char>((stream_id >> 16) & 0xffU);
    out[7] = static_cast<char>((stream_id >> 8) & 0xffU);
    out[8] = static_cast<char>(stream_id & 0xffU);
    if (!payload.empty()) {
        std::memcpy(out.data() + 9, payload.data(), payload.size());
    }
    return out;
}

struct EncodedFrame {
    std::uint32_t length = 0;
    std::uint8_t type = 0;
    std::uint8_t flags = 0;
    std::uint32_t stream_id = 0;
    std::string payload;
};

std::vector<EncodedFrame> parse_frames(std::string_view data) {
    std::vector<EncodedFrame> frames;
    std::size_t pos = 0;
    while (pos + 9 <= data.size()) {
        EncodedFrame frame;
        frame.length = (static_cast<std::uint32_t>(static_cast<std::uint8_t>(data[pos])) << 16) |
                       (static_cast<std::uint32_t>(static_cast<std::uint8_t>(data[pos + 1])) << 8) |
                       static_cast<std::uint32_t>(static_cast<std::uint8_t>(data[pos + 2]));
        frame.type = static_cast<std::uint8_t>(data[pos + 3]);
        frame.flags = static_cast<std::uint8_t>(data[pos + 4]);
        frame.stream_id = ((static_cast<std::uint32_t>(static_cast<std::uint8_t>(data[pos + 5])) & 0x7fU) << 24) |
                          (static_cast<std::uint32_t>(static_cast<std::uint8_t>(data[pos + 6])) << 16) |
                          (static_cast<std::uint32_t>(static_cast<std::uint8_t>(data[pos + 7])) << 8) |
                          static_cast<std::uint32_t>(static_cast<std::uint8_t>(data[pos + 8]));
        pos += 9;
        if (pos + frame.length > data.size()) {
            break;
        }
        frame.payload.assign(data.data() + pos, frame.length);
        pos += frame.length;
        frames.push_back(std::move(frame));
    }
    return frames;
}

std::string describe_frames(const std::vector<EncodedFrame> &frames) {
    std::ostringstream out;
    for (std::size_t i = 0; i < frames.size(); ++i) {
        if (i != 0) {
            out << " | ";
        }
        out << "#" << i << " type=" << static_cast<int>(frames[i].type) << " sid=" << frames[i].stream_id
            << " len=" << frames[i].length << " payload=" << frames[i].payload;
    }
    return out.str();
}

std::uint32_t parse_window_update_increment(const EncodedFrame &frame) {
    EXPECT_EQ(frame.type, static_cast<std::uint8_t>(fiber::http::Http2FrameType::WindowUpdate));
    EXPECT_EQ(frame.payload.size(), 4U);
    return ((static_cast<std::uint32_t>(static_cast<std::uint8_t>(frame.payload[0])) & 0x7fU) << 24) |
           (static_cast<std::uint32_t>(static_cast<std::uint8_t>(frame.payload[1])) << 16) |
           (static_cast<std::uint32_t>(static_cast<std::uint8_t>(frame.payload[2])) << 8) |
           static_cast<std::uint32_t>(static_cast<std::uint8_t>(frame.payload[3]));
}

std::optional<std::uint32_t> parse_settings_parameter(const EncodedFrame &frame, std::uint16_t id) {
    if (frame.type != static_cast<std::uint8_t>(fiber::http::Http2FrameType::Settings) ||
        (frame.payload.size() % 6U) != 0) {
        return std::nullopt;
    }

    for (std::size_t pos = 0; pos < frame.payload.size(); pos += 6U) {
        std::uint16_t current_id = (static_cast<std::uint16_t>(static_cast<std::uint8_t>(frame.payload[pos])) << 8) |
                                   static_cast<std::uint16_t>(static_cast<std::uint8_t>(frame.payload[pos + 1]));
        if (current_id != id) {
            continue;
        }
        return (static_cast<std::uint32_t>(static_cast<std::uint8_t>(frame.payload[pos + 2])) << 24) |
               (static_cast<std::uint32_t>(static_cast<std::uint8_t>(frame.payload[pos + 3])) << 16) |
               (static_cast<std::uint32_t>(static_cast<std::uint8_t>(frame.payload[pos + 4])) << 8) |
               static_cast<std::uint32_t>(static_cast<std::uint8_t>(frame.payload[pos + 5]));
    }

    return std::nullopt;
}

std::size_t client_initial_flight_prefix_length(std::string_view written) {
    if (written.size() < kClientConnectionPreface.size() || !written.starts_with(kClientConnectionPreface)) {
        return 0;
    }

    std::size_t pos = kClientConnectionPreface.size();
    if (pos + 9 > written.size()) {
        return 0;
    }

    std::uint32_t first_len = (static_cast<std::uint32_t>(static_cast<std::uint8_t>(written[pos])) << 16) |
                              (static_cast<std::uint32_t>(static_cast<std::uint8_t>(written[pos + 1])) << 8) |
                              static_cast<std::uint32_t>(static_cast<std::uint8_t>(written[pos + 2]));
    std::uint8_t first_type = static_cast<std::uint8_t>(written[pos + 3]);
    std::uint32_t first_stream_id =
            ((static_cast<std::uint32_t>(static_cast<std::uint8_t>(written[pos + 5])) & 0x7fU) << 24) |
            (static_cast<std::uint32_t>(static_cast<std::uint8_t>(written[pos + 6])) << 16) |
            (static_cast<std::uint32_t>(static_cast<std::uint8_t>(written[pos + 7])) << 8) |
            static_cast<std::uint32_t>(static_cast<std::uint8_t>(written[pos + 8]));
    if (first_type != 0x4 || first_stream_id != 0 || pos + 9 + first_len > written.size()) {
        return 0;
    }
    pos += 9 + first_len;

    if (pos + 13 <= written.size()) {
        std::uint32_t second_len = (static_cast<std::uint32_t>(static_cast<std::uint8_t>(written[pos])) << 16) |
                                   (static_cast<std::uint32_t>(static_cast<std::uint8_t>(written[pos + 1])) << 8) |
                                   static_cast<std::uint32_t>(static_cast<std::uint8_t>(written[pos + 2]));
        std::uint8_t second_type = static_cast<std::uint8_t>(written[pos + 3]);
        std::uint32_t second_stream_id =
                ((static_cast<std::uint32_t>(static_cast<std::uint8_t>(written[pos + 5])) & 0x7fU) << 24) |
                (static_cast<std::uint32_t>(static_cast<std::uint8_t>(written[pos + 6])) << 16) |
                (static_cast<std::uint32_t>(static_cast<std::uint8_t>(written[pos + 7])) << 8) |
                static_cast<std::uint32_t>(static_cast<std::uint8_t>(written[pos + 8]));
        if (second_len == 4 && second_type == 0x8 && second_stream_id == 0 && pos + 13 <= written.size()) {
            pos += 13;
        }
    }

    return pos;
}

std::string strip_client_initial_flight(std::string written) {
    std::size_t prefix = client_initial_flight_prefix_length(written);
    if (prefix == 0) {
        return written;
    }
    return written.substr(prefix);
}

DetachedTask run_http2_connection(std::shared_ptr<std::promise<RunOutcome>> promise, std::vector<std::string> chunks,
                                  fiber::http::Http2Connection::Options options,
                                  fiber::common::IoErr payload_error = fiber::common::IoErr::None) {
    auto transport = std::make_unique<FakeHttpTransport>(std::move(chunks));
    auto *transport_impl = transport.get();
    RecordingHttp2Connection connection(std::move(transport), options);
    connection.set_payload_error(payload_error);

    RunOutcome outcome;
    outcome.result = co_await connection.close_gate().join();
    outcome.chunks = connection.chunks();
    outcome.wait_readable_call_count = transport_impl->wait_readable_call_count();
    outcome.read_into_call_count = transport_impl->read_into_call_count();
    co_await connection.stop_and_join();
    promise->set_value(std::move(outcome));

    fiber::event::EventLoop::current().stop();
    co_return;
}

RunOutcome execute_connection(std::vector<std::string> chunks, fiber::http::Http2Connection::Options options = {},
                              fiber::common::IoErr payload_error = fiber::common::IoErr::None) {
    fiber::event::EventLoopGroup group(1);
    auto promise = std::make_shared<std::promise<RunOutcome>>();
    auto future = promise->get_future();

    group.start();
    fiber::async::spawn(group.at(0),
                        [promise = std::move(promise), chunks = std::move(chunks), options, payload_error]() mutable {
                            return run_http2_connection(std::move(promise), std::move(chunks), options, payload_error);
                        });

    auto status = future.wait_for(std::chrono::seconds(2));
    if (status != std::future_status::ready) {
        group.stop();
        group.join();
        ADD_FAILURE() << "Timed out waiting for http2 connection task";
        return {};
    }

    RunOutcome outcome = future.get();
    group.join();
    return outcome;
}

// Lets a handler reach the connection and transport serving its request.
struct ServerRequestContext {
    TestHttp2Connection *connection = nullptr;
    FakeHttpTransport *transport = nullptr;
};

DetachedTask run_http2_server_request(std::shared_ptr<std::promise<ServerHeaderRunOutcome>> promise,
                                      std::vector<std::string> chunks, fiber::http::HttpHandler handler,
                                      fiber::http::Http2Connection::Options options, bool hold_eof = true,
                                      std::shared_ptr<ServerRequestContext> context = nullptr) {
    auto transport = std::make_unique<FakeHttpTransport>(std::move(chunks), std::vector<size_t>{}, false, hold_eof);
    FakeHttpTransport *fake_transport = transport.get();
    fiber::http::HttpHandler wrapped_handler =
            [handler = std::move(handler), fake_transport,
             hold_eof](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
        co_await handler(exchange);
        if (hold_eof) {
            fake_transport->release_eof();
        }
        co_return;
    };
    fiber::http::ServerRequestFactory factory(wrapped_handler);
    TestHttp2Connection connection(options, &factory, fiber::http::ServerRequestFactory::ops());
    fiber::http::Http2CloseGate close_gate(fiber::event::EventLoop::current(), connection);
    connection.observe_close_gate(close_gate);
    if (context) {
        context->connection = &connection;
        context->transport = fake_transport;
    }
    ServerHeaderRunOutcome outcome;
    fiber::common::IoErr start_err = connection.start(std::move(transport));
    if (start_err != fiber::common::IoErr::None) {
        outcome.result = std::unexpected(start_err);
        promise->set_value(std::move(outcome));
        fiber::event::EventLoop::current().stop();
        co_return;
    }

    outcome.result = co_await close_gate.join();
    outcome.written = fake_transport->written();
    promise->set_value(std::move(outcome));

    fiber::event::EventLoop::current().stop();
    co_return;
}

ServerHeaderRunOutcome execute_server_request(std::vector<std::string> chunks, fiber::http::HttpHandler handler,
                                              fiber::http::Http2Connection::Options options = {}, bool hold_eof = true,
                                              std::shared_ptr<ServerRequestContext> context = nullptr) {
    fiber::event::EventLoopGroup group(1);
    auto promise = std::make_shared<std::promise<ServerHeaderRunOutcome>>();
    auto future = promise->get_future();

    group.start();
    fiber::async::spawn(group.at(0),
                        [promise = std::move(promise), chunks = std::move(chunks), handler = std::move(handler),
                         options, hold_eof, context = std::move(context)]() mutable {
                            return run_http2_server_request(std::move(promise), std::move(chunks), std::move(handler),
                                                            options, hold_eof, std::move(context));
                        });

    auto status = future.wait_for(std::chrono::seconds(2));
    if (status != std::future_status::ready) {
        group.stop();
        group.join();
        ADD_FAILURE() << "Timed out waiting for http2 server request task";
        return {};
    }

    ServerHeaderRunOutcome outcome = future.get();
    group.join();
    return outcome;
}

ServerHeaderRunOutcome execute_server_request(std::vector<std::string> chunks,
                                              fiber::http::Http2Connection::Options options = {}) {
    auto header_result = std::make_shared<fiber::common::IoResult<void>>();
    fiber::http::HttpHandler handler =
            [header_result](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
        fiber::http::HttpHeaders headers(exchange.pool());
        headers.set("server", "fiber");
        *header_result = co_await exchange.send_header({
                .kind = fiber::http::OutgoingHeaderKind::Final,
                .status_code = 204,
                .headers = &headers,
                .end_stream = true,
        });
        co_return;
    };
    ServerHeaderRunOutcome outcome = execute_server_request(std::move(chunks), std::move(handler), options);
    outcome.header_result = *header_result;
    return outcome;
}

DetachedTask
run_server_delayed_send_after_close(std::shared_ptr<std::promise<ServerDelayedSendAfterCloseOutcome>> promise,
                                    std::vector<std::string> chunks,
                                    fiber::http::Http2Connection::Options options = {}) {
    auto delayed_send_result = std::make_shared<fiber::common::IoResult<void>>();
    auto delayed_send_completed = std::make_shared<std::atomic<bool>>(false);
    fiber::http::HttpHandler handler = [delayed_send_result, delayed_send_completed](
                                               fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
        co_await fiber::async::sleep(std::chrono::milliseconds(10));
        *delayed_send_result = co_await exchange.send_header({
                .kind = fiber::http::OutgoingHeaderKind::Final,
                .status_code = 204,
                .end_stream = true,
        });
        delayed_send_completed->store(true, std::memory_order_release);
        co_return;
    };

    ServerDelayedSendAfterCloseOutcome outcome;
    {
        auto transport = std::make_unique<FakeHttpTransport>(std::move(chunks), std::vector<size_t>{}, false, false);
        fiber::http::ServerRequestFactory factory(handler);
        TestHttp2Connection connection(options, &factory, fiber::http::ServerRequestFactory::ops());
        fiber::http::Http2CloseGate close_gate(fiber::event::EventLoop::current(), connection);
        connection.observe_close_gate(close_gate);
        fiber::common::IoErr start_err = connection.start(std::move(transport));
        if (start_err != fiber::common::IoErr::None) {
            outcome.run_result = std::unexpected(start_err);
            promise->set_value(std::move(outcome));
            fiber::event::EventLoop::current().stop();
            co_return;
        }

        outcome.run_result = co_await close_gate.join();
    }

    for (int i = 0; i < 100 && !delayed_send_completed->load(std::memory_order_acquire); ++i) {
        co_await fiber::async::sleep(std::chrono::milliseconds(1));
    }

    outcome.delayed_send_completed = delayed_send_completed->load(std::memory_order_acquire);
    outcome.delayed_send_result = *delayed_send_result;
    promise->set_value(std::move(outcome));
    fiber::event::EventLoop::current().stop();
    co_return;
}

ServerDelayedSendAfterCloseOutcome
execute_server_delayed_send_after_close(std::vector<std::string> chunks,
                                        fiber::http::Http2Connection::Options options = {}) {
    fiber::event::EventLoopGroup group(1);
    auto promise = std::make_shared<std::promise<ServerDelayedSendAfterCloseOutcome>>();
    auto future = promise->get_future();

    group.start();
    fiber::async::spawn(group.at(0), [promise = std::move(promise), chunks = std::move(chunks), options]() mutable {
        return run_server_delayed_send_after_close(std::move(promise), std::move(chunks), options);
    });

    auto status = future.wait_for(std::chrono::seconds(2));
    if (status != std::future_status::ready) {
        group.stop();
        group.join();
        ADD_FAILURE() << "Timed out waiting for delayed send after close task";
        return {};
    }

    ServerDelayedSendAfterCloseOutcome outcome = future.get();
    group.join();
    return outcome;
}

class SendingHttp2Connection final : public TestHttp2Connection {
public:
    SendingHttp2Connection(std::unique_ptr<fiber::http::HttpTransport> transport, FakeHttpTransport *fake_transport,
                           Options options = {}) :
        TestHttp2Connection(options, &test_http2_stream_factory(), TestHttp2StreamFactory::ops()),
        fake_transport_(fake_transport) {
        observe_close_gate(close_gate_);
        observe_stream_gate(gate_);
        FIBER_ASSERT(start(std::move(transport)) == fiber::common::IoErr::None);
    }

    // Closure is reported through one callback; everyone joins this gate.
    [[nodiscard]] fiber::http::Http2CloseGate &close_gate() noexcept { return close_gate_; }

    // Exchanges attach through the gate, so the fixture owns one.
    [[nodiscard]] fiber::http::Http2LocalStreamGate &gate() noexcept { return gate_; }

    fiber::common::IoErr submit_bytes(std::string_view data) noexcept {
        return alloc_and_enqueue_control(data.size(),
                                         [data](std::uint8_t *dst) { std::memcpy(dst, data.data(), data.size()); });
    }

    void request_stop(fiber::common::IoErr reason = fiber::common::IoErr::Canceled) noexcept { shutdown(reason); }

    [[nodiscard]] std::int32_t current_connection_send_window() const noexcept { return connection_send_window(); }
    fiber::async::Task<void> stop_and_join() noexcept {
        shutdown();
        (void) co_await close_gate_.join();
    }

    SendOutcome snapshot() const {
        SendOutcome outcome;
        if (fake_transport_) {
            outcome.written = fake_transport_->written();
        }
        return outcome;
    }

private:
    fiber::http::Http2LocalStreamGate gate_{*this};
    FakeHttpTransport *fake_transport_ = nullptr;
    fiber::http::Http2CloseGate close_gate_{fiber::event::EventLoop::current(), *this};
};

DetachedTask run_client_request_header_send(std::shared_ptr<std::promise<ClientRequestHeaderRunOutcome>> promise) {
    ClientRequestHeaderRunOutcome outcome;
    auto fake_transport =
            std::make_unique<FakeHttpTransport>(std::vector<std::string>{}, std::vector<size_t>{}, false, true);
    auto *fake_transport_ptr = fake_transport.get();

    fiber::http::Http2Connection::Options options;
    options.role = fiber::http::Http2Connection::ConnectionRole::Client;
    SendingHttp2Connection connection(std::move(fake_transport), fake_transport_ptr, options);

    fiber::mem::BufPool pool;
    fiber::http::ClientHttp2Exchange exchange(connection.gate());
    fiber::http::HttpHeaders headers(pool);
    if (headers.set("user-agent", "fiber-test") == nullptr) {
        outcome.result = std::unexpected(fiber::common::IoErr::NoMem);
        connection.request_stop();
        co_await connection.stop_and_join();
        promise->set_value(std::move(outcome));
        fiber::event::EventLoop::current().stop();
        co_return;
    }

    outcome.result = co_await exchange.send_request_header(
            {
                    .method = fiber::http::HttpMethod::Post,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/submit",
                    .headers = &headers,
            },
            true);
    outcome.stream_id = exchange.stream_id();

    connection.request_stop();
    co_await connection.stop_and_join();
    outcome.written = fake_transport_ptr->written();
    promise->set_value(std::move(outcome));
    fiber::event::EventLoop::current().stop();
    co_return;
}

DetachedTask run_client_exchange_abort(std::shared_ptr<std::promise<ClientAbortRunOutcome>> promise) {
    ClientAbortRunOutcome outcome;
    auto fake_transport =
            std::make_unique<FakeHttpTransport>(std::vector<std::string>{}, std::vector<size_t>{}, false, true);
    auto *fake_transport_ptr = fake_transport.get();

    fiber::http::Http2Connection::Options options;
    options.role = fiber::http::Http2Connection::ConnectionRole::Client;
    SendingHttp2Connection connection(std::move(fake_transport), fake_transport_ptr, options);

    fiber::http::ClientHttp2Exchange exchange(connection.gate());
    outcome.header_result = co_await exchange.send_request_header(
            {
                    .method = fiber::http::HttpMethod::Post,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/upload",
            },
            false);

    outcome.stream_id = exchange.stream_id();
    if (outcome.header_result) {
        outcome.abort_result = exchange.abort(fiber::common::IoErr::ConnReset);
        outcome.local_rst = exchange.stream() != nullptr && exchange.stream()->local_rst();
        co_await fiber::async::sleep(std::chrono::milliseconds(1));
    }

    connection.request_stop();
    co_await connection.stop_and_join();
    outcome.written = fake_transport_ptr->written();
    promise->set_value(std::move(outcome));
    fiber::event::EventLoop::current().stop();
    co_return;
}

DetachedTask
run_client_extended_connect_header_send(std::shared_ptr<std::promise<ClientExtendedConnectRunOutcome>> promise,
                                        bool peer_enabled) {
    ClientExtendedConnectRunOutcome outcome;
    std::string settings_payload;
    if (peer_enabled) {
        settings_payload.assign(6, '\0');
        settings_payload[1] = '\x08';
        settings_payload[5] = '\x01';
    }
    auto fake_transport = std::make_unique<FakeHttpTransport>(
            std::vector<std::string>{
                    make_frame(static_cast<std::uint32_t>(settings_payload.size()), 0x4, 0x0, 0, settings_payload)},
            std::vector<size_t>{}, false, true);
    auto *fake_transport_ptr = fake_transport.get();

    fiber::http::Http2Connection::Options options;
    options.role = fiber::http::Http2Connection::ConnectionRole::Client;
    SendingHttp2Connection connection(std::move(fake_transport), fake_transport_ptr, options);

    fiber::mem::BufPool pool;
    fiber::http::ClientHttp2Exchange exchange(connection.gate());
    fiber::http::HttpHeaders headers(pool);
    if (headers.set("sec-websocket-version", "13") == nullptr) {
        outcome.header_result = std::unexpected(fiber::common::IoErr::NoMem);
        connection.request_stop();
        co_await connection.stop_and_join();
        promise->set_value(std::move(outcome));
        fiber::event::EventLoop::current().stop();
        co_return;
    }

    outcome.support_before = exchange.extended_connect_support();
    outcome.header_result = co_await exchange.send_request_header(
            {
                    .method = fiber::http::HttpMethod::Connect,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/chat",
                    .protocol = "websocket",
                    .headers = &headers,
            },
            false);
    outcome.stream_id = exchange.stream_id();
    if (outcome.header_result) {
        fake_transport_ptr->release_eof();
        outcome.run_result = co_await connection.close_gate().join();
        outcome.support_after = exchange.extended_connect_support();
    }

    co_await connection.stop_and_join();
    outcome.written = fake_transport_ptr->written();
    promise->set_value(std::move(outcome));
    fiber::event::EventLoop::current().stop();
    co_return;
}

DetachedTask run_client_request_body_send(std::shared_ptr<std::promise<ClientRequestBodyRunOutcome>> promise) {
    ClientRequestBodyRunOutcome outcome;
    auto fake_transport =
            std::make_unique<FakeHttpTransport>(std::vector<std::string>{}, std::vector<size_t>{}, false, true);
    auto *fake_transport_ptr = fake_transport.get();

    fiber::http::Http2Connection::Options options;
    options.role = fiber::http::Http2Connection::ConnectionRole::Client;
    SendingHttp2Connection connection(std::move(fake_transport), fake_transport_ptr, options);

    fiber::http::ClientHttp2Exchange exchange(connection.gate());
    outcome.header_result = co_await exchange.send_request_header(
            {
                    .method = fiber::http::HttpMethod::Post,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/upload",
            },
            false);
    if (outcome.header_result) {
        outcome.body_result = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>("hello"), 5, true);
    }
    outcome.stream_id = exchange.stream_id();
    outcome.conn_send_window = connection.current_connection_send_window();

    connection.request_stop();
    co_await connection.stop_and_join();
    outcome.written = fake_transport_ptr->written();
    promise->set_value(std::move(outcome));
    fiber::event::EventLoop::current().stop();
    co_return;
}

DetachedTask run_client_body_cancel_before_write(std::shared_ptr<std::promise<ClientBodyCancelRunOutcome>> promise) {
    ClientBodyCancelRunOutcome outcome;
    auto fake_transport =
            std::make_unique<FakeHttpTransport>(std::vector<std::string>{}, std::vector<size_t>{}, false, true);
    auto *fake_transport_ptr = fake_transport.get();

    fiber::http::Http2Connection::Options options;
    options.role = fiber::http::Http2Connection::ConnectionRole::Client;
    SendingHttp2Connection connection(std::move(fake_transport), fake_transport_ptr, options);
    fiber::http::ClientHttp2Exchange exchange(connection.gate());
    outcome.header_result = co_await exchange.send_request_header(
            {
                    .method = fiber::http::HttpMethod::Post,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/cancel-before-write",
            },
            false);
    if (outcome.header_result) {
        outcome.canceled_body_result = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>("drop"), 4,
                                                                   false, std::chrono::milliseconds::zero());
        outcome.conn_window_after_cancel = connection.current_connection_send_window();
        outcome.stream_window_after_cancel = exchange.stream()->send_window();
        outcome.retried_body_result =
                co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>("keep"), 4, true);
        co_await fiber::async::sleep(std::chrono::milliseconds(1));
    }

    connection.request_stop();
    co_await connection.stop_and_join();
    outcome.written = fake_transport_ptr->written();
    promise->set_value(std::move(outcome));
    fiber::event::EventLoop::current().stop();
    co_return;
}

DetachedTask run_client_partial_request_body_send(std::shared_ptr<std::promise<ClientPartialBodyRunOutcome>> promise) {
    ClientPartialBodyRunOutcome outcome;
    auto fake_transport =
            std::make_unique<FakeHttpTransport>(std::vector<std::string>{}, std::vector<size_t>{}, false, true);
    auto *fake_transport_ptr = fake_transport.get();

    fiber::http::Http2Connection::Options options;
    options.role = fiber::http::Http2Connection::ConnectionRole::Client;
    options.initial_connection_send_window = 2;
    SendingHttp2Connection connection(std::move(fake_transport), fake_transport_ptr, options);
    fiber::http::ClientHttp2Exchange exchange(connection.gate());
    outcome.header_result = co_await exchange.send_request_header(
            {
                    .method = fiber::http::HttpMethod::Post,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/partial-body",
            },
            false);
    if (outcome.header_result) {
        constexpr std::string_view kBody = "hello";
        outcome.first_body_result =
                co_await exchange.write(reinterpret_cast<const std::uint8_t *>(kBody.data()), kBody.size(), true);
        if (outcome.first_body_result) {
            fiber::async::spawn([fake_transport_ptr]() -> fiber::async::DetachedTask {
                co_await fiber::async::sleep(std::chrono::milliseconds(1));
                std::string update_payload(4, '\0');
                update_payload[3] = 3;
                fake_transport_ptr->append_read_chunk(make_frame(4, 0x8, 0x0, 0, update_payload));
                co_return;
            });
            outcome.second_body_result =
                    co_await exchange.write(reinterpret_cast<const std::uint8_t *>(kBody.data() + 2), 3, true);
        }
    }

    connection.request_stop();
    co_await connection.stop_and_join();
    outcome.written = fake_transport_ptr->written();
    promise->set_value(std::move(outcome));
    fiber::event::EventLoop::current().stop();
    co_return;
}

DetachedTask
run_client_body_waiting_for_connection_window(std::shared_ptr<std::promise<ClientConnWindowWaitRunOutcome>> promise) {
    ClientConnWindowWaitRunOutcome outcome;
    auto fake_transport = std::make_unique<FakeHttpTransport>(std::vector<std::string>{make_frame(0, 0x4, 0x0, 0, {})},
                                                              std::vector<size_t>{}, false, true);
    auto *fake_transport_ptr = fake_transport.get();

    fiber::http::Http2Connection::Options options;
    options.role = fiber::http::Http2Connection::ConnectionRole::Client;
    options.initial_connection_send_window = 0;
    SendingHttp2Connection connection(std::move(fake_transport), fake_transport_ptr, options);
    fiber::http::ClientHttp2Exchange exchange(connection.gate());
    outcome.header_result = co_await exchange.send_request_header(
            {
                    .method = fiber::http::HttpMethod::Post,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/connection-window",
            },
            false);

    if (outcome.header_result) {
        fiber::async::spawn([fake_transport_ptr]() -> fiber::async::DetachedTask {
            co_await fiber::async::sleep(std::chrono::milliseconds(1));
            std::string update_payload(4, '\0');
            update_payload[3] = 5;
            fake_transport_ptr->append_read_chunk(make_frame(4, 0x8, 0x0, 0, update_payload));
            co_return;
        });
        outcome.body_result = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>("hello"), 5, true);
        outcome.conn_send_window = connection.current_connection_send_window();
        outcome.stream_send_window = exchange.stream()->send_window();
    }

    connection.request_stop();
    co_await connection.stop_and_join();
    outcome.written = fake_transport_ptr->written();
    promise->set_value(std::move(outcome));
    fiber::event::EventLoop::current().stop();
    co_return;
}

DetachedTask run_client_request_trailer_send(std::shared_ptr<std::promise<ClientRequestTrailerRunOutcome>> promise) {
    ClientRequestTrailerRunOutcome outcome;
    auto fake_transport =
            std::make_unique<FakeHttpTransport>(std::vector<std::string>{}, std::vector<size_t>{}, false, true);
    auto *fake_transport_ptr = fake_transport.get();

    fiber::http::Http2Connection::Options options;
    options.role = fiber::http::Http2Connection::ConnectionRole::Client;
    SendingHttp2Connection connection(std::move(fake_transport), fake_transport_ptr, options);

    fiber::http::ClientHttp2Exchange exchange(connection.gate());
    outcome.header_result = co_await exchange.send_request_header(
            {
                    .method = fiber::http::HttpMethod::Post,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/upload",
            },
            false);
    if (outcome.header_result) {
        outcome.body_result = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>("hello"), 5, false);
    }
    if (outcome.body_result) {
        fiber::mem::BufPool pool;
        fiber::http::HttpHeaders trailers(pool);
        if (trailers.set("digest", "sha-256=xyz") == nullptr) {
            outcome.trailer_result = std::unexpected(fiber::common::IoErr::NoMem);
        } else {
            outcome.trailer_result = co_await exchange.write_trailer(trailers);
        }
    }
    outcome.stream_id = exchange.stream_id();

    connection.request_stop();
    co_await connection.stop_and_join();
    outcome.written = fake_transport_ptr->written();
    promise->set_value(std::move(outcome));
    fiber::event::EventLoop::current().stop();
    co_return;
}

DetachedTask run_client_response_body_read(std::shared_ptr<std::promise<ClientResponseBodyRunOutcome>> promise) {
    ClientResponseBodyRunOutcome outcome;
    std::string response;
    response += make_frame(0, 0x4, 0x0, 0, {});
    response += build_headers_frame_bytes(1,
                                          {
                                                  {":status", "200"},
                                                  {"content-type", "text/plain"},
                                          },
                                          false);
    response += make_frame(5, 0x0, 0x1, 1, "hello");

    constexpr std::size_t kSettingsFrameSize = 9;
    constexpr std::size_t kHeadersFrameHeaderSize = 9;
    const std::size_t split = kSettingsFrameSize + kHeadersFrameHeaderSize + 1;
    auto fake_transport = std::make_unique<FakeHttpTransport>(
            std::vector<std::string>{response.substr(0, split), response.substr(split)}, std::vector<size_t>{}, false,
            true);
    auto *fake_transport_ptr = fake_transport.get();

    fiber::http::Http2Connection::Options options;
    options.role = fiber::http::Http2Connection::ConnectionRole::Client;
    SendingHttp2Connection connection(std::move(fake_transport), fake_transport_ptr, options);

    fiber::http::ClientHttp2Exchange exchange(connection.gate());
    outcome.header_result = co_await exchange.send_request_header(
            {
                    .method = fiber::http::HttpMethod::Get,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/download",
            },
            true);
    outcome.stream_id = exchange.stream_id();
    if (outcome.header_result) {
        fake_transport_ptr->release_eof();
        outcome.run_result = co_await connection.close_gate().join();
        outcome.body_result = co_await exchange.read_body(64);
    }

    co_await connection.stop_and_join();
    outcome.written = fake_transport_ptr->written();
    promise->set_value(std::move(outcome));
    fiber::event::EventLoop::current().stop();
    co_return;
}

DetachedTask
run_client_response_headers_and_trailers_read(std::shared_ptr<std::promise<ClientResponseHeaderRunOutcome>> promise) {
    ClientResponseHeaderRunOutcome outcome;
    std::string response;
    response += make_frame(0, 0x4, 0x0, 0, {});
    response += build_headers_frame_bytes(1,
                                          {
                                                  {":status", "103"},
                                                  {"link", "</style.css>; rel=preload"},
                                          },
                                          false);
    response += build_headers_frame_bytes(1,
                                          {
                                                  {":status", "200"},
                                                  {"content-type", "text/plain"},
                                          },
                                          false);
    response += make_frame(5, 0x0, 0x0, 1, "hello");
    response += build_headers_frame_bytes(1,
                                          {
                                                  {"digest", "sha-256=xyz"},
                                          },
                                          true);

    auto fake_transport = std::make_unique<FakeHttpTransport>(std::vector<std::string>{std::move(response)},
                                                              std::vector<size_t>{}, false, true);
    auto *fake_transport_ptr = fake_transport.get();

    fiber::http::Http2Connection::Options options;
    options.role = fiber::http::Http2Connection::ConnectionRole::Client;
    SendingHttp2Connection connection(std::move(fake_transport), fake_transport_ptr, options);

    fiber::http::ClientHttp2Exchange exchange(connection.gate());
    outcome.header_result = co_await exchange.send_request_header(
            {
                    .method = fiber::http::HttpMethod::Get,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/with-trailers",
            },
            true);
    outcome.stream_id = exchange.stream_id();
    if (outcome.header_result) {
        fake_transport_ptr->release_eof();
        outcome.run_result = co_await connection.close_gate().join();
    }
    if (outcome.run_result) {
        outcome.informational_result = co_await exchange.read_header();
        if (outcome.informational_result) {
            outcome.informational = snapshot_response_head(*outcome.informational_result);
        }
        outcome.final_result = co_await exchange.read_header();
        if (outcome.final_result) {
            outcome.final = snapshot_response_head(*outcome.final_result);
        }
        outcome.body_result = co_await exchange.read_body(64);
        outcome.trailer_result = co_await exchange.read_header();
        if (outcome.trailer_result) {
            outcome.trailer = snapshot_response_head(*outcome.trailer_result);
        }
        outcome.end_result = co_await exchange.read_header();
    }

    co_await connection.stop_and_join();
    outcome.written = fake_transport_ptr->written();
    promise->set_value(std::move(outcome));
    fiber::event::EventLoop::current().stop();
    co_return;
}

DetachedTask
run_client_response_header_end_stream_read(std::shared_ptr<std::promise<ClientResponseHeaderRunOutcome>> promise) {
    ClientResponseHeaderRunOutcome outcome;
    std::string response;
    response += make_frame(0, 0x4, 0x0, 0, {});
    response += build_headers_frame_bytes(1,
                                          {
                                                  {":status", "204"},
                                                  {"content-type", "text/plain"},
                                          },
                                          true);

    auto fake_transport = std::make_unique<FakeHttpTransport>(std::vector<std::string>{std::move(response)},
                                                              std::vector<size_t>{}, false, true);
    auto *fake_transport_ptr = fake_transport.get();

    fiber::http::Http2Connection::Options options;
    options.role = fiber::http::Http2Connection::ConnectionRole::Client;
    SendingHttp2Connection connection(std::move(fake_transport), fake_transport_ptr, options);

    fiber::http::ClientHttp2Exchange exchange(connection.gate());
    outcome.header_result = co_await exchange.send_request_header(
            {
                    .method = fiber::http::HttpMethod::Get,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/no-body",
            },
            true);
    outcome.stream_id = exchange.stream_id();
    if (outcome.header_result) {
        fake_transport_ptr->release_eof();
        outcome.run_result = co_await connection.close_gate().join();
    }
    if (outcome.run_result) {
        outcome.final_result = co_await exchange.read_header();
        if (outcome.final_result) {
            outcome.final = snapshot_response_head(*outcome.final_result);
        }
        outcome.body_result = co_await exchange.read_body(64);
        outcome.end_result = co_await exchange.read_header();
    }

    co_await connection.stop_and_join();
    outcome.written = fake_transport_ptr->written();
    promise->set_value(std::move(outcome));
    fiber::event::EventLoop::current().stop();
    co_return;
}

DetachedTask
run_client_response_read_after_rst_stream(std::shared_ptr<std::promise<ClientResponseAbortRunOutcome>> promise) {
    ClientResponseAbortRunOutcome outcome;
    std::string response;
    response += make_frame(0, 0x4, 0x0, 0, {});
    std::string rst_payload(4, '\0');
    response += make_frame(4, 0x3, 0x0, 1, rst_payload);

    // The peer answers only once the request is on the wire: it cannot reset
    // a stream it has not seen.
    auto fake_transport = std::make_unique<FakeHttpTransport>(std::vector<std::string>{std::move(response)},
                                                              std::vector<size_t>{}, true);
    auto *fake_transport_ptr = fake_transport.get();

    fiber::http::Http2Connection::Options options;
    options.role = fiber::http::Http2Connection::ConnectionRole::Client;
    SendingHttp2Connection connection(std::move(fake_transport), fake_transport_ptr, options);

    fiber::http::ClientHttp2Exchange exchange(connection.gate());
    outcome.header_result = co_await exchange.send_request_header(
            {
                    .method = fiber::http::HttpMethod::Get,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/rst",
            },
            true);
    outcome.stream_id = exchange.stream_id();
    if (outcome.header_result) {
        fake_transport_ptr->release_reads();
        outcome.run_result = co_await connection.close_gate().join();
        outcome.read_header_result = co_await exchange.read_header();
        outcome.read_body_result = co_await exchange.read_body(64);
    }

    co_await connection.stop_and_join();
    outcome.written = fake_transport_ptr->written();
    promise->set_value(std::move(outcome));
    fiber::event::EventLoop::current().stop();
    co_return;
}

DetachedTask run_client_exchange_open_after_goaway(std::shared_ptr<std::promise<ClientGoawayRunOutcome>> promise) {
    ClientGoawayRunOutcome outcome;
    std::string response;
    response += make_frame(0, 0x4, 0x0, 0, {});
    std::string goaway_payload(8, '\0');
    goaway_payload[3] = '\x1';
    response += make_frame(8, 0x7, 0x0, 0, goaway_payload);

    auto fake_transport = std::make_unique<FakeHttpTransport>(std::vector<std::string>{std::move(response)},
                                                              std::vector<size_t>{}, false, true);
    auto *fake_transport_ptr = fake_transport.get();

    fiber::http::Http2Connection::Options options;
    options.role = fiber::http::Http2Connection::ConnectionRole::Client;
    SendingHttp2Connection connection(std::move(fake_transport), fake_transport_ptr, options);

    fiber::http::ClientHttp2Exchange first_exchange(connection.gate());
    auto first_send_result = co_await first_exchange.send_request_header(
            {
                    .method = fiber::http::HttpMethod::Get,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/keep-open",
            },
            true);
    if (!first_send_result) {
        outcome.send_result = std::unexpected(first_send_result.error());
        outcome.state = connection.state();
        connection.request_stop();
        co_await connection.stop_and_join();
        outcome.run_result = fiber::common::IoResult<void>{};
        outcome.written = fake_transport_ptr->written();
        promise->set_value(std::move(outcome));
        fiber::event::EventLoop::current().stop();
        co_return;
    }

    auto run_result = std::make_shared<fiber::common::IoResult<void>>();
    auto run_done = std::make_shared<std::atomic_bool>(false);
    fiber::async::spawn([close_gate = &connection.close_gate(), run_result, run_done]() {
        return run_http2_connection_capture_task(close_gate, run_result, run_done);
    });

    for (int i = 0; i < 50 && connection.state() != fiber::http::Http2Connection::State::Draining &&
                    !run_done->load(std::memory_order_acquire);
         ++i) {
        co_await fiber::async::sleep(std::chrono::milliseconds(1));
    }

    outcome.state = connection.state();
    if (outcome.state == fiber::http::Http2Connection::State::Draining) {
        fiber::http::ClientHttp2Exchange exchange(connection.gate());
        outcome.send_result = co_await exchange.send_request_header(
                {
                        .method = fiber::http::HttpMethod::Get,
                        .scheme = "https",
                        .authority = "example.com",
                        .path = "/after-goaway",
                },
                true);
    } else {
        outcome.send_result = std::unexpected(fiber::common::IoErr::TimedOut);
    }

    connection.request_stop();
    co_await connection.stop_and_join();
    while (!run_done->load(std::memory_order_acquire)) {
        co_await fiber::async::sleep(std::chrono::milliseconds(1));
    }
    outcome.run_result = *run_result;
    outcome.written = fake_transport_ptr->written();
    promise->set_value(std::move(outcome));
    fiber::event::EventLoop::current().stop();
    co_return;
}

class ControlHttp2Connection final : public TestHttp2Connection {
public:
    ControlHttp2Connection(std::unique_ptr<fiber::http::HttpTransport> transport, FakeHttpTransport *fake_transport,
                           Options options = {}) :
        TestHttp2Connection(options, &test_http2_stream_factory(), TestHttp2StreamFactory::ops()),
        fake_transport_(fake_transport) {
        observe_close_gate(close_gate_);
        observe_stream_gate(gate_);
        FIBER_ASSERT(start(std::move(transport)) == fiber::common::IoErr::None);
    }

    // Closure is reported through one callback; everyone joins this gate.
    [[nodiscard]] fiber::http::Http2CloseGate &close_gate() noexcept { return close_gate_; }

    // Exchanges attach through the gate, so the fixture owns one.
    [[nodiscard]] fiber::http::Http2LocalStreamGate &gate() noexcept { return gate_; }

    fiber::http::Http2Stream *open_stream() noexcept {
        auto *owner = TestHttp2StreamOwner::create_owner();
        if (!owner) {
            return nullptr;
        }
        auto lease = try_attach_local_stream(owner->stream);
        if (!lease) {
            delete owner;
            return nullptr;
        }
        return lease->get();
    }
    fiber::http::Http2Stream *open_stream(std::uint32_t /*unused*/) noexcept { return open_stream(); }
    void request_graceful_close() noexcept { graceful_shutdown(); }
    [[nodiscard]] std::int32_t current_connection_send_window() const noexcept { return connection_send_window(); }
    [[nodiscard]] std::uint32_t current_peer_max_frame_size() const noexcept { return peer_max_outbound_frame_size(); }
    [[nodiscard]] std::uint32_t current_peer_max_concurrent_streams() const noexcept {
        return peer_max_concurrent_streams();
    }
    [[nodiscard]] bool current_peer_enable_push() const noexcept { return peer_enable_push(); }
    [[nodiscard]] ConnectionRole current_role() const noexcept { return role(); }
    [[nodiscard]] bool current_has_stream(std::uint32_t stream_id) const noexcept { return has_stream(stream_id); }
    [[nodiscard]] State current_state() const noexcept { return state(); }
    [[nodiscard]] std::int32_t current_stream_send_window(std::uint32_t stream_id) const noexcept {
        const fiber::http::Http2Stream *stream = find_stream(stream_id);
        return stream ? stream->send_window() : 0;
    }
    [[nodiscard]] bool current_stream_remote_end_stream(std::uint32_t stream_id) const noexcept {
        const fiber::http::Http2Stream *stream = find_stream(stream_id);
        return stream ? stream->remote_end_stream() : false;
    }
    [[nodiscard]] bool current_stream_remote_rst(std::uint32_t stream_id) const noexcept {
        const fiber::http::Http2Stream *stream = find_stream(stream_id);
        return stream ? stream->remote_rst() : false;
    }
    void request_stop(fiber::common::IoErr reason = fiber::common::IoErr::Canceled) noexcept { shutdown(reason); }
    fiber::async::Task<void> stop_and_join() noexcept {
        shutdown();
        (void) co_await close_gate_.join();
    }
    [[nodiscard]] const std::string &written() const noexcept { return fake_transport_->written(); }

private:
    fiber::http::Http2LocalStreamGate gate_{*this};
    FakeHttpTransport *fake_transport_ = nullptr;
    fiber::http::Http2CloseGate close_gate_{fiber::event::EventLoop::current(), *this};
};

class KeepaliveHttp2Connection final : public TestHttp2Connection {
public:
    KeepaliveHttp2Connection(std::unique_ptr<fiber::http::HttpTransport> transport,
                             ScriptedReadTransport *transport_impl, Options options = {}) :
        TestHttp2Connection(options, &test_http2_stream_factory(), TestHttp2StreamFactory::ops()),
        transport_impl_(transport_impl) {
        observe_close_gate(close_gate_);
        FIBER_ASSERT(start(std::move(transport)) == fiber::common::IoErr::None);
    }

    // Closure is reported through one callback; everyone joins this gate.
    [[nodiscard]] fiber::http::Http2CloseGate &close_gate() noexcept { return close_gate_; }

    [[nodiscard]] const std::string &written() const noexcept { return transport_impl_->written(); }
    [[nodiscard]] std::size_t transport_close_count() const noexcept { return transport_impl_->close_count(); }
    [[nodiscard]] State current_state() const noexcept { return state(); }
    [[nodiscard]] bool read_buffer_allocated() const noexcept { return !inbound_io_.read_buf.empty(); }

private:
    ScriptedReadTransport *transport_impl_ = nullptr;
    fiber::http::Http2CloseGate close_gate_{fiber::event::EventLoop::current(), *this};
};

using SendScript = std::function<fiber::common::IoErr(SendingHttp2Connection &)>;
using ControlScript =
        std::function<void(ControlHttp2Connection &, fiber::http::Http2Stream *, fiber::http::Http2Stream *)>;

DetachedTask run_http2_connection_task(fiber::http::Http2CloseGate *close_gate,
                                       std::shared_ptr<std::atomic_bool> done = nullptr) {
    if (!close_gate) {
        co_return;
    }
    (void) co_await close_gate->join();
    if (done) {
        done->store(true, std::memory_order_release);
    }
}

struct ControlSetupContext {
    ControlHttp2Connection *connection = nullptr;
    FakeHttpTransport *fake_transport = nullptr;
    ControlScript setup;
    bool block_reads_for_setup = false;
    bool strip_initial_flight = false;
    bool snapshot_before_shutdown = false;
    ControlRunOutcome *outcome = nullptr;
    fiber::http::Http2Stream **stream1 = nullptr;
    fiber::http::Http2Stream **stream3 = nullptr;
    std::uint32_t *stream1_id = nullptr;
    std::uint32_t *stream3_id = nullptr;
    fiber::http::Http2Stream *local_stream1 = nullptr;
    fiber::http::Http2Stream *local_stream3 = nullptr;
};

void set_control_stream_slot(fiber::http::Http2Stream **slot, std::uint32_t *stream_id_slot,
                             fiber::http::Http2Stream *stream) noexcept {
    if (slot) {
        *slot = stream;
    }
    if (stream_id_slot) {
        *stream_id_slot = stream ? stream->stream_id() : 0;
    }
}

void capture_control_outcome(const ControlSetupContext &ctx) {
    ControlRunOutcome &outcome = *ctx.outcome;
    const bool strip_initial_flight =
            ctx.connection->current_role() == fiber::http::Http2Connection::ConnectionRole::Client &&
            ctx.strip_initial_flight;
    outcome.written =
            strip_initial_flight ? strip_client_initial_flight(ctx.connection->written()) : ctx.connection->written();
    outcome.state = ctx.connection->current_state();
    outcome.transport_close_count = ctx.fake_transport->close_count();
    outcome.conn_send_window = ctx.connection->current_connection_send_window();
    outcome.peer_max_frame_size = ctx.connection->current_peer_max_frame_size();
    outcome.peer_max_concurrent_streams = ctx.connection->current_peer_max_concurrent_streams();
    outcome.peer_enable_push = ctx.connection->current_peer_enable_push();
    if (*ctx.stream1_id != 0) {
        outcome.stream1_send_window = ctx.connection->current_stream_send_window(*ctx.stream1_id);
        outcome.stream1_registered = ctx.connection->current_has_stream(*ctx.stream1_id);
        outcome.stream1_remote_end_stream = ctx.connection->current_stream_remote_end_stream(*ctx.stream1_id);
        outcome.stream1_remote_rst = ctx.connection->current_stream_remote_rst(*ctx.stream1_id);
    }
    // Peer-initiated stream ids are odd for a server and even for a client;
    // probe the first one either role can see.
    const std::uint32_t peer_stream_id =
            ctx.connection->options_.role == fiber::http::Http2Connection::ConnectionRole::Server ? 1U : 2U;
    outcome.peer_stream_registered = ctx.connection->current_has_stream(peer_stream_id);
    outcome.peer_stream_remote_end_stream = ctx.connection->current_stream_remote_end_stream(peer_stream_id);
    if (*ctx.stream3_id != 0) {
        outcome.stream3_send_window = ctx.connection->current_stream_send_window(*ctx.stream3_id);
        outcome.stream3_registered = ctx.connection->current_has_stream(*ctx.stream3_id);
    }
}

DetachedTask run_control_setup_task(ControlSetupContext ctx) {
    if (!ctx.connection) {
        co_return;
    }

    if (ctx.block_reads_for_setup) {
        set_control_stream_slot(ctx.stream1, ctx.stream1_id, ctx.local_stream1);
        set_control_stream_slot(ctx.stream3, ctx.stream3_id, ctx.local_stream3);
        ctx.setup(*ctx.connection, *ctx.stream1, *ctx.stream3);
        ctx.fake_transport->release_reads();
    } else if (ctx.setup) {
        ctx.setup(*ctx.connection, ctx.local_stream1, ctx.local_stream3);
        set_control_stream_slot(ctx.stream1, ctx.stream1_id, ctx.local_stream1);
        set_control_stream_slot(ctx.stream3, ctx.stream3_id, ctx.local_stream3);
    }

    if (ctx.snapshot_before_shutdown) {
        co_await fiber::async::sleep(std::chrono::milliseconds(5));
        capture_control_outcome(ctx);
        ctx.connection->request_stop(fiber::common::IoErr::None);
    }
}

DetachedTask run_send_connection(std::shared_ptr<std::promise<SendOutcome>> promise, std::vector<size_t> write_steps,
                                 std::size_t expected_written, SendScript submit,
                                 fiber::http::Http2Connection::Options options = {}) {
    options.role = fiber::http::Http2Connection::ConnectionRole::Server;
    auto transport = std::make_unique<FakeHttpTransport>(std::vector<std::string>{}, std::move(write_steps), true);
    auto *fake_transport = transport.get();
    SendingHttp2Connection connection(std::move(transport), fake_transport, options);
    auto run_done = std::make_shared<std::atomic_bool>(false);
    fiber::async::spawn([close_gate = &connection.close_gate(), run_done]() {
        return run_http2_connection_task(close_gate, run_done);
    });
    co_await fiber::async::sleep(std::chrono::milliseconds(1));

    SendOutcome outcome;
    outcome.submit_error = submit(connection);
    if (outcome.submit_error != fiber::common::IoErr::None) {
        promise->set_value(std::move(outcome));
        fiber::event::EventLoop::current().stop();
        co_return;
    }

    for (int i = 0; i < 50 && fake_transport->written().size() < expected_written; ++i) {
        co_await fiber::async::sleep(std::chrono::milliseconds(1));
    }
    co_await fiber::async::sleep(std::chrono::milliseconds(1));
    outcome = connection.snapshot();
    co_await connection.stop_and_join();
    while (!run_done->load(std::memory_order_acquire)) {
        co_await fiber::async::sleep(std::chrono::milliseconds(1));
    }
    promise->set_value(std::move(outcome));
    fiber::event::EventLoop::current().stop();
    co_return;
}

SendOutcome execute_send_connection(SendScript submit, std::size_t expected_written,
                                    std::vector<size_t> write_steps = {},
                                    fiber::http::Http2Connection::Options options = {}) {
    fiber::event::EventLoopGroup group(1);
    auto promise = std::make_shared<std::promise<SendOutcome>>();
    auto future = promise->get_future();

    group.start();
    fiber::async::spawn(group.at(0), [promise = std::move(promise), write_steps = std::move(write_steps),
                                      expected_written, submit = std::move(submit), options]() mutable {
        return run_send_connection(std::move(promise), std::move(write_steps), expected_written, std::move(submit),
                                   options);
    });

    auto status = future.wait_for(std::chrono::seconds(2));
    if (status != std::future_status::ready) {
        group.stop();
        group.join();
        ADD_FAILURE() << "Timed out waiting for http2 send task";
        return {};
    }

    SendOutcome outcome = future.get();
    group.join();
    return outcome;
}

DetachedTask run_control_connection(std::shared_ptr<std::promise<ControlRunOutcome>> promise,
                                    std::vector<std::string> chunks, ControlScript setup,
                                    fiber::http::Http2Connection::Options options = {},
                                    bool preserve_initial_flight = false, bool open_streams_for_setup = true,
                                    bool snapshot_before_shutdown = false) {
    const bool block_reads_for_setup =
            static_cast<bool>(setup) && options.role == fiber::http::Http2Connection::ConnectionRole::Client;
    auto transport = std::make_unique<FakeHttpTransport>(std::move(chunks), std::vector<size_t>{},
                                                         block_reads_for_setup, snapshot_before_shutdown);
    auto *fake_transport = transport.get();
    ControlHttp2Connection connection(std::move(transport), fake_transport, options);
    fiber::http::Http2Stream *stream1 = nullptr;
    fiber::http::Http2Stream *stream3 = nullptr;
    std::uint32_t stream1_id = 0;
    std::uint32_t stream3_id = 0;
    ControlRunOutcome outcome;
    fiber::http::Http2Stream::Lease local_stream1;
    fiber::http::Http2Stream::Lease local_stream3;
    if (options.role == fiber::http::Http2Connection::ConnectionRole::Client && open_streams_for_setup && setup) {
        auto *local_owner1 = TestHttp2StreamOwner::create_owner();
        auto *local_owner3 = TestHttp2StreamOwner::create_owner();
        if (!local_owner1 || !local_owner3) {
            delete local_owner1;
            delete local_owner3;
            outcome.result = std::unexpected(fiber::common::IoErr::NoMem);
            promise->set_value(std::move(outcome));
            fiber::event::EventLoop::current().stop();
            co_return;
        }
        auto local_stream1_result = connection.try_attach_local_stream(local_owner1->stream);
        auto local_stream3_result = connection.try_attach_local_stream(local_owner3->stream);
        if (!local_stream1_result || !local_stream3_result) {
            if (!local_stream1_result) {
                delete local_owner1;
            }
            if (!local_stream3_result) {
                delete local_owner3;
            }
            outcome.result = std::unexpected(!local_stream1_result ? local_stream1_result.error()
                                                                   : local_stream3_result.error());
            promise->set_value(std::move(outcome));
            fiber::event::EventLoop::current().stop();
            co_return;
        }
        local_stream1 = std::move(*local_stream1_result);
        local_stream3 = std::move(*local_stream3_result);
    }

    auto capture_outcome = [&]() {
        ControlSetupContext ctx;
        ctx.connection = &connection;
        ctx.fake_transport = fake_transport;
        ctx.block_reads_for_setup = block_reads_for_setup;
        ctx.strip_initial_flight = options.role == fiber::http::Http2Connection::ConnectionRole::Client &&
                                   (static_cast<bool>(setup) || !preserve_initial_flight);
        ctx.outcome = &outcome;
        ctx.stream1 = &stream1;
        ctx.stream3 = &stream3;
        ctx.stream1_id = &stream1_id;
        ctx.stream3_id = &stream3_id;
        capture_control_outcome(ctx);
    };

    if (snapshot_before_shutdown) {
        ControlSetupContext setup_ctx{.connection = &connection,
                                      .fake_transport = fake_transport,
                                      .setup = setup,
                                      .block_reads_for_setup = block_reads_for_setup,
                                      .strip_initial_flight =
                                              options.role == fiber::http::Http2Connection::ConnectionRole::Client &&
                                              (static_cast<bool>(setup) || !preserve_initial_flight),
                                      .snapshot_before_shutdown = true,
                                      .outcome = &outcome,
                                      .stream1 = &stream1,
                                      .stream3 = &stream3,
                                      .stream1_id = &stream1_id,
                                      .stream3_id = &stream3_id,
                                      .local_stream1 = local_stream1.get(),
                                      .local_stream3 = local_stream3.get()};
        fiber::async::spawn([setup_ctx]() mutable { return run_control_setup_task(std::move(setup_ctx)); });

        outcome.result = co_await connection.close_gate().join();
        promise->set_value(std::move(outcome));
        fiber::event::EventLoop::current().stop();
        co_return;
    }

    if (block_reads_for_setup) {
        ControlSetupContext setup_ctx{.connection = &connection,
                                      .fake_transport = fake_transport,
                                      .setup = setup,
                                      .block_reads_for_setup = block_reads_for_setup,
                                      .strip_initial_flight =
                                              options.role == fiber::http::Http2Connection::ConnectionRole::Client &&
                                              (static_cast<bool>(setup) || !preserve_initial_flight),
                                      .snapshot_before_shutdown = false,
                                      .outcome = &outcome,
                                      .stream1 = &stream1,
                                      .stream3 = &stream3,
                                      .stream1_id = &stream1_id,
                                      .stream3_id = &stream3_id,
                                      .local_stream1 = local_stream1.get(),
                                      .local_stream3 = local_stream3.get()};
        fiber::async::spawn([setup_ctx]() mutable { return run_control_setup_task(std::move(setup_ctx)); });
        outcome.result = co_await connection.close_gate().join();
    } else {
        if (setup) {
            setup(connection, local_stream1.get(), local_stream3.get());
            stream1 = local_stream1.get();
            stream3 = local_stream3.get();
            stream1_id = local_stream1->stream_id();
            stream3_id = local_stream3->stream_id();
        }
        outcome.result = co_await connection.close_gate().join();
    }
    co_await fiber::async::sleep(std::chrono::milliseconds(1));
    capture_outcome();
    co_await connection.stop_and_join();
    promise->set_value(std::move(outcome));
    fiber::event::EventLoop::current().stop();
    co_return;
}

ControlRunOutcome execute_control_connection(std::vector<std::string> chunks, ControlScript setup = {},
                                             fiber::http::Http2Connection::Options options = {},
                                             bool preserve_initial_flight = false, bool open_streams_for_setup = true,
                                             bool snapshot_before_shutdown = false) {
    fiber::event::EventLoopGroup group(1);
    auto promise = std::make_shared<std::promise<ControlRunOutcome>>();
    auto future = promise->get_future();

    group.start();
    fiber::async::spawn(group.at(0), [promise = std::move(promise), chunks = std::move(chunks),
                                      setup = std::move(setup), options, preserve_initial_flight,
                                      open_streams_for_setup, snapshot_before_shutdown]() mutable {
        return run_control_connection(std::move(promise), std::move(chunks), std::move(setup), options,
                                      preserve_initial_flight, open_streams_for_setup, snapshot_before_shutdown);
    });

    auto status = future.wait_for(std::chrono::seconds(2));
    if (status != std::future_status::ready) {
        group.stop();
        group.join();
        ADD_FAILURE() << "Timed out waiting for http2 control task";
        return {};
    }

    ControlRunOutcome outcome = future.get();
    group.join();
    return outcome;
}

struct ClientConcurrentLimitOutcome {
    bool first_opened = false;
    fiber::common::IoErr second_open_error = fiber::common::IoErr::None;
    bool third_opened = false;
};

DetachedTask run_client_concurrent_limit(std::shared_ptr<std::promise<ClientConcurrentLimitOutcome>> promise,
                                         fiber::http::Http2Connection::Options options = {}) {
    options.role = fiber::http::Http2Connection::ConnectionRole::Client;
    auto transport =
            std::make_unique<FakeHttpTransport>(std::vector<std::string>{}, std::vector<size_t>{}, true, false);
    auto *fake_transport = transport.get();
    ControlHttp2Connection connection(std::move(transport), fake_transport, options);

    ClientConcurrentLimitOutcome outcome;
    EXPECT_TRUE(connection.apply_settings_parameter(0x3, 1).ok());

    auto *owner1 = TestHttp2StreamOwner::create_owner();
    if (!owner1) {
        connection.request_stop(fiber::common::IoErr::NoMem);
        co_await connection.stop_and_join();
        promise->set_value(outcome);
        fiber::event::EventLoop::current().stop();
        co_return;
    }
    auto first = connection.try_attach_local_stream(owner1->stream);
    outcome.first_opened = first.has_value();

    auto *owner2 = TestHttp2StreamOwner::create_owner();
    if (!owner2) {
        if (first) {
            first->get()->close(fiber::common::IoErr::Canceled);
            connection.try_release_stream(**first);
            first->reset();
        } else {
            delete owner1;
        }
        connection.request_stop(fiber::common::IoErr::NoMem);
        co_await connection.stop_and_join();
        promise->set_value(outcome);
        fiber::event::EventLoop::current().stop();
        co_return;
    }
    auto second = connection.try_attach_local_stream(owner2->stream);
    if (!second) {
        delete owner2;
        outcome.second_open_error = second.error();
    } else {
        second->get()->close(fiber::common::IoErr::Canceled);
        connection.try_release_stream(**second);
        second->reset();
    }

    if (first) {
        first->get()->close(fiber::common::IoErr::Canceled);
        connection.try_release_stream(**first);
        first->reset();
    } else {
        delete owner1;
    }

    auto *owner3 = TestHttp2StreamOwner::create_owner();
    if (!owner3) {
        connection.request_stop(fiber::common::IoErr::NoMem);
        co_await connection.stop_and_join();
        promise->set_value(outcome);
        fiber::event::EventLoop::current().stop();
        co_return;
    }
    auto third = connection.try_attach_local_stream(owner3->stream);
    outcome.third_opened = third.has_value();
    if (third) {
        third->get()->close(fiber::common::IoErr::Canceled);
        connection.try_release_stream(**third);
        third->reset();
    } else {
        delete owner3;
    }

    connection.request_stop();
    co_await connection.stop_and_join();
    promise->set_value(outcome);
    fiber::event::EventLoop::current().stop();
    co_return;
}

ClientConcurrentLimitOutcome execute_client_concurrent_limit(fiber::http::Http2Connection::Options options = {}) {
    fiber::event::EventLoopGroup group(1);
    auto promise = std::make_shared<std::promise<ClientConcurrentLimitOutcome>>();
    auto future = promise->get_future();

    group.start();
    fiber::async::spawn(group.at(0), [promise = std::move(promise), options]() mutable {
        return run_client_concurrent_limit(std::move(promise), options);
    });

    auto status = future.wait_for(std::chrono::seconds(2));
    if (status != std::future_status::ready) {
        group.stop();
        group.join();
        ADD_FAILURE() << "Timed out waiting for http2 client concurrent limit task";
        return {};
    }

    ClientConcurrentLimitOutcome outcome = future.get();
    group.join();
    return outcome;
}

enum class LocalAttachWakeAction : std::uint8_t {
    None,
    CloseFirstStream,
    IncreaseLimit,
    Shutdown,
    PeerGoaway,
};

struct LocalAttachWaitOutcome {
    fiber::common::IoErr result = fiber::common::IoErr::Unknown;
    fiber::http::Http2Connection::State state = fiber::http::Http2Connection::State::Init;
    std::uint32_t stream_id = 0;
    std::uint32_t next_stream_id = 0;
    std::size_t waiter_count = 0;
    bool wait_observed = false;
};

DetachedTask run_local_attach_wake_action(ControlHttp2Connection *connection, fiber::http::Http2Stream *first_stream,
                                          LocalAttachWakeAction action, bool *wait_observed, bool *action_done) {
    co_await fiber::async::sleep(std::chrono::milliseconds(2));
    *wait_observed = connection->gate().waiter_count() == 1;

    switch (action) {
        case LocalAttachWakeAction::None:
            break;
        case LocalAttachWakeAction::CloseFirstStream:
            FIBER_ASSERT(first_stream != nullptr);
            first_stream->close(fiber::common::IoErr::Canceled);
            connection->try_release_stream(*first_stream);
            break;
        case LocalAttachWakeAction::IncreaseLimit:
            FIBER_ASSERT(connection->apply_settings_parameter(0x3, 1).ok());
            break;
        case LocalAttachWakeAction::Shutdown:
            connection->request_stop();
            break;
        case LocalAttachWakeAction::PeerGoaway:
            connection->handle_peer_goaway(0, fiber::http::Http2ErrorCode::NoError);
            break;
    }

    *action_done = true;
    co_return;
}

DetachedTask run_local_attach_wait(std::shared_ptr<std::promise<LocalAttachWaitOutcome>> promise,
                                   std::uint32_t initial_limit, bool open_first_stream, LocalAttachWakeAction action,
                                   std::chrono::milliseconds timeout) {
    fiber::http::Http2Connection::Options options;
    options.role = fiber::http::Http2Connection::ConnectionRole::Client;
    auto transport =
            std::make_unique<FakeHttpTransport>(std::vector<std::string>{}, std::vector<size_t>{}, true, false);
    auto *fake_transport = transport.get();
    ControlHttp2Connection connection(std::move(transport), fake_transport, options);
    FIBER_ASSERT(connection.apply_settings_parameter(0x3, initial_limit).ok());

    fiber::http::Http2Stream::Lease first;
    if (open_first_stream) {
        std::unique_ptr<TestHttp2StreamOwner> owner(TestHttp2StreamOwner::create_owner());
        FIBER_ASSERT(owner != nullptr);
        auto attached = connection.try_attach_local_stream(owner->stream);
        FIBER_ASSERT(attached.has_value());
        first = std::move(*attached);
        (void) owner.release();
    }

    std::unique_ptr<TestHttp2StreamOwner> pending(TestHttp2StreamOwner::create_owner());
    FIBER_ASSERT(pending != nullptr);
    bool wait_observed = false;
    bool action_done = action == LocalAttachWakeAction::None;
    if (action != LocalAttachWakeAction::None) {
        fiber::async::spawn([&connection, first_stream = first.get(), action, &wait_observed, &action_done]() {
            return run_local_attach_wake_action(&connection, first_stream, action, &wait_observed, &action_done);
        });
    }

    auto attached = co_await connection.gate().attach(pending->stream, timeout);
    fiber::http::Http2Stream::Lease second;
    LocalAttachWaitOutcome outcome;
    if (attached) {
        second = std::move(*attached);
        (void) pending.release();
        outcome.result = fiber::common::IoErr::None;
        outcome.stream_id = second->stream_id();
    } else {
        outcome.result = attached.error();
    }
    while (!action_done) {
        co_await fiber::async::sleep(std::chrono::milliseconds(1));
    }

    outcome.wait_observed = wait_observed;
    outcome.waiter_count = connection.gate().waiter_count();
    outcome.next_stream_id = connection.next_local_stream_id_;
    outcome.state = connection.state();

    if (second) {
        second->close(fiber::common::IoErr::Canceled);
        connection.try_release_stream(*second);
        second.reset();
    }
    if (first) {
        if (first->attached_to_connection()) {
            first->close(fiber::common::IoErr::Canceled);
            connection.try_release_stream(*first);
        }
        first.reset();
    }
    connection.request_stop();
    co_await connection.stop_and_join();

    promise->set_value(outcome);
    fiber::event::EventLoop::current().stop();
    co_return;
}

LocalAttachWaitOutcome execute_local_attach_wait(std::uint32_t initial_limit, bool open_first_stream,
                                                 LocalAttachWakeAction action, std::chrono::milliseconds timeout) {
    fiber::event::EventLoopGroup group(1);
    auto promise = std::make_shared<std::promise<LocalAttachWaitOutcome>>();
    auto future = promise->get_future();

    group.start();
    fiber::async::spawn(group.at(0), [promise, initial_limit, open_first_stream, action, timeout]() mutable {
        return run_local_attach_wait(std::move(promise), initial_limit, open_first_stream, action, timeout);
    });

    if (future.wait_for(std::chrono::seconds(2)) != std::future_status::ready) {
        group.stop();
        group.join();
        ADD_FAILURE() << "Timed out waiting for local HTTP/2 stream attach";
        return {};
    }

    LocalAttachWaitOutcome outcome = future.get();
    group.join();
    return outcome;
}

struct LocalAttachFifoOutcome {
    std::array<fiber::common::IoErr, 2> results{fiber::common::IoErr::Unknown, fiber::common::IoErr::Unknown};
    std::array<std::uint32_t, 2> stream_ids{};
    std::array<std::size_t, 2> completion_order{};
    fiber::common::IoErr barging_result = fiber::common::IoErr::Unknown;
    std::size_t waiter_count = 0;
    bool both_queued = false;
    bool first_granted_alone = false;
};

DetachedTask run_fifo_local_attach(ControlHttp2Connection *connection, std::size_t index,
                                   LocalAttachFifoOutcome *outcome,
                                   std::array<fiber::http::Http2Stream::Lease, 2> *leases, std::array<bool, 2> *done,
                                   std::size_t *completion_count) {
    std::unique_ptr<TestHttp2StreamOwner> owner(TestHttp2StreamOwner::create_owner());
    FIBER_ASSERT(owner != nullptr);

    auto attached = co_await connection->gate().attach(owner->stream, std::chrono::seconds(1));
    if (attached) {
        (*leases)[index] = std::move(*attached);
        (void) owner.release();
        outcome->results[index] = fiber::common::IoErr::None;
        outcome->stream_ids[index] = (*leases)[index]->stream_id();
        outcome->completion_order[index] = ++(*completion_count);
    } else {
        outcome->results[index] = attached.error();
    }
    (*done)[index] = true;
    co_return;
}

DetachedTask run_local_attach_fifo(std::shared_ptr<std::promise<LocalAttachFifoOutcome>> promise) {
    fiber::http::Http2Connection::Options options;
    options.role = fiber::http::Http2Connection::ConnectionRole::Client;
    auto transport =
            std::make_unique<FakeHttpTransport>(std::vector<std::string>{}, std::vector<size_t>{}, true, false);
    auto *fake_transport = transport.get();
    ControlHttp2Connection connection(std::move(transport), fake_transport, options);
    FIBER_ASSERT(connection.apply_settings_parameter(0x3, 0).ok());

    LocalAttachFifoOutcome outcome;
    std::array<fiber::http::Http2Stream::Lease, 2> leases;
    std::array<bool, 2> done{};
    std::size_t completion_count = 0;
    fiber::async::spawn(
            [&]() { return run_fifo_local_attach(&connection, 0, &outcome, &leases, &done, &completion_count); });
    fiber::async::spawn(
            [&]() { return run_fifo_local_attach(&connection, 1, &outcome, &leases, &done, &completion_count); });

    for (int i = 0; i < 50 && connection.gate().waiter_count() != 2; ++i) {
        co_await fiber::async::sleep(std::chrono::milliseconds(1));
    }
    outcome.both_queued = connection.gate().waiter_count() == 2;

    FIBER_ASSERT(connection.apply_settings_parameter(0x3, 1).ok());
    std::unique_ptr<TestHttp2StreamOwner> barging_owner(TestHttp2StreamOwner::create_owner());
    FIBER_ASSERT(barging_owner != nullptr);
    auto barging = connection.gate().try_attach(barging_owner->stream);
    outcome.barging_result = barging ? fiber::common::IoErr::None : barging.error();
    if (barging) {
        (void) barging_owner.release();
        barging->get()->close(fiber::common::IoErr::Canceled);
        connection.try_release_stream(**barging);
        barging->reset();
    }
    for (int i = 0; i < 50 && !done[0] && !done[1]; ++i) {
        co_await fiber::async::sleep(std::chrono::milliseconds(1));
    }
    outcome.first_granted_alone = done[0] && !done[1] && connection.gate().waiter_count() == 1;

    if (leases[0]) {
        leases[0]->close(fiber::common::IoErr::Canceled);
        connection.try_release_stream(*leases[0]);
        leases[0].reset();
    }
    for (int i = 0; i < 50 && (!done[0] || !done[1]); ++i) {
        co_await fiber::async::sleep(std::chrono::milliseconds(1));
    }

    if (leases[1]) {
        leases[1]->close(fiber::common::IoErr::Canceled);
        connection.try_release_stream(*leases[1]);
        leases[1].reset();
    }
    connection.request_stop();
    co_await connection.stop_and_join();
    while (!done[0] || !done[1]) {
        co_await fiber::async::sleep(std::chrono::milliseconds(1));
    }

    outcome.waiter_count = connection.gate().waiter_count();
    promise->set_value(outcome);
    fiber::event::EventLoop::current().stop();
    co_return;
}

LocalAttachFifoOutcome execute_local_attach_fifo() {
    fiber::event::EventLoopGroup group(1);
    auto promise = std::make_shared<std::promise<LocalAttachFifoOutcome>>();
    auto future = promise->get_future();

    group.start();
    fiber::async::spawn(group.at(0), [promise]() mutable { return run_local_attach_fifo(std::move(promise)); });

    if (future.wait_for(std::chrono::seconds(2)) != std::future_status::ready) {
        group.stop();
        group.join();
        ADD_FAILURE() << "Timed out waiting for FIFO local HTTP/2 stream attaches";
        return {};
    }

    LocalAttachFifoOutcome outcome = future.get();
    group.join();
    return outcome;
}

struct ClientExchangeAttachWaitOutcome {
    fiber::common::IoResult<void> first_result;
    fiber::common::IoResult<void> second_result;
    std::uint32_t first_stream_id = 0;
    std::uint32_t second_stream_id = 0;
    std::uint32_t next_stream_id = 0;
    std::size_t waiter_count = 0;
    bool wait_observed = false;
};

DetachedTask release_client_exchange_stream(ControlHttp2Connection *connection,
                                            fiber::http::ClientHttp2Exchange *exchange, bool *wait_observed,
                                            bool *action_done) {
    co_await fiber::async::sleep(std::chrono::milliseconds(2));
    *wait_observed = connection->gate().waiter_count() == 1;
    (void) exchange->abort();
    *action_done = true;
    co_return;
}

DetachedTask run_client_exchange_attach_wait(std::shared_ptr<std::promise<ClientExchangeAttachWaitOutcome>> promise,
                                             bool release_first, std::chrono::milliseconds timeout) {
    fiber::http::Http2Connection::Options options;
    options.role = fiber::http::Http2Connection::ConnectionRole::Client;
    options.local_concurrent_streams_limit = 1;
    auto transport =
            std::make_unique<FakeHttpTransport>(std::vector<std::string>{}, std::vector<size_t>{}, true, false);
    auto *fake_transport = transport.get();
    ControlHttp2Connection connection(std::move(transport), fake_transport, options);

    ClientExchangeAttachWaitOutcome outcome;
    fiber::http::ClientHttp2Exchange first_exchange(connection.gate());
    outcome.first_result = co_await first_exchange.send_request_header(
            {
                    .method = fiber::http::HttpMethod::Get,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/first",
            },
            true, std::chrono::seconds(1));
    outcome.first_stream_id = first_exchange.stream_id();

    bool action_done = !release_first;
    if (release_first) {
        fiber::async::spawn([&]() {
            return release_client_exchange_stream(&connection, &first_exchange, &outcome.wait_observed, &action_done);
        });
    }

    fiber::http::ClientHttp2Exchange second_exchange(connection.gate());
    outcome.second_result = co_await second_exchange.send_request_header(
            {
                    .method = fiber::http::HttpMethod::Get,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/second",
            },
            true, timeout);
    outcome.second_stream_id = second_exchange.stream_id();
    while (!action_done) {
        co_await fiber::async::sleep(std::chrono::milliseconds(1));
    }

    outcome.next_stream_id = connection.next_local_stream_id_;
    outcome.waiter_count = connection.gate().waiter_count();
    if (second_exchange.stream()) {
        (void) second_exchange.abort();
    }
    if (first_exchange.stream() && first_exchange.stream()->attached_to_connection()) {
        (void) first_exchange.abort();
    }
    co_await fiber::async::sleep(std::chrono::milliseconds(2));
    connection.request_stop();
    co_await connection.stop_and_join();

    promise->set_value(std::move(outcome));
    fiber::event::EventLoop::current().stop();
    co_return;
}

ClientExchangeAttachWaitOutcome execute_client_exchange_attach_wait(bool release_first,
                                                                    std::chrono::milliseconds timeout) {
    fiber::event::EventLoopGroup group(1);
    auto promise = std::make_shared<std::promise<ClientExchangeAttachWaitOutcome>>();
    auto future = promise->get_future();

    group.start();
    fiber::async::spawn(group.at(0), [promise, release_first, timeout]() mutable {
        return run_client_exchange_attach_wait(std::move(promise), release_first, timeout);
    });

    if (future.wait_for(std::chrono::seconds(2)) != std::future_status::ready) {
        group.stop();
        group.join();
        ADD_FAILURE() << "Timed out waiting for ClientHttp2Exchange stream capacity";
        return {};
    }

    ClientExchangeAttachWaitOutcome outcome = future.get();
    group.join();
    return outcome;
}

DetachedTask run_keepalive_connection(std::shared_ptr<std::promise<KeepaliveRunOutcome>> promise,
                                      std::vector<ScriptedReadTransport::ReadAction> actions,
                                      fiber::http::Http2Connection::Options options = {},
                                      bool inspect_idle_release = false) {
    auto transport = std::make_unique<ScriptedReadTransport>(std::move(actions));
    auto *transport_impl = transport.get();
    KeepaliveHttp2Connection connection(std::move(transport), transport_impl, options);

    KeepaliveRunOutcome outcome;
    if (inspect_idle_release) {
        co_await fiber::async::sleep(std::chrono::milliseconds(5));
        outcome.read_buffer_released = !connection.read_buffer_allocated();
        connection.shutdown(fiber::common::IoErr::None);
    }
    outcome.result = co_await connection.close_gate().join();
    outcome.written = options.role == fiber::http::Http2Connection::ConnectionRole::Client
                              ? strip_client_initial_flight(connection.written())
                              : connection.written();
    outcome.state = connection.current_state();
    outcome.transport_close_count = connection.transport_close_count();
    outcome.wait_readable_call_count = transport_impl->wait_readable_call_count();
    outcome.read_into_call_count = transport_impl->read_into_call_count();
    promise->set_value(std::move(outcome));
    fiber::event::EventLoop::current().stop();
    co_return;
}

KeepaliveRunOutcome execute_keepalive_connection(std::vector<ScriptedReadTransport::ReadAction> actions,
                                                 fiber::http::Http2Connection::Options options = {},
                                                 bool inspect_idle_release = false) {
    fiber::event::EventLoopGroup group(1);
    auto promise = std::make_shared<std::promise<KeepaliveRunOutcome>>();
    auto future = promise->get_future();

    group.start();
    fiber::async::spawn(group.at(0), [promise = std::move(promise), actions = std::move(actions), options,
                                      inspect_idle_release]() mutable {
        return run_keepalive_connection(std::move(promise), std::move(actions), options, inspect_idle_release);
    });

    auto status = future.wait_for(std::chrono::seconds(2));
    if (status != std::future_status::ready) {
        group.stop();
        group.join();
        ADD_FAILURE() << "Timed out waiting for http2 keepalive task";
        return {};
    }

    KeepaliveRunOutcome outcome = future.get();
    group.join();
    return outcome;
}

DetachedTask run_retained_stream_connection(std::shared_ptr<std::promise<RetainedStreamOutcome>> promise,
                                            fiber::http::Http2Connection::Options options = {}) {
    auto transport =
            std::make_unique<FakeHttpTransport>(std::vector<std::string>{}, std::vector<size_t>{}, true, false);
    auto *fake_transport = transport.get();
    std::optional<fiber::http::Http2Stream::Lease> retained_stream;
    ControlHttp2Connection connection(std::move(transport), fake_transport, options);

    fiber::async::spawn([&connection, fake_transport, &retained_stream]() -> DetachedTask {
        fiber::http::Http2Stream *stream = nullptr;
        for (int i = 0; i < 20 && !stream; ++i) {
            stream = connection.open_stream(1);
            if (!stream) {
                co_await fiber::async::sleep(std::chrono::milliseconds(1));
            }
        }
        if (stream) {
            retained_stream.emplace(stream->lease());
            connection.request_stop();
        } else {
            connection.request_stop(fiber::common::IoErr::Invalid);
        }
        fake_transport->release_reads();
    });

    RetainedStreamOutcome outcome;
    outcome.result = co_await connection.close_gate().join();
    co_await fiber::async::sleep(std::chrono::milliseconds(1));

    outcome.stream_opened = retained_stream.has_value();
    outcome.stream_registered_after_run = connection.current_has_stream(1);
    if (retained_stream) {
        outcome.lease_valid_after_run = static_cast<bool>(*retained_stream);
        outcome.attached_after_run = retained_stream->get()->attached_to_connection();
        outcome.close_reason = retained_stream->get()->close_reason();
    }

    co_await connection.stop_and_join();
    promise->set_value(std::move(outcome));
    fiber::event::EventLoop::current().stop();
    co_return;
}

RetainedStreamOutcome execute_retained_stream_connection(fiber::http::Http2Connection::Options options = {}) {
    fiber::event::EventLoopGroup group(1);
    auto promise = std::make_shared<std::promise<RetainedStreamOutcome>>();
    auto future = promise->get_future();

    group.start();
    fiber::async::spawn(group.at(0), [promise = std::move(promise), options]() mutable {
        return run_retained_stream_connection(std::move(promise), options);
    });

    auto status = future.wait_for(std::chrono::seconds(2));
    if (status != std::future_status::ready) {
        group.stop();
        group.join();
        ADD_FAILURE() << "Timed out waiting for retained stream task";
        return {};
    }

    RetainedStreamOutcome outcome = future.get();
    group.join();
    return outcome;
}

} // namespace

TEST(Http2ConnectionTest, ReportsPayloadChunksWithFrameOffsets) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        constexpr std::string_view preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        std::string data = make_frame(11, 0xA, 0x1, 1, "hello world");

        std::vector<std::string> chunks = {
                std::string(preface),
                data.substr(0, 12),
                data.substr(12, 4),
                data.substr(16),
        };

        RunOutcome outcome = execute_connection(std::move(chunks));

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_EQ(outcome.chunks.size(), 3U);
        EXPECT_EQ(outcome.chunks[0].header.length, 11U);
        EXPECT_EQ(outcome.chunks[0].offset, 0U);
        EXPECT_EQ(outcome.chunks[0].length, 3U);
        EXPECT_EQ(iobuf_to_string(outcome.chunks[0].payload), "hel");
        EXPECT_EQ(outcome.chunks[1].offset, 3U);
        EXPECT_EQ(outcome.chunks[1].length, 4U);
        EXPECT_EQ(iobuf_to_string(outcome.chunks[1].payload), "lo w");
        EXPECT_EQ(outcome.chunks[2].offset, 7U);
        EXPECT_EQ(outcome.chunks[2].length, 4U);
        EXPECT_EQ(iobuf_to_string(outcome.chunks[2].payload), "orld");
    });
}

TEST(Http2ConnectionTest, AllowsClientsToParseFramesWithoutPeerPreface) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;

        std::string data = make_frame(4, 0xA, 0x1, 1, "pong");
        RunOutcome outcome = execute_connection({data}, options);

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_EQ(outcome.chunks.size(), 1U);
        EXPECT_EQ(static_cast<std::uint8_t>(outcome.chunks[0].header.type), 0xAU);
        EXPECT_EQ(outcome.chunks[0].offset, 0U);
        EXPECT_EQ(outcome.chunks[0].length, 4U);
        EXPECT_EQ(iobuf_to_string(outcome.chunks[0].payload), "pong");
    });
}

TEST(Http2ConnectionTest, StartDrivesIoAndNotifiesClosureWithoutRunCoroutine) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        struct CallbackContext {
            std::promise<fiber::common::IoResult<void>> *promise = nullptr;
            fiber::http::Http2Connection::State state = fiber::http::Http2Connection::State::Init;
        };

        fiber::event::EventLoopGroup group(1);
        std::promise<fiber::common::IoResult<void>> promise;
        auto future = promise.get_future();
        CallbackContext callback_ctx{.promise = &promise};
        group.start();
        fiber::async::spawn(group.at(0), [&callback_ctx]() -> fiber::async::DetachedTask {
            fiber::http::Http2Connection::Options options;
            options.role = fiber::http::Http2Connection::ConnectionRole::Client;
            auto connection = std::make_unique<TestHttp2Connection>(options, &test_http2_stream_factory(),
                                                                    TestHttp2StreamFactory::ops());
            fiber::http::Http2CloseGate gate(fiber::event::EventLoop::current(), *connection);
            connection->observe_close_gate(gate);
            auto transport = std::make_unique<FakeHttpTransport>(std::vector<std::string>{});
            const auto err = connection->start(std::move(transport));
            fiber::http::Http2Connection::CloseResult result;
            if (err == fiber::common::IoErr::None ||
                connection->state() == fiber::http::Http2Connection::State::Closed) {
                result = co_await gate.join();
            } else {
                result = std::unexpected(err);
            }
            callback_ctx.state = connection->state();
            connection.reset();
            callback_ctx.promise->set_value(std::move(result));
            fiber::event::EventLoop::current().stop();
            co_return;
        });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        EXPECT_TRUE(future.get().has_value());
        group.join();
        EXPECT_EQ(callback_ctx.state, fiber::http::Http2Connection::State::Closed);
    });
}

// A readiness callback drains the transport until it tests not ready: no
// further read is spent to learn it ran dry.
TEST(Http2ConnectionTest, ReadinessCallbackDrainsTransportUntilNotReady) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        auto promise = std::make_shared<std::promise<RunOutcome>>();
        auto future = promise->get_future();
        group.start();
        fiber::async::spawn(group.at(0), [promise]() -> fiber::async::DetachedTask {
            fiber::http::Http2Connection::Options options;
            options.role = fiber::http::Http2Connection::ConnectionRole::Client;
            std::vector<std::string> chunks{
                    make_frame(3, 0xA, 0x0, 1, "one"),
                    make_frame(3, 0xA, 0x0, 1, "two"),
            };
            auto transport = std::make_unique<FakeHttpTransport>(std::move(chunks), std::vector<size_t>{}, true, true);
            FakeHttpTransport *transport_impl = transport.get();
            RecordingHttp2Connection connection(std::move(transport), options);

            co_await fiber::async::sleep(std::chrono::milliseconds(1));
            transport_impl->release_reads();

            RunOutcome outcome;
            outcome.chunks = connection.chunks();
            outcome.read_into_call_count = transport_impl->read_into_call_count();
            connection.shutdown();
            outcome.result = co_await connection.close_gate().join();
            promise->set_value(std::move(outcome));
            fiber::event::EventLoop::current().stop();
        });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        RunOutcome outcome = future.get();
        group.join();
        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_EQ(outcome.chunks.size(), 2U);
        EXPECT_EQ(iobuf_to_string(outcome.chunks[0].payload), "one");
        EXPECT_EQ(iobuf_to_string(outcome.chunks[1].payload), "two");
        EXPECT_EQ(outcome.read_into_call_count, 2U);
    });
}

TEST(Http2ConnectionTest, ReportsZeroLengthFrames) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;

        std::string data = make_frame(0, 0xA, 0x0, 1, "");
        RunOutcome outcome = execute_connection({data}, options);

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_EQ(outcome.chunks.size(), 1U);
        EXPECT_EQ(static_cast<std::uint8_t>(outcome.chunks[0].header.type), 0xAU);
        EXPECT_EQ(outcome.chunks[0].offset, 0U);
        EXPECT_EQ(outcome.chunks[0].length, 0U);
        EXPECT_EQ(outcome.chunks[0].payload.readable(), 0U);
        EXPECT_EQ(outcome.wait_readable_call_count, 0U);
        EXPECT_EQ(outcome.read_into_call_count, 2U);
    });
}

TEST(Http2ConnectionTest, ConsumesManyZeroLengthFramesInSingleRead) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string input(kClientConnectionPreface);
        for (std::size_t i = 0; i < 128; ++i) {
            input += make_frame(0, 0xA, 0x0, 1, {});
        }

        RunOutcome outcome = execute_connection({std::move(input)});

        ASSERT_TRUE(outcome.result.has_value());
        EXPECT_EQ(outcome.chunks.size(), 128U);
    });
}

TEST(Http2ConnectionTest, ReschedulesAcrossInboundByteBudgetWithoutSplittingFrames) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        constexpr std::size_t kFrameSize = 10 * 1024;
        constexpr std::size_t kPayloadSize = kFrameSize - 9;
        constexpr std::size_t kFramesPerChunk = 10;
        constexpr std::size_t kChunkSize = kFramesPerChunk * kFrameSize; // 100 KiB
        constexpr std::size_t kChunkCount = 4; // 400 KiB (> 256 KiB per-pump byte budget)

        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        options.read_buffer_size = kChunkSize;

        // Chunk 3 crosses the 256 KiB per-pump byte budget mid-chunk (at 200 ->
        // 300 KiB). Every frame already read into the buffer must be consumed
        // whole without splitting on the budget boundary before rescheduling.
        std::vector<std::string> chunks;
        chunks.reserve(kChunkCount);
        for (std::size_t c = 0; c < kChunkCount; ++c) {
            std::string chunk;
            chunk.reserve(kChunkSize);
            for (std::size_t f = 0; f < kFramesPerChunk; ++f) {
                const char fill = static_cast<char>('a' + ((c * kFramesPerChunk + f) % 26));
                chunk += make_frame(kPayloadSize, 0xA, 0x0, 1, std::string(kPayloadSize, fill));
            }
            chunks.push_back(std::move(chunk));
        }

        RunOutcome outcome = execute_connection(std::move(chunks), options);

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_EQ(outcome.chunks.size(), kChunkCount * kFramesPerChunk);
        EXPECT_EQ(outcome.read_into_call_count, kChunkCount + 1);
        for (std::size_t i = 0; i < outcome.chunks.size(); ++i) {
            EXPECT_EQ(outcome.chunks[i].offset, 0U);
            EXPECT_EQ(outcome.chunks[i].length, kPayloadSize);
            EXPECT_EQ(outcome.chunks[i].payload.readable(), kPayloadSize);
        }
    });
}

TEST(Http2ConnectionTest, ReallocatesReadBufferWhenPayloadIsRetained) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;

        std::string first = make_frame(3, 0xA, 0x0, 1, "abc");
        std::string second = make_frame(4, 0xA, 0x0, 1, "wxyz");

        RunOutcome outcome = execute_connection({first, second}, options);

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_EQ(outcome.chunks.size(), 2U);
        EXPECT_EQ(iobuf_to_string(outcome.chunks[0].payload), "abc");
        EXPECT_EQ(iobuf_to_string(outcome.chunks[1].payload), "wxyz");
        EXPECT_EQ(outcome.wait_readable_call_count, 0U);
        EXPECT_EQ(outcome.read_into_call_count, 3U);
    });
}

TEST(Http2ConnectionTest, RejectsPrefaceMismatch) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::vector<std::string> chunks = {
                "PRI * HTTP/1.1\r\n\r\nSM\r\n\r\n",
        };

        RunOutcome outcome = execute_connection(std::move(chunks));

        ASSERT_FALSE(outcome.result.has_value());
        EXPECT_EQ(outcome.result.error(), fiber::common::IoErr::Invalid);
        EXPECT_TRUE(outcome.chunks.empty());
    });
}

TEST(Http2ConnectionTest, RejectsFramesLargerThanConfiguredMax) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        options.max_frame_size = 3;

        std::string frame = make_frame(4, 0xA, 0x0, 1, "data");
        RunOutcome outcome = execute_connection({frame}, options);

        ASSERT_FALSE(outcome.result.has_value());
        EXPECT_EQ(outcome.result.error(), fiber::common::IoErr::Invalid);
        EXPECT_TRUE(outcome.chunks.empty());
    });
}

TEST(Http2ConnectionTest, PropagatesPayloadCallbackErrors) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;

        std::string frame = make_frame(4, 0xA, 0x0, 1, "data");
        RunOutcome outcome = execute_connection({frame}, options, fiber::common::IoErr::Busy);

        ASSERT_FALSE(outcome.result.has_value());
        EXPECT_EQ(outcome.result.error(), fiber::common::IoErr::Busy);
        ASSERT_EQ(outcome.chunks.size(), 1U);
        EXPECT_EQ(iobuf_to_string(outcome.chunks[0].payload), "data");
    });
}

TEST(Http2ConnectionTest, SettingsFrameUpdatesPeerStateAndSendsAck) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        options.initial_connection_recv_window = 65535;

        std::string payload;
        payload.push_back('\0');
        payload.push_back('\x4');
        payload.push_back('\0');
        payload.push_back('\x01');
        payload.push_back('\x11');
        payload.push_back('\x70');
        payload.push_back('\0');
        payload.push_back('\x5');
        payload.push_back('\0');
        payload.push_back('\0');
        payload.push_back('\x80');
        payload.push_back('\0');
        std::string settings = make_frame(static_cast<std::uint32_t>(payload.size()), 0x4, 0x0, 0, payload);

        ControlRunOutcome outcome = execute_control_connection(
                {settings}, [](ControlHttp2Connection &, fiber::http::Http2Stream *, fiber::http::Http2Stream *) {},
                options, true, true, true);

        ASSERT_TRUE(outcome.result.has_value());
        EXPECT_EQ(outcome.peer_max_frame_size, 32768U);
        EXPECT_EQ(outcome.stream1_send_window, 70000);
        EXPECT_EQ(outcome.stream3_send_window, 70000);
        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        ASSERT_EQ(frames.size(), 1U) << describe_frames(frames);
        EXPECT_EQ(frames[0].type, 0x4);
        EXPECT_EQ(frames[0].flags, 0x1);
        EXPECT_EQ(frames[0].stream_id, 0U);
        EXPECT_TRUE(frames[0].payload.empty());
    });
}

TEST(Http2ConnectionTest, InitialStreamWindowOverflowIsConnectionFatal) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;

        std::string payload("\0\x04\x7f\xff\xff\xff", 6);
        ControlRunOutcome outcome = execute_control_connection(
                {make_frame(6, 0x4, 0x0, 0, payload)},
                [](ControlHttp2Connection &, fiber::http::Http2Stream *stream1, fiber::http::Http2Stream *) {
                    ASSERT_NE(stream1, nullptr);
                    stream1->send_window_ = 0x7fffffff;
                },
                options);

        ASSERT_FALSE(outcome.result.has_value());
        EXPECT_EQ(outcome.result.error(), fiber::common::IoErr::Invalid);
    });
}

TEST(Http2ConnectionTest, PingFrameRepliesWithAckAndSamePayload) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;

        std::string ping = make_frame(8, 0x6, 0x0, 0, "12345678");
        ControlRunOutcome outcome = execute_control_connection({ping}, {}, options);

        ASSERT_TRUE(outcome.result.has_value());
        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        ASSERT_EQ(frames.size(), 1U) << describe_frames(frames);
        EXPECT_EQ(frames[0].type, 0x6);
        EXPECT_EQ(frames[0].flags, 0x1);
        EXPECT_EQ(frames[0].stream_id, 0U);
        EXPECT_EQ(frames[0].payload, "12345678");
    });
}

TEST(Http2ConnectionTest, ReadTimeoutSendsKeepalivePingAndAckClearsOutstanding) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        options.read_timeout = std::chrono::milliseconds(10);

        std::string keepalive_payload(8, '\0');
        keepalive_payload[7] = '\x01';
        std::string ack = make_frame(8, 0x6, 0x1, 0, keepalive_payload);

        KeepaliveRunOutcome outcome = execute_keepalive_connection(
                {
                        {.kind = ScriptedReadTransport::ReadActionKind::TimedOut, .data = {}},
                        {.kind = ScriptedReadTransport::ReadActionKind::Chunk, .data = ack},
                        {.kind = ScriptedReadTransport::ReadActionKind::Eof, .data = {}},
                },
                options);

        ASSERT_TRUE(outcome.result.has_value());
        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        ASSERT_EQ(frames.size(), 1U) << describe_frames(frames);
        EXPECT_EQ(frames[0].type, 0x6);
        EXPECT_EQ(frames[0].flags, 0x0);
        EXPECT_EQ(frames[0].stream_id, 0U);
        EXPECT_EQ(frames[0].payload, keepalive_payload);
        EXPECT_EQ(outcome.wait_readable_call_count, 0U);
        EXPECT_EQ(outcome.read_into_call_count, 3U);
    });
}

TEST(Http2ConnectionTest, SecondReadTimeoutWithoutPingAckClosesConnection) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        options.read_timeout = std::chrono::milliseconds(10);

        KeepaliveRunOutcome outcome = execute_keepalive_connection(
                {
                        {.kind = ScriptedReadTransport::ReadActionKind::TimedOut, .data = {}},
                        {.kind = ScriptedReadTransport::ReadActionKind::TimedOut, .data = {}},
                },
                options);

        ASSERT_FALSE(outcome.result.has_value());
        EXPECT_EQ(outcome.result.error(), fiber::common::IoErr::TimedOut);
        EXPECT_EQ(outcome.wait_readable_call_count, 0U);
        EXPECT_EQ(outcome.read_into_call_count, 2U);
    });
}

// Inbound bytes that are not the PING ACK still settle the outstanding probe:
// any traffic is proof of life, and the idle window restarts from it, so the
// connection survives to send a second probe before eventually timing out.
TEST(Http2ConnectionTest, AnyInboundDataSettlesOutstandingKeepalivePing) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        options.read_timeout = std::chrono::milliseconds(5);

        std::string settings_ack = make_frame(0, 0x4, 0x1, 0, {});
        KeepaliveRunOutcome outcome = execute_keepalive_connection(
                {
                        {.kind = ScriptedReadTransport::ReadActionKind::TimedOut, .data = {}},
                        {.kind = ScriptedReadTransport::ReadActionKind::Chunk, .data = std::move(settings_ack)},
                        {.kind = ScriptedReadTransport::ReadActionKind::TimedOut, .data = {}},
                },
                options);

        ASSERT_FALSE(outcome.result.has_value());
        EXPECT_EQ(outcome.result.error(), fiber::common::IoErr::TimedOut);
        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        ASSERT_EQ(frames.size(), 2U) << describe_frames(frames);
        EXPECT_EQ(frames[0].type, 0x6);
        EXPECT_EQ(frames[0].flags, 0x0);
        EXPECT_EQ(frames[1].type, 0x6);
        EXPECT_EQ(frames[1].flags, 0x0);
        EXPECT_EQ(frames[1].payload.back(), '\x02');
        EXPECT_EQ(outcome.wait_readable_call_count, 0U);
        EXPECT_EQ(outcome.read_into_call_count, 3U);
    });
}

TEST(Http2ConnectionTest, WindowUpdateIncreasesConnectionAndStreamSendWindow) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        options.initial_connection_recv_window = 65535;

        std::string stream_update_payload;
        stream_update_payload.push_back('\0');
        stream_update_payload.push_back('\0');
        stream_update_payload.push_back('\0');
        stream_update_payload.push_back('\x64');
        std::string conn_update_payload;
        conn_update_payload.push_back('\0');
        conn_update_payload.push_back('\0');
        conn_update_payload.push_back('\0');
        conn_update_payload.push_back('\x32');

        ControlRunOutcome outcome = execute_control_connection(
                {make_frame(4, 0x8, 0x0, 1, stream_update_payload), make_frame(4, 0x8, 0x0, 0, conn_update_payload)},
                [](ControlHttp2Connection &, fiber::http::Http2Stream *, fiber::http::Http2Stream *) {}, options, true,
                true, true);

        ASSERT_TRUE(outcome.result.has_value());
        EXPECT_EQ(outcome.stream1_send_window, 65635);
        EXPECT_EQ(outcome.conn_send_window, 65585);
    });
}

TEST(Http2ConnectionTest, ZeroIncrementWindowUpdateOnStreamSendsRstStream) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;

        std::string payload(4, '\0');
        ControlRunOutcome outcome = execute_control_connection({make_frame(4, 0x8, 0x0, 1, payload)}, {}, options);

        ASSERT_TRUE(outcome.result.has_value());
        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        ASSERT_EQ(frames.size(), 1U) << describe_frames(frames);
        EXPECT_EQ(frames[0].type, 0x3);
        EXPECT_EQ(frames[0].stream_id, 1U);
        ASSERT_EQ(frames[0].payload.size(), 4U);
        EXPECT_EQ(static_cast<unsigned char>(frames[0].payload[3]), 0x1U);
    });
}

TEST(Http2ConnectionTest, RstStreamClosesActiveStream) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        options.initial_connection_recv_window = 65535;

        std::string payload(4, '\0');
        payload[3] = '\x8';
        ControlRunOutcome outcome = execute_control_connection(
                {make_frame(4, 0x3, 0x0, 1, payload)},
                [](ControlHttp2Connection &, fiber::http::Http2Stream *, fiber::http::Http2Stream *) {}, options, true,
                true, true);

        ASSERT_TRUE(outcome.result.has_value());
        EXPECT_FALSE(outcome.stream1_registered);
    });
}

// Peer-initiated streams only exist on a server now: a client has no
// peer-stream factory, so these cases run against stream 1 of a server.
TEST(Http2ConnectionTest, HeadersCreatePeerStreamAndOpenIt) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Server;

        ControlRunOutcome outcome = execute_control_connection(
                {std::string(kClientConnectionPreface), make_frame(1, 0x1, 0x4, 1, std::string("\x82", 1))}, {},
                options, false, true, true);

        ASSERT_TRUE(outcome.result.has_value());
        EXPECT_TRUE(outcome.peer_stream_registered);
        EXPECT_FALSE(outcome.peer_stream_remote_end_stream);
    });
}

TEST(Http2ConnectionTest, HeadersWithContinuationCompleteExistingLocalStreamHeaders) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;

        ControlRunOutcome outcome = execute_control_connection(
                {make_frame(1, 0x1, 0x0, 1, std::string("\x82", 1)),
                 make_frame(1, 0x9, 0x4, 1, std::string("\x84", 1))},
                [](ControlHttp2Connection &, fiber::http::Http2Stream *, fiber::http::Http2Stream *) {}, options, false,
                true, true);

        ASSERT_TRUE(outcome.result.has_value());
        EXPECT_TRUE(outcome.stream1_registered);
        EXPECT_FALSE(outcome.stream1_remote_end_stream);
    });
}

TEST(Http2ConnectionTest, HeadersWithEndStreamCreateHalfClosedRemoteStream) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Server;

        ControlRunOutcome outcome =
                execute_control_connection({std::string(kClientConnectionPreface), make_frame(0, 0x1, 0x5, 1, "")}, {},
                                           options, false, true, true);

        ASSERT_TRUE(outcome.result.has_value());
        EXPECT_TRUE(outcome.peer_stream_registered);
        EXPECT_TRUE(outcome.peer_stream_remote_end_stream);
    });
}

TEST(Http2ConnectionTest, HeadersWithEndStreamContinuationCloseRemoteStreamAfterBlockComplete) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Server;

        ControlRunOutcome outcome = execute_control_connection({std::string(kClientConnectionPreface),
                                                                make_frame(1, 0x1, 0x1, 1, std::string("\x82", 1)),
                                                                make_frame(1, 0x9, 0x4, 1, std::string("\x84", 1))},
                                                               {}, options, false, true, true);

        ASSERT_TRUE(outcome.result.has_value());
        EXPECT_TRUE(outcome.peer_stream_registered);
        EXPECT_TRUE(outcome.peer_stream_remote_end_stream);
    });
}

TEST(Http2ConnectionTest, TrailerHeadersRequireEndStream) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Server;

        ControlRunOutcome outcome = execute_control_connection({std::string(kClientConnectionPreface),
                                                                make_frame(1, 0x1, 0x4, 1, std::string("\x82", 1)),
                                                                make_frame(1, 0x1, 0x4, 1, std::string("\x84", 1))},
                                                               {}, options);

        ASSERT_TRUE(outcome.result.has_value());
    });
}

TEST(Http2ConnectionTest, TrailerHeadersWithContinuationCloseRemoteStream) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Server;

        ControlRunOutcome outcome = execute_control_connection({std::string(kClientConnectionPreface),
                                                                make_frame(1, 0x1, 0x4, 1, std::string("\x82", 1)),
                                                                make_frame(1, 0x1, 0x1, 1, std::string("\x84", 1)),
                                                                make_frame(1, 0x9, 0x4, 1, std::string("\x86", 1))},
                                                               {}, options, false, true, true);

        ASSERT_TRUE(outcome.result.has_value());
        EXPECT_TRUE(outcome.peer_stream_registered);
        EXPECT_TRUE(outcome.peer_stream_remote_end_stream);
    });
}

TEST(Http2ConnectionTest, GoawayClosesOnlyLocalStreamsAfterLastStreamId) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        options.initial_connection_recv_window = 65535;

        std::string payload(8, '\0');
        payload[3] = '\x1';
        ControlRunOutcome outcome = execute_control_connection(
                {make_frame(8, 0x7, 0x0, 0, payload)},
                [](ControlHttp2Connection &, fiber::http::Http2Stream *, fiber::http::Http2Stream *) {}, options, true,
                true, true);

        ASSERT_TRUE(outcome.result.has_value());
        EXPECT_TRUE(outcome.stream1_registered);
        EXPECT_FALSE(outcome.stream1_remote_end_stream);
        EXPECT_FALSE(outcome.stream1_remote_rst);
        EXPECT_FALSE(outcome.stream3_registered);

        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        ASSERT_EQ(frames.size(), 1U) << describe_frames(frames);
        EXPECT_EQ(frames[0].type, 0x7);
        EXPECT_EQ(frames[0].stream_id, 0U);
        ASSERT_EQ(frames[0].payload.size(), 8U);
        EXPECT_EQ(static_cast<unsigned char>(frames[0].payload[3]), 0x0U);
        EXPECT_EQ(outcome.state, fiber::http::Http2Connection::State::Draining);
        EXPECT_EQ(outcome.transport_close_count, 0U);
    });
}

TEST(Http2ConnectionTest, CloseAllStreamsTraversesOwnedListWhileDetaching) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        TestHttp2Connection connection(options, &test_http2_stream_factory(), TestHttp2StreamFactory::ops());
        connection.state_ = fiber::http::Http2Connection::State::Running;

        auto *owner1 = TestHttp2StreamOwner::create_owner();
        auto *owner3 = TestHttp2StreamOwner::create_owner();
        auto *owner5 = TestHttp2StreamOwner::create_owner();
        ASSERT_NE(owner1, nullptr);
        ASSERT_NE(owner3, nullptr);
        ASSERT_NE(owner5, nullptr);

        auto stream1 = connection.try_attach_local_stream(owner1->stream);
        auto stream3 = connection.try_attach_local_stream(owner3->stream);
        auto stream5 = connection.try_attach_local_stream(owner5->stream);
        ASSERT_TRUE(stream1.has_value());
        ASSERT_TRUE(stream3.has_value());
        ASSERT_TRUE(stream5.has_value());

        connection.close_all_streams(fiber::common::IoErr::NoMem);

        EXPECT_TRUE(connection.streams_.empty());
        EXPECT_TRUE(connection.owned_stream_list_.empty());
        EXPECT_EQ((*stream1)->close_reason(), fiber::common::IoErr::NoMem);
        EXPECT_EQ((*stream3)->close_reason(), fiber::common::IoErr::NoMem);
        EXPECT_EQ((*stream5)->close_reason(), fiber::common::IoErr::NoMem);
        EXPECT_FALSE((*stream1)->attached_to_connection());
        EXPECT_FALSE((*stream3)->attached_to_connection());
        EXPECT_FALSE((*stream5)->attached_to_connection());
    });
}

TEST(Http2ConnectionTest, CloseStreamsAfterGoawayDoesNotSkipAdjacentOwnedStreams) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        TestHttp2Connection connection(options, &test_http2_stream_factory(), TestHttp2StreamFactory::ops());
        connection.state_ = fiber::http::Http2Connection::State::Running;

        auto *owner1 = TestHttp2StreamOwner::create_owner();
        auto *owner3 = TestHttp2StreamOwner::create_owner();
        auto *owner5 = TestHttp2StreamOwner::create_owner();
        ASSERT_NE(owner1, nullptr);
        ASSERT_NE(owner3, nullptr);
        ASSERT_NE(owner5, nullptr);

        auto stream1 = connection.try_attach_local_stream(owner1->stream);
        auto stream3 = connection.try_attach_local_stream(owner3->stream);
        auto stream5 = connection.try_attach_local_stream(owner5->stream);
        ASSERT_TRUE(stream1.has_value());
        ASSERT_TRUE(stream3.has_value());
        ASSERT_TRUE(stream5.has_value());

        connection.close_streams_after_goaway(1);

        EXPECT_NE(connection.streams_.find(1), nullptr);
        EXPECT_EQ(connection.streams_.find(3), nullptr);
        EXPECT_EQ(connection.streams_.find(5), nullptr);
        EXPECT_EQ((*stream1)->close_reason(), fiber::common::IoErr::None);
        EXPECT_EQ((*stream3)->close_reason(), fiber::common::IoErr::Canceled);
        EXPECT_EQ((*stream5)->close_reason(), fiber::common::IoErr::Canceled);

        connection.close_all_streams(fiber::common::IoErr::Canceled);
    });
}

TEST(Http2ConnectionTest, InitialStreamWindowDecreaseUpdatesEveryStream) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        TestHttp2Connection connection(options, &test_http2_stream_factory(), TestHttp2StreamFactory::ops());
        connection.state_ = fiber::http::Http2Connection::State::Running;

        auto *owner1 = TestHttp2StreamOwner::create_owner();
        auto *owner3 = TestHttp2StreamOwner::create_owner();
        ASSERT_NE(owner1, nullptr);
        ASSERT_NE(owner3, nullptr);

        auto stream1 = connection.try_attach_local_stream(owner1->stream);
        auto stream3 = connection.try_attach_local_stream(owner3->stream);
        ASSERT_TRUE(stream1.has_value());
        ASSERT_TRUE(stream3.has_value());
        (*stream3)->send_window_ = 1000;

        EXPECT_TRUE(connection.apply_peer_initial_stream_window(32768).ok());
        EXPECT_EQ((*stream1)->send_window(), 32768);
        EXPECT_EQ((*stream3)->send_window(), -31767);
        EXPECT_EQ(connection.peer_initial_stream_send_window_, 32768);

        connection.close_all_streams(fiber::common::IoErr::Canceled);
    });
}

TEST(Http2ConnectionTest, RejectsInvalidPingLengthAsConnectionError) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;

        ControlRunOutcome outcome = execute_control_connection({make_frame(4, 0x6, 0x0, 0, "pong")}, {}, options);

        ASSERT_FALSE(outcome.result.has_value());
        EXPECT_EQ(outcome.result.error(), fiber::common::IoErr::Invalid);
    });
}

TEST(Http2ConnectionTest, ClientConnectionPrefaceSendsPrefaceSettingsAndWindowUpdate) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        options.max_frame_size = 0x00ffffffU;
        options.local_max_concurrent_streams = 128;
        options.initial_stream_send_window = 65535;
        options.initial_connection_recv_window = 0x7fffffffU;

        ControlRunOutcome outcome = execute_control_connection({}, {}, options, true);

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_GE(outcome.written.size(), kClientConnectionPreface.size());
        EXPECT_EQ(outcome.written.substr(0, kClientConnectionPreface.size()), kClientConnectionPreface);

        std::string_view frames_view(outcome.written.data() + kClientConnectionPreface.size(),
                                     outcome.written.size() - kClientConnectionPreface.size());
        std::vector<EncodedFrame> frames = parse_frames(frames_view);
        ASSERT_EQ(frames.size(), 2U) << describe_frames(frames);
        EXPECT_EQ(frames[0].type, 0x4);
        EXPECT_EQ(frames[0].flags, 0x0);
        EXPECT_EQ(frames[0].stream_id, 0U);
        // Five parameters: the client's ENABLE_PUSH=0 leads the four shared ones
        // (including SETTINGS_MAX_HEADER_LIST_SIZE).
        EXPECT_EQ(frames[0].length, 30U);
        ASSERT_TRUE(parse_settings_parameter(frames[0], 0x2).has_value());
        EXPECT_EQ(*parse_settings_parameter(frames[0], 0x2), 0U);
        ASSERT_TRUE(parse_settings_parameter(frames[0], 0x3).has_value());
        EXPECT_EQ(*parse_settings_parameter(frames[0], 0x3), 128U);
        ASSERT_TRUE(parse_settings_parameter(frames[0], 0x6).has_value());
        EXPECT_EQ(*parse_settings_parameter(frames[0], 0x6), fiber::http::kDefaultMaxHeaderListSize);
        EXPECT_EQ(frames[1].type, 0x8);
        EXPECT_EQ(frames[1].stream_id, 0U);
        EXPECT_EQ(frames[1].length, 4U);

        ASSERT_EQ(frames[1].payload.size(), 4U);
        std::uint32_t increment =
                (static_cast<std::uint32_t>(static_cast<std::uint8_t>(frames[1].payload[0]) & 0x7fU) << 24) |
                (static_cast<std::uint32_t>(static_cast<std::uint8_t>(frames[1].payload[1])) << 16) |
                (static_cast<std::uint32_t>(static_cast<std::uint8_t>(frames[1].payload[2])) << 8) |
                static_cast<std::uint32_t>(static_cast<std::uint8_t>(frames[1].payload[3]));
        EXPECT_EQ(increment, 0x7fffffffU - 65535U);
    });
}

TEST(Http2ConnectionTest, ServerConnectionPrefaceSendsSettingsAndWindowUpdateAfterPeerPreface) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Server;
        options.max_frame_size = 0x00ffffffU;
        options.local_max_concurrent_streams = 1;
        options.initial_stream_send_window = 65535;
        options.initial_connection_recv_window = 0x7fffffffU;

        ControlRunOutcome outcome =
                execute_control_connection({std::string(kClientConnectionPreface)}, {}, options, true);

        ASSERT_TRUE(outcome.result.has_value());
        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        ASSERT_EQ(frames.size(), 2U) << describe_frames(frames);
        EXPECT_EQ(frames[0].type, 0x4);
        EXPECT_EQ(frames[0].flags, 0x0);
        EXPECT_EQ(frames[0].stream_id, 0U);
        EXPECT_EQ(frames[0].length, 24U);
        ASSERT_TRUE(parse_settings_parameter(frames[0], 0x3).has_value());
        EXPECT_EQ(*parse_settings_parameter(frames[0], 0x3), 1U);
        ASSERT_TRUE(parse_settings_parameter(frames[0], 0x6).has_value());
        EXPECT_EQ(*parse_settings_parameter(frames[0], 0x6), fiber::http::kDefaultMaxHeaderListSize);
        EXPECT_EQ(frames[1].type, 0x8);
        EXPECT_EQ(frames[1].stream_id, 0U);
        EXPECT_EQ(frames[1].length, 4U);
    });
}

namespace {

std::uint32_t frame_payload_u32(const EncodedFrame &frame, std::size_t offset = 0) {
    EXPECT_LE(offset + 4U, frame.payload.size());
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < 4U; ++i) {
        value = (value << 8U) | static_cast<std::uint8_t>(frame.payload[offset + i]);
    }
    return value;
}

const EncodedFrame *find_frame(const std::vector<EncodedFrame> &frames, std::uint8_t type,
                               std::uint32_t stream_id) noexcept {
    for (const EncodedFrame &frame: frames) {
        if (frame.type == type && frame.stream_id == stream_id) {
            return &frame;
        }
    }
    return nullptr;
}

struct DrainingRefusalOutcome {
    fiber::common::IoResult<void> close_result;
    bool drain_reached = false;
    bool running_with_stream1 = false;
    fiber::http::Http2Connection::State state_after_refusal = fiber::http::Http2Connection::State::Init;
    bool stream1_remote_end = false;
    std::string written;
};

DetachedTask run_draining_peer_stream_refusal(std::shared_ptr<std::promise<DrainingRefusalOutcome>> promise) {
    DrainingRefusalOutcome outcome;

    std::string opening;
    opening += kClientConnectionPreface;
    opening += make_frame(0, 0x4, 0x0, 0, {});
    opening += build_headers_frame_bytes(1, {{":method", "POST"}, {":path", "/"}}, false);

    auto transport = std::make_unique<FakeHttpTransport>(std::vector<std::string>{std::move(opening)},
                                                         std::vector<size_t>{}, false, true);
    auto *fake_transport = transport.get();

    fiber::http::Http2Connection::Options options;
    options.role = fiber::http::Http2Connection::ConnectionRole::Server;
    ControlHttp2Connection connection(std::move(transport), fake_transport, options);

    for (int i = 0; i < 200 && (connection.current_state() != fiber::http::Http2Connection::State::Running ||
                                !connection.current_has_stream(1));
         ++i) {
        co_await fiber::async::sleep(std::chrono::milliseconds(1));
    }
    outcome.running_with_stream1 = connection.current_state() == fiber::http::Http2Connection::State::Running &&
                                   connection.current_has_stream(1);

    connection.request_graceful_close();
    outcome.drain_reached = connection.current_state() == fiber::http::Http2Connection::State::Draining;

    // A racing peer opens stream 3 after our GOAWAY and even ships body bytes
    // for the refused stream. Both must be handled as stream-level events.
    std::string late;
    late += build_headers_frame_bytes(3, {{":method", "POST"}, {":path", "/late"}}, true);
    late += make_frame(4, 0x0, 0x0, 3, "body");
    fake_transport->append_read_chunk(std::move(late));
    for (int i = 0; i < 50 && !find_frame(parse_frames(connection.written()), 0x3, 3); ++i) {
        co_await fiber::async::sleep(std::chrono::milliseconds(1));
    }
    outcome.state_after_refusal = connection.current_state();

    // The already accepted stream 1 keeps draining normally.
    fake_transport->append_read_chunk(make_frame(1, 0x0, 0x1, 1, "x"));
    co_await fiber::async::sleep(std::chrono::milliseconds(5));
    outcome.stream1_remote_end = connection.current_stream_remote_end_stream(1);

    connection.request_stop();
    outcome.close_result = co_await connection.close_gate().join();
    outcome.written = fake_transport->written();
    promise->set_value(std::move(outcome));
    fiber::event::EventLoop::current().stop();
    co_return;
}

DrainingRefusalOutcome execute_draining_peer_stream_refusal() {
    fiber::event::EventLoopGroup group(1);
    auto promise = std::make_shared<std::promise<DrainingRefusalOutcome>>();
    auto future = promise->get_future();

    group.start();
    fiber::async::spawn(group.at(0), [promise]() mutable { return run_draining_peer_stream_refusal(promise); });

    if (future.wait_for(std::chrono::seconds(2)) != std::future_status::ready) {
        group.stop();
        group.join();
        ADD_FAILURE() << "Timed out waiting for the draining peer stream refusal";
        return {};
    }

    DrainingRefusalOutcome outcome = future.get();
    group.join();
    return outcome;
}

} // namespace

TEST(Http2ConnectionTest, DrainingConnectionRefusesNewPeerStreamWithRstInsteadOfFailing) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        DrainingRefusalOutcome outcome = execute_draining_peer_stream_refusal();

        ASSERT_TRUE(outcome.running_with_stream1);
        ASSERT_TRUE(outcome.drain_reached);

        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        // Our GOAWAY promised everything up to stream 1.
        const EncodedFrame *goaway = find_frame(frames, 0x7, 0);
        ASSERT_NE(goaway, nullptr) << describe_frames(frames);
        EXPECT_EQ(goaway->length, 8U);
        EXPECT_EQ(frame_payload_u32(*goaway, 0) & 0x7fffffffU, 1U);
        EXPECT_EQ(frame_payload_u32(*goaway, 4), 0U);

        // The racing stream 3 was refused as a stream error, not a connection error.
        const EncodedFrame *rst = find_frame(frames, 0x3, 3);
        ASSERT_NE(rst, nullptr) << describe_frames(frames);
        EXPECT_EQ(frame_payload_u32(*rst), 0x7U); // REFUSED_STREAM

        EXPECT_EQ(outcome.state_after_refusal, fiber::http::Http2Connection::State::Draining);
        EXPECT_TRUE(outcome.stream1_remote_end);
        ASSERT_TRUE(outcome.close_result.has_value()) << "connection died instead of draining";
    });
}

TEST(Http2ConnectionTest, PeerStreamOverConcurrentLimitIsRefusedWithRstStream) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Server;
        options.local_max_concurrent_streams = 1;

        std::string chunks;
        chunks += kClientConnectionPreface;
        chunks += make_frame(0, 0x4, 0x0, 0, {});
        chunks += build_headers_frame_bytes(1, {{":method", "POST"}, {":path", "/"}}, false);
        chunks += build_headers_frame_bytes(3, {{":method", "POST"}, {":path", "/overflow"}}, true);

        ControlRunOutcome outcome = execute_control_connection({std::move(chunks)}, {}, options, true, false, false);

        ASSERT_TRUE(outcome.result.has_value()) << "connection failed instead of refusing stream 3";
        EXPECT_EQ(outcome.state, fiber::http::Http2Connection::State::Closed);

        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        const EncodedFrame *rst = find_frame(frames, 0x3, 3);
        ASSERT_NE(rst, nullptr) << describe_frames(frames);
        EXPECT_EQ(frame_payload_u32(*rst), 0x7U); // REFUSED_STREAM
    });
}

TEST(Http2ConnectionTest, PeerStreamWithLocalParityIdStillFailsTheConnection) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Server;

        std::string chunks;
        chunks += kClientConnectionPreface;
        chunks += make_frame(0, 0x4, 0x0, 0, {});
        // Stream 2 is even, i.e. server-initiated parity: a protocol error.
        chunks += build_headers_frame_bytes(2, {{":method", "POST"}, {":path", "/"}}, true);

        ControlRunOutcome outcome = execute_control_connection({std::move(chunks)}, {}, options, true, false, false);

        ASSERT_FALSE(outcome.result.has_value());
        EXPECT_EQ(outcome.result.error(), fiber::common::IoErr::Invalid);

        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        EXPECT_EQ(find_frame(frames, 0x3, 2), nullptr) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, ClientLocalStreamsRespectPeerAdvertisedConcurrentLimit) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        ClientConcurrentLimitOutcome outcome = execute_client_concurrent_limit();

        EXPECT_TRUE(outcome.first_opened);
        EXPECT_EQ(outcome.second_open_error, fiber::common::IoErr::Busy);
        EXPECT_TRUE(outcome.third_opened);
    });
}

TEST(Http2ConnectionTest, AwaitedLocalStreamAttachResumesAfterActiveStreamDetaches) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        LocalAttachWaitOutcome outcome =
                execute_local_attach_wait(1, true, LocalAttachWakeAction::CloseFirstStream, std::chrono::seconds(1));

        EXPECT_TRUE(outcome.wait_observed);
        EXPECT_EQ(outcome.result, fiber::common::IoErr::None);
        EXPECT_EQ(outcome.stream_id, 3U);
        EXPECT_EQ(outcome.next_stream_id, 5U);
        EXPECT_EQ(outcome.waiter_count, 0U);
    });
}

TEST(Http2ConnectionTest, AwaitedLocalStreamAttachResumesAfterPeerIncreasesLimit) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        LocalAttachWaitOutcome outcome =
                execute_local_attach_wait(0, false, LocalAttachWakeAction::IncreaseLimit, std::chrono::seconds(1));

        EXPECT_TRUE(outcome.wait_observed);
        EXPECT_EQ(outcome.result, fiber::common::IoErr::None);
        EXPECT_EQ(outcome.stream_id, 1U);
        EXPECT_EQ(outcome.next_stream_id, 3U);
        EXPECT_EQ(outcome.waiter_count, 0U);
    });
}

TEST(Http2ConnectionTest, AwaitedLocalStreamAttachTimesOutWithoutConsumingStreamId) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        LocalAttachWaitOutcome outcome =
                execute_local_attach_wait(0, false, LocalAttachWakeAction::None, std::chrono::milliseconds(5));

        EXPECT_EQ(outcome.result, fiber::common::IoErr::TimedOut);
        EXPECT_EQ(outcome.stream_id, 0U);
        EXPECT_EQ(outcome.next_stream_id, 1U);
        EXPECT_EQ(outcome.waiter_count, 0U);
    });
}

TEST(Http2ConnectionTest, AwaitedLocalStreamAttachIsCanceledByShutdown) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        LocalAttachWaitOutcome outcome =
                execute_local_attach_wait(0, false, LocalAttachWakeAction::Shutdown, std::chrono::seconds(1));

        EXPECT_TRUE(outcome.wait_observed);
        EXPECT_EQ(outcome.result, fiber::common::IoErr::Canceled);
        EXPECT_EQ(outcome.stream_id, 0U);
        EXPECT_EQ(outcome.next_stream_id, 1U);
        EXPECT_EQ(outcome.waiter_count, 0U);
    });
}

TEST(Http2ConnectionTest, AwaitedLocalStreamAttachIsCanceledByPeerGoaway) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        LocalAttachWaitOutcome outcome =
                execute_local_attach_wait(0, false, LocalAttachWakeAction::PeerGoaway, std::chrono::seconds(1));

        EXPECT_TRUE(outcome.wait_observed);
        EXPECT_EQ(outcome.result, fiber::common::IoErr::Canceled);
        EXPECT_EQ(outcome.stream_id, 0U);
        EXPECT_EQ(outcome.next_stream_id, 1U);
        EXPECT_EQ(outcome.waiter_count, 0U);
    });
}

TEST(Http2ConnectionTest, AwaitedLocalStreamAttachGrantsCapacityInFifoOrder) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        LocalAttachFifoOutcome outcome = execute_local_attach_fifo();

        EXPECT_TRUE(outcome.both_queued);
        EXPECT_TRUE(outcome.first_granted_alone);
        EXPECT_EQ(outcome.results[0], fiber::common::IoErr::None);
        EXPECT_EQ(outcome.results[1], fiber::common::IoErr::None);
        EXPECT_EQ(outcome.stream_ids[0], 1U);
        EXPECT_EQ(outcome.stream_ids[1], 3U);
        EXPECT_EQ(outcome.completion_order[0], 1U);
        EXPECT_EQ(outcome.completion_order[1], 2U);
        EXPECT_EQ(outcome.barging_result, fiber::common::IoErr::Busy);
        EXPECT_EQ(outcome.waiter_count, 0U);
    });
}

TEST(Http2ConnectionTest, TryAttachLocalStreamFollowsClampedBudgetNotTableCapacity) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        options.local_max_concurrent_streams = 0;
        options.local_concurrent_streams_limit = 3;
        TestHttp2Connection connection(options, &test_http2_stream_factory(), TestHttp2StreamFactory::ops());
        connection.state_ = fiber::http::Http2Connection::State::Running;
        // The stream table grows on demand, and the peer's advertised budget is
        // clamped by our own limit: 3 usable slots despite the peer offering 5.
        ASSERT_TRUE(connection.apply_settings_parameter(0x3, 5).ok());

        auto *owner1 = TestHttp2StreamOwner::create_owner();
        auto *owner3 = TestHttp2StreamOwner::create_owner();
        auto *owner5 = TestHttp2StreamOwner::create_owner();
        auto *blocked_owner = TestHttp2StreamOwner::create_owner();
        ASSERT_NE(owner1, nullptr);
        ASSERT_NE(owner3, nullptr);
        ASSERT_NE(owner5, nullptr);
        ASSERT_NE(blocked_owner, nullptr);

        auto stream1 = connection.try_attach_local_stream(owner1->stream);
        auto stream3 = connection.try_attach_local_stream(owner3->stream);
        auto stream5 = connection.try_attach_local_stream(owner5->stream);
        ASSERT_TRUE(stream1.has_value());
        ASSERT_TRUE(stream3.has_value());
        ASSERT_TRUE(stream5.has_value());
        auto blocked = connection.try_attach_local_stream(blocked_owner->stream);
        ASSERT_FALSE(blocked.has_value());
        EXPECT_EQ(blocked.error(), fiber::common::IoErr::Busy);

        (*stream1)->close(fiber::common::IoErr::Canceled);
        connection.try_release_stream(**stream1);
        stream1->reset();
        auto stream7 = connection.try_attach_local_stream(blocked_owner->stream);
        ASSERT_TRUE(stream7.has_value());
        EXPECT_EQ((*stream7)->stream_id(), 7U);

        connection.close_all_streams(fiber::common::IoErr::Canceled);
    });
}

namespace {

struct CapacityObserver {
    std::size_t calls = 0;
    std::size_t last_slots = 0;
    bool last_accepts = false;
    bool last_goaway = false;
    bool last_has_streams = false;

    static void on_capacity(void *ctx, fiber::http::Http2Connection &connection) noexcept {
        auto *self = static_cast<CapacityObserver *>(ctx);
        ++self->calls;
        self->last_slots = connection.available_local_stream_slots();
        self->last_accepts = connection.accepts_new_local_stream();
        self->last_goaway = connection.peer_goaway_received();
        self->last_has_streams = connection.has_active_streams();
    }
};

struct ReentrantCapacityObserver {
    std::size_t calls = 0;
    bool retriggered = false;

    static void on_capacity(void *ctx, fiber::http::Http2Connection &connection) noexcept {
        auto *self = static_cast<ReentrantCapacityObserver *>(ctx);
        ++self->calls;
        if (self->retriggered) {
            return;
        }
        self->retriggered = true;
        (void) connection.apply_settings_parameter(0x3, 7);
    }
};

struct StateObserver {
    std::size_t calls = 0;
    fiber::http::Http2Connection::State last_state = fiber::http::Http2Connection::State::Init;

    static void on_state(void *ctx, fiber::http::Http2Connection &connection) noexcept {
        auto *self = static_cast<StateObserver *>(ctx);
        ++self->calls;
        self->last_state = connection.state();
    }
};

} // namespace

namespace {

struct CloseGateObserverOutcome {
    bool observer_ran = false;
    bool observer_ran_before_joiner_resumed = false;
    bool joiner_saw_close = false;
    fiber::common::IoErr observer_reason = fiber::common::IoErr::Unknown;
    std::size_t hook_still_linked = 0;
};

struct CloseGateObserverContext {
    CloseGateObserverOutcome *outcome = nullptr;
    const bool *joiner_resumed = nullptr;
    const fiber::http::Http2CloseGate::ObserverHook *hook = nullptr;
};

void on_close_observed(void *ctx, fiber::http::Http2Connection & /*unused*/, fiber::common::IoErr reason) noexcept {
    auto *observer = static_cast<CloseGateObserverContext *>(ctx);
    observer->outcome->observer_ran = true;
    observer->outcome->observer_reason = reason;
    observer->outcome->observer_ran_before_joiner_resumed = !*observer->joiner_resumed;
}

DetachedTask run_close_gate_observer(std::shared_ptr<std::promise<CloseGateObserverOutcome>> promise) {
    fiber::http::Http2Connection::Options options;
    options.role = fiber::http::Http2Connection::ConnectionRole::Client;
    auto transport =
            std::make_unique<FakeHttpTransport>(std::vector<std::string>{}, std::vector<size_t>{}, true, false);
    auto *fake_transport = transport.get();
    ControlHttp2Connection connection(std::move(transport), fake_transport, options);

    CloseGateObserverOutcome outcome;
    bool joiner_resumed = false;
    fiber::http::Http2CloseGate::ObserverHook hook;
    CloseGateObserverContext observer_ctx{.outcome = &outcome, .joiner_resumed = &joiner_resumed, .hook = &hook};
    connection.close_gate().add_observer(hook, &on_close_observed, &observer_ctx);

    connection.request_stop();
    auto close_result = co_await connection.close_gate().join();
    joiner_resumed = true;
    outcome.joiner_saw_close = close_result.has_value();
    // Dispatch drops every observer, so nothing dangles once the frame goes.
    outcome.hook_still_linked = hook.linked ? 1 : 0;

    promise->set_value(outcome);
    fiber::event::EventLoop::current().stop();
    co_return;
}

CloseGateObserverOutcome execute_close_gate_observer() {
    fiber::event::EventLoopGroup group(1);
    auto promise = std::make_shared<std::promise<CloseGateObserverOutcome>>();
    auto future = promise->get_future();

    group.start();
    fiber::async::spawn(group.at(0), [promise]() mutable { return run_close_gate_observer(std::move(promise)); });

    if (future.wait_for(std::chrono::seconds(2)) != std::future_status::ready) {
        group.stop();
        group.join();
        ADD_FAILURE() << "Timed out waiting for the HTTP/2 close gate";
        return {};
    }

    CloseGateObserverOutcome outcome = future.get();
    group.join();
    return outcome;
}

} // namespace

TEST(Http2ConnectionTest, CloseGateRunsObserversBeforeResumingJoiners) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        CloseGateObserverOutcome outcome = execute_close_gate_observer();

        EXPECT_TRUE(outcome.observer_ran);
        EXPECT_TRUE(outcome.observer_ran_before_joiner_resumed);
        EXPECT_TRUE(outcome.joiner_saw_close);
        EXPECT_EQ(outcome.observer_reason, fiber::common::IoErr::None);
        EXPECT_EQ(outcome.hook_still_linked, 0U);
    });
}

TEST(Http2ConnectionTest, CapacityCallbackFiresWhenStreamDetachFreesSlot) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        CapacityObserver observer;
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        options.local_concurrent_streams_limit = 1;
        TestHttp2Connection connection(options, &test_http2_stream_factory(), TestHttp2StreamFactory::ops());
        connection.state_ = fiber::http::Http2Connection::State::Running;
        connection.observe_capacity(&CapacityObserver::on_capacity, &observer);

        auto *owner1 = TestHttp2StreamOwner::create_owner();
        ASSERT_NE(owner1, nullptr);
        auto stream1 = connection.try_attach_local_stream(owner1->stream);
        ASSERT_TRUE(stream1.has_value());
        EXPECT_EQ(connection.local_active_stream_count(), 1U);
        EXPECT_EQ(connection.available_local_stream_slots(), 0U);
        EXPECT_FALSE(connection.accepts_new_local_stream());
        // Every stream-count change notifies, attach included.
        EXPECT_EQ(observer.calls, 1U);
        EXPECT_EQ(observer.last_slots, 0U);

        (*stream1)->close(fiber::common::IoErr::Canceled);
        connection.try_release_stream(**stream1);
        stream1->reset();

        EXPECT_EQ(observer.calls, 2U);
        EXPECT_EQ(observer.last_slots, 1U);
        EXPECT_TRUE(observer.last_accepts);
        EXPECT_EQ(connection.local_active_stream_count(), 0U);
        EXPECT_EQ(connection.available_local_stream_slots(), 1U);

        connection.close_all_streams(fiber::common::IoErr::Canceled);
    });
}

TEST(Http2ConnectionTest, CapacityCallbackFiresWhenPeerSettingsChangeStreamBudget) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        CapacityObserver observer;
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        TestHttp2Connection connection(options, &test_http2_stream_factory(), TestHttp2StreamFactory::ops());
        connection.state_ = fiber::http::Http2Connection::State::Running;
        connection.observe_capacity(&CapacityObserver::on_capacity, &observer);

        ASSERT_TRUE(connection.apply_settings_parameter(0x3, 5).ok());
        EXPECT_EQ(observer.calls, 1U);
        EXPECT_EQ(observer.last_slots, 5U);
        EXPECT_TRUE(observer.last_accepts);
        EXPECT_EQ(connection.peer_max_concurrent_streams(), 5U);

        ASSERT_TRUE(connection.apply_settings_parameter(0x3, 0).ok());
        EXPECT_EQ(observer.calls, 2U);
        EXPECT_EQ(observer.last_slots, 0U);
        EXPECT_FALSE(observer.last_accepts);
        EXPECT_FALSE(connection.accepts_new_local_stream());

        connection.clear_capacity_observer();
        ASSERT_TRUE(connection.apply_settings_parameter(0x3, 3).ok());
        EXPECT_EQ(observer.calls, 2U);
    });
}

TEST(Http2ConnectionTest, PeerGoawayNotifiesTheStateCallbackNotCapacity) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        CapacityObserver capacity;
        StateObserver state;
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        options.local_concurrent_streams_limit = 4;
        TestHttp2Connection connection(options, &test_http2_stream_factory(), TestHttp2StreamFactory::ops());
        connection.state_ = fiber::http::Http2Connection::State::Running;
        // This fixture has no transport, so pretend our own GOAWAY already went out
        // and keep one stream attached: both encoding a GOAWAY and draining to
        // Closing would need a loop to pump.
        connection.local_goaway_sent_ = true;

        auto *owner1 = TestHttp2StreamOwner::create_owner();
        ASSERT_NE(owner1, nullptr);
        auto stream1 = connection.try_attach_local_stream(owner1->stream);
        ASSERT_TRUE(stream1.has_value());

        connection.observe_capacity(&CapacityObserver::on_capacity, &capacity);
        connection.observe_state(&StateObserver::on_state, &state);
        connection.handle_peer_goaway(1, fiber::http::Http2ErrorCode::NoError);

        // Refusing new local streams is a state change, not a capacity change: the
        // stream population and the budget both stayed put.
        EXPECT_EQ(capacity.calls, 0U);
        EXPECT_EQ(state.calls, 1U);
        EXPECT_EQ(state.last_state, fiber::http::Http2Connection::State::Draining);
        EXPECT_EQ(connection.state(), fiber::http::Http2Connection::State::Draining);
        EXPECT_TRUE(connection.peer_goaway_received());
        EXPECT_FALSE(connection.accepts_new_local_stream());
        // The surviving stream is untouched by the peer's last-stream-id.
        EXPECT_EQ(connection.local_active_stream_count(), 1U);
    });
}

TEST(Http2ConnectionTest, StateCallbackFiresOnClosingFromInit) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        StateObserver state;
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        TestHttp2Connection connection(options, &test_http2_stream_factory(), TestHttp2StreamFactory::ops());
        connection.observe_state(&StateObserver::on_state, &state);

        connection.shutdown(fiber::common::IoErr::Canceled);

        EXPECT_EQ(state.calls, 1U);
        EXPECT_EQ(state.last_state, fiber::http::Http2Connection::State::Closed);
        EXPECT_EQ(connection.state(), fiber::http::Http2Connection::State::Closed);
    });
}

TEST(Http2ConnectionTest, CapacityCallbackCoalescesChangeRaisedFromInsideTheCallback) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        ReentrantCapacityObserver observer;
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        TestHttp2Connection connection(options, &test_http2_stream_factory(), TestHttp2StreamFactory::ops());
        connection.state_ = fiber::http::Http2Connection::State::Running;
        connection.observe_capacity(&ReentrantCapacityObserver::on_capacity, &observer);

        ASSERT_TRUE(connection.apply_settings_parameter(0x3, 5).ok());

        // One extra pass for the nested change, not a recursive dispatch.
        EXPECT_EQ(observer.calls, 2U);
        EXPECT_EQ(connection.peer_max_concurrent_streams(), 7U);
        EXPECT_FALSE(connection.capacity_dispatch_running_);
        EXPECT_FALSE(connection.capacity_dispatch_again_);
    });
}

namespace {

// Delivers a complete non-ACK SETTINGS frame straight to the payload handler.
// The settings ACK needs a loop and reports Invalid here; state and capacity
// notifications happen before that, which is all these tests observe.
fiber::http::Http2Connection::InboundResult feed_settings_frame(fiber::http::Http2Connection &connection,
                                                                std::string_view payload) {
    fiber::http::Http2Connection::FrameHeader header{};
    header.length = static_cast<std::uint32_t>(payload.size());
    header.type = fiber::http::Http2FrameType::Settings;
    header.flags = 0;
    header.stream_id = 0;
    fiber::mem::IoBuf buf = fiber::mem::IoBuf::allocate(std::max<std::size_t>(payload.size(), 1));
    if (!buf) {
        return fiber::http::Http2Connection::InboundResult::close_now(fiber::common::IoErr::NoMem);
    }
    if (!payload.empty()) {
        std::memcpy(buf.writable_data(), payload.data(), payload.size());
    }
    buf.commit(payload.size());
    return connection.handle_settings_payload(header, buf, 0, payload.size());
}

std::string max_concurrent_entry(std::uint32_t value) {
    std::string payload;
    payload.push_back('\0');
    payload.push_back('\x03');
    payload.push_back(static_cast<char>((value >> 24) & 0xffU));
    payload.push_back(static_cast<char>((value >> 16) & 0xffU));
    payload.push_back(static_cast<char>((value >> 8) & 0xffU));
    payload.push_back(static_cast<char>(value & 0xffU));
    return payload;
}

} // namespace

TEST(Http2ConnectionTest, FirstEmptySettingsLeavesTheBudgetAtTheLocalLimit) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        CapacityObserver observer;
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        TestHttp2Connection connection(options, &test_http2_stream_factory(), TestHttp2StreamFactory::ops());
        connection.state_ = fiber::http::Http2Connection::State::Running;
        connection.observe_capacity(&CapacityObserver::on_capacity, &observer);

        (void) feed_settings_frame(connection, {});

        // No entry means no write: the budget stays at the configured limit.
        EXPECT_TRUE(connection.peer_settings_received());
        EXPECT_EQ(observer.calls, 0U);
        EXPECT_EQ(connection.peer_max_concurrent_streams(), 512U);
        EXPECT_EQ(connection.available_local_stream_slots(), 512U);
    });
}

TEST(Http2ConnectionTest, SettingsReassertingClampedBudgetDoesNotNotifyCapacity) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        CapacityObserver observer;
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        options.local_concurrent_streams_limit = 100;
        TestHttp2Connection connection(options, &test_http2_stream_factory(), TestHttp2StreamFactory::ops());
        connection.state_ = fiber::http::Http2Connection::State::Running;
        connection.observe_capacity(&CapacityObserver::on_capacity, &observer);

        (void) feed_settings_frame(connection, max_concurrent_entry(100));
        (void) feed_settings_frame(connection, max_concurrent_entry(100));
        EXPECT_EQ(observer.calls, 0U);
        EXPECT_EQ(connection.peer_max_concurrent_streams(), 100U);

        // Above the clamp the budget cannot move either, so still no notify.
        (void) feed_settings_frame(connection, max_concurrent_entry(200));
        EXPECT_EQ(observer.calls, 0U);
        EXPECT_EQ(connection.peer_max_concurrent_streams(), 100U);

        (void) feed_settings_frame(connection, max_concurrent_entry(50));
        EXPECT_EQ(observer.calls, 1U);
        EXPECT_EQ(observer.last_slots, 50U);
        EXPECT_EQ(connection.peer_max_concurrent_streams(), 50U);
    });
}

TEST(Http2ConnectionTest, LocalConcurrentLimitClampsAdvertisedBudget) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        CapacityObserver observer;
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        options.local_concurrent_streams_limit = 8;
        TestHttp2Connection connection(options, &test_http2_stream_factory(), TestHttp2StreamFactory::ops());
        connection.state_ = fiber::http::Http2Connection::State::Running;
        connection.observe_capacity(&CapacityObserver::on_capacity, &observer);

        // Peer budgets at or above the limit leave the budget untouched.
        (void) feed_settings_frame(connection, max_concurrent_entry(100));
        (void) feed_settings_frame(connection, max_concurrent_entry(2000));
        EXPECT_EQ(observer.calls, 0U);
        EXPECT_EQ(connection.peer_max_concurrent_streams(), 8U);
        EXPECT_EQ(connection.available_local_stream_slots(), 8U);

        (void) feed_settings_frame(connection, max_concurrent_entry(4));
        EXPECT_EQ(observer.calls, 1U);
        EXPECT_EQ(observer.last_slots, 4U);
        EXPECT_EQ(connection.peer_max_concurrent_streams(), 4U);

        (void) feed_settings_frame(connection, max_concurrent_entry(0));
        EXPECT_EQ(observer.calls, 2U);
        EXPECT_EQ(observer.last_slots, 0U);
        EXPECT_FALSE(connection.accepts_new_local_stream());
    });
}

TEST(Http2ConnectionTest, PeerStreamPopulationChangesNotifyCapacity) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        CapacityObserver observer;
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Server;
        TestHttp2Connection connection(options, &test_http2_stream_factory(), TestHttp2StreamFactory::ops());
        connection.state_ = fiber::http::Http2Connection::State::Running;
        connection.observe_capacity(&CapacityObserver::on_capacity, &observer);
        EXPECT_FALSE(connection.has_active_streams());

        fiber::http::Http2Stream *stream = connection.create_peer_stream(1);
        ASSERT_NE(stream, nullptr);
        EXPECT_EQ(observer.calls, 1U);
        EXPECT_TRUE(observer.last_has_streams);
        EXPECT_EQ(connection.local_active_stream_count(), 0U);

        auto retained = stream->lease();

        stream->close(fiber::common::IoErr::Canceled);
        connection.try_release_stream(*stream);
        EXPECT_EQ(observer.calls, 2U);
        EXPECT_FALSE(observer.last_has_streams);
        EXPECT_FALSE(connection.has_active_streams());
        EXPECT_TRUE(retained);
    });
}

TEST(Http2ConnectionTest, ReducedPeerLimitWaitsForActiveStreamCountToFallBelowIt) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        options.local_concurrent_streams_limit = 2;
        TestHttp2Connection connection(options, &test_http2_stream_factory(), TestHttp2StreamFactory::ops());
        connection.state_ = fiber::http::Http2Connection::State::Running;

        auto *owner1 = TestHttp2StreamOwner::create_owner();
        auto *owner3 = TestHttp2StreamOwner::create_owner();
        auto *pending_owner = TestHttp2StreamOwner::create_owner();
        ASSERT_NE(owner1, nullptr);
        ASSERT_NE(owner3, nullptr);
        ASSERT_NE(pending_owner, nullptr);

        auto stream1 = connection.try_attach_local_stream(owner1->stream);
        auto stream3 = connection.try_attach_local_stream(owner3->stream);
        ASSERT_TRUE(stream1.has_value());
        ASSERT_TRUE(stream3.has_value());
        ASSERT_TRUE(connection.apply_settings_parameter(0x3, 1).ok());

        (*stream1)->close(fiber::common::IoErr::Canceled);
        connection.try_release_stream(**stream1);
        stream1->reset();
        auto still_blocked = connection.try_attach_local_stream(pending_owner->stream);
        ASSERT_FALSE(still_blocked.has_value());
        EXPECT_EQ(still_blocked.error(), fiber::common::IoErr::Busy);

        (*stream3)->close(fiber::common::IoErr::Canceled);
        connection.try_release_stream(**stream3);
        stream3->reset();
        auto stream5 = connection.try_attach_local_stream(pending_owner->stream);
        ASSERT_TRUE(stream5.has_value());
        EXPECT_EQ((*stream5)->stream_id(), 5U);

        connection.close_all_streams(fiber::common::IoErr::Canceled);
    });
}

TEST(Http2ConnectionTest, LocalStreamIdExhaustionDoesNotWrapOrWait) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        TestHttp2Connection connection(options, &test_http2_stream_factory(), TestHttp2StreamFactory::ops());
        connection.state_ = fiber::http::Http2Connection::State::Running;
        connection.next_local_stream_id_ = 0x7fffffffU;

        auto *last_owner = TestHttp2StreamOwner::create_owner();
        auto *overflow_owner = TestHttp2StreamOwner::create_owner();
        ASSERT_NE(last_owner, nullptr);
        ASSERT_NE(overflow_owner, nullptr);

        auto last = connection.try_attach_local_stream(last_owner->stream);
        ASSERT_TRUE(last.has_value());
        EXPECT_EQ((*last)->stream_id(), 0x7fffffffU);
        EXPECT_TRUE(connection.local_stream_ids_exhausted_);
        EXPECT_EQ(connection.next_local_stream_id_, 0x7fffffffU);

        auto overflow = connection.try_attach_local_stream(overflow_owner->stream);
        ASSERT_FALSE(overflow.has_value());
        EXPECT_EQ(overflow.error(), fiber::common::IoErr::Canceled);
        EXPECT_EQ(connection.next_local_stream_id_, 0x7fffffffU);
        delete overflow_owner;
        connection.close_all_streams(fiber::common::IoErr::Canceled);
    });
}

TEST(Http2ConnectionTest, ClientExchangeWaitsForLocalStreamCapacity) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        ClientExchangeAttachWaitOutcome outcome = execute_client_exchange_attach_wait(true, std::chrono::seconds(1));

        ASSERT_TRUE(outcome.first_result.has_value());
        ASSERT_TRUE(outcome.second_result.has_value());
        EXPECT_TRUE(outcome.wait_observed);
        EXPECT_EQ(outcome.first_stream_id, 1U);
        EXPECT_EQ(outcome.second_stream_id, 3U);
        EXPECT_EQ(outcome.next_stream_id, 5U);
        EXPECT_EQ(outcome.waiter_count, 0U);
    });
}

TEST(Http2ConnectionTest, ClientExchangeStreamCapacityTimeoutDoesNotBindRequest) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        ClientExchangeAttachWaitOutcome outcome =
                execute_client_exchange_attach_wait(false, std::chrono::milliseconds(5));

        ASSERT_TRUE(outcome.first_result.has_value());
        ASSERT_FALSE(outcome.second_result.has_value());
        EXPECT_EQ(outcome.second_result.error(), fiber::common::IoErr::TimedOut);
        EXPECT_EQ(outcome.first_stream_id, 1U);
        EXPECT_EQ(outcome.second_stream_id, 0U);
        EXPECT_EQ(outcome.next_stream_id, 3U);
        EXPECT_EQ(outcome.waiter_count, 0U);
    });
}

TEST(Http2ConnectionTest, ServerRejectsPeerStreamsBeyondAdvertisedConcurrentLimit) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Server;
        options.local_max_concurrent_streams = 1;

        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "GET"},
                                                     {":scheme", "https"},
                                                     {":path", "/one"},
                                                     {":authority", "example.com"},
                                             },
                                             false);
        request += build_headers_frame_bytes(3,
                                             {
                                                     {":method", "GET"},
                                                     {":scheme", "https"},
                                                     {":path", "/two"},
                                                     {":authority", "example.com"},
                                             },
                                             true);

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, options);

        // RFC 9113 5.1.2: exceeding the advertised concurrent-stream budget is a
        // stream error, so stream 3 is refused with RST_STREAM while the accepted
        // stream 1 completes and the connection closes cleanly.
        ASSERT_TRUE(outcome.result.has_value()) << "connection failed instead of refusing stream 3";
        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        const EncodedFrame *rst = find_frame(frames, 0x3, 3);
        ASSERT_NE(rst, nullptr) << describe_frames(frames);
        EXPECT_EQ(frame_payload_u32(*rst), 0x7U); // REFUSED_STREAM
    });
}

TEST(Http2ConnectionTest, ServerParsesPathQueryAndExtensionFromPseudoPath) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        struct UriSnapshot {
            std::string unparsed_uri;
            std::string path;
            std::string query;
            std::string exten;
        };

        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "GET"},
                                                     {":scheme", "https"},
                                                     {":path", "/assets/app.js?v=42#fragment"},
                                                     {":authority", "example.com"},
                                             },
                                             true);

        auto snapshot_promise = std::make_shared<std::promise<UriSnapshot>>();
        auto snapshot_future = snapshot_promise->get_future();
        fiber::http::HttpHandler handler =
                [snapshot_promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            snapshot_promise->set_value(UriSnapshot{
                    .unparsed_uri = std::string(exchange.uri().unparsed_uri),
                    .path = std::string(exchange.uri().path),
                    .query = std::string(exchange.uri().query),
                    .exten = std::string(exchange.uri().exten),
            });
            (void) co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 204,
                    .end_stream = true,
            });
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, std::move(handler));

        ASSERT_TRUE(outcome.result.has_value());
        UriSnapshot snapshot = snapshot_future.get();
        EXPECT_EQ(snapshot.unparsed_uri, "/assets/app.js?v=42#fragment");
        EXPECT_EQ(snapshot.path, "/assets/app.js");
        EXPECT_EQ(snapshot.query, "v=42");
        EXPECT_EQ(snapshot.exten, "js");
    });
}

TEST(Http2ConnectionTest, ServerExposesExtendedConnectProtocolWhenEnabled) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        struct ExtendedConnectSnapshot {
            fiber::http::HttpMethod method = fiber::http::HttpMethod::Unknown;
            std::string scheme;
            std::string protocol;
            bool body_raw = false;
        };

        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "CONNECT"},
                                                     {":scheme", "https"},
                                                     {":path", "/chat"},
                                                     {":authority", "example.com"},
                                                     {":protocol", "websocket"},
                                             },
                                             true);

        auto snapshot_promise = std::make_shared<std::promise<ExtendedConnectSnapshot>>();
        auto snapshot_future = snapshot_promise->get_future();
        fiber::http::HttpHandler handler =
                [snapshot_promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            snapshot_promise->set_value({
                    .method = exchange.method(),
                    .scheme = std::string(exchange.scheme()),
                    .protocol = std::string(exchange.protocol()),
                    .body_raw = exchange.request_body_spec().is_raw(),
            });
            (void) co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 204,
                    .end_stream = true,
            });
            co_return;
        };

        fiber::http::Http2Connection::Options options;
        options.enable_connect_protocol = true;
        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, std::move(handler), options);

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_EQ(snapshot_future.wait_for(std::chrono::seconds(0)), std::future_status::ready);
        ExtendedConnectSnapshot snapshot = snapshot_future.get();
        EXPECT_EQ(snapshot.method, fiber::http::HttpMethod::Connect);
        EXPECT_TRUE(snapshot.body_raw);
        EXPECT_EQ(snapshot.scheme, "https");
        EXPECT_EQ(snapshot.protocol, "websocket");

        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        auto settings = std::find_if(frames.begin(), frames.end(),
                                     [](const EncodedFrame &frame) { return frame.type == 0x4 && frame.flags == 0; });
        ASSERT_NE(settings, frames.end()) << describe_frames(frames);
        ASSERT_TRUE(parse_settings_parameter(*settings, 0x8).has_value());
        EXPECT_EQ(*parse_settings_parameter(*settings, 0x8), 1U);
    });
}

TEST(Http2ConnectionTest, ServerRejectsExtendedConnectProtocolWhenDisabled) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "CONNECT"},
                                                     {":scheme", "https"},
                                                     {":path", "/chat"},
                                                     {":authority", "example.com"},
                                                     {":protocol", "websocket"},
                                             },
                                             true);

        auto handler_called = std::make_shared<std::atomic<bool>>(false);
        fiber::http::HttpHandler handler = [handler_called](fiber::http::HttpExchange &) -> fiber::async::Task<void> {
            handler_called->store(true, std::memory_order_release);
            co_return;
        };
        fiber::http::Http2Connection::Options options;
        ServerHeaderRunOutcome outcome =
                execute_server_request({std::move(request)}, std::move(handler), options, false);

        EXPECT_TRUE(outcome.result.has_value());
        EXPECT_FALSE(handler_called->load(std::memory_order_acquire));
    });
}

TEST(Http2ConnectionTest, ServerRawResponseRequiresConnectTunnelAndRejectsTrailers) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        struct RawResponseResults {
            fiber::common::IoResult<void> end_stream;
            fiber::common::IoResult<void> non_2xx;
            fiber::common::IoResult<void> tunnel;
            fiber::common::IoResult<void> trailer;
        };

        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1, {
                                                        {":method", "CONNECT"},
                                                        {":scheme", "https"},
                                                        {":path", "/chat"},
                                                        {":authority", "example.com"},
                                                        {":protocol", "websocket"},
                                                });

        auto results_promise = std::make_shared<std::promise<RawResponseResults>>();
        auto results_future = results_promise->get_future();
        fiber::http::HttpHandler handler =
                [results_promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            RawResponseResults results;
            results.end_stream = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .body = fiber::http::HttpBodySpec::Raw(),
                    .end_stream = true,
            });
            results.non_2xx = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 403,
                    .body = fiber::http::HttpBodySpec::Raw(),
                    .end_stream = false,
            });
            results.tunnel = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .body = fiber::http::HttpBodySpec::Raw(),
                    .end_stream = false,
            });
            results.trailer = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Trailer,
                    .end_stream = true,
            });
            results_promise->set_value(std::move(results));
            co_return;
        };

        fiber::http::Http2Connection::Options options;
        options.enable_connect_protocol = true;
        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, std::move(handler), options);

        ASSERT_EQ(results_future.wait_for(std::chrono::seconds(0)), std::future_status::ready);
        RawResponseResults results = results_future.get();
        ASSERT_FALSE(results.end_stream.has_value());
        EXPECT_EQ(results.end_stream.error(), fiber::common::IoErr::Invalid);
        ASSERT_FALSE(results.non_2xx.has_value());
        EXPECT_EQ(results.non_2xx.error(), fiber::common::IoErr::Invalid);
        EXPECT_TRUE(results.tunnel.has_value()) << static_cast<int>(results.tunnel.error());
        ASSERT_FALSE(results.trailer.has_value());
        EXPECT_EQ(results.trailer.error(), fiber::common::IoErr::Invalid);

        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        const auto stream_headers = std::count_if(frames.begin(), frames.end(), [](const EncodedFrame &frame) {
            return frame.type == 0x1 && frame.stream_id == 1;
        });
        EXPECT_EQ(stream_headers, 1) << describe_frames(frames);
        auto headers = std::find_if(frames.begin(), frames.end(), [](const EncodedFrame &frame) {
            return frame.type == 0x1 && frame.stream_id == 1;
        });
        ASSERT_NE(headers, frames.end()) << describe_frames(frames);
        EXPECT_EQ(headers->flags & 0x1, 0) << describe_frames(frames);
    });
}

namespace {
std::string server_request_bytes(const std::string &headers_frame) {
    std::string request = std::string(kClientConnectionPreface);
    request += make_frame(0, 0x4, 0x0, 0, {});
    request += headers_frame;
    return request;
}

void expect_server_request_reset_with_protocol_error(std::string request,
                                                     fiber::http::Http2Connection::Options options = {}) {
    auto handler_called = std::make_shared<std::atomic<bool>>(false);
    fiber::http::HttpHandler handler = [handler_called](fiber::http::HttpExchange &) -> fiber::async::Task<void> {
        handler_called->store(true, std::memory_order_release);
        co_return;
    };
    ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, std::move(handler), options, false);

    EXPECT_TRUE(outcome.result.has_value());
    EXPECT_FALSE(handler_called->load(std::memory_order_acquire));
    std::vector<EncodedFrame> frames = parse_frames(outcome.written);
    auto rst = std::find_if(frames.begin(), frames.end(),
                            [](const EncodedFrame &frame) { return frame.type == 0x3U && frame.stream_id == 1U; });
    ASSERT_NE(rst, frames.end()) << describe_frames(frames);
    ASSERT_EQ(rst->payload.size(), 4U);
    EXPECT_EQ(frame_payload_u32(*rst), 0x1U) << describe_frames(frames);
}
} // namespace

TEST(Http2ConnectionTest, ServerTreatsClassicConnectAsRawTunnel) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        struct ConnectSnapshot {
            fiber::http::HttpMethod method = fiber::http::HttpMethod::Unknown;
            bool body_raw = false;
            std::string path;
            std::string host;
        };

        // END_STREAM on a CONNECT HEADERS half-closes the tunnel; it does not turn the stream into a bodyless request.
        std::string request = server_request_bytes(build_headers_frame_bytes(1,
                                                                             {
                                                                                     {":method", "CONNECT"},
                                                                                     {":authority", "example.com:443"},
                                                                                     {"content-length", "5"},
                                                                             },
                                                                             true));

        auto snapshot_promise = std::make_shared<std::promise<ConnectSnapshot>>();
        auto snapshot_future = snapshot_promise->get_future();
        fiber::http::HttpHandler handler =
                [snapshot_promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            snapshot_promise->set_value({
                    .method = exchange.method(),
                    .body_raw = exchange.request_body_spec().is_raw(),
                    .path = std::string(exchange.uri().path),
                    .host = std::string(exchange.request_headers().get("host")),
            });
            (void) co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 501,
                    .end_stream = true,
            });
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, std::move(handler));

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_EQ(snapshot_future.wait_for(std::chrono::seconds(0)), std::future_status::ready);
        ConnectSnapshot snapshot = snapshot_future.get();
        EXPECT_EQ(snapshot.method, fiber::http::HttpMethod::Connect);
        EXPECT_TRUE(snapshot.body_raw);
        EXPECT_TRUE(snapshot.path.empty());
        EXPECT_EQ(snapshot.host, "example.com:443");
    });
}

TEST(Http2ConnectionTest, ServerRejectsMalformedConnectPseudoHeaders) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.enable_connect_protocol = true;
        {
            SCOPED_TRACE("classic CONNECT with :path");
            expect_server_request_reset_with_protocol_error(
                    server_request_bytes(build_headers_frame_bytes(1,
                                                                   {
                                                                           {":method", "CONNECT"},
                                                                           {":authority", "example.com:443"},
                                                                           {":path", "/"},
                                                                   })),
                    options);
        }
        {
            SCOPED_TRACE("classic CONNECT without :authority");
            expect_server_request_reset_with_protocol_error(
                    server_request_bytes(build_headers_frame_bytes(1, {{":method", "CONNECT"}})), options);
        }
        {
            SCOPED_TRACE(":protocol on GET");
            expect_server_request_reset_with_protocol_error(
                    server_request_bytes(build_headers_frame_bytes(1,
                                                                   {
                                                                           {":method", "GET"},
                                                                           {":scheme", "https"},
                                                                           {":path", "/chat"},
                                                                           {":authority", "example.com"},
                                                                           {":protocol", "websocket"},
                                                                   })),
                    options);
        }
        {
            SCOPED_TRACE("extended CONNECT without :path");
            expect_server_request_reset_with_protocol_error(
                    server_request_bytes(build_headers_frame_bytes(1,
                                                                   {
                                                                           {":method", "CONNECT"},
                                                                           {":scheme", "https"},
                                                                           {":authority", "example.com"},
                                                                           {":protocol", "websocket"},
                                                                   })),
                    options);
        }
    });
}

TEST(Http2ConnectionTest, ServerRejectsMissingOrRepeatedPseudoHeaders) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        {
            SCOPED_TRACE("missing :method");
            expect_server_request_reset_with_protocol_error(server_request_bytes(build_headers_frame_bytes(
                    1, {{":scheme", "https"}, {":path", "/"}, {":authority", "example.com"}}, true)));
        }
        {
            SCOPED_TRACE("missing :path");
            expect_server_request_reset_with_protocol_error(server_request_bytes(build_headers_frame_bytes(
                    1, {{":method", "GET"}, {":scheme", "https"}, {":authority", "example.com"}}, true)));
        }
        {
            SCOPED_TRACE("missing :scheme");
            expect_server_request_reset_with_protocol_error(server_request_bytes(build_headers_frame_bytes(
                    1, {{":method", "GET"}, {":path", "/"}, {":authority", "example.com"}}, true)));
        }
        {
            SCOPED_TRACE("repeated :method");
            expect_server_request_reset_with_protocol_error(
                    server_request_bytes(build_headers_frame_bytes(1,
                                                                   {
                                                                           {":method", "GET"},
                                                                           {":method", "GET"},
                                                                           {":scheme", "https"},
                                                                           {":path", "/"},
                                                                   },
                                                                   true)));
        }
    });
}

TEST(Http2ConnectionTest, ServerValidatesHeaderValuesAndPseudoHeaders) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        const std::string long_prefix(24, 'a');

        {
            SCOPED_TRACE("NUL in header value");
            std::string val = long_prefix;
            val.push_back('\0');
            val.append("tail");
            expect_server_request_reset_with_protocol_error(
                    server_request_bytes(build_headers_frame_bytes(1,
                                                                   {
                                                                           {":method", "GET"},
                                                                           {":scheme", "https"},
                                                                           {":path", "/"},
                                                                           {":authority", "example.com"},
                                                                           {"x-test", val},
                                                                   },
                                                                   true)));
        }
        {
            SCOPED_TRACE("CR in header value");
            expect_server_request_reset_with_protocol_error(
                    server_request_bytes(build_headers_frame_bytes(1,
                                                                   {
                                                                           {":method", "GET"},
                                                                           {":scheme", "https"},
                                                                           {":path", "/"},
                                                                           {":authority", "example.com"},
                                                                           {"x-test", long_prefix + "\rbad"},
                                                                   },
                                                                   true)));
        }
        {
            SCOPED_TRACE("LF in header value");
            expect_server_request_reset_with_protocol_error(
                    server_request_bytes(build_headers_frame_bytes(1,
                                                                   {
                                                                           {":method", "GET"},
                                                                           {":scheme", "https"},
                                                                           {":path", "/"},
                                                                           {":authority", "example.com"},
                                                                           {"x-test", "ok\nInjected: 1"},
                                                                   },
                                                                   true)));
        }
        {
            SCOPED_TRACE("empty and invalid :method");
            expect_server_request_reset_with_protocol_error(
                    server_request_bytes(build_headers_frame_bytes(1,
                                                                   {
                                                                           {":method", ""},
                                                                           {":scheme", "https"},
                                                                           {":path", "/"},
                                                                   },
                                                                   true)));
            expect_server_request_reset_with_protocol_error(
                    server_request_bytes(build_headers_frame_bytes(1,
                                                                   {
                                                                           {":method", "GET BAD"},
                                                                           {":scheme", "https"},
                                                                           {":path", "/"},
                                                                   },
                                                                   true)));
        }
        {
            SCOPED_TRACE("invalid :scheme");
            expect_server_request_reset_with_protocol_error(
                    server_request_bytes(build_headers_frame_bytes(1,
                                                                   {
                                                                           {":method", "GET"},
                                                                           {":scheme", "1https"},
                                                                           {":path", "/"},
                                                                   },
                                                                   true)));
        }
        {
            SCOPED_TRACE("invalid :authority with userinfo or bad port");
            expect_server_request_reset_with_protocol_error(
                    server_request_bytes(build_headers_frame_bytes(1,
                                                                   {
                                                                           {":method", "GET"},
                                                                           {":scheme", "https"},
                                                                           {":path", "/"},
                                                                           {":authority", "user@example.com"},
                                                                   },
                                                                   true)));
            expect_server_request_reset_with_protocol_error(
                    server_request_bytes(build_headers_frame_bytes(1,
                                                                   {
                                                                           {":method", "GET"},
                                                                           {":scheme", "https"},
                                                                           {":path", "/"},
                                                                           {":authority", "example.com:99999"},
                                                                   },
                                                                   true)));
        }
        {
            SCOPED_TRACE("mismatched :authority and host");
            expect_server_request_reset_with_protocol_error(
                    server_request_bytes(build_headers_frame_bytes(1,
                                                                   {
                                                                           {":method", "GET"},
                                                                           {":scheme", "https"},
                                                                           {":path", "/"},
                                                                           {":authority", "a.example.com"},
                                                                           {"host", "b.example.com"},
                                                                   },
                                                                   true)));
        }
        {
            SCOPED_TRACE("GET * rejected");
            expect_server_request_reset_with_protocol_error(
                    server_request_bytes(build_headers_frame_bytes(1,
                                                                   {
                                                                           {":method", "GET"},
                                                                           {":scheme", "https"},
                                                                           {":path", "*"},
                                                                           {":authority", "example.com"},
                                                                   },
                                                                   true)));
        }
        {
            SCOPED_TRACE("invalid :protocol");
            fiber::http::Http2Connection::Options options{};
            options.enable_connect_protocol = true;
            expect_server_request_reset_with_protocol_error(
                    server_request_bytes(build_headers_frame_bytes(1,
                                                                   {
                                                                           {":method", "CONNECT"},
                                                                           {":scheme", "https"},
                                                                           {":path", "/ws"},
                                                                           {":authority", "example.com"},
                                                                           {":protocol", "bad proto"},
                                                                   })),
                    options);
        }
        {
            SCOPED_TRACE("Nginx-permissive values, OPTIONS *, and matching :authority/host accepted");
            std::string captured_val;
            std::string captured_path;
            std::size_t host_count = 0;
            fiber::http::HttpHandler handler = [&](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
                captured_val = std::string(exchange.request_headers().get("x-nginx"));
                captured_path = std::string(exchange.uri().path);
                for (const auto &field: exchange.request_headers()) {
                    if (field.lowcase_view() == "host") {
                        ++host_count;
                    }
                }
                (void) co_await exchange.send_header({
                        .kind = fiber::http::OutgoingHeaderKind::Final,
                        .status_code = 200,
                        .body = fiber::http::HttpBodySpec::None(),
                        .end_stream = true,
                });
                co_return;
            };
            ServerHeaderRunOutcome outcome = execute_server_request(
                    {server_request_bytes(build_headers_frame_bytes(1,
                                                                    {
                                                                            {":method", "OPTIONS"},
                                                                            {":scheme", "https"},
                                                                            {":path", "*"},
                                                                            {":authority", "example.com"},
                                                                            {"host", "example.com"},
                                                                            {"x-nginx", " \tval\x7f\x80\xff "},
                                                                    },
                                                                    true))},
                    std::move(handler));
            ASSERT_TRUE(outcome.result.has_value());
            EXPECT_EQ(captured_path, "*");
            EXPECT_EQ(captured_val, " \tval\x7f\x80\xff ");
            EXPECT_EQ(host_count, 1U);
        }
    });
}

TEST(Http2ConnectionTest, ServerRejectsTrailersOnConnectStream) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string request =
                server_request_bytes(build_headers_frame_bytes(1, {
                                                                          {":method", "CONNECT"},
                                                                          {":authority", "example.com:443"},
                                                                  }));
        request += build_headers_frame_bytes(1, {{"x-trailer", "1"}}, true);

        auto read_promise = std::make_shared<std::promise<fiber::common::IoErr>>();
        auto read_future = read_promise->get_future();
        fiber::http::HttpHandler handler =
                [read_promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            auto body = co_await exchange.read_body(64);
            read_promise->set_value(body ? fiber::common::IoErr::None : body.error());
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, std::move(handler));

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_EQ(read_future.wait_for(std::chrono::seconds(0)), std::future_status::ready);
        EXPECT_NE(read_future.get(), fiber::common::IoErr::None);
        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        auto rst = std::find_if(frames.begin(), frames.end(),
                                [](const EncodedFrame &frame) { return frame.type == 0x3U && frame.stream_id == 1U; });
        ASSERT_NE(rst, frames.end()) << describe_frames(frames);
        ASSERT_EQ(rst->payload.size(), 4U);
        EXPECT_EQ(frame_payload_u32(*rst), 0x1U) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, ServerBorrowsHpackStaticStorage) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        struct StorageSnapshot {
            bool method = false;
            bool header_name = false;
            bool header_value = false;
        };

        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "GET"},
                                                     {":scheme", "https"},
                                                     {":path", "/"},
                                                     {":authority", "example.com"},
                                                     {"accept-encoding", "gzip, deflate"},
                                             },
                                             true);

        auto snapshot_promise = std::make_shared<std::promise<StorageSnapshot>>();
        auto snapshot_future = snapshot_promise->get_future();
        fiber::http::HttpHandler handler =
                [snapshot_promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            fiber::http::Http2HpackStaticTable::TableEntryView method_entry;
            fiber::http::Http2HpackStaticTable::TableEntryView encoding_entry;
            const bool have_method = fiber::http::Http2HpackStaticTable::get_by_index(2, method_entry);
            const bool have_encoding = fiber::http::Http2HpackStaticTable::get_by_index(16, encoding_entry);

            StorageSnapshot snapshot;
            snapshot.method = have_method && exchange.method_view().data() == method_entry.value.data();
            for (const auto &field: exchange.request_headers()) {
                if (field.name_view() == "accept-encoding") {
                    snapshot.header_name = have_encoding && field.name == encoding_entry.name.data();
                    snapshot.header_value = have_encoding && field.value == encoding_entry.value.data();
                    break;
                }
            }
            snapshot_promise->set_value(snapshot);
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, std::move(handler));

        ASSERT_TRUE(outcome.result.has_value());
        StorageSnapshot snapshot = snapshot_future.get();
        EXPECT_TRUE(snapshot.method);
        EXPECT_TRUE(snapshot.header_name);
        EXPECT_TRUE(snapshot.header_value);
    });
}

TEST(Http2ConnectionTest, ServerCopiesHpackDynamicStorageBeforeTableMutation) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        auto append_integer = [](std::string &out, std::uint32_t value, std::uint8_t prefix_mask,
                                 std::uint8_t first_bits) {
            if (value < prefix_mask) {
                out.push_back(static_cast<char>(first_bits | value));
                return;
            }
            out.push_back(static_cast<char>(first_bits | prefix_mask));
            value -= prefix_mask;
            while (value >= 128U) {
                out.push_back(static_cast<char>((value & 0x7fU) | 0x80U));
                value >>= 7U;
            }
            out.push_back(static_cast<char>(value));
        };
        auto append_string = [&append_integer](std::string &out, std::string_view value) {
            append_integer(out, static_cast<std::uint32_t>(value.size()), 0x7fU, 0);
            out.append(value);
        };
        auto append_literal = [&append_integer, &append_string](std::string &out, std::string_view name,
                                                                std::string_view value) {
            append_integer(out, 0, 0x3fU, 0x40U);
            append_string(out, name);
            append_string(out, value);
        };
        auto append_authority = [&append_integer, &append_string](std::string &out) {
            append_integer(out, 1, 0x0fU, 0);
            append_string(out, "example.com");
        };

        std::string first_block;
        first_block.push_back(static_cast<char>(0x82U)); // :method GET
        first_block.push_back(static_cast<char>(0x87U)); // :scheme https
        first_block.push_back(static_cast<char>(0x84U)); // :path /
        append_authority(first_block);
        append_literal(first_block, "x-test", "first");

        std::string second_block;
        second_block.push_back(static_cast<char>(0x82U));
        second_block.push_back(static_cast<char>(0x87U));
        append_integer(second_block, 4, 0x0fU, 0); // literal :path
        append_string(second_block, "/check");
        append_authority(second_block);
        append_integer(second_block, 62, 0x7fU, 0x80U); // dynamic x-test: first
        append_literal(second_block, "x-large", std::string(4060, 'a')); // clears the dynamic table
        append_literal(second_block, "x-new", "overwritten"); // overwrites the old table bytes

        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += make_frame(static_cast<std::uint32_t>(first_block.size()), 0x1, 0x5, 1, first_block);
        request += make_frame(static_cast<std::uint32_t>(second_block.size()), 0x1, 0x5, 3, second_block);

        auto value_promise = std::make_shared<std::promise<std::string>>();
        auto value_future = value_promise->get_future();
        fiber::http::HttpHandler handler =
                [value_promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            if (exchange.uri().path == "/check") {
                value_promise->set_value(std::string(exchange.request_headers().get("x-test")));
            }
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, std::move(handler));

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_EQ(value_future.wait_for(std::chrono::seconds(0)), std::future_status::ready);
        EXPECT_EQ(value_future.get(), "first");
    });
}

TEST(Http2ConnectionTest, ServerRejectsPseudoPathWithoutLeadingSlash) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "GET"},
                                                     {":scheme", "https"},
                                                     {":path", "not-a-path"},
                                                     {":authority", "example.com"},
                                             },
                                             true);

        fiber::http::HttpHandler handler = [](fiber::http::HttpExchange &) -> fiber::async::Task<void> { co_return; };
        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, std::move(handler), {}, false);

        ASSERT_TRUE(outcome.result.has_value());
        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        auto it = std::find_if(frames.begin(), frames.end(),
                               [](const EncodedFrame &frame) { return frame.type == 0x3U && frame.stream_id == 1U; });
        ASSERT_NE(it, frames.end()) << describe_frames(frames);
        ASSERT_EQ(it->payload.size(), 4U);
        EXPECT_EQ(static_cast<unsigned char>((*it).payload[3]), 0x1U);
    });
}

TEST(Http2ConnectionTest, ServerExchangeAbortSendsCancelRstStream) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "POST"},
                                                     {":scheme", "https"},
                                                     {":path", "/upload"},
                                                     {":authority", "example.com"},
                                             },
                                             false);

        auto abort_result = std::make_shared<fiber::common::IoResult<void>>();
        fiber::http::HttpHandler handler =
                [abort_result](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            *abort_result = exchange.abort(fiber::common::IoErr::ConnReset);
            co_return;
        };
        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, std::move(handler));

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_TRUE(abort_result->has_value());
        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        auto it = std::find_if(frames.begin(), frames.end(),
                               [](const EncodedFrame &frame) { return frame.type == 0x3U && frame.stream_id == 1U; });
        ASSERT_NE(it, frames.end()) << describe_frames(frames);
        ASSERT_EQ(it->payload.size(), 4U);
        EXPECT_EQ(static_cast<unsigned char>(it->payload[3]), 0x8U);
    });
}

TEST(Http2ConnectionTest, LocalStreamCreationRequiresStart) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;

        TestHttp2Connection connection(options, &test_http2_stream_factory(), TestHttp2StreamFactory::ops());
        auto *owner = TestHttp2StreamOwner::create_owner();
        ASSERT_NE(owner, nullptr);
        auto lease = connection.try_attach_local_stream(owner->stream);
        EXPECT_FALSE(lease.has_value());
        delete owner;
        fiber::event::EventLoopGroup group(1);
        auto promise = std::make_shared<std::promise<bool>>();
        auto future = promise->get_future();

        group.start();
        fiber::async::spawn(group.at(0), [promise, options]() mutable -> fiber::async::DetachedTask {
            auto transport = std::make_unique<FakeHttpTransport>(std::vector<std::string>{});
            auto *fake_transport = transport.get();
            ControlHttp2Connection started(std::move(transport), fake_transport, options);
            bool opened = started.open_stream() != nullptr;
            started.request_stop();
            co_await started.stop_and_join();
            promise->set_value(opened);
            fiber::event::EventLoop::current().stop();
            co_return;
        });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        EXPECT_TRUE(future.get());
        group.join();
    });
}

TEST(Http2ConnectionTest, ClientExchangeSendRequestHeaderEncodesRequestHeaders) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        auto promise = std::make_shared<std::promise<ClientRequestHeaderRunOutcome>>();
        auto future = promise->get_future();

        group.start();
        fiber::async::spawn(group.at(0),
                            [promise]() mutable { return run_client_request_header_send(std::move(promise)); });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        ClientRequestHeaderRunOutcome outcome = future.get();
        group.join();

        ASSERT_TRUE(outcome.result.has_value());
        EXPECT_EQ(outcome.stream_id, 1U);
        ASSERT_GE(outcome.written.size(), kClientConnectionPreface.size());
        EXPECT_EQ(outcome.written.substr(0, kClientConnectionPreface.size()), kClientConnectionPreface);

        ParsedHeadersFrames parsed = collect_stream_headers_frames(
                std::string_view(outcome.written).substr(kClientConnectionPreface.size()), 1);
        ASSERT_FALSE(parsed.header_block.empty());
        EXPECT_EQ(parsed.first_flags & 0x1U, 0x1U);
        EXPECT_EQ(parsed.first_flags & 0x4U, 0x4U);

        const auto fields = decode_header_block(parsed.header_block);
        ASSERT_GE(fields.size(), 5U);
        EXPECT_EQ(fields[0].first, ":method");
        EXPECT_EQ(fields[0].second, "POST");
        EXPECT_EQ(fields[1].first, ":scheme");
        EXPECT_EQ(fields[1].second, "https");
        EXPECT_EQ(fields[2].first, ":authority");
        EXPECT_EQ(fields[2].second, "example.com");
        EXPECT_EQ(fields[3].first, ":path");
        EXPECT_EQ(fields[3].second, "/submit");

        bool found_user_agent = false;
        for (const auto &field: fields) {
            if (field.first == "user-agent" && field.second == "fiber-test") {
                found_user_agent = true;
                break;
            }
        }
        EXPECT_TRUE(found_user_agent);
    });
}

TEST(Http2ConnectionTest, ClientExchangeAbortSendsCancelRstStream) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        auto promise = std::make_shared<std::promise<ClientAbortRunOutcome>>();
        auto future = promise->get_future();

        group.start();
        fiber::async::spawn(group.at(0), [promise]() mutable { return run_client_exchange_abort(std::move(promise)); });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        ClientAbortRunOutcome outcome = future.get();
        group.join();

        ASSERT_TRUE(outcome.header_result.has_value());
        ASSERT_TRUE(outcome.abort_result.has_value());
        EXPECT_EQ(outcome.stream_id, 1U);
        EXPECT_TRUE(outcome.local_rst);

        std::vector<EncodedFrame> frames = parse_frames(strip_client_initial_flight(outcome.written));
        auto it = std::find_if(frames.begin(), frames.end(),
                               [](const EncodedFrame &frame) { return frame.type == 0x3U && frame.stream_id == 1U; });
        ASSERT_NE(it, frames.end()) << describe_frames(frames);
        ASSERT_EQ(it->payload.size(), 4U);
        EXPECT_EQ(static_cast<unsigned char>(it->payload[3]), 0x8U);
    });
}

TEST(Http2ConnectionTest, ClientExchangeEncodesExtendedConnectProtocolBeforeRegularHeaders) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        auto promise = std::make_shared<std::promise<ClientExtendedConnectRunOutcome>>();
        auto future = promise->get_future();

        group.start();
        fiber::async::spawn(group.at(0), [promise]() mutable {
            return run_client_extended_connect_header_send(std::move(promise), true);
        });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        ClientExtendedConnectRunOutcome outcome = future.get();
        group.join();

        ASSERT_TRUE(outcome.header_result.has_value());
        ASSERT_TRUE(outcome.run_result.has_value());
        EXPECT_EQ(outcome.stream_id, 1U);
        EXPECT_EQ(outcome.support_before, fiber::http::Http2ExtendedConnectSupport::Unknown);
        EXPECT_EQ(outcome.support_after, fiber::http::Http2ExtendedConnectSupport::Enabled);

        std::string payload = strip_client_initial_flight(outcome.written);
        ParsedHeadersFrames parsed = collect_stream_headers_frames(payload, 1);
        ASSERT_FALSE(parsed.header_block.empty());
        EXPECT_EQ(parsed.first_flags & 0x1U, 0x0U);

        const auto fields = decode_header_block(parsed.header_block);
        ASSERT_EQ(fields.size(), 6U);
        EXPECT_EQ(fields[0], std::make_pair(std::string(":method"), std::string("CONNECT")));
        EXPECT_EQ(fields[1], std::make_pair(std::string(":scheme"), std::string("https")));
        EXPECT_EQ(fields[2], std::make_pair(std::string(":authority"), std::string("example.com")));
        EXPECT_EQ(fields[3], std::make_pair(std::string(":path"), std::string("/chat")));
        EXPECT_EQ(fields[4], std::make_pair(std::string(":protocol"), std::string("websocket")));
        EXPECT_EQ(fields[5], std::make_pair(std::string("sec-websocket-version"), std::string("13")));
    });
}

TEST(Http2ConnectionTest, ClientExchangeReportsDisabledExtendedConnectAfterPeerSettings) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        auto promise = std::make_shared<std::promise<ClientExtendedConnectRunOutcome>>();
        auto future = promise->get_future();

        group.start();
        fiber::async::spawn(group.at(0), [promise]() mutable {
            return run_client_extended_connect_header_send(std::move(promise), false);
        });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        ClientExtendedConnectRunOutcome outcome = future.get();
        group.join();

        ASSERT_TRUE(outcome.header_result.has_value());
        ASSERT_TRUE(outcome.run_result.has_value());
        EXPECT_EQ(outcome.support_before, fiber::http::Http2ExtendedConnectSupport::Unknown);
        EXPECT_EQ(outcome.support_after, fiber::http::Http2ExtendedConnectSupport::Disabled);
    });
}

TEST(Http2ConnectionTest, ClientExchangeWriteBodyEncodesDataFrames) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        auto promise = std::make_shared<std::promise<ClientRequestBodyRunOutcome>>();
        auto future = promise->get_future();

        group.start();
        fiber::async::spawn(group.at(0),
                            [promise]() mutable { return run_client_request_body_send(std::move(promise)); });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        ClientRequestBodyRunOutcome outcome = future.get();
        group.join();

        ASSERT_TRUE(outcome.header_result.has_value());
        ASSERT_TRUE(outcome.body_result.has_value());
        EXPECT_EQ(outcome.stream_id, 1U);
        EXPECT_EQ(outcome.body_result.value(), 5U);
        EXPECT_EQ(outcome.conn_send_window, 65530);

        std::string payload = strip_client_initial_flight(outcome.written);
        ParsedHeadersFrames parsed = collect_stream_headers_frames(payload, 1);
        ASSERT_FALSE(parsed.header_block.empty());
        EXPECT_EQ(parsed.first_flags & 0x1U, 0x0U);

        std::vector<EncodedFrame> frames = parse_frames(payload);
        std::size_t data_frame_count = 0;
        for (const auto &frame: frames) {
            if (frame.type != 0x0 || frame.stream_id != 1U) {
                continue;
            }
            ++data_frame_count;
            EXPECT_EQ(frame.flags & 0x1U, 0x1U);
            EXPECT_EQ(frame.payload, "hello");
        }
        EXPECT_EQ(data_frame_count, 1U) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, TimedOutQueuedClientBodyResetsStreamAndRejectsRetry) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        auto promise = std::make_shared<std::promise<ClientBodyCancelRunOutcome>>();
        auto future = promise->get_future();

        group.start();
        fiber::async::spawn(group.at(0),
                            [promise]() mutable { return run_client_body_cancel_before_write(std::move(promise)); });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        ClientBodyCancelRunOutcome outcome = future.get();
        group.join();

        ASSERT_TRUE(outcome.header_result.has_value());
        ASSERT_FALSE(outcome.canceled_body_result.has_value());
        EXPECT_EQ(outcome.canceled_body_result.error(), fiber::common::IoErr::TimedOut);
        EXPECT_EQ(outcome.conn_window_after_cancel, 65535);
        EXPECT_EQ(outcome.stream_window_after_cancel, 65535);
        ASSERT_FALSE(outcome.retried_body_result.has_value());
        EXPECT_EQ(outcome.retried_body_result.error(), fiber::common::IoErr::TimedOut);

        const std::vector<EncodedFrame> frames = parse_frames(strip_client_initial_flight(outcome.written));
        std::size_t data_frame_count = 0;
        std::size_t rst_stream_count = 0;
        for (const EncodedFrame &frame: frames) {
            if (frame.type == 0x0 && frame.stream_id == 1U) {
                ++data_frame_count;
            } else if (frame.type == 0x3 && frame.stream_id == 1U) {
                ++rst_stream_count;
            }
        }
        EXPECT_EQ(data_frame_count, 0U) << describe_frames(frames);
        EXPECT_EQ(rst_stream_count, 1U) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, ClientWriteReturnsAfterFirstFlowControlledDataBatch) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        auto promise = std::make_shared<std::promise<ClientPartialBodyRunOutcome>>();
        auto future = promise->get_future();

        group.start();
        fiber::async::spawn(group.at(0),
                            [promise]() mutable { return run_client_partial_request_body_send(std::move(promise)); });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        ClientPartialBodyRunOutcome outcome = future.get();
        group.join();

        ASSERT_TRUE(outcome.header_result.has_value());
        ASSERT_TRUE(outcome.first_body_result.has_value());
        EXPECT_EQ(*outcome.first_body_result, 2U);
        ASSERT_TRUE(outcome.second_body_result.has_value());
        EXPECT_EQ(*outcome.second_body_result, 3U);

        const std::vector<EncodedFrame> frames = parse_frames(strip_client_initial_flight(outcome.written));
        std::vector<std::string> payloads;
        std::vector<std::uint8_t> flags;
        for (const EncodedFrame &frame: frames) {
            if (frame.type == 0x0 && frame.stream_id == 1U) {
                payloads.push_back(frame.payload);
                flags.push_back(frame.flags);
            }
        }
        ASSERT_EQ(payloads.size(), 2U) << describe_frames(frames);
        EXPECT_EQ(payloads[0], "he");
        EXPECT_EQ(flags[0] & 0x1U, 0U);
        EXPECT_EQ(payloads[1], "llo");
        EXPECT_EQ(flags[1] & 0x1U, 0x1U);
    });
}

TEST(Http2ConnectionTest, ConnectionWindowUpdateWakesQueuedBodySend) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        auto promise = std::make_shared<std::promise<ClientConnWindowWaitRunOutcome>>();
        auto future = promise->get_future();

        group.start();
        fiber::async::spawn(group.at(0), [promise]() mutable {
            return run_client_body_waiting_for_connection_window(std::move(promise));
        });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        ClientConnWindowWaitRunOutcome outcome = future.get();
        group.join();

        ASSERT_TRUE(outcome.header_result.has_value());
        ASSERT_TRUE(outcome.body_result.has_value());
        EXPECT_EQ(outcome.body_result.value(), 5U);
        EXPECT_EQ(outcome.conn_send_window, 0);
        EXPECT_EQ(outcome.stream_send_window, 65530);

        const std::vector<EncodedFrame> frames = parse_frames(strip_client_initial_flight(outcome.written));
        bool saw_data = false;
        for (const EncodedFrame &frame: frames) {
            if (frame.type == 0x0 && frame.stream_id == 1U) {
                saw_data = true;
                EXPECT_EQ(frame.payload, "hello");
                EXPECT_EQ(frame.flags & 0x1U, 0x1U);
            }
        }
        EXPECT_TRUE(saw_data) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, ClientExchangeWriteTrailerEncodesTrailerHeaders) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        auto promise = std::make_shared<std::promise<ClientRequestTrailerRunOutcome>>();
        auto future = promise->get_future();

        group.start();
        fiber::async::spawn(group.at(0),
                            [promise]() mutable { return run_client_request_trailer_send(std::move(promise)); });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        ClientRequestTrailerRunOutcome outcome = future.get();
        group.join();

        ASSERT_TRUE(outcome.header_result.has_value());
        ASSERT_TRUE(outcome.body_result.has_value());
        ASSERT_TRUE(outcome.trailer_result.has_value());
        EXPECT_EQ(outcome.stream_id, 1U);
        EXPECT_EQ(outcome.body_result.value(), 5U);

        std::string payload = strip_client_initial_flight(outcome.written);
        const auto blocks = collect_stream_header_blocks(payload, 1);
        ASSERT_EQ(blocks.size(), 2U);
        EXPECT_EQ(blocks[0].first_flags & 0x1U, 0x0U);
        EXPECT_EQ(blocks[1].first_flags & 0x1U, 0x1U);

        const auto trailer_fields = decode_header_block(blocks[1].header_block);
        ASSERT_EQ(trailer_fields.size(), 1U);
        EXPECT_EQ(trailer_fields[0].first, "digest");
        EXPECT_EQ(trailer_fields[0].second, "sha-256=xyz");

        std::vector<EncodedFrame> frames = parse_frames(payload);
        std::size_t data_frame_count = 0;
        for (const auto &frame: frames) {
            if (frame.type != 0x0 || frame.stream_id != 1U) {
                continue;
            }
            ++data_frame_count;
            EXPECT_EQ(frame.flags & 0x1U, 0x0U);
            EXPECT_EQ(frame.payload, "hello");
        }
        EXPECT_EQ(data_frame_count, 1U) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, ClientExchangeCanReadBufferedResponseBody) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        auto promise = std::make_shared<std::promise<ClientResponseBodyRunOutcome>>();
        auto future = promise->get_future();

        group.start();
        fiber::async::spawn(group.at(0),
                            [promise]() mutable { return run_client_response_body_read(std::move(promise)); });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        ClientResponseBodyRunOutcome outcome = future.get();
        group.join();

        ASSERT_TRUE(outcome.header_result.has_value());
        ASSERT_TRUE(outcome.run_result.has_value());
        ASSERT_TRUE(outcome.body_result.has_value());
        EXPECT_EQ(outcome.stream_id, 1U);

        EXPECT_TRUE(outcome.body_result->complete());
        const auto bytes = chain_to_bytes(std::move(outcome.body_result.value()));
        EXPECT_EQ(std::string(reinterpret_cast<const char *>(bytes.data()), bytes.size()), "hello");
    });
}

TEST(Http2ConnectionTest, ClientExchangeCanReadInformationalFinalAndTrailerHeaders) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        auto promise = std::make_shared<std::promise<ClientResponseHeaderRunOutcome>>();
        auto future = promise->get_future();

        group.start();
        fiber::async::spawn(group.at(0), [promise]() mutable {
            return run_client_response_headers_and_trailers_read(std::move(promise));
        });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        ClientResponseHeaderRunOutcome outcome = future.get();
        group.join();

        ASSERT_TRUE(outcome.header_result.has_value());
        ASSERT_TRUE(outcome.run_result.has_value());
        ASSERT_TRUE(outcome.informational_result.has_value());
        ASSERT_TRUE(outcome.informational.present);
        EXPECT_EQ(outcome.informational.kind, fiber::http::OutgoingHeaderKind::Informational);
        EXPECT_EQ(outcome.informational.status_code, 103);
        EXPECT_FALSE(outcome.informational.end_stream);
        ASSERT_EQ(outcome.informational.headers.size(), 1U);
        EXPECT_EQ(outcome.informational.headers[0].first, "link");
        EXPECT_EQ(outcome.informational.headers[0].second, "</style.css>; rel=preload");

        ASSERT_TRUE(outcome.final_result.has_value());
        ASSERT_TRUE(outcome.final.present);
        EXPECT_EQ(outcome.final.kind, fiber::http::OutgoingHeaderKind::Final);
        EXPECT_EQ(outcome.final.status_code, 200);
        EXPECT_FALSE(outcome.final.end_stream);
        ASSERT_EQ(outcome.final.headers.size(), 1U);
        EXPECT_EQ(outcome.final.headers[0].first, "content-type");
        EXPECT_EQ(outcome.final.headers[0].second, "text/plain");

        ASSERT_TRUE(outcome.body_result.has_value());
        EXPECT_TRUE(outcome.body_result->complete());
        const auto body_bytes = chain_to_bytes(std::move(outcome.body_result.value()));
        EXPECT_EQ(std::string(reinterpret_cast<const char *>(body_bytes.data()), body_bytes.size()), "hello");

        ASSERT_TRUE(outcome.trailer_result.has_value());
        ASSERT_TRUE(outcome.trailer.present);
        EXPECT_EQ(outcome.trailer.kind, fiber::http::OutgoingHeaderKind::Trailer);
        EXPECT_EQ(outcome.trailer.status_code, 0);
        EXPECT_TRUE(outcome.trailer.end_stream);
        ASSERT_EQ(outcome.trailer.headers.size(), 1U);
        EXPECT_EQ(outcome.trailer.headers[0].first, "digest");
        EXPECT_EQ(outcome.trailer.headers[0].second, "sha-256=xyz");

        ASSERT_TRUE(outcome.end_result.has_value());
        EXPECT_EQ(*outcome.end_result, nullptr);
    });
}

TEST(Http2ConnectionTest, ClientExchangeHeaderEndStreamClosesBodyAndHeaderInput) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        auto promise = std::make_shared<std::promise<ClientResponseHeaderRunOutcome>>();
        auto future = promise->get_future();

        group.start();
        fiber::async::spawn(group.at(0), [promise]() mutable {
            return run_client_response_header_end_stream_read(std::move(promise));
        });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        ClientResponseHeaderRunOutcome outcome = future.get();
        group.join();

        ASSERT_TRUE(outcome.header_result.has_value());
        ASSERT_TRUE(outcome.run_result.has_value());
        ASSERT_TRUE(outcome.final_result.has_value());
        ASSERT_TRUE(outcome.final.present);
        EXPECT_EQ(outcome.final.kind, fiber::http::OutgoingHeaderKind::Final);
        EXPECT_EQ(outcome.final.status_code, 204);
        EXPECT_TRUE(outcome.final.end_stream);
        ASSERT_EQ(outcome.final.headers.size(), 1U);
        EXPECT_EQ(outcome.final.headers[0].first, "content-type");
        EXPECT_EQ(outcome.final.headers[0].second, "text/plain");

        ASSERT_TRUE(outcome.body_result.has_value());
        EXPECT_EQ(outcome.body_result->readable_bytes(), 0U);
        EXPECT_TRUE(outcome.body_result->complete());

        ASSERT_TRUE(outcome.end_result.has_value());
        EXPECT_EQ(*outcome.end_result, nullptr);
    });
}

TEST(Http2ConnectionTest, ClientExchangeReadHeaderAndBodyReturnCanceledAfterRstStream) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        auto promise = std::make_shared<std::promise<ClientResponseAbortRunOutcome>>();
        auto future = promise->get_future();

        group.start();
        fiber::async::spawn(group.at(0), [promise]() mutable {
            return run_client_response_read_after_rst_stream(std::move(promise));
        });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        ClientResponseAbortRunOutcome outcome = future.get();
        group.join();

        ASSERT_TRUE(outcome.header_result.has_value());
        ASSERT_TRUE(outcome.run_result.has_value());
        ASSERT_FALSE(outcome.read_header_result.has_value());
        EXPECT_EQ(outcome.read_header_result.error(), fiber::common::IoErr::Canceled);
        ASSERT_FALSE(outcome.read_body_result.has_value());
        EXPECT_EQ(outcome.read_body_result.error(), fiber::common::IoErr::Canceled);
    });
}

TEST(Http2ConnectionTest, ClientExchangeSendRequestHeaderReturnsCanceledAfterPeerGoaway) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        auto promise = std::make_shared<std::promise<ClientGoawayRunOutcome>>();
        auto future = promise->get_future();

        group.start();
        fiber::async::spawn(group.at(0),
                            [promise]() mutable { return run_client_exchange_open_after_goaway(std::move(promise)); });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        ClientGoawayRunOutcome outcome = future.get();
        group.join();

        EXPECT_EQ(outcome.state, fiber::http::Http2Connection::State::Draining);
        ASSERT_FALSE(outcome.send_result.has_value());
        EXPECT_EQ(outcome.send_result.error(), fiber::common::IoErr::Canceled);
    });
}

TEST(Http2ConnectionTest, GracefulShutdownSendsGoawayAndClosesTransportAfterQueueDrains) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        options.initial_connection_recv_window = 65535;

        ControlRunOutcome outcome = execute_control_connection(
                {},
                [](ControlHttp2Connection &connection, fiber::http::Http2Stream *, fiber::http::Http2Stream *) {
                    connection.request_graceful_close();
                    EXPECT_EQ(connection.open_stream(1), nullptr);
                },
                options, true, false);

        ASSERT_TRUE(outcome.result.has_value());
        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        ASSERT_EQ(frames.size(), 1U) << describe_frames(frames);
        EXPECT_EQ(frames[0].type, 0x7);
        EXPECT_EQ(frames[0].stream_id, 0U);
        EXPECT_EQ(outcome.state, fiber::http::Http2Connection::State::Closed);
        EXPECT_GE(outcome.transport_close_count, 1U);
    });
}

TEST(Http2ConnectionTest, RetainedClosedStreamDetachesFromConnectionBeforeLeaseRelease) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;

        RetainedStreamOutcome outcome = execute_retained_stream_connection(options);

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_TRUE(outcome.stream_opened);
        EXPECT_FALSE(outcome.stream_registered_after_run);
        EXPECT_TRUE(outcome.lease_valid_after_run);
        EXPECT_FALSE(outcome.attached_after_run);
        EXPECT_EQ(outcome.close_reason, fiber::common::IoErr::Canceled);
    });
}

TEST(Http2ConnectionTest, SendsStableSpanAcrossPartialWrites) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        SendOutcome outcome = execute_send_connection(
                [](SendingHttp2Connection &connection) { return connection.submit_bytes("hello world"); }, 11,
                {3, 4, 4});

        ASSERT_EQ(outcome.submit_error, fiber::common::IoErr::None);
        EXPECT_EQ(outcome.written, "hello world");
    });
}

TEST(Http2ConnectionTest, SendsIoBufChainUsingWritev) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool & /*pool*/) {
        SendOutcome outcome = execute_send_connection(
                [](SendingHttp2Connection &connection) {
                    fiber::mem::IoBuf first = fiber::mem::IoBuf::allocate(4);
                    if (!first) {
                        return fiber::common::IoErr::NoMem;
                    }
                    std::memcpy(first.writable_data(), "ab", 2);
                    first.commit(2);

                    fiber::mem::IoBuf second = fiber::mem::IoBuf::allocate(8);
                    if (!second) {
                        return fiber::common::IoErr::NoMem;
                    }
                    std::memcpy(second.writable_data(), "cdef", 4);
                    second.commit(4);


                    fiber::mem::IoBufChain chain;
                    if (!chain.append(std::move(first))) {
                        return fiber::common::IoErr::NoMem;
                    }
                    if (!chain.append(std::move(second))) {
                        return fiber::common::IoErr::NoMem;
                    }
                    std::array<iovec, 4> iov{};
                    int count = chain.fill_write_iov(iov.data(), static_cast<int>(iov.size()));
                    std::string flattened;
                    for (int i = 0; i < count; ++i) {
                        flattened.append(static_cast<const char *>(iov[i].iov_base), iov[i].iov_len);
                    }
                    return connection.submit_bytes(flattened);
                },
                6, {4, 2});

        ASSERT_EQ(outcome.submit_error, fiber::common::IoErr::None);
        EXPECT_EQ(outcome.written, "abcdef");
    });
}

TEST(Http2ConnectionTest, ServerHandlerCanSendHeaderOnlyResponseHeaders) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "GET"},
                                                     {":scheme", "https"},
                                                     {":path", "/"},
                                                     {":authority", "example.com"},
                                             },
                                             true);

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)});

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_TRUE(outcome.header_result.has_value());

        ParsedHeadersFrames parsed = collect_stream_headers_frames(outcome.written, 1);
        ASSERT_FALSE(parsed.header_block.empty());
        EXPECT_EQ(parsed.first_flags & 0x1U, 0x1U);
        EXPECT_EQ(parsed.first_flags & 0x4U, 0x4U);

        const auto fields = decode_header_block(parsed.header_block);
        ASSERT_FALSE(fields.empty());
        EXPECT_EQ(fields[0].first, ":status");
        EXPECT_EQ(fields[0].second, "204");

        bool found_server = false;
        for (const auto &field: fields) {
            if (field.first == "server" && field.second == "fiber") {
                found_server = true;
                break;
            }
        }
        EXPECT_TRUE(found_server);
    });
}

TEST(Http2ConnectionTest, ServerHandlerCanSendInformationalHeadersBeforeFinalResponse) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "GET"},
                                                     {":scheme", "https"},
                                                     {":path", "/"},
                                                     {":authority", "example.com"},
                                             },
                                             true);

        auto continue_result = std::make_shared<fiber::common::IoResult<void>>();
        auto final_result = std::make_shared<fiber::common::IoResult<void>>();
        fiber::http::HttpHandler handler =
                [continue_result, final_result](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            *continue_result = co_await exchange.send_continue_header();
            if (!*continue_result) {
                co_return;
            }
            fiber::http::HttpHeaders headers(exchange.pool());
            headers.set("server", "fiber");
            *final_result = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 204,
                    .headers = &headers,
                    .end_stream = true,
            });
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, std::move(handler));

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_TRUE(continue_result->has_value());
        ASSERT_TRUE(final_result->has_value());

        const auto blocks = collect_stream_header_blocks(outcome.written, 1);
        ASSERT_EQ(blocks.size(), 2U);

        EXPECT_EQ(blocks[0].first_flags & 0x1U, 0x0U);
        EXPECT_EQ(blocks[0].first_flags & 0x4U, 0x4U);
        const auto informational_fields = decode_header_block(blocks[0].header_block);
        ASSERT_EQ(informational_fields.size(), 1U);
        EXPECT_EQ(informational_fields[0].first, ":status");
        EXPECT_EQ(informational_fields[0].second, "100");

        EXPECT_EQ(blocks[1].first_flags & 0x1U, 0x1U);
        EXPECT_EQ(blocks[1].first_flags & 0x4U, 0x4U);
        const auto final_fields = decode_header_block(blocks[1].header_block);
        ASSERT_FALSE(final_fields.empty());
        EXPECT_EQ(final_fields[0].first, ":status");
        EXPECT_EQ(final_fields[0].second, "204");

        bool found_server = false;
        for (const auto &field: final_fields) {
            if (field.first == "server" && field.second == "fiber") {
                found_server = true;
                break;
            }
        }
        EXPECT_TRUE(found_server);
    });
}

TEST(Http2ConnectionTest, ServerFinalResponseDiscardsUnreadRequestBodyWithoutReset) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "POST"},
                                                     {":scheme", "https"},
                                                     {":path", "/upload"},
                                                     {":authority", "example.com"},
                                                     {"content-length", "6"},
                                             },
                                             false);

        auto header_result = std::make_shared<fiber::common::IoResult<void>>();
        fiber::http::HttpHandler handler =
                [header_result](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            *header_result = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 413,
                    .headers = nullptr,
                    .body = fiber::http::HttpBodySpec::ContentLength(0),
                    .end_stream = true,
            });
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, std::move(handler));

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_TRUE(header_result->has_value());

        const auto blocks = collect_stream_header_blocks(outcome.written, 1);
        ASSERT_EQ(blocks.size(), 1U);
        const auto fields = decode_header_block(blocks[0].header_block);
        ASSERT_FALSE(fields.empty());
        EXPECT_EQ(fields[0].first, ":status");
        EXPECT_EQ(fields[0].second, "413");

        const std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        auto rst = std::find_if(frames.begin(), frames.end(),
                                [](const EncodedFrame &frame) { return frame.type == 0x3U && frame.stream_id == 1U; });
        EXPECT_EQ(rst, frames.end()) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, ServerHandlerCanSendResponseBodyDataFrames) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "GET"},
                                                     {":scheme", "https"},
                                                     {":path", "/body"},
                                                     {":authority", "example.com"},
                                             },
                                             true);

        auto header_result = std::make_shared<fiber::common::IoResult<void>>();
        auto body_result = std::make_shared<fiber::common::IoResult<size_t>>();
        fiber::http::HttpHandler handler =
                [header_result, body_result](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            fiber::http::HttpHeaders headers(exchange.pool());
            headers.set("server", "fiber");
            *header_result = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .headers = &headers,
                    .end_stream = false,
            });
            if (!*header_result) {
                co_return;
            }
            *body_result = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>("hello"), 5, true);
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, std::move(handler));

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_TRUE(header_result->has_value());
        ASSERT_TRUE(body_result->has_value());
        EXPECT_EQ(body_result->value(), 5U);

        ParsedHeadersFrames parsed = collect_stream_headers_frames(outcome.written, 1);
        ASSERT_FALSE(parsed.header_block.empty());
        EXPECT_EQ(parsed.first_flags & 0x1U, 0x0U);
        EXPECT_EQ(parsed.first_flags & 0x4U, 0x4U);

        const auto fields = decode_header_block(parsed.header_block);
        ASSERT_FALSE(fields.empty());
        EXPECT_EQ(fields[0].first, ":status");
        EXPECT_EQ(fields[0].second, "200");

        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        std::size_t data_frame_count = 0;
        for (const auto &frame: frames) {
            if (frame.type != 0x0 || frame.stream_id != 1U) {
                continue;
            }
            ++data_frame_count;
            EXPECT_EQ(frame.flags & 0x1U, 0x1U);
            EXPECT_EQ(frame.payload, "hello");
        }
        EXPECT_EQ(data_frame_count, 1U) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, ServerHandlerWriteAcceptsMultipleFramesPerBatch) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "GET"},
                                                     {":scheme", "https"},
                                                     {":path", "/body-batch"},
                                                     {":authority", "example.com"},
                                             },
                                             true);

        // Larger than one max-size frame but within the per-stream batch, so a
        // single write() accepts everything and the batch is split into frames.
        const std::size_t body_size = (16384 * 2) + 7000;
        auto body = std::make_shared<std::string>(body_size, 'b');
        auto header_result = std::make_shared<fiber::common::IoResult<void>>();
        auto body_result = std::make_shared<fiber::common::IoResult<size_t>>();
        fiber::http::HttpHandler handler = [header_result, body_result,
                                            body](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            *header_result = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .end_stream = false,
            });
            if (!*header_result) {
                co_return;
            }
            *body_result =
                    co_await exchange.write(reinterpret_cast<const std::uint8_t *>(body->data()), body->size(), true);
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, std::move(handler));

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_TRUE(header_result->has_value());
        ASSERT_TRUE(body_result->has_value());
        EXPECT_EQ(body_result->value(), body_size);

        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        std::vector<std::size_t> data_sizes;
        std::string reassembled;
        std::uint8_t last_flags = 0;
        for (const auto &frame: frames) {
            if (frame.type != 0x0 || frame.stream_id != 1U) {
                continue;
            }
            data_sizes.push_back(frame.payload.size());
            reassembled += frame.payload;
            last_flags = frame.flags;
        }
        EXPECT_EQ(data_sizes, (std::vector<std::size_t>{16384, 16384, 7000})) << describe_frames(frames);
        EXPECT_EQ(last_flags & 0x1U, 0x1U);
        EXPECT_EQ(reassembled, *body);
    });
}

TEST(Http2ConnectionTest, ServerHandlerResumesBodySendAfterStreamWindowUpdate) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.initial_stream_send_window = 0;

        std::string first = std::string(kClientConnectionPreface);
        first += make_frame(0, 0x4, 0x0, 0, {});
        first += build_headers_frame_bytes(1,
                                           {
                                                   {":method", "GET"},
                                                   {":scheme", "https"},
                                                   {":path", "/body-window"},
                                                   {":authority", "example.com"},
                                           },
                                           true);
        std::string stream_update_payload(4, '\0');
        stream_update_payload[3] = 5;
        std::string second = make_frame(4, 0x8, 0x0, 1, stream_update_payload);

        auto header_result = std::make_shared<fiber::common::IoResult<void>>();
        auto body_result = std::make_shared<fiber::common::IoResult<size_t>>();
        fiber::http::HttpHandler handler =
                [header_result, body_result](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            *header_result = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .end_stream = false,
            });
            if (!*header_result) {
                co_return;
            }
            *body_result = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>("hello"), 5, true);
            co_return;
        };

        ServerHeaderRunOutcome outcome =
                execute_server_request({std::move(first), std::move(second)}, std::move(handler), options);

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_TRUE(header_result->has_value());
        ASSERT_TRUE(body_result->has_value());
        EXPECT_EQ(body_result->value(), 5U);

        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        bool saw_headers = false;
        bool saw_data = false;
        for (const auto &frame: frames) {
            if (frame.stream_id != 1U) {
                continue;
            }
            if (frame.type == 0x1) {
                saw_headers = true;
                continue;
            }
            if (frame.type == 0x0) {
                saw_data = true;
                EXPECT_EQ(frame.payload, "hello");
                EXPECT_EQ(frame.flags & 0x1U, 0x1U);
            }
        }
        EXPECT_TRUE(saw_headers) << describe_frames(frames);
        EXPECT_TRUE(saw_data) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, ServerWriteReturnsAfterFirstFlowControlledDataBatch) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.initial_stream_send_window = 2;

        std::string first = std::string(kClientConnectionPreface);
        first += make_frame(0, 0x4, 0x0, 0, {});
        first += build_headers_frame_bytes(1,
                                           {
                                                   {":method", "GET"},
                                                   {":scheme", "https"},
                                                   {":path", "/partial-body"},
                                                   {":authority", "example.com"},
                                           },
                                           true);
        auto first_result = std::make_shared<fiber::common::IoResult<std::size_t>>();
        fiber::http::HttpHandler handler =
                [first_result](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            auto header = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .body = fiber::http::HttpBodySpec::ContentLength(5),
                    .end_stream = false,
            });
            if (!header) {
                co_return;
            }
            constexpr std::string_view kBody = "hello";
            *first_result =
                    co_await exchange.write(reinterpret_cast<const std::uint8_t *>(kBody.data()), kBody.size(), true);
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(first)}, std::move(handler), options);

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_TRUE(first_result->has_value());
        EXPECT_EQ(**first_result, 2U);

        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        std::vector<std::string> payloads;
        std::vector<std::uint8_t> flags;
        for (const auto &frame: frames) {
            if (frame.type == 0x0 && frame.stream_id == 1U) {
                payloads.push_back(frame.payload);
                flags.push_back(frame.flags);
            }
        }
        ASSERT_EQ(payloads.size(), 1U) << describe_frames(frames);
        EXPECT_EQ(payloads[0], "he");
        EXPECT_EQ(flags[0] & 0x1U, 0U);
    });
}

TEST(Http2ConnectionTest, ServerWriteTimeoutResetsStreamAndRejectsRetry) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.initial_stream_send_window = 0;

        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "GET"},
                                                     {":scheme", "https"},
                                                     {":path", "/write-timeout"},
                                                     {":authority", "example.com"},
                                             },
                                             true);

        auto first_result =
                std::make_shared<fiber::common::IoResult<std::size_t>>(std::unexpected(fiber::common::IoErr::Invalid));
        auto retry_result =
                std::make_shared<fiber::common::IoResult<std::size_t>>(std::unexpected(fiber::common::IoErr::Invalid));
        auto terminal_error = std::make_shared<fiber::common::IoErr>(fiber::common::IoErr::None);
        fiber::http::HttpHandler handler = [first_result, retry_result, terminal_error](
                                                   fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            auto header = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .body = fiber::http::HttpBodySpec::ContentLength(5),
                    .end_stream = false,
            });
            if (!header) {
                co_return;
            }

            constexpr std::string_view kBody = "hello";
            *first_result = co_await exchange.write(reinterpret_cast<const std::uint8_t *>(kBody.data()), kBody.size(),
                                                    true, std::chrono::milliseconds::zero());
            *retry_result = co_await exchange.write(reinterpret_cast<const std::uint8_t *>(kBody.data()), kBody.size(),
                                                    true, std::chrono::milliseconds::zero());
            *terminal_error = exchange.response_stats().terminal_error;
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, std::move(handler), options);

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_FALSE(first_result->has_value());
        EXPECT_EQ(first_result->error(), fiber::common::IoErr::TimedOut);
        ASSERT_FALSE(retry_result->has_value());
        EXPECT_EQ(retry_result->error(), fiber::common::IoErr::TimedOut);
        EXPECT_EQ(*terminal_error, fiber::common::IoErr::TimedOut);

        std::size_t reset_count = 0;
        for (const auto &frame: parse_frames(outcome.written)) {
            if (frame.type == 0x3 && frame.stream_id == 1U) {
                ++reset_count;
            }
        }
        EXPECT_EQ(reset_count, 1U);
    });
}

namespace {
ServerHeaderRunOutcome run_server_response_trailer(bool send_final, bool end_body, bool end_trailer) {
    std::string request(kClientConnectionPreface);
    request += make_frame(0, 0x4, 0, 0, {});
    request += build_headers_frame_bytes(
            1, {{":method", "GET"}, {":scheme", "https"}, {":path", "/trailers"}, {":authority", "example.com"}}, true);
    fiber::http::HttpHandler handler = [send_final, end_body,
                                        end_trailer](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
        if (send_final) {
            auto header = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
            });
            EXPECT_TRUE(header.has_value());
            if (!header) {
                co_return;
            }
        }
        if (end_body) {
            auto body = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>("hello"), 5, true);
            EXPECT_TRUE(body.has_value());
            if (!body) {
                co_return;
            }
        }
        fiber::http::HttpHeaders trailers(exchange.pool());
        trailers.set("digest", "xyz");
        auto trailer = co_await exchange.send_header({
                .kind = fiber::http::OutgoingHeaderKind::Trailer,
                .headers = &trailers,
                .end_stream = end_trailer,
        });
        EXPECT_TRUE(trailer.has_value());
        EXPECT_TRUE(exchange.response_stats().completed);
    };
    return execute_server_request({std::move(request)}, std::move(handler));
}
} // namespace

#if GTEST_HAS_DEATH_TEST
TEST(Http2ConnectionDeathTest, TrailerBeforeFinalHeaderAsserts) {
    EXPECT_DEATH(::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
                     (void) run_server_response_trailer(false, false, true);
                 }),
                 "response_stats_.header_sent");
}

TEST(Http2ConnectionDeathTest, TrailerWithoutEndStreamAsserts) {
    EXPECT_DEATH(::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
                     (void) run_server_response_trailer(true, false, false);
                 }),
                 "header.end_stream");
}

TEST(Http2ConnectionDeathTest, TrailerAfterBodyEndAsserts) {
    EXPECT_DEATH(::fiber::test::run_in_loop(
                         [&](::fiber::mem::IoBufNodePool &) { (void) run_server_response_trailer(true, true, true); }),
                 "!response_stats_.completed");
}
#endif

TEST(Http2ConnectionTest, ServerHandlerCanSendEmptyBodyResponseTrailers) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        const auto outcome = run_server_response_trailer(true, false, true);
        ASSERT_TRUE(outcome.result.has_value());
        const auto blocks = collect_stream_header_blocks(outcome.written, 1);
        ASSERT_EQ(blocks.size(), 2U);
        EXPECT_EQ(blocks[0].first_flags & 0x1U, 0U);
        EXPECT_EQ(blocks[1].first_flags & 0x1U, 1U);
        const auto fields = decode_header_block(blocks[1].header_block);
        ASSERT_EQ(fields.size(), 1U);
        EXPECT_EQ(fields[0].first, "digest");
        EXPECT_EQ(fields[0].second, "xyz");
    });
}

TEST(Http2ConnectionTest, ServerHandlerCanSendResponseTrailers) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "GET"},
                                                     {":scheme", "https"},
                                                     {":path", "/trailers"},
                                                     {":authority", "example.com"},
                                             },
                                             true);

        auto header_result = std::make_shared<fiber::common::IoResult<void>>();
        auto body_result = std::make_shared<fiber::common::IoResult<size_t>>();
        auto trailer_result = std::make_shared<fiber::common::IoResult<void>>();
        fiber::http::HttpHandler handler = [header_result, body_result, trailer_result](
                                                   fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            fiber::http::HttpHeaders headers(exchange.pool());
            headers.set("server", "fiber");
            *header_result = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .headers = &headers,
                    .end_stream = false,
            });
            if (!*header_result) {
                co_return;
            }

            *body_result = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>("hello"), 5, false);
            if (!*body_result) {
                co_return;
            }

            fiber::http::HttpHeaders trailers(exchange.pool());
            trailers.set("digest", "sha-256=xyz");
            *trailer_result = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Trailer,
                    .headers = &trailers,
                    .end_stream = true,
            });
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, std::move(handler));

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_TRUE(header_result->has_value());
        ASSERT_TRUE(body_result->has_value());
        ASSERT_TRUE(trailer_result->has_value());
        EXPECT_EQ(body_result->value(), 5U);

        const auto blocks = collect_stream_header_blocks(outcome.written, 1);
        ASSERT_EQ(blocks.size(), 2U);

        EXPECT_EQ(blocks[0].first_flags & 0x1U, 0x0U);
        const auto final_fields = decode_header_block(blocks[0].header_block);
        ASSERT_FALSE(final_fields.empty());
        EXPECT_EQ(final_fields[0].first, ":status");
        EXPECT_EQ(final_fields[0].second, "200");

        EXPECT_EQ(blocks[1].first_flags & 0x1U, 0x1U);
        const auto trailer_fields = decode_header_block(blocks[1].header_block);
        ASSERT_EQ(trailer_fields.size(), 1U);
        EXPECT_EQ(trailer_fields[0].first, "digest");
        EXPECT_EQ(trailer_fields[0].second, "sha-256=xyz");

        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        std::size_t data_frame_count = 0;
        for (const auto &frame: frames) {
            if (frame.type != 0x0 || frame.stream_id != 1U) {
                continue;
            }
            ++data_frame_count;
            EXPECT_EQ(frame.flags & 0x1U, 0x0U);
            EXPECT_EQ(frame.payload, "hello");
        }
        EXPECT_EQ(data_frame_count, 1U) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, ServerIgnoresPriorityUpdateFrame) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        // NOLINTNEXTLINE(bugprone-string-constructor) embedded NUL is the frame payload
        request += make_frame(8, 0x10, 0x0, 0, std::string("\0\0\0\1u=1", 8));
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "GET"},
                                                     {":scheme", "https"},
                                                     {":path", "/"},
                                                     {":authority", "example.com"},
                                             },
                                             true);

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)});

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_TRUE(outcome.header_result.has_value());

        ParsedHeadersFrames parsed = collect_stream_headers_frames(outcome.written, 1);
        ASSERT_FALSE(parsed.header_block.empty());
        EXPECT_EQ(parsed.first_flags & 0x1U, 0x1U);
        EXPECT_EQ(parsed.first_flags & 0x4U, 0x4U);

        const auto fields = decode_header_block(parsed.header_block);
        ASSERT_FALSE(fields.empty());
        EXPECT_EQ(fields[0].first, ":status");
        EXPECT_EQ(fields[0].second, "204");
    });
}

TEST(Http2ConnectionTest, ServerHandlerCanReadBufferedRequestBodyAcrossMultipleDataFrames) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "POST"},
                                                     {":scheme", "https"},
                                                     {":path", "/upload"},
                                                     {":authority", "example.com"},
                                                     {"content-length", "11"},
                                             },
                                             false);
        request += make_frame(6, 0x0, 0x0, 1, "hello ");
        request += make_frame(5, 0x0, 0x1, 1, "world");

        auto observed_body = std::make_shared<std::string>();
        auto last_flags = std::make_shared<std::vector<bool>>();
        auto read_result = std::make_shared<fiber::common::IoResult<void>>();
        auto header_result = std::make_shared<fiber::common::IoResult<void>>();
        auto framing_ok = std::make_shared<bool>(false);
        fiber::http::HttpHandler handler = [observed_body, last_flags, read_result, header_result, framing_ok](
                                                   fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            const auto body_spec = exchange.request_body_spec();
            *framing_ok = body_spec.is_content_length() && body_spec.content_length() == 11;
            co_await fiber::async::sleep(std::chrono::milliseconds(2));

            for (;;) {
                auto chunk = co_await exchange.read_body(4);
                if (!chunk) {
                    *read_result = std::unexpected(chunk.error());
                    co_return;
                }

                const bool last = chunk->complete();
                const auto bytes = chain_to_bytes(std::move(*chunk));
                observed_body->append(reinterpret_cast<const char *>(bytes.data()), bytes.size());
                last_flags->push_back(last);
                if (last) {
                    break;
                }
            }

            *read_result = fiber::common::IoResult<void>{};
            fiber::http::HttpHeaders headers(exchange.pool());
            headers.set("server", "fiber");
            *header_result = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 204,
                    .headers = &headers,
                    .end_stream = true,
            });
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, std::move(handler));

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_TRUE(read_result->has_value());
        ASSERT_TRUE(header_result->has_value());
        EXPECT_TRUE(*framing_ok);
        EXPECT_EQ(*observed_body, "hello world");
        ASSERT_EQ(last_flags->size(), 3U);
        EXPECT_FALSE((*last_flags)[0]);
        EXPECT_FALSE((*last_flags)[1]);
        EXPECT_TRUE((*last_flags)[2]);

        ParsedHeadersFrames parsed = collect_stream_headers_frames(outcome.written, 1);
        ASSERT_FALSE(parsed.header_block.empty());
        EXPECT_EQ(parsed.first_flags & 0x1U, 0x1U);
        EXPECT_EQ(parsed.first_flags & 0x4U, 0x4U);
    });
}

TEST(Http2ConnectionTest, ServerHandlerCanAwaitLaterRequestBodyFrame) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string first = std::string(kClientConnectionPreface);
        first += make_frame(0, 0x4, 0x0, 0, {});
        first += build_headers_frame_bytes(1,
                                           {
                                                   {":method", "POST"},
                                                   {":scheme", "https"},
                                                   {":path", "/delayed"},
                                                   {":authority", "example.com"},
                                           },
                                           false);
        std::string second = make_frame(12, 0x0, 0x1, 1, "delayed body");

        auto observed_body = std::make_shared<std::string>();
        auto observed_last = std::make_shared<bool>(false);
        auto read_result = std::make_shared<fiber::common::IoResult<fiber::mem::IoBufChain>>();
        auto header_result = std::make_shared<fiber::common::IoResult<void>>();
        fiber::http::HttpHandler handler = [observed_body, observed_last, read_result, header_result](
                                                   fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            *read_result = co_await exchange.read_body(64);
            if (!*read_result) {
                co_return;
            }

            *observed_last = read_result->value().complete();
            const auto bytes = chain_to_bytes(std::move(read_result->value()));
            observed_body->assign(reinterpret_cast<const char *>(bytes.data()), bytes.size());

            fiber::http::HttpHeaders headers(exchange.pool());
            headers.set("server", "fiber");
            *header_result = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 204,
                    .headers = &headers,
                    .end_stream = true,
            });
            co_return;
        };

        ServerHeaderRunOutcome outcome =
                execute_server_request({std::move(first), std::move(second)}, std::move(handler));

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_TRUE(read_result->has_value());
        ASSERT_TRUE(header_result->has_value());
        EXPECT_EQ(*observed_body, "delayed body");
        EXPECT_TRUE(*observed_last);
    });
}

TEST(Http2ConnectionTest, ServerHandlerSendAfterConnectionCloseReturnsCanceled) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "GET"},
                                                     {":scheme", "https"},
                                                     {":path", "/late-send"},
                                                     {":authority", "example.com"},
                                             },
                                             true);

        ServerDelayedSendAfterCloseOutcome outcome = execute_server_delayed_send_after_close({std::move(request)});

        ASSERT_TRUE(outcome.run_result.has_value());
        ASSERT_TRUE(outcome.delayed_send_completed);
        ASSERT_FALSE(outcome.delayed_send_result.has_value());
        EXPECT_EQ(outcome.delayed_send_result.error(), fiber::common::IoErr::Canceled);
    });
}

TEST(Http2ConnectionTest, ServerReadBodyReturnsLastWhenRequestEndsAtHeaders) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "POST"},
                                                     {":scheme", "https"},
                                                     {":path", "/empty"},
                                                     {":authority", "example.com"},
                                             },
                                             true);

        auto read_result = std::make_shared<fiber::common::IoResult<fiber::mem::IoBufChain>>();
        auto framing_is_none = std::make_shared<bool>(false);
        fiber::http::HttpHandler handler =
                [read_result, framing_is_none](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            *framing_is_none = exchange.request_body_spec().is_none();
            *read_result = co_await exchange.read_body(64);
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, std::move(handler));

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_TRUE(read_result->has_value());
        EXPECT_TRUE(*framing_is_none);
        EXPECT_EQ(read_result->value().readable_bytes(), 0U);
        EXPECT_TRUE(read_result->value().complete());
    });
}

TEST(Http2ConnectionTest, ServerReadBodyTimesOutWhileWaitingForMoreBody) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "POST"},
                                                     {":scheme", "https"},
                                                     {":path", "/timeout"},
                                                     {":authority", "example.com"},
                                             },
                                             false);

        auto read_result = std::make_shared<fiber::common::IoResult<fiber::mem::IoBufChain>>();
        fiber::http::HttpHandler handler =
                [read_result](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            *read_result = co_await exchange.read_body(64, std::chrono::seconds(0));
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, std::move(handler));

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_FALSE(read_result->has_value());
        EXPECT_EQ(read_result->error(), fiber::common::IoErr::TimedOut);
    });
}

TEST(Http2ConnectionTest, ServerReadBodyReturnsCanceledWhenPeerResetsStreamWhileWaiting) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string first = std::string(kClientConnectionPreface);
        first += make_frame(0, 0x4, 0x0, 0, {});
        first += build_headers_frame_bytes(1,
                                           {
                                                   {":method", "POST"},
                                                   {":scheme", "https"},
                                                   {":path", "/rst"},
                                                   {":authority", "example.com"},
                                           },
                                           false);

        std::string rst_payload(4, '\0');
        std::string second = make_frame(4, 0x3, 0x0, 1, rst_payload);

        auto read_result = std::make_shared<fiber::common::IoResult<fiber::mem::IoBufChain>>();
        fiber::http::HttpHandler handler =
                [read_result](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            *read_result = co_await exchange.read_body(64);
            co_return;
        };

        ServerHeaderRunOutcome outcome =
                execute_server_request({std::move(first), std::move(second)}, std::move(handler));

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_FALSE(read_result->has_value());
        EXPECT_EQ(read_result->error(), fiber::common::IoErr::Canceled);
    });
}

TEST(Http2ConnectionTest, ServerResponseChannelWaitObservesPeerResetBeforeHandlerDispatch) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string first = std::string(kClientConnectionPreface);
        first += make_frame(0, 0x4, 0x0, 0, {});
        first += build_headers_frame_bytes(1,
                                           {
                                                   {":method", "GET"},
                                                   {":scheme", "https"},
                                                   {":path", "/response-channel-reset"},
                                                   {":authority", "example.com"},
                                           },
                                           false);

        std::string rst_payload(4, '\0');
        std::string second = make_frame(4, 0x3, 0x0, 1, rst_payload);

        auto initial_closed = std::make_shared<bool>(true);
        auto final_closed = std::make_shared<bool>(false);
        auto wait_result =
                std::make_shared<fiber::common::IoResult<void>>(std::unexpected(fiber::common::IoErr::Invalid));
        fiber::http::HttpHandler handler = [initial_closed, final_closed, wait_result](
                                                   fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            *initial_closed = exchange.response_channel_closed();
            *wait_result = co_await exchange.wait_response_channel_closed();
            *final_closed = exchange.response_channel_closed();
            co_return;
        };

        ServerHeaderRunOutcome outcome =
                execute_server_request({std::move(first), std::move(second)}, std::move(handler));

        ASSERT_TRUE(outcome.result.has_value());
        EXPECT_TRUE(*initial_closed);
        EXPECT_TRUE(wait_result->has_value());
        EXPECT_TRUE(*final_closed);
    });
}

TEST(Http2ConnectionTest, PeerEndStreamDoesNotCloseResponseChannel) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "GET"},
                                                     {":scheme", "https"},
                                                     {":path", "/request-finished"},
                                                     {":authority", "example.com"},
                                             },
                                             true);

        auto closed_before = std::make_shared<bool>(true);
        auto closed_after = std::make_shared<bool>(true);
        auto wait_result =
                std::make_shared<fiber::common::IoResult<void>>(std::unexpected(fiber::common::IoErr::Invalid));
        fiber::http::HttpHandler handler = [closed_before, closed_after, wait_result](
                                                   fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            *closed_before = exchange.response_channel_closed();
            *wait_result = co_await fiber::async::timeout_for(
                    [&exchange]() { return exchange.wait_response_channel_closed(); }, std::chrono::milliseconds(1));
            *closed_after = exchange.response_channel_closed();
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, std::move(handler));

        ASSERT_TRUE(outcome.result.has_value());
        EXPECT_FALSE(*closed_before);
        ASSERT_FALSE(wait_result->has_value());
        EXPECT_EQ(wait_result->error(), fiber::common::IoErr::TimedOut);
        EXPECT_FALSE(*closed_after);
    });
}

TEST(Http2ConnectionTest, ServerReadBodyReplenishesStreamWindowAfterCrossingLowWatermark) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.initial_connection_recv_window = 65535;
        options.initial_stream_recv_window = 64;
        options.stream_recv_window_low_watermark = 16;

        std::string body(49, 'x');
        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "POST"},
                                                     {":scheme", "https"},
                                                     {":path", "/stream-window"},
                                                     {":authority", "example.com"},
                                             },
                                             false);
        // Keep the stream open (flags=0x0) so reading 34 bytes crosses the low
        // watermark while the peer can still send more DATA.
        request += make_frame(static_cast<std::uint32_t>(body.size()), 0x0, 0x0, 1, body);

        auto read_result = std::make_shared<fiber::common::IoResult<void>>();
        auto header_result = std::make_shared<fiber::common::IoResult<void>>();
        fiber::http::HttpHandler handler =
                [read_result, header_result](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            auto body_result = co_await exchange.read_body(34);
            if (!body_result) {
                *read_result = std::unexpected(body_result.error());
                co_return;
            }
            *read_result = {};

            fiber::http::HttpHeaders headers(exchange.pool());
            headers.set("server", "fiber");
            *header_result = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 204,
                    .headers = &headers,
                    .end_stream = true,
            });
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, std::move(handler), options);

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_TRUE(read_result->has_value());
        ASSERT_TRUE(header_result->has_value());

        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        bool saw_stream_window_update = false;
        for (const auto &frame: frames) {
            if (frame.type == static_cast<std::uint8_t>(fiber::http::Http2FrameType::WindowUpdate) &&
                frame.stream_id == 1U) {
                EXPECT_EQ(parse_window_update_increment(frame), 34U);
                saw_stream_window_update = true;
            }
        }
        EXPECT_TRUE(saw_stream_window_update) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, ServerReceiveDataReplenishesConnectionWindowAfterCrossingLowWatermark) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.initial_connection_recv_window = 65535;
        options.connection_recv_window_low_watermark = 65520;

        std::string body(32, 'z');
        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "POST"},
                                                     {":scheme", "https"},
                                                     {":path", "/conn-window"},
                                                     {":authority", "example.com"},
                                             },
                                             false);
        request += make_frame(static_cast<std::uint32_t>(body.size()), 0x0, 0x1, 1, body);

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(request)}, options);

        ASSERT_TRUE(outcome.result.has_value());

        std::vector<EncodedFrame> frames = parse_frames(outcome.written);
        bool saw_conn_window_update = false;
        for (const auto &frame: frames) {
            if (frame.type == static_cast<std::uint8_t>(fiber::http::Http2FrameType::WindowUpdate) &&
                frame.stream_id == 0U) {
                EXPECT_EQ(parse_window_update_increment(frame), 32U);
                saw_conn_window_update = true;
            }
        }
        EXPECT_TRUE(saw_conn_window_update) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, ClosingSendingNotifiesQueuedEntries) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        SendOutcome outcome = execute_send_connection(
                [](SendingHttp2Connection &connection) {
                    fiber::common::IoErr err = connection.submit_bytes("first");
                    if (err != fiber::common::IoErr::None) {
                        return err;
                    }
                    err = connection.submit_bytes("second");
                    if (err != fiber::common::IoErr::None) {
                        return err;
                    }
                    connection.request_stop(fiber::common::IoErr::Canceled);
                    return fiber::common::IoErr::None;
                },
                0);

        ASSERT_EQ(outcome.submit_error, fiber::common::IoErr::None);
        EXPECT_TRUE(outcome.written.empty());
    });
}

namespace {
struct DisabledPushOutcome {
    fiber::common::IoErr error = fiber::common::IoErr::None;
    std::string written;
    std::string response_name;
    bool headers_received = false;
};

DisabledPushOutcome execute_disabled_push(std::string input, bool reset_local = false) {
    fiber::event::EventLoopGroup group(1);
    std::promise<DisabledPushOutcome> promise;
    auto future = promise.get_future();
    group.start();
    fiber::async::spawn(group.at(0), [&]() -> DetachedTask {
        struct Owner {
            Owner() :
                conn(options(), this,
                     {.create_peer_stream = nullptr, .on_state_change = &changed, .on_capacity_change = nullptr}),
                gate(fiber::event::EventLoop::current(), conn) {}
            static fiber::http::Http2Connection::Options options() {
                fiber::http::Http2Connection::Options options;
                options.role = fiber::http::Http2Connection::ConnectionRole::Client;
                return options;
            }
            static void changed(void *ctx, fiber::http::Http2Connection &conn) noexcept {
                if (conn.state() == fiber::http::Http2Connection::State::Closed)
                    static_cast<Owner *>(ctx)->gate.on_connection_closed();
            }
            fiber::http::Http2Connection conn;
            fiber::http::Http2CloseGate gate;
        } owner;
        // Deliver every byte separately, including frame prefixes and padding.
        std::vector<std::string> chunks;
        for (char byte: input)
            chunks.emplace_back(1, byte);
        auto transport = std::make_unique<FakeHttpTransport>(std::move(chunks));
        auto *fake = transport.get();
        EXPECT_EQ(owner.conn.start(std::move(transport)), fiber::common::IoErr::None);
        auto *stream_owner = TestHttp2StreamOwner::create_owner();
        auto *stream = &stream_owner->stream;
        auto attached = owner.conn.try_attach_local_stream(*stream);
        EXPECT_TRUE(attached.has_value());
        if (reset_local) {
            stream->close(fiber::common::IoErr::Canceled);
            owner.conn.try_release_stream(*stream);
        }
        auto result = co_await owner.gate.join();
        DisabledPushOutcome outcome;
        outcome.error = result ? fiber::common::IoErr::None : result.error();
        outcome.written = fake->written();
        outcome.response_name = stream_owner->pending_name_storage;
        outcome.headers_received = stream_owner->headers_received;
        promise.set_value(std::move(outcome));
        fiber::event::EventLoop::current().stop();
    });
    EXPECT_EQ(future.wait_for(std::chrono::seconds(5)), std::future_status::ready);
    group.join();
    return future.get();
}

std::string promise_payload(std::uint32_t id, std::string_view headers) {
    std::string payload(4, '\0');
    payload[0] = static_cast<char>(id >> 24);
    payload[1] = static_cast<char>(id >> 16);
    payload[2] = static_cast<char>(id >> 8);
    payload[3] = static_cast<char>(id);
    payload += headers;
    return payload;
}
std::vector<EncodedFrame> disabled_push_frames(const DisabledPushOutcome &outcome) {
    return parse_frames(std::string_view(outcome.written).substr(kClientConnectionPreface.size()));
}
} // namespace

TEST(Http2ConnectionTest, ClientDisablesPushAndStillReceivesNormalResponse) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        auto outcome = execute_disabled_push(make_frame(1, 1, 5, 1, "\x88"));
        EXPECT_EQ(outcome.error, fiber::common::IoErr::None);
        EXPECT_TRUE(outcome.headers_received);
        auto frames = disabled_push_frames(outcome);
        const auto *settings = find_frame(frames, 4, 0);
        ASSERT_NE(settings, nullptr);
        EXPECT_EQ(settings->length, 30U);
        EXPECT_EQ(settings->payload.substr(0, 6), std::string("\0\2\0\0\0\0", 6));
    });
}

TEST(Http2ConnectionTest, DisabledPushBeforeAckIsCanceledAndKeepsHpackTable) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        const auto literal = std::string("\x40\x06x-test\x05value", 14);
        auto payload = promise_payload(2, literal.substr(0, 5));
        auto input = make_frame(payload.size(), 5, 0, 1, payload);
        input += make_frame(literal.size() - 5, 9, 4, 1, literal.substr(5));
        const auto response = std::string("\x88\x0f\x2f\x02ok", 6);
        input += make_frame(response.size(), 1, 5, 1, response);
        auto outcome = execute_disabled_push(input);
        EXPECT_EQ(outcome.error, fiber::common::IoErr::None);
        EXPECT_TRUE(outcome.headers_received);
        EXPECT_EQ(outcome.response_name, "x-test");
        auto frames = disabled_push_frames(outcome);
        const auto *rst = find_frame(frames, 3, 2);
        ASSERT_NE(rst, nullptr);
        EXPECT_EQ(rst->payload, std::string("\0\0\0\10", 4));
    });
}

TEST(Http2ConnectionTest, DisabledPushAfterAckSendsProtocolErrorGoaway) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        auto payload = promise_payload(2, "\x82");
        auto input = make_frame(0, 4, 1, 0, {});
        input += make_frame(payload.size(), 5, 4, 1, payload);
        auto outcome = execute_disabled_push(input);
        EXPECT_EQ(outcome.error, fiber::common::IoErr::Invalid);
        auto frames = disabled_push_frames(outcome);
        const auto *goaway = find_frame(frames, 7, 0);
        ASSERT_NE(goaway, nullptr);
        EXPECT_EQ(goaway->payload.substr(4, 4), std::string("\0\0\0\1", 4));
    });
}

TEST(Http2ConnectionTest, DisabledPushRejectsUnpromisedHeadersAndInvalidPromiseIds) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        for (const auto &input: {make_frame(1, 1, 4, 2, "\x88"), make_frame(5, 5, 4, 1, promise_payload(3, "\x82"))}) {
            auto outcome = execute_disabled_push(input);
            EXPECT_EQ(outcome.error, fiber::common::IoErr::Invalid);
            auto frames = disabled_push_frames(outcome);
            const auto *goaway = find_frame(frames, 7, 0);
            ASSERT_NE(goaway, nullptr);
            EXPECT_EQ(goaway->payload.substr(4, 4), std::string("\0\0\0\1", 4));
        }
    });
}

TEST(Http2ConnectionTest, DisabledPushHandlesPaddedPromiseAfterLocalReset) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        auto payload = std::string(1, '\2') + promise_payload(2, "\x82") + std::string(2, '\0');
        auto outcome = execute_disabled_push(make_frame(payload.size(), 5, 12, 1, payload), true);
        EXPECT_EQ(outcome.error, fiber::common::IoErr::None);
        auto frames = disabled_push_frames(outcome);
        ASSERT_NE(find_frame(frames, 3, 2), nullptr);
    });
}

TEST(Http2ConnectionTest, DisabledPushInvalidHpackSendsCompressionError) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        auto payload = promise_payload(2, std::string("\x01\x81\xff", 3));
        auto outcome = execute_disabled_push(make_frame(payload.size(), 5, 4, 1, payload));
        EXPECT_EQ(outcome.error, fiber::common::IoErr::Invalid);
        auto frames = disabled_push_frames(outcome);
        const auto *goaway = find_frame(frames, 7, 0);
        ASSERT_NE(goaway, nullptr);
        EXPECT_EQ(goaway->payload.substr(4, 4), std::string("\0\0\0\11", 4));
    });
}

namespace {
struct WireOutcome {
    fiber::common::IoErr error = fiber::common::IoErr::None;
    std::string written;
};

// Drives one connection over scripted inbound bytes and returns everything it
// wrote. TestHttp2Connection supplies the peer-stream factory a server needs
// and leaves the slot empty for a client, which is what the connection
// requires. execute_disabled_push() covers the client cases that also need a
// local stream attached and byte-at-a-time delivery.
WireOutcome execute_wire(fiber::http::Http2Connection::Options options, std::string input) {
    fiber::event::EventLoopGroup group(1);
    std::promise<WireOutcome> promise;
    auto future = promise.get_future();
    group.start();
    fiber::async::spawn(group.at(0), [&]() -> DetachedTask {
        TestHttp2Connection connection(options, &test_http2_stream_factory(), TestHttp2StreamFactory::ops());
        fiber::http::Http2CloseGate gate(fiber::event::EventLoop::current(), connection);
        connection.observe_close_gate(gate);
        // No input is a peer that closes at once (EOF), not an empty read.
        std::vector<std::string> chunks;
        if (!input.empty()) {
            chunks.push_back(std::move(input));
        }
        auto transport = std::make_unique<FakeHttpTransport>(std::move(chunks));
        auto *fake = transport.get();
        EXPECT_EQ(connection.start(std::move(transport)), fiber::common::IoErr::None);
        auto result = co_await gate.join();
        WireOutcome outcome;
        outcome.error = result ? fiber::common::IoErr::None : result.error();
        outcome.written = fake->written();
        promise.set_value(std::move(outcome));
        fiber::event::EventLoop::current().stop();
    });
    EXPECT_EQ(future.wait_for(std::chrono::seconds(5)), std::future_status::ready);
    group.join();
    return future.get();
}

std::size_t count_frames(const std::vector<EncodedFrame> &frames, std::uint8_t type, std::uint8_t flags) noexcept {
    std::size_t count = 0;
    for (const EncodedFrame &frame: frames) {
        if (frame.type == type && frame.flags == flags) {
            ++count;
        }
    }
    return count;
}

// SETTINGS parameters are 6 bytes each: a 16-bit id and a 32-bit value.
bool settings_contain_id(const EncodedFrame &settings, std::uint16_t id) noexcept {
    for (std::size_t pos = 0; pos + 6 <= settings.payload.size(); pos += 6) {
        const auto parsed = static_cast<std::uint16_t>((static_cast<std::uint8_t>(settings.payload[pos]) << 8) |
                                                       static_cast<std::uint8_t>(settings.payload[pos + 1]));
        if (parsed == id) {
            return true;
        }
    }
    return false;
}
} // namespace

// RFC 9113 6.5.2: a server must never enable push on the client, so a client
// that sees ENABLE_PUSH=1 reports a connection error. The GOAWAY has to reach
// the wire, and the offending SETTINGS must not be acknowledged.
TEST(Http2ConnectionTest, ClientRejectsPeerEnablePushWithProtocolErrorGoaway) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        auto outcome = execute_disabled_push(make_frame(6, 4, 0, 0, std::string("\0\2\0\0\0\1", 6)));
        EXPECT_EQ(outcome.error, fiber::common::IoErr::Invalid);
        auto frames = disabled_push_frames(outcome);
        const auto *goaway = find_frame(frames, 7, 0);
        ASSERT_NE(goaway, nullptr) << describe_frames(frames);
        EXPECT_EQ(goaway->payload.substr(4, 4), std::string("\0\0\0\1", 4));
        EXPECT_EQ(count_frames(frames, 4, 1), 0U) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, ClientAcceptsPeerEnablePushZeroAndAcknowledgesSettings) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        auto outcome = execute_disabled_push(make_frame(6, 4, 0, 0, std::string("\0\2\0\0\0\0", 6)));
        EXPECT_EQ(outcome.error, fiber::common::IoErr::None);
        auto frames = disabled_push_frames(outcome);
        EXPECT_EQ(find_frame(frames, 7, 0), nullptr) << describe_frames(frames);
        EXPECT_EQ(count_frames(frames, 4, 1), 1U) << describe_frames(frames);
    });
}

// A server never legitimately receives PUSH_PROMISE, whatever its factory says.
TEST(Http2ConnectionTest, ServerRejectsPushPromiseWithProtocolErrorGoaway) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Server;
        std::string input(kClientConnectionPreface);
        input += make_frame(5, 5, 4, 1, promise_payload(2, "\x82"));
        auto outcome = execute_wire(options, std::move(input));

        EXPECT_EQ(outcome.error, fiber::common::IoErr::Invalid);
        auto frames = parse_frames(outcome.written);
        const auto *goaway = find_frame(frames, 7, 0);
        ASSERT_NE(goaway, nullptr) << describe_frames(frames);
        EXPECT_EQ(goaway->payload.substr(4, 4), std::string("\0\0\0\1", 4));
    });
}

// Only a client with push disabled announces ENABLE_PUSH. A server declaring it
// would be telling the peer it accepts pushes; the legacy client factory keeps
// the pre-existing settings so its behaviour is unchanged.
// Every client announces ENABLE_PUSH=0; a server declaring it would instead be
// telling the peer it accepts pushes, so its SETTINGS must not carry the id.
TEST(Http2ConnectionTest, InitialSettingsAnnounceEnablePushZeroOnClientsOnly) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options server_options;
        server_options.role = fiber::http::Http2Connection::ConnectionRole::Server;
        auto server = execute_wire(server_options, std::string(kClientConnectionPreface));
        auto server_frames = parse_frames(server.written);
        const auto *server_settings = find_frame(server_frames, 4, 0);
        ASSERT_NE(server_settings, nullptr) << describe_frames(server_frames);
        EXPECT_EQ(server_settings->length, 24U);
        EXPECT_FALSE(settings_contain_id(*server_settings, 0x2));
        EXPECT_TRUE(settings_contain_id(*server_settings, 0x6));

        fiber::http::Http2Connection::Options client_options;
        client_options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        auto client = execute_wire(client_options, {});
        auto client_frames = parse_frames(std::string_view(client.written).substr(kClientConnectionPreface.size()));
        const auto *client_settings = find_frame(client_frames, 4, 0);
        ASSERT_NE(client_settings, nullptr) << describe_frames(client_frames);
        EXPECT_EQ(client_settings->length, 30U);
        EXPECT_TRUE(settings_contain_id(*client_settings, 0x2));
        EXPECT_TRUE(settings_contain_id(*client_settings, 0x6));
        EXPECT_EQ(client_settings->payload.substr(0, 6), std::string("\0\2\0\0\0\0", 6));
    });
}

// An empty header value is legal HPACK and reaches the discard sink as a
// zero-length string; the promise must still be canceled cleanly.
TEST(Http2ConnectionTest, DisabledPushDiscardsPromiseWithEmptyHeaderValue) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        const auto literal = std::string("\x40\x07x-empty\x00", 10);
        auto payload = promise_payload(2, literal);
        auto outcome = execute_disabled_push(make_frame(payload.size(), 5, 4, 1, payload));

        EXPECT_EQ(outcome.error, fiber::common::IoErr::None);
        auto frames = disabled_push_frames(outcome);
        const auto *rst = find_frame(frames, 3, 2);
        ASSERT_NE(rst, nullptr) << describe_frames(frames);
        EXPECT_EQ(rst->payload, std::string("\0\0\0\10", 4));
    });
}

// CONTINUATION continuity is checked against the PUSH_PROMISE's associated
// stream id, not the promised one.
TEST(Http2ConnectionTest, DisabledPushRejectsContinuationOnWrongStream) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        const auto literal = std::string("\x40\x06x-test\x05value", 14);
        auto payload = promise_payload(2, literal.substr(0, 5));
        auto input = make_frame(payload.size(), 5, 0, 1, payload);
        input += make_frame(literal.size() - 5, 9, 4, 2, literal.substr(5));
        auto outcome = execute_disabled_push(input);

        EXPECT_EQ(outcome.error, fiber::common::IoErr::Invalid);
        auto frames = disabled_push_frames(outcome);
        const auto *goaway = find_frame(frames, 7, 0);
        ASSERT_NE(goaway, nullptr) << describe_frames(frames);
        EXPECT_EQ(goaway->payload.substr(4, 4), std::string("\0\0\0\1", 4));
    });
}

namespace {

fiber::async::Task<fiber::common::IoResult<fiber::http::Http2Stream::Lease>>
attach_owned_for_cancellation(ControlHttp2Connection &connection) {
    std::unique_ptr<TestHttp2StreamOwner> owner(TestHttp2StreamOwner::create_owner());
    FIBER_ASSERT(owner != nullptr);
    auto attached = co_await connection.gate().attach(owner->stream);
    if (attached) {
        (void) owner.release();
    }
    co_return attached;
}

void exercise_http2_cancelled_waiter(std::size_t cancelled) {
    fiber::event::EventLoop loop;
    fiber::async::spawn(loop, [&]() -> DetachedTask {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        auto transport = std::make_unique<FakeHttpTransport>(std::vector<std::string>{}, std::vector<size_t>{}, true);
        auto *fake = transport.get();
        ControlHttp2Connection connection(std::move(transport), fake, options);
        EXPECT_TRUE(connection.apply_settings_parameter(0x3, 0).ok());
        auto first = attach_owned_for_cancellation(connection);
        auto middle = attach_owned_for_cancellation(connection);
        auto last = attach_owned_for_cancellation(connection);
        auto start = [](auto &task) {
            // std::move only binds the rvalue-qualified operator co_await;
            // task keeps owning the frame.
            auto handle = std::move(task).operator co_await().handle;
            handle.promise().set_continuation(std::noop_coroutine());
            handle.resume();
            return handle;
        };
        auto h1 = start(first);
        auto h2 = start(middle);
        auto h3 = start(last);
        EXPECT_EQ(connection.gate().waiter_count(), 3U);
        EXPECT_TRUE(connection.apply_settings_parameter(0x3, 2).ok());
        if (cancelled == 0) {
            first = {};
        } else {
            middle = {};
        }
        co_await fiber::async::sleep(std::chrono::milliseconds(10));
        auto survivor = cancelled == 0 ? h2 : h1;
        EXPECT_TRUE(survivor.done());
        EXPECT_TRUE(h3.done());
        if (survivor.done() && h3.done()) {
            auto earlier = survivor.promise().result();
            auto later = h3.promise().result();
            EXPECT_TRUE(earlier);
            EXPECT_TRUE(later);
            if (earlier && later) {
                EXPECT_EQ((*earlier)->stream_id(), 1U);
                EXPECT_EQ((*later)->stream_id(), 3U);
                (*earlier)->close(fiber::common::IoErr::Canceled);
                connection.try_release_stream(**earlier);
                (*later)->close(fiber::common::IoErr::Canceled);
                connection.try_release_stream(**later);
            }
        }
        connection.request_stop();
        co_await connection.stop_and_join();
        loop.stop();
    });
    loop.run();
}

} // namespace

TEST(Http2ConnectionTest, DestroyingSignaledGateHeadRedistributesCapacity) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) { exercise_http2_cancelled_waiter(0); });
}

TEST(Http2ConnectionTest, DestroyingSignaledGateMiddleRedistributesCapacity) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) { exercise_http2_cancelled_waiter(1); });
}

namespace {

using Http2HookState = fiber::http::Http2OutboundHook::State;

constexpr std::uint8_t kDataFrameType = 0x0;
constexpr std::uint8_t kHeadersFrameType = 0x1;
constexpr std::uint8_t kRstStreamFrameType = 0x3;
constexpr std::string_view kRstCancelPayload{"\x00\x00\x00\x08", 4};

// Starts `task` without awaiting it. The task keeps owning the frame, so
// resetting it destroys the coroutine wherever it is suspended.
template<typename T>
typename fiber::async::Task<T>::handle_type start_task(fiber::async::Task<T> &task) {
    auto handle = std::move(task).operator co_await().handle;
    handle.promise().set_continuation(std::noop_coroutine());
    handle.resume();
    return handle;
}

std::vector<EncodedFrame> frames_for_stream(std::string_view written, std::uint32_t stream_id) {
    std::vector<EncodedFrame> out;
    for (EncodedFrame &frame: parse_frames(written)) {
        if (frame.stream_id == stream_id) {
            out.push_back(std::move(frame));
        }
    }
    return out;
}

std::size_t count_frames(const std::vector<EncodedFrame> &frames, std::uint8_t type) {
    return static_cast<std::size_t>(std::count_if(frames.begin(), frames.end(),
                                                  [type](const EncodedFrame &frame) { return frame.type == type; }));
}

struct RawSendProbe {
    std::size_t encode_calls = 0;
    std::size_t ops_destroyed = 0;
    std::size_t resumed = 0;
    // The encode call (1-based) that appends a partial frame and then fails
    // with NoMem; 0 never fails.
    std::size_t fail_encode_at = 0;
};

// Sends `total` DATA payload bytes, at most `batch` per encoded batch.
struct RawDataSendOp {
    static constexpr fiber::http::Http2OutboundKind kOutboundKind = fiber::http::Http2OutboundKind::Data;

    RawDataSendOp(RawSendProbe &probe, std::size_t total, std::size_t batch) noexcept :
        probe_(&probe), remaining_(total), batch_(batch) {}
    RawDataSendOp(const RawDataSendOp &) = delete;
    RawDataSendOp &operator=(const RawDataSendOp &) = delete;
    ~RawDataSendOp() { ++probe_->ops_destroyed; }

    [[nodiscard]] std::size_t flow_controlled_bytes() const noexcept { return remaining_; }
    [[nodiscard]] bool end_stream() const noexcept { return false; }

    fiber::common::IoErr on_encode(const fiber::http::Http2OutboundEncodeRequest &req,
                                   fiber::http::Http2OutboundEncodeTarget &target,
                                   fiber::http::Http2OutboundEncodeResult &result) noexcept {
        ++probe_->encode_calls;
        if (probe_->encode_calls == probe_->fail_encode_at) {
            (void) target.append_copy("xx", 2);
            return fiber::common::IoErr::NoMem;
        }
        const auto bytes = static_cast<std::uint32_t>(
                std::min<std::size_t>({remaining_, batch_, static_cast<std::size_t>(req.payload_budget)}));
        const std::string frame = make_frame(bytes, kDataFrameType, 0x0, req.stream_id, std::string(bytes, 'd'));
        const fiber::common::IoErr err = target.append_copy(frame.data(), frame.size());
        if (err != fiber::common::IoErr::None) {
            return err;
        }
        remaining_ -= bytes;
        result.flow_controlled_bytes = bytes;
        result.operation_final_batch = remaining_ == 0;
        return fiber::common::IoErr::None;
    }

    RawSendProbe *probe_;
    std::size_t remaining_;
    std::size_t batch_;
};

using RawDataSendAwaiter = fiber::http::detail::Http2SendAwaiter<RawDataSendOp>;

fiber::async::Task<fiber::common::IoResult<std::size_t>>
send_raw_data(fiber::http::Http2Stream *stream, RawSendProbe *probe, std::size_t total, std::size_t batch,
              std::chrono::milliseconds timeout = std::chrono::seconds(30)) {
    auto result = co_await RawDataSendAwaiter(*stream, timeout, *probe, total, batch);
    ++probe->resumed;
    co_return result;
}

// A raw local stream; `held` keeps it inspectable after the connection lets go.
struct RawStream {
    fiber::http::Http2Stream *stream = nullptr;
    fiber::http::Http2Stream::Lease held;
};

RawStream attach_raw_stream(fiber::http::Http2Connection &connection) {
    auto *owner = TestHttp2StreamOwner::create_owner();
    FIBER_ASSERT(owner != nullptr);
    auto attached = connection.try_attach_local_stream(owner->stream);
    FIBER_ASSERT(attached.has_value());
    // DATA-only probes model an already opened stream and capture traffic
    // after its opening HEADERS. Real opening/cancellation uses exchanges below.
    owner->stream.opening_committed_ = true;
    return {.stream = &owner->stream, .held = std::move(*attached)};
}

// Runs `scenario` against a started client connection whose peer stays
// silent, then shuts the connection down.
template<typename Scenario>
void run_client_send_scenario(fiber::http::Http2Connection::Options options, Scenario scenario) {
    fiber::event::EventLoop loop;
    fiber::async::spawn(loop, [&]() -> DetachedTask {
        options.role = fiber::http::Http2Connection::ConnectionRole::Client;
        auto transport =
                std::make_unique<FakeHttpTransport>(std::vector<std::string>{}, std::vector<size_t>{}, false, true);
        auto *fake = transport.get();
        {
            SendingHttp2Connection connection(std::move(transport), fake, options);
            // The client preface goes out before any stream sends.
            co_await fiber::async::sleep(std::chrono::milliseconds(1));
            co_await scenario(connection, *fake);
            co_await connection.stop_and_join();
        }
        loop.stop();
    });
    loop.run();
}

void exercise_abandoned_window_wait(Http2HookState wait) {
    fiber::http::Http2Connection::Options options;
    if (wait == Http2HookState::WaitConnWindow) {
        options.initial_connection_send_window = 0;
    } else {
        options.initial_stream_send_window = 0;
    }
    run_client_send_scenario(
            options,
            [wait](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                RawStream raw = attach_raw_stream(connection);
                fiber::http::Http2Stream &stream = *raw.stream;
                RawSendProbe probe;
                auto send = send_raw_data(raw.stream, &probe, 5, 5);
                (void) start_task(send);
                EXPECT_EQ(stream.outbound_hook_.state_, wait);
                EXPECT_EQ(probe.encode_calls, 0U);

                send = {};

                EXPECT_EQ(probe.ops_destroyed, 1U);
                EXPECT_FALSE(stream.outbound_operation_);
                EXPECT_EQ(stream.outbound_hook_.state_, Http2HookState::Idle);
                EXPECT_TRUE(connection.connection_window_waiters_.empty());
                EXPECT_EQ(stream.outbound_kind_, fiber::http::Http2OutboundKind::None);
                EXPECT_TRUE(stream.local_rst());
                EXPECT_EQ(stream.close_reason(), fiber::common::IoErr::Canceled);
                EXPECT_FALSE(stream.attached_to_connection());

                co_await fiber::async::sleep(std::chrono::milliseconds(1));
                EXPECT_EQ(probe.encode_calls, 0U);
                EXPECT_EQ(probe.resumed, 0U);
                const auto frames = frames_for_stream(strip_client_initial_flight(transport.written()), 1);
                EXPECT_EQ(frames.size(), 1U) << describe_frames(frames);
                EXPECT_EQ(count_frames(frames, kRstStreamFrameType), 1U) << describe_frames(frames);
            });
}

} // namespace

TEST(Http2ConnectionTest, AbandonedQueuedSendIsWithdrawnAndResetsStream) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        run_client_send_scenario(
                {}, [](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                    RawStream raw = attach_raw_stream(connection);
                    fiber::http::Http2Stream &stream = *raw.stream;
                    const std::int32_t conn_window = connection.conn_send_window_;
                    const std::int32_t stream_window = stream.send_window();
                    RawSendProbe probe;
                    auto send = send_raw_data(raw.stream, &probe, 5, 5);
                    (void) start_task(send);
                    // Queued for the pump, which has not run yet: nothing is
                    // encoded and no window is charged.
                    EXPECT_EQ(stream.outbound_hook_.state_, Http2HookState::Ready);
                    EXPECT_EQ(probe.encode_calls, 0U);
                    EXPECT_EQ(connection.conn_send_window_, conn_window);

                    send = {};

                    EXPECT_EQ(probe.ops_destroyed, 1U);
                    EXPECT_FALSE(stream.outbound_operation_);
                    EXPECT_EQ(stream.outbound_hook_.state_, Http2HookState::Idle);
                    EXPECT_TRUE(connection.outbound_ready_queue_.empty());
                    EXPECT_EQ(stream.outbound_kind_, fiber::http::Http2OutboundKind::None);
                    EXPECT_EQ(connection.conn_send_window_, conn_window);
                    EXPECT_EQ(stream.send_window(), stream_window);
                    EXPECT_TRUE(stream.local_rst());
                    EXPECT_EQ(stream.close_reason(), fiber::common::IoErr::Canceled);
                    EXPECT_FALSE(stream.attached_to_connection());

                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    EXPECT_EQ(probe.encode_calls, 0U);
                    EXPECT_EQ(probe.resumed, 0U);
                    const auto frames = frames_for_stream(strip_client_initial_flight(transport.written()), 1);
                    EXPECT_EQ(frames.size(), 1U) << describe_frames(frames);
                    if (frames.size() == 1U) {
                        EXPECT_EQ(frames[0].type, kRstStreamFrameType);
                        EXPECT_EQ(frames[0].payload, kRstCancelPayload);
                    }
                });
    });
}

TEST(Http2ConnectionTest, AbandonedConnectionWindowWaitIsWithdrawnAndResetsStream) {
    ::fiber::test::run_in_loop(
            [&](::fiber::mem::IoBufNodePool &) { exercise_abandoned_window_wait(Http2HookState::WaitConnWindow); });
}

TEST(Http2ConnectionTest, AbandonedStreamWindowWaitIsWithdrawnAndResetsStream) {
    ::fiber::test::run_in_loop(
            [&](::fiber::mem::IoBufNodePool &) { exercise_abandoned_window_wait(Http2HookState::WaitStreamWindow); });
}

TEST(Http2ConnectionTest, AbandonedInFlightSendDrainsWithoutReachingTheAwaiter) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        run_client_send_scenario(
                {}, [](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                    RawStream first = attach_raw_stream(connection);
                    RawStream second = attach_raw_stream(connection);
                    fiber::http::Http2Stream &stream = *first.stream;
                    fiber::http::Http2OutboundHook &hook = stream.outbound_hook_;
                    const std::int32_t conn_window = connection.conn_send_window_;

                    // Two batches (5 + 3 bytes); two payload bytes of the first DATA
                    // frame reach the wire before the transport blocks.
                    RawSendProbe probe;
                    transport.limit_writes(9 + 2);
                    auto send = send_raw_data(first.stream, &probe, 8, 5);
                    (void) start_task(send);
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    EXPECT_EQ(hook.state_, Http2HookState::InFlight);
                    EXPECT_EQ(hook.inflight_end_ - connection.outbound_written_bytes_, 3U);

                    send = {};

                    // The batch stays with the connection, and so does its window.
                    EXPECT_EQ(probe.ops_destroyed, 1U);
                    EXPECT_FALSE(stream.outbound_operation_);
                    EXPECT_EQ(hook.state_, Http2HookState::InFlight);
                    EXPECT_EQ(hook.inflight_end_ - connection.outbound_written_bytes_, 3U);
                    EXPECT_EQ(connection.conn_send_window_, conn_window - 5);
                    EXPECT_EQ(stream.outbound_kind_, fiber::http::Http2OutboundKind::None);
                    EXPECT_EQ(stream.outbound_pending_flow_controlled_bytes_, 0U);
                    EXPECT_TRUE(stream.local_rst());
                    EXPECT_EQ(stream.close_reason(), fiber::common::IoErr::Canceled);
                    EXPECT_TRUE(stream.attached_to_connection());

                    // A new send must not inherit the draining batch.
                    RawSendProbe retry_probe;
                    auto retry = send_raw_data(first.stream, &retry_probe, 1, 1);
                    auto retry_handle = start_task(retry);
                    EXPECT_TRUE(retry_handle.done());
                    if (retry_handle.done()) {
                        auto result = retry_handle.promise().result();
                        EXPECT_FALSE(result.has_value());
                        if (!result) {
                            EXPECT_EQ(result.error(), fiber::common::IoErr::Already);
                        }
                    }

                    // Another stream's send queues behind the draining bytes.
                    RawSendProbe other_probe;
                    auto other = send_raw_data(second.stream, &other_probe, 4, 4);
                    auto other_handle = start_task(other);

                    transport.release_writes();
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));

                    EXPECT_EQ(hook.state_, Http2HookState::Idle);
                    EXPECT_FALSE(stream.attached_to_connection());
                    EXPECT_EQ(probe.encode_calls, 1U);
                    EXPECT_EQ(probe.resumed, 0U);
                    EXPECT_EQ(connection.conn_send_window_, conn_window - 5 - 4);
                    EXPECT_TRUE(other_handle.done());
                    if (other_handle.done()) {
                        auto result = other_handle.promise().result();
                        EXPECT_TRUE(result.has_value());
                        if (result) {
                            EXPECT_EQ(*result, 4U);
                        }
                    }

                    RawSendProbe closed_probe;
                    auto closed = send_raw_data(first.stream, &closed_probe, 1, 1);
                    auto closed_handle = start_task(closed);
                    EXPECT_TRUE(closed_handle.done());
                    if (closed_handle.done()) {
                        auto result = closed_handle.promise().result();
                        EXPECT_FALSE(result.has_value());
                        if (!result) {
                            EXPECT_EQ(result.error(), fiber::common::IoErr::Canceled);
                        }
                    }

                    // Whole frames in order: the drained batch, its reset, then the
                    // other stream.
                    const auto frames = parse_frames(strip_client_initial_flight(transport.written()));
                    std::vector<std::pair<std::uint32_t, std::uint8_t>> order;
                    for (const EncodedFrame &frame: frames) {
                        if (frame.stream_id != 0) {
                            order.emplace_back(frame.stream_id, frame.type);
                        }
                    }
                    const std::vector<std::pair<std::uint32_t, std::uint8_t>> expected{
                            {1U, kDataFrameType},
                            {1U, kRstStreamFrameType},
                            {3U, kDataFrameType},
                    };
                    EXPECT_EQ(order, expected) << describe_frames(frames);
                    const auto stream_frames = frames_for_stream(strip_client_initial_flight(transport.written()), 1);
                    if (stream_frames.size() == 2U) {
                        EXPECT_EQ(stream_frames[0].payload, "ddddd");
                        EXPECT_EQ(stream_frames[1].payload, kRstCancelPayload);
                    }
                });
    });
}

TEST(Http2ConnectionTest, ControlFramesQueueAheadOfStreamsNotYetEncoded) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.initial_connection_send_window = 1 << 20;
        options.initial_stream_send_window = 1 << 20;
        run_client_send_scenario(
                options,
                [](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                    RawStream first = attach_raw_stream(connection);
                    RawStream second = attach_raw_stream(connection);

                    // One full batch from the first stream fills the encode
                    // watermark while the transport is blocked, so the second
                    // stream stays queued without being encoded.
                    transport.limit_writes(0);
                    RawSendProbe first_probe;
                    auto first_send = send_raw_data(first.stream, &first_probe, static_cast<std::size_t>(64 * 1024),
                                                    static_cast<std::size_t>(64 * 1024));
                    auto first_handle = start_task(first_send);
                    RawSendProbe second_probe;
                    auto second_send = send_raw_data(second.stream, &second_probe, 5, 5);
                    auto second_handle = start_task(second_send);
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    EXPECT_EQ(first.stream->outbound_hook_.state_, Http2HookState::InFlight);
                    EXPECT_EQ(second.stream->outbound_hook_.state_, Http2HookState::Ready);
                    EXPECT_EQ(second_probe.encode_calls, 0U);

                    // A control frame joins the chain behind the encoded batch
                    // but ahead of the stream that is still queued.
                    constexpr std::uint8_t kPingFrameType = 0x6;
                    EXPECT_EQ(connection.submit_bytes(make_frame(8, kPingFrameType, 0x0, 0, std::string(8, 'p'))),
                              fiber::common::IoErr::None);
                    transport.release_writes();
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));

                    EXPECT_TRUE(first_handle.done());
                    EXPECT_TRUE(second_handle.done());
                    const auto frames = parse_frames(strip_client_initial_flight(transport.written()));
                    std::vector<std::pair<std::uint32_t, std::uint8_t>> order;
                    order.reserve(frames.size());
                    for (const EncodedFrame &frame: frames) {
                        order.emplace_back(frame.stream_id, frame.type);
                    }
                    const std::vector<std::pair<std::uint32_t, std::uint8_t>> expected{
                            {1U, kDataFrameType},
                            {0U, kPingFrameType},
                            {3U, kDataFrameType},
                    };
                    EXPECT_EQ(order, expected) << describe_frames(frames);
                });
    });
}

TEST(Http2ConnectionTest, EncodeFailureFailsOnlyItsSend) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        run_client_send_scenario(
                {}, [](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                    RawStream first = attach_raw_stream(connection);
                    RawStream second = attach_raw_stream(connection);
                    fiber::http::Http2Stream &stream = *first.stream;
                    const std::int32_t conn_window = connection.conn_send_window_;
                    const auto state = connection.state();

                    // The second batch fails to encode after the first one went out.
                    RawSendProbe probe;
                    probe.fail_encode_at = 2;
                    auto result = co_await send_raw_data(first.stream, &probe, 8, 5);
                    EXPECT_FALSE(result.has_value());
                    if (!result) {
                        EXPECT_EQ(result.error(), fiber::common::IoErr::NoMem);
                    }
                    EXPECT_EQ(probe.encode_calls, 2U);
                    // Only the encoded batch was charged to the window.
                    EXPECT_EQ(connection.conn_send_window_, conn_window - 5);
                    EXPECT_EQ(stream.outbound_hook_.state_, Http2HookState::Idle);
                    EXPECT_EQ(stream.outbound_kind_, fiber::http::Http2OutboundKind::None);
                    EXPECT_EQ(stream.close_reason(), fiber::common::IoErr::None);
                    EXPECT_EQ(connection.state(), state);
                    EXPECT_EQ(connection.terminal_error(), fiber::common::IoErr::None);

                    // The connection keeps serving other streams.
                    RawSendProbe other_probe;
                    auto other = co_await send_raw_data(second.stream, &other_probe, 4, 4);
                    EXPECT_TRUE(other.has_value());
                    if (other) {
                        EXPECT_EQ(*other, 4U);
                    }

                    const auto frames = parse_frames(strip_client_initial_flight(transport.written()));
                    std::vector<std::pair<std::uint32_t, std::uint8_t>> order;
                    order.reserve(frames.size());
                    for (const EncodedFrame &frame: frames) {
                        order.emplace_back(frame.stream_id, frame.type);
                    }
                    const std::vector<std::pair<std::uint32_t, std::uint8_t>> expected{
                            {1U, kDataFrameType},
                            {3U, kDataFrameType},
                    };
                    EXPECT_EQ(order, expected) << describe_frames(frames);
                });
    });
}

TEST(Http2ConnectionTest, ControlFramesPackIntoTheTailBuffer) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        run_client_send_scenario(
                {}, [](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                    constexpr std::uint8_t kPingFrameType = 0x6;
                    transport.limit_writes(0);
                    EXPECT_EQ(connection.submit_bytes(make_frame(8, kPingFrameType, 0x0, 0, std::string(8, 'a'))),
                              fiber::common::IoErr::None);
                    EXPECT_EQ(connection.submit_bytes(make_frame(8, kPingFrameType, 0x0, 0, std::string(8, 'b'))),
                              fiber::common::IoErr::None);
                    EXPECT_EQ(connection.inflight_outbound_chain_.size(), 1U);

                    transport.release_writes();
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    const auto frames = parse_frames(strip_client_initial_flight(transport.written()));
                    EXPECT_EQ(frames.size(), 2U) << describe_frames(frames);
                    if (frames.size() == 2U) {
                        EXPECT_EQ(frames[0].payload, std::string(8, 'a'));
                        EXPECT_EQ(frames[1].payload, std::string(8, 'b'));
                    }
                });
    });
}

TEST(Http2ConnectionTest, ConcurrentHeadersShareOneBuffer) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string client_wire;
        run_client_send_scenario(
                {}, [&](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                    fiber::http::ClientHttp2Exchange first(connection.gate());
                    fiber::http::ClientHttp2Exchange second(connection.gate());
                    const fiber::http::Http2RequestHead head{
                            .method = fiber::http::HttpMethod::Get,
                            .scheme = "https",
                            .authority = "example.com",
                            .path = "/packed",
                    };

                    // Both opening HEADERS encode in one pump while the
                    // transport is blocked; the second packs into the room the
                    // first one's buffer left.
                    transport.limit_writes(0);
                    auto first_send = first.send_request_header(head, true);
                    auto first_handle = start_task(first_send);
                    auto second_send = second.send_request_header(head, true);
                    auto second_handle = start_task(second_send);
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    EXPECT_EQ(connection.inflight_outbound_chain_.size(), 1U);

                    transport.release_writes();
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    EXPECT_TRUE(first_handle.done());
                    EXPECT_TRUE(second_handle.done());
                    client_wire = transport.written();
                    const std::string streams = strip_client_initial_flight(client_wire);
                    EXPECT_EQ(count_frames(frames_for_stream(streams, 1), kHeadersFrameType), 1U);
                    EXPECT_EQ(count_frames(frames_for_stream(streams, 3), kHeadersFrameType), 1U);
                });

        // A peer decodes both header blocks from the packed bytes.
        auto peer = execute_connection({std::move(client_wire)});
        EXPECT_TRUE(peer.result.has_value());
    });
}

TEST(Http2ConnectionTest, ServerWriteAllWithEndFinishesTheStream) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "GET"},
                                                     {":scheme", "https"},
                                                     {":path", "/write-all-end"},
                                                     {":authority", "example.com"},
                                             },
                                             true);
        auto context = std::make_shared<ServerRequestContext>();
        auto local_end = std::make_shared<bool>(false);
        auto retry_error = std::make_shared<fiber::common::IoErr>(fiber::common::IoErr::None);
        fiber::http::HttpHandler handler =
                [context, local_end, retry_error](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            auto *stream = context->connection->streams_.find(1);
            EXPECT_NE(stream, nullptr);
            if (!stream) {
                co_return;
            }
            auto held = stream->lease();
            const fiber::http::OutgoingHeaderBlockView header{
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .end_stream = false,
            };
            EXPECT_TRUE((co_await exchange.send_header(header)).has_value());
            // Data and the end of the body travel in one batch.
            auto body = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>("hello"), 5, true);
            EXPECT_TRUE(body.has_value());
            *local_end = stream->local_end_stream();
            auto retry = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>("x"), 1, true);
            *retry_error = retry ? fiber::common::IoErr::None : retry.error();
        };
        auto outcome = execute_server_request({std::move(request)}, std::move(handler), {}, true, context);
        ASSERT_TRUE(outcome.result.has_value());
        EXPECT_TRUE(*local_end);
        EXPECT_EQ(*retry_error, fiber::common::IoErr::Already);
        const auto frames = frames_for_stream(outcome.written, 1);
        EXPECT_EQ(count_frames(frames, kDataFrameType), 1U) << describe_frames(frames);
        EXPECT_EQ(count_frames(frames, kRstStreamFrameType), 0U) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, ClientWriteAllWithEndFinishesTheRequest) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        run_client_send_scenario(
                {}, [](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                    fiber::http::ClientHttp2Exchange exchange(connection.gate());
                    auto header = co_await exchange.send_request_header(
                            {
                                    .method = fiber::http::HttpMethod::Post,
                                    .scheme = "https",
                                    .authority = "example.com",
                                    .path = "/write-all-end",
                            },
                            false);
                    EXPECT_TRUE(header.has_value());
                    fiber::http::Http2Stream *stream = exchange.stream();
                    if (!header || stream == nullptr) {
                        co_return;
                    }

                    // Data and the end of the body travel in one batch.
                    auto body = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>("hello"), 5, true);
                    EXPECT_TRUE(body.has_value());
                    EXPECT_TRUE(stream->local_end_stream());
                    auto retry = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>("x"), 1, true);
                    EXPECT_FALSE(retry.has_value());
                    if (!retry) {
                        EXPECT_EQ(retry.error(), fiber::common::IoErr::Already);
                    }
                    const auto frames = frames_for_stream(strip_client_initial_flight(transport.written()), 1);
                    EXPECT_EQ(count_frames(frames, kDataFrameType), 1U) << describe_frames(frames);
                    EXPECT_EQ(count_frames(frames, kRstStreamFrameType), 0U) << describe_frames(frames);
                });
    });
}

TEST(Http2ConnectionTest, DestroyingCompletedSendBeforeResumeKeepsStreamUsable) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        run_client_send_scenario(
                {}, [](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                    RawStream raw = attach_raw_stream(connection);
                    fiber::http::Http2Stream &stream = *raw.stream;
                    RawSendProbe probe;
                    auto send = send_raw_data(raw.stream, &probe, 5, 5);
                    (void) start_task(send);
                    // Write inline: the completion posts a resume that has not run yet.
                    connection.drive_io();
                    EXPECT_EQ(stream.outbound_hook_.state_, Http2HookState::Idle);
                    EXPECT_EQ(stream.outbound_kind_, fiber::http::Http2OutboundKind::None);
                    EXPECT_EQ(probe.resumed, 0U);

                    send = {};

                    EXPECT_EQ(probe.ops_destroyed, 1U);
                    EXPECT_FALSE(stream.outbound_operation_);
                    EXPECT_FALSE(stream.local_rst());
                    EXPECT_EQ(stream.close_reason(), fiber::common::IoErr::None);
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    EXPECT_EQ(probe.resumed, 0U);

                    RawSendProbe next_probe;
                    auto next = co_await send_raw_data(raw.stream, &next_probe, 3, 3);
                    EXPECT_TRUE(next.has_value());
                    if (next) {
                        EXPECT_EQ(*next, 3U);
                    }
                    const auto frames = frames_for_stream(strip_client_initial_flight(transport.written()), 1);
                    EXPECT_EQ(count_frames(frames, kDataFrameType), 2U) << describe_frames(frames);
                    EXPECT_EQ(count_frames(frames, kRstStreamFrameType), 0U) << describe_frames(frames);
                    stream.close(fiber::common::IoErr::Canceled);
                    connection.try_release_stream(stream);
                });
    });
}

TEST(Http2ConnectionTest, AbandonedInFlightSendIsReleasedWhenConnectionShutsDown) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        run_client_send_scenario(
                {}, [](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                    RawStream raw = attach_raw_stream(connection);
                    fiber::http::Http2Stream &stream = *raw.stream;
                    RawSendProbe probe;
                    transport.limit_writes(0);
                    auto send = send_raw_data(raw.stream, &probe, 5, 5);
                    (void) start_task(send);
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    EXPECT_EQ(stream.outbound_hook_.state_, Http2HookState::InFlight);

                    send = {};
                    EXPECT_EQ(stream.outbound_hook_.state_, Http2HookState::InFlight);
                    EXPECT_TRUE(stream.attached_to_connection());

                    const std::size_t closes = transport.close_count();
                    connection.request_stop();

                    // The transport may still point into the in-flight chain, so it
                    // closes before the chain is dropped.
                    EXPECT_GT(transport.close_count(), closes);
                    EXPECT_TRUE(connection.inflight_outbound_chain_.empty());
                    EXPECT_TRUE(connection.inflight_outbound_hooks_.empty());
                    EXPECT_EQ(stream.outbound_hook_.state_, Http2HookState::Idle);
                    EXPECT_FALSE(stream.attached_to_connection());
                    EXPECT_EQ(connection.state(), fiber::http::Http2Connection::State::Closed);
                    co_return;
                });
    });
}

TEST(Http2ConnectionTest, AbandonedSendThatCannotQueueRstClosesConnection) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        run_client_send_scenario(
                {}, [](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                    RawStream raw = attach_raw_stream(connection);
                    fiber::http::Http2Stream &stream = *raw.stream;
                    RawSendProbe probe;
                    transport.limit_writes(0);
                    auto send = send_raw_data(raw.stream, &probe, 5, 5);
                    (void) start_task(send);
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    EXPECT_EQ(stream.outbound_hook_.state_, Http2HookState::InFlight);

                    // The connection still runs but can no longer queue control frames.
                    connection.outbound_stop_reason_ = fiber::common::IoErr::NoMem;
                    send = {};

                    EXPECT_FALSE(stream.local_rst());
                    EXPECT_EQ(stream.close_reason(), fiber::common::IoErr::Canceled);
                    EXPECT_FALSE(stream.attached_to_connection());
                    EXPECT_EQ(connection.state(), fiber::http::Http2Connection::State::Closed);
                    EXPECT_EQ(connection.terminal_error(), fiber::common::IoErr::NoMem);
                    EXPECT_GE(transport.close_count(), 1U);
                    EXPECT_TRUE(connection.inflight_outbound_chain_.empty());
                    co_return;
                });
    });
}

TEST(Http2ConnectionTest, ServerWriteTaskDestroyedWithDataInFlightResetsStreamAfterDrain) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "GET"},
                                                     {":scheme", "https"},
                                                     {":path", "/stream"},
                                                     {":authority", "example.com"},
                                             },
                                             true);

        struct Snapshot {
            bool in_flight_before = false;
            bool in_flight_after = false;
            bool unbound = false;
            bool local_rst = false;
            fiber::common::IoErr retry_error = fiber::common::IoErr::None;
            bool released = false;
        };
        auto context = std::make_shared<ServerRequestContext>();
        auto snapshot = std::make_shared<Snapshot>();
        fiber::http::HttpHandler handler = [context,
                                            snapshot](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            auto header = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .end_stream = false,
            });
            if (!header) {
                co_return;
            }
            fiber::http::Http2Stream *stream = context->connection->streams_.find(1);
            if (stream == nullptr) {
                co_return;
            }

            // A streamed body chunk; two payload bytes reach the wire before
            // the transport blocks.
            fiber::mem::IoBuf buf = fiber::mem::IoBuf::allocate(6);
            std::memcpy(buf.writable_data(), "stream", 6);
            buf.commit(6);
            fiber::mem::IoBufChain chunk;
            (void) chunk.append(std::move(buf));
            context->transport->limit_writes(9 + 2);
            auto write = exchange.write(chunk);
            (void) start_task(write);
            co_await fiber::async::sleep(std::chrono::milliseconds(1));
            snapshot->in_flight_before = stream->outbound_hook_.state_ == Http2HookState::InFlight;

            // What a proxy does when it tears down its body pipe mid-write.
            write = {};

            snapshot->in_flight_after = stream->outbound_hook_.state_ == Http2HookState::InFlight;
            snapshot->unbound = !stream->outbound_operation_;
            snapshot->local_rst = stream->local_rst();
            auto retry = co_await exchange.write(reinterpret_cast<const std::uint8_t *>("x"), 1, false);
            snapshot->retry_error = retry ? fiber::common::IoErr::None : retry.error();

            context->transport->release_writes();
            co_await fiber::async::sleep(std::chrono::milliseconds(1));
            snapshot->released = context->connection->streams_.find(1) == nullptr;
            co_return;
        };

        ServerHeaderRunOutcome outcome =
                execute_server_request({std::move(request)}, std::move(handler), {}, true, context);

        ASSERT_TRUE(outcome.result.has_value());
        EXPECT_TRUE(snapshot->in_flight_before);
        EXPECT_TRUE(snapshot->in_flight_after);
        EXPECT_TRUE(snapshot->unbound);
        EXPECT_TRUE(snapshot->local_rst);
        EXPECT_EQ(snapshot->retry_error, fiber::common::IoErr::Canceled);
        EXPECT_TRUE(snapshot->released);

        const auto frames = frames_for_stream(outcome.written, 1);
        ASSERT_EQ(frames.size(), 3U) << describe_frames(frames);
        EXPECT_EQ(frames[0].type, kHeadersFrameType);
        EXPECT_EQ(frames[1].type, kDataFrameType);
        EXPECT_EQ(frames[1].payload, "stream");
        EXPECT_EQ(frames[1].flags & 0x1U, 0x0U);
        EXPECT_EQ(frames[2].type, kRstStreamFrameType);
        EXPECT_EQ(frames[2].payload, kRstCancelPayload);
    });
}

TEST(Http2ConnectionTest, ClientWriteAllTaskDestroyedWithFirstBatchInFlightStopsBatching) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.initial_connection_send_window = 1 << 20;
        options.initial_stream_send_window = 1 << 20;
        run_client_send_scenario(
                options,
                [](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                    fiber::http::ClientHttp2Exchange exchange(connection.gate());
                    auto header = co_await exchange.send_request_header(
                            {
                                    .method = fiber::http::HttpMethod::Post,
                                    .scheme = "https",
                                    .authority = "example.com",
                                    .path = "/upload",
                            },
                            false);
                    EXPECT_TRUE(header.has_value());
                    fiber::http::Http2Stream *stream = exchange.stream();
                    if (!header || stream == nullptr) {
                        co_return;
                    }

                    // 80 KiB goes out as a 64 KiB batch and then the rest; 100 bytes
                    // of the first batch reach the wire before the transport blocks.
                    const std::string body(std::size_t{80} * 1024, 'b');
                    transport.limit_writes(100);
                    auto write =
                            exchange.write_all(reinterpret_cast<const std::uint8_t *>(body.data()), body.size(), true);
                    (void) start_task(write);
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    EXPECT_EQ(stream->outbound_hook_.state_, Http2HookState::InFlight);

                    write = {};

                    EXPECT_FALSE(stream->outbound_operation_);
                    EXPECT_EQ(stream->outbound_hook_.state_, Http2HookState::InFlight);
                    EXPECT_TRUE(stream->local_rst());
                    auto retry = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>("x"), 1, true);
                    EXPECT_FALSE(retry.has_value());
                    if (!retry) {
                        EXPECT_EQ(retry.error(), fiber::common::IoErr::Canceled);
                    }

                    transport.release_writes();
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    EXPECT_EQ(stream->outbound_hook_.state_, Http2HookState::Idle);
                    EXPECT_FALSE(stream->attached_to_connection());

                    const auto frames = frames_for_stream(strip_client_initial_flight(transport.written()), 1);
                    std::size_t data_bytes = 0;
                    bool reset_seen = false;
                    bool data_after_reset = false;
                    for (const EncodedFrame &frame: frames) {
                        if (frame.type == kDataFrameType) {
                            data_bytes += frame.payload.size();
                            data_after_reset = data_after_reset || reset_seen;
                        } else if (frame.type == kRstStreamFrameType) {
                            reset_seen = true;
                        }
                    }
                    EXPECT_EQ(data_bytes, 64U * 1024U);
                    EXPECT_FALSE(data_after_reset);
                    EXPECT_EQ(count_frames(frames, kRstStreamFrameType), 1U) << describe_frames(frames);
                });
    });
}

namespace {

// Aborts the connection under an in-flight send, which drops its batch. With
// `reset_first` the peer has reset the stream already, so closing the
// connection's streams does not report to the send again.
void exercise_in_flight_send_through_connection_abort(bool reset_first) {
    run_client_send_scenario({},
                             [reset_first](SendingHttp2Connection &connection,
                                           FakeHttpTransport &transport) -> fiber::async::Task<void> {
                                 RawStream raw = attach_raw_stream(connection);
                                 fiber::http::Http2Stream &stream = *raw.stream;
                                 RawSendProbe probe;
                                 transport.limit_writes(0);
                                 auto send = send_raw_data(raw.stream, &probe, 5, 5);
                                 auto handle = start_task(send);
                                 co_await fiber::async::sleep(std::chrono::milliseconds(1));
                                 EXPECT_EQ(stream.outbound_hook_.state_, Http2HookState::InFlight);
                                 if (reset_first) {
                                     stream.on_rst_recv(fiber::http::Http2ErrorCode::Cancel);
                                     connection.try_release_stream(stream);
                                     EXPECT_EQ(stream.outbound_hook_.state_, Http2HookState::InFlight);
                                     EXPECT_FALSE(handle.done());
                                 }

                                 connection.request_stop(fiber::common::IoErr::ConnReset);
                                 co_await fiber::async::sleep(std::chrono::milliseconds(1));

                                 EXPECT_TRUE(handle.done());
                                 EXPECT_EQ(probe.resumed, 1U);
                                 if (handle.done()) {
                                     auto result = handle.promise().result();
                                     EXPECT_FALSE(result.has_value());
                                     if (!result) {
                                         // A reset stream reports its own close reason, as a finished
                                         // batch would have; otherwise the connection's stop reason.
                                         EXPECT_EQ(result.error(), reset_first ? fiber::common::IoErr::Canceled
                                                                               : fiber::common::IoErr::ConnReset);
                                     }
                                 }
                                 EXPECT_EQ(stream.outbound_hook_.state_, Http2HookState::Idle);
                                 EXPECT_FALSE(stream.attached_to_connection());
                                 EXPECT_EQ(connection.state(), fiber::http::Http2Connection::State::Closed);
                             });
}

} // namespace

TEST(Http2ConnectionTest, InFlightSendOnResetStreamCompletesWhenConnectionAborts) {
    ::fiber::test::run_in_loop(
            [&](::fiber::mem::IoBufNodePool &) { exercise_in_flight_send_through_connection_abort(true); });
}

TEST(Http2ConnectionTest, InFlightSendCompletesWithStopReasonWhenConnectionAborts) {
    ::fiber::test::run_in_loop(
            [&](::fiber::mem::IoBufNodePool &) { exercise_in_flight_send_through_connection_abort(false); });
}

TEST(Http2ConnectionTest, ServerWriteOnResetStreamReturnsWhenTransportFailsMidFlight) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "GET"},
                                                     {":scheme", "https"},
                                                     {":path", "/reset-then-fail"},
                                                     {":authority", "example.com"},
                                             },
                                             true);

        struct Snapshot {
            bool in_flight = false;
            bool reset_seen = false;
            bool write_returned = false;
            fiber::common::IoErr write_error = fiber::common::IoErr::None;
        };
        auto context = std::make_shared<ServerRequestContext>();
        auto snapshot = std::make_shared<Snapshot>();
        fiber::http::HttpHandler handler = [context,
                                            snapshot](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            auto header = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .end_stream = false,
            });
            if (!header) {
                co_return;
            }
            fiber::http::Http2Stream *stream = context->connection->streams_.find(1);
            if (stream == nullptr) {
                co_return;
            }

            // While the write sits on the blocked transport, the peer resets
            // the stream and then the socket fails.
            context->transport->limit_writes(0);
            fiber::async::spawn([context, snapshot, stream]() -> DetachedTask {
                co_await fiber::async::sleep(std::chrono::milliseconds(1));
                snapshot->in_flight = stream->outbound_hook_.state_ == Http2HookState::InFlight;
                context->transport->append_read_chunk(make_frame(4, kRstStreamFrameType, 0x0, 1, kRstCancelPayload));
                snapshot->reset_seen = stream->remote_rst();
                context->transport->close();
                context->transport->release_writes();
            });
            auto result = co_await exchange.write(reinterpret_cast<const std::uint8_t *>("stream"), 6, false);
            snapshot->write_returned = true;
            snapshot->write_error = result ? fiber::common::IoErr::None : result.error();
            co_return;
        };

        (void) execute_server_request({std::move(request)}, std::move(handler), {}, true, context);

        EXPECT_TRUE(snapshot->in_flight);
        EXPECT_TRUE(snapshot->reset_seen);
        EXPECT_TRUE(snapshot->write_returned);
        EXPECT_EQ(snapshot->write_error, fiber::common::IoErr::Canceled);
    });
}

namespace {

void exercise_canceled_queued_initial_headers(bool explicit_abort) {
    std::string client_wire;
    run_client_send_scenario(
            {}, [&](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                fiber::http::ClientHttp2Exchange exchange(connection.gate());
                const fiber::http::Http2RequestHead head{
                        .method = fiber::http::HttpMethod::Get,
                        .scheme = "https",
                        .authority = "example.com",
                        .path = "/cancel-before-headers",
                };
                auto send = exchange.send_request_header(head, false);
                auto handle = start_task(send);
                EXPECT_FALSE(handle.done());
                auto *stream = exchange.stream();
                EXPECT_NE(stream, nullptr);
                if (!stream) {
                    co_return;
                }
                EXPECT_EQ(stream->outbound_hook_.state_, Http2HookState::Ready);

                if (explicit_abort) {
                    EXPECT_TRUE(exchange.abort().has_value());
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    EXPECT_TRUE(handle.done());
                    if (handle.done()) {
                        auto result = handle.promise().result();
                        EXPECT_FALSE(result.has_value());
                        if (!result) {
                            EXPECT_EQ(result.error(), fiber::common::IoErr::Canceled);
                        }
                    }
                }
                send = {};
                co_await fiber::async::sleep(std::chrono::milliseconds(1));

                EXPECT_FALSE(stream->local_rst());
                EXPECT_EQ(stream->close_reason(), fiber::common::IoErr::Canceled);
                EXPECT_FALSE(stream->attached_to_connection());
                const auto canceled_frames = frames_for_stream(strip_client_initial_flight(transport.written()), 1);
                EXPECT_TRUE(canceled_frames.empty()) << describe_frames(canceled_frames);

                // The same connection can open a later stream; the canceled ID
                // was never exposed to the peer and needs no RST_STREAM.
                fiber::http::ClientHttp2Exchange next(connection.gate());
                auto result = co_await next.send_request_header(head, true);
                EXPECT_TRUE(result.has_value());
                EXPECT_EQ(next.stream_id(), 3U);
                client_wire = transport.written();
                const auto next_frames = frames_for_stream(strip_client_initial_flight(client_wire), 3);
                EXPECT_EQ(count_frames(next_frames, kHeadersFrameType), 1U);
                EXPECT_EQ(count_frames(next_frames, kRstStreamFrameType), 0U);
            });

    // Feed actual client bytes to a peer parser: an RST for the unsent opening
    // would fail the entire connection with Invalid here.
    auto peer = execute_connection({std::move(client_wire)});
    EXPECT_TRUE(peer.result.has_value());
}

void exercise_abandoned_in_flight_initial_headers(std::size_t bytes_before_block) {
    std::string client_wire;
    run_client_send_scenario(
            {}, [&](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                fiber::http::ClientHttp2Exchange exchange(connection.gate());
                const fiber::http::Http2RequestHead head{
                        .method = fiber::http::HttpMethod::Get,
                        .scheme = "https",
                        .authority = "example.com",
                        .path = "/cancel-in-flight-headers",
                };
                transport.limit_writes(bytes_before_block);
                auto send = exchange.send_request_header(head, false);
                (void) start_task(send);
                auto *stream = exchange.stream();
                EXPECT_NE(stream, nullptr);
                if (!stream) {
                    co_return;
                }
                co_await fiber::async::sleep(std::chrono::milliseconds(1));
                EXPECT_EQ(stream->outbound_hook_.state_, Http2HookState::InFlight);
                EXPECT_EQ(strip_client_initial_flight(transport.written()).size(), bytes_before_block);

                send = {};

                EXPECT_FALSE(stream->outbound_operation_);
                EXPECT_TRUE(stream->local_rst());
                EXPECT_EQ(stream->close_reason(), fiber::common::IoErr::Canceled);
                EXPECT_TRUE(stream->attached_to_connection());
                transport.release_writes();
                co_await fiber::async::sleep(std::chrono::milliseconds(1));
                EXPECT_FALSE(stream->attached_to_connection());
                client_wire = transport.written();
                const auto frames = frames_for_stream(strip_client_initial_flight(client_wire), 1);
                EXPECT_EQ(frames.size(), 2U) << describe_frames(frames);
                if (frames.size() == 2U) {
                    EXPECT_EQ(frames[0].type, kHeadersFrameType);
                    EXPECT_NE(frames[0].flags & 0x4U, 0U);
                    EXPECT_EQ(frames[1].type, kRstStreamFrameType);
                    EXPECT_EQ(frames[1].payload, kRstCancelPayload);
                }
            });
    auto peer = execute_connection({std::move(client_wire)});
    EXPECT_TRUE(peer.result.has_value());
}

} // namespace

TEST(Http2ConnectionTest, DestroyingQueuedInitialHeadersClosesLocallyAndKeepsConnectionUsable) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) { exercise_canceled_queued_initial_headers(false); });
}

TEST(Http2ConnectionTest, AbortingQueuedInitialHeadersClosesLocallyAndKeepsConnectionUsable) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) { exercise_canceled_queued_initial_headers(true); });
}

TEST(Http2ConnectionTest, AbandonedBlockedInitialHeadersDrainBeforeReset) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) { exercise_abandoned_in_flight_initial_headers(0); });
}

TEST(Http2ConnectionTest, AbandonedPartiallyWrittenInitialHeadersDrainBeforeReset) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) { exercise_abandoned_in_flight_initial_headers(5); });
}

TEST(Http2ConnectionTest, DestroyingQueuedResponseHeadersStillResetsPeerStream) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string request = std::string(kClientConnectionPreface);
        request += make_frame(0, 0x4, 0x0, 0, {});
        request += build_headers_frame_bytes(1,
                                             {
                                                     {":method", "GET"},
                                                     {":scheme", "https"},
                                                     {":path", "/cancel-response-headers"},
                                                     {":authority", "example.com"},
                                             },
                                             true);
        auto context = std::make_shared<ServerRequestContext>();
        fiber::http::HttpHandler handler = [context](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            auto *stream = context->connection->streams_.find(1);
            EXPECT_NE(stream, nullptr);
            if (!stream) {
                co_return;
            }
            auto held = stream->lease();
            const fiber::http::OutgoingHeaderBlockView header{
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .end_stream = false,
            };
            auto send = exchange.send_header(header);
            (void) start_task(send);
            EXPECT_EQ(stream->outbound_hook_.state_, Http2HookState::Ready);

            send = {};

            EXPECT_TRUE(stream->local_rst());
            EXPECT_EQ(stream->close_reason(), fiber::common::IoErr::Canceled);
            EXPECT_FALSE(stream->attached_to_connection());
            co_await fiber::async::sleep(std::chrono::milliseconds(1));
        };
        auto outcome = execute_server_request({std::move(request)}, std::move(handler), {}, true, context);
        ASSERT_TRUE(outcome.result.has_value());
        const auto frames = frames_for_stream(outcome.written, 1);
        ASSERT_EQ(frames.size(), 1U) << describe_frames(frames);
        EXPECT_EQ(frames[0].type, kRstStreamFrameType);
        EXPECT_EQ(frames[0].payload, kRstCancelPayload);
    });
}

TEST(Http2ConnectionTest, ReadEofWithReadyStreamsAndExhaustedConnectionWindowClosesCleanly) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.initial_connection_send_window = 10;
        run_client_send_scenario(
                options,
                [](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                    RawStream raw1 = attach_raw_stream(connection);
                    RawStream raw2 = attach_raw_stream(connection);
                    RawSendProbe probe1;
                    RawSendProbe probe2;

                    auto send1 = send_raw_data(raw1.stream, &probe1, 10, 10);
                    auto send2 = send_raw_data(raw2.stream, &probe2, 5, 5);
                    auto handle1 = start_task(send1);
                    auto handle2 = start_task(send2);
                    EXPECT_EQ(raw1.stream->outbound_hook_.state_, Http2HookState::Ready);
                    EXPECT_EQ(raw2.stream->outbound_hook_.state_, Http2HookState::Ready);

                    transport.release_eof();
                    co_await fiber::async::sleep(std::chrono::milliseconds(5));

                    EXPECT_EQ(connection.state(), fiber::http::Http2Connection::State::Closed);
                    EXPECT_TRUE(connection.outbound_ready_queue_.empty());
                    EXPECT_TRUE(connection.connection_window_waiters_.empty());
                    EXPECT_EQ(probe1.encode_calls, 0U);
                    EXPECT_EQ(probe2.encode_calls, 0U);
                    EXPECT_TRUE(handle1.done());
                    EXPECT_TRUE(handle2.done());
                    if (handle1.done()) {
                        auto result = handle1.promise().result();
                        EXPECT_FALSE(result.has_value());
                        if (!result) {
                            EXPECT_EQ(result.error(), fiber::common::IoErr::Canceled);
                        }
                    }
                    if (handle2.done()) {
                        auto result = handle2.promise().result();
                        EXPECT_FALSE(result.has_value());
                        if (!result) {
                            EXPECT_EQ(result.error(), fiber::common::IoErr::Canceled);
                        }
                    }
                    if (connection.state() == fiber::http::Http2Connection::State::Closed) {
                        auto closed = co_await connection.close_gate().join();
                        EXPECT_TRUE(closed.has_value());
                    }
                });
    });
}

TEST(Http2ConnectionTest, ReadEofRejectsNewStreamSendsWhileFlushingClosingConnection) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.initial_connection_send_window = 10;
        run_client_send_scenario(
                options,
                [](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                    RawStream raw1 = attach_raw_stream(connection);
                    RawStream raw2 = attach_raw_stream(connection);
                    RawSendProbe probe1;
                    RawSendProbe probe2;

                    transport.limit_writes(0);
                    auto send1 = send_raw_data(raw1.stream, &probe1, 10, 10);
                    auto handle1 = start_task(send1);
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    EXPECT_EQ(raw1.stream->outbound_hook_.state_, Http2HookState::InFlight);
                    EXPECT_EQ(connection.conn_send_window_, 0);

                    transport.release_eof();
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    EXPECT_EQ(connection.state(), fiber::http::Http2Connection::State::Closing);

                    auto late = co_await send_raw_data(raw2.stream, &probe2, 5, 5);
                    EXPECT_FALSE(late.has_value());
                    if (!late) {
                        EXPECT_EQ(late.error(), fiber::common::IoErr::Canceled);
                    }
                    EXPECT_EQ(probe2.encode_calls, 0U);
                    EXPECT_TRUE(connection.connection_window_waiters_.empty());
                    EXPECT_EQ(raw2.stream->outbound_hook_.state_, Http2HookState::Idle);

                    transport.release_writes();
                    co_await fiber::async::sleep(std::chrono::milliseconds(5));

                    EXPECT_EQ(connection.state(), fiber::http::Http2Connection::State::Closed);
                    EXPECT_TRUE(handle1.done());
                    if (handle1.done()) {
                        auto result = handle1.promise().result();
                        EXPECT_TRUE(result.has_value());
                        if (result) {
                            EXPECT_EQ(*result, 10U);
                        }
                    }
                    if (connection.state() == fiber::http::Http2Connection::State::Closed) {
                        auto closed = co_await connection.close_gate().join();
                        EXPECT_TRUE(closed.has_value());
                    }
                });
    });
}

TEST(Http2ConnectionTest, ReadEofWithInFlightMultiBatchDataStopsRequeueWhenWindowExhausted) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.initial_connection_send_window = 10;
        run_client_send_scenario(
                options,
                [](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                    RawStream raw = attach_raw_stream(connection);
                    RawSendProbe probe;

                    transport.limit_writes(0);
                    auto send = send_raw_data(raw.stream, &probe, 20, 10);
                    auto handle = start_task(send);
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    EXPECT_EQ(raw.stream->outbound_hook_.state_, Http2HookState::InFlight);
                    EXPECT_EQ(connection.conn_send_window_, 0);
                    EXPECT_TRUE(connection.outbound_ready_queue_.empty());
                    EXPECT_TRUE(connection.connection_window_waiters_.empty());

                    transport.release_eof();
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    EXPECT_EQ(connection.state(), fiber::http::Http2Connection::State::Closing);

                    transport.release_writes();
                    co_await fiber::async::sleep(std::chrono::milliseconds(5));

                    EXPECT_EQ(connection.state(), fiber::http::Http2Connection::State::Closed);
                    EXPECT_TRUE(connection.outbound_ready_queue_.empty());
                    EXPECT_TRUE(connection.connection_window_waiters_.empty());
                    EXPECT_EQ(probe.encode_calls, 1U);
                    EXPECT_TRUE(handle.done());
                    if (handle.done()) {
                        auto result = handle.promise().result();
                        EXPECT_FALSE(result.has_value());
                        if (!result) {
                            EXPECT_EQ(result.error(), fiber::common::IoErr::Canceled);
                        }
                    }
                    if (connection.state() == fiber::http::Http2Connection::State::Closed) {
                        auto closed = co_await connection.close_gate().join();
                        EXPECT_TRUE(closed.has_value());
                    }
                });
    });
}

TEST(Http2ConnectionTest, ConnectionErrorGoawayWithReadyStreamsAndExhaustedWindowClosesCleanly) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        constexpr std::uint8_t kGoawayFrameType = 0x7;
        constexpr std::uint8_t kContinuationFrameType = 0x9;
        fiber::http::Http2Connection::Options options;
        options.initial_connection_send_window = 10;
        run_client_send_scenario(
                options,
                [](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                    RawStream raw1 = attach_raw_stream(connection);
                    RawStream raw2 = attach_raw_stream(connection);
                    RawSendProbe probe1;
                    RawSendProbe probe2;

                    auto send1 = send_raw_data(raw1.stream, &probe1, 10, 10);
                    auto send2 = send_raw_data(raw2.stream, &probe2, 5, 5);
                    auto handle1 = start_task(send1);
                    auto handle2 = start_task(send2);
                    EXPECT_EQ(raw1.stream->outbound_hook_.state_, Http2HookState::Ready);
                    EXPECT_EQ(raw2.stream->outbound_hook_.state_, Http2HookState::Ready);

                    // Unsolicited CONTINUATION returns InboundResult::goaway(ProtocolError)
                    // -> close_after_connection_error(ProtocolError) with GOAWAY flush.
                    transport.append_read_chunk(make_frame(0, kContinuationFrameType, 0x4, 1, ""));
                    co_await fiber::async::sleep(std::chrono::milliseconds(5));

                    EXPECT_EQ(connection.state(), fiber::http::Http2Connection::State::Closed);
                    EXPECT_TRUE(connection.outbound_ready_queue_.empty());
                    EXPECT_TRUE(connection.connection_window_waiters_.empty());
                    EXPECT_EQ(probe1.encode_calls, 0U);
                    EXPECT_EQ(probe2.encode_calls, 0U);
                    EXPECT_TRUE(handle1.done());
                    EXPECT_TRUE(handle2.done());
                    if (handle1.done()) {
                        auto result = handle1.promise().result();
                        EXPECT_FALSE(result.has_value());
                        if (!result) {
                            EXPECT_EQ(result.error(), fiber::common::IoErr::Invalid);
                        }
                    }
                    if (handle2.done()) {
                        auto result = handle2.promise().result();
                        EXPECT_FALSE(result.has_value());
                        if (!result) {
                            EXPECT_EQ(result.error(), fiber::common::IoErr::Invalid);
                        }
                    }
                    const auto frames = parse_frames(strip_client_initial_flight(transport.written()));
                    EXPECT_EQ(count_frames(frames, kGoawayFrameType), 1U) << describe_frames(frames);
                    EXPECT_EQ(count_frames(frames, kDataFrameType), 0U) << describe_frames(frames);
                    if (connection.state() == fiber::http::Http2Connection::State::Closed) {
                        auto closed = co_await connection.close_gate().join();
                        EXPECT_FALSE(closed.has_value());
                        if (!closed) {
                            EXPECT_EQ(closed.error(), fiber::common::IoErr::Invalid);
                        }
                    }
                });
    });
}

TEST(Http2ConnectionTest, ServerResetsOversizedFieldAndListStreamsWithEnhanceYourCalmAndKeepsConnectionAlive) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string wire = std::string(kClientConnectionPreface);
        wire += make_frame(0, 0x4, 0x0, 0, {});

        // Stream 1: single header field name(5) + value(60) = 65 > max_header_field_size(64),
        // while each string <= 64 and total list < 2 * max_header_list_size(256).
        wire += build_headers_frame_bytes(1,
                                          {
                                                  {":method", "GET"},
                                                  {":scheme", "https"},
                                                  {":authority", "example.com"},
                                                  {":path", "/field-too-large"},
                                                  {"x-big", std::string(60, 'a')},
                                          },
                                          true);

        // Stream 3: each header field <= 64, but uncompressed sum(name + value + 32) > 256
        // and <= 512 (hard flood cap).
        wire += build_headers_frame_bytes(3,
                                          {
                                                  {":method", "GET"},
                                                  {":scheme", "https"},
                                                  {":authority", "example.com"},
                                                  {":path", "/list-too-large"},
                                                  {"x-1", std::string(40, 'b')},
                                                  {"x-2", std::string(40, 'c')},
                                                  {"x-3", std::string(40, 'd')},
                                          },
                                          true);

        // Stream 5: normal small request on the same connection must still succeed.
        wire += build_headers_frame_bytes(5,
                                          {
                                                  {":method", "GET"},
                                                  {":scheme", "https"},
                                                  {":authority", "example.com"},
                                                  {":path", "/ok"},
                                          },
                                          true);

        auto ok_paths = std::make_shared<std::vector<std::string>>();
        fiber::http::HttpHandler handler = [ok_paths](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            ok_paths->emplace_back(exchange.uri().path);
            auto sent = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 204,
                    .end_stream = true,
            });
            EXPECT_TRUE(sent.has_value());
            co_return;
        };

        fiber::http::Http2Connection::Options options;
        options.max_header_field_size = 64;
        options.max_header_list_size = 256;
        ServerHeaderRunOutcome outcome = execute_server_request({std::move(wire)}, std::move(handler), options);

        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_EQ(ok_paths->size(), 1U);
        EXPECT_EQ((*ok_paths)[0], "/ok");

        const auto frames = parse_frames(outcome.written);
        const auto *rst1 = find_frame(frames, kRstStreamFrameType, 1);
        ASSERT_NE(rst1, nullptr) << describe_frames(frames);
        EXPECT_EQ(frame_payload_u32(*rst1), static_cast<std::uint32_t>(fiber::http::Http2ErrorCode::EnhanceYourCalm));

        const auto *rst3 = find_frame(frames, kRstStreamFrameType, 3);
        ASSERT_NE(rst3, nullptr) << describe_frames(frames);
        EXPECT_EQ(frame_payload_u32(*rst3), static_cast<std::uint32_t>(fiber::http::Http2ErrorCode::EnhanceYourCalm));

        const auto *headers5 = find_frame(frames, kHeadersFrameType, 5);
        ASSERT_NE(headers5, nullptr) << describe_frames(frames);
        EXPECT_EQ(find_frame(frames, 0x7, 0), nullptr) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, ServerClosesConnectionWithGoawayWhenHeaderListExceedsHardFloodCap) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string wire = std::string(kClientConnectionPreface);
        wire += make_frame(0, 0x4, 0x0, 0, {});

        // Exceeds 2 * max_header_list_size (2 * 160 = 320).
        wire += build_headers_frame_bytes(1,
                                          {
                                                  {":method", "GET"},
                                                  {":scheme", "https"},
                                                  {":authority", "example.com"},
                                                  {":path", "/flood"},
                                                  {"x-1", std::string(50, 'a')},
                                                  {"x-2", std::string(50, 'b')},
                                                  {"x-3", std::string(50, 'c')},
                                                  {"x-4", std::string(50, 'd')},
                                          },
                                          true);

        auto handler_called = std::make_shared<std::atomic<bool>>(false);
        fiber::http::HttpHandler handler = [handler_called](fiber::http::HttpExchange &) -> fiber::async::Task<void> {
            handler_called->store(true, std::memory_order_release);
            co_return;
        };

        fiber::http::Http2Connection::Options options;
        options.max_header_field_size = 64;
        options.max_header_list_size = 160;
        ServerHeaderRunOutcome outcome = execute_server_request({std::move(wire)}, std::move(handler), options, false);

        EXPECT_FALSE(handler_called->load(std::memory_order_acquire));
        ASSERT_FALSE(outcome.result.has_value());
        EXPECT_EQ(outcome.result.error(), fiber::common::IoErr::MessageTooLarge);

        const auto frames = parse_frames(outcome.written);
        const auto *goaway = find_frame(frames, 0x7, 0);
        ASSERT_NE(goaway, nullptr) << describe_frames(frames);
        EXPECT_EQ(frame_payload_u32(*goaway, 4),
                  static_cast<std::uint32_t>(fiber::http::Http2ErrorCode::EnhanceYourCalm));
    });
}

TEST(Http2ConnectionTest, ServerSendsCompressionErrorGoawayOnInvalidHpackBlock) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string wire = std::string(kClientConnectionPreface);
        wire += make_frame(0, 0x4, 0x0, 0, {});
        // Indexed header field with index 0 (0x80) is an HPACK decoding error.
        wire += make_frame(1, kHeadersFrameType, 0x5, 1, std::string(1, static_cast<char>(0x80)));

        fiber::http::HttpHandler handler = [](fiber::http::HttpExchange &) -> fiber::async::Task<void> { co_return; };
        ServerHeaderRunOutcome outcome = execute_server_request({std::move(wire)}, std::move(handler), {});

        ASSERT_FALSE(outcome.result.has_value());
        const auto frames = parse_frames(outcome.written);
        const auto *goaway = find_frame(frames, 0x7, 0);
        ASSERT_NE(goaway, nullptr) << describe_frames(frames);
        EXPECT_EQ(frame_payload_u32(*goaway, 4),
                  static_cast<std::uint32_t>(fiber::http::Http2ErrorCode::CompressionError));
    });
}

TEST(Http2ConnectionTest, ServerSendsConnectionErrorsOnRegressedAndClosedStreamHeaders) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::HttpHandler ok_handler = [](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            (void) co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .end_stream = true,
            });
            co_return;
        };

        // Case 1: stream ID 3 after stream ID 5 -> GOAWAY(PROTOCOL_ERROR).
        {
            std::string wire = std::string(kClientConnectionPreface);
            wire += make_frame(0, 0x4, 0x0, 0, {});
            wire += build_headers_frame_bytes(
                    5, {{":method", "GET"}, {":scheme", "https"}, {":authority", "example.com"}, {":path", "/five"}},
                    true);
            wire += build_headers_frame_bytes(
                    3, {{":method", "GET"}, {":scheme", "https"}, {":authority", "example.com"}, {":path", "/three"}},
                    true);
            ServerHeaderRunOutcome outcome = execute_server_request({std::move(wire)}, ok_handler, {}, false);
            ASSERT_FALSE(outcome.result.has_value());
            const auto frames = parse_frames(outcome.written);
            const auto *goaway = find_frame(frames, 0x7, 0);
            ASSERT_NE(goaway, nullptr) << describe_frames(frames);
            EXPECT_EQ(frame_payload_u32(*goaway, 4),
                      static_cast<std::uint32_t>(fiber::http::Http2ErrorCode::ProtocolError));
        }

        // Case 2: second HEADERS on already half-closed/closed stream 1 -> GOAWAY(STREAM_CLOSED).
        {
            std::string wire = std::string(kClientConnectionPreface);
            wire += make_frame(0, 0x4, 0x0, 0, {});
            wire += build_headers_frame_bytes(
                    1, {{":method", "GET"}, {":scheme", "https"}, {":authority", "example.com"}, {":path", "/one"}},
                    true);
            wire += build_headers_frame_bytes(
                    1,
                    {{":method", "GET"}, {":scheme", "https"}, {":authority", "example.com"}, {":path", "/one-again"}},
                    true);
            ServerHeaderRunOutcome outcome = execute_server_request({std::move(wire)}, ok_handler, {}, false);
            ASSERT_FALSE(outcome.result.has_value());
            const auto frames = parse_frames(outcome.written);
            const auto *goaway = find_frame(frames, 0x7, 0);
            ASSERT_NE(goaway, nullptr) << describe_frames(frames);
            EXPECT_EQ(frame_payload_u32(*goaway, 4),
                      static_cast<std::uint32_t>(fiber::http::Http2ErrorCode::StreamClosed));
        }
    });
}

TEST(Http2ConnectionTest, ConnectionWindowOverflowAndOversizedFrameSendExactGoaway) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::HttpHandler noop_handler = [](fiber::http::HttpExchange &) -> fiber::async::Task<void> {
            co_return;
        };

        // Connection-level WINDOW_UPDATE overflow -> GOAWAY(FLOW_CONTROL_ERROR).
        {
            std::string wire = std::string(kClientConnectionPreface);
            wire += make_frame(0, 0x4, 0x0, 0, {});
            wire += make_frame(4, 0x8, 0x0, 0, std::string("\x7f\xff\xff\xff", 4));
            ServerHeaderRunOutcome outcome = execute_server_request({std::move(wire)}, noop_handler, {}, false);
            ASSERT_FALSE(outcome.result.has_value());
            const auto frames = parse_frames(outcome.written);
            const auto *goaway = find_frame(frames, 0x7, 0);
            ASSERT_NE(goaway, nullptr) << describe_frames(frames);
            EXPECT_EQ(frame_payload_u32(*goaway, 4),
                      static_cast<std::uint32_t>(fiber::http::Http2ErrorCode::FlowControlError));
        }

        // Frame exceeding max_frame_size -> GOAWAY(FRAME_SIZE_ERROR).
        {
            std::string wire = std::string(kClientConnectionPreface);
            wire += make_frame(0, 0x4, 0x0, 0, {});
            wire += make_frame(16385, 0x0, 0x0, 1, std::string(16385, 'x'));
            ServerHeaderRunOutcome outcome = execute_server_request({std::move(wire)}, noop_handler, {}, false);
            ASSERT_FALSE(outcome.result.has_value());
            const auto frames = parse_frames(outcome.written);
            const auto *goaway = find_frame(frames, 0x7, 0);
            ASSERT_NE(goaway, nullptr) << describe_frames(frames);
            EXPECT_EQ(frame_payload_u32(*goaway, 4),
                      static_cast<std::uint32_t>(fiber::http::Http2ErrorCode::FrameSizeError));
        }
    });
}

TEST(Http2ConnectionTest, ServerRejectsUppercaseConnectionSpecificAndInvalidTeHeaders) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string wire = std::string(kClientConnectionPreface);
        wire += make_frame(0, 0x4, 0x0, 0, {});
        wire += build_headers_frame_bytes(1,
                                          {{":method", "GET"},
                                           {":scheme", "https"},
                                           {":authority", "example.com"},
                                           {":path", "/upper"},
                                           {"X-Upper", "1"}},
                                          true);
        wire += build_headers_frame_bytes(3,
                                          {{":method", "GET"},
                                           {":scheme", "https"},
                                           {":authority", "example.com"},
                                           {":path", "/conn"},
                                           {"connection", "keep-alive"}},
                                          true);
        wire += build_headers_frame_bytes(5,
                                          {{":method", "GET"},
                                           {":scheme", "https"},
                                           {":authority", "example.com"},
                                           {":path", "/bad-te"},
                                           {"te", "trailers, deflate"}},
                                          true);
        wire += build_headers_frame_bytes(7,
                                          {{":method", "GET"},
                                           {":scheme", "https"},
                                           {":authority", "example.com"},
                                           {":path", "/good-te"},
                                           {"te", "trailers"}},
                                          true);

        auto seen_paths = std::make_shared<std::vector<std::string>>();
        fiber::http::HttpHandler handler =
                [seen_paths](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            seen_paths->emplace_back(exchange.uri().path);
            (void) co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .end_stream = true,
            });
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(wire)}, std::move(handler), {});
        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_EQ(seen_paths->size(), 1U);
        EXPECT_EQ((*seen_paths)[0], "/good-te");

        const auto frames = parse_frames(outcome.written);
        for (std::uint32_t sid: {1U, 3U, 5U}) {
            const auto *rst = find_frame(frames, kRstStreamFrameType, sid);
            ASSERT_NE(rst, nullptr) << describe_frames(frames);
            EXPECT_EQ(frame_payload_u32(*rst), static_cast<std::uint32_t>(fiber::http::Http2ErrorCode::ProtocolError));
        }
        EXPECT_NE(find_frame(frames, kHeadersFrameType, 7), nullptr) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, ServerRejectsRequestBodyDisagreeingWithContentLength) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string wire = std::string(kClientConnectionPreface);
        wire += make_frame(0, 0x4, 0x0, 0, {});
        // Stream 1: content-length: 10, DATA has 5 bytes + END_STREAM -> RST_STREAM(PROTOCOL_ERROR).
        wire += build_headers_frame_bytes(1,
                                          {{":method", "POST"},
                                           {":scheme", "https"},
                                           {":authority", "example.com"},
                                           {":path", "/short"},
                                           {"content-length", "10"}},
                                          false);
        wire += make_frame(5, 0x0, 0x1, 1, "hello");
        // Stream 3: content-length: 3, DATA has 5 bytes -> RST_STREAM(PROTOCOL_ERROR).
        wire += build_headers_frame_bytes(3,
                                          {{":method", "POST"},
                                           {":scheme", "https"},
                                           {":authority", "example.com"},
                                           {":path", "/long"},
                                           {"content-length", "3"}},
                                          false);
        wire += make_frame(5, 0x0, 0x1, 3, "hello");

        fiber::http::HttpHandler handler = [](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            auto drained = co_await exchange.discard_body();
            if (!drained) {
                co_return;
            }
            (void) co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .end_stream = true,
            });
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(wire)}, std::move(handler), {});
        ASSERT_TRUE(outcome.result.has_value());
        const auto frames = parse_frames(outcome.written);
        for (std::uint32_t sid: {1U, 3U}) {
            const auto *rst = find_frame(frames, kRstStreamFrameType, sid);
            ASSERT_NE(rst, nullptr) << describe_frames(frames);
            EXPECT_EQ(frame_payload_u32(*rst), static_cast<std::uint32_t>(fiber::http::Http2ErrorCode::ProtocolError));
        }
    });
}

TEST(Http2ConnectionTest, ServerSendsCompressionErrorGoawayOnInvalidHuffmanHeader) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string wire = std::string(kClientConnectionPreface);
        wire += make_frame(0, 0x4, 0x0, 0, {});
        // Literal without indexing, indexed name :authority (1), Huffman length 1, 0xff (invalid EOS padding).
        const std::string bad_huffman("\x01\x81\xff", 3);
        wire += make_frame(static_cast<std::uint32_t>(bad_huffman.size()), kHeadersFrameType, 0x5, 1, bad_huffman);

        fiber::http::HttpHandler handler = [](fiber::http::HttpExchange &) -> fiber::async::Task<void> { co_return; };
        ServerHeaderRunOutcome outcome = execute_server_request({std::move(wire)}, std::move(handler), {});

        ASSERT_FALSE(outcome.result.has_value());
        const auto frames = parse_frames(outcome.written);
        const auto *goaway = find_frame(frames, 0x7, 0);
        ASSERT_NE(goaway, nullptr) << describe_frames(frames);
        EXPECT_EQ(frame_payload_u32(*goaway, 4),
                  static_cast<std::uint32_t>(fiber::http::Http2ErrorCode::CompressionError));
    });
}

TEST(Http2ConnectionTest, ServerPreservesHpackDynamicTableAcrossRejectedHeaderBlock) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string wire = std::string(kClientConnectionPreface);
        wire += make_frame(0, 0x4, 0x0, 0, {});

        // Stream 1 HEADERS (END_STREAM, no END_HEADERS): valid pseudo-headers + invalid uppercase header "X-Upper: 1".
        std::string stream1_part1;
        stream1_part1.push_back(static_cast<char>(0x82)); // :method: GET
        stream1_part1.push_back(static_cast<char>(0x87)); // :scheme: https
        stream1_part1.append("\x01\x0b"
                             "example.com",
                             13); // :authority: example.com
        stream1_part1.push_back(static_cast<char>(0x84)); // :path: /
        stream1_part1.append("\x40\x07"
                             "X-Upper\x01"
                             "1",
                             11); // invalid header (incrementally indexed)
        wire += make_frame(static_cast<std::uint32_t>(stream1_part1.size()), kHeadersFrameType, 0x1, 1, stream1_part1);

        // Stream 1 CONTINUATION (END_HEADERS): incrementally indexed "x-synced: ok-from-table" -> dynamic index 62.
        const std::string stream1_part2("\x40\x08x-synced\x0dok-from-table", 24);
        wire += make_frame(static_cast<std::uint32_t>(stream1_part2.size()),
                           static_cast<std::uint8_t>(fiber::http::Http2FrameType::Continuation), 0x4, 1, stream1_part2);

        // Stream 3 HEADERS (END_STREAM | END_HEADERS): references dynamic index 62 (0xbe) -> "x-synced: ok-from-table".
        std::string stream3_block;
        stream3_block.push_back(static_cast<char>(0x82)); // :method: GET
        stream3_block.push_back(static_cast<char>(0x87)); // :scheme: https
        stream3_block.append("\x01\x0b"
                             "example.com",
                             13); // :authority: example.com
        stream3_block.push_back(static_cast<char>(0x84)); // :path: /
        stream3_block.push_back(static_cast<char>(0xbe)); // dynamic index 62: x-synced: ok-from-table
        wire += make_frame(static_cast<std::uint32_t>(stream3_block.size()), kHeadersFrameType, 0x5, 3, stream3_block);

        auto seen_values = std::make_shared<std::vector<std::string>>();
        fiber::http::HttpHandler handler =
                [seen_values](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            seen_values->emplace_back(exchange.request_headers().get("x-synced"));
            (void) co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .end_stream = true,
            });
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(wire)}, std::move(handler), {});
        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_EQ(seen_values->size(), 1U);
        EXPECT_EQ((*seen_values)[0], "ok-from-table");

        const auto frames = parse_frames(outcome.written);
        EXPECT_EQ(find_frame(frames, 0x7, 0), nullptr) << describe_frames(frames);
        const auto *rst1 = find_frame(frames, kRstStreamFrameType, 1);
        ASSERT_NE(rst1, nullptr) << describe_frames(frames);
        EXPECT_EQ(frame_payload_u32(*rst1), static_cast<std::uint32_t>(fiber::http::Http2ErrorCode::ProtocolError));
        EXPECT_NE(find_frame(frames, kHeadersFrameType, 3), nullptr) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, ServerValidatesIndexedStaticAndDynamicHeaders) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string wire = std::string(kClientConnectionPreface);
        wire += make_frame(0, 0x4, 0x0, 0, {});

        auto make_req_prefix = []() {
            std::string block;
            block.push_back(static_cast<char>(0x82)); // :method: GET
            block.push_back(static_cast<char>(0x87)); // :scheme: https
            block.append("\x01\x0b"
                         "example.com",
                         13); // :authority: example.com
            block.push_back(static_cast<char>(0x84)); // :path: /
            return block;
        };

        // Stream 1: static indexed field 57 (transfer-encoding: "") -> RST_STREAM(PROTOCOL_ERROR).
        {
            std::string block = make_req_prefix();
            block.push_back(static_cast<char>(0xb9)); // 0x80 | 57
            wire += make_frame(static_cast<std::uint32_t>(block.size()), kHeadersFrameType, 0x5, 1, block);
        }

        // Stream 3: static indexed name 57 (transfer-encoding) + literal "chunked" -> RST_STREAM(PROTOCOL_ERROR).
        {
            std::string block = make_req_prefix();
            block.append("\x0f\x2a\x07"
                         "chunked",
                         10); // 15 + 42 = 57
            wire += make_frame(static_cast<std::uint32_t>(block.size()), kHeadersFrameType, 0x5, 3, block);
        }

        // Stream 5: incrementally indexed invalid uppercase "X-Upper: 1" -> RST_STREAM(PROTOCOL_ERROR),
        // inserted at dynamic index 62.
        {
            std::string block = make_req_prefix();
            block.append("\x40\x07"
                         "X-Upper\x01"
                         "1",
                         11);
            wire += make_frame(static_cast<std::uint32_t>(block.size()), kHeadersFrameType, 0x5, 5, block);
        }

        // Stream 7: references dynamic index 62 ("X-Upper: 1") -> STILL RST_STREAM(PROTOCOL_ERROR).
        {
            std::string block = make_req_prefix();
            block.push_back(static_cast<char>(0xbe)); // 0x80 | 62
            wire += make_frame(static_cast<std::uint32_t>(block.size()), kHeadersFrameType, 0x5, 7, block);
        }

        // Stream 9: valid incrementally indexed "te: trailers" -> 200 OK, inserted at dynamic index 62.
        {
            std::string block = make_req_prefix();
            block.append("\x40\x02te\x08trailers", 13);
            wire += make_frame(static_cast<std::uint32_t>(block.size()), kHeadersFrameType, 0x5, 9, block);
        }

        // Stream 11: references dynamic index 62 ("te: trailers") -> 200 OK.
        {
            std::string block = make_req_prefix();
            block.push_back(static_cast<char>(0xbe)); // 0x80 | 62
            wire += make_frame(static_cast<std::uint32_t>(block.size()), kHeadersFrameType, 0x5, 11, block);
        }

        // Stream 13: dynamic indexed name 62 ("te") + literal "gzip" -> RST_STREAM(PROTOCOL_ERROR).
        {
            std::string block = make_req_prefix();
            block.append("\x0f\x2f\x04gzip", 7); // 15 + 47 = 62
            wire += make_frame(static_cast<std::uint32_t>(block.size()), kHeadersFrameType, 0x5, 13, block);
        }

        auto ok_count = std::make_shared<std::size_t>(0);
        fiber::http::HttpHandler handler = [ok_count](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            ++(*ok_count);
            EXPECT_EQ(exchange.request_headers().get("te"), "trailers");
            (void) co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .end_stream = true,
            });
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(wire)}, std::move(handler), {});
        ASSERT_TRUE(outcome.result.has_value());
        EXPECT_EQ(*ok_count, 2U);

        const auto frames = parse_frames(outcome.written);
        EXPECT_EQ(find_frame(frames, 0x7, 0), nullptr) << describe_frames(frames);
        for (std::uint32_t sid: {1U, 3U, 5U, 7U, 13U}) {
            const auto *rst = find_frame(frames, kRstStreamFrameType, sid);
            ASSERT_NE(rst, nullptr) << describe_frames(frames);
            EXPECT_EQ(frame_payload_u32(*rst), static_cast<std::uint32_t>(fiber::http::Http2ErrorCode::ProtocolError));
        }
        for (std::uint32_t sid: {9U, 11U}) {
            EXPECT_NE(find_frame(frames, kHeadersFrameType, sid), nullptr) << describe_frames(frames);
        }
    });
}

TEST(Http2ConnectionTest, ServerHandlesZeroLengthContinuationFollowedByNextFrameInSameChunk) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string wire = std::string(kClientConnectionPreface);
        wire += make_frame(0, 0x4, 0x0, 0, {});

        std::string stream1_block;
        stream1_block.push_back(static_cast<char>(0x82)); // :method: GET
        stream1_block.push_back(static_cast<char>(0x87)); // :scheme: https
        stream1_block.append("\x01\x0b"
                             "example.com",
                             13); // :authority: example.com
        stream1_block.push_back(static_cast<char>(0x84)); // :path: /
        stream1_block.append("\x40\x06x-keep\x05"
                             "alive",
                             14); // dynamic index 62: x-keep: alive
        wire += make_frame(static_cast<std::uint32_t>(stream1_block.size()), kHeadersFrameType, 0x1, 1, stream1_block);
        wire += make_frame(0, static_cast<std::uint8_t>(fiber::http::Http2FrameType::Continuation), 0x4, 1, {});
        wire += make_frame(8, 0x6, 0x0, 0, "12345678");

        std::string stream3_block;
        stream3_block.push_back(static_cast<char>(0x82)); // :method: GET
        stream3_block.push_back(static_cast<char>(0x87)); // :scheme: https
        stream3_block.append("\x01\x0b"
                             "example.com",
                             13); // :authority: example.com
        stream3_block.push_back(static_cast<char>(0x84)); // :path: /
        stream3_block.push_back(static_cast<char>(0xbe)); // dynamic index 62: x-keep: alive
        wire += make_frame(static_cast<std::uint32_t>(stream3_block.size()), kHeadersFrameType, 0x5, 3, stream3_block);

        auto seen = std::make_shared<std::vector<std::pair<std::size_t, std::string>>>();
        fiber::http::HttpHandler handler = [seen](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            seen->emplace_back(exchange.request_headers().size(),
                               std::string(exchange.request_headers().get("x-keep")));
            (void) co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .end_stream = true,
            });
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(wire)}, std::move(handler), {});
        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_EQ(seen->size(), 2U);
        EXPECT_EQ((*seen)[0], std::make_pair(std::size_t{2}, std::string("alive")));
        EXPECT_EQ((*seen)[1], std::make_pair(std::size_t{2}, std::string("alive")));

        const auto frames = parse_frames(outcome.written);
        EXPECT_EQ(find_frame(frames, 0x7, 0), nullptr) << describe_frames(frames);
        const auto *ping_ack = find_frame(frames, 0x6, 0);
        ASSERT_NE(ping_ack, nullptr) << describe_frames(frames);
        EXPECT_EQ(ping_ack->flags, 0x1);
        EXPECT_EQ(ping_ack->payload, "12345678");
        EXPECT_NE(find_frame(frames, kHeadersFrameType, 1), nullptr) << describe_frames(frames);
        EXPECT_NE(find_frame(frames, kHeadersFrameType, 3), nullptr) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, ServerHandlesZeroLengthTrailerHeadersFollowedByNextFrameInSameChunk) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string wire = std::string(kClientConnectionPreface);
        wire += make_frame(0, 0x4, 0x0, 0, {});
        wire += build_headers_frame_bytes(1,
                                          {
                                                  {":method", "POST"},
                                                  {":scheme", "https"},
                                                  {":authority", "example.com"},
                                                  {":path", "/upload"},
                                          },
                                          false);
        wire += make_frame(0, kHeadersFrameType, 0x5, 1, {});
        wire += make_frame(8, 0x6, 0x0, 0, "abcdefgh");

        auto trailer_count = std::make_shared<std::size_t>(99);
        auto eof_seen = std::make_shared<bool>(false);
        fiber::http::HttpHandler handler = [trailer_count,
                                            eof_seen](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            auto chunk = co_await exchange.read_body(1024);
            if (chunk && chunk->readable_bytes() == 0 && exchange.request_trailers_complete()) {
                *eof_seen = true;
                *trailer_count = exchange.request_trailers().size();
            }
            (void) co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .end_stream = true,
            });
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(wire)}, std::move(handler), {});
        ASSERT_TRUE(outcome.result.has_value());
        EXPECT_TRUE(*eof_seen);
        EXPECT_EQ(*trailer_count, 0U);

        const auto frames = parse_frames(outcome.written);
        EXPECT_EQ(find_frame(frames, 0x7, 0), nullptr) << describe_frames(frames);
        const auto *ping_ack = find_frame(frames, 0x6, 0);
        ASSERT_NE(ping_ack, nullptr) << describe_frames(frames);
        EXPECT_EQ(ping_ack->flags, 0x1);
        EXPECT_EQ(ping_ack->payload, "abcdefgh");
        EXPECT_NE(find_frame(frames, kHeadersFrameType, 1), nullptr) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, ServerHandlesPaddedHeadersWithTrailingPaddingOnlyChunkAndNextFrame) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string fragment;
        fragment.push_back(static_cast<char>(0x82)); // :method: GET
        fragment.push_back(static_cast<char>(0x87)); // :scheme: https
        fragment.append("\x01\x0b"
                        "example.com",
                        13); // :authority: example.com
        fragment.push_back(static_cast<char>(0x84)); // :path: /
        fragment.append("\x00\x05x-pad\x02ok", 10);

        constexpr std::uint8_t kPadLen = 4;
        std::string full_payload;
        full_payload.push_back(static_cast<char>(kPadLen));
        full_payload += fragment;
        full_payload.append("\xaa\xbb\xcc\xdd", kPadLen);

        // Flags: END_STREAM (0x1) | END_HEADERS (0x4) | PADDED (0x8) = 0x0d.
        std::string headers_frame =
                make_frame(static_cast<std::uint32_t>(full_payload.size()), kHeadersFrameType, 0x0d, 1, full_payload);
        const std::size_t split_pos = headers_frame.size() - kPadLen;

        std::string chunk1 = std::string(kClientConnectionPreface);
        chunk1 += make_frame(0, 0x4, 0x0, 0, {});
        chunk1.append(headers_frame.data(), split_pos);

        std::string chunk2(headers_frame.data() + split_pos, kPadLen);
        chunk2 += make_frame(8, 0x6, 0x0, 0, "padcheck");

        auto seen_pad = std::make_shared<std::string>();
        auto seen_count = std::make_shared<std::size_t>(0);
        fiber::http::HttpHandler handler =
                [seen_pad, seen_count](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            *seen_count = exchange.request_headers().size();
            *seen_pad = std::string(exchange.request_headers().get("x-pad"));
            (void) co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .end_stream = true,
            });
            co_return;
        };

        ServerHeaderRunOutcome outcome =
                execute_server_request({std::move(chunk1), std::move(chunk2)}, std::move(handler), {});
        ASSERT_TRUE(outcome.result.has_value());
        EXPECT_EQ(*seen_count, 2U);
        EXPECT_EQ(*seen_pad, "ok");

        const auto frames = parse_frames(outcome.written);
        EXPECT_EQ(find_frame(frames, 0x7, 0), nullptr) << describe_frames(frames);
        const auto *ping_ack = find_frame(frames, 0x6, 0);
        ASSERT_NE(ping_ack, nullptr) << describe_frames(frames);
        EXPECT_EQ(ping_ack->flags, 0x1);
        EXPECT_EQ(ping_ack->payload, "padcheck");
        EXPECT_NE(find_frame(frames, kHeadersFrameType, 1), nullptr) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, ServerHandlesPaddedZeroFragmentTrailerHeadersWithNextFrameInSameChunk) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string wire = std::string(kClientConnectionPreface);
        wire += make_frame(0, 0x4, 0x0, 0, {});
        wire += build_headers_frame_bytes(1,
                                          {
                                                  {":method", "POST"},
                                                  {":scheme", "https"},
                                                  {":authority", "example.com"},
                                                  {":path", "/upload"},
                                          },
                                          false);

        // Padded empty trailer: pad_length=4 + 4 bytes padding, 0-byte header block fragment.
        std::string padded_trailer("\x04\xaa\xbb\xcc\xdd", 5);
        wire += make_frame(static_cast<std::uint32_t>(padded_trailer.size()), kHeadersFrameType, 0x0d, 1,
                           padded_trailer);
        wire += make_frame(8, 0x6, 0x0, 0, "padempty");

        auto trailer_count = std::make_shared<std::size_t>(99);
        auto eof_seen = std::make_shared<bool>(false);
        fiber::http::HttpHandler handler = [trailer_count,
                                            eof_seen](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            auto chunk = co_await exchange.read_body(1024);
            if (chunk && chunk->readable_bytes() == 0 && exchange.request_trailers_complete()) {
                *eof_seen = true;
                *trailer_count = exchange.request_trailers().size();
            }
            (void) co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .end_stream = true,
            });
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(wire)}, std::move(handler), {});
        ASSERT_TRUE(outcome.result.has_value());
        EXPECT_TRUE(*eof_seen);
        EXPECT_EQ(*trailer_count, 0U);

        const auto frames = parse_frames(outcome.written);
        EXPECT_EQ(find_frame(frames, 0x7, 0), nullptr) << describe_frames(frames);
        const auto *ping_ack = find_frame(frames, 0x6, 0);
        ASSERT_NE(ping_ack, nullptr) << describe_frames(frames);
        EXPECT_EQ(ping_ack->flags, 0x1);
        EXPECT_EQ(ping_ack->payload, "padempty");
        EXPECT_NE(find_frame(frames, kHeadersFrameType, 1), nullptr) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, ServerStartsHeaderBlockWhenFirstChunkHasZeroFragmentBytes) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        // Stream 1: 0-length HEADERS (END_STREAM, no END_HEADERS) followed by CONTINUATION carrying the entire block.
        std::string cont_block;
        cont_block.push_back(static_cast<char>(0x82)); // :method: GET
        cont_block.push_back(static_cast<char>(0x87)); // :scheme: https
        cont_block.append("\x01\x0b"
                          "example.com",
                          13); // :authority: example.com
        cont_block.push_back(static_cast<char>(0x84)); // :path: /
        cont_block.append("\x00\x0bx-from-cont\x03yes", 17);

        // Stream 3: PADDED | PRIORITY | END_HEADERS | END_STREAM split right after the 6-byte prefix.
        std::string stream3_fragment;
        stream3_fragment.push_back(static_cast<char>(0x82)); // :method: GET
        stream3_fragment.push_back(static_cast<char>(0x87)); // :scheme: https
        stream3_fragment.append("\x01\x0b"
                                "example.com",
                                13); // :authority: example.com
        stream3_fragment.push_back(static_cast<char>(0x84)); // :path: /
        stream3_fragment.append("\x00\x0ex-after-prefix\x03yes", 20);

        constexpr std::uint8_t kPadLen = 3;
        std::string stream3_payload;
        stream3_payload.push_back(static_cast<char>(kPadLen)); // pad_length
        stream3_payload.append("\x00\x00\x00\x00\x10", 5); // priority (5 bytes)
        stream3_payload += stream3_fragment;
        stream3_payload.append("\x55\x66\x77", kPadLen);

        // Flags: END_STREAM (0x1) | END_HEADERS (0x4) | PADDED (0x8) | PRIORITY (0x20) = 0x2d.
        std::string stream3_frame = make_frame(static_cast<std::uint32_t>(stream3_payload.size()), kHeadersFrameType,
                                               0x2d, 3, stream3_payload);
        constexpr std::size_t kHeaderAndPrefixLen = 9 + 6;

        std::string chunk1 = std::string(kClientConnectionPreface);
        chunk1 += make_frame(0, 0x4, 0x0, 0, {});
        chunk1 += make_frame(0, kHeadersFrameType, 0x1, 1, {});
        chunk1 += make_frame(static_cast<std::uint32_t>(cont_block.size()),
                             static_cast<std::uint8_t>(fiber::http::Http2FrameType::Continuation), 0x4, 1, cont_block);
        chunk1.append(stream3_frame.data(), kHeaderAndPrefixLen);

        std::string chunk2(stream3_frame.data() + kHeaderAndPrefixLen, stream3_frame.size() - kHeaderAndPrefixLen);

        auto seen = std::make_shared<std::vector<std::pair<std::string, std::string>>>();
        fiber::http::HttpHandler handler = [seen](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            seen->emplace_back(std::string(exchange.request_headers().get("x-from-cont")),
                               std::string(exchange.request_headers().get("x-after-prefix")));
            (void) co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .end_stream = true,
            });
            co_return;
        };

        ServerHeaderRunOutcome outcome =
                execute_server_request({std::move(chunk1), std::move(chunk2)}, std::move(handler), {});
        ASSERT_TRUE(outcome.result.has_value());
        ASSERT_EQ(seen->size(), 2U);
        EXPECT_EQ((*seen)[0], std::make_pair(std::string("yes"), std::string("")));
        EXPECT_EQ((*seen)[1], std::make_pair(std::string(""), std::string("yes")));

        const auto frames = parse_frames(outcome.written);
        EXPECT_EQ(find_frame(frames, 0x7, 0), nullptr) << describe_frames(frames);
        EXPECT_NE(find_frame(frames, kHeadersFrameType, 1), nullptr) << describe_frames(frames);
        EXPECT_NE(find_frame(frames, kHeadersFrameType, 3), nullptr) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, ServerDiscardsRejectedZeroFragmentHeadersAndSyncsDynamicTable) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string wire = std::string(kClientConnectionPreface);
        wire += make_frame(0, 0x4, 0x0, 0, {});

        // Stream 1: CONNECT request (raw body -> trailers rejected at on_header_block_start).
        // Encoded directly without a dynamic-table-size=0 update so the default 4096-byte table remains active.
        std::string connect_block;
        connect_block.append("\x02\x07"
                             "CONNECT",
                             9); // :method: CONNECT
        connect_block.append("\x01\x0f"
                             "example.com:443",
                             17); // :authority: example.com:443
        wire += make_frame(static_cast<std::uint32_t>(connect_block.size()), kHeadersFrameType, 0x4, 1, connect_block);

        // Stream 1 rejected trailer starts with 0-length HEADERS (no END_HEADERS) + CONTINUATION updating dynamic
        // table.
        wire += make_frame(0, kHeadersFrameType, 0x1, 1, {});
        const std::string cont_payload("\x40\x0ex-after-reject\x06synced", 23); // dynamic index 62
        wire += make_frame(static_cast<std::uint32_t>(cont_payload.size()),
                           static_cast<std::uint8_t>(fiber::http::Http2FrameType::Continuation), 0x4, 1, cont_payload);

        // Stream 3 references dynamic index 62 (0xbe) inserted while discarding stream 1's rejected trailer.
        std::string stream3_block;
        stream3_block.push_back(static_cast<char>(0x82)); // :method: GET
        stream3_block.push_back(static_cast<char>(0x87)); // :scheme: https
        stream3_block.append("\x01\x0b"
                             "example.com",
                             13); // :authority: example.com
        stream3_block.push_back(static_cast<char>(0x84)); // :path: /
        stream3_block.push_back(static_cast<char>(0xbe)); // dynamic index 62: x-after-reject: synced
        wire += make_frame(static_cast<std::uint32_t>(stream3_block.size()), kHeadersFrameType, 0x5, 3, stream3_block);

        auto seen_stream3_val = std::make_shared<std::string>();
        auto stream3_done = std::make_shared<fiber::async::WaitGroup>();
        stream3_done->add(1);
        fiber::http::HttpHandler handler =
                [seen_stream3_val, stream3_done](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            if (exchange.method() == fiber::http::HttpMethod::Connect) {
                (void) co_await exchange.read_body(1024);
                co_await stream3_done->join();
                co_return;
            }
            *seen_stream3_val = std::string(exchange.request_headers().get("x-after-reject"));
            (void) co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .end_stream = true,
            });
            stream3_done->done();
            co_return;
        };

        ServerHeaderRunOutcome outcome = execute_server_request({std::move(wire)}, std::move(handler), {});
        ASSERT_TRUE(outcome.result.has_value());
        EXPECT_EQ(*seen_stream3_val, "synced");

        const auto frames = parse_frames(outcome.written);
        EXPECT_EQ(find_frame(frames, 0x7, 0), nullptr) << describe_frames(frames);
        const auto *rst1 = find_frame(frames, kRstStreamFrameType, 1);
        ASSERT_NE(rst1, nullptr) << describe_frames(frames);
        EXPECT_EQ(frame_payload_u32(*rst1), static_cast<std::uint32_t>(fiber::http::Http2ErrorCode::ProtocolError));
        EXPECT_NE(find_frame(frames, kHeadersFrameType, 3), nullptr) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, ClientHttp2ExchangeDestructorAndMoveAssignCancelUnfinishedStream) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.local_concurrent_streams_limit = 1;
        run_client_send_scenario(
                options,
                [&](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                    const fiber::http::Http2RequestHead head{
                            .method = fiber::http::HttpMethod::Get,
                            .scheme = "https",
                            .authority = "example.com",
                            .path = "/auto-cancel",
                    };

                    {
                        fiber::http::ClientHttp2Exchange first(connection.gate());
                        auto sent = co_await first.send_request_header(head, true);
                        EXPECT_TRUE(sent.has_value());
                        EXPECT_EQ(first.stream_id(), 1U);
                        EXPECT_EQ(connection.local_active_stream_count(), 1U);
                    }
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    EXPECT_EQ(connection.local_active_stream_count(), 0U);
                    const auto stream1_frames = frames_for_stream(strip_client_initial_flight(transport.written()), 1);
                    EXPECT_EQ(count_frames(stream1_frames, kRstStreamFrameType), 1U) << describe_frames(stream1_frames);

                    fiber::http::ClientHttp2Exchange second(connection.gate());
                    auto sent2 = co_await second.send_request_header(head, false);
                    EXPECT_TRUE(sent2.has_value());
                    EXPECT_EQ(second.stream_id(), 3U);
                    EXPECT_EQ(connection.local_active_stream_count(), 1U);

                    second = fiber::http::ClientHttp2Exchange(connection.gate());
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    EXPECT_EQ(connection.local_active_stream_count(), 0U);
                    const auto stream3_frames = frames_for_stream(strip_client_initial_flight(transport.written()), 3);
                    EXPECT_EQ(count_frames(stream3_frames, kRstStreamFrameType), 1U) << describe_frames(stream3_frames);

                    auto sent3 = co_await second.send_request_header(head, true);
                    EXPECT_TRUE(sent3.has_value());
                    EXPECT_EQ(second.stream_id(), 5U);
                });
    });
}

TEST(Http2ConnectionTest, ClientHttp2ExchangeDestructionWhileInFlightDrainsSafely) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        std::string client_wire;
        run_client_send_scenario(
                {}, [&](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                    const fiber::http::Http2RequestHead head{
                            .method = fiber::http::HttpMethod::Get,
                            .scheme = "https",
                            .authority = "example.com",
                            .path = "/destroy-in-flight",
                    };

                    transport.limit_writes(1);
                    {
                        fiber::http::ClientHttp2Exchange exchange(connection.gate());
                        auto send = exchange.send_request_header(head, false);
                        (void) start_task(send);
                        co_await fiber::async::sleep(std::chrono::milliseconds(1));
                        EXPECT_NE(exchange.stream(), nullptr);
                        if (exchange.stream() != nullptr) {
                            EXPECT_EQ(exchange.stream()->outbound_hook_.state_, Http2HookState::InFlight);
                        }
                        send = {};
                    }
                    // Exchange is destroyed while the connection still holds
                    // the stream state (and its owned BufPool) until the
                    // encoded batch drains.
                    EXPECT_EQ(connection.local_active_stream_count(), 1U);

                    transport.release_writes();
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    EXPECT_EQ(connection.local_active_stream_count(), 0U);

                    fiber::http::ClientHttp2Exchange next(connection.gate());
                    auto next_sent = co_await next.send_request_header(head, true);
                    EXPECT_TRUE(next_sent.has_value());
                    EXPECT_EQ(next.stream_id(), 3U);

                    client_wire = transport.written();
                    const auto stream1_frames = frames_for_stream(strip_client_initial_flight(client_wire), 1);
                    EXPECT_EQ(count_frames(stream1_frames, kHeadersFrameType), 1U) << describe_frames(stream1_frames);
                    EXPECT_EQ(count_frames(stream1_frames, kRstStreamFrameType), 1U) << describe_frames(stream1_frames);
                });

        auto peer = execute_connection({std::move(client_wire)});
        EXPECT_TRUE(peer.result.has_value());
    });
}

TEST(Http2ConnectionTest, ClientHttp2ExchangeResponseHeadOutlivesStreamDetachment) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoop loop;
        fiber::async::spawn(loop, [&]() -> DetachedTask {
            std::string server_wire;
            server_wire += make_frame(0, 0x4, 0x0, 0, {});
            std::string resp_block;
            resp_block.push_back(static_cast<char>(0x88)); // :status: 200
            resp_block.append("\x00\x0fx-custom-header\x0eowned-by-state", 32);
            server_wire +=
                    make_frame(static_cast<std::uint32_t>(resp_block.size()), kHeadersFrameType, 0x5, 1, resp_block);

            auto transport = std::make_unique<FakeHttpTransport>(std::vector<std::string>{std::move(server_wire)},
                                                                 std::vector<std::size_t>{}, false, true);
            auto *transport_ptr = transport.get();
            fiber::http::Http2Connection::Options options;
            options.role = fiber::http::Http2Connection::ConnectionRole::Client;
            {
                SendingHttp2Connection connection(std::move(transport), transport_ptr, options);

                fiber::http::ClientHttp2Exchange exchange(connection.gate());
                auto sent = co_await exchange.send_request_header(
                        {
                                .method = fiber::http::HttpMethod::Get,
                                .scheme = "https",
                                .authority = "example.com",
                                .path = "/detached-head",
                        },
                        true);
                EXPECT_TRUE(sent.has_value());

                auto head = co_await exchange.read_header(std::chrono::seconds(1));
                EXPECT_TRUE(head.has_value());
                if (head && *head) {
                    EXPECT_EQ((*head)->status_code, 200);
                    EXPECT_TRUE((*head)->end_stream);
                    EXPECT_NE(exchange.stream(), nullptr);
                    if (exchange.stream() != nullptr) {
                        EXPECT_FALSE(exchange.stream()->attached_to_connection());
                    }
                    EXPECT_EQ(connection.local_active_stream_count(), 0U);
                    // Response header storage lives in the exchange state's owned
                    // BufPool and stays valid after stream detachment.
                    EXPECT_EQ((*head)->headers.get("x-custom-header"), "owned-by-state");
                }

                co_await connection.stop_and_join();
            }
            loop.stop();
            co_return;
        });
        loop.run();
    });
}

TEST(Http2ConnectionTest, ClientHttp2ExchangeDetachedStreamPreservesBufferedReadsAndWriteErrorCodes) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoop loop;
        fiber::async::spawn(loop, [&]() -> DetachedTask {
            std::string server_wire;
            server_wire += make_frame(0, 0x4, 0x0, 0, {});
            std::string resp_block;
            resp_block.push_back(static_cast<char>(0x88)); // :status: 200
            server_wire +=
                    make_frame(static_cast<std::uint32_t>(resp_block.size()), kHeadersFrameType, 0x4, 1, resp_block);
            server_wire += make_frame(5, kDataFrameType, 0x1, 1, "hello");

            auto transport = std::make_unique<FakeHttpTransport>(std::vector<std::string>{std::move(server_wire)},
                                                                 std::vector<std::size_t>{}, false, true);
            auto *transport_ptr = transport.get();
            fiber::http::Http2Connection::Options options;
            options.role = fiber::http::Http2Connection::ConnectionRole::Client;
            {
                SendingHttp2Connection connection(std::move(transport), transport_ptr, options);

                fiber::http::ClientHttp2Exchange exchange(connection.gate());
                const fiber::http::Http2RequestHead req_head{
                        .method = fiber::http::HttpMethod::Get,
                        .scheme = "https",
                        .authority = "example.com",
                        .path = "/detached-buffered",
                };
                auto sent = co_await exchange.send_request_header(req_head, true);
                EXPECT_TRUE(sent.has_value());

                // Wait until the server response completes and detaches the
                // stream (clearing stream_.conn_) before reading.
                for (int i = 0; i < 100 && connection.local_active_stream_count() != 0; ++i) {
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                }
                EXPECT_EQ(connection.local_active_stream_count(), 0U);
                EXPECT_NE(exchange.stream(), nullptr);
                if (exchange.stream() != nullptr) {
                    EXPECT_FALSE(exchange.stream()->attached_to_connection());
                }

                auto head = co_await exchange.read_header(std::chrono::seconds(1));
                EXPECT_TRUE(head.has_value());
                if (head && *head) {
                    EXPECT_EQ((*head)->status_code, 200);
                }

                auto body = co_await exchange.read_body(1024, std::chrono::seconds(1));
                EXPECT_TRUE(body.has_value());
                if (body) {
                    std::string body_str;
                    for (const auto *node = body->front_node(); node != nullptr; node = node->next) {
                        body_str += iobuf_to_string(node->buf);
                    }
                    EXPECT_EQ(body_str, "hello");
                }

                auto write_after_done = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>("x"), 1,
                                                                    true, std::chrono::seconds(1));
                EXPECT_FALSE(write_after_done.has_value());
                if (!write_after_done) {
                    EXPECT_EQ(write_after_done.error(), fiber::common::IoErr::Already);
                }

                auto header_after_done = co_await exchange.send_request_header(req_head, true);
                EXPECT_FALSE(header_after_done.has_value());
                if (!header_after_done) {
                    EXPECT_EQ(header_after_done.error(), fiber::common::IoErr::Already);
                }

                co_await connection.stop_and_join();
            }
            loop.stop();
            co_return;
        });
        loop.run();
    });
}

TEST(Http2ConnectionTest, ServerHttp2RequestSurvivesConnectionDestructionWithoutDanglingConn) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoop loop;
        std::atomic<bool> handler_entered{false};
        std::atomic<bool> conn_destroyed{false};
        std::atomic<bool> handler_finished{false};
        fiber::common::IoResult<void> header_res;
        fiber::common::IoResult<std::size_t> write_res;
        fiber::common::IoResult<void> abort_res;

        fiber::async::spawn(loop, [&]() -> DetachedTask {
            std::string client_wire{kClientConnectionPreface};
            client_wire += make_frame(0, 0x4, 0x0, 0, {});
            std::string req_block;
            req_block.push_back(static_cast<char>(0x82)); // :method: GET
            req_block.push_back(static_cast<char>(0x86)); // :scheme: http
            req_block.push_back(static_cast<char>(0x84)); // :path: /
            client_wire +=
                    make_frame(static_cast<std::uint32_t>(req_block.size()), kHeadersFrameType, 0x5, 1, req_block);

            fiber::http::HttpHandler handler = [&](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
                handler_entered.store(true, std::memory_order_release);
                while (!conn_destroyed.load(std::memory_order_acquire)) {
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                }
                header_res = co_await exchange.send_header({
                        .kind = fiber::http::OutgoingHeaderKind::Final,
                        .status_code = 200,
                        .end_stream = false,
                });
                write_res = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>("hi"), 2, true);
                abort_res = exchange.abort(fiber::common::IoErr::Canceled);
                handler_finished.store(true, std::memory_order_release);
                co_return;
            };

            {
                auto transport = std::make_unique<FakeHttpTransport>(std::vector<std::string>{std::move(client_wire)},
                                                                     std::vector<std::size_t>{}, false, true);
                auto *transport_ptr = transport.get();
                fiber::http::Http2Connection::Options options;
                options.role = fiber::http::Http2Connection::ConnectionRole::Server;
                fiber::http::ServerRequestFactory factory(handler);
                TestHttp2Connection connection(options, &factory, fiber::http::ServerRequestFactory::ops());
                fiber::http::Http2CloseGate close_gate(fiber::event::EventLoop::current(), connection);
                connection.observe_close_gate(close_gate);
                EXPECT_EQ(connection.start(std::move(transport)), fiber::common::IoErr::None);
                while (!handler_entered.load(std::memory_order_acquire)) {
                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                }
                transport_ptr->release_eof();
                (void) co_await close_gate.join();
            }
            conn_destroyed.store(true, std::memory_order_release);

            while (!handler_finished.load(std::memory_order_acquire)) {
                co_await fiber::async::sleep(std::chrono::milliseconds(1));
            }
            loop.stop();
            co_return;
        });
        loop.run();

        EXPECT_TRUE(handler_finished.load(std::memory_order_acquire));
        EXPECT_FALSE(header_res.has_value());
        EXPECT_FALSE(write_res.has_value());
        EXPECT_TRUE(abort_res.has_value());
    });
}

TEST(Http2ConnectionTest, MultiBatchSendTimeoutWhileInFlightStopsContinuationWithoutHang) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        run_client_send_scenario(
                {}, [](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                    RawStream raw = attach_raw_stream(connection);
                    fiber::http::Http2Stream &stream = *raw.stream;
                    RawSendProbe probe;

                    transport.limit_writes(1);
                    auto send_task = send_raw_data(&stream, &probe, 10, 5, std::chrono::milliseconds(20));
                    auto handle = start_task(send_task);

                    for (int i = 0; i < 50 && stream.outbound_hook_.state_ != Http2HookState::InFlight; ++i) {
                        co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    }
                    EXPECT_EQ(stream.outbound_hook_.state_, Http2HookState::InFlight);
                    EXPECT_EQ(probe.encode_calls, 1U);

                    // Let the timeout expire while Batch 1 is still InFlight.
                    co_await fiber::async::sleep(std::chrono::milliseconds(40));
                    EXPECT_EQ(probe.resumed, 0U);
                    EXPECT_EQ(stream.outbound_hook_.state_, Http2HookState::InFlight);

                    // Drain Batch 1: the awaiter must stop continuation and
                    // complete with TimedOut instead of requeuing Batch 2.
                    transport.release_writes();
                    for (int i = 0; i < 100 && !handle.done(); ++i) {
                        co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    }
                    EXPECT_TRUE(handle.done());
                    EXPECT_EQ(probe.resumed, 1U);
                    EXPECT_EQ(probe.encode_calls, 1U);
                    if (handle.done()) {
                        auto result = handle.promise().result();
                        EXPECT_FALSE(result.has_value());
                        if (!result) {
                            EXPECT_EQ(result.error(), fiber::common::IoErr::TimedOut);
                        }
                    }
                    EXPECT_EQ(stream.outbound_hook_.state_, Http2HookState::Idle);
                    EXPECT_EQ(stream.outbound_kind_, fiber::http::Http2OutboundKind::None);
                    EXPECT_EQ(stream.outbound_pending_flow_controlled_bytes_, 0U);
                    EXPECT_FALSE(stream.outbound_operation_);
                });
    });
}

TEST(Http2ConnectionTest, MultiBatchClientWriteAllTimeoutWhileInFlightResetsStream) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.initial_stream_send_window = 16384;
        options.initial_connection_send_window = 16384;
        run_client_send_scenario(
                options,
                [](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                    fiber::http::ClientHttp2Exchange exchange(connection.gate());
                    auto head_res = co_await exchange.send_request_header(
                            {
                                    .method = fiber::http::HttpMethod::Post,
                                    .scheme = "https",
                                    .authority = "example.com",
                                    .path = "/multi-batch-timeout",
                            },
                            false);
                    EXPECT_TRUE(head_res.has_value());
                    EXPECT_NE(exchange.stream(), nullptr);
                    if (exchange.stream() == nullptr) {
                        co_return;
                    }

                    // Payload exceeds the 16 KiB send window so write_all splits
                    // into multiple batches; Batch 2 would block forever on zero
                    // send window if timeout were dropped during Batch 1 InFlight.
                    std::string payload(32768, 'a');
                    transport.limit_writes(1);
                    auto write_task = exchange.write_all(reinterpret_cast<const std::uint8_t *>(payload.data()),
                                                         payload.size(), true, std::chrono::milliseconds(20));
                    auto handle = start_task(write_task);

                    for (int i = 0; i < 50 && exchange.stream()->outbound_hook_.state_ != Http2HookState::InFlight;
                         ++i) {
                        co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    }
                    EXPECT_EQ(exchange.stream()->outbound_hook_.state_, Http2HookState::InFlight);

                    co_await fiber::async::sleep(std::chrono::milliseconds(40));
                    EXPECT_FALSE(handle.done());

                    transport.release_writes();
                    for (int i = 0; i < 100 && !handle.done(); ++i) {
                        co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    }
                    EXPECT_TRUE(handle.done());
                    if (handle.done()) {
                        auto result = handle.promise().result();
                        EXPECT_FALSE(result.has_value());
                        if (!result) {
                            EXPECT_EQ(result.error(), fiber::common::IoErr::TimedOut);
                        }
                    }

                    co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    const auto stream1_frames = frames_for_stream(strip_client_initial_flight(transport.written()), 1);
                    EXPECT_EQ(count_frames(stream1_frames, kRstStreamFrameType), 1U) << describe_frames(stream1_frames);

                    auto retry = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>("x"), 1, true,
                                                             std::chrono::milliseconds(20));
                    EXPECT_FALSE(retry.has_value());
                    if (!retry) {
                        EXPECT_EQ(retry.error(), fiber::common::IoErr::TimedOut);
                    }
                });
    });
}

TEST(Http2ConnectionTest, FinalBatchInFlightTimeoutStillCompletesSuccessAfterDrain) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        run_client_send_scenario(
                {}, [](SendingHttp2Connection &connection, FakeHttpTransport &transport) -> fiber::async::Task<void> {
                    RawStream raw = attach_raw_stream(connection);
                    fiber::http::Http2Stream &stream = *raw.stream;
                    RawSendProbe probe;

                    transport.limit_writes(1);
                    auto send_task = send_raw_data(&stream, &probe, 5, 5, std::chrono::milliseconds(20));
                    auto handle = start_task(send_task);

                    for (int i = 0; i < 50 && stream.outbound_hook_.state_ != Http2HookState::InFlight; ++i) {
                        co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    }
                    EXPECT_EQ(stream.outbound_hook_.state_, Http2HookState::InFlight);

                    co_await fiber::async::sleep(std::chrono::milliseconds(40));
                    EXPECT_EQ(probe.resumed, 0U);

                    transport.release_writes();
                    for (int i = 0; i < 100 && !handle.done(); ++i) {
                        co_await fiber::async::sleep(std::chrono::milliseconds(1));
                    }
                    EXPECT_TRUE(handle.done());
                    if (handle.done()) {
                        auto result = handle.promise().result();
                        EXPECT_TRUE(result.has_value());
                        if (result) {
                            EXPECT_EQ(*result, 5U);
                        }
                    }
                });
    });
}

TEST(Http2ConnectionTest, DataExceedingStreamRecvWindowReplenishesConnWindowAndDiscardsChunks) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::http::Http2Connection::Options options;
        options.role = fiber::http::Http2Connection::ConnectionRole::Server;
        options.initial_connection_recv_window = 65535;
        options.connection_recv_window_low_watermark = 65500;
        options.initial_stream_recv_window = 50;
        options.stream_recv_window_low_watermark = 16;

        // Open stream 1 with HEADERS (:method POST, :scheme http, :path /, :authority x),
        // then send a 100-byte DATA frame split across two TCP reads (exceeds stream
        // recv window of 50 and drops connection recv window from 65535 to 65435 <= 65500),
        // followed by a PING to prove the connection stays healthy.
        const std::string headers_payload("\x83\x86\x84\x01\x01x", 6);
        const std::string data_frame = make_frame(100, 0x0, 0x1, 1, std::string(100, 'd'));
        const std::string ping_frame = make_frame(8, 0x6, 0x0, 0, std::string("12345678", 8));

        std::string chunk1 = std::string(kClientConnectionPreface) +
                             make_frame(headers_payload.size(), 0x1, 0x4, 1, headers_payload) +
                             data_frame.substr(0, 9 + 40);
        std::string chunk2 = data_frame.substr(9 + 40) + ping_frame;

        fiber::event::EventLoopGroup group(1);
        std::promise<std::pair<fiber::common::IoResult<void>, std::string>> done;
        auto future = done.get_future();

        group.start();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            auto transport = std::make_unique<FakeHttpTransport>(std::vector<std::string>{chunk1, chunk2});
            auto *raw_transport = transport.get();
            SendingHttp2Connection connection(std::move(transport), raw_transport, options);
            auto res = co_await connection.close_gate().join();
            done.set_value({res, raw_transport->written()});
            fiber::event::EventLoop::current().stop();
        });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        auto [run_res, written] = future.get();
        group.join();
        ASSERT_TRUE(run_res.has_value());

        constexpr std::uint8_t kPingType = 0x6;
        constexpr std::uint8_t kWindowUpdateType = 0x8;
        const auto frames = parse_frames(written);
        bool saw_rst_flow_control = false;
        bool saw_conn_window_update = false;
        bool saw_ping_ack = false;
        for (const auto &frame: frames) {
            if (frame.type == kRstStreamFrameType && frame.stream_id == 1 && frame.payload.size() == 4) {
                const std::uint32_t code = (static_cast<std::uint32_t>(frame.payload[0]) << 24U) |
                                           (static_cast<std::uint32_t>(frame.payload[1]) << 16U) |
                                           (static_cast<std::uint32_t>(frame.payload[2]) << 8U) |
                                           static_cast<std::uint32_t>(frame.payload[3]);
                if (code == static_cast<std::uint32_t>(fiber::http::Http2ErrorCode::FlowControlError)) {
                    saw_rst_flow_control = true;
                }
            }
            if (frame.type == kWindowUpdateType && frame.stream_id == 0 && frame.payload.size() == 4) {
                const std::uint32_t inc = (static_cast<std::uint32_t>(frame.payload[0] & 0x7fU) << 24U) |
                                          (static_cast<std::uint32_t>(frame.payload[1]) << 16U) |
                                          (static_cast<std::uint32_t>(frame.payload[2]) << 8U) |
                                          static_cast<std::uint32_t>(frame.payload[3]);
                if (inc == 100U) {
                    saw_conn_window_update = true;
                }
            }
            if (frame.type == kPingType && (frame.flags & 0x1U) != 0 && frame.payload.size() == 8 &&
                std::memcmp(frame.payload.data(), "12345678", 8) == 0) {
                saw_ping_ack = true;
            }
        }
        EXPECT_TRUE(saw_rst_flow_control) << describe_frames(frames);
        EXPECT_TRUE(saw_conn_window_update) << describe_frames(frames);
        EXPECT_TRUE(saw_ping_ack) << describe_frames(frames);
    });
}

TEST(Http2ConnectionTest, DrainingToClosingCallbackSynchronousShutdownIsSafe) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        struct CallbackState {
            fiber::http::Http2Connection *conn = nullptr;
            fiber::http::Http2CloseGate *close_gate = nullptr;
            bool saw_closing = false;
            bool saw_closed = false;
        };

        CallbackState cb_state;
        const fiber::http::Http2Connection::Ops ops{
                .create_peer_stream = nullptr,
                .on_state_change =
                        [](void *ctx, fiber::http::Http2Connection &connection) noexcept {
                            auto *state = static_cast<CallbackState *>(ctx);
                            if (connection.state() == fiber::http::Http2Connection::State::Closing) {
                                state->saw_closing = true;
                                connection.shutdown(fiber::common::IoErr::Canceled);
                            } else if (connection.state() == fiber::http::Http2Connection::State::Closed) {
                                state->saw_closed = true;
                                state->close_gate->on_connection_closed();
                            }
                        },
                .on_capacity_change = nullptr,
        };

        fiber::event::EventLoopGroup group(1);
        std::promise<fiber::http::Http2Connection::CloseResult> done;
        auto future = done.get_future();

        group.start();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            fiber::http::Http2Connection::Options options;
            options.role = fiber::http::Http2Connection::ConnectionRole::Client;
            fiber::http::Http2Connection connection(options, &cb_state, ops);
            fiber::http::Http2CloseGate close_gate(fiber::event::EventLoop::current(), connection);
            cb_state.conn = &connection;
            cb_state.close_gate = &close_gate;

            auto transport =
                    std::make_unique<FakeHttpTransport>(std::vector<std::string>{}, std::vector<size_t>{}, false, true);
            EXPECT_EQ(connection.start(std::move(transport)), fiber::common::IoErr::None);
            connection.state_ = fiber::http::Http2Connection::State::Running;
            connection.graceful_shutdown();

            auto result = co_await close_gate.join();
            done.set_value(result);
            fiber::event::EventLoop::current().stop();
        });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        auto result = future.get();
        group.join();
        EXPECT_TRUE(cb_state.saw_closing);
        EXPECT_TRUE(cb_state.saw_closed);
        EXPECT_TRUE(result.has_value());
    });
}
