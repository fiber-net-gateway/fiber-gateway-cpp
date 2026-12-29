#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <future>
#include <limits>
#include <memory>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

#include <fiber/async/Sleep.h>
#include <fiber/async/Spawn.h>
#include <fiber/async/Task.h>
#include <fiber/common/IoError.h>
#include <fiber/common/mem/IoBuf.h>
#include <fiber/common/mem/IoBufChain.h>
#include <fiber/event/EventLoopGroup.h>
#include <fiber/http/Http1Connection.h>
#include <fiber/http/HttpExchange.h>
#include <fiber/http/HttpTransport.h>
#include "HttpTransportStub.h"

namespace {

using namespace std::chrono_literals;

enum class TransportEvent {
    WaitReadable,
    Read,
    Handler,
    Write,
    Shutdown,
    Close,
};

struct TransportMetrics {
    std::vector<TransportEvent> events;
    std::vector<std::chrono::milliseconds> wait_timeouts;
    std::vector<std::chrono::milliseconds> read_timeouts;
    std::size_t handler_calls = 0;
    std::size_t write_calls = 0;
    std::size_t body_remaining = 0;
    std::vector<std::size_t> partial_write_results;
    std::string written;
    bool body_complete = false;
    bool responses_ok = true;
};

class RecordingHttp1Transport final : public fiber::test::HttpTransportStub {
public:
    RecordingHttp1Transport(fiber::event::EventLoop &loop, TransportMetrics &metrics, std::string input,
                            std::size_t write_limit = std::numeric_limits<std::size_t>::max()) :
        loop_(loop), metrics_(metrics), input_(std::move(input)), write_limit_(write_limit) {}

    fiber::async::Task<fiber::common::IoResult<void>> shutdown(std::chrono::milliseconds /*timeout*/) override {
        metrics_.events.push_back(TransportEvent::Shutdown);
        co_return fiber::common::IoResult<void>{};
    }

    fiber::async::Task<fiber::common::IoResult<void>> wait_readable(std::chrono::milliseconds timeout) override {
        metrics_.events.push_back(TransportEvent::WaitReadable);
        metrics_.wait_timeouts.push_back(timeout);
        co_return fiber::common::IoResult<void>{};
    }

    fiber::async::Task<fiber::common::IoResult<std::size_t>> readv(std::size_t size, fiber::mem::IoBufChain &out,
                                                                   std::chrono::milliseconds timeout) override {
        metrics_.events.push_back(TransportEvent::Read);
        metrics_.read_timeouts.push_back(timeout);
        if (input_offset_ >= input_.size()) {
            co_return static_cast<std::size_t>(0);
        }
        // The first read may be limited to model bytes trickling in after a
        // readiness wake-up; the remainder is delivered by the next read.
        const std::size_t remaining = input_.size() - input_offset_;
        const std::size_t take = std::min({remaining, size, input_offset_ == 0 ? first_read_limit_ : remaining});
        fiber::mem::IoBuf node = fiber::mem::IoBuf::allocate(take);
        if (!node) {
            co_return std::unexpected(fiber::common::IoErr::NoMem);
        }
        std::memcpy(node.writable_data(), input_.data() + input_offset_, take);
        node.commit(take);
        if (!out.append(std::move(node))) {
            co_return std::unexpected(fiber::common::IoErr::NoMem);
        }
        input_offset_ += take;
        co_return take;
    }

    fiber::async::Task<fiber::common::IoResult<std::size_t>> writev(fiber::mem::IoBufChain &buf,
                                                                    std::chrono::milliseconds /*unused*/) override {
        if (writev_error_ != fiber::common::IoErr::None) {
            if (writev_successes_before_error_ == 0) {
                record_write();
                co_return std::unexpected(writev_error_);
            }
            --writev_successes_before_error_;
        }
        const std::size_t len = std::min(buf.readable_bytes(), write_limit_);
        std::array<iovec, 16> iov{};
        const int count = buf.fill_write_iov(iov.data(), static_cast<int>(iov.size()));
        std::size_t remaining = len;
        for (int i = 0; i < count && remaining != 0; ++i) {
            const std::size_t take = std::min(remaining, iov[static_cast<std::size_t>(i)].iov_len);
            metrics_.written.append(static_cast<const char *>(iov[static_cast<std::size_t>(i)].iov_base), take);
            remaining -= take;
        }
        buf.consume_and_compact(len);
        record_write();
        co_return len;
    }

    void close() override {
        if (closed_) {
            return;
        }
        closed_ = true;
        metrics_.events.push_back(TransportEvent::Close);
    }

    [[nodiscard]] bool valid() const noexcept override { return !closed_; }
    [[nodiscard]] int fd() const noexcept override { return -1; }
    [[nodiscard]] std::string_view negotiated_alpn() const noexcept override { return {}; }
    [[nodiscard]] const fiber::net::SocketAddress &remote_addr() const noexcept override { return remote_addr_; }
    [[nodiscard]] fiber::event::EventLoop &loop() const noexcept override { return loop_; }

    void simulate_terminal(fiber::common::IoErr err = fiber::common::IoErr::ConnReset) noexcept {
        notify_terminal(err);
    }
    [[nodiscard]] bool response_wait_registered() const noexcept { return terminal_callback_registered(); }
    void fail_writev_after(std::size_t successful_writes, fiber::common::IoErr error) noexcept {
        writev_successes_before_error_ = successful_writes;
        writev_error_ = error;
    }
    void limit_first_read(std::size_t bytes) noexcept { first_read_limit_ = bytes; }

private:
    void record_write() {
        metrics_.events.push_back(TransportEvent::Write);
        ++metrics_.write_calls;
    }

    fiber::event::EventLoop &loop_;
    TransportMetrics &metrics_;
    std::string input_;
    fiber::net::SocketAddress remote_addr_{};
    std::size_t write_limit_ = std::numeric_limits<std::size_t>::max();
    std::size_t writev_successes_before_error_ = 0;
    fiber::common::IoErr writev_error_ = fiber::common::IoErr::None;
    std::size_t input_offset_ = 0;
    std::size_t first_read_limit_ = std::numeric_limits<std::size_t>::max();
    bool closed_ = false;
};

fiber::async::DetachedTask run_pipelined_http1_connection(fiber::event::EventLoop *loop, TransportMetrics *metrics,
                                                          std::promise<void> *done) {
    std::string requests = "GET /one HTTP/1.1\r\nHost: example.test\r\n\r\n"
                           "GET /two HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n";
    auto transport = std::make_unique<RecordingHttp1Transport>(*loop, *metrics, std::move(requests));
    // Deliver the first request line byte by itself so the header budget
    // observably starts once bytes exist.
    transport->limit_first_read(1);

    fiber::http::Http1ServerOptions options;
    options.keep_alive_timeout = 2s;
    options.header_timeout = 1s;

    fiber::http::HttpHandler handler = [metrics](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
        metrics->events.push_back(TransportEvent::Handler);
        ++metrics->handler_calls;
        auto result = co_await exchange.send_header({
                .kind = fiber::http::OutgoingHeaderKind::Final,
                .status_code = 204,
                .body = fiber::http::ResponseBodySpec::None(),
                .end_stream = true,
        });
        metrics->responses_ok = metrics->responses_ok && result.has_value();
        co_return;
    };

    fiber::http::Http1Connection connection(std::move(transport), handler, options);
    co_await connection.run();
    done->set_value();
    co_return;
}

TEST(Http1ConnectionTest, FirstByteWaitsOnKeepAliveBudgetThenHeaderTimeoutAndSkipsWaitForPipelinedRequest) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    TransportMetrics metrics;
    std::promise<void> done_promise;
    auto done_future = done_promise.get_future();
    fiber::async::spawn(group.at(0),
                        [&]() { return run_pipelined_http1_connection(&group.at(0), &metrics, &done_promise); });

    ASSERT_EQ(done_future.wait_for(2s), std::future_status::ready);
    group.stop();
    group.join();

    ASSERT_EQ(metrics.wait_timeouts.size(), 1U);
    EXPECT_EQ(metrics.wait_timeouts.front(), 2s);
    // A readiness wake-up can be stale under edge-triggered I/O, so the read
    // for the first byte keeps the remaining keep-alive budget; once a byte
    // has arrived the header timeout applies.
    ASSERT_EQ(metrics.read_timeouts.size(), 2U);
    EXPECT_GT(metrics.read_timeouts[0], 1s);
    EXPECT_LE(metrics.read_timeouts[0], 2s);
    EXPECT_EQ(metrics.read_timeouts[1], 1s);
    EXPECT_EQ(metrics.handler_calls, 2U);
    EXPECT_EQ(metrics.write_calls, 2U);
    EXPECT_TRUE(metrics.responses_ok);

    auto wait_pos = std::find(metrics.events.begin(), metrics.events.end(), TransportEvent::WaitReadable);
    auto read_pos = std::find(metrics.events.begin(), metrics.events.end(), TransportEvent::Read);
    ASSERT_NE(wait_pos, metrics.events.end());
    ASSERT_NE(read_pos, metrics.events.end());
    EXPECT_LT(wait_pos, read_pos);
}

TEST(Http1ConnectionTest, ResponseChannelWaitUsesTransportTerminalCallback) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    auto wait_result = std::make_shared<fiber::common::IoResult<void>>(std::unexpected(fiber::common::IoErr::Invalid));
    auto initial_closed = std::make_shared<bool>(true);
    auto final_closed = std::make_shared<bool>(false);
    std::promise<void> done_promise;
    auto done_future = done_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        TransportMetrics metrics;
        auto transport = std::make_unique<RecordingHttp1Transport>(
                group.at(0), metrics, "GET /wait HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n");
        RecordingHttp1Transport *transport_ptr = transport.get();

        fiber::http::HttpHandler handler = [wait_result, initial_closed, final_closed](
                                                   fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            *initial_closed = exchange.response_channel_closed();
            *wait_result = co_await exchange.wait_response_channel_closed();
            *final_closed = exchange.response_channel_closed();
            co_return;
        };

        fiber::http::Http1Connection connection(std::move(transport), handler, {});
        fiber::async::spawn([transport_ptr]() -> fiber::async::DetachedTask {
            while (!transport_ptr->response_wait_registered()) {
                co_await fiber::async::sleep(1ms);
            }
            transport_ptr->simulate_terminal();
        });
        co_await connection.run();
        done_promise.set_value();
        co_return;
    });

    ASSERT_EQ(done_future.wait_for(2s), std::future_status::ready);
    group.stop();
    group.join();

    EXPECT_FALSE(*initial_closed);
    EXPECT_TRUE(wait_result->has_value());
    EXPECT_TRUE(*final_closed);
}

TEST(Http1ConnectionTest, ChunkedWriteReturnsAfterPayloadProgressAndPreservesCallerTail) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    TransportMetrics metrics;
    std::promise<void> done_promise;
    auto done_future = done_promise.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        auto transport = std::make_unique<RecordingHttp1Transport>(
                group.at(0), metrics, "GET /partial HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n", 2);

        fiber::http::HttpHandler handler = [&metrics](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            auto header = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .body = fiber::http::HttpBodySpec::Stream(),
                    .end_stream = false,
            });
            if (!header) {
                metrics.responses_ok = false;
                co_return;
            }

            fiber::mem::IoBufChain chunk;
            fiber::mem::IoBuf body = fiber::mem::IoBuf::allocate(5);
            if (!body) {
                metrics.responses_ok = false;
                co_return;
            }
            std::memcpy(body.writable_data(), "hello", 5);
            body.commit(5);
            if (!chunk.append(std::move(body))) {
                metrics.responses_ok = false;
                co_return;
            }
            chunk.mark_complete();

            while (chunk.readable_bytes() != 0 || chunk.complete()) {
                auto written = co_await exchange.write(chunk);
                if (!written) {
                    metrics.responses_ok = false;
                    co_return;
                }
                metrics.partial_write_results.push_back(*written);
            }
            metrics.body_remaining = chunk.readable_bytes();
            metrics.body_complete = chunk.complete();
            co_return;
        };

        fiber::http::Http1Connection connection(std::move(transport), handler, {});
        co_await connection.run();
        done_promise.set_value();
        co_return;
    });

    ASSERT_EQ(done_future.wait_for(2s), std::future_status::ready);
    group.stop();
    group.join();

    EXPECT_TRUE(metrics.responses_ok);
    EXPECT_EQ(metrics.partial_write_results, (std::vector<std::size_t>{1, 2, 2}));
    EXPECT_EQ(metrics.body_remaining, 0U);
    EXPECT_FALSE(metrics.body_complete);
    EXPECT_TRUE(metrics.written.ends_with("5\r\nhello\r\n0\r\n\r\n"));
}

TransportMetrics run_chunked_response_trailer(bool finish_body, bool use_chain) {
    fiber::event::EventLoopGroup group(1);
    group.start();
    TransportMetrics metrics;
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        auto transport = std::make_unique<RecordingHttp1Transport>(
                group.at(0), metrics, "GET /trailers HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n", 2);
        fiber::http::HttpHandler handler = [&](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            auto header = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .body = fiber::http::HttpBodySpec::Stream(),
            });
            if (!header) {
                metrics.responses_ok = false;
                co_return;
            }

            fiber::mem::IoBufChain chunk;
            if (use_chain) {
                auto body = fiber::mem::IoBuf::allocate(5);
                if (!body) {
                    metrics.responses_ok = false;
                    co_return;
                }
                std::memcpy(body.writable_data(), "hello", 5);
                body.commit(5);
                if (!chunk.append(std::move(body))) {
                    metrics.responses_ok = false;
                    co_return;
                }
            }
            const auto *bytes = reinterpret_cast<const std::uint8_t *>("hello");
            std::size_t sent = 0;
            do {
                auto written = use_chain ? co_await exchange.write(chunk)
                                         : co_await exchange.write(bytes + sent, 5 - sent, false);
                if (!written || *written == 0) {
                    metrics.responses_ok = false;
                    co_return;
                }
                sent += *written;
                metrics.partial_write_results.push_back(*written);
            } while (finish_body && sent != 5);
            metrics.body_remaining = 5 - sent;
            if (use_chain) {
                EXPECT_LT(metrics.partial_write_results.front(), 5U);
            }

            fiber::http::HttpHeaders trailers(exchange.pool());
            trailers.set("digest", "xyz");
            auto trailer = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Trailer,
                    .headers = &trailers,
                    .end_stream = true,
            });
            metrics.responses_ok = trailer.has_value() && exchange.response_stats().completed;
        };
        fiber::http::Http1Connection connection(std::move(transport), handler, {});
        co_await connection.run();
        done.set_value();
    });
    EXPECT_EQ(future.wait_for(2s), std::future_status::ready);
    group.stop();
    group.join();
    return metrics;
}

// Runs handler for each pipelined request in requests, and returns what went on the wire.
TransportMetrics run_http1_handler(std::string requests, fiber::http::HttpHandler handler) {
    fiber::event::EventLoopGroup group(1);
    group.start();
    TransportMetrics metrics;
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        auto transport = std::make_unique<RecordingHttp1Transport>(group.at(0), metrics, std::move(requests));
        fiber::http::Http1Connection connection(std::move(transport), handler, {});
        co_await connection.run();
        done.set_value();
    });
    EXPECT_EQ(future.wait_for(2s), std::future_status::ready);
    group.stop();
    group.join();
    return metrics;
}

fiber::mem::IoBufChain chain_of(std::string_view text, bool complete) {
    fiber::mem::IoBufChain chain;
    auto buf = fiber::mem::IoBuf::allocate(text.size());
    EXPECT_TRUE(static_cast<bool>(buf));
    std::memcpy(buf.writable_data(), text.data(), text.size());
    buf.commit(text.size());
    EXPECT_TRUE(chain.append(std::move(buf)));
    if (complete) {
        chain.mark_complete();
    }
    return chain;
}

// Sends a 15-byte body each way a handler can, then a trailer, as it would for GET.
fiber::async::Task<void> send_body_every_way(fiber::http::HttpExchange &exchange, int status,
                                             fiber::http::HttpBodySpec body) {
    auto header = co_await exchange.send_header({
            .kind = fiber::http::OutgoingHeaderKind::Final,
            .status_code = status,
            .body = body,
    });
    EXPECT_TRUE(header.has_value());
    EXPECT_TRUE(exchange.response_stats().completed);

    const auto *bytes = reinterpret_cast<const std::uint8_t *>("hello");
    auto written = co_await exchange.write(bytes, 5, false);
    EXPECT_EQ(written.value_or(0), 5U);

    fiber::mem::IoBufChain partial = chain_of("hello", true);
    written = co_await exchange.write(partial);
    EXPECT_EQ(written.value_or(0), 5U);
    EXPECT_EQ(partial.readable_bytes(), 0U);
    EXPECT_FALSE(partial.complete());

    written = co_await exchange.write_all(bytes, 5, false);
    EXPECT_EQ(written.value_or(0), 5U);

    written = co_await exchange.write_all(chain_of("hello", true));
    EXPECT_EQ(written.value_or(0), 5U);

    fiber::http::HttpHeaders trailers(exchange.pool());
    trailers.set("digest", "xyz");
    auto trailer = co_await exchange.send_header({
            .kind = fiber::http::OutgoingHeaderKind::Trailer,
            .headers = &trailers,
            .end_stream = true,
    });
    EXPECT_TRUE(trailer.has_value());
    EXPECT_EQ(exchange.response_stats().status_code, status);
    EXPECT_EQ(exchange.response_stats().body_bytes_sent, 0U);
}

TEST(Http1ConnectionTest, HeadResponseKeepsItsLengthAndDropsTheBody) {
    const TransportMetrics metrics = run_http1_handler(
            "HEAD /a HTTP/1.1\r\nHost: t\r\n\r\nGET /b HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
            [](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
                if (exchange.method() == fiber::http::HttpMethod::Head) {
                    co_await send_body_every_way(exchange, 200, fiber::http::HttpBodySpec::ContentLength(20));
                    co_return;
                }
                auto header = co_await exchange.send_header({
                        .kind = fiber::http::OutgoingHeaderKind::Final,
                        .status_code = 200,
                        .body = fiber::http::HttpBodySpec::ContentLength(2),
                });
                EXPECT_TRUE(header.has_value());
                auto written = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>("ok"), 2, true);
                EXPECT_TRUE(written.has_value());
                EXPECT_EQ(exchange.response_stats().body_bytes_sent, 2U);
            });

    EXPECT_NE(metrics.written.find("HTTP/1.1 200 OK\r\nContent-Length: 20\r\n"), std::string::npos) << metrics.written;
    EXPECT_EQ(metrics.written.find("hello"), std::string::npos) << metrics.written;
    EXPECT_EQ(metrics.written.find("digest"), std::string::npos) << metrics.written;
    // The next response starts right after the header block, as a client that reads no body expects.
    const std::size_t first_end = metrics.written.find("\r\n\r\n");
    ASSERT_NE(first_end, std::string::npos);
    EXPECT_EQ(metrics.written.find("HTTP/1.1 200 OK\r\n", first_end), first_end + 4) << metrics.written;
    EXPECT_TRUE(metrics.written.ends_with("\r\n\r\nok")) << metrics.written;
}

TEST(Http1ConnectionTest, HeadResponseOfUnknownLengthHasNoFraming) {
    for (const fiber::http::HttpBodySpec body:
         {fiber::http::HttpBodySpec::Stream(), fiber::http::HttpBodySpec::Auto()}) {
        const TransportMetrics metrics =
                run_http1_handler("HEAD /a HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
                                  [body](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
                                      co_await send_body_every_way(exchange, 200, body);
                                  });
        EXPECT_NE(metrics.written.find("HTTP/1.1 200 OK\r\n"), std::string::npos) << metrics.written;
        EXPECT_EQ(metrics.written.find("Content-Length"), std::string::npos) << metrics.written;
        EXPECT_EQ(metrics.written.find("Transfer-Encoding"), std::string::npos) << metrics.written;
        EXPECT_TRUE(metrics.written.ends_with("\r\n\r\n")) << metrics.written;
    }
}

TEST(Http1ConnectionTest, NoContentStatusDropsBodyAndLength) {
    for (const int status: {204, 304}) {
        for (const fiber::http::HttpBodySpec body:
             {fiber::http::HttpBodySpec::ContentLength(20), fiber::http::HttpBodySpec::Stream()}) {
            const TransportMetrics metrics =
                    run_http1_handler("GET /a HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
                                      [=](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
                                          co_await send_body_every_way(exchange, status, body);
                                      });
            EXPECT_NE(metrics.written.find("HTTP/1.1 " + std::to_string(status)), std::string::npos) << metrics.written;
            EXPECT_EQ(metrics.written.find("Content-Length"), std::string::npos) << metrics.written;
            EXPECT_EQ(metrics.written.find("Transfer-Encoding"), std::string::npos) << metrics.written;
            EXPECT_EQ(metrics.written.find("hello"), std::string::npos) << metrics.written;
        }
    }
}

TEST(Http1ConnectionTest, ResponseHasBodyFollowsMethodAndStatus) {
    std::vector<std::string> seen;
    (void) run_http1_handler(
            "GET /a HTTP/1.1\r\nHost: t\r\n\r\nHEAD /b HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
            [&seen](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
                std::string row;
                for (const int status: {100, 199, 200, 204, 205, 304, 404, 500}) {
                    row.push_back(exchange.response_has_body(status) ? '1' : '0');
                }
                seen.push_back(row);
                co_await exchange.send_header({
                        .kind = fiber::http::OutgoingHeaderKind::Final,
                        .status_code = 204,
                        .body = fiber::http::HttpBodySpec::None(),
                        .end_stream = true,
                });
            });
    ASSERT_EQ(seen.size(), 2U);
    EXPECT_EQ(seen[0], "00101011");
    EXPECT_EQ(seen[1], "00000000");
}

TEST(Http1ConnectionTest, ResponseWithContentMustBeAbleToSendIt) {
    for (const fiber::http::HttpBodySpec body:
         {fiber::http::HttpBodySpec::None(), fiber::http::HttpBodySpec::ContentLength(5)}) {
        bool refused = false;
        (void) run_http1_handler("GET /a HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
                                 [&refused, body](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
                                     auto header = co_await exchange.send_header({
                                             .kind = fiber::http::OutgoingHeaderKind::Final,
                                             .status_code = 200,
                                             .body = body,
                                             .end_stream = true,
                                     });
                                     refused = !header.has_value();
                                 });
        EXPECT_TRUE(refused);
    }
}

#if GTEST_HAS_DEATH_TEST
TEST(Http1ConnectionDeathTest, TrailerDuringPartialChainChunkAsserts) {
    EXPECT_DEATH((void) run_chunked_response_trailer(false, true), "!chunk_write_active_");
}
#endif

TEST(Http1ConnectionTest, TrailerAfterCompletingPartialChunkPreservesWireFormat) {
    const auto metrics = run_chunked_response_trailer(true, true);
    EXPECT_TRUE(metrics.responses_ok);
    EXPECT_EQ(metrics.body_remaining, 0U);
    EXPECT_TRUE(metrics.written.ends_with("5\r\nhello\r\n0\r\ndigest: xyz\r\n\r\n"));
}

TEST(Http1ConnectionTest, TrailerAfterByteWritePreservesWireFormat) {
    const auto metrics = run_chunked_response_trailer(false, false);
    EXPECT_TRUE(metrics.responses_ok);
    EXPECT_EQ(metrics.body_remaining, 0U);
    EXPECT_TRUE(metrics.written.ends_with("5\r\nhello\r\n0\r\ndigest: xyz\r\n\r\n"));
}

TEST(Http1ConnectionTest, ChunkedWriteTimeoutAbortsResponseAndRejectsRetry) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    TransportMetrics metrics;
    auto first_result =
            std::make_shared<fiber::common::IoResult<std::size_t>>(std::unexpected(fiber::common::IoErr::Invalid));
    auto retry_result =
            std::make_shared<fiber::common::IoResult<std::size_t>>(std::unexpected(fiber::common::IoErr::Invalid));
    fiber::common::IoResult<void> trailer_result = std::unexpected(fiber::common::IoErr::Invalid);
    std::size_t writes_after_header = 0;
    std::size_t writes_after_timeout = 0;
    std::size_t writes_after_retry = 0;
    std::size_t writes_after_trailer = 0;
    fiber::common::IoErr terminal_error = fiber::common::IoErr::None;
    std::promise<void> done_promise;
    auto done_future = done_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        auto transport = std::make_unique<RecordingHttp1Transport>(
                group.at(0), metrics, "GET /timeout HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n", 1);
        RecordingHttp1Transport *transport_ptr = transport.get();

        fiber::http::HttpHandler handler = [&](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            auto header = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .body = fiber::http::HttpBodySpec::Stream(),
                    .end_stream = false,
            });
            if (!header) {
                co_return;
            }
            writes_after_header = metrics.write_calls;
            transport_ptr->fail_writev_after(1, fiber::common::IoErr::TimedOut);

            fiber::mem::IoBufChain chunk;
            fiber::mem::IoBuf body = fiber::mem::IoBuf::allocate(5);
            if (!body) {
                co_return;
            }
            std::memcpy(body.writable_data(), "hello", 5);
            body.commit(5);
            if (!chunk.append(std::move(body))) {
                co_return;
            }
            chunk.mark_complete();

            *first_result = co_await exchange.write(chunk, 1ms);
            writes_after_timeout = metrics.write_calls;
            *retry_result = co_await exchange.write(chunk, 1ms);
            writes_after_retry = metrics.write_calls;
            trailer_result = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Trailer,
                    .end_stream = true,
            });
            writes_after_trailer = metrics.write_calls;
            terminal_error = exchange.response_stats().terminal_error;
            co_return;
        };

        fiber::http::Http1Connection connection(std::move(transport), handler, {});
        co_await connection.run();
        done_promise.set_value();
        co_return;
    });

    ASSERT_EQ(done_future.wait_for(2s), std::future_status::ready);
    group.stop();
    group.join();

    ASSERT_FALSE(first_result->has_value());
    EXPECT_EQ(first_result->error(), fiber::common::IoErr::TimedOut);
    ASSERT_FALSE(retry_result->has_value());
    EXPECT_EQ(retry_result->error(), fiber::common::IoErr::TimedOut);
    ASSERT_FALSE(trailer_result.has_value());
    EXPECT_EQ(trailer_result.error(), fiber::common::IoErr::TimedOut);
    EXPECT_EQ(writes_after_timeout, writes_after_header + 2);
    EXPECT_EQ(writes_after_retry, writes_after_timeout);
    EXPECT_EQ(writes_after_trailer, writes_after_timeout);
    EXPECT_EQ(terminal_error, fiber::common::IoErr::TimedOut);
    EXPECT_EQ(std::count(metrics.events.begin(), metrics.events.end(), TransportEvent::Close), 1);
}

// ---------------------------------------------------------------------------
// Header parse-buffer growth reproducers. Both shrink header_init_size so the
// grow boundary sits at 256 bytes and can be hit exactly; the default 8 KiB
// arena needs an equally large request head.

struct HeaderGrowObservations {
    TransportMetrics metrics;
    std::size_t handler_calls = 0;
    std::string method;
    std::string version;
    std::string path;
    std::string query;
    std::string unparsed_uri;
    std::string host;
    std::string early;
    std::string big;
    std::string tail;
};

// Byte layout of the request below (total 512):
//   request line 24 | Host line 19 | X-Early line 21 | X-Big line 434 | X-Tail line 12 | final CRLF 2
// The first read fills the 256-byte arena with the X-Big line still in flight,
// so the header loop grows the arena mid-line and frees the old storage that
// the method/version/uri and Host/X-Early views were taken from. The 256
// remaining bytes arrive as one 256-byte read node — the same IoBuf allocation
// size as the freed arena, so the recycled storage is overwritten even without
// a sanitizer. X-Big (the in-flight line, restaged by replace_buf_ptr) and
// X-Tail (parsed after the grow) stay valid and act as controls.
TEST(Http1ConnectionTest, HeaderGrowKeepsEarlierHeaderViewsAlive) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    HeaderGrowObservations obs;
    std::promise<void> done_promise;
    auto done_future = done_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        std::string requests = "GET /path?x=1 HTTP/1.1\r\n"
                               "Host: example.test\r\n"
                               "X-Early: abcdefghij\r\n"
                               "X-Big: " +
                               std::string(425, 'Z') +
                               "\r\n"
                               "X-Tail: ok\r\n"
                               "\r\n";
        auto transport = std::make_unique<RecordingHttp1Transport>(group.at(0), obs.metrics, std::move(requests));

        fiber::http::Http1ServerOptions options;
        options.header_init_size = 256;

        fiber::http::HttpHandler handler = [&obs](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            ++obs.handler_calls;
            obs.method = std::string(exchange.method_view());
            obs.version = std::string(exchange.version_view());
            obs.path = std::string(exchange.uri().path);
            obs.query = std::string(exchange.uri().query);
            obs.unparsed_uri = std::string(exchange.uri().unparsed_uri);
            obs.host = std::string(exchange.header("host"));
            obs.early = std::string(exchange.header("x-early"));
            obs.big = std::string(exchange.header("x-big"));
            obs.tail = std::string(exchange.header("x-tail"));
            auto result = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 204,
                    .body = fiber::http::ResponseBodySpec::None(),
                    .end_stream = true,
            });
            if (!result) {
                obs.metrics.responses_ok = false;
            }
            co_return;
        };

        fiber::http::Http1Connection connection(std::move(transport), handler, options);
        co_await connection.run();
        done_promise.set_value();
        co_return;
    });

    ASSERT_EQ(done_future.wait_for(2s), std::future_status::ready);
    group.stop();
    group.join();

    ASSERT_EQ(obs.handler_calls, 1U);
    EXPECT_EQ(obs.method, "GET");
    EXPECT_EQ(obs.version, "HTTP/1.1");
    EXPECT_EQ(obs.path, "/path");
    EXPECT_EQ(obs.query, "x=1");
    EXPECT_EQ(obs.unparsed_uri, "/path?x=1");
    EXPECT_EQ(obs.host, "example.test");
    EXPECT_EQ(obs.early, "abcdefghij");
    EXPECT_EQ(obs.big, std::string(425, 'Z'));
    EXPECT_EQ(obs.tail, "ok");
    EXPECT_TRUE(obs.metrics.responses_ok);
}

// Byte layout (total 655): request line 21 | Host line 9 | X-Huge line 610 | X-After line 13 | final CRLF 2.
// With 256-byte arenas the X-Huge line spans two full storages: the first grow
// pins the storage carrying the request-line and Host views, the second grow
// passes through a storage with no completed line (no views — freed unpinned),
// and the line completes in the third storage whose views the HeaderDone pin
// must keep alive.
TEST(Http1ConnectionTest, HeaderLineSpanningMultipleGrowsKeepsViewsAlive) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    HeaderGrowObservations obs;
    std::promise<void> done_promise;
    auto done_future = done_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        std::string requests = "GET /multi HTTP/1.1\r\n"
                               "Host: h\r\n"
                               "X-Huge: " +
                               std::string(600, 'M') +
                               "\r\n"
                               "X-After: ok\r\n"
                               "\r\n";
        auto transport = std::make_unique<RecordingHttp1Transport>(group.at(0), obs.metrics, std::move(requests));

        fiber::http::Http1ServerOptions options;
        options.header_init_size = 256;
        options.header_large_size = 768;

        fiber::http::HttpHandler handler = [&obs](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            ++obs.handler_calls;
            obs.method = std::string(exchange.method_view());
            obs.version = std::string(exchange.version_view());
            obs.path = std::string(exchange.uri().path);
            obs.host = std::string(exchange.header("host"));
            obs.big = std::string(exchange.header("x-huge"));
            obs.tail = std::string(exchange.header("x-after"));
            auto result = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 204,
                    .body = fiber::http::ResponseBodySpec::None(),
                    .end_stream = true,
            });
            if (!result) {
                obs.metrics.responses_ok = false;
            }
            co_return;
        };

        fiber::http::Http1Connection connection(std::move(transport), handler, options);
        co_await connection.run();
        done_promise.set_value();
        co_return;
    });

    ASSERT_EQ(done_future.wait_for(2s), std::future_status::ready);
    group.stop();
    group.join();

    ASSERT_EQ(obs.handler_calls, 1U);
    EXPECT_EQ(obs.method, "GET");
    EXPECT_EQ(obs.version, "HTTP/1.1");
    EXPECT_EQ(obs.path, "/multi");
    EXPECT_EQ(obs.host, "h");
    EXPECT_EQ(obs.big, std::string(600, 'M'));
    EXPECT_EQ(obs.tail, "ok");
    EXPECT_TRUE(obs.metrics.responses_ok);
}

// Byte layout (total 270): request line 17 | Host line 9 | X-F line 230 | X-Tail line 12 | final CRLF 2.
// The first read ends exactly at the CRLF of the X-F line, so the arena is
// full with no line in flight; the next grow reaches
// HeaderLineParser::replace_buf_ptr, whose FIBER_ASSERT(started_) aborts the
// process. The request runs in a forked child so the abort fails this test
// instead of killing the whole binary; the expectation is a completed 204.
int run_exact_boundary_request_child() {
    fiber::event::EventLoopGroup group(1);
    group.start();

    HeaderGrowObservations obs;
    std::promise<void> done_promise;
    auto done_future = done_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        std::string requests = "GET /b HTTP/1.1\r\n"
                               "Host: h\r\n"
                               "X-F: " +
                               std::string(223, 'F') +
                               "\r\n"
                               "X-Tail: ok\r\n"
                               "\r\n";
        auto transport = std::make_unique<RecordingHttp1Transport>(group.at(0), obs.metrics, std::move(requests));

        fiber::http::Http1ServerOptions options;
        options.header_init_size = 256;

        fiber::http::HttpHandler handler = [&obs](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            ++obs.handler_calls;
            obs.method = std::string(exchange.method_view());
            obs.host = std::string(exchange.header("host"));
            obs.big = std::string(exchange.header("x-f"));
            obs.tail = std::string(exchange.header("x-tail"));
            auto result = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 204,
                    .body = fiber::http::ResponseBodySpec::None(),
                    .end_stream = true,
            });
            if (!result) {
                obs.metrics.responses_ok = false;
            }
            co_return;
        };

        fiber::http::Http1Connection connection(std::move(transport), handler, options);
        co_await connection.run();
        done_promise.set_value();
        co_return;
    });

    const bool done = done_future.wait_for(2s) == std::future_status::ready;
    group.stop();
    group.join();
    if (!done || obs.handler_calls != 1 || !obs.metrics.responses_ok) {
        return 2;
    }
    if (obs.method != "GET") {
        return 3;
    }
    if (obs.host != "h") {
        return 4;
    }
    if (obs.big != std::string(223, 'F')) {
        return 5;
    }
    if (obs.tail != "ok") {
        return 6;
    }
    return 0;
}

TEST(Http1ConnectionTest, HeaderBufferExactlyFullAtLineBoundaryCompletesRequest) {
    const pid_t pid = ::fork();
    ASSERT_NE(pid, -1);
    if (pid == 0) {
        ::_exit(run_exact_boundary_request_child());
    }
    int status = 0;
    ASSERT_EQ(::waitpid(pid, &status, 0), pid);
    EXPECT_TRUE(WIFEXITED(status)) << "child terminated by signal " << WTERMSIG(status);
    if (WIFEXITED(status)) {
        EXPECT_EQ(WEXITSTATUS(status), 0);
    }
}


TEST(Http1ConnectionTest, RequestTrailersGrowAtLineBoundaryAndMidLine) {
    std::string trailers = "X-Early: original\r\n";
    trailers += "X-Pad: " + std::string(256 - trailers.size() - 9, 'P') + "\r\n";
    ASSERT_EQ(trailers.size(), 256U);
    trailers += "X-Large: " + std::string(600, 'L') + "\r\nX-Tail: tail\r\n\r\n";
    const std::string request = "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"
                                "1\r\na\r\n0\r\n" +
                                trailers;
    fiber::event::EventLoopGroup group(1);
    group.start();
    TransportMetrics metrics;
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        auto transport = std::make_unique<RecordingHttp1Transport>(group.at(0), metrics, request);
        fiber::http::Http1ServerOptions options;
        options.header_init_size = 256;
        options.header_large_size = 768;
        fiber::http::HttpHandler handler = [&](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            ++metrics.handler_calls;
            auto discarded = co_await exchange.discard_body(1s);
            EXPECT_TRUE(discarded);
            EXPECT_TRUE(exchange.request_trailers_complete());
            EXPECT_EQ(exchange.request_trailers().get("x-early"), "original");
            EXPECT_EQ(exchange.request_trailers().get("x-large"), std::string(600, 'L'));
            EXPECT_EQ(exchange.request_trailers().get("x-tail"), "tail");
            auto sent = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 204,
                    .body = fiber::http::ResponseBodySpec::None(),
                    .end_stream = true,
            });
            EXPECT_TRUE(sent);
        };
        fiber::http::Http1Connection connection(std::move(transport), handler, options);
        co_await connection.run();
        done.set_value();
    });
    const auto status = future.wait_for(3s);
    group.stop();
    group.join();
    EXPECT_EQ(status, std::future_status::ready);
    EXPECT_EQ(metrics.handler_calls, 1U);
}

TEST(Http1ConnectionTest, EnforcesPerLineLargeSizeAndTotalHeaderBudgetIndependently) {
    auto run_case = [](std::string raw_request, std::string *written_out = nullptr) -> std::size_t {
        fiber::event::EventLoopGroup group(1);
        group.start();
        TransportMetrics metrics;
        std::promise<void> done;
        auto future = done.get_future();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            auto transport = std::make_unique<RecordingHttp1Transport>(group.at(0), metrics, std::move(raw_request));
            fiber::http::Http1ServerOptions options;
            options.header_init_size = 64;
            options.header_large_size = 128;
            options.header_large_num = 4;
            fiber::http::HttpHandler handler = [&](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
                ++metrics.handler_calls;
                auto sent = co_await exchange.send_header({
                        .kind = fiber::http::OutgoingHeaderKind::Final,
                        .status_code = 204,
                        .body = fiber::http::ResponseBodySpec::None(),
                        .end_stream = true,
                });
                EXPECT_TRUE(sent);
            };
            fiber::http::Http1Connection connection(std::move(transport), handler, options);
            co_await connection.run();
            done.set_value();
        });
        EXPECT_EQ(future.wait_for(3s), std::future_status::ready);
        group.stop();
        group.join();
        if (written_out != nullptr) {
            *written_out = metrics.written;
        }
        return metrics.handler_calls;
    };

    // Single header line > header_large_size (128) is rejected with 431 even though total
    // request size is well below 64 + 4 * 128 = 576.
    std::string written;
    EXPECT_EQ(run_case("GET / HTTP/1.1\r\nHost: h\r\nX-Too-Long: " + std::string(120, 'a') + "\r\n\r\n", &written), 0U);
    EXPECT_NE(written.find("HTTP/1.1 431 Request Header Fields Too Large\r\n"), std::string::npos);

    // Multiple lines each <= 128 bytes fitting inside 64 + 4 * 128 bytes succeed.
    std::string ok_req = "GET / HTTP/1.1\r\nHost: h\r\n";
    for (int i = 0; i < 3; ++i) {
        ok_req += "X-H" + std::to_string(i) + ": " + std::string(80, 'b') + "\r\n";
    }
    ok_req += "\r\n";
    EXPECT_EQ(run_case(std::move(ok_req)), 1U);

    // Multiple lines each <= 128 bytes but exhausting total budget (64 + 4 * 128) fail with 431.
    std::string too_many_req = "GET / HTTP/1.1\r\nHost: h\r\n";
    for (int i = 0; i < 7; ++i) {
        too_many_req += "X-H" + std::to_string(i) + ": " + std::string(90, 'c') + "\r\n";
    }
    too_many_req += "\r\n";
    written.clear();
    EXPECT_EQ(run_case(std::move(too_many_req), &written), 0U);
    EXPECT_NE(written.find("HTTP/1.1 431 Request Header Fields Too Large\r\n"), std::string::npos);
}

} // namespace
