#include <cstddef>

#include "Http3ConnectionTestSupport.h"
#include "LoopTestSupport.h"

namespace {
Http3RequestRunResult run_http3_request_headers(const HeaderList &headers, bool expect_handler,
                                                bool enable_extended_connect = false) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ServerRequestContext ctx;
    auto snapshot_promise = std::make_shared<std::promise<CapturedHttp3Request>>();
    auto snapshot_future = snapshot_promise->get_future();
    ctx.handler = [snapshot_promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
        snapshot_promise->set_value(capture_request(exchange));
        co_return;
    };

    ctx.options.settings.enable_connect_protocol = enable_extended_connect;

    ServerFixture fixture(endpoint.get(), quic_options, ctx.options, ctx.handler);
    auto &h3 = fixture.connection();
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    EXPECT_TRUE(start.ok) << static_cast<int>(start.error);

    std::vector<std::uint8_t> request = headers_frame(headers);
    std::promise<void> feed_done;
    auto feed_future = feed_done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &request, &feed_done]() -> fiber::async::DetachedTask {
        return feed_request_stream_then_wait(&quic, &request, &feed_done);
    });

    if (feed_future.wait_for(2s) != std::future_status::ready) {
        ADD_FAILURE() << "HTTP/3 request feed did not complete";
    }

    Http3RequestRunResult result;
    result.handler_status = snapshot_future.wait_for(expect_handler ? 2s : 0ms);
    if (result.handler_status == std::future_status::ready) {
        result.snapshot = snapshot_future.get();
    }

    fixture.finish();
    group.stop();
    group.join();
    return result;
}

Http3BodyReadOutcome
run_http3_request_body(const std::vector<std::uint8_t> &request, bool delay_fin = false, std::size_t read_limit = 64,
                       std::size_t stream_buffer_limit = fiber::quic::kQuicDefaultStreamBufferSize) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    quic_options.recv_flow.stream_buffer_limit = stream_buffer_limit;
    ServerRequestContext ctx;
    auto outcome_promise = std::make_shared<std::promise<Http3BodyReadOutcome>>();
    auto outcome_future = outcome_promise->get_future();
    ctx.handler = [outcome_promise, read_limit](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
        Http3BodyReadOutcome outcome;
        outcome.body_spec = exchange.request_body_spec();
        auto first = co_await exchange.read_body(read_limit);
        if (!first) {
            outcome.first_error = first.error();
            outcome_promise->set_value(std::move(outcome));
            co_return;
        }
        outcome.first_complete = first->complete();
        auto first_bytes = chain_to_bytes(std::move(*first));
        outcome.first_body.assign(reinterpret_cast<const char *>(first_bytes.data()), first_bytes.size());

        auto second = co_await exchange.read_body(read_limit);
        if (!second) {
            outcome.second_error = second.error();
            outcome.trailer_value = std::string(exchange.request_trailers().get("digest"));
            outcome.trailers_complete = exchange.request_trailers_complete();
            outcome_promise->set_value(std::move(outcome));
            co_return;
        }
        outcome.second_complete = second->complete();
        auto second_bytes = chain_to_bytes(std::move(*second));
        outcome.second_body.assign(reinterpret_cast<const char *>(second_bytes.data()), second_bytes.size());
        outcome.trailer_value = std::string(exchange.request_trailers().get("digest"));
        outcome.trailers_complete = exchange.request_trailers_complete();
        outcome_promise->set_value(std::move(outcome));
        co_return;
    };


    ServerFixture fixture(endpoint.get(), quic_options, ctx.options, ctx.handler);
    auto &h3 = fixture.connection();
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    EXPECT_TRUE(start.ok) << static_cast<int>(start.error);

    std::promise<void> feed_done;
    auto feed_future = feed_done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &request, &feed_done, delay_fin]() -> fiber::async::DetachedTask {
        if (delay_fin) {
            return feed_request_stream_then_delayed_fin(&quic, &request, &feed_done);
        }
        return feed_request_stream_then_wait(&quic, &request, &feed_done);
    });

    if (feed_future.wait_for(2s) != std::future_status::ready) {
        ADD_FAILURE() << "HTTP/3 request feed did not complete";
    }

    Http3BodyReadOutcome outcome;
    if (outcome_future.wait_for(2s) == std::future_status::ready) {
        outcome = outcome_future.get();
    } else {
        ADD_FAILURE() << "HTTP/3 body handler did not complete";
    }

    fixture.finish();
    group.stop();
    group.join();
    return outcome;
}


} // namespace

TEST(Http3ServerConnectionTest, StartsOverOpenQuicConnection) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();

        fiber::quic::QuicConnection::Options quic_options{};
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerFixture fixture(endpoint.get(), quic_options);
        auto &h3 = fixture.connection();
        auto &quic = h3.quic();

        auto result = start_h3_on_loop(group.at(0), quic, quic_options, h3);

        EXPECT_TRUE(result.ok) << static_cast<int>(result.error);
        EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Running);
        EXPECT_EQ(quic.role(), fiber::quic::QuicConnectionRole::Server);
        EXPECT_NE(quic.find_stream(3), nullptr);

        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, ServerResponseChannelWaitCompletesOnStopSending) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        struct ResponseChannelOutcome {
            fiber::common::IoResult<void> wait_result = std::unexpected(fiber::common::IoErr::Invalid);
            bool initial_closed = true;
            bool final_closed = false;
        };

        fiber::event::EventLoopGroup group(1);
        group.start();

        fiber::quic::QuicConnection::Options quic_options{};
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerRequestContext ctx;
        auto handler_started = std::make_shared<std::promise<void>>();
        auto started_future = handler_started->get_future();
        auto outcome_promise = std::make_shared<std::promise<ResponseChannelOutcome>>();
        auto outcome_future = outcome_promise->get_future();
        ctx.handler = [handler_started,
                       outcome_promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            ResponseChannelOutcome outcome;
            outcome.initial_closed = exchange.response_channel_closed();
            handler_started->set_value();
            outcome.wait_result = co_await exchange.wait_response_channel_closed();
            outcome.final_closed = exchange.response_channel_closed();
            outcome_promise->set_value(std::move(outcome));
            co_return;
        };


        ServerFixture fixture(endpoint.get(), quic_options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();
        auto &quic = h3.quic();
        auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        HeaderList headers{
                {":method", "GET"},
                {":scheme", "https"},
                {":authority", "example.com"},
                {":path", "/response-channel-stop"},
        };
        std::vector<std::uint8_t> request = headers_frame(headers);
        std::promise<void> feed_done;
        auto feed_future = feed_done.get_future();
        fiber::async::spawn(group.at(0), [&quic, &request, &feed_done]() -> fiber::async::DetachedTask {
            feed_stream(quic, 0, request, true);
            feed_done.set_value();
            co_return;
        });

        ASSERT_EQ(feed_future.wait_for(2s), std::future_status::ready);
        ASSERT_EQ(started_future.wait_for(2s), std::future_status::ready);

        auto stop_result = std::make_shared<std::promise<fiber::common::IoResult<void>>>();
        auto stop_future = stop_result->get_future();
        fiber::async::spawn(group.at(0), [&quic, stop_result]() -> fiber::async::DetachedTask {
            fiber::quic::QuicStopSendingFrame stop{};
            stop.id = 0;
            stop.error_code = 42;
            stop_result->set_value(quic.recv_stop_sending_frame(stop));
            co_return;
        });

        ASSERT_EQ(stop_future.wait_for(2s), std::future_status::ready);
        EXPECT_TRUE(stop_future.get().has_value());
        ASSERT_EQ(outcome_future.wait_for(2s), std::future_status::ready);
        ResponseChannelOutcome outcome = outcome_future.get();
        EXPECT_FALSE(outcome.initial_closed);
        EXPECT_TRUE(outcome.wait_result.has_value());
        EXPECT_TRUE(outcome.final_closed);

        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, ServerCanSendFinalResponseHeader) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();

        fiber::quic::QuicConnection::Options quic_options{};
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerRequestContext ctx;
        auto header_promise = std::make_shared<std::promise<fiber::common::IoResult<void>>>();
        auto header_future = header_promise->get_future();
        ctx.handler = [header_promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            fiber::http::HttpHeaders headers(exchange.pool());
            if (headers.set("server", "fiber") == nullptr) {
                header_promise->set_value(std::unexpected(fiber::common::IoErr::NoMem));
                co_return;
            }
            auto result = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 204,
                    .headers = &headers,
                    .end_stream = true,
            });
            header_promise->set_value(result);
            co_return;
        };


        ServerFixture fixture(endpoint.get(), quic_options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();
        auto &quic = h3.quic();
        auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        HeaderList headers{
                {":method", "GET"},
                {":scheme", "https"},
                {":authority", "example.com"},
                {":path", "/"},
        };
        std::vector<std::uint8_t> request = headers_frame(headers);
        std::promise<void> feed_done;
        auto feed_future = feed_done.get_future();
        fiber::async::spawn(group.at(0), [&quic, &request, &feed_done]() -> fiber::async::DetachedTask {
            return feed_request_stream_then_wait(&quic, &request, &feed_done);
        });

        ASSERT_EQ(feed_future.wait_for(2s), std::future_status::ready);
        ASSERT_EQ(header_future.wait_for(2s), std::future_status::ready);
        auto result = header_future.get();
        EXPECT_TRUE(result.has_value()) << static_cast<int>(result.error());

        fixture.finish();
        group.stop();
        group.join();
    });
}

namespace {
void run_http3_request_with_handler(const HeaderList &headers, fiber::http::HttpHandler handler) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ServerRequestContext ctx;
    ctx.options.settings.enable_connect_protocol = true;
    auto done_promise = std::make_shared<std::promise<void>>();
    auto done_future = done_promise->get_future();
    ctx.handler = [handler = std::move(handler),
                   done_promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
        co_await handler(exchange);
        done_promise->set_value();
    };

    ServerFixture fixture(endpoint.get(), quic_options, ctx.options, ctx.handler);
    auto &h3 = fixture.connection();
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    EXPECT_TRUE(start.ok) << static_cast<int>(start.error);

    std::vector<std::uint8_t> request = headers_frame(headers);
    std::promise<void> feed_done;
    auto feed_future = feed_done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &request, &feed_done]() -> fiber::async::DetachedTask {
        return feed_request_stream_then_wait(&quic, &request, &feed_done);
    });

    EXPECT_EQ(feed_future.wait_for(2s), std::future_status::ready);
    EXPECT_EQ(done_future.wait_for(2s), std::future_status::ready);

    fixture.finish();
    group.stop();
    group.join();
}
} // namespace

TEST(Http3ServerConnectionTest, ServerRawResponseRequiresConnectTunnelAndRejectsTrailers) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        struct RawResponseResults {
            fiber::common::IoResult<void> end_stream;
            fiber::common::IoResult<void> non_2xx;
            fiber::common::IoResult<void> tunnel;
            fiber::common::IoResult<void> trailer;
        };

        auto results_promise = std::make_shared<std::promise<RawResponseResults>>();
        auto results_future = results_promise->get_future();
        HeaderList headers{
                {":method", "CONNECT"}, {":scheme", "https"},       {":authority", "example.com"},
                {":path", "/chat"},     {":protocol", "websocket"},
        };
        run_http3_request_with_handler(
                headers, [results_promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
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
                    // Trailers assert that the final header went out, so only probe them on a live tunnel.
                    if (results.tunnel) {
                        results.trailer = co_await exchange.send_header({
                                .kind = fiber::http::OutgoingHeaderKind::Trailer,
                                .end_stream = true,
                        });
                    }
                    results_promise->set_value(std::move(results));
                });

        ASSERT_EQ(results_future.wait_for(0s), std::future_status::ready);
        RawResponseResults results = results_future.get();
        ASSERT_FALSE(results.end_stream.has_value());
        EXPECT_EQ(results.end_stream.error(), fiber::common::IoErr::Invalid);
        ASSERT_FALSE(results.non_2xx.has_value());
        EXPECT_EQ(results.non_2xx.error(), fiber::common::IoErr::Invalid);
        EXPECT_TRUE(results.tunnel.has_value()) << static_cast<int>(results.tunnel.error());
        ASSERT_FALSE(results.trailer.has_value());
        EXPECT_EQ(results.trailer.error(), fiber::common::IoErr::Invalid);
    });
}

TEST(Http3ServerConnectionTest, ServerRawResponseRejectsNonConnectRequest) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        auto result_promise = std::make_shared<std::promise<fiber::common::IoResult<void>>>();
        auto result_future = result_promise->get_future();
        HeaderList headers{
                {":method", "GET"},
                {":scheme", "https"},
                {":authority", "example.com"},
                {":path", "/"},
        };
        run_http3_request_with_handler(
                headers, [result_promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
                    result_promise->set_value(co_await exchange.send_header({
                            .kind = fiber::http::OutgoingHeaderKind::Final,
                            .status_code = 200,
                            .body = fiber::http::HttpBodySpec::Raw(),
                            .end_stream = false,
                    }));
                });

        ASSERT_EQ(result_future.wait_for(0s), std::future_status::ready);
        auto result = result_future.get();
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), fiber::common::IoErr::Invalid);
    });
}

namespace {
struct UnreadRequestResponseCase {
    const char *name;
    std::size_t body_length;
    bool write_body;
    bool end_stream;
    bool abort_response;
};

class Http3UnreadRequestBodyTest : public testing::TestWithParam<UnreadRequestResponseCase> {};
} // namespace

TEST_P(Http3UnreadRequestBodyTest, HandlerCompletionStopsUnreadRequestWithAppropriateCode) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        const auto response = GetParam();
        fiber::event::EventLoopGroup group(1);
        group.start();

        fiber::quic::QuicConnection::Options quic_options{};
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerRequestContext ctx;
        auto header_promise = std::make_shared<std::promise<fiber::common::IoResult<void>>>();
        auto header_future = header_promise->get_future();
        ctx.handler = [header_promise, response](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            auto result = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 413,
                    .headers = nullptr,
                    .body = fiber::http::HttpBodySpec::ContentLength(response.body_length),
                    .end_stream = response.body_length == 0 && response.end_stream,
            });
            if (result && response.write_body) {
                auto body = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>("hello"), 5,
                                                        response.end_stream);
                if (!body) {
                    result = std::unexpected(body.error());
                } else {
                    EXPECT_EQ(*body, 5U);
                }
            }
            if (result && response.abort_response) {
                result = exchange.abort();
            }
            header_promise->set_value(result);
        };


        ServerFixture fixture(endpoint.get(), quic_options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();
        auto &quic = h3.quic();
        auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        HeaderList headers{
                {":method", "POST"},  {":scheme", "https"},    {":authority", "example.com"},
                {":path", "/upload"}, {"content-length", "5"},
        };
        std::vector<std::uint8_t> request = headers_frame(headers);
        std::promise<void> feed_done;
        auto feed_future = feed_done.get_future();
        fiber::async::spawn(group.at(0), [&quic, &request, &feed_done]() -> fiber::async::DetachedTask {
            auto stream = quic.get_or_create_peer_stream(0);
            EXPECT_TRUE(stream.has_value());
            return feed_stream_then_delay(&quic, &request, 0, &feed_done);
        });

        ASSERT_EQ(feed_future.wait_for(2s), std::future_status::ready);
        ASSERT_EQ(header_future.wait_for(2s), std::future_status::ready);
        EXPECT_TRUE(header_future.get().has_value());

        struct StreamState {
            bool receive_stopped;
            bool response_aborted;
            std::uint64_t stop_error_code;
        };
        std::promise<StreamState> stream_state;
        auto stream_state_future = stream_state.get_future();
        fiber::async::spawn(group.at(0), [&quic, &stream_state]() -> fiber::async::DetachedTask {
            const fiber::quic::QuicStream *stream = quic.find_stream(0);
            stream_state.set_value({.receive_stopped = stream != nullptr && stream->stop_sending(),
                                    .response_aborted = stream != nullptr && stream->send_aborted(),
                                    .stop_error_code = stream != nullptr ? stream->stop_error_code() : 0});
            co_return;
        });
        ASSERT_EQ(stream_state_future.wait_for(2s), std::future_status::ready);
        const auto [receive_stopped, response_aborted, stop_error_code] = stream_state_future.get();
        const bool response_complete = response.end_stream && !response.abort_response;
        EXPECT_TRUE(receive_stopped);
        EXPECT_EQ(response_aborted, !response_complete);
        EXPECT_EQ(stop_error_code,
                  static_cast<std::uint64_t>(response_complete ? fiber::http::Http3ErrorCode::NoError
                                                               : fiber::http::Http3ErrorCode::RequestCancelled));

        fixture.finish();
        group.stop();
        group.join();
    });
}

INSTANTIATE_TEST_SUITE_P(ResponseStates, Http3UnreadRequestBodyTest,
                         testing::Values(UnreadRequestResponseCase{"CompleteHeaders", 0, false, true, false},
                                         UnreadRequestResponseCase{"CompleteBody", 5, true, true, false},
                                         UnreadRequestResponseCase{"IncompleteHeaders", 5, false, false, false},
                                         UnreadRequestResponseCase{"IncompleteBody", 10, true, false, false},
                                         UnreadRequestResponseCase{"ExplicitAbort", 0, false, true, true}),
                         [](const testing::TestParamInfo<UnreadRequestResponseCase> &info) { return info.param.name; });

TEST(Http3ServerConnectionTest, ServerCanWriteFinalResponseBody) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();

        fiber::quic::QuicConnection::Options quic_options{};
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerRequestContext ctx;
        auto outcome_promise = std::make_shared<std::promise<Http3BodyWriteOutcome>>();
        auto outcome_future = outcome_promise->get_future();
        ctx.handler = [outcome_promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            Http3BodyWriteOutcome outcome;
            auto header = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .headers = nullptr,
                    .body = fiber::http::HttpBodySpec::ContentLength(5),
                    .end_stream = false,
            });
            if (!header) {
                outcome.header_error = header.error();
                outcome_promise->set_value(outcome);
                co_return;
            }
            outcome.header_ok = true;

            auto body = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>("hello"), 5, true);
            if (!body) {
                outcome.body_error = body.error();
                outcome_promise->set_value(outcome);
                co_return;
            }
            outcome.body_ok = true;
            outcome.written = *body;
            outcome_promise->set_value(outcome);
            co_return;
        };


        ServerFixture fixture(endpoint.get(), quic_options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();
        auto &quic = h3.quic();
        auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        HeaderList headers{
                {":method", "GET"},
                {":scheme", "https"},
                {":authority", "example.com"},
                {":path", "/"},
        };
        std::vector<std::uint8_t> request = headers_frame(headers);
        std::promise<void> feed_done;
        auto feed_future = feed_done.get_future();
        fiber::async::spawn(group.at(0), [&quic, &request, &feed_done]() -> fiber::async::DetachedTask {
            return feed_request_stream_then_wait(&quic, &request, &feed_done);
        });

        ASSERT_EQ(feed_future.wait_for(2s), std::future_status::ready);
        ASSERT_EQ(outcome_future.wait_for(2s), std::future_status::ready);
        auto outcome = outcome_future.get();
        EXPECT_TRUE(outcome.header_ok) << static_cast<int>(outcome.header_error);
        EXPECT_TRUE(outcome.body_ok) << static_cast<int>(outcome.body_error);
        EXPECT_EQ(outcome.written, 5U);

        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, ServerCanWriteFinalResponseBodyFromForeignNodePool) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();

        fiber::quic::QuicConnection::Options quic_options{};
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerRequestContext ctx;
        auto outcome_promise = std::make_shared<std::promise<Http3BodyWriteOutcome>>();
        auto outcome_future = outcome_promise->get_future();
        ctx.handler = [outcome_promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            Http3BodyWriteOutcome outcome;
            auto header = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .headers = nullptr,
                    .body = fiber::http::HttpBodySpec::ContentLength(5),
                    .end_stream = false,
            });
            if (!header) {
                outcome.header_error = header.error();
                outcome_promise->set_value(outcome);
                co_return;
            }
            outcome.header_ok = true;

            auto &foreign_pool = ::fiber::event::EventLoop::current().io_buf_node_pool();
            fiber::mem::IoBufChain chunk;
            fiber::mem::IoBuf body_buf = fiber::mem::IoBuf::allocate(5);
            if (!body_buf) {
                outcome.body_error = fiber::common::IoErr::NoMem;
                outcome_promise->set_value(outcome);
                co_return;
            }
            std::memcpy(body_buf.writable_data(), "hello", 5);
            body_buf.commit(5);
            if (!chunk.append(std::move(body_buf))) {
                outcome.body_error = fiber::common::IoErr::NoMem;
                outcome_promise->set_value(outcome);
                co_return;
            }
            chunk.mark_complete();

            auto body = co_await exchange.write_all(std::move(chunk));
            if (!body) {
                outcome.body_error = body.error();
                outcome_promise->set_value(outcome);
                co_return;
            }
            outcome.body_ok = true;
            outcome.written = *body;
            outcome.foreign_pool_cached_after_write = foreign_pool.cached_count();
            outcome_promise->set_value(outcome);
            co_return;
        };


        ServerFixture fixture(endpoint.get(), quic_options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();
        auto &quic = h3.quic();
        auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        HeaderList headers{
                {":method", "GET"},
                {":scheme", "https"},
                {":authority", "example.com"},
                {":path", "/"},
        };
        std::vector<std::uint8_t> request = headers_frame(headers);
        std::promise<void> feed_done;
        auto feed_future = feed_done.get_future();
        fiber::async::spawn(group.at(0), [&quic, &request, &feed_done]() -> fiber::async::DetachedTask {
            return feed_request_stream_then_wait(&quic, &request, &feed_done);
        });

        ASSERT_EQ(feed_future.wait_for(2s), std::future_status::ready);
        ASSERT_EQ(outcome_future.wait_for(2s), std::future_status::ready);
        auto outcome = outcome_future.get();
        EXPECT_TRUE(outcome.header_ok) << static_cast<int>(outcome.header_error);
        EXPECT_TRUE(outcome.body_ok) << static_cast<int>(outcome.body_error);
        EXPECT_EQ(outcome.written, 5U);
        EXPECT_EQ(outcome.foreign_pool_cached_after_write, 0U);

        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, ServerWriteReturnsWithUnsentPayloadTailAtStreamFlowLimit) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();

        constexpr std::size_t kBodySize = 2048;
        fiber::quic::QuicConnection::Options quic_options{};
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerRequestContext ctx;
        auto outcome_promise = std::make_shared<std::promise<Http3BodyWriteOutcome>>();
        auto outcome_future = outcome_promise->get_future();
        ctx.handler = [outcome_promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            Http3BodyWriteOutcome outcome;
            auto header = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .body = fiber::http::HttpBodySpec::ContentLength(kBodySize),
                    .end_stream = false,
            });
            if (!header) {
                outcome.header_error = header.error();
                outcome_promise->set_value(outcome);
                co_return;
            }
            outcome.header_ok = true;

            fiber::mem::IoBufNodePool &pool = fiber::event::EventLoop::current().io_buf_node_pool();
            fiber::mem::IoBufChain chunk;
            fiber::mem::IoBuf body = fiber::mem::IoBuf::allocate(kBodySize);
            if (!body) {
                outcome.body_error = fiber::common::IoErr::NoMem;
                outcome_promise->set_value(outcome);
                co_return;
            }
            std::memset(body.writable_data(), 'x', kBodySize);
            body.commit(kBodySize);
            if (!chunk.append(std::move(body))) {
                outcome.body_error = fiber::common::IoErr::NoMem;
                outcome_promise->set_value(outcome);
                co_return;
            }
            chunk.mark_complete();

            auto written = co_await exchange.write(chunk);
            if (!written) {
                outcome.body_error = written.error();
                outcome_promise->set_value(outcome);
                co_return;
            }
            outcome.body_ok = true;
            outcome.written = *written;
            outcome.remaining = chunk.readable_bytes();
            outcome.complete = chunk.complete();
            outcome_promise->set_value(outcome);
            co_return;
        };


        ServerFixture fixture(endpoint.get(), quic_options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();
        auto &quic = h3.quic();
        auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        HeaderList headers{
                {":method", "GET"},
                {":scheme", "https"},
                {":authority", "example.com"},
                {":path", "/partial"},
        };
        std::vector<std::uint8_t> request = headers_frame(headers);
        std::promise<void> feed_done;
        auto feed_future = feed_done.get_future();
        fiber::async::spawn(group.at(0), [&quic, &request, &feed_done]() -> fiber::async::DetachedTask {
            return feed_request_stream_then_wait(&quic, &request, &feed_done);
        });

        ASSERT_EQ(feed_future.wait_for(2s), std::future_status::ready);
        ASSERT_EQ(outcome_future.wait_for(2s), std::future_status::ready);
        auto outcome = outcome_future.get();
        EXPECT_TRUE(outcome.header_ok) << static_cast<int>(outcome.header_error);
        EXPECT_TRUE(outcome.body_ok) << static_cast<int>(outcome.body_error);
        EXPECT_GT(outcome.written, 0U);
        EXPECT_LT(outcome.written, kBodySize);
        EXPECT_EQ(outcome.remaining, kBodySize - outcome.written);
        EXPECT_TRUE(outcome.complete);

        fixture.finish();
        group.stop();
        group.join();
    });
}

namespace {
struct Http3TrailerWriteOutcome {
    std::size_t first_written = 0;
    std::size_t remaining = 0;
    bool trailer_ok = false;
    bool completed = false;
};

Http3TrailerWriteOutcome run_http3_response_trailer(bool finish_body, bool use_chain) {
    fiber::event::EventLoopGroup group(1);
    group.start();
    fiber::quic::QuicConnection::Options options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    auto promise = std::make_shared<std::promise<Http3TrailerWriteOutcome>>();
    auto future = promise->get_future();
    fiber::quic::QuicConnection *quic = nullptr;
    fiber::http::HttpHandler handler = [promise, &quic, finish_body,
                                        use_chain](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
        Http3TrailerWriteOutcome outcome;
        auto header = co_await exchange.send_header({
                .kind = fiber::http::OutgoingHeaderKind::Final,
                .status_code = 200,
                .body = fiber::http::HttpBodySpec::Auto(),
        });
        EXPECT_TRUE(header.has_value());
        if (!header) {
            promise->set_value(outcome);
            co_return;
        }

        std::array<std::uint8_t, 2048> bytes{};
        bytes.fill('x');
        fiber::mem::IoBufChain chunk;
        if (use_chain) {
            auto body = fiber::mem::IoBuf::allocate(bytes.size());
            if (!body) {
                promise->set_value(outcome);
                co_return;
            }
            std::memcpy(body.writable_data(), bytes.data(), bytes.size());
            body.commit(bytes.size());
            if (!chunk.append(std::move(body))) {
                promise->set_value(outcome);
                co_return;
            }
        }
        auto first =
                use_chain ? co_await exchange.write(chunk) : co_await exchange.write(bytes.data(), bytes.size(), false);
        EXPECT_TRUE(first.has_value());
        if (!first) {
            promise->set_value(outcome);
            co_return;
        }
        outcome.first_written = *first;
        outcome.remaining = bytes.size() - *first;
        EXPECT_GT(*first, 0U);
        EXPECT_LT(*first, bytes.size());

        if (finish_body) {
            auto credit = quic->recv_max_stream_data_frame({.id = 0, .limit = 8192});
            EXPECT_TRUE(credit.has_value());
            auto rest = use_chain ? co_await exchange.write_all(std::move(chunk))
                                  : co_await exchange.write_all(bytes.data() + *first, outcome.remaining, false);
            EXPECT_TRUE(rest.has_value());
            if (!rest) {
                promise->set_value(outcome);
                co_return;
            }
            EXPECT_EQ(*rest, outcome.remaining);
            outcome.remaining -= *rest;
        }
        fiber::http::HttpHeaders trailers(exchange.pool());
        trailers.set("digest", "xyz");
        auto trailer = co_await exchange.send_header({
                .kind = fiber::http::OutgoingHeaderKind::Trailer,
                .headers = &trailers,
                .end_stream = true,
        });
        outcome.trailer_ok = trailer.has_value();
        outcome.completed = exchange.response_stats().completed;
        promise->set_value(outcome);
    };
    ServerFixture fixture(endpoint.get(), options, {}, std::move(handler));
    auto &h3 = fixture.connection();
    quic = &h3.quic();
    const auto started = start_h3_on_loop(group.at(0), *quic, options, h3);
    EXPECT_TRUE(started.ok);
    const auto request = headers_frame(
            {{":method", "GET"}, {":scheme", "https"}, {":authority", "example.com"}, {":path", "/trailers"}});
    std::promise<void> feed_done;
    auto feed_future = feed_done.get_future();
    fiber::async::spawn(group.at(0), [&]() { return feed_request_stream_then_wait(quic, &request, &feed_done); });
    EXPECT_EQ(feed_future.wait_for(2s), std::future_status::ready);
    Http3TrailerWriteOutcome outcome;
    if (future.wait_for(2s) == std::future_status::ready) {
        outcome = future.get();
    } else {
        ADD_FAILURE() << "HTTP/3 response trailer did not complete";
    }
    fixture.finish();
    group.stop();
    group.join();
    return outcome;
}
} // namespace

#if GTEST_HAS_DEATH_TEST
TEST(Http3ServerConnectionDeathTest, TrailerDuringPartialChainDataFrameAsserts) {
    EXPECT_DEATH(::fiber::test::run_in_loop(
                         [&](::fiber::mem::IoBufNodePool &) { (void) run_http3_response_trailer(false, true); }),
                 "!response_data_frame_active_");
}

TEST(Http3ServerConnectionDeathTest, TrailerDuringPartialByteDataFrameAsserts) {
    EXPECT_DEATH(::fiber::test::run_in_loop(
                         [&](::fiber::mem::IoBufNodePool &) { (void) run_http3_response_trailer(false, false); }),
                 "!response_data_frame_active_");
}
#endif

TEST(Http3ServerConnectionTest, TrailerAfterCompletingPartialDataFrameEndsResponse) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        for (bool use_chain: {false, true}) {
            const auto outcome = run_http3_response_trailer(true, use_chain);
            EXPECT_GT(outcome.first_written, 0U);
            EXPECT_LT(outcome.first_written, 2048U);
            EXPECT_EQ(outcome.remaining, 0U);
            EXPECT_TRUE(outcome.trailer_ok);
            EXPECT_TRUE(outcome.completed);
        }
    });
}

TEST(Http3ServerConnectionTest, ServerWriteTimeoutDuringDataHeaderAbortsStreamAndRejectsRetry) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();

        fiber::quic::QuicConnection::Options quic_options{};
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerRequestContext ctx;
        auto outcome_promise = std::make_shared<std::promise<Http3WriteTimeoutOutcome>>();
        auto outcome_future = outcome_promise->get_future();
        ctx.handler = [outcome_promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            Http3WriteTimeoutOutcome outcome;
            auto header = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .body = fiber::http::HttpBodySpec::ContentLength(5),
                    .end_stream = false,
            });
            if (!header) {
                outcome.header_error = header.error();
                outcome_promise->set_value(outcome);
                co_return;
            }
            outcome.header_ok = true;

            fiber::mem::IoBufChain chunk;
            fiber::mem::IoBuf body = fiber::mem::IoBuf::allocate(5);
            if (!body) {
                outcome.first_error = fiber::common::IoErr::NoMem;
                outcome_promise->set_value(outcome);
                co_return;
            }
            std::memcpy(body.writable_data(), "hello", 5);
            body.commit(5);
            if (!chunk.append(std::move(body))) {
                outcome.first_error = fiber::common::IoErr::NoMem;
                outcome_promise->set_value(outcome);
                co_return;
            }
            chunk.mark_complete();

            auto first = co_await exchange.write(chunk, 0ms);
            if (!first) {
                outcome.first_error = first.error();
            }
            outcome.remaining = chunk.readable_bytes();
            outcome.complete = chunk.complete();

            auto retry = co_await exchange.write(chunk, 0ms);
            if (!retry) {
                outcome.retry_error = retry.error();
            }
            outcome.terminal_error = exchange.response_stats().terminal_error;
            outcome.response_channel_closed = exchange.response_channel_closed();
            outcome_promise->set_value(outcome);
            co_return;
        };


        ServerFixture fixture(endpoint.get(), quic_options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();
        auto &quic = h3.quic();
        // A minimal 200 response HEADERS frame consumes five bytes. One byte of
        // stream credit remains, so the two-byte DATA header is only partly queued
        // before the zero-timeout write fails.
        auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3, 6);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        HeaderList headers{
                {":method", "GET"},
                {":scheme", "https"},
                {":authority", "example.com"},
                {":path", "/write-timeout"},
        };
        std::vector<std::uint8_t> request = headers_frame(headers);
        std::promise<void> feed_done;
        auto feed_future = feed_done.get_future();
        fiber::async::spawn(group.at(0), [&quic, &request, &feed_done]() -> fiber::async::DetachedTask {
            return feed_request_stream_then_wait(&quic, &request, &feed_done);
        });

        ASSERT_EQ(feed_future.wait_for(2s), std::future_status::ready);
        ASSERT_EQ(outcome_future.wait_for(2s), std::future_status::ready);
        Http3WriteTimeoutOutcome outcome = outcome_future.get();
        EXPECT_TRUE(outcome.header_ok) << static_cast<int>(outcome.header_error);
        EXPECT_EQ(outcome.first_error, fiber::common::IoErr::TimedOut);
        EXPECT_EQ(outcome.retry_error, fiber::common::IoErr::TimedOut);
        EXPECT_EQ(outcome.terminal_error, fiber::common::IoErr::TimedOut);
        EXPECT_EQ(outcome.remaining, 5U);
        EXPECT_TRUE(outcome.complete);
        EXPECT_TRUE(outcome.response_channel_closed);

        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, ServerRequestParsesPseudoHeadersUriAndCachesHeaderRefs) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList headers{
                {":method", "GET"},
                {":scheme", "https"},
                {":authority", "example.com"},
                {":path", "/alpha//beta/../gamma/%64.txt?x=1#frag"},
                {"content-type", "text/plain"},
                {"range", "bytes=0-3"},
                {"if-range", "\"abc\""},
                {"expect", "100-continue"},
        };

        Http3RequestRunResult result = run_http3_request_headers(headers, true);

        ASSERT_EQ(result.handler_status, std::future_status::ready);
        EXPECT_EQ(result.snapshot.method, fiber::http::HttpMethod::Get);
        EXPECT_EQ(result.snapshot.version, fiber::http::HttpVersion::HTTP_3_0);
        EXPECT_EQ(result.snapshot.method_view, "GET");
        EXPECT_EQ(result.snapshot.scheme, "https");
        EXPECT_TRUE(result.snapshot.protocol.empty());
        EXPECT_EQ(result.snapshot.unparsed_uri, "/alpha//beta/../gamma/%64.txt?x=1#frag");
        EXPECT_EQ(result.snapshot.path, "/alpha/gamma/d.txt");
        EXPECT_EQ(result.snapshot.query, "x=1");
        EXPECT_EQ(result.snapshot.exten, "txt");
        EXPECT_EQ(result.snapshot.host, "example.com");
        EXPECT_EQ(result.snapshot.content_type, "text/plain");
        EXPECT_EQ(result.snapshot.range, "bytes=0-3");
        EXPECT_EQ(result.snapshot.if_range, "\"abc\"");
        EXPECT_EQ(result.snapshot.expect, "100-continue");
    });
}

TEST(Http3ServerConnectionTest, ServerRequestExposesExtendedConnectProtocolWhenEnabled) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList headers{
                {":method", "CONNECT"}, {":scheme", "https"},       {":authority", "example.com"},
                {":path", "/chat"},     {":protocol", "websocket"},
        };

        Http3RequestRunResult result = run_http3_request_headers(headers, true, true);

        ASSERT_EQ(result.handler_status, std::future_status::ready);
        EXPECT_EQ(result.snapshot.method, fiber::http::HttpMethod::Connect);
        EXPECT_EQ(result.snapshot.scheme, "https");
        EXPECT_EQ(result.snapshot.protocol, "websocket");
        EXPECT_TRUE(result.snapshot.body_spec.is_raw());
    });
}

TEST(Http3ServerConnectionTest, ServerRequestRejectsExtendedConnectProtocolWhenDisabled) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList headers{
                {":method", "CONNECT"}, {":scheme", "https"},       {":authority", "example.com"},
                {":path", "/chat"},     {":protocol", "websocket"},
        };

        Http3RequestRunResult result = run_http3_request_headers(headers, false);

        EXPECT_EQ(result.handler_status, std::future_status::timeout);
    });
}

TEST(Http3ServerConnectionTest, ServerRequestTreatsClassicConnectAsRawTunnel) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList headers{
                {":method", "CONNECT"},
                {":authority", "example.com:443"},
                {"content-length", "5"},
        };

        Http3RequestRunResult result = run_http3_request_headers(headers, true);

        ASSERT_EQ(result.handler_status, std::future_status::ready);
        EXPECT_EQ(result.snapshot.method, fiber::http::HttpMethod::Connect);
        EXPECT_EQ(result.snapshot.host, "example.com:443");
        EXPECT_TRUE(result.snapshot.unparsed_uri.empty());
        EXPECT_TRUE(result.snapshot.body_spec.is_raw());
    });
}

TEST(Http3ServerConnectionTest, ServerRequestRejectsMalformedConnectPseudoHeaders) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        {
            SCOPED_TRACE("classic CONNECT with :path");
            HeaderList headers{{":method", "CONNECT"}, {":authority", "example.com:443"}, {":path", "/"}};
            EXPECT_EQ(run_http3_request_headers(headers, false, true).handler_status, std::future_status::timeout);
        }
        {
            SCOPED_TRACE("classic CONNECT without :authority");
            HeaderList headers{{":method", "CONNECT"}};
            EXPECT_EQ(run_http3_request_headers(headers, false, true).handler_status, std::future_status::timeout);
        }
        {
            SCOPED_TRACE(":protocol on GET");
            HeaderList headers{
                    {":method", "GET"}, {":scheme", "https"},       {":authority", "example.com"},
                    {":path", "/chat"}, {":protocol", "websocket"},
            };
            EXPECT_EQ(run_http3_request_headers(headers, false, true).handler_status, std::future_status::timeout);
        }
        {
            SCOPED_TRACE("extended CONNECT without :path");
            HeaderList headers{
                    {":method", "CONNECT"},
                    {":scheme", "https"},
                    {":authority", "example.com"},
                    {":protocol", "websocket"},
            };
            EXPECT_EQ(run_http3_request_headers(headers, false, true).handler_status, std::future_status::timeout);
        }
    });
}

TEST(Http3ServerConnectionTest, ServerRequestBorrowsQpackStaticStorage) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList headers{
                {":method", "GET"},
                {":scheme", "https"},
                {":authority", "example.com"},
                {":path", "/"},
                {"accept-encoding", "gzip, deflate, br"},
                {"accept-language", "zh-CN"},
        };

        Http3RequestRunResult result = run_http3_request_headers(headers, true);

        ASSERT_EQ(result.handler_status, std::future_status::ready);
        EXPECT_EQ(result.snapshot.accept_encoding, "gzip, deflate, br");
        EXPECT_EQ(result.snapshot.accept_language, "zh-CN");
        EXPECT_TRUE(result.snapshot.method_uses_static_storage);
        EXPECT_TRUE(result.snapshot.accept_encoding_uses_static_storage);
        EXPECT_TRUE(result.snapshot.accept_language_name_uses_static_storage);
    });
}

TEST(Http3ServerConnectionTest, ServerRequestAcceptsHostHeaderMatchingAuthority) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList headers{
                {":method", "GET"}, {":scheme", "https"},    {":authority", "example.com"},
                {":path", "/"},     {"host", "example.com"},
        };

        Http3RequestRunResult result = run_http3_request_headers(headers, true);

        ASSERT_EQ(result.handler_status, std::future_status::ready);
        EXPECT_EQ(result.snapshot.host, "example.com");
        EXPECT_EQ(result.snapshot.path, "/");
        EXPECT_TRUE(result.snapshot.body_spec.is_none());
    });
}

TEST(Http3ServerConnectionTest, ServerRequestExposesParsedContentLength) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList headers{
                {":method", "POST"}, {":scheme", "https"},    {":authority", "example.com"},
                {":path", "/body"},  {"content-length", "5"},
        };

        Http3RequestRunResult result = run_http3_request_headers(headers, true);

        ASSERT_EQ(result.handler_status, std::future_status::ready);
        ASSERT_TRUE(result.snapshot.body_spec.is_content_length());
        EXPECT_EQ(result.snapshot.body_spec.content_length(), 5U);
    });
}

TEST(Http3ServerConnectionTest, ServerRequestRejectsHostAuthorityMismatch) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList headers{
                {":method", "GET"}, {":scheme", "https"},      {":authority", "example.com"},
                {":path", "/"},     {"host", "other.example"},
        };

        Http3RequestRunResult result = run_http3_request_headers(headers, false);

        EXPECT_EQ(result.handler_status, std::future_status::timeout);
    });
}

TEST(Http3ServerConnectionTest, ServerRequestRejectsNonOriginFormPath) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList headers{
                {":method", "GET"},
                {":scheme", "https"},
                {":authority", "example.com"},
                {":path", "?q=1"},
        };

        Http3RequestRunResult result = run_http3_request_headers(headers, false);

        EXPECT_EQ(result.handler_status, std::future_status::timeout);
    });
}

TEST(Http3ServerConnectionTest, ServerRequestRejectsDuplicatePseudoHeader) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList headers{
                {":method", "GET"}, {":scheme", "https"}, {":authority", "example.com"},
                {":path", "/one"},  {":path", "/two"},
        };

        Http3RequestRunResult result = run_http3_request_headers(headers, false);

        EXPECT_EQ(result.handler_status, std::future_status::timeout);
    });
}

TEST(Http3ServerConnectionTest, ServerRequestRejectsForbiddenConnectionHeader) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList headers{
                {":method", "GET"}, {":scheme", "https"},    {":authority", "example.com"},
                {":path", "/"},     {"connection", "close"},
        };

        Http3RequestRunResult result = run_http3_request_headers(headers, false);

        EXPECT_EQ(result.handler_status, std::future_status::timeout);
    });
}

TEST(Http3ServerConnectionTest, ServerRequestRejectsInvalidTeHeader) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList headers{
                {":method", "GET"}, {":scheme", "https"}, {":authority", "example.com"}, {":path", "/"}, {"te", "gzip"},
        };

        Http3RequestRunResult result = run_http3_request_headers(headers, false);

        EXPECT_EQ(result.handler_status, std::future_status::timeout);
    });
}

TEST(Http3ServerConnectionTest, ServerReadBodyReturnsFinWithLastData) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList request_headers{
                {":method", "POST"}, {":scheme", "https"},    {":authority", "example.com"},
                {":path", "/body"},  {"content-length", "5"},
        };

        std::vector<std::uint8_t> request;
        append_frame(request, headers_frame(request_headers));
        append_frame(request, data_frame("hello"));

        Http3BodyReadOutcome outcome = run_http3_request_body(request);

        ASSERT_TRUE(outcome.body_spec.is_content_length());
        EXPECT_EQ(outcome.body_spec.content_length(), 5U);
        EXPECT_EQ(outcome.first_error, fiber::common::IoErr::None);
        EXPECT_EQ(outcome.first_body, "hello");
        EXPECT_TRUE(outcome.first_complete);
        EXPECT_EQ(outcome.second_error, fiber::common::IoErr::None);
        EXPECT_TRUE(outcome.second_body.empty());
        EXPECT_TRUE(outcome.second_complete);
        EXPECT_TRUE(outcome.trailers_complete);
    });
}

TEST(Http3ServerConnectionTest, ServerReadBodyReturnsDelayedFinSeparately) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList request_headers{
                {":method", "POST"}, {":scheme", "https"},    {":authority", "example.com"},
                {":path", "/body"},  {"content-length", "5"},
        };

        std::vector<std::uint8_t> request;
        append_frame(request, headers_frame(request_headers));
        append_frame(request, data_frame("hello"));

        Http3BodyReadOutcome outcome = run_http3_request_body(request, true);

        ASSERT_TRUE(outcome.body_spec.is_content_length());
        EXPECT_EQ(outcome.body_spec.content_length(), 5U);
        EXPECT_EQ(outcome.first_error, fiber::common::IoErr::None);
        EXPECT_EQ(outcome.first_body, "hello");
        EXPECT_FALSE(outcome.first_complete);
        EXPECT_EQ(outcome.second_error, fiber::common::IoErr::None);
        EXPECT_TRUE(outcome.second_body.empty());
        EXPECT_TRUE(outcome.second_complete);
        EXPECT_TRUE(outcome.trailers_complete);
    });
}

TEST(Http3ServerConnectionTest, ServerReadBodyReturnsFinWithFullProxyChunk) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList request_headers{
                {":method", "POST"}, {":scheme", "https"},        {":authority", "example.com"},
                {":path", "/body"},  {"content-length", "65536"},
        };
        const std::string body(std::size_t{64} * 1024, 'x');

        std::vector<std::uint8_t> request;
        append_frame(request, headers_frame(request_headers));
        append_frame(request, data_frame(body));

        Http3BodyReadOutcome outcome = run_http3_request_body(request, false, static_cast<std::size_t>(64 * 1024),
                                                              static_cast<std::size_t>(128 * 1024));

        ASSERT_TRUE(outcome.body_spec.is_content_length());
        EXPECT_EQ(outcome.body_spec.content_length(), body.size());
        EXPECT_EQ(outcome.first_error, fiber::common::IoErr::None);
        EXPECT_EQ(outcome.first_body, body);
        EXPECT_TRUE(outcome.first_complete);
        EXPECT_EQ(outcome.second_error, fiber::common::IoErr::None);
        EXPECT_TRUE(outcome.second_body.empty());
        EXPECT_TRUE(outcome.second_complete);
        EXPECT_TRUE(outcome.trailers_complete);
    });
}

TEST(Http3ServerConnectionTest, ServerReadBodyRejectsFinInsideDataPayload) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList request_headers{
                {":method", "POST"},
                {":scheme", "https"},
                {":authority", "example.com"},
                {":path", "/body"},
        };

        std::vector<std::uint8_t> request = headers_frame(request_headers);
        append_varint(request, static_cast<std::uint64_t>(fiber::http::Http3FrameType::Data));
        append_varint(request, 10);
        request.insert(request.end(), {'h', 'e', 'l', 'l', 'o'});

        Http3BodyReadOutcome outcome = run_http3_request_body(request);

        EXPECT_EQ(outcome.first_error, fiber::common::IoErr::Invalid);
        EXPECT_TRUE(outcome.first_body.empty());
        EXPECT_FALSE(outcome.first_complete);
    });
}

TEST(Http3ServerConnectionTest, ServerReadBodyRejectsBodyExceedingContentLength) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList request_headers{
                {":method", "POST"}, {":scheme", "https"},    {":authority", "example.com"},
                {":path", "/body"},  {"content-length", "5"},
        };

        std::vector<std::uint8_t> request;
        append_frame(request, headers_frame(request_headers));
        append_frame(request, data_frame("hello world"));

        Http3BodyReadOutcome outcome = run_http3_request_body(request);

        EXPECT_EQ(outcome.first_error, fiber::common::IoErr::Invalid);
        EXPECT_TRUE(outcome.first_body.empty());
        EXPECT_FALSE(outcome.first_complete);
    });
}

TEST(Http3ServerConnectionTest, ServerReadBodyRejectsMultiFrameBodyExceedingContentLength) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList request_headers{
                {":method", "POST"}, {":scheme", "https"},    {":authority", "example.com"},
                {":path", "/body"},  {"content-length", "5"},
        };

        std::vector<std::uint8_t> request;
        append_frame(request, headers_frame(request_headers));
        append_frame(request, data_frame("hel"));
        append_frame(request, data_frame("lo!"));

        Http3BodyReadOutcome outcome = run_http3_request_body(request);

        EXPECT_EQ(outcome.first_error, fiber::common::IoErr::None);
        EXPECT_EQ(outcome.first_body, "hel");
        EXPECT_FALSE(outcome.first_complete);
        EXPECT_EQ(outcome.second_error, fiber::common::IoErr::Invalid);
        EXPECT_FALSE(outcome.second_complete);
    });
}

TEST(Http3ServerConnectionTest, ServerReadBodyRejectsTruncatedBodyWithFin) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList request_headers{
                {":method", "POST"}, {":scheme", "https"},    {":authority", "example.com"},
                {":path", "/body"},  {"content-length", "5"},
        };

        std::vector<std::uint8_t> request;
        append_frame(request, headers_frame(request_headers));
        append_frame(request, data_frame("hel"));

        Http3BodyReadOutcome outcome = run_http3_request_body(request);

        EXPECT_EQ(outcome.first_error, fiber::common::IoErr::Invalid);
        EXPECT_FALSE(outcome.first_complete);
    });
}

TEST(Http3ServerConnectionTest, ServerReadBodyRejectsZeroBodyWhenContentLengthNonZero) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList request_headers{
                {":method", "POST"}, {":scheme", "https"},    {":authority", "example.com"},
                {":path", "/body"},  {"content-length", "5"},
        };

        std::vector<std::uint8_t> request = headers_frame(request_headers);

        Http3BodyReadOutcome outcome = run_http3_request_body(request);

        EXPECT_EQ(outcome.first_error, fiber::common::IoErr::Invalid);
        EXPECT_FALSE(outcome.first_complete);
    });
}

TEST(Http3ServerConnectionTest, ServerReadBodyRejectsTruncatedBodyBeforeTrailers) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList request_headers{
                {":method", "POST"}, {":scheme", "https"},    {":authority", "example.com"},
                {":path", "/body"},  {"content-length", "5"},
        };
        HeaderList trailers{{"digest", "sha-256=xyz"}};

        std::vector<std::uint8_t> request;
        append_frame(request, headers_frame(request_headers));
        append_frame(request, data_frame("hel"));
        append_frame(request, headers_frame(trailers));

        Http3BodyReadOutcome outcome = run_http3_request_body(request);

        EXPECT_EQ(outcome.first_error, fiber::common::IoErr::None);
        EXPECT_EQ(outcome.first_body, "hel");
        EXPECT_FALSE(outcome.first_complete);
        EXPECT_EQ(outcome.second_error, fiber::common::IoErr::Invalid);
        EXPECT_FALSE(outcome.second_complete);
        EXPECT_FALSE(outcome.trailers_complete);
    });
}

TEST(Http3ServerConnectionTest, ServerReadBodyParsesTrailersBeforeComplete) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList request_headers{
                {":method", "POST"},
                {":scheme", "https"},
                {":authority", "example.com"},
                {":path", "/trailers"},
        };
        HeaderList trailers{{"digest", "sha-256=xyz"}};

        std::vector<std::uint8_t> request;
        append_frame(request, headers_frame(request_headers));
        append_frame(request, data_frame("hello"));
        append_frame(request, headers_frame(trailers));

        Http3BodyReadOutcome outcome = run_http3_request_body(request);

        EXPECT_EQ(outcome.first_error, fiber::common::IoErr::None);
        EXPECT_EQ(outcome.first_body, "hello");
        EXPECT_FALSE(outcome.first_complete);
        EXPECT_EQ(outcome.second_error, fiber::common::IoErr::None);
        EXPECT_TRUE(outcome.second_body.empty());
        EXPECT_TRUE(outcome.second_complete);
        EXPECT_TRUE(outcome.trailers_complete);
        EXPECT_EQ(outcome.trailer_value, "sha-256=xyz");
    });
}

TEST(Http3ServerConnectionTest, ServerReadBodyCompletesEmptyBodyWithTrailers) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList request_headers{
                {":method", "POST"},
                {":scheme", "https"},
                {":authority", "example.com"},
                {":path", "/empty-trailers"},
        };
        HeaderList trailers{{"digest", "sha-256=empty"}};

        std::vector<std::uint8_t> request;
        append_frame(request, headers_frame(request_headers));
        append_frame(request, headers_frame(trailers));

        Http3BodyReadOutcome outcome = run_http3_request_body(request);

        EXPECT_EQ(outcome.first_error, fiber::common::IoErr::None);
        EXPECT_TRUE(outcome.first_body.empty());
        EXPECT_TRUE(outcome.first_complete);
        EXPECT_EQ(outcome.second_error, fiber::common::IoErr::None);
        EXPECT_TRUE(outcome.second_complete);
        EXPECT_TRUE(outcome.trailers_complete);
        EXPECT_EQ(outcome.trailer_value, "sha-256=empty");
    });
}

TEST(Http3ServerConnectionTest, ServerReadBodyRejectsTrailersOnConnectStream) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList request_headers{
                {":method", "CONNECT"},
                {":authority", "example.com:443"},
        };
        HeaderList trailers{{"digest", "sha-256=xyz"}};

        std::vector<std::uint8_t> request;
        append_frame(request, headers_frame(request_headers));
        append_frame(request, data_frame("hello"));
        append_frame(request, headers_frame(trailers));

        Http3BodyReadOutcome outcome = run_http3_request_body(request);

        EXPECT_TRUE(outcome.body_spec.is_raw());
        EXPECT_EQ(outcome.first_error, fiber::common::IoErr::None);
        EXPECT_EQ(outcome.first_body, "hello");
        EXPECT_FALSE(outcome.first_complete);
        EXPECT_EQ(outcome.second_error, fiber::common::IoErr::Invalid);
        EXPECT_FALSE(outcome.trailers_complete);
        EXPECT_TRUE(outcome.trailer_value.empty());
    });
}

TEST(Http3ServerConnectionTest, ServerReadBodyRejectsPseudoHeaderInTrailers) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList request_headers{
                {":method", "POST"},
                {":scheme", "https"},
                {":authority", "example.com"},
                {":path", "/bad-trailer"},
        };
        HeaderList trailers{{":path", "/not-allowed"}};

        std::vector<std::uint8_t> request;
        append_frame(request, headers_frame(request_headers));
        append_frame(request, data_frame("hello"));
        append_frame(request, headers_frame(trailers));

        Http3BodyReadOutcome outcome = run_http3_request_body(request);

        EXPECT_EQ(outcome.first_error, fiber::common::IoErr::None);
        EXPECT_EQ(outcome.first_body, "hello");
        EXPECT_FALSE(outcome.first_complete);
        EXPECT_EQ(outcome.second_error, fiber::common::IoErr::Invalid);
        EXPECT_FALSE(outcome.trailers_complete);
    });
}


namespace {
void check_startup_drain(bool block_stream_credit) {
    fiber::event::EventLoopGroup group(1);
    group.start();
    auto options = fiber::test::quic_options();
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ServerFixture fixture(endpoint.get(), options);
    auto &h3 = fixture.connection();
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        auto params = valid_peer_transport_params(options);
        if (block_stream_credit) {
            params.initial_max_streams_uni = 0;
        } else {
            params.initial_max_stream_data_uni = 1;
        }
        EXPECT_TRUE(h3.quic().apply_peer_transport_params(params));
        EXPECT_TRUE(h3.quic().mark_established());
        h3.start();
        co_await fiber::async::sleep(1ms);
        EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Starting);
        h3.graceful_shutdown();
        co_await fiber::async::sleep(1ms);
        EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Draining);
        EXPECT_TRUE(h3.quic().accepting_new_streams());
        if (block_stream_credit) {
            EXPECT_TRUE(h3.quic().recv_max_streams_frame({.limit = 8, .bidirectional = false}));
        } else {
            EXPECT_TRUE(h3.quic().recv_max_stream_data_frame({.id = 3, .limit = 1024}));
        }
        co_await h3.wait_closed();
        EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::NoError);
        EXPECT_TRUE(h3.quic().closing());
        done.set_value();
    });
    ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
    fixture.finish();
    group.stop();
    group.join();
}
} // namespace
TEST(Http3ServerConnectionTest, DrainWaitsForStartupStreamCredit) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) { check_startup_drain(true); });
}
TEST(Http3ServerConnectionTest, DrainWaitsForSettingsWriteToFinish) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) { check_startup_drain(false); });
}

TEST(Http3ServerConnectionTest, CloseCancelsStartupBeforeStreamCreditArrives) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();
        auto options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerFixture fixture(endpoint.get(), options);
        auto &h3 = fixture.connection();
        std::promise<void> done;
        auto future = done.get_future();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            auto params = valid_peer_transport_params(options);
            params.initial_max_streams_uni = 0;
            EXPECT_TRUE(h3.quic().apply_peer_transport_params(params));
            EXPECT_TRUE(h3.quic().mark_established());
            h3.start();
            co_await fiber::async::sleep(1ms);
            h3.close(fiber::http::Http3ErrorCode::RequestCancelled);
            co_await h3.wait_closed();
            EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Closed);
            EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::RequestCancelled);
            EXPECT_EQ(h3.quic().active_stream_count(), 0U);
            done.set_value();
        });
        ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, ServerRejectsPushStreamWithStreamCreationError) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();
        auto options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerFixture fixture(endpoint.get(), options);
        auto &h3 = fixture.connection();
        ASSERT_TRUE(start_h3_on_loop(group.at(0), h3.quic(), options, h3).ok);

        auto push = uni_stream_type(fiber::http::Http3StreamType::Push);
        append_varint(push, 0);
        std::promise<void> done;
        auto future = done.get_future();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            return feed_stream_then_wait_closed(&h3.quic(), &h3, &push, 2, &done);
        });

        ASSERT_EQ(future.wait_for(2s), std::future_status::ready);
        EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::StreamCreationError);

        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, GracefulShutdownRejectsNewRequestStreams) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();
        auto options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerRequestContext ctx;
        auto invoked = std::make_shared<std::promise<void>>();
        auto invoked_future = invoked->get_future();
        ctx.handler = [invoked](fiber::http::HttpExchange &) -> fiber::async::Task<void> {
            invoked->set_value();
            co_return;
        };
        ServerFixture fixture(endpoint.get(), options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();

        std::promise<void> done;
        auto future = done.get_future();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            // One byte of uni stream data keeps the drain task waiting in the
            // startup join, so the rejection below races nothing.
            auto params = valid_peer_transport_params(options);
            params.initial_max_stream_data_uni = 1;
            EXPECT_TRUE(h3.quic().apply_peer_transport_params(params));
            EXPECT_TRUE(h3.quic().mark_established());
            h3.start();
            co_await fiber::async::sleep(1ms);
            EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Starting);
            h3.graceful_shutdown();
            co_await fiber::async::sleep(1ms);
            EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Draining);

            HeaderList headers{
                    {":method", "GET"},
                    {":scheme", "https"},
                    {":authority", "example.com"},
                    {":path", "/"},
            };
            auto request = headers_frame(headers);
            feed_stream(h3.quic(), 4, request, true);
            co_await fiber::async::sleep(20ms);
            EXPECT_EQ(h3.active_server_request_count(), 0U);

            EXPECT_TRUE(h3.quic().recv_max_stream_data_frame({.id = 3, .limit = 1024}));
            co_await h3.wait_closed();
            EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Closed);
            EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::NoError);
            done.set_value();
        });

        ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
        EXPECT_EQ(invoked_future.wait_for(0ms), std::future_status::timeout);

        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, DrainWaitsForBlockedResponseDeliveryBeforeSettlingCount) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        constexpr std::size_t kBodySize = 256;
        fiber::event::EventLoopGroup group(1);
        group.start();
        auto options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerRequestContext ctx;
        auto handler_started = std::make_shared<std::promise<void>>();
        auto written = std::make_shared<std::promise<fiber::common::IoResult<std::size_t>>>();
        auto written_future = written->get_future();
        ctx.handler = [handler_started, written,
                       kBodySize](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            handler_started->set_value();
            auto header = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .headers = nullptr,
                    .body = fiber::http::HttpBodySpec::ContentLength(kBodySize),
                    .end_stream = false,
            });
            if (!header) {
                written->set_value(std::unexpected(header.error()));
                co_return;
            }
            fiber::mem::IoBuf body = fiber::mem::IoBuf::allocate(kBodySize);
            if (!body) {
                written->set_value(std::unexpected(fiber::common::IoErr::NoMem));
                co_return;
            }
            std::memset(body.writable_data(), 'x', kBodySize);
            body.commit(kBodySize);
            fiber::mem::IoBufChain chunk;
            if (!chunk.append(std::move(body))) {
                written->set_value(std::unexpected(fiber::common::IoErr::NoMem));
                co_return;
            }
            chunk.mark_complete();
            written->set_value(co_await exchange.write_all(std::move(chunk)));
        };

        ServerFixture fixture(endpoint.get(), options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();

        // Stream data credit covers the response header but not the body, so
        // delivery blocks on flow control after the handler has started.
        auto start = start_h3_on_loop(group.at(0), h3.quic(), options, h3, 16);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        std::promise<void> done;
        auto future = done.get_future();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            HeaderList headers{
                    {":method", "GET"},
                    {":scheme", "https"},
                    {":authority", "example.com"},
                    {":path", "/blocked"},
            };
            auto request = headers_frame(headers);
            feed_stream(h3.quic(), 0, request, true);
            co_await fiber::async::sleep(20ms);
            EXPECT_EQ(h3.active_server_request_count(), 1U);
            EXPECT_EQ(written_future.wait_for(0ms), std::future_status::timeout);

            // The request FIN was fed above; the read direction has ended, yet the
            // count only settles with Request destruction after the delivery.
            h3.graceful_shutdown();
            co_await fiber::async::sleep(20ms);
            EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Draining);
            EXPECT_EQ(h3.active_server_request_count(), 1U);
            EXPECT_EQ(written_future.wait_for(0ms), std::future_status::timeout);

            EXPECT_TRUE(h3.quic().recv_max_stream_data_frame({.id = 0, .limit = 4096}));
            co_await fiber::async::sleep(20ms);
            // The write returned and the handler finished, but the test peer never
            // ACKs, so QUIC has not delivered the response and the count must not
            // settle yet: neither handler return nor write return means delivered.
            EXPECT_EQ(written_future.wait_for(0ms), std::future_status::ready);
            auto body = written_future.get();
            EXPECT_TRUE(body.has_value()) << static_cast<int>(body.error());
            EXPECT_EQ(body.value_or(0), kBodySize);
            EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Draining);
            EXPECT_EQ(h3.active_server_request_count(), 1U);

            // Retirement of the still-unacked stream only happens on teardown.
            h3.close();
            co_await h3.wait_closed();
            EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Closed);
            EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::NoError);
            EXPECT_EQ(h3.active_server_request_count(), 0U);
            done.set_value();
        });

        ASSERT_EQ(future.wait_for(5s), std::future_status::ready);

        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, AcceptsRequestStreamWhileStarting) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();
        auto options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerRequestContext ctx;
        auto invoked = std::make_shared<std::promise<void>>();
        auto invoked_future = invoked->get_future();
        ctx.handler = [invoked](fiber::http::HttpExchange &) -> fiber::async::Task<void> {
            invoked->set_value();
            co_return;
        };
        ServerFixture fixture(endpoint.get(), options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();

        std::promise<void> done;
        auto future = done.get_future();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            // No uni stream credit yet: startup stays in Starting while a request
            // stream arrives and must still be admitted and dispatched.
            auto params = valid_peer_transport_params(options);
            params.initial_max_streams_uni = 0;
            EXPECT_TRUE(h3.quic().apply_peer_transport_params(params));
            EXPECT_TRUE(h3.quic().mark_established());
            h3.start();
            co_await fiber::async::sleep(1ms);
            EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Starting);

            HeaderList headers{
                    {":method", "GET"},
                    {":scheme", "https"},
                    {":authority", "example.com"},
                    {":path", "/during-startup"},
            };
            auto request = headers_frame(headers);
            feed_stream(h3.quic(), 0, request, true);
            co_await fiber::async::sleep(20ms);
            EXPECT_EQ(invoked_future.wait_for(0ms), std::future_status::ready);
            EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Starting);

            EXPECT_TRUE(h3.quic().recv_max_streams_frame({.limit = 8, .bidirectional = false}));
            co_await h3.wait_started();
            EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Running);
            done.set_value();
        });

        ASSERT_EQ(future.wait_for(5s), std::future_status::ready);

        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, HeaderTimeoutClosesStalledEmptyAndPartialRequestStreams) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();
        auto options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerRequestContext ctx;
        ctx.options.header_timeout = 100ms;
        ctx.options.idle_connection_timeout = 5s;
        std::atomic<int> invoked{0};
        auto follow_up_done = std::make_shared<std::promise<void>>();
        auto follow_up_future = follow_up_done->get_future();
        ctx.handler = [&invoked, follow_up_done](fiber::http::HttpExchange &) -> fiber::async::Task<void> {
            if (invoked.fetch_add(1, std::memory_order_relaxed) == 0) {
                follow_up_done->set_value();
            }
            co_return;
        };
        ServerFixture fixture(endpoint.get(), options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();
        auto start = start_h3_on_loop(group.at(0), h3.quic(), options, h3);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        std::promise<void> done;
        auto future = done.get_future();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            // Stream 0: empty open request stream (no frame bytes, no FIN).
            const std::vector<std::uint8_t> empty{};
            feed_stream(h3.quic(), 0, empty, false);

            // Stream 4: truncated HEADERS frame header claiming 32 bytes of payload.
            const std::vector<std::uint8_t> partial_headers{
                    static_cast<std::uint8_t>(fiber::http::Http3FrameType::Headers), 0x20, 0x00};
            feed_stream(h3.quic(), 4, partial_headers, false);

            EXPECT_EQ(h3.active_server_request_count(), 2U);
            EXPECT_FALSE(h3.idle_timer_armed());

            for (int i = 0; i < 100 && h3.active_server_request_count() != 0; ++i) {
                co_await fiber::async::sleep(10ms);
            }
            EXPECT_EQ(h3.active_server_request_count(), 0U);
            EXPECT_EQ(invoked.load(), 0);
            EXPECT_EQ(h3.quic().find_stream(0), nullptr);
            EXPECT_EQ(h3.quic().find_stream(4), nullptr);
            EXPECT_TRUE(h3.idle_timer_armed());

            // Connection stays usable after timed-out streams are retired.
            HeaderList headers{
                    {":method", "GET"},
                    {":scheme", "https"},
                    {":authority", "example.com"},
                    {":path", "/after-timeout"},
            };
            auto request = headers_frame(headers);
            feed_stream(h3.quic(), 8, request, true);
            done.set_value();
        });

        ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
        EXPECT_EQ(follow_up_future.wait_for(2s), std::future_status::ready);
        EXPECT_EQ(invoked.load(), 1);

        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, HeaderTimeoutCapsTotalTimeAcrossSlowUnknownAndHeaderFrames) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();
        auto options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerRequestContext ctx;
        ctx.options.header_timeout = 120ms;
        std::atomic<int> invoked{0};
        ctx.handler = [&invoked](fiber::http::HttpExchange &) -> fiber::async::Task<void> {
            invoked.fetch_add(1, std::memory_order_relaxed);
            co_return;
        };
        ServerFixture fixture(endpoint.get(), options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();
        auto start = start_h3_on_loop(group.at(0), h3.quic(), options, h3);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        std::promise<void> done;
        auto future = done.get_future();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            std::vector<std::uint8_t> wire;
            // Preceding unknown frame (type 0x21, 6-byte payload) + valid HEADERS frame.
            append_varint(wire, 0x21);
            append_varint(wire, 6);
            wire.insert(wire.end(), 6, 0x41);
            append_frame(wire, headers_frame({
                                       {":method", "GET"},
                                       {":scheme", "https"},
                                       {":authority", "example.com"},
                                       {":path", "/slowloris"},
                               }));

            // Trickle 1 byte every 30ms: each gap is well below header_timeout (120ms),
            // so only a total deadline catches this stream.
            std::size_t sent = 0;
            while (sent < wire.size()) {
                const std::vector<std::uint8_t> one{wire[sent]};
                const bool fin = sent + 1 == wire.size();
                feed_stream(h3.quic(), 0, one, fin, sent);
                ++sent;
                co_await fiber::async::sleep(30ms);
                if (h3.active_server_request_count() == 0) {
                    break;
                }
            }
            EXPECT_EQ(h3.active_server_request_count(), 0U);
            EXPECT_LT(sent, wire.size());
            EXPECT_EQ(invoked.load(), 0);
            done.set_value();
        });

        ASSERT_EQ(future.wait_for(5s), std::future_status::ready);

        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, HeaderTimeoutDisabledAllowsDelayedHeaders) {
    for (const auto disabled_value: {0ms, std::chrono::milliseconds::max()}) {
        ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
            fiber::event::EventLoopGroup group(1);
            group.start();
            auto options = fiber::test::quic_options();
            fiber::test::QuicTestEndpoint endpoint(group.at(0));
            ServerRequestContext ctx;
            ctx.options.header_timeout = disabled_value;
            auto invoked = std::make_shared<std::promise<void>>();
            auto invoked_future = invoked->get_future();
            ctx.handler = [invoked](fiber::http::HttpExchange &) -> fiber::async::Task<void> {
                invoked->set_value();
                co_return;
            };
            ServerFixture fixture(endpoint.get(), options, ctx.options, ctx.handler);
            auto &h3 = fixture.connection();
            auto start = start_h3_on_loop(group.at(0), h3.quic(), options, h3);
            ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

            std::promise<void> done;
            auto future = done.get_future();
            fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
                auto request = headers_frame({
                        {":method", "GET"},
                        {":scheme", "https"},
                        {":authority", "example.com"},
                        {":path", "/disabled-timeout"},
                });
                EXPECT_GT(request.size(), 2U);
                if (request.size() <= 2U) {
                    done.set_value();
                    co_return;
                }
                const std::vector<std::uint8_t> first(request.begin(), request.begin() + 2);
                const std::vector<std::uint8_t> rest(request.begin() + 2, request.end());
                feed_stream(h3.quic(), 0, first, false, 0);
                co_await fiber::async::sleep(50ms);
                EXPECT_EQ(h3.active_server_request_count(), 1U);
                feed_stream(h3.quic(), 0, rest, true, first.size());
                done.set_value();
            });

            ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
            EXPECT_EQ(invoked_future.wait_for(2s), std::future_status::ready);

            fixture.finish();
            group.stop();
            group.join();
        });
    }
}

TEST(Http3ServerConnectionTest, TrailerReadRespectsCallerReadBodyTimeout) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();
        auto options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerRequestContext ctx;
        ctx.options.header_timeout = 5s;

        struct TrailerTimeoutOutcome {
            fiber::common::IoErr first_error = fiber::common::IoErr::None;
            std::string first_body;
            fiber::common::IoErr second_error = fiber::common::IoErr::None;
        };
        auto outcome_promise = std::make_shared<std::promise<TrailerTimeoutOutcome>>();
        auto outcome_future = outcome_promise->get_future();
        ctx.handler = [outcome_promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            TrailerTimeoutOutcome outcome;
            auto first = co_await exchange.read_body(64, 1s);
            if (!first) {
                outcome.first_error = first.error();
                outcome_promise->set_value(std::move(outcome));
                co_return;
            }
            auto bytes = chain_to_bytes(std::move(*first));
            outcome.first_body.assign(reinterpret_cast<const char *>(bytes.data()), bytes.size());

            auto second = co_await exchange.read_body(64, 100ms);
            if (!second) {
                outcome.second_error = second.error();
            }
            outcome_promise->set_value(std::move(outcome));
            co_return;
        };
        ServerFixture fixture(endpoint.get(), options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();
        auto start = start_h3_on_loop(group.at(0), h3.quic(), options, h3);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        std::promise<void> fed;
        auto fed_future = fed.get_future();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            std::vector<std::uint8_t> request = headers_frame({
                    {":method", "POST"},
                    {":scheme", "https"},
                    {":authority", "example.com"},
                    {":path", "/trailer-timeout"},
            });
            append_frame(request, data_frame("abc"));
            // Start a HEADERS trailer frame claiming 32 bytes, send only 1 byte of payload, no FIN.
            request.push_back(static_cast<std::uint8_t>(fiber::http::Http3FrameType::Headers));
            request.push_back(0x20);
            request.push_back(0x00);
            feed_stream(h3.quic(), 0, request, false, 0);
            fed.set_value();
            co_return;
        });

        ASSERT_EQ(fed_future.wait_for(2s), std::future_status::ready);
        ASSERT_EQ(outcome_future.wait_for(2s), std::future_status::ready);
        auto outcome = outcome_future.get();
        EXPECT_EQ(outcome.first_error, fiber::common::IoErr::None);
        EXPECT_EQ(outcome.first_body, "abc");
        EXPECT_EQ(outcome.second_error, fiber::common::IoErr::TimedOut);

        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, ServerAdvertisesDefaultHeaderLimitAndRejectsOversizedFieldOrList) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        // Default options match unified 32 KiB field / 136 KiB list policy.
        const fiber::http::Http3ServerOptions defaults{};
        EXPECT_EQ(defaults.max_header_field_size, fiber::http::kDefaultMaxHeaderFieldSize);
        EXPECT_EQ(defaults.max_header_list_size, fiber::http::kDefaultMaxHeaderListSize);

        fiber::event::EventLoopGroup group(1);
        group.start();
        auto options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerRequestContext ctx;
        ctx.options.max_header_field_size = 64;
        ctx.options.max_header_list_size = 256;

        auto ok_paths = std::make_shared<std::vector<std::string>>();
        auto done_promise = std::make_shared<std::promise<void>>();
        auto done_future = done_promise->get_future();
        ctx.handler = [ok_paths, done_promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            ok_paths->emplace_back(exchange.uri().path);
            auto sent = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 204,
                    .body = fiber::http::ResponseBodySpec::None(),
                    .end_stream = true,
            });
            EXPECT_TRUE(sent.has_value());
            done_promise->set_value();
            co_return;
        };
        ServerFixture fixture(endpoint.get(), options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();
        EXPECT_EQ(h3.local_settings().max_field_section_size, 256U);
        auto start = start_h3_on_loop(group.at(0), h3.quic(), options, h3);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        std::promise<void> fed;
        auto fed_future = fed.get_future();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            // Stream 0: single header field name(5) + value(60) = 65 > 64.
            feed_stream(h3.quic(), 0,
                        headers_frame({
                                {":method", "GET"},
                                {":scheme", "https"},
                                {":authority", "example.com"},
                                {":path", "/field-too-large"},
                                {"x-big", std::string(60, 'a')},
                        }),
                        true, 0);
            // Stream 4: total uncompressed field section > 256.
            feed_stream(h3.quic(), 4,
                        headers_frame({
                                {":method", "GET"},
                                {":scheme", "https"},
                                {":authority", "example.com"},
                                {":path", "/list-too-large"},
                                {"x-1", std::string(40, 'b')},
                                {"x-2", std::string(40, 'c')},
                                {"x-3", std::string(40, 'd')},
                        }),
                        true, 0);
            // Stream 8: valid request on the same connection still succeeds.
            feed_stream(h3.quic(), 8,
                        headers_frame({
                                {":method", "GET"},
                                {":scheme", "https"},
                                {":authority", "example.com"},
                                {":path", "/ok"},
                        }),
                        true, 0);
            fed.set_value();
            co_return;
        });

        ASSERT_EQ(fed_future.wait_for(2s), std::future_status::ready);
        ASSERT_EQ(done_future.wait_for(2s), std::future_status::ready);
        ASSERT_EQ(ok_paths->size(), 1U);
        EXPECT_EQ((*ok_paths)[0], "/ok");

        fixture.finish();
        group.stop();
        group.join();
    });
}

namespace {
void check_server_connection_destroyed_before_attach(bool wait_for_gate_park) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    fiber::http::Http3ServerOptions http_options{};
    fiber::http::HttpHandler handler = [](fiber::http::HttpExchange &) -> fiber::async::Task<void> { co_return; };

    std::promise<void> closed_promise;
    auto closed_future = closed_promise.get_future();
    static const fiber::http::Http3ServerConnection::Ops ops{
            [](void *owner, fiber::http::Http3ServerConnection &) noexcept {
                static_cast<std::promise<void> *>(owner)->set_value();
            }};

    fiber::http::Http3ServerConnection *raw_conn = nullptr;
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        raw_conn = fiber::http::Http3ServerConnection::create(endpoint.get(), quic_options, handler, http_options,
                                                              &closed_promise, ops);
        EXPECT_NE(raw_conn, nullptr);
        if (raw_conn == nullptr) {
            closed_promise.set_value();
            co_return;
        }
        raw_conn->start();
        if (wait_for_gate_park) {
            co_await fiber::async::sleep(10ms);
        }
        // Trigger on_detached without close()/mark_closed(), mirroring a failed
        // CID registration in QuicUdpEndpoint::create_connection().
        fiber::http::Http3ServerConnectionTestAccess::notify_detached(*raw_conn);
    });

    const auto status = closed_future.wait_for(300ms);
    EXPECT_EQ(status, std::future_status::ready);
    if (status != std::future_status::ready && raw_conn != nullptr) {
        // Recover so the test process exits cleanly instead of hanging on teardown.
        fiber::async::spawn(group.at(0), [raw_conn]() -> fiber::async::DetachedTask {
            raw_conn->close();
            co_return;
        });
        ASSERT_EQ(closed_future.wait_for(2s), std::future_status::ready);
    }

    group.stop();
    group.join();
}
} // namespace

TEST(Http3ServerConnectionTest, DestroyConnectionBeforeAttachCancelsQueuedStart) {
    check_server_connection_destroyed_before_attach(false);
}

TEST(Http3ServerConnectionTest, DestroyConnectionWhileStartParkedInGateCancelsCleanly) {
    check_server_connection_destroyed_before_attach(true);
}

namespace {
void check_server_connection_error_on_request_stream(const std::vector<std::uint8_t> &request,
                                                     fiber::http::Http3ErrorCode expected_error,
                                                     bool read_body_in_handler = false) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ServerRequestContext ctx;
    auto handler_called = std::make_shared<std::atomic<bool>>(false);
    auto body_done = std::make_shared<std::promise<fiber::common::IoErr>>();
    auto body_future = body_done->get_future();
    ctx.handler = [handler_called, body_done,
                   read_body_in_handler](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
        handler_called->store(true);
        if (read_body_in_handler) {
            auto chunk = co_await exchange.read_body(64, 1s);
            body_done->set_value(chunk ? fiber::common::IoErr::None : chunk.error());
        }
        co_return;
    };

    ServerFixture fixture(endpoint.get(), quic_options, ctx.options, ctx.handler);
    auto &h3 = fixture.connection();
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    std::promise<void> fed;
    auto fed_future = fed.get_future();
    fiber::async::spawn(group.at(0), [&quic, &request, &fed]() -> fiber::async::DetachedTask {
        feed_stream(quic, 0, request, true, 0);
        co_await fiber::async::sleep(20ms);
        fed.set_value();
    });

    ASSERT_EQ(fed_future.wait_for(2s), std::future_status::ready);
    if (read_body_in_handler) {
        ASSERT_EQ(body_future.wait_for(2s), std::future_status::ready);
        EXPECT_NE(body_future.get(), fiber::common::IoErr::None);
    } else {
        EXPECT_FALSE(handler_called->load());
    }
    EXPECT_TRUE(h3.closing());
    EXPECT_EQ(h3.close_error(), expected_error);

    fixture.finish();
    group.stop();
    group.join();
}
} // namespace

TEST(Http3ServerConnectionTest, ServerClosesConnectionOnHttp2ReservedFramesOnRequestStream) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        for (const std::uint64_t reserved_type: {0x02ULL, 0x06ULL, 0x08ULL, 0x09ULL}) {
            SCOPED_TRACE(reserved_type);
            std::vector<std::uint8_t> request;
            append_varint(request, reserved_type);
            append_varint(request, 0);
            append_frame(request, headers_frame({
                                          {":method", "GET"},
                                          {":scheme", "https"},
                                          {":authority", "example.com"},
                                          {":path", "/reserved"},
                                  }));
            check_server_connection_error_on_request_stream(request, fiber::http::Http3ErrorCode::FrameUnexpected);
        }
    });
}

TEST(Http3ServerConnectionTest, ServerClosesConnectionOnRequestStreamConnectionErrors) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        {
            SCOPED_TRACE("SETTINGS on request stream");
            std::vector<std::uint8_t> request;
            append_varint(request, static_cast<std::uint64_t>(fiber::http::Http3FrameType::Settings));
            append_varint(request, 0);
            check_server_connection_error_on_request_stream(request, fiber::http::Http3ErrorCode::FrameUnexpected);
        }
        {
            SCOPED_TRACE("DATA before HEADERS on request stream");
            std::vector<std::uint8_t> request = data_frame("early");
            check_server_connection_error_on_request_stream(request, fiber::http::Http3ErrorCode::FrameUnexpected);
        }
        {
            SCOPED_TRACE("Malformed QPACK HEADERS on request stream");
            std::vector<std::uint8_t> request;
            append_varint(request, static_cast<std::uint64_t>(fiber::http::Http3FrameType::Headers));
            append_varint(request, 2);
            // Non-zero Required Insert Count violates static-only QPACK.
            request.push_back(0x01);
            request.push_back(0x00);
            check_server_connection_error_on_request_stream(request,
                                                            fiber::http::Http3ErrorCode::QpackDecompressionFailed);
        }
        {
            SCOPED_TRACE("HTTP/2 reserved frame during body read");
            std::vector<std::uint8_t> request = headers_frame({
                    {":method", "POST"},
                    {":scheme", "https"},
                    {":authority", "example.com"},
                    {":path", "/body-reserved"},
            });
            append_varint(request, 0x06ULL);
            append_varint(request, 0);
            check_server_connection_error_on_request_stream(request, fiber::http::Http3ErrorCode::FrameUnexpected,
                                                            true);
        }
    });
}

TEST(Http3ServerConnectionTest, ServerRequestAcceptsValidTokenHeaderNamesAndMethods) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        struct TokenSnapshot {
            std::string method_view;
            std::string req_id;
            std::string custom_tag;
            std::string flag;
        };

        fiber::event::EventLoopGroup group(1);
        group.start();
        fiber::quic::QuicConnection::Options quic_options{};
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerRequestContext ctx;
        auto snapshot_promise = std::make_shared<std::promise<TokenSnapshot>>();
        auto snapshot_future = snapshot_promise->get_future();
        ctx.handler = [snapshot_promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            snapshot_promise->set_value(TokenSnapshot{
                    .method_view = std::string(exchange.method_view()),
                    .req_id = std::string(exchange.request_headers().get("x_request_id")),
                    .custom_tag = std::string(exchange.request_headers().get("x.custom+tag")),
                    .flag = std::string(exchange.request_headers().get("x~flag!#$%&'*^|`")),
            });
            co_return;
        };

        ServerFixture fixture(endpoint.get(), quic_options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();
        auto &quic = h3.quic();
        auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        std::vector<std::uint8_t> request = headers_frame({
                {":method", "M2-SEARCH"},
                {":scheme", "https"},
                {":authority", "example.com"},
                {":path", "/tokens"},
                {"x_request_id", "req-42"},
                {"x.custom+tag", "ok"},
                {"x~flag!#$%&'*^|`", "val"},
        });
        std::promise<void> feed_done;
        auto feed_future = feed_done.get_future();
        fiber::async::spawn(group.at(0), [&quic, &request, &feed_done]() -> fiber::async::DetachedTask {
            return feed_request_stream_then_wait(&quic, &request, &feed_done);
        });

        ASSERT_EQ(feed_future.wait_for(2s), std::future_status::ready);
        const auto status = snapshot_future.wait_for(100ms);
        EXPECT_EQ(status, std::future_status::ready);
        if (status == std::future_status::ready) {
            auto snapshot = snapshot_future.get();
            EXPECT_EQ(snapshot.method_view, "M2-SEARCH");
            EXPECT_EQ(snapshot.req_id, "req-42");
            EXPECT_EQ(snapshot.custom_tag, "ok");
            EXPECT_EQ(snapshot.flag, "val");
        }

        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, ServerRequestRejectsProxyConnectionHeader) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        HeaderList headers{
                {":method", "GET"},
                {":scheme", "https"},
                {":authority", "example.com"},
                {":path", "/"},
                {"proxy-connection", "keep-alive"},
        };

        Http3RequestRunResult result = run_http3_request_headers(headers, false);

        EXPECT_EQ(result.handler_status, std::future_status::timeout);
    });
}

TEST(Http3ServerConnectionTest, ServerRequestRejectsAuthorityWithUserinfo) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        for (const std::string_view scheme: {"https", "http"}) {
            SCOPED_TRACE(scheme);
            HeaderList headers{
                    {":method", "GET"},
                    {":scheme", scheme},
                    {":authority", "user:pass@example.com"},
                    {":path", "/"},
            };

            Http3RequestRunResult result = run_http3_request_headers(headers, false);

            EXPECT_EQ(result.handler_status, std::future_status::timeout);
        }
    });
}

TEST(Http3ServerConnectionTest, ServerRequestValidatesAuthorityAsteriskAndNginxValues) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        {
            SCOPED_TRACE("invalid :authority characters and port");
            for (const std::string_view bad_auth: {"bad host", "example.com:99999", "a..b"}) {
                // Named on purpose: the header list only holds views and the encoder reads them below.
                const std::string authority(bad_auth);
                HeaderList headers{
                        {":method", "GET"},
                        {":scheme", "https"},
                        {":authority", authority},
                        {":path", "/"},
                };
                Http3RequestRunResult result = run_http3_request_headers(headers, false);
                EXPECT_EQ(result.handler_status, std::future_status::timeout) << bad_auth;
            }
        }
        {
            SCOPED_TRACE("GET * rejected");
            HeaderList headers{
                    {":method", "GET"},
                    {":scheme", "https"},
                    {":authority", "example.com"},
                    {":path", "*"},
            };
            Http3RequestRunResult result = run_http3_request_headers(headers, false);
            EXPECT_EQ(result.handler_status, std::future_status::timeout);
        }
        {
            SCOPED_TRACE("CR/LF/NUL beyond 16-byte SIMD lane rejected");
            const std::string prefix(20, 'v');
            for (const char bad: {'\0', '\r', '\n'}) {
                std::string value = prefix;
                value.push_back(bad);
                value.append("end");
                HeaderList headers{
                        {":method", "GET"}, {":scheme", "https"}, {":authority", "example.com"},
                        {":path", "/"},     {"x-long", value},
                };
                Http3RequestRunResult result = run_http3_request_headers(headers, false);
                EXPECT_EQ(result.handler_status, std::future_status::timeout);
            }
        }
        {
            SCOPED_TRACE("OPTIONS * and Nginx-permissive header values accepted");
            HeaderList headers{
                    {":method", "OPTIONS"},
                    {":scheme", "https"},
                    {":authority", "example.com"},
                    {":path", "*"},
                    {"x-nginx", " \tval\x7f\x80\xff "},
            };
            Http3RequestRunResult result = run_http3_request_headers(headers, false);
            EXPECT_EQ(result.handler_status, std::future_status::ready);
        }
    });
}

TEST(Http3ServerConnectionTest, ServerReadBodyRejectsForbiddenHeadersInTrailers) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        const HeaderList forbidden_trailers{
                {"connection", "close"},
                {"proxy-connection", "keep-alive"},
                {"transfer-encoding", "chunked"},
                {"content-length", "5"},
                {"te", "trailers"},
        };
        for (const auto &[name, value]: forbidden_trailers) {
            SCOPED_TRACE(name);
            HeaderList request_headers{
                    {":method", "POST"},
                    {":scheme", "https"},
                    {":authority", "example.com"},
                    {":path", "/trailers"},
            };
            std::vector<std::uint8_t> request;
            append_frame(request, headers_frame(request_headers));
            append_frame(request, data_frame("hello"));
            append_frame(request, headers_frame({{name, value}}));

            Http3BodyReadOutcome outcome = run_http3_request_body(request);

            EXPECT_EQ(outcome.first_error, fiber::common::IoErr::None);
            EXPECT_EQ(outcome.first_body, "hello");
            EXPECT_FALSE(outcome.first_complete);
            EXPECT_EQ(outcome.second_error, fiber::common::IoErr::Invalid);
            EXPECT_FALSE(outcome.second_complete);
            EXPECT_FALSE(outcome.trailers_complete);
        }
    });
}

namespace {
void check_server_write_deadline_under_slow_flow_control(bool test_send_header) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ServerRequestContext ctx;
    struct WriteDeadlineResult {
        fiber::common::IoErr error = fiber::common::IoErr::None;
        std::chrono::milliseconds elapsed{0};
    };
    auto result_promise = std::make_shared<std::promise<WriteDeadlineResult>>();
    auto result_future = result_promise->get_future();
    ctx.handler = [result_promise, test_send_header](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
        WriteDeadlineResult res{};
        if (test_send_header) {
            fiber::http::HttpHeaders headers(exchange.pool());
            const std::string big_value(128, 'v');
            headers.set("x-pad", big_value);
            const auto started = std::chrono::steady_clock::now();
            auto sent = co_await exchange.send_header(
                    {
                            .kind = fiber::http::OutgoingHeaderKind::Final,
                            .status_code = 200,
                            .headers = &headers,
                            .body = fiber::http::HttpBodySpec::ContentLength(0),
                            .end_stream = true,
                    },
                    200ms);
            res.elapsed =
                    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started);
            res.error = sent ? fiber::common::IoErr::None : sent.error();
            result_promise->set_value(res);
            co_return;
        }

        auto head = co_await exchange.send_header(
                {
                        .kind = fiber::http::OutgoingHeaderKind::Final,
                        .status_code = 200,
                        .body = fiber::http::HttpBodySpec::ContentLength(128),
                        .end_stream = false,
                },
                1s);
        if (!head) {
            res.error = head.error();
            result_promise->set_value(res);
            co_return;
        }

        const std::string payload(128, 'p');
        const auto started = std::chrono::steady_clock::now();
        auto written = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>(payload.data()),
                                                   payload.size(), true, 200ms);
        res.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started);
        res.error = written ? fiber::common::IoErr::None : written.error();
        result_promise->set_value(res);
        co_return;
    };

    ServerFixture fixture(endpoint.get(), quic_options, ctx.options, ctx.handler);
    auto &h3 = fixture.connection();
    auto &quic = h3.quic();
    const std::uint64_t initial_credit = test_send_header ? 8U : 16U;
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3, initial_credit);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    std::vector<std::uint8_t> request = headers_frame({
            {":method", "GET"},
            {":scheme", "https"},
            {":authority", "example.com"},
            {":path", "/slow-write"},
    });

    std::promise<void> credit_done;
    auto credit_future = credit_done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &request, &credit_done, initial_credit]() -> fiber::async::DetachedTask {
        feed_stream(quic, 0, request, true, 0);
        std::uint64_t credit = initial_credit;
        for (int i = 0; i < 3; ++i) {
            co_await fiber::async::sleep(120ms);
            if (quic.closing() || quic.find_stream(0) == nullptr) {
                break;
            }
            credit += 4;
            (void) quic.recv_max_stream_data_frame({.id = 0, .limit = credit});
        }
        credit_done.set_value();
    });

    ASSERT_EQ(result_future.wait_for(2s), std::future_status::ready);
    const WriteDeadlineResult res = result_future.get();
    EXPECT_EQ(res.error, fiber::common::IoErr::TimedOut);
    EXPECT_GE(res.elapsed, 180ms);
    EXPECT_LT(res.elapsed, 310ms);

    ASSERT_EQ(credit_future.wait_for(2s), std::future_status::ready);
    fixture.finish();
    group.stop();
    group.join();
}
} // namespace

TEST(Http3ServerConnectionTest, ServerSendHeaderDeadlineCapsSlowFlowControl) {
    ::fiber::test::run_in_loop(
            [&](::fiber::mem::IoBufNodePool &) { check_server_write_deadline_under_slow_flow_control(true); });
}

TEST(Http3ServerConnectionTest, ServerWriteAllDeadlineCapsSlowFlowControl) {
    ::fiber::test::run_in_loop(
            [&](::fiber::mem::IoBufNodePool &) { check_server_write_deadline_under_slow_flow_control(false); });
}

TEST(Http3ServerConnectionTest, ServerRejectsInvalidAndOversizedOutgoingResponseHeaders) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();

        fiber::quic::QuicConnection::Options quic_options{};
        fiber::test::QuicTestEndpoint endpoint(group.at(0));

        struct Outcome {
            fiber::common::IoErr connection_err = fiber::common::IoErr::None;
            fiber::common::IoErr te_err = fiber::common::IoErr::None;
            fiber::common::IoErr pseudo_err = fiber::common::IoErr::None;
            fiber::common::IoErr oversized_err = fiber::common::IoErr::None;
            fiber::common::IoErr valid_err = fiber::common::IoErr::None;
        };

        auto promise = std::make_shared<std::promise<Outcome>>();
        auto future = promise->get_future();
        ServerRequestContext ctx;
        ctx.handler = [promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            Outcome out{};

            auto try_send = [&](const fiber::http::HttpHeaders &hdrs) -> fiber::async::Task<fiber::common::IoErr> {
                auto res = co_await exchange.send_header({
                        .kind = fiber::http::OutgoingHeaderKind::Final,
                        .status_code = 200,
                        .headers = &hdrs,
                        .body = fiber::http::HttpBodySpec::ContentLength(0),
                        .end_stream = true,
                });
                co_return res ? fiber::common::IoErr::None : res.error();
            };

            {
                fiber::http::HttpHeaders h(exchange.pool());
                h.add_view("Connection", "close");
                out.connection_err = co_await try_send(h);
            }
            {
                fiber::http::HttpHeaders h(exchange.pool());
                h.add_view("TE", "trailers");
                out.te_err = co_await try_send(h);
            }
            {
                fiber::http::HttpHeaders h(exchange.pool());
                h.add_view(":custom", "1");
                out.pseudo_err = co_await try_send(h);
            }
            {
                fiber::http::HttpHeaders h(exchange.pool());
                h.add_view("x-oversized", "0123456789abcdef0123456789abcdef");
                out.oversized_err = co_await try_send(h);
            }
            {
                fiber::http::HttpHeaders h(exchange.pool());
                h.add_view("X-Custom", "ok");
                out.valid_err = co_await try_send(h);
            }

            promise->set_value(out);
            co_return;
        };

        ServerFixture fixture(endpoint.get(), quic_options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();
        auto &quic = h3.quic();
        auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        // Peer advertises SETTINGS_MAX_FIELD_SECTION_SIZE = 90.
        // ":status: 200" = 7 + 3 + 32 = 42; "x-custom: ok" = 8 + 2 + 32 = 42 (total 84 <= 90).
        // "x-oversized: <32B>" = 11 + 32 + 32 = 75 (total 117 > 90).
        std::vector<std::uint8_t> control;
        append_varint(control, static_cast<std::uint64_t>(fiber::http::Http3StreamType::Control));
        append_varint(control, static_cast<std::uint64_t>(fiber::http::Http3FrameType::Settings));
        std::vector<std::uint8_t> payload;
        append_varint(payload, static_cast<std::uint64_t>(fiber::http::Http3SettingId::MaxFieldSectionSize));
        append_varint(payload, 90);
        append_varint(control, payload.size());
        control.insert(control.end(), payload.begin(), payload.end());

        std::vector<std::uint8_t> request = headers_frame({
                {":method", "GET"},
                {":scheme", "https"},
                {":authority", "example.com"},
                {":path", "/validate-response-headers"},
        });

        std::promise<void> fed;
        auto fed_future = fed.get_future();
        fiber::async::spawn(group.at(0), [&quic, &control, &request, &fed]() -> fiber::async::DetachedTask {
            feed_stream(quic, 2, control, false);
            co_await fiber::async::sleep(10ms);
            feed_stream(quic, 0, request, true);
            fed.set_value();
            co_return;
        });

        ASSERT_EQ(fed_future.wait_for(2s), std::future_status::ready);
        ASSERT_EQ(future.wait_for(2s), std::future_status::ready);
        const Outcome out = future.get();
        EXPECT_EQ(out.connection_err, fiber::common::IoErr::Invalid);
        EXPECT_EQ(out.te_err, fiber::common::IoErr::Invalid);
        EXPECT_EQ(out.pseudo_err, fiber::common::IoErr::Invalid);
        EXPECT_EQ(out.oversized_err, fiber::common::IoErr::MessageTooLarge);
        EXPECT_EQ(out.valid_err, fiber::common::IoErr::None);

        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, ServerValidatesClientGoawayAndMaxPushIdMonotonicity) {
    // 1. Monotonic client GOAWAY (decreasing) and MAX_PUSH_ID (increasing) succeed.
    {
        fiber::event::EventLoopGroup group(1);
        group.start();
        fiber::quic::QuicConnection::Options quic_options{};
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerFixture fixture(endpoint.get(), quic_options);
        auto &h3 = fixture.connection();
        auto &quic = h3.quic();
        ASSERT_TRUE(start_h3_on_loop(group.at(0), quic, quic_options, h3).ok);

        auto control = control_settings_stream();
        append_control_varint_frame(control, fiber::http::Http3FrameType::Goaway, 8);
        append_control_varint_frame(control, fiber::http::Http3FrameType::Goaway, 4);
        append_control_varint_frame(control, fiber::http::Http3FrameType::MaxPushId, 2);
        append_control_varint_frame(control, fiber::http::Http3FrameType::MaxPushId, 5);

        std::promise<void> done;
        auto future = done.get_future();
        fiber::async::spawn(group.at(0), [&quic, &control, &done]() -> fiber::async::DetachedTask {
            return feed_stream_then_delay(&quic, &control, 2, &done);
        });
        ASSERT_EQ(future.wait_for(2s), std::future_status::ready);
        EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::NoError);
        EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Running);

        fixture.finish();
        group.stop();
        group.join();
    }

    // 2. Increasing client GOAWAY push ID triggers H3_ID_ERROR.
    {
        fiber::event::EventLoopGroup group(1);
        group.start();
        fiber::quic::QuicConnection::Options quic_options{};
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerFixture fixture(endpoint.get(), quic_options);
        auto &h3 = fixture.connection();
        auto &quic = h3.quic();
        ASSERT_TRUE(start_h3_on_loop(group.at(0), quic, quic_options, h3).ok);

        auto control = control_settings_stream();
        append_control_varint_frame(control, fiber::http::Http3FrameType::Goaway, 4);
        append_control_varint_frame(control, fiber::http::Http3FrameType::Goaway, 8);

        std::promise<void> closed;
        auto closed_future = closed.get_future();
        fiber::async::spawn(group.at(0), [&quic, &h3, &control, &closed]() -> fiber::async::DetachedTask {
            return feed_stream_then_wait_closed(&quic, &h3, &control, 2, &closed);
        });
        ASSERT_EQ(closed_future.wait_for(2s), std::future_status::ready);
        EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::IdError);

        fixture.finish();
        group.stop();
        group.join();
    }

    // 3. Decreasing client MAX_PUSH_ID triggers H3_ID_ERROR.
    {
        fiber::event::EventLoopGroup group(1);
        group.start();
        fiber::quic::QuicConnection::Options quic_options{};
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerFixture fixture(endpoint.get(), quic_options);
        auto &h3 = fixture.connection();
        auto &quic = h3.quic();
        ASSERT_TRUE(start_h3_on_loop(group.at(0), quic, quic_options, h3).ok);

        auto control = control_settings_stream();
        append_control_varint_frame(control, fiber::http::Http3FrameType::MaxPushId, 8);
        append_control_varint_frame(control, fiber::http::Http3FrameType::MaxPushId, 4);

        std::promise<void> closed;
        auto closed_future = closed.get_future();
        fiber::async::spawn(group.at(0), [&quic, &h3, &control, &closed]() -> fiber::async::DetachedTask {
            return feed_stream_then_wait_closed(&quic, &h3, &control, 2, &closed);
        });
        ASSERT_EQ(closed_future.wait_for(2s), std::future_status::ready);
        EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::IdError);

        fixture.finish();
        group.stop();
        group.join();
    }
}

TEST(Http3ServerConnectionTest, StartOnEstablishedDefersControlStreamAndIdleTimerUntilHandshakeCompletes) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        // 1. Defers startup through Init and Handshaking, then starts automatically on Established.
        {
            fiber::event::EventLoopGroup group(1);
            group.start();
            auto options = fiber::test::quic_options();
            fiber::test::QuicTestEndpoint endpoint(group.at(0));
            fiber::http::Http3ServerOptions http_options{};
            http_options.idle_connection_timeout = 500ms;
            ServerFixture fixture(endpoint.get(), options, http_options);
            auto &h3 = fixture.connection();

            std::promise<void> done;
            auto future = done.get_future();
            fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
                h3.start_on_established();
                co_await fiber::async::sleep(5ms);
                EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Prepared);
                EXPECT_FALSE(h3.idle_timer_armed());
                EXPECT_EQ(h3.quic().active_stream_count(), 0U);

                EXPECT_TRUE(h3.quic().start_handshake());
                co_await fiber::async::sleep(5ms);
                EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Prepared);
                EXPECT_FALSE(h3.idle_timer_armed());
                EXPECT_EQ(h3.quic().active_stream_count(), 0U);

                EXPECT_TRUE(h3.quic().apply_peer_transport_params(valid_peer_transport_params(options)));
                EXPECT_TRUE(h3.quic().mark_established());
                co_await h3.wait_started();
                EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Running);
                EXPECT_TRUE(h3.idle_timer_armed());
                EXPECT_EQ(h3.quic().active_stream_count(), 1U);
                done.set_value();
            });

            ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
            fixture.finish();
            group.stop();
            group.join();
        }

        // 2. Dropping an unestablished connection armed with start_on_established() destroys cleanly without
        //    spawning startup tasks or arming timers.
        {
            fiber::event::EventLoopGroup group(1);
            group.start();
            fiber::quic::QuicConnection::Options quic_options{};
            fiber::test::QuicTestEndpoint endpoint(group.at(0));
            fiber::http::Http3ServerOptions http_options{};
            http_options.idle_connection_timeout = 500ms;
            fiber::http::HttpHandler handler = [](fiber::http::HttpExchange &) -> fiber::async::Task<void> {
                co_return;
            };

            std::promise<void> closed_promise;
            auto closed_future = closed_promise.get_future();
            static const fiber::http::Http3ServerConnection::Ops ops{
                    [](void *owner, fiber::http::Http3ServerConnection &) noexcept {
                        static_cast<std::promise<void> *>(owner)->set_value();
                    }};

            fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
                auto *raw_conn = fiber::http::Http3ServerConnection::create(endpoint.get(), quic_options, handler,
                                                                            http_options, &closed_promise, ops);
                EXPECT_NE(raw_conn, nullptr);
                if (raw_conn == nullptr) {
                    closed_promise.set_value();
                    co_return;
                }
                raw_conn->start_on_established();
                EXPECT_EQ(raw_conn->state(), fiber::http::Http3ConnectionState::Prepared);
                EXPECT_FALSE(raw_conn->idle_timer_armed());
                fiber::http::Http3ServerConnectionTestAccess::notify_detached(*raw_conn);
            });

            ASSERT_EQ(closed_future.wait_for(1s), std::future_status::ready);
            group.stop();
            group.join();
        }
    });
}

TEST(Http3ServerConnectionTest, ServerRequestReleasesBufferedInputAndPoolMemoryAfterHandlerReturns) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();
        auto options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerRequestContext ctx;
        auto handler_done = std::make_shared<std::promise<void>>();
        auto handler_done_future = handler_done->get_future();
        ctx.handler = [handler_done](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            // Allocate from exchange.pool() and reply immediately without reading the request body.
            void *scratch = exchange.pool().alloc(8192);
            EXPECT_NE(scratch, nullptr);
            auto sent = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .headers = nullptr,
                    .body = fiber::http::HttpBodySpec::ContentLength(2),
                    .end_stream = false,
            });
            EXPECT_TRUE(sent.has_value());
            if (sent) {
                const std::array<std::uint8_t, 2> body{'o', 'k'};
                auto written = co_await exchange.write_all(body.data(), body.size(), true, 1s);
                EXPECT_TRUE(written.has_value());
            }
            handler_done->set_value();
            co_return;
        };

        ServerFixture fixture(endpoint.get(), options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();
        auto &quic = h3.quic();
        ASSERT_TRUE(start_h3_on_loop(group.at(0), quic, options, h3).ok);

        std::promise<void> inspected;
        auto inspected_future = inspected.get_future();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            HeaderList headers{
                    {":method", "POST"},
                    {":scheme", "https"},
                    {":authority", "example.com"},
                    {":path", "/early-reply"},
                    {"x-custom-header", "value-in-pool"},
            };
            auto request = headers_frame(headers);
            const std::string unread_body(8192, 'a');
            auto body_frame = data_frame(unread_body);
            request.insert(request.end(), body_frame.begin(), body_frame.end());
            // Keep FIN unset on request and never ACK response FIN so ServerHttp3Request
            // stays attached in QUIC stream table after the handler returns.
            feed_stream(quic, 0, request, false);

            co_await fiber::async::sleep(20ms);
            auto *stream = quic.find_stream(0);
            EXPECT_NE(stream, nullptr);
            if (stream != nullptr) {
                auto *req = fiber::http::ServerHttp3Request::from_stream(*stream);
                EXPECT_NE(req, nullptr);
                if (req != nullptr) {
                    EXPECT_EQ(req->buffered_inbound_bytes(), 0U);
                    EXPECT_TRUE(req->read_loop_done());
                    EXPECT_EQ(req->exchange().request_headers().size(), 0U);
                    EXPECT_TRUE(req->exchange().uri().path.empty());
                    EXPECT_FALSE(stream->has_send_aborted_callback());
                }
            }
            inspected.set_value();
        });

        ASSERT_EQ(handler_done_future.wait_for(2s), std::future_status::ready);
        ASSERT_EQ(inspected_future.wait_for(2s), std::future_status::ready);

        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, DrainingRejectsNewRequestWithoutConstructingServerRequestOrBumpingRequestCount) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();
        auto options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerRequestContext ctx;
        std::atomic<int> invoked{0};
        ctx.handler = [&invoked](fiber::http::HttpExchange &) -> fiber::async::Task<void> {
            invoked.fetch_add(1, std::memory_order_relaxed);
            co_return;
        };
        ServerFixture fixture(endpoint.get(), options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();

        std::promise<void> done;
        auto future = done.get_future();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            auto params = valid_peer_transport_params(options);
            params.initial_max_stream_data_uni = 1;
            EXPECT_TRUE(h3.quic().apply_peer_transport_params(params));
            EXPECT_TRUE(h3.quic().mark_established());
            h3.start();
            co_await fiber::async::sleep(1ms);
            h3.graceful_shutdown();
            co_await fiber::async::sleep(1ms);
            EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Draining);

            const std::uint64_t count_before = h3.request_count();
            HeaderList headers{
                    {":method", "GET"},
                    {":scheme", "https"},
                    {":authority", "example.com"},
                    {":path", "/rejected-while-draining"},
            };
            auto request = headers_frame(headers);
            feed_stream(h3.quic(), 4, request, false);
            co_await fiber::async::sleep(10ms);

            EXPECT_EQ(h3.request_count(), count_before);
            EXPECT_EQ(h3.active_server_request_count(), 0U);
            if (auto *stream = h3.quic().find_stream(4); stream != nullptr) {
                EXPECT_EQ(fiber::http::ServerHttp3Request::from_stream(*stream), nullptr);
            }

            EXPECT_TRUE(h3.quic().recv_max_stream_data_frame({.id = 3, .limit = 1024}));
            co_await h3.wait_closed();
            done.set_value();
        });

        ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
        EXPECT_EQ(invoked.load(), 0);

        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, ServerClampsPeerUnidirectionalStreamLimitToHttp3Bounds) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        const fiber::http::Http3ServerOptions defaults{};
        EXPECT_EQ(defaults.transport.initial_max_streams_uni, fiber::http::kHttp3DefaultMaxPeerUnidirectionalStreams);

        fiber::event::EventLoopGroup group(1);
        group.start();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));

        // 1. Default QUIC options (128) clamp to HTTP/3 ceiling (16), accepting
        //    seq 15 (stream 62) and rejecting seq 16 (stream 66) with STREAM_LIMIT_ERROR.
        {
            auto options = fiber::test::quic_options();
            ServerFixture fixture(endpoint.get(), options);
            auto &h3 = fixture.connection();
            auto &quic = h3.quic();
            EXPECT_EQ(quic.local_transport().initial_max_streams_uni,
                      fiber::http::kHttp3DefaultMaxPeerUnidirectionalStreams);

            auto start = start_h3_on_loop(group.at(0), quic, options, h3);
            ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

            std::promise<void> done;
            auto future = done.get_future();
            fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
                // seq 15 -> client uni stream ID (15 << 2) | 2 = 62 (within limit 16).
                fiber::quic::QuicStreamFrame ok_frame{};
                ok_frame.stream_id = (15ULL << 2) | 2ULL;
                EXPECT_TRUE(quic.recv_stream_frame(ok_frame, {}).has_value());
                EXPECT_FALSE(quic.closing());

                // seq 16 -> client uni stream ID (16 << 2) | 2 = 66 (exceeds limit 16).
                fiber::quic::QuicStreamFrame over_frame{};
                over_frame.stream_id = (16ULL << 2) | 2ULL;
                EXPECT_FALSE(quic.recv_stream_frame(over_frame, {}).has_value());
                EXPECT_TRUE(quic.closing());
                EXPECT_EQ(quic.close_error(), fiber::quic::QuicErrorCode::StreamLimitError);
                done.set_value();
                co_return;
            });
            ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
            fixture.finish();
        }

        // 2. Explicit lower/in-range/above-ceiling values clamp into [3, 16].
        {
            auto options = fiber::test::quic_options();
            options.transport.initial_max_streams_uni = 8;
            options.max_peer_unidirectional_streams = fiber::quic::kQuicDefaultMaxUnidirectionalStreams;
            ServerFixture fixture(endpoint.get(), options);
            EXPECT_EQ(fixture.connection().quic().local_transport().initial_max_streams_uni, 8U);
            fixture.finish();
        }
        {
            auto options = fiber::test::quic_options();
            options.transport.initial_max_streams_uni = 1;
            options.max_peer_unidirectional_streams = 1;
            ServerFixture fixture(endpoint.get(), options);
            EXPECT_EQ(fixture.connection().quic().local_transport().initial_max_streams_uni,
                      fiber::http::kHttp3MinPeerUnidirectionalStreams);
            fixture.finish();
        }
        {
            auto options = fiber::test::quic_options();
            options.transport.initial_max_streams_uni = 64;
            options.max_peer_unidirectional_streams = 64;
            ServerFixture fixture(endpoint.get(), options);
            EXPECT_EQ(fixture.connection().quic().local_transport().initial_max_streams_uni,
                      fiber::http::kHttp3DefaultMaxPeerUnidirectionalStreams);
            fixture.finish();
        }

        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, LazyIdleTimerKeepsHeapEntryAcrossActiveRequestAndExtendsDeadline) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();
        auto options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerRequestContext ctx;
        ctx.options.idle_connection_timeout = 180ms;

        auto handler_entered = std::make_shared<std::atomic<bool>>(false);
        auto release_handler = std::make_shared<std::atomic<bool>>(false);
        ctx.handler = [handler_entered, release_handler](fiber::http::HttpExchange &) -> fiber::async::Task<void> {
            handler_entered->store(true, std::memory_order_release);
            while (!release_handler->load(std::memory_order_acquire)) {
                co_await fiber::async::sleep(5ms);
            }
            co_return;
        };

        ServerFixture fixture(endpoint.get(), options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();
        auto start = start_h3_on_loop(group.at(0), h3.quic(), options, h3);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        std::promise<void> done;
        auto future = done.get_future();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            EXPECT_TRUE(h3.idle_timer_armed());
            EXPECT_TRUE(fiber::http::Http3ServerConnectionTestAccess::idle_timer_in_heap(h3));
            const auto initial_deadline = fiber::http::Http3ServerConnectionTestAccess::idle_deadline(h3);
            EXPECT_NE(initial_deadline, std::chrono::steady_clock::time_point{});

            co_await fiber::async::sleep(80ms);

            HeaderList headers{
                    {":method", "GET"},
                    {":scheme", "https"},
                    {":authority", "example.com"},
                    {":path", "/lazy-idle"},
            };
            auto request = headers_frame(headers);
            feed_stream(h3.quic(), 0, request, true);

            for (int i = 0; i < 100 && !handler_entered->load(std::memory_order_acquire); ++i) {
                co_await fiber::async::sleep(5ms);
            }
            EXPECT_TRUE(handler_entered->load(std::memory_order_acquire));
            EXPECT_EQ(h3.active_server_request_count(), 1U);
            // Disarmed logically while serving, but the timer entry stays parked in the heap.
            EXPECT_FALSE(h3.idle_timer_armed());
            EXPECT_TRUE(fiber::http::Http3ServerConnectionTestAccess::idle_timer_in_heap(h3));
            EXPECT_EQ(fiber::http::Http3ServerConnectionTestAccess::idle_deadline(h3),
                      std::chrono::steady_clock::time_point{});

            release_handler->store(true, std::memory_order_release);
            for (int i = 0; i < 100 && h3.active_server_request_count() != 0; ++i) {
                co_await fiber::async::sleep(5ms);
            }
            EXPECT_EQ(h3.active_server_request_count(), 0U);
            EXPECT_TRUE(h3.idle_timer_armed());
            EXPECT_TRUE(fiber::http::Http3ServerConnectionTestAccess::idle_timer_in_heap(h3));
            const auto extended_deadline = fiber::http::Http3ServerConnectionTestAccess::idle_deadline(h3);
            EXPECT_GT(extended_deadline, initial_deadline);

            // Sleep past the initial 180ms heap entry (~205ms elapsed), but well before the
            // extended deadline (~265ms): on_idle_timeout() must re-arm without closing early.
            co_await fiber::async::sleep(105ms);
            EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Running);
            EXPECT_TRUE(h3.idle_timer_armed());
            EXPECT_TRUE(fiber::http::Http3ServerConnectionTestAccess::idle_timer_in_heap(h3));

            for (int i = 0; i < 60 && !h3.closing(); ++i) {
                co_await fiber::async::sleep(10ms);
            }
            EXPECT_TRUE(h3.closing());
            EXPECT_FALSE(h3.idle_timer_armed());
            EXPECT_FALSE(fiber::http::Http3ServerConnectionTestAccess::idle_timer_in_heap(h3));
            done.set_value();
        });

        ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, LazyIdleTimerDropsParkedEntryDuringLongRequestAndRearmsOnCompletion) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();
        auto options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerRequestContext ctx;
        ctx.options.idle_connection_timeout = 80ms;

        auto handler_entered = std::make_shared<std::atomic<bool>>(false);
        auto release_handler = std::make_shared<std::atomic<bool>>(false);
        ctx.handler = [handler_entered, release_handler](fiber::http::HttpExchange &) -> fiber::async::Task<void> {
            handler_entered->store(true, std::memory_order_release);
            while (!release_handler->load(std::memory_order_acquire)) {
                co_await fiber::async::sleep(5ms);
            }
            co_return;
        };

        ServerFixture fixture(endpoint.get(), options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();
        auto start = start_h3_on_loop(group.at(0), h3.quic(), options, h3);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        std::promise<void> done;
        auto future = done.get_future();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            HeaderList headers{
                    {":method", "GET"},
                    {":scheme", "https"},
                    {":authority", "example.com"},
                    {":path", "/long-request"},
            };
            auto request = headers_frame(headers);
            feed_stream(h3.quic(), 0, request, true);

            for (int i = 0; i < 100 && !handler_entered->load(std::memory_order_acquire); ++i) {
                co_await fiber::async::sleep(5ms);
            }
            EXPECT_TRUE(handler_entered->load(std::memory_order_acquire));

            // Wait for the initial parked heap timer to fire while the request is still live:
            // it must drop cleanly out of the heap without re-arming or closing.
            for (int i = 0; i < 80 && fiber::http::Http3ServerConnectionTestAccess::idle_timer_in_heap(h3); ++i) {
                co_await fiber::async::sleep(5ms);
            }
            EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Running);
            EXPECT_EQ(h3.active_server_request_count(), 1U);
            EXPECT_FALSE(h3.idle_timer_armed());
            EXPECT_FALSE(fiber::http::Http3ServerConnectionTestAccess::idle_timer_in_heap(h3));

            // Finishing the request re-inserts the timer for a fresh idle budget.
            release_handler->store(true, std::memory_order_release);
            for (int i = 0; i < 100 && h3.active_server_request_count() != 0; ++i) {
                co_await fiber::async::sleep(5ms);
            }
            EXPECT_EQ(h3.active_server_request_count(), 0U);
            EXPECT_TRUE(h3.idle_timer_armed());
            EXPECT_TRUE(fiber::http::Http3ServerConnectionTestAccess::idle_timer_in_heap(h3));

            co_await fiber::async::sleep(25ms);
            EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Running);

            for (int i = 0; i < 60 && !h3.closing(); ++i) {
                co_await fiber::async::sleep(10ms);
            }
            EXPECT_TRUE(h3.closing());
            EXPECT_FALSE(h3.idle_timer_armed());
            EXPECT_FALSE(fiber::http::Http3ServerConnectionTestAccess::idle_timer_in_heap(h3));
            done.set_value();
        });

        ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, LazyIdleTimerCancelledWhenClosingDuringActiveRequest) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();
        auto options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ServerRequestContext ctx;
        ctx.options.idle_connection_timeout = 5s;
        ctx.options.header_timeout = 5s;
        ServerFixture fixture(endpoint.get(), options, ctx.options,
                              [](fiber::http::HttpExchange &) -> fiber::async::Task<void> { co_return; });
        auto &h3 = fixture.connection();
        auto start = start_h3_on_loop(group.at(0), h3.quic(), options, h3);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        std::promise<void> done;
        auto future = done.get_future();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            const std::vector<std::uint8_t> empty{};
            feed_stream(h3.quic(), 0, empty, false);
            EXPECT_EQ(h3.active_server_request_count(), 1U);
            EXPECT_FALSE(h3.idle_timer_armed());
            EXPECT_TRUE(fiber::http::Http3ServerConnectionTestAccess::idle_timer_in_heap(h3));

            h3.close();
            EXPECT_FALSE(h3.idle_timer_armed());
            EXPECT_FALSE(fiber::http::Http3ServerConnectionTestAccess::idle_timer_in_heap(h3));
            done.set_value();
            co_return;
        });

        ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, ServerHeaderSlowPathCoversSplitFrameHeaderSplitHeaderBlockAndSplitUnknownFrame) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();
        auto options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));

        auto paths = std::make_shared<std::vector<std::string>>();
        auto completed = std::make_shared<std::atomic<int>>(0);
        auto all_done = std::make_shared<std::promise<void>>();
        auto all_done_future = all_done->get_future();

        ServerRequestContext ctx;
        ctx.handler = [paths, completed, all_done](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            paths->emplace_back(exchange.uri().path);
            auto sent = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .headers = nullptr,
                    .body = fiber::http::HttpBodySpec::ContentLength(0),
                    .end_stream = true,
            });
            EXPECT_TRUE(sent);
            if (completed->fetch_add(1, std::memory_order_acq_rel) + 1 == 3) {
                all_done->set_value();
            }
            co_return;
        };

        ServerFixture fixture(endpoint.get(), options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();
        auto &quic = h3.quic();
        auto start = start_h3_on_loop(group.at(0), quic, options, h3);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        std::promise<void> fed;
        auto fed_future = fed.get_future();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            auto make_unknown_frame = [](std::uint64_t type, std::size_t len) {
                std::vector<std::uint8_t> out;
                append_varint(out, type);
                append_varint(out, len);
                out.insert(out.end(), len, static_cast<std::uint8_t>('g'));
                return out;
            };

            // Stream 0: FrameHeader split across packets (1 byte first, then remainder).
            auto req0 = headers_frame({
                    {":method", "GET"},
                    {":scheme", "https"},
                    {":authority", "example.com"},
                    {":path", "/split-frame-header"},
            });
            EXPECT_GT(req0.size(), 4U);
            feed_stream(quic, 0, std::vector<std::uint8_t>(req0.begin(), req0.begin() + 1), false, 0);

            // Stream 4: HEADERS frame header complete, QPACK payload split across packets.
            auto req4 = headers_frame({
                    {":method", "GET"},
                    {":scheme", "https"},
                    {":authority", "example.com"},
                    {":path", "/split-header-block"},
            });
            EXPECT_GT(req4.size(), 6U);
            const std::size_t split4 = req4.size() / 2;
            feed_stream(quic, 4,
                        std::vector<std::uint8_t>(req4.begin(), req4.begin() + static_cast<std::ptrdiff_t>(split4)),
                        false, 0);

            // Stream 8: Unknown/GREASE frame payload split across packets, followed by 0-byte GREASE + HEADERS.
            auto req8 = make_unknown_frame(0x21, 24);
            const std::size_t split8 = 10;
            append_frame(req8, make_unknown_frame(0x40, 0));
            append_frame(req8, headers_frame({
                                       {":method", "GET"},
                                       {":scheme", "https"},
                                       {":authority", "example.com"},
                                       {":path", "/split-unknown-frame"},
                               }));
            feed_stream(quic, 8,
                        std::vector<std::uint8_t>(req8.begin(), req8.begin() + static_cast<std::ptrdiff_t>(split8)),
                        false, 0);

            co_await fiber::async::sleep(10ms);

            feed_stream(quic, 0, std::vector<std::uint8_t>(req0.begin() + 1, req0.end()), true, 1);
            feed_stream(quic, 4,
                        std::vector<std::uint8_t>(req4.begin() + static_cast<std::ptrdiff_t>(split4), req4.end()), true,
                        split4);
            feed_stream(quic, 8,
                        std::vector<std::uint8_t>(req8.begin() + static_cast<std::ptrdiff_t>(split8), req8.end()), true,
                        split8);
            fed.set_value();
        });

        ASSERT_EQ(fed_future.wait_for(5s), std::future_status::ready);
        ASSERT_EQ(all_done_future.wait_for(5s), std::future_status::ready);
        EXPECT_EQ(paths->size(), 3U);
        EXPECT_NE(std::find(paths->begin(), paths->end(), "/split-frame-header"), paths->end());
        EXPECT_NE(std::find(paths->begin(), paths->end(), "/split-header-block"), paths->end());
        EXPECT_NE(std::find(paths->begin(), paths->end(), "/split-unknown-frame"), paths->end());

        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, ServerMalformedTruncatedHeaderReportsProtocolErrorNotRequestIncomplete) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();
        auto options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));

        ServerRequestContext ctx;
        ctx.handler = [](fiber::http::HttpExchange &) -> fiber::async::Task<void> {
            ADD_FAILURE() << "handler must not run for malformed header";
            co_return;
        };

        ServerFixture fixture(endpoint.get(), options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();
        auto &quic = h3.quic();
        auto start = start_h3_on_loop(group.at(0), quic, options, h3);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        std::promise<void> done;
        auto future = done.get_future();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            // HEADERS declaring 32 bytes, but containing only a 2-byte prefix with
            // non-zero QPACK Required Insert Count (invalid when dynamic table capacity is 0) + FIN.
            std::vector<std::uint8_t> malformed;
            append_varint(malformed, static_cast<std::uint64_t>(fiber::http::Http3FrameType::Headers));
            append_varint(malformed, 32);
            malformed.push_back(0x01);
            malformed.push_back(0x00);
            feed_stream(quic, 0, malformed, true, 0);

            for (int i = 0; i < 100 && !h3.closing(); ++i) {
                co_await fiber::async::sleep(5ms);
            }
            EXPECT_TRUE(h3.closing());
            EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::QpackDecompressionFailed);
            done.set_value();
        });

        ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, ServerBodySkipsZeroAndBufferedUnknownFramesAndReadsSplitTrailers) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();
        auto options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));

        struct Outcome {
            std::string body;
            std::string trailer;
            bool complete = false;
            bool trailers_complete = false;
        };
        auto promise = std::make_shared<std::promise<Outcome>>();
        auto future = promise->get_future();

        ServerRequestContext ctx;
        ctx.handler = [promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            Outcome out{};
            for (;;) {
                auto chunk = co_await exchange.read_body(1024, 2s);
                EXPECT_TRUE(chunk);
                if (!chunk) {
                    break;
                }
                const bool done = chunk->complete();
                auto bytes = chain_to_bytes(std::move(*chunk));
                out.body.append(bytes.begin(), bytes.end());
                if (done) {
                    out.complete = true;
                    break;
                }
            }
            out.trailers_complete = exchange.request_trailers_complete();
            out.trailer = std::string(exchange.request_trailers().get("x-checksum"));
            auto sent = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .headers = nullptr,
                    .body = fiber::http::HttpBodySpec::ContentLength(0),
                    .end_stream = true,
            });
            EXPECT_TRUE(sent);
            promise->set_value(std::move(out));
            co_return;
        };

        ServerFixture fixture(endpoint.get(), options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();
        auto &quic = h3.quic();
        auto start = start_h3_on_loop(group.at(0), quic, options, h3);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            auto make_unknown_frame = [](std::uint64_t type, std::size_t len) {
                std::vector<std::uint8_t> out;
                append_varint(out, type);
                append_varint(out, len);
                out.insert(out.end(), len, static_cast<std::uint8_t>('z'));
                return out;
            };

            std::vector<std::uint8_t> part1;
            append_frame(part1, make_unknown_frame(0x21, 0));
            append_frame(part1, make_unknown_frame(0x40, 6));
            append_frame(part1, headers_frame({
                                        {":method", "POST"},
                                        {":scheme", "https"},
                                        {":authority", "example.com"},
                                        {":path", "/grease-body"},
                                }));
            append_frame(part1, make_unknown_frame(0x21, 0));
            append_frame(part1, make_unknown_frame(0x40, 5));
            append_frame(part1, data_frame("hello"));

            auto trailers = headers_frame({{"x-checksum", "ok"}});
            EXPECT_GT(trailers.size(), 4U);
            const std::size_t trailer_split = trailers.size() / 2;
            part1.insert(part1.end(), trailers.begin(), trailers.begin() + static_cast<std::ptrdiff_t>(trailer_split));

            std::vector<std::uint8_t> part2(trailers.begin() + static_cast<std::ptrdiff_t>(trailer_split),
                                            trailers.end());
            append_frame(part2, make_unknown_frame(0x21, 0));
            append_frame(part2, make_unknown_frame(0x40, 4));

            feed_stream(quic, 0, part1, false, 0);
            co_await fiber::async::sleep(10ms);
            feed_stream(quic, 0, part2, true, part1.size());
        });

        ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
        auto out = future.get();
        EXPECT_TRUE(out.complete);
        EXPECT_TRUE(out.trailers_complete);
        EXPECT_EQ(out.body, "hello");
        EXPECT_EQ(out.trailer, "ok");

        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, ServerWriteDataFrameHeaderPartialFlowControlAndResumeWithWriteAll) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();
        auto options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));

        struct Outcome {
            bool header_ok = false;
            std::size_t first_written = 0;
            std::size_t second_written = 0;
            bool ok = false;
        };
        auto header_sent = std::make_shared<std::atomic<bool>>(false);
        auto promise = std::make_shared<std::promise<Outcome>>();
        auto future = promise->get_future();

        ServerRequestContext ctx;
        ctx.handler = [header_sent, promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            Outcome out{};
            auto hdr = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .headers = nullptr,
                    .body = fiber::http::HttpBodySpec::ContentLength(8),
                    .end_stream = false,
            });
            out.header_ok = hdr.has_value();
            header_sent->store(true, std::memory_order_release);
            if (!hdr) {
                promise->set_value(out);
                co_return;
            }

            const std::string payload = "abcdefgh";
            auto first = co_await exchange.write(reinterpret_cast<const std::uint8_t *>(payload.data()), payload.size(),
                                                 true, 2s);
            if (!first) {
                promise->set_value(out);
                co_return;
            }
            out.first_written = *first;

            const std::size_t rem = payload.size() - *first;
            auto second = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>(payload.data() + *first),
                                                      rem, true, 2s);
            if (second) {
                out.second_written = *second;
                out.ok = true;
            }
            promise->set_value(out);
            co_return;
        };

        ServerFixture fixture(endpoint.get(), options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();
        auto &quic = h3.quic();
        // ":status 200" HEADERS frame is 5 bytes (type 0x01 + len 0x03 + 0x00 0x00 0xd9).
        // Give exactly 6 bytes of bidi_local credit so only 1 byte remains for the 2-byte DATA frame header.
        auto start = start_h3_on_loop(group.at(0), quic, options, h3, 6, 1024);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            auto req = headers_frame({
                    {":method", "GET"},
                    {":scheme", "https"},
                    {":authority", "example.com"},
                    {":path", "/partial-data-header"},
            });
            feed_stream(quic, 0, req, true, 0);

            for (int i = 0; i < 100 && !header_sent->load(std::memory_order_acquire); ++i) {
                co_await fiber::async::sleep(5ms);
            }
            co_await fiber::async::sleep(10ms);

            // Grant +1 byte (7 total): finishes the 2-byte DATA frame header, payload still blocked.
            EXPECT_TRUE(quic.recv_max_stream_data_frame({.id = 0, .limit = 7}).has_value());
            co_await fiber::async::sleep(10ms);

            // Grant +3 bytes (10 total): lets write() accept exactly 3 payload bytes and return.
            EXPECT_TRUE(quic.recv_max_stream_data_frame({.id = 0, .limit = 10}).has_value());
            co_await fiber::async::sleep(10ms);

            // Grant ample credit so write_all() finishes the remaining 5 payload bytes + FIN.
            EXPECT_TRUE(quic.recv_max_stream_data_frame({.id = 0, .limit = 128}).has_value());
        });

        ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
        const auto out = future.get();
        EXPECT_TRUE(out.header_ok);
        EXPECT_TRUE(out.ok);
        EXPECT_EQ(out.first_written, 3U);
        EXPECT_EQ(out.second_written, 5U);

        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, ServerWriteChainHeadroomPartialFlowControlAndResume) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();
        auto options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));

        struct Outcome {
            bool header_ok = false;
            std::size_t first_written = 0;
            std::size_t remaining_after_first = 0;
            bool complete_after_first = false;
            std::size_t second_written = 0;
            bool ok = false;
        };
        auto first_done = std::make_shared<std::atomic<bool>>(false);
        auto promise = std::make_shared<std::promise<Outcome>>();
        auto future = promise->get_future();

        ServerRequestContext ctx;
        ctx.handler = [first_done, promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            Outcome out{};
            constexpr std::size_t kBodyLen = 100;
            auto hdr = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .headers = nullptr,
                    .body = fiber::http::HttpBodySpec::ContentLength(kBodyLen),
                    .end_stream = false,
            });
            out.header_ok = hdr.has_value();
            if (!hdr) {
                promise->set_value(out);
                co_return;
            }

            fiber::mem::IoBuf buf = fiber::mem::IoBuf::allocate(128);
            if (!buf) {
                promise->set_value(out);
                co_return;
            }
            std::memset(buf.writable_data(), 'h', 16);
            std::memset(buf.writable_data() + 16, 'b', kBodyLen);
            buf.commit(16 + kBodyLen);
            buf.consume(16);

            fiber::mem::IoBufChain chunk;
            if (!chunk.append(std::move(buf))) {
                promise->set_value(out);
                co_return;
            }
            chunk.mark_complete();

            // Credit leaves 23 bytes after the 5-byte HEADERS frame: 3-byte DATA header + 20 body bytes.
            auto first = co_await exchange.write(chunk, 2s);
            if (!first) {
                promise->set_value(out);
                co_return;
            }
            out.first_written = *first;
            out.remaining_after_first = chunk.readable_bytes();
            out.complete_after_first = chunk.complete();
            first_done->store(true, std::memory_order_release);

            auto second = co_await exchange.write_all(std::move(chunk), 2s);
            if (second) {
                out.second_written = *second;
                out.ok = true;
            }
            promise->set_value(out);
            co_return;
        };

        ServerFixture fixture(endpoint.get(), options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();
        auto &quic = h3.quic();
        // 5-byte HEADERS + 3-byte DATA header + 20-byte partial body = 28 bytes.
        auto start = start_h3_on_loop(group.at(0), quic, options, h3, 28, 1024);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            auto req = headers_frame({
                    {":method", "GET"},
                    {":scheme", "https"},
                    {":authority", "example.com"},
                    {":path", "/headroom-partial"},
            });
            feed_stream(quic, 0, req, true, 0);

            for (int i = 0; i < 100 && !first_done->load(std::memory_order_acquire); ++i) {
                co_await fiber::async::sleep(5ms);
            }
            EXPECT_TRUE(quic.recv_max_stream_data_frame({.id = 0, .limit = 512}).has_value());
        });

        ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
        const auto out = future.get();
        EXPECT_TRUE(out.header_ok);
        EXPECT_TRUE(out.ok);
        EXPECT_EQ(out.first_written, 20U);
        EXPECT_EQ(out.remaining_after_first, 80U);
        EXPECT_TRUE(out.complete_after_first);
        EXPECT_EQ(out.second_written, 80U);

        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, ServerWriteRawSmallCoalesceAndLargePartialResume) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();
        auto options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));

        struct Outcome {
            bool small_ok = false;
            std::size_t small_written = 0;
            bool large_ok = false;
            std::size_t large_first = 0;
            std::size_t large_second = 0;
        };
        auto large_first_done = std::make_shared<std::atomic<bool>>(false);
        auto small_promise = std::make_shared<std::promise<std::pair<bool, std::size_t>>>();
        auto small_future = small_promise->get_future();
        auto large_promise = std::make_shared<std::promise<Outcome>>();
        auto large_future = large_promise->get_future();

        ServerRequestContext ctx;
        ctx.handler = [large_first_done, small_promise,
                       large_promise](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
            if (exchange.uri().path == "/small") {
                auto hdr = co_await exchange.send_header({
                        .kind = fiber::http::OutgoingHeaderKind::Final,
                        .status_code = 200,
                        .headers = nullptr,
                        .body = fiber::http::HttpBodySpec::ContentLength(11),
                        .end_stream = false,
                });
                if (!hdr) {
                    small_promise->set_value({false, 0});
                    co_return;
                }
                const std::string body = "hello-world";
                auto written = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>(body.data()),
                                                           body.size(), true, 2s);
                small_promise->set_value({written.has_value(), written.value_or(0)});
                co_return;
            }

            Outcome out{};
            constexpr std::size_t kLargeLen = 700;
            auto hdr = co_await exchange.send_header({
                    .kind = fiber::http::OutgoingHeaderKind::Final,
                    .status_code = 200,
                    .headers = nullptr,
                    .body = fiber::http::HttpBodySpec::ContentLength(kLargeLen),
                    .end_stream = false,
            });
            if (!hdr) {
                large_promise->set_value(out);
                co_return;
            }

            const std::string body(kLargeLen, 'L');
            // 5-byte HEADERS + 3-byte DATA header + 600 bytes body = 608 bytes initial credit.
            auto first =
                    co_await exchange.write(reinterpret_cast<const std::uint8_t *>(body.data()), body.size(), true, 2s);
            if (!first) {
                large_promise->set_value(out);
                co_return;
            }
            out.large_first = *first;
            large_first_done->store(true, std::memory_order_release);

            auto second = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>(body.data() + *first),
                                                      body.size() - *first, true, 2s);
            if (second) {
                out.large_second = *second;
                out.large_ok = true;
            }
            large_promise->set_value(out);
            co_return;
        };

        ServerFixture fixture(endpoint.get(), options, ctx.options, ctx.handler);
        auto &h3 = fixture.connection();
        auto &quic = h3.quic();
        auto start = start_h3_on_loop(group.at(0), quic, options, h3, 608, 1024);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            auto req1 = headers_frame({
                    {":method", "GET"},
                    {":scheme", "https"},
                    {":authority", "example.com"},
                    {":path", "/small"},
            });
            auto req2 = headers_frame({
                    {":method", "GET"},
                    {":scheme", "https"},
                    {":authority", "example.com"},
                    {":path", "/large"},
            });
            feed_stream(quic, 0, req1, true, 0);
            feed_stream(quic, 4, req2, true, 0);

            for (int i = 0; i < 100 && !large_first_done->load(std::memory_order_acquire); ++i) {
                co_await fiber::async::sleep(5ms);
            }
            EXPECT_TRUE(quic.recv_max_stream_data_frame({.id = 4, .limit = 2048}).has_value());
        });

        ASSERT_EQ(small_future.wait_for(5s), std::future_status::ready);
        const auto [small_ok, small_written] = small_future.get();
        EXPECT_TRUE(small_ok);
        EXPECT_EQ(small_written, 11U);

        ASSERT_EQ(large_future.wait_for(5s), std::future_status::ready);
        const auto out = large_future.get();
        EXPECT_TRUE(out.large_ok);
        EXPECT_EQ(out.large_first, 600U);
        EXPECT_EQ(out.large_second, 100U);

        fixture.finish();
        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, SharedPtrHandlerConnectionDoesNotBumpHandlerRefCountPerRequest) {
    ::fiber::test::run_in_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();
        auto options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        fiber::http::Http3ServerOptions http_options;

        std::atomic<long> observed_use_count{0};
        std::atomic<int> handled{0};
        std::promise<void> all_done;
        auto all_done_future = all_done.get_future();

        std::shared_ptr<const fiber::http::HttpHandler> shared_handler;
        shared_handler = std::make_shared<const fiber::http::HttpHandler>(
                [&](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
                    observed_use_count.store(shared_handler.use_count(), std::memory_order_release);
                    EXPECT_EQ(exchange.request_headers().get("content-type"), "application/json");
                    EXPECT_EQ(exchange.request_headers().get("content-length"), "0");
                    EXPECT_TRUE(exchange.request_body_spec().is_content_length());
                    EXPECT_EQ(exchange.request_body_spec().content_length(), 0U);
                    auto hdr = co_await exchange.send_header({
                            .kind = fiber::http::OutgoingHeaderKind::Final,
                            .status_code = 200,
                            .headers = nullptr,
                            .body = fiber::http::HttpBodySpec::ContentLength(0),
                            .end_stream = true,
                    });
                    EXPECT_TRUE(hdr.has_value());
                    if (handled.fetch_add(1, std::memory_order_acq_rel) + 1 == 2) {
                        all_done.set_value();
                    }
                    co_return;
                });

        std::promise<void> closed;
        auto closed_future = closed.get_future();
        const fiber::http::Http3ServerConnection::Ops ops{
                .on_closed =
                        [](void *owner, fiber::http::Http3ServerConnection &) noexcept {
                            static_cast<std::promise<void> *>(owner)->set_value();
                        },
        };
        auto *conn = fiber::http::Http3ServerConnection::create(endpoint.get(), options, *shared_handler, http_options,
                                                                &closed, ops);
        ASSERT_NE(conn, nullptr);
        // Neither Http3ServerConnection nor ServerHttp3Request retains a shared_ptr copy.
        EXPECT_EQ(shared_handler.use_count(), 1L);

        auto start = start_h3_on_loop(group.at(0), conn->quic(), options, *conn);
        ASSERT_TRUE(start.ok);

        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            // Exercises static indexed fields: content-type: application/json (@46) and content-length: 0 (@4).
            auto req1 = headers_frame({
                    {":method", "POST"},
                    {":scheme", "https"},
                    {":authority", "example.com"},
                    {":path", "/refcount-1"},
                    {"content-type", "application/json"},
                    {"content-length", "0"},
            });
            auto req2 = headers_frame({
                    {":method", "POST"},
                    {":scheme", "https"},
                    {":authority", "example.com"},
                    {":path", "/refcount-2"},
                    {"content-type", "application/json"},
                    {"content-length", "0"},
            });
            feed_stream(conn->quic(), 0, req1, true, 0);
            feed_stream(conn->quic(), 4, req2, true, 0);
            co_return;
        });

        ASSERT_EQ(all_done_future.wait_for(5s), std::future_status::ready);
        EXPECT_EQ(observed_use_count.load(std::memory_order_acquire), 1L);

        std::promise<void> close_done;
        auto close_done_future = close_done.get_future();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            conn->close();
            conn->quic().mark_closed();
            co_await conn->wait_closed();
            fiber::http::Http3ServerConnectionTestAccess::notify_detached(*conn);
            close_done.set_value();
        });
        ASSERT_EQ(close_done_future.wait_for(5s), std::future_status::ready);
        ASSERT_EQ(closed_future.wait_for(5s), std::future_status::ready);
        EXPECT_EQ(shared_handler.use_count(), 1L);

        group.stop();
        group.join();
    });
}

TEST(Http3ServerConnectionTest, CompactConnectionShellLayout) {
    static_assert(sizeof(fiber::http::Http3ServerConnection) - sizeof(fiber::quic::QuicConnection) <= 1304);
    static_assert(sizeof(fiber::http::HttpExchange) <= 512);
    static_assert(sizeof(fiber::http::ServerHttp3Request) <= 1024);
    SUCCEED();
}
