#include <fiber/async/WaitGroup.h>
#include <fiber/common/NonMovable.h>
#include <fiber/http/ClientHttp3Exchange.h>

#include <cstddef>
#include <optional>
#include <tuple>
#include <type_traits>
#include "Http3ConnectionTestSupport.h"
#include "http/ClientHttp3Request.h"
#include "http/Http3FrameWriter.h"
#include "support/AllocFailure.h"

namespace {

enum class StoppedWrite { All, Chain, Raw, AllFin, ChainFin, RawFin, Trailer, Header };
enum class ResponseTiming { AfterStop, BufferedBeforeStop, CompleteBeforeStop };

template<typename F>
void check_client_request(F &&check) {
    fiber::event::EventLoopGroup group(1);
    group.start();
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    auto options = fiber::test::quic_options();
    options.role = fiber::quic::QuicConnectionRole::Client;
    options.original_destination_connection_id = connection_id_from({1, 2, 3, 4});
    options.remote_connection_id = connection_id_from({5, 6, 7, 8});
    ClientFixture fixture(endpoint.get(), options);
    auto &h3 = fixture.connection();
    ASSERT_TRUE(start_h3_on_loop(group.at(0), h3.quic(), options, h3).ok);
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        co_await check(h3);
        done.set_value();
    });
    EXPECT_EQ(future.wait_for(5s), std::future_status::ready);
    fixture.finish();
    group.stop();
    group.join();
}

fiber::http::Http3RequestHead upload_head() {
    return {.method = fiber::http::HttpMethod::Post, .scheme = "https", .authority = "example.com", .path = "/upload"};
}

void feed_bad_gateway(fiber::http::Http3ClientConnection &h3, std::uint64_t stream_id) {
    auto response = headers_frame({{":status", "502"}, {"content-length", "11"}});
    append_frame(response, data_frame("bad gateway"));
    feed_stream(h3.quic(), stream_id, response, true);
}

fiber::async::Task<void> expect_bad_gateway(fiber::http::ClientHttp3Exchange &exchange) {
    auto head = co_await exchange.read_header(1s);
    EXPECT_TRUE(head);
    if (!head || *head == nullptr) {
        ADD_FAILURE() << "missing response header";
        co_return;
    }
    EXPECT_EQ((*head)->status_code, 502);
    std::string body;
    for (;;) {
        auto chunk = co_await exchange.read_body(4, 1s);
        EXPECT_TRUE(chunk);
        if (!chunk) {
            co_return;
        }
        const bool complete = chunk->complete();
        auto bytes = chain_to_bytes(std::move(*chunk));
        body.append(bytes.begin(), bytes.end());
        if (complete) {
            break;
        }
    }
    EXPECT_EQ(body, "bad gateway");
    EXPECT_EQ(exchange.outcome(), fiber::http::Http3RequestOutcome::Complete);
}

fiber::async::Task<fiber::common::IoResult<void>> write_until_stopped(fiber::http::ClientHttp3Exchange &exchange,
                                                                      StoppedWrite kind, std::size_t size) {
    fiber::mem::BufPool pool;
    if (kind == StoppedWrite::Header) {
        std::string path(size, 'p');
        path.front() = '/';
        auto head = upload_head();
        head.path = path;
        co_return co_await exchange.send_request_header(head, false, 1s);
    }
    if (kind == StoppedWrite::Trailer) {
        fiber::http::HttpHeaders trailers(pool);
        const std::string value(size, 't');
        trailers.set("digest", value);
        co_return co_await exchange.write_trailer(trailers, 1s);
    }
    const bool fin = kind == StoppedWrite::AllFin || kind == StoppedWrite::ChainFin || kind == StoppedWrite::RawFin;
    const std::string payload(fin ? 0 : size, 'x');
    const auto *data = reinterpret_cast<const std::uint8_t *>(payload.data());
    if (kind == StoppedWrite::All || kind == StoppedWrite::AllFin) {
        auto result = co_await exchange.write_all(data, payload.size(), fin, 1s);
        co_return result ? fiber::common::IoResult<void>{} : std::unexpected(result.error());
    }
    if (kind == StoppedWrite::Raw || kind == StoppedWrite::RawFin) {
        std::size_t sent = 0;
        do {
            auto result = co_await exchange.write(data + sent, payload.size() - sent, fin, 1s);
            if (!result) {
                co_return std::unexpected(result.error());
            }
            sent += *result;
        } while (sent != payload.size());
        co_return fiber::common::IoResult<void>{};
    }
    fiber::mem::IoBufChain chain;
    if (!payload.empty()) {
        auto buf = fiber::mem::IoBuf::allocate(payload.size());
        if (!buf) {
            co_return std::unexpected(fiber::common::IoErr::NoMem);
        }
        std::memcpy(buf.writable_data(), payload.data(), payload.size());
        buf.commit(payload.size());
        if (!chain.append(std::move(buf))) {
            co_return std::unexpected(fiber::common::IoErr::NoMem);
        }
    }
    if (fin) {
        chain.mark_complete();
    }
    do {
        auto result = co_await exchange.write(chain, 1s);
        if (!result) {
            co_return std::unexpected(result.error());
        }
    } while (chain.readable_bytes() != 0 || chain.complete());
    co_return fiber::common::IoResult<void>{};
}

class Http3StoppedUploadTest : public testing::TestWithParam<std::tuple<StoppedWrite, ResponseTiming>> {};

TEST_P(Http3StoppedUploadTest, PreservesResponseAfterWriteFailure) {
    const auto [kind, timing] = GetParam();
    check_client_request([&](fiber::http::Http3ClientConnection &h3) -> fiber::async::Task<void> {
        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        EXPECT_TRUE(co_await exchange.send_request_header(upload_head(), false, 1s));
        if (timing != ResponseTiming::AfterStop) {
            feed_bad_gateway(h3, exchange.stream_id());
        }
        if (timing == ResponseTiming::CompleteBeforeStop) {
            co_await expect_bad_gateway(exchange);
        }
        EXPECT_TRUE(h3.quic().recv_stop_sending_frame(
                {.id = exchange.stream_id(),
                 .error_code = static_cast<std::uint64_t>(fiber::http::Http3ErrorCode::NoError)}));
        auto written = co_await write_until_stopped(exchange, kind, 1);
        EXPECT_FALSE(written);
        if (!written) {
            EXPECT_EQ(written.error(), fiber::common::IoErr::BrokenPipe);
        }
        EXPECT_FALSE(exchange.stream()->stop_sending());
        if (timing == ResponseTiming::AfterStop) {
            feed_bad_gateway(h3, exchange.stream_id());
        }
        if (timing == ResponseTiming::CompleteBeforeStop) {
            EXPECT_EQ(exchange.outcome(), fiber::http::Http3RequestOutcome::Complete);
            auto body = co_await exchange.read_body(4, 1s);
            EXPECT_TRUE(body && body->complete());
        } else {
            EXPECT_EQ(exchange.outcome(), fiber::http::Http3RequestOutcome::PossiblyProcessed);
            co_await expect_bad_gateway(exchange);
        }
    });
}

INSTANTIATE_TEST_SUITE_P(WriteEntries, Http3StoppedUploadTest,
                         testing::Combine(testing::Values(StoppedWrite::All, StoppedWrite::Chain, StoppedWrite::Raw,
                                                          StoppedWrite::AllFin, StoppedWrite::ChainFin,
                                                          StoppedWrite::RawFin, StoppedWrite::Trailer),
                                          testing::Values(ResponseTiming::AfterStop, ResponseTiming::BufferedBeforeStop,
                                                          ResponseTiming::CompleteBeforeStop)));

class Http3BlockedUploadTest : public testing::TestWithParam<StoppedWrite> {};

TEST_P(Http3BlockedUploadTest, StopSendingWakesWriterAndPreservesResponse) {
    const auto kind = GetParam();
    check_client_request([&](fiber::http::Http3ClientConnection &h3) -> fiber::async::Task<void> {
        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        if (kind != StoppedWrite::Header) {
            EXPECT_TRUE(co_await exchange.send_request_header(upload_head(), false, 1s));
        }
        fiber::async::WaitGroup writer;
        writer.add();
        bool write_finished = false;
        fiber::async::spawn(fiber::event::EventLoop::current(), [&]() -> fiber::async::DetachedTask {
            auto written = co_await write_until_stopped(exchange, kind, 2048);
            EXPECT_FALSE(written);
            if (!written) {
                EXPECT_EQ(written.error(), fiber::common::IoErr::BrokenPipe);
            }
            write_finished = true;
            writer.done();
        });
        co_await fiber::async::sleep(10ms);
        EXPECT_FALSE(write_finished);
        EXPECT_TRUE(h3.quic().recv_stop_sending_frame(
                {.id = exchange.stream_id(),
                 .error_code = static_cast<std::uint64_t>(fiber::http::Http3ErrorCode::NoError)}));
        co_await writer.join();
        EXPECT_FALSE(exchange.stream()->stop_sending());
        // Retries must fail before validating any unfinished DATA frame suffix.
        auto retry = co_await exchange.write(nullptr, 0, true, 1s);
        EXPECT_FALSE(retry);
        if (!retry) {
            EXPECT_EQ(retry.error(), fiber::common::IoErr::BrokenPipe);
        }
        feed_bad_gateway(h3, exchange.stream_id());
        co_await expect_bad_gateway(exchange);
    });
}

INSTANTIATE_TEST_SUITE_P(WriteEntries, Http3BlockedUploadTest,
                         testing::Values(StoppedWrite::All, StoppedWrite::Chain, StoppedWrite::Raw,
                                         StoppedWrite::Trailer, StoppedWrite::Header));

enum class StoppedResponseFailure { Reset, Truncated, Timeout, Abort, Goaway, ConnectionClose };

class Http3StoppedResponseTest : public testing::TestWithParam<StoppedResponseFailure> {};

TEST_P(Http3StoppedResponseTest, StillReportsResponseFailure) {
    const auto failure = GetParam();
    check_client_request([&](fiber::http::Http3ClientConnection &h3) -> fiber::async::Task<void> {
        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        EXPECT_TRUE(co_await exchange.send_request_header(upload_head(), false, 1s));
        EXPECT_TRUE(h3.quic().recv_stop_sending_frame(
                {.id = exchange.stream_id(),
                 .error_code = static_cast<std::uint64_t>(fiber::http::Http3ErrorCode::NoError)}));
        EXPECT_FALSE(co_await write_until_stopped(exchange, StoppedWrite::All, 1));
        switch (failure) {
            case StoppedResponseFailure::Reset:
                EXPECT_TRUE(h3.quic().recv_reset_stream_frame(
                        {.id = exchange.stream_id(),
                         .error_code = static_cast<std::uint64_t>(fiber::http::Http3ErrorCode::RequestRejected),
                         .final_size = 0}));
                break;
            case StoppedResponseFailure::Truncated: {
                auto response = headers_frame({{":status", "502"}, {"content-length", "11"}});
                append_frame(response, data_frame("bad"));
                feed_stream(h3.quic(), exchange.stream_id(), response, true);
                auto head = co_await exchange.read_header(1s);
                EXPECT_TRUE(head && *head != nullptr);
                auto body = co_await exchange.read_body(1024, 1s);
                EXPECT_FALSE(body);
                EXPECT_NE(exchange.outcome(), fiber::http::Http3RequestOutcome::Complete);
                co_return;
            }
            case StoppedResponseFailure::Timeout:
                break;
            case StoppedResponseFailure::Abort:
                EXPECT_TRUE(exchange.abort());
                EXPECT_TRUE(exchange.stream()->stop_sending());
                break;
            case StoppedResponseFailure::Goaway: {
                auto control = control_settings_stream();
                append_control_varint_frame(control, fiber::http::Http3FrameType::Goaway, exchange.stream_id());
                feed_stream(h3.quic(), 3, control);
                co_await fiber::async::sleep(10ms);
                break;
            }
            case StoppedResponseFailure::ConnectionClose:
                fiber::http::Http3ClientConnectionTestAccess::close(h3);
                break;
        }
        auto head = co_await exchange.read_header(10ms);
        EXPECT_FALSE(head);
        EXPECT_EQ(exchange.outcome(),
                  failure == StoppedResponseFailure::Reset || failure == StoppedResponseFailure::Goaway
                          ? fiber::http::Http3RequestOutcome::Rejected
                          : fiber::http::Http3RequestOutcome::PossiblyProcessed);
    });
}

INSTANTIATE_TEST_SUITE_P(ResponseErrors, Http3StoppedResponseTest,
                         testing::Values(StoppedResponseFailure::Reset, StoppedResponseFailure::Truncated,
                                         StoppedResponseFailure::Timeout, StoppedResponseFailure::Abort,
                                         StoppedResponseFailure::Goaway, StoppedResponseFailure::ConnectionClose));

TEST(Http3ClientConnectionTest, UploadTimeoutStillAbortsResponse) {
    check_client_request([](fiber::http::Http3ClientConnection &h3) -> fiber::async::Task<void> {
        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        EXPECT_TRUE(co_await exchange.send_request_header(upload_head(), false, 1s));
        const std::string payload(2048, 'x');
        auto written = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>(payload.data()),
                                                   payload.size(), false, 10ms);
        EXPECT_FALSE(written);
        if (!written) {
            EXPECT_EQ(written.error(), fiber::common::IoErr::TimedOut);
        }
        EXPECT_TRUE(exchange.stream()->stop_sending());
        auto head = co_await exchange.read_header(10ms);
        EXPECT_FALSE(head);
        if (!head) {
            EXPECT_EQ(head.error(), fiber::common::IoErr::TimedOut);
        }
    });
}

TEST(Http3ClientConnectionTest, OtherStopSendingCodesPreserveResponse) {
    check_client_request([](fiber::http::Http3ClientConnection &h3) -> fiber::async::Task<void> {
        for (const std::uint64_t code: {static_cast<std::uint64_t>(fiber::http::Http3ErrorCode::RequestCancelled),
                                        static_cast<std::uint64_t>(0xdead)}) {
            fiber::mem::BufPool pool;
            auto exchange = h3.open_exchange(pool);
            EXPECT_TRUE(co_await exchange.send_request_header(upload_head(), false, 1s));
            EXPECT_TRUE(h3.quic().recv_stop_sending_frame({.id = exchange.stream_id(), .error_code = code}));
            auto written = co_await exchange.write(nullptr, 0, true, 1s);
            EXPECT_FALSE(written);
            if (!written) {
                EXPECT_EQ(written.error(), fiber::common::IoErr::BrokenPipe);
            }
            feed_bad_gateway(h3, exchange.stream_id());
            co_await expect_bad_gateway(exchange);
        }
    });
}

TEST(Http3ClientConnectionTest, CompletedResponseSurvivesUploadTimeout) {
    check_client_request([](fiber::http::Http3ClientConnection &h3) -> fiber::async::Task<void> {
        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        EXPECT_TRUE(co_await exchange.send_request_header(upload_head(), false, 1s));
        feed_bad_gateway(h3, exchange.stream_id());
        co_await expect_bad_gateway(exchange);
        const std::string payload(2048, 'x');
        auto written = co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>(payload.data()),
                                                   payload.size(), false, 10ms);
        EXPECT_FALSE(written);
        if (!written) {
            EXPECT_EQ(written.error(), fiber::common::IoErr::TimedOut);
        }
        EXPECT_FALSE(exchange.stream()->stop_sending());
        EXPECT_TRUE(exchange.stream()->send_aborted());
        auto retry = co_await exchange.write(nullptr, 0, true, 1s);
        EXPECT_FALSE(retry);
        if (!retry) {
            EXPECT_EQ(retry.error(), fiber::common::IoErr::BrokenPipe);
        }
        EXPECT_EQ(exchange.outcome(), fiber::http::Http3RequestOutcome::Complete);
        auto body = co_await exchange.read_body(4, 1s);
        EXPECT_TRUE(body && body->complete());
    });
}

TEST(Http3ClientConnectionTest, ReadBodyReturnsStreamingChunkBeforeMaxBytesOrFin) {
    check_client_request([](fiber::http::Http3ClientConnection &h3) -> fiber::async::Task<void> {
        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        fiber::http::Http3RequestHead req{
                .method = fiber::http::HttpMethod::Get,
                .scheme = "https",
                .authority = "example.com",
                .path = "/stream",
        };
        EXPECT_TRUE(co_await exchange.send_request_header(req, true, 1s));

        auto part1 = headers_frame({{":status", "200"}});
        append_frame(part1, data_frame("event-1\n"));
        std::uint64_t offset = 0;
        feed_stream(h3.quic(), exchange.stream_id(), part1, false, offset);
        offset += part1.size();

        auto head = co_await exchange.read_header(1s);
        EXPECT_TRUE(head && *head != nullptr);
        if (!head || *head == nullptr) {
            co_return;
        }
        EXPECT_EQ((*head)->status_code, 200);

        auto chunk1 = co_await exchange.read_body(static_cast<std::size_t>(64 * 1024), 100ms);
        EXPECT_TRUE(chunk1);
        if (!chunk1) {
            co_return;
        }
        EXPECT_FALSE(chunk1->complete());
        auto bytes1 = chain_to_bytes(std::move(*chunk1));
        EXPECT_EQ(std::string(bytes1.begin(), bytes1.end()), "event-1\n");

        auto part2 = data_frame("");
        append_frame(part2, data_frame("event-2\n"));
        feed_stream(h3.quic(), exchange.stream_id(), part2, false, offset);
        offset += part2.size();

        auto chunk2 = co_await exchange.read_body(static_cast<std::size_t>(64 * 1024), 100ms);
        EXPECT_TRUE(chunk2);
        if (!chunk2) {
            co_return;
        }
        EXPECT_FALSE(chunk2->complete());
        auto bytes2 = chain_to_bytes(std::move(*chunk2));
        EXPECT_EQ(std::string(bytes2.begin(), bytes2.end()), "event-2\n");

        auto part3 = data_frame("event-3\n");
        feed_stream(h3.quic(), exchange.stream_id(), part3, true, offset);

        auto chunk3 = co_await exchange.read_body(static_cast<std::size_t>(64 * 1024), 100ms);
        EXPECT_TRUE(chunk3);
        if (!chunk3) {
            co_return;
        }
        EXPECT_TRUE(chunk3->complete());
        auto bytes3 = chain_to_bytes(std::move(*chunk3));
        EXPECT_EQ(std::string(bytes3.begin(), bytes3.end()), "event-3\n");
        EXPECT_EQ(exchange.outcome(), fiber::http::Http3RequestOutcome::Complete);
    });
}

TEST(Http3ClientConnectionTest, ReadBodyReturnsPartialDataFrameChunkWithoutWaitingForFrameEnd) {
    check_client_request([](fiber::http::Http3ClientConnection &h3) -> fiber::async::Task<void> {
        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        fiber::http::Http3RequestHead req{
                .method = fiber::http::HttpMethod::Get,
                .scheme = "https",
                .authority = "example.com",
                .path = "/partial-frame",
        };
        EXPECT_TRUE(co_await exchange.send_request_header(req, true, 1s));

        auto full = headers_frame({{":status", "200"}});
        auto frame = data_frame("hello-streaming-body");
        // Feed HEADERS + DATA frame header + only the first 5 payload bytes ("hello").
        const std::size_t first_payload_cut = frame.size() - 15;
        std::vector<std::uint8_t> part1 = full;
        part1.insert(part1.end(), frame.begin(), frame.begin() + static_cast<std::ptrdiff_t>(first_payload_cut));
        std::vector<std::uint8_t> part2(frame.begin() + static_cast<std::ptrdiff_t>(first_payload_cut), frame.end());

        feed_stream(h3.quic(), exchange.stream_id(), part1, false, 0);

        auto head = co_await exchange.read_header(1s);
        EXPECT_TRUE(head && *head != nullptr);
        if (!head || *head == nullptr) {
            co_return;
        }
        EXPECT_EQ((*head)->status_code, 200);

        auto chunk1 = co_await exchange.read_body(static_cast<std::size_t>(64 * 1024), 100ms);
        EXPECT_TRUE(chunk1);
        if (!chunk1) {
            co_return;
        }
        EXPECT_FALSE(chunk1->complete());
        auto bytes1 = chain_to_bytes(std::move(*chunk1));
        EXPECT_EQ(std::string(bytes1.begin(), bytes1.end()), "hello");

        feed_stream(h3.quic(), exchange.stream_id(), part2, true, part1.size());

        auto chunk2 = co_await exchange.read_body(static_cast<std::size_t>(64 * 1024), 100ms);
        EXPECT_TRUE(chunk2);
        if (!chunk2) {
            co_return;
        }
        EXPECT_TRUE(chunk2->complete());
        auto bytes2 = chain_to_bytes(std::move(*chunk2));
        EXPECT_EQ(std::string(bytes2.begin(), bytes2.end()), "-streaming-body");
        EXPECT_EQ(exchange.outcome(), fiber::http::Http3RequestOutcome::Complete);
    });
}

TEST(Http3ClientConnectionTest, ReadBodyExactMaxBytesFinCompletesResponse) {
    check_client_request([](fiber::http::Http3ClientConnection &h3) -> fiber::async::Task<void> {
        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        EXPECT_TRUE(co_await exchange.send_request_header(upload_head(), true, 1s));
        feed_bad_gateway(h3, exchange.stream_id());

        auto head = co_await exchange.read_header(1s);
        EXPECT_TRUE(head && *head != nullptr);
        if (!head || *head == nullptr) {
            co_return;
        }
        EXPECT_EQ((*head)->status_code, 502);

        auto body = co_await exchange.read_body(11, 1s);
        EXPECT_TRUE(body);
        if (!body) {
            co_return;
        }
        EXPECT_TRUE(body->complete());
        auto bytes = chain_to_bytes(std::move(*body));
        EXPECT_EQ(std::string(bytes.begin(), bytes.end()), "bad gateway");
        EXPECT_EQ(exchange.outcome(), fiber::http::Http3RequestOutcome::Complete);
    });
}

TEST(Http3ClientConnectionTest, ClientClosesConnectionOnHttp2ReservedFramesOnResponseStream) {
    for (const std::uint64_t reserved_type: {0x02ULL, 0x06ULL, 0x08ULL, 0x09ULL}) {
        SCOPED_TRACE(reserved_type);
        check_client_request([reserved_type](fiber::http::Http3ClientConnection &h3) -> fiber::async::Task<void> {
            fiber::mem::BufPool pool;
            auto exchange = h3.open_exchange(pool);
            fiber::http::Http3RequestHead req{
                    .method = fiber::http::HttpMethod::Get,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/reserved",
            };
            EXPECT_TRUE(co_await exchange.send_request_header(req, true, 1s));

            std::vector<std::uint8_t> response;
            append_varint(response, reserved_type);
            append_varint(response, 0);
            append_frame(response, headers_frame({{":status", "200"}}));
            feed_stream(h3.quic(), exchange.stream_id(), response, true);

            auto head = co_await exchange.read_header(1s);
            EXPECT_FALSE(head);
            EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Closing);
            EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::FrameUnexpected);
        });
    }
}

TEST(Http3ClientConnectionTest, ClientClosesConnectionOnResponseStreamConnectionErrors) {
    auto run_header_case = [](const char *label, const std::vector<std::uint8_t> &response,
                              fiber::http::Http3ErrorCode expected_error) {
        SCOPED_TRACE(label);
        check_client_request(
                [&response, expected_error](fiber::http::Http3ClientConnection &h3) -> fiber::async::Task<void> {
                    fiber::mem::BufPool pool;
                    auto exchange = h3.open_exchange(pool);
                    fiber::http::Http3RequestHead req{
                            .method = fiber::http::HttpMethod::Get,
                            .scheme = "https",
                            .authority = "example.com",
                            .path = "/err",
                    };
                    EXPECT_TRUE(co_await exchange.send_request_header(req, true, 1s));
                    feed_stream(h3.quic(), exchange.stream_id(), response, true);

                    auto head = co_await exchange.read_header(1s);
                    EXPECT_FALSE(head);
                    EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Closing);
                    EXPECT_EQ(h3.close_error(), expected_error);
                });
    };

    {
        std::vector<std::uint8_t> response;
        append_varint(response, static_cast<std::uint64_t>(fiber::http::Http3FrameType::Settings));
        append_varint(response, 0);
        run_header_case("SETTINGS on response stream", response, fiber::http::Http3ErrorCode::FrameUnexpected);
    }
    {
        std::vector<std::uint8_t> response;
        append_varint(response, static_cast<std::uint64_t>(fiber::http::Http3FrameType::PushPromise));
        append_varint(response, 0);
        run_header_case("PUSH_PROMISE on response stream", response, fiber::http::Http3ErrorCode::IdError);
    }
    {
        std::vector<std::uint8_t> response;
        append_varint(response, static_cast<std::uint64_t>(fiber::http::Http3FrameType::Headers));
        append_varint(response, 2);
        response.push_back(0x01);
        response.push_back(0x00);
        run_header_case("Malformed QPACK on response stream", response,
                        fiber::http::Http3ErrorCode::QpackDecompressionFailed);
    }
    {
        SCOPED_TRACE("HTTP/2 reserved frame during client read_body");
        check_client_request([](fiber::http::Http3ClientConnection &h3) -> fiber::async::Task<void> {
            fiber::mem::BufPool pool;
            auto exchange = h3.open_exchange(pool);
            fiber::http::Http3RequestHead req{
                    .method = fiber::http::HttpMethod::Get,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/body-reserved",
            };
            EXPECT_TRUE(co_await exchange.send_request_header(req, true, 1s));

            std::vector<std::uint8_t> response = headers_frame({{":status", "200"}});
            append_varint(response, 0x08ULL);
            append_varint(response, 0);
            feed_stream(h3.quic(), exchange.stream_id(), response, true);

            auto head = co_await exchange.read_header(1s);
            EXPECT_TRUE(head && *head != nullptr);
            auto body = co_await exchange.read_body(1024, 1s);
            EXPECT_FALSE(body);
            EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Closing);
            EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::FrameUnexpected);
        });
    }
}

TEST(Http3ClientConnectionTest, ReadHeaderDeadlineCapsSlowTrickledInput) {
    check_client_request([](fiber::http::Http3ClientConnection &h3) -> fiber::async::Task<void> {
        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        fiber::http::Http3RequestHead req{
                .method = fiber::http::HttpMethod::Get,
                .scheme = "https",
                .authority = "example.com",
                .path = "/slow-header",
        };
        EXPECT_TRUE(co_await exchange.send_request_header(req, true, 1s));

        // Unknown frame type 0x21 with length 4, trickled 1 byte every 120ms (< 200ms timeout).
        std::vector<std::uint8_t> init;
        append_varint(init, 0x21ULL);
        append_varint(init, 4);
        init.push_back(0x41);
        feed_stream(h3.quic(), exchange.stream_id(), init, false, 0);

        fiber::async::WaitGroup feeder;
        feeder.add();
        const std::uint64_t stream_id = exchange.stream_id();
        std::uint64_t next_offset = init.size();
        fiber::async::spawn(fiber::event::EventLoop::current(),
                            [&h3, &feeder, stream_id, next_offset]() mutable -> fiber::async::DetachedTask {
                                for (int i = 0; i < 3; ++i) {
                                    co_await fiber::async::sleep(120ms);
                                    if (h3.quic().closing() || h3.quic().find_stream(stream_id) == nullptr) {
                                        break;
                                    }
                                    feed_stream(h3.quic(), stream_id, {0x41}, false, next_offset);
                                    ++next_offset;
                                }
                                feeder.done();
                            });

        const auto started = std::chrono::steady_clock::now();
        auto head = co_await exchange.read_header(200ms);
        const auto elapsed = std::chrono::steady_clock::now() - started;

        EXPECT_FALSE(head);
        if (!head) {
            EXPECT_EQ(head.error(), fiber::common::IoErr::TimedOut);
        }
        EXPECT_GE(elapsed, 180ms);
        EXPECT_LT(elapsed, 310ms);

        co_await feeder.join();
    });
}

TEST(Http3ClientConnectionTest, ReadBodyDeadlineCapsSlowTrickledInput) {
    check_client_request([](fiber::http::Http3ClientConnection &h3) -> fiber::async::Task<void> {
        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        fiber::http::Http3RequestHead req{
                .method = fiber::http::HttpMethod::Get,
                .scheme = "https",
                .authority = "example.com",
                .path = "/slow-body",
        };
        EXPECT_TRUE(co_await exchange.send_request_header(req, true, 1s));

        std::vector<std::uint8_t> init = headers_frame({{":status", "200"}});
        append_varint(init, 0x21ULL);
        append_varint(init, 4);
        init.push_back(0x41);
        feed_stream(h3.quic(), exchange.stream_id(), init, false, 0);

        auto head = co_await exchange.read_header(1s);
        EXPECT_TRUE(head && *head != nullptr);
        if (!head || *head == nullptr) {
            co_return;
        }

        fiber::async::WaitGroup feeder;
        feeder.add();
        const std::uint64_t stream_id = exchange.stream_id();
        std::uint64_t next_offset = init.size();
        fiber::async::spawn(fiber::event::EventLoop::current(),
                            [&h3, &feeder, stream_id, next_offset]() mutable -> fiber::async::DetachedTask {
                                for (int i = 0; i < 3; ++i) {
                                    co_await fiber::async::sleep(120ms);
                                    if (h3.quic().closing() || h3.quic().find_stream(stream_id) == nullptr) {
                                        break;
                                    }
                                    feed_stream(h3.quic(), stream_id, {0x41}, false, next_offset);
                                    ++next_offset;
                                }
                                feeder.done();
                            });

        const auto started = std::chrono::steady_clock::now();
        auto body = co_await exchange.read_body(1024, 200ms);
        const auto elapsed = std::chrono::steady_clock::now() - started;

        EXPECT_FALSE(body);
        if (!body) {
            EXPECT_EQ(body.error(), fiber::common::IoErr::TimedOut);
        }
        EXPECT_GE(elapsed, 180ms);
        EXPECT_LT(elapsed, 310ms);

        co_await feeder.join();
    });
}

} // namespace

TEST(Http3ClientConnectionTest, LocalSettingsUseConfiguredFieldSectionLimit) {
    static_assert(sizeof(fiber::http::Http3ClientConnection) - sizeof(fiber::quic::QuicConnection) <= 1288);
    static_assert(sizeof(fiber::http::ClientHttp3Request) <= 576);
    fiber::event::EventLoopGroup group(1);
    group.start();
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    auto quic_options = fiber::test::quic_options();
    quic_options.role = fiber::quic::QuicConnectionRole::Client;
    struct Case {
        std::size_t receive_limit;
        std::uint64_t advertised_limit;
        std::uint64_t expected;
    };
    const Case cases[] = {{.receive_limit = fiber::http::kDefaultMaxHeaderListSize,
                           .advertised_limit = 0,
                           .expected = static_cast<std::uint64_t>(fiber::http::kDefaultMaxHeaderListSize)},
                          {.receive_limit = 4096, .advertised_limit = 0, .expected = 4096},
                          {.receive_limit = 4096, .advertised_limit = 2048, .expected = 2048},
                          {.receive_limit = 0, .advertised_limit = 0, .expected = 0}};
    for (const auto &test: cases) {
        fiber::http::Http3Client::Options options{};
        options.max_header_list_size = test.receive_limit;
        options.local_settings.qpack_max_table_capacity = 4096;
        options.local_settings.qpack_blocked_streams = 16;
        options.local_settings.max_field_section_size = test.advertised_limit;
        ClientFixture fixture(endpoint.get(), quic_options, options);
        EXPECT_EQ(fixture.connection().local_settings().qpack_max_table_capacity, 0U);
        EXPECT_EQ(fixture.connection().local_settings().qpack_blocked_streams, 0U);
        EXPECT_EQ(fixture.connection().local_settings().max_field_section_size, test.expected);
        fixture.finish();
    }
    group.stop();
    group.join();
}

TEST(Http3ClientConnectionTest, ClientStopsAcceptingRequestsWhenQuicShutdownBegins) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    quic_options.role = fiber::quic::QuicConnectionRole::Client;
    quic_options.original_destination_connection_id = connection_id_from({0x01, 0x02, 0x03, 0x04});
    quic_options.remote_connection_id = connection_id_from({0x11, 0x12, 0x13, 0x14});
    ClientFixture fixture(endpoint.get(), quic_options);
    auto &h3 = fixture.connection();
    auto &quic = h3.quic();

    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);
    ASSERT_TRUE(h3.accepting_requests());

    std::promise<bool> stopped_accepting;
    auto stopped_future = stopped_accepting.get_future();
    fiber::async::spawn(group.at(0), [&quic, &h3, &stopped_accepting]() -> fiber::async::DetachedTask {
        quic.shutdown();
        stopped_accepting.set_value(h3.state() == fiber::http::Http3ConnectionState::Running && quic.shutting_down() &&
                                    !h3.accepting_requests());
        co_return;
    });
    ASSERT_EQ(stopped_future.wait_for(2s), std::future_status::ready);
    EXPECT_TRUE(stopped_future.get());

    fixture.finish();
    group.stop();
    group.join();
}

TEST(Http3ClientConnectionTest, ClientDrainsAndRejectsRequestsAtOrAbovePeerGoawayId) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    quic_options.role = fiber::quic::QuicConnectionRole::Client;
    quic_options.original_destination_connection_id = connection_id_from({0x01, 0x02, 0x03, 0x04});
    quic_options.remote_connection_id = connection_id_from({0x11, 0x12, 0x13, 0x14});
    ClientFixture fixture(endpoint.get(), quic_options);
    auto &h3 = fixture.connection();
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    ClientRequestNotification below_notification;
    ClientRequestNotification equal_notification;
    ClientRequestNotification above_notification;
    fiber::http::Http3ClientRequestEntry below{
            .owner = &below_notification,
            .on_rejected = &on_client_request_rejected,
            .on_connection_close = &on_client_request_closed,
            .stream_id = 0,
    };
    fiber::http::Http3ClientRequestEntry equal{
            .owner = &equal_notification,
            .on_rejected = &on_client_request_rejected,
            .on_connection_close = &on_client_request_closed,
            .stream_id = 4,
    };
    fiber::http::Http3ClientRequestEntry above{
            .owner = &above_notification,
            .on_rejected = &on_client_request_rejected,
            .on_connection_close = &on_client_request_closed,
            .stream_id = 8,
    };
    ASSERT_TRUE(fiber::http::Http3ClientConnectionTestAccess::register_client_request(h3, below));
    ASSERT_TRUE(fiber::http::Http3ClientConnectionTestAccess::register_client_request(h3, equal));
    ASSERT_TRUE(fiber::http::Http3ClientConnectionTestAccess::register_client_request(h3, above));

    auto control = control_settings_stream();
    append_control_varint_frame(control, fiber::http::Http3FrameType::Goaway, 4);
    std::promise<void> feed_done;
    auto feed_future = feed_done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &control, &feed_done]() -> fiber::async::DetachedTask {
        return feed_stream_then_delay(&quic, &control, 3, &feed_done);
    });

    ASSERT_EQ(feed_future.wait_for(2s), std::future_status::ready);
    EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Draining);
    EXPECT_TRUE(h3.peer_goaway_received());
    EXPECT_EQ(h3.peer_goaway_id(), 4U);
    EXPECT_FALSE(h3.accepting_requests());
    EXPECT_EQ(below_notification.rejected, 0U);
    EXPECT_EQ(equal_notification.rejected, 1U);
    EXPECT_EQ(equal_notification.goaway_id, 4U);
    EXPECT_EQ(above_notification.rejected, 1U);
    EXPECT_EQ(above_notification.goaway_id, 4U);

    std::promise<void> closed;
    auto closed_future = closed.get_future();
    fiber::async::spawn(group.at(0), [&h3, &below, &closed]() -> fiber::async::DetachedTask {
        fiber::http::Http3ClientConnectionTestAccess::unregister_client_request(h3, below);
        h3.graceful_shutdown();
        co_await h3.wait_closed();
        closed.set_value();
        co_return;
    });
    ASSERT_EQ(closed_future.wait_for(2s), std::future_status::ready);
    EXPECT_EQ(below_notification.closed, 0U);

    fixture.finish();
    group.stop();
    group.join();
}

TEST(Http3ClientConnectionTest, ClientRejectsIncreasingPeerGoawayId) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    quic_options.role = fiber::quic::QuicConnectionRole::Client;
    quic_options.original_destination_connection_id = connection_id_from({0x01, 0x02, 0x03, 0x04});
    quic_options.remote_connection_id = connection_id_from({0x11, 0x12, 0x13, 0x14});
    ClientFixture fixture(endpoint.get(), quic_options);
    auto &h3 = fixture.connection();
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    auto control = control_settings_stream();
    append_control_varint_frame(control, fiber::http::Http3FrameType::Goaway, 4);
    append_control_varint_frame(control, fiber::http::Http3FrameType::Goaway, 8);
    std::promise<void> closed;
    auto closed_future = closed.get_future();
    fiber::async::spawn(group.at(0), [&quic, &h3, &control, &closed]() -> fiber::async::DetachedTask {
        return feed_stream_then_wait_closed(&quic, &h3, &control, 3, &closed);
    });

    ASSERT_EQ(closed_future.wait_for(2s), std::future_status::ready);
    EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::IdError);

    fixture.finish();
    group.stop();
    group.join();
}

TEST(Http3ClientConnectionTest, ClientRejectsPushStreamWhenPushIsDisabled) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    quic_options.role = fiber::quic::QuicConnectionRole::Client;
    quic_options.original_destination_connection_id = connection_id_from({0x01, 0x02, 0x03, 0x04});
    quic_options.remote_connection_id = connection_id_from({0x11, 0x12, 0x13, 0x14});
    ClientFixture fixture(endpoint.get(), quic_options);
    auto &h3 = fixture.connection();
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    auto push = uni_stream_type(fiber::http::Http3StreamType::Push);
    append_varint(push, 0);
    std::promise<void> closed;
    auto closed_future = closed.get_future();
    fiber::async::spawn(group.at(0), [&quic, &h3, &push, &closed]() -> fiber::async::DetachedTask {
        return feed_stream_then_wait_closed(&quic, &h3, &push, 3, &closed);
    });

    ASSERT_EQ(closed_future.wait_for(2s), std::future_status::ready);
    EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::IdError);

    fixture.finish();
    group.stop();
    group.join();
}

TEST(Http3ClientConnectionTest, ClientRejectsMaxPushIdFrame) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    quic_options.role = fiber::quic::QuicConnectionRole::Client;
    quic_options.original_destination_connection_id = connection_id_from({0x01, 0x02, 0x03, 0x04});
    quic_options.remote_connection_id = connection_id_from({0x11, 0x12, 0x13, 0x14});
    ClientFixture fixture(endpoint.get(), quic_options);
    auto &h3 = fixture.connection();
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    auto control = control_settings_stream();
    append_control_varint_frame(control, fiber::http::Http3FrameType::MaxPushId, 0);
    std::promise<void> closed;
    auto closed_future = closed.get_future();
    fiber::async::spawn(group.at(0), [&quic, &h3, &control, &closed]() -> fiber::async::DetachedTask {
        return feed_stream_then_wait_closed(&quic, &h3, &control, 3, &closed);
    });

    ASSERT_EQ(closed_future.wait_for(2s), std::future_status::ready);
    EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::FrameUnexpected);

    fixture.finish();
    group.stop();
    group.join();
}

namespace {
void check_local_drain_with_registered_request(std::chrono::milliseconds drain_timeout, bool complete_in_flight) {
    fiber::event::EventLoopGroup group(1);
    group.start();
    auto options = fiber::test::quic_options();
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    options.role = fiber::quic::QuicConnectionRole::Client;
    options.original_destination_connection_id = connection_id_from({1, 2, 3, 4});
    options.remote_connection_id = connection_id_from({5, 6, 7, 8});
    fiber::http::Http3Client::Options client_options{};
    client_options.drain_timeout = drain_timeout;
    ClientFixture fixture(endpoint.get(), options, client_options);
    auto &h3 = fixture.connection();
    ASSERT_TRUE(start_h3_on_loop(group.at(0), h3.quic(), options, h3).ok);
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        fiber::http::Http3RequestHead head{
                .method = fiber::http::HttpMethod::Get, .scheme = "https", .authority = "example.com", .path = "/"};
        EXPECT_TRUE(co_await exchange.send_request_header(head, true));
        EXPECT_TRUE(h3.accepting_requests());

        const auto drain_started = std::chrono::steady_clock::now();
        h3.graceful_shutdown();
        co_await fiber::async::sleep(20ms);
        EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Draining);

        if (complete_in_flight) {
            // The registered request finishes well inside the drain timeout, so
            // the drain must proceed as soon as its entry settles.
            auto response = headers_frame({{":status", "200"}, {"content-length", "0"}});
            feed_stream(h3.quic(), exchange.stream_id(), response, true);
            EXPECT_TRUE(co_await exchange.read_header(1s));
            auto body = co_await exchange.read_body(1024, 1s);
            EXPECT_TRUE(body);
            EXPECT_EQ(exchange.outcome(), fiber::http::Http3RequestOutcome::Complete);
        }

        co_await h3.wait_closed();
        const auto elapsed = std::chrono::steady_clock::now() - drain_started;
        EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Closed);
        EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::NoError);
        if (complete_in_flight) {
            EXPECT_LT(elapsed, 2s);
        } else {
            // The registered request never settles on its own: the drain holds
            // until the timeout forces the close, then the entry is detached.
            EXPECT_GE(elapsed, drain_timeout - std::chrono::milliseconds(25));
            EXPECT_LT(elapsed, 5s);
            auto header = co_await exchange.read_header(1s);
            EXPECT_FALSE(header);
            EXPECT_EQ(exchange.outcome(), fiber::http::Http3RequestOutcome::PossiblyProcessed);
        }
        done.set_value();
    });
    ASSERT_EQ(future.wait_for(10s), std::future_status::ready);
    fixture.finish();
    group.stop();
    group.join();
}
} // namespace

TEST(Http3ClientConnectionTest, LocalDrainSettlesRegisteredRequestAtDrainTimeout) {
    check_local_drain_with_registered_request(std::chrono::milliseconds(120), false);
}

TEST(Http3ClientConnectionTest, LocalDrainClosesEarlyWhenRegisteredRequestsComplete) {
    check_local_drain_with_registered_request(std::chrono::seconds(10), true);
}


namespace {
void check_queued_request_drain(bool peer_goaway) {
    fiber::event::EventLoopGroup group(1);
    group.start();
    auto options = fiber::test::quic_options();
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    options.role = fiber::quic::QuicConnectionRole::Client;
    options.original_destination_connection_id = connection_id_from({1, 2, 3, 4});
    options.remote_connection_id = connection_id_from({5, 6, 7, 8});
    ClientFixture fixture(endpoint.get(), options);
    auto &h3 = fixture.connection();
    ASSERT_TRUE(start_h3_on_loop(group.at(0), h3.quic(), options, h3).ok);
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&h3, peer_goaway, &done]() -> fiber::async::DetachedTask {
        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        for (int i = 0; i != 8; ++i) {
            EXPECT_TRUE(fiber::test::attach_test_local_stream(h3.quic(), fiber::quic::QuicStreamType::Bidirectional));
        }
        fiber::async::WaitGroup sent;
        sent.add();
        fiber::async::spawn(fiber::event::EventLoop::current(), [&]() -> fiber::async::DetachedTask {
            auto result = co_await exchange.send_request_header({.method = fiber::http::HttpMethod::Get,
                                                                 .scheme = "https",
                                                                 .authority = "example.com",
                                                                 .path = "/"},
                                                                true);
            EXPECT_FALSE(result);
            if (!result) {
                EXPECT_EQ(result.error(), fiber::common::IoErr::Canceled);
            }
            EXPECT_EQ(exchange.outcome(), fiber::http::Http3RequestOutcome::NotSent);
            sent.done();
        });
        co_await fiber::async::sleep(1ms);
        EXPECT_EQ(h3.local_stream_gate().waiter_count(fiber::quic::QuicStreamType::Bidirectional), 1U);
        if (peer_goaway) {
            auto control = control_settings_stream();
            append_control_varint_frame(control, fiber::http::Http3FrameType::Goaway, 0);
            feed_stream(h3.quic(), 3, control);
        } else {
            h3.graceful_shutdown();
        }
        co_await sent.join();
        EXPECT_FALSE(h3.accepting_requests());
        EXPECT_FALSE(h3.local_stream_gate().has_waiters());
        h3.graceful_shutdown();
        co_await h3.wait_closed();
        done.set_value();
    });
    ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
    fixture.finish();
    group.stop();
    group.join();
}
} // namespace

TEST(Http3ClientConnectionTest, LocalDrainCancelsRequestWaitingForStreamCredit) { check_queued_request_drain(false); }
TEST(Http3ClientConnectionTest, PeerGoawayCancelsRequestWaitingForStreamCredit) { check_queued_request_drain(true); }

TEST(Http3ClientConnectionTest, SendRequestHeaderDeadlineSurvivesStreamAttachWait) {
    fiber::event::EventLoopGroup group(1);
    group.start();
    auto options = fiber::test::quic_options();
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    options.role = fiber::quic::QuicConnectionRole::Client;
    options.original_destination_connection_id = connection_id_from({1, 2, 3, 4});
    options.remote_connection_id = connection_id_from({5, 6, 7, 8});
    ClientFixture fixture(endpoint.get(), options);
    auto &h3 = fixture.connection();
    // Zero bidi-remote flow-control credit parks the HEADERS write after the
    // stream gate admits the request, isolating the exchange-level deadline.
    ASSERT_TRUE(start_h3_on_loop(group.at(0), h3.quic(), options, h3, 1024, 0).ok);
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&h3, &done]() -> fiber::async::DetachedTask {
        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        for (int i = 0; i != 8; ++i) {
            EXPECT_TRUE(fiber::test::attach_test_local_stream(h3.quic(), fiber::quic::QuicStreamType::Bidirectional));
        }

        fiber::async::WaitGroup sent;
        sent.add();
        const auto started_at = std::chrono::steady_clock::now();
        fiber::async::spawn(fiber::event::EventLoop::current(), [&]() -> fiber::async::DetachedTask {
            auto result = co_await exchange.send_request_header({.method = fiber::http::HttpMethod::Get,
                                                                 .scheme = "https",
                                                                 .authority = "example.com",
                                                                 .path = "/"},
                                                                false, 500ms);
            const auto elapsed = std::chrono::steady_clock::now() - started_at;
            EXPECT_FALSE(result);
            if (!result) {
                EXPECT_EQ(result.error(), fiber::common::IoErr::TimedOut);
            }
            // Credit is released at 400ms. A restarted budget would time out
            // near 900ms; the shared deadline must expire near 500ms.
            EXPECT_GE(elapsed, 480ms);
            EXPECT_LT(elapsed, 700ms);
            sent.done();
        });

        co_await fiber::async::sleep(400ms);
        EXPECT_EQ(h3.local_stream_gate().waiter_count(fiber::quic::QuicStreamType::Bidirectional), 1U);
        fiber::quic::QuicMaxStreamsFrame credit{};
        credit.limit = 9;
        credit.bidirectional = true;
        EXPECT_TRUE(h3.quic().recv_max_streams_frame(credit));
        co_await sent.join();
        h3.graceful_shutdown();
        co_await h3.wait_closed();
        done.set_value();
    });
    ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
    fixture.finish();
    group.stop();
    group.join();
}

TEST(Http3ClientConnectionTest, WaitClosedResolvesWhenStartupFails) {
    fiber::event::EventLoopGroup group(1);
    group.start();
    auto options = fiber::test::quic_options();
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    options.role = fiber::quic::QuicConnectionRole::Client;
    options.original_destination_connection_id = connection_id_from({1, 2, 3, 4});
    options.remote_connection_id = connection_id_from({5, 6, 7, 8});
    ClientFixture fixture(endpoint.get(), options);
    auto &h3 = fixture.connection();
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        auto params = valid_peer_transport_params(options);
        // No unidirectional stream credit: the local control stream can never
        // open, so start() parks on the gate until the connection closes.
        params.initial_max_streams_uni = 0;
        params.has_original_destination_connection_id = true;
        params.original_destination_connection_id = options.original_destination_connection_id;
        EXPECT_TRUE(h3.quic().adopt_server_initial_source_connection_id(options.remote_connection_id));
        EXPECT_TRUE(h3.quic().apply_peer_transport_params(params));
        EXPECT_TRUE(h3.quic().mark_established());
        fiber::async::WaitGroup tasks;
        tasks.add(2);
        fiber::async::spawn(fiber::event::EventLoop::current(), [&]() -> fiber::async::DetachedTask {
            auto started = co_await fiber::http::Http3ClientConnectionTestAccess::start(h3);
            EXPECT_FALSE(started);
            tasks.done();
        });
        co_await fiber::async::sleep(1ms);
        EXPECT_TRUE(fiber::http::Http3ClientConnectionTestAccess::waiting_for_local_control_stream(h3));
        fiber::async::spawn(fiber::event::EventLoop::current(), [&]() -> fiber::async::DetachedTask {
            co_await h3.wait_closed();
            EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Closed);
            tasks.done();
        });
        co_await fiber::async::sleep(1ms);
        h3.shutdown();
        h3.quic().mark_closed();
        co_await tasks.join();
        EXPECT_FALSE(fiber::http::Http3ClientConnectionTestAccess::waiting_for_local_control_stream(h3));
        EXPECT_FALSE(h3.local_stream_gate().has_waiters());
        EXPECT_TRUE(h3.quic().detached());
        EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::RequestCancelled);
        done.set_value();
    });
    ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
    fixture.finish();
    group.stop();
    group.join();
}

TEST(Http3ClientConnectionTest, Http3ClientCtorDoesNotUseThrowingAllocation) {
    if constexpr (!fiber::test::kAllocFailureAvailable) {
        GTEST_SKIP() << "no operator new replacement in this build";
    }
    fiber::event::EventLoopGroup group(1);
    group.start();
    fiber::test::QuicTestEndpoint endpoint(group.at(0));

    std::size_t alpn_count = 0;
    std::string_view first_alpn{};
    {
        fiber::test::ScopedAllocFailure no_throwing_alloc(0);
        fiber::http::Http3Client client(endpoint.get(), {});
        const auto alpn = client.alpn();
        alpn_count = alpn.size();
        if (!alpn.empty()) {
            first_alpn = alpn[0];
        }
    }
    EXPECT_EQ(alpn_count, 1U);
    EXPECT_EQ(first_alpn, "h3");

    group.stop();
    group.join();
}

TEST(Http3ClientConnectionTest, Http3ClientConnectionCtorDoesNotUseThrowingAllocation) {
    if constexpr (!fiber::test::kAllocFailureAvailable) {
        GTEST_SKIP() << "no operator new replacement in this build";
    }
    fiber::event::EventLoopGroup group(1);
    group.start();
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    fiber::http::Http3Client client(endpoint.get(), {});

    const std::string long_server_name(128, 's');
    const std::string long_verify_name(128, 'v');
    fiber::http::Http3ClientConnectOptions connect_options{};
    connect_options.remote_addr = {fiber::net::IpAddress::loopback_v4(), 443};
    connect_options.server_name = long_server_name;
    connect_options.verify_name = long_verify_name;

    auto quic_options = fiber::test::quic_options();
    quic_options.role = fiber::quic::QuicConnectionRole::Client;
    quic_options.original_destination_connection_id = connection_id_from({1, 2, 3, 4});
    quic_options.remote_connection_id = connection_id_from({5, 6, 7, 8});

    std::string observed_public_server_name;
    std::string observed_public_verify_name;
    std::string observed_test_server_name;
    std::string observed_test_verify_name;

    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        std::optional<fiber::http::Http3ClientConnection> public_conn;
        std::optional<fiber::http::Http3ClientConnectionTestAccess> test_conn;
        {
            fiber::test::ScopedAllocFailure no_throwing_alloc(0);
            public_conn.emplace(client, connect_options);
            test_conn.emplace(client, quic_options, connect_options);
        }
        const auto public_key = fiber::http::Http3ClientConnectionTestAccess::cache_key(*public_conn);
        const auto test_key = fiber::http::Http3ClientConnectionTestAccess::cache_key(test_conn->connection);
        observed_public_server_name.assign(public_key.server_name);
        observed_public_verify_name.assign(public_key.verify_name);
        observed_test_server_name.assign(test_key.server_name);
        observed_test_verify_name.assign(test_key.verify_name);
        public_conn.reset();
        test_conn.reset();
        done.set_value();
        co_return;
    });
    ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
    EXPECT_EQ(observed_public_server_name, long_server_name);
    EXPECT_EQ(observed_public_verify_name, long_verify_name);
    EXPECT_EQ(observed_test_server_name, long_server_name);
    EXPECT_EQ(observed_test_verify_name, long_verify_name);

    group.stop();
    group.join();
}

TEST(Http3ClientConnectionTest, Http3ClientConnectionCtorHandlesNameAllocationOom) {
    if constexpr (!fiber::test::kAllocFailureAvailable) {
        GTEST_SKIP() << "no operator new replacement in this build";
    }
    fiber::event::EventLoopGroup group(1);
    group.start();
    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::EndpointOptions endpoint_options{};
    endpoint_options.bind_addr = {fiber::net::IpAddress::loopback_v4(), 0};
    ASSERT_TRUE(endpoint.init(endpoint_options).has_value());
    fiber::http::Http3Client client(endpoint, {});

    const std::string long_server_name(128, 's');
    const std::string long_verify_name(128, 'v');
    fiber::http::Http3ClientConnectOptions connect_options{};
    connect_options.remote_addr = {fiber::net::IpAddress::loopback_v4(), 443};
    connect_options.server_name = long_server_name;
    connect_options.verify_name = long_verify_name;

    fiber::http::Http3ClientConnectResult connect_result{};
    bool endpoint_started = false;
    bool key_empty = false;
    fiber::http::Http3ConnectionState final_state = fiber::http::Http3ConnectionState::Prepared;

    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        endpoint_started = endpoint.start().has_value();
        std::optional<fiber::http::Http3ClientConnection> conn;
        {
            fiber::test::ScopedAllocFailure no_throwing_alloc(0);
            fiber::test::ScopedNothrowAllocFailure no_nothrow_alloc(0);
            conn.emplace(client, connect_options);
        }
        const auto key = fiber::http::Http3ClientConnectionTestAccess::cache_key(*conn);
        key_empty = key.server_name.empty() && key.verify_name.empty();
        connect_result = co_await conn->connect();
        final_state = conn->state();
        conn.reset();
        co_await endpoint.shutdown();
        done.set_value();
        co_return;
    });
    ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
    ASSERT_TRUE(endpoint_started);
    EXPECT_TRUE(key_empty);
    ASSERT_FALSE(connect_result.has_value());
    EXPECT_EQ(connect_result.error().phase, fiber::http::Http3ClientConnectPhase::ClientInit);
    EXPECT_EQ(connect_result.error().io_error, fiber::common::IoErr::NoMem);
    EXPECT_EQ(final_state, fiber::http::Http3ConnectionState::Closed);

    group.stop();
    group.join();
}

TEST(Http3ClientConnectionTest, ClientIgnoresUnknownFrameAfterTrailersBeforeFin) {
    // 1. Body + Trailers + GREASE frame + FIN via read_body -> read_header.
    check_client_request([](fiber::http::Http3ClientConnection &h3) -> fiber::async::Task<void> {
        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        fiber::http::Http3RequestHead req{
                .method = fiber::http::HttpMethod::Get,
                .scheme = "https",
                .authority = "example.com",
                .path = "/trailers-grease-body",
        };
        EXPECT_TRUE(co_await exchange.send_request_header(req, true, 1s));

        auto response = headers_frame({{":status", "200"}});
        append_frame(response, data_frame("hello"));
        append_frame(response, headers_frame({{"x-trailer", "done"}}));
        // Unknown / GREASE frame after trailers before FIN (RFC 9114 section 7.2.8).
        append_varint(response, 0x21ULL);
        append_varint(response, 3);
        response.insert(response.end(), {0xaa, 0xbb, 0xcc});
        feed_stream(h3.quic(), exchange.stream_id(), response, true);

        auto head = co_await exchange.read_header(1s);
        EXPECT_TRUE(head && *head != nullptr);
        if (head && *head != nullptr) {
            EXPECT_EQ((*head)->status_code, 200);
        }

        std::string body;
        for (;;) {
            auto chunk = co_await exchange.read_body(1024, 1s);
            EXPECT_TRUE(chunk);
            if (!chunk) {
                co_return;
            }
            const bool done = chunk->complete();
            auto bytes = chain_to_bytes(std::move(*chunk));
            body.append(reinterpret_cast<const char *>(bytes.data()), bytes.size());
            if (done) {
                break;
            }
        }
        EXPECT_EQ(body, "hello");

        auto trailers = co_await exchange.read_header(1s);
        EXPECT_TRUE(trailers && *trailers != nullptr);
        if (trailers && *trailers != nullptr) {
            EXPECT_EQ((*trailers)->kind, fiber::http::OutgoingHeaderKind::Trailer);
            EXPECT_EQ((*trailers)->headers.get("x-trailer"), "done");
        }
        auto end = co_await exchange.read_header(1s);
        EXPECT_TRUE(end && *end == nullptr);
        EXPECT_EQ(exchange.outcome(), fiber::http::Http3RequestOutcome::Complete);
    });

    // 2. Final HEADERS + Trailers + GREASE frame + FIN read strictly via read_header().
    check_client_request([](fiber::http::Http3ClientConnection &h3) -> fiber::async::Task<void> {
        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        fiber::http::Http3RequestHead req{
                .method = fiber::http::HttpMethod::Get,
                .scheme = "https",
                .authority = "example.com",
                .path = "/trailers-grease-headers",
        };
        EXPECT_TRUE(co_await exchange.send_request_header(req, true, 1s));

        auto response = headers_frame({{":status", "200"}});
        append_frame(response, headers_frame({{"x-trailer", "after"}}));
        append_varint(response, 0x21ULL);
        append_varint(response, 2);
        response.insert(response.end(), {0x01, 0x02});
        feed_stream(h3.quic(), exchange.stream_id(), response, true);

        auto head = co_await exchange.read_header(1s);
        EXPECT_TRUE(head && *head != nullptr);
        auto trailers = co_await exchange.read_header(1s);
        EXPECT_TRUE(trailers && *trailers != nullptr);
        if (trailers && *trailers != nullptr) {
            EXPECT_EQ((*trailers)->kind, fiber::http::OutgoingHeaderKind::Trailer);
            EXPECT_EQ((*trailers)->headers.get("x-trailer"), "after");
        }
        auto end = co_await exchange.read_header(1s);
        EXPECT_TRUE(end && *end == nullptr);
        EXPECT_EQ(exchange.outcome(), fiber::http::Http3RequestOutcome::Complete);
    });
}

TEST(Http3ClientConnectionTest, ClientResetsStreamWithRequestCancelledOnHeaderBlockReadTimeout) {
    check_client_request([](fiber::http::Http3ClientConnection &h3) -> fiber::async::Task<void> {
        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        fiber::http::Http3RequestHead req{
                .method = fiber::http::HttpMethod::Get,
                .scheme = "https",
                .authority = "example.com",
                .path = "/header-block-timeout",
        };
        EXPECT_TRUE(co_await exchange.send_request_header(req, true, 1s));

        // Deliver a HEADERS frame header claiming 16 bytes of payload, with only the 2-byte QPACK prefix.
        std::vector<std::uint8_t> partial;
        append_varint(partial, static_cast<std::uint64_t>(fiber::http::Http3FrameType::Headers));
        append_varint(partial, 16);
        partial.push_back(0x00);
        partial.push_back(0x00);
        feed_stream(h3.quic(), exchange.stream_id(), partial, false, 0);

        auto head = co_await exchange.read_header(50ms);
        EXPECT_FALSE(head);
        if (!head) {
            EXPECT_EQ(head.error(), fiber::common::IoErr::TimedOut);
        }
        EXPECT_NE(exchange.stream(), nullptr);
        if (exchange.stream() != nullptr) {
            EXPECT_TRUE(exchange.stream()->stop_sending());
            EXPECT_EQ(exchange.stream()->stop_error_code(),
                      static_cast<std::uint64_t>(fiber::http::Http3ErrorCode::RequestCancelled));
            EXPECT_TRUE(exchange.stream()->send_aborted());
        }
    });
}

TEST(Http3ClientConnectionTest, ClientAcceptsCaseInsensitiveTeTrailersAndRejects1xxContentLength) {
    check_client_request([](fiber::http::Http3ClientConnection &h3) -> fiber::async::Task<void> {
        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        fiber::http::HttpHeaders req_headers(pool);
        EXPECT_NE(req_headers.add_view("TE", "Trailers"), nullptr);
        fiber::http::Http3RequestHead req{
                .method = fiber::http::HttpMethod::Get,
                .scheme = "https",
                .authority = "example.com",
                .path = "/te-and-1xx-cl",
                .headers = &req_headers,
        };
        EXPECT_TRUE(co_await exchange.send_request_header(req, true, 1s));

        auto response = headers_frame({{":status", "103"}, {"content-length", "0"}});
        feed_stream(h3.quic(), exchange.stream_id(), response, false);

        auto head = co_await exchange.read_header(1s);
        EXPECT_FALSE(head);
        if (!head) {
            EXPECT_EQ(head.error(), fiber::common::IoErr::Invalid);
        }
        EXPECT_NE(exchange.stream(), nullptr);
        if (exchange.stream() != nullptr) {
            EXPECT_EQ(exchange.stream()->stop_error_code(),
                      static_cast<std::uint64_t>(fiber::http::Http3ErrorCode::MessageError));
        }
    });
}

TEST(Http3ClientConnectionTest, PeerQuicCloseWithoutControlStreamDetachesRequestsAndStopsControl) {
    fiber::event::EventLoopGroup group(1);
    group.start();
    auto options = fiber::test::quic_options();
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    options.role = fiber::quic::QuicConnectionRole::Client;
    options.original_destination_connection_id = connection_id_from({1, 2, 3, 4});
    options.remote_connection_id = connection_id_from({5, 6, 7, 8});
    ClientFixture fixture(endpoint.get(), options);
    auto &h3 = fixture.connection();
    ASSERT_TRUE(start_h3_on_loop(group.at(0), h3.quic(), options, h3).ok);
    EXPECT_TRUE(fiber::http::Http3ClientConnectionTestAccess::local_control_stream_available(h3));

    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        ClientRequestNotification notification{};
        fiber::http::Http3ClientRequestEntry entry{
                .owner = &notification,
                .on_rejected = &on_client_request_rejected,
                .on_connection_close = &on_client_request_closed,
                .stream_id = 4,
        };
        EXPECT_TRUE(fiber::http::Http3ClientConnectionTestAccess::register_client_request(h3, entry));

        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        fiber::http::Http3RequestHead req{
                .method = fiber::http::HttpMethod::Get,
                .scheme = "https",
                .authority = "example.com",
                .path = "/peer-close-no-control",
        };
        EXPECT_TRUE(co_await exchange.send_request_header(req, true, 1s));

        // Simulate peer QUIC CONNECTION_CLOSE without any peer unidirectional stream.
        h3.quic().begin_draining();
        EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Closing);
        EXPECT_EQ(notification.closed, 1U);
        EXPECT_FALSE(entry.link.linked());
        EXPECT_FALSE(fiber::http::Http3ClientConnectionTestAccess::local_control_stream_available(h3));

        auto head = co_await exchange.read_header(1s);
        EXPECT_FALSE(head);
        EXPECT_EQ(exchange.outcome(), fiber::http::Http3RequestOutcome::PossiblyProcessed);

        h3.quic().mark_closed();
        co_await h3.wait_closed();
        EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Closed);
        done.set_value();
    });

    ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
    fixture.finish();
    group.stop();
    group.join();
}

TEST(Http3ClientConnectionTest, DroppingAndOverwritingUnfinishedExchangeAbortsDetachesPoolAndUnblocksGracefulShutdown) {
    fiber::event::EventLoopGroup group(1);
    group.start();
    auto options = fiber::test::quic_options();
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    options.role = fiber::quic::QuicConnectionRole::Client;
    options.original_destination_connection_id = connection_id_from({1, 2, 3, 4});
    options.remote_connection_id = connection_id_from({5, 6, 7, 8});
    fiber::http::Http3Client::Options client_options{};
    client_options.drain_timeout = 3s;
    ClientFixture fixture(endpoint.get(), options, client_options);
    auto &h3 = fixture.connection();
    ASSERT_TRUE(start_h3_on_loop(group.at(0), h3.quic(), options, h3).ok);

    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        std::uint64_t dropped_stream_id = fiber::quic::kQuicUnassignedStreamId;
        {
            fiber::mem::BufPool local_pool;
            auto exchange = h3.open_exchange(local_pool);
            fiber::http::Http3RequestHead req{
                    .method = fiber::http::HttpMethod::Post,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/abandoned",
            };
            EXPECT_TRUE(co_await exchange.send_request_header(req, false, 1s));
            EXPECT_NE(exchange.stream(), nullptr);
            dropped_stream_id = exchange.stream_id();
            // Leave scope without calling abort() while local_pool is destroyed.
        }
        fiber::quic::QuicStream *dropped_stream = h3.quic().find_stream(dropped_stream_id);
        auto *dropped_req =
                dropped_stream != nullptr ? fiber::http::ClientHttp3Request::from_stream(*dropped_stream) : nullptr;
        EXPECT_NE(dropped_req, nullptr);
        if (dropped_req != nullptr) {
            EXPECT_FALSE(dropped_req->has_pool());
            EXPECT_TRUE(dropped_req->stream().stop_sending());
            EXPECT_TRUE(dropped_req->stream().send_aborted());
            EXPECT_TRUE(dropped_req->inbound_buffer_empty());
        }

        // Also verify move-assignment over an unfinished exchange detaches the replaced request.
        std::uint64_t replaced_stream_id = fiber::quic::kQuicUnassignedStreamId;
        {
            fiber::mem::BufPool pool1;
            fiber::mem::BufPool pool2;
            auto ex1 = h3.open_exchange(pool1);
            auto ex2 = h3.open_exchange(pool2);
            fiber::http::Http3RequestHead req{
                    .method = fiber::http::HttpMethod::Get,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/replaced",
            };
            EXPECT_TRUE(co_await ex1.send_request_header(req, true, 1s));
            EXPECT_NE(ex1.stream(), nullptr);
            replaced_stream_id = ex1.stream_id();
            ex1 = std::move(ex2);
            fiber::quic::QuicStream *replaced_stream = h3.quic().find_stream(replaced_stream_id);
            auto *replaced_req = replaced_stream != nullptr
                                         ? fiber::http::ClientHttp3Request::from_stream(*replaced_stream)
                                         : nullptr;
            EXPECT_NE(replaced_req, nullptr);
            if (replaced_req != nullptr) {
                EXPECT_FALSE(replaced_req->has_pool());
                EXPECT_TRUE(replaced_req->stream().stop_sending());
            }
        }

        // Since both abandoned exchanges were detached, graceful_shutdown must not stall for 3s.
        const auto started = std::chrono::steady_clock::now();
        h3.graceful_shutdown();
        co_await h3.wait_closed();
        const auto elapsed = std::chrono::steady_clock::now() - started;
        EXPECT_LT(elapsed, 1s);
        EXPECT_EQ(h3.state(), fiber::http::Http3ConnectionState::Closed);
        done.set_value();
    });

    ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
    fixture.finish();
    group.stop();
    group.join();
}

TEST(Http3ClientConnectionTest, ClientRequestReleasesQpackScratchAndInboundBuffersPromptly) {
    check_client_request([](fiber::http::Http3ClientConnection &h3) -> fiber::async::Task<void> {
        fiber::mem::BufPool pool;
        const std::string large_header_value(256, 'v');

        // 1. After read_header(), QPACK scratch is released immediately; after abort(), buffered body is released.
        {
            auto exchange = h3.open_exchange(pool);
            fiber::http::Http3RequestHead req{
                    .method = fiber::http::HttpMethod::Get,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/release-after-abort",
            };
            EXPECT_TRUE(co_await exchange.send_request_header(req, true, 1s));
            auto *client_req = exchange.stream() != nullptr
                                       ? fiber::http::ClientHttp3Request::from_stream(*exchange.stream())
                                       : nullptr;
            EXPECT_NE(client_req, nullptr);
            if (client_req == nullptr) {
                co_return;
            }

            const std::string payload(512, 'b');
            auto response = headers_frame({{":status", "200"}, {"x-custom-large", large_header_value}});
            append_frame(response, data_frame(payload));
            feed_stream(h3.quic(), exchange.stream_id(), response, false);

            auto head = co_await exchange.read_header(1s);
            EXPECT_TRUE(head && *head != nullptr);
            if (head && *head != nullptr) {
                EXPECT_EQ((*head)->headers.get("x-custom-large"), large_header_value);
            }

            auto first_chunk = co_await exchange.read_body(16, 1s);
            EXPECT_TRUE(first_chunk);
            EXPECT_GT(client_req->inbound_buffered_bytes(), 0U);

            EXPECT_TRUE(exchange.abort());
            EXPECT_TRUE(client_req->inbound_buffer_empty());
        }

        // 2. After normal completion, inbound_buf_ is empty.
        {
            auto exchange = h3.open_exchange(pool);
            fiber::http::Http3RequestHead req{
                    .method = fiber::http::HttpMethod::Get,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/release-after-complete",
            };
            EXPECT_TRUE(co_await exchange.send_request_header(req, true, 1s));
            auto *client_req = exchange.stream() != nullptr
                                       ? fiber::http::ClientHttp3Request::from_stream(*exchange.stream())
                                       : nullptr;
            EXPECT_NE(client_req, nullptr);
            if (client_req == nullptr) {
                co_return;
            }

            auto response = headers_frame({{":status", "200"}, {"x-custom-large", large_header_value}});
            append_frame(response, data_frame("done"));
            feed_stream(h3.quic(), exchange.stream_id(), response, true);

            auto head = co_await exchange.read_header(1s);
            EXPECT_TRUE(head && *head != nullptr);

            auto chunk = co_await exchange.read_body(1024, 1s);
            EXPECT_TRUE(chunk && chunk->complete());
            EXPECT_EQ(exchange.outcome(), fiber::http::Http3RequestOutcome::Complete);
            EXPECT_TRUE(client_req->inbound_buffer_empty());
        }

        // 3. Split HEADERS frame timing out mid-decode destroys local HeaderBlockParser cleanly.
        {
            auto exchange = h3.open_exchange(pool);
            fiber::http::Http3RequestHead req{
                    .method = fiber::http::HttpMethod::Get,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/split-header-timeout",
            };
            EXPECT_TRUE(co_await exchange.send_request_header(req, true, 1s));
            auto *client_req = exchange.stream() != nullptr
                                       ? fiber::http::ClientHttp3Request::from_stream(*exchange.stream())
                                       : nullptr;
            EXPECT_NE(client_req, nullptr);
            if (client_req == nullptr) {
                co_return;
            }

            auto response = headers_frame({{":status", "200"}, {"x-custom-large", large_header_value}});
            // Feed only the first half of the HEADERS frame so decode parks in parse_header_block_slow()
            // with QPACK scratch allocated for the split literal string.
            const std::vector<std::uint8_t> partial(response.data(), response.data() + (response.size() / 2));
            feed_stream(h3.quic(), exchange.stream_id(), partial, false);

            auto head = co_await exchange.read_header(40ms);
            EXPECT_FALSE(head.has_value());
            if (!head) {
                EXPECT_EQ(head.error(), fiber::common::IoErr::TimedOut);
            }
            EXPECT_TRUE(client_req->inbound_buffer_empty());
        }
    });
}

TEST(Http3ClientConnectionTest, ClientHttp3ExchangeIsMovableAndNonCopyable) {
    static_assert(!std::is_copy_constructible_v<fiber::http::ClientHttp3Exchange>);
    static_assert(!std::is_copy_assignable_v<fiber::http::ClientHttp3Exchange>);
    static_assert(std::is_move_constructible_v<fiber::http::ClientHttp3Exchange>);
    static_assert(std::is_move_assignable_v<fiber::http::ClientHttp3Exchange>);
    static_assert(!std::is_base_of_v<fiber::common::NonMovable, fiber::http::ClientHttp3Exchange>);
    SUCCEED();
}

TEST(Http3ClientConnectionTest, ClientExchangeUnopenedMethodsReturnInvalidWithoutSideEffects) {
    check_client_request([](fiber::http::Http3ClientConnection &h3) -> fiber::async::Task<void> {
        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        EXPECT_EQ(exchange.stream(), nullptr);
        EXPECT_EQ(exchange.outcome(), fiber::http::Http3RequestOutcome::NotSent);

        // Constructing a send_request_header task without co_await must remain lazy (no stream opened).
        {
            fiber::http::Http3RequestHead req{
                    .method = fiber::http::HttpMethod::Get,
                    .scheme = "https",
                    .authority = "example.com",
                    .path = "/never-awaited",
            };
            auto lazy_task = exchange.send_request_header(req, true, 1s);
            (void) lazy_task;
        }
        EXPECT_EQ(exchange.stream(), nullptr);
        EXPECT_EQ(exchange.outcome(), fiber::http::Http3RequestOutcome::NotSent);

        fiber::mem::IoBufChain empty_chain;
        auto r1 = co_await exchange.write_all(std::move(empty_chain), 1s);
        EXPECT_FALSE(r1);
        EXPECT_EQ(r1.error(), fiber::common::IoErr::Invalid);

        const std::uint8_t byte = 'a';
        auto r2 = co_await exchange.write_all(&byte, 1, true, 1s);
        EXPECT_FALSE(r2);
        EXPECT_EQ(r2.error(), fiber::common::IoErr::Invalid);

        fiber::mem::IoBufChain write_chain;
        auto r3 = co_await exchange.write(write_chain, 1s);
        EXPECT_FALSE(r3);
        EXPECT_EQ(r3.error(), fiber::common::IoErr::Invalid);

        auto r4 = co_await exchange.write(&byte, 1, false, 1s);
        EXPECT_FALSE(r4);
        EXPECT_EQ(r4.error(), fiber::common::IoErr::Invalid);

        fiber::http::HttpHeaders trailers(pool);
        auto r5 = co_await exchange.write_trailer(trailers, 1s);
        EXPECT_FALSE(r5);
        EXPECT_EQ(r5.error(), fiber::common::IoErr::Invalid);

        auto r6 = co_await exchange.read_header(1s);
        EXPECT_FALSE(r6);
        EXPECT_EQ(r6.error(), fiber::common::IoErr::Invalid);

        auto r7 = co_await exchange.read_body(1024, 1s);
        EXPECT_FALSE(r7);
        EXPECT_EQ(r7.error(), fiber::common::IoErr::Invalid);

        EXPECT_EQ(exchange.stream(), nullptr);
    });
}

TEST(Http3ClientConnectionTest, ClientSendRequestHeaderFallsBackToStreamGateWhenBidiCreditExhausted) {
    fiber::event::EventLoopGroup group(1);
    group.start();
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    auto options = fiber::test::quic_options();
    options.role = fiber::quic::QuicConnectionRole::Client;
    options.original_destination_connection_id = connection_id_from({1, 2, 3, 4});
    options.remote_connection_id = connection_id_from({5, 6, 7, 8});
    ClientFixture fixture(endpoint.get(), options);
    auto &h3 = fixture.connection();

    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        auto params = valid_peer_transport_params(options);
        params.has_original_destination_connection_id = true;
        params.original_destination_connection_id = options.original_destination_connection_id;
        params.initial_max_streams_bidi = 1;
        EXPECT_TRUE(h3.quic().adopt_server_initial_source_connection_id(options.remote_connection_id));
        EXPECT_TRUE(h3.quic().apply_peer_transport_params(params));
        EXPECT_TRUE(h3.quic().mark_established());
        EXPECT_TRUE(co_await fiber::http::Http3ClientConnectionTestAccess::start(h3));

        fiber::mem::BufPool pool;
        auto ex1 = h3.open_exchange(pool);
        auto ex2 = h3.open_exchange(pool);
        fiber::http::Http3RequestHead req{
                .method = fiber::http::HttpMethod::Get,
                .scheme = "https",
                .authority = "example.com",
                .path = "/credit-test",
        };
        // First request takes the single bidi slot via try_attach() fast path.
        EXPECT_TRUE(co_await ex1.send_request_header(req, true, 1s));
        EXPECT_EQ(ex1.stream_id(), 0U);

        // Second request hits Busy and parks in local_stream_gate().attach() until MAX_STREAMS arrives.
        std::atomic<bool> second_done{false};
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            auto res = co_await ex2.send_request_header(req, true, 2s);
            EXPECT_TRUE(res);
            second_done.store(true, std::memory_order_release);
        });

        co_await fiber::async::sleep(15ms);
        EXPECT_FALSE(second_done.load(std::memory_order_acquire));
        EXPECT_TRUE(h3.quic().recv_max_streams_frame({.limit = 2, .bidirectional = true}).has_value());

        for (int i = 0; i < 100 && !second_done.load(std::memory_order_acquire); ++i) {
            co_await fiber::async::sleep(5ms);
        }
        EXPECT_TRUE(second_done.load(std::memory_order_acquire));
        EXPECT_EQ(ex2.stream_id(), 4U);
        done.set_value();
    });

    ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
    fixture.finish();
    group.stop();
    group.join();
}

TEST(Http3ClientConnectionTest, ClientWriteDataFrameHeaderPartialFlowControlAndWriteAllBufOverload) {
    fiber::event::EventLoopGroup group(1);
    group.start();
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    auto options = fiber::test::quic_options();
    options.role = fiber::quic::QuicConnectionRole::Client;
    options.original_destination_connection_id = connection_id_from({1, 2, 3, 4});
    options.remote_connection_id = connection_id_from({5, 6, 7, 8});
    ClientFixture fixture(endpoint.get(), options);
    auto &h3 = fixture.connection();

    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        // Determine exact encoded HEADERS size for a simple POST, then leave only 1 byte
        // of bidi_remote credit so write() blocks mid-DATA-frame-header on WritableAwaiter.
        auto params = valid_peer_transport_params(options, 1024, 1024);
        params.has_original_destination_connection_id = true;
        params.original_destination_connection_id = options.original_destination_connection_id;
        // Start with 1 byte credit so send_request_header itself reveals exact header length via credit bump.
        // Even simpler: compute exact size using the same QPACK encoding (or use 1-byte increment after header).
        // ":method POST" + ":scheme https" + ":authority example.com" + ":path /p" -> ~25 bytes.
        // We set initial_max_stream_data_bidi_remote = 32, send headers, check stream().write_available(),
        // then pad with a DATA frame until exactly 1 byte of window remains!
        params.initial_max_stream_data_bidi_remote = 64;
        EXPECT_TRUE(h3.quic().adopt_server_initial_source_connection_id(options.remote_connection_id));
        EXPECT_TRUE(h3.quic().apply_peer_transport_params(params));
        EXPECT_TRUE(h3.quic().mark_established());
        EXPECT_TRUE(co_await fiber::http::Http3ClientConnectionTestAccess::start(h3));

        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        fiber::http::Http3RequestHead req{
                .method = fiber::http::HttpMethod::Post,
                .scheme = "https",
                .authority = "example.com",
                .path = "/p",
        };
        EXPECT_TRUE(co_await exchange.send_request_header(req, false, 1s));
        EXPECT_NE(exchange.stream(), nullptr);
        if (exchange.stream() == nullptr) {
            done.set_value();
            co_return;
        }
        const std::size_t avail_after_headers = exchange.stream()->write_available();
        EXPECT_GT(avail_after_headers, 3U);
        if (avail_after_headers <= 3U) {
            done.set_value();
            co_return;
        }
        // Consume (avail_after_headers - 1) bytes with a DATA frame (2-byte frame header + payload),
        // leaving exactly 1 byte in the stream send window for the next 2-byte DATA frame header.
        const std::size_t pad_payload = avail_after_headers - 3U;
        const std::string pad(pad_payload, 'p');
        auto pad_written =
                co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>(pad.data()), pad.size(), false, 1s);
        EXPECT_TRUE(pad_written);
        EXPECT_EQ(exchange.stream()->write_available(), 1U);

        const std::string payload = "123456";
        std::atomic<std::size_t> first_written{0};
        std::atomic<std::size_t> second_written{0};
        std::atomic<bool> writes_done{false};

        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            auto first = co_await exchange.write(reinterpret_cast<const std::uint8_t *>(payload.data()), payload.size(),
                                                 true, 2s);
            EXPECT_TRUE(first);
            if (first) {
                first_written.store(*first, std::memory_order_release);
                const std::size_t rem = payload.size() - *first;
                auto second = co_await exchange.write_all(
                        reinterpret_cast<const std::uint8_t *>(payload.data() + *first), rem, true, 2s);
                EXPECT_TRUE(second);
                if (second) {
                    second_written.store(*second, std::memory_order_release);
                }
            }
            writes_done.store(true, std::memory_order_release);
        });

        co_await fiber::async::sleep(10ms);
        EXPECT_FALSE(writes_done.load(std::memory_order_acquire));

        // Grant +1 byte (65): finishes the 2-byte DATA frame header, still blocked on payload.
        EXPECT_TRUE(h3.quic().recv_max_stream_data_frame({.id = exchange.stream_id(), .limit = 65}).has_value());
        co_await fiber::async::sleep(10ms);
        EXPECT_EQ(first_written.load(std::memory_order_acquire), 0U);

        // Grant +2 bytes (67): lets write() accept 2 payload bytes and return.
        EXPECT_TRUE(h3.quic().recv_max_stream_data_frame({.id = exchange.stream_id(), .limit = 67}).has_value());
        co_await fiber::async::sleep(10ms);
        EXPECT_EQ(first_written.load(std::memory_order_acquire), 2U);

        // Grant ample credit so write_all(buf, len) finishes remaining 4 payload bytes + FIN.
        EXPECT_TRUE(h3.quic().recv_max_stream_data_frame({.id = exchange.stream_id(), .limit = 256}).has_value());
        for (int i = 0; i < 100 && !writes_done.load(std::memory_order_acquire); ++i) {
            co_await fiber::async::sleep(5ms);
        }
        EXPECT_TRUE(writes_done.load(std::memory_order_acquire));
        EXPECT_EQ(second_written.load(std::memory_order_acquire), 4U);
        done.set_value();
    });

    ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
    fixture.finish();
    group.stop();
    group.join();
}

TEST(Http3ClientConnectionTest, ClientResponseSlowPathSplitHeadersAndZeroAndBufferedGreaseFrames) {
    check_client_request([](fiber::http::Http3ClientConnection &h3) -> fiber::async::Task<void> {
        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        fiber::http::Http3RequestHead req{
                .method = fiber::http::HttpMethod::Get,
                .scheme = "https",
                .authority = "example.com",
                .path = "/client-slow-path",
        };
        EXPECT_TRUE(co_await exchange.send_request_header(req, true, 1s));

        auto make_unknown_frame = [](std::uint64_t type, std::size_t len) {
            std::vector<std::uint8_t> out;
            append_varint(out, type);
            append_varint(out, len);
            out.insert(out.end(), len, static_cast<std::uint8_t>('u'));
            return out;
        };

        auto resp_headers = headers_frame({{":status", "200"}, {"x-test", "split-resp"}});
        auto split_unknown = make_unknown_frame(0x21, 16);
        auto trailers = headers_frame({{"x-trailer", "done"}});

        std::vector<std::uint8_t> part1;
        append_frame(part1, make_unknown_frame(0x21, 0));
        append_frame(part1, make_unknown_frame(0x40, 5));
        const std::size_t hdr_split = resp_headers.size() / 2;
        part1.insert(part1.end(), resp_headers.begin(), resp_headers.begin() + static_cast<std::ptrdiff_t>(hdr_split));

        std::vector<std::uint8_t> part2(resp_headers.begin() + static_cast<std::ptrdiff_t>(hdr_split),
                                        resp_headers.end());
        append_frame(part2, make_unknown_frame(0x21, 0));
        const std::size_t unk_split = 8;
        part2.insert(part2.end(), split_unknown.begin(),
                     split_unknown.begin() + static_cast<std::ptrdiff_t>(unk_split));

        std::vector<std::uint8_t> part3(split_unknown.begin() + static_cast<std::ptrdiff_t>(unk_split),
                                        split_unknown.end());
        append_frame(part3, data_frame("world"));
        const std::size_t tr_split = trailers.size() / 2;
        part3.insert(part3.end(), trailers.begin(), trailers.begin() + static_cast<std::ptrdiff_t>(tr_split));

        std::vector<std::uint8_t> part4(trailers.begin() + static_cast<std::ptrdiff_t>(tr_split), trailers.end());
        append_frame(part4, make_unknown_frame(0x21, 0));

        const std::uint64_t sid = exchange.stream_id();
        fiber::async::spawn(h3.quic().loop(), [&h3, sid, part1, part2, part3, part4]() -> fiber::async::DetachedTask {
            std::uint64_t offset = 0;
            feed_stream(h3.quic(), sid, part1, false, offset);
            offset += part1.size();
            co_await fiber::async::sleep(10ms);
            feed_stream(h3.quic(), sid, part2, false, offset);
            offset += part2.size();
            co_await fiber::async::sleep(10ms);
            feed_stream(h3.quic(), sid, part3, false, offset);
            offset += part3.size();
            co_await fiber::async::sleep(10ms);
            feed_stream(h3.quic(), sid, part4, true, offset);
        });

        auto head = co_await exchange.read_header(2s);
        EXPECT_TRUE(head && *head != nullptr);
        if (head && *head != nullptr) {
            EXPECT_EQ((*head)->status_code, 200);
            EXPECT_EQ((*head)->headers.get("x-test"), "split-resp");
        }

        std::string body;
        for (;;) {
            auto chunk = co_await exchange.read_body(1024, 2s);
            EXPECT_TRUE(chunk);
            if (!chunk) {
                break;
            }
            const bool done = chunk->complete();
            auto bytes = chain_to_bytes(std::move(*chunk));
            body.append(bytes.begin(), bytes.end());
            if (done) {
                break;
            }
        }
        EXPECT_EQ(body, "world");

        auto trailer_head = co_await exchange.read_header(2s);
        EXPECT_TRUE(trailer_head && *trailer_head != nullptr);
        if (trailer_head && *trailer_head != nullptr) {
            EXPECT_EQ((*trailer_head)->kind, fiber::http::OutgoingHeaderKind::Trailer);
            EXPECT_EQ((*trailer_head)->headers.get("x-trailer"), "done");
        }
        EXPECT_EQ(exchange.outcome(), fiber::http::Http3RequestOutcome::Complete);
    });
}

TEST(Http3ClientConnectionTest, ClientWriteChainHeadroomPartialFlowControlAndRollbackOnError) {
    fiber::event::EventLoopGroup group(1);
    group.start();
    auto options = fiber::test::quic_options();
    options.role = fiber::quic::QuicConnectionRole::Client;
    options.original_destination_connection_id = connection_id_from({1, 2, 3, 4});
    options.remote_connection_id = connection_id_from({5, 6, 7, 8});
    fiber::test::QuicTestEndpoint endpoint(group.at(0));

    ClientFixture fixture(endpoint.get(), options);
    auto &h3 = fixture.connection();
    auto start = start_h3_on_loop(group.at(0), h3.quic(), options, h3, 1024, 1024);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    std::promise<void> done;
    auto future = done.get_future();

    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        fiber::http::Http3RequestHead req{
                .method = fiber::http::HttpMethod::Post,
                .scheme = "https",
                .authority = "example.com",
                .path = "/headroom-upload",
        };
        EXPECT_TRUE(co_await exchange.send_request_header(req, false, 1s));

        const std::size_t avail = exchange.stream()->write_available();
        EXPECT_GT(avail, 40U);
        // Send a padding DATA frame to shrink write_available() to exactly 23 bytes
        // (3-byte DATA header + 20 payload bytes for the next 100-byte frame).
        const std::size_t pad_len = avail - 23U - 3U;
        const std::string pad(pad_len, 'p');
        auto padded =
                co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>(pad.data()), pad.size(), false, 1s);
        EXPECT_TRUE(padded && *padded == pad_len);
        EXPECT_EQ(exchange.stream()->write_available(), 23U);

        constexpr std::size_t kBodyLen = 100;
        fiber::mem::IoBuf buf = fiber::mem::IoBuf::allocate(128);
        EXPECT_TRUE(buf);
        std::memset(buf.writable_data(), 'h', 16);
        std::memset(buf.writable_data() + 16, 'c', kBodyLen);
        buf.commit(16 + kBodyLen);
        buf.consume(16);

        fiber::mem::IoBufChain chunk;
        EXPECT_TRUE(chunk.append(std::move(buf)));
        chunk.mark_complete();

        auto first = co_await exchange.write(chunk, 1s);
        EXPECT_TRUE(first && *first == 20U);
        EXPECT_EQ(chunk.readable_bytes(), 80U);
        EXPECT_TRUE(chunk.complete());

        EXPECT_TRUE(h3.quic().recv_max_stream_data_frame({.id = exchange.stream_id(), .limit = 4096}).has_value());
        auto second = co_await exchange.write_all(std::move(chunk), 1s);
        EXPECT_TRUE(second && *second == 80U);

        // Verify headroom fast path rolls back chunk cleanly if stream_.try_write(chunk) fails with NoMem.
        auto exchange2 = h3.open_exchange(pool);
        EXPECT_TRUE(co_await exchange2.send_request_header(req, false, 1s));
        const std::size_t avail2 = exchange2.stream()->write_available();
        EXPECT_GT(avail2, 40U);
        const std::size_t pad_len2 = avail2 - 23U - 3U;
        const std::string pad2(pad_len2, 'r');
        auto padded2 = co_await exchange2.write_all(reinterpret_cast<const std::uint8_t *>(pad2.data()), pad2.size(),
                                                    false, 1s);
        EXPECT_TRUE(padded2 && *padded2 == pad_len2);
        EXPECT_EQ(exchange2.stream()->write_available(), 23U);

        fiber::mem::IoBuf buf2 = fiber::mem::IoBuf::allocate(128);
        EXPECT_TRUE(buf2);
        std::memset(buf2.writable_data(), 'x', 16);
        std::memset(buf2.writable_data() + 16, 'm', 100);
        buf2.commit(116);
        buf2.consume(16);

        fiber::mem::IoBufChain chunk2;
        EXPECT_TRUE(chunk2.append(std::move(buf2)));
        chunk2.mark_complete();

        if constexpr (fiber::test::kAllocFailureAvailable) {
            fiber::event::EventLoop::current().io_buf_node_pool().clear();
            fiber::common::IoResult<std::size_t> failed;
            {
                fiber::test::ScopedNothrowAllocFailure fail_split_node(0);
                failed = co_await exchange2.write(chunk2, 1s);
            }
            EXPECT_FALSE(failed.has_value());
            EXPECT_EQ(failed.error(), fiber::common::IoErr::NoMem);
            EXPECT_EQ(chunk2.readable_bytes(), 100U);
            EXPECT_TRUE(chunk2.complete());
            auto bytes = chain_to_bytes(std::move(chunk2));
            EXPECT_EQ(std::string(bytes.begin(), bytes.end()), std::string(100, 'm'));
        }

        done.set_value();
    });

    ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
    fixture.finish();
    group.stop();
    group.join();
}

TEST(Http3ClientConnectionTest, ClientWriteRawSmallAndLargeSingleBlockPartialResume) {
    fiber::event::EventLoopGroup group(1);
    group.start();
    auto options = fiber::test::quic_options();
    options.role = fiber::quic::QuicConnectionRole::Client;
    options.original_destination_connection_id = connection_id_from({1, 2, 3, 4});
    options.remote_connection_id = connection_id_from({5, 6, 7, 8});
    fiber::test::QuicTestEndpoint endpoint(group.at(0));

    ClientFixture fixture(endpoint.get(), options);
    auto &h3 = fixture.connection();
    auto start = start_h3_on_loop(group.at(0), h3.quic(), options, h3, 1024, 1024);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    std::promise<void> done;
    auto future = done.get_future();

    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        fiber::mem::BufPool pool;
        fiber::http::Http3RequestHead req{
                .method = fiber::http::HttpMethod::Post,
                .scheme = "https",
                .authority = "example.com",
                .path = "/raw-fast-paths",
        };

        auto small_ex = h3.open_exchange(pool);
        EXPECT_TRUE(co_await small_ex.send_request_header(req, false, 1s));
        const std::string small_body = "small-payload";
        fiber::common::IoResult<std::size_t> small_written;
        {
            // Coalesces directly into the HEADERS frame's tail IoBuf: zero nothrow allocations.
            fiber::test::ScopedNothrowAllocFailure no_nothrow_alloc(0);
            small_written = co_await small_ex.write_all(reinterpret_cast<const std::uint8_t *>(small_body.data()),
                                                        small_body.size(), true, 1s);
        }
        EXPECT_TRUE(small_written && *small_written == small_body.size());

        auto large_ex = h3.open_exchange(pool);
        EXPECT_TRUE(co_await large_ex.send_request_header(req, false, 1s));
        const std::size_t avail = large_ex.stream()->write_available();
        EXPECT_GT(avail, 700U);
        // Shrink window so a 700-byte write() accepts exactly 600 payload bytes + 3-byte DATA header.
        const std::size_t pad_len = avail - 603U - 3U;
        const std::string pad(pad_len, 'q');
        auto padded =
                co_await large_ex.write_all(reinterpret_cast<const std::uint8_t *>(pad.data()), pad.size(), false, 1s);
        EXPECT_TRUE(padded && *padded == pad_len);
        EXPECT_EQ(large_ex.stream()->write_available(), 603U);

        const std::string large_body(700, 'B');
        auto first = co_await large_ex.write(reinterpret_cast<const std::uint8_t *>(large_body.data()),
                                             large_body.size(), true, 1s);
        EXPECT_TRUE(first && *first == 600U);

        EXPECT_TRUE(h3.quic().recv_max_stream_data_frame({.id = large_ex.stream_id(), .limit = 4096}).has_value());
        auto second = co_await large_ex.write_all(reinterpret_cast<const std::uint8_t *>(large_body.data() + *first),
                                                  large_body.size() - *first, true, 1s);
        EXPECT_TRUE(second && *second == 100U);

        done.set_value();
    });

    ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
    fixture.finish();
    group.stop();
    group.join();
}

TEST(Http3ClientConnectionTest, ClientReadBodyLargeSingleCallReturnsUpTo64KiB) {
    fiber::event::EventLoopGroup group(1);
    group.start();
    auto options = fiber::test::quic_options();
    options.role = fiber::quic::QuicConnectionRole::Client;
    options.recv_flow.conn_recv_limit = 256ULL * 1024ULL;
    options.recv_flow.stream_buffer_limit = 256UL * 1024UL;
    options.original_destination_connection_id = connection_id_from({1, 2, 3, 4});
    options.remote_connection_id = connection_id_from({5, 6, 7, 8});
    fiber::test::QuicTestEndpoint endpoint(group.at(0));

    ClientFixture fixture(endpoint.get(), options);
    auto &h3 = fixture.connection();
    auto start = start_h3_on_loop(group.at(0), h3.quic(), options, h3, 256ULL * 1024ULL, 256ULL * 1024ULL);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    std::promise<void> done;
    auto future = done.get_future();

    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        fiber::mem::BufPool pool;
        auto exchange = h3.open_exchange(pool);
        fiber::http::Http3RequestHead req{
                .method = fiber::http::HttpMethod::Get,
                .scheme = "https",
                .authority = "example.com",
                .path = "/large-body",
        };
        EXPECT_TRUE(co_await exchange.send_request_header(req, true, 1s));

        constexpr std::size_t kBodyLen = std::size_t{64U} * 1024U;
        const std::string payload(kBodyLen, 'R');
        auto resp = headers_frame({
                {":status", "200"},
                {"content-type", "application/json"},
                {"content-length", std::to_string(kBodyLen)},
        });
        auto body = data_frame(payload);
        resp.insert(resp.end(), body.begin(), body.end());
        feed_stream(h3.quic(), exchange.stream_id(), resp, true);

        auto head = co_await exchange.read_header(1s);
        EXPECT_TRUE(head && *head != nullptr);
        if (head && *head != nullptr) {
            EXPECT_EQ((*head)->status_code, 200);
            EXPECT_EQ((*head)->headers.get("content-type"), "application/json");
        }

        // Single default read_body(64 KiB) must drain all 64 KiB in one call instead of 4 x 16 KiB chunks.
        auto chunk = co_await exchange.read_body(kBodyLen, 1s);
        EXPECT_TRUE(chunk.has_value());
        if (chunk) {
            EXPECT_EQ(chunk->readable_bytes(), kBodyLen);
            EXPECT_TRUE(chunk->complete());
        }
        done.set_value();
    });

    ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
    fixture.finish();
    group.stop();
    group.join();
}

TEST(Http3ClientConnectionTest, ClientHuffmanHeadersAndSinglePassRequestHeaderValidation) {
    fiber::event::EventLoopGroup group(1);
    group.start();
    auto options = fiber::test::quic_options();
    options.role = fiber::quic::QuicConnectionRole::Client;
    options.original_destination_connection_id = connection_id_from({1, 2, 3, 4});
    options.remote_connection_id = connection_id_from({5, 6, 7, 8});
    fiber::test::QuicTestEndpoint endpoint(group.at(0));

    fiber::http::Http3Client::Options client_options;
    client_options.max_header_field_size = 64;
    ClientFixture fixture(endpoint.get(), options, client_options);
    auto &h3 = fixture.connection();
    auto start = start_h3_on_loop(group.at(0), h3.quic(), options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    std::promise<void> done;
    auto future = done.get_future();

    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        fiber::mem::BufPool pool;

        // 1) Single-pass validation rejects forbidden header and non-zero Content-Length with end_stream cleanly.
        {
            fiber::http::HttpHeaders bad_headers(pool);
            EXPECT_NE(bad_headers.add("x-ok", "1"), nullptr);
            EXPECT_NE(bad_headers.add("connection", "keep-alive"), nullptr);
            auto ex = h3.open_exchange(pool);
            auto res = co_await ex.send_request_header(
                    {
                            .method = fiber::http::HttpMethod::Get,
                            .scheme = "https",
                            .authority = "example.com",
                            .path = "/bad-header",
                            .headers = &bad_headers,
                    },
                    true, 1s);
            EXPECT_FALSE(res.has_value());
            EXPECT_EQ(res.error(), fiber::common::IoErr::Invalid);
        }
        {
            fiber::http::HttpHeaders cl_headers(pool);
            EXPECT_NE(cl_headers.add("content-length", "5"), nullptr);
            auto ex = h3.open_exchange(pool);
            auto res = co_await ex.send_request_header(
                    {
                            .method = fiber::http::HttpMethod::Post,
                            .scheme = "https",
                            .authority = "example.com",
                            .path = "/bad-cl",
                            .headers = &cl_headers,
                    },
                    true, 1s);
            EXPECT_FALSE(res.has_value());
            EXPECT_EQ(res.error(), fiber::common::IoErr::Invalid);
        }

        // 2) Huffman-encoded response headers within max_header_field_size decode cleanly.
        {
            auto ex = h3.open_exchange(pool);
            EXPECT_TRUE(co_await ex.send_request_header(
                    {
                            .method = fiber::http::HttpMethod::Get,
                            .scheme = "https",
                            .authority = "example.com",
                            .path = "/huffman-ok",
                    },
                    true, 1s));

            fiber::http::Http3QpackEncoderIoBufWriter writer(
                    fiber::http::Http3QpackEncoder::Options{.huffman_threshold = 1}, 512,
                    fiber::http::kHttp3FrameHeaderReserve);
            EXPECT_EQ(writer.encode_status(200), fiber::common::IoErr::None);
            EXPECT_EQ(writer.encode_field("content-length", fiber::http::http_header_name_hash("content-length"), "0"),
                      fiber::common::IoErr::None);
            EXPECT_EQ(writer.encode_field("x-custom-huffman-name",
                                          fiber::http::http_header_name_hash("x-custom-huffman-name"),
                                          "huffman-response-value"),
                      fiber::common::IoErr::None);
            fiber::mem::IoBufChain frame;
            EXPECT_TRUE(fiber::http::http3_finish_headers_frame(writer, frame, true).has_value());
            feed_stream(h3.quic(), ex.stream_id(), chain_to_bytes(std::move(frame)), true);

            auto head = co_await ex.read_header(1s);
            EXPECT_TRUE(head && *head != nullptr);
            if (head && *head != nullptr) {
                EXPECT_EQ((*head)->status_code, 200);
                EXPECT_EQ((*head)->headers.get("content-length"), "0");
                EXPECT_EQ((*head)->headers.get("x-custom-huffman-name"), "huffman-response-value");
                EXPECT_TRUE((*head)->end_stream);
            }
        }

        // 3) Huffman-encoded response value exceeding max_header_field_size (64) fails with MessageTooLarge.
        {
            auto ex = h3.open_exchange(pool);
            EXPECT_TRUE(co_await ex.send_request_header(
                    {
                            .method = fiber::http::HttpMethod::Get,
                            .scheme = "https",
                            .authority = "example.com",
                            .path = "/huffman-too-large",
                    },
                    true, 1s));

            fiber::http::Http3QpackEncoderIoBufWriter writer(
                    fiber::http::Http3QpackEncoder::Options{.huffman_threshold = 1}, 512,
                    fiber::http::kHttp3FrameHeaderReserve);
            EXPECT_EQ(writer.encode_status(200), fiber::common::IoErr::None);
            const std::string oversized(70, 'a');
            EXPECT_EQ(writer.encode_field("x-big", fiber::http::http_header_name_hash("x-big"), oversized),
                      fiber::common::IoErr::None);
            fiber::mem::IoBufChain frame;
            EXPECT_TRUE(fiber::http::http3_finish_headers_frame(writer, frame, true).has_value());
            feed_stream(h3.quic(), ex.stream_id(), chain_to_bytes(std::move(frame)), true);

            auto head = co_await ex.read_header(1s);
            EXPECT_FALSE(head.has_value());
            EXPECT_EQ(head.error(), fiber::common::IoErr::MessageTooLarge);
        }

        // 4) Static indexed content-length: 0 in response trailers must still be rejected.
        {
            auto ex = h3.open_exchange(pool);
            EXPECT_TRUE(co_await ex.send_request_header(
                    {
                            .method = fiber::http::HttpMethod::Get,
                            .scheme = "https",
                            .authority = "example.com",
                            .path = "/trailer-cl",
                    },
                    true, 1s));
            auto resp = headers_frame({{":status", "200"}});
            auto trailer = headers_frame({{"content-length", "0"}});
            resp.insert(resp.end(), trailer.begin(), trailer.end());
            feed_stream(h3.quic(), ex.stream_id(), resp, true);

            auto head = co_await ex.read_header(1s);
            EXPECT_TRUE(head && *head != nullptr);
            auto body = co_await ex.read_body(1024, 1s);
            EXPECT_FALSE(body.has_value());
            EXPECT_EQ(body.error(), fiber::common::IoErr::Invalid);
        }

        done.set_value();
    });

    ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
    fixture.finish();
    group.stop();
    group.join();
}
