#include "Http3ConnectionTestSupport.h"

TEST(Http3ControlStreamsTest, AppliesPeerSettingsOnce) {
    fiber::quic::QuicConnection::Options quic_options{};
    ControlFixture h3(fiber::test::quic_endpoint(), quic_options);
    auto &quic = h3.quic();
    fiber::http::Http3Settings settings{};
    settings.qpack_blocked_streams = 8;

    auto first = h3.apply_peer_settings(settings);
    auto second = h3.apply_peer_settings(settings);

    EXPECT_TRUE(first.has_value());
    EXPECT_FALSE(second.has_value());
    EXPECT_TRUE(h3.peer_settings_received());
    EXPECT_EQ(h3.peer_settings().qpack_blocked_streams, 8U);
}

TEST(Http3ControlStreamsTest, ReadsPeerControlSettingsStream) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ControlFixture h3(endpoint.get(), quic_options);
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    auto bytes = control_settings_stream(8);
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &h3, &bytes, &done]() -> fiber::async::DetachedTask {
        return feed_one_stream_then_close(&quic, &h3, &bytes, 2, false, &done);
    });

    ASSERT_EQ(future.wait_for(2s), std::future_status::ready);
    EXPECT_TRUE(h3.peer_control_stream_seen());
    EXPECT_TRUE(h3.peer_settings_received());
    EXPECT_EQ(h3.peer_settings().qpack_blocked_streams, 8U);
    EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::NoError);

    h3.finish();
    group.stop();
    group.join();
}

TEST(Http3ControlStreamsTest, RejectsSecondControlStream) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ControlFixture h3(endpoint.get(), quic_options);
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    auto first = control_settings_stream(0);
    auto second = control_settings_stream(0);
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &h3, &first, &second, &done]() -> fiber::async::DetachedTask {
        return feed_two_streams_then_wait(&quic, &h3, &first, &second, &done);
    });

    ASSERT_EQ(future.wait_for(2s), std::future_status::ready);
    EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::StreamCreationError);

    h3.finish();
    group.stop();
    group.join();
}

TEST(Http3ControlStreamsTest, ClosingControlStreamIsCriticalStreamError) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ControlFixture h3(endpoint.get(), quic_options);
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    auto control = uni_stream_type(fiber::http::Http3StreamType::Control);
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &h3, &control, &done]() -> fiber::async::DetachedTask {
        feed_stream(quic, 2, control, true);
        fiber::async::spawn(fiber::event::EventLoop::current(), [&h3, &done]() -> fiber::async::DetachedTask {
            co_await h3.wait_closed();
            done.set_value();
        });
        co_return;
    });

    ASSERT_EQ(future.wait_for(2s), std::future_status::ready);
    EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::ClosedCriticalStream);

    h3.finish();
    group.stop();
    group.join();
}

TEST(Http3ControlStreamsTest, ReadsQpackEncoderStreamCapacityZero) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ControlFixture h3(endpoint.get(), quic_options);
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    auto qpack = uni_stream_type(fiber::http::Http3StreamType::QpackEncoder);
    qpack.push_back(0x20); // Set Dynamic Table Capacity = 0.
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &h3, &qpack, &done]() -> fiber::async::DetachedTask {
        return feed_one_stream_then_close(&quic, &h3, &qpack, 2, false, &done);
    });

    ASSERT_EQ(future.wait_for(2s), std::future_status::ready);
    EXPECT_TRUE(h3.peer_qpack_encoder_stream_seen());
    EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::NoError);

    h3.finish();
    group.stop();
    group.join();
}

TEST(Http3ControlStreamsTest, ReadsQpackDecoderStreamUntilShutdown) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ControlFixture h3(endpoint.get(), quic_options);
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    auto qpack = uni_stream_type(fiber::http::Http3StreamType::QpackDecoder);
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &h3, &qpack, &done]() -> fiber::async::DetachedTask {
        return feed_one_stream_then_close(&quic, &h3, &qpack, 2, false, &done);
    });

    ASSERT_EQ(future.wait_for(2s), std::future_status::ready);
    EXPECT_TRUE(h3.peer_qpack_decoder_stream_seen());
    EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::NoError);

    h3.finish();
    group.stop();
    group.join();
}

TEST(Http3ControlStreamsTest, ReadsQpackDecoderStreamCancellationUntilShutdown) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ControlFixture h3(endpoint.get(), quic_options);
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    auto qpack = uni_stream_type(fiber::http::Http3StreamType::QpackDecoder);
    qpack.push_back(0x40); // Stream Cancellation for stream 0.
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &h3, &qpack, &done]() -> fiber::async::DetachedTask {
        return feed_one_stream_then_close(&quic, &h3, &qpack, 2, false, &done);
    });

    ASSERT_EQ(future.wait_for(2s), std::future_status::ready);
    EXPECT_TRUE(h3.peer_qpack_decoder_stream_seen());
    EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::NoError);

    h3.finish();
    group.stop();
    group.join();
}

TEST(Http3ControlStreamsTest, RejectsSecondQpackEncoderStream) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ControlFixture h3(endpoint.get(), quic_options);
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    auto first = uni_stream_type(fiber::http::Http3StreamType::QpackEncoder);
    auto second = uni_stream_type(fiber::http::Http3StreamType::QpackEncoder);
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &h3, &first, &second, &done]() -> fiber::async::DetachedTask {
        return feed_two_streams_then_wait(&quic, &h3, &first, &second, &done);
    });

    ASSERT_EQ(future.wait_for(2s), std::future_status::ready);
    EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::StreamCreationError);

    h3.finish();
    group.stop();
    group.join();
}

TEST(Http3ControlStreamsTest, StopBeforeScheduledReaderStartsJoinsWithoutClosingQuic) {
    fiber::event::EventLoopGroup group(1);
    group.start();
    auto options = fiber::test::quic_options();
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ControlFixture h3(endpoint.get(), options);
    ASSERT_TRUE(start_h3_on_loop(group.at(0), h3.quic(), options, h3).ok);
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        feed_stream(h3.quic(), 2, {});
        h3.stop_readers_only();
        co_await h3.wait_closed();
        EXPECT_TRUE(h3.quic().accepting_new_streams());
        done.set_value();
    });
    ASSERT_EQ(future.wait_for(5s), std::future_status::ready);
    h3.finish();
    group.stop();
    group.join();
}

TEST(Http3ControlStreamsTest, FirstControlFrameMustBeSettings) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ControlFixture h3(endpoint.get(), quic_options);
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    auto control = uni_stream_type(fiber::http::Http3StreamType::Control);
    append_control_varint_frame(control, fiber::http::Http3FrameType::Goaway, 0);
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &h3, &control, &done]() -> fiber::async::DetachedTask {
        return feed_stream_then_wait_closed(&quic, &h3, &control, 2, &done);
    });

    ASSERT_EQ(future.wait_for(2s), std::future_status::ready);
    EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::MissingSettings);

    h3.finish();
    group.stop();
    group.join();
}

TEST(Http3ControlStreamsTest, RejectsSecondSettingsFrame) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ControlFixture h3(endpoint.get(), quic_options);
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    auto control = control_settings_stream(0);
    append_varint(control, static_cast<std::uint64_t>(fiber::http::Http3FrameType::Settings));
    append_varint(control, 0);
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &h3, &control, &done]() -> fiber::async::DetachedTask {
        return feed_stream_then_wait_closed(&quic, &h3, &control, 2, &done);
    });

    ASSERT_EQ(future.wait_for(2s), std::future_status::ready);
    EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::FrameUnexpected);

    h3.finish();
    group.stop();
    group.join();
}

TEST(Http3ControlStreamsTest, IgnoresUnknownUniStreamTypeSplitAcrossReads) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ControlFixture h3(endpoint.get(), quic_options);
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &h3, &done]() -> fiber::async::DetachedTask {
        // 0x80 opens a two-byte varint that only completes with the next read;
        // the completed value 0x21 is a reserved, unknown stream type.
        std::vector<std::uint8_t> partial;
        partial.push_back(0x80);
        feed_stream(quic, 2, partial);
        std::vector<std::uint8_t> rest;
        rest.push_back(0x21);
        rest.push_back(0x42);
        feed_stream(quic, 2, rest);
        auto control = control_settings_stream(8);
        feed_stream(quic, 6, control);
        co_await fiber::async::sleep(20ms);
        EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::NoError);
        EXPECT_TRUE(h3.peer_control_stream_seen());
        EXPECT_TRUE(h3.peer_settings_received());
        EXPECT_EQ(h3.peer_settings().qpack_blocked_streams, 8U);
        done.set_value();
    });

    ASSERT_EQ(future.wait_for(2s), std::future_status::ready);

    h3.finish();
    group.stop();
    group.join();
}

TEST(Http3ControlStreamsTest, ResetControlStreamIsClosedCriticalStreamError) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ControlFixture h3(endpoint.get(), quic_options);
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    auto control = control_settings_stream(0);
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &h3, &control, &done]() -> fiber::async::DetachedTask {
        feed_stream(quic, 2, control);
        co_await fiber::async::sleep(1ms);
        fiber::quic::QuicResetStreamFrame reset{};
        reset.id = 2;
        reset.error_code = 7;
        reset.final_size = control.size();
        EXPECT_TRUE(quic.recv_reset_stream_frame(reset).has_value());
        co_await h3.wait_closed();
        done.set_value();
    });

    ASSERT_EQ(future.wait_for(2s), std::future_status::ready);
    EXPECT_TRUE(h3.peer_control_stream_seen());
    EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::ClosedCriticalStream);

    h3.finish();
    group.stop();
    group.join();
}

TEST(Http3ControlStreamsTest, RejectsSecondQpackDecoderStream) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ControlFixture h3(endpoint.get(), quic_options);
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    auto first = uni_stream_type(fiber::http::Http3StreamType::QpackDecoder);
    auto second = uni_stream_type(fiber::http::Http3StreamType::QpackDecoder);
    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &h3, &first, &second, &done]() -> fiber::async::DetachedTask {
        return feed_two_streams_then_wait(&quic, &h3, &first, &second, &done);
    });

    ASSERT_EQ(future.wait_for(2s), std::future_status::ready);
    EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::StreamCreationError);

    h3.finish();
    group.stop();
    group.join();
}

TEST(Http3ControlStreamsTest, AcceptedPushStreamKeepsControlStreamsAlive) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ControlFixture h3(endpoint.get(), quic_options, fiber::http::Http3ErrorCode::NoError);
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &h3, &done]() -> fiber::async::DetachedTask {
        auto push = uni_stream_type(fiber::http::Http3StreamType::Push);
        append_varint(push, 0);
        feed_stream(quic, 2, push);
        co_await fiber::async::sleep(1ms);
        auto control = control_settings_stream(4);
        feed_stream(quic, 6, control);
        co_await fiber::async::sleep(20ms);
        EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::NoError);
        EXPECT_TRUE(h3.peer_control_stream_seen());
        EXPECT_TRUE(h3.peer_settings_received());
        EXPECT_EQ(h3.peer_settings().qpack_blocked_streams, 4U);
        done.set_value();
    });

    ASSERT_EQ(future.wait_for(2s), std::future_status::ready);

    h3.finish();
    group.stop();
    group.join();
}

TEST(Http3ControlStreamsTest, ToleratesUniStreamClosedBeforeStreamHeader) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ControlFixture h3(endpoint.get(), quic_options);
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &h3, &done]() -> fiber::async::DetachedTask {
        // RFC 9114 section 6.2: a 0-byte FIN on a unidirectional stream before
        // sending the stream type header must not tear down the connection.
        feed_stream(quic, 2, {}, true);
        co_await fiber::async::sleep(10ms);
        auto control = control_settings_stream(6);
        feed_stream(quic, 6, control);
        co_await fiber::async::sleep(20ms);
        EXPECT_TRUE(quic.accepting_new_streams());
        EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::NoError);
        EXPECT_TRUE(h3.peer_control_stream_seen());
        EXPECT_TRUE(h3.peer_settings_received());
        EXPECT_EQ(h3.peer_settings().qpack_blocked_streams, 6U);
        done.set_value();
    });

    ASSERT_EQ(future.wait_for(2s), std::future_status::ready);

    h3.finish();
    group.stop();
    group.join();
}

TEST(Http3ControlStreamsTest, ToleratesUniStreamResetBeforeStreamHeader) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ControlFixture h3(endpoint.get(), quic_options);
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &h3, &done]() -> fiber::async::DetachedTask {
        feed_stream(quic, 2, {}, false);
        co_await fiber::async::sleep(1ms);
        fiber::quic::QuicResetStreamFrame reset{};
        reset.id = 2;
        reset.error_code = static_cast<std::uint64_t>(fiber::http::Http3ErrorCode::RequestCancelled);
        reset.final_size = 0;
        EXPECT_TRUE(quic.recv_reset_stream_frame(reset).has_value());
        co_await fiber::async::sleep(10ms);
        auto control = control_settings_stream(4);
        feed_stream(quic, 6, control);
        co_await fiber::async::sleep(20ms);
        EXPECT_TRUE(quic.accepting_new_streams());
        EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::NoError);
        EXPECT_TRUE(h3.peer_control_stream_seen());
        EXPECT_TRUE(h3.peer_settings_received());
        EXPECT_EQ(h3.peer_settings().qpack_blocked_streams, 4U);
        done.set_value();
    });

    ASSERT_EQ(future.wait_for(2s), std::future_status::ready);

    h3.finish();
    group.stop();
    group.join();
}

TEST(Http3ControlStreamsTest, ToleratesUniStreamClosedMidStreamHeader) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ControlFixture h3(endpoint.get(), quic_options);
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &h3, &done]() -> fiber::async::DetachedTask {
        // 0x40 begins a 2-byte varint, closed with FIN before the second byte.
        feed_stream(quic, 2, {0x40}, true);
        co_await fiber::async::sleep(10ms);
        auto control = control_settings_stream(2);
        feed_stream(quic, 6, control);
        co_await fiber::async::sleep(20ms);
        EXPECT_TRUE(quic.accepting_new_streams());
        EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::NoError);
        EXPECT_TRUE(h3.peer_control_stream_seen());
        EXPECT_TRUE(h3.peer_settings_received());
        EXPECT_EQ(h3.peer_settings().qpack_blocked_streams, 2U);
        done.set_value();
    });

    ASSERT_EQ(future.wait_for(2s), std::future_status::ready);

    h3.finish();
    group.stop();
    group.join();
}

TEST(Http3ControlStreamsTest, ClampsLocalQpackDynamicTableSettingsToZero) {
    fiber::quic::QuicConnection::Options quic_options{};
    fiber::quic::QuicConnection quic(fiber::test::quic_endpoint(), quic_options);
    fiber::http::Http3Settings local{};
    local.qpack_max_table_capacity = 4096;
    local.qpack_blocked_streams = 16;
    local.max_field_section_size = 2048;
    local.enable_connect_protocol = true;

    const fiber::http::Http3ControlStreams::Ops ops{
            .on_control_event =
                    [](void *, const fiber::http::Http3ControlStreamEvent &) noexcept {
                        return fiber::http::Http3ErrorCode::NoError;
                    },
            .on_push_stream = [](void *) noexcept { return fiber::http::Http3ErrorCode::StreamCreationError; },
            .on_error = [](void *, fiber::http::Http3ErrorCode) noexcept {},
    };
    fiber::http::Http3ControlStreams control(quic, local, &quic, ops);
    EXPECT_EQ(control.local_settings().qpack_max_table_capacity, 0U);
    EXPECT_EQ(control.local_settings().qpack_blocked_streams, 0U);
    EXPECT_EQ(control.local_settings().max_field_section_size, 2048U);
    EXPECT_TRUE(control.local_settings().enable_connect_protocol);
}

TEST(Http3ControlStreamsTest, LocalControlStreamClearedOnStopAndConcurrentWriteFailure) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    // 1. stop() clears local_control_stream_.
    {
        fiber::quic::QuicConnection::Options quic_options{};
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ControlFixture h3(endpoint.get(), quic_options);
        auto &quic = h3.quic();
        auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
        ASSERT_TRUE(start.ok) << static_cast<int>(start.error);
        EXPECT_TRUE(h3.local_control_stream_available());

        std::promise<void> done;
        auto future = done.get_future();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            h3.stop_readers_only();
            EXPECT_FALSE(h3.local_control_stream_available());
            auto goaway = co_await h3.send_goaway(0);
            EXPECT_FALSE(goaway);
            done.set_value();
        });
        ASSERT_EQ(future.wait_for(2s), std::future_status::ready);
        h3.finish();
    }

    // 2. Concurrent stop() + close while start() is suspended writing SETTINGS preface.
    {
        fiber::quic::QuicConnection::Options quic_options{};
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ControlFixture h3(endpoint.get(), quic_options);
        auto &quic = h3.quic();

        std::promise<void> done;
        auto future = done.get_future();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            auto params = valid_peer_transport_params(quic_options);
            params.initial_max_stream_data_uni = 0;
            EXPECT_TRUE(quic.apply_peer_transport_params(params));
            EXPECT_TRUE(quic.mark_established());

            fiber::async::LocalWaitGroup started;
            started.add();
            fiber::common::IoResult<void> start_result{};
            fiber::async::spawn(fiber::event::EventLoop::current(), [&]() -> fiber::async::DetachedTask {
                start_result = co_await h3.start();
                started.done();
            });
            co_await fiber::async::sleep(5ms);
            EXPECT_TRUE(h3.local_control_stream_available());

            h3.stop_readers_only();
            EXPECT_FALSE(h3.local_control_stream_available());
            quic.mark_closed();

            co_await started.join();
            EXPECT_FALSE(start_result.has_value());
            EXPECT_FALSE(h3.local_control_stream_available());
            done.set_value();
        });
        ASSERT_EQ(future.wait_for(2s), std::future_status::ready);
        h3.finish();
    }

    group.stop();
    group.join();
}

TEST(Http3ControlStreamsTest, LocalAndFirstPeerStreamsAreInlineAndOverflowFallsBackToHeap) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ControlFixture h3(endpoint.get(), quic_options);
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &h3, &done]() -> fiber::async::DetachedTask {
        // Server's first local unidirectional stream has ID 3 and uses inline storage.
        fiber::quic::QuicStream *local_control = quic.find_stream(3);
        EXPECT_NE(local_control, nullptr);
        if (local_control != nullptr) {
            EXPECT_EQ(local_control->detach_callback(), nullptr);
        }

        // First peer uni stream (ID 2) claims the inline slot; subsequent streams (6, 10, 14) fall back to heap.
        auto control = control_settings_stream(12);
        auto qpack_enc = uni_stream_type(fiber::http::Http3StreamType::QpackEncoder);
        qpack_enc.push_back(0x20); // Set Dynamic Table Capacity = 0.
        auto qpack_dec = uni_stream_type(fiber::http::Http3StreamType::QpackDecoder);
        qpack_dec.push_back(0x40); // Stream Cancellation for stream 0.
        std::vector<std::uint8_t> grease;
        append_varint(grease, 0x21);
        grease.push_back(0xaa);

        feed_stream(quic, 2, control);
        feed_stream(quic, 6, qpack_enc);
        feed_stream(quic, 10, qpack_dec);
        feed_stream(quic, 14, grease);

        fiber::quic::QuicStream *s2 = quic.find_stream(2);
        fiber::quic::QuicStream *s6 = quic.find_stream(6);
        fiber::quic::QuicStream *s10 = quic.find_stream(10);
        fiber::quic::QuicStream *s14 = quic.find_stream(14);
        EXPECT_NE(s2, nullptr);
        EXPECT_NE(s6, nullptr);
        EXPECT_NE(s10, nullptr);
        EXPECT_NE(s14, nullptr);
        if (s2 != nullptr) {
            EXPECT_EQ(s2->detach_callback(), nullptr);
        }
        if (s6 != nullptr) {
            EXPECT_NE(s6->detach_callback(), nullptr);
        }
        if (s10 != nullptr) {
            EXPECT_NE(s10->detach_callback(), nullptr);
        }
        if (s14 != nullptr) {
            EXPECT_NE(s14->detach_callback(), nullptr);
        }

        auto goaway = co_await h3.send_goaway(4);
        EXPECT_TRUE(goaway.has_value());
        EXPECT_TRUE(h3.peer_control_stream_seen());
        EXPECT_TRUE(h3.peer_qpack_encoder_stream_seen());
        EXPECT_TRUE(h3.peer_qpack_decoder_stream_seen());
        EXPECT_TRUE(h3.peer_settings_received());
        EXPECT_EQ(h3.peer_settings().qpack_blocked_streams, 12U);
        EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::NoError);
        done.set_value();
    });

    ASSERT_EQ(future.wait_for(2s), std::future_status::ready);
    h3.finish();
    group.stop();
    group.join();
}

TEST(Http3ControlStreamsTest, GreaseStreamInInlineSlotDoesNotBreakSubsequentCriticalStreams) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options quic_options{};
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    ControlFixture h3(endpoint.get(), quic_options);
    auto &quic = h3.quic();
    auto start = start_h3_on_loop(group.at(0), quic, quic_options, h3);
    ASSERT_TRUE(start.ok) << static_cast<int>(start.error);

    std::promise<void> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0), [&quic, &h3, &done]() -> fiber::async::DetachedTask {
        // Peer opens an unknown/GREASE stream first, consuming the inline slot, then resets it.
        std::vector<std::uint8_t> grease;
        append_varint(grease, 0x21);
        feed_stream(quic, 2, grease);

        fiber::quic::QuicStream *inline_grease = quic.find_stream(2);
        EXPECT_NE(inline_grease, nullptr);
        if (inline_grease != nullptr) {
            EXPECT_EQ(inline_grease->detach_callback(), nullptr);
            EXPECT_TRUE(inline_grease->stop_sending());
        }

        fiber::quic::QuicResetStreamFrame reset{};
        reset.id = 2;
        reset.error_code = 0;
        reset.final_size = grease.size();
        EXPECT_TRUE(quic.recv_reset_stream_frame(reset).has_value());
        EXPECT_EQ(quic.find_stream(2), nullptr);

        // Subsequent critical streams (QPACK decoder, QPACK encoder, Control) all fall back to heap.
        auto qpack_dec = uni_stream_type(fiber::http::Http3StreamType::QpackDecoder);
        qpack_dec.push_back(0x40);
        auto qpack_enc = uni_stream_type(fiber::http::Http3StreamType::QpackEncoder);
        qpack_enc.push_back(0x20);
        auto control = control_settings_stream(6);

        feed_stream(quic, 6, qpack_dec);
        feed_stream(quic, 10, qpack_enc);
        feed_stream(quic, 14, control);

        for (std::uint64_t id: {6ULL, 10ULL, 14ULL}) {
            fiber::quic::QuicStream *stream = quic.find_stream(id);
            EXPECT_NE(stream, nullptr);
            if (stream != nullptr) {
                EXPECT_NE(stream->detach_callback(), nullptr);
            }
        }

        EXPECT_TRUE(h3.peer_control_stream_seen());
        EXPECT_TRUE(h3.peer_qpack_encoder_stream_seen());
        EXPECT_TRUE(h3.peer_qpack_decoder_stream_seen());
        EXPECT_TRUE(h3.peer_settings_received());
        EXPECT_EQ(h3.peer_settings().qpack_blocked_streams, 6U);
        EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::NoError);
        done.set_value();
        co_return;
    });

    ASSERT_EQ(future.wait_for(2s), std::future_status::ready);
    h3.finish();
    group.stop();
    group.join();
}

TEST(Http3ControlStreamsTest, StartWaitsForPeerUnidirectionalCreditAndCancelsOnStop) {
    static_assert(sizeof(fiber::http::Http3ControlStreams) <= 1040);

    fiber::event::EventLoopGroup group(1);
    group.start();

    // 1. start() parks when initial_max_streams_uni == 0 and resumes once MAX_STREAMS arrives.
    {
        fiber::quic::QuicConnection::Options quic_options{};
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ControlFixture h3(endpoint.get(), quic_options);
        auto &quic = h3.quic();

        std::promise<void> done;
        auto future = done.get_future();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            auto params = valid_peer_transport_params(quic_options);
            params.initial_max_streams_uni = 0;
            EXPECT_TRUE(quic.apply_peer_transport_params(params));
            EXPECT_TRUE(quic.mark_established());

            fiber::async::LocalWaitGroup started;
            started.add();
            fiber::common::IoResult<void> start_result = std::unexpected(fiber::common::IoErr::Unknown);
            fiber::async::spawn(fiber::event::EventLoop::current(), [&]() -> fiber::async::DetachedTask {
                start_result = co_await h3.start();
                started.done();
            });
            co_await fiber::async::sleep(5ms);
            EXPECT_FALSE(h3.local_control_stream_available());

            EXPECT_TRUE(quic.recv_max_streams_frame({.limit = 3, .bidirectional = false}).has_value());
            co_await started.join();
            EXPECT_TRUE(start_result.has_value());
            EXPECT_TRUE(h3.local_control_stream_available());
            done.set_value();
        });
        ASSERT_EQ(future.wait_for(2s), std::future_status::ready);
        h3.finish();
    }

    // 2. stop() cancels a parked start() waiter cleanly with IoErr::Canceled.
    {
        fiber::quic::QuicConnection::Options quic_options{};
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        ControlFixture h3(endpoint.get(), quic_options);
        auto &quic = h3.quic();

        std::promise<void> done;
        auto future = done.get_future();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            auto params = valid_peer_transport_params(quic_options);
            params.initial_max_streams_uni = 0;
            EXPECT_TRUE(quic.apply_peer_transport_params(params));
            EXPECT_TRUE(quic.mark_established());

            fiber::async::LocalWaitGroup started;
            started.add();
            fiber::common::IoResult<void> start_result{};
            fiber::async::spawn(fiber::event::EventLoop::current(), [&]() -> fiber::async::DetachedTask {
                start_result = co_await h3.start();
                started.done();
            });
            co_await fiber::async::sleep(5ms);
            EXPECT_FALSE(h3.local_control_stream_available());

            h3.stop_readers_only();
            co_await started.join();
            EXPECT_FALSE(start_result.has_value());
            EXPECT_EQ(start_result.error(), fiber::common::IoErr::Canceled);
            EXPECT_EQ(h3.close_error(), fiber::http::Http3ErrorCode::NoError);
            done.set_value();
        });
        ASSERT_EQ(future.wait_for(2s), std::future_status::ready);
        h3.finish();
    }

    group.stop();
    group.join();
}
