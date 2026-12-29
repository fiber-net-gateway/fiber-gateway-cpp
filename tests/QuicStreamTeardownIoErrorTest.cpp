#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <future>
#include <string_view>
#include <utility>

#include <fiber/async/Sleep.h>
#include <fiber/async/Spawn.h>
#include <fiber/event/EventLoop.h>
#include <fiber/event/EventLoopGroup.h>
#include <fiber/quic/QuicConnection.h>

#include "QuicTestLoop.h"

namespace {

struct CallbackState {
    fiber::quic::QuicStream stream;
};

fiber::quic::QuicConnection::Options server_options(CallbackState &state) noexcept {
    fiber::quic::QuicConnection::Options options{};
    options.role = fiber::quic::QuicConnectionRole::Server;
    options.owner = &state;
    options.ops.create_peer_stream = [](void *owner, std::uint64_t /*stream_id*/,
                                        fiber::quic::QuicConnection & /*conn*/) noexcept {
        return fiber::quic::QuicPeerStreamResult::accept(static_cast<CallbackState *>(owner)->stream);
    };
    // Keep idle timeout out of the way; teardown is always explicit here.
    options.transport.max_idle_timeout = std::chrono::seconds(60);
    return options;
}

fiber::mem::IoBuf iobuf_of(std::string_view value) {
    fiber::mem::IoBuf buf = fiber::mem::IoBuf::allocate(value.size());
    if (buf) {
        std::memcpy(buf.writable_data(), value.data(), value.size());
        buf.commit(value.size());
    }
    return buf;
}

struct WriteResult {
    bool ok = false;
    std::size_t value = 0;
    fiber::common::IoErr error = fiber::common::IoErr::None;
};

WriteResult to_write_result(fiber::common::IoResult<std::size_t> result) {
    if (result.has_value()) {
        return {.ok = true, .value = *result};
    }
    return {.ok = false, .error = result.error()};
}

struct ReadResult {
    bool ok = false;
    std::size_t value = 0;
    fiber::common::IoErr error = fiber::common::IoErr::None;
};

ReadResult to_read_result(fiber::common::IoResult<std::size_t> result) {
    if (result.has_value()) {
        return {.ok = true, .value = *result};
    }
    return {.ok = false, .error = result.error()};
}

fiber::async::DetachedTask write_one(fiber::quic::QuicStream *stream, std::promise<WriteResult> *done) {
    auto result = co_await fiber::test::quic_stream_write(*stream, iobuf_of("!"));
    done->set_value(to_write_result(result));
    fiber::event::EventLoop::current().stop();
}

fiber::async::DetachedTask read_one(fiber::quic::QuicStream *stream, std::promise<ReadResult> *done) {
    fiber::mem::IoBufChain out;
    auto result = co_await fiber::test::quic_stream_read(*stream, 64, out);
    done->set_value(to_read_result(result));
    fiber::event::EventLoop::current().stop();
}

fiber::async::DetachedTask close_after_delay(fiber::quic::QuicConnection *conn, std::chrono::milliseconds delay) {
    co_await fiber::async::sleep(delay);
    conn->close(fiber::quic::QuicErrorCode::NoError);
}

fiber::async::DetachedTask drain_after_delay(fiber::quic::QuicConnection *conn, std::chrono::milliseconds delay) {
    co_await fiber::async::sleep(delay);
    conn->begin_draining(fiber::quic::QuicErrorCode::InternalError);
}

struct LateIoErrors {
    fiber::common::IoErr write_err = fiber::common::IoErr::None;
    fiber::common::IoErr read_err = fiber::common::IoErr::None;
};

// Owner tracking on_detached, for asserting when QUIC detaches a retired
// stream while the caller still owns the stream storage across a parked read.
struct DetachCount {
    std::uint32_t detached = 0;
    fiber::quic::QuicStream stream;

    DetachCount() noexcept : stream(this, &DetachCount::on_detached) {}

    static void on_detached(void *owner, fiber::quic::QuicStream &stream) noexcept {
        EXPECT_FALSE(stream.attached_to_connection());
        EXPECT_EQ(stream.dispatch_depth(), 0U);
        ++static_cast<DetachCount *>(owner)->detached;
    }
};

fiber::quic::QuicPeerStreamResult create_counting_stream(void *owner, std::uint64_t /*stream_id*/,
                                                         fiber::quic::QuicConnection & /*conn*/) noexcept {
    return fiber::quic::QuicPeerStreamResult::accept(static_cast<DetachCount *>(owner)->stream);
}

// Reads a stream to completion (the interop client's drain_response loop)
// without stopping the loop: the owning test body keeps the loop running and
// inspects the outcome afterwards.
struct ParkedReadOutcome {
    bool finished = false;
    std::size_t bytes = 0;
    bool complete = false;
};

fiber::async::DetachedTask parked_reader(fiber::quic::QuicStream *stream, ParkedReadOutcome *outcome) {
    fiber::mem::IoBufChain out;
    for (;;) {
        const auto result = co_await fiber::test::quic_stream_read(*stream, 64, out);
        if (!result || out.complete()) {
            break;
        }
    }
    outcome->finished = true;
    outcome->bytes = out.readable_bytes();
    outcome->complete = out.complete();
}

} // namespace

// After a local connection teardown (close + mark_closed detaches every
// stream), late stream IO must report the terminal error the teardown left on
// the stream instead of IoErr::Invalid: the write side via terminal_error_,
// the read side via the recv queue's stop state.
TEST(QuicStreamTeardownIoError, LateIoAfterLocalTeardownReportsCanceled) {
    fiber::test::run_in_quic_loop([&](fiber::mem::IoBufNodePool &) {
        CallbackState state{};
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), server_options(state));
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());

        conn.close(fiber::quic::QuicErrorCode::NoError);
        conn.mark_closed();
        ASSERT_EQ(conn.state(), fiber::quic::QuicConnectionState::Closed);

        auto written = state.stream.try_write(iobuf_of("x"));
        ASSERT_FALSE(written.has_value());
        EXPECT_EQ(written.error(), fiber::common::IoErr::Canceled);

        const char raw = 'x';
        auto raw_written = state.stream.try_write(&raw, 1);
        ASSERT_FALSE(raw_written.has_value());
        EXPECT_EQ(raw_written.error(), fiber::common::IoErr::Canceled);

        fiber::mem::IoBufChain chain;
        auto chain_written = state.stream.try_write(chain);
        ASSERT_FALSE(chain_written.has_value());
        EXPECT_EQ(chain_written.error(), fiber::common::IoErr::Canceled);

        fiber::mem::IoBufChain out;
        auto read = state.stream.try_read(64, out);
        ASSERT_FALSE(read.has_value());
        EXPECT_EQ(read.error(), fiber::common::IoErr::Canceled);

        auto stopped = state.stream.stop_read(0);
        ASSERT_FALSE(stopped.has_value());
        EXPECT_EQ(stopped.error(), fiber::common::IoErr::Canceled);

        auto reset = state.stream.reset(0);
        ASSERT_FALSE(reset.has_value());
        EXPECT_EQ(reset.error(), fiber::common::IoErr::Canceled);
    });
}

// A writer already parked on the zero flow-control window when the connection
// closes is woken with the same terminal error the late IO path reports.
TEST(QuicStreamTeardownIoError, ParkedWriterWakesCanceledAfterLocalClose) {
    fiber::test::run_in_quic_loop([&](fiber::mem::IoBufNodePool &) {
        CallbackState state{};
        fiber::event::EventLoopGroup group(1);
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        fiber::quic::QuicConnection conn(endpoint.get(), server_options(state));
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());
        // No flow-control grants: the write parks on the zero window.

        std::promise<WriteResult> done;
        auto future = done.get_future();
        group.start();
        fiber::async::spawn(group.at(0), [&state, &done]() { return write_one(&state.stream, &done); });
        fiber::async::spawn(group.at(0), [&conn]() { return close_after_delay(&conn, std::chrono::milliseconds(20)); });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        WriteResult result = future.get();
        EXPECT_FALSE(result.ok);
        EXPECT_EQ(result.error, fiber::common::IoErr::Canceled);
        group.join();
    });
}

// A reader parked on an empty stream when the connection closes is woken with
// the same terminal error.
TEST(QuicStreamTeardownIoError, ParkedReaderWakesCanceledAfterLocalClose) {
    fiber::test::run_in_quic_loop([&](fiber::mem::IoBufNodePool &) {
        CallbackState state{};
        fiber::event::EventLoopGroup group(1);
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        fiber::quic::QuicConnection conn(endpoint.get(), server_options(state));
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());

        std::promise<ReadResult> done;
        auto future = done.get_future();
        group.start();
        fiber::async::spawn(group.at(0), [&state, &done]() { return read_one(&state.stream, &done); });
        fiber::async::spawn(group.at(0), [&conn]() { return close_after_delay(&conn, std::chrono::milliseconds(20)); });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        ReadResult result = future.get();
        EXPECT_FALSE(result.ok);
        EXPECT_EQ(result.error, fiber::common::IoErr::Canceled);
        group.join();
    });
}

// Retirement detaches the stream from the connection and fires on_detached once
// recv_stream_frame's DispatchGuard exits, while the owner keeps the stream
// storage alive until the posted reader resumption finishes draining the fin.
TEST(QuicStreamTeardownIoError, AckedFinDatagramRetiresStreamWhileReaderParked) {
    ::fiber::test::run_in_quic_loop_task([&](fiber::event::EventLoop &loop) -> fiber::async::Task<void> {
        DetachCount count{};
        fiber::quic::QuicConnection::Options options{};
        options.role = fiber::quic::QuicConnectionRole::Server;
        options.owner = &count;
        options.ops.create_peer_stream = create_counting_stream;
        options.transport.max_idle_timeout = std::chrono::seconds(60);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        // Peer-initiated bidi stream 0 (server role): retirement needs both
        // directions done — recv by the peer's fin after the data is drained,
        // send by the local fin being acked.
        auto stream = conn.get_or_create_peer_stream(0);
        EXPECT_TRUE(stream.has_value());
        if (!stream.has_value()) {
            co_return;
        }

        // Local fin queued and on the wire: the send ticket is dropped when
        // the pending STREAM frame leaves for a datagram.
        EXPECT_TRUE(count.stream.try_write(fiber::mem::IoBuf{}, true).has_value());
        conn.drop_stream_send_ticket(0);

        // Park the reader (the interop client's drain_response read loop).
        ParkedReadOutcome outcome{};
        fiber::async::spawn(loop, [&]() { return parked_reader(&count.stream, &outcome); });
        co_await fiber::async::sleep(std::chrono::milliseconds(1));
        EXPECT_FALSE(outcome.finished);

        // Response data (no fin): the reader wakes, drains it, and parks
        // again waiting for more.
        fiber::quic::QuicStreamFrame data{};
        data.stream_id = 0;
        data.length = 3;
        EXPECT_TRUE(conn.recv_stream_frame(data, iobuf_of("req")).has_value());
        co_await fiber::async::sleep(std::chrono::milliseconds(1));
        EXPECT_FALSE(outcome.finished);

        // The nginx datagram: ACK first, then the FIN.
        EXPECT_TRUE(conn.on_stream_send_acked(0, 0, 0, true).has_value());
        fiber::quic::QuicStreamFrame fin{};
        fin.stream_id = 0;
        fin.has_offset = true;
        fin.offset = 3;
        fin.fin = true;
        EXPECT_TRUE(conn.recv_stream_frame(fin, fiber::mem::IoBuf{}).has_value());

        // Retired inside recv_stream_frame and on_detached ran once its
        // DispatchGuard exited, while count.stream stays alive for the posted
        // reader resumption.
        EXPECT_EQ(conn.find_stream(0), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 0U);
        EXPECT_EQ(count.detached, 1U);
        EXPECT_TRUE(count.stream.detached());

        // The posted resumption now runs and completes the read.
        co_await fiber::async::sleep(std::chrono::milliseconds(1));
        EXPECT_TRUE(outcome.finished);
        EXPECT_EQ(outcome.bytes, 3U);
        EXPECT_TRUE(outcome.complete);
        EXPECT_EQ(count.detached, 1U);
        co_return;
    });
}

// A coroutine read started after the full teardown (close + mark_closed
// detached the stream) returns the terminal error without parking. Runs
// entirely on the connection's loop to keep loop affinity.
TEST(QuicStreamTeardownIoError, LateCoroutineReadAfterTeardownReportsCanceled) {
    fiber::test::run_in_quic_loop([&](fiber::mem::IoBufNodePool &) {
        CallbackState state{};
        fiber::event::EventLoopGroup group(1);
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        fiber::quic::QuicConnection conn(endpoint.get(), server_options(state));
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());

        std::promise<ReadResult> done;
        auto future = done.get_future();
        group.start();
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            conn.close(fiber::quic::QuicErrorCode::NoError);
            conn.mark_closed();
            fiber::mem::IoBufChain out;
            auto result = co_await fiber::test::quic_stream_read(state.stream, 64, out);
            done.set_value(to_read_result(result));
            fiber::event::EventLoop::current().stop();
        });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        ReadResult result = future.get();
        EXPECT_FALSE(result.ok);
        EXPECT_EQ(result.error, fiber::common::IoErr::Canceled);
        group.join();
    });
}

// The queue-initialization guard keeps reporting Invalid for a stream that was
// never attached to a connection.
TEST(QuicStreamTeardownIoError, UninitializedStreamIoStillInvalid) {
    fiber::quic::QuicStream stream;

    auto written = stream.try_write(iobuf_of("x"));
    ASSERT_FALSE(written.has_value());
    EXPECT_EQ(written.error(), fiber::common::IoErr::Invalid);

    fiber::mem::IoBufChain out;
    auto read = stream.try_read(64, out);
    ASSERT_FALSE(read.has_value());
    EXPECT_EQ(read.error(), fiber::common::IoErr::Invalid);
}

// Remote RESET_STREAM keeps its read-side ConnReset semantics (the recv queue
// reports it directly), independent of the attached guard ordering.
TEST(QuicStreamTeardownIoError, RemoteResetStreamReadReportsConnReset) {
    fiber::test::run_in_quic_loop([&](fiber::mem::IoBufNodePool &) {
        CallbackState state{};
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), server_options(state));
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());

        fiber::quic::QuicResetStreamFrame frame{};
        frame.id = 0;
        frame.error_code = 0x100;
        frame.final_size = 0;
        ASSERT_TRUE(conn.recv_reset_stream_frame(frame).has_value());

        fiber::mem::IoBufChain out;
        auto read = (*stream)->try_read(64, out);
        ASSERT_FALSE(read.has_value());
        EXPECT_EQ(read.error(), fiber::common::IoErr::ConnReset);
    });
}

// Peer STOP_SENDING keeps its write-side BrokenPipe semantics: the send queue
// was reset, so any further write reports BrokenPipe, not the teardown
// terminal error.
TEST(QuicStreamTeardownIoError, StopSendingThenWriteReportsBrokenPipe) {
    fiber::test::run_in_quic_loop([&](fiber::mem::IoBufNodePool &) {
        CallbackState state{};
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), server_options(state));
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());

        fiber::quic::QuicStopSendingFrame frame{};
        frame.id = 0;
        frame.error_code = 0x100;
        ASSERT_TRUE(conn.recv_stop_sending_frame(frame).has_value());

        auto written = (*stream)->try_write(iobuf_of("x"));
        ASSERT_FALSE(written.has_value());
        EXPECT_EQ(written.error(), fiber::common::IoErr::BrokenPipe);
    });
}

// The shared close-source -> IoErr mapping: the single place that decides the
// teardown label for handshake waiters and stream IO alike.
TEST(QuicStreamTeardownIoError, CloseSourceIoErrorMapping) {
    EXPECT_EQ(fiber::quic::quic_close_source_io_error(fiber::quic::QuicCloseSource::None),
              fiber::common::IoErr::Canceled);
    EXPECT_EQ(fiber::quic::quic_close_source_io_error(fiber::quic::QuicCloseSource::Local),
              fiber::common::IoErr::Canceled);
    EXPECT_EQ(fiber::quic::quic_close_source_io_error(fiber::quic::QuicCloseSource::PeerConnectionClose),
              fiber::common::IoErr::ConnReset);
    EXPECT_EQ(fiber::quic::quic_close_source_io_error(fiber::quic::QuicCloseSource::StatelessReset),
              fiber::common::IoErr::ConnReset);
    EXPECT_EQ(fiber::quic::quic_close_source_io_error(fiber::quic::QuicCloseSource::IdleTimeout),
              fiber::common::IoErr::TimedOut);
}

// A peer CONNECTION_CLOSE (draining) derives ConnReset for both attached and
// detached late IO — the incident's timing window no longer changes the label.
TEST(QuicStreamTeardownIoError, PeerCloseTeardownReportsConnReset) {
    fiber::test::run_in_quic_loop([&](fiber::mem::IoBufNodePool &) {
        CallbackState state{};
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), server_options(state));
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());

        conn.begin_draining(fiber::quic::QuicErrorCode::InternalError);
        ASSERT_EQ(conn.state(), fiber::quic::QuicConnectionState::Draining);

        auto written = state.stream.try_write(iobuf_of("x"));
        ASSERT_FALSE(written.has_value());
        EXPECT_EQ(written.error(), fiber::common::IoErr::ConnReset);

        fiber::mem::IoBufChain out;
        auto read = state.stream.try_read(64, out);
        ASSERT_FALSE(read.has_value());
        EXPECT_EQ(read.error(), fiber::common::IoErr::ConnReset);

        auto stopped = state.stream.stop_read(0);
        ASSERT_FALSE(stopped.has_value());
        EXPECT_EQ(stopped.error(), fiber::common::IoErr::ConnReset);

        auto reset = state.stream.reset(0);
        ASSERT_FALSE(reset.has_value());
        EXPECT_EQ(reset.error(), fiber::common::IoErr::ConnReset);

        // Same label after the full teardown detaches the stream.
        conn.mark_closed();
        ASSERT_EQ(conn.state(), fiber::quic::QuicConnectionState::Closed);
        written = state.stream.try_write(iobuf_of("x"));
        ASSERT_FALSE(written.has_value());
        EXPECT_EQ(written.error(), fiber::common::IoErr::ConnReset);
        read = state.stream.try_read(64, out);
        ASSERT_FALSE(read.has_value());
        EXPECT_EQ(read.error(), fiber::common::IoErr::ConnReset);
    });
}

// A writer parked on the zero window when the peer closes the connection is
// woken with ConnReset, matching what late writers report.
TEST(QuicStreamTeardownIoError, ParkedWriterWakesConnResetOnPeerClose) {
    fiber::test::run_in_quic_loop([&](fiber::mem::IoBufNodePool &) {
        CallbackState state{};
        fiber::event::EventLoopGroup group(1);
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        fiber::quic::QuicConnection conn(endpoint.get(), server_options(state));
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());

        std::promise<WriteResult> done;
        auto future = done.get_future();
        group.start();
        fiber::async::spawn(group.at(0), [&state, &done]() { return write_one(&state.stream, &done); });
        fiber::async::spawn(group.at(0), [&conn]() { return drain_after_delay(&conn, std::chrono::milliseconds(20)); });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        WriteResult result = future.get();
        EXPECT_FALSE(result.ok);
        EXPECT_EQ(result.error, fiber::common::IoErr::ConnReset);
        group.join();
    });
}

// A reader parked on an empty stream when the peer closes is woken with
// ConnReset: stop_receiving() forwards the derived terminal to the read
// waiter instead of a hardcoded Canceled.
TEST(QuicStreamTeardownIoError, ParkedReaderWakesConnResetOnPeerClose) {
    fiber::test::run_in_quic_loop([&](fiber::mem::IoBufNodePool &) {
        CallbackState state{};
        fiber::event::EventLoopGroup group(1);
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        fiber::quic::QuicConnection conn(endpoint.get(), server_options(state));
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());

        std::promise<ReadResult> done;
        auto future = done.get_future();
        group.start();
        fiber::async::spawn(group.at(0), [&state, &done]() { return read_one(&state.stream, &done); });
        fiber::async::spawn(group.at(0), [&conn]() { return drain_after_delay(&conn, std::chrono::milliseconds(20)); });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        ReadResult result = future.get();
        EXPECT_FALSE(result.ok);
        EXPECT_EQ(result.error, fiber::common::IoErr::ConnReset);
        group.join();
    });
}

// Idle timeout tears the connection down silently with TimedOut as the stream
// terminal: the parked writer and late reads/writes all report it.
TEST(QuicStreamTeardownIoError, IdleTimeoutTeardownReportsTimedOut) {
    fiber::test::run_in_quic_loop([&](fiber::mem::IoBufNodePool &) {
        CallbackState state{};
        fiber::event::EventLoopGroup group(1);
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        auto options = server_options(state);
        options.transport.max_idle_timeout = std::chrono::milliseconds(10);
        fiber::quic::QuicConnection conn(endpoint.get(), options);
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());

        std::promise<WriteResult> writer_done;
        auto writer_future = writer_done.get_future();
        std::promise<LateIoErrors> late_done;
        auto late_future = late_done.get_future();
        group.start();
        // Inline writer without the loop-stopping write_one(): the late-IO
        // orchestrator below owns stopping the loop once both results are in.
        fiber::async::spawn(group.at(0), [&state, &writer_done]() -> fiber::async::DetachedTask {
            auto result = co_await fiber::test::quic_stream_write(state.stream, iobuf_of("!"));
            writer_done.set_value(to_write_result(result));
        });
        fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
            conn.arm_idle_timer();
            co_await fiber::async::sleep(std::chrono::milliseconds(50));
            LateIoErrors errors{};
            auto written = state.stream.try_write(iobuf_of("x"));
            errors.write_err = written.has_value() ? fiber::common::IoErr::None : written.error();
            fiber::mem::IoBufChain out;
            auto read = state.stream.try_read(64, out);
            errors.read_err = read.has_value() ? fiber::common::IoErr::None : read.error();
            late_done.set_value(errors);
            fiber::event::EventLoop::current().stop();
        });

        ASSERT_EQ(writer_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        WriteResult writer_result = writer_future.get();
        EXPECT_FALSE(writer_result.ok);
        EXPECT_EQ(writer_result.error, fiber::common::IoErr::TimedOut);

        ASSERT_EQ(late_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        LateIoErrors late_errors = late_future.get();
        EXPECT_EQ(late_errors.write_err, fiber::common::IoErr::TimedOut);
        EXPECT_EQ(late_errors.read_err, fiber::common::IoErr::TimedOut);
        EXPECT_EQ(conn.state(), fiber::quic::QuicConnectionState::Closed);
        group.join();
    });
}
