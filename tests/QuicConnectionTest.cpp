#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <future>
#include <new>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <unistd.h>
#include <vector>

#include <fiber/async/Sleep.h>
#include <fiber/async/Spawn.h>
#include <fiber/event/EventLoopGroup.h>
#include <fiber/quic/QuicConnection.h>
#include <fiber/quic/QuicPacketProcessor.h>
#include <fiber/quic/QuicProtocol.h>
#include "quic/QuicAckHandler.h"
#include "quic/QuicCrypto.h"
#include "quic/QuicLossRecovery.h"
#include "quic/QuicPacketCodec.h"
#include "quic/QuicTransportCodec.h"
#include "quic/QuicTransportParamsCodec.h"

#include "LoopTestSupport.h"
#include "QuicTestLoop.h"

namespace {

fiber::net::SocketAddress loopback(std::uint16_t port) { return {fiber::net::IpAddress::loopback_v4(), port}; }

fiber::net::SocketAddress v4_addr(std::array<std::uint8_t, 4> ip, std::uint16_t port) {
    return {fiber::net::IpAddress::v4(ip), port};
}

fiber::quic::QuicConnectionId cid_from(std::initializer_list<std::uint8_t> bytes) {
    auto cid = fiber::quic::QuicConnectionId::from_bytes(bytes.begin(), bytes.size());
    return cid.value_or(fiber::quic::QuicConnectionId{});
}

fiber::quic::QuicTransportParams valid_server_peer_params(const fiber::quic::QuicConnection::Options &options) {
    fiber::quic::QuicTransportParams params{};
    params.has_initial_source_connection_id = true;
    params.initial_source_connection_id = options.remote_connection_id;
    params.max_udp_payload_size = fiber::quic::kMinInitialDatagramSize;
    params.active_connection_id_limit = 2;
    return params;
}

fiber::mem::IoBuf slice_of(std::string_view value) {
    fiber::mem::IoBuf buf = fiber::mem::IoBuf::allocate(value.size());
    if (buf) {
        std::memcpy(buf.writable_data(), value.data(), value.size());
        buf.commit(value.size());
    }
    return buf;
}

fiber::mem::IoBuf trackable_slice_of(std::string_view value, std::size_t capacity) {
    fiber::mem::IoBuf buf = fiber::mem::IoBuf::allocate_trackable(capacity);
    if (buf && value.size() <= buf.writable()) {
        std::memcpy(buf.writable_data(), value.data(), value.size());
        buf.commit(value.size());
    }
    return buf;
}

fiber::mem::IoBuf iobuf_of(std::string_view value) {
    fiber::mem::IoBuf buf = fiber::mem::IoBuf::allocate(value.size());
    if (!buf) {
        return {};
    }
    if (!value.empty()) {
        std::memcpy(buf.writable_data(), value.data(), value.size());
        buf.commit(value.size());
    }
    return buf;
}

struct StreamCallbackState {
    std::uint32_t calls = 0;
    std::uint64_t last_stream_id = 0;
    std::uint64_t last_created_stream_id = 0;
    bool return_empty = false;
    fiber::quic::QuicStream::Lease lease{};
};

struct SendAbortedCallbackState {
    std::uint32_t calls = 0;
};

void on_send_aborted(void *ctx) noexcept {
    auto *state = static_cast<SendAbortedCallbackState *>(ctx);
    ++state->calls;
}

struct EarlyDataRejectState {
    bool called = false;
};

void on_early_data_rejected(void *owner) noexcept { static_cast<EarlyDataRejectState *>(owner)->called = true; }

struct IdleTimerSnapshot {
    bool send_timer_after_send = false;
    bool idle_armed_after_send = false;
    bool send_timer_after_receive = true;
    bool idle_armed_after_receive = false;
};

struct KeepaliveTimerSnapshot {
    std::size_t pending_ping_count = 0;
};

std::size_t count_pending_frame_type(const fiber::quic::QuicConnection &conn, fiber::quic::QuicFrameType type);

void destroy_test_stream(void * /*unused*/, fiber::quic::QuicStream &stream) noexcept { delete &stream; }

fiber::quic::QuicStream::Lease make_test_stream() noexcept {
    return fiber::quic::QuicStream::Lease::adopt(new (std::nothrow)
                                                         fiber::quic::QuicStream(nullptr, destroy_test_stream));
}

fiber::quic::QuicPeerStreamResult create_stream_record(void *owner, std::uint64_t stream_id,
                                                       fiber::quic::QuicConnection & /*conn*/) noexcept {
    auto *state = static_cast<StreamCallbackState *>(owner);
    ++state->calls;
    state->last_created_stream_id = stream_id;
    if (state->return_empty) {
        return fiber::quic::QuicPeerStreamResult::fail_no_mem();
    }
    state->last_stream_id = stream_id;
    return fiber::quic::QuicPeerStreamResult::accept(make_test_stream());
}

fiber::quic::QuicPeerStreamResult create_stream_retain(void *owner, std::uint64_t stream_id,
                                                       fiber::quic::QuicConnection & /*conn*/) noexcept {
    auto *state = static_cast<StreamCallbackState *>(owner);
    ++state->calls;
    state->last_created_stream_id = stream_id;
    auto *stream = new (std::nothrow) fiber::quic::QuicStream(nullptr, destroy_test_stream);
    if (stream == nullptr) {
        return fiber::quic::QuicPeerStreamResult::fail_no_mem();
    }
    state->last_stream_id = stream_id;
    auto lease = fiber::quic::QuicStream::Lease::adopt(stream);
    state->lease = lease->lease();
    return fiber::quic::QuicPeerStreamResult::accept(std::move(lease));
}

fiber::quic::QuicConnection::Options server_options_with_factory(StreamCallbackState &state) noexcept {
    fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
    options.role = fiber::quic::QuicConnectionRole::Server;
    options.owner = &state;
    options.ops.create_peer_stream = create_stream_record;
    return options;
}

struct WriteResult {
    bool ok = false;
    std::size_t value = 0;
    fiber::common::IoErr error = fiber::common::IoErr::None;
};

WriteResult to_write_result(fiber::common::IoResult<std::size_t> result) {
    if (result) {
        return {.ok = true, .value = *result};
    }
    return {.ok = false, .error = result.error()};
}

fiber::async::DetachedTask write_one(fiber::quic::QuicStream *stream, std::promise<WriteResult> *done) {
    auto result = co_await fiber::test::quic_stream_write(*stream, iobuf_of("!"));
    done->set_value(to_write_result(result));
    fiber::event::EventLoop::current().stop();
}

fiber::async::DetachedTask write_one_retained(fiber::quic::QuicStream::Lease stream, std::promise<WriteResult> *done) {
    auto result = co_await fiber::test::quic_stream_write(*stream, iobuf_of("!"));
    done->set_value(to_write_result(result));
    fiber::event::EventLoop::current().stop();
}

fiber::async::DetachedTask write_one_with_timeout(fiber::quic::QuicStream *stream, std::chrono::milliseconds timeout,
                                                  std::promise<WriteResult> *done) {
    auto result = co_await fiber::test::quic_stream_write(*stream, iobuf_of("!"), false, timeout);
    done->set_value(to_write_result(result));
    fiber::event::EventLoop::current().stop();
}

fiber::async::DetachedTask mark_closed_after_delay(fiber::quic::QuicConnection *conn, std::atomic<bool> *closed) {
    co_await fiber::async::sleep(std::chrono::milliseconds(20));
    conn->mark_closed();
    closed->store(true, std::memory_order_relaxed);
}

// Records what QuicConnection::Ops reports, and can react from inside a
// notification so the reentrancy folding is exercised rather than assumed.
struct OpsObserver {
    std::vector<fiber::quic::QuicConnectionState> states;
    int capacity_calls = 0;
    std::uint64_t last_bidi_slots = 0;
    // State callbacks may close; capacity callbacks schedule that work instead.
    int state_depth = 0;
    int max_state_depth = 0;
    int capacity_depth = 0;
    int max_capacity_depth = 0;
    bool shutdown_on_established = false;
    bool shutdown_on_capacity = false;
    fiber::event::EventLoop::DeferEntry shutdown_entry{};
    fiber::quic::QuicConnection *shutdown_connection = nullptr;

    static void shutdown_deferred(OpsObserver *self) noexcept { self->shutdown_connection->shutdown(); }
};

void observe_state_change(void *owner, fiber::quic::QuicConnection &conn) noexcept {
    auto *observer = static_cast<OpsObserver *>(owner);
    ++observer->state_depth;
    observer->max_state_depth = std::max(observer->state_depth, observer->max_state_depth);
    observer->states.push_back(conn.state());
    if (observer->shutdown_on_established && conn.state() == fiber::quic::QuicConnectionState::Established) {
        observer->shutdown_on_established = false;
        conn.shutdown();
    }
    --observer->state_depth;
}

void observe_capacity_change(void *owner, fiber::quic::QuicConnection &conn) noexcept {
    auto *observer = static_cast<OpsObserver *>(owner);
    ++observer->capacity_depth;
    observer->max_capacity_depth = std::max(observer->capacity_depth, observer->max_capacity_depth);
    ++observer->capacity_calls;
    observer->last_bidi_slots = conn.available_local_stream_slots(fiber::quic::QuicStreamType::Bidirectional);
    if (observer->shutdown_on_capacity) {
        observer->shutdown_on_capacity = false;
        observer->shutdown_connection = &conn;
        conn.loop().post_local<OpsObserver, &OpsObserver::shutdown_entry, &OpsObserver::shutdown_deferred>(*observer);
    }
    --observer->capacity_depth;
}

// Peer-stream factory that ignores the owner, so a connection can point its
// owner at an OpsObserver and still accept peer streams.
fiber::quic::QuicPeerStreamResult create_stream_plain(void * /*unused*/, std::uint64_t /*unused*/,
                                                      fiber::quic::QuicConnection & /*unused*/) noexcept {
    return fiber::quic::QuicPeerStreamResult::accept(make_test_stream());
}

fiber::quic::QuicConnection::Options observed_options(OpsObserver &observer) {
    fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
    options.role = fiber::quic::QuicConnectionRole::Client;
    options.owner = &observer;
    options.ops.on_state_change = &observe_state_change;
    options.ops.on_capacity_change = &observe_capacity_change;
    return options;
}

fiber::async::DetachedTask wait_established_into(fiber::quic::QuicConnection *conn, std::chrono::milliseconds timeout,
                                                 std::promise<fiber::common::IoErr> *done) {
    auto result = co_await conn->wait_established(timeout);
    done->set_value(result ? fiber::common::IoErr::None : result.error());
    fiber::event::EventLoop::current().stop();
}

fiber::async::DetachedTask wait_established_through_idle_timeout(fiber::quic::QuicConnection *conn,
                                                                 std::chrono::milliseconds timeout,
                                                                 std::promise<fiber::common::IoErr> *done) {
    conn->arm_idle_timer();
    auto result = co_await conn->wait_established(timeout);
    done->set_value(result ? fiber::common::IoErr::None : result.error());
    fiber::event::EventLoop::current().stop();
}

fiber::async::DetachedTask grant_max_stream_data_after_delay(fiber::quic::QuicConnection *conn, std::uint64_t stream_id,
                                                             std::uint64_t limit, std::atomic<bool> *started) {
    co_await fiber::async::sleep(std::chrono::milliseconds(20));
    started->store(true, std::memory_order_relaxed);
    fiber::quic::QuicMaxStreamDataFrame frame{};
    frame.id = stream_id;
    frame.limit = limit;
    (void) conn->recv_max_stream_data_frame(frame);
}

fiber::async::DetachedTask grant_max_data_after_delay(fiber::quic::QuicConnection *conn, std::uint64_t limit,
                                                      std::atomic<bool> *started) {
    co_await fiber::async::sleep(std::chrono::milliseconds(20));
    started->store(true, std::memory_order_relaxed);
    fiber::quic::QuicMaxDataFrame frame{};
    frame.max_data = limit;
    (void) conn->recv_max_data_frame(frame);
}

fiber::async::DetachedTask record_idle_timer_lifecycle(fiber::quic::QuicConnection *conn,
                                                       std::promise<IdleTimerSnapshot> *done) {
    fiber::event::EventLoop &loop = fiber::event::EventLoop::current();
    conn->on_ack_eliciting_packet_sent();
    IdleTimerSnapshot snapshot{};
    snapshot.send_timer_after_send = conn->idle_send_timer_set();
    snapshot.idle_armed_after_send = conn->idle_timer_armed();
    conn->on_packet_processed();
    snapshot.send_timer_after_receive = conn->idle_send_timer_set();
    snapshot.idle_armed_after_receive = conn->idle_timer_armed();
    conn->cancel_idle_timer();
    conn->cancel_keepalive_timer();
    done->set_value(snapshot);
    loop.stop();
    co_return;
}

fiber::async::DetachedTask run_idle_timeout(fiber::quic::QuicConnection *conn, std::chrono::milliseconds delay,
                                            std::promise<fiber::quic::QuicConnectionState> *done) {
    conn->arm_idle_timer();
    co_await fiber::async::sleep(delay);
    done->set_value(conn->state());
    fiber::event::EventLoop::current().stop();
}

fiber::async::DetachedTask run_keepalive_timer(fiber::quic::QuicConnection *conn, std::chrono::milliseconds delay,
                                               std::promise<KeepaliveTimerSnapshot> *done) {
    conn->arm_keepalive_timer();
    co_await fiber::async::sleep(delay);
    KeepaliveTimerSnapshot snapshot{};
    snapshot.pending_ping_count = count_pending_frame_type(*conn, fiber::quic::QuicFrameType::Ping);
    done->set_value(snapshot);
    fiber::event::EventLoop::current().stop();
}

void grant_max_stream_data(fiber::quic::QuicConnection &conn, std::uint64_t stream_id, std::uint64_t limit) {
    fiber::quic::QuicMaxStreamDataFrame frame{};
    frame.id = stream_id;
    frame.limit = limit;
    ASSERT_TRUE(conn.recv_max_stream_data_frame(frame).has_value());
}

void grant_max_data(fiber::quic::QuicConnection &conn, std::uint64_t limit) {
    fiber::quic::QuicMaxDataFrame frame{};
    frame.max_data = limit;
    ASSERT_TRUE(conn.recv_max_data_frame(frame).has_value());
}

std::size_t count_pending_frame_type(const fiber::quic::QuicConnection &conn, fiber::quic::QuicFrameType type) {
    const auto &space = conn.application_space();
    std::size_t count = 0;
    for (const fiber::quic::QuicOutputFrame *frame = space.pending_frames.front(); frame != nullptr;
         frame = space.pending_frames.next_of(*frame)) {
        if (frame->type == type) {
            ++count;
        }
    }
    return count;
}

std::size_t count_path_pending_frame_type(const fiber::quic::QuicPath &path, fiber::quic::QuicFrameType type) {
    std::size_t count = 0;
    for (const fiber::quic::QuicOutputFrame *frame = path.pending_frames.front(); frame != nullptr;
         frame = path.pending_frames.next_of(*frame)) {
        if (frame->type == type) {
            ++count;
        }
    }
    return count;
}

std::size_t count_pending_data_blocked(const fiber::quic::QuicConnection &conn, std::uint64_t limit) {
    const auto &space = conn.application_space();
    std::size_t count = 0;
    for (const fiber::quic::QuicOutputFrame *frame = space.pending_frames.front(); frame != nullptr;
         frame = space.pending_frames.next_of(*frame)) {
        if (frame->type == fiber::quic::QuicFrameType::DataBlocked && frame->u.data_blocked.limit == limit) {
            ++count;
        }
    }
    return count;
}

std::size_t count_pending_stream_data_blocked(const fiber::quic::QuicConnection &conn, std::uint64_t stream_id,
                                              std::uint64_t limit) {
    const auto &space = conn.application_space();
    std::size_t count = 0;
    for (const fiber::quic::QuicOutputFrame *frame = space.pending_frames.front(); frame != nullptr;
         frame = space.pending_frames.next_of(*frame)) {
        if (frame->type == fiber::quic::QuicFrameType::StreamDataBlocked &&
            frame->u.stream_data_blocked.id == stream_id && frame->u.stream_data_blocked.limit == limit) {
            ++count;
        }
    }
    return count;
}

std::size_t count_pending_max_streams(const fiber::quic::QuicConnection &conn, fiber::quic::QuicFrameType type,
                                      std::uint64_t limit) {
    const auto &space = conn.application_space();
    std::size_t count = 0;
    for (const fiber::quic::QuicOutputFrame *frame = space.pending_frames.front(); frame != nullptr;
         frame = space.pending_frames.next_of(*frame)) {
        if (frame->type == type && frame->u.max_streams.limit == limit) {
            ++count;
        }
    }
    return count;
}

std::size_t count_pending_streams_blocked(const fiber::quic::QuicConnection &conn, fiber::quic::QuicFrameType type,
                                          std::uint64_t limit) {
    const auto &space = conn.application_space();
    std::size_t count = 0;
    for (const fiber::quic::QuicOutputFrame *frame = space.pending_frames.front(); frame != nullptr;
         frame = space.pending_frames.next_of(*frame)) {
        if (frame->type == type && frame->u.streams_blocked.limit == limit) {
            ++count;
        }
    }
    return count;
}

} // namespace


namespace {

std::string vec_hex(const std::array<std::uint8_t, fiber::quic::kQuicIvLength> &iv) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(iv.size() * 2);
    for (const std::uint8_t byte: iv) {
        out.push_back(kHex[byte >> 4U]);
        out.push_back(kHex[byte & 0x0fU]);
    }
    return out;
}

} // namespace

TEST(QuicConnectionTest, BuildsConnectionIdFromBytes) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        const std::array<std::uint8_t, 4> bytes{0x01, 0x02, 0x03, 0x04};

        auto conn_id = fiber::quic::QuicConnectionId::from_bytes(bytes.data(), bytes.size());

        ASSERT_TRUE(conn_id.has_value());
        EXPECT_EQ(conn_id->size(), bytes.size());
        EXPECT_EQ(conn_id->data()[0], 0x01);
        EXPECT_EQ(conn_id->data()[3], 0x04);
    });
}

TEST(QuicConnectionTest, AllocatesClientInitiatedStreamIds) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Client;
        options.max_local_bidirectional_streams = 2;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        auto first = conn.next_local_stream_id(fiber::quic::QuicStreamType::Bidirectional);
        auto second = conn.next_local_stream_id(fiber::quic::QuicStreamType::Bidirectional);
        auto third = conn.next_local_stream_id(fiber::quic::QuicStreamType::Bidirectional);

        ASSERT_TRUE(first.has_value());
        ASSERT_TRUE(second.has_value());
        EXPECT_EQ(*first, 0U);
        EXPECT_EQ(*second, 4U);
        EXPECT_FALSE(third.has_value());
    });
}

TEST(QuicConnectionTest, AllocatesServerInitiatedUnidirectionalStreamIds) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        auto stream_id = conn.next_local_stream_id(fiber::quic::QuicStreamType::Unidirectional);

        ASSERT_TRUE(stream_id.has_value());
        EXPECT_EQ(*stream_id, 3U);
        EXPECT_TRUE(fiber::quic::QuicConnection::is_unidirectional_stream(*stream_id));
        EXPECT_TRUE(conn.is_local_stream(*stream_id));
    });
}

TEST(QuicConnectionTest, TryAttachLocalStreamAssignsClientBidirectionalStream) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Client;
        options.max_local_bidirectional_streams = 2;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        ASSERT_TRUE(conn.mark_established());

        auto stream = make_test_stream();
        ASSERT_TRUE(stream);

        auto attached = conn.try_attach_local_stream(std::move(stream), fiber::quic::QuicStreamType::Bidirectional);

        ASSERT_TRUE(attached.has_value()) << static_cast<int>(attached.error());
        // NOLINTNEXTLINE(bugprone-use-after-move) moved-from inspection is the test subject
        EXPECT_FALSE(stream);
        EXPECT_EQ((*attached)->stream_id(), 0U);
        EXPECT_TRUE((*attached)->stream_id_assigned());
        EXPECT_EQ(conn.find_stream(0), *attached);
        EXPECT_EQ(conn.active_stream_count(), 1U);
    });
}

TEST(QuicConnectionTest, TryAttachLocalStreamReturnsBusyBeforeEstablished) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Client;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto stream = make_test_stream();
        ASSERT_TRUE(stream);

        auto attached = conn.try_attach_local_stream(std::move(stream), fiber::quic::QuicStreamType::Bidirectional);

        ASSERT_FALSE(attached.has_value());
        EXPECT_EQ(attached.error(), fiber::common::IoErr::Busy);
        // NOLINTBEGIN(bugprone-use-after-move) moved-from inspection is the test subject
        ASSERT_TRUE(stream);
        EXPECT_FALSE(stream->stream_id_assigned());
        // NOLINTEND(bugprone-use-after-move)
        EXPECT_EQ(conn.active_stream_count(), 0U);
    });
}

TEST(QuicConnectionTest, EarlyDataRejectionDropsReplaySafeStreamsWithoutReplay) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        EarlyDataRejectState state{};
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Client;
        options.owner = &state;
        options.ops.on_early_data_rejected = on_early_data_rejected;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicTransportSettings remembered{};
        remembered.initial_max_data = 4096;
        remembered.initial_max_stream_data_bidi_remote = 1024;
        remembered.initial_max_streams_bidi = 1;
        ASSERT_TRUE(conn.remember_peer_transport(remembered));
        ASSERT_NE(conn.handshake_state(), nullptr);
        conn.handshake_state()->crypto.early_is_write = true;
        conn.handshake_state()->crypto.early_key.packet.ready = true;
        conn.handshake_state()->crypto.early_key.header.ready = true;
        ASSERT_TRUE(conn.start_handshake());

        auto stream = make_test_stream();
        auto attached = conn.try_attach_local_stream(std::move(stream), fiber::quic::QuicStreamType::Bidirectional,
                                                     fiber::quic::QuicStreamEarlyDataMode::ReplaySafe);
        ASSERT_TRUE(attached.has_value()) << static_cast<int>(attached.error());
        ASSERT_TRUE((*attached)->try_write(slice_of("early"), true));
        ASSERT_EQ(conn.active_stream_count(), 1U);
        ASSERT_FALSE(conn.application_space().pending_frames.empty());

        conn.on_early_data_rejected();

        EXPECT_TRUE(state.called);
        EXPECT_EQ(conn.active_stream_count(), 0U);
        EXPECT_EQ(conn.find_stream(0), nullptr);
        EXPECT_TRUE(conn.application_space().pending_frames.empty());
        auto next = conn.next_local_stream_id(fiber::quic::QuicStreamType::Bidirectional);
        ASSERT_TRUE(next.has_value());
        EXPECT_EQ(*next, 0U);
    });
}

TEST(QuicConnectionTest, EarlyDataRejectionWakesParkedWaitersAndUnlinksConnectionWindow) {
    ::fiber::test::run_in_quic_loop_task([&](fiber::event::EventLoop &loop) -> fiber::async::Task<void> {
        EarlyDataRejectState state{};
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Client;
        options.owner = &state;
        options.ops.on_early_data_rejected = on_early_data_rejected;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicTransportSettings remembered{};
        remembered.initial_max_data = 4;
        remembered.initial_max_stream_data_bidi_remote = 1024;
        remembered.initial_max_streams_bidi = 1;
        EXPECT_TRUE(conn.remember_peer_transport(remembered));
        EXPECT_NE(conn.handshake_state(), nullptr);
        if (conn.handshake_state() != nullptr) {
            conn.handshake_state()->crypto.early_is_write = true;
            conn.handshake_state()->crypto.early_key.packet.ready = true;
            conn.handshake_state()->crypto.early_key.header.ready = true;
        }
        EXPECT_TRUE(conn.start_handshake());

        auto attached = conn.try_attach_local_stream(make_test_stream(), fiber::quic::QuicStreamType::Bidirectional,
                                                     fiber::quic::QuicStreamEarlyDataMode::ReplaySafe);
        EXPECT_TRUE(attached.has_value());
        if (!attached.has_value()) {
            co_return;
        }
        auto lease = (*attached)->lease();
        SendAbortedCallbackState abort_state{};
        EXPECT_EQ(lease->set_send_aborted_callback(&on_send_aborted, &abort_state), fiber::common::IoErr::None);

        // Exhaust the connection-wide peer_data window so the next write parks on peer_data_wait_anchor_.
        auto first_write = lease->try_write(slice_of("abcd"), false);
        EXPECT_TRUE(first_write.has_value());
        if (first_write.has_value()) {
            EXPECT_EQ(*first_write, 4U);
        }

        bool writer_done = false;
        fiber::common::IoErr writer_err = fiber::common::IoErr::None;
        fiber::async::spawn(loop, [lease = lease->lease(), &writer_done, &writer_err]() -> fiber::async::DetachedTask {
            auto result =
                    co_await fiber::test::quic_stream_write(*lease, slice_of("efgh"), false, std::chrono::seconds(5));
            writer_err = result ? fiber::common::IoErr::None : result.error();
            writer_done = true;
        });

        bool reader_done = false;
        fiber::common::IoErr reader_err = fiber::common::IoErr::None;
        fiber::async::spawn(loop, [lease = lease->lease(), &reader_done, &reader_err]() -> fiber::async::DetachedTask {
            fiber::mem::IoBufChain out;
            auto result = co_await fiber::test::quic_stream_read(*lease, 64, out, std::chrono::seconds(5));
            reader_err = result ? fiber::common::IoErr::None : result.error();
            reader_done = true;
        });

        co_await fiber::async::sleep(std::chrono::milliseconds(1));
        EXPECT_FALSE(writer_done);
        EXPECT_FALSE(reader_done);

        conn.on_early_data_rejected();

        EXPECT_TRUE(state.called);
        EXPECT_EQ(abort_state.calls, 1U);
        EXPECT_EQ(conn.active_stream_count(), 0U);
        EXPECT_EQ(conn.find_stream(0), nullptr);

        co_await fiber::async::sleep(std::chrono::milliseconds(1));
        EXPECT_TRUE(writer_done);
        EXPECT_EQ(writer_err, fiber::common::IoErr::Canceled);
        EXPECT_TRUE(reader_done);
        EXPECT_EQ(reader_err, fiber::common::IoErr::Canceled);
        co_return;
    });
}

TEST(QuicConnectionTest, TryAttachLocalStreamQueuesStreamsBlockedAtLimit) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Client;
        options.max_local_bidirectional_streams = 0;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        ASSERT_TRUE(conn.mark_established());
        auto stream = make_test_stream();
        ASSERT_TRUE(stream);

        auto attached = conn.try_attach_local_stream(std::move(stream), fiber::quic::QuicStreamType::Bidirectional);

        ASSERT_FALSE(attached.has_value());
        EXPECT_EQ(attached.error(), fiber::common::IoErr::Busy);
        // NOLINTBEGIN(bugprone-use-after-move) moved-from inspection is the test subject
        ASSERT_TRUE(stream);
        EXPECT_FALSE(stream->stream_id_assigned());
        // NOLINTEND(bugprone-use-after-move)
        EXPECT_EQ(conn.active_stream_count(), 0U);
        EXPECT_EQ(count_pending_streams_blocked(conn, fiber::quic::QuicFrameType::StreamsBlockedBidi, 0), 1U);
    });
}

TEST(QuicConnectionTest, InitializesThreePacketNumberSpaces) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), fiber::test::quic_options());

        auto initial_res = conn.ensure_packet_number_space(fiber::quic::QuicEncryptionLevel::Initial);
        auto handshake_res = conn.ensure_packet_number_space(fiber::quic::QuicEncryptionLevel::Handshake);
        ASSERT_TRUE(initial_res.has_value());
        ASSERT_TRUE(handshake_res.has_value());
        auto &initial = **initial_res;
        auto &handshake = **handshake_res;
        auto &application = conn.application_space();

        EXPECT_EQ(initial.level, fiber::quic::QuicEncryptionLevel::Initial);
        EXPECT_EQ(handshake.level, fiber::quic::QuicEncryptionLevel::Handshake);
        EXPECT_EQ(application.level, fiber::quic::QuicEncryptionLevel::Application);
        EXPECT_EQ(initial.next_packet_number, 0U);
        EXPECT_EQ(handshake.next_packet_number, 0U);
        EXPECT_EQ(application.next_packet_number, 0U);
        EXPECT_EQ(initial.largest_received_packet_number, fiber::quic::kUnsetPacketNumber);
        EXPECT_EQ(handshake.largest_acked_packet_number, fiber::quic::kUnsetPacketNumber);
        EXPECT_EQ(application.pending_ack, fiber::quic::kUnsetPacketNumber);
    });
}

TEST(QuicConnectionTest, MapsEarlyDataToApplicationPacketNumberSpace) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), fiber::test::quic_options());

        auto *early = conn.find_packet_number_space(fiber::quic::QuicEncryptionLevel::EarlyData);
        auto &application = conn.application_space();

        EXPECT_EQ(early, &application);
        EXPECT_EQ(fiber::quic::QuicConnection::packet_number_space_index(fiber::quic::QuicEncryptionLevel::Initial),
                  0U);
        EXPECT_EQ(fiber::quic::QuicConnection::packet_number_space_index(fiber::quic::QuicEncryptionLevel::Handshake),
                  1U);
        EXPECT_EQ(fiber::quic::QuicConnection::packet_number_space_index(fiber::quic::QuicEncryptionLevel::EarlyData),
                  2U);
        EXPECT_EQ(fiber::quic::QuicConnection::packet_number_space_index(fiber::quic::QuicEncryptionLevel::Application),
                  2U);
    });
}

TEST(QuicConnectionTest, AdvancesPacketNumbersIndependentlyPerSpace) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), fiber::test::quic_options());

        auto initial_res = conn.ensure_packet_number_space(fiber::quic::QuicEncryptionLevel::Initial);
        auto handshake_res = conn.ensure_packet_number_space(fiber::quic::QuicEncryptionLevel::Handshake);
        ASSERT_TRUE(initial_res.has_value());
        ASSERT_TRUE(handshake_res.has_value());
        auto &initial = **initial_res;
        auto &handshake = **handshake_res;

        EXPECT_EQ(fiber::quic::quic_use_next_packet_number(initial), 0U);
        EXPECT_EQ(fiber::quic::quic_use_next_packet_number(initial), 1U);
        EXPECT_EQ(fiber::quic::quic_use_next_packet_number(handshake), 0U);
        EXPECT_EQ(initial.next_packet_number, 2U);
        EXPECT_EQ(handshake.next_packet_number, 1U);
    });
}

TEST(QuicConnectionTest, QueuesFramesIntrusively) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), fiber::test::quic_options());
        auto space_res = conn.ensure_packet_number_space(fiber::quic::QuicEncryptionLevel::Initial);
        ASSERT_TRUE(space_res.has_value());
        auto &space = **space_res;
        fiber::quic::QuicOutputFrame *first = space.alloc_frame();
        fiber::quic::QuicOutputFrame *second = space.alloc_frame();
        ASSERT_NE(first, nullptr);
        ASSERT_NE(second, nullptr);

        space.pending_frames.push_back(*first);
        space.pending_frames.push_back(*second);

        EXPECT_FALSE(space.pending_frames.empty());
        EXPECT_EQ(space.pending_frames.front(), first);
        EXPECT_EQ(space.pending_frames.back(), second);

        space.pending_frames.erase(*first);
        space.release_frame(*first);

        EXPECT_EQ(space.pending_frames.front(), second);
        EXPECT_EQ(space.pending_frames.back(), second);
    });
}

TEST(QuicConnectionTest, StreamWriteSubmitsConnectionSendWork) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());
        fiber::quic::QuicMaxStreamDataFrame limit{};
        limit.id = 0;
        limit.limit = 1024;
        ASSERT_TRUE(conn.recv_max_stream_data_frame(limit).has_value());
        grant_max_data(conn, 1024);

        auto written = (*stream)->try_write(iobuf_of("abc"));

        ASSERT_TRUE(written.has_value());
        EXPECT_EQ(*written, 3U);
        auto &space = conn.application_space();
        ASSERT_FALSE(space.pending_frames.empty());
        ASSERT_NE(space.pending_frames.front(), nullptr);
        EXPECT_EQ(space.pending_frames.front()->type, fiber::quic::QuicFrameType::Stream);
        EXPECT_EQ(space.pending_frames.front()->u.stream.stream_id, 0U);
    });
}

TEST(QuicConnectionTest, RecvFlowDefaultsInitializeLocalTransportAndLimit) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), fiber::test::quic_options());

        EXPECT_EQ(conn.recv_data_limit(), fiber::quic::kQuicDefaultConnRecvLimit);
        EXPECT_EQ(conn.local_transport().initial_max_data, fiber::quic::kQuicDefaultConnRecvLimit);
        EXPECT_EQ(conn.local_transport().initial_max_stream_data_bidi_local, fiber::quic::kQuicDefaultStreamBufferSize);
        EXPECT_EQ(conn.local_transport().initial_max_stream_data_bidi_remote,
                  fiber::quic::kQuicDefaultStreamBufferSize);
        EXPECT_EQ(conn.local_transport().initial_max_stream_data_uni, fiber::quic::kQuicDefaultStreamBufferSize);
        EXPECT_EQ(conn.local_transport().initial_max_streams_bidi, fiber::quic::kQuicDefaultMaxBidirectionalStreams);
        EXPECT_EQ(conn.local_transport().initial_max_streams_uni, fiber::quic::kQuicDefaultMaxUnidirectionalStreams);
    });
}

TEST(QuicConnectionTest, CreatesInitialActivePathFromOptions) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.local_addr = loopback(4433);
        options.remote_addr = loopback(5555);
        options.remote_connection_id = cid_from({0x01, 0x02, 0x03, 0x04});

        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        auto *path = conn.active_path();
        ASSERT_NE(path, nullptr);
        EXPECT_EQ(conn.path_count(), 1U);
        EXPECT_EQ(path->tag, fiber::quic::QuicPathTag::Active);
        EXPECT_EQ(path->remote.port(), 5555);
        EXPECT_EQ(path->local.port(), 4433);
        EXPECT_EQ(path->remote_connection_id.size(), options.remote_connection_id.size());
        EXPECT_EQ(conn.remote_addr().port(), 5555);
    });
}

TEST(QuicConnectionTest, TracksPathReceiveSendAndAntiAmplificationLimit) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), fiber::test::quic_options());
        auto *path = conn.active_path();
        ASSERT_NE(path, nullptr);

        EXPECT_EQ(fiber::quic::QuicConnection::path_send_limit(*path, 1200), 0U);

        conn.record_path_received(*path, 400);
        EXPECT_EQ(fiber::quic::QuicConnection::path_send_limit(*path, 2000), 1200U);

        conn.record_path_sent(*path, 500);
        EXPECT_EQ(fiber::quic::QuicConnection::path_send_limit(*path, 2000), 700U);

        path->validated = true;
        EXPECT_EQ(fiber::quic::QuicConnection::path_send_limit(*path, 2000), 2000U);
    });
}

TEST(QuicConnectionTest, PeerTransportStartsMtuDiscoveryOnValidatedPath) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        options.remote_connection_id = cid_from({0x11, 0x22});
        options.initial_path_validated = true;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto *path = conn.active_path();
        ASSERT_NE(path, nullptr);

        fiber::quic::QuicTransportParams params{};
        params.has_initial_source_connection_id = true;
        params.initial_source_connection_id = options.remote_connection_id;
        params.max_udp_payload_size = 2400;
        params.active_connection_id_limit = 2;

        auto applied = conn.apply_peer_transport_params(params);

        ASSERT_TRUE(applied.has_value()) << static_cast<int>(applied.error());
        EXPECT_EQ(path->state, fiber::quic::QuicPathState::WaitingMtuProbe);
        EXPECT_EQ(path->mtud, 2400U);
        EXPECT_EQ(path->max_mtu, 2400U);
        // MTUD deadlines are absolute: with the loop running they arm at the
        // loop's now + kQuicPathMtuDelay instead of the off-loop zero base.
        const fiber::quic::QuicTime armed_at = fiber::quic::quic_time_ms(fiber::event::EventLoop::current().now());
        EXPECT_EQ(path->expires, armed_at + fiber::quic::QuicTime{100});
    });
}

TEST(QuicConnectionTest, HandshakeConfirmationStartsMtuDiscoveryForValidatedPath) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        options.remote_connection_id = cid_from({0x11, 0x22});
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto *path = conn.active_path();
        ASSERT_NE(path, nullptr);
        ASSERT_FALSE(path->validated);

        fiber::quic::QuicTransportParams params{};
        params.has_initial_source_connection_id = true;
        params.initial_source_connection_id = options.remote_connection_id;
        params.max_udp_payload_size = 2400;
        params.active_connection_id_limit = 2;
        ASSERT_TRUE(conn.apply_peer_transport_params(params).has_value());
        ASSERT_EQ(path->state, fiber::quic::QuicPathState::Idle);

        // Receiving a Handshake packet validates the path before the TLS handshake
        // confirmation is applied to the endpoint.
        path->validated = true;
        fiber::quic::QuicPacketProcessResult result{};
        result.path = path;
        result.handshake_confirmed = true;
        auto applied = fiber::quic::quic_apply_receive_result(conn, result, fiber::quic::QuicTime{50});

        ASSERT_TRUE(applied.has_value()) << static_cast<int>(applied.error());
        EXPECT_EQ(applied->handshake_validated_path, path);
        EXPECT_TRUE(path->validated);
        EXPECT_EQ(path->state, fiber::quic::QuicPathState::WaitingMtuProbe);
        EXPECT_EQ(path->mtud, 2400U);
        EXPECT_EQ(path->max_mtu, 2400U);
        EXPECT_EQ(path->expires, fiber::quic::QuicTime{150});
    });
}

TEST(QuicConnectionTest, HandshakeConfirmationDoesNotRestartMtuDiscovery) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        options.remote_connection_id = cid_from({0x11, 0x22});
        options.initial_path_validated = true;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto *path = conn.active_path();
        ASSERT_NE(path, nullptr);

        fiber::quic::QuicTransportParams params{};
        params.has_initial_source_connection_id = true;
        params.initial_source_connection_id = options.remote_connection_id;
        params.max_udp_payload_size = 2400;
        params.active_connection_id_limit = 2;
        ASSERT_TRUE(conn.apply_peer_transport_params(params).has_value());
        ASSERT_EQ(path->state, fiber::quic::QuicPathState::WaitingMtuProbe);
        ASSERT_EQ(path->mtud, 2400U);
        // Absolute MTUD deadline: loop now + delay (off-loop tests used base 0).
        const fiber::quic::QuicTime armed_at = fiber::quic::quic_time_ms(fiber::event::EventLoop::current().now());
        ASSERT_EQ(path->expires, armed_at + fiber::quic::QuicTime{100});

        fiber::quic::QuicPacketProcessResult result{};
        result.path = path;
        result.handshake_confirmed = true;
        auto applied = fiber::quic::quic_apply_receive_result(conn, result, fiber::quic::QuicTime{50});

        ASSERT_TRUE(applied.has_value()) << static_cast<int>(applied.error());
        EXPECT_EQ(applied->handshake_validated_path, path);
        EXPECT_EQ(path->state, fiber::quic::QuicPathState::WaitingMtuProbe);
        EXPECT_EQ(path->mtud, 2400U);
        // Not restarted: the deadline from the first arming survives the receive
        // result's explicit (older) timestamp.
        EXPECT_EQ(path->expires, armed_at + fiber::quic::QuicTime{100});
    });
}

TEST(QuicConnectionTest, MtuDelayQueuesPingProbe) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        options.remote_connection_id = cid_from({0x11, 0x22});
        options.initial_path_validated = true;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto *path = conn.active_path();
        ASSERT_NE(path, nullptr);

        path->state = fiber::quic::QuicPathState::WaitingMtuProbe;
        path->mtud = 2400;

        auto expired = conn.paths().expire_mtu_delay(*path, fiber::quic::QuicTime{100});

        ASSERT_TRUE(expired.has_value()) << static_cast<int>(expired.error());
        EXPECT_TRUE(*expired);
        EXPECT_EQ(path->state, fiber::quic::QuicPathState::MtuDiscovery);
        ASSERT_FALSE(path->pending_frames.empty());
        const auto *probe = path->pending_frames.front();
        ASSERT_NE(probe, nullptr);
        EXPECT_EQ(probe->type, fiber::quic::QuicFrameType::Ping);
        EXPECT_TRUE(probe->mtu_probe);
        EXPECT_TRUE(probe->ignore_loss);
        EXPECT_TRUE(probe->ignore_congestion);
        EXPECT_EQ(probe->min_packet_len, 2400U);
        EXPECT_EQ(probe->path, path);
    });
}

TEST(QuicConnectionTest, MtuAckRaisesPathMtuAndContinuesDiscovery) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        options.remote_connection_id = cid_from({0x11, 0x22});
        options.initial_path_validated = true;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto *path = conn.active_path();
        ASSERT_NE(path, nullptr);

        fiber::quic::QuicTransportParams params{};
        params.has_initial_source_connection_id = true;
        params.initial_source_connection_id = options.remote_connection_id;
        params.max_udp_payload_size = 3000;
        params.active_connection_id_limit = 2;
        ASSERT_TRUE(conn.apply_peer_transport_params(params).has_value());

        path->state = fiber::quic::QuicPathState::MtuDiscovery;
        path->mtu = fiber::quic::kMinInitialDatagramSize;
        path->mtud = 2400;
        path->max_mtu = 0;
        path->mtu_packet_numbers[0] = 42;

        auto handled = conn.paths().handle_mtu_ack(40, 50, fiber::quic::QuicTime{200});

        ASSERT_TRUE(handled.has_value()) << static_cast<int>(handled.error());
        EXPECT_TRUE(*handled);
        EXPECT_EQ(path->mtu, 2400U);
        EXPECT_EQ(conn.congestion().mtu, 2400U);
        EXPECT_EQ(path->state, fiber::quic::QuicPathState::WaitingMtuProbe);
        EXPECT_EQ(path->mtud, 3000U);
        EXPECT_EQ(path->max_mtu, 3000U);
    });
}

TEST(QuicConnectionTest, MtuProbeFailureSetsUpperBoundAndBisects) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        options.remote_connection_id = cid_from({0x11, 0x22});
        options.initial_path_validated = true;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto *path = conn.active_path();
        ASSERT_NE(path, nullptr);

        fiber::quic::QuicTransportParams params{};
        params.has_initial_source_connection_id = true;
        params.initial_source_connection_id = options.remote_connection_id;
        params.max_udp_payload_size = 3000;
        params.active_connection_id_limit = 2;
        ASSERT_TRUE(conn.apply_peer_transport_params(params).has_value());

        path->state = fiber::quic::QuicPathState::MtuDiscovery;
        path->mtu = fiber::quic::kMinInitialDatagramSize;
        path->mtud = 2400;
        path->max_mtu = 0;

        auto handled = conn.paths().handle_mtu_probe_send_failed(*path, fiber::quic::QuicTime{200});

        ASSERT_TRUE(handled.has_value()) << static_cast<int>(handled.error());
        EXPECT_TRUE(*handled);
        EXPECT_EQ(path->max_mtu, 2400U);
        EXPECT_EQ(path->mtud, 1800U);
        EXPECT_EQ(path->state, fiber::quic::QuicPathState::WaitingMtuProbe);
    });
}

TEST(QuicConnectionTest, AckHandlerPromotesMtuProbePacket) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        options.remote_connection_id = cid_from({0x11, 0x22});
        options.initial_path_validated = true;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto *path = conn.active_path();
        ASSERT_NE(path, nullptr);

        fiber::quic::QuicTransportParams params{};
        params.has_initial_source_connection_id = true;
        params.initial_source_connection_id = options.remote_connection_id;
        params.max_udp_payload_size = 2400;
        params.active_connection_id_limit = 2;
        ASSERT_TRUE(conn.apply_peer_transport_params(params).has_value());

        auto &space = conn.application_space();
        fiber::quic::QuicSentPacket probe{};
        probe.packet_number = 7;
        probe.send_time = fiber::quic::QuicTime{100};
        probe.set_ack_eliciting(true);
        probe.set_mtu_probe(true);
        probe.path_seqnum = path->seqnum;
        ASSERT_TRUE(space.sent_packets.push_back(probe));
        space.next_packet_number = 8;

        path->state = fiber::quic::QuicPathState::MtuDiscovery;
        path->mtu = fiber::quic::kMinInitialDatagramSize;
        path->mtud = 2400;
        path->max_mtu = 2400;
        path->mtu_packet_numbers[0] = 7;

        fiber::quic::QuicInputFrame ack{};
        ack.type = fiber::quic::QuicFrameType::Ack;
        ack.level = fiber::quic::QuicEncryptionLevel::Application;
        ack.u.ack.largest = 7;
        ack.u.ack.first_range = 0;

        auto handled = fiber::quic::quic_handle_ack_frame(conn, fiber::quic::QuicEncryptionLevel::Application, ack,
                                                          fiber::quic::QuicTime{150});

        ASSERT_TRUE(handled.has_value()) << static_cast<int>(handled.error());
        EXPECT_TRUE(handled->acked_frames);
        EXPECT_EQ(path->mtu, 2400U);
        EXPECT_EQ(path->state, fiber::quic::QuicPathState::Idle);
    });
}

TEST(QuicConnectionTest, ReplacesProbePathWhenCreatingAnotherProbe) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), fiber::test::quic_options());
        const auto cid = cid_from({0x11, 0x22});

        auto *first = conn.create_path(loopback(6001), loopback(4433), cid, fiber::quic::QuicPathTag::Probe);
        ASSERT_NE(first, nullptr);
        EXPECT_EQ(conn.path_count(), 2U);

        if (auto *probe = conn.find_path(fiber::quic::QuicPathTag::Probe)) {
            conn.free_path(*probe);
        }
        auto *second = conn.create_path(loopback(6002), loopback(4433), cid, fiber::quic::QuicPathTag::Probe);

        ASSERT_NE(second, nullptr);
        EXPECT_EQ(conn.path_count(), 2U);
        EXPECT_EQ(second->remote.port(), 6002);
        EXPECT_EQ(conn.find_path(loopback(6001), loopback(4433)), nullptr);
    });
}

TEST(QuicConnectionTest, RecvPathChallengeQueuesPathResponseOnSamePath) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.local_addr = loopback(4433);
        options.remote_addr = loopback(5555);
        options.remote_connection_id = cid_from({0x01, 0x02, 0x03, 0x04});
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto *path = conn.active_path();
        ASSERT_NE(path, nullptr);
        path->validated = true;

        fiber::quic::QuicPathChallengeFrame challenge{};
        for (std::size_t i = 0; i < sizeof(challenge.data); ++i) {
            challenge.data[i] = static_cast<std::uint8_t>(0xa0 + i);
        }

        auto handled = conn.recv_path_challenge_frame(*path, challenge);

        ASSERT_TRUE(handled.has_value()) << static_cast<int>(handled.error());
        ASSERT_FALSE(path->pending_frames.empty());
        const fiber::quic::QuicOutputFrame *response = path->pending_frames.front();
        ASSERT_NE(response, nullptr);
        EXPECT_EQ(response->type, fiber::quic::QuicFrameType::PathResponse);
        EXPECT_EQ(response->path, path);
        EXPECT_EQ(response->min_packet_len, fiber::quic::kMinInitialDatagramSize);
        EXPECT_EQ(std::memcmp(response->u.path_response.data, challenge.data, sizeof(challenge.data)), 0);
        EXPECT_EQ(count_pending_frame_type(conn, fiber::quic::QuicFrameType::Ping), 1U);
    });
}

TEST(QuicConnectionTest, MigrationQueuesPathChallengesAndValidatesPortOnlyRebindWithoutCongestionReset) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.local_addr = loopback(4433);
        options.remote_addr = loopback(5555);
        options.remote_connection_id = cid_from({0x11, 0x22, 0x33, 0x44});
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto *old = conn.active_path();
        ASSERT_NE(old, nullptr);
        old->validated = true;
        old->mtu = 1400;
        conn.congestion().window = 77777;

        auto *next = conn.create_path(loopback(6666), loopback(4433), options.remote_connection_id,
                                      fiber::quic::QuicPathTag::Probe);
        ASSERT_NE(next, nullptr);

        auto migrated = conn.handle_migration(*next, false, fiber::quic::QuicTime{10000});

        ASSERT_TRUE(migrated.has_value()) << static_cast<int>(migrated.error());
        EXPECT_EQ(conn.active_path(), next);
        EXPECT_EQ(old->tag, fiber::quic::QuicPathTag::Backup);
        EXPECT_EQ(next->state, fiber::quic::QuicPathState::Validating);
        EXPECT_EQ(count_path_pending_frame_type(*next, fiber::quic::QuicFrameType::PathChallenge), 2U);

        fiber::quic::QuicPathChallengeFrame response{};
        std::memcpy(response.data, next->challenge, sizeof(response.data));
        auto validated = conn.recv_path_response_frame(response, fiber::quic::QuicTime{11000});

        ASSERT_TRUE(validated.has_value()) << static_cast<int>(validated.error());
        EXPECT_TRUE(*validated);
        EXPECT_TRUE(next->validated);
        EXPECT_EQ(next->state, fiber::quic::QuicPathState::Idle);
        EXPECT_EQ(next->mtu, 1400U);
        EXPECT_EQ(conn.congestion().window, 77777U);
        EXPECT_EQ(count_path_pending_frame_type(*next, fiber::quic::QuicFrameType::PathChallenge), 0U);
    });
}

TEST(QuicConnectionTest, ValidatingMigratedIpResetsCongestionAndRtt) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.local_addr = loopback(4433);
        options.remote_addr = v4_addr({127, 0, 0, 1}, 5555);
        options.remote_connection_id = cid_from({0x11, 0x22, 0x33, 0x44});
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto *old = conn.active_path();
        ASSERT_NE(old, nullptr);
        old->validated = true;

        conn.congestion().window = 77777;
        conn.rtt().avg_rtt = fiber::quic::QuicTime{42};

        auto *next = conn.create_path(v4_addr({127, 0, 0, 2}, 6666), loopback(4433), options.remote_connection_id,
                                      fiber::quic::QuicPathTag::Probe);
        ASSERT_NE(next, nullptr);
        ASSERT_TRUE(conn.handle_migration(*next, false, fiber::quic::QuicTime{10000}).has_value());

        fiber::quic::QuicPathChallengeFrame response{};
        std::memcpy(response.data, next->challenge, sizeof(response.data));
        auto validated = conn.recv_path_response_frame(response, fiber::quic::QuicTime{11000});

        ASSERT_TRUE(validated.has_value()) << static_cast<int>(validated.error());
        EXPECT_TRUE(*validated);
        EXPECT_TRUE(next->validated);
        EXPECT_NE(conn.congestion().window, 77777U);
        EXPECT_EQ(conn.rtt().avg_rtt, fiber::quic::QuicTime{fiber::quic::kQuicCongestionInitialRttMs});
    });
}

TEST(QuicConnectionTest, AppliesPeerTransportParamsAndUpdatesLocalStreamLimits) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        options.remote_connection_id = cid_from({0x11, 0x22, 0x33, 0x44});
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        fiber::quic::QuicTransportParams params{};
        params.has_initial_source_connection_id = true;
        params.initial_source_connection_id = options.remote_connection_id;
        params.max_udp_payload_size = fiber::quic::kMinInitialDatagramSize;
        params.active_connection_id_limit = 2;
        params.ack_delay_exponent = 7;
        params.max_ack_delay = 33;
        params.initial_max_data = 4096;
        params.initial_max_stream_data_bidi_local = 1024;
        params.initial_max_stream_data_bidi_remote = 2048;
        params.initial_max_stream_data_uni = 512;
        params.initial_max_streams_bidi = 2;
        params.initial_max_streams_uni = 1;

        auto applied = conn.apply_peer_transport_params(params);

        ASSERT_TRUE(applied.has_value());
        EXPECT_TRUE(conn.peer_transport_params_received());
        EXPECT_EQ(conn.peer_transport().params.ack_delay_exponent, 7U);
        EXPECT_EQ(conn.peer_transport().params.max_ack_delay, std::chrono::milliseconds(33));

        auto first = conn.next_local_stream_id(fiber::quic::QuicStreamType::Bidirectional);
        auto second = conn.next_local_stream_id(fiber::quic::QuicStreamType::Bidirectional);
        auto third = conn.next_local_stream_id(fiber::quic::QuicStreamType::Bidirectional);

        ASSERT_TRUE(first.has_value());
        ASSERT_TRUE(second.has_value());
        EXPECT_FALSE(third.has_value());
    });
}

TEST(QuicConnectionTest, PeerIdleTimeoutUsesMinimumNonZeroTransportValue) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.remote_connection_id = cid_from({0x11, 0x22, 0x33, 0x44});
        options.transport.max_idle_timeout = std::chrono::milliseconds(30000);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        auto params = valid_server_peer_params(options);
        params.max_idle_timeout = 12000;
        auto applied = conn.apply_peer_transport_params(params);

        ASSERT_TRUE(applied.has_value()) << static_cast<int>(applied.error());
        EXPECT_EQ(conn.effective_idle_timeout(), std::chrono::milliseconds(12000));
    });
}

TEST(QuicConnectionTest, ZeroLocalIdleTimeoutAllowsPeerIdleTimeout) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.remote_connection_id = cid_from({0x11, 0x22, 0x33, 0x44});
        options.transport.max_idle_timeout = std::chrono::milliseconds(0);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        auto params = valid_server_peer_params(options);
        params.max_idle_timeout = 9000;
        auto applied = conn.apply_peer_transport_params(params);

        ASSERT_TRUE(applied.has_value()) << static_cast<int>(applied.error());
        EXPECT_EQ(conn.effective_idle_timeout(), std::chrono::milliseconds(9000));
    });
}

TEST(QuicConnectionTest, ZeroPeerIdleTimeoutKeepsLocalIdleTimeout) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.remote_connection_id = cid_from({0x11, 0x22, 0x33, 0x44});
        options.transport.max_idle_timeout = std::chrono::milliseconds(7000);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        auto params = valid_server_peer_params(options);
        params.max_idle_timeout = 0;
        auto applied = conn.apply_peer_transport_params(params);

        ASSERT_TRUE(applied.has_value()) << static_cast<int>(applied.error());
        EXPECT_EQ(conn.effective_idle_timeout(), std::chrono::milliseconds(7000));
    });
}

TEST(QuicConnectionTest, ReceiveClearsSendSideIdleTimerState) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();

        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        options.transport.max_idle_timeout = std::chrono::milliseconds(1000);
        fiber::quic::QuicConnection conn(endpoint.get(), options);

        std::promise<IdleTimerSnapshot> done;
        auto future = done.get_future();
        fiber::async::spawn(group.at(0), [&]() { return record_idle_timer_lifecycle(&conn, &done); });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        const IdleTimerSnapshot snapshot = future.get();
        EXPECT_TRUE(snapshot.send_timer_after_send);
        EXPECT_TRUE(snapshot.idle_armed_after_send);
        EXPECT_FALSE(snapshot.send_timer_after_receive);
        EXPECT_TRUE(snapshot.idle_armed_after_receive);

        group.join();
    });
}


TEST(QuicConnectionTest, IdleTimerMarksClosed) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();

        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        options.transport.max_idle_timeout = std::chrono::milliseconds(5);
        fiber::quic::QuicConnection conn(endpoint.get(), options);

        std::promise<fiber::quic::QuicConnectionState> done;
        auto future = done.get_future();
        fiber::async::spawn(group.at(0),
                            [&]() { return run_idle_timeout(&conn, std::chrono::milliseconds(25), &done); });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        EXPECT_EQ(future.get(), fiber::quic::QuicConnectionState::Closed);
        EXPECT_EQ(conn.state(), fiber::quic::QuicConnectionState::Closed);

        group.join();
    });
}


TEST(QuicConnectionTest, LocalStreamAttachStatusTracksAdmission) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Client;
        options.max_local_bidirectional_streams = 1;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        // Before the handshake completes there is nothing to admit yet, but the
        // connection is not done either: Busy, not Canceled.
        EXPECT_EQ(conn.local_stream_attach_status(fiber::quic::QuicStreamType::Bidirectional),
                  fiber::common::IoErr::Busy);
        EXPECT_FALSE(conn.accepts_new_local_stream(fiber::quic::QuicStreamType::Bidirectional));

        ASSERT_TRUE(conn.mark_established());
        EXPECT_EQ(conn.local_stream_attach_status(fiber::quic::QuicStreamType::Bidirectional),
                  fiber::common::IoErr::None);
        EXPECT_TRUE(conn.accepts_new_local_stream(fiber::quic::QuicStreamType::Bidirectional));

        auto stream = make_test_stream();
        ASSERT_TRUE(stream);
        ASSERT_TRUE(conn.try_attach_local_stream(std::move(stream), fiber::quic::QuicStreamType::Bidirectional));

        // The single unit of bidi credit is spent; unidirectional credit is its own
        // budget and is untouched.
        EXPECT_EQ(conn.local_stream_attach_status(fiber::quic::QuicStreamType::Bidirectional),
                  fiber::common::IoErr::Busy);
        EXPECT_EQ(conn.local_stream_attach_status(fiber::quic::QuicStreamType::Unidirectional),
                  fiber::common::IoErr::None);

        conn.mark_closed();
        EXPECT_EQ(conn.local_stream_attach_status(fiber::quic::QuicStreamType::Bidirectional),
                  fiber::common::IoErr::Canceled);
        EXPECT_EQ(conn.local_stream_attach_status(fiber::quic::QuicStreamType::Unidirectional),
                  fiber::common::IoErr::Canceled);
    });
}

// The query has to stay side-effect free, or a caller that polls it before
// deciding whether to wait would silently take over try_attach's job of telling
// the peer we are out of credit.
TEST(QuicConnectionTest, LocalStreamAttachStatusQueuesNoStreamsBlocked) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Client;
        options.max_local_bidirectional_streams = 0;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        ASSERT_TRUE(conn.mark_established());

        ASSERT_EQ(conn.local_stream_attach_status(fiber::quic::QuicStreamType::Bidirectional),
                  fiber::common::IoErr::Busy);
        EXPECT_EQ(count_pending_streams_blocked(conn, fiber::quic::QuicFrameType::StreamsBlockedBidi, 0), 0U);

        auto stream = make_test_stream();
        ASSERT_TRUE(stream);
        auto attached = conn.try_attach_local_stream(std::move(stream), fiber::quic::QuicStreamType::Bidirectional);
        ASSERT_FALSE(attached);
        EXPECT_EQ(attached.error(), fiber::common::IoErr::Busy);
        EXPECT_EQ(count_pending_streams_blocked(conn, fiber::quic::QuicFrameType::StreamsBlockedBidi, 0), 1U);
    });
}

TEST(QuicConnectionTest, OpsStateChangeReportsEveryTransition) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        OpsObserver observer;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), observed_options(observer));

        ASSERT_TRUE(conn.start_handshake());
        ASSERT_TRUE(conn.mark_established());
        conn.mark_closed();

        ASSERT_EQ(observer.states.size(), 3U);
        EXPECT_EQ(observer.states[0], fiber::quic::QuicConnectionState::Handshaking);
        EXPECT_EQ(observer.states[1], fiber::quic::QuicConnectionState::Established);
        EXPECT_EQ(observer.states[2], fiber::quic::QuicConnectionState::Closed);
        EXPECT_EQ(observer.capacity_calls, 0);
    });
}

TEST(QuicConnectionTest, OpsCapacityChangeReportsPeerStreamCredit) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        OpsObserver observer;
        fiber::quic::QuicConnection::Options options = observed_options(observer);
        options.max_local_bidirectional_streams = 0;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        ASSERT_TRUE(conn.mark_established());

        // Reaching Established is a state change, not a credit change.
        EXPECT_EQ(observer.capacity_calls, 0);
        ASSERT_EQ(conn.local_stream_attach_status(fiber::quic::QuicStreamType::Bidirectional),
                  fiber::common::IoErr::Busy);

        fiber::quic::QuicMaxStreamsFrame frame{};
        frame.bidirectional = true;
        frame.limit = 4;
        ASSERT_TRUE(conn.recv_max_streams_frame(frame));

        EXPECT_EQ(observer.capacity_calls, 1);
        EXPECT_EQ(conn.local_stream_attach_status(fiber::quic::QuicStreamType::Bidirectional),
                  fiber::common::IoErr::None);
    });
}

TEST(QuicConnectionTest, OpsCapacityChangeReportsStreamAttachAndDetach) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        OpsObserver observer;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), observed_options(observer));
        ASSERT_TRUE(conn.mark_established());
        ASSERT_EQ(observer.capacity_calls, 0);

        auto owned = make_test_stream();
        ASSERT_TRUE(owned);
        auto attached = conn.try_attach_local_stream(std::move(owned), fiber::quic::QuicStreamType::Bidirectional);
        ASSERT_TRUE(attached);
        EXPECT_EQ(observer.capacity_calls, 1);
        // The local stream id counter has already advanced when the observer runs,
        // so the credit it reads is the settled one.
        EXPECT_EQ(conn.available_local_stream_slots(fiber::quic::QuicStreamType::Bidirectional),
                  observer.last_bidi_slots);

        // A stream with nothing buffered retires as soon as it is closed.
        fiber::quic::QuicStream::Lease lease = (*attached)->lease();
        (*attached)->close(0);
        EXPECT_EQ(conn.active_stream_count(), 0U);
        EXPECT_EQ(observer.capacity_calls, 2);
    });
}

// Extending the peer's credit rides on the retirement that caused it: the
// MAX_STREAMS frame is queued before the detach notification runs, so it needs
// no notification of its own.
TEST(QuicConnectionTest, PeerCreditExtensionRidesOnTheDetachNotification) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        OpsObserver observer;
        fiber::quic::QuicConnection::Options options = observed_options(observer);
        options.role = fiber::quic::QuicConnectionRole::Server;
        options.max_peer_bidirectional_streams = 4;
        options.ops.create_peer_stream = create_stream_plain;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        ASSERT_TRUE(conn.mark_established());

        // Client-initiated bidirectional stream 0.
        auto created = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(created);
        const int after_attach = observer.capacity_calls;
        EXPECT_GT(after_attach, 0);

        fiber::quic::QuicStream::Lease lease = (*created)->lease();
        (*created)->close(0);
        ASSERT_EQ(conn.active_stream_count(), 0U);
        // Exactly one more notification, not two: retiring the stream extended the
        // peer's limit on the way through.
        EXPECT_EQ(observer.capacity_calls, after_attach + 1);
        EXPECT_EQ(count_pending_frame_type(conn, fiber::quic::QuicFrameType::MaxStreamsBidi), 1U);
    });
}

// RFC 9000 4.6: a MAX_STREAMS frame that does not raise the limit is ignored,
// so nothing moved and nobody is told.
TEST(QuicConnectionTest, NonIncreasingMaxStreamsRaisesNoCapacityChange) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        OpsObserver observer;
        fiber::quic::QuicConnection::Options options = observed_options(observer);
        options.max_local_bidirectional_streams = 8;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        ASSERT_TRUE(conn.mark_established());
        ASSERT_EQ(observer.capacity_calls, 0);

        fiber::quic::QuicMaxStreamsFrame lower{};
        lower.bidirectional = true;
        lower.limit = 4;
        ASSERT_TRUE(conn.recv_max_streams_frame(lower));
        EXPECT_EQ(observer.capacity_calls, 0);
        EXPECT_EQ(conn.available_local_stream_slots(fiber::quic::QuicStreamType::Bidirectional), 8U);

        fiber::quic::QuicMaxStreamsFrame same{};
        same.bidirectional = true;
        same.limit = 8;
        ASSERT_TRUE(conn.recv_max_streams_frame(same));
        EXPECT_EQ(observer.capacity_calls, 0);

        fiber::quic::QuicMaxStreamsFrame higher{};
        higher.bidirectional = true;
        higher.limit = 9;
        ASSERT_TRUE(conn.recv_max_streams_frame(higher));
        EXPECT_EQ(observer.capacity_calls, 1);
    });
}

// An owner is allowed to close the connection from inside a notification. The
// nested transition must be folded into one more pass, not recursed into, and
// that pass must report the state that superseded the one being announced.
TEST(QuicConnectionTest, OpsNotificationsFoldReentrantTransitions) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        OpsObserver observer;
        observer.shutdown_on_established = true;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), observed_options(observer));

        ASSERT_TRUE(conn.mark_established());

        EXPECT_EQ(observer.max_state_depth, 1);
        ASSERT_EQ(observer.states.size(), 2U);
        EXPECT_EQ(observer.states[0], fiber::quic::QuicConnectionState::Established);
        EXPECT_EQ(observer.states[1], fiber::quic::QuicConnectionState::Closing);
        EXPECT_EQ(conn.state(), fiber::quic::QuicConnectionState::Closing);
    });
}

TEST(QuicConnectionTest, OpsCapacityNotificationDefersShutdown) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoop loop;
        fiber::async::spawn(loop, [&]() -> fiber::async::DetachedTask {
            OpsObserver observer;
            observer.shutdown_on_capacity = true;
            auto options = observed_options(observer);
            fiber::test::QuicTestEndpoint endpoint(loop);
            options.max_local_bidirectional_streams = 0;
            fiber::quic::QuicConnection conn(endpoint.get(), options);
            EXPECT_TRUE(conn.mark_established());
            observer.states.clear();
            EXPECT_TRUE(conn.recv_max_streams_frame({.limit = 4, .bidirectional = true}));
            EXPECT_EQ(conn.state(), fiber::quic::QuicConnectionState::Established);
            EXPECT_TRUE(observer.states.empty());
            co_await fiber::async::sleep(std::chrono::milliseconds(10));
            EXPECT_EQ(observer.max_capacity_depth, 1);
            EXPECT_EQ(observer.capacity_calls, 1);
            EXPECT_EQ(observer.states.size(), 1U);
            EXPECT_EQ(conn.state(), fiber::quic::QuicConnectionState::Closing);
            loop.stop();
        });
        loop.run();
    });
}

// Both close paths publish the terminal state to handshake waiters. A waiter
// must not sit out its own timeout just because a different close entry point
// was used.
TEST(QuicConnectionTest, IdleTimerWakesHandshakeWaiters) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();

        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        options.transport.max_idle_timeout = std::chrono::milliseconds(5);
        fiber::quic::QuicConnection conn(endpoint.get(), options);

        std::promise<fiber::common::IoErr> done;
        auto future = done.get_future();
        fiber::async::spawn(group.at(0), [&]() {
            return wait_established_through_idle_timeout(&conn, std::chrono::seconds(5), &done);
        });

        // Far below the waiter's own 5s timeout: only the idle close can resume it.
        ASSERT_EQ(future.wait_for(std::chrono::seconds(1)), std::future_status::ready);
        EXPECT_EQ(future.get(), fiber::common::IoErr::TimedOut);
        EXPECT_EQ(conn.state(), fiber::quic::QuicConnectionState::Closed);

        group.join();
    });
}


TEST(QuicConnectionTest, MarkClosedWakesHandshakeWaiters) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoopGroup group(1);
        group.start();

        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        fiber::quic::QuicConnection conn(endpoint.get(), options);

        std::promise<fiber::common::IoErr> done;
        auto future = done.get_future();
        std::atomic<bool> closed{false};
        fiber::async::spawn(group.at(0),
                            [&]() { return wait_established_into(&conn, std::chrono::seconds(5), &done); });
        fiber::async::spawn(group.at(0), [&]() { return mark_closed_after_delay(&conn, &closed); });

        ASSERT_EQ(future.wait_for(std::chrono::seconds(1)), std::future_status::ready);
        EXPECT_TRUE(closed.load(std::memory_order_relaxed));
        EXPECT_EQ(future.get(), fiber::common::IoErr::Canceled);
        EXPECT_EQ(conn.state(), fiber::quic::QuicConnectionState::Closed);

        group.join();
    });
}

// on_idle_timer goes through enter_closed(), which depends on that path never
// putting anything on the wire: RFC 9000 10.1 requires the idle timeout to be
// silent. Streams still open when it fires are aborted, not completed.
TEST(QuicConnectionTest, IdleTimeoutClosesSilentlyAndAbortsLiveStreams) {
    fiber::event::EventLoopGroup group(1);

    fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
    options.role = fiber::quic::QuicConnectionRole::Client;
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    options.transport.max_idle_timeout = std::chrono::milliseconds(5);
    fiber::quic::QuicConnection conn(endpoint.get(), options);
    ASSERT_TRUE(conn.mark_established());

    auto owned = make_test_stream();
    ASSERT_TRUE(owned);
    auto attached = conn.try_attach_local_stream(std::move(owned), fiber::quic::QuicStreamType::Bidirectional);
    ASSERT_TRUE(attached);
    // Outlive streams_.clear() so the stream's own state stays observable.
    fiber::quic::QuicStream::Lease stream = (*attached)->lease();
    ASSERT_EQ(conn.active_stream_count(), 1U);

    std::promise<fiber::quic::QuicConnectionState> done;
    auto future = done.get_future();
    group.start();
    fiber::async::spawn(group.at(0), [&]() { return run_idle_timeout(&conn, std::chrono::milliseconds(25), &done); });

    ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    EXPECT_EQ(future.get(), fiber::quic::QuicConnectionState::Closed);

    // Silent: no CONNECTION_CLOSE, and no per-stream control frames either --
    // the connection is already Closed when the streams are torn down.
    EXPECT_EQ(count_pending_frame_type(conn, fiber::quic::QuicFrameType::ConnectionClose), 0U);
    EXPECT_EQ(count_pending_frame_type(conn, fiber::quic::QuicFrameType::ConnectionCloseApp), 0U);
    EXPECT_EQ(count_pending_frame_type(conn, fiber::quic::QuicFrameType::ResetStream), 0U);
    EXPECT_EQ(count_pending_frame_type(conn, fiber::quic::QuicFrameType::StopSending), 0U);

    // Aborted, not finished: a reader must not mistake this for a clean end.
    EXPECT_EQ(stream->recv_state(), fiber::quic::QuicStreamRecvState::Stopped);
    EXPECT_TRUE(stream->stop_sending());
    EXPECT_FALSE(stream->recv_closed());

    group.join();
}

// A keepalive PING is only useful if the peer's answer beats the idle timeout,
// so the configured interval is capped at half of it. Only the upper end: a
// shorter interval is a legitimate request, since a NAT binding can expire long
// before an idle timeout measured in minutes.
TEST(QuicConnectionTest, KeepaliveDelayIsCappedAtHalfTheIdleTimeout) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.transport.max_idle_timeout = std::chrono::milliseconds(400);

        {
            // Under the cap: honoured as configured.
            options.keepalive_interval = std::chrono::milliseconds(50);
            fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
            EXPECT_EQ(conn.keepalive_delay(), std::chrono::milliseconds(50));
        }
        {
            // Between half and the whole timeout: capped. This is the case the old
            // one-sided clamp let through, leaving no room for the answer.
            options.keepalive_interval = std::chrono::milliseconds(300);
            fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
            EXPECT_EQ(conn.keepalive_delay(), std::chrono::milliseconds(200));
        }
        {
            // At or beyond the timeout: capped just the same.
            options.keepalive_interval = std::chrono::milliseconds(4000);
            fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
            EXPECT_EQ(conn.keepalive_delay(), std::chrono::milliseconds(200));
        }
        {
            // Zero means off, and stays off whatever the idle timeout is.
            options.keepalive_interval = std::chrono::milliseconds::zero();
            fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
            EXPECT_EQ(conn.keepalive_delay(), std::chrono::milliseconds::zero());
        }
    });
}

TEST(QuicConnectionTest, KeepaliveDelayWithoutAnIdleTimeoutIsUncapped) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.transport.max_idle_timeout = std::chrono::milliseconds::zero();
        options.keepalive_interval = std::chrono::milliseconds(4000);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        EXPECT_EQ(conn.keepalive_delay(), std::chrono::milliseconds(4000));
    });
}

// The cap follows the negotiated timeout, so a peer that advertises a shorter
// one tightens a keepalive that was fine against the local value.
TEST(QuicConnectionTest, KeepaliveDelayFollowsThePeerNegotiatedIdleTimeout) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.remote_connection_id = cid_from({0x11, 0x22, 0x33, 0x44});
        options.transport.max_idle_timeout = std::chrono::milliseconds(30000);
        options.keepalive_interval = std::chrono::milliseconds(5000);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        ASSERT_EQ(conn.keepalive_delay(), std::chrono::milliseconds(5000));

        auto params = valid_server_peer_params(options);
        params.max_idle_timeout = 6000;
        auto applied = conn.apply_peer_transport_params(params);
        ASSERT_TRUE(applied.has_value()) << static_cast<int>(applied.error());

        ASSERT_EQ(conn.effective_idle_timeout(), std::chrono::milliseconds(6000));
        EXPECT_EQ(conn.keepalive_delay(), std::chrono::milliseconds(3000));
    });
}

TEST(QuicConnectionTest, KeepaliveTimerQueuesApplicationPingWhenEstablished) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
    fiber::test::QuicTestEndpoint endpoint(group.at(0));
    options.keepalive_interval = std::chrono::milliseconds(5);
    fiber::quic::QuicConnection conn(endpoint.get(), options);
    ASSERT_TRUE(conn.mark_established());
    conn.app_crypto().write().packet->ready = true;
    conn.app_crypto().write().header->ready = true;

    std::promise<KeepaliveTimerSnapshot> done;
    auto future = done.get_future();
    fiber::async::spawn(group.at(0),
                        [&]() { return run_keepalive_timer(&conn, std::chrono::milliseconds(25), &done); });

    ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    const KeepaliveTimerSnapshot snapshot = future.get();
    EXPECT_EQ(snapshot.pending_ping_count, 1U);

    group.join();
}

TEST(QuicConnectionTest, RejectsPeerTransportParamsWithMismatchedInitialScid) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.remote_connection_id = cid_from({0x11, 0x22});
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        fiber::quic::QuicTransportParams params{};
        params.has_initial_source_connection_id = true;
        params.initial_source_connection_id = cid_from({0x33, 0x44});
        params.max_udp_payload_size = fiber::quic::kMinInitialDatagramSize;
        params.active_connection_id_limit = 2;

        auto applied = conn.apply_peer_transport_params(params);

        EXPECT_FALSE(applied.has_value());
        EXPECT_FALSE(conn.peer_transport_params_received());
    });
}

TEST(QuicConnectionTest, ClientAcceptsServerTransportParamsWithMatchingRetryIds) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Client;
        options.original_destination_connection_id = cid_from({0x01, 0x02, 0x03, 0x04});
        options.remote_connection_id = cid_from({0x11, 0x22, 0x33, 0x44});
        options.retry_source_connection_id = cid_from({0xaa, 0xbb, 0xcc, 0xdd});
        options.has_retry_source_connection_id = true;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        ASSERT_TRUE(conn.adopt_server_initial_source_connection_id(options.remote_connection_id));

        fiber::quic::QuicTransportParams params{};
        params.has_initial_source_connection_id = true;
        params.initial_source_connection_id = options.remote_connection_id;
        params.has_original_destination_connection_id = true;
        params.original_destination_connection_id = options.original_destination_connection_id;
        params.has_retry_source_connection_id = true;
        params.retry_source_connection_id = options.retry_source_connection_id;

        auto applied = conn.apply_peer_transport_params(params);

        EXPECT_TRUE(applied.has_value()) << static_cast<int>(applied.error());
        EXPECT_TRUE(conn.peer_transport_params_received());
    });
}

TEST(QuicConnectionTest, ClientDetectsSequenceZeroStatelessResetTokenFromServerParams) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Client;
        options.original_destination_connection_id = cid_from({0x01, 0x02, 0x03, 0x04});
        options.remote_connection_id = cid_from({0x11, 0x22, 0x33, 0x44});
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        ASSERT_TRUE(conn.adopt_server_initial_source_connection_id(options.remote_connection_id));

        fiber::quic::QuicTransportParams params{};
        params.has_initial_source_connection_id = true;
        params.initial_source_connection_id = options.remote_connection_id;
        params.has_original_destination_connection_id = true;
        params.original_destination_connection_id = options.original_destination_connection_id;
        params.has_stateless_reset_token = true;
        for (std::size_t i = 0; i < fiber::quic::kStatelessResetTokenLength; ++i) {
            params.stateless_reset_token[i] = static_cast<std::uint8_t>(0xa0U + i);
        }
        ASSERT_TRUE(conn.apply_peer_transport_params(params));

        std::array<std::uint8_t, 40> packet{};
        std::memcpy(packet.data() + packet.size() - fiber::quic::kStatelessResetTokenLength,
                    params.stateless_reset_token, fiber::quic::kStatelessResetTokenLength);
        EXPECT_TRUE(conn.detects_stateless_reset(packet.data(), packet.size()));
    });
}

TEST(QuicConnectionTest, ClientVersionNegotiationWithoutV1FailsConnect) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Client;
        options.original_destination_connection_id = cid_from({0x01, 0x02, 0x03, 0x04});
        options.local_connection_id = cid_from({0x11, 0x12, 0x13, 0x14});
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        ASSERT_TRUE(conn.start_handshake());

        const std::uint8_t versions[] = {0x6b, 0x33, 0x43, 0xcf};
        fiber::quic::QuicPacketHeader packet{};
        packet.type = fiber::quic::QuicPacketType::VersionNegotiation;
        packet.dcid = options.local_connection_id;
        packet.scid = options.original_destination_connection_id;
        packet.version_list = {.data = versions, .len = sizeof(versions)};

        EXPECT_TRUE(conn.handle_version_negotiation(packet));
        EXPECT_EQ(conn.connect_failure(), fiber::common::IoErr::NotSupported);
        EXPECT_EQ(conn.state(), fiber::quic::QuicConnectionState::Closed);
    });
}

TEST(QuicConnectionTest, ClientReactedVersionNegotiationIgnoresFurtherPackets) {
    // RFC 9368 §4: once an attempt was made in response to a Version
    // Negotiation packet, every later VN packet is ignored — spoofable noise.
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Client;
        options.original_destination_connection_id = cid_from({0x01, 0x02, 0x03, 0x04});
        options.local_connection_id = cid_from({0x11, 0x12, 0x13, 0x14});
        // A reacted fallback connection carries the ranking it was selected
        // from (ctor asserts this).
        options.version_preference = {fiber::quic::kQuicVersion2, fiber::quic::kQuicVersion1};
        options.version_preference_count = 2;
        options.version_negotiation_reacted = true;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        ASSERT_TRUE(conn.start_handshake());

        const std::uint8_t versions[] = {0x6b, 0x33, 0x43, 0xcf};
        fiber::quic::QuicPacketHeader packet{};
        packet.type = fiber::quic::QuicPacketType::VersionNegotiation;
        packet.dcid = options.local_connection_id;
        packet.scid = options.original_destination_connection_id;
        packet.version_list = {.data = versions, .len = sizeof(versions)};

        EXPECT_FALSE(conn.handle_version_negotiation(packet));
        EXPECT_EQ(conn.connect_failure(), fiber::common::IoErr::None);
        EXPECT_EQ(conn.state(), fiber::quic::QuicConnectionState::Handshaking);
    });
}

TEST(QuicConnectionTest, ClientExposesVersionNegotiationListAfterFailure) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Client;
        options.original_destination_connection_id = cid_from({0x01, 0x02, 0x03, 0x04});
        options.local_connection_id = cid_from({0x11, 0x12, 0x13, 0x14});
        options.version = fiber::quic::kQuicVersion2;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        ASSERT_TRUE(conn.start_handshake());

        const std::uint8_t versions[] = {0x00, 0x00, 0x00, 0x01, 0x0a, 0x0a, 0x1a, 0x2a};
        fiber::quic::QuicPacketHeader packet{};
        packet.type = fiber::quic::QuicPacketType::VersionNegotiation;
        packet.dcid = options.local_connection_id;
        packet.scid = options.original_destination_connection_id;
        packet.version_list = {.data = versions, .len = sizeof(versions)};

        EXPECT_TRUE(conn.handle_version_negotiation(packet));
        const std::span<const std::uint32_t> list = conn.version_negotiation_list();
        ASSERT_EQ(list.size(), 2U);
        EXPECT_EQ(list[0], fiber::quic::kQuicVersion1);
        EXPECT_EQ(list[1], 0x0a0a1a2aU);
    });
}

TEST(QuicConnectionTest, TransitionVersionRekeysInitialAndStashesLegacy) {
    // Compatible version negotiation primitive (feature/quic_v2.md CS1): the
    // pre-transition Initial read epoch is re-derived (not moved) from the
    // same CID, and reads route by the long-header Version field. Key
    // material pinned to the RFC 9001/9369 Appendix A vectors for ODCID
    // 0x8394c8f03e515708.
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        const auto odcid = cid_from({0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08});
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Client;
        options.original_destination_connection_id = odcid;
        options.initial_destination_connection_id = odcid;
        options.local_connection_id = cid_from({0x11, 0x12, 0x13, 0x14});
        options.version_preference = {fiber::quic::kQuicVersion2, fiber::quic::kQuicVersion1};
        options.version_preference_count = 2;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        ASSERT_TRUE(conn.start_handshake());
        ASSERT_TRUE(conn.init_initial_crypto(odcid));

        auto transitioned = conn.transition_version(fiber::quic::kQuicVersion2);
        ASSERT_TRUE(transitioned.has_value()) << static_cast<int>(transitioned.error());
        EXPECT_EQ(conn.version(), fiber::quic::kQuicVersion2);
        EXPECT_EQ(conn.original_version(), fiber::quic::kQuicVersion1);
        EXPECT_TRUE(conn.version_transitioned());
        EXPECT_TRUE(conn.has_legacy_initial());
        EXPECT_EQ(conn.legacy_initial_version(), fiber::quic::kQuicVersion1);

        // Client role reads with the server secret: v1 legacy keeps the
        // pre-transition IV; the current epoch matches the v2 vectors.
        ASSERT_NE(conn.handshake_state(), nullptr);
        EXPECT_EQ(vec_hex(conn.handshake_state()->crypto.legacy_initial_read_keys().packet->iv),
                  "0ac1493ca1905853b0bba03e");
        EXPECT_EQ(vec_hex(conn.packet_keys(fiber::quic::QuicEncryptionLevel::Initial, false).packet->iv),
                  "dd13c276499c0249d3310652");
        EXPECT_EQ(vec_hex(conn.packet_keys(fiber::quic::QuicEncryptionLevel::Initial, true).packet->iv),
                  "91f73e2351d8fa91660e909f");

        // Routing: the Version field picks the epoch, deterministically.
        EXPECT_EQ(vec_hex(conn.select_initial_read_keys(fiber::quic::kQuicVersion1).packet->iv),
                  "0ac1493ca1905853b0bba03e");
        EXPECT_EQ(vec_hex(conn.select_initial_read_keys(fiber::quic::kQuicVersion2).packet->iv),
                  "dd13c276499c0249d3310652");

        // Defensive paths: no second transition, no unknown or current target.
        EXPECT_FALSE(conn.transition_version(fiber::quic::kQuicVersion1).has_value());
        EXPECT_FALSE(conn.transition_version(0x709a50c4U).has_value());
        EXPECT_FALSE(conn.transition_version(fiber::quic::kQuicVersion2).has_value());

        // Retirement: after discard, every version routes to the current
        // epoch (RFC 9369 §4.1's legacy-key drop).
        conn.handshake_state()->crypto.discard_legacy_initial();
        EXPECT_FALSE(conn.has_legacy_initial());
        EXPECT_EQ(vec_hex(conn.select_initial_read_keys(fiber::quic::kQuicVersion1).packet->iv),
                  "dd13c276499c0249d3310652");
    });
}

TEST(QuicConnectionTest, TransitionVersionRejectsTargetOutsideAdvertisedSet) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        const auto odcid = cid_from({0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08});
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Client;
        options.original_destination_connection_id = odcid;
        options.local_connection_id = cid_from({0x11, 0x12, 0x13, 0x14});
        // Only v1 advertised: a peer cannot select v2 for us.
        options.version_preference = {fiber::quic::kQuicVersion1};
        options.version_preference_count = 1;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        ASSERT_TRUE(conn.start_handshake());

        auto transitioned = conn.transition_version(fiber::quic::kQuicVersion2);
        EXPECT_FALSE(transitioned.has_value());
        EXPECT_EQ(conn.version(), fiber::quic::kQuicVersion1);
        EXPECT_FALSE(conn.version_transitioned());
    });
}

TEST(QuicConnectionTest, ClientIgnoresVersionNegotiationContainingV1) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Client;
        options.original_destination_connection_id = cid_from({0x01, 0x02, 0x03, 0x04});
        options.local_connection_id = cid_from({0x11, 0x12, 0x13, 0x14});
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        ASSERT_TRUE(conn.start_handshake());

        const std::uint8_t versions[] = {0x00, 0x00, 0x00, 0x01};
        fiber::quic::QuicPacketHeader packet{};
        packet.type = fiber::quic::QuicPacketType::VersionNegotiation;
        packet.dcid = options.local_connection_id;
        packet.scid = options.original_destination_connection_id;
        packet.version_list = {.data = versions, .len = sizeof(versions)};

        EXPECT_FALSE(conn.handle_version_negotiation(packet));
        EXPECT_EQ(conn.connect_failure(), fiber::common::IoErr::None);
        EXPECT_EQ(conn.state(), fiber::quic::QuicConnectionState::Handshaking);
    });
}

TEST(QuicConnectionTest, ClientActivatesPreferredAddressOnlyAfterPathValidation) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Client;
        options.local_addr = loopback(41000);
        options.remote_addr = v4_addr({192, 0, 2, 10}, 443);
        options.original_destination_connection_id = cid_from({0x01, 0x02, 0x03, 0x04});
        options.local_connection_id = cid_from({0x11, 0x12, 0x13, 0x14});
        options.remote_connection_id = cid_from({0x21, 0x22, 0x23, 0x24});
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        ASSERT_TRUE(conn.adopt_server_initial_source_connection_id(options.remote_connection_id));

        fiber::quic::QuicTransportParams params{};
        params.has_initial_source_connection_id = true;
        params.initial_source_connection_id = options.remote_connection_id;
        params.has_original_destination_connection_id = true;
        params.original_destination_connection_id = options.original_destination_connection_id;
        params.has_preferred_address = true;
        params.preferred_address.ipv4 = v4_addr({192, 0, 2, 20}, 8443);
        params.preferred_address.connection_id = cid_from({0x31, 0x32, 0x33, 0x34});
        for (std::size_t i = 0; i < fiber::quic::kStatelessResetTokenLength; ++i) {
            params.preferred_address.stateless_reset_token[i] = static_cast<std::uint8_t>(0xb0U + i);
        }
        ASSERT_TRUE(conn.apply_peer_transport_params(params));

        fiber::quic::QuicPath *initial = conn.active_path();
        fiber::quic::QuicPath *preferred = conn.find_path(fiber::quic::QuicPathTag::Probe);
        ASSERT_NE(initial, nullptr);
        ASSERT_NE(preferred, nullptr);
        EXPECT_EQ(preferred->remote.port(), 8443);
        EXPECT_EQ(conn.active_path(), initial);

        conn.confirm_handshake();
        EXPECT_EQ(preferred->state, fiber::quic::QuicPathState::Validating);
        EXPECT_EQ(conn.active_path(), initial);

        fiber::quic::QuicPathChallengeFrame response{};
        std::memcpy(response.data, preferred->challenge, sizeof(response.data));
        auto validated = conn.recv_path_response_frame_with_path(response, fiber::quic::QuicTime{100});
        ASSERT_TRUE(validated.has_value()) << static_cast<int>(validated.error());
        ASSERT_EQ(*validated, preferred);
        ASSERT_TRUE(conn.on_path_validated(*preferred, fiber::quic::QuicTime{100}));
        EXPECT_EQ(conn.active_path(), preferred);
    });
}

TEST(QuicConnectionTest, ClientRejectsUnexpectedRetrySourceConnectionId) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Client;
        options.original_destination_connection_id = cid_from({0x01, 0x02, 0x03, 0x04});
        options.remote_connection_id = cid_from({0x11, 0x22, 0x33, 0x44});
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        fiber::quic::QuicTransportParams params{};
        params.has_initial_source_connection_id = true;
        params.initial_source_connection_id = options.remote_connection_id;
        params.has_original_destination_connection_id = true;
        params.original_destination_connection_id = options.original_destination_connection_id;
        params.has_retry_source_connection_id = true;
        params.retry_source_connection_id = cid_from({0xaa, 0xbb, 0xcc, 0xdd});

        auto applied = conn.apply_peer_transport_params(params);

        EXPECT_FALSE(applied.has_value());
        EXPECT_FALSE(conn.peer_transport_params_received());
    });
}

TEST(QuicConnectionTest, RecvStreamFrameCreatesPeerInitiatedStream) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicStreamFrame frame{};
        frame.stream_id = 0;
        frame.length = 3;

        auto received = conn.recv_stream_frame(frame, slice_of("abc"));

        ASSERT_TRUE(received.has_value());
        auto *stream = conn.find_stream(0);
        ASSERT_NE(stream, nullptr);
        EXPECT_EQ(conn.active_stream_count(), 1U);
        fiber::mem::IoBufChain out;
        auto taken = stream->try_read(3, out);
        ASSERT_TRUE(taken.has_value());
        EXPECT_EQ(*taken, 3U);
        EXPECT_FALSE(stream->has_final_size());
    });
}

TEST(QuicConnectionTest, RetainedStorageUsesConnectionAndParentBudgets) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        fiber::quic::QuicUdpEndpoint::EndpointOptions endpoint_options{};
        endpoint_options.retained_storage_limit = 64;
        fiber::test::QuicTestEndpoint endpoint(fiber::test::quic_loop(), endpoint_options);
        auto options = server_options_with_factory(state);
        options.recv_flow.retained_storage_limit = 64;
        fiber::quic::QuicConnection conn(endpoint.get(), options);
        fiber::quic::QuicStreamFrame frame{};
        frame.stream_id = 0;
        frame.offset = 4;
        frame.has_offset = true;
        frame.length = 1;

        auto received = conn.recv_stream_frame(frame, trackable_slice_of("x", static_cast<std::size_t>(64 * 1024)));

        ASSERT_TRUE(received.has_value());
        EXPECT_EQ(conn.retained_recv_storage_capacity(), 1U);
        EXPECT_EQ(conn.retained_recv_storage_high_water(), 1U);
        EXPECT_EQ(endpoint.get().retained_recv_storage_capacity(), 1U);
        auto *stream = conn.find_stream(0);
        ASSERT_NE(stream, nullptr);

        ASSERT_TRUE(stream->stop_read().has_value());
        EXPECT_EQ(conn.retained_recv_storage_capacity(), 0U);
        EXPECT_EQ(endpoint.get().retained_recv_storage_capacity(), 0U);
    });
}

TEST(QuicConnectionTest, RetainedStoragePressureDoesNotBecomeFlowControlError) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        options.recv_flow.retained_storage_limit = 0;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicStreamFrame frame{};
        frame.stream_id = 0;
        frame.offset = 4;
        frame.has_offset = true;
        frame.length = 1;

        auto received = conn.recv_stream_frame(frame, trackable_slice_of("x", static_cast<std::size_t>(64 * 1024)));

        ASSERT_FALSE(received.has_value());
        EXPECT_EQ(received.error(), fiber::common::IoErr::NoMem);
        EXPECT_FALSE(conn.closing());
        EXPECT_EQ(conn.close_error(), fiber::quic::QuicErrorCode::NoError);
        EXPECT_EQ(conn.recv_data_consumed(), 0U);
        EXPECT_EQ(conn.retained_recv_storage_capacity(), 0U);
        EXPECT_EQ(conn.retained_recv_storage_rejected_count(), 1U);
    });
}

TEST(QuicConnectionTest, RecvStreamFrameCountsEndOffsetGrowthForConnectionFlowControl) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        options.recv_flow.conn_recv_limit = 13;
        options.recv_flow.conn_recv_low_water = 0;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicStreamFrame frame{};
        frame.stream_id = 0;
        frame.offset = 10;
        frame.has_offset = true;
        frame.length = 3;

        auto received = conn.recv_stream_frame(frame, slice_of("abc"));
        auto duplicate = conn.recv_stream_frame(frame, slice_of("abc"));

        ASSERT_TRUE(received.has_value());
        ASSERT_TRUE(duplicate.has_value());
        EXPECT_EQ(conn.recv_data_received(), 13U);
        EXPECT_EQ(conn.recv_data_consumed(), 0U);

        frame.offset = 13;
        frame.length = 1;
        auto over_limit = conn.recv_stream_frame(frame, slice_of("x"));
        EXPECT_FALSE(over_limit.has_value());
        EXPECT_EQ(over_limit.error(), fiber::common::IoErr::MessageTooLarge);
        EXPECT_EQ(conn.recv_data_received(), 13U);
    });
}

TEST(QuicConnectionTest, RecvStreamFrameExtendsConnectionFlowControlAtLowWater) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        options.recv_flow.conn_recv_limit = 20;
        options.recv_flow.conn_recv_low_water = 5;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicStreamFrame frame{};
        frame.stream_id = 0;
        frame.offset = 0;
        frame.length = 16;

        auto received = conn.recv_stream_frame(frame, slice_of("0123456789abcdef"));

        ASSERT_TRUE(received.has_value());
        EXPECT_EQ(conn.recv_data_received(), 16U);
        EXPECT_EQ(conn.recv_data_consumed(), 0U);
        EXPECT_EQ(conn.recv_data_limit(), 20U);
        auto &space = conn.application_space();
        EXPECT_EQ(space.pending_frames.front(), nullptr);

        auto *stream = conn.find_stream(0);
        ASSERT_NE(stream, nullptr);
        fiber::mem::IoBufChain out;
        auto taken = stream->try_read(16, out);
        ASSERT_TRUE(taken.has_value());
        EXPECT_EQ(*taken, 16U);
        EXPECT_EQ(conn.recv_data_consumed(), 16U);
        EXPECT_EQ(conn.recv_data_limit(), 36U);
        ASSERT_NE(space.pending_frames.front(), nullptr);
        EXPECT_EQ(space.pending_frames.front()->type, fiber::quic::QuicFrameType::MaxData);
        EXPECT_EQ(space.pending_frames.front()->u.max_data.max_data, 36U);
    });
}

TEST(QuicConnectionTest, StreamReadExtendsStreamFlowControlOnly) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        options.recv_flow.conn_recv_limit = 100;
        options.recv_flow.conn_recv_low_water = 0;
        options.recv_flow.stream_buffer_limit = 8;
        options.recv_flow.stream_low_water = 3;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicStreamFrame frame{};
        frame.stream_id = 0;
        frame.length = 6;
        ASSERT_TRUE(conn.recv_stream_frame(frame, slice_of("abcdef")).has_value());
        auto *stream = conn.find_stream(0);
        ASSERT_NE(stream, nullptr);

        fiber::mem::IoBufChain out;
        auto taken = stream->try_read(6, out);

        ASSERT_TRUE(taken.has_value());
        EXPECT_EQ(*taken, 6U);
        EXPECT_EQ(conn.recv_data_limit(), 100U);
        auto &space = conn.application_space();
        ASSERT_NE(space.pending_frames.front(), nullptr);
        EXPECT_EQ(space.pending_frames.front()->type, fiber::quic::QuicFrameType::MaxStreamData);
        EXPECT_EQ(space.pending_frames.front()->u.max_stream_data.id, 0U);
        EXPECT_EQ(space.pending_frames.front()->u.max_stream_data.limit, 14U);
    });
}

TEST(QuicConnectionTest, RejectsPassiveStreamWhenConnectionOpsIsMissing) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicStreamFrame frame{};
        frame.stream_id = 0;

        auto received = conn.recv_stream_frame(frame, {});

        EXPECT_FALSE(received.has_value());
        EXPECT_EQ(received.error(), fiber::common::IoErr::NotSupported);
        EXPECT_EQ(conn.active_stream_count(), 0U);
    });
}

TEST(QuicConnectionTest, UsesConnectionOpsToCreatePeerStreamOnce) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicStreamFrame frame{};
        frame.stream_id = 0;
        frame.length = 3;

        auto first = conn.recv_stream_frame(frame, slice_of("abc"));
        auto duplicate = conn.recv_stream_frame(frame, slice_of("abc"));

        ASSERT_TRUE(first.has_value());
        ASSERT_TRUE(duplicate.has_value());
        EXPECT_EQ(state.calls, 1U);
        EXPECT_EQ(state.last_created_stream_id, 0U);
        EXPECT_EQ(state.last_stream_id, 0U);
        EXPECT_EQ(conn.active_stream_count(), 1U);
    });
}

TEST(QuicConnectionTest, RejectsPeerStreamWhenConnectionOpsReturnsEmptyLease) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        state.return_empty = true;
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        options.owner = &state;
        options.ops.create_peer_stream = create_stream_record;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicStreamFrame frame{};
        frame.stream_id = 0;

        auto received = conn.recv_stream_frame(frame, {});

        EXPECT_FALSE(received.has_value());
        EXPECT_EQ(received.error(), fiber::common::IoErr::NoMem);
        EXPECT_EQ(state.calls, 1U);
        EXPECT_EQ(state.last_created_stream_id, 0U);
        EXPECT_EQ(conn.find_stream(0), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 0U);
    });
}

TEST(QuicConnectionTest, ConnectionOpsCanCreateAndRetainRetiredResetStream) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        options.owner = &state;
        options.ops.create_peer_stream = create_stream_retain;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicResetStreamFrame reset{};
        reset.id = 0;
        reset.error_code = 7;
        reset.final_size = 0;

        auto received = conn.recv_reset_stream_frame(reset);

        ASSERT_TRUE(received.has_value());
        ASSERT_TRUE(state.lease);
        EXPECT_EQ(state.calls, 1U);
        EXPECT_EQ(state.last_created_stream_id, 0U);
        EXPECT_EQ(state.lease->stream_id(), 0U);
        EXPECT_TRUE(state.lease->reset_received());
        EXPECT_EQ(state.lease->reset_error_code(), 7U);
        // RESET_STREAM ends the recv side of this bidi stream but does not retire it
        // (send side still open). close() retires it while the app-held lease keeps
        // the object alive.
        EXPECT_TRUE(state.lease->attached_to_connection());
        state.lease->close();
        EXPECT_FALSE(state.lease->attached_to_connection());
        EXPECT_EQ(conn.active_stream_count(), 0U);
        state.lease.reset();
    });
}

TEST(QuicConnectionTest, PeerStreamRejectedAtCreateIsTreatedAsGoneWithoutAllocation) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        std::uint32_t reject_calls = 0;
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        options.owner = &reject_calls;
        options.ops.create_peer_stream = [](void *owner, std::uint64_t /*stream_id*/,
                                            fiber::quic::QuicConnection & /*conn*/) noexcept {
            ++(*static_cast<std::uint32_t *>(owner));
            return fiber::quic::QuicPeerStreamResult::reject(0x010b);
        };
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        // QuicPeerStreamResult::reject() retires the stream without allocating
        // a QuicStream, queues STOP_SENDING (+ RESET_STREAM for bidi), and marks
        // the stream gone so every frame that implicitly opens it drops cleanly.
        fiber::quic::QuicStreamFrame stream_frame{};
        stream_frame.stream_id = 0;
        stream_frame.fin = true;
        EXPECT_TRUE(conn.recv_stream_frame(stream_frame, {}).has_value());
        EXPECT_TRUE(conn.recv_reset_stream_frame({.id = 4, .error_code = 7, .final_size = 0}).has_value());
        EXPECT_TRUE(conn.recv_stop_sending_frame({.id = 8, .error_code = 7}).has_value());
        EXPECT_TRUE(conn.recv_max_stream_data_frame({.id = 12, .limit = 1024}).has_value());
        // Peer uni stream 2: must queue STOP_SENDING only (no RESET_STREAM).
        fiber::quic::QuicStreamFrame uni_frame{};
        uni_frame.stream_id = 2;
        uni_frame.fin = true;
        EXPECT_TRUE(conn.recv_stream_frame(uni_frame, {}).has_value());

        EXPECT_EQ(reject_calls, 5U);
        EXPECT_FALSE(conn.closing());
        EXPECT_EQ(conn.close_error(), fiber::quic::QuicErrorCode::NoError);
        EXPECT_EQ(conn.active_stream_count(), 0U);
        EXPECT_EQ(count_pending_frame_type(conn, fiber::quic::QuicFrameType::StopSending), 5U);
        EXPECT_EQ(count_pending_frame_type(conn, fiber::quic::QuicFrameType::ResetStream), 4U);
        for (std::uint64_t id: {0U, 2U, 4U, 8U, 12U}) {
            EXPECT_EQ(conn.find_stream(id), nullptr) << id;
        }
    });
}

TEST(QuicConnectionTest, RecvFinStreamRetiresAfterDataIsTaken) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        // Stream 2 is a peer-initiated unidirectional stream (server role): only the
        // recv direction applies, so recv_done retires it. The natural trigger is a
        // FIN frame arriving once the app has consumed all buffered data: at recv
        // time finished() holds, so on_stream_data_recv retires the stream.
        constexpr std::uint64_t kStreamId = 2;
        fiber::quic::QuicStreamFrame data{};
        data.stream_id = kStreamId;
        data.length = 3;
        ASSERT_TRUE(conn.recv_stream_frame(data, slice_of("abc")).has_value());
        auto *stream = conn.find_stream(kStreamId);
        ASSERT_NE(stream, nullptr);
        auto retained_stream = stream->lease();
        EXPECT_FALSE(stream->has_final_size());

        fiber::mem::IoBufChain out;
        auto taken = stream->try_read(3, out);
        ASSERT_TRUE(taken.has_value());
        EXPECT_EQ(*taken, 3U);
        EXPECT_EQ(out.readable_bytes(), 3U);
        // Not retired yet: no FIN has arrived.
        EXPECT_NE(conn.find_stream(kStreamId), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 1U);

        fiber::quic::QuicStreamFrame fin{};
        fin.stream_id = kStreamId;
        fin.has_offset = true;
        fin.offset = 3; // final_size == already-consumed offset
        fin.fin = true;
        ASSERT_TRUE(conn.recv_stream_frame(fin, {}).has_value());
        EXPECT_TRUE(retained_stream->has_final_size());
        EXPECT_EQ(retained_stream->final_size(), 3U);
        // recv_done → peer-uni retires.
        EXPECT_EQ(conn.find_stream(kStreamId), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 0U);

        auto duplicate = conn.recv_stream_frame(fin, {});
        EXPECT_TRUE(duplicate.has_value());
        EXPECT_EQ(conn.active_stream_count(), 0U);

        fiber::quic::QuicStreamFrame conflicting{};
        conflicting.stream_id = kStreamId;
        conflicting.length = 4;
        conflicting.fin = true;
        auto ignored_conflict = conn.recv_stream_frame(conflicting, slice_of("abcd"));
        EXPECT_TRUE(ignored_conflict.has_value());
        EXPECT_EQ(conn.find_stream(kStreamId), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 0U);
        EXPECT_EQ(state.calls, 1U);
    });
}

TEST(QuicConnectionTest, BidiStreamNotRetiredUntilBothDirectionsDone) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        // Stream 0 is a peer-initiated bidirectional stream (server role): both recv
        // and send must be done. Recv finishing alone must NOT retire, or the app
        // could no longer write a response (conn_ would be detached).
        constexpr std::uint64_t kStreamId = 0;
        fiber::quic::QuicStreamFrame frame{};
        frame.stream_id = kStreamId;
        frame.length = 3;
        frame.fin = true;

        auto received = conn.recv_stream_frame(frame, slice_of("abc"));
        ASSERT_TRUE(received.has_value());
        auto *stream = conn.find_stream(kStreamId);
        ASSERT_NE(stream, nullptr);

        fiber::mem::IoBufChain out;
        auto taken = stream->try_read(3, out);
        ASSERT_TRUE(taken.has_value());
        EXPECT_EQ(*taken, 3U);

        // recv_done but send side never closed → must stay attached.
        EXPECT_NE(conn.find_stream(kStreamId), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 1U);

        // Forcing the stream closed retires it (closed_ escape hatch).
        stream->close();
        EXPECT_EQ(conn.find_stream(kStreamId), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 0U);
    });
}

TEST(QuicConnectionTest, PeerUniStreamWithDataAndFinRetiresWhenTryReadReachesEof) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        constexpr std::uint64_t kStreamId = 2;

        fiber::quic::QuicStreamFrame frame{};
        frame.stream_id = kStreamId;
        frame.length = 3;
        frame.fin = true;
        ASSERT_TRUE(conn.recv_stream_frame(frame, slice_of("abc")).has_value());
        auto *stream = conn.find_stream(kStreamId);
        ASSERT_NE(stream, nullptr);
        auto lease = stream->lease();
        EXPECT_EQ(conn.active_stream_count(), 1U);

        fiber::mem::IoBufChain partial;
        auto first = lease->try_read(2, partial);
        ASSERT_TRUE(first.has_value());
        EXPECT_EQ(*first, 2U);
        EXPECT_FALSE(partial.complete());
        EXPECT_NE(conn.find_stream(kStreamId), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 1U);

        fiber::mem::IoBufChain rest;
        auto second = lease->try_read(4, rest);
        ASSERT_TRUE(second.has_value());
        EXPECT_EQ(*second, 1U);
        EXPECT_TRUE(rest.complete());
        EXPECT_EQ(conn.find_stream(kStreamId), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 0U);
    });
}

TEST(QuicConnectionTest, PeerUniStreamWithDataAndFinRetiresWhenAsyncReadReachesEof) {
    ::fiber::test::run_in_quic_loop_task([&](fiber::event::EventLoop &) -> fiber::async::Task<void> {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        constexpr std::uint64_t kStreamId = 2;

        fiber::quic::QuicStreamFrame frame{};
        frame.stream_id = kStreamId;
        frame.length = 3;
        frame.fin = true;
        EXPECT_TRUE(conn.recv_stream_frame(frame, slice_of("abc")).has_value());
        auto *stream = conn.find_stream(kStreamId);
        EXPECT_NE(stream, nullptr);
        if (stream == nullptr) {
            co_return;
        }
        auto lease = stream->lease();

        fiber::mem::IoBufChain out;
        auto taken = co_await fiber::test::quic_stream_read(*lease, 8, out);
        EXPECT_TRUE(taken.has_value());
        if (taken.has_value()) {
            EXPECT_EQ(*taken, 3U);
        }
        EXPECT_TRUE(out.complete());
        EXPECT_EQ(conn.find_stream(kStreamId), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 0U);
        co_return;
    });
}

TEST(QuicConnectionTest, ZeroByteFinPeerUniStreamReturnsEofAfterAutoRetire) {
    ::fiber::test::run_in_quic_loop_task([&](fiber::event::EventLoop &) -> fiber::async::Task<void> {
        struct CaptureState {
            fiber::quic::QuicStream::Lease captured{};
        } capture{};

        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        options.owner = &capture;
        options.ops.create_peer_stream = [](void *owner, std::uint64_t, fiber::quic::QuicConnection &) noexcept {
            auto lease = make_test_stream();
            static_cast<CaptureState *>(owner)->captured = lease->lease();
            return fiber::quic::QuicPeerStreamResult::accept(std::move(lease));
        };
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        fiber::quic::QuicStreamFrame fin{};
        fin.stream_id = 2;
        fin.fin = true;
        EXPECT_TRUE(conn.recv_stream_frame(fin, {}).has_value());
        EXPECT_EQ(conn.find_stream(2), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 0U);
        EXPECT_TRUE(static_cast<bool>(capture.captured));
        if (!capture.captured) {
            co_return;
        }

        fiber::mem::IoBufChain sync_out;
        auto sync_read = capture.captured->try_read(64, sync_out);
        EXPECT_TRUE(sync_read.has_value());
        if (sync_read.has_value()) {
            EXPECT_EQ(*sync_read, 0U);
        }
        EXPECT_TRUE(sync_out.complete());

        fiber::mem::IoBufChain async_out;
        auto async_read = co_await fiber::test::quic_stream_read(*capture.captured, 64, async_out);
        EXPECT_TRUE(async_read.has_value());
        if (async_read.has_value()) {
            EXPECT_EQ(*async_read, 0U);
        }
        EXPECT_TRUE(async_out.complete());
        co_return;
    });
}

TEST(QuicConnectionTest, BidiStreamRetiresOnTryReadEofAfterSendAlreadyAcked) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        constexpr std::uint64_t kStreamId = 0;

        fiber::quic::QuicStreamFrame frame{};
        frame.stream_id = kStreamId;
        frame.length = 3;
        frame.fin = true;
        ASSERT_TRUE(conn.recv_stream_frame(frame, slice_of("abc")).has_value());
        auto *stream = conn.find_stream(kStreamId);
        ASSERT_NE(stream, nullptr);
        auto lease = stream->lease();

        ASSERT_TRUE(lease->try_write(fiber::mem::IoBuf{}, true).has_value());
        conn.drop_stream_send_ticket(kStreamId);
        ASSERT_TRUE(conn.on_stream_send_acked(kStreamId, 0, 0, true).has_value());
        EXPECT_NE(conn.find_stream(kStreamId), nullptr);

        fiber::mem::IoBufChain out;
        auto taken = lease->try_read(8, out);
        ASSERT_TRUE(taken.has_value());
        EXPECT_EQ(*taken, 3U);
        EXPECT_TRUE(out.complete());
        EXPECT_EQ(conn.find_stream(kStreamId), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 0U);
    });
}

TEST(QuicConnectionTest, LocalUniAndRecvDoneBidiStreamsRetireOnReset) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        options.max_local_unidirectional_streams = 4;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        ASSERT_TRUE(conn.mark_established());

        auto uni = conn.try_attach_local_stream(make_test_stream(), fiber::quic::QuicStreamType::Unidirectional);
        ASSERT_TRUE(uni.has_value());
        const std::uint64_t uni_id = (*uni)->stream_id();
        auto uni_lease = (*uni)->lease();
        ASSERT_TRUE(uni_lease->reset(9).has_value());
        EXPECT_EQ(conn.find_stream(uni_id), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 0U);

        fiber::quic::QuicStreamFrame frame{};
        frame.stream_id = 0;
        frame.length = 3;
        frame.fin = true;
        ASSERT_TRUE(conn.recv_stream_frame(frame, slice_of("abc")).has_value());
        auto *bidi = conn.find_stream(0);
        ASSERT_NE(bidi, nullptr);
        auto bidi_lease = bidi->lease();
        fiber::mem::IoBufChain out;
        ASSERT_TRUE(bidi_lease->try_read(8, out).has_value());
        EXPECT_NE(conn.find_stream(0), nullptr);

        ASSERT_TRUE(bidi_lease->reset(11).has_value());
        EXPECT_EQ(conn.find_stream(0), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 0U);
        EXPECT_TRUE(bidi_lease->stop_read(11).has_value());
    });
}

TEST(QuicConnectionTest, ResetStreamCountsFinalSizeGrowthForConnectionFlowControl) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        options.recv_flow.conn_recv_limit = 10;
        options.recv_flow.conn_recv_low_water = 0;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicStreamFrame data{};
        data.stream_id = 0;
        data.offset = 5;
        data.has_offset = true;
        data.length = 1;
        fiber::quic::QuicResetStreamFrame reset{};
        reset.id = 0;
        reset.error_code = 42;
        reset.final_size = 10;

        auto received = conn.recv_stream_frame(data, slice_of("x"));
        auto reset_result = conn.recv_reset_stream_frame(reset);

        ASSERT_TRUE(received.has_value());
        ASSERT_TRUE(reset_result.has_value());
        EXPECT_EQ(conn.recv_data_consumed(), 10U);
    });
}

TEST(QuicConnectionTest, StopReadQueuesStopSendingFrame) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicStreamFrame frame{};
        frame.stream_id = 0;

        ASSERT_TRUE(conn.recv_stream_frame(frame, {}).has_value());
        auto *stream = conn.find_stream(0);
        ASSERT_NE(stream, nullptr);

        auto stopped = stream->stop_read(7);

        ASSERT_TRUE(stopped.has_value());
        auto &space = conn.application_space();
        ASSERT_NE(space.pending_frames.front(), nullptr);
        EXPECT_EQ(space.pending_frames.front()->type, fiber::quic::QuicFrameType::StopSending);
        EXPECT_EQ(space.pending_frames.front()->u.stop_sending.id, 0U);
        EXPECT_EQ(space.pending_frames.front()->u.stop_sending.error_code, 7U);
    });
}

TEST(QuicConnectionTest, RemoteStopSendingQueuesResetStreamFrame) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicStreamFrame frame{};
        frame.stream_id = 0;
        ASSERT_TRUE(conn.recv_stream_frame(frame, {}).has_value());
        auto *stream = conn.find_stream(0);
        ASSERT_NE(stream, nullptr);
        SendAbortedCallbackState callback_state;
        ASSERT_EQ(stream->set_send_aborted_callback(&on_send_aborted, &callback_state), fiber::common::IoErr::None);
        EXPECT_FALSE(stream->send_aborted());
        ASSERT_TRUE(stream->try_write(fiber::mem::IoBuf{}, true).has_value());
        fiber::quic::QuicStopSendingFrame stop{};
        stop.id = 0;
        stop.error_code = 9;

        auto stopped = conn.recv_stop_sending_frame(stop);

        ASSERT_TRUE(stopped.has_value());
        EXPECT_TRUE(stream->send_aborted());
        EXPECT_EQ(callback_state.calls, 1U);
        auto &space = conn.application_space();
        const fiber::quic::QuicOutputFrame *reset_frame = nullptr;
        for (const fiber::quic::QuicOutputFrame *pending = space.pending_frames.front(); pending != nullptr;
             pending = space.pending_frames.next_of(*pending)) {
            if (pending->type == fiber::quic::QuicFrameType::ResetStream) {
                reset_frame = pending;
                break;
            }
        }
        ASSERT_NE(reset_frame, nullptr);
        EXPECT_EQ(reset_frame->u.reset_stream.id, 0U);
        EXPECT_EQ(reset_frame->u.reset_stream.error_code, 9U);
        EXPECT_EQ(reset_frame->u.reset_stream.final_size, 0U);

        auto duplicate = conn.recv_stop_sending_frame(stop);
        EXPECT_TRUE(duplicate.has_value());
        EXPECT_EQ(callback_state.calls, 1U);
        EXPECT_EQ(count_pending_frame_type(conn, fiber::quic::QuicFrameType::ResetStream), 1U);
    });
}

TEST(QuicConnectionTest, StopSendingCreatesValidPeerBidirectionalStream) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicStopSendingFrame stop{};
        stop.id = 0;
        stop.error_code = 11;

        auto stopped = conn.recv_stop_sending_frame(stop);

        ASSERT_TRUE(stopped.has_value());
        EXPECT_EQ(state.calls, 1U);
        EXPECT_NE(conn.find_stream(0), nullptr);
        EXPECT_EQ(count_pending_frame_type(conn, fiber::quic::QuicFrameType::ResetStream), 1U);
    });
}

TEST(QuicConnectionTest, StopSendingIgnoresGonePeerStream) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicStreamFrame frame{};
        frame.stream_id = 0;
        ASSERT_TRUE(conn.recv_stream_frame(frame, {}).has_value());
        auto *stream = conn.find_stream(0);
        ASSERT_NE(stream, nullptr);
        stream->close();
        ASSERT_EQ(conn.find_stream(0), nullptr);
        const std::size_t reset_count = count_pending_frame_type(conn, fiber::quic::QuicFrameType::ResetStream);

        fiber::quic::QuicStopSendingFrame stop{};
        stop.id = 0;
        stop.error_code = 12;
        auto stopped = conn.recv_stop_sending_frame(stop);

        EXPECT_TRUE(stopped.has_value());
        EXPECT_EQ(conn.find_stream(0), nullptr);
        EXPECT_EQ(count_pending_frame_type(conn, fiber::quic::QuicFrameType::ResetStream), reset_count);
    });
}

TEST(QuicConnectionTest, StopSendingOnUnopenedLocalStreamClosesStreamState) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicStopSendingFrame stop{};
        stop.id = 1;

        auto stopped = conn.recv_stop_sending_frame(stop);

        ASSERT_FALSE(stopped.has_value());
        EXPECT_EQ(stopped.error(), fiber::common::IoErr::Busy);
        EXPECT_TRUE(conn.terminal_closing());
        EXPECT_EQ(conn.close_error(), fiber::quic::QuicErrorCode::StreamStateError);
    });
}

TEST(QuicConnectionTest, StopSendingAbovePeerLimitClosesStreamLimit) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        options.max_peer_bidirectional_streams = 0;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicStopSendingFrame stop{};
        stop.id = 0;

        auto stopped = conn.recv_stop_sending_frame(stop);

        ASSERT_FALSE(stopped.has_value());
        EXPECT_EQ(stopped.error(), fiber::common::IoErr::Busy);
        EXPECT_TRUE(conn.terminal_closing());
        EXPECT_EQ(conn.close_error(), fiber::quic::QuicErrorCode::StreamLimitError);
    });
}

TEST(QuicConnectionTest, MaxStreamDataUpdatesStreamWriteWindow) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicStreamFrame frame{};
        frame.stream_id = 0;
        ASSERT_TRUE(conn.recv_stream_frame(frame, {}).has_value());
        auto *stream = conn.find_stream(0);
        ASSERT_NE(stream, nullptr);
        grant_max_data(conn, 1024);

        auto blocked = stream->try_write(iobuf_of("abc"));
        fiber::quic::QuicMaxStreamDataFrame max_stream_data{};
        max_stream_data.id = 0;
        max_stream_data.limit = 5;
        auto updated = conn.recv_max_stream_data_frame(max_stream_data);
        auto written = stream->try_write(iobuf_of("abc"));

        ASSERT_FALSE(blocked.has_value());
        EXPECT_EQ(blocked.error(), fiber::common::IoErr::WouldBlock);
        ASSERT_TRUE(updated.has_value());
        ASSERT_TRUE(written.has_value());
        EXPECT_EQ(*written, 3U);
    });
}

TEST(QuicConnectionTest, MaxStreamDataCreatesPeerBidirectionalStream) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        grant_max_data(conn, 1024);

        fiber::quic::QuicMaxStreamDataFrame max_stream_data{};
        max_stream_data.id = 0;
        max_stream_data.limit = 5;
        auto updated = conn.recv_max_stream_data_frame(max_stream_data);

        ASSERT_TRUE(updated.has_value());
        auto *stream = conn.find_stream(0);
        ASSERT_NE(stream, nullptr);
        EXPECT_EQ(state.calls, 1U);
        EXPECT_EQ(state.last_created_stream_id, 0U);
        EXPECT_EQ(state.last_stream_id, 0U);

        auto written = stream->try_write(iobuf_of("abc"));
        ASSERT_TRUE(written.has_value());
        EXPECT_EQ(*written, 3U);
    });
}

TEST(QuicConnectionTest, MaxStreamDataBeyondAdvertisedPeerBidirectionalLimitClosesConnection) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        options.max_peer_bidirectional_streams = 1;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        fiber::quic::QuicMaxStreamDataFrame max_stream_data{};
        max_stream_data.id = 4;
        max_stream_data.limit = 5;
        auto updated = conn.recv_max_stream_data_frame(max_stream_data);

        ASSERT_FALSE(updated.has_value());
        EXPECT_EQ(updated.error(), fiber::common::IoErr::Busy);
        EXPECT_EQ(conn.close_error(), fiber::quic::QuicErrorCode::StreamLimitError);
        EXPECT_EQ(state.calls, 0U);
    });
}

TEST(QuicConnectionTest, MaxStreamDataIgnoresGonePeerBidirectionalStream) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicStreamFrame frame{};
        frame.stream_id = 0;
        ASSERT_TRUE(conn.recv_stream_frame(frame, {}).has_value());
        auto *stream = conn.find_stream(0);
        ASSERT_NE(stream, nullptr);
        stream->close();
        ASSERT_EQ(conn.find_stream(0), nullptr);
        ASSERT_EQ(conn.active_stream_count(), 0U);
        ASSERT_EQ(state.calls, 1U);

        fiber::quic::QuicMaxStreamDataFrame max_stream_data{};
        max_stream_data.id = 0;
        max_stream_data.limit = 4096;
        auto updated = conn.recv_max_stream_data_frame(max_stream_data);

        EXPECT_TRUE(updated.has_value());
        EXPECT_FALSE(conn.closing());
        EXPECT_EQ(conn.find_stream(0), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 0U);
        EXPECT_EQ(state.calls, 1U);
    });
}

TEST(QuicConnectionTest, MaxStreamDataIgnoresGoneLocalStreams) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        options.max_local_bidirectional_streams = 4;
        options.max_local_unidirectional_streams = 4;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        ASSERT_TRUE(conn.mark_established());

        auto bidi = conn.try_attach_local_stream(make_test_stream(), fiber::quic::QuicStreamType::Bidirectional);
        ASSERT_TRUE(bidi.has_value());
        const std::uint64_t bidi_id = (*bidi)->stream_id();
        (*bidi)->close();
        ASSERT_EQ(conn.find_stream(bidi_id), nullptr);

        auto uni = conn.try_attach_local_stream(make_test_stream(), fiber::quic::QuicStreamType::Unidirectional);
        ASSERT_TRUE(uni.has_value());
        const std::uint64_t uni_id = (*uni)->stream_id();
        (*uni)->close();
        ASSERT_EQ(conn.find_stream(uni_id), nullptr);

        EXPECT_TRUE(conn.recv_max_stream_data_frame({.id = bidi_id, .limit = 4096}).has_value());
        EXPECT_TRUE(conn.recv_max_stream_data_frame({.id = uni_id, .limit = 4096}).has_value());
        EXPECT_FALSE(conn.closing());
        EXPECT_EQ(conn.find_stream(bidi_id), nullptr);
        EXPECT_EQ(conn.find_stream(uni_id), nullptr);
    });
}

TEST(QuicConnectionTest, MaxStreamDataOnUnopenedLocalStreamClosesStreamState) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        auto updated = conn.recv_max_stream_data_frame({.id = 1, .limit = 4096});

        ASSERT_FALSE(updated.has_value());
        EXPECT_EQ(updated.error(), fiber::common::IoErr::Busy);
        EXPECT_TRUE(conn.terminal_closing());
        EXPECT_EQ(conn.close_error(), fiber::quic::QuicErrorCode::StreamStateError);
    });
}

TEST(QuicConnectionTest, StreamWriteShortWritesToStreamCredit) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());
        grant_max_stream_data(conn, 0, 2);
        grant_max_data(conn, 1024);

        auto written = (*stream)->try_write(iobuf_of("abc"));
        auto blocked = (*stream)->try_write(iobuf_of("c"));

        ASSERT_TRUE(written.has_value());
        EXPECT_EQ(*written, 2U);
        EXPECT_EQ(conn.peer_data_reserved(), 2U);
        ASSERT_FALSE(blocked.has_value());
        EXPECT_EQ(blocked.error(), fiber::common::IoErr::WouldBlock);
    });
}

TEST(QuicConnectionTest, StreamWriteShortWritesToConnectionCredit) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());
        grant_max_stream_data(conn, 0, 1024);
        grant_max_data(conn, 2);

        auto written = (*stream)->try_write(iobuf_of("abc"));
        auto blocked = (*stream)->try_write(iobuf_of("c"));

        ASSERT_TRUE(written.has_value());
        EXPECT_EQ(*written, 2U);
        EXPECT_EQ(conn.peer_data_reserved(), 2U);
        ASSERT_FALSE(blocked.has_value());
        EXPECT_EQ(blocked.error(), fiber::common::IoErr::WouldBlock);
    });
}

TEST(QuicConnectionTest, StreamWriteShortWritesToBufferLimit) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());
        grant_max_stream_data(conn, 0, fiber::quic::kQuicStreamSendDefaultBufferLimit + 4);
        grant_max_data(conn, fiber::quic::kQuicStreamSendDefaultBufferLimit + 4);

        std::string payload(fiber::quic::kQuicStreamSendDefaultBufferLimit + 4, 'x');
        auto written = (*stream)->try_write(iobuf_of(payload));
        auto blocked = (*stream)->try_write(iobuf_of("x"));

        ASSERT_TRUE(written.has_value());
        EXPECT_EQ(*written, fiber::quic::kQuicStreamSendDefaultBufferLimit);
        ASSERT_FALSE(blocked.has_value());
        EXPECT_EQ(blocked.error(), fiber::common::IoErr::WouldBlock);
        EXPECT_EQ(count_pending_frame_type(conn, fiber::quic::QuicFrameType::StreamDataBlocked), 0U);
        EXPECT_EQ(count_pending_frame_type(conn, fiber::quic::QuicFrameType::DataBlocked), 0U);
    });
}

TEST(QuicConnectionTest, StreamWriteQueuesStreamDataBlockedAtStreamLimit) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());
        grant_max_data(conn, 1024);

        auto blocked = (*stream)->try_write(iobuf_of("a"));
        auto duplicate = (*stream)->try_write(iobuf_of("b"));

        ASSERT_FALSE(blocked.has_value());
        EXPECT_EQ(blocked.error(), fiber::common::IoErr::WouldBlock);
        ASSERT_FALSE(duplicate.has_value());
        EXPECT_EQ(duplicate.error(), fiber::common::IoErr::WouldBlock);
        EXPECT_EQ(count_pending_stream_data_blocked(conn, 0, 0), 1U);
        EXPECT_EQ(count_pending_frame_type(conn, fiber::quic::QuicFrameType::DataBlocked), 0U);
    });
}

TEST(QuicConnectionTest, StreamWriteQueuesDataBlockedAtConnectionLimit) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());
        grant_max_stream_data(conn, 0, 1024);

        auto blocked = (*stream)->try_write(iobuf_of("a"));
        auto duplicate = (*stream)->try_write(iobuf_of("b"));

        ASSERT_FALSE(blocked.has_value());
        EXPECT_EQ(blocked.error(), fiber::common::IoErr::WouldBlock);
        ASSERT_FALSE(duplicate.has_value());
        EXPECT_EQ(duplicate.error(), fiber::common::IoErr::WouldBlock);
        EXPECT_EQ(count_pending_data_blocked(conn, 0), 1U);
        EXPECT_EQ(count_pending_frame_type(conn, fiber::quic::QuicFrameType::StreamDataBlocked), 0U);
    });
}

TEST(QuicConnectionTest, StreamWriteQueuesBothBlockedFramesWhenBothLimitsApply) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());

        auto blocked = (*stream)->try_write(iobuf_of("a"));

        ASSERT_FALSE(blocked.has_value());
        EXPECT_EQ(blocked.error(), fiber::common::IoErr::WouldBlock);
        EXPECT_EQ(count_pending_stream_data_blocked(conn, 0, 0), 1U);
        EXPECT_EQ(count_pending_data_blocked(conn, 0), 1U);
    });
}

TEST(QuicConnectionTest, StreamWriteReportsStreamDataBlockedAgainForNewLimit) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());
        grant_max_stream_data(conn, 0, 2);
        grant_max_data(conn, 1024);

        auto first = (*stream)->try_write(iobuf_of("abc"));
        grant_max_stream_data(conn, 0, 4);
        auto second = (*stream)->try_write(iobuf_of("cde"));

        ASSERT_TRUE(first.has_value());
        EXPECT_EQ(*first, 2U);
        ASSERT_TRUE(second.has_value());
        EXPECT_EQ(*second, 2U);
        EXPECT_EQ(count_pending_stream_data_blocked(conn, 0, 2), 1U);
        EXPECT_EQ(count_pending_stream_data_blocked(conn, 0, 4), 1U);
    });
}

TEST(QuicConnectionTest, StreamWriteReportsDataBlockedAgainForNewLimit) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());
        grant_max_stream_data(conn, 0, 1024);
        grant_max_data(conn, 2);

        auto first = (*stream)->try_write(iobuf_of("abc"));
        grant_max_data(conn, 4);
        auto second = (*stream)->try_write(iobuf_of("cde"));

        ASSERT_TRUE(first.has_value());
        EXPECT_EQ(*first, 2U);
        ASSERT_TRUE(second.has_value());
        EXPECT_EQ(*second, 2U);
        EXPECT_EQ(count_pending_data_blocked(conn, 2), 1U);
        EXPECT_EQ(count_pending_data_blocked(conn, 4), 1U);
    });
}

TEST(QuicConnectionTest, LostDataBlockedFrameRequeuesOnlyWhileStillBlocked) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());
        grant_max_stream_data(conn, 0, 1024);
        ASSERT_FALSE((*stream)->try_write(iobuf_of("a")).has_value());

        auto &space = conn.application_space();
        fiber::quic::QuicOutputFrame *frame = space.pending_frames.pop_front();
        ASSERT_NE(frame, nullptr);
        ASSERT_EQ(frame->type, fiber::quic::QuicFrameType::DataBlocked);
        fiber::quic::QuicSentPacket pkt{};
        pkt.packet_number = 0;
        pkt.send_time = fiber::quic::QuicTime{0};
        pkt.set_ack_eliciting(true);
        pkt.sidecar.push_back(*frame);
        ASSERT_TRUE(space.sent_packets.push_back(pkt));
        space.largest_acked_packet_number = 4;
        space.next_packet_number = 5;

        auto lost = fiber::quic::quic_detect_lost(conn, fiber::quic::QuicTime{1000}, nullptr);

        ASSERT_TRUE(lost.has_value());
        EXPECT_TRUE(lost->lost_frames);
        EXPECT_EQ(count_pending_data_blocked(conn, 0), 1U);
    });
}

TEST(QuicConnectionTest, LostDataBlockedFrameDropsAfterConnectionLimitIncreases) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());
        grant_max_stream_data(conn, 0, 1024);
        ASSERT_FALSE((*stream)->try_write(iobuf_of("a")).has_value());

        auto &space = conn.application_space();
        fiber::quic::QuicOutputFrame *frame = space.pending_frames.pop_front();
        ASSERT_NE(frame, nullptr);
        ASSERT_EQ(frame->type, fiber::quic::QuicFrameType::DataBlocked);
        fiber::quic::QuicSentPacket pkt{};
        pkt.packet_number = 0;
        pkt.send_time = fiber::quic::QuicTime{0};
        pkt.set_ack_eliciting(true);
        pkt.sidecar.push_back(*frame);
        ASSERT_TRUE(space.sent_packets.push_back(pkt));
        space.largest_acked_packet_number = 4;
        space.next_packet_number = 5;
        grant_max_data(conn, 1);

        auto lost = fiber::quic::quic_detect_lost(conn, fiber::quic::QuicTime{1000}, nullptr);

        ASSERT_TRUE(lost.has_value());
        EXPECT_FALSE(lost->lost_frames);
        EXPECT_EQ(count_pending_frame_type(conn, fiber::quic::QuicFrameType::DataBlocked), 0U);
    });
}

TEST(QuicConnectionTest, AsyncWriteResumesAfterMaxStreamData) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        fiber::event::EventLoopGroup group(1);
        auto options = server_options_with_factory(state);
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        fiber::quic::QuicConnection conn(endpoint.get(), options);
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());
        grant_max_data(conn, 1024);

        std::promise<WriteResult> done;
        auto future = done.get_future();
        std::atomic<bool> grant_seen{false};

        group.start();
        fiber::async::spawn(group.at(0), [stream = *stream, &done]() { return write_one(stream, &done); });
        fiber::async::spawn(group.at(0), [&conn, &grant_seen]() {
            return grant_max_stream_data_after_delay(&conn, 0, 1, &grant_seen);
        });

        if (future.wait_for(std::chrono::seconds(2)) != std::future_status::ready) {
            group.stop();
            group.join();
            FAIL() << "write did not resume after MAX_STREAM_DATA";
            return;
        }

        WriteResult result = future.get();
        EXPECT_TRUE(grant_seen.load(std::memory_order_relaxed));
        EXPECT_TRUE(result.ok);
        EXPECT_EQ(result.value, 1U);
        group.join();
    });
}


TEST(QuicConnectionTest, AsyncWriteResumesAfterMaxData) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        fiber::event::EventLoopGroup group(1);
        auto options = server_options_with_factory(state);
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        fiber::quic::QuicConnection conn(endpoint.get(), options);
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());
        grant_max_stream_data(conn, 0, 1024);

        std::promise<WriteResult> done;
        auto future = done.get_future();
        std::atomic<bool> grant_seen{false};

        group.start();
        fiber::async::spawn(group.at(0), [stream = *stream, &done]() { return write_one(stream, &done); });
        fiber::async::spawn(group.at(0),
                            [&conn, &grant_seen]() { return grant_max_data_after_delay(&conn, 1, &grant_seen); });

        if (future.wait_for(std::chrono::seconds(2)) != std::future_status::ready) {
            group.stop();
            group.join();
            FAIL() << "write did not resume after MAX_DATA";
            return;
        }

        WriteResult result = future.get();
        EXPECT_TRUE(grant_seen.load(std::memory_order_relaxed));
        EXPECT_TRUE(result.ok);
        EXPECT_EQ(result.value, 1U);
        EXPECT_EQ(conn.peer_data_reserved(), 1U);
        group.join();
    });
}


TEST(QuicConnectionTest, AsyncWriteRequeuesForConnectionWindowAfterMaxStreamData) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        fiber::event::EventLoopGroup group(1);
        auto options = server_options_with_factory(state);
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        fiber::quic::QuicConnection conn(endpoint.get(), options);
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());

        std::promise<WriteResult> done;
        auto future = done.get_future();
        std::atomic<bool> stream_grant_seen{false};
        std::atomic<bool> data_grant_seen{false};

        group.start();
        fiber::async::spawn(group.at(0), [stream = *stream, &done]() { return write_one(stream, &done); });
        fiber::async::spawn(group.at(0), [&conn, &stream_grant_seen]() {
            return grant_max_stream_data_after_delay(&conn, 0, 1, &stream_grant_seen);
        });

        const auto wait_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(1);
        while (!stream_grant_seen.load(std::memory_order_relaxed) && std::chrono::steady_clock::now() < wait_deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        ASSERT_TRUE(stream_grant_seen.load(std::memory_order_relaxed));
        EXPECT_NE(future.wait_for(std::chrono::milliseconds(20)), std::future_status::ready);

        fiber::async::spawn(group.at(0), [&conn, &data_grant_seen]() {
            return grant_max_data_after_delay(&conn, 1, &data_grant_seen);
        });

        if (future.wait_for(std::chrono::seconds(2)) != std::future_status::ready) {
            group.stop();
            group.join();
            FAIL() << "write did not resume after later MAX_DATA";
            return;
        }

        WriteResult result = future.get();
        EXPECT_TRUE(data_grant_seen.load(std::memory_order_relaxed));
        EXPECT_TRUE(result.ok);
        EXPECT_EQ(result.value, 1U);
        EXPECT_EQ(conn.peer_data_reserved(), 1U);
        group.join();
    });
}


TEST(QuicConnectionTest, AsyncWriteTimeoutUnlinksConnectionWindowWaiter) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        fiber::event::EventLoopGroup group(1);
        auto options = server_options_with_factory(state);
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        fiber::quic::QuicConnection conn(endpoint.get(), options);
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());
        grant_max_stream_data(conn, 0, 1);

        std::promise<WriteResult> done;
        auto future = done.get_future();

        group.start();
        fiber::async::spawn(group.at(0), [stream = *stream, &done]() {
            return write_one_with_timeout(stream, std::chrono::milliseconds(20), &done);
        });

        if (future.wait_for(std::chrono::seconds(2)) != std::future_status::ready) {
            group.stop();
            group.join();
            FAIL() << "write did not time out";
            return;
        }

        WriteResult result = future.get();
        EXPECT_FALSE(result.ok);
        EXPECT_EQ(result.error, fiber::common::IoErr::TimedOut);
        group.join();

        grant_max_data(conn, 1);
        EXPECT_EQ(conn.peer_data_reserved(), 0U);
    });
}

TEST(QuicConnectionTest, AsyncWriteCanceledWhileBlockedByConnectionWindow) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        fiber::event::EventLoopGroup group(1);
        auto options = server_options_with_factory(state);
        fiber::test::QuicTestEndpoint endpoint(group.at(0));
        fiber::quic::QuicConnection conn(endpoint.get(), options);
        auto stream = conn.get_or_create_peer_stream(0);
        ASSERT_TRUE(stream.has_value());
        grant_max_stream_data(conn, 0, 1);

        std::promise<WriteResult> done;
        auto future = done.get_future();
        std::atomic<bool> closed{false};

        group.start();
        fiber::async::spawn(group.at(0), [stream = (*stream)->lease(), &done]() mutable {
            return write_one_retained(std::move(stream), &done);
        });
        fiber::async::spawn(group.at(0), [&conn, &closed]() { return mark_closed_after_delay(&conn, &closed); });

        if (future.wait_for(std::chrono::seconds(2)) != std::future_status::ready) {
            group.stop();
            group.join();
            FAIL() << "write was not canceled when the connection closed";
            return;
        }

        WriteResult result = future.get();
        EXPECT_TRUE(closed.load(std::memory_order_relaxed));
        EXPECT_FALSE(result.ok);
        EXPECT_EQ(result.error, fiber::common::IoErr::Canceled);
        group.join();
    });
}


TEST(QuicConnectionTest, ResetStreamCreatesAndRetiresPeerStream) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicResetStreamFrame reset{};
        reset.id = 0;
        reset.error_code = 42;
        reset.final_size = 0;

        auto received = conn.recv_reset_stream_frame(reset);

        ASSERT_TRUE(received.has_value());
        // RESET_STREAM ends the recv side of this bidi stream but does not retire it
        // (the send side is still open). close() retires it.
        ASSERT_NE(conn.find_stream(0), nullptr);
        EXPECT_FALSE(conn.find_stream(0)->send_aborted());
        conn.find_stream(0)->close();
        EXPECT_EQ(conn.find_stream(0), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 0U);

        auto duplicate = conn.recv_reset_stream_frame(reset);
        EXPECT_TRUE(duplicate.has_value());

        reset.final_size = 1;
        auto conflict = conn.recv_reset_stream_frame(reset);
        EXPECT_TRUE(conflict.has_value());
        EXPECT_EQ(conn.find_stream(0), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 0U);
    });
}

TEST(QuicConnectionTest, LowerPeerStreamBelowOpenedWatermarkIsGoneWhenMissing) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        // Open bidi stream 0, receive its FIN. Under the direction-aware retire
        // model a bidi stream is not retired by recv_done alone (the local send
        // side must also close), so close() the stream to retire it.
        fiber::quic::QuicStreamFrame open{};
        open.stream_id = 0;
        ASSERT_TRUE(conn.recv_stream_frame(open, {}).has_value());
        fiber::quic::QuicStreamFrame fin{};
        fin.stream_id = 0;
        fin.fin = true;
        ASSERT_TRUE(conn.recv_stream_frame(fin, {}).has_value());
        ASSERT_EQ(state.calls, 1U);
        ASSERT_NE(conn.find_stream(0), nullptr); // recv_done but not retired (bidi)
        conn.find_stream(0)->close();
        EXPECT_EQ(conn.find_stream(0), nullptr); // retired
        EXPECT_EQ(conn.active_stream_count(), 0U);

        // A late duplicate frame for the now-gone stream 0 is silently dropped
        // (is_gone_peer_stream: seq < opened_count and absent from the table), not
        // re-created and not re-delivered. This is the genuinely-gone path —
        // distinct from an out-of-order gap, whose intermediate streams are now
        // real active streams (see OutOfOrderPeerStreamFrameCreatesImplicit*).
        fiber::quic::QuicStreamFrame late{};
        late.stream_id = 0;
        late.length = 3;
        auto late_received = conn.recv_stream_frame(late, slice_of("xyz"));

        EXPECT_TRUE(late_received.has_value());
        EXPECT_EQ(conn.find_stream(0), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 0U);
        EXPECT_EQ(state.calls, 1U);
    });
}

// RFC 9000 §2.1: a STREAM frame for a higher stream ID that arrives before the
// lower-numbered ones (packet loss / reordering) implicitly opens every
// intermediate stream. They are real active streams — the app is notified of
// each — and frames arriving later for them are delivered, not dropped.
// Previously the gap was marked retired and the intermediate streams were never
// created, causing permanent data loss on lossy links.
TEST(QuicConnectionTest, OutOfOrderPeerStreamFrameCreatesImplicitIntermediates) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        // Stream 8 (seq 2) arrives before streams 0 and 4. nginx creates streams
        // 0, 4, 8 in order and notifies the app for each.
        fiber::quic::QuicStreamFrame frame8{};
        frame8.stream_id = 8;
        frame8.length = 3;
        ASSERT_TRUE(conn.recv_stream_frame(frame8, slice_of("abc")).has_value());

        EXPECT_EQ(state.calls, 3U);
        EXPECT_EQ(state.last_stream_id, 8U);
        EXPECT_NE(conn.find_stream(0), nullptr);
        EXPECT_NE(conn.find_stream(4), nullptr);
        EXPECT_NE(conn.find_stream(8), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 3U);

        // The implicit intermediate stream 4 is open with no data and no final
        // size (nginx sets send/recv_final_size = -1; it is NOT half-closed/FIN'd).
        auto *stream4 = conn.find_stream(4);
        ASSERT_NE(stream4, nullptr);
        EXPECT_FALSE(stream4->has_final_size());
        EXPECT_FALSE(stream4->reset_received());

        // A later STREAM+data frame for the implicit stream 4 is delivered (NOT
        // dropped) — proving the previous data-loss bug is fixed.
        fiber::quic::QuicStreamFrame frame4{};
        frame4.stream_id = 4;
        frame4.length = 3;
        ASSERT_TRUE(conn.recv_stream_frame(frame4, slice_of("xyz")).has_value());

        fiber::mem::IoBufChain out;
        auto delivered = stream4->try_read(3, out);
        ASSERT_TRUE(delivered.has_value());
        EXPECT_EQ(*delivered, 3U);
        EXPECT_EQ(state.calls, 3U); // no new streams notified for the in-order frame
    });
}

TEST(QuicConnectionTest, OutOfOrderPeerStreamFrameCreatesMultipleImplicitIntermediates) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        // Stream 0 opens normally.
        fiber::quic::QuicStreamFrame frame0{};
        frame0.stream_id = 0;
        ASSERT_TRUE(conn.recv_stream_frame(frame0, {}).has_value());
        EXPECT_EQ(state.calls, 1U);

        // Stream 16 (seq 4) arrives out of order: implicit streams 4, 8, 12 are
        // created in addition to 16.
        fiber::quic::QuicStreamFrame frame16{};
        frame16.stream_id = 16;
        ASSERT_TRUE(conn.recv_stream_frame(frame16, {}).has_value());

        EXPECT_EQ(state.calls, 5U); // 0, 4, 8, 12, 16
        EXPECT_EQ(state.last_stream_id, 16U);
        EXPECT_NE(conn.find_stream(0), nullptr);
        EXPECT_NE(conn.find_stream(4), nullptr);
        EXPECT_NE(conn.find_stream(8), nullptr);
        EXPECT_NE(conn.find_stream(12), nullptr);
        EXPECT_NE(conn.find_stream(16), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 5U);
    });
}

// An implicitly-opened stream with no data is open (not half-closed/FIN'd); a
// later FIN or RESET_STREAM on it is honored (nginx delivers later frames for
// implicit streams rather than dropping them).
TEST(QuicConnectionTest, ImplicitlyOpenedPeerStreamIsOpenAndHonorsLaterFinAndReset) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        // Stream 8 (seq 2) arrives first; streams 0 and 4 are implicitly opened.
        fiber::quic::QuicStreamFrame frame8{};
        frame8.stream_id = 8;
        ASSERT_TRUE(conn.recv_stream_frame(frame8, {}).has_value());
        ASSERT_EQ(state.calls, 3U);
        EXPECT_EQ(conn.active_stream_count(), 3U);

        auto *stream4 = conn.find_stream(4);
        ASSERT_NE(stream4, nullptr);
        EXPECT_FALSE(stream4->has_final_size());
        EXPECT_FALSE(stream4->reset_received());

        // A later FIN on the implicit bidi stream 4 is honored: it sets the final
        // size. The stream is not retired by recv_done alone (bidi needs the send
        // side closed too); close() retires it. Had the FIN been dropped, stream 4
        // would still be open with no final size.
        fiber::quic::QuicStreamFrame fin4{};
        fin4.stream_id = 4;
        fin4.fin = true;
        ASSERT_TRUE(conn.recv_stream_frame(fin4, {}).has_value());
        ASSERT_NE(conn.find_stream(4), nullptr);
        conn.find_stream(4)->close();
        EXPECT_EQ(conn.find_stream(4), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 2U);

        // A later RESET_STREAM on the implicit bidi stream 0 is honored likewise.
        fiber::quic::QuicResetStreamFrame reset0{};
        reset0.id = 0;
        reset0.error_code = 7;
        reset0.final_size = 0;
        ASSERT_TRUE(conn.recv_reset_stream_frame(reset0).has_value());
        ASSERT_NE(conn.find_stream(0), nullptr);
        conn.find_stream(0)->close();
        EXPECT_EQ(conn.find_stream(0), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 1U); // only stream 8 remains
    });
}

// nginx's only hard gate on peer stream creation is the advertised max_streams
// (client_max_streams_bidi): a stream at or beyond it is a STREAM_LIMIT_ERROR.
// There is no separate concurrent-active gate that drops gap data — nginx
// creates intermediate streams unconditionally within the advertised limit.
TEST(QuicConnectionTest, ImplicitPeerStreamCreationRespectsAdvertisedStreamLimit) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        options.max_peer_bidirectional_streams = 3; // advertised = concurrent = 3
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        // Stream 8 (seq 2) arrives out of order: implicit 0, 4, 8 — all within the
        // advertised limit (seq 0..2). Created unconditionally.
        fiber::quic::QuicStreamFrame frame8{};
        frame8.stream_id = 8;
        ASSERT_TRUE(conn.recv_stream_frame(frame8, {}).has_value());
        EXPECT_EQ(state.calls, 3U);
        EXPECT_EQ(conn.active_stream_count(), 3U);

        // A further out-of-order stream whose sequence reaches the advertised
        // limit (seq 3 >= advertised 3) is a STREAM_LIMIT_ERROR peer violation:
        // the connection closes (nginx closes here too). The gap is NOT created.
        fiber::quic::QuicStreamFrame over{};
        over.stream_id = 12; // seq 3 >= advertised 3
        EXPECT_FALSE(conn.recv_stream_frame(over, {}).has_value());
        EXPECT_TRUE(conn.terminal_closing());
        EXPECT_EQ(conn.close_error(), fiber::quic::QuicErrorCode::StreamLimitError);
        EXPECT_EQ(state.calls, 3U); // no implicit streams for the over-limit gap
    });
}

TEST(QuicConnectionTest, RetiringPeerStreamQueuesMaxStreamsWithinConcurrentLimit) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        options.max_peer_bidirectional_streams = 4;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        for (std::uint64_t id = 0; id < 16; id += 4) {
            fiber::quic::QuicStreamFrame frame{};
            frame.stream_id = id;
            ASSERT_TRUE(conn.recv_stream_frame(frame, {}).has_value());
        }
        EXPECT_EQ(conn.active_stream_count(), 4U);

        // Retiring one peer stream grows the advertised max_streams (a MAX_STREAMS
        // frame is queued) and frees a concurrent slot, so the next in-range stream
        // can still open. This is the concurrent-active-stream accounting, which is
        // a non-fatal flow-control gate (RFC 9000 §4.6), NOT a peer violation. A
        // bidi stream is retired by closing its send side (recv_done alone is not
        // enough), so close() stream 0 to retire it.
        fiber::quic::QuicStreamFrame fin{};
        fin.stream_id = 0;
        fin.fin = true;
        ASSERT_TRUE(conn.recv_stream_frame(fin, {}).has_value());
        conn.find_stream(0)->close();

        EXPECT_EQ(conn.active_stream_count(), 3U);
        EXPECT_EQ(count_pending_max_streams(conn, fiber::quic::QuicFrameType::MaxStreamsBidi, 5), 1U);

        fiber::quic::QuicStreamFrame in_range{};
        in_range.stream_id = 16; // seq 4 < advertised 5, concurrent slot free
        ASSERT_TRUE(conn.recv_stream_frame(in_range, {}).has_value());
        EXPECT_EQ(conn.active_stream_count(), 4U);

        // A stream ID at or beyond the advertised max_streams is a STREAM_LIMIT_ERROR
        // peer violation (RFC 9000 §4.6): the connection closes immediately rather
        // than silently tolerating the over-limit stream (nginx closes here too).
        fiber::quic::QuicStreamFrame over_advertised{};
        over_advertised.stream_id = 20; // seq 5 >= advertised 5
        EXPECT_FALSE(conn.recv_stream_frame(over_advertised, {}).has_value());
        EXPECT_TRUE(conn.terminal_closing());
        EXPECT_EQ(conn.close_error(), fiber::quic::QuicErrorCode::StreamLimitError);
    });
}

TEST(QuicConnectionTest, PeerBidirectionalAndUnidirectionalStreamLimitsAreIndependent) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        options.max_peer_bidirectional_streams = 1;
        options.max_peer_unidirectional_streams = 1;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        fiber::quic::QuicStreamFrame bidi{};
        bidi.stream_id = 0;
        fiber::quic::QuicStreamFrame uni{};
        uni.stream_id = 2;
        fiber::quic::QuicStreamFrame second_bidi{};
        second_bidi.stream_id = 4;
        fiber::quic::QuicStreamFrame second_uni{};
        second_uni.stream_id = 6;

        EXPECT_TRUE(conn.recv_stream_frame(bidi, {}).has_value());
        EXPECT_TRUE(conn.recv_stream_frame(uni, {}).has_value());
        EXPECT_FALSE(conn.recv_stream_frame(second_bidi, {}).has_value());
        EXPECT_FALSE(conn.recv_stream_frame(second_uni, {}).has_value());
        EXPECT_EQ(conn.active_stream_count(), 2U);
    });
}

TEST(QuicConnectionTest, RecvMaxStreamsUpdatesLocalStreamLimitAndIgnoresLowerValues) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Client;
        options.max_local_bidirectional_streams = 1;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        auto first = conn.next_local_stream_id(fiber::quic::QuicStreamType::Bidirectional);
        auto blocked = conn.next_local_stream_id(fiber::quic::QuicStreamType::Bidirectional);

        ASSERT_TRUE(first.has_value());
        EXPECT_EQ(*first, 0U);
        EXPECT_FALSE(blocked.has_value());
        EXPECT_EQ(blocked.error(), fiber::common::IoErr::Busy);
        EXPECT_EQ(count_pending_streams_blocked(conn, fiber::quic::QuicFrameType::StreamsBlockedBidi, 1), 1U);

        fiber::quic::QuicMaxStreamsFrame max_streams{};
        max_streams.bidirectional = true;
        max_streams.limit = 3;
        ASSERT_TRUE(conn.recv_max_streams_frame(max_streams).has_value());

        auto second = conn.next_local_stream_id(fiber::quic::QuicStreamType::Bidirectional);
        auto third = conn.next_local_stream_id(fiber::quic::QuicStreamType::Bidirectional);
        ASSERT_TRUE(second.has_value());
        ASSERT_TRUE(third.has_value());
        EXPECT_EQ(*second, 4U);
        EXPECT_EQ(*third, 8U);

        max_streams.limit = 2;
        ASSERT_TRUE(conn.recv_max_streams_frame(max_streams).has_value());
        auto still_blocked = conn.next_local_stream_id(fiber::quic::QuicStreamType::Bidirectional);
        EXPECT_FALSE(still_blocked.has_value());
        EXPECT_EQ(still_blocked.error(), fiber::common::IoErr::Busy);
        EXPECT_EQ(count_pending_streams_blocked(conn, fiber::quic::QuicFrameType::StreamsBlockedBidi, 3), 1U);
    });
}

TEST(QuicConnectionTest, RecvStreamsBlockedDoesNotIncreasePeerStreamLimit) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        options.max_peer_bidirectional_streams = 1;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        fiber::quic::QuicStreamFrame first{};
        first.stream_id = 0;
        ASSERT_TRUE(conn.recv_stream_frame(first, {}).has_value());

        fiber::quic::QuicStreamsBlockedFrame blocked{};
        blocked.bidirectional = true;
        blocked.limit = 1;
        ASSERT_TRUE(conn.recv_streams_blocked_frame(blocked).has_value());

        fiber::quic::QuicStreamFrame second{};
        second.stream_id = 4;
        EXPECT_FALSE(conn.recv_stream_frame(second, {}).has_value());
        EXPECT_EQ(count_pending_frame_type(conn, fiber::quic::QuicFrameType::MaxStreamsBidi), 0U);
    });
}

TEST(QuicConnectionTest, RejectsFinalSizeBelowReceivedStreamData) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicStreamFrame data{};
        data.stream_id = 0;
        data.offset = 10;
        data.has_offset = true;
        data.length = 3;
        fiber::quic::QuicStreamFrame fin{};
        fin.stream_id = 0;
        fin.length = 1;
        fin.fin = true;
        fiber::quic::QuicResetStreamFrame reset{};
        reset.id = 0;
        reset.final_size = 5;

        auto received = conn.recv_stream_frame(data, slice_of("abc"));
        ASSERT_TRUE(received.has_value());

        auto fin_conflict = conn.recv_stream_frame(fin, slice_of("x"));
        auto reset_conflict = conn.recv_reset_stream_frame(reset);

        EXPECT_FALSE(fin_conflict.has_value());
        EXPECT_FALSE(reset_conflict.has_value());
    });
}

TEST(QuicConnectionTest, RejectsLocalOrLimitExceededPassiveStreams) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        options.max_peer_bidirectional_streams = 1;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        fiber::quic::QuicStreamFrame server_initiated{};
        server_initiated.stream_id = 1;
        fiber::quic::QuicStreamFrame over_limit{};
        over_limit.stream_id = 4;

        auto local = conn.recv_stream_frame(server_initiated, {});
        auto limited = conn.recv_stream_frame(over_limit, {});

        EXPECT_FALSE(local.has_value());
        EXPECT_FALSE(limited.has_value());
        EXPECT_EQ(conn.active_stream_count(), 0U);
    });
}

// === Peer Connection ID pool (RFC 9000 §5.1, §19.15) ====================

namespace {

fiber::quic::QuicNewConnectionIdFrame make_new_cid_frame(std::uint64_t sequence_number, std::uint64_t retire_prior_to,
                                                         std::initializer_list<std::uint8_t> cid_bytes,
                                                         std::uint8_t token_pattern) {
    fiber::quic::QuicNewConnectionIdFrame frame{};
    frame.sequence_number = sequence_number;
    frame.retire_prior_to = retire_prior_to;
    frame.cid_len = static_cast<std::uint8_t>(cid_bytes.size());
    std::size_t i = 0;
    for (std::uint8_t byte: cid_bytes) {
        frame.cid[i++] = byte;
    }
    for (std::size_t j = 0; j < fiber::quic::kStatelessResetTokenLength; ++j) {
        frame.stateless_reset_token[j] = static_cast<std::uint8_t>(token_pattern ^ static_cast<std::uint8_t>(j));
    }
    return frame;
}

fiber::quic::QuicConnection::Options peer_pool_options() {
    fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
    options.role = fiber::quic::QuicConnectionRole::Client;
    options.local_addr = loopback(4433);
    options.remote_addr = loopback(5555);
    options.remote_connection_id = cid_from({0x10, 0x20, 0x30, 0x40});
    return options;
}

std::size_t count_pending_retire_for(const fiber::quic::QuicConnection &conn, std::uint64_t sequence_number) {
    const auto &space = conn.application_space();
    std::size_t count = 0;
    for (const fiber::quic::QuicOutputFrame *frame = space.pending_frames.front(); frame != nullptr;
         frame = space.pending_frames.next_of(*frame)) {
        if (frame->type == fiber::quic::QuicFrameType::RetireConnectionId &&
            frame->u.retire_connection_id.sequence_number == sequence_number) {
            ++count;
        }
    }
    return count;
}

} // namespace

TEST(QuicConnectionTest, PeerCidPoolInstallsNewConnectionIdFrame) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), peer_pool_options());
        auto frame = make_new_cid_frame(1, 0, {0xaa, 0xbb, 0xcc, 0xdd}, 0x42);

        auto result = conn.recv_new_connection_id_frame(frame);

        ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
        EXPECT_FALSE(*result);
        EXPECT_EQ(count_pending_retire_for(conn, 1), 0U);
    });
}

TEST(QuicConnectionTest, PeerCidPoolIgnoresRetransmittedNewConnectionId) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), peer_pool_options());
        auto frame = make_new_cid_frame(1, 0, {0xaa, 0xbb, 0xcc, 0xdd}, 0x42);

        ASSERT_TRUE(conn.recv_new_connection_id_frame(frame).has_value());
        auto second = conn.recv_new_connection_id_frame(frame);

        ASSERT_TRUE(second.has_value());
        EXPECT_FALSE(*second);
    });
}

TEST(QuicConnectionTest, PeerCidPoolRejectsConflictingDuplicateSeqnum) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), peer_pool_options());
        ASSERT_TRUE(conn.recv_new_connection_id_frame(make_new_cid_frame(1, 0, {0xaa, 0xbb}, 0x42)).has_value());

        auto conflict = conn.recv_new_connection_id_frame(make_new_cid_frame(1, 0, {0x11, 0x22}, 0x42));

        EXPECT_FALSE(conflict.has_value());
        EXPECT_EQ(static_cast<std::uint64_t>(conn.close_error()),
                  static_cast<std::uint64_t>(fiber::quic::QuicErrorCode::ProtocolViolation));
    });
}

TEST(QuicConnectionTest, PeerCidPoolRejectsZeroLengthCid) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), peer_pool_options());
        fiber::quic::QuicNewConnectionIdFrame frame{};
        frame.sequence_number = 1;
        frame.cid_len = 0;

        auto result = conn.recv_new_connection_id_frame(frame);

        EXPECT_FALSE(result.has_value());
        EXPECT_EQ(static_cast<std::uint64_t>(conn.close_error()),
                  static_cast<std::uint64_t>(fiber::quic::QuicErrorCode::FrameEncodingError));
    });
}

TEST(QuicConnectionTest, PeerCidPoolRejectsRetirePriorToAboveSeqnum) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), peer_pool_options());
        auto bad = make_new_cid_frame(1, 5, {0xaa, 0xbb}, 0x42);

        auto result = conn.recv_new_connection_id_frame(bad);

        EXPECT_FALSE(result.has_value());
        EXPECT_EQ(static_cast<std::uint64_t>(conn.close_error()),
                  static_cast<std::uint64_t>(fiber::quic::QuicErrorCode::FrameEncodingError));
    });
}

TEST(QuicConnectionTest, PeerCidPoolImmediatelyRetiresBelowMaxRetiredSeqnum) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), peer_pool_options());
        // Bump max_retired_remote_seq_ to 3 via a frame with seq=5, retire_prior_to=3.
        ASSERT_TRUE(conn.recv_new_connection_id_frame(make_new_cid_frame(5, 3, {0x55, 0x55}, 0x42)).has_value());

        // A late NEW_CONNECTION_ID with seq=2 (< 3) MUST be acked with RETIRE.
        auto result = conn.recv_new_connection_id_frame(make_new_cid_frame(2, 0, {0x22, 0x22}, 0x33));

        ASSERT_TRUE(result.has_value());
        EXPECT_TRUE(*result);
        EXPECT_EQ(count_pending_retire_for(conn, 2), 1U);
    });
}

TEST(QuicConnectionTest, PeerCidPoolAppliesRetirePriorToAndQueuesRetires) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), peer_pool_options());
        ASSERT_TRUE(conn.recv_new_connection_id_frame(make_new_cid_frame(1, 0, {0xa1, 0xb1}, 0x11)).has_value());
        ASSERT_TRUE(conn.recv_new_connection_id_frame(make_new_cid_frame(2, 0, {0xa2, 0xb2}, 0x22)).has_value());

        auto result = conn.recv_new_connection_id_frame(make_new_cid_frame(3, 2, {0xa3, 0xb3}, 0x33));

        ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
        EXPECT_TRUE(*result);
        // seq 0 (initial DCID, in pool, bound to active path) and seq 1 are < 2 and must retire.
        EXPECT_EQ(count_pending_retire_for(conn, 0), 1U);
        EXPECT_EQ(count_pending_retire_for(conn, 1), 1U);
        EXPECT_EQ(count_pending_retire_for(conn, 2), 0U);
        EXPECT_EQ(count_pending_retire_for(conn, 3), 0U);
    });
}

TEST(QuicConnectionTest, PeerCidPoolSwitchesActivePathToReplacementOnRetire) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), peer_pool_options());
        // Provide a replacement CID, then ask to retire seq=0 (the active path's CID).
        auto replacement = make_new_cid_frame(1, 0, {0xaa, 0xbb, 0xcc}, 0x42);
        ASSERT_TRUE(conn.recv_new_connection_id_frame(replacement).has_value());

        // Frame with seq=2 and retire_prior_to=1 retires seq=0 (active).
        auto migrate = make_new_cid_frame(2, 1, {0x77, 0x88}, 0x99);
        auto result = conn.recv_new_connection_id_frame(migrate);

        ASSERT_TRUE(result.has_value());
        EXPECT_TRUE(*result);
        auto *path = conn.active_path();
        ASSERT_NE(path, nullptr);
        EXPECT_EQ(path->remote_connection_id_sequence, 1U);
        ASSERT_EQ(path->remote_connection_id.size(), 3U);
        EXPECT_EQ(path->remote_connection_id.data()[0], 0xaa);
        EXPECT_EQ(conn.remote_connection_id().size(), 3U);
        EXPECT_EQ(conn.remote_connection_id().data()[0], 0xaa);
    });
}

TEST(QuicConnectionTest, PeerCidPoolEnforcesActiveConnectionIdLimit) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        auto options = peer_pool_options();
        // Connection's advertised active_connection_id_limit defaults to 4 — pool
        // contains slot 0 plus up to 3 more. Push past the limit.
        options.transport.active_connection_id_limit = 3;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        ASSERT_TRUE(conn.recv_new_connection_id_frame(make_new_cid_frame(1, 0, {0x01}, 0x11)).has_value());
        ASSERT_TRUE(conn.recv_new_connection_id_frame(make_new_cid_frame(2, 0, {0x02}, 0x22)).has_value());
        // pool now holds {0, 1, 2} == limit. Next one violates the bound.
        auto fourth = conn.recv_new_connection_id_frame(make_new_cid_frame(3, 0, {0x03}, 0x33));

        EXPECT_FALSE(fourth.has_value());
        EXPECT_EQ(static_cast<std::uint64_t>(conn.close_error()),
                  static_cast<std::uint64_t>(fiber::quic::QuicErrorCode::ConnectionIdLimitError));
    });
}

TEST(QuicConnectionTest, PeerCidPoolRetransmitsRetireOnlyWhenSlotEvicted) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), peer_pool_options());
        ASSERT_TRUE(conn.recv_new_connection_id_frame(make_new_cid_frame(1, 0, {0xaa}, 0x11)).has_value());

        // While the slot is still in the pool, a lost RETIRE for seq=1 would be
        // redundant (the peer will re-issue via NEW_CONNECTION_ID).
        EXPECT_FALSE(conn.should_retransmit_retire_connection_id(1));

        // Trigger retire of seq=1 by issuing a frame with retire_prior_to > 1.
        ASSERT_TRUE(conn.recv_new_connection_id_frame(make_new_cid_frame(2, 2, {0xbb}, 0x22)).has_value());
        EXPECT_TRUE(conn.should_retransmit_retire_connection_id(1));
    });
}

namespace {

template<class T>
auto start_pending_task(fiber::async::Task<T> &task) {
    // std::move only binds the rvalue-qualified operator co_await; task keeps
    // owning the frame.
    auto handle = std::move(task).operator co_await().handle;
    handle.promise().set_continuation(std::noop_coroutine());
    handle.resume();
    return handle;
}

void exercise_completed_writer() {
    fiber::event::EventLoop loop;
    fiber::async::spawn(loop, [&]() -> fiber::async::DetachedTask {
        StreamCallbackState state;
        auto options = server_options_with_factory(state);
        fiber::test::QuicTestEndpoint endpoint(loop);
        fiber::quic::QuicConnection conn(endpoint.get(), options);
        auto a = conn.get_or_create_peer_stream(0);
        auto b = conn.get_or_create_peer_stream(4);
        EXPECT_TRUE(a);
        EXPECT_TRUE(b);
        grant_max_stream_data(conn, 0, 10);
        grant_max_stream_data(conn, 4, 10);
        auto writing = fiber::test::quic_stream_write(**a, "a", 1);
        auto pending = start_pending_task(writing);
        EXPECT_FALSE(pending.done());
        grant_max_data(conn, 1);
        EXPECT_TRUE((*b)->try_write("b", 1));
        // A's completed waiter still occupies the stream slot until it resumes.
        // A second stream-credit update must not put it back on the window list.
        grant_max_stream_data(conn, 0, 11);
        grant_max_data(conn, 2);
        co_await fiber::async::sleep(std::chrono::milliseconds(10));
        EXPECT_TRUE(pending.done());
        if (pending.done()) {
            EXPECT_TRUE(pending.promise().result());
        }
        loop.stop();
    });
    loop.run();
}

} // namespace

TEST(QuicConnectionDeathTest, CompletedWriterDoesNotReenterConnectionWindowQueue) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        // Bound the child process even if a regression spins the event loop forever.
        ASSERT_EXIT(
                {
                    alarm(5);
                    exercise_completed_writer();
                    std::_Exit(::testing::Test::HasFailure() ? 1 : 0);
                },
                ::testing::ExitedWithCode(0), "");
    });
}

TEST(QuicConnectionTest, GracefulStateObserverCanCloseImmediatelyWithoutOverwritingDeadline) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoop loop;
        fiber::async::spawn(loop, [&]() -> fiber::async::DetachedTask {
            auto options = fiber::test::quic_options();
            fiber::test::QuicTestEndpoint endpoint(loop);
            options.ops.on_state_change = [](void *, fiber::quic::QuicConnection &conn) noexcept {
                if (conn.state() == fiber::quic::QuicConnectionState::GracefulClosing) {
                    EXPECT_TRUE(conn.close_timer_armed());
                    conn.close_immediately();
                }
                if (conn.state() == fiber::quic::QuicConnectionState::Closed) {
                    EXPECT_EQ(conn.active_stream_count(), 0U);
                    EXPECT_FALSE(conn.close_timer_armed());
                }
            };
            fiber::quic::QuicConnection conn(endpoint.get(), options);
            EXPECT_TRUE(conn.mark_established());
            EXPECT_TRUE(conn.try_attach_local_stream(make_test_stream(), fiber::quic::QuicStreamType::Bidirectional));
            conn.shutdown(fiber::quic::QuicErrorCode::NoError, 0, std::chrono::seconds(5));
            co_await fiber::async::sleep(std::chrono::milliseconds(20));
            EXPECT_EQ(conn.state(), fiber::quic::QuicConnectionState::Closed);
            loop.stop();
        });
        loop.run();
    });
}

TEST(QuicConnectionTest, CloseImmediatelyCutsDrainingPeriodShort) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoop loop;
        fiber::async::spawn(loop, [&]() -> fiber::async::DetachedTask {
            auto options = fiber::test::quic_options();
            fiber::test::QuicTestEndpoint endpoint(loop);
            fiber::quic::QuicConnection conn(endpoint.get(), options);
            EXPECT_TRUE(conn.mark_established());
            conn.begin_draining();
            EXPECT_EQ(conn.state(), fiber::quic::QuicConnectionState::Draining);
            EXPECT_TRUE(conn.close_timer_armed());
            const fiber::quic::QuicCloseInfo draining_info = conn.close_info();

            // Draining sends nothing, so the close info is unchanged; only the
            // 3*PTO wait collapses to the next loop turn.
            conn.close_immediately(fiber::quic::QuicErrorCode::InternalError);
            EXPECT_EQ(conn.state(), fiber::quic::QuicConnectionState::Draining);
            EXPECT_EQ(conn.close_info().source, draining_info.source);
            EXPECT_EQ(conn.close_info().error_code, draining_info.error_code);
            EXPECT_EQ(count_pending_frame_type(conn, fiber::quic::QuicFrameType::ConnectionClose), 0U);
            co_await fiber::async::sleep(std::chrono::milliseconds(5));
            EXPECT_EQ(conn.state(), fiber::quic::QuicConnectionState::Closed);
            loop.stop();
        });
        loop.run();
    });
}

TEST(QuicConnectionTest, ClosingObserverSeesAbortedStreamsAndCanEnterDraining) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoop loop;
        fiber::async::spawn(loop, [&]() -> fiber::async::DetachedTask {
            auto options = fiber::test::quic_options();
            fiber::test::QuicTestEndpoint endpoint(loop);
            options.ops.on_state_change = [](void *, fiber::quic::QuicConnection &conn) noexcept {
                if (conn.state() == fiber::quic::QuicConnectionState::Closing) {
                    auto *stream = conn.find_stream(1);
                    EXPECT_NE(stream, nullptr);
                    if (stream != nullptr) {
                        auto written = stream->try_write("x", 1);
                        EXPECT_FALSE(written);
                        EXPECT_EQ(written.error(), fiber::common::IoErr::Canceled);
                    }
                    EXPECT_TRUE(conn.close_timer_armed());
                    conn.begin_draining();
                }
                if (conn.state() == fiber::quic::QuicConnectionState::Draining) {
                    EXPECT_TRUE(conn.close_timer_armed());
                    EXPECT_EQ(count_pending_frame_type(conn, fiber::quic::QuicFrameType::ConnectionClose), 0U);
                }
            };
            fiber::quic::QuicConnection conn(endpoint.get(), options);
            EXPECT_TRUE(conn.mark_established());
            EXPECT_TRUE(conn.try_attach_local_stream(make_test_stream(), fiber::quic::QuicStreamType::Bidirectional));
            conn.close();
            EXPECT_EQ(conn.state(), fiber::quic::QuicConnectionState::Draining);
            loop.stop();
            co_return;
        });
        loop.run();
    });
}

// ---- locally-initiated key update (RFC 9001 §6, request_key_update) ----

namespace {

// Client/server pair with application secrets installed directly, mirroring
// the processor-test harness: real packet codec and real packet processor,
// no loop turns between setup and assertions.
struct KeyUpdateTestContext {
    KeyUpdateTestContext() :
        server_cid(cid_from({0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08})),
        client_cid(cid_from({0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18})),
        client(fiber::test::quic_endpoint(), client_options(server_cid, client_cid)),
        server(fiber::test::quic_endpoint(), server_options(server_cid, client_cid)) {
        for (std::size_t i = 0; i < secret.size(); ++i) {
            secret[i] = static_cast<std::uint8_t>(i + 1);
        }
    }

    [[nodiscard]] bool init_keys() noexcept {
        constexpr auto suite = fiber::quic::QuicCryptoSuite::Aes128GcmSha256;
        const auto install = [&](fiber::quic::QuicConnection &conn, bool write) noexcept {
            return conn.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, write, suite,
                                                  secret.data(), secret.size());
        };
        return install(client, false).has_value() && install(client, true).has_value() &&
               install(server, false).has_value() && install(server, true).has_value();
    }

    // A 1-RTT PING through the real encode path: prepare_application_packet_
    // encryption runs per build, so this is where a pending update must fire.
    [[nodiscard]] fiber::common::IoResult<fiber::quic::QuicPacketEncodeResult> encode_ping() noexcept {
        static constexpr std::array<std::uint8_t, 1> kPing{0x01};
        fiber::quic::QuicPacketEncodeSpec spec{};
        spec.level = fiber::quic::QuicEncryptionLevel::Application;
        spec.dcid = server_cid;
        spec.payload = kPing.data();
        spec.payload_len = kPing.size();
        spec.payload_frame_count = 1;
        spec.payload_ack_eliciting = true;
        return fiber::quic::quic_encode_packet(client, spec, {.data = plaintext.data(), .capacity = plaintext.size()},
                                               datagram.data(), datagram.size());
    }

    [[nodiscard]] fiber::quic::QuicReceivedDatagram received_from_client() noexcept {
        fiber::quic::QuicReceivedDatagram received{};
        received.data = datagram.data();
        received.len = last_packet_len;
        received.peer = loopback(4433);
        received.local = loopback(8443);
        received.ecn = fiber::net::UdpEcn::Ect0;
        received.received_at = std::chrono::steady_clock::now();
        return received;
    }

    static fiber::quic::QuicConnection::Options client_options(const fiber::quic::QuicConnectionId &server_cid,
                                                               const fiber::quic::QuicConnectionId &client_cid) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Client;
        options.local_connection_id = client_cid;
        options.remote_connection_id = server_cid;
        return options;
    }

    static fiber::quic::QuicConnection::Options server_options(const fiber::quic::QuicConnectionId &server_cid,
                                                               const fiber::quic::QuicConnectionId &client_cid) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        options.local_addr = loopback(8443);
        options.remote_addr = loopback(4433);
        options.local_connection_id = server_cid;
        options.remote_connection_id = client_cid;
        return options;
    }

    fiber::quic::QuicConnectionId server_cid{};
    fiber::quic::QuicConnectionId client_cid{};
    std::array<std::uint8_t, 32> secret{};
    fiber::quic::QuicConnection client;
    fiber::quic::QuicConnection server;
    std::array<std::uint8_t, 256> datagram{};
    std::array<std::uint8_t, 256> plaintext{};
    std::size_t last_packet_len = 0;
};

} // namespace

TEST(QuicConnectionTest, RequestKeyUpdateRejectsUnconfirmedOrClosingConnection) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        KeyUpdateTestContext context;
        ASSERT_TRUE(context.init_keys());

        // Handshake not confirmed yet: the request is Invalid and leaves no
        // pending flag behind.
        auto early = context.client.request_key_update();
        ASSERT_FALSE(early.has_value());
        EXPECT_EQ(early.error(), fiber::common::IoErr::Invalid);
        EXPECT_FALSE(context.client.app_crypto().epoch().pending_key_update);

        // Terminal states reject it too (nothing may flip keys again).
        context.client.close();
        EXPECT_TRUE(context.client.closing());
        auto closing = context.client.request_key_update();
        EXPECT_FALSE(closing.has_value());
        EXPECT_EQ(closing.error(), fiber::common::IoErr::Invalid);
        EXPECT_FALSE(context.client.app_crypto().epoch().pending_key_update);
    });
}

TEST(QuicConnectionTest, PendingKeyUpdateFlipsPhaseAtNextPacketBuild) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        KeyUpdateTestContext context;
        ASSERT_TRUE(context.init_keys());
        ASSERT_TRUE(fiber::quic::quic_derive_next_read_key(context.client.app_crypto(), fiber::quic::kQuicV1Spec));
        ASSERT_TRUE(fiber::quic::quic_derive_next_read_key(context.server.app_crypto(), fiber::quic::kQuicV1Spec));
        context.client.confirm_handshake();
        context.server.confirm_handshake();
        // Generation 0 already settled: its first packet was acked and the
        // 3*PTO backoff has expired — the state request_key_update() waits for.
        context.client.app_crypto().epoch().current_write_acked = true;

        ASSERT_TRUE(context.client.request_key_update().has_value());
        EXPECT_TRUE(context.client.app_crypto().epoch().pending_key_update);
        EXPECT_FALSE(context.client.key_phase());
        EXPECT_EQ(context.client.app_crypto().epoch().generation, 0U);

        auto encoded = context.encode_ping();
        ASSERT_TRUE(encoded.has_value()) << static_cast<int>(encoded.error());
        context.last_packet_len = encoded->packet_len;

        // The very packet that carried the request flips the phase.
        EXPECT_EQ(context.client.app_crypto().epoch().generation, 1U);
        EXPECT_TRUE(context.client.key_phase());
        EXPECT_FALSE(context.client.app_crypto().epoch().pending_key_update);
        EXPECT_EQ(context.client.app_crypto().epoch().encrypted_packets, 1U);
        EXPECT_EQ(context.client.app_crypto().epoch().current_write_first_pn, encoded->packet_number);
        EXPECT_TRUE(context.client.app_crypto().next_keys_ready());

        // And the peer authenticates the flip and promotes in turn.
        auto processed = fiber::quic::quic_process_datagram(context.server, context.received_from_client(),
                                                            static_cast<std::uint8_t>(context.server_cid.size()));
        ASSERT_TRUE(processed.has_value()) << static_cast<int>(processed.error());
        EXPECT_EQ(context.server.app_crypto().epoch().generation, 1U);
        EXPECT_TRUE(context.server.key_phase());
    });
}

TEST(QuicConnectionTest, PendingKeyUpdateWaitsForGenerationAckAndBackoff) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        KeyUpdateTestContext context;
        ASSERT_TRUE(context.init_keys());
        ASSERT_TRUE(fiber::quic::quic_derive_next_read_key(context.client.app_crypto(), fiber::quic::kQuicV1Spec));
        context.client.confirm_handshake();

        // Fresh epoch: generation 0 has no acked packet yet, so the request
        // must stay pending past one packet build.
        ASSERT_TRUE(context.client.request_key_update().has_value());
        auto first = context.encode_ping();
        ASSERT_TRUE(first.has_value()) << static_cast<int>(first.error());
        context.last_packet_len = first->packet_len;
        EXPECT_EQ(context.client.app_crypto().epoch().generation, 0U);
        EXPECT_FALSE(context.client.key_phase());
        EXPECT_TRUE(context.client.app_crypto().epoch().pending_key_update);
        EXPECT_EQ(context.client.app_crypto().epoch().current_write_first_pn, first->packet_number);

        // The ACK that settles generation 0 also arms the 3*PTO backoff.
        context.client.app_crypto().epoch().current_write_acked = true;
        context.client.app_crypto().epoch().next_update_not_before =
                std::chrono::steady_clock::now() + std::chrono::seconds(30);
        auto second = context.encode_ping();
        ASSERT_TRUE(second.has_value()) << static_cast<int>(second.error());
        context.last_packet_len = second->packet_len;
        EXPECT_EQ(context.client.app_crypto().epoch().generation, 0U);
        EXPECT_TRUE(context.client.app_crypto().epoch().pending_key_update);

        // Once the backoff expires the next packet build flips the phase.
        context.client.app_crypto().epoch().next_update_not_before = {};
        auto third = context.encode_ping();
        ASSERT_TRUE(third.has_value()) << static_cast<int>(third.error());
        context.last_packet_len = third->packet_len;
        EXPECT_EQ(context.client.app_crypto().epoch().generation, 1U);
        EXPECT_TRUE(context.client.key_phase());
        EXPECT_FALSE(context.client.app_crypto().epoch().pending_key_update);
    });
}

TEST(QuicConnectionTest, PeerKeyUpdateDoesNotCancelPendingLocalRequest) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        KeyUpdateTestContext context;
        ASSERT_TRUE(context.init_keys());
        ASSERT_TRUE(fiber::quic::quic_derive_next_read_key(context.client.app_crypto(), fiber::quic::kQuicV1Spec));
        context.client.confirm_handshake();

        ASSERT_TRUE(context.client.request_key_update().has_value());
        EXPECT_TRUE(context.client.app_crypto().epoch().pending_key_update);

        // The peer flips first: the local request simply re-aims at the new
        // generation instead of being swallowed by the peer's update.
        ASSERT_TRUE(context.client.apply_peer_key_update(4).has_value());
        EXPECT_EQ(context.client.app_crypto().epoch().generation, 1U);
        EXPECT_TRUE(context.client.key_phase());
        EXPECT_TRUE(context.client.app_crypto().epoch().pending_key_update);

        // The peer update reset the ack bookkeeping; settle it and build.
        context.client.app_crypto().epoch().current_write_acked = true;
        auto encoded = context.encode_ping();
        ASSERT_TRUE(encoded.has_value()) << static_cast<int>(encoded.error());
        context.last_packet_len = encoded->packet_len;
        EXPECT_EQ(context.client.app_crypto().epoch().generation, 2U);
        EXPECT_FALSE(context.client.app_crypto().epoch().pending_key_update);
    });
}

TEST(QuicConnectionTest, StopReadAndLateStreamFramesAdvanceConnectionRecvConsumed) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        options.recv_flow.conn_recv_limit = 20;
        options.recv_flow.conn_recv_low_water = 5;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        fiber::quic::QuicStreamFrame first{};
        first.stream_id = 0;
        first.offset = 0;
        first.length = 16;
        ASSERT_TRUE(conn.recv_stream_frame(first, slice_of("0123456789abcdef")).has_value());
        EXPECT_EQ(conn.recv_data_received(), 16U);
        EXPECT_EQ(conn.recv_data_consumed(), 0U);
        EXPECT_EQ(conn.recv_data_limit(), 20U);

        auto *stream = conn.find_stream(0);
        ASSERT_NE(stream, nullptr);
        ASSERT_TRUE(stream->stop_read(9).has_value());
        EXPECT_EQ(conn.recv_data_consumed(), 16U);
        EXPECT_EQ(conn.recv_data_limit(), 36U);

        fiber::quic::QuicStreamFrame late{};
        late.stream_id = 0;
        late.offset = 16;
        late.has_offset = true;
        late.length = 4;
        ASSERT_TRUE(conn.recv_stream_frame(late, slice_of("wxyz")).has_value());
        EXPECT_EQ(conn.recv_data_received(), 20U);
        EXPECT_EQ(conn.recv_data_consumed(), 20U);
    });
}

TEST(QuicConnectionTest, TryWriteChainAfterFinReturnsInvalidWithoutDroppingCallerData) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        ASSERT_TRUE(conn.mark_established().has_value());

        fiber::quic::QuicTransportParams peer_params{};
        peer_params.has_initial_source_connection_id = true;
        peer_params.initial_source_connection_id = options.remote_connection_id;
        peer_params.max_udp_payload_size = 1400;
        peer_params.active_connection_id_limit = 2;
        peer_params.initial_max_data = 4;
        peer_params.initial_max_stream_data_bidi_remote = 4;
        peer_params.initial_max_streams_bidi = 4;
        ASSERT_TRUE(conn.apply_peer_transport_params(peer_params).has_value());

        auto stream = make_test_stream();
        auto attached = conn.try_attach_local_stream(std::move(stream), fiber::quic::QuicStreamType::Bidirectional);
        ASSERT_TRUE(attached.has_value());

        ASSERT_TRUE((*attached)->try_write("ok", 2, true).has_value());

        // Now send window is 2 bytes (< 6 bytes in chain), and FIN was already appended.
        // try_write(chain) must fail with Invalid and keep all 6 bytes + complete flag intact.
        fiber::mem::IoBufChain chain;
        ASSERT_TRUE(chain.append(slice_of("abcdef")));
        chain.mark_complete();
        auto written = (*attached)->try_write(chain);
        ASSERT_FALSE(written.has_value());
        EXPECT_EQ(written.error(), fiber::common::IoErr::Invalid);
        EXPECT_EQ(chain.readable_bytes(), 6U);
        EXPECT_TRUE(chain.complete());
    });
}

TEST(QuicConnectionTest, RecvStreamDataBlockedIgnoresRetiredStreamsAndRejectsUnopenedLocalStream) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        ASSERT_TRUE(conn.mark_established().has_value());

        fiber::quic::QuicTransportParams peer_params{};
        peer_params.has_initial_source_connection_id = true;
        peer_params.initial_source_connection_id = options.remote_connection_id;
        peer_params.max_udp_payload_size = 1400;
        peer_params.active_connection_id_limit = 2;
        peer_params.initial_max_data = 1024;
        peer_params.initial_max_stream_data_bidi_remote = 1024;
        peer_params.initial_max_streams_bidi = 4;
        ASSERT_TRUE(conn.apply_peer_transport_params(peer_params).has_value());

        // Open and retire peer unidirectional stream 2 (0-byte FIN retires immediately).
        fiber::quic::QuicStreamFrame peer_fin{};
        peer_fin.stream_id = 2;
        peer_fin.fin = true;
        ASSERT_TRUE(conn.recv_stream_frame(peer_fin, {}).has_value());
        ASSERT_EQ(conn.find_stream(2), nullptr);

        EXPECT_TRUE(conn.recv_stream_data_blocked_frame({.id = 2, .limit = 0}).has_value());
        EXPECT_FALSE(conn.closing());

        // Open and retire local bidi stream 1 (server-initiated bidi).
        auto local_stream = make_test_stream();
        auto attached =
                conn.try_attach_local_stream(std::move(local_stream), fiber::quic::QuicStreamType::Bidirectional);
        ASSERT_TRUE(attached.has_value());
        ASSERT_EQ((*attached)->stream_id(), 1U);
        (*attached)->close();
        ASSERT_EQ(conn.find_stream(1), nullptr);

        EXPECT_TRUE(conn.recv_stream_data_blocked_frame({.id = 1, .limit = 0}).has_value());
        EXPECT_FALSE(conn.closing());

        // Unopened local bidi stream 5 -> STREAM_STATE_ERROR.
        auto bad = conn.recv_stream_data_blocked_frame({.id = 5, .limit = 0});
        EXPECT_FALSE(bad.has_value());
        EXPECT_TRUE(conn.closing());
        EXPECT_EQ(conn.close_error(), fiber::quic::QuicErrorCode::StreamStateError);
    });
}

TEST(QuicConnectionTest, OutOfOrderPeerStreamCreationFailureDoesNotLeakOpenedCount) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        struct FailFactoryState {
            std::uint64_t fail_stream_id = fiber::quic::kQuicUnassignedStreamId;
            bool close_on_attach = false;
            std::size_t create_calls = 0;
            std::size_t attach_calls = 0;
            fiber::quic::QuicConnection *conn = nullptr;
        };

        // 1. Mid-loop OOM on stream 8 while jumping to stream 12 leaves streams
        //    8 and 12 uncounted in opened_count so later frames are not dropped.
        {
            FailFactoryState state{};
            state.fail_stream_id = 8;
            auto options = fiber::test::quic_options();
            options.role = fiber::quic::QuicConnectionRole::Server;
            options.owner = &state;
            options.ops.create_peer_stream =
                    [](void *owner, std::uint64_t id,
                       fiber::quic::QuicConnection &) noexcept -> fiber::quic::QuicPeerStreamResult {
                auto *s = static_cast<FailFactoryState *>(owner);
                ++s->create_calls;
                if (id == s->fail_stream_id) {
                    return fiber::quic::QuicPeerStreamResult::fail_no_mem();
                }
                ++s->attach_calls;
                return fiber::quic::QuicPeerStreamResult::accept(make_test_stream());
            };
            fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

            fiber::quic::QuicStreamFrame frame12{};
            frame12.stream_id = 12;
            frame12.length = 3;
            auto failed = conn.recv_stream_frame(frame12, slice_of("abc"));
            ASSERT_FALSE(failed.has_value());
            EXPECT_EQ(failed.error(), fiber::common::IoErr::NoMem);
            EXPECT_EQ(state.create_calls, 3U); // 0, 4 succeeded; 8 failed
            EXPECT_EQ(state.attach_calls, 2U);
            EXPECT_NE(conn.find_stream(0), nullptr);
            EXPECT_NE(conn.find_stream(4), nullptr);
            EXPECT_EQ(conn.find_stream(8), nullptr);
            EXPECT_EQ(conn.find_stream(12), nullptr);
            EXPECT_EQ(conn.active_stream_count(), 2U);

            // Clearing the failure allows streams 8 and 12 to open and receive
            // data instead of being treated as gone streams.
            state.fail_stream_id = fiber::quic::kQuicUnassignedStreamId;
            ASSERT_TRUE(conn.recv_stream_frame(frame12, slice_of("abc")).has_value());
            EXPECT_EQ(state.attach_calls, 4U);
            ASSERT_NE(conn.find_stream(8), nullptr);
            ASSERT_NE(conn.find_stream(12), nullptr);
            EXPECT_EQ(conn.active_stream_count(), 4U);

            fiber::mem::IoBufChain out;
            auto read = conn.find_stream(12)->try_read(3, out);
            ASSERT_TRUE(read.has_value());
            EXPECT_EQ(*read, 3U);
        }

        // 2. Closing the connection inside create_peer_stream for an
        //    intermediate stream stops creating the remaining gap streams.
        {
            FailFactoryState state{};
            state.close_on_attach = true;
            auto options = fiber::test::quic_options();
            options.role = fiber::quic::QuicConnectionRole::Server;
            options.owner = &state;
            options.ops.create_peer_stream =
                    [](void *owner, std::uint64_t,
                       fiber::quic::QuicConnection &conn) noexcept -> fiber::quic::QuicPeerStreamResult {
                auto *s = static_cast<FailFactoryState *>(owner);
                ++s->create_calls;
                ++s->attach_calls;
                if (s->close_on_attach) {
                    conn.close(fiber::quic::QuicErrorCode::ApplicationError);
                }
                return fiber::quic::QuicPeerStreamResult::accept(make_test_stream());
            };
            fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
            state.conn = &conn;

            fiber::quic::QuicStreamFrame frame12{};
            frame12.stream_id = 12;
            auto res = conn.recv_stream_frame(frame12, {});
            ASSERT_FALSE(res.has_value());
            EXPECT_EQ(res.error(), fiber::common::IoErr::Canceled);
            EXPECT_EQ(state.create_calls, 1U);
            EXPECT_EQ(state.attach_calls, 1U);
        }
    });
}

TEST(QuicConnectionTest, PreRegisteredReadCallbackDrainsSynchronouslyAndRetiresSafely) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        struct CallbackReader {
            fiber::quic::QuicStream *stream = nullptr;
            std::string received;
            std::size_t calls = 0;
            bool eof = false;
            fiber::common::IoErr last_err = fiber::common::IoErr::None;

            static void on_readable(void *ctx, fiber::common::IoErr err) noexcept {
                auto *self = static_cast<CallbackReader *>(ctx);
                ++self->calls;
                self->last_err = err;
                if (err != fiber::common::IoErr::None) {
                    return;
                }
                for (;;) {
                    fiber::mem::IoBufChain chunk;
                    auto taken = self->stream->try_read(64, chunk);
                    if (!taken) {
                        EXPECT_EQ(taken.error(), fiber::common::IoErr::WouldBlock);
                        return;
                    }
                    while (auto *node = chunk.pop_front_node()) {
                        self->received.append(reinterpret_cast<const char *>(node->buf.readable_data()),
                                              node->buf.readable());
                        fiber::event::EventLoop::current().io_buf_node_pool().release(node);
                    }
                    if (chunk.complete()) {
                        self->eof = true;
                        self->stream->reset_read_callback();
                        return;
                    }
                }
            }
        } reader{};

        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        options.owner = &reader;
        options.ops.create_peer_stream = [](void *owner, std::uint64_t, fiber::quic::QuicConnection &) noexcept {
            auto *r = static_cast<CallbackReader *>(owner);
            auto lease = make_test_stream();
            r->stream = lease.get();
            EXPECT_EQ(lease->set_read_callback(&CallbackReader::on_readable, r), fiber::common::IoErr::None);
            return fiber::quic::QuicPeerStreamResult::accept(std::move(lease));
        };
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        // Out-of-order data at offset 3 must NOT trigger readable callback yet.
        fiber::quic::QuicStreamFrame tail{};
        tail.stream_id = 2;
        tail.has_offset = true;
        tail.offset = 3;
        tail.length = 3;
        tail.fin = true;
        ASSERT_TRUE(conn.recv_stream_frame(tail, slice_of("def")).has_value());
        EXPECT_EQ(reader.calls, 0U);
        EXPECT_NE(conn.find_stream(2), nullptr);

        // Filling offset 0..3 makes 0..6 + FIN contiguous -> callback drains
        // synchronously, clears callback, and peer uni stream retires safely.
        fiber::quic::QuicStreamFrame head{};
        head.stream_id = 2;
        head.length = 3;
        ASSERT_TRUE(conn.recv_stream_frame(head, slice_of("abc")).has_value());
        EXPECT_EQ(reader.calls, 1U);
        EXPECT_EQ(reader.last_err, fiber::common::IoErr::None);
        EXPECT_TRUE(reader.eof);
        EXPECT_EQ(reader.received, "abcdef");
        EXPECT_EQ(conn.find_stream(2), nullptr);
        EXPECT_EQ(conn.active_stream_count(), 0U);
        EXPECT_EQ(conn.recv_data_received(), 6U);
        EXPECT_EQ(conn.recv_data_consumed(), 6U);
    });
}

TEST(QuicConnectionTest, ReadCallbackCloseAndConnectionCloseAreSafeAndAtMostOnce) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        struct ClosingReader {
            fiber::quic::QuicConnection *conn = nullptr;
            fiber::quic::QuicStream *stream = nullptr;
            std::size_t calls = 0;
            std::size_t terminal_calls = 0;

            static void on_readable(void *ctx, fiber::common::IoErr err) noexcept {
                auto *self = static_cast<ClosingReader *>(ctx);
                ++self->calls;
                if (err != fiber::common::IoErr::None) {
                    ++self->terminal_calls;
                    return;
                }
                // Closing the connection synchronously inside on_readable closes
                // the stream, which auto-clears the callback (at-most-once).
                self->conn->close(fiber::quic::QuicErrorCode::ApplicationError);
            }
        } reader{};

        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        options.owner = &reader;
        options.ops.create_peer_stream = [](void *owner, std::uint64_t, fiber::quic::QuicConnection &c) noexcept {
            auto *r = static_cast<ClosingReader *>(owner);
            r->conn = &c;
            auto lease = make_test_stream();
            r->stream = lease.get();
            EXPECT_EQ(lease->set_read_callback(&ClosingReader::on_readable, r), fiber::common::IoErr::None);
            return fiber::quic::QuicPeerStreamResult::accept(std::move(lease));
        };
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        fiber::quic::QuicStreamFrame frame{};
        frame.stream_id = 0;
        frame.length = 3;
        ASSERT_TRUE(conn.recv_stream_frame(frame, slice_of("bad")).has_value());
        EXPECT_TRUE(conn.closing());
        EXPECT_EQ(reader.calls, 2U); // 1 data + 1 terminal (auto-cleared, no recursion)
        EXPECT_EQ(reader.terminal_calls, 1U);
        conn.mark_closed();
        // Detach must not fire a second terminal notification.
        EXPECT_EQ(reader.terminal_calls, 1U);
    });
}

TEST(QuicConnectionTest, WriteCallbackEdgeTransitionsAndMaxDataFifoFairness) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        StreamCallbackState state{};
        auto options = server_options_with_factory(state);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);

        auto a_res = conn.get_or_create_peer_stream(0);
        auto b_res = conn.get_or_create_peer_stream(4);
        ASSERT_TRUE(a_res.has_value());
        ASSERT_TRUE(b_res.has_value());
        fiber::quic::QuicStream *a = *a_res;
        fiber::quic::QuicStream *b = *b_res;

        // Grant per-stream windows, keep connection MAX_DATA at 0.
        ASSERT_TRUE(conn.recv_max_stream_data_frame({.id = 0, .limit = 16}).has_value());
        ASSERT_TRUE(conn.recv_max_stream_data_frame({.id = 4, .limit = 16}).has_value());

        struct DirectWriter {
            fiber::quic::QuicStream *stream = nullptr;
            std::vector<std::uint64_t> *order = nullptr;
            std::size_t calls = 0;
            std::size_t total_written = 0;
            std::size_t target = 4;

            static void on_writable(void *ctx, fiber::common::IoErr err) noexcept {
                auto *self = static_cast<DirectWriter *>(ctx);
                ++self->calls;
                EXPECT_EQ(err, fiber::common::IoErr::None);
                self->order->push_back(self->stream->stream_id());
                const std::size_t rem = self->target - self->total_written;
                auto w = self->stream->try_write("xxxx", rem, false);
                if (w) {
                    self->total_written += *w;
                    if (self->total_written == self->target) {
                        self->stream->reset_write_callback();
                    }
                }
            }
        };

        std::vector<std::uint64_t> wake_order;
        DirectWriter writer_a{.stream = a, .order = &wake_order};
        DirectWriter writer_b{.stream = b, .order = &wake_order};

        ASSERT_EQ(a->set_write_callback(&DirectWriter::on_writable, &writer_a), fiber::common::IoErr::None);
        ASSERT_EQ(b->set_write_callback(&DirectWriter::on_writable, &writer_b), fiber::common::IoErr::None);

        // First MAX_DATA grants 2 bytes: A consumes both and re-arms at the tail;
        // B must NOT be spuriously woken and stays at the front for the next grant.
        ASSERT_TRUE(conn.recv_max_data_frame({.max_data = 2}).has_value());
        EXPECT_EQ(writer_a.calls, 1U);
        EXPECT_EQ(writer_a.total_written, 2U);
        EXPECT_EQ(writer_b.calls, 0U);

        // Second MAX_DATA grants 2 more bytes (total 4): B runs first (FIFO fairness)!
        ASSERT_TRUE(conn.recv_max_data_frame({.max_data = 4}).has_value());
        EXPECT_EQ(writer_b.calls, 1U);
        EXPECT_EQ(writer_b.total_written, 2U);
        EXPECT_EQ(writer_a.calls, 1U);

        // Third MAX_DATA grants 4 more bytes (total 8): A finishes (2B), then B finishes (2B).
        ASSERT_TRUE(conn.recv_max_data_frame({.max_data = 8}).has_value());
        EXPECT_EQ(writer_a.total_written, 4U);
        EXPECT_EQ(writer_b.total_written, 4U);
        ASSERT_EQ(wake_order.size(), 4U);
        EXPECT_EQ(wake_order[0], 0U);
        EXPECT_EQ(wake_order[1], 4U);
        EXPECT_EQ(wake_order[2], 0U);
        EXPECT_EQ(wake_order[3], 4U);
        EXPECT_FALSE(a->has_write_callback());
        EXPECT_FALSE(b->has_write_callback());

        // Redundant MAX_STREAM_DATA while already writable must not spuriously fire.
        ASSERT_TRUE(conn.recv_max_data_frame({.max_data = 16}).has_value());
        std::size_t spurious_calls = 0;
        auto noop_cb = [](void *ctx, fiber::common::IoErr) noexcept { ++(*static_cast<std::size_t *>(ctx)); };
        ASSERT_TRUE(a->write_ready());
        ASSERT_EQ(a->set_write_callback(noop_cb, &spurious_calls), fiber::common::IoErr::None);
        ASSERT_TRUE(conn.recv_max_stream_data_frame({.id = 0, .limit = 32}).has_value());
        EXPECT_EQ(spurious_calls, 0U);
        a->reset_write_callback();
    });
}

TEST(QuicConnectionTest, ApplyPeerTransportParamsWriteCallbackCanSafelyCloseStream) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Client;
        options.original_destination_connection_id = cid_from({0x01, 0x02});
        options.initial_destination_connection_id = options.original_destination_connection_id;
        options.remote_connection_id = cid_from({0x03, 0x04});
        options.local_connection_id = cid_from({0x05, 0x06});
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        ASSERT_TRUE(conn.adopt_server_initial_source_connection_id(options.remote_connection_id).has_value());

        // Seed 0-RTT with zero stream data window so the ReplaySafe stream
        // starts blocked and wakes inside apply_peer_transport_params().
        fiber::quic::QuicTransportSettings remembered{};
        remembered.max_udp_payload_size = 1200;
        remembered.active_connection_id_limit = 2;
        remembered.initial_max_data = 0;
        remembered.initial_max_stream_data_bidi_remote = 0;
        remembered.initial_max_streams_bidi = 2;
        ASSERT_TRUE(conn.remember_peer_transport(remembered).has_value());
        ASSERT_NE(conn.handshake_state(), nullptr);
        conn.handshake_state()->crypto.early_is_write = true;
        conn.handshake_state()->crypto.early_key.packet.ready = true;
        conn.handshake_state()->crypto.early_key.header.ready = true;
        ASSERT_TRUE(conn.start_handshake().has_value());

        auto s0 = conn.try_attach_local_stream(make_test_stream(), fiber::quic::QuicStreamType::Bidirectional,
                                               fiber::quic::QuicStreamEarlyDataMode::ReplaySafe);
        auto s4 = conn.try_attach_local_stream(make_test_stream(), fiber::quic::QuicStreamType::Bidirectional,
                                               fiber::quic::QuicStreamEarlyDataMode::ReplaySafe);
        ASSERT_TRUE(s0.has_value());
        ASSERT_TRUE(s4.has_value());

        struct ClosingWriter {
            fiber::quic::QuicStream *stream = nullptr;
            std::size_t calls = 0;
            static void on_writable(void *ctx, fiber::common::IoErr err) noexcept {
                auto *self = static_cast<ClosingWriter *>(ctx);
                ++self->calls;
                if (err == fiber::common::IoErr::None) {
                    self->stream->reset_write_callback();
                    self->stream->close(0);
                }
            }
        };
        ClosingWriter w0{.stream = *s0};
        ClosingWriter w4{.stream = *s4};
        ASSERT_EQ((*s0)->set_write_callback(&ClosingWriter::on_writable, &w0), fiber::common::IoErr::None);
        ASSERT_EQ((*s4)->set_write_callback(&ClosingWriter::on_writable, &w4), fiber::common::IoErr::None);

        fiber::quic::QuicTransportParams params{};
        params.has_original_destination_connection_id = true;
        params.original_destination_connection_id = options.original_destination_connection_id;
        params.has_initial_source_connection_id = true;
        params.initial_source_connection_id = options.remote_connection_id;
        params.max_udp_payload_size = 1200;
        params.active_connection_id_limit = 2;
        params.initial_max_data = 4096;
        params.initial_max_stream_data_bidi_remote = 4096;
        params.initial_max_streams_bidi = 4;
        ASSERT_TRUE(conn.apply_peer_transport_params(params).has_value());

        EXPECT_EQ(w0.calls, 1U);
        EXPECT_EQ(w4.calls, 1U);
        EXPECT_EQ(conn.active_stream_count(), 0U);
    });
}

static_assert(fiber::async::ReadableSource<fiber::quic::QuicStream>);
static_assert(fiber::async::WritableSource<fiber::quic::QuicStream>);
