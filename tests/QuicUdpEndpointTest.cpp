#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <future>
#include <new>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <sys/socket.h>

#include <fiber/async/Sleep.h>
#include <fiber/async/Spawn.h>
#include <fiber/common/IoError.h>
#include <fiber/common/mem/IoBuf.h>
#include <fiber/event/EventLoopGroup.h>
#include <fiber/http/Http3ControlStreams.h>
#include <fiber/http/Http3Protocol.h>
#include <fiber/net/IpAddress.h>
#include <fiber/net/SocketAddress.h>
#include <fiber/net/UdpSocket.h>
#include <fiber/quic/QuicClientConnect.h>
#include <fiber/quic/QuicToken.h>
#include <fiber/quic/QuicUdpEndpoint.h>
#include "http/Http3ControlStreamEncoder.h"
#include "quic/QuicCrypto.h"
#include "quic/QuicLossRecovery.h"
#include "quic/QuicPacketCodec.h"
#include "quic/QuicTransportCodec.h"
#include "quic/QuicTransportParamsCodec.h"

#include "QuicTestLoop.h"

namespace fiber::quic {

struct QuicUdpEndpointTestAccess {
    static common::IoResult<void> attach(QuicUdpEndpoint &endpoint, QuicConnection &connection) noexcept {
        return endpoint.attach_client_connection(connection);
    }
    static void socket_error(QuicUdpEndpoint &endpoint, event::IoEvent event) noexcept {
        endpoint.handle_socket_ready(event, common::IoErr::ConnReset);
    }
    static int socket_fd(const QuicUdpEndpoint &endpoint) noexcept { return endpoint.socket_.fd(); }
    static common::IoResult<QuicBuildSendResult> build_send_datagram(QuicUdpEndpoint &endpoint,
                                                                     QuicConnection &connection,
                                                                     QuicSendDatagram &datagram,
                                                                     QuicSendBuildState &build_state) noexcept {
        return endpoint.build_send_datagram(connection, datagram, build_state);
    }
    static common::IoResult<void> create_stateless_reset_token(const QuicUdpEndpoint &endpoint,
                                                               const QuicConnectionId &cid,
                                                               std::uint8_t out[kStatelessResetTokenLength]) noexcept {
        return endpoint.create_stateless_reset_token(cid, out);
    }
    static std::size_t dcid_bucket_count(const QuicUdpEndpoint &endpoint) noexcept {
        return endpoint.dcid_bucket_count_;
    }
    static std::size_t reset_token_bucket_count(const QuicUdpEndpoint &endpoint) noexcept {
        return endpoint.reset_token_bucket_count_;
    }
    static common::IoResult<void> register_connection_id(QuicUdpEndpoint &endpoint, QuicConnection &connection,
                                                         QuicConnectionIdIndex &index,
                                                         const QuicConnectionId &cid) noexcept {
        return endpoint.register_connection_id(connection, index, cid);
    }
    static void unregister_connection_id(QuicUdpEndpoint &endpoint, QuicConnectionIdIndex &index) noexcept {
        endpoint.unregister_connection_id(index);
    }
    static void register_stateless_reset_token(QuicUdpEndpoint &endpoint, QuicConnection &connection,
                                               QuicRemoteConnectionIdSlot &slot) noexcept {
        endpoint.register_stateless_reset_token(connection, slot);
    }
    static void unregister_stateless_reset_token(QuicUdpEndpoint &endpoint, QuicRemoteConnectionIdSlot &slot) noexcept {
        endpoint.unregister_stateless_reset_token(slot);
    }
    static bool handle_peer_stateless_reset(QuicUdpEndpoint &endpoint, const std::uint8_t *packet_data,
                                            std::size_t packet_len) noexcept {
        return endpoint.handle_peer_stateless_reset(packet_data, packet_len);
    }
    static bool has_stateless_rate(const QuicUdpEndpoint &endpoint) noexcept {
        return endpoint.stateless_rate_ != nullptr;
    }
    static bool allow_stateless_reset(QuicUdpEndpoint &endpoint, const net::SocketAddress &peer,
                                      std::chrono::steady_clock::time_point now) noexcept {
        return endpoint.allow_stateless_response(QuicUdpEndpoint::QuicStatelessResponseKind::StatelessReset, peer, now);
    }
    static common::IoResult<QuicUdpReceiveResult> process_datagram(QuicUdpEndpoint &endpoint, std::uint8_t *data,
                                                                   net::UdpPacketRecvResult recv,
                                                                   std::chrono::steady_clock::time_point now) noexcept {
        return endpoint.process_datagram(data, recv, now);
    }
};

} // namespace fiber::quic

namespace {

using DetachedTask = fiber::async::DetachedTask;
using EndpointResult = fiber::common::IoResult<fiber::quic::QuicUdpReceiveResult>;

struct DecodedPacketSummary {
    fiber::quic::QuicPacketType type = fiber::quic::QuicPacketType::Initial;
    std::uint32_t frame_count = 0;
    bool ack_eliciting = false;
};

struct DecodedPayloadSummary {
    std::uint32_t frame_count = 0;
    bool ack_eliciting = false;
};

fiber::common::IoResult<DecodedPayloadSummary>
summarize_decoded_payload(fiber::quic::QuicConnectionRole receiver_role,
                          const fiber::quic::QuicPacketDecodeResult &decoded) noexcept {
    DecodedPayloadSummary summary{};
    fiber::quic::QuicReadCursor payload(decoded.payload.readable_data(), decoded.payload.readable());
    while (!payload.empty()) {
        auto parsed = fiber::quic::quic_parse_frame_for_receiver(receiver_role, decoded.header.level, payload);
        if (!parsed) {
            return std::unexpected(parsed.error());
        }
        ++summary.frame_count;
        summary.ack_eliciting = summary.ack_eliciting || parsed->frame.ack_eliciting;
    }
    return summary;
}

struct CoalescedPacketSummary {
    std::size_t datagram_len = 0;
    std::size_t first_packet_len = 0;
    fiber::quic::QuicPacketType first_type = fiber::quic::QuicPacketType::Initial;
    fiber::quic::QuicPacketType second_type = fiber::quic::QuicPacketType::Handshake;
    bool first_ack_eliciting = false;
    bool second_ack_eliciting = false;
};

struct ManyFramePacketSummary {
    std::uint32_t decoded_frame_count = 0;
    std::size_t sent_frame_count = 0;
    fiber::net::UdpEcn ecn = fiber::net::UdpEcn::Unspecified;
    bool pending_empty = false;
    bool sending_empty = false;
    bool ack_frame_available = false;
    bool packet_accounted_by_ack_eliciting_frame = false;
};

struct SplitFramePacketSummary {
    std::uint32_t decoded_frame_count = 0;
    std::size_t sent_crypto_len = 0;
    std::size_t pending_crypto_len = 0;
    bool pending_owned = false;
    bool sending_empty = false;
    std::size_t in_flight = 0;
    bool shares_storage = false;
    bool payload_matches = false;
};

struct AckOnlyPacketSummary {
    std::size_t datagram_len = 0;
    std::uint32_t decoded_frame_count = 0;
    bool ack_eliciting = true;
    bool data_pending = false;
    bool sending_empty = false;
    bool sent_empty = false;
    bool loss_timer_none = false;
    std::size_t in_flight = 0;
};

struct InitialAckPaddingSummary {
    std::size_t datagram_len = 0;
    fiber::quic::QuicPacketType packet_type = fiber::quic::QuicPacketType::Initial;
    fiber::quic::QuicFrameType first_frame = fiber::quic::QuicFrameType::Padding;
    std::uint32_t frame_count = 0;
    std::uint32_t non_padding_frame_count = 0;
    bool ack_eliciting = false;
};

struct DelayedAckTimerSummary {
    std::chrono::milliseconds elapsed{0};
    bool timer_armed_after_receive = false;
    bool timer_canceled_after_send = false;
    bool ack_received = false;
};

struct PtoProbePacketSummary {
    std::array<std::uint32_t, 2> frame_counts{};
    std::array<bool, 2> ping_only{};
};

struct PtoCryptoCoalesceSummary {
    std::size_t datagram_count = 0;
    std::size_t crypto_frame_count = 0;
    std::uint64_t crypto_stream_len = 0;
    bool crypto_stream_contiguous = true;
};

struct PacingTimerSummary {
    std::size_t sent_before_deadline = 0;
    std::size_t sent_after_deadline = 0;
    bool timer_armed = false;
    bool removed_while_delayed = false;
    bool normal_submit_suppressed = false;
    bool timer_stayed_armed_after_submit = false;
    bool timer_expired = false;
    bool pending_empty = false;
    bool removed_after_send = false;
};

struct PacingAckSummary {
    std::size_t sent_before_ack = 0;
    std::size_t sent_after_ack = 0;
    bool timer_armed_before_ack = false;
    bool ack_sent = false;
    bool data_still_pending = false;
    bool timer_rearmed = false;
    bool removed_while_delayed = false;
    bool close_sent = false;
    bool pacing_timer_canceled_on_close = false;
};

struct PacingDetachSummary {
    fiber::common::IoErr remove_error = fiber::common::IoErr::None;
    bool timer_was_armed = false;
    bool removed_while_delayed = false;
};

struct StreamPacketSummary {
    std::uint32_t decoded_frame_count = 0;
    std::uint64_t stream_id = 0;
    std::uint64_t stream_offset = 0;
    std::uint64_t stream_length = 0;
    bool has_length = false;
    bool fin = false;
    std::array<std::uint8_t, 8> data{};
};

struct TwoEndpointResults {
    EndpointResult first;
    EndpointResult second;
};

struct TwoEndpointResultsWithPorts {
    TwoEndpointResults results{};
    std::array<std::uint16_t, 2> ports{};
};

struct RetryInitialResult {
    fiber::quic::QuicConnectionId retry_scid{};
    std::size_t token_len = 0;
};

struct PortResponseResult {
    std::uint16_t port = 0;
    std::size_t response_len = 0;
};

using PathChallengeBytes = std::array<std::uint8_t, 8>;

int hex_value(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

fiber::quic::QuicConnectionId cid_from_hex(std::string_view value) {
    std::array<std::uint8_t, fiber::quic::kMaxConnectionIdLength> bytes{};
    std::size_t len = 0;
    int high = -1;
    for (char c: value) {
        const int v = hex_value(c);
        if (v < 0) {
            continue;
        }
        if (high < 0) {
            high = v;
        } else {
            bytes[len++] = static_cast<std::uint8_t>((high << 4U) | v);
            high = -1;
        }
    }
    EXPECT_LT(high, 0);
    auto cid = fiber::quic::QuicConnectionId::from_bytes(bytes.data(), len);
    EXPECT_TRUE(cid.has_value());
    return cid.value_or(fiber::quic::QuicConnectionId{});
}

fiber::net::SocketAddress loopback(std::uint16_t port) { return {fiber::net::IpAddress::loopback_v4(), port}; }

void destroy_test_stream(void * /*unused*/, fiber::quic::QuicStream &stream) noexcept { delete &stream; }

fiber::quic::QuicPeerStreamResult make_test_stream(void * /*unused*/, std::uint64_t /*unused*/,
                                                   fiber::quic::QuicConnection & /*unused*/) noexcept {
    return fiber::quic::QuicPeerStreamResult::accept(new (std::nothrow)
                                                             fiber::quic::QuicStream(nullptr, destroy_test_stream));
}

void destroy_heap_connection(void * /*unused*/, fiber::quic::QuicConnection &connection) noexcept {
    delete &connection;
}

fiber::quic::QuicConnection *create_heap_connection(void * /*unused*/, fiber::quic::QuicUdpEndpoint &endpoint,
                                                    const fiber::quic::QuicConnection::Options &options) noexcept {
    fiber::quic::QuicConnection::Options owned_options = options;
    owned_options.detach_owner = nullptr;
    owned_options.on_detached = destroy_heap_connection;
    return new (std::nothrow) fiber::quic::QuicConnection(endpoint, owned_options);
}

fiber::quic::QuicUdpEndpoint::EndpointOptions make_endpoint_options() noexcept {
    fiber::quic::QuicUdpEndpoint::EndpointOptions options{};
    options.bind_addr = loopback(0);
    return options;
}

fiber::quic::QuicUdpEndpoint::ServerAdmissionOptions make_server_options() noexcept {
    fiber::quic::QuicUdpEndpoint::ServerAdmissionOptions options{};
    options.create_connection = create_heap_connection;
    return options;
}

struct EmbeddedConnectionFactoryState {
    alignas(fiber::quic::QuicConnection) std::byte storage[sizeof(fiber::quic::QuicConnection)]{};
    fiber::quic::QuicConnection *connection = nullptr;
    std::uint32_t create_calls = 0;
    std::uint32_t destroy_calls = 0;
};

void destroy_embedded_connection(void *owner, fiber::quic::QuicConnection &connection) noexcept {
    auto *state = static_cast<EmbeddedConnectionFactoryState *>(owner);
    ++state->destroy_calls;
    connection.~QuicConnection();
    state->connection = nullptr;
}

fiber::quic::QuicConnection *create_embedded_connection(void *owner, fiber::quic::QuicUdpEndpoint &endpoint,
                                                        const fiber::quic::QuicConnection::Options &options) noexcept {
    auto *state = static_cast<EmbeddedConnectionFactoryState *>(owner);
    ++state->create_calls;
    if (state->connection != nullptr) {
        return nullptr;
    }

    fiber::quic::QuicConnection::Options owned_options = options;
    owned_options.detach_owner = state;
    owned_options.on_detached = destroy_embedded_connection;
    state->connection = new (static_cast<void *>(state->storage)) fiber::quic::QuicConnection(endpoint, owned_options);
    return state->connection;
}

struct DeferredEmbeddedConnectionState {
    alignas(fiber::quic::QuicConnection) std::byte storage[sizeof(fiber::quic::QuicConnection)]{};
    fiber::quic::QuicConnection *connection = nullptr;
    std::uint32_t create_calls = 0;
    std::uint32_t detach_calls = 0;
    std::uint32_t destroy_calls = 0;

    void destroy() noexcept {
        if (connection != nullptr) {
            ++destroy_calls;
            connection->~QuicConnection();
            connection = nullptr;
        }
    }
};

void on_deferred_embedded_detached(void *owner, fiber::quic::QuicConnection & /*connection*/) noexcept {
    auto *state = static_cast<DeferredEmbeddedConnectionState *>(owner);
    ++state->detach_calls;
}

fiber::quic::QuicConnection *
create_deferred_embedded_connection(void *owner, fiber::quic::QuicUdpEndpoint &endpoint,
                                    const fiber::quic::QuicConnection::Options &options) noexcept {
    auto *state = static_cast<DeferredEmbeddedConnectionState *>(owner);
    ++state->create_calls;
    if (state->connection != nullptr) {
        return nullptr;
    }

    fiber::quic::QuicConnection::Options owned_options = options;
    owned_options.detach_owner = state;
    owned_options.on_detached = on_deferred_embedded_detached;
    state->connection = new (static_cast<void *>(state->storage)) fiber::quic::QuicConnection(endpoint, owned_options);
    return state->connection;
}

fiber::mem::IoBuf iobuf_of(std::string_view value) {
    auto buf = fiber::mem::IoBuf::allocate(value.size());
    EXPECT_TRUE(buf.valid());
    std::memcpy(buf.writable_data(), value.data(), value.size());
    buf.commit(value.size());
    return buf;
}

void fill_new_token_test_secret(std::array<std::uint8_t, fiber::quic::kQuicMaxSecretLength> &secret) {
    secret = {};
    for (std::size_t i = 0; i < 32; ++i) {
        secret[i] = static_cast<std::uint8_t>(0x90U + i);
    }
}

std::size_t sent_frame_count(const fiber::quic::QuicPacketNumberSpace &space) noexcept {
    return space.sent_packets.live_count();
}

fiber::common::IoResult<void> prepare_paced_handshake_output(fiber::quic::QuicConnection &connection) noexcept {
    auto *path = connection.active_path();
    if (path == nullptr) {
        return std::unexpected(fiber::common::IoErr::Invalid);
    }
    path->validated = true;
    path->mtu = fiber::quic::kQuicCongestionMinInitialSize;
    connection.congestion().window = fiber::quic::kQuicCongestionMinInitialSize * 10;
    connection.congestion().in_flight = 0;
    connection.rtt().avg_rtt = fiber::quic::QuicTime{100};
    connection.rtt().rttvar = fiber::quic::QuicTime{1000};

    constexpr fiber::quic::QuicCryptoSuite suite = fiber::quic::QuicCryptoSuite::Aes128GcmSha256;
    std::array<std::uint8_t, fiber::quic::kQuicMaxSecretLength> handshake_secret{};
    for (std::size_t i = 0; i < 32; ++i) {
        handshake_secret[i] = static_cast<std::uint8_t>(0xc0U + i);
    }
    auto write_secret = connection.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Handshake, true, suite,
                                                             handshake_secret.data(), 32);
    if (!write_secret) {
        return std::unexpected(write_secret.error());
    }

    std::array<std::uint8_t, 3000> crypto_data{};
    for (std::size_t i = 0; i < crypto_data.size(); ++i) {
        crypto_data[i] = static_cast<std::uint8_t>(i);
    }
    auto *space_ptr = connection.find_packet_number_space(fiber::quic::QuicEncryptionLevel::Handshake);
    if (space_ptr == nullptr) {
        return std::unexpected(fiber::common::IoErr::NotFound);
    }
    auto &space = *space_ptr;
    fiber::quic::QuicOutputFrame *crypto = space.alloc_frame();
    if (crypto == nullptr) {
        return std::unexpected(fiber::common::IoErr::NoMem);
    }
    crypto->type = fiber::quic::QuicFrameType::Crypto;
    crypto->u.crypto.offset = 0;
    auto owned = fiber::quic::quic_output_frame_set_owned_data(*crypto, crypto_data.data(), crypto_data.size());
    if (!owned) {
        space.release_frame(*crypto);
        return std::unexpected(owned.error());
    }
    space.pending_frames.push_back(*crypto);
    return {};
}

void build_initial_datagram(std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> &datagram,
                            const fiber::quic::QuicConnectionId &dcid, const fiber::quic::QuicConnectionId &scid,
                            std::uint64_t packet_number = 1, fiber::quic::QuicSlice token = {}) {
    datagram = {};

    fiber::quic::QuicOutputFrame frame{};
    frame.type = fiber::quic::QuicFrameType::Ping;

    std::array<std::uint8_t, 16> payload{};
    fiber::quic::QuicWriteCursor payload_out(payload.data(), payload.size());
    auto payload_len = fiber::quic::quic_create_output_frame(&payload_out, frame);
    ASSERT_TRUE(payload_len.has_value());

    fiber::quic::QuicHandshakeCrypto crypto{};
    ASSERT_TRUE(fiber::quic::quic_init_initial_crypto(crypto, fiber::quic::QuicConnectionRole::Server, dcid,
                                                      fiber::quic::kQuicV1Spec));

    fiber::quic::QuicPacketHeader packet{};
    packet.long_header = true;
    packet.type = fiber::quic::QuicPacketType::Initial;
    packet.level = fiber::quic::QuicEncryptionLevel::Initial;
    packet.flags =
            fiber::quic::kPacketFlagLong | fiber::quic::kPacketFlagFixed | fiber::quic::kLongPacketTypeInitial | 0x03;
    packet.version = fiber::quic::kQuicVersion1;
    packet.dcid = dcid;
    packet.scid = scid;
    packet.token = token;
    packet.length = 4 + payload_out.offset() + fiber::quic::kAeadTagLength;
    packet.pn_len = 4;
    packet.packet_number = packet_number;
    packet.truncated_pn = static_cast<std::uint32_t>(packet_number);

    fiber::quic::QuicWriteCursor out(datagram.data(), datagram.size());
    std::uint8_t *pn = nullptr;
    auto header_len = fiber::quic::quic_create_packet_header(out, packet, &pn);
    ASSERT_TRUE(header_len.has_value());
    ASSERT_NE(pn, nullptr);

    packet.packet_data = datagram.data();
    packet.packet_len = *header_len + payload_out.offset() + fiber::quic::kAeadTagLength;
    packet.protected_pn = pn;
    packet.ciphertext = pn + packet.pn_len;
    packet.ciphertext_len = payload_out.offset() + fiber::quic::kAeadTagLength;

    auto sealed = fiber::quic::quic_encrypt_packet_payload(
            packet, crypto.initial_read_keys(), payload.data(), payload_out.offset(), pn + packet.pn_len,
            datagram.size() - static_cast<std::size_t>(pn + packet.pn_len - datagram.data()));
    ASSERT_TRUE(sealed.has_value());
    packet.packet_len = static_cast<std::size_t>(pn + packet.pn_len - datagram.data()) + *sealed;
    ASSERT_TRUE(fiber::quic::quic_apply_header_protection(packet, crypto.initial_read_keys(), datagram.data(),
                                                          packet.packet_len));
}

DetachedTask recv_endpoint_once(fiber::quic::QuicUdpEndpoint *endpoint, std::promise<EndpointResult> *done_promise) {
    done_promise->set_value(co_await endpoint->recv_once());
}

DetachedTask
exercise_delayed_application_ack(fiber::event::EventLoop *loop, fiber::quic::QuicUdpEndpoint *endpoint,
                                 std::promise<fiber::common::IoResult<DelayedAckTimerSummary>> *done_promise) {
    fiber::net::UdpSocket client(*loop);
    auto bound = client.bind(loopback(0), {});
    if (!bound) {
        done_promise->set_value(std::unexpected(bound.error()));
        co_return;
    }

    const auto initial_dcid = cid_from_hex("61707064656c6179");
    const auto client_cid = cid_from_hex("7172737475767778");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> initial{};
    build_initial_datagram(initial, initial_dcid, client_cid);
    auto sent = co_await client.send_to(initial.data(), initial.size(), endpoint->local_addr());
    if (!sent) {
        done_promise->set_value(std::unexpected(sent.error()));
        co_return;
    }

    auto initial_result = co_await endpoint->recv_once();
    if (!initial_result || initial_result->connection == nullptr) {
        done_promise->set_value(
                std::unexpected(initial_result ? fiber::common::IoErr::Invalid : initial_result.error()));
        co_return;
    }
    fiber::quic::QuicConnection *connection = initial_result->connection;

    constexpr fiber::quic::QuicCryptoSuite suite = fiber::quic::QuicCryptoSuite::Aes128GcmSha256;
    std::array<std::uint8_t, fiber::quic::kQuicMaxSecretLength> secret{};
    for (std::size_t i = 0; i < 32; ++i) {
        secret[i] = static_cast<std::uint8_t>(0x30U + i);
    }
    auto server_read = connection->install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, false,
                                                             suite, secret.data(), 32);
    auto server_write = connection->install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, true,
                                                              suite, secret.data(), 32);
    if (!server_read || !server_write) {
        done_promise->set_value(std::unexpected(!server_read ? server_read.error() : server_write.error()));
        co_return;
    }

    fiber::test::QuicTestEndpoint peer_host(*loop);
    fiber::quic::QuicConnection::Options peer_options{};
    peer_options.role = fiber::quic::QuicConnectionRole::Client;
    fiber::quic::QuicConnection peer(peer_host.get(), peer_options);
    auto peer_write = peer.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, true, suite,
                                                     secret.data(), 32);
    auto peer_read = peer.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, false, suite,
                                                    secret.data(), 32);
    if (!peer_write || !peer_read) {
        done_promise->set_value(std::unexpected(!peer_write ? peer_write.error() : peer_read.error()));
        co_return;
    }

    auto established = connection->mark_established();
    if (!established) {
        done_promise->set_value(std::unexpected(established.error()));
        co_return;
    }
    // The 1-RTT traffic below only flows once the server's handshake is
    // complete; a server establishes and confirms in the same transition.
    connection->confirm_handshake();

    co_await fiber::async::sleep(std::chrono::milliseconds(30));
    std::array<std::uint8_t, 1400> response{};
    while (client.try_recv_from(response.data(), response.size())) {
    }

    fiber::quic::QuicOutputFrame ping{};
    ping.type = fiber::quic::QuicFrameType::Ping;
    std::array<std::uint8_t, 1400> datagram{};
    std::array<std::uint8_t, 1400> plaintext{};
    fiber::quic::QuicPacketEncodeSpec spec{};
    spec.level = fiber::quic::QuicEncryptionLevel::Application;
    spec.dcid = connection->local_connection_id();
    spec.frames = &ping;
    spec.frame_count = 1;
    auto encoded = fiber::quic::quic_encode_packet(peer, spec, {.data = plaintext.data(), .capacity = plaintext.size()},
                                                   datagram.data(), datagram.size());
    if (!encoded) {
        done_promise->set_value(std::unexpected(encoded.error()));
        co_return;
    }

    const auto started_at = loop->now();
    sent = co_await client.send_to(datagram.data(), encoded->packet_len, endpoint->local_addr());
    if (!sent) {
        done_promise->set_value(std::unexpected(sent.error()));
        co_return;
    }
    auto app_result = co_await endpoint->recv_once();
    if (!app_result) {
        done_promise->set_value(std::unexpected(app_result.error()));
        co_return;
    }

    DelayedAckTimerSummary summary{};
    summary.timer_armed_after_receive = connection->ack_timer_armed();
    auto readable = co_await client.wait_readable(std::chrono::milliseconds(250));
    if (!readable) {
        done_promise->set_value(std::unexpected(readable.error()));
        co_return;
    }
    auto received = client.try_recv_from(response.data(), response.size());
    if (!received) {
        done_promise->set_value(std::unexpected(received.error()));
        co_return;
    }
    summary.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(loop->now() - started_at);
    summary.timer_canceled_after_send = !connection->ack_timer_armed();

    auto decoded = fiber::quic::quic_decode_packet(peer, response.data(), received->size, client_cid.size());
    if (!decoded) {
        done_promise->set_value(std::unexpected(decoded.error()));
        co_return;
    }
    fiber::quic::QuicReadCursor payload(decoded->payload.readable_data(), decoded->payload.readable());
    while (!payload.empty()) {
        auto parsed = fiber::quic::quic_parse_frame_for_receiver(
                fiber::quic::QuicConnectionRole::Client, fiber::quic::QuicEncryptionLevel::Application, payload);
        if (!parsed) {
            done_promise->set_value(std::unexpected(parsed.error()));
            co_return;
        }
        if (parsed->frame.type == fiber::quic::QuicFrameType::Ack ||
            parsed->frame.type == fiber::quic::QuicFrameType::AckEcn) {
            summary.ack_received = true;
        }
    }

    client.close();
    done_promise->set_value(summary);
}

DetachedTask
exercise_separate_pto_probe_packets(fiber::event::EventLoop *loop, fiber::quic::QuicUdpEndpoint *endpoint,
                                    std::promise<fiber::common::IoResult<PtoProbePacketSummary>> *done_promise) {
    fiber::net::UdpSocket client(*loop);
    auto bound = client.bind(loopback(0), {});
    if (!bound) {
        done_promise->set_value(std::unexpected(bound.error()));
        co_return;
    }

    const auto server_cid = cid_from_hex("8182838485868788");
    const auto client_cid = cid_from_hex("9192939495969798");
    fiber::test::QuicTestEndpoint peer_host(*loop);
    fiber::quic::QuicConnection::Options server_options{};
    server_options.role = fiber::quic::QuicConnectionRole::Server;
    server_options.local_addr = endpoint->local_addr();
    server_options.remote_addr = client.local_addr();
    server_options.local_connection_id = server_cid;
    server_options.remote_connection_id = client_cid;
    fiber::quic::QuicConnection server(peer_host.get(), server_options);
    server.active_path()->validated = true;

    constexpr fiber::quic::QuicCryptoSuite suite = fiber::quic::QuicCryptoSuite::Aes128GcmSha256;
    std::array<std::uint8_t, fiber::quic::kQuicMaxSecretLength> secret{};
    for (std::size_t i = 0; i < 32; ++i) {
        secret[i] = static_cast<std::uint8_t>(0x60U + i);
    }
    auto server_write = server.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, true, suite,
                                                         secret.data(), 32);
    if (!server_write) {
        done_promise->set_value(std::unexpected(server_write.error()));
        co_return;
    }
    auto established = server.mark_established();
    if (!established) {
        done_promise->set_value(std::unexpected(established.error()));
        co_return;
    }

    fiber::quic::QuicConnection::Options peer_options{};
    peer_options.role = fiber::quic::QuicConnectionRole::Client;
    fiber::quic::QuicConnection peer(peer_host.get(), peer_options);
    auto peer_read = peer.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, false, suite,
                                                    secret.data(), 32);
    if (!peer_read) {
        done_promise->set_value(std::unexpected(peer_read.error()));
        co_return;
    }

    auto &space = server.application_space();
    for (std::size_t i = 0; i < 2; ++i) {
        fiber::quic::QuicOutputFrame *probe = space.alloc_frame();
        if (probe == nullptr) {
            done_promise->set_value(std::unexpected(fiber::common::IoErr::NoMem));
            co_return;
        }
        probe->type = fiber::quic::QuicFrameType::Ping;
        probe->ignore_congestion = true;
        probe->pto_probe = true;
        space.pending_frames.push_back(*probe);
    }
    endpoint->schedule_send(server);

    PtoProbePacketSummary summary{};
    std::array<std::uint8_t, 1400> response{};
    for (std::size_t i = 0; i < 2; ++i) {
        auto readable = co_await client.wait_readable(std::chrono::milliseconds(250));
        if (!readable) {
            done_promise->set_value(std::unexpected(readable.error()));
            co_return;
        }
        auto received = client.try_recv_from(response.data(), response.size());
        if (!received) {
            done_promise->set_value(std::unexpected(received.error()));
            co_return;
        }
        auto decoded = fiber::quic::quic_decode_packet(peer, response.data(), received->size, client_cid.size());
        if (!decoded) {
            done_promise->set_value(std::unexpected(decoded.error()));
            co_return;
        }
        auto decoded_summary = summarize_decoded_payload(fiber::quic::QuicConnectionRole::Client, *decoded);
        if (!decoded_summary) {
            done_promise->set_value(std::unexpected(decoded_summary.error()));
            co_return;
        }
        summary.frame_counts[i] = decoded_summary->frame_count;
        fiber::quic::QuicReadCursor payload(decoded->payload.readable_data(), decoded->payload.readable());
        std::size_t ping_count = 0;
        bool only_ping_and_padding = true;
        while (!payload.empty()) {
            auto parsed = fiber::quic::quic_parse_frame_for_receiver(
                    fiber::quic::QuicConnectionRole::Client, fiber::quic::QuicEncryptionLevel::Application, payload);
            if (!parsed) {
                done_promise->set_value(std::unexpected(parsed.error()));
                co_return;
            }
            if (parsed->frame.type == fiber::quic::QuicFrameType::Ping) {
                ++ping_count;
            } else if (parsed->frame.type != fiber::quic::QuicFrameType::Padding) {
                only_ping_and_padding = false;
            }
        }
        summary.ping_only[i] = only_ping_and_padding && ping_count == 1;
    }

    client.close();
    done_promise->set_value(summary);
}

// A PTO retransmission of the handshake CRYPTO flight: the requeue path marks
// every unacknowledged CRYPTO frame pto_probe, and the datagram builder must
// pack them back into one coalesced packet. One frame per packet would split
// the retransmission across four datagrams — a lossy client then needs all
// four to deliver one flight, and each probe round drains the
// anti-amplification budget 1.5x faster (the interop corruption scenario
// wedged handshakes exactly there).
DetachedTask
exercise_pto_crypto_coalesces(fiber::event::EventLoop *loop, fiber::quic::QuicUdpEndpoint *endpoint,
                              std::promise<fiber::common::IoResult<PtoCryptoCoalesceSummary>> *done_promise) {
    fiber::net::UdpSocket client(*loop);
    auto bound = client.bind(loopback(0), {});
    if (!bound) {
        done_promise->set_value(std::unexpected(bound.error()));
        co_return;
    }

    const auto server_cid = cid_from_hex("8182838485868788");
    const auto client_cid = cid_from_hex("9192939495969798");
    fiber::test::QuicTestEndpoint peer_host(*loop);
    fiber::quic::QuicConnection::Options server_options{};
    server_options.role = fiber::quic::QuicConnectionRole::Server;
    server_options.local_addr = endpoint->local_addr();
    server_options.remote_addr = client.local_addr();
    server_options.local_connection_id = server_cid;
    server_options.remote_connection_id = client_cid;
    fiber::quic::QuicConnection server(peer_host.get(), server_options);
    server.active_path()->validated = true;

    constexpr fiber::quic::QuicCryptoSuite suite = fiber::quic::QuicCryptoSuite::Aes128GcmSha256;
    std::array<std::uint8_t, fiber::quic::kQuicMaxSecretLength> secret{};
    for (std::size_t i = 0; i < 32; ++i) {
        secret[i] = static_cast<std::uint8_t>(0x60U + i);
    }
    auto server_write = server.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Handshake, true, suite,
                                                         secret.data(), 32);
    if (!server_write) {
        done_promise->set_value(std::unexpected(server_write.error()));
        co_return;
    }
    fiber::quic::QuicConnection::Options peer_options{};
    peer_options.role = fiber::quic::QuicConnectionRole::Client;
    fiber::quic::QuicConnection peer(peer_host.get(), peer_options);
    auto peer_read = peer.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Handshake, false, suite,
                                                    secret.data(), 32);
    if (!peer_read) {
        done_promise->set_value(std::unexpected(peer_read.error()));
        co_return;
    }

    // The already-sent small-certificate server flight: four Handshake CRYPTO
    // frames (123/407/79/36 bytes) carried by one packet, whose in-flight
    // charge sits on the first ack-eliciting frame — the shape commit_send_
    // datagram produces.
    auto &space = *server.find_packet_number_space(fiber::quic::QuicEncryptionLevel::Handshake);
    constexpr std::array<std::size_t, 4> chunk_lens{123, 407, 79, 36};
    std::array<std::uint8_t, chunk_lens[0] + chunk_lens[1] + chunk_lens[2] + chunk_lens[3]> flight{};
    for (std::size_t i = 0; i < flight.size(); ++i) {
        flight[i] = static_cast<std::uint8_t>(i);
    }
    std::size_t flight_offset = 0;
    fiber::quic::QuicSentPacket pkt{};
    pkt.packet_number = 0;
    pkt.send_time = fiber::quic::QuicTime{0};
    pkt.packet_len = 1200;
    pkt.set_ack_eliciting(true);
    for (std::size_t chunk_len: chunk_lens) {
        fiber::quic::QuicOutputFrame *frame = space.alloc_frame();
        if (frame == nullptr) {
            space.release_sidecar(pkt.sidecar);
            done_promise->set_value(std::unexpected(fiber::common::IoErr::NoMem));
            co_return;
        }
        frame->type = fiber::quic::QuicFrameType::Crypto;
        frame->u.crypto.offset = flight_offset;
        auto owned = fiber::quic::quic_output_frame_set_owned_data(*frame, flight.data() + flight_offset, chunk_len);
        if (!owned) {
            space.release_frame(*frame);
            space.release_sidecar(pkt.sidecar);
            done_promise->set_value(std::unexpected(owned.error()));
            co_return;
        }
        pkt.sidecar.push_back(*frame);
        flight_offset += chunk_len;
    }
    if (!space.sent_packets.push_back(pkt)) {
        space.release_sidecar(pkt.sidecar);
        done_promise->set_value(std::unexpected(fiber::common::IoErr::NoMem));
        co_return;
    }
    space.next_packet_number = 1;
    fiber::quic::quic_congestion_on_packet_sent(server.congestion(), 1200, true, false);

    // PTO long expired: the production requeue path moves every
    // unacknowledged CRYPTO frame back to pending, marked pto_probe, as the
    // probe itself.
    auto queued = fiber::quic::quic_queue_pto_probe_frames(server, fiber::quic::QuicTime{100000}, 0);
    if (!queued) {
        done_promise->set_value(std::unexpected(queued.error()));
        co_return;
    }
    if (!*queued) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::Invalid));
        co_return;
    }

    endpoint->schedule_send(server);

    PtoCryptoCoalesceSummary summary{};
    std::array<std::uint8_t, 1400> response{};
    std::uint64_t expected_offset = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        auto readable = co_await client.wait_readable(std::chrono::milliseconds(250));
        if (!readable) {
            break; // Quiet window past the retransmission: nothing else is due.
        }
        auto received = client.try_recv_from(response.data(), response.size());
        if (!received) {
            if (received.error() == fiber::common::IoErr::WouldBlock) {
                // A successful recv leaves the readiness state Ready, so the
                // next wait completes immediately and the recv reports the
                // drained queue — wait again rather than failing.
                continue;
            }
            done_promise->set_value(std::unexpected(received.error()));
            co_return;
        }
        ++summary.datagram_count;
        if (summary.datagram_count != 1) {
            continue; // Count the extras; the assertions fail on them.
        }
        auto decoded = fiber::quic::quic_decode_packet(peer, response.data(), received->size, client_cid.size());
        if (!decoded) {
            done_promise->set_value(std::unexpected(decoded.error()));
            co_return;
        }
        fiber::quic::QuicReadCursor payload(decoded->payload.readable_data(), decoded->payload.readable());
        while (!payload.empty()) {
            auto parsed = fiber::quic::quic_parse_frame_for_receiver(
                    fiber::quic::QuicConnectionRole::Client, fiber::quic::QuicEncryptionLevel::Handshake, payload);
            if (!parsed) {
                done_promise->set_value(std::unexpected(parsed.error()));
                co_return;
            }
            if (parsed->frame.type == fiber::quic::QuicFrameType::Crypto) {
                if (parsed->frame.u.crypto.offset != expected_offset) {
                    summary.crypto_stream_contiguous = false;
                }
                expected_offset = parsed->frame.u.crypto.offset + parsed->frame.u.crypto.length;
                summary.crypto_stream_len += parsed->frame.u.crypto.length;
                ++summary.crypto_frame_count;
            }
        }
    }

    client.close();
    done_promise->set_value(summary);
}

DetachedTask start_endpoint(fiber::quic::QuicUdpEndpoint *endpoint,
                            std::promise<fiber::common::IoResult<void>> *done_promise) {
    done_promise->set_value(endpoint->start());
    co_return;
}

DetachedTask recv_endpoint_twice(fiber::quic::QuicUdpEndpoint *endpoint,
                                 std::promise<TwoEndpointResults> *done_promise) {
    TwoEndpointResults results{.first = co_await endpoint->recv_once(), .second = co_await endpoint->recv_once()};
    done_promise->set_value(results);
}

DetachedTask observe_endpoint_connection_count_after_delay(fiber::quic::QuicUdpEndpoint *endpoint,
                                                           std::chrono::milliseconds delay,
                                                           std::promise<std::size_t> *done_promise) {
    co_await fiber::async::sleep(delay);
    done_promise->set_value(endpoint->active_connection_count());
    co_await endpoint->shutdown();
    fiber::event::EventLoop::current().stop();
}

DetachedTask send_datagram(fiber::event::EventLoop *loop, std::uint16_t port, const std::uint8_t *data, std::size_t len,
                           std::promise<fiber::common::IoErr> *done_promise) {
    fiber::net::UdpSocket client(*loop);
    auto bound = client.bind(loopback(0), {});
    if (!bound) {
        done_promise->set_value(bound.error());
        co_return;
    }

    auto sent = co_await client.send_to(data, len, loopback(port));
    done_promise->set_value(sent ? fiber::common::IoErr::None : sent.error());
    client.close();
}

DetachedTask send_datagram_and_recv_response(fiber::event::EventLoop *loop, std::uint16_t port,
                                             const std::uint8_t *data, std::size_t len, std::uint8_t *response,
                                             std::size_t response_cap,
                                             std::promise<fiber::common::IoResult<std::size_t>> *done_promise) {
    fiber::net::UdpSocket client(*loop);
    auto bound = client.bind(loopback(0), {});
    if (!bound) {
        done_promise->set_value(std::unexpected(bound.error()));
        co_return;
    }

    auto sent = co_await client.send_to(data, len, loopback(port));
    if (!sent) {
        done_promise->set_value(std::unexpected(sent.error()));
        client.close();
        co_return;
    }

    auto received = co_await client.recv_from(response, response_cap);
    done_promise->set_value(received ? fiber::common::IoResult<std::size_t>{received->size}
                                     : std::unexpected(received.error()));
    client.close();
}

DetachedTask
send_datagram_recv_response_with_port(fiber::event::EventLoop *loop, std::uint16_t port, const std::uint8_t *data,
                                      std::size_t len, std::uint8_t *response, std::size_t response_cap,
                                      std::promise<fiber::common::IoResult<PortResponseResult>> *done_promise) {
    fiber::net::UdpSocket client(*loop);
    auto bound = client.bind(loopback(0), {});
    if (!bound) {
        done_promise->set_value(std::unexpected(bound.error()));
        co_return;
    }
    const std::uint16_t local_port = client.local_addr().port();

    auto sent = co_await client.send_to(data, len, loopback(port));
    if (!sent) {
        done_promise->set_value(std::unexpected(sent.error()));
        client.close();
        co_return;
    }

    auto received = co_await client.recv_from(response, response_cap);
    if (!received) {
        done_promise->set_value(std::unexpected(received.error()));
        client.close();
        co_return;
    }

    client.close();
    done_promise->set_value(PortResponseResult{.port = local_port, .response_len = received->size});
}

DetachedTask
send_datagram_from_port_and_recv_response(fiber::event::EventLoop *loop, std::uint16_t port, std::uint16_t local_port,
                                          const std::uint8_t *data, std::size_t len, std::uint8_t *response,
                                          std::size_t response_cap,
                                          std::promise<fiber::common::IoResult<std::size_t>> *done_promise) {
    fiber::net::UdpSocket client(*loop);
    auto bound = client.bind(loopback(local_port), {});
    if (!bound) {
        done_promise->set_value(std::unexpected(bound.error()));
        co_return;
    }

    auto sent = co_await client.send_to(data, len, loopback(port));
    if (!sent) {
        done_promise->set_value(std::unexpected(sent.error()));
        client.close();
        co_return;
    }

    auto received = co_await client.recv_from(response, response_cap);
    done_promise->set_value(received ? fiber::common::IoResult<std::size_t>{received->size}
                                     : std::unexpected(received.error()));
    client.close();
}

DetachedTask send_distinct_initial_datagrams(fiber::event::EventLoop *loop, std::uint16_t port, std::size_t count,
                                             std::promise<fiber::common::IoErr> *done_promise) {
    fiber::net::UdpSocket client(*loop);
    auto bound = client.bind(loopback(0), {});
    if (!bound) {
        done_promise->set_value(bound.error());
        co_return;
    }

    const auto scid = cid_from_hex("11223344");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    for (std::size_t i = 0; i < count; ++i) {
        const std::array<std::uint8_t, 8> dcid_bytes{0x83,
                                                     0x94,
                                                     0xc8,
                                                     0xf0,
                                                     0x3e,
                                                     0x51,
                                                     static_cast<std::uint8_t>(i >> 8U),
                                                     static_cast<std::uint8_t>(i & 0xffU)};
        auto dcid = fiber::quic::QuicConnectionId::from_bytes(dcid_bytes.data(), dcid_bytes.size());
        if (!dcid) {
            done_promise->set_value(fiber::common::IoErr::Invalid);
            client.close();
            co_return;
        }
        build_initial_datagram(datagram, *dcid, scid);
        auto sent = co_await client.send_to(datagram.data(), datagram.size(), loopback(port));
        if (!sent) {
            done_promise->set_value(sent.error());
            client.close();
            co_return;
        }
    }

    done_promise->set_value(fiber::common::IoErr::None);
    client.close();
}

DetachedTask wait_endpoint_connection_count(fiber::quic::QuicUdpEndpoint *endpoint, std::size_t expected,
                                            std::chrono::milliseconds timeout,
                                            std::promise<std::size_t> *done_promise) {
    const auto deadline = endpoint->loop().now() + timeout;
    while (endpoint->active_connection_count() < expected && endpoint->loop().now() < deadline) {
        co_await fiber::async::sleep(std::chrono::milliseconds(5));
    }
    done_promise->set_value(endpoint->active_connection_count());
}

DetachedTask send_two_datagrams(fiber::event::EventLoop *loop, std::uint16_t port, const std::uint8_t *first,
                                std::size_t first_len, const std::uint8_t *second, std::size_t second_len,
                                std::promise<fiber::common::IoErr> *done_promise) {
    fiber::net::UdpSocket client(*loop);
    auto bound = client.bind(loopback(0), {});
    if (!bound) {
        done_promise->set_value(bound.error());
        co_return;
    }

    auto first_sent = co_await client.send_to(first, first_len, loopback(port));
    if (!first_sent) {
        done_promise->set_value(first_sent.error());
        client.close();
        co_return;
    }

    auto second_sent = co_await client.send_to(second, second_len, loopback(port));
    done_promise->set_value(second_sent ? fiber::common::IoErr::None : second_sent.error());
    client.close();
}

DetachedTask send_initial_then_retry_initial(fiber::event::EventLoop *loop, std::uint16_t port,
                                             const fiber::quic::QuicConnectionId original_dcid,
                                             const fiber::quic::QuicConnectionId client_scid,
                                             std::promise<fiber::common::IoResult<RetryInitialResult>> *done_promise) {
    fiber::net::UdpSocket client(*loop);
    auto bound = client.bind(loopback(0), {});
    if (!bound) {
        done_promise->set_value(std::unexpected(bound.error()));
        co_return;
    }

    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> first{};
    build_initial_datagram(first, original_dcid, client_scid, 1);
    auto first_sent = co_await client.send_to(first.data(), first.size(), loopback(port));
    if (!first_sent) {
        done_promise->set_value(std::unexpected(first_sent.error()));
        client.close();
        co_return;
    }

    std::array<std::uint8_t, 512> retry_response{};
    auto received = co_await client.recv_from(retry_response.data(), retry_response.size());
    if (!received) {
        done_promise->set_value(std::unexpected(received.error()));
        client.close();
        co_return;
    }

    auto retry = fiber::quic::quic_parse_packet_header(retry_response.data(), received->size, 0);
    if (!retry || retry->type != fiber::quic::QuicPacketType::Retry || retry->token.empty()) {
        done_promise->set_value(std::unexpected(retry ? fiber::common::IoErr::Invalid : retry.error()));
        client.close();
        co_return;
    }

    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> second{};
    build_initial_datagram(second, retry->scid, client_scid, 1, retry->token);
    auto second_sent = co_await client.send_to(second.data(), second.size(), loopback(port));
    if (!second_sent) {
        done_promise->set_value(std::unexpected(second_sent.error()));
        client.close();
        co_return;
    }

    done_promise->set_value(RetryInitialResult{.retry_scid = retry->scid, .token_len = retry->token.len});
    client.close();
}

DetachedTask close_endpoint(fiber::quic::QuicUdpEndpoint *endpoint, std::promise<void> *done_promise) {
    co_await endpoint->shutdown();
    done_promise->set_value();
}

DetachedTask remove_connection(fiber::quic::QuicUdpEndpoint *endpoint, fiber::quic::QuicConnectionId dcid,
                               std::promise<fiber::common::IoResult<void>> *done_promise) {
    done_promise->set_value(endpoint->remove_connection(dcid));
    co_return;
}

struct BlockedWriteStream {
    fiber::quic::QuicStream stream;
    bool stream_detached = false;
    bool writer_done = false;

    BlockedWriteStream() noexcept : stream(this, &BlockedWriteStream::on_detached) {}

    static void on_detached(void *owner, fiber::quic::QuicStream & /*unused*/) noexcept {
        auto *self = static_cast<BlockedWriteStream *>(owner);
        self->stream_detached = true;
        self->maybe_destroy();
    }

    void finish_writer() noexcept {
        writer_done = true;
        maybe_destroy();
    }

    void maybe_destroy() noexcept {
        if (stream_detached && writer_done) {
            delete this;
        }
    }
};

DetachedTask write_stream_once(BlockedWriteStream *owner,
                               std::promise<fiber::common::IoResult<std::size_t>> *done_promise) {
    auto written = co_await fiber::test::quic_stream_write(owner->stream, iobuf_of("!"));
    owner->finish_writer();
    done_promise->set_value(written);
}

DetachedTask detach_with_blocked_peer_data_write(fiber::quic::QuicUdpEndpoint *endpoint,
                                                 fiber::quic::QuicConnection *connection,
                                                 fiber::quic::QuicConnectionId dcid,
                                                 std::promise<fiber::common::IoResult<std::size_t>> *write_promise,
                                                 std::promise<fiber::common::IoResult<void>> *close_promise) {
    auto fail = [write_promise, close_promise](fiber::common::IoErr error) noexcept {
        write_promise->set_value(std::unexpected(error));
        close_promise->set_value(std::unexpected(error));
    };

    if (connection == nullptr) {
        fail(fiber::common::IoErr::Invalid);
        co_return;
    }

    fiber::quic::QuicConnection::Ops ops{};
    ops.create_peer_stream = [](void * /*unused*/, std::uint64_t /*unused*/,
                                fiber::quic::QuicConnection & /*unused*/) noexcept {
        auto *owner = new (std::nothrow) BlockedWriteStream();
        if (owner == nullptr) {
            return fiber::quic::QuicPeerStreamResult::fail_no_mem();
        }
        return fiber::quic::QuicPeerStreamResult::accept(owner->stream);
    };
    auto ops_set = connection->set_app_ops(nullptr, ops);
    if (!ops_set) {
        fail(ops_set.error());
        co_return;
    }

    fiber::quic::QuicMaxStreamDataFrame stream_credit{};
    stream_credit.id = 0;
    stream_credit.limit = 1;
    auto granted = connection->recv_max_stream_data_frame(stream_credit);
    if (!granted) {
        fail(granted.error());
        co_return;
    }

    fiber::quic::QuicStream *stream = connection->find_stream(0);
    if (stream == nullptr) {
        fail(fiber::common::IoErr::NotFound);
        co_return;
    }

    auto *owner = static_cast<BlockedWriteStream *>(stream->owner());
    fiber::event::EventLoop &loop = fiber::event::EventLoop::current();
    fiber::async::spawn(loop, [owner, write_promise]() { return write_stream_once(owner, write_promise); });

    // Let the writer run first and link its WriteAwaiter into the connection's
    // peer-data list. Stream credit is available, while connection MAX_DATA is
    // intentionally still zero, so this can only block on that list.
    co_await fiber::async::sleep(std::chrono::milliseconds(20));
    close_promise->set_value(endpoint->remove_connection(dcid));
}

DetachedTask establish_connection(fiber::quic::QuicConnection *connection, std::uint64_t active_connection_id_limit,
                                  std::promise<fiber::common::IoResult<void>> *done_promise) {
    if (connection == nullptr) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::Invalid));
        co_return;
    }

    fiber::quic::QuicTransportParams params{};
    params.has_initial_source_connection_id = true;
    params.initial_source_connection_id = connection->remote_connection_id();
    params.max_udp_payload_size = fiber::quic::kMinInitialDatagramSize;
    params.active_connection_id_limit = active_connection_id_limit;

    auto applied = connection->apply_peer_transport_params(params);
    if (!applied) {
        done_promise->set_value(std::unexpected(applied.error()));
        co_return;
    }
    auto established = connection->mark_established();
    if (!established) {
        done_promise->set_value(std::unexpected(established.error()));
        co_return;
    }
    done_promise->set_value({});
    co_return;
}

DetachedTask retire_connection_id(fiber::quic::QuicConnection *connection, std::uint64_t sequence_number,
                                  fiber::quic::QuicConnectionId packet_dcid,
                                  std::promise<fiber::common::IoResult<bool>> *done_promise) {
    if (connection == nullptr) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::Invalid));
        co_return;
    }

    fiber::quic::QuicRetireConnectionIdFrame frame{};
    frame.sequence_number = sequence_number;
    done_promise->set_value(connection->recv_retire_connection_id_frame(frame, packet_dcid));
    co_return;
}

DetachedTask prepare_connection_for_new_token(fiber::quic::QuicConnection *connection,
                                              std::promise<fiber::common::IoResult<PathChallengeBytes>> *done_promise) {
    if (connection == nullptr) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::Invalid));
        co_return;
    }

    constexpr fiber::quic::QuicCryptoSuite suite = fiber::quic::QuicCryptoSuite::Aes128GcmSha256;
    std::array<std::uint8_t, fiber::quic::kQuicMaxSecretLength> app_secret{};
    fill_new_token_test_secret(app_secret);

    auto read_secret = connection->install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, false,
                                                             suite, app_secret.data(), 32);
    if (!read_secret) {
        done_promise->set_value(std::unexpected(read_secret.error()));
        co_return;
    }
    auto write_secret = connection->install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, true,
                                                              suite, app_secret.data(), 32);
    if (!write_secret) {
        done_promise->set_value(std::unexpected(write_secret.error()));
        co_return;
    }

    auto *path = connection->active_path();
    if (path == nullptr) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::Invalid));
        co_return;
    }

    // Model the completed handshake this flow presupposes: the PATH_RESPONSE
    // travels on 1-RTT, which a server only processes once its handshake is
    // complete. A server establishes and confirms in the same transition.
    auto established = connection->mark_established();
    if (!established) {
        done_promise->set_value(std::unexpected(established.error()));
        co_return;
    }
    connection->confirm_handshake();

    const auto now = fiber::quic::quic_time_ms(fiber::event::EventLoop::current().now());
    auto validating = connection->paths().start_validation(*path, now);
    if (!validating) {
        done_promise->set_value(std::unexpected(validating.error()));
        co_return;
    }
    connection->paths().clear_frames(*path, fiber::quic::QuicFrameType::PathChallenge);

    PathChallengeBytes challenge{};
    std::memcpy(challenge.data(), path->challenge, challenge.size());
    done_promise->set_value(challenge);
    co_return;
}

DetachedTask
recv_coalesced_initial_handshake(fiber::event::EventLoop *loop, fiber::quic::QuicUdpEndpoint *endpoint,
                                 std::promise<fiber::common::IoResult<CoalescedPacketSummary>> *done_promise) {
    fiber::net::UdpSocket client(*loop);
    auto bound = client.bind(loopback(0), {});
    if (!bound) {
        done_promise->set_value(std::unexpected(bound.error()));
        co_return;
    }

    const auto original_dcid = cid_from_hex("8394c8f03e515708");
    const auto server_cid = cid_from_hex("0102030405060708");
    const auto client_cid = cid_from_hex("1112131415161718");
    constexpr fiber::quic::QuicCryptoSuite suite = fiber::quic::QuicCryptoSuite::Aes128GcmSha256;
    std::array<std::uint8_t, fiber::quic::kQuicMaxSecretLength> handshake_secret{};
    for (std::size_t i = 0; i < 32; ++i) {
        handshake_secret[i] = static_cast<std::uint8_t>(0x80U + i);
    }

    fiber::test::QuicTestEndpoint peer_host(fiber::event::EventLoop::current());
    fiber::quic::QuicConnection::Options server_options{};
    server_options.role = fiber::quic::QuicConnectionRole::Server;
    server_options.local_addr = endpoint->local_addr();
    server_options.remote_addr = client.local_addr();
    server_options.local_connection_id = server_cid;
    server_options.remote_connection_id = client_cid;
    fiber::quic::QuicConnection server(peer_host.get(), server_options);
    auto *path = server.active_path();
    if (path == nullptr) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::Invalid));
        co_return;
    }
    path->validated = true;

    auto initial_ready = server.init_initial_crypto(original_dcid);
    if (!initial_ready) {
        done_promise->set_value(std::unexpected(initial_ready.error()));
        co_return;
    }
    auto server_handshake_secret = server.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Handshake, true,
                                                                    suite, handshake_secret.data(), 32);
    if (!server_handshake_secret) {
        done_promise->set_value(std::unexpected(server_handshake_secret.error()));
        co_return;
    }

    auto &initial_space = *server.find_packet_number_space(fiber::quic::QuicEncryptionLevel::Initial);
    fiber::quic::QuicOutputFrame *initial_ping = initial_space.alloc_frame();
    if (initial_ping == nullptr) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::NoMem));
        co_return;
    }
    initial_ping->type = fiber::quic::QuicFrameType::Ping;
    initial_space.pending_frames.push_back(*initial_ping);

    auto &handshake_space = *server.find_packet_number_space(fiber::quic::QuicEncryptionLevel::Handshake);
    fiber::quic::QuicOutputFrame *handshake_ping = handshake_space.alloc_frame();
    if (handshake_ping == nullptr) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::NoMem));
        co_return;
    }
    handshake_ping->type = fiber::quic::QuicFrameType::Ping;
    handshake_space.pending_frames.push_back(*handshake_ping);

    fiber::quic::QuicConnection::Options client_options{};
    client_options.role = fiber::quic::QuicConnectionRole::Client;
    fiber::quic::QuicConnection peer(peer_host.get(), client_options);
    auto peer_initial_ready = peer.init_initial_crypto(original_dcid);
    if (!peer_initial_ready) {
        done_promise->set_value(std::unexpected(peer_initial_ready.error()));
        co_return;
    }
    auto peer_handshake_secret = peer.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Handshake, false,
                                                                suite, handshake_secret.data(), 32);
    if (!peer_handshake_secret) {
        done_promise->set_value(std::unexpected(peer_handshake_secret.error()));
        co_return;
    }

    endpoint->schedule_send(server);

    auto readable = co_await client.wait_readable(std::chrono::milliseconds{500});
    if (!readable) {
        done_promise->set_value(std::unexpected(readable.error()));
        co_return;
    }

    std::array<std::uint8_t, 1400> response{};
    auto received = client.try_recv_from(response.data(), response.size());
    if (!received) {
        done_promise->set_value(std::unexpected(received.error()));
        co_return;
    }
    auto first = fiber::quic::quic_decode_packet(peer, response.data(), received->size, 0);
    if (!first) {
        done_promise->set_value(std::unexpected(first.error()));
        co_return;
    }
    auto first_summary = summarize_decoded_payload(fiber::quic::QuicConnectionRole::Client, *first);
    if (!first_summary) {
        done_promise->set_value(std::unexpected(first_summary.error()));
        co_return;
    }

    const std::size_t second_offset = first->header.packet_len;
    if (second_offset >= received->size) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::Invalid));
        co_return;
    }

    auto second =
            fiber::quic::quic_decode_packet(peer, response.data() + second_offset, received->size - second_offset, 0);
    if (!second) {
        done_promise->set_value(std::unexpected(second.error()));
        co_return;
    }
    auto second_summary = summarize_decoded_payload(fiber::quic::QuicConnectionRole::Client, *second);
    if (!second_summary) {
        done_promise->set_value(std::unexpected(second_summary.error()));
        co_return;
    }

    done_promise->set_value(CoalescedPacketSummary{.datagram_len = received->size,
                                                   .first_packet_len = first->header.packet_len,
                                                   .first_type = first->header.type,
                                                   .second_type = second->header.type,
                                                   .first_ack_eliciting = first_summary->ack_eliciting,
                                                   .second_ack_eliciting = second_summary->ack_eliciting});
    client.close();
}

DetachedTask
recv_handshake_packet_with_many_frames(fiber::event::EventLoop *loop, fiber::quic::QuicUdpEndpoint *endpoint,
                                       std::promise<fiber::common::IoResult<ManyFramePacketSummary>> *done_promise) {
    fiber::net::UdpSocket client(*loop);
    fiber::net::UdpBindOptions bind_options{};
    bind_options.recv_ecn = true;
    auto bound = client.bind(loopback(0), bind_options);
    if (!bound) {
        done_promise->set_value(std::unexpected(bound.error()));
        co_return;
    }

    const auto server_cid = cid_from_hex("2223242526272829");
    const auto client_cid = cid_from_hex("3132333435363738");
    constexpr fiber::quic::QuicCryptoSuite suite = fiber::quic::QuicCryptoSuite::Aes128GcmSha256;
    std::array<std::uint8_t, fiber::quic::kQuicMaxSecretLength> handshake_secret{};
    for (std::size_t i = 0; i < 32; ++i) {
        handshake_secret[i] = static_cast<std::uint8_t>(0x40U + i);
    }

    fiber::test::QuicTestEndpoint peer_host(fiber::event::EventLoop::current());
    fiber::quic::QuicConnection::Options server_options{};
    server_options.role = fiber::quic::QuicConnectionRole::Server;
    server_options.local_addr = endpoint->local_addr();
    server_options.remote_addr = client.local_addr();
    server_options.local_connection_id = server_cid;
    server_options.remote_connection_id = client_cid;
    fiber::quic::QuicConnection server(peer_host.get(), server_options);
    auto *path = server.active_path();
    if (path == nullptr) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::Invalid));
        co_return;
    }
    path->validated = true;

    auto server_secret = server.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Handshake, true, suite,
                                                          handshake_secret.data(), 32);
    if (!server_secret) {
        done_promise->set_value(std::unexpected(server_secret.error()));
        co_return;
    }

    auto &space = *server.find_packet_number_space(fiber::quic::QuicEncryptionLevel::Handshake);
    space.send_ack = true;
    space.pending_ack = 3;
    for (std::size_t i = 0; i < 12; ++i) {
        fiber::quic::QuicOutputFrame *frame = space.alloc_frame();
        if (frame == nullptr) {
            done_promise->set_value(std::unexpected(fiber::common::IoErr::NoMem));
            co_return;
        }
        frame->type = fiber::quic::QuicFrameType::Ping;
        space.pending_frames.push_back(*frame);
    }

    fiber::quic::QuicConnection::Options client_options{};
    client_options.role = fiber::quic::QuicConnectionRole::Client;
    fiber::quic::QuicConnection peer(peer_host.get(), client_options);
    auto peer_secret = peer.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Handshake, false, suite,
                                                      handshake_secret.data(), 32);
    if (!peer_secret) {
        done_promise->set_value(std::unexpected(peer_secret.error()));
        co_return;
    }

    endpoint->schedule_send(server);

    auto readable = co_await client.wait_readable(std::chrono::milliseconds{500});
    if (!readable) {
        done_promise->set_value(std::unexpected(readable.error()));
        co_return;
    }

    std::array<std::uint8_t, 1400> response{};
    auto received = client.try_recv_packet(response.data(), response.size());
    if (!received) {
        done_promise->set_value(std::unexpected(received.error()));
        co_return;
    }
    auto decoded = fiber::quic::quic_decode_packet(peer, response.data(), received->size, 0);
    if (!decoded) {
        done_promise->set_value(std::unexpected(decoded.error()));
        co_return;
    }
    auto decoded_summary = summarize_decoded_payload(fiber::quic::QuicConnectionRole::Client, *decoded);
    if (!decoded_summary) {
        done_promise->set_value(std::unexpected(decoded_summary.error()));
        co_return;
    }

    const std::size_t sent_count = space.sent_packets.live_count();
    const fiber::quic::QuicSentPacket *first_sent = space.sent_packets.front();
    done_promise->set_value(ManyFramePacketSummary{
            .decoded_frame_count = decoded_summary->frame_count,
            .sent_frame_count = sent_count,
            .ecn = received->ecn,
            .pending_empty = space.pending_frames.empty(),
            .sending_empty = true,
            .ack_frame_available = !space.ack_frame.hook.linked(),
            .packet_accounted_by_ack_eliciting_frame = first_sent != nullptr && first_sent->is_ack_eliciting() &&
                                                       first_sent->packet_len != 0 && first_sent->has_ack() &&
                                                       first_sent->sidecar.empty(),
    });
    client.close();
}

DetachedTask
recv_split_handshake_crypto_frame(fiber::event::EventLoop *loop, fiber::quic::QuicUdpEndpoint *endpoint,
                                  std::promise<fiber::common::IoResult<SplitFramePacketSummary>> *done_promise) {
    fiber::net::UdpSocket client(*loop);
    auto bound = client.bind(loopback(0), {});
    if (!bound) {
        done_promise->set_value(std::unexpected(bound.error()));
        co_return;
    }

    const auto server_cid = cid_from_hex("5152535455565758");
    const auto client_cid = cid_from_hex("6162636465666768");
    constexpr fiber::quic::QuicCryptoSuite suite = fiber::quic::QuicCryptoSuite::Aes128GcmSha256;
    std::array<std::uint8_t, fiber::quic::kQuicMaxSecretLength> handshake_secret{};
    for (std::size_t i = 0; i < 32; ++i) {
        handshake_secret[i] = static_cast<std::uint8_t>(0x20U + i);
    }

    fiber::test::QuicTestEndpoint peer_host(fiber::event::EventLoop::current());
    fiber::quic::QuicConnection::Options server_options{};
    server_options.role = fiber::quic::QuicConnectionRole::Server;
    server_options.local_addr = endpoint->local_addr();
    server_options.remote_addr = client.local_addr();
    server_options.local_connection_id = server_cid;
    server_options.remote_connection_id = client_cid;
    fiber::quic::QuicConnection server(peer_host.get(), server_options);
    auto *path = server.active_path();
    if (path == nullptr) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::Invalid));
        co_return;
    }
    path->validated = true;
    server.congestion().window = fiber::quic::kQuicCongestionMinInitialSize;

    auto server_secret = server.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Handshake, true, suite,
                                                          handshake_secret.data(), 32);
    if (!server_secret) {
        done_promise->set_value(std::unexpected(server_secret.error()));
        co_return;
    }

    std::array<std::uint8_t, 1800> crypto_data{};
    for (std::size_t i = 0; i < crypto_data.size(); ++i) {
        crypto_data[i] = static_cast<std::uint8_t>(i);
    }
    auto &space = *server.find_packet_number_space(fiber::quic::QuicEncryptionLevel::Handshake);
    fiber::quic::QuicOutputFrame *crypto = space.alloc_frame();
    if (crypto == nullptr) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::NoMem));
        co_return;
    }
    crypto->type = fiber::quic::QuicFrameType::Crypto;
    crypto->u.crypto.offset = 0;
    auto owned = fiber::quic::quic_output_frame_set_owned_data(*crypto, crypto_data.data(), crypto_data.size());
    if (!owned) {
        space.release_frame(*crypto);
        done_promise->set_value(std::unexpected(owned.error()));
        co_return;
    }
    space.pending_frames.push_back(*crypto);

    fiber::quic::QuicConnection::Options client_options{};
    client_options.role = fiber::quic::QuicConnectionRole::Client;
    fiber::quic::QuicConnection peer(peer_host.get(), client_options);
    auto peer_secret = peer.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Handshake, false, suite,
                                                      handshake_secret.data(), 32);
    if (!peer_secret) {
        done_promise->set_value(std::unexpected(peer_secret.error()));
        co_return;
    }

    endpoint->schedule_send(server);

    auto readable = co_await client.wait_readable(std::chrono::milliseconds{500});
    if (!readable) {
        done_promise->set_value(std::unexpected(readable.error()));
        co_return;
    }

    std::array<std::uint8_t, 1400> response{};
    auto received = client.try_recv_from(response.data(), response.size());
    if (!received) {
        done_promise->set_value(std::unexpected(received.error()));
        co_return;
    }
    auto decoded = fiber::quic::quic_decode_packet(peer, response.data(), received->size, 0);
    if (!decoded) {
        done_promise->set_value(std::unexpected(decoded.error()));
        co_return;
    }
    auto decoded_summary = summarize_decoded_payload(fiber::quic::QuicConnectionRole::Client, *decoded);
    if (!decoded_summary) {
        done_promise->set_value(std::unexpected(decoded_summary.error()));
        co_return;
    }

    const fiber::quic::QuicSentPacket *sent_pkt = space.sent_packets.front();
    const fiber::quic::QuicOutputFrame *sent = sent_pkt != nullptr ? sent_pkt->sidecar.front() : nullptr;
    const fiber::quic::QuicOutputFrame *pending = space.pending_frames.front();
    done_promise->set_value(SplitFramePacketSummary{
            .decoded_frame_count = decoded_summary->frame_count,
            .sent_crypto_len = sent != nullptr && sent->data ? sent->data.readable() : 0,
            .pending_crypto_len = pending != nullptr && pending->data ? pending->data.readable() : 0,
            .pending_owned = pending != nullptr && pending->data,
            .sending_empty = true,
            .in_flight = server.congestion().in_flight,
            .shares_storage = sent != nullptr && pending != nullptr && sent->data.same_storage(pending->data),
            .payload_matches =
                    sent != nullptr && pending != nullptr &&
                    sent->data.readable() + pending->data.readable() == crypto_data.size() &&
                    std::memcmp(sent->data.readable_data(), crypto_data.data(), sent->data.readable()) == 0 &&
                    std::memcmp(pending->data.readable_data(), crypto_data.data() + sent->data.readable(),
                                pending->data.readable()) == 0,
    });
    client.close();
}

DetachedTask recv_handshake_ack_only_when_congestion_full(
        fiber::event::EventLoop *loop, fiber::quic::QuicUdpEndpoint *endpoint,
        std::promise<fiber::common::IoResult<AckOnlyPacketSummary>> *done_promise) {
    fiber::net::UdpSocket client(*loop);
    auto bound = client.bind(loopback(0), {});
    if (!bound) {
        done_promise->set_value(std::unexpected(bound.error()));
        co_return;
    }

    const auto server_cid = cid_from_hex("7172737475767778");
    const auto client_cid = cid_from_hex("8182838485868788");
    constexpr fiber::quic::QuicCryptoSuite suite = fiber::quic::QuicCryptoSuite::Aes128GcmSha256;
    std::array<std::uint8_t, fiber::quic::kQuicMaxSecretLength> handshake_secret{};
    for (std::size_t i = 0; i < 32; ++i) {
        handshake_secret[i] = static_cast<std::uint8_t>(0x60U + i);
    }

    fiber::test::QuicTestEndpoint peer_host(fiber::event::EventLoop::current());
    fiber::quic::QuicConnection::Options server_options{};
    server_options.role = fiber::quic::QuicConnectionRole::Server;
    server_options.local_addr = endpoint->local_addr();
    server_options.remote_addr = client.local_addr();
    server_options.local_connection_id = server_cid;
    server_options.remote_connection_id = client_cid;
    fiber::quic::QuicConnection server(peer_host.get(), server_options);
    auto *path = server.active_path();
    if (path == nullptr) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::Invalid));
        co_return;
    }
    path->validated = true;
    server.congestion().window = fiber::quic::kQuicCongestionMinInitialSize;
    server.congestion().in_flight = server.congestion().window;

    auto server_secret = server.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Handshake, true, suite,
                                                          handshake_secret.data(), 32);
    if (!server_secret) {
        done_promise->set_value(std::unexpected(server_secret.error()));
        co_return;
    }

    auto &space = *server.find_packet_number_space(fiber::quic::QuicEncryptionLevel::Handshake);
    space.send_ack = true;
    space.pending_ack = 3;
    space.largest_received_packet_number = 3;

    fiber::quic::QuicOutputFrame *ping = space.alloc_frame();
    if (ping == nullptr) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::NoMem));
        co_return;
    }
    ping->type = fiber::quic::QuicFrameType::Ping;
    space.pending_frames.push_back(*ping);

    fiber::quic::QuicConnection::Options client_options{};
    client_options.role = fiber::quic::QuicConnectionRole::Client;
    fiber::quic::QuicConnection peer(peer_host.get(), client_options);
    auto peer_secret = peer.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Handshake, false, suite,
                                                      handshake_secret.data(), 32);
    if (!peer_secret) {
        done_promise->set_value(std::unexpected(peer_secret.error()));
        co_return;
    }

    endpoint->schedule_send(server);

    auto readable = co_await client.wait_readable(std::chrono::milliseconds{500});
    if (!readable) {
        done_promise->set_value(std::unexpected(readable.error()));
        co_return;
    }

    std::array<std::uint8_t, 1400> response{};
    auto received = client.try_recv_from(response.data(), response.size());
    if (!received) {
        done_promise->set_value(std::unexpected(received.error()));
        co_return;
    }
    auto decoded = fiber::quic::quic_decode_packet(peer, response.data(), received->size, 0);
    if (!decoded) {
        done_promise->set_value(std::unexpected(decoded.error()));
        co_return;
    }
    auto decoded_summary = summarize_decoded_payload(fiber::quic::QuicConnectionRole::Client, *decoded);
    if (!decoded_summary) {
        done_promise->set_value(std::unexpected(decoded_summary.error()));
        co_return;
    }

    const auto loss_timer =
            fiber::quic::quic_loss_detection_timer(server, fiber::quic::QuicTime{0}, server.pto_count());
    done_promise->set_value(AckOnlyPacketSummary{
            .datagram_len = received->size,
            .decoded_frame_count = decoded_summary->frame_count,
            .ack_eliciting = decoded_summary->ack_eliciting,
            .data_pending = space.pending_frames.front() == ping,
            .sending_empty = true,
            .sent_empty = space.sent_packets.empty(),
            .loss_timer_none = loss_timer.mode == fiber::quic::QuicLossTimerMode::None,
            .in_flight = server.congestion().in_flight,
    });
    client.close();
}

// Sends one ACK-only Initial datagram from `sender_role` and reports what the
// wire carried. RFC 9000 §14.1: a client MUST expand every UDP datagram with
// an Initial packet to 1200 bytes, ACK-only ones included; a server is bound
// to that floor only when its Initial packet is ack-eliciting.
DetachedTask
recv_initial_ack_only_datagram(fiber::event::EventLoop *loop, fiber::quic::QuicUdpEndpoint *endpoint,
                               fiber::quic::QuicConnectionRole sender_role,
                               std::promise<fiber::common::IoResult<InitialAckPaddingSummary>> *done_promise) {
    fiber::net::UdpSocket peer_sock(*loop);
    auto bound = peer_sock.bind(loopback(0), {});
    if (!bound) {
        done_promise->set_value(std::unexpected(bound.error()));
        co_return;
    }

    const auto server_cid = cid_from_hex("a1b2c3d4e5f60718");
    const auto client_cid = cid_from_hex("b1c2d3e4f5061728");
    const bool sender_is_client = sender_role == fiber::quic::QuicConnectionRole::Client;
    // The Initial packet protection keys derive from the DCID the sender
    // writes (RFC 9001 §5.2): the client's chosen remote CID, echoed by a
    // server.
    const fiber::quic::QuicConnectionId dcid = sender_is_client ? server_cid : client_cid;
    const fiber::quic::QuicConnectionId scid = sender_is_client ? client_cid : server_cid;

    fiber::test::QuicTestEndpoint host(fiber::event::EventLoop::current());
    fiber::quic::QuicConnection::Options sender_options{};
    sender_options.role = sender_role;
    sender_options.local_addr = endpoint->local_addr();
    sender_options.remote_addr = peer_sock.local_addr();
    sender_options.local_connection_id = scid;
    sender_options.remote_connection_id = dcid;
    fiber::quic::QuicConnection sender(host.get(), sender_options);
    auto *path = sender.active_path();
    if (path == nullptr) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::Invalid));
        co_return;
    }
    path->validated = true;

    auto sender_keys = sender.init_initial_crypto(dcid);
    if (!sender_keys) {
        done_promise->set_value(std::unexpected(sender_keys.error()));
        co_return;
    }

    // ACK-only Initial: the ACK frame is generated at datagram-build time, so
    // the pending frame queue is empty when the padding decision is made —
    // the exact shape §14.1's client rule must cover.
    auto &space = *sender.find_packet_number_space(fiber::quic::QuicEncryptionLevel::Initial);
    space.send_ack = true;
    space.pending_ack = 3;

    fiber::quic::QuicConnection::Options decoder_options{};
    decoder_options.role =
            sender_is_client ? fiber::quic::QuicConnectionRole::Server : fiber::quic::QuicConnectionRole::Client;
    fiber::quic::QuicConnection decoder(host.get(), decoder_options);
    auto decoder_keys = decoder.init_initial_crypto(dcid);
    if (!decoder_keys) {
        done_promise->set_value(std::unexpected(decoder_keys.error()));
        co_return;
    }

    endpoint->schedule_send(sender);

    auto readable = co_await peer_sock.wait_readable(std::chrono::milliseconds{500});
    if (!readable) {
        done_promise->set_value(std::unexpected(readable.error()));
        co_return;
    }

    std::array<std::uint8_t, 1500> response{};
    auto received = peer_sock.try_recv_from(response.data(), response.size());
    if (!received) {
        done_promise->set_value(std::unexpected(received.error()));
        co_return;
    }
    auto decoded = fiber::quic::quic_decode_packet(decoder, response.data(), received->size, 0);
    if (!decoded) {
        done_promise->set_value(std::unexpected(decoded.error()));
        co_return;
    }

    InitialAckPaddingSummary summary{};
    summary.datagram_len = received->size;
    summary.packet_type = decoded->header.type;
    fiber::quic::QuicReadCursor payload(decoded->payload.readable_data(), decoded->payload.readable());
    while (!payload.empty()) {
        auto parsed = fiber::quic::quic_parse_frame_for_receiver(decoder_options.role, decoded->header.level, payload);
        if (!parsed) {
            done_promise->set_value(std::unexpected(parsed.error()));
            co_return;
        }
        if (summary.frame_count == 0) {
            summary.first_frame = parsed->frame.type;
        }
        if (parsed->frame.type != fiber::quic::QuicFrameType::Padding) {
            ++summary.non_padding_frame_count;
        }
        ++summary.frame_count;
        summary.ack_eliciting = summary.ack_eliciting || parsed->frame.ack_eliciting;
    }
    done_promise->set_value(summary);
    peer_sock.close();
}

DetachedTask recv_application_stream_frame(fiber::event::EventLoop *loop, fiber::quic::QuicUdpEndpoint *endpoint,
                                           std::promise<fiber::common::IoResult<StreamPacketSummary>> *done_promise) {
    fiber::net::UdpSocket client(*loop);
    auto bound = client.bind(loopback(0), {});
    if (!bound) {
        done_promise->set_value(std::unexpected(bound.error()));
        co_return;
    }

    const auto server_cid = cid_from_hex("c1c2c3c4c5c6c7c8");
    const auto client_cid = cid_from_hex("d1d2d3d4d5d6d7d8");
    constexpr fiber::quic::QuicCryptoSuite suite = fiber::quic::QuicCryptoSuite::Aes128GcmSha256;
    std::array<std::uint8_t, fiber::quic::kQuicMaxSecretLength> app_secret{};
    for (std::size_t i = 0; i < 32; ++i) {
        app_secret[i] = static_cast<std::uint8_t>(0xa0U + i);
    }

    fiber::test::QuicTestEndpoint peer_host(fiber::event::EventLoop::current());
    fiber::quic::QuicConnection::Options server_options{};
    server_options.role = fiber::quic::QuicConnectionRole::Server;
    server_options.local_addr = endpoint->local_addr();
    server_options.remote_addr = client.local_addr();
    server_options.local_connection_id = server_cid;
    server_options.remote_connection_id = client_cid;
    server_options.ops.create_peer_stream = make_test_stream;
    fiber::quic::QuicConnection server(peer_host.get(), server_options);
    auto *path = server.active_path();
    if (path == nullptr) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::Invalid));
        co_return;
    }
    path->validated = true;

    auto server_secret = server.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, true, suite,
                                                          app_secret.data(), 32);
    if (!server_secret) {
        done_promise->set_value(std::unexpected(server_secret.error()));
        co_return;
    }

    auto stream = server.get_or_create_peer_stream(0);
    if (!stream) {
        done_promise->set_value(std::unexpected(stream.error()));
        co_return;
    }
    fiber::quic::QuicMaxStreamDataFrame limit{};
    limit.id = 0;
    limit.limit = 1024;
    auto max_stream_data = server.recv_max_stream_data_frame(limit);
    if (!max_stream_data) {
        done_promise->set_value(std::unexpected(max_stream_data.error()));
        co_return;
    }
    fiber::quic::QuicMaxDataFrame max_data{};
    max_data.max_data = 1024;
    auto max_conn_data = server.recv_max_data_frame(max_data);
    if (!max_conn_data) {
        done_promise->set_value(std::unexpected(max_conn_data.error()));
        co_return;
    }
    auto written = (*stream)->try_write(iobuf_of("stream"));
    if (!written) {
        done_promise->set_value(std::unexpected(written.error()));
        co_return;
    }

    fiber::quic::QuicConnection::Options client_options{};
    client_options.role = fiber::quic::QuicConnectionRole::Client;
    fiber::quic::QuicConnection peer(peer_host.get(), client_options);
    auto peer_secret = peer.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, false, suite,
                                                      app_secret.data(), 32);
    if (!peer_secret) {
        done_promise->set_value(std::unexpected(peer_secret.error()));
        co_return;
    }

    endpoint->schedule_send(server);

    auto readable = co_await client.wait_readable(std::chrono::milliseconds{500});
    if (!readable) {
        done_promise->set_value(std::unexpected(readable.error()));
        co_return;
    }

    std::array<std::uint8_t, 1400> response{};
    auto received = client.try_recv_from(response.data(), response.size());
    if (!received) {
        done_promise->set_value(std::unexpected(received.error()));
        co_return;
    }
    auto decoded = fiber::quic::quic_decode_packet(peer, response.data(), received->size, client_cid.size());
    if (!decoded) {
        done_promise->set_value(std::unexpected(decoded.error()));
        co_return;
    }
    auto decoded_summary = summarize_decoded_payload(fiber::quic::QuicConnectionRole::Client, *decoded);
    if (!decoded_summary) {
        done_promise->set_value(std::unexpected(decoded_summary.error()));
        co_return;
    }

    fiber::quic::QuicReadCursor payload(decoded->payload.readable_data(), decoded->payload.readable());
    auto parsed = fiber::quic::quic_parse_frame_for_receiver(fiber::quic::QuicConnectionRole::Client,
                                                             fiber::quic::QuicEncryptionLevel::Application, payload);
    if (!parsed) {
        done_promise->set_value(std::unexpected(parsed.error()));
        co_return;
    }
    if (parsed->frame.type != fiber::quic::QuicFrameType::Stream || parsed->frame.data.len > 8) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::Invalid));
        co_return;
    }

    StreamPacketSummary summary{};
    summary.decoded_frame_count = decoded_summary->frame_count;
    summary.stream_id = parsed->frame.u.stream.stream_id;
    summary.stream_offset = parsed->frame.u.stream.offset;
    summary.stream_length = parsed->frame.u.stream.length;
    summary.has_length = parsed->frame.u.stream.has_length;
    summary.fin = parsed->frame.u.stream.fin;
    std::memcpy(summary.data.data(), parsed->frame.data.data, parsed->frame.data.len);
    done_promise->set_value(summary);
    client.close();
}

fiber::async::Task<fiber::common::IoResult<fiber::quic::QuicPacketDecodeResult>>
receive_application_packet(fiber::net::UdpSocket &client, fiber::quic::QuicConnection &peer) {
    std::array<std::uint8_t, 1400> bytes{};
    auto received = co_await client.recv_from(bytes.data(), bytes.size(), std::chrono::milliseconds{500});
    if (!received) {
        co_return std::unexpected(received.error());
    }
    co_return fiber::quic::quic_decode_packet(peer, bytes.data(), received->size, 0);
}

template<typename F>
void run_application_stream_packet_test(F &&body) {
    fiber::test::run_in_quic_loop_task([&](fiber::event::EventLoop &loop) -> fiber::async::Task<void> {
        fiber::net::UdpSocket client(loop);
        auto bound = client.bind(loopback(0), {});
        EXPECT_TRUE(bound.has_value());
        if (!bound) {
            co_return;
        }
        fiber::test::QuicTestEndpoint host(loop);
        fiber::quic::QuicConnection::Options options{};
        options.role = fiber::quic::QuicConnectionRole::Server;
        options.local_addr = host.get().local_addr();
        options.remote_addr = client.local_addr();
        options.ops.create_peer_stream = make_test_stream;
        fiber::quic::QuicConnection server(host.get(), options);
        fiber::quic::QuicConnection::Options peer_options{};
        peer_options.role = fiber::quic::QuicConnectionRole::Client;
        fiber::quic::QuicConnection peer(host.get(), peer_options);
        auto setup = [&]() {
            ASSERT_NE(server.active_path(), nullptr);
            server.active_path()->validated = true;
            std::array<std::uint8_t, 32> secret{};
            constexpr auto suite = fiber::quic::QuicCryptoSuite::Aes128GcmSha256;
            constexpr auto level = fiber::quic::QuicEncryptionLevel::Application;
            ASSERT_TRUE(server.install_encryption_secret(level, true, suite, secret.data(), secret.size()));
            ASSERT_TRUE(peer.install_encryption_secret(level, false, suite, secret.data(), secret.size()));
            ASSERT_TRUE(server.recv_max_data_frame({.max_data = 65536}));
            for (std::uint64_t id: {0ULL, 4ULL}) {
                ASSERT_TRUE(server.get_or_create_peer_stream(id));
                ASSERT_TRUE(server.recv_max_stream_data_frame({.id = id, .limit = 65536}));
            }
        };
        setup();
        if (!testing::Test::HasFatalFailure()) {
            co_await body(host.get(), server, peer, client);
        }
    });
}

void expect_stream_frame(fiber::quic::QuicReadCursor &payload, std::uint64_t stream_id, std::uint64_t offset,
                         std::string_view data, bool fin) {
    auto parsed = fiber::quic::quic_parse_frame(fiber::quic::QuicEncryptionLevel::Application, payload);
    ASSERT_TRUE(parsed.has_value());
    ASSERT_EQ(parsed->frame.type, fiber::quic::QuicFrameType::Stream);
    EXPECT_EQ(parsed->frame.u.stream.stream_id, stream_id);
    EXPECT_EQ(parsed->frame.u.stream.offset, offset);
    EXPECT_EQ(parsed->frame.u.stream.length, data.size());
    EXPECT_EQ(parsed->frame.u.stream.fin, fin);
    EXPECT_TRUE(parsed->frame.u.stream.has_length);
    EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(parsed->frame.data.data), parsed->frame.data.len), data);
}

enum class FinPacketScenario : std::uint8_t { Empty, Ping, OtherStream, Retransmit };

void test_fin_packet(FinPacketScenario scenario) {
    run_application_stream_packet_test([&](fiber::quic::QuicUdpEndpoint &endpoint, fiber::quic::QuicConnection &server,
                                           fiber::quic::QuicConnection &peer,
                                           fiber::net::UdpSocket &client) -> fiber::async::Task<void> {
        auto &stream = *server.find_stream(0);
        const std::string_view data = scenario == FinPacketScenario::Empty ? "" : "stream";
        if (!data.empty()) {
            EXPECT_TRUE(stream.try_write(iobuf_of(data)));
            endpoint.schedule_send(server);
            auto packet = co_await receive_application_packet(client, peer);
            EXPECT_TRUE(packet.has_value());
            if (!packet) {
                co_return;
            }
            fiber::quic::QuicReadCursor payload(packet->payload.readable_data(), packet->payload.readable());
            expect_stream_frame(payload, 0, 0, data, false);
            EXPECT_TRUE(payload.empty());
        }

        EXPECT_TRUE(stream.try_write(fiber::mem::IoBuf{}, true));
        const bool ping = scenario == FinPacketScenario::Ping || scenario == FinPacketScenario::Retransmit;
        if (ping) {
            auto &space = server.application_space();
            auto *frame = space.alloc_frame();
            EXPECT_NE(frame, nullptr);
            if (frame == nullptr) {
                co_return;
            }
            frame->type = fiber::quic::QuicFrameType::Ping;
            space.pending_frames.push_back(*frame);
        } else if (scenario == FinPacketScenario::OtherStream) {
            EXPECT_TRUE(server.find_stream(4)->try_write(iobuf_of("other"), true));
        }
        endpoint.schedule_send(server);
        auto packet = co_await receive_application_packet(client, peer);
        EXPECT_TRUE(packet.has_value());
        if (!packet) {
            co_return;
        }
        fiber::quic::QuicReadCursor payload(packet->payload.readable_data(), packet->payload.readable());
        expect_stream_frame(payload, 0, data.size(), "", true);
        if (ping) {
            auto next = fiber::quic::quic_parse_frame(fiber::quic::QuicEncryptionLevel::Application, payload);
            EXPECT_TRUE(next.has_value());
            if (next) {
                EXPECT_EQ(next->frame.type, fiber::quic::QuicFrameType::Ping);
            }
        } else if (scenario == FinPacketScenario::OtherStream) {
            expect_stream_frame(payload, 4, 0, "other", true);
        } else {
            // With a one-byte PN, the old two-byte FIN needed one padding byte.
            // The explicit zero length now occupies that byte instead.
            EXPECT_EQ(packet->header.pn_len, 1U);
            EXPECT_EQ(packet->payload.readable(), 3U);
        }
        EXPECT_TRUE(payload.empty());

        if (scenario == FinPacketScenario::Retransmit) {
            // A late ACK can cause spurious loss: the peer has already seen
            // the first FIN, and the retransmission must declare the same end.
            EXPECT_TRUE(server.on_stream_send_failed(0, data.size(), 0, true));
            endpoint.schedule_send(server);
            auto retry = co_await receive_application_packet(client, peer);
            EXPECT_TRUE(retry.has_value());
            if (!retry) {
                co_return;
            }
            fiber::quic::QuicReadCursor retry_payload(retry->payload.readable_data(), retry->payload.readable());
            expect_stream_frame(retry_payload, 0, data.size(), "", true);
            EXPECT_TRUE(retry_payload.empty());
        }
    });
}

DetachedTask
recv_http3_control_preface_frame(fiber::event::EventLoop *loop, fiber::quic::QuicUdpEndpoint *endpoint,
                                 std::promise<fiber::common::IoResult<StreamPacketSummary>> *done_promise) {
    fiber::net::UdpSocket client(*loop);
    auto bound = client.bind(loopback(0), {});
    if (!bound) {
        done_promise->set_value(std::unexpected(bound.error()));
        co_return;
    }

    const auto server_cid = cid_from_hex("c1c2c3c4c5c6c7c8");
    const auto client_cid = cid_from_hex("d1d2d3d4d5d6d7d8");
    constexpr fiber::quic::QuicCryptoSuite suite = fiber::quic::QuicCryptoSuite::Aes128GcmSha256;
    std::array<std::uint8_t, fiber::quic::kQuicMaxSecretLength> app_secret{};
    for (std::size_t i = 0; i < 32; ++i) {
        app_secret[i] = static_cast<std::uint8_t>(0xb0U + i);
    }

    fiber::test::QuicTestEndpoint peer_host(*loop);
    fiber::quic::QuicConnection::Options server_options{};
    server_options.role = fiber::quic::QuicConnectionRole::Server;
    server_options.local_addr = endpoint->local_addr();
    server_options.remote_addr = client.local_addr();
    server_options.local_connection_id = server_cid;
    server_options.remote_connection_id = client_cid;
    fiber::quic::QuicConnection server(peer_host.get(), server_options);
    auto *path = server.active_path();
    if (path == nullptr) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::Invalid));
        co_return;
    }
    path->validated = true;

    auto server_secret = server.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, true, suite,
                                                          app_secret.data(), 32);
    if (!server_secret) {
        done_promise->set_value(std::unexpected(server_secret.error()));
        co_return;
    }

    fiber::quic::QuicTransportParams params{};
    params.has_initial_source_connection_id = true;
    params.initial_source_connection_id = server.remote_connection_id();
    params.max_udp_payload_size = fiber::quic::kMinInitialDatagramSize;
    params.active_connection_id_limit = 2;
    params.initial_max_data = 1024;
    params.initial_max_stream_data_uni = 1024;
    params.initial_max_streams_uni = 8;
    auto applied = server.apply_peer_transport_params(params);
    if (!applied) {
        done_promise->set_value(std::unexpected(applied.error()));
        co_return;
    }
    auto established = server.mark_established();
    if (!established) {
        done_promise->set_value(std::unexpected(established.error()));
        co_return;
    }

    auto attached = fiber::test::attach_test_local_stream(server, fiber::quic::QuicStreamType::Unidirectional);
    if (!attached) {
        done_promise->set_value(std::unexpected(attached.error()));
        co_return;
    }
    auto preface = fiber::http::encode_http3_control_stream_preface({});
    if (!preface) {
        done_promise->set_value(std::unexpected(preface.error()));
        co_return;
    }
    auto started = co_await fiber::test::quic_stream_write(**attached, *preface);
    if (!started) {
        done_promise->set_value(std::unexpected(started.error()));
        co_return;
    }

    fiber::quic::QuicConnection::Options client_options{};
    client_options.role = fiber::quic::QuicConnectionRole::Client;
    fiber::quic::QuicConnection peer(peer_host.get(), client_options);
    auto peer_secret = peer.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, false, suite,
                                                      app_secret.data(), 32);
    if (!peer_secret) {
        done_promise->set_value(std::unexpected(peer_secret.error()));
        co_return;
    }

    endpoint->schedule_send(server);

    auto readable = co_await client.wait_readable(std::chrono::milliseconds{500});
    if (!readable) {
        done_promise->set_value(std::unexpected(readable.error()));
        co_return;
    }

    std::array<std::uint8_t, 1400> response{};
    auto received = client.try_recv_from(response.data(), response.size());
    if (!received) {
        done_promise->set_value(std::unexpected(received.error()));
        co_return;
    }
    auto decoded = fiber::quic::quic_decode_packet(peer, response.data(), received->size, client_cid.size());
    if (!decoded) {
        done_promise->set_value(std::unexpected(decoded.error()));
        co_return;
    }
    auto decoded_summary = summarize_decoded_payload(fiber::quic::QuicConnectionRole::Client, *decoded);
    if (!decoded_summary) {
        done_promise->set_value(std::unexpected(decoded_summary.error()));
        co_return;
    }

    fiber::quic::QuicReadCursor payload(decoded->payload.readable_data(), decoded->payload.readable());
    auto parsed = fiber::quic::quic_parse_frame_for_receiver(fiber::quic::QuicConnectionRole::Client,
                                                             fiber::quic::QuicEncryptionLevel::Application, payload);
    if (!parsed) {
        done_promise->set_value(std::unexpected(parsed.error()));
        co_return;
    }
    if (parsed->frame.type != fiber::quic::QuicFrameType::Stream || parsed->frame.data.len > 8) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::Invalid));
        co_return;
    }

    StreamPacketSummary summary{};
    summary.decoded_frame_count = decoded_summary->frame_count;
    summary.stream_id = parsed->frame.u.stream.stream_id;
    summary.stream_offset = parsed->frame.u.stream.offset;
    summary.stream_length = parsed->frame.u.stream.length;
    summary.has_length = parsed->frame.u.stream.has_length;
    summary.fin = parsed->frame.u.stream.fin;
    std::memcpy(summary.data.data(), parsed->frame.data.data, parsed->frame.data.len);
    done_promise->set_value(summary);
    client.close();
}

DetachedTask recv_initial_ack_only_without_min_initial_padding(
        fiber::event::EventLoop *loop, fiber::quic::QuicUdpEndpoint *endpoint,
        std::promise<fiber::common::IoResult<AckOnlyPacketSummary>> *done_promise) {
    fiber::net::UdpSocket client(*loop);
    auto bound = client.bind(loopback(0), {});
    if (!bound) {
        done_promise->set_value(std::unexpected(bound.error()));
        co_return;
    }

    const auto original_dcid = cid_from_hex("9192939495969798");
    const auto server_cid = cid_from_hex("a1a2a3a4a5a6a7a8");
    const auto client_cid = cid_from_hex("b1b2b3b4b5b6b7b8");

    fiber::test::QuicTestEndpoint peer_host(fiber::event::EventLoop::current());
    fiber::quic::QuicConnection::Options server_options{};
    server_options.role = fiber::quic::QuicConnectionRole::Server;
    server_options.local_addr = endpoint->local_addr();
    server_options.remote_addr = client.local_addr();
    server_options.local_connection_id = server_cid;
    server_options.remote_connection_id = client_cid;
    fiber::quic::QuicConnection server(peer_host.get(), server_options);
    auto *path = server.active_path();
    if (path == nullptr) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::Invalid));
        co_return;
    }
    path->validated = true;
    server.congestion().window = fiber::quic::kQuicCongestionMinInitialSize;
    server.congestion().in_flight = server.congestion().window;

    auto initial_ready = server.init_initial_crypto(original_dcid);
    if (!initial_ready) {
        done_promise->set_value(std::unexpected(initial_ready.error()));
        co_return;
    }

    auto &space = *server.find_packet_number_space(fiber::quic::QuicEncryptionLevel::Initial);
    space.send_ack = true;
    space.pending_ack = 9;
    space.largest_received_packet_number = 9;

    fiber::quic::QuicConnection::Options client_options{};
    client_options.role = fiber::quic::QuicConnectionRole::Client;
    fiber::quic::QuicConnection peer(peer_host.get(), client_options);
    auto peer_initial_ready = peer.init_initial_crypto(original_dcid);
    if (!peer_initial_ready) {
        done_promise->set_value(std::unexpected(peer_initial_ready.error()));
        co_return;
    }

    endpoint->schedule_send(server);

    auto readable = co_await client.wait_readable(std::chrono::milliseconds{500});
    if (!readable) {
        done_promise->set_value(std::unexpected(readable.error()));
        co_return;
    }

    std::array<std::uint8_t, 1400> response{};
    auto received = client.try_recv_from(response.data(), response.size());
    if (!received) {
        done_promise->set_value(std::unexpected(received.error()));
        co_return;
    }
    auto decoded = fiber::quic::quic_decode_packet(peer, response.data(), received->size, 0);
    if (!decoded) {
        done_promise->set_value(std::unexpected(decoded.error()));
        co_return;
    }
    auto decoded_summary = summarize_decoded_payload(fiber::quic::QuicConnectionRole::Client, *decoded);
    if (!decoded_summary) {
        done_promise->set_value(std::unexpected(decoded_summary.error()));
        co_return;
    }

    const auto loss_timer =
            fiber::quic::quic_loss_detection_timer(server, fiber::quic::QuicTime{0}, server.pto_count());
    done_promise->set_value(AckOnlyPacketSummary{
            .datagram_len = received->size,
            .decoded_frame_count = decoded_summary->frame_count,
            .ack_eliciting = decoded_summary->ack_eliciting,
            .data_pending = !space.pending_frames.empty(),
            .sending_empty = true,
            .sent_empty = space.sent_packets.empty(),
            .loss_timer_none = loss_timer.mode == fiber::quic::QuicLossTimerMode::None,
            .in_flight = server.congestion().in_flight,
    });
    client.close();
}

EndpointResult recv_after_send(fiber::event::EventLoopGroup &group, fiber::quic::QuicUdpEndpoint &endpoint,
                               const std::uint8_t *data, std::size_t len) {
    std::promise<EndpointResult> recv_promise;
    std::promise<fiber::common::IoErr> send_promise;
    auto recv_future = recv_promise.get_future();
    auto send_future = send_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() { return recv_endpoint_once(&endpoint, &recv_promise); });
    fiber::async::spawn(group.at(0), [&]() {
        return send_datagram(&group.at(0), endpoint.local_addr().port(), data, len, &send_promise);
    });

    EXPECT_EQ(send_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    EXPECT_EQ(recv_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    EXPECT_EQ(send_future.get(), fiber::common::IoErr::None);
    return recv_future.get();
}

TwoEndpointResults recv_twice_after_send_twice(fiber::event::EventLoopGroup &group,
                                               fiber::quic::QuicUdpEndpoint &endpoint, const std::uint8_t *first,
                                               std::size_t first_len, const std::uint8_t *second,
                                               std::size_t second_len) {
    std::promise<TwoEndpointResults> recv_promise;
    std::promise<fiber::common::IoErr> send_promise;
    auto recv_future = recv_promise.get_future();
    auto send_future = send_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() { return recv_endpoint_twice(&endpoint, &recv_promise); });
    fiber::async::spawn(group.at(0), [&]() {
        return send_two_datagrams(&group.at(0), endpoint.local_addr().port(), first, first_len, second, second_len,
                                  &send_promise);
    });

    EXPECT_EQ(send_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    EXPECT_EQ(recv_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    EXPECT_EQ(send_future.get(), fiber::common::IoErr::None);
    return recv_future.get();
}

TwoEndpointResultsWithPorts
recv_twice_after_send_from_distinct_clients(fiber::event::EventLoopGroup &group, fiber::quic::QuicUdpEndpoint &endpoint,
                                            const std::uint8_t *first, std::size_t first_len,
                                            const std::uint8_t *second, std::size_t second_len) {
    // Receive the first datagram before sending the second from a distinct
    // socket so kernel UDP_GRO flow-list flushing on loopback cannot reorder
    // the two independent flows.
    std::promise<TwoEndpointResultsWithPorts> done_promise;
    auto done_future = done_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() -> DetachedTask {
        TwoEndpointResultsWithPorts out{};
        fiber::net::UdpSocket first_client(group.at(0));
        fiber::net::UdpSocket second_client(group.at(0));
        auto first_bound = first_client.bind(loopback(0), {});
        auto second_bound = second_client.bind(loopback(0), {});
        if (!first_bound || !second_bound) {
            first_client.close();
            second_client.close();
            out.results.first = std::unexpected(first_bound ? second_bound.error() : first_bound.error());
            done_promise.set_value(std::move(out));
            co_return;
        }
        out.ports = {first_client.local_addr().port(), second_client.local_addr().port()};

        auto first_sent = co_await first_client.send_to(first, first_len, loopback(endpoint.local_addr().port()));
        if (!first_sent) {
            first_client.close();
            second_client.close();
            out.results.first = std::unexpected(first_sent.error());
            done_promise.set_value(std::move(out));
            co_return;
        }
        out.results.first = co_await endpoint.recv_once();

        auto second_sent = co_await second_client.send_to(second, second_len, loopback(endpoint.local_addr().port()));
        if (!second_sent) {
            first_client.close();
            second_client.close();
            out.results.second = std::unexpected(second_sent.error());
            done_promise.set_value(std::move(out));
            co_return;
        }
        out.results.second = co_await endpoint.recv_once();

        first_client.close();
        second_client.close();
        done_promise.set_value(std::move(out));
    });

    EXPECT_EQ(done_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    return done_future.get();
}

void close_endpoint_on_loop(fiber::event::EventLoopGroup &group, fiber::quic::QuicUdpEndpoint &endpoint) {
    std::promise<void> close_promise;
    auto close_future = close_promise.get_future();
    fiber::async::spawn(group.at(0), [&]() { return close_endpoint(&endpoint, &close_promise); });
    EXPECT_EQ(close_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
}

fiber::common::IoResult<void> remove_connection_on_loop(fiber::event::EventLoopGroup &group,
                                                        fiber::quic::QuicUdpEndpoint &endpoint,
                                                        const fiber::quic::QuicConnectionId &dcid) {
    std::promise<fiber::common::IoResult<void>> promise;
    auto future = promise.get_future();
    fiber::async::spawn(group.at(0), [&]() { return remove_connection(&endpoint, dcid, &promise); });
    EXPECT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    return future.get();
}

void destroy_deferred_connection_on_loop(fiber::event::EventLoopGroup &group, DeferredEmbeddedConnectionState &state) {
    std::promise<void> promise;
    auto future = promise.get_future();
    fiber::async::spawn(group.at(0), [&]() -> DetachedTask {
        state.destroy();
        promise.set_value();
        co_return;
    });
    EXPECT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
}

fiber::common::IoResult<void> establish_connection_on_loop(fiber::event::EventLoopGroup &group,
                                                           fiber::quic::QuicConnection *connection,
                                                           std::uint64_t active_connection_id_limit) {
    std::promise<fiber::common::IoResult<void>> promise;
    auto future = promise.get_future();
    fiber::async::spawn(group.at(0),
                        [&]() { return establish_connection(connection, active_connection_id_limit, &promise); });
    EXPECT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    return future.get();
}

fiber::common::IoResult<bool> retire_connection_id_on_loop(fiber::event::EventLoopGroup &group,
                                                           fiber::quic::QuicConnection *connection,
                                                           std::uint64_t sequence_number,
                                                           const fiber::quic::QuicConnectionId &packet_dcid) {
    std::promise<fiber::common::IoResult<bool>> promise;
    auto future = promise.get_future();
    fiber::async::spawn(group.at(0),
                        [&]() { return retire_connection_id(connection, sequence_number, packet_dcid, &promise); });
    EXPECT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    return future.get();
}

std::size_t collect_pending_new_connection_ids(
        const fiber::quic::QuicConnection &connection,
        std::array<fiber::quic::QuicNewConnectionIdFrame, fiber::quic::kQuicLocalConnectionIdSlotCount> &frames) {
    const auto &space = connection.application_space();
    std::size_t count = 0;
    for (const fiber::quic::QuicOutputFrame *frame = space.pending_frames.front(); frame != nullptr;
         frame = space.pending_frames.next_of(*frame)) {
        if (frame->type != fiber::quic::QuicFrameType::NewConnectionId) {
            continue;
        }
        if (count < frames.size()) {
            frames[count] = frame->u.new_connection_id;
        }
        ++count;
    }
    return count;
}

void clear_pending_new_connection_ids(fiber::quic::QuicConnection &connection) {
    auto &space = connection.application_space();
    fiber::quic::QuicOutputFrame *frame = space.pending_frames.front();
    while (frame != nullptr) {
        fiber::quic::QuicOutputFrame *next = space.pending_frames.next_of(*frame);
        if (frame->type == fiber::quic::QuicFrameType::NewConnectionId) {
            space.pending_frames.erase(*frame);
            space.release_frame(*frame);
        }
        frame = next;
    }
}

fiber::quic::QuicConnectionId cid_from_new_connection_id(const fiber::quic::QuicNewConnectionIdFrame &frame) {
    auto cid = fiber::quic::QuicConnectionId::from_bytes(frame.cid, frame.cid_len);
    EXPECT_TRUE(cid.has_value());
    return cid.value_or(fiber::quic::QuicConnectionId{});
}

// Replicates QuicUdpEndpoint::create_stateless_reset_token exactly:
// HMAC-SHA256(secret, [1 byte cid.size() | cid bytes]) truncated to 16 bytes.
void compute_expected_stateless_reset_token(
        const std::array<std::uint8_t, fiber::quic::kQuicStatelessResetSecretLength> &secret,
        const fiber::quic::QuicConnectionId &cid, std::uint8_t out[fiber::quic::kStatelessResetTokenLength]) {
    std::uint8_t message[1 + fiber::quic::kMaxConnectionIdLength]{};
    message[0] = cid.size();
    if (!cid.empty()) {
        std::memcpy(message + 1, cid.data(), cid.size());
    }
    std::uint8_t digest[32]{};
    unsigned int digest_len = 0;
    HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()), message, 1 + cid.size(), digest, &digest_len);
    std::memcpy(out, digest, fiber::quic::kStatelessResetTokenLength);
}

// A minimal short-header (1-RTT) datagram: fixed bit set, long-header bit clear,
// followed by a 20-byte DCID and zero padding. Larger than the 41-byte trigger
// minimum so it elicits a stateless reset.
void build_short_header_datagram(std::array<std::uint8_t, 50> &datagram, const fiber::quic::QuicConnectionId &dcid) {
    datagram = {};
    datagram[0] = fiber::quic::kPacketFlagFixed | 0x01; // short header, packet-number length 1
    std::memcpy(datagram.data() + 1, dcid.data(), dcid.size());
}

// A minimal long-header Handshake datagram with an unknown DCID. Parses as a
// long header (not a reset trigger) and is dropped by the existing path.
void build_long_header_handshake_datagram(std::array<std::uint8_t, 50> &datagram,
                                          const fiber::quic::QuicConnectionId &dcid) {
    datagram = {};
    datagram[0] = fiber::quic::kPacketFlagLong | fiber::quic::kPacketFlagFixed | fiber::quic::kLongPacketTypeHandshake;
    datagram[1] = 0x00;
    datagram[2] = 0x00;
    datagram[3] = 0x00;
    datagram[4] = 0x01; // version 1 (big-endian)
    datagram[5] = static_cast<std::uint8_t>(dcid.size());
    std::memcpy(datagram.data() + 6, dcid.data(), dcid.size());
    datagram[6 + dcid.size()] = 0; // SCID length 0
    datagram[7 + dcid.size()] = 0; // length varint 0
}

template<std::size_t N>
void build_unsupported_version_long_datagram(std::array<std::uint8_t, N> &datagram,
                                             const fiber::quic::QuicConnectionId &dcid,
                                             const fiber::quic::QuicConnectionId &scid, std::uint32_t version) {
    static_assert(N >= 7 + 2 * fiber::quic::kMaxConnectionIdLength);
    datagram = {};
    datagram[0] = fiber::quic::kPacketFlagLong | fiber::quic::kPacketFlagFixed | fiber::quic::kLongPacketTypeInitial;
    datagram[1] = static_cast<std::uint8_t>((version >> 24U) & 0xffU);
    datagram[2] = static_cast<std::uint8_t>((version >> 16U) & 0xffU);
    datagram[3] = static_cast<std::uint8_t>((version >> 8U) & 0xffU);
    datagram[4] = static_cast<std::uint8_t>(version & 0xffU);
    datagram[5] = static_cast<std::uint8_t>(dcid.size());
    std::memcpy(datagram.data() + 6, dcid.data(), dcid.size());
    const std::size_t scid_len_offset = 6 + dcid.size();
    datagram[scid_len_offset] = static_cast<std::uint8_t>(scid.size());
    std::memcpy(datagram.data() + scid_len_offset + 1, scid.data(), scid.size());
}

DetachedTask recv_endpoint_n_times(fiber::quic::QuicUdpEndpoint *endpoint, std::size_t n,
                                   std::promise<void> *done_promise) {
    for (std::size_t i = 0; i < n; ++i) {
        auto result = co_await endpoint->recv_once();
        if (!result &&
            (result.error() == fiber::common::IoErr::Canceled || result.error() == fiber::common::IoErr::BadFd)) {
            break; // endpoint closing
        }
    }
    done_promise->set_value();
}

// Sends a datagram, then waits (bounded) for a response. Resolves to false on
// timeout (no response), true if a response arrived.
DetachedTask send_datagram_and_check_no_response(fiber::event::EventLoop *loop, std::uint16_t port,
                                                 const std::uint8_t *data, std::size_t len,
                                                 std::promise<fiber::common::IoResult<bool>> *done_promise) {
    fiber::net::UdpSocket client(*loop);
    auto bound = client.bind(loopback(0), {});
    if (!bound) {
        done_promise->set_value(std::unexpected(bound.error()));
        co_return;
    }
    auto sent = co_await client.send_to(data, len, loopback(port));
    if (!sent) {
        done_promise->set_value(std::unexpected(sent.error()));
        client.close();
        co_return;
    }
    auto readable = co_await client.wait_readable(std::chrono::milliseconds(150));
    done_promise->set_value(readable.has_value());
    client.close();
}

// Sends `count` copies of a datagram, then counts responses with a bounded
// receive loop. Used to exercise the stateless-reset rate limit.
DetachedTask send_flood_and_count_responses(fiber::event::EventLoop *loop, std::uint16_t port, const std::uint8_t *data,
                                            std::size_t len, std::size_t count,
                                            std::promise<std::size_t> *done_promise) {
    fiber::net::UdpSocket client(*loop);
    auto bound = client.bind(loopback(0), {});
    if (!bound) {
        done_promise->set_value(0);
        co_return;
    }
    for (std::size_t i = 0; i < count; ++i) {
        co_await client.send_to(data, len, loopback(port));
    }
    std::size_t got = 0;
    for (;;) {
        auto readable = co_await client.wait_readable(std::chrono::milliseconds(150));
        if (!readable) {
            break; // timeout => no more responses
        }
        std::array<std::uint8_t, 1500> buf{};
        auto drained = client.try_recv_from(buf.data(), buf.size());
        (void) drained;
        ++got;
    }
    client.close();
    done_promise->set_value(got);
}

DetachedTask observe_pacing_timer(fiber::quic::QuicUdpEndpoint *endpoint, fiber::quic::QuicConnection *connection,
                                  std::promise<fiber::common::IoResult<PacingTimerSummary>> *done_promise) {
    if (endpoint == nullptr || connection == nullptr) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::Invalid));
        co_return;
    }
    auto prepared = prepare_paced_handshake_output(*connection);
    if (!prepared) {
        done_promise->set_value(std::unexpected(prepared.error()));
        co_return;
    }

    auto &space = *connection->find_packet_number_space(fiber::quic::QuicEncryptionLevel::Handshake);
    endpoint->schedule_send(*connection);
    co_await fiber::async::sleep(std::chrono::milliseconds(20));

    PacingTimerSummary summary{};
    summary.sent_before_deadline = sent_frame_count(space);
    summary.timer_armed = connection->pacing_timer_armed();
    summary.removed_while_delayed = !connection->send_queue_hook_.linked();

    fiber::quic::QuicOutputFrame *ping = space.alloc_frame();
    if (ping == nullptr) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::NoMem));
        co_return;
    }
    ping->type = fiber::quic::QuicFrameType::Ping;
    space.pending_frames.push_back(*ping);
    endpoint->schedule_send(*connection);
    summary.normal_submit_suppressed = !connection->send_queue_hook_.linked();
    summary.timer_stayed_armed_after_submit = connection->pacing_timer_armed();

    co_await fiber::async::sleep(std::chrono::milliseconds(250));
    summary.sent_after_deadline = sent_frame_count(space);
    summary.timer_expired = !connection->pacing_timer_armed();
    summary.pending_empty = space.pending_frames.empty();
    summary.removed_after_send = !connection->send_queue_hook_.linked();
    done_promise->set_value(summary);
}

DetachedTask observe_ack_bypasses_pacing(fiber::quic::QuicUdpEndpoint *endpoint,
                                         fiber::quic::QuicConnection *connection,
                                         std::promise<fiber::common::IoResult<PacingAckSummary>> *done_promise) {
    if (endpoint == nullptr || connection == nullptr) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::Invalid));
        co_return;
    }
    auto prepared = prepare_paced_handshake_output(*connection);
    if (!prepared) {
        done_promise->set_value(std::unexpected(prepared.error()));
        co_return;
    }

    auto &space = *connection->find_packet_number_space(fiber::quic::QuicEncryptionLevel::Handshake);
    endpoint->schedule_send(*connection);
    co_await fiber::async::sleep(std::chrono::milliseconds(20));

    PacingAckSummary summary{};
    summary.sent_before_ack = sent_frame_count(space);
    summary.timer_armed_before_ack = connection->pacing_timer_armed();

    space.send_ack = true;
    space.pending_ack = 9;
    space.largest_received_packet_number = 9;
    endpoint->schedule_send(*connection);
    co_await fiber::async::sleep(std::chrono::milliseconds(20));

    summary.sent_after_ack = sent_frame_count(space);
    summary.ack_sent = !space.send_ack;
    summary.data_still_pending = !space.pending_frames.empty();
    summary.timer_rearmed = connection->pacing_timer_armed();
    summary.removed_while_delayed = !connection->send_queue_hook_.linked();

    const auto *path = connection->active_path();
    const std::uint64_t sent_before_close = path != nullptr ? path->sent : 0;
    connection->close();
    co_await fiber::async::sleep(std::chrono::milliseconds(20));
    summary.close_sent = path != nullptr && path->sent > sent_before_close;
    summary.pacing_timer_canceled_on_close = !connection->pacing_timer_armed();
    done_promise->set_value(summary);
}

DetachedTask detach_while_pacing_delayed(fiber::quic::QuicUdpEndpoint *endpoint,
                                         fiber::quic::QuicConnection *connection, fiber::quic::QuicConnectionId dcid,
                                         std::promise<fiber::common::IoResult<PacingDetachSummary>> *done_promise) {
    if (endpoint == nullptr || connection == nullptr) {
        done_promise->set_value(std::unexpected(fiber::common::IoErr::Invalid));
        co_return;
    }
    auto prepared = prepare_paced_handshake_output(*connection);
    if (!prepared) {
        done_promise->set_value(std::unexpected(prepared.error()));
        co_return;
    }

    endpoint->schedule_send(*connection);
    co_await fiber::async::sleep(std::chrono::milliseconds(20));

    PacingDetachSummary summary{};
    summary.timer_was_armed = connection->pacing_timer_armed();
    summary.removed_while_delayed = !connection->send_queue_hook_.linked();
    auto removed = endpoint->remove_connection(dcid);
    summary.remove_error = removed ? fiber::common::IoErr::None : removed.error();
    done_promise->set_value(summary);
}

} // namespace

TEST(QuicUdpEndpointTest, InitializesClientOnlyEndpointWithoutConnectionFactory) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::EndpointOptions options{};
    options.bind_addr = loopback(0);

    auto initialized = endpoint.init(options);
    ASSERT_TRUE(initialized.has_value());
    EXPECT_TRUE(endpoint.valid());
    EXPECT_EQ(endpoint.active_connection_count(), 0U);
    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, StartDrainsReadableCallbackAcrossReceiveBudget) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::EndpointOptions endpoint_options = make_endpoint_options();
    ASSERT_TRUE(endpoint.init(endpoint_options, make_server_options()));
    const int recv_buf_size = 512 * 1024;
    ASSERT_EQ(::setsockopt(fiber::quic::QuicUdpEndpointTestAccess::socket_fd(endpoint), SOL_SOCKET, SO_RCVBUF,
                           &recv_buf_size, sizeof(recv_buf_size)),
              0);

    std::promise<fiber::common::IoResult<void>> start_promise;
    auto start_future = start_promise.get_future();
    fiber::async::spawn(group.at(0), [&]() { return start_endpoint(&endpoint, &start_promise); });
    ASSERT_EQ(start_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    ASSERT_TRUE(start_future.get().has_value());

    constexpr std::size_t kDatagramCount = fiber::quic::kQuicUdpMaxRecvDatagramsPerWakeup + 1;
    std::promise<fiber::common::IoErr> send_promise;
    std::promise<std::size_t> count_promise;
    auto send_future = send_promise.get_future();
    auto count_future = count_promise.get_future();
    fiber::async::spawn(group.at(0), [&]() {
        return send_distinct_initial_datagrams(&group.at(0), endpoint.local_addr().port(), kDatagramCount,
                                               &send_promise);
    });
    fiber::async::spawn(group.at(0), [&]() {
        return wait_endpoint_connection_count(&endpoint, kDatagramCount, std::chrono::seconds(2), &count_promise);
    });

    ASSERT_EQ(send_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    ASSERT_EQ(count_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    EXPECT_EQ(send_future.get(), fiber::common::IoErr::None);
    EXPECT_EQ(count_future.get(), kDatagramCount);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, CreatesConnectionForNewInitialDcid) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    const auto dcid = cid_from_hex("8394c8f03e515708");
    const auto scid = cid_from_hex("11223344");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    build_initial_datagram(datagram, dcid, scid);

    auto result = recv_after_send(group, endpoint, datagram.data(), datagram.size());

    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    EXPECT_TRUE(result->created);
    ASSERT_NE(result->connection, nullptr);
    EXPECT_EQ(endpoint.active_connection_count(), 1U);
    EXPECT_NE(endpoint.find_connection(dcid), nullptr);
    EXPECT_EQ(result->connection->state(), fiber::quic::QuicConnectionState::Handshaking);
    EXPECT_EQ(result->connection->local_addr().port(), endpoint.local_addr().port());
    EXPECT_NE(result->connection->remote_addr().port(), 0);
    EXPECT_EQ(result->connection->original_destination_connection_id().size(), dcid.size());
    EXPECT_EQ(result->connection->local_connection_id().size(), fiber::quic::kQuicConnectionIdLength);
    EXPECT_EQ(endpoint.find_connection(result->connection->local_connection_id()), result->connection);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, CustomConnectionFactoryCanEmbedConnection) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    EmbeddedConnectionFactoryState state{};
    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::ServerAdmissionOptions server_options = make_server_options();
    server_options.connection_owner = &state;
    server_options.create_connection = create_embedded_connection;
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), server_options));

    const auto dcid = cid_from_hex("8394c8f03e515708");
    const auto scid = cid_from_hex("11223344");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    build_initial_datagram(datagram, dcid, scid);

    auto result = recv_after_send(group, endpoint, datagram.data(), datagram.size());

    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    ASSERT_NE(result->connection, nullptr);
    EXPECT_EQ(result->connection, state.connection);
    EXPECT_EQ(state.create_calls, 1U);
    EXPECT_EQ(state.destroy_calls, 0U);
    EXPECT_EQ(endpoint.active_connection_count(), 1U);
    EXPECT_EQ(endpoint.find_connection(dcid), result->connection);

    close_endpoint_on_loop(group, endpoint);

    EXPECT_EQ(endpoint.active_connection_count(), 0U);
    EXPECT_EQ(state.destroy_calls, 1U);
    EXPECT_EQ(state.connection, nullptr);

    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, DispatchGuardDefersOnDetachedUntilOutermostGuardExits) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    EmbeddedConnectionFactoryState state{};
    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::ServerAdmissionOptions server_options = make_server_options();
    server_options.connection_owner = &state;
    server_options.create_connection = create_embedded_connection;
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), server_options));

    const auto dcid = cid_from_hex("8394c8f03e515708");
    const auto scid = cid_from_hex("11223344");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    build_initial_datagram(datagram, dcid, scid);

    auto result = recv_after_send(group, endpoint, datagram.data(), datagram.size());
    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    ASSERT_NE(result->connection, nullptr);
    EXPECT_EQ(state.create_calls, 1U);
    EXPECT_EQ(state.destroy_calls, 0U);

    struct GuardSummary {
        bool closed_in_guard = false;
        bool detached_in_guard = false;
        bool detached_pred_in_guard = false;
        std::uint16_t depth_in_guard = 0;
        std::uint32_t destroy_calls_in_guard = 0;
        std::uint32_t destroy_calls_after_guard = 0;
    };

    std::promise<GuardSummary> promise;
    auto future = promise.get_future();
    fiber::async::spawn(group.at(0), [&]() -> DetachedTask {
        GuardSummary summary{};
        fiber::quic::QuicConnection *conn = result->connection;
        {
            fiber::quic::QuicConnection::DispatchGuard outer(*conn);
            {
                fiber::quic::QuicConnection::DispatchGuard inner(*conn);
                EXPECT_TRUE(endpoint.remove_connection(dcid).has_value());
                summary.closed_in_guard = conn->closed();
                summary.detached_in_guard = conn->detached_from_endpoint();
                summary.detached_pred_in_guard = conn->detached();
                summary.depth_in_guard = conn->dispatch_depth();
                summary.destroy_calls_in_guard = state.destroy_calls;
            }
            EXPECT_EQ(state.destroy_calls, 0U);
        }
        summary.destroy_calls_after_guard = state.destroy_calls;
        promise.set_value(summary);
        co_return;
    });
    ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    const GuardSummary summary = future.get();

    EXPECT_TRUE(summary.closed_in_guard);
    EXPECT_TRUE(summary.detached_in_guard);
    EXPECT_FALSE(summary.detached_pred_in_guard);
    EXPECT_EQ(summary.depth_in_guard, 2U);
    EXPECT_EQ(summary.destroy_calls_in_guard, 0U);
    EXPECT_EQ(summary.destroy_calls_after_guard, 1U);
    EXPECT_EQ(endpoint.active_connection_count(), 0U);
    EXPECT_EQ(state.connection, nullptr);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, ShutdownCompletesOnDetachWhileOwnerDestroysDetachedConnection) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    DeferredEmbeddedConnectionState state{};
    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::ServerAdmissionOptions server_options = make_server_options();
    server_options.connection_owner = &state;
    server_options.create_connection = create_deferred_embedded_connection;
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), server_options));

    const auto dcid = cid_from_hex("8394c8f03e515708");
    const auto scid = cid_from_hex("11223344");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    build_initial_datagram(datagram, dcid, scid);

    auto result = recv_after_send(group, endpoint, datagram.data(), datagram.size());
    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    ASSERT_NE(result->connection, nullptr);
    EXPECT_EQ(state.create_calls, 1U);
    EXPECT_EQ(state.detach_calls, 0U);

    close_endpoint_on_loop(group, endpoint);

    EXPECT_EQ(endpoint.active_connection_count(), 0U);
    EXPECT_FALSE(endpoint.valid());
    EXPECT_EQ(state.detach_calls, 1U);
    ASSERT_NE(state.connection, nullptr);
    EXPECT_TRUE(state.connection->closed());
    EXPECT_TRUE(state.connection->detached_from_endpoint());
    EXPECT_TRUE(state.connection->detached());

    destroy_deferred_connection_on_loop(group, state);
    EXPECT_EQ(state.destroy_calls, 1U);
    EXPECT_EQ(state.connection, nullptr);

    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, PacingRemovesConnectionUntilTimerRequeuesIt) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::EndpointOptions endpoint_options = make_endpoint_options();
    endpoint_options.send.pacing.rate_numerator = 1;
    endpoint_options.send.pacing.rate_denominator = 10;
    endpoint_options.send.pacing.max_burst_packets = 1;
    endpoint_options.send.pacing.timer_granularity = std::chrono::milliseconds(1);
    ASSERT_TRUE(endpoint.init(endpoint_options, make_server_options()));

    const auto dcid = cid_from_hex("8394c8f03e515708");
    const auto scid = cid_from_hex("11223344");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    build_initial_datagram(datagram, dcid, scid);
    auto received = recv_after_send(group, endpoint, datagram.data(), datagram.size());
    ASSERT_TRUE(received.has_value()) << static_cast<int>(received.error());
    ASSERT_NE(received->connection, nullptr);

    std::promise<fiber::common::IoResult<PacingTimerSummary>> promise;
    auto future = promise.get_future();
    fiber::async::spawn(group.at(0), [&]() { return observe_pacing_timer(&endpoint, received->connection, &promise); });

    ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto summary = future.get();
    ASSERT_TRUE(summary.has_value()) << static_cast<int>(summary.error());
    EXPECT_EQ(summary->sent_before_deadline, 1U);
    EXPECT_TRUE(summary->timer_armed);
    EXPECT_TRUE(summary->removed_while_delayed);
    EXPECT_TRUE(summary->normal_submit_suppressed);
    EXPECT_TRUE(summary->timer_stayed_armed_after_submit);
    EXPECT_GE(summary->sent_after_deadline, 3U);
    EXPECT_TRUE(summary->timer_expired);
    EXPECT_TRUE(summary->pending_empty);
    EXPECT_TRUE(summary->removed_after_send);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, AckAndConnectionCloseBypassPacingWithoutConsumingDataBudget) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::EndpointOptions endpoint_options = make_endpoint_options();
    endpoint_options.send.pacing.rate_numerator = 1;
    endpoint_options.send.pacing.rate_denominator = 10;
    endpoint_options.send.pacing.max_burst_packets = 1;
    endpoint_options.send.pacing.timer_granularity = std::chrono::milliseconds(1);
    ASSERT_TRUE(endpoint.init(endpoint_options, make_server_options()));

    const auto dcid = cid_from_hex("8394c8f03e515708");
    const auto scid = cid_from_hex("11223344");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    build_initial_datagram(datagram, dcid, scid);
    auto received = recv_after_send(group, endpoint, datagram.data(), datagram.size());
    ASSERT_TRUE(received.has_value()) << static_cast<int>(received.error());
    ASSERT_NE(received->connection, nullptr);

    std::promise<fiber::common::IoResult<PacingAckSummary>> promise;
    auto future = promise.get_future();
    fiber::async::spawn(group.at(0),
                        [&]() { return observe_ack_bypasses_pacing(&endpoint, received->connection, &promise); });

    ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto summary = future.get();
    ASSERT_TRUE(summary.has_value()) << static_cast<int>(summary.error());
    EXPECT_EQ(summary->sent_before_ack, 1U);
    EXPECT_TRUE(summary->timer_armed_before_ack);
    EXPECT_TRUE(summary->ack_sent);
    EXPECT_EQ(summary->sent_after_ack, summary->sent_before_ack);
    EXPECT_TRUE(summary->data_still_pending);
    EXPECT_TRUE(summary->timer_rearmed);
    EXPECT_TRUE(summary->removed_while_delayed);
    EXPECT_TRUE(summary->close_sent);
    EXPECT_TRUE(summary->pacing_timer_canceled_on_close);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, DetachCancelsArmedPacingTimerBeforeDestroy) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    EmbeddedConnectionFactoryState state{};
    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::EndpointOptions endpoint_options = make_endpoint_options();
    endpoint_options.send.pacing.rate_numerator = 1;
    endpoint_options.send.pacing.rate_denominator = 10;
    endpoint_options.send.pacing.max_burst_packets = 1;
    endpoint_options.send.pacing.timer_granularity = std::chrono::milliseconds(1);
    fiber::quic::QuicUdpEndpoint::ServerAdmissionOptions server_options = make_server_options();
    server_options.connection_owner = &state;
    server_options.create_connection = create_embedded_connection;
    ASSERT_TRUE(endpoint.init(endpoint_options, server_options));

    const auto dcid = cid_from_hex("8394c8f03e515708");
    const auto scid = cid_from_hex("11223344");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    build_initial_datagram(datagram, dcid, scid);
    auto received = recv_after_send(group, endpoint, datagram.data(), datagram.size());
    ASSERT_TRUE(received.has_value()) << static_cast<int>(received.error());
    ASSERT_NE(received->connection, nullptr);

    std::promise<fiber::common::IoResult<PacingDetachSummary>> promise;
    auto future = promise.get_future();
    fiber::async::spawn(group.at(0),
                        [&]() { return detach_while_pacing_delayed(&endpoint, received->connection, dcid, &promise); });

    ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto summary = future.get();
    ASSERT_TRUE(summary.has_value()) << static_cast<int>(summary.error());
    EXPECT_TRUE(summary->timer_was_armed);
    EXPECT_TRUE(summary->removed_while_delayed);
    EXPECT_EQ(summary->remove_error, fiber::common::IoErr::None);
    EXPECT_EQ(endpoint.active_connection_count(), 0U);
    EXPECT_EQ(state.destroy_calls, 1U);
    EXPECT_EQ(state.connection, nullptr);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, DetachCancelsPeerDataWaiterBeforeDestroy) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    DeferredEmbeddedConnectionState state{};
    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::ServerAdmissionOptions server_options = make_server_options();
    server_options.connection_owner = &state;
    server_options.create_connection = create_deferred_embedded_connection;
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), server_options));

    const auto dcid = cid_from_hex("8394c8f03e515708");
    const auto scid = cid_from_hex("11223344");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    build_initial_datagram(datagram, dcid, scid);

    auto received = recv_after_send(group, endpoint, datagram.data(), datagram.size());
    ASSERT_TRUE(received.has_value()) << static_cast<int>(received.error());
    ASSERT_NE(received->connection, nullptr);

    fiber::quic::QuicConnection *connection = received->connection;
    std::promise<fiber::common::IoResult<std::size_t>> write_promise;
    std::promise<fiber::common::IoResult<void>> close_promise;
    auto write_future = write_promise.get_future();
    auto close_future = close_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() {
        return detach_with_blocked_peer_data_write(&endpoint, connection, dcid, &write_promise, &close_promise);
    });

    ASSERT_EQ(close_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto closed = close_future.get();
    ASSERT_TRUE(closed.has_value()) << static_cast<int>(closed.error());
    ASSERT_EQ(write_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto written = write_future.get();

    ASSERT_FALSE(written.has_value());
    EXPECT_EQ(written.error(), fiber::common::IoErr::Canceled);
    EXPECT_EQ(endpoint.active_connection_count(), 0U);
    EXPECT_TRUE(connection->closed());
    EXPECT_FALSE(connection->attached_to_endpoint());
    EXPECT_TRUE(connection->detached_from_endpoint());
    EXPECT_EQ(state.detach_calls, 1U);
    EXPECT_EQ(state.destroy_calls, 0U);
    EXPECT_EQ(state.connection, connection);

    destroy_deferred_connection_on_loop(group, state);
    EXPECT_EQ(state.destroy_calls, 1U);
    EXPECT_EQ(state.connection, nullptr);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, DetachClearsFramesAndSuppressesNewPendingFrames) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    DeferredEmbeddedConnectionState state{};
    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::ServerAdmissionOptions server_options = make_server_options();
    server_options.connection_owner = &state;
    server_options.create_connection = create_deferred_embedded_connection;
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), server_options));

    const auto dcid = cid_from_hex("8394c8f03e515708");
    const auto scid = cid_from_hex("11223344");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    build_initial_datagram(datagram, dcid, scid);

    auto result = recv_after_send(group, endpoint, datagram.data(), datagram.size());

    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    ASSERT_NE(result->connection, nullptr);
    fiber::quic::QuicConnection *connection = result->connection;
    auto &space = connection->application_space();

    fiber::quic::QuicOutputFrame *pending = space.alloc_frame();
    fiber::quic::QuicOutputFrame *sending = space.alloc_frame();
    fiber::quic::QuicOutputFrame *sent = space.alloc_frame();
    fiber::quic::QuicOutputFrame *path_pending = space.alloc_frame();
    ASSERT_NE(pending, nullptr);
    ASSERT_NE(sending, nullptr);
    ASSERT_NE(sent, nullptr);
    ASSERT_NE(path_pending, nullptr);

    pending->type = fiber::quic::QuicFrameType::Ping;
    sending->type = fiber::quic::QuicFrameType::MaxData;
    sent->type = fiber::quic::QuicFrameType::RetireConnectionId;

    fiber::quic::QuicPath *path = connection->active_path();
    ASSERT_NE(path, nullptr);
    path_pending->type = fiber::quic::QuicFrameType::PathResponse;
    path_pending->path = path;

    // The frame queues belong to the endpoint loop's send scheduler, which
    // keeps pumping a still-ready socket after the injected datagram: stage
    // the test frames there so setup never races the pump.
    std::promise<void> frames_pushed_promise;
    auto frames_pushed = frames_pushed_promise.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        space.pending_frames.push_back(*pending);
        space.release_frame(*sending);
        fiber::quic::QuicSentPacket pkt{};
        pkt.packet_number = 1;
        pkt.set_ack_eliciting(true);
        pkt.sidecar.push_back(*sent);
        EXPECT_TRUE(space.sent_packets.push_back(pkt));
        path->pending_frames.push_back(*path_pending);
        frames_pushed_promise.set_value();
        co_return;
    });
    ASSERT_EQ(frames_pushed.wait_for(std::chrono::seconds(2)), std::future_status::ready);

    ASSERT_TRUE(remove_connection_on_loop(group, endpoint, dcid));

    EXPECT_EQ(endpoint.active_connection_count(), 0U);
    EXPECT_TRUE(connection->closed());
    EXPECT_FALSE(connection->attached_to_endpoint());
    EXPECT_TRUE(connection->detached_from_endpoint());
    EXPECT_TRUE(space.pending_frames.empty());
    EXPECT_TRUE(space.sent_packets.empty());
    EXPECT_TRUE(path->pending_frames.empty());

    const std::array<std::uint8_t, 8> response_data{1, 2, 3, 4, 5, 6, 7, 8};
    auto queued = connection->paths().queue_path_response_frame(*path, response_data.data());
    EXPECT_FALSE(queued.has_value());
    EXPECT_TRUE(path->pending_frames.empty());

    destroy_deferred_connection_on_loop(group, state);
    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, EstablishingConnectionQueuesLocalConnectionIdsUpToPeerLimit) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    const auto dcid = cid_from_hex("8394c8f03e515708");
    const auto scid = cid_from_hex("11223344");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    build_initial_datagram(datagram, dcid, scid);

    auto result = recv_after_send(group, endpoint, datagram.data(), datagram.size());
    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    ASSERT_NE(result->connection, nullptr);

    auto established = establish_connection_on_loop(group, result->connection, 3);
    ASSERT_TRUE(established.has_value()) << static_cast<int>(established.error());

    std::array<fiber::quic::QuicNewConnectionIdFrame, fiber::quic::kQuicLocalConnectionIdSlotCount> frames{};
    EXPECT_EQ(collect_pending_new_connection_ids(*result->connection, frames), 2U);
    EXPECT_EQ(frames[0].sequence_number, 1U);
    EXPECT_EQ(frames[1].sequence_number, 2U);
    EXPECT_EQ(frames[0].retire_prior_to, 0U);
    EXPECT_EQ(frames[1].retire_prior_to, 0U);

    const auto first_cid = cid_from_new_connection_id(frames[0]);
    const auto second_cid = cid_from_new_connection_id(frames[1]);
    EXPECT_EQ(first_cid.size(), fiber::quic::kQuicConnectionIdLength);
    EXPECT_EQ(second_cid.size(), fiber::quic::kQuicConnectionIdLength);
    EXPECT_EQ(endpoint.find_connection(first_cid), result->connection);
    EXPECT_EQ(endpoint.find_connection(second_cid), result->connection);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, EstablishingConnectionCapsLocalConnectionIdsAtPeerLimit) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    const auto dcid = cid_from_hex("7394c8f03e515708");
    const auto scid = cid_from_hex("21223344");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    build_initial_datagram(datagram, dcid, scid);

    auto result = recv_after_send(group, endpoint, datagram.data(), datagram.size());
    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    ASSERT_NE(result->connection, nullptr);

    auto established = establish_connection_on_loop(group, result->connection, 2);
    ASSERT_TRUE(established.has_value()) << static_cast<int>(established.error());

    std::array<fiber::quic::QuicNewConnectionIdFrame, fiber::quic::kQuicLocalConnectionIdSlotCount> frames{};
    EXPECT_EQ(collect_pending_new_connection_ids(*result->connection, frames), 1U);
    EXPECT_EQ(frames[0].sequence_number, 1U);
    EXPECT_EQ(endpoint.find_connection(cid_from_new_connection_id(frames[0])), result->connection);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, RetiringLocalConnectionIdUnregistersAndReplenishes) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    const auto dcid = cid_from_hex("6394c8f03e515708");
    const auto scid = cid_from_hex("31223344");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    build_initial_datagram(datagram, dcid, scid);

    auto result = recv_after_send(group, endpoint, datagram.data(), datagram.size());
    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    ASSERT_NE(result->connection, nullptr);
    auto established = establish_connection_on_loop(group, result->connection, 3);
    ASSERT_TRUE(established.has_value()) << static_cast<int>(established.error());

    std::array<fiber::quic::QuicNewConnectionIdFrame, fiber::quic::kQuicLocalConnectionIdSlotCount> frames{};
    ASSERT_EQ(collect_pending_new_connection_ids(*result->connection, frames), 2U);
    const auto retired_cid = cid_from_new_connection_id(frames[0]);
    const auto kept_cid = cid_from_new_connection_id(frames[1]);
    clear_pending_new_connection_ids(*result->connection);

    auto retired =
            retire_connection_id_on_loop(group, result->connection, 1, result->connection->local_connection_id());
    ASSERT_TRUE(retired.has_value()) << static_cast<int>(retired.error());
    EXPECT_TRUE(*retired);
    EXPECT_EQ(endpoint.find_connection(retired_cid), nullptr);
    EXPECT_EQ(endpoint.find_connection(kept_cid), result->connection);

    frames = {};
    ASSERT_EQ(collect_pending_new_connection_ids(*result->connection, frames), 1U);
    EXPECT_EQ(frames[0].sequence_number, 3U);
    EXPECT_EQ(endpoint.find_connection(cid_from_new_connection_id(frames[0])), result->connection);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, RejectsRetiringCurrentLocalConnectionId) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    const auto dcid = cid_from_hex("5394c8f03e515708");
    const auto scid = cid_from_hex("41223344");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    build_initial_datagram(datagram, dcid, scid);

    auto result = recv_after_send(group, endpoint, datagram.data(), datagram.size());
    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    ASSERT_NE(result->connection, nullptr);
    auto established = establish_connection_on_loop(group, result->connection, 3);
    ASSERT_TRUE(established.has_value()) << static_cast<int>(established.error());

    std::array<fiber::quic::QuicNewConnectionIdFrame, fiber::quic::kQuicLocalConnectionIdSlotCount> frames{};
    ASSERT_EQ(collect_pending_new_connection_ids(*result->connection, frames), 2U);
    const auto retired_cid = cid_from_new_connection_id(frames[0]);
    clear_pending_new_connection_ids(*result->connection);

    auto retired = retire_connection_id_on_loop(group, result->connection, 1, retired_cid);
    ASSERT_TRUE(retired.has_value()) << static_cast<int>(retired.error());
    EXPECT_TRUE(*retired);
    EXPECT_EQ(result->connection->state(), fiber::quic::QuicConnectionState::Closing);
    EXPECT_EQ(result->connection->close_error(), fiber::quic::QuicErrorCode::ProtocolViolation);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, IdleTimeoutDeletesConnection) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::ServerAdmissionOptions server_options = make_server_options();
    server_options.transport.max_idle_timeout = std::chrono::milliseconds(5);
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), server_options));

    const auto dcid = cid_from_hex("8394c8f03e515708");
    const auto scid = cid_from_hex("11223344");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    build_initial_datagram(datagram, dcid, scid);

    auto result = recv_after_send(group, endpoint, datagram.data(), datagram.size());
    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    EXPECT_EQ(endpoint.active_connection_count(), 1U);

    std::promise<std::size_t> count_promise;
    auto count_future = count_promise.get_future();
    fiber::async::spawn(group.at(0), [&]() {
        return observe_endpoint_connection_count_after_delay(&endpoint, std::chrono::milliseconds(30), &count_promise);
    });

    ASSERT_EQ(count_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    EXPECT_EQ(count_future.get(), 0U);

    group.join();
}

TEST(QuicUdpEndpointTest, RetryEnabledSendsRetryWithoutCreatingConnection) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::ServerAdmissionOptions server_options = make_server_options();
    server_options.retry = true;
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), server_options));

    const auto dcid = cid_from_hex("1020304050607080");
    const auto scid = cid_from_hex("a1a2a3a4");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    build_initial_datagram(datagram, dcid, scid);

    std::array<std::uint8_t, 512> response{};
    std::promise<EndpointResult> recv_promise;
    std::promise<fiber::common::IoResult<std::size_t>> response_promise;
    auto recv_future = recv_promise.get_future();
    auto response_future = response_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() { return recv_endpoint_once(&endpoint, &recv_promise); });
    fiber::async::spawn(group.at(0), [&]() {
        return send_datagram_and_recv_response(&group.at(0), endpoint.local_addr().port(), datagram.data(),
                                               datagram.size(), response.data(), response.size(), &response_promise);
    });

    ASSERT_EQ(recv_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    ASSERT_EQ(response_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);

    auto recv_result = recv_future.get();
    EXPECT_FALSE(recv_result.has_value());
    EXPECT_EQ(recv_result.error(), fiber::common::IoErr::WouldBlock);
    auto response_size = response_future.get();
    ASSERT_TRUE(response_size.has_value()) << static_cast<int>(response_size.error());

    auto retry = fiber::quic::quic_parse_packet_header(response.data(), *response_size, 0);
    ASSERT_TRUE(retry.has_value()) << static_cast<int>(retry.error());
    EXPECT_EQ(retry->type, fiber::quic::QuicPacketType::Retry);
    EXPECT_EQ(retry->dcid.size(), scid.size());
    EXPECT_EQ(std::memcmp(retry->dcid.data(), scid.data(), scid.size()), 0);
    EXPECT_EQ(retry->scid.size(), fiber::quic::kQuicConnectionIdLength);
    EXPECT_FALSE(retry->token.empty());
    EXPECT_EQ(endpoint.active_connection_count(), 0U);
    EXPECT_EQ(endpoint.find_connection(dcid), nullptr);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, RetryResponsesAreRateLimited) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::ServerAdmissionOptions server_options = make_server_options();
    server_options.retry = true;
    server_options.stateless_response_limits.retry = {.endpoint_per_second = 2, .peer_per_second = 1};
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), server_options));

    const auto dcid = cid_from_hex("1020304050607080");
    const auto scid = cid_from_hex("a1a2a3a4");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    build_initial_datagram(datagram, dcid, scid);

    constexpr std::size_t flood = 50;
    std::promise<void> recv_done;
    std::promise<std::size_t> count_promise;
    auto recv_future = recv_done.get_future();
    auto count_future = count_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() { return recv_endpoint_n_times(&endpoint, flood, &recv_done); });
    fiber::async::spawn(group.at(0), [&]() {
        return send_flood_and_count_responses(&group.at(0), endpoint.local_addr().port(), datagram.data(),
                                              datagram.size(), flood, &count_promise);
    });

    ASSERT_EQ(count_future.wait_for(std::chrono::seconds(5)), std::future_status::ready);
    ASSERT_EQ(recv_future.wait_for(std::chrono::seconds(5)), std::future_status::ready);
    recv_future.get();

    const std::size_t responses = count_future.get();
    EXPECT_GE(responses, 1U);
    EXPECT_LE(responses, 2U);
    EXPECT_GT(endpoint.rate_limited_stateless_response_count(), 0U);
    EXPECT_EQ(endpoint.active_connection_count(), 0U);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, GarbageInitialTokenIsAcceptedAsUnvalidatedWithoutRetry) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::ServerAdmissionOptions server_options = make_server_options();
    server_options.address_validation_key_set = true;
    for (std::size_t i = 0; i < server_options.address_validation_key.size(); ++i) {
        server_options.address_validation_key[i] = static_cast<std::uint8_t>(0x40U + i);
    }
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), server_options));

    const auto dcid = cid_from_hex("2021222324252627");
    const auto scid = cid_from_hex("31323334");
    std::array<std::uint8_t, 8> garbage_token{0xde, 0xad, 0xbe, 0xef, 0x10, 0x20, 0x30, 0x40};
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    build_initial_datagram(datagram, dcid, scid, 1,
                           fiber::quic::QuicSlice{.data = garbage_token.data(), .len = garbage_token.size()});

    auto result = recv_after_send(group, endpoint, datagram.data(), datagram.size());
    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    ASSERT_NE(result->connection, nullptr);
    EXPECT_TRUE(result->created);
    EXPECT_FALSE(result->connection->active_path()->validated);
    EXPECT_EQ(endpoint.active_connection_count(), 1U);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, InvalidRetryTokenCloseResponsesAreRateLimited) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::ServerAdmissionOptions server_options = make_server_options();
    server_options.address_validation_key_set = true;
    for (std::size_t i = 0; i < server_options.address_validation_key.size(); ++i) {
        server_options.address_validation_key[i] = static_cast<std::uint8_t>(0x60U + i);
    }
    server_options.stateless_response_limits.invalid_token_close = {.endpoint_per_second = 2, .peer_per_second = 1};
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), server_options));

    const auto dcid = cid_from_hex("4041424344454647");
    const auto scid = cid_from_hex("51525354");
    auto token = fiber::quic::quic_create_address_token(
            server_options.address_validation_key, loopback(1), fiber::quic::quic_unix_seconds_now() + 60,
            fiber::quic::QuicAddressTokenKind::Retry, fiber::quic::kQuicVersion1, &dcid);
    ASSERT_TRUE(token.has_value()) << static_cast<int>(token.error());

    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    build_initial_datagram(datagram, dcid, scid, 1, token->slice());

    constexpr std::size_t flood = 50;
    std::promise<void> recv_done;
    std::promise<std::size_t> count_promise;
    auto recv_future = recv_done.get_future();
    auto count_future = count_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() { return recv_endpoint_n_times(&endpoint, flood, &recv_done); });
    fiber::async::spawn(group.at(0), [&]() {
        return send_flood_and_count_responses(&group.at(0), endpoint.local_addr().port(), datagram.data(),
                                              datagram.size(), flood, &count_promise);
    });

    ASSERT_EQ(count_future.wait_for(std::chrono::seconds(5)), std::future_status::ready);
    ASSERT_EQ(recv_future.wait_for(std::chrono::seconds(5)), std::future_status::ready);
    recv_future.get();

    const std::size_t responses = count_future.get();
    EXPECT_GE(responses, 1U);
    EXPECT_LE(responses, 2U);
    EXPECT_GT(endpoint.rate_limited_stateless_response_count(), 0U);
    EXPECT_EQ(endpoint.active_connection_count(), 0U);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, ValidRetryTokenCreatesValidatedConnectionWithRetryIds) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::ServerAdmissionOptions server_options = make_server_options();
    server_options.retry = true;
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), server_options));

    const auto original_dcid = cid_from_hex("0102030405060708");
    const auto client_scid = cid_from_hex("aabbccdd");
    std::promise<TwoEndpointResults> recv_promise;
    std::promise<fiber::common::IoResult<RetryInitialResult>> send_promise;
    auto recv_future = recv_promise.get_future();
    auto send_future = send_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() { return recv_endpoint_twice(&endpoint, &recv_promise); });
    fiber::async::spawn(group.at(0), [&]() {
        return send_initial_then_retry_initial(&group.at(0), endpoint.local_addr().port(), original_dcid, client_scid,
                                               &send_promise);
    });

    ASSERT_EQ(send_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    ASSERT_EQ(recv_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);

    auto send_result = send_future.get();
    ASSERT_TRUE(send_result.has_value()) << static_cast<int>(send_result.error());
    auto recv_results = recv_future.get();
    EXPECT_FALSE(recv_results.first.has_value());
    EXPECT_EQ(recv_results.first.error(), fiber::common::IoErr::WouldBlock);
    ASSERT_TRUE(recv_results.second.has_value()) << static_cast<int>(recv_results.second.error());

    fiber::quic::QuicConnection *connection = recv_results.second->connection;
    ASSERT_NE(connection, nullptr);
    EXPECT_TRUE(recv_results.second->created);
    EXPECT_TRUE(connection->retried());
    EXPECT_EQ(connection->original_destination_connection_id().size(), original_dcid.size());
    EXPECT_EQ(std::memcmp(connection->original_destination_connection_id().data(), original_dcid.data(),
                          original_dcid.size()),
              0);
    EXPECT_EQ(connection->initial_destination_connection_id().size(), send_result->retry_scid.size());
    EXPECT_EQ(std::memcmp(connection->initial_destination_connection_id().data(), send_result->retry_scid.data(),
                          send_result->retry_scid.size()),
              0);
    EXPECT_EQ(connection->retry_source_connection_id().size(), send_result->retry_scid.size());
    EXPECT_EQ(std::memcmp(connection->retry_source_connection_id().data(), send_result->retry_scid.data(),
                          send_result->retry_scid.size()),
              0);
    ASSERT_NE(connection->active_path(), nullptr);
    EXPECT_TRUE(connection->active_path()->validated);
    EXPECT_GT(send_result->token_len, 0U);
    EXPECT_EQ(endpoint.active_connection_count(), 1U);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, SendsNewTokenWhenPathValidationCompletes) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    std::array<std::uint8_t, fiber::quic::kQuicAddressValidationKeyLength> key{};
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::uint8_t>(0x50U + i);
    }

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::ServerAdmissionOptions server_options = make_server_options();
    server_options.issue_new_token = true;
    server_options.address_validation_key_set = true;
    server_options.address_validation_key = key;
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), server_options));

    const auto dcid = cid_from_hex("a0a1a2a3a4a5a6a7");
    const auto client_scid = cid_from_hex("b0b1b2b3");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> initial{};
    build_initial_datagram(initial, dcid, client_scid);

    std::array<std::uint8_t, 1400> initial_response{};
    std::promise<EndpointResult> initial_recv_promise;
    std::promise<fiber::common::IoResult<PortResponseResult>> initial_send_promise;
    auto initial_recv_future = initial_recv_promise.get_future();
    auto initial_send_future = initial_send_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() { return recv_endpoint_once(&endpoint, &initial_recv_promise); });
    fiber::async::spawn(group.at(0), [&]() {
        return send_datagram_recv_response_with_port(&group.at(0), endpoint.local_addr().port(), initial.data(),
                                                     initial.size(), initial_response.data(), initial_response.size(),
                                                     &initial_send_promise);
    });

    ASSERT_EQ(initial_recv_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    ASSERT_EQ(initial_send_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto initial_recv = initial_recv_future.get();
    ASSERT_TRUE(initial_recv.has_value()) << static_cast<int>(initial_recv.error());
    auto initial_send = initial_send_future.get();
    ASSERT_TRUE(initial_send.has_value()) << static_cast<int>(initial_send.error());

    fiber::quic::QuicConnection *connection = initial_recv->connection;
    ASSERT_NE(connection, nullptr);

    constexpr fiber::quic::QuicCryptoSuite suite = fiber::quic::QuicCryptoSuite::Aes128GcmSha256;
    std::array<std::uint8_t, fiber::quic::kQuicMaxSecretLength> app_secret{};
    fill_new_token_test_secret(app_secret);

    std::promise<fiber::common::IoResult<PathChallengeBytes>> prepare_promise;
    auto prepare_future = prepare_promise.get_future();
    fiber::async::spawn(group.at(0), [&]() { return prepare_connection_for_new_token(connection, &prepare_promise); });
    ASSERT_EQ(prepare_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto challenge = prepare_future.get();
    ASSERT_TRUE(challenge.has_value()) << static_cast<int>(challenge.error());

    fiber::test::QuicTestEndpoint peer_host(group.at(0));
    fiber::quic::QuicConnection::Options peer_options{};
    peer_options.role = fiber::quic::QuicConnectionRole::Client;
    fiber::quic::QuicConnection peer(peer_host.get(), peer_options);
    ASSERT_TRUE(peer.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, true, suite,
                                               app_secret.data(), 32));
    ASSERT_TRUE(peer.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, false, suite,
                                               app_secret.data(), 32));

    fiber::quic::QuicOutputFrame path_response{};
    path_response.type = fiber::quic::QuicFrameType::PathResponse;
    std::memcpy(path_response.u.path_response.data, challenge->data(), challenge->size());

    std::array<std::uint8_t, 1200> app_datagram{};
    std::array<std::uint8_t, 1200> app_plaintext{};
    fiber::quic::QuicPacketEncodeSpec app_spec{};
    app_spec.level = fiber::quic::QuicEncryptionLevel::Application;
    app_spec.dcid = connection->local_connection_id();
    app_spec.frames = &path_response;
    app_spec.frame_count = 1;
    auto encoded_app = fiber::quic::quic_encode_packet(peer, app_spec,
                                                       {.data = app_plaintext.data(), .capacity = app_plaintext.size()},
                                                       app_datagram.data(), app_datagram.size());
    ASSERT_TRUE(encoded_app.has_value()) << static_cast<int>(encoded_app.error());

    std::array<std::uint8_t, 1400> new_token_response{};
    std::promise<EndpointResult> app_recv_promise;
    std::promise<fiber::common::IoResult<std::size_t>> app_send_promise;
    auto app_recv_future = app_recv_promise.get_future();
    auto app_send_future = app_send_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() { return recv_endpoint_once(&endpoint, &app_recv_promise); });
    fiber::async::spawn(group.at(0), [&]() {
        return send_datagram_from_port_and_recv_response(
                &group.at(0), endpoint.local_addr().port(), initial_send->port, app_datagram.data(),
                encoded_app->packet_len, new_token_response.data(), new_token_response.size(), &app_send_promise);
    });

    ASSERT_EQ(app_recv_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    ASSERT_EQ(app_send_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto app_recv = app_recv_future.get();
    ASSERT_TRUE(app_recv.has_value()) << static_cast<int>(app_recv.error());
    EXPECT_TRUE(app_recv->packet.path_validated);
    EXPECT_EQ(app_recv->packet.validated_path, connection->active_path());
    auto app_response_size = app_send_future.get();
    ASSERT_TRUE(app_response_size.has_value()) << static_cast<int>(app_response_size.error());
    auto decoded = fiber::quic::quic_decode_packet(peer, new_token_response.data(), *app_response_size,
                                                   static_cast<std::uint8_t>(client_scid.size()));
    ASSERT_TRUE(decoded.has_value()) << static_cast<int>(decoded.error());

    fiber::quic::QuicSlice token{};
    fiber::quic::QuicReadCursor payload(decoded->payload.readable_data(), decoded->payload.readable());
    while (!payload.empty()) {
        auto parsed = fiber::quic::quic_parse_frame_for_receiver(
                fiber::quic::QuicConnectionRole::Client, fiber::quic::QuicEncryptionLevel::Application, payload);
        ASSERT_TRUE(parsed.has_value()) << static_cast<int>(parsed.error());
        if (parsed->frame.type == fiber::quic::QuicFrameType::NewToken) {
            token = parsed->frame.data;
            break;
        }
    }
    ASSERT_FALSE(token.empty());

    auto checked = fiber::quic::quic_validate_address_token(
            key, loopback(initial_send->port), fiber::quic::quic_unix_seconds_now(), fiber::quic::kQuicVersion1, token);
    ASSERT_TRUE(checked.has_value()) << static_cast<int>(checked.error());
    EXPECT_EQ(checked->status, fiber::quic::QuicAddressTokenValidationStatus::Valid);
    EXPECT_EQ(checked->kind, fiber::quic::QuicAddressTokenKind::NewToken);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, SendsInitialAckAfterProcessingAckElicitingInitial) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    const auto dcid = cid_from_hex("8394c8f03e515708");
    const auto scid = cid_from_hex("11223344");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    build_initial_datagram(datagram, dcid, scid, 7);

    std::array<std::uint8_t, 1400> response{};
    std::promise<EndpointResult> recv_promise;
    std::promise<fiber::common::IoResult<std::size_t>> response_promise;
    auto recv_future = recv_promise.get_future();
    auto response_future = response_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() { return recv_endpoint_once(&endpoint, &recv_promise); });
    fiber::async::spawn(group.at(0), [&]() {
        return send_datagram_and_recv_response(&group.at(0), endpoint.local_addr().port(), datagram.data(),
                                               datagram.size(), response.data(), response.size(), &response_promise);
    });

    ASSERT_EQ(recv_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    ASSERT_EQ(response_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);

    auto recv_result = recv_future.get();
    ASSERT_TRUE(recv_result.has_value()) << static_cast<int>(recv_result.error());
    auto response_size = response_future.get();
    ASSERT_TRUE(response_size.has_value()) << static_cast<int>(response_size.error());

    fiber::test::QuicTestEndpoint peer_host(group.at(0));
    fiber::quic::QuicConnection::Options client_options{};
    client_options.role = fiber::quic::QuicConnectionRole::Client;
    fiber::quic::QuicConnection client(peer_host.get(), client_options);
    ASSERT_TRUE(client.init_initial_crypto(dcid));
    auto decoded = fiber::quic::quic_decode_packet(client, response.data(), *response_size, 0);

    ASSERT_TRUE(decoded.has_value()) << static_cast<int>(decoded.error());
    EXPECT_EQ(decoded->header.type, fiber::quic::QuicPacketType::Initial);
    auto decoded_summary = summarize_decoded_payload(fiber::quic::QuicConnectionRole::Client, *decoded);
    ASSERT_TRUE(decoded_summary.has_value()) << static_cast<int>(decoded_summary.error());
    EXPECT_FALSE(decoded_summary->ack_eliciting);
    EXPECT_GE(decoded_summary->frame_count, 1U);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, DelaysFirstApplicationAckUntilTimerExpires) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    std::promise<fiber::common::IoResult<DelayedAckTimerSummary>> promise;
    auto future = promise.get_future();
    fiber::async::spawn(group.at(0),
                        [&]() { return exercise_delayed_application_ack(&group.at(0), &endpoint, &promise); });

    ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto result = future.get();
    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    EXPECT_TRUE(result->timer_armed_after_receive);
    EXPECT_TRUE(result->timer_canceled_after_send);
    EXPECT_TRUE(result->ack_received);
    EXPECT_GE(result->elapsed, std::chrono::milliseconds(15));
    EXPECT_LT(result->elapsed, std::chrono::milliseconds(200));

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, SendsPtoProbePingsInSeparatePackets) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    std::promise<fiber::common::IoResult<PtoProbePacketSummary>> promise;
    auto future = promise.get_future();
    fiber::async::spawn(group.at(0),
                        [&]() { return exercise_separate_pto_probe_packets(&group.at(0), &endpoint, &promise); });

    ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto result = future.get();
    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    EXPECT_GE(result->frame_counts[0], 1U);
    EXPECT_GE(result->frame_counts[1], 1U);
    EXPECT_TRUE(result->ping_only[0]);
    EXPECT_TRUE(result->ping_only[1]);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, PtoRetransmittedCryptoCoalescesIntoOneDatagram) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    std::promise<fiber::common::IoResult<PtoCryptoCoalesceSummary>> promise;
    auto future = promise.get_future();
    fiber::async::spawn(group.at(0),
                        [&]() { return exercise_pto_crypto_coalesces(&group.at(0), &endpoint, &promise); });

    ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto result = future.get();
    ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
    EXPECT_EQ(result->datagram_count, 1U);
    EXPECT_EQ(result->crypto_frame_count, 4U);
    EXPECT_EQ(result->crypto_stream_len, 645U);
    EXPECT_TRUE(result->crypto_stream_contiguous);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, CoalescesInitialAndHandshakePacketsIntoOneUdpDatagram) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    std::promise<fiber::common::IoResult<CoalescedPacketSummary>> response_promise;
    auto response_future = response_promise.get_future();

    fiber::async::spawn(group.at(0),
                        [&]() { return recv_coalesced_initial_handshake(&group.at(0), &endpoint, &response_promise); });

    ASSERT_EQ(response_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto response = response_future.get();
    ASSERT_TRUE(response.has_value()) << static_cast<int>(response.error());
    EXPECT_EQ(response->datagram_len, fiber::quic::kMinInitialDatagramSize);
    EXPECT_LT(response->first_packet_len, response->datagram_len);
    EXPECT_EQ(response->first_type, fiber::quic::QuicPacketType::Initial);
    EXPECT_EQ(response->second_type, fiber::quic::QuicPacketType::Handshake);
    EXPECT_TRUE(response->first_ack_eliciting);
    EXPECT_TRUE(response->second_ack_eliciting);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, EncodesMoreThanEightFramesInOnePacket) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    std::promise<fiber::common::IoResult<ManyFramePacketSummary>> response_promise;
    auto response_future = response_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() {
        return recv_handshake_packet_with_many_frames(&group.at(0), &endpoint, &response_promise);
    });

    ASSERT_EQ(response_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto response = response_future.get();
    ASSERT_TRUE(response.has_value()) << static_cast<int>(response.error());
    EXPECT_GE(response->decoded_frame_count, 13U);
    EXPECT_EQ(response->sent_frame_count, 1U);
    EXPECT_EQ(response->ecn, fiber::net::UdpEcn::Ect0);
    EXPECT_TRUE(response->pending_empty);
    EXPECT_TRUE(response->sending_empty);
    EXPECT_TRUE(response->ack_frame_available);
    EXPECT_TRUE(response->packet_accounted_by_ack_eliciting_frame);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, SplitsHandshakeCryptoFrameWhenPacketPayloadIsFull) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    std::promise<fiber::common::IoResult<SplitFramePacketSummary>> response_promise;
    auto response_future = response_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() {
        return recv_split_handshake_crypto_frame(&group.at(0), &endpoint, &response_promise);
    });

    ASSERT_EQ(response_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto response = response_future.get();
    ASSERT_TRUE(response.has_value()) << static_cast<int>(response.error());
    EXPECT_EQ(response->decoded_frame_count, 1U);
    EXPECT_GT(response->sent_crypto_len, 0U);
    EXPECT_GT(response->pending_crypto_len, 0U);
    EXPECT_EQ(response->sent_crypto_len + response->pending_crypto_len, 1800U);
    EXPECT_TRUE(response->pending_owned);
    EXPECT_TRUE(response->shares_storage);
    EXPECT_TRUE(response->payload_matches);
    EXPECT_TRUE(response->sending_empty);
    EXPECT_GE(response->in_flight, fiber::quic::kQuicCongestionMinInitialSize);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, ClientPadsAckOnlyInitialDatagramToMinimumSize) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    std::promise<fiber::common::IoResult<InitialAckPaddingSummary>> response_promise;
    auto response_future = response_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() {
        return recv_initial_ack_only_datagram(&group.at(0), &endpoint, fiber::quic::QuicConnectionRole::Client,
                                              &response_promise);
    });

    ASSERT_EQ(response_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto response = response_future.get();
    ASSERT_TRUE(response.has_value()) << static_cast<int>(response.error());
    // RFC 9000 §14.1: every client datagram carrying an Initial packet is at
    // least 1200 bytes, so a strict server never discards the client's ACKs.
    EXPECT_EQ(response->datagram_len, fiber::quic::kMinInitialDatagramSize);
    EXPECT_EQ(response->packet_type, fiber::quic::QuicPacketType::Initial);
    EXPECT_EQ(response->first_frame, fiber::quic::QuicFrameType::Ack);
    EXPECT_EQ(response->non_padding_frame_count, 1U);
    EXPECT_GT(response->frame_count, response->non_padding_frame_count);
    EXPECT_FALSE(response->ack_eliciting);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, ServerLeavesAckOnlyInitialDatagramUnpadded) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    std::promise<fiber::common::IoResult<InitialAckPaddingSummary>> response_promise;
    auto response_future = response_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() {
        return recv_initial_ack_only_datagram(&group.at(0), &endpoint, fiber::quic::QuicConnectionRole::Server,
                                              &response_promise);
    });

    ASSERT_EQ(response_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto response = response_future.get();
    ASSERT_TRUE(response.has_value()) << static_cast<int>(response.error());
    // §14.1 only forces a server to pad ack-eliciting Initial packets; an
    // ACK-only Initial datagram stays as small as its content.
    EXPECT_LT(response->datagram_len, fiber::quic::kMinInitialDatagramSize);
    EXPECT_EQ(response->packet_type, fiber::quic::QuicPacketType::Initial);
    EXPECT_EQ(response->first_frame, fiber::quic::QuicFrameType::Ack);
    EXPECT_EQ(response->non_padding_frame_count, 1U);
    EXPECT_FALSE(response->ack_eliciting);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, SendsOnlyAckWhenCongestionWindowIsFull) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    std::promise<fiber::common::IoResult<AckOnlyPacketSummary>> response_promise;
    auto response_future = response_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() {
        return recv_handshake_ack_only_when_congestion_full(&group.at(0), &endpoint, &response_promise);
    });

    ASSERT_EQ(response_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto response = response_future.get();
    ASSERT_TRUE(response.has_value()) << static_cast<int>(response.error());
    EXPECT_EQ(response->decoded_frame_count, 1U);
    EXPECT_FALSE(response->ack_eliciting);
    EXPECT_TRUE(response->data_pending);
    EXPECT_TRUE(response->sending_empty);
    EXPECT_TRUE(response->sent_empty);
    EXPECT_TRUE(response->loss_timer_none);
    EXPECT_EQ(response->in_flight, fiber::quic::kQuicCongestionMinInitialSize);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, EncodesApplicationStreamFrameFromSendQueue) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    std::promise<fiber::common::IoResult<StreamPacketSummary>> response_promise;
    auto response_future = response_promise.get_future();

    fiber::async::spawn(group.at(0),
                        [&]() { return recv_application_stream_frame(&group.at(0), &endpoint, &response_promise); });

    ASSERT_EQ(response_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto response = response_future.get();
    ASSERT_TRUE(response.has_value()) << static_cast<int>(response.error());
    EXPECT_EQ(response->decoded_frame_count, 1U);
    EXPECT_EQ(response->stream_id, 0U);
    EXPECT_EQ(response->stream_offset, 0U);
    EXPECT_EQ(response->stream_length, 6U);
    EXPECT_TRUE(response->has_length);
    EXPECT_FALSE(response->fin);
    EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(response->data.data()), response->stream_length),
              "stream");

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, FinOnlyDoesNotConsumeFollowingPing) { test_fin_packet(FinPacketScenario::Ping); }

TEST(QuicUdpEndpointTest, FinOnlyDoesNotConsumeFollowingStream) { test_fin_packet(FinPacketScenario::OtherStream); }

TEST(QuicUdpEndpointTest, EmptyFinPreservesFinalSizeInMinimumProtectedPayload) {
    test_fin_packet(FinPacketScenario::Empty);
}

TEST(QuicUdpEndpointTest, FinRetransmissionPreservesFinalSizeAcrossDifferentPacketContents) {
    test_fin_packet(FinPacketScenario::Retransmit);
}

TEST(QuicUdpEndpointTest, LengthlessStreamFillsPacketAndLeavesFollowingFrameForNextPacket) {
    run_application_stream_packet_test([](fiber::quic::QuicUdpEndpoint &endpoint, fiber::quic::QuicConnection &server,
                                          fiber::quic::QuicConnection &peer,
                                          fiber::net::UdpSocket &client) -> fiber::async::Task<void> {
        // This body needs two packets at the default path MTU. The first
        // STREAM must fill its packet; PING must remain a separate frame.
        const std::string body(1400, 'x');
        EXPECT_TRUE(server.find_stream(0)->try_write(iobuf_of(body), true));
        auto &space = server.application_space();
        auto *ping = space.alloc_frame();
        EXPECT_NE(ping, nullptr);
        if (ping == nullptr) {
            co_return;
        }
        ping->type = fiber::quic::QuicFrameType::Ping;
        space.pending_frames.push_back(*ping);
        endpoint.schedule_send(server);
        std::size_t offset = 0;
        for (std::size_t i = 0; i < 2; ++i) {
            auto packet = co_await receive_application_packet(client, peer);
            EXPECT_TRUE(packet.has_value());
            if (!packet) {
                co_return;
            }
            auto check_packet = [&]() {
                fiber::quic::QuicReadCursor payload(packet->payload.readable_data(), packet->payload.readable());
                if (i == 1) {
                    auto first = fiber::quic::quic_parse_frame(fiber::quic::QuicEncryptionLevel::Application, payload);
                    ASSERT_TRUE(first.has_value());
                    EXPECT_EQ(first->frame.type, fiber::quic::QuicFrameType::Ping);
                }
                auto parsed = fiber::quic::quic_parse_frame(fiber::quic::QuicEncryptionLevel::Application, payload);
                ASSERT_TRUE(parsed.has_value());
                ASSERT_EQ(parsed->frame.type, fiber::quic::QuicFrameType::Stream);
                EXPECT_EQ(parsed->frame.u.stream.stream_id, 0U);
                EXPECT_EQ(parsed->frame.u.stream.offset, offset);
                EXPECT_EQ(parsed->frame.u.stream.fin, i == 1);
                EXPECT_EQ(parsed->frame.u.stream.has_length, i == 1);
                EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(parsed->frame.data.data),
                                           parsed->frame.data.len),
                          std::string_view(body).substr(offset, parsed->frame.data.len));
                offset += parsed->frame.data.len;
                EXPECT_TRUE(payload.empty());
                if (i == 0) {
                    EXPECT_EQ(packet->header.packet_len, server.active_path()->mtu);
                }
            };
            check_packet();
        }
        EXPECT_EQ(offset, body.size());
    });
}

TEST(QuicUdpEndpointTest, EncodesHttp3ControlStreamPrefaceFromScheduler) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    std::promise<fiber::common::IoResult<StreamPacketSummary>> response_promise;
    auto response_future = response_promise.get_future();

    fiber::async::spawn(group.at(0),
                        [&]() { return recv_http3_control_preface_frame(&group.at(0), &endpoint, &response_promise); });

    ASSERT_EQ(response_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto response = response_future.get();
    ASSERT_TRUE(response.has_value()) << static_cast<int>(response.error());
    EXPECT_EQ(response->decoded_frame_count, 1U);
    EXPECT_EQ(response->stream_id, 3U);
    EXPECT_EQ(response->stream_offset, 0U);
    EXPECT_EQ(response->stream_length, 3U);
    EXPECT_TRUE(response->has_length);
    EXPECT_FALSE(response->fin);
    EXPECT_EQ(response->data[0], 0x00U);
    EXPECT_EQ(response->data[1], static_cast<std::uint8_t>(fiber::http::Http3FrameType::Settings));
    EXPECT_EQ(response->data[2], 0x00U);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, DoesNotPadInitialAckOnlyPacketToMinInitialSize) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    std::promise<fiber::common::IoResult<AckOnlyPacketSummary>> response_promise;
    auto response_future = response_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() {
        return recv_initial_ack_only_without_min_initial_padding(&group.at(0), &endpoint, &response_promise);
    });

    ASSERT_EQ(response_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto response = response_future.get();
    ASSERT_TRUE(response.has_value()) << static_cast<int>(response.error());
    EXPECT_LT(response->datagram_len, fiber::quic::kMinInitialDatagramSize);
    EXPECT_EQ(response->decoded_frame_count, 1U);
    EXPECT_FALSE(response->ack_eliciting);
    EXPECT_TRUE(response->sending_empty);
    EXPECT_TRUE(response->sent_empty);
    EXPECT_TRUE(response->loss_timer_none);
    EXPECT_EQ(response->in_flight, fiber::quic::kQuicCongestionMinInitialSize);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, ReusesExistingConnectionForSameDcid) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    const auto dcid = cid_from_hex("0011223344556677");
    const auto scid = cid_from_hex("10203040");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> first{};
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> second{};
    build_initial_datagram(first, dcid, scid, 1);
    build_initial_datagram(second, dcid, scid, 2);

    auto results =
            recv_twice_after_send_twice(group, endpoint, first.data(), first.size(), second.data(), second.size());
    auto first_result = results.first;
    auto second_result = results.second;

    ASSERT_TRUE(first_result.has_value()) << static_cast<int>(first_result.error());
    ASSERT_TRUE(second_result.has_value()) << static_cast<int>(second_result.error());
    EXPECT_TRUE(first_result->created);
    EXPECT_FALSE(second_result->created);
    EXPECT_EQ(first_result->connection, second_result->connection);
    EXPECT_EQ(endpoint.active_connection_count(), 1U);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, MovesActivePathWhenSameConnectionArrivesFromDifferentRemoteAddress) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    const auto dcid = cid_from_hex("0102030405060708");
    const auto scid = cid_from_hex("aabbccdd");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> first{};
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> second{};
    build_initial_datagram(first, dcid, scid, 1);
    build_initial_datagram(second, dcid, scid, 2);

    auto outcome = recv_twice_after_send_from_distinct_clients(group, endpoint, first.data(), first.size(),
                                                               second.data(), second.size());

    ASSERT_TRUE(outcome.results.first.has_value()) << static_cast<int>(outcome.results.first.error());
    ASSERT_TRUE(outcome.results.second.has_value()) << static_cast<int>(outcome.results.second.error());
    ASSERT_NE(outcome.results.first->connection, nullptr);
    EXPECT_EQ(outcome.results.first->connection, outcome.results.second->connection);
    EXPECT_TRUE(outcome.results.first->created);
    EXPECT_FALSE(outcome.results.second->created);
    EXPECT_TRUE(outcome.results.second->packet.created_path);
    EXPECT_EQ(outcome.results.second->packet.path, outcome.results.second->connection->active_path());
    EXPECT_EQ(outcome.results.second->connection->remote_addr().port(), outcome.ports[1]);
    EXPECT_EQ(outcome.results.second->connection->path_count(), 1U);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, RejectsNewConnectionWhenSlotsAreFull) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::EndpointOptions endpoint_options = make_endpoint_options();
    endpoint_options.max_connections = 1;
    ASSERT_TRUE(endpoint.init(endpoint_options, make_server_options()));

    const auto first_dcid = cid_from_hex("aaaaaaaaaaaaaaaa");
    const auto second_dcid = cid_from_hex("bbbbbbbbbbbbbbbb");
    const auto scid = cid_from_hex("11223344");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> first{};
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> second{};
    build_initial_datagram(first, first_dcid, scid, 1);
    build_initial_datagram(second, second_dcid, scid, 1);

    auto first_result = recv_after_send(group, endpoint, first.data(), first.size());
    auto second_result = recv_after_send(group, endpoint, second.data(), second.size());

    ASSERT_TRUE(first_result.has_value()) << static_cast<int>(first_result.error());
    EXPECT_FALSE(second_result.has_value());
    EXPECT_EQ(second_result.error(), fiber::common::IoErr::NoMem);
    EXPECT_EQ(endpoint.active_connection_count(), 1U);
    EXPECT_NE(endpoint.find_connection(first_dcid), nullptr);
    EXPECT_EQ(endpoint.find_connection(second_dcid), nullptr);
    EXPECT_EQ(endpoint.rejected_connection_count(), 1U);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, DropsMalformedPacketWithoutCreatingConnection) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    auto result = recv_after_send(group, endpoint, datagram.data(), datagram.size());

    EXPECT_FALSE(result.has_value());
    EXPECT_EQ(endpoint.active_connection_count(), 0U);
    EXPECT_EQ(endpoint.dropped_datagram_count(), 1U);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, SendsStatelessResetForUnknownShortHeaderDcid) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::EndpointOptions endpoint_options = make_endpoint_options();
    // Fixed secret so the reset token can be recomputed in the test.
    endpoint_options.stateless_reset_secret_set = true;
    for (std::size_t i = 0; i < fiber::quic::kQuicStatelessResetSecretLength; ++i) {
        endpoint_options.stateless_reset_secret[i] = static_cast<std::uint8_t>(0xa0U + i);
    }
    ASSERT_TRUE(endpoint.init(endpoint_options, make_server_options()));

    // Unknown DCID of exactly the issued-CID length: the short-header parse
    // reads kQuicConnectionIdLength bytes as the DCID, so the stateless-reset
    // token is derived over those bytes — a longer DCID would be truncated
    // before hashing and the reset could never match.
    std::array<std::uint8_t, fiber::quic::kQuicConnectionIdLength> unknown_bytes{};
    for (std::size_t i = 0; i < unknown_bytes.size(); ++i) {
        unknown_bytes[i] = static_cast<std::uint8_t>(i + 1);
    }
    const auto dcid = fiber::quic::QuicConnectionId::from_bytes(unknown_bytes.data(), unknown_bytes.size());
    ASSERT_TRUE(dcid.has_value());
    std::array<std::uint8_t, 50> datagram{};
    build_short_header_datagram(datagram, *dcid);

    std::array<std::uint8_t, 512> response{};
    std::promise<EndpointResult> recv_promise;
    std::promise<fiber::common::IoResult<std::size_t>> response_promise;
    auto recv_future = recv_promise.get_future();
    auto response_future = response_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() { return recv_endpoint_once(&endpoint, &recv_promise); });
    fiber::async::spawn(group.at(0), [&]() {
        return send_datagram_and_recv_response(&group.at(0), endpoint.local_addr().port(), datagram.data(),
                                               datagram.size(), response.data(), response.size(), &response_promise);
    });

    ASSERT_EQ(recv_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    ASSERT_EQ(response_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);

    auto recv_result = recv_future.get();
    EXPECT_FALSE(recv_result.has_value());
    EXPECT_EQ(recv_result.error(), fiber::common::IoErr::WouldBlock); // reset sent, no connection created

    auto response_size = response_future.get();
    ASSERT_TRUE(response_size.has_value()) << static_cast<int>(response_size.error());
    const std::size_t len = *response_size;

    // Length within nginx's range and never larger than the triggering datagram.
    EXPECT_GE(len, fiber::quic::kQuicStatelessResetMinPacket);
    EXPECT_LE(len, datagram.size()); // anti-amplification
    EXPECT_LT(len, fiber::quic::kQuicStatelessResetMaxPacket);

    // Shaped as a short header: fixed bit set, long-header bit clear.
    EXPECT_NE(response[0] & fiber::quic::kPacketFlagFixed, 0U);
    EXPECT_EQ(response[0] & fiber::quic::kPacketFlagLong, 0U);

    // Final 16 bytes == HMAC-SHA256(secret, [len|dcid])[:16].
    std::array<std::uint8_t, fiber::quic::kStatelessResetTokenLength> expected_token{};
    compute_expected_stateless_reset_token(endpoint_options.stateless_reset_secret, *dcid, expected_token.data());
    EXPECT_EQ(std::memcmp(response.data() + len - fiber::quic::kStatelessResetTokenLength, expected_token.data(),
                          fiber::quic::kStatelessResetTokenLength),
              0);

    // Fully stateless: no connection was created.
    EXPECT_EQ(endpoint.active_connection_count(), 0U);
    EXPECT_EQ(endpoint.find_connection(*dcid), nullptr);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, DoesNotSendStatelessResetForLongHeader) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    const auto dcid = cid_from_hex("0102030405060708"); // 8 bytes, unknown
    std::array<std::uint8_t, 50> datagram{};
    build_long_header_handshake_datagram(datagram, dcid);

    std::promise<EndpointResult> recv_promise;
    std::promise<fiber::common::IoResult<bool>> response_promise;
    auto recv_future = recv_promise.get_future();
    auto response_future = response_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() { return recv_endpoint_once(&endpoint, &recv_promise); });
    fiber::async::spawn(group.at(0), [&]() {
        return send_datagram_and_check_no_response(&group.at(0), endpoint.local_addr().port(), datagram.data(),
                                                   datagram.size(), &response_promise);
    });

    ASSERT_EQ(recv_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    ASSERT_EQ(response_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);

    auto recv_result = recv_future.get();
    EXPECT_FALSE(recv_result.has_value());
    // Long-header non-Initial for an unknown DCID is dropped, not reset.
    EXPECT_EQ(recv_result.error(), fiber::common::IoErr::Invalid);
    EXPECT_EQ(endpoint.dropped_datagram_count(), 1U);
    EXPECT_EQ(endpoint.active_connection_count(), 0U);

    auto response = response_future.get();
    ASSERT_TRUE(response.has_value()) << static_cast<int>(response.error());
    EXPECT_FALSE(*response); // no stateless reset sent

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, SendsVersionNegotiationForUnsupportedVersionLongHeader) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    const auto dcid = cid_from_hex("0102030405060708");
    const auto scid = cid_from_hex("11223344");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    build_unsupported_version_long_datagram(datagram, dcid, scid, 0xfaceb00cU);

    std::array<std::uint8_t, 512> response{};
    std::promise<EndpointResult> recv_promise;
    std::promise<fiber::common::IoResult<std::size_t>> response_promise;
    auto recv_future = recv_promise.get_future();
    auto response_future = response_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() { return recv_endpoint_once(&endpoint, &recv_promise); });
    fiber::async::spawn(group.at(0), [&]() {
        return send_datagram_and_recv_response(&group.at(0), endpoint.local_addr().port(), datagram.data(),
                                               datagram.size(), response.data(), response.size(), &response_promise);
    });

    ASSERT_EQ(recv_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    ASSERT_EQ(response_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);

    auto recv_result = recv_future.get();
    EXPECT_FALSE(recv_result.has_value());
    EXPECT_EQ(recv_result.error(), fiber::common::IoErr::WouldBlock);

    auto response_size = response_future.get();
    ASSERT_TRUE(response_size.has_value()) << static_cast<int>(response_size.error());
    const std::size_t len = *response_size;

    auto packet = fiber::quic::quic_parse_packet_header(response.data(), len, 0);
    ASSERT_TRUE(packet.has_value()) << static_cast<int>(packet.error());
    EXPECT_EQ(packet->type, fiber::quic::QuicPacketType::VersionNegotiation);
    EXPECT_EQ(packet->version, 0U);
    EXPECT_EQ(packet->dcid.size(), scid.size());
    EXPECT_EQ(std::memcmp(packet->dcid.data(), scid.data(), scid.size()), 0);
    EXPECT_EQ(packet->scid.size(), dcid.size());
    EXPECT_EQ(std::memcmp(packet->scid.data(), dcid.data(), dcid.size()), 0);

    const std::size_t supported_versions_offset = 1U + 4U + 1U + scid.size() + 1U + dcid.size();
    ASSERT_GE(len, supported_versions_offset + 4U);
    EXPECT_EQ(response[supported_versions_offset], 0U);
    EXPECT_EQ(response[supported_versions_offset + 1], 0U);
    EXPECT_EQ(response[supported_versions_offset + 2], 0U);
    EXPECT_EQ(response[supported_versions_offset + 3], 1U);
    // {v1, v2} from the endpoint options plus one trailing 0x?a?a?a?a grease
    // entry (RFC 9000 §6.3), never selected.
    const std::size_t version_entries = (len - supported_versions_offset) / 4U;
    ASSERT_EQ(version_entries, 3U);
    EXPECT_EQ(response[supported_versions_offset + 4U], 0x6bU);
    for (std::size_t i = 0; i < 4U; ++i) {
        // 0x?a?a?a?a: low nibble of every byte is 0xa.
        EXPECT_EQ(response[supported_versions_offset + 8U + i] & 0x0fU, 0x0aU);
    }
    EXPECT_EQ(endpoint.version_negotiation_sent_count(), 1U);
    EXPECT_EQ(endpoint.active_connection_count(), 0U);
    EXPECT_EQ(endpoint.find_connection(dcid), nullptr);
    EXPECT_EQ(endpoint.dropped_datagram_count(), 0U);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, DoesNotRespondToUndersizedUnsupportedVersionDatagram) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    const auto dcid = cid_from_hex("0102030405060708");
    const auto scid = cid_from_hex("11223344");
    std::array<std::uint8_t, 64> datagram{};
    build_unsupported_version_long_datagram(datagram, dcid, scid, 0xfaceb00cU);

    std::promise<EndpointResult> recv_promise;
    std::promise<fiber::common::IoResult<bool>> response_promise;
    auto recv_future = recv_promise.get_future();
    auto response_future = response_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() { return recv_endpoint_once(&endpoint, &recv_promise); });
    fiber::async::spawn(group.at(0), [&]() {
        return send_datagram_and_check_no_response(&group.at(0), endpoint.local_addr().port(), datagram.data(),
                                                   datagram.size(), &response_promise);
    });

    ASSERT_EQ(recv_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    ASSERT_EQ(response_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);

    auto recv_result = recv_future.get();
    EXPECT_FALSE(recv_result.has_value());
    EXPECT_EQ(recv_result.error(), fiber::common::IoErr::Invalid);
    EXPECT_EQ(endpoint.dropped_datagram_count(), 1U);
    EXPECT_EQ(endpoint.active_connection_count(), 0U);

    auto response = response_future.get();
    ASSERT_TRUE(response.has_value()) << static_cast<int>(response.error());
    EXPECT_FALSE(*response);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, VersionNegotiationResponsesAreRateLimited) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    fiber::quic::QuicUdpEndpoint::ServerAdmissionOptions server_options = make_server_options();
    server_options.stateless_response_limits.version_negotiation = {.endpoint_per_second = 2, .peer_per_second = 1};
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), server_options));

    const auto dcid = cid_from_hex("0102030405060708");
    const auto scid = cid_from_hex("11223344");
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
    build_unsupported_version_long_datagram(datagram, dcid, scid, 0xfaceb00cU);

    constexpr std::size_t flood = 50;
    std::promise<void> recv_done;
    std::promise<std::size_t> count_promise;
    auto recv_future = recv_done.get_future();
    auto count_future = count_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() { return recv_endpoint_n_times(&endpoint, flood, &recv_done); });
    fiber::async::spawn(group.at(0), [&]() {
        return send_flood_and_count_responses(&group.at(0), endpoint.local_addr().port(), datagram.data(),
                                              datagram.size(), flood, &count_promise);
    });

    ASSERT_EQ(count_future.wait_for(std::chrono::seconds(5)), std::future_status::ready);
    ASSERT_EQ(recv_future.wait_for(std::chrono::seconds(5)), std::future_status::ready);
    recv_future.get();

    const std::size_t responses = count_future.get();
    EXPECT_GE(responses, 1U);
    // A flood can straddle one fixed one-second window boundary, so a peer
    // limit of one permits at most two responses during this test.
    EXPECT_LE(responses, 2U);
    EXPECT_GT(endpoint.rate_limited_stateless_response_count(), 0U);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, DoesNotRespondToVersionNegotiationPacket) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    const auto dcid = cid_from_hex("0102030405060708");
    const auto scid = cid_from_hex("11223344");
    std::array<std::uint8_t, 64> datagram{};
    build_unsupported_version_long_datagram(datagram, dcid, scid, 0);

    std::promise<EndpointResult> recv_promise;
    std::promise<fiber::common::IoResult<bool>> response_promise;
    auto recv_future = recv_promise.get_future();
    auto response_future = response_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() { return recv_endpoint_once(&endpoint, &recv_promise); });
    fiber::async::spawn(group.at(0), [&]() {
        return send_datagram_and_check_no_response(&group.at(0), endpoint.local_addr().port(), datagram.data(),
                                                   datagram.size(), &response_promise);
    });

    ASSERT_EQ(recv_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    ASSERT_EQ(response_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);

    auto recv_result = recv_future.get();
    EXPECT_FALSE(recv_result.has_value());
    EXPECT_EQ(recv_result.error(), fiber::common::IoErr::Invalid);
    EXPECT_EQ(endpoint.dropped_datagram_count(), 1U);
    EXPECT_EQ(endpoint.active_connection_count(), 0U);

    auto response = response_future.get();
    ASSERT_TRUE(response.has_value()) << static_cast<int>(response.error());
    EXPECT_FALSE(*response);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, DoesNotSendStatelessResetForTooSmallShortHeader) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    const auto dcid = cid_from_hex("0102030405060708090a0b0c0d0e0f1011121314"); // 20 bytes, unknown
    // 30-byte short header: below the 41-byte trigger minimum (nginx
    // NGX_QUIC_MIN_PKT_LEN). Must not elicit a reset (also serves as
    // loop-prevention against tiny/spurious packets).
    std::array<std::uint8_t, 30> datagram{};
    datagram[0] = fiber::quic::kPacketFlagFixed | 0x01;
    std::memcpy(datagram.data() + 1, dcid.data(), dcid.size());

    std::promise<EndpointResult> recv_promise;
    std::promise<fiber::common::IoResult<bool>> response_promise;
    auto recv_future = recv_promise.get_future();
    auto response_future = response_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() { return recv_endpoint_once(&endpoint, &recv_promise); });
    fiber::async::spawn(group.at(0), [&]() {
        return send_datagram_and_check_no_response(&group.at(0), endpoint.local_addr().port(), datagram.data(),
                                                   datagram.size(), &response_promise);
    });

    ASSERT_EQ(recv_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    ASSERT_EQ(response_future.wait_for(std::chrono::seconds(2)), std::future_status::ready);

    auto recv_result = recv_future.get();
    EXPECT_FALSE(recv_result.has_value());
    EXPECT_EQ(recv_result.error(), fiber::common::IoErr::Invalid); // dropped, not reset
    EXPECT_EQ(endpoint.dropped_datagram_count(), 1U);

    auto response = response_future.get();
    ASSERT_TRUE(response.has_value()) << static_cast<int>(response.error());
    EXPECT_FALSE(*response); // no stateless reset sent

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, StatelessResetIsRateLimited) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    const auto dcid = cid_from_hex("0102030405060708090a0b0c0d0e0f1011121314"); // 20 bytes, unknown
    std::array<std::uint8_t, 50> datagram{};
    build_short_header_datagram(datagram, dcid);

    const std::size_t flood = 50;
    const std::uint16_t port = endpoint.local_addr().port();

    std::promise<void> recv_done;
    std::promise<std::size_t> count_promise;
    auto recv_future = recv_done.get_future();
    auto count_future = count_promise.get_future();

    fiber::async::spawn(group.at(0), [&]() { return recv_endpoint_n_times(&endpoint, flood, &recv_done); });
    fiber::async::spawn(group.at(0), [&]() {
        return send_flood_and_count_responses(&group.at(0), port, datagram.data(), datagram.size(), flood,
                                              &count_promise);
    });

    ASSERT_EQ(count_future.wait_for(std::chrono::seconds(5)), std::future_status::ready);
    ASSERT_EQ(recv_future.wait_for(std::chrono::seconds(5)), std::future_status::ready);
    recv_future.get();

    const std::size_t resets = count_future.get();
    // A flood far larger than the capacity produces a bounded number of resets.
    EXPECT_GE(resets, 1U);
    EXPECT_LE(resets, fiber::quic::kQuicStatelessResetRateLimitCapacity);
    EXPECT_GT(endpoint.rate_limited_stateless_response_count(), 0U);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

class QuicUdpEndpointSocketErrorTest : public testing::TestWithParam<std::tuple<fiber::event::IoEvent, bool>> {};

TEST_P(QuicUdpEndpointSocketErrorTest, DetachesConnectionsAndAllowsReinitAfterDestroy) {
    fiber::event::EventLoop loop;
    fiber::quic::QuicUdpEndpoint endpoint(loop);
    auto options = make_endpoint_options();
    ASSERT_TRUE(endpoint.init(options));
    DeferredEmbeddedConnectionState state{};
    fiber::async::spawn(loop, [&]() -> DetachedTask {
        fiber::quic::QuicConnection::Options connection_options{};
        connection_options.role = fiber::quic::QuicConnectionRole::Client;
        connection_options.local_connection_id = cid_from_hex("1122334455667788");
        fiber::quic::QuicConnection *conn = create_deferred_embedded_connection(&state, endpoint, connection_options);
        EXPECT_NE(conn, nullptr);
        EXPECT_TRUE(fiber::quic::QuicUdpEndpointTestAccess::attach(endpoint, *conn));
        EXPECT_TRUE(endpoint.start());
        bool stopped = false;
        auto shutdown = [&]() -> fiber::async::Task<void> {
            co_await endpoint.shutdown();
            stopped = true;
        };
        auto task = shutdown();
        const bool shutdown_started = std::get<1>(GetParam());
        // std::move only binds the rvalue-qualified operator co_await; task
        // keeps owning the frame for its destructor.
        if (shutdown_started) {
            std::move(task).operator co_await().await_suspend(std::noop_coroutine()).resume();
        }
        fiber::quic::QuicUdpEndpointTestAccess::socket_error(endpoint, std::get<0>(GetParam()));
        if (!shutdown_started) {
            EXPECT_EQ(conn->close_info().error_code,
                      static_cast<std::uint64_t>(fiber::quic::QuicErrorCode::InternalError));
            // NOLINTNEXTLINE(bugprone-use-after-move) manual awaiter drive; single use of task
            std::move(task).operator co_await().await_suspend(std::noop_coroutine()).resume();
        }
        EXPECT_FALSE(endpoint.valid());
        EXPECT_FALSE(endpoint.running());
        EXPECT_TRUE(conn->closed());
        EXPECT_TRUE(conn->detached_from_endpoint());
        EXPECT_EQ(endpoint.active_connection_count(), 0U);
        EXPECT_EQ(endpoint.find_connection(connection_options.local_connection_id), nullptr);
        EXPECT_EQ(state.detach_calls, 1U);
        EXPECT_EQ(state.destroy_calls, 0U);
        // The endpoint's frame pool remains usable while the detached connection lives.
        auto &space = conn->application_space();
        auto *frame = space.alloc_frame();
        EXPECT_NE(frame, nullptr);
        if (frame != nullptr) {
            space.release_frame(*frame);
        }
        co_await fiber::async::sleep(std::chrono::milliseconds(1));
        EXPECT_TRUE(stopped);
        state.destroy();
        EXPECT_EQ(state.destroy_calls, 1U);
        EXPECT_TRUE(endpoint.init(options));
        co_await endpoint.shutdown();
        loop.stop();
    });
    loop.run();
}

INSTANTIATE_TEST_SUITE_P(ReadAndWrite, QuicUdpEndpointSocketErrorTest,
                         testing::Combine(testing::Values(fiber::event::IoEvent::Read, fiber::event::IoEvent::Write),
                                          testing::Bool()));

TEST(QuicUdpEndpointTest, RejectsConnectionConstructedOnAnotherEndpoint) {
    EXPECT_DEATH(
            {
                fiber::event::EventLoop loop;
                fiber::quic::QuicUdpEndpoint first(loop);
                fiber::quic::QuicUdpEndpoint second(loop);
                auto options = make_endpoint_options();
                (void) first.init(options);
                (void) second.init(options);
                EmbeddedConnectionFactoryState state{};
                fiber::async::spawn(loop, [&]() -> DetachedTask {
                    fiber::quic::QuicConnection::Options connection_options{};
                    connection_options.role = fiber::quic::QuicConnectionRole::Client;
                    connection_options.local_connection_id = cid_from_hex("1122334455667788");
                    fiber::quic::QuicConnection *conn = create_embedded_connection(&state, first, connection_options);
                    (void) fiber::quic::QuicUdpEndpointTestAccess::attach(second, *conn);
                    loop.stop();
                    co_return;
                });
                loop.run();
            },
            "&connection\\.endpoint\\(\\) == this");
}

TEST(QuicUdpEndpointTest, StartPumpsWhenSocketAlreadyReadReadyAfterRecvOnce) {
    fiber::event::EventLoop loop;
    fiber::quic::QuicUdpEndpoint endpoint(loop);
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    fiber::net::UdpSocket client(loop);
    ASSERT_TRUE(client.bind(loopback(0), {}));

    fiber::async::spawn(loop, [&]() -> DetachedTask {
        const std::array<std::uint8_t, 32> probe{};
        auto first = co_await client.send_to(probe.data(), probe.size(), endpoint.local_addr());
        EXPECT_TRUE(first.has_value());
        auto second = co_await client.send_to(probe.data(), probe.size(), endpoint.local_addr());
        EXPECT_TRUE(second.has_value());

        // recv_once() consumes one packet without draining to EAGAIN, leaving the socket Ready.
        auto once = co_await endpoint.recv_once();
        EXPECT_FALSE(once.has_value());
        EXPECT_EQ(endpoint.dropped_datagram_count(), 1U);

        // start() must schedule the IO pump when sync_socket_callbacks() marks io_pump_again_
        // for an already-Ready socket, otherwise the endpoint deadlocks without a read callback.
        EXPECT_TRUE(endpoint.start().has_value());

        co_await fiber::async::sleep(std::chrono::milliseconds(5));
        EXPECT_EQ(endpoint.dropped_datagram_count(), 2U);

        // After draining to EAGAIN, the read callback must also deliver subsequent packets.
        auto third = co_await client.send_to(probe.data(), probe.size(), endpoint.local_addr());
        EXPECT_TRUE(third.has_value());
        co_await fiber::async::sleep(std::chrono::milliseconds(5));
        EXPECT_EQ(endpoint.dropped_datagram_count(), 3U);

        client.close();
        co_await endpoint.shutdown();
        loop.stop();
    });
    loop.run();
}

TEST(QuicUdpEndpointTest, BuildSendDatagramRollsBackPriorLevelWhenAckGenerationFails) {
    fiber::event::EventLoop loop;
    fiber::quic::QuicUdpEndpoint endpoint(loop);
    ASSERT_TRUE(endpoint.init(make_endpoint_options()));

    EmbeddedConnectionFactoryState state{};
    fiber::async::spawn(loop, [&]() -> DetachedTask {
        fiber::quic::QuicConnection::Options connection_options{};
        connection_options.role = fiber::quic::QuicConnectionRole::Client;
        connection_options.local_connection_id = cid_from_hex("1122334455667788");
        connection_options.remote_connection_id = cid_from_hex("8877665544332211");
        connection_options.remote_addr = loopback(4433);
        fiber::quic::QuicConnection *conn = create_embedded_connection(&state, endpoint, connection_options);
        EXPECT_NE(conn, nullptr);
        EXPECT_TRUE(fiber::quic::QuicUdpEndpointTestAccess::attach(endpoint, *conn));

        std::array<std::uint8_t, 32> secret{};
        secret.fill(0x42U);
        EXPECT_TRUE(conn->install_encryption_secret(fiber::quic::QuicEncryptionLevel::Handshake, true,
                                                    fiber::quic::QuicCryptoSuite::Aes128GcmSha256, secret.data(),
                                                    secret.size()));
        EXPECT_TRUE(conn->install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, true,
                                                    fiber::quic::QuicCryptoSuite::Aes128GcmSha256, secret.data(),
                                                    secret.size()));

        // Queue a frame in Handshake so level 1 moves it into sending_frames first.
        auto &hs_space = *conn->find_packet_number_space(fiber::quic::QuicEncryptionLevel::Handshake);
        auto *ping = hs_space.alloc_frame();
        EXPECT_NE(ping, nullptr);
        if (ping != nullptr) {
            ping->type = fiber::quic::QuicFrameType::Ping;
            hs_space.pending_frames.push_back(*ping);
        }

        // Trigger a deterministic quic_prepare_ack_frame failure in Application (level 2).
        auto &app_space = conn->application_space();
        app_space.send_ack = true;
        app_space.send_ack_count = fiber::quic::kQuicMaxAckGap;
        app_space.pending_ack = 1;
        app_space.largest_range = 10;
        app_space.ack_range_count = 1;
        app_space.ack_ranges[0].gap = fiber::quic::kMaxVarint + 1;
        app_space.ack_ranges[0].range = 0;

        std::array<std::uint8_t, 1500> wire{};
        fiber::quic::QuicSendDatagram datagram{};
        datagram.data = wire.data();
        datagram.capacity = wire.size();
        fiber::quic::QuicSendBuildState build_state{};
        build_state.congestion = conn->congestion();
        build_state.paths[0].path = conn->active_path();

        auto built =
                fiber::quic::QuicUdpEndpointTestAccess::build_send_datagram(endpoint, *conn, datagram, build_state);
        EXPECT_FALSE(built.has_value());
        EXPECT_EQ(datagram.length, 0U);
        EXPECT_EQ(datagram.packet_count, 0U);
        EXPECT_TRUE(datagram.packets[0].staged_frames.empty());
        EXPECT_FALSE(hs_space.pending_frames.empty());

        conn->close_immediately(fiber::quic::QuicErrorCode::NoError);
        co_await endpoint.shutdown();
        loop.stop();
    });
    loop.run();
}

TEST(QuicUdpEndpointTest, InitFailureOnBindRollsBackStateAndAllowsRetry) {
    fiber::event::EventLoop loop;
    fiber::net::UdpSocket blocker(loop);
    fiber::net::UdpBindOptions blocker_opts{};
    blocker_opts.reuse_addr = false;
    blocker_opts.reuse_port = false;
    ASSERT_TRUE(blocker.bind(loopback(0), blocker_opts));

    fiber::quic::QuicUdpEndpoint endpoint(loop);
    auto colliding_opts = make_endpoint_options();
    colliding_opts.bind_addr = blocker.local_addr();
    colliding_opts.udp.reuse_addr = false;
    colliding_opts.udp.reuse_port = false;
    auto failed = endpoint.init(colliding_opts, make_server_options());
    ASSERT_FALSE(failed.has_value());
    EXPECT_FALSE(endpoint.valid());

    // After failed init_internal(), buffers and server_admission_enabled_ must
    // be rolled back cleanly so a subsequent client-only init succeeds.
    ASSERT_TRUE(endpoint.init(make_endpoint_options()).has_value());
    EXPECT_TRUE(endpoint.valid());

    fiber::async::spawn(loop, [&]() -> DetachedTask {
        blocker.close();
        co_await endpoint.shutdown();
        loop.stop();
    });
    loop.run();
}

TEST(QuicUdpEndpointTest, DuplicatePeerStatelessResetWhileDrainingIsNotReflected) {
    fiber::event::EventLoop loop;
    fiber::quic::QuicUdpEndpoint endpoint(loop);
    auto opts = make_endpoint_options();
    opts.stateless_reset_secret_set = true;
    opts.stateless_reset_secret.fill(0x77U);
    ASSERT_TRUE(endpoint.init(opts));

    fiber::net::UdpSocket peer(loop);
    ASSERT_TRUE(peer.bind(loopback(0), {}));

    EmbeddedConnectionFactoryState state{};
    fiber::async::spawn(loop, [&]() -> DetachedTask {
        fiber::quic::QuicConnection::Options connection_options{};
        connection_options.role = fiber::quic::QuicConnectionRole::Client;
        connection_options.local_connection_id = cid_from_hex("1122334455667788");
        connection_options.remote_connection_id = cid_from_hex("8877665544332211");
        connection_options.remote_addr = peer.local_addr();
        fiber::quic::QuicConnection *conn = create_embedded_connection(&state, endpoint, connection_options);
        EXPECT_NE(conn, nullptr);
        EXPECT_TRUE(fiber::quic::QuicUdpEndpointTestAccess::attach(endpoint, *conn));

        std::array<std::uint8_t, fiber::quic::kStatelessResetTokenLength> token{};
        token.fill(0xabU);
        fiber::quic::QuicNewConnectionIdFrame ncid{};
        ncid.sequence_number = 1;
        ncid.retire_prior_to = 0;
        ncid.cid_len = 8;
        std::memset(ncid.cid, 0x55, 8);
        std::memcpy(ncid.stateless_reset_token, token.data(), token.size());
        EXPECT_TRUE(conn->recv_new_connection_id_frame(ncid).has_value());

        EXPECT_TRUE(endpoint.start().has_value());

        // Send a valid peer Stateless Reset twice; the first transitions the
        // connection to Draining and the duplicate must NOT trigger a reflected
        // Stateless Reset back to the peer.
        std::array<std::uint8_t, 64> reset_pkt{};
        reset_pkt[0] = 0x40U;
        std::memcpy(reset_pkt.data() + reset_pkt.size() - token.size(), token.data(), token.size());

        EXPECT_TRUE((co_await peer.send_to(reset_pkt.data(), reset_pkt.size(), endpoint.local_addr())).has_value());
        co_await fiber::async::sleep(std::chrono::milliseconds(5));
        EXPECT_EQ(conn->state(), fiber::quic::QuicConnectionState::Draining);

        EXPECT_TRUE((co_await peer.send_to(reset_pkt.data(), reset_pkt.size(), endpoint.local_addr())).has_value());
        std::array<std::uint8_t, 128> reply{};
        auto reflected = co_await peer.recv_from(reply.data(), reply.size(), std::chrono::milliseconds(30));
        EXPECT_FALSE(reflected.has_value());
        EXPECT_EQ(reflected.error(), fiber::common::IoErr::TimedOut);

        peer.close();
        conn->close_immediately(fiber::quic::QuicErrorCode::NoError);
        co_await endpoint.shutdown();
        loop.stop();
    });
    loop.run();
}

TEST(QuicUdpEndpointTest, ShutdownCompletesWhenStateCallbackRemovesConnection) {
    fiber::event::EventLoop loop;
    fiber::quic::QuicUdpEndpoint endpoint(loop);
    ASSERT_TRUE(endpoint.init(make_endpoint_options()));

    struct ReentrantRemoveState {
        fiber::quic::QuicUdpEndpoint *endpoint = nullptr;
        std::size_t state_calls = 0;
    };

    ReentrantRemoveState cb_state{.endpoint = &endpoint};
    auto on_state_change = [](void *owner, fiber::quic::QuicConnection &conn) noexcept {
        auto *state = static_cast<ReentrantRemoveState *>(owner);
        ++state->state_calls;
        if (conn.state() == fiber::quic::QuicConnectionState::Closing && conn.attached_to_endpoint()) {
            (void) state->endpoint->remove_connection(conn.local_connection_id());
        }
    };

    std::array<EmbeddedConnectionFactoryState, 2> factory_states{};
    fiber::async::spawn(loop, [&]() -> DetachedTask {
        constexpr std::array<const char *, 2> cids{"1011121314151617", "2021222324252627"};
        for (std::size_t i = 0; i < cids.size(); ++i) {
            fiber::quic::QuicConnection::Options connection_options{};
            connection_options.role = fiber::quic::QuicConnectionRole::Client;
            connection_options.local_connection_id = cid_from_hex(cids[i]);
            connection_options.remote_connection_id = cid_from_hex("8877665544332211");
            connection_options.remote_addr = loopback(4433);
            connection_options.owner = &cb_state;
            connection_options.ops.on_state_change = on_state_change;
            fiber::quic::QuicConnection *conn =
                    create_embedded_connection(&factory_states[i], endpoint, connection_options);
            EXPECT_NE(conn, nullptr);
            EXPECT_TRUE(fiber::quic::QuicUdpEndpointTestAccess::attach(endpoint, *conn));
        }
        EXPECT_EQ(endpoint.active_connection_count(), 2U);

        co_await endpoint.shutdown();
        EXPECT_EQ(endpoint.active_connection_count(), 0U);
        EXPECT_GE(cb_state.state_calls, 2U);
        loop.stop();
    });
    loop.run();
}

TEST(QuicUdpEndpointTest, FailIoHandlesReentrantStateCallbackRemovingConnection) {
    fiber::event::EventLoop loop;
    fiber::quic::QuicUdpEndpoint endpoint(loop);
    ASSERT_TRUE(endpoint.init(make_endpoint_options()));

    struct ReentrantFailState {
        fiber::quic::QuicUdpEndpoint *endpoint = nullptr;
        std::size_t closed_callbacks = 0;
        fiber::quic::QuicErrorCode observed_error = fiber::quic::QuicErrorCode::NoError;
    };

    ReentrantFailState cb_state{.endpoint = &endpoint};
    auto on_state_change = [](void *owner, fiber::quic::QuicConnection &conn) noexcept {
        auto *state = static_cast<ReentrantFailState *>(owner);
        if (conn.state() == fiber::quic::QuicConnectionState::Closed) {
            ++state->closed_callbacks;
            state->observed_error = conn.close_error();
        }
        if (conn.attached_to_endpoint()) {
            (void) state->endpoint->remove_connection(conn.local_connection_id());
        }
    };

    EmbeddedConnectionFactoryState factory_state{};
    fiber::async::spawn(loop, [&]() -> DetachedTask {
        fiber::quic::QuicConnection::Options connection_options{};
        connection_options.role = fiber::quic::QuicConnectionRole::Client;
        connection_options.local_connection_id = cid_from_hex("3031323334353637");
        connection_options.remote_connection_id = cid_from_hex("8877665544332211");
        connection_options.remote_addr = loopback(4433);
        connection_options.owner = &cb_state;
        connection_options.ops.on_state_change = on_state_change;
        fiber::quic::QuicConnection *conn = create_embedded_connection(&factory_state, endpoint, connection_options);
        EXPECT_NE(conn, nullptr);
        EXPECT_TRUE(fiber::quic::QuicUdpEndpointTestAccess::attach(endpoint, *conn));
        EXPECT_TRUE(endpoint.start().has_value());

        fiber::quic::QuicUdpEndpointTestAccess::socket_error(endpoint, fiber::event::IoEvent::Read);

        EXPECT_EQ(endpoint.active_connection_count(), 0U);
        EXPECT_EQ(cb_state.closed_callbacks, 1U);
        EXPECT_EQ(cb_state.observed_error, fiber::quic::QuicErrorCode::InternalError);

        co_await endpoint.shutdown();
        loop.stop();
    });
    loop.run();
}

TEST(QuicUdpEndpointTest, StatelessResetTokenMatchesOneShotHmacSha256) {
    fiber::event::EventLoop loop;
    fiber::quic::QuicUdpEndpoint endpoint(loop);
    auto opts = make_endpoint_options();
    opts.stateless_reset_secret_set = true;
    for (std::size_t i = 0; i < opts.stateless_reset_secret.size(); ++i) {
        opts.stateless_reset_secret[i] = static_cast<std::uint8_t>(0xa0U + i);
    }
    ASSERT_TRUE(endpoint.init(opts));

    const auto cid = cid_from_hex("0102030405060708");
    std::uint8_t actual[fiber::quic::kStatelessResetTokenLength]{};
    ASSERT_TRUE(fiber::quic::QuicUdpEndpointTestAccess::create_stateless_reset_token(endpoint, cid, actual));

    std::uint8_t msg[1 + fiber::quic::kMaxConnectionIdLength]{};
    msg[0] = cid.size();
    std::memcpy(msg + 1, cid.data(), cid.size());
    std::uint8_t expected[32]{};
    unsigned int expected_len = 0;
    ASSERT_NE(HMAC(EVP_sha256(), opts.stateless_reset_secret.data(),
                   static_cast<int>(opts.stateless_reset_secret.size()), msg, 1 + cid.size(), expected, &expected_len),
              nullptr);
    ASSERT_GE(expected_len, fiber::quic::kStatelessResetTokenLength);
    EXPECT_EQ(std::memcmp(actual, expected, fiber::quic::kStatelessResetTokenLength), 0);

    endpoint.close();
}

TEST(QuicUdpEndpointTest, ForgedInitialDoesNotInvokeCreateConnectionCallback) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    struct CountingFactory {
        std::size_t calls = 0;
    } factory_state{};

    auto server_options = make_server_options();
    server_options.retry = false;
    server_options.connection_owner = &factory_state;
    server_options.create_connection = [](void *owner, fiber::quic::QuicUdpEndpoint &ep,
                                          const fiber::quic::QuicConnection::Options &options) noexcept {
        ++static_cast<CountingFactory *>(owner)->calls;
        return create_heap_connection(nullptr, ep, options);
    };

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), server_options));

    const auto dcid = cid_from_hex("0a0b0c0d0e0f1011");
    const auto scid = cid_from_hex("11223344");

    // 1. Forged AEAD tag (corrupt the last byte inside the Initial packet's AEAD tag).
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> bad_tag{};
    build_initial_datagram(bad_tag, dcid, scid, 1);
    fiber::quic::QuicPacketHeader hdr{};
    ASSERT_TRUE(fiber::quic::quic_parse_packet_header(bad_tag.data(), bad_tag.size(),
                                                      static_cast<std::uint8_t>(fiber::quic::kQuicConnectionIdLength),
                                                      hdr)
                        .has_value());
    ASSERT_GT(hdr.packet_len, 0U);
    bad_tag[hdr.packet_len - 1] ^= 0xffU;

    auto bad_res = recv_after_send(group, endpoint, bad_tag.data(), bad_tag.size());
    EXPECT_FALSE(bad_res.has_value());
    EXPECT_EQ(factory_state.calls, 0U);
    EXPECT_EQ(endpoint.active_connection_count(), 0U);
    EXPECT_EQ(endpoint.dropped_datagram_count(), 1U);

    // 2. Valid Initial allocates exactly one connection.
    std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> good{};
    build_initial_datagram(good, dcid, scid, 1);
    auto good_res = recv_after_send(group, endpoint, good.data(), good.size());
    ASSERT_TRUE(good_res.has_value()) << static_cast<int>(good_res.error());
    EXPECT_TRUE(good_res->created);
    EXPECT_EQ(factory_state.calls, 1U);
    EXPECT_EQ(endpoint.active_connection_count(), 1U);

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, RecvSlotStrideBreaksPowerOfTwoAliasingAndSupportsCustomSlotSize) {
    fiber::event::EventLoop loop;
    fiber::quic::QuicUdpEndpoint endpoint(loop);

    // Out-of-range slot sizes are rejected.
    auto bad_small = make_endpoint_options();
    bad_small.recv_buffer_slot_size = fiber::quic::kMinInitialDatagramSize - 1;
    EXPECT_FALSE(endpoint.init(bad_small).has_value());

    auto bad_large = make_endpoint_options();
    bad_large.recv_buffer_slot_size = fiber::quic::kQuicUdpReadBufferSize + 1;
    EXPECT_FALSE(endpoint.init(bad_large).has_value());

    // Default 64 KiB slot gets +64 B stride to break 2^N L1d set aliasing.
    ASSERT_TRUE(endpoint.init(make_endpoint_options()));
    EXPECT_EQ(endpoint.recv_slot_capacity(), fiber::quic::kQuicUdpReadBufferSize);
    EXPECT_EQ(endpoint.recv_slot_stride(), fiber::quic::kQuicUdpReadBufferSize + 64U);
    EXPECT_EQ((endpoint.recv_slot_stride() / 64U) % 2U, 1U);
    endpoint.close();

    // Custom 2048 B slot gets 2112 B stride and keeps UDP_GRO off to avoid truncation.
    auto small_opts = make_endpoint_options();
    small_opts.recv_buffer_slot_size = 2048;
    small_opts.enable_udp_gro = true;
    ASSERT_TRUE(endpoint.init(small_opts));
    EXPECT_EQ(endpoint.recv_slot_capacity(), 2048U);
    EXPECT_EQ(endpoint.recv_slot_stride(), 2112U);
    EXPECT_FALSE(endpoint.udp_gro_enabled());
    endpoint.close();
}

TEST(QuicUdpEndpointTest, GroCoalescedTrainSplitsIntoIndividualQuicDatagrams) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::quic::QuicUdpEndpoint endpoint(group.at(0));
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), make_server_options()));

    const std::array<fiber::quic::QuicConnectionId, 3> dcids{
            cid_from_hex("1011121314151617"),
            cid_from_hex("2021222324252627"),
            cid_from_hex("3031323334353637"),
    };
    const auto scid = cid_from_hex("aabbccdd");

    constexpr std::size_t kPktSize = fiber::quic::kMinInitialDatagramSize;
    std::array<std::uint8_t, kPktSize * 3> train{};
    for (std::size_t i = 0; i < 3; ++i) {
        std::array<std::uint8_t, kPktSize> pkt{};
        build_initial_datagram(pkt, dcids[i], scid, 1);
        std::memcpy(train.data() + (i * kPktSize), pkt.data(), kPktSize);
    }

    std::promise<bool> done_promise;
    auto done_future = done_promise.get_future();
    fiber::async::spawn(group.at(0), [&]() -> DetachedTask {
        fiber::net::UdpSocket client(group.at(0));
        if (!client.bind(loopback(0), {})) {
            done_promise.set_value(false);
            co_return;
        }
        fiber::net::UdpPacketSendSpec spec{};
        spec.buf = train.data();
        spec.len = train.size();
        spec.peer = loopback(endpoint.local_addr().port());
        spec.gso_segment_size = static_cast<std::uint16_t>(kPktSize);
        if (!client.try_send_packet(spec)) {
            for (std::size_t i = 0; i < 3; ++i) {
                if (!(co_await client.send_to(train.data() + (i * kPktSize), kPktSize, spec.peer))) {
                    client.close();
                    done_promise.set_value(false);
                    co_return;
                }
            }
        }
        bool ok = true;
        for (std::size_t i = 0; i < 3; ++i) {
            auto r = co_await endpoint.recv_once();
            ok = ok && r.has_value() && r->created;
        }
        client.close();
        done_promise.set_value(ok);
    });

    ASSERT_EQ(done_future.wait_for(std::chrono::seconds(3)), std::future_status::ready);
    EXPECT_TRUE(done_future.get());
    EXPECT_EQ(endpoint.active_connection_count(), 3U);
    for (const auto &dcid: dcids) {
        EXPECT_NE(endpoint.find_connection(dcid), nullptr);
    }

    close_endpoint_on_loop(group, endpoint);
    group.stop();
    group.join();
}

TEST(QuicUdpEndpointTest, DcidHashTableRehashesAndPreservesLookupAndUnlink) {
    fiber::event::EventLoop loop;
    fiber::quic::QuicUdpEndpoint endpoint(loop);
    auto ep_opts = make_endpoint_options();
    ep_opts.max_connections = 512;
    ASSERT_TRUE(endpoint.init(ep_opts, make_server_options()));

    const std::size_t initial_buckets = fiber::quic::QuicUdpEndpointTestAccess::dcid_bucket_count(endpoint);
    EXPECT_LE(initial_buckets, 256U);
    EXPECT_GT(initial_buckets, 0U);

    fiber::quic::QuicConnection conn(endpoint, fiber::test::quic_options());

    constexpr std::size_t kCidCount = 320;
    auto indexes = std::make_unique<fiber::quic::QuicConnectionIdIndex[]>(kCidCount);
    std::array<fiber::quic::QuicConnectionId, kCidCount> cids{};
    for (std::size_t i = 0; i < kCidCount; ++i) {
        std::array<std::uint8_t, 8> raw{};
        raw[0] = static_cast<std::uint8_t>(i & 0xffU);
        raw[1] = static_cast<std::uint8_t>((i >> 8U) & 0xffU);
        raw[2] = 0x5aU;
        raw[7] = static_cast<std::uint8_t>(i ^ 0xa5U);
        auto cid = fiber::quic::QuicConnectionId::from_bytes(raw.data(), raw.size());
        ASSERT_TRUE(cid.has_value());
        cids[i] = *cid;
        ASSERT_TRUE(
                fiber::quic::QuicUdpEndpointTestAccess::register_connection_id(endpoint, conn, indexes[i], cids[i]));
    }

    EXPECT_GT(fiber::quic::QuicUdpEndpointTestAccess::dcid_bucket_count(endpoint), initial_buckets);
    EXPECT_GE(fiber::quic::QuicUdpEndpointTestAccess::dcid_bucket_count(endpoint), 512U);

    // Duplicate registration is rejected cleanly after rehash.
    fiber::quic::QuicConnectionIdIndex dup{};
    auto dup_res = fiber::quic::QuicUdpEndpointTestAccess::register_connection_id(endpoint, conn, dup, cids[42]);
    EXPECT_FALSE(dup_res.has_value());
    EXPECT_EQ(dup_res.error(), fiber::common::IoErr::Already);

    for (std::size_t i = 0; i < kCidCount; ++i) {
        EXPECT_EQ(endpoint.find_connection(cids[i]), &conn);
    }

    // Unlink odd entries in O(1); even entries must still resolve.
    for (std::size_t i = 1; i < kCidCount; i += 2) {
        fiber::quic::QuicUdpEndpointTestAccess::unregister_connection_id(endpoint, indexes[i]);
    }
    for (std::size_t i = 0; i < kCidCount; ++i) {
        if ((i % 2U) == 0U) {
            EXPECT_EQ(endpoint.find_connection(cids[i]), &conn);
        } else {
            EXPECT_EQ(endpoint.find_connection(cids[i]), nullptr);
        }
    }
    for (std::size_t i = 0; i < kCidCount; i += 2) {
        fiber::quic::QuicUdpEndpointTestAccess::unregister_connection_id(endpoint, indexes[i]);
    }
    endpoint.close();
}

TEST(QuicUdpEndpointTest, ResetTokenHashTableRehashesDetectsAndUnregistersInO1) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        auto &loop = fiber::event::EventLoop::current();
        fiber::quic::QuicUdpEndpoint endpoint(loop);
        auto ep_opts = make_endpoint_options();
        ep_opts.max_connections = 512;
        ASSERT_TRUE(endpoint.init(ep_opts, make_server_options()));

        const std::size_t initial_buckets = fiber::quic::QuicUdpEndpointTestAccess::reset_token_bucket_count(endpoint);
        EXPECT_LE(initial_buckets, 256U);
        EXPECT_GT(initial_buckets, 0U);

        // Attach a live client connection so handle_peer_stateless_reset observes attached_to_endpoint().
        auto client_id = endpoint.allocate_client_identity();
        ASSERT_TRUE(client_id.has_value());
        fiber::quic::QuicConnection::Options opts = fiber::test::quic_options();
        opts.role = fiber::quic::QuicConnectionRole::Client;
        opts.local_connection_id = client_id->local_connection_id;
        opts.remote_connection_id = client_id->original_destination_connection_id;
        opts.original_destination_connection_id = client_id->original_destination_connection_id;
        opts.initial_destination_connection_id = client_id->original_destination_connection_id;
        fiber::quic::QuicConnection *conn = create_heap_connection(nullptr, endpoint, opts);
        ASSERT_NE(conn, nullptr);
        ASSERT_TRUE(fiber::quic::QuicUdpEndpointTestAccess::attach(endpoint, *conn));
        ASSERT_TRUE(conn->mark_established().has_value());

        constexpr std::size_t kTokenCount = 300;
        auto slots = std::make_unique<fiber::quic::QuicRemoteConnectionIdSlot[]>(kTokenCount);
        for (std::size_t i = 0; i < kTokenCount; ++i) {
            slots[i].in_use = true;
            slots[i].has_stateless_reset_token = true;
            slots[i].sequence_number = i + 1;
            for (std::size_t b = 0; b < fiber::quic::kStatelessResetTokenLength; ++b) {
                slots[i].stateless_reset_token[b] =
                        static_cast<std::uint8_t>(((i * 17U) ^ ((i >> 8U) * 131U) ^ (b * 31U)) & 0xffU);
            }
            slots[i].stateless_reset_token[0] = static_cast<std::uint8_t>(i & 0xffU);
            slots[i].stateless_reset_token[1] = static_cast<std::uint8_t>((i >> 8U) & 0xffU);
            fiber::quic::QuicUdpEndpointTestAccess::register_stateless_reset_token(endpoint, *conn, slots[i]);
        }

        EXPECT_GT(fiber::quic::QuicUdpEndpointTestAccess::reset_token_bucket_count(endpoint), initial_buckets);
        EXPECT_GE(fiber::quic::QuicUdpEndpointTestAccess::reset_token_bucket_count(endpoint), 512U);

        // Unregister slot 10 and verify it no longer matches.
        std::array<std::uint8_t, 48> reset_pkt{};
        reset_pkt[0] = fiber::quic::kPacketFlagFixed;
        std::memcpy(reset_pkt.data() + reset_pkt.size() - fiber::quic::kStatelessResetTokenLength,
                    slots[10].stateless_reset_token, fiber::quic::kStatelessResetTokenLength);
        fiber::quic::QuicUdpEndpointTestAccess::unregister_stateless_reset_token(endpoint, slots[10]);
        EXPECT_FALSE(fiber::quic::QuicUdpEndpointTestAccess::handle_peer_stateless_reset(endpoint, reset_pkt.data(),
                                                                                         reset_pkt.size()));
        EXPECT_EQ(conn->state(), fiber::quic::QuicConnectionState::Established);

        // Matching a remaining token after rehash drains the connection.
        std::memcpy(reset_pkt.data() + reset_pkt.size() - fiber::quic::kStatelessResetTokenLength,
                    slots[250].stateless_reset_token, fiber::quic::kStatelessResetTokenLength);
        EXPECT_TRUE(fiber::quic::QuicUdpEndpointTestAccess::handle_peer_stateless_reset(endpoint, reset_pkt.data(),
                                                                                        reset_pkt.size()));
        EXPECT_EQ(conn->state(), fiber::quic::QuicConnectionState::Draining);

        for (std::size_t i = 0; i < kTokenCount; ++i) {
            fiber::quic::QuicUdpEndpointTestAccess::unregister_stateless_reset_token(endpoint, slots[i]);
        }
        EXPECT_TRUE(endpoint.remove_connection(client_id->local_connection_id).has_value());
        endpoint.close();
    });
}

TEST(QuicUdpEndpointTest, CompactHeaderCacheKeyAndServerOnlyStatelessRateState) {
    static_assert(sizeof(fiber::quic::QuicPacketHeader) == 144);
    static_assert(sizeof(fiber::quic::QuicClientCacheKey) == 80);
    EXPECT_LE(sizeof(fiber::quic::QuicUdpEndpoint), std::size_t{40960});

    fiber::event::EventLoop loop;
    fiber::quic::QuicUdpEndpoint endpoint(loop);

    // Client-only endpoint does not allocate server stateless rate limiter state.
    ASSERT_TRUE(endpoint.init(make_endpoint_options()));
    EXPECT_FALSE(fiber::quic::QuicUdpEndpointTestAccess::has_stateless_rate(endpoint));
    endpoint.close();
    EXPECT_FALSE(fiber::quic::QuicUdpEndpointTestAccess::has_stateless_rate(endpoint));

    // Server endpoint allocates stateless_rate_ and enforces limits even at epoch 0.
    auto server_opts = make_server_options();
    server_opts.stateless_response_limits.stateless_reset = {.endpoint_per_second = 4, .peer_per_second = 2};
    ASSERT_TRUE(endpoint.init(make_endpoint_options(), server_opts));
    EXPECT_TRUE(fiber::quic::QuicUdpEndpointTestAccess::has_stateless_rate(endpoint));

    const fiber::net::SocketAddress peer_a(fiber::net::IpAddress::loopback_v4(), 50001);
    const fiber::net::SocketAddress peer_b(fiber::net::IpAddress::v4({127, 0, 0, 2}), 50002);
    const auto epoch_zero = std::chrono::steady_clock::time_point{};

    EXPECT_TRUE(fiber::quic::QuicUdpEndpointTestAccess::allow_stateless_reset(endpoint, peer_a, epoch_zero));
    EXPECT_TRUE(fiber::quic::QuicUdpEndpointTestAccess::allow_stateless_reset(endpoint, peer_a, epoch_zero));
    EXPECT_FALSE(fiber::quic::QuicUdpEndpointTestAccess::allow_stateless_reset(endpoint, peer_a, epoch_zero));

    // A second peer can still consume remaining endpoint quota in epoch 0.
    EXPECT_TRUE(fiber::quic::QuicUdpEndpointTestAccess::allow_stateless_reset(endpoint, peer_b, epoch_zero));
    EXPECT_TRUE(fiber::quic::QuicUdpEndpointTestAccess::allow_stateless_reset(endpoint, peer_b, epoch_zero));
    EXPECT_FALSE(fiber::quic::QuicUdpEndpointTestAccess::allow_stateless_reset(endpoint, peer_b, epoch_zero));

    // Advancing to the next second resets both global and per-peer buckets.
    const auto epoch_one = epoch_zero + std::chrono::seconds(1);
    EXPECT_TRUE(fiber::quic::QuicUdpEndpointTestAccess::allow_stateless_reset(endpoint, peer_a, epoch_one));

    endpoint.close();
    EXPECT_FALSE(fiber::quic::QuicUdpEndpointTestAccess::has_stateless_rate(endpoint));
}

// RFC 9000 §17.2.5.2: an oversized Retry packet (> ~1512 bytes without tag)
// whose integrity tag cannot be validated must be silently discarded rather
// than killing the client's handshaking connection via fail_client_connect.
TEST(QuicUdpEndpointTest, OversizedRetryPacketIsDiscardedWithoutFailingClientConnect) {
    fiber::test::run_in_quic_loop([&](fiber::mem::IoBufNodePool &) {
        fiber::event::EventLoop &loop = fiber::event::EventLoop::current();
        fiber::quic::QuicUdpEndpoint endpoint(loop);
        ASSERT_TRUE(endpoint.init(make_endpoint_options()).has_value());

        auto client_id = endpoint.allocate_client_identity();
        ASSERT_TRUE(client_id.has_value());

        const fiber::net::SocketAddress server_addr(fiber::net::IpAddress::loopback_v4(), 4433);
        const fiber::net::SocketAddress local_addr = endpoint.local_addr();

        fiber::quic::QuicConnection::Options opts = fiber::test::quic_options();
        opts.role = fiber::quic::QuicConnectionRole::Client;
        opts.local_addr = local_addr;
        opts.remote_addr = server_addr;
        opts.original_destination_connection_id = client_id->original_destination_connection_id;
        opts.local_connection_id = client_id->local_connection_id;
        opts.remote_connection_id = client_id->original_destination_connection_id;

        auto conn = std::make_unique<fiber::quic::QuicConnection>(endpoint, opts);
        ASSERT_TRUE(fiber::quic::QuicUdpEndpointTestAccess::attach(endpoint, *conn).has_value());
        ASSERT_TRUE(conn->start_handshake().has_value());
        ASSERT_EQ(conn->state(), fiber::quic::QuicConnectionState::Handshaking);

        // Build an oversized Retry packet: 1-byte flags + 4-byte v1 + DCID (8B)
        // + SCID (8B) + 1600-byte token + 16-byte tag = 1639 bytes (> 1528 B).
        const auto retry_scid =
                fiber::quic::QuicConnectionId::from_bytes(reinterpret_cast<const std::uint8_t *>("retrycid"), 8);
        ASSERT_TRUE(retry_scid.has_value());

        std::array<std::uint8_t, 1664> wire{};
        fiber::quic::QuicWriteCursor cursor(wire.data(), wire.size());
        ASSERT_TRUE(cursor.write_u8(fiber::quic::kPacketFlagLong | fiber::quic::kPacketFlagFixed |
                                    fiber::quic::kQuicV1Spec.retry_type_bits)
                            .has_value());
        ASSERT_TRUE(cursor.write_be32(fiber::quic::kQuicVersion1).has_value());
        ASSERT_TRUE(cursor.write_u8(client_id->local_connection_id.size()).has_value());
        ASSERT_TRUE(cursor.write_bytes(client_id->local_connection_id.data(), client_id->local_connection_id.size())
                            .has_value());
        ASSERT_TRUE(cursor.write_u8(retry_scid->size()).has_value());
        ASSERT_TRUE(cursor.write_bytes(retry_scid->data(), retry_scid->size()).has_value());
        ASSERT_TRUE(cursor.fill(0xab, 1600).has_value());
        ASSERT_TRUE(cursor.fill(0xcd, fiber::quic::kAeadTagLength).has_value());

        const std::size_t dropped_before = endpoint.dropped_datagram_count();
        fiber::net::UdpPacketRecvResult recv{};
        recv.size = cursor.offset();
        recv.peer = server_addr;
        recv.local = local_addr;

        auto processed =
                fiber::quic::QuicUdpEndpointTestAccess::process_datagram(endpoint, wire.data(), recv, loop.now());
        ASSERT_FALSE(processed.has_value());
        EXPECT_EQ(processed.error(), fiber::common::IoErr::WouldBlock);
        EXPECT_EQ(endpoint.dropped_datagram_count(), dropped_before + 1);

        // Connection must remain alive in Handshaking with no connect failure.
        EXPECT_EQ(conn->state(), fiber::quic::QuicConnectionState::Handshaking);
        EXPECT_EQ(conn->connect_failure(), fiber::common::IoErr::None);
        EXPECT_FALSE(conn->retry_processed());
        EXPECT_TRUE(conn->attached_to_endpoint());

        EXPECT_TRUE(endpoint.remove_connection(client_id->local_connection_id).has_value());
        endpoint.close();
    });
}
