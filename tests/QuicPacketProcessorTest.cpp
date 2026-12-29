#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <new>
#include <string_view>
#include <vector>

#include <fiber/net/IpAddress.h>
#include <fiber/quic/QuicPacketProcessor.h>
#if FIBER_ENABLE_QLOG
#include <fiber/quic/QuicQlog.h>
#endif
#include "quic/QuicCrypto.h"
#include "quic/QuicPacketCodec.h"
#include "quic/QuicTransportCodec.h"
#include "quic/QuicTransportParamsCodec.h"

#include "LoopTestSupport.h"
#include "QuicTestLoop.h"

namespace {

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

std::vector<std::uint8_t> hex(std::string_view value) {
    std::vector<std::uint8_t> out;
    out.reserve(value.size() / 2);

    int high = -1;
    for (char c: value) {
        const int v = hex_value(c);
        if (v < 0) {
            continue;
        }
        if (high < 0) {
            high = v;
        } else {
            out.push_back(static_cast<std::uint8_t>((high << 4U) | v));
            high = -1;
        }
    }
    EXPECT_LT(high, 0);
    return out;
}

fiber::quic::QuicConnectionId cid_from_hex(std::string_view value) {
    auto bytes = hex(value);
    auto cid = fiber::quic::QuicConnectionId::from_bytes(bytes.data(), bytes.size());
    EXPECT_TRUE(cid.has_value());
    return cid.value_or(fiber::quic::QuicConnectionId{});
}

fiber::net::SocketAddress loopback(std::uint16_t port) { return {fiber::net::IpAddress::loopback_v4(), port}; }

void destroy_test_stream(void * /*unused*/, fiber::quic::QuicStream &stream) noexcept { delete &stream; }

fiber::quic::QuicPeerStreamResult create_stream(void * /*owner*/, std::uint64_t /*stream_id*/,
                                                fiber::quic::QuicConnection & /*conn*/) noexcept {
    return fiber::quic::QuicPeerStreamResult::accept(new (std::nothrow)
                                                             fiber::quic::QuicStream(nullptr, destroy_test_stream));
}

void build_initial_datagram(std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> &datagram,
                            fiber::quic::QuicPacketHeader &packet, const std::uint8_t *plaintext,
                            std::size_t plaintext_len) {
    const auto dcid = cid_from_hex("8394c8f03e515708");
    fiber::quic::QuicHandshakeCrypto crypto{};
    ASSERT_TRUE(fiber::quic::quic_init_initial_crypto(crypto, fiber::quic::QuicConnectionRole::Server, dcid,
                                                      fiber::quic::kQuicV1Spec));

    packet.long_header = true;
    packet.type = fiber::quic::QuicPacketType::Initial;
    packet.level = fiber::quic::QuicEncryptionLevel::Initial;
    packet.flags =
            fiber::quic::kPacketFlagLong | fiber::quic::kPacketFlagFixed | fiber::quic::kLongPacketTypeInitial | 0x03;
    packet.version = fiber::quic::kQuicVersion1;
    packet.dcid = dcid;
    packet.scid = cid_from_hex("11223344");
    packet.length = 4 + plaintext_len + fiber::quic::kAeadTagLength;
    packet.pn_len = 4;
    packet.packet_number = 2;
    packet.truncated_pn = 2;

    fiber::quic::QuicWriteCursor out(datagram.data(), datagram.size());
    std::uint8_t *pn = nullptr;
    auto header_len = fiber::quic::quic_create_packet_header(out, packet, &pn);
    ASSERT_TRUE(header_len.has_value());
    ASSERT_NE(pn, nullptr);

    packet.packet_data = datagram.data();
    packet.packet_len = *header_len + plaintext_len + fiber::quic::kAeadTagLength;
    packet.protected_pn = pn;
    packet.ciphertext = pn + packet.pn_len;
    packet.ciphertext_len = plaintext_len + fiber::quic::kAeadTagLength;

    auto sealed = fiber::quic::quic_encrypt_packet_payload(
            packet, crypto.initial_read_keys(), plaintext, plaintext_len, pn + packet.pn_len,
            datagram.size() - static_cast<std::size_t>(pn + packet.pn_len - datagram.data()));
    ASSERT_TRUE(sealed.has_value());
    packet.packet_len = static_cast<std::size_t>(pn + packet.pn_len - datagram.data()) + *sealed;
    ASSERT_TRUE(fiber::quic::quic_apply_header_protection(packet, crypto.initial_read_keys(), datagram.data(),
                                                          packet.packet_len));
}

fiber::quic::QuicReceivedDatagram received_datagram(std::uint8_t *data, std::size_t len) {
    fiber::quic::QuicReceivedDatagram datagram{};
    datagram.data = data;
    datagram.len = len;
    datagram.peer = loopback(4433);
    datagram.local = loopback(8443);
    datagram.ecn = fiber::net::UdpEcn::Ect0;
    datagram.received_at = std::chrono::steady_clock::now();
    return datagram;
}

fiber::quic::QuicConnection::Options application_client_options(const fiber::quic::QuicConnectionId &server_cid,
                                                                const fiber::quic::QuicConnectionId &client_cid) {
    fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
    options.role = fiber::quic::QuicConnectionRole::Client;
    options.local_connection_id = client_cid;
    options.remote_connection_id = server_cid;
    return options;
}

fiber::quic::QuicConnection::Options application_server_options(const fiber::quic::QuicConnectionId &server_cid,
                                                                const fiber::quic::QuicConnectionId &client_cid) {
    fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
    options.role = fiber::quic::QuicConnectionRole::Server;
    options.local_addr = loopback(8443);
    options.remote_addr = loopback(4433);
    options.local_connection_id = server_cid;
    options.remote_connection_id = client_cid;
    return options;
}

struct ApplicationPacketTestContext {
    explicit ApplicationPacketTestContext(
            fiber::quic::QuicUdpEndpoint &server_endpoint = fiber::test::quic_endpoint()) :
        server_cid(cid_from_hex("0102030405060708")), client_cid(cid_from_hex("1112131415161718")),
        client(fiber::test::quic_endpoint(), application_client_options(server_cid, client_cid)),
        server(server_endpoint, application_server_options(server_cid, client_cid)) {
        for (std::size_t i = 0; i < secret.size(); ++i) {
            secret[i] = static_cast<std::uint8_t>(i + 1);
        }
    }

    [[nodiscard]] bool init_keys() noexcept {
        constexpr auto suite = fiber::quic::QuicCryptoSuite::Aes128GcmSha256;
        return client.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, false, suite,
                                                secret.data(), secret.size())
                       .has_value() &&
               client.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, true, suite,
                                                secret.data(), secret.size())
                       .has_value() &&
               server.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, false, suite,
                                                secret.data(), secret.size())
                       .has_value() &&
               server.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, true, suite,
                                                secret.data(), secret.size())
                       .has_value();
    }

    [[nodiscard]] fiber::common::IoResult<fiber::quic::QuicPacketEncodeResult>
    encode(const std::uint8_t *payload, std::size_t payload_len, std::size_t frame_count) noexcept {
        fiber::quic::QuicPacketEncodeSpec spec{};
        spec.level = fiber::quic::QuicEncryptionLevel::Application;
        spec.dcid = server_cid;
        spec.payload = payload;
        spec.payload_len = payload_len;
        spec.payload_frame_count = frame_count;
        spec.payload_ack_eliciting = true;
        return fiber::quic::quic_encode_packet(client, spec,
                                               {.data = encode_plaintext.data(), .capacity = encode_plaintext.size()},
                                               datagram.data(), datagram.size());
    }

    fiber::quic::QuicConnectionId server_cid{};
    fiber::quic::QuicConnectionId client_cid{};
    std::array<std::uint8_t, 32> secret{};
    fiber::quic::QuicConnection client;
    fiber::quic::QuicConnection server;
    std::array<std::uint8_t, 256> datagram{};
    std::array<std::uint8_t, 256> encode_plaintext{};
};

} // namespace

TEST(QuicPacketProcessorTest, ProcessesClientInitialCryptoFrame) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        const std::array<std::uint8_t, 3> crypto_data{'t', 'l', 's'};
        fiber::quic::QuicOutputFrame frame{};
        frame.type = fiber::quic::QuicFrameType::Crypto;
        frame.u.crypto.offset = 0;
        auto owned = fiber::quic::quic_output_frame_set_owned_data(frame, crypto_data.data(), crypto_data.size());
        ASSERT_TRUE(owned.has_value());

        std::array<std::uint8_t, 64> payload{};
        fiber::quic::QuicWriteCursor payload_out(payload.data(), payload.size());
        auto payload_len = fiber::quic::quic_create_output_frame(&payload_out, frame);
        ASSERT_TRUE(payload_len.has_value());

        std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
        fiber::quic::QuicPacketHeader packet{};
        build_initial_datagram(datagram, packet, payload.data(), payload_out.offset());

        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        options.remote_addr = loopback(4433);
        options.local_addr = loopback(8443);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto received = received_datagram(datagram.data(), datagram.size());

        auto result = fiber::quic::quic_process_initial_datagram(conn, received);

        ASSERT_TRUE(result.has_value());
        EXPECT_EQ(result->packet_type, fiber::quic::QuicPacketType::Initial);
        EXPECT_EQ(result->level, fiber::quic::QuicEncryptionLevel::Initial);
        EXPECT_EQ(result->packet_number, 2U);
        EXPECT_EQ(result->frame_count, 1U);
        EXPECT_TRUE(result->ack_eliciting);
        EXPECT_TRUE(result->send_ack);
        EXPECT_EQ(conn.state(), fiber::quic::QuicConnectionState::Handshaking);
        EXPECT_TRUE(conn.initial_keys_ready());
        const auto *initial_space = conn.find_packet_number_space(fiber::quic::QuicEncryptionLevel::Initial);
        ASSERT_NE(initial_space, nullptr);
        EXPECT_EQ(initial_space->largest_received_packet_number, 2U);
    });
}

TEST(QuicPacketProcessorTest, RejectsInitialStreamFrame) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        const std::array<std::uint8_t, 3> stream_data{'b', 'a', 'd'};
        std::array<std::uint8_t, 64> payload{};
        fiber::quic::QuicWriteCursor payload_out(payload.data(), payload.size());
        ASSERT_TRUE(payload_out.write_u8(0x0a).has_value());
        ASSERT_TRUE(fiber::quic::quic_write_varint(payload_out, 0).has_value());
        ASSERT_TRUE(fiber::quic::quic_write_varint(payload_out, stream_data.size()).has_value());
        ASSERT_TRUE(payload_out.write_bytes(stream_data.data(), stream_data.size()).has_value());

        std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
        fiber::quic::QuicPacketHeader packet{};
        build_initial_datagram(datagram, packet, payload.data(), payload_out.offset());

        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto received = received_datagram(datagram.data(), datagram.size());

        auto result = fiber::quic::quic_process_initial_datagram(conn, received);

        EXPECT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), fiber::common::IoErr::Invalid);
    });
}

TEST(QuicPacketProcessorTest, RejectsTamperedInitialWithoutPacketNumberUpdate) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        const std::array<std::uint8_t, 1> payload{0x01};
        std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
        fiber::quic::QuicPacketHeader packet{};
        build_initial_datagram(datagram, packet, payload.data(), payload.size());
        datagram[packet.packet_len - 1] ^= 0x40;

        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto received = received_datagram(datagram.data(), datagram.size());

        auto result = fiber::quic::quic_process_initial_datagram(conn, received);

        EXPECT_FALSE(result.has_value());
        const auto *initial_space = conn.find_packet_number_space(fiber::quic::QuicEncryptionLevel::Initial);
        ASSERT_NE(initial_space, nullptr);
        EXPECT_EQ(initial_space->largest_received_packet_number, fiber::quic::kUnsetPacketNumber);
    });
}

TEST(QuicPacketProcessorTest, MalformedInitialTailIsRejectedBeforeStateCommit) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        const auto dcid = cid_from_hex("8394c8f03e515708");
        const auto client_cid = cid_from_hex("1122334455667788");

        fiber::quic::QuicConnection::Options client_options = fiber::test::quic_options();
        client_options.role = fiber::quic::QuicConnectionRole::Client;
        fiber::quic::QuicConnection client(fiber::test::quic_endpoint(), client_options);
        ASSERT_TRUE(client.init_initial_crypto(dcid));

        fiber::quic::QuicConnection::Options server_options = fiber::test::quic_options();
        server_options.role = fiber::quic::QuicConnectionRole::Server;
        server_options.local_addr = loopback(8443);
        server_options.remote_addr = loopback(4433);
        fiber::quic::QuicConnection server(fiber::test::quic_endpoint(), server_options);
        ASSERT_TRUE(server.init_initial_crypto(dcid));

        // A valid PING followed by an unknown frame type. Initial packets are not
        // strongly authenticated, so the entire payload must be validated before
        // the PING or packet number can affect connection state.
        const std::array<std::uint8_t, 2> payload{0x01, 0x1f};
        std::array<std::uint8_t, 1400> datagram{};
        std::array<std::uint8_t, 1400> encode_plaintext{};
        fiber::quic::QuicPacketEncodeSpec spec{};
        spec.level = fiber::quic::QuicEncryptionLevel::Initial;
        spec.dcid = dcid;
        spec.scid = client_cid;
        spec.payload = payload.data();
        spec.payload_len = payload.size();
        spec.payload_frame_count = 2;
        spec.payload_ack_eliciting = true;
        spec.min_packet_len = fiber::quic::kMinInitialDatagramSize;
        auto encoded = fiber::quic::quic_encode_packet(
                client, spec, {.data = encode_plaintext.data(), .capacity = encode_plaintext.size()}, datagram.data(),
                datagram.size());
        ASSERT_TRUE(encoded.has_value()) << static_cast<int>(encoded.error());
        auto received = received_datagram(datagram.data(), encoded->packet_len);
        auto result = fiber::quic::quic_process_datagram(server, received, 0);

        EXPECT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), fiber::common::IoErr::Invalid);
        EXPECT_EQ(server.state(), fiber::quic::QuicConnectionState::Init);
        EXPECT_FALSE(server.tls().initialized());
        const auto *server_initial = server.find_packet_number_space(fiber::quic::QuicEncryptionLevel::Initial);
        ASSERT_NE(server_initial, nullptr);
        EXPECT_EQ(server_initial->largest_received_packet_number, fiber::quic::kUnsetPacketNumber);
        EXPECT_EQ(server_initial->pending_ack, fiber::quic::kUnsetPacketNumber);
    });
}

TEST(QuicPacketProcessorTest, RejectsNonInitialPacket) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        std::array<std::uint8_t, 64> datagram{};
        fiber::quic::QuicPacketHeader packet{};
        packet.long_header = true;
        packet.type = fiber::quic::QuicPacketType::Handshake;
        packet.level = fiber::quic::QuicEncryptionLevel::Handshake;
        packet.flags = fiber::quic::kPacketFlagLong | fiber::quic::kPacketFlagFixed |
                       fiber::quic::kLongPacketTypeHandshake | 0x03;
        packet.version = fiber::quic::kQuicVersion1;
        packet.dcid = cid_from_hex("8394c8f03e515708");
        packet.scid = cid_from_hex("11223344");
        packet.length = 4;
        packet.pn_len = 4;
        packet.truncated_pn = 1;

        fiber::quic::QuicWriteCursor out(datagram.data(), datagram.size());
        std::uint8_t *pn = nullptr;
        auto header_len = fiber::quic::quic_create_packet_header(out, packet, &pn);
        ASSERT_TRUE(header_len.has_value());
        ASSERT_TRUE(out.fill(0, 4));

        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto received = received_datagram(datagram.data(), out.offset());

        auto result = fiber::quic::quic_process_initial_datagram(conn, received);

        EXPECT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), fiber::common::IoErr::Invalid);
    });
}

TEST(QuicPacketProcessorTest, CreatesProbePathForDifferentRemoteAddress) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        const std::array<std::uint8_t, 1> payload{0x01};
        std::array<std::uint8_t, fiber::quic::kMinInitialDatagramSize> datagram{};
        fiber::quic::QuicPacketHeader packet{};
        build_initial_datagram(datagram, packet, payload.data(), payload.size());

        fiber::quic::QuicConnection::Options options = fiber::test::quic_options();
        options.role = fiber::quic::QuicConnectionRole::Server;
        options.remote_addr = loopback(4433);
        options.local_addr = loopback(8443);
        fiber::quic::QuicConnection conn(fiber::test::quic_endpoint(), options);
        auto received = received_datagram(datagram.data(), datagram.size());
        received.peer = loopback(4434);

        auto result = fiber::quic::quic_process_initial_datagram(conn, received);

        ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
        EXPECT_TRUE(result->created_path);
        ASSERT_NE(result->path, nullptr);
        EXPECT_EQ(result->path, conn.active_path());
        EXPECT_EQ(conn.remote_addr().port(), 4434);
        EXPECT_EQ(conn.path_count(), 1U);
    });
}

TEST(QuicPacketProcessorTest, ProcessesApplicationPingPacket) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        constexpr fiber::quic::QuicCryptoSuite suite = fiber::quic::QuicCryptoSuite::Aes128GcmSha256;
        std::array<std::uint8_t, fiber::quic::kQuicMaxSecretLength> secret{};
        for (std::size_t i = 0; i < 32; ++i) {
            secret[i] = static_cast<std::uint8_t>(i + 1);
        }

        const auto server_cid = cid_from_hex("0102030405060708");
        const auto client_cid = cid_from_hex("1112131415161718");

        fiber::quic::QuicConnection::Options client_options = fiber::test::quic_options();
        client_options.role = fiber::quic::QuicConnectionRole::Client;
        fiber::quic::QuicConnection client(fiber::test::quic_endpoint(), client_options);
        ASSERT_TRUE(client.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, true, suite,
                                                     secret.data(), 32));

        fiber::quic::QuicConnection::Options server_options = fiber::test::quic_options();
        server_options.role = fiber::quic::QuicConnectionRole::Server;
        server_options.local_addr = loopback(8443);
        server_options.remote_addr = loopback(4433);
        server_options.local_connection_id = server_cid;
        server_options.remote_connection_id = client_cid;
        fiber::quic::QuicConnection server(fiber::test::quic_endpoint(), server_options);
        ASSERT_TRUE(server.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, false, suite,
                                                     secret.data(), 32));
        // The server only processes 1-RTT once its handshake is complete.
        server.confirm_handshake();

        fiber::quic::QuicOutputFrame frame{};
        frame.type = fiber::quic::QuicFrameType::Ping;

        std::array<std::uint8_t, 256> datagram{};
        std::array<std::uint8_t, 256> encode_plaintext{};
        fiber::quic::QuicPacketEncodeSpec spec{};
        spec.level = fiber::quic::QuicEncryptionLevel::Application;
        spec.dcid = server_cid;
        spec.frames = &frame;
        spec.frame_count = 1;
        auto encoded = fiber::quic::quic_encode_packet(
                client, spec, {.data = encode_plaintext.data(), .capacity = encode_plaintext.size()}, datagram.data(),
                datagram.size());
        ASSERT_TRUE(encoded.has_value()) << static_cast<int>(encoded.error());
        auto received = received_datagram(datagram.data(), encoded->packet_len);
        auto first_packet = fiber::quic::quic_parse_packet_header(received.data, received.len,
                                                                  static_cast<std::uint8_t>(server_cid.size()));
        ASSERT_TRUE(first_packet.has_value());
        auto result = fiber::quic::quic_process_datagram(server, received, *first_packet,
                                                         static_cast<std::uint8_t>(server_cid.size()));

        ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
        EXPECT_EQ(result->packet_type, fiber::quic::QuicPacketType::Short);
        EXPECT_EQ(result->level, fiber::quic::QuicEncryptionLevel::Application);
        EXPECT_EQ(result->packet_count, 1U);
        EXPECT_EQ(result->packet_number, 0U);
        EXPECT_TRUE(result->ack_eliciting);
        EXPECT_TRUE(result->send_ack);
        EXPECT_EQ(server.application_space().pending_ack, 0U);
    });
}

// RFC 9001 §5.7: a server must not process incoming 1-RTT packets before the
// TLS handshake is complete, so it cannot acknowledge them either. An early
// ACK would confirm the client's handshake (§4.1.2: an acknowledgement for a
// 1-RTT packet), letting the client discard its Handshake keys (§4.9.2)
// while this server still misses the client's Finished — if that datagram
// was lost, neither side can complete the handshake and both idle out.
// The gated packet is authenticated and counts toward anti-amplification,
// but its packet number never enters the ACK ranges, so it can never be
// acknowledged; the peer retransmits under a new number once the handshake
// completes.
TEST(QuicPacketProcessorTest, ServerDropsOneRttBeforeHandshakeCompletes) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        ApplicationPacketTestContext context;
        ASSERT_TRUE(context.init_keys());

        const std::array<std::uint8_t, 1> payload{0x01}; // PING
        for (int gated = 0; gated < 2; ++gated) {
            auto encoded = context.encode(payload.data(), payload.size(), 1);
            ASSERT_TRUE(encoded.has_value()) << static_cast<int>(encoded.error());
            auto received = received_datagram(context.datagram.data(), encoded->packet_len);
            auto result = fiber::quic::quic_process_datagram(context.server, received,
                                                             static_cast<std::uint8_t>(context.server_cid.size()));
            ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
            EXPECT_EQ(result->packet_count, 1U);
            EXPECT_EQ(result->frame_count, 0U);
            EXPECT_FALSE(result->ack_eliciting);
            EXPECT_FALSE(result->send_ack);
            EXPECT_FALSE(result->send_output);
        }

        // No ACK state was created for the gated packets: the peer must
        // retransmit them under new packet numbers. (No Initial packet was
        // ever delivered either, so the connection never left Init.)
        const auto &space = context.server.application_space();
        EXPECT_EQ(space.pending_ack, fiber::quic::kUnsetPacketNumber);
        EXPECT_EQ(space.ack_range_count, 0U);
        EXPECT_EQ(context.server.state(), fiber::quic::QuicConnectionState::Init);

        // Once the handshake completes the traffic flows again: a
        // retransmission under a new packet number is processed and ACKed,
        // and the ACK range holds only that packet number.
        context.server.confirm_handshake();
        auto encoded = context.encode(payload.data(), payload.size(), 1);
        ASSERT_TRUE(encoded.has_value()) << static_cast<int>(encoded.error());
        auto received = received_datagram(context.datagram.data(), encoded->packet_len);
        auto result = fiber::quic::quic_process_datagram(context.server, received,
                                                         static_cast<std::uint8_t>(context.server_cid.size()));
        ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
        EXPECT_TRUE(result->ack_eliciting);
        EXPECT_TRUE(result->send_ack);
        EXPECT_EQ(space.largest_range, encoded->packet_number);
        EXPECT_EQ(space.first_range, 0U);
    });
}

#if FIBER_ENABLE_QLOG
TEST(QuicPacketProcessorTest, ServerDropsOneRttBeforeHandshakeCompletesEmitsQlogDrop) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        struct CaptureSink {
            std::vector<std::string> records{};

            static bool write_record(void *ctx, const char *data, std::size_t len) noexcept {
                static_cast<CaptureSink *>(ctx)->records.emplace_back(data, len);
                return true;
            }
            static void flush(void * /*unused*/) noexcept {}
            static void destroy(void * /*unused*/) noexcept {}

            static fiber::quic::QuicQlogSink open(void *ctx, fiber::quic::QuicConnectionRole /*unused*/,
                                                  const fiber::quic::QuicConnectionId & /*unused*/,
                                                  const fiber::net::SocketAddress & /*unused*/,
                                                  std::uint32_t /*unused*/) noexcept {
                static const fiber::quic::QuicQlogSinkOps kOps{
                        .write_record = &CaptureSink::write_record,
                        .flush = &CaptureSink::flush,
                        .destroy = &CaptureSink::destroy,
                };
                return fiber::quic::QuicQlogSink{.ctx = ctx, .ops = &kOps};
            }
        };

        CaptureSink sink;
        fiber::quic::QuicUdpEndpoint qlog_endpoint(fiber::event::EventLoop::current());
        fiber::quic::QuicUdpEndpoint::EndpointOptions ep_opts{};
        ep_opts.bind_addr = loopback(0);
        ep_opts.qlog = fiber::quic::QuicQlogFactory{.ctx = &sink, .open_connection = &CaptureSink::open};
        ASSERT_TRUE(qlog_endpoint.init(ep_opts).has_value());

        ApplicationPacketTestContext context(qlog_endpoint);
        ASSERT_TRUE(context.init_keys());
        ASSERT_NE(context.server.qlog(), nullptr);

        const std::array<std::uint8_t, 1> payload{0x01}; // PING
        auto encoded = context.encode(payload.data(), payload.size(), 1);
        ASSERT_TRUE(encoded.has_value()) << static_cast<int>(encoded.error());
        auto received = received_datagram(context.datagram.data(), encoded->packet_len);
        auto result = fiber::quic::quic_process_datagram(context.server, received,
                                                         static_cast<std::uint8_t>(context.server_cid.size()));
        ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
        EXPECT_EQ(result->frame_count, 0U);

        bool saw_unexpected_drop = false;
        for (const std::string &record: sink.records) {
            if (record.contains("\"name\":\"quic:packet_dropped\"") &&
                record.contains("\"trigger\":\"unexpected_packet\"")) {
                saw_unexpected_drop = true;
                break;
            }
        }
        EXPECT_TRUE(saw_unexpected_drop);
    });
}
#endif

// RFC 9001 §4.9: when a packet-number space is discarded, the peer stops
// acknowledging it (it drops the keys), so unacknowledged frames released
// with the space must also give back their in-flight bytes. Leaving them
// counted pins in_flight at the pre-discard value while the congestion
// window only ever shrinks, so eventually in_flight >= window blocks every
// congestion-controlled frame — stream data, HANDSHAKE_DONE, new-session
// tickets — for the rest of the connection's life. Observed as a 30 s
// full-deadlock against picoquic under the interop runner's 30 % corruption
// scenario: the server finished its handshake with ~2.7 KiB of unacknowledged
// Initial/Handshake crypto bytes counted forever, then sent nothing but
// congestion-exempt probes until both endpoints idle-timed out.
TEST(QuicPacketProcessorTest, DiscardingHandshakeSpaceReleasesInFlightBytes) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        ApplicationPacketTestContext context;
        ASSERT_TRUE(context.init_keys());

        // The client's retransmitted Finished sits unacknowledged in the
        // Handshake space: the server's ACK for it was lost in flight.
        auto hs_res = context.client.ensure_packet_number_space(fiber::quic::QuicEncryptionLevel::Handshake);
        ASSERT_TRUE(hs_res.has_value());
        auto &handshake = **hs_res;
        fiber::quic::QuicOutputFrame *finished = handshake.alloc_frame();
        ASSERT_NE(finished, nullptr);
        finished->type = fiber::quic::QuicFrameType::Crypto;
        fiber::quic::QuicSentPacket pkt{};
        pkt.packet_number = 0;
        pkt.packet_len = 1200;
        pkt.send_time = fiber::quic::QuicTime{10};
        pkt.set_ack_eliciting(true);
        pkt.sidecar.push_back(*finished);
        handshake.next_packet_number = 1;
        ASSERT_TRUE(handshake.sent_packets.push_back(pkt));
        fiber::quic::quic_congestion_on_packet_sent(context.client.congestion(), 1200, true, false);
        ASSERT_EQ(context.client.congestion().in_flight, 1200U);

        // The server's HANDSHAKE_DONE confirms the client's handshake and
        // discards the Handshake space (keys, queues and frames).
        const std::array<std::uint8_t, 1> handshake_done{
                static_cast<std::uint8_t>(fiber::quic::QuicFrameType::HandshakeDone)};
        fiber::quic::QuicPacketEncodeSpec spec{};
        spec.level = fiber::quic::QuicEncryptionLevel::Application;
        spec.dcid = context.client_cid;
        spec.payload = handshake_done.data();
        spec.payload_len = handshake_done.size();
        spec.payload_frame_count = 1;
        spec.payload_ack_eliciting = true;
        std::array<std::uint8_t, 256> datagram{};
        std::array<std::uint8_t, 256> encode_plaintext{};
        auto encoded = fiber::quic::quic_encode_packet(
                context.server, spec, {.data = encode_plaintext.data(), .capacity = encode_plaintext.size()},
                datagram.data(), datagram.size());
        ASSERT_TRUE(encoded.has_value()) << static_cast<int>(encoded.error());
        auto received = received_datagram(datagram.data(), encoded->packet_len);
        auto result = fiber::quic::quic_process_datagram(context.client, received,
                                                         static_cast<std::uint8_t>(context.client_cid.size()));
        ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());

        EXPECT_TRUE(context.client.handshake_confirmed());
        EXPECT_TRUE(handshake.sent_packets.empty());
        // The released frame's bytes leave in_flight with the space.
        EXPECT_EQ(context.client.congestion().in_flight, 0U);
    });
}

TEST(QuicPacketProcessorTest, ParsesNextPacketAfterSkippingPreparsedHandshakeWithoutKeys) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        ApplicationPacketTestContext context;
        ASSERT_TRUE(context.init_keys());
        context.server.confirm_handshake();
        const std::array<std::uint8_t, 1> payload{0x01};
        auto encoded = context.encode(payload.data(), payload.size(), 1);
        ASSERT_TRUE(encoded.has_value());

        // A Handshake packet with no available read keys precedes the valid
        // application packet. Its header must only be reused at offset zero.
        const std::array<std::uint8_t, 12> handshake{fiber::quic::kPacketFlagLong | fiber::quic::kPacketFlagFixed |
                                                             fiber::quic::kLongPacketTypeHandshake,
                                                     0,
                                                     0,
                                                     0,
                                                     1,
                                                     0,
                                                     0,
                                                     4,
                                                     0,
                                                     0,
                                                     0,
                                                     0};
        std::array<std::uint8_t, 512> coalesced{};
        std::memcpy(coalesced.data(), handshake.data(), handshake.size());
        std::memcpy(coalesced.data() + handshake.size(), context.datagram.data(), encoded->packet_len);
        auto received = received_datagram(coalesced.data(), handshake.size() + encoded->packet_len);
        const auto cid_len = static_cast<std::uint8_t>(context.server_cid.size());
        auto first_packet = fiber::quic::quic_parse_packet_header(received.data, received.len, cid_len);
        ASSERT_TRUE(first_packet.has_value());
        ASSERT_EQ(first_packet->packet_len, handshake.size());

        auto result = fiber::quic::quic_process_datagram(context.server, received, *first_packet, cid_len);

        ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
        EXPECT_EQ(result->packet_count, 1U);
        EXPECT_EQ(result->packet_type, fiber::quic::QuicPacketType::Short);
        EXPECT_EQ(result->packet_number, 0U);
        EXPECT_TRUE(result->ack_eliciting);
    });
}

TEST(QuicPacketProcessorTest, MalformedApplicationTailClosesWithFrameEncodingError) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        ApplicationPacketTestContext context;
        ASSERT_TRUE(context.init_keys());
        context.server.confirm_handshake();

        const std::array<std::uint8_t, 2> payload{0x01, 0x1f}; // PING, then unknown frame type
        auto encoded = context.encode(payload.data(), payload.size(), 2);
        ASSERT_TRUE(encoded.has_value()) << static_cast<int>(encoded.error());

        auto received = received_datagram(context.datagram.data(), encoded->packet_len);
        auto result = fiber::quic::quic_process_datagram(context.server, received,
                                                         static_cast<std::uint8_t>(context.server_cid.size()));

        EXPECT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), fiber::common::IoErr::Invalid);
        EXPECT_EQ(context.server.state(), fiber::quic::QuicConnectionState::Closing);
        EXPECT_EQ(context.server.close_error(), fiber::quic::QuicErrorCode::FrameEncodingError);
        const auto &space = context.server.application_space();
        const fiber::quic::QuicOutputFrame *close = space.pending_frames.front();
        ASSERT_NE(close, nullptr);
        EXPECT_EQ(close->type, fiber::quic::QuicFrameType::ConnectionClose);
        EXPECT_EQ(close->u.close.frame_type, 0x1fU);
    });
}

TEST(QuicPacketProcessorTest, DisallowedApplicationFrameClosesWithProtocolViolation) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        ApplicationPacketTestContext context;
        ASSERT_TRUE(context.init_keys());
        context.server.confirm_handshake();

        const std::array<std::uint8_t, 1> payload{
                static_cast<std::uint8_t>(fiber::quic::QuicFrameType::HandshakeDone),
        };
        auto encoded = context.encode(payload.data(), payload.size(), 1);
        ASSERT_TRUE(encoded.has_value()) << static_cast<int>(encoded.error());

        auto received = received_datagram(context.datagram.data(), encoded->packet_len);
        auto result = fiber::quic::quic_process_datagram(context.server, received,
                                                         static_cast<std::uint8_t>(context.server_cid.size()));

        EXPECT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), fiber::common::IoErr::Invalid);
        EXPECT_EQ(context.server.state(), fiber::quic::QuicConnectionState::Closing);
        EXPECT_EQ(context.server.close_error(), fiber::quic::QuicErrorCode::ProtocolViolation);
        const auto &space = context.server.application_space();
        const fiber::quic::QuicOutputFrame *close = space.pending_frames.front();
        ASSERT_NE(close, nullptr);
        EXPECT_EQ(close->u.close.frame_type, static_cast<std::uint64_t>(fiber::quic::QuicFrameType::HandshakeDone));
    });
}

TEST(QuicPacketProcessorTest, HandshakeDoneConfirmsClientHandshake) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        ApplicationPacketTestContext context;
        ASSERT_TRUE(context.init_keys());
        const std::array<std::uint8_t, 1> payload{
                static_cast<std::uint8_t>(fiber::quic::QuicFrameType::HandshakeDone),
        };
        fiber::quic::QuicPacketEncodeSpec spec{};
        spec.level = fiber::quic::QuicEncryptionLevel::Application;
        spec.dcid = context.client_cid;
        spec.payload = payload.data();
        spec.payload_len = payload.size();
        spec.payload_frame_count = 1;
        spec.payload_ack_eliciting = true;
        auto encoded = fiber::quic::quic_encode_packet(
                context.server, spec,
                {.data = context.encode_plaintext.data(), .capacity = context.encode_plaintext.size()},
                context.datagram.data(), context.datagram.size());
        ASSERT_TRUE(encoded.has_value()) << static_cast<int>(encoded.error());

        auto received = received_datagram(context.datagram.data(), encoded->packet_len);
        auto result = fiber::quic::quic_process_datagram(context.client, received,
                                                         static_cast<std::uint8_t>(context.client_cid.size()));

        ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
        EXPECT_TRUE(context.client.handshake_confirmed());
        EXPECT_TRUE(result->handshake_confirmed);
    });
}

TEST(QuicPacketProcessorTest, ClosingConnectionSkipsMalformedApplicationPayload) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        ApplicationPacketTestContext context;
        ASSERT_TRUE(context.init_keys());
        context.server.close(fiber::quic::QuicErrorCode::NoError);
        ASSERT_EQ(context.server.state(), fiber::quic::QuicConnectionState::Closing);

        const std::array<std::uint8_t, 1> payload{0x1f};
        auto encoded = context.encode(payload.data(), payload.size(), 1);
        ASSERT_TRUE(encoded.has_value()) << static_cast<int>(encoded.error());

        auto received = received_datagram(context.datagram.data(), encoded->packet_len);
        auto result = fiber::quic::quic_process_datagram(context.server, received,
                                                         static_cast<std::uint8_t>(context.server_cid.size()));

        ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
        EXPECT_EQ(result->packet_count, 1U);
        EXPECT_EQ(result->frame_count, 0U);
        EXPECT_EQ(context.server.state(), fiber::quic::QuicConnectionState::Closing);
        EXPECT_EQ(context.server.close_error(), fiber::quic::QuicErrorCode::NoError);
    });
}

TEST(QuicPacketProcessorTest, MalformedKeyUpdatePacketDoesNotRotateKeys) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        ApplicationPacketTestContext context;
        ASSERT_TRUE(context.init_keys());
        ASSERT_TRUE(fiber::quic::quic_derive_next_read_key(context.client.app_crypto(), fiber::quic::kQuicV1Spec));
        ASSERT_TRUE(fiber::quic::quic_derive_next_read_key(context.server.app_crypto(), fiber::quic::kQuicV1Spec));
        context.server.confirm_handshake();

        ASSERT_TRUE(context.client.app_crypto().promote_keys(fiber::quic::kQuicV1Spec).has_value());
        context.client.app_crypto().epoch().phase = true;
        ASSERT_TRUE(context.client.key_phase());
        ASSERT_FALSE(context.server.key_phase());

        const std::array<std::uint8_t, 2> payload{0x01, 0x1f};
        auto encoded = context.encode(payload.data(), payload.size(), 2);
        ASSERT_TRUE(encoded.has_value()) << static_cast<int>(encoded.error());

        auto received = received_datagram(context.datagram.data(), encoded->packet_len);
        auto result = fiber::quic::quic_process_datagram(context.server, received,
                                                         static_cast<std::uint8_t>(context.server_cid.size()));

        EXPECT_FALSE(result.has_value());
        EXPECT_EQ(context.server.state(), fiber::quic::QuicConnectionState::Closing);
        EXPECT_EQ(context.server.close_error(), fiber::quic::QuicErrorCode::FrameEncodingError);
        EXPECT_FALSE(context.server.key_phase());
        EXPECT_FALSE(context.server.app_crypto().previous_keys_ready());
        EXPECT_TRUE(context.server.app_crypto().next_keys_ready());
    });
}

TEST(QuicPacketProcessorTest, AppliesAuthenticatedPeerKeyUpdate) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        ApplicationPacketTestContext context;
        ASSERT_TRUE(context.init_keys());
        ASSERT_TRUE(fiber::quic::quic_derive_next_read_key(context.client.app_crypto(), fiber::quic::kQuicV1Spec));
        ASSERT_TRUE(fiber::quic::quic_derive_next_read_key(context.server.app_crypto(), fiber::quic::kQuicV1Spec));
        context.server.confirm_handshake();

        ASSERT_TRUE(context.client.app_crypto().promote_keys(fiber::quic::kQuicV1Spec).has_value());
        context.client.app_crypto().epoch().phase = true;
        const std::array<std::uint8_t, 1> payload{0x01};
        auto encoded = context.encode(payload.data(), payload.size(), 1);
        ASSERT_TRUE(encoded.has_value()) << static_cast<int>(encoded.error());

        auto received = received_datagram(context.datagram.data(), encoded->packet_len);
        auto result = fiber::quic::quic_process_datagram(context.server, received,
                                                         static_cast<std::uint8_t>(context.server_cid.size()));

        ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
        EXPECT_EQ(context.server.app_crypto().epoch().generation, 1U);
        EXPECT_TRUE(context.server.key_phase());
        EXPECT_EQ(context.server.app_crypto().epoch().current_read_lowest_pn, encoded->packet_number);
        EXPECT_TRUE(context.server.app_crypto().previous_keys_ready());
        EXPECT_TRUE(context.server.app_crypto().next_keys_ready());
    });
}

TEST(QuicPacketProcessorTest, DecryptsReorderedPacketWithPreviousEpoch) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        ApplicationPacketTestContext context;
        ASSERT_TRUE(context.init_keys());
        ASSERT_TRUE(fiber::quic::quic_derive_next_read_key(context.client.app_crypto(), fiber::quic::kQuicV1Spec));
        ASSERT_TRUE(fiber::quic::quic_derive_next_read_key(context.server.app_crypto(), fiber::quic::kQuicV1Spec));
        context.server.confirm_handshake();

        const std::array<std::uint8_t, 1> payload{0x01};
        auto previous = context.encode(payload.data(), payload.size(), 1);
        ASSERT_TRUE(previous.has_value()) << static_cast<int>(previous.error());
        std::array<std::uint8_t, 256> previous_datagram = context.datagram;

        ASSERT_TRUE(context.client.app_crypto().promote_keys(fiber::quic::kQuicV1Spec).has_value());
        context.client.app_crypto().epoch().phase = true;
        auto current = context.encode(payload.data(), payload.size(), 1);
        ASSERT_TRUE(current.has_value()) << static_cast<int>(current.error());
        ASSERT_GT(current->packet_number, previous->packet_number);

        auto received_current = received_datagram(context.datagram.data(), current->packet_len);
        auto current_result = fiber::quic::quic_process_datagram(context.server, received_current,
                                                                 static_cast<std::uint8_t>(context.server_cid.size()));
        ASSERT_TRUE(current_result.has_value()) << static_cast<int>(current_result.error());
        ASSERT_EQ(context.server.app_crypto().epoch().generation, 1U);

        auto received_previous = received_datagram(previous_datagram.data(), previous->packet_len);
        auto previous_result = fiber::quic::quic_process_datagram(context.server, received_previous,
                                                                  static_cast<std::uint8_t>(context.server_cid.size()));
        ASSERT_TRUE(previous_result.has_value()) << static_cast<int>(previous_result.error());
        EXPECT_EQ(previous_result->packet_number, previous->packet_number);
        EXPECT_EQ(context.server.app_crypto().epoch().generation, 1U);
        EXPECT_TRUE(context.server.key_phase());
    });
}

TEST(QuicPacketProcessorTest, ProcessesEarlyDataStreamPacketWithEarlyKeys) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        constexpr fiber::quic::QuicCryptoSuite suite = fiber::quic::QuicCryptoSuite::Aes128GcmSha256;
        std::array<std::uint8_t, fiber::quic::kQuicMaxSecretLength> secret{};
        for (std::size_t i = 0; i < 32; ++i) {
            secret[i] = static_cast<std::uint8_t>(0xa0 + i);
        }

        const auto server_cid = cid_from_hex("0102030405060708");
        const auto client_cid = cid_from_hex("1112131415161718");

        fiber::quic::QuicConnection::Options client_options = fiber::test::quic_options();
        client_options.role = fiber::quic::QuicConnectionRole::Client;
        client_options.local_connection_id = client_cid;
        client_options.remote_connection_id = server_cid;
        fiber::quic::QuicConnection client(fiber::test::quic_endpoint(), client_options);
        ASSERT_TRUE(client.install_encryption_secret(fiber::quic::QuicEncryptionLevel::EarlyData, true, suite,
                                                     secret.data(), 32));

        fiber::quic::QuicConnection::Options server_options = fiber::test::quic_options();
        server_options.role = fiber::quic::QuicConnectionRole::Server;
        server_options.local_addr = loopback(8443);
        server_options.remote_addr = loopback(4433);
        server_options.local_connection_id = server_cid;
        server_options.remote_connection_id = client_cid;
        server_options.ops.create_peer_stream = create_stream;
        fiber::quic::QuicConnection server(fiber::test::quic_endpoint(), server_options);
        ASSERT_TRUE(server.install_encryption_secret(fiber::quic::QuicEncryptionLevel::EarlyData, false, suite,
                                                     secret.data(), 32));
        fiber::quic::QuicTransportParams peer_params{};
        peer_params.initial_source_connection_id = client_cid;
        peer_params.has_initial_source_connection_id = true;
        peer_params.initial_max_data = 4096;
        peer_params.initial_max_stream_data_bidi_local = 4096;
        peer_params.initial_max_stream_data_bidi_remote = 4096;
        peer_params.initial_max_stream_data_uni = 4096;
        peer_params.initial_max_streams_bidi = 4;
        peer_params.initial_max_streams_uni = 4;
        ASSERT_TRUE(server.apply_peer_transport_params(peer_params));

        const std::array<std::uint8_t, 6> stream_payload{0x0a, 0x00, 0x03, 'a', 'b', 'c'};
        std::array<std::uint8_t, 256> datagram{};
        fiber::quic::QuicPacketHeader packet{};
        packet.long_header = true;
        packet.type = fiber::quic::QuicPacketType::ZeroRtt;
        packet.level = fiber::quic::QuicEncryptionLevel::EarlyData;
        packet.flags = fiber::quic::kPacketFlagLong | fiber::quic::kPacketFlagFixed |
                       fiber::quic::kLongPacketTypeZeroRtt | 0x03;
        packet.version = fiber::quic::kQuicVersion1;
        packet.dcid = server_cid;
        packet.scid = client_cid;
        packet.length = 4 + stream_payload.size() + fiber::quic::kAeadTagLength;
        packet.pn_len = 4;
        packet.packet_number = 0;
        packet.truncated_pn = 0;

        fiber::quic::QuicWriteCursor packet_out(datagram.data(), datagram.size());
        std::uint8_t *pn = nullptr;
        auto header_len = fiber::quic::quic_create_packet_header(packet_out, packet, &pn);
        ASSERT_TRUE(header_len.has_value());
        ASSERT_NE(pn, nullptr);

        packet.packet_data = datagram.data();
        packet.packet_len = *header_len + stream_payload.size() + fiber::quic::kAeadTagLength;
        packet.protected_pn = pn;
        packet.ciphertext = pn + packet.pn_len;
        packet.ciphertext_len = stream_payload.size() + fiber::quic::kAeadTagLength;

        const auto early_write = client.packet_keys(fiber::quic::QuicEncryptionLevel::EarlyData, true);
        auto sealed = fiber::quic::quic_encrypt_packet_payload(
                packet, early_write, stream_payload.data(), stream_payload.size(), pn + packet.pn_len,
                datagram.size() - static_cast<std::size_t>(pn + packet.pn_len - datagram.data()));
        ASSERT_TRUE(sealed.has_value()) << static_cast<int>(sealed.error());
        packet.packet_len = static_cast<std::size_t>(pn + packet.pn_len - datagram.data()) + *sealed;
        ASSERT_TRUE(fiber::quic::quic_apply_header_protection(packet, early_write, datagram.data(), packet.packet_len));
        auto received = received_datagram(datagram.data(), packet.packet_len);
        auto result =
                fiber::quic::quic_process_datagram(server, received, static_cast<std::uint8_t>(server_cid.size()));

        ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
        EXPECT_EQ(result->packet_type, fiber::quic::QuicPacketType::ZeroRtt);
        EXPECT_EQ(result->level, fiber::quic::QuicEncryptionLevel::EarlyData);
        EXPECT_EQ(result->packet_count, 1U);
        EXPECT_TRUE(result->ack_eliciting);
        EXPECT_TRUE(result->send_ack);
        EXPECT_EQ(server.application_space().pending_ack, 0U);
        fiber::quic::QuicStream *stream = server.find_stream(0);
        ASSERT_NE(stream, nullptr);
        fiber::mem::IoBufChain stream_data;
        auto stream_read = stream->try_read(3, stream_data);
        ASSERT_TRUE(stream_read.has_value());
        ASSERT_EQ(*stream_read, 3U);
        ASSERT_NE(stream_data.front(), nullptr);
        EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(stream_data.front()->readable_data()),
                                   stream_data.front()->readable()),
                  "abc");
        EXPECT_EQ(server.state(), fiber::quic::QuicConnectionState::Init);
    });
}

TEST(QuicPacketProcessorTest, ConnectionCloseDuringGracefulShutdownEntersDrainingAndStopsFrameDispatch) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        constexpr fiber::quic::QuicCryptoSuite suite = fiber::quic::QuicCryptoSuite::Aes128GcmSha256;
        std::array<std::uint8_t, fiber::quic::kQuicMaxSecretLength> secret{};
        for (std::size_t i = 0; i < 32; ++i) {
            secret[i] = static_cast<std::uint8_t>(0x80 + i);
        }

        const auto server_cid = cid_from_hex("0102030405060708");
        const auto client_cid = cid_from_hex("1112131415161718");

        fiber::quic::QuicConnection::Options client_options = fiber::test::quic_options();
        client_options.role = fiber::quic::QuicConnectionRole::Client;
        fiber::quic::QuicConnection client(fiber::test::quic_endpoint(), client_options);
        ASSERT_TRUE(client.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, true, suite,
                                                     secret.data(), 32));

        fiber::quic::QuicConnection::Options server_options = fiber::test::quic_options();
        server_options.role = fiber::quic::QuicConnectionRole::Server;
        server_options.local_addr = loopback(8443);
        server_options.remote_addr = loopback(4433);
        server_options.local_connection_id = server_cid;
        server_options.remote_connection_id = client_cid;
        server_options.ops.create_peer_stream = create_stream;
        fiber::quic::QuicConnection server(fiber::test::quic_endpoint(), server_options);
        ASSERT_TRUE(server.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, false, suite,
                                                     secret.data(), 32));
        ASSERT_TRUE(server.mark_established().has_value());
        // A server confirms its handshake in the same transition that
        // establishes it; 1-RTT frames only flow once confirmed.
        server.confirm_handshake();

        fiber::quic::QuicStreamFrame stream_frame{};
        stream_frame.stream_id = 0;
        ASSERT_TRUE(server.recv_stream_frame(stream_frame, {}).has_value());
        ASSERT_EQ(server.active_stream_count(), 1U);
        server.shutdown(fiber::quic::QuicErrorCode::NoError);
        ASSERT_EQ(server.state(), fiber::quic::QuicConnectionState::GracefulClosing);

        std::array<fiber::quic::QuicOutputFrame, 2> frames{};
        frames[0].type = fiber::quic::QuicFrameType::ConnectionClose;
        frames[0].u.close.error_code = static_cast<std::uint64_t>(fiber::quic::QuicErrorCode::InternalError);
        frames[0].u.close.frame_type = 0;
        frames[1].type = fiber::quic::QuicFrameType::Ping;

        std::array<std::uint8_t, 256> datagram{};
        std::array<std::uint8_t, 256> encode_plaintext{};
        fiber::quic::QuicPacketEncodeSpec spec{};
        spec.level = fiber::quic::QuicEncryptionLevel::Application;
        spec.dcid = server_cid;
        spec.frames = frames.data();
        spec.frame_count = frames.size();
        auto encoded = fiber::quic::quic_encode_packet(
                client, spec, {.data = encode_plaintext.data(), .capacity = encode_plaintext.size()}, datagram.data(),
                datagram.size());
        ASSERT_TRUE(encoded.has_value()) << static_cast<int>(encoded.error());
        auto received = received_datagram(datagram.data(), encoded->packet_len);
        auto result =
                fiber::quic::quic_process_datagram(server, received, static_cast<std::uint8_t>(server_cid.size()));

        ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
        EXPECT_EQ(server.state(), fiber::quic::QuicConnectionState::Draining);
        EXPECT_EQ(result->frame_count, 1U);
        EXPECT_FALSE(result->send_ack);
    });
}

TEST(QuicPacketProcessorTest, PathChallengeQueuesPathResponse) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        constexpr fiber::quic::QuicCryptoSuite suite = fiber::quic::QuicCryptoSuite::Aes128GcmSha256;
        std::array<std::uint8_t, fiber::quic::kQuicMaxSecretLength> secret{};
        for (std::size_t i = 0; i < 32; ++i) {
            secret[i] = static_cast<std::uint8_t>(0x30 + i);
        }

        const auto server_cid = cid_from_hex("0102030405060708");
        const auto client_cid = cid_from_hex("1112131415161718");

        fiber::quic::QuicConnection::Options client_options = fiber::test::quic_options();
        client_options.role = fiber::quic::QuicConnectionRole::Client;
        fiber::quic::QuicConnection client(fiber::test::quic_endpoint(), client_options);
        ASSERT_TRUE(client.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, true, suite,
                                                     secret.data(), 32));

        fiber::quic::QuicConnection::Options server_options = fiber::test::quic_options();
        server_options.role = fiber::quic::QuicConnectionRole::Server;
        server_options.local_addr = loopback(8443);
        server_options.remote_addr = loopback(4433);
        server_options.local_connection_id = server_cid;
        server_options.remote_connection_id = client_cid;
        fiber::quic::QuicConnection server(fiber::test::quic_endpoint(), server_options);
        ASSERT_TRUE(server.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, false, suite,
                                                     secret.data(), 32));
        // Path challenges arrive on 1-RTT, which the server only processes
        // once its handshake is complete.
        server.confirm_handshake();

        fiber::quic::QuicOutputFrame frame{};
        frame.type = fiber::quic::QuicFrameType::PathChallenge;
        for (std::size_t i = 0; i < sizeof(frame.u.path_challenge.data); ++i) {
            frame.u.path_challenge.data[i] = static_cast<std::uint8_t>(0xc0 + i);
        }

        std::array<std::uint8_t, 256> datagram{};
        std::array<std::uint8_t, 256> encode_plaintext{};
        fiber::quic::QuicPacketEncodeSpec spec{};
        spec.level = fiber::quic::QuicEncryptionLevel::Application;
        spec.dcid = server_cid;
        spec.frames = &frame;
        spec.frame_count = 1;
        auto encoded = fiber::quic::quic_encode_packet(
                client, spec, {.data = encode_plaintext.data(), .capacity = encode_plaintext.size()}, datagram.data(),
                datagram.size());
        ASSERT_TRUE(encoded.has_value()) << static_cast<int>(encoded.error());
        auto received = received_datagram(datagram.data(), encoded->packet_len);
        auto result =
                fiber::quic::quic_process_datagram(server, received, static_cast<std::uint8_t>(server_cid.size()));

        ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
        EXPECT_TRUE(result->send_output);
        ASSERT_NE(result->path, nullptr);
        ASSERT_FALSE(result->path->pending_frames.empty());
        const fiber::quic::QuicOutputFrame *response = result->path->pending_frames.front();
        ASSERT_NE(response, nullptr);
        EXPECT_EQ(response->type, fiber::quic::QuicFrameType::PathResponse);
        EXPECT_EQ(response->path, result->path);
        EXPECT_EQ(response->min_packet_len, fiber::quic::kMinInitialDatagramSize);
        EXPECT_EQ(std::memcmp(response->u.path_response.data, frame.u.path_challenge.data,
                              sizeof(frame.u.path_challenge.data)),
                  0);
        EXPECT_EQ(server.application_space().pending_frames.front()->type, fiber::quic::QuicFrameType::Ping);
    });
}

TEST(QuicPacketProcessorTest, FreedBoundPathMidPacketIsIgnoredByFollowingFramesAndMigration) {
    fiber::test::run_in_quic_loop([&](fiber::mem::IoBufNodePool &) {
        constexpr fiber::quic::QuicCryptoSuite suite = fiber::quic::QuicCryptoSuite::Aes128GcmSha256;
        std::array<std::uint8_t, fiber::quic::kQuicMaxSecretLength> secret{};
        for (std::size_t i = 0; i < 32; ++i) {
            secret[i] = static_cast<std::uint8_t>(0x50 + i);
        }

        const auto server_cid = cid_from_hex("0102030405060708");
        const auto client_cid0 = cid_from_hex("1112131415161718");
        const auto client_cid1 = cid_from_hex("2122232425262728");

        fiber::quic::QuicConnection::Options client_options = fiber::test::quic_options();
        client_options.role = fiber::quic::QuicConnectionRole::Client;
        fiber::quic::QuicConnection client(fiber::test::quic_endpoint(), client_options);
        ASSERT_TRUE(client.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, true, suite,
                                                     secret.data(), 32));

        fiber::quic::QuicConnection::Options server_options = fiber::test::quic_options();
        server_options.role = fiber::quic::QuicConnectionRole::Server;
        server_options.local_addr = loopback(8443);
        server_options.remote_addr = loopback(4433);
        server_options.local_connection_id = server_cid;
        server_options.remote_connection_id = client_cid0;
        server_options.initial_path_validated = true;
        fiber::quic::QuicConnection server(fiber::test::quic_endpoint(), server_options);
        ASSERT_TRUE(server.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, false, suite,
                                                     secret.data(), 32));
        server.confirm_handshake();

        // Install remote CID seq 1 and move the active path to seq 1, then create
        // a non-active Probe path bound to remote CID seq 0 on port 4444.
        fiber::quic::QuicNewConnectionIdFrame cid1_frame{};
        cid1_frame.sequence_number = 1;
        cid1_frame.retire_prior_to = 0;
        cid1_frame.cid_len = static_cast<std::uint8_t>(client_cid1.size());
        std::memcpy(cid1_frame.cid, client_cid1.data(), client_cid1.size());
        std::memset(cid1_frame.stateless_reset_token, 0x11, sizeof(cid1_frame.stateless_reset_token));
        ASSERT_TRUE(server.recv_new_connection_id_frame(cid1_frame).has_value());

        auto *active = server.active_path();
        ASSERT_NE(active, nullptr);
        active->remote_connection_id = client_cid1;
        active->remote_connection_id_sequence = 1;

        auto *probe = server.create_path(loopback(4444), loopback(8443), client_cid0, fiber::quic::QuicPathTag::Probe);
        ASSERT_NE(probe, nullptr);
        ASSERT_EQ(probe->remote_connection_id_sequence, 0U);

        // Send a packet from probe's address (4444) containing:
        // 1) NEW_CONNECTION_ID(seq=2, retire_prior_to=1) — retires seq 0 and frees `probe` mid-packet;
        // 2) PATH_CHALLENGE — must not write PATH_RESPONSE onto the freed `probe` slot.
        const auto client_cid2 = cid_from_hex("3132333435363738");
        std::array<fiber::quic::QuicOutputFrame, 2> frames{};
        frames[0].type = fiber::quic::QuicFrameType::NewConnectionId;
        frames[0].u.new_connection_id.sequence_number = 2;
        frames[0].u.new_connection_id.retire_prior_to = 1;
        frames[0].u.new_connection_id.cid_len = static_cast<std::uint8_t>(client_cid2.size());
        std::memcpy(frames[0].u.new_connection_id.cid, client_cid2.data(), client_cid2.size());
        std::memset(frames[0].u.new_connection_id.stateless_reset_token, 0x22,
                    sizeof(frames[0].u.new_connection_id.stateless_reset_token));

        frames[1].type = fiber::quic::QuicFrameType::PathChallenge;
        std::memset(frames[1].u.path_challenge.data, 0xaa, sizeof(frames[1].u.path_challenge.data));

        std::array<std::uint8_t, 256> datagram{};
        std::array<std::uint8_t, 256> encode_plaintext{};
        fiber::quic::QuicPacketEncodeSpec spec{};
        spec.level = fiber::quic::QuicEncryptionLevel::Application;
        spec.dcid = server_cid;
        spec.frames = frames.data();
        spec.frame_count = frames.size();
        auto encoded = fiber::quic::quic_encode_packet(
                client, spec, {.data = encode_plaintext.data(), .capacity = encode_plaintext.size()}, datagram.data(),
                datagram.size());
        ASSERT_TRUE(encoded.has_value()) << static_cast<int>(encoded.error());

        auto received = received_datagram(datagram.data(), encoded->packet_len);
        received.peer = loopback(4444);
        auto result =
                fiber::quic::quic_process_datagram(server, received, static_cast<std::uint8_t>(server_cid.size()));

        ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
        EXPECT_FALSE(probe->allocated);
        EXPECT_TRUE(probe->pending_frames.empty());
        EXPECT_EQ(result->path, nullptr);
        EXPECT_EQ(server.active_path(), active);

        auto applied = fiber::quic::quic_apply_receive_result(server, *result, fiber::quic::QuicTime{100});
        ASSERT_TRUE(applied.has_value());
        EXPECT_EQ(applied->handshake_validated_path, nullptr);
    });
}

TEST(QuicPacketProcessorTest, CoalescedSecondPacketNonFatalErrorPreservesFirstPacket) {
    fiber::test::run_in_quic_loop([&](fiber::mem::IoBufNodePool &) {
        constexpr fiber::quic::QuicCryptoSuite suite = fiber::quic::QuicCryptoSuite::Aes128GcmSha256;
        std::array<std::uint8_t, fiber::quic::kQuicMaxSecretLength> secret{};
        for (std::size_t i = 0; i < 32; ++i) {
            secret[i] = static_cast<std::uint8_t>(0x30 + i);
        }

        const auto server_cid = cid_from_hex("a1a2a3a4a5a6a7a8");
        const auto client_cid = cid_from_hex("b1b2b3b4b5b6b7b8");

        fiber::quic::QuicConnection::Options client_options = fiber::test::quic_options();
        client_options.role = fiber::quic::QuicConnectionRole::Client;
        fiber::quic::QuicConnection client(fiber::test::quic_endpoint(), client_options);
        ASSERT_TRUE(client.init_initial_crypto(server_cid).has_value());
        ASSERT_TRUE(client.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, true, suite,
                                                     secret.data(), 32));

        fiber::quic::QuicConnection::Options server_options = fiber::test::quic_options();
        server_options.role = fiber::quic::QuicConnectionRole::Server;
        server_options.local_addr = loopback(8443);
        server_options.remote_addr = loopback(4433);
        server_options.original_destination_connection_id = server_cid;
        server_options.local_connection_id = server_cid;
        server_options.remote_connection_id = client_cid;
        server_options.initial_path_validated = true;
        // Zero retained storage budget makes the second packet's STREAM frame fail
        // non-fatally with IoErr::NoMem while keeping the connection open.
        server_options.recv_flow.retained_storage_limit = 0;
        fiber::quic::QuicConnection server(fiber::test::quic_endpoint(), server_options);
        ASSERT_TRUE(server.init_initial_crypto(server_cid).has_value());
        ASSERT_TRUE(server.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, false, suite,
                                                     secret.data(), 32));
        ASSERT_TRUE(server.mark_established().has_value());
        server.confirm_handshake();

        // Packet 1: valid Initial PING.
        fiber::quic::QuicOutputFrame ping{};
        ping.type = fiber::quic::QuicFrameType::Ping;
        std::array<std::uint8_t, 1500> datagram{};
        std::array<std::uint8_t, 1500> plaintext{};
        fiber::quic::QuicPacketEncodeSpec first_spec{};
        first_spec.level = fiber::quic::QuicEncryptionLevel::Initial;
        first_spec.dcid = server_cid;
        first_spec.scid = client_cid;
        first_spec.frames = &ping;
        first_spec.frame_count = 1;
        auto first_encoded = fiber::quic::quic_encode_packet(client, first_spec,
                                                             {.data = plaintext.data(), .capacity = plaintext.size()},
                                                             datagram.data(), datagram.size());
        ASSERT_TRUE(first_encoded.has_value()) << static_cast<int>(first_encoded.error());

        // Packet 2: coalesced 1-RTT RESET_STREAM frame that fails non-fatally with
        // NotSupported (no app ops) while keeping the connection open.
        fiber::quic::QuicOutputFrame reset_frame{};
        reset_frame.type = fiber::quic::QuicFrameType::ResetStream;
        reset_frame.u.reset_stream.id = 0;
        reset_frame.u.reset_stream.error_code = 1;
        reset_frame.u.reset_stream.final_size = 0;

        fiber::quic::QuicPacketEncodeSpec second_spec{};
        second_spec.level = fiber::quic::QuicEncryptionLevel::Application;
        second_spec.dcid = server_cid;
        second_spec.frames = &reset_frame;
        second_spec.frame_count = 1;
        auto second_encoded = fiber::quic::quic_encode_packet(
                client, second_spec, {.data = plaintext.data(), .capacity = plaintext.size()},
                datagram.data() + first_encoded->packet_len, datagram.size() - first_encoded->packet_len);
        ASSERT_TRUE(second_encoded.has_value()) << static_cast<int>(second_encoded.error());

        auto received = received_datagram(datagram.data(), first_encoded->packet_len + second_encoded->packet_len);
        auto result =
                fiber::quic::quic_process_datagram(server, received, static_cast<std::uint8_t>(server_cid.size()));

        ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
        EXPECT_FALSE(server.closing());
        EXPECT_EQ(result->packet_count, 1U);
        EXPECT_EQ(result->level, fiber::quic::QuicEncryptionLevel::Initial);
        EXPECT_TRUE(result->ack_eliciting);
    });
}

TEST(QuicPacketProcessorTest, ReusesRxPlaintextBufferAcrossControlPacketsAndMovesSingleStreamFrame) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        const auto client_cid = cid_from_hex("7172737475767778");
        const auto server_cid = cid_from_hex("8182838485868788");
        constexpr auto suite = fiber::quic::QuicCryptoSuite::Aes128GcmSha256;
        std::array<std::uint8_t, 32> secret{};
        secret.fill(0x5a);

        fiber::quic::QuicConnection::Options client_options = fiber::test::quic_options();
        client_options.role = fiber::quic::QuicConnectionRole::Client;
        client_options.local_addr = loopback(4433);
        client_options.remote_addr = loopback(8443);
        client_options.local_connection_id = client_cid;
        client_options.remote_connection_id = server_cid;
        client_options.original_destination_connection_id = server_cid;
        fiber::quic::QuicConnection client(fiber::test::quic_endpoint(), client_options);
        ASSERT_TRUE(client.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, true, suite,
                                                     secret.data(), 32));
        ASSERT_TRUE(client.mark_established().has_value());
        client.confirm_handshake();

        struct StreamFactory {
            static fiber::quic::QuicPeerStreamResult create(void * /*owner*/, std::uint64_t /*stream_id*/,
                                                            fiber::quic::QuicConnection & /*conn*/) noexcept {
                return fiber::quic::QuicPeerStreamResult::accept(new (std::nothrow) fiber::quic::QuicStream(
                        nullptr, [](void * /*owner*/, fiber::quic::QuicStream &s) noexcept { delete &s; }));
            }
        };

        fiber::quic::QuicConnection::Options server_options = fiber::test::quic_options();
        server_options.role = fiber::quic::QuicConnectionRole::Server;
        server_options.local_addr = loopback(8443);
        server_options.remote_addr = loopback(4433);
        server_options.local_connection_id = server_cid;
        server_options.remote_connection_id = client_cid;
        server_options.original_destination_connection_id = server_cid;
        server_options.initial_path_validated = true;
        server_options.ops.create_peer_stream = &StreamFactory::create;
        fiber::quic::QuicConnection server(fiber::test::quic_endpoint(), server_options);
        ASSERT_TRUE(server.install_encryption_secret(fiber::quic::QuicEncryptionLevel::Application, false, suite,
                                                     secret.data(), 32));
        ASSERT_TRUE(server.mark_established().has_value());
        server.confirm_handshake();

        // Two consecutive 1-RTT PING packets: the second reuses the recycled RX plaintext buffer.
        fiber::quic::QuicOutputFrame ping{};
        ping.type = fiber::quic::QuicFrameType::Ping;
        std::array<std::uint8_t, 256> datagram{};
        std::array<std::uint8_t, 256> plaintext{};
        fiber::quic::QuicPacketEncodeSpec ping_spec{};
        ping_spec.level = fiber::quic::QuicEncryptionLevel::Application;
        ping_spec.dcid = server_cid;
        ping_spec.frames = &ping;
        ping_spec.frame_count = 1;

        auto enc1 = fiber::quic::quic_encode_packet(client, ping_spec,
                                                    {.data = plaintext.data(), .capacity = plaintext.size()},
                                                    datagram.data(), datagram.size());
        ASSERT_TRUE(enc1.has_value());
        auto r1 = fiber::quic::quic_process_datagram(server, received_datagram(datagram.data(), enc1->packet_len),
                                                     static_cast<std::uint8_t>(server_cid.size()));
        ASSERT_TRUE(r1.has_value());

        fiber::mem::IoBuf recycled = server.acquire_rx_plaintext_buf(1);
        ASSERT_TRUE(recycled);
        const std::uint8_t *cached_ptr = recycled.data();
        server.return_rx_plaintext_buf(std::move(recycled));

        auto enc2 = fiber::quic::quic_encode_packet(client, ping_spec,
                                                    {.data = plaintext.data(), .capacity = plaintext.size()},
                                                    datagram.data(), datagram.size());
        ASSERT_TRUE(enc2.has_value());
        auto r2 = fiber::quic::quic_process_datagram(server, received_datagram(datagram.data(), enc2->packet_len),
                                                     static_cast<std::uint8_t>(server_cid.size()));
        ASSERT_TRUE(r2.has_value());

        fiber::mem::IoBuf after_second = server.acquire_rx_plaintext_buf(1);
        ASSERT_TRUE(after_second);
        EXPECT_EQ(after_second.data(), cached_ptr);
        server.return_rx_plaintext_buf(std::move(after_second));

        // Single-STREAM 1-RTT packet moves decoded payload directly into the stream (refcount stays 1).
        constexpr std::uint8_t kStreamFrame[] = {0x08, 0x00, 'h', 'e', 'l', 'l', 'o'};
        fiber::quic::QuicPacketEncodeSpec stream_spec{};
        stream_spec.level = fiber::quic::QuicEncryptionLevel::Application;
        stream_spec.dcid = server_cid;
        stream_spec.payload = kStreamFrame;
        stream_spec.payload_len = sizeof(kStreamFrame);
        stream_spec.payload_frame_count = 1;
        stream_spec.payload_ack_eliciting = true;

        auto enc_stream = fiber::quic::quic_encode_packet(client, stream_spec,
                                                          {.data = plaintext.data(), .capacity = plaintext.size()},
                                                          datagram.data(), datagram.size());
        ASSERT_TRUE(enc_stream.has_value());
        auto r3 = fiber::quic::quic_process_datagram(server, received_datagram(datagram.data(), enc_stream->packet_len),
                                                     static_cast<std::uint8_t>(server_cid.size()));
        ASSERT_TRUE(r3.has_value());

        fiber::quic::QuicStream *stream = server.find_stream(0);
        ASSERT_NE(stream, nullptr);
        fiber::mem::IoBufChain read_out;
        auto n = stream->try_read(16, read_out);
        ASSERT_TRUE(n.has_value());
        EXPECT_EQ(*n, 5U);
        ASSERT_NE(read_out.front(), nullptr);
        EXPECT_TRUE(read_out.front()->unique());
        EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(read_out.front()->readable_data()),
                                   read_out.front()->readable()),
                  "hello");
    });
}

// RFC 9000 §19.11 / §19.14: wire-encoded MAX_STREAMS and STREAMS_BLOCKED frames
// carrying a limit > 2^60 must close the connection with FRAME_ENCODING_ERROR.
TEST(QuicPacketProcessorTest, MaxStreamsAndStreamsBlockedAboveProtocolLimitCloseFrameEncodingError) {
    const std::array<fiber::quic::QuicFrameType, 4> frame_types{
            fiber::quic::QuicFrameType::MaxStreamsBidi,
            fiber::quic::QuicFrameType::MaxStreamsUni,
            fiber::quic::QuicFrameType::StreamsBlockedBidi,
            fiber::quic::QuicFrameType::StreamsBlockedUni,
    };

    for (const auto frame_type: frame_types) {
        ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
            ApplicationPacketTestContext context;
            ASSERT_TRUE(context.init_keys());
            context.server.confirm_handshake();

            std::array<std::uint8_t, 16> payload{};
            fiber::quic::QuicWriteCursor cursor(payload.data(), payload.size());
            ASSERT_TRUE(fiber::quic::quic_write_varint(cursor, static_cast<std::uint64_t>(frame_type)).has_value());
            ASSERT_TRUE(fiber::quic::quic_write_varint(cursor, fiber::quic::kQuicMaxStreamLimit + 1).has_value());

            auto encoded = context.encode(payload.data(), cursor.offset(), 1);
            ASSERT_TRUE(encoded.has_value()) << static_cast<int>(encoded.error());

            auto received = received_datagram(context.datagram.data(), encoded->packet_len);
            auto result = fiber::quic::quic_process_datagram(context.server, received,
                                                             static_cast<std::uint8_t>(context.server_cid.size()));

            EXPECT_FALSE(result.has_value());
            EXPECT_EQ(result.error(), fiber::common::IoErr::Invalid);
            EXPECT_EQ(context.server.state(), fiber::quic::QuicConnectionState::Closing);
            EXPECT_EQ(context.server.close_error(), fiber::quic::QuicErrorCode::FrameEncodingError);

            const fiber::quic::QuicOutputFrame *close = context.server.application_space().pending_frames.front();
            ASSERT_NE(close, nullptr);
            EXPECT_EQ(close->type, fiber::quic::QuicFrameType::ConnectionClose);
            EXPECT_EQ(close->u.close.error_code,
                      static_cast<std::uint64_t>(fiber::quic::QuicErrorCode::FrameEncodingError));
            EXPECT_EQ(close->u.close.frame_type, static_cast<std::uint64_t>(frame_type));
        });
    }
}
