#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>
#include <vector>

#include <fiber/net/IpAddress.h>
#include <fiber/net/TlsCredential.h>
#include <fiber/net/TlsParams.h>
#include <fiber/net/TlsServerHandshakeConfig.h>
#include <fiber/quic/QuicConnection.h>
#include <fiber/quic/QuicPacketProcessor.h>
#include <fiber/quic/QuicTlsSession.h>
#include <fiber/tls/TlsTypes.h>
#include "quic/QuicCrypto.h"
#include "quic/QuicPacketCodec.h"
#include "quic/QuicTransportParamsCodec.h"

#include "QuicTestLoop.h"
#include "QuicTestTlsCertificate.h"

namespace {

constexpr std::string_view kAlpn[] = {"h3"};

fiber::quic::QuicConnectionId cid(std::uint8_t seed) {
    std::array<std::uint8_t, 8> bytes{};
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        bytes[i] = static_cast<std::uint8_t>(seed + i);
    }
    return fiber::quic::QuicConnectionId::from_bytes(bytes.data(), bytes.size())
            .value_or(fiber::quic::QuicConnectionId{});
}

fiber::mem::IoBufChain crypto_chain(std::span<const std::uint8_t> bytes) {
    fiber::mem::IoBufChain chain;
    if (!bytes.empty()) {
        auto buf = fiber::mem::IoBuf::allocate(bytes.size());
        FIBER_ASSERT(buf);
        std::memcpy(buf.writable_data(), bytes.data(), bytes.size());
        buf.commit(bytes.size());
        FIBER_ASSERT(chain.append(std::move(buf)));
    }
    return chain;
}

// The CRYPTO bytes a connection queued at `level`, in offset order.
std::vector<std::uint8_t> queued_crypto(fiber::quic::QuicConnection &connection,
                                        fiber::quic::QuicEncryptionLevel level) {
    std::vector<std::uint8_t> out;
    auto *space = connection.find_packet_number_space(level);
    if (space == nullptr) {
        return out;
    }
    for (const fiber::quic::QuicOutputFrame *frame = space->pending_frames.front(); frame != nullptr;
         frame = space->pending_frames.next_of(*frame)) {
        if (frame->type == fiber::quic::QuicFrameType::Crypto && frame->data && frame->u.crypto.offset == out.size()) {
            const fiber::mem::IoBuf &data = frame->data;
            out.insert(out.end(), data.readable_data(), data.readable_data() + data.readable());
        }
    }
    return out;
}

// How far with_handshake_pair drives the pair before the test sees it.
enum class HandshakeStage {
    // The server consumed the ClientHello; its session has not yet run
    // drive_handshake(), so the client's transport parameters are latched but
    // not applied.
    ServerSawHello,
    // The client also consumed the server's Initial records.
    ClientSawServerHello,
};

// Drives a client and a server with real credentials up to `stage`. The
// server's Handshake flight is still queued on the server, TLS records are fed
// directly, and the packet layer has not seen a single packet: the test decides
// what crosses it.
template<typename F>
void with_handshake_pair(F &&test, HandshakeStage stage = HandshakeStage::ClientSawServerHello) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::net::TlsCredentialOptions credential_options{};
        credential_options.certificate_chain =
                fiber::net::TlsPemSource::from_content(fiber::test::kQuicTestCertificatePem);
        credential_options.private_key = fiber::net::TlsPemSource::from_content(fiber::test::kQuicTestPrivateKeyPem);
        auto credential = fiber::net::TlsCredential::create(credential_options);
        ASSERT_TRUE(credential.has_value());
        fiber::net::TlsServerParam server_tls{};
        server_tls.configure_callback = &fiber::net::configure_tls_with_credential;
        server_tls.configure_ctx = &*credential;
        server_tls.min_version = 0x0304;
        server_tls.max_version = 0x0304;
        server_tls.alpn = kAlpn;

        const auto client_cid = cid(0x10);
        const auto server_cid = cid(0x40);

        fiber::quic::QuicConnection::Options client_options = fiber::test::quic_options();
        client_options.role = fiber::quic::QuicConnectionRole::Client;
        client_options.local_connection_id = client_cid;
        client_options.remote_connection_id = server_cid;
        client_options.original_destination_connection_id = server_cid;
        std::vector<std::uint8_t> tickets;
        client_options.owner = &tickets;
        client_options.ops.on_new_tls_session = [](void *owner, fiber::quic::QuicConnection &,
                                                   fiber::tls::TlsSessionState &&session) noexcept {
            auto &received = *static_cast<std::vector<std::uint8_t> *>(owner);
            const auto id = session.identity();
            if (id.size() == 1) {
                received.push_back(id[0]);
            }
            return true;
        };
        fiber::quic::QuicConnection client(fiber::test::quic_endpoint(), client_options);
        ASSERT_TRUE(client.init_initial_crypto(server_cid));
        fiber::net::TlsClientParam client_tls{};
        client_tls.min_version = 0x0304;
        client_tls.max_version = 0x0304;
        client_tls.alpn = kAlpn;
        client_tls.server_name = "localhost";
        ASSERT_TRUE(client.tls().init_client(client_tls, /*allow_insecure=*/true));
        auto client_driven = client.tls().drive_handshake();
        ASSERT_TRUE(client_driven || client_driven.error() == fiber::common::IoErr::WouldBlock);
        const auto hello = queued_crypto(client, fiber::quic::QuicEncryptionLevel::Initial);
        ASSERT_FALSE(hello.empty());

        fiber::quic::QuicConnection::Options server_options = fiber::test::quic_options();
        server_options.role = fiber::quic::QuicConnectionRole::Server;
        server_options.local_connection_id = server_cid;
        server_options.remote_connection_id = client_cid;
        server_options.original_destination_connection_id = server_cid;
        fiber::quic::QuicConnection server(fiber::test::quic_endpoint(), server_options);
        ASSERT_TRUE(server.init_initial_crypto(server_cid));
        ASSERT_TRUE(server.tls().init_server(server_tls));
        auto hello_chain = crypto_chain(hello);
        ASSERT_TRUE(server.tls().provide_crypto_data(fiber::quic::QuicEncryptionLevel::Initial, hello_chain));
        EXPECT_TRUE(hello_chain.empty());
        if (stage == HandshakeStage::ServerSawHello) {
            test(client, server, tickets);
            return;
        }
        auto server_driven = server.tls().drive_handshake();
        ASSERT_TRUE(server_driven || server_driven.error() == fiber::common::IoErr::WouldBlock);
        ASSERT_FALSE(server.tls().handshake_done());
        ASSERT_FALSE(server.terminal_closing());

        // Direct TLS feeding bypasses the packet layer that normally records the SCID.
        ASSERT_TRUE(client.adopt_server_initial_source_connection_id(server_cid));
        auto initial = crypto_chain(queued_crypto(server, fiber::quic::QuicEncryptionLevel::Initial));
        ASSERT_TRUE(client.tls().provide_crypto_data(fiber::quic::QuicEncryptionLevel::Initial, initial));
        test(client, server, tickets);
    });
}

// Supplies a real server flight; the test controls the client's done-transition
// and any bytes piggybacked after Finished.
template<typename F>
void with_server_flight(F &&test) {
    with_handshake_pair([&](fiber::quic::QuicConnection &client, fiber::quic::QuicConnection &server,
                            std::vector<std::uint8_t> &tickets) {
        auto flight = crypto_chain(queued_crypto(server, fiber::quic::QuicEncryptionLevel::Handshake));
        ASSERT_NE(flight.readable_bytes(), 0U);
        test(client, flight, tickets);
    });
}

// A valid NST with an empty nonce and extension block, and a one-byte identity.
constexpr std::array<std::uint8_t, 18> kTicket{4, 0, 0, 14, 0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 1, 0x42, 0, 0};

} // namespace

TEST(QuicTlsSessionTest, RoleMismatchLeavesSessionAvailableForCorrectRole) {
    ::fiber::test::run_in_quic_loop([](::fiber::mem::IoBufNodePool &) {
        fiber::net::TlsCredentialOptions credential_options{};
        credential_options.certificate_chain =
                fiber::net::TlsPemSource::from_content(fiber::test::kQuicTestCertificatePem);
        credential_options.private_key = fiber::net::TlsPemSource::from_content(fiber::test::kQuicTestPrivateKeyPem);
        auto credential = fiber::net::TlsCredential::create(credential_options);
        ASSERT_TRUE(credential.has_value());
        fiber::net::TlsServerParam server_tls{};
        server_tls.configure_callback = &fiber::net::configure_tls_with_credential;
        server_tls.configure_ctx = &*credential;
        server_tls.alpn = kAlpn;
        fiber::net::TlsClientParam client_tls{};
        client_tls.alpn = kAlpn;
        client_tls.server_name = "localhost";

        using fiber::quic::QuicConnectionRole;
        for (auto role: {QuicConnectionRole::Client, QuicConnectionRole::Server}) {
            auto options = fiber::test::quic_options();
            options.role = role;
            options.local_connection_id = cid(0x10);
            options.remote_connection_id = cid(0x40);
            options.original_destination_connection_id = options.remote_connection_id;
            fiber::quic::QuicConnection connection(fiber::test::quic_endpoint(), options);
            ASSERT_TRUE(connection.init_initial_crypto(options.original_destination_connection_id));
            auto &session = connection.tls();
            const bool is_client = role == QuicConnectionRole::Client;
            auto rejected = is_client ? session.init_server(server_tls) : session.init_client(client_tls, true);
            ASSERT_FALSE(rejected);
            EXPECT_EQ(rejected.error(), fiber::common::IoErr::Invalid);
            EXPECT_FALSE(session.initialized());
            EXPECT_FALSE(session.handshake_done());
            EXPECT_TRUE(queued_crypto(connection, fiber::quic::QuicEncryptionLevel::Initial).empty());

            auto initialized = is_client ? session.init_client(client_tls, true) : session.init_server(server_tls);
            ASSERT_TRUE(initialized);
            EXPECT_TRUE(session.initialized());
            EXPECT_FALSE(session.handshake_done());
            EXPECT_EQ(queued_crypto(connection, fiber::quic::QuicEncryptionLevel::Initial).empty(), !is_client);
        }
    });
}

// RFC 9001 §4.1.3: TLS consumes CRYPTO data level by level. A client that
// sends a 1-RTT CRYPTO frame (the server already holds 1-RTT read keys after
// its first flight) and then Handshake CRYPTO must get a CRYPTO_ERROR close,
// not take the server down on the engine's level-order assert. Found by
// fuzz/quic_endpoint_fuzzer.
TEST(QuicTlsSessionTest, CryptoBelowProvidedLevelClosesWithUnexpectedMessage) {
    ::fiber::test::run_in_quic_loop([&](::fiber::mem::IoBufNodePool &) {
        fiber::net::TlsCredentialOptions credential_options{};
        credential_options.certificate_chain =
                fiber::net::TlsPemSource::from_content(fiber::test::kQuicTestCertificatePem);
        credential_options.private_key = fiber::net::TlsPemSource::from_content(fiber::test::kQuicTestPrivateKeyPem);
        auto credential = fiber::net::TlsCredential::create(credential_options);
        ASSERT_TRUE(credential.has_value());
        fiber::net::TlsServerParam server_tls{};
        server_tls.configure_callback = &fiber::net::configure_tls_with_credential;
        server_tls.configure_ctx = &*credential;
        server_tls.min_version = 0x0304;
        server_tls.max_version = 0x0304;
        server_tls.alpn = kAlpn;

        const auto client_cid = cid(0x10);
        const auto server_cid = cid(0x40);

        fiber::quic::QuicConnection::Options client_options = fiber::test::quic_options();
        client_options.role = fiber::quic::QuicConnectionRole::Client;
        client_options.local_connection_id = client_cid;
        client_options.remote_connection_id = server_cid;
        client_options.original_destination_connection_id = server_cid;
        fiber::quic::QuicConnection client(fiber::test::quic_endpoint(), client_options);
        ASSERT_TRUE(client.init_initial_crypto(server_cid));
        fiber::net::TlsClientParam client_tls{};
        client_tls.min_version = 0x0304;
        client_tls.max_version = 0x0304;
        client_tls.alpn = kAlpn;
        client_tls.server_name = "localhost";
        ASSERT_TRUE(client.tls().init_client(client_tls, /*allow_insecure=*/true));
        auto client_driven = client.tls().drive_handshake();
        ASSERT_TRUE(client_driven || client_driven.error() == fiber::common::IoErr::WouldBlock);
        const auto hello = queued_crypto(client, fiber::quic::QuicEncryptionLevel::Initial);
        ASSERT_FALSE(hello.empty());

        fiber::quic::QuicConnection::Options server_options = fiber::test::quic_options();
        server_options.role = fiber::quic::QuicConnectionRole::Server;
        server_options.local_connection_id = server_cid;
        server_options.remote_connection_id = client_cid;
        server_options.original_destination_connection_id = server_cid;
        fiber::quic::QuicConnection server(fiber::test::quic_endpoint(), server_options);
        ASSERT_TRUE(server.init_initial_crypto(server_cid));
        ASSERT_TRUE(server.tls().init_server(server_tls));
        auto hello_chain = crypto_chain(hello);
        ASSERT_TRUE(server.tls().provide_crypto_data(fiber::quic::QuicEncryptionLevel::Initial, hello_chain));
        EXPECT_TRUE(hello_chain.empty());
        auto server_driven = server.tls().drive_handshake();
        ASSERT_TRUE(server_driven || server_driven.error() == fiber::common::IoErr::WouldBlock);
        ASSERT_FALSE(server.tls().handshake_done());
        ASSERT_FALSE(server.terminal_closing());

        // An incomplete message at 1-RTT (Finished header announcing 96 bytes,
        // 32 present), then bytes at the Handshake level below it.
        std::vector<std::uint8_t> partial{0x14, 0x00, 0x00, 0x60};
        partial.resize(partial.size() + 32, 0x42);
        auto partial_chain = crypto_chain(partial);
        ASSERT_TRUE(server.tls().provide_crypto_data(fiber::quic::QuicEncryptionLevel::Application, partial_chain));
        EXPECT_TRUE(partial_chain.empty());
        partial_chain = crypto_chain(partial);
        auto lower = server.tls().provide_crypto_data(fiber::quic::QuicEncryptionLevel::Handshake, partial_chain);
        EXPECT_EQ(partial_chain.readable_bytes(), partial.size());
        EXPECT_FALSE(lower.has_value());
        EXPECT_TRUE(server.terminal_closing());
        EXPECT_EQ(server.close_info().error_code, fiber::quic::quic_crypto_error_code(static_cast<std::uint8_t>(
                                                          fiber::tls::TlsAlertDesc::UnexpectedMessage)));
    });
}

TEST(QuicTlsSessionTest, PostHandshakeChainPreservesEngineTailBeforeLaterProvides) {
    with_server_flight([](auto &client, auto &flight, auto &tickets) {
        using fiber::quic::QuicEncryptionLevel;
        auto prefix = crypto_chain(std::span(kTicket).first(2));
        ASSERT_TRUE(flight.append_chain(std::move(prefix)));
        ASSERT_TRUE(client.tls().provide_crypto_data(QuicEncryptionLevel::Handshake, flight));
        EXPECT_TRUE(flight.empty());
        // No drive between provides: the engine's partial header must come first.
        auto rest = crypto_chain(std::span(kTicket).subspan(2));
        auto next = crypto_chain(kTicket);
        ASSERT_TRUE(rest.append_chain(std::move(next)));
        prefix = crypto_chain(std::span(kTicket).first(3));
        ASSERT_TRUE(rest.append_chain(std::move(prefix)));
        ASSERT_TRUE(client.tls().provide_crypto_data(QuicEncryptionLevel::Application, rest));
        EXPECT_TRUE(rest.empty());
        ASSERT_TRUE(client.tls().drive_handshake());
        ASSERT_EQ(tickets.size(), 2U);
        auto tail = crypto_chain(std::span(kTicket).subspan(3));
        ASSERT_TRUE(client.tls().provide_crypto_data(QuicEncryptionLevel::Application, tail));
        ASSERT_TRUE(client.tls().process_post_handshake());
        EXPECT_EQ(tickets, (std::vector<std::uint8_t>{0x42, 0x42, 0x42}));
        EXPECT_FALSE(client.terminal_closing());
    });
}

TEST(QuicTlsSessionTest, PostHandshakeChainHandlesEveryTicketSplit) {
    with_server_flight([](auto &client, auto &flight, auto &tickets) {
        using fiber::quic::QuicEncryptionLevel;
        ASSERT_TRUE(client.tls().provide_crypto_data(QuicEncryptionLevel::Handshake, flight));
        ASSERT_TRUE(client.tls().drive_handshake());
        for (std::size_t split = 1; split < kTicket.size(); ++split) {
            auto prefix = crypto_chain(std::span(kTicket).first(split));
            ASSERT_TRUE(client.tls().provide_crypto_data(QuicEncryptionLevel::Application, prefix));
            ASSERT_TRUE(client.tls().process_post_handshake());
            EXPECT_EQ(tickets.size(), split - 1);
            auto suffix = crypto_chain(std::span(kTicket).subspan(split));
            ASSERT_TRUE(client.tls().provide_crypto_data(QuicEncryptionLevel::Application, suffix));
            ASSERT_TRUE(client.tls().process_post_handshake());
            ASSERT_EQ(tickets.size(), split);
            EXPECT_EQ(tickets.back(), 0x42);
            EXPECT_FALSE(client.terminal_closing());
        }
    });
}

TEST(QuicTlsSessionTest, PostHandshakeChainRejectsOversizedInputAndEngineTail) {
    for (bool engine_tail: {false, true}) {
        with_server_flight([&](auto &client, auto &flight, auto &) {
            using fiber::quic::QuicEncryptionLevel;
            std::vector<std::uint8_t> oversized((64 * 1024) + 1, 0);
            auto input = crypto_chain(oversized);
            if (engine_tail) {
                ASSERT_TRUE(flight.append_chain(std::move(input)));
                ASSERT_TRUE(client.tls().provide_crypto_data(QuicEncryptionLevel::Handshake, flight));
                const auto result = client.tls().drive_handshake();
                ASSERT_FALSE(result);
                EXPECT_EQ(result.error(), fiber::common::IoErr::MessageTooLarge);
            } else {
                ASSERT_TRUE(client.tls().provide_crypto_data(QuicEncryptionLevel::Handshake, flight));
                ASSERT_TRUE(client.tls().drive_handshake());
                const auto result = client.tls().provide_crypto_data(QuicEncryptionLevel::Application, input);
                ASSERT_FALSE(result);
                EXPECT_EQ(result.error(), fiber::common::IoErr::MessageTooLarge);
                EXPECT_EQ(input.readable_bytes(), oversized.size());
            }
            EXPECT_TRUE(client.terminal_closing());
            EXPECT_EQ(client.tls().last_alert(), static_cast<std::uint8_t>(fiber::tls::TlsAlertDesc::DecodeError));
        });
    }
}

TEST(QuicTlsSessionTest, PostHandshakeChainRejectsLengthIncludingHeaderAndKeyUpdate) {
    for (const auto &wire: {std::vector<std::uint8_t>{4, 1, 0, 0}, std::vector<std::uint8_t>{24, 0, 0, 1, 0}}) {
        with_server_flight([&](auto &client, auto &flight, auto &) {
            using fiber::quic::QuicEncryptionLevel;
            ASSERT_TRUE(client.tls().provide_crypto_data(QuicEncryptionLevel::Handshake, flight));
            ASSERT_TRUE(client.tls().drive_handshake());
            auto input = crypto_chain(wire);
            ASSERT_TRUE(client.tls().provide_crypto_data(QuicEncryptionLevel::Application, input));
            EXPECT_FALSE(client.tls().process_post_handshake());
            EXPECT_TRUE(client.terminal_closing());
            EXPECT_EQ(client.tls().last_alert(),
                      static_cast<std::uint8_t>(wire[0] == 4 ? fiber::tls::TlsAlertDesc::DecodeError
                                                             : fiber::tls::TlsAlertDesc::UnexpectedMessage));
        });
    }
}

// Regression test for #10: a short malformed NewSessionTicket (body fails
// decode_new_session_ticket) must fail process_post_handshake() with Invalid
// and close the connection with DecodeError instead of returning success.
TEST(QuicTlsSessionTest, MalformedShortNewSessionTicketFailsProcessPostHandshake) {
    with_server_flight([](auto &client, auto &flight, auto &) {
        using fiber::quic::QuicEncryptionLevel;
        ASSERT_TRUE(client.tls().provide_crypto_data(QuicEncryptionLevel::Handshake, flight));
        ASSERT_TRUE(client.tls().drive_handshake());
        // HandshakeType::NewSessionTicket (4), body_len = 2 (truncated NST)
        // followed by a second valid-header byte sequence that must not run.
        const std::vector<std::uint8_t> malformed_nst{4, 0, 0, 2, 0x00, 0x00, 4, 0, 0, 2, 0x00, 0x00};
        auto input = crypto_chain(malformed_nst);
        ASSERT_TRUE(client.tls().provide_crypto_data(QuicEncryptionLevel::Application, input));
        const auto res = client.tls().process_post_handshake();
        ASSERT_FALSE(res);
        EXPECT_EQ(res.error(), fiber::common::IoErr::Invalid);
        EXPECT_TRUE(client.terminal_closing());
        EXPECT_EQ(client.tls().last_alert(), static_cast<std::uint8_t>(fiber::tls::TlsAlertDesc::DecodeError));
    });
}

// Friend of QuicTlsSession: the engine callback that latches a peer's
// transport-parameter parse result, driven with bytes of the test's choosing.
namespace fiber::quic {

struct QuicTlsSessionTestAccess {
    static void feed_peer_params(QuicTlsSession &session, std::span<const std::uint8_t> params) noexcept {
        session.on_quic_peer_params(params);
    }
    static bool handshake_engine_released(QuicTlsSession &session) noexcept {
        return session.handshake_base() == nullptr;
    }
};

} // namespace fiber::quic

namespace {

// A peer whose transport parameters fail to parse makes the engine callback
// latch the parse error on the handshake state and defer the close to the next
// drive_handshake(). close() releases that state synchronously, so the deferred
// close must take the error out first: reading it afterwards was a
// heap-use-after-free on both roles for any peer sending malformed transport
// parameters (found by quic_client_fuzzer and quic_endpoint_fuzzer).
TEST(QuicTlsSessionTest, InvalidPeerTransportParamsReportsParseErrorAcrossClose) {
    // A duplicated zero-length parameter: rejected for either owner.
    const std::array<std::uint8_t, 4> malformed{
            static_cast<std::uint8_t>(fiber::quic::kQuicTpDisableActiveMigration),
            0,
            static_cast<std::uint8_t>(fiber::quic::kQuicTpDisableActiveMigration),
            0,
    };
    const auto expect_deferred_close = [&](fiber::quic::QuicConnection &endpoint) {
        fiber::quic::QuicTlsSession &session = endpoint.tls();
        ASSERT_FALSE(fiber::quic::QuicTlsSessionTestAccess::handshake_engine_released(session));
        ASSERT_NE(endpoint.state(), fiber::quic::QuicConnectionState::Closing);

        fiber::quic::QuicTlsSessionTestAccess::feed_peer_params(session, malformed);
        auto driven = session.drive_handshake();

        ASSERT_FALSE(driven.has_value());
        EXPECT_EQ(driven.error(), fiber::common::IoErr::Invalid);
        // The close ran, and it is what released the engine.
        EXPECT_EQ(endpoint.state(), fiber::quic::QuicConnectionState::Closing);
        EXPECT_TRUE(fiber::quic::QuicTlsSessionTestAccess::handshake_engine_released(session));
    };

    // Server: the client's parameters failed to parse; the first drive closes.
    with_handshake_pair([&](fiber::quic::QuicConnection & /*client*/, fiber::quic::QuicConnection &server,
                            std::vector<std::uint8_t> & /*tickets*/) { expect_deferred_close(server); },
                        HandshakeStage::ServerSawHello);
    // Client: the server's parameters failed to parse.
    with_handshake_pair([&](fiber::quic::QuicConnection &client, fiber::quic::QuicConnection & /*server*/,
                            std::vector<std::uint8_t> & /*tickets*/) { expect_deferred_close(client); });
}

// Encodes a client Handshake packet carrying `payload` and feeds it to `server`.
fiber::common::IoResult<fiber::quic::QuicPacketProcessResult>
deliver_client_handshake_packet(fiber::quic::QuicConnection &client, fiber::quic::QuicConnection &server,
                                std::span<const std::uint8_t> payload, std::uint32_t frame_count) {
    fiber::quic::QuicPacketEncodeSpec spec{};
    spec.level = fiber::quic::QuicEncryptionLevel::Handshake;
    spec.dcid = client.remote_connection_id();
    spec.payload = payload.data();
    spec.payload_len = payload.size();
    spec.payload_frame_count = frame_count;
    spec.payload_ack_eliciting = true;
    std::array<std::uint8_t, 512> datagram{};
    std::array<std::uint8_t, 512> encode_plaintext{};
    auto encoded = fiber::quic::quic_encode_packet(
            client, spec, {.data = encode_plaintext.data(), .capacity = encode_plaintext.size()}, datagram.data(),
            datagram.size());
    if (!encoded) {
        return std::unexpected(encoded.error());
    }

    fiber::quic::QuicReceivedDatagram received{};
    received.data = datagram.data();
    received.len = encoded->packet_len;
    received.peer = {fiber::net::IpAddress::loopback_v4(), 4433};
    received.local = {fiber::net::IpAddress::loopback_v4(), 8443};
    received.received_at = std::chrono::steady_clock::now();
    return fiber::quic::quic_process_datagram(server, received,
                                              static_cast<std::uint8_t>(client.remote_connection_id().size()));
}

} // namespace

// A server drops its Handshake keys when the client's Finished completes the
// handshake (RFC 9001 §4.9.2). The client's ACK of the server's Handshake
// flight rides in that same packet, and a retransmission puts the retransmitted
// CRYPTO ahead of the ACK. Deferring the Handshake space discard until the end
// of the packet's frame loop lets the trailing ACK run against the live space
// (preserving RTT/validation) and lets the rest of the packet — Initial space
// discard and path validation — run to completion (picoquic × handshakeloss /
// handshakecorruption, interop runner, 30 % loss).
TEST(QuicTlsSessionTest, ServerFinishesHandshakeWhenAckTrailsFinishedInSamePacket) {
    with_handshake_pair([](fiber::quic::QuicConnection &client, fiber::quic::QuicConnection &server,
                           std::vector<std::uint8_t> & /*tickets*/) {
        using fiber::quic::QuicEncryptionLevel;
        auto flight = crypto_chain(queued_crypto(server, QuicEncryptionLevel::Handshake));
        ASSERT_NE(flight.readable_bytes(), 0U);
        // Simulate that the server transmitted Handshake packet #0 carrying its
        // flight, so the client's trailing ACK(largest=0) acknowledges a sent
        // packet rather than violating RFC 9000 §13.1.
        auto *server_hs = server.find_packet_number_space(QuicEncryptionLevel::Handshake);
        ASSERT_NE(server_hs, nullptr);
        server_hs->next_packet_number = 1;

        ASSERT_TRUE(client.tls().provide_crypto_data(QuicEncryptionLevel::Handshake, flight));
        const auto finished = queued_crypto(client, QuicEncryptionLevel::Handshake);
        ASSERT_FALSE(finished.empty());

        // CRYPTO(offset 0, Finished) then ACK(largest 0): the frame order of a
        // retransmitted client Finished, sent as one Handshake packet.
        ASSERT_LT(finished.size(), 64U);
        std::vector<std::uint8_t> payload{0x06, 0x00, static_cast<std::uint8_t>(finished.size())};
        payload.insert(payload.end(), finished.begin(), finished.end());
        payload.insert(payload.end(), {0x02, 0x00, 0x00, 0x00, 0x00});

        ASSERT_NE(server.find_packet_number_space(QuicEncryptionLevel::Initial), nullptr);
        ASSERT_NE(server.find_packet_number_space(QuicEncryptionLevel::Handshake), nullptr);
        auto result = deliver_client_handshake_packet(client, server, payload, 2);
        ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());

        // The whole packet ran to completion: trailing ACK processed, handshake
        // over, both handshake number spaces gone, and the path validated
        // (which lifts the anti-amplification limit).
        EXPECT_TRUE(result->processed_ack);
        EXPECT_TRUE(server.tls().handshake_done());
        EXPECT_TRUE(server.handshake_confirmed());
        EXPECT_TRUE(result->handshake_confirmed);
        EXPECT_EQ(server.find_packet_number_space(QuicEncryptionLevel::Initial), nullptr);
        EXPECT_EQ(server.find_packet_number_space(QuicEncryptionLevel::Handshake), nullptr);
        ASSERT_NE(result->path, nullptr);
        EXPECT_TRUE(result->path->validated);
    });
}

// A duplicate CRYPTO frame trailing the client's Finished in the same Handshake
// packet must be deduplicated against the still-live Handshake space rather
// than aborting the packet with NotFound and skipping Initial discard and path
// validation.
TEST(QuicTlsSessionTest, ServerFinishesHandshakeWhenDuplicateCryptoTrailsFinishedInSamePacket) {
    with_handshake_pair([](fiber::quic::QuicConnection &client, fiber::quic::QuicConnection &server,
                           std::vector<std::uint8_t> & /*tickets*/) {
        using fiber::quic::QuicEncryptionLevel;
        auto flight = crypto_chain(queued_crypto(server, QuicEncryptionLevel::Handshake));
        ASSERT_NE(flight.readable_bytes(), 0U);
        ASSERT_TRUE(client.tls().provide_crypto_data(QuicEncryptionLevel::Handshake, flight));
        const auto finished = queued_crypto(client, QuicEncryptionLevel::Handshake);
        ASSERT_FALSE(finished.empty());
        ASSERT_LT(finished.size(), 64U);

        std::vector<std::uint8_t> payload;
        for (int i = 0; i < 2; ++i) {
            payload.push_back(0x06);
            payload.push_back(0x00);
            payload.push_back(static_cast<std::uint8_t>(finished.size()));
            payload.insert(payload.end(), finished.begin(), finished.end());
        }

        auto result = deliver_client_handshake_packet(client, server, payload, 2);
        ASSERT_TRUE(result.has_value()) << static_cast<int>(result.error());
        EXPECT_TRUE(server.tls().handshake_done());
        EXPECT_TRUE(server.handshake_confirmed());
        EXPECT_TRUE(result->handshake_confirmed);
        EXPECT_EQ(server.find_packet_number_space(QuicEncryptionLevel::Initial), nullptr);
        EXPECT_EQ(server.find_packet_number_space(QuicEncryptionLevel::Handshake), nullptr);
        ASSERT_NE(result->path, nullptr);
        EXPECT_TRUE(result->path->validated);
    });
}

// New (non-duplicate) Handshake-level CRYPTO bytes arriving after the client's
// Finished in the same packet violate RFC 9001 §4.1.3 and must close with
// CRYPTO_ERROR(unexpected_message) rather than leaking into 1-RTT post-handshake
// processing.
TEST(QuicTlsSessionTest, ServerRejectsUnexpectedCryptoBytesTrailingFinishedInSamePacket) {
    with_handshake_pair([](fiber::quic::QuicConnection &client, fiber::quic::QuicConnection &server,
                           std::vector<std::uint8_t> & /*tickets*/) {
        using fiber::quic::QuicEncryptionLevel;
        auto flight = crypto_chain(queued_crypto(server, QuicEncryptionLevel::Handshake));
        ASSERT_NE(flight.readable_bytes(), 0U);
        ASSERT_TRUE(client.tls().provide_crypto_data(QuicEncryptionLevel::Handshake, flight));
        const auto finished = queued_crypto(client, QuicEncryptionLevel::Handshake);
        ASSERT_FALSE(finished.empty());
        ASSERT_LT(finished.size(), 64U);

        std::vector<std::uint8_t> payload{0x06, 0x00, static_cast<std::uint8_t>(finished.size())};
        payload.insert(payload.end(), finished.begin(), finished.end());
        // Trailing Handshake CRYPTO frame at offset = finished.size() with 4 extra bytes.
        payload.insert(payload.end(), {0x06, static_cast<std::uint8_t>(finished.size()), 0x04, 0x04, 0x00, 0x00, 0x00});

        auto result = deliver_client_handshake_packet(client, server, payload, 2);
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), fiber::common::IoErr::Invalid);
        EXPECT_EQ(server.state(), fiber::quic::QuicConnectionState::Closing);
        EXPECT_EQ(server.close_info().error_code,
                  0x0100U | static_cast<std::uint64_t>(fiber::tls::TlsAlertDesc::UnexpectedMessage));
    });
}

// When on_quic_add_data fails inside the TLS engine (feed_quic), it must not
// close the connection re-entrantly (which destroys the active engine on the
// call stack). Instead the engine unwinds with internal_error, and the next
// drive_handshake() closes and releases the handshake state cleanly.
TEST(QuicTlsSessionTest, OnQuicAddDataFailureUnwindsEngineBeforeClosing) {
    with_handshake_pair([](fiber::quic::QuicConnection &client, fiber::quic::QuicConnection &server,
                           std::vector<std::uint8_t> & /*tickets*/) {
        using fiber::quic::QuicEncryptionLevel;
        auto flight = crypto_chain(queued_crypto(server, QuicEncryptionLevel::Handshake));
        ASSERT_NE(flight.readable_bytes(), 0U);

        // Make on_quic_add_data(Handshake) fail when the client tries to emit
        // its Finished during provide_crypto_data() -> feed_quic().
        client.mark_packet_number_space_discarded(QuicEncryptionLevel::Handshake);

        auto provided = client.tls().provide_crypto_data(QuicEncryptionLevel::Handshake, flight);
        ASSERT_TRUE(provided.has_value());
        EXPECT_NE(client.state(), fiber::quic::QuicConnectionState::Closing);
        EXPECT_FALSE(fiber::quic::QuicTlsSessionTestAccess::handshake_engine_released(client.tls()));

        auto driven = client.tls().drive_handshake();
        ASSERT_FALSE(driven.has_value());
        EXPECT_EQ(driven.error(), fiber::common::IoErr::Invalid);
        EXPECT_EQ(client.state(), fiber::quic::QuicConnectionState::Closing);
        EXPECT_TRUE(fiber::quic::QuicTlsSessionTestAccess::handshake_engine_released(client.tls()));
        EXPECT_EQ(client.close_info().error_code,
                  0x0100U | static_cast<std::uint64_t>(fiber::tls::TlsAlertDesc::InternalError));
    });
}

TEST(QuicTlsSessionTest, SessionFootprintExcludesHandshakeStaging) {
    // Handshake-only staging buffers live inside the role-specific handshake
    // allocation, post-handshake state is lazily allocated out-of-line, and
    // steady-state ALPN/SNI use 64-byte compact SBO storage.
    EXPECT_LE(sizeof(fiber::quic::QuicTlsSession), 128U);
}

TEST(QuicTlsSessionTest, TerminalFailureReleasesHandshakeStateAndLatchesError) {
    ::fiber::test::run_in_quic_loop([](::fiber::mem::IoBufNodePool &) {
        fiber::net::TlsCredentialOptions credential_options{};
        credential_options.certificate_chain =
                fiber::net::TlsPemSource::from_content(fiber::test::kQuicTestCertificatePem);
        credential_options.private_key = fiber::net::TlsPemSource::from_content(fiber::test::kQuicTestPrivateKeyPem);
        auto credential = fiber::net::TlsCredential::create(credential_options);
        ASSERT_TRUE(credential.has_value());
        ASSERT_EQ(credential->use_count(), 1U);

        fiber::net::TlsServerParam server_tls{};
        server_tls.configure_callback = [](void *ctx, fiber::net::TlsServerHandshakeConfig &config,
                                           const fiber::tls::TlsClientHelloView &) noexcept {
            return config.add_credential(*static_cast<const fiber::net::TlsCredential *>(ctx));
        };
        server_tls.configure_ctx = &*credential;
        server_tls.min_version = 0x0304;
        server_tls.max_version = 0x0304;
        server_tls.alpn = kAlpn;

        const auto client_cid = cid(0x20);
        const auto server_cid = cid(0x50);

        fiber::quic::QuicConnection::Options client_options = fiber::test::quic_options();
        client_options.role = fiber::quic::QuicConnectionRole::Client;
        client_options.local_connection_id = client_cid;
        client_options.remote_connection_id = server_cid;
        client_options.original_destination_connection_id = server_cid;
        fiber::quic::QuicConnection client(fiber::test::quic_endpoint(), client_options);
        ASSERT_TRUE(client.init_initial_crypto(server_cid));
        fiber::net::TlsClientParam client_tls{};
        client_tls.min_version = 0x0304;
        client_tls.max_version = 0x0304;
        client_tls.alpn = kAlpn;
        client_tls.server_name = "localhost";
        ASSERT_TRUE(client.tls().init_client(client_tls, /*allow_insecure=*/true));
        auto client_driven = client.tls().drive_handshake();
        ASSERT_TRUE(client_driven || client_driven.error() == fiber::common::IoErr::WouldBlock);
        const auto hello = queued_crypto(client, fiber::quic::QuicEncryptionLevel::Initial);
        ASSERT_FALSE(hello.empty());

        fiber::quic::QuicConnection::Options server_options = fiber::test::quic_options();
        server_options.role = fiber::quic::QuicConnectionRole::Server;
        server_options.local_connection_id = server_cid;
        server_options.remote_connection_id = client_cid;
        server_options.original_destination_connection_id = server_cid;
        fiber::quic::QuicConnection server(fiber::test::quic_endpoint(), server_options);
        ASSERT_TRUE(server.init_initial_crypto(server_cid));
        ASSERT_TRUE(server.tls().init_server(server_tls));

        auto hello_chain = crypto_chain(hello);
        ASSERT_TRUE(server.tls().provide_crypto_data(fiber::quic::QuicEncryptionLevel::Initial, hello_chain));
        auto server_driven = server.tls().drive_handshake();
        ASSERT_FALSE(server_driven);
        EXPECT_EQ(server_driven.error(), fiber::common::IoErr::WouldBlock);
        EXPECT_EQ(credential->use_count(), 2U);

        // Bogus Handshake message (ClientHello where Finished is expected) drives
        // the server engine into terminal failure.
        const std::array<std::uint8_t, 5> bogus{1, 0, 0, 1, 0};
        auto bogus_chain = crypto_chain(bogus);
        ASSERT_TRUE(server.tls().provide_crypto_data(fiber::quic::QuicEncryptionLevel::Handshake, bogus_chain));
        auto failed = server.tls().drive_handshake();
        ASSERT_FALSE(failed);
        EXPECT_EQ(failed.error(), fiber::common::IoErr::Invalid);
        EXPECT_EQ(credential->use_count(), 1U);
        EXPECT_TRUE(server.tls().initialized());
        EXPECT_FALSE(server.tls().handshake_done());

        // Subsequent calls after release stay terminal without re-initializing.
        auto reinit = server.tls().init_server(server_tls);
        ASSERT_FALSE(reinit);
        EXPECT_EQ(reinit.error(), fiber::common::IoErr::Already);

        auto redrive = server.tls().drive_handshake();
        ASSERT_FALSE(redrive);
        EXPECT_EQ(redrive.error(), fiber::common::IoErr::Invalid);

        auto extra = crypto_chain(bogus);
        auto reprovide = server.tls().provide_crypto_data(fiber::quic::QuicEncryptionLevel::Handshake, extra);
        ASSERT_FALSE(reprovide);
        EXPECT_EQ(reprovide.error(), fiber::common::IoErr::Invalid);
    });
}

TEST(QuicTlsSessionTest, ServerHandshakeFlightCoalescesIntoSingleCryptoFrame) {
    ::fiber::test::run_in_quic_loop([](::fiber::mem::IoBufNodePool &) {
        fiber::net::TlsCredentialOptions credential_options{};
        credential_options.certificate_chain =
                fiber::net::TlsPemSource::from_content(fiber::test::kQuicTestCertificatePem);
        credential_options.private_key = fiber::net::TlsPemSource::from_content(fiber::test::kQuicTestPrivateKeyPem);
        auto credential = fiber::net::TlsCredential::create(credential_options);
        ASSERT_TRUE(credential.has_value());

        fiber::net::TlsServerParam server_tls{};
        server_tls.configure_callback = &fiber::net::configure_tls_with_credential;
        server_tls.configure_ctx = &*credential;
        server_tls.min_version = 0x0304;
        server_tls.max_version = 0x0304;
        server_tls.alpn = kAlpn;

        const auto client_cid = cid(0x30);
        const auto server_cid = cid(0x60);

        fiber::quic::QuicConnection::Options client_options = fiber::test::quic_options();
        client_options.role = fiber::quic::QuicConnectionRole::Client;
        client_options.local_connection_id = client_cid;
        client_options.remote_connection_id = server_cid;
        client_options.original_destination_connection_id = server_cid;
        fiber::quic::QuicConnection client(fiber::test::quic_endpoint(), client_options);
        ASSERT_TRUE(client.init_initial_crypto(server_cid));
        fiber::net::TlsClientParam client_tls{};
        client_tls.min_version = 0x0304;
        client_tls.max_version = 0x0304;
        client_tls.alpn = kAlpn;
        client_tls.server_name = "localhost";
        ASSERT_TRUE(client.tls().init_client(client_tls, /*allow_insecure=*/true));
        auto client_driven = client.tls().drive_handshake();
        ASSERT_TRUE(client_driven || client_driven.error() == fiber::common::IoErr::WouldBlock);
        const auto hello = queued_crypto(client, fiber::quic::QuicEncryptionLevel::Initial);
        ASSERT_FALSE(hello.empty());

        fiber::quic::QuicConnection::Options server_options = fiber::test::quic_options();
        server_options.role = fiber::quic::QuicConnectionRole::Server;
        server_options.local_connection_id = server_cid;
        server_options.remote_connection_id = client_cid;
        server_options.original_destination_connection_id = client_cid;
        fiber::quic::QuicConnection server(fiber::test::quic_endpoint(), server_options);
        ASSERT_TRUE(server.init_initial_crypto(server_cid));
        ASSERT_TRUE(server.tls().init_server(server_tls));

        auto hello_chain = crypto_chain(hello);
        ASSERT_TRUE(server.tls().provide_crypto_data(fiber::quic::QuicEncryptionLevel::Initial, hello_chain));
        auto server_driven = server.tls().drive_handshake();
        ASSERT_FALSE(server_driven);
        EXPECT_EQ(server_driven.error(), fiber::common::IoErr::WouldBlock);

        // EE + Cert + CV + Fin at Handshake level coalesce into a single CRYPTO frame.
        auto *hs_space = server.find_packet_number_space(fiber::quic::QuicEncryptionLevel::Handshake);
        ASSERT_NE(hs_space, nullptr);
        std::size_t crypto_frames = 0;
        std::size_t total_bytes = 0;
        for (const fiber::quic::QuicOutputFrame *f = hs_space->pending_frames.front(); f != nullptr;
             f = hs_space->pending_frames.next_of(*f)) {
            if (f->type == fiber::quic::QuicFrameType::Crypto) {
                ++crypto_frames;
                total_bytes += f->data.readable();
            }
        }
        EXPECT_EQ(1U, crypto_frames);
        EXPECT_GT(total_bytes, 100U);
    });
}

TEST(QuicTlsSessionTest, CloseAndDrainReleaseActiveHandshakeEngineImmediately) {
    ::fiber::test::run_in_quic_loop([](::fiber::mem::IoBufNodePool &) {
        fiber::net::TlsCredentialOptions credential_options{};
        credential_options.certificate_chain =
                fiber::net::TlsPemSource::from_content(fiber::test::kQuicTestCertificatePem);
        credential_options.private_key = fiber::net::TlsPemSource::from_content(fiber::test::kQuicTestPrivateKeyPem);
        auto credential = fiber::net::TlsCredential::create(credential_options);
        ASSERT_TRUE(credential.has_value());

        fiber::net::TlsServerParam server_tls{};
        server_tls.configure_callback = [](void *ctx, fiber::net::TlsServerHandshakeConfig &config,
                                           const fiber::tls::TlsClientHelloView &) noexcept {
            return config.add_credential(*static_cast<const fiber::net::TlsCredential *>(ctx));
        };
        server_tls.configure_ctx = &*credential;
        server_tls.min_version = 0x0304;
        server_tls.max_version = 0x0304;
        server_tls.alpn = kAlpn;

        const auto client_cid = cid(0x31);
        const auto server_cid = cid(0x61);

        fiber::quic::QuicConnection::Options client_options = fiber::test::quic_options();
        client_options.role = fiber::quic::QuicConnectionRole::Client;
        client_options.local_connection_id = client_cid;
        client_options.remote_connection_id = server_cid;
        client_options.original_destination_connection_id = server_cid;
        fiber::quic::QuicConnection client(fiber::test::quic_endpoint(), client_options);
        ASSERT_TRUE(client.init_initial_crypto(server_cid));
        fiber::net::TlsClientParam client_tls{};
        client_tls.min_version = 0x0304;
        client_tls.max_version = 0x0304;
        client_tls.alpn = kAlpn;
        client_tls.server_name = "localhost";
        ASSERT_TRUE(client.tls().init_client(client_tls, /*allow_insecure=*/true));
        auto client_driven = client.tls().drive_handshake();
        ASSERT_TRUE(client_driven || client_driven.error() == fiber::common::IoErr::WouldBlock);
        const auto hello = queued_crypto(client, fiber::quic::QuicEncryptionLevel::Initial);
        ASSERT_FALSE(hello.empty());

        for (const bool drain: {false, true}) {
            fiber::quic::QuicConnection::Options server_options = fiber::test::quic_options();
            server_options.role = fiber::quic::QuicConnectionRole::Server;
            server_options.local_connection_id = server_cid;
            server_options.remote_connection_id = client_cid;
            server_options.original_destination_connection_id = server_cid;
            fiber::quic::QuicConnection server(fiber::test::quic_endpoint(), server_options);
            ASSERT_TRUE(server.init_initial_crypto(server_cid));
            ASSERT_TRUE(server.tls().init_server(server_tls));

            auto hello_chain = crypto_chain(hello);
            ASSERT_TRUE(server.tls().provide_crypto_data(fiber::quic::QuicEncryptionLevel::Initial, hello_chain));
            auto server_driven = server.tls().drive_handshake();
            ASSERT_FALSE(server_driven);
            EXPECT_EQ(server_driven.error(), fiber::common::IoErr::WouldBlock);
            EXPECT_EQ(credential->use_count(), 2U);

            if (drain) {
                server.begin_draining(fiber::quic::QuicErrorCode::NoError);
            } else {
                server.close(fiber::quic::QuicErrorCode::NoError);
            }

            EXPECT_EQ(credential->use_count(), 1U);
            EXPECT_TRUE(server.tls().initialized());
            EXPECT_FALSE(server.tls().handshake_done());
            EXPECT_EQ(server.tls().server_name(), "localhost");

            auto reinit = server.tls().init_server(server_tls);
            ASSERT_FALSE(reinit);
            EXPECT_EQ(reinit.error(), fiber::common::IoErr::Already);

            auto redrive = server.tls().drive_handshake();
            ASSERT_FALSE(redrive);
            EXPECT_EQ(redrive.error(), fiber::common::IoErr::Canceled);
        }
    });
}
