#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <vector>

#include "quic/QuicTransportCodec.h"
#include "quic/QuicTransportParamsCodec.h"

namespace {

fiber::quic::QuicConnectionId cid_from(std::initializer_list<std::uint8_t> bytes) {
    auto cid = fiber::quic::QuicConnectionId::from_bytes(bytes.begin(), bytes.size());
    EXPECT_TRUE(cid.has_value());
    return cid.value_or(fiber::quic::QuicConnectionId{});
}

} // namespace

TEST(QuicTransportParamsCodecTest, ServerParamsRoundTrip) {
    fiber::quic::QuicTransportParams params{};
    params.max_idle_timeout = 30000;
    params.max_udp_payload_size = 1400;
    params.initial_max_data = 65536;
    params.initial_max_stream_data_bidi_local = 4096;
    params.initial_max_stream_data_bidi_remote = 8192;
    params.initial_max_stream_data_uni = 2048;
    params.initial_max_streams_bidi = 64;
    params.initial_max_streams_uni = 16;
    params.ack_delay_exponent = 4;
    params.max_ack_delay = 20;
    params.active_connection_id_limit = 4;
    params.disable_active_migration = true;
    params.has_original_destination_connection_id = true;
    params.original_destination_connection_id = cid_from({0x01, 0x02, 0x03, 0x04});
    params.has_initial_source_connection_id = true;
    params.initial_source_connection_id = cid_from({0x11, 0x12});
    params.has_retry_source_connection_id = true;
    params.retry_source_connection_id = cid_from({0x21, 0x22, 0x23});
    params.has_stateless_reset_token = true;
    for (std::size_t i = 0; i < fiber::quic::kStatelessResetTokenLength; ++i) {
        params.stateless_reset_token[i] = static_cast<std::uint8_t>(0x80 + i);
    }
    params.has_preferred_address = true;
    params.preferred_address.ipv4 = {fiber::net::IpAddress::v4({192, 0, 2, 10}), 8443};
    params.preferred_address.ipv6 = {
            fiber::net::IpAddress::v6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}), 9443};
    params.preferred_address.connection_id = cid_from({0x31, 0x32, 0x33, 0x34});
    for (std::size_t i = 0; i < fiber::quic::kStatelessResetTokenLength; ++i) {
        params.preferred_address.stateless_reset_token[i] = static_cast<std::uint8_t>(0xa0 + i);
    }

    std::array<std::uint8_t, 512> buf{};
    fiber::quic::QuicWriteCursor out(buf.data(), buf.size());
    std::size_t zero_rtt_len = 0;

    auto written = fiber::quic::quic_create_transport_params(fiber::quic::QuicTransportParamOwner::Server, &out, params,
                                                             &zero_rtt_len);

    ASSERT_TRUE(written.has_value());
    EXPECT_EQ(*written, out.offset());
    EXPECT_GT(zero_rtt_len, 0U);
    EXPECT_LT(zero_rtt_len, *written);

    fiber::quic::QuicReadCursor zero_rtt_in(buf.data(), zero_rtt_len);
    fiber::quic::QuicTransportParams zero_rtt{};
    auto zero_rtt_read = fiber::quic::quic_parse_transport_params(fiber::quic::QuicTransportParamOwner::Server,
                                                                  zero_rtt_in, zero_rtt);

    ASSERT_TRUE(zero_rtt_read.has_value());
    EXPECT_EQ(zero_rtt.initial_max_data, params.initial_max_data);
    EXPECT_EQ(zero_rtt.initial_max_stream_data_bidi_local, params.initial_max_stream_data_bidi_local);
    EXPECT_EQ(zero_rtt.initial_max_stream_data_bidi_remote, params.initial_max_stream_data_bidi_remote);
    EXPECT_EQ(zero_rtt.initial_max_stream_data_uni, params.initial_max_stream_data_uni);
    EXPECT_EQ(zero_rtt.initial_max_streams_bidi, params.initial_max_streams_bidi);
    EXPECT_EQ(zero_rtt.initial_max_streams_uni, params.initial_max_streams_uni);
    EXPECT_EQ(zero_rtt.max_idle_timeout, params.max_idle_timeout);
    EXPECT_EQ(zero_rtt.max_udp_payload_size, params.max_udp_payload_size);
    EXPECT_EQ(zero_rtt.active_connection_id_limit, params.active_connection_id_limit);
    EXPECT_TRUE(zero_rtt.disable_active_migration);
    EXPECT_EQ(zero_rtt.ack_delay_exponent, 3U);
    EXPECT_EQ(zero_rtt.max_ack_delay, 25U);
    EXPECT_FALSE(zero_rtt.has_initial_source_connection_id);
    EXPECT_FALSE(zero_rtt.has_original_destination_connection_id);
    EXPECT_FALSE(zero_rtt.has_retry_source_connection_id);
    EXPECT_FALSE(zero_rtt.has_stateless_reset_token);
    EXPECT_FALSE(zero_rtt.has_preferred_address);

    fiber::quic::QuicReadCursor in(buf.data(), out.offset());
    fiber::quic::QuicTransportParams parsed{};
    auto read = fiber::quic::quic_parse_transport_params(fiber::quic::QuicTransportParamOwner::Server, in, parsed);

    ASSERT_TRUE(read.has_value());
    EXPECT_EQ(parsed.max_idle_timeout, params.max_idle_timeout);
    EXPECT_EQ(parsed.max_udp_payload_size, params.max_udp_payload_size);
    EXPECT_EQ(parsed.initial_max_data, params.initial_max_data);
    EXPECT_EQ(parsed.initial_max_stream_data_bidi_local, params.initial_max_stream_data_bidi_local);
    EXPECT_EQ(parsed.initial_max_stream_data_bidi_remote, params.initial_max_stream_data_bidi_remote);
    EXPECT_EQ(parsed.initial_max_stream_data_uni, params.initial_max_stream_data_uni);
    EXPECT_EQ(parsed.initial_max_streams_bidi, params.initial_max_streams_bidi);
    EXPECT_EQ(parsed.initial_max_streams_uni, params.initial_max_streams_uni);
    EXPECT_EQ(parsed.ack_delay_exponent, params.ack_delay_exponent);
    EXPECT_EQ(parsed.max_ack_delay, params.max_ack_delay);
    EXPECT_EQ(parsed.active_connection_id_limit, params.active_connection_id_limit);
    EXPECT_TRUE(parsed.disable_active_migration);
    EXPECT_TRUE(parsed.has_original_destination_connection_id);
    EXPECT_EQ(parsed.original_destination_connection_id.size(), params.original_destination_connection_id.size());
    EXPECT_TRUE(parsed.has_initial_source_connection_id);
    EXPECT_EQ(parsed.initial_source_connection_id.size(), params.initial_source_connection_id.size());
    EXPECT_TRUE(parsed.has_retry_source_connection_id);
    EXPECT_EQ(parsed.retry_source_connection_id.size(), params.retry_source_connection_id.size());
    EXPECT_TRUE(parsed.has_stateless_reset_token);
    EXPECT_EQ(parsed.stateless_reset_token[3], params.stateless_reset_token[3]);
    ASSERT_TRUE(parsed.has_preferred_address);
    EXPECT_EQ(parsed.preferred_address.ipv4.port(), 8443);
    EXPECT_EQ(parsed.preferred_address.ipv4.ip().v4_bytes(), params.preferred_address.ipv4.ip().v4_bytes());
    EXPECT_EQ(parsed.preferred_address.ipv6.port(), 9443);
    EXPECT_EQ(parsed.preferred_address.ipv6.ip().v6_bytes(), params.preferred_address.ipv6.ip().v6_bytes());
    EXPECT_EQ(parsed.preferred_address.connection_id.size(), 4U);
    EXPECT_EQ(parsed.preferred_address.stateless_reset_token[5], 0xa5);
}

TEST(QuicTransportParamsCodecTest, RejectsPreferredAddressWithEmptyConnectionId) {
    fiber::quic::QuicTransportParams params{};
    params.has_preferred_address = true;
    std::array<std::uint8_t, 256> buf{};
    fiber::quic::QuicWriteCursor out(buf.data(), buf.size());

    auto written =
            fiber::quic::quic_create_transport_params(fiber::quic::QuicTransportParamOwner::Server, &out, params);

    EXPECT_FALSE(written.has_value());
    EXPECT_EQ(written.error(), fiber::common::IoErr::Invalid);
}

TEST(QuicTransportParamsCodecTest, RejectsServerOnlyParamsFromClient) {
    const std::array<std::uint8_t, 4> bytes{
            static_cast<std::uint8_t>(fiber::quic::kQuicTpStatelessResetToken),
            fiber::quic::kStatelessResetTokenLength,
            0,
            0,
    };
    fiber::quic::QuicReadCursor in(bytes.data(), bytes.size());
    fiber::quic::QuicTransportParams parsed{};

    auto read = fiber::quic::quic_parse_transport_params(fiber::quic::QuicTransportParamOwner::Client, in, parsed);

    EXPECT_FALSE(read.has_value());
}

TEST(QuicTransportParamsCodecTest, SkipsUnknownTransportParam) {
    std::array<std::uint8_t, 8> buf{};
    fiber::quic::QuicWriteCursor out(buf.data(), buf.size());
    ASSERT_TRUE(fiber::quic::quic_write_varint(out, 0x20).has_value());
    ASSERT_TRUE(fiber::quic::quic_write_varint(out, 1).has_value());
    ASSERT_TRUE(out.write_u8(0xaa).has_value());

    fiber::quic::QuicReadCursor in(buf.data(), out.offset());
    fiber::quic::QuicTransportParams parsed{};
    auto read = fiber::quic::quic_parse_transport_params(fiber::quic::QuicTransportParamOwner::Client, in, parsed);

    EXPECT_TRUE(read.has_value());
}

TEST(QuicTransportParamsCodecTest, RejectsDuplicateValueParam) {
    std::array<std::uint8_t, 16> buf{};
    fiber::quic::QuicWriteCursor out(buf.data(), buf.size());
    for (const std::uint64_t value: {1U, 2U}) {
        ASSERT_TRUE(fiber::quic::quic_write_varint(out, fiber::quic::kQuicTpInitialMaxData).has_value());
        ASSERT_TRUE(fiber::quic::quic_write_varint(out, 1).has_value());
        ASSERT_TRUE(fiber::quic::quic_write_varint(out, value).has_value());
    }

    fiber::quic::QuicReadCursor in(buf.data(), out.offset());
    fiber::quic::QuicTransportParams parsed{};
    auto read = fiber::quic::quic_parse_transport_params(fiber::quic::QuicTransportParamOwner::Client, in, parsed);

    EXPECT_FALSE(read.has_value());
    EXPECT_EQ(read.error(), fiber::common::IoErr::Invalid);
}

TEST(QuicTransportParamsCodecTest, RejectsDuplicateEmptyParam) {
    const std::array<std::uint8_t, 4> bytes{
            static_cast<std::uint8_t>(fiber::quic::kQuicTpDisableActiveMigration),
            0,
            static_cast<std::uint8_t>(fiber::quic::kQuicTpDisableActiveMigration),
            0,
    };
    fiber::quic::QuicReadCursor in(bytes.data(), bytes.size());
    fiber::quic::QuicTransportParams parsed{};

    auto read = fiber::quic::quic_parse_transport_params(fiber::quic::QuicTransportParamOwner::Client, in, parsed);

    EXPECT_FALSE(read.has_value());
    EXPECT_EQ(read.error(), fiber::common::IoErr::Invalid);
}

TEST(QuicTransportParamsCodecTest, RejectsInitialMaxStreamsAboveProtocolLimit) {
    fiber::quic::QuicTransportParams params{};
    params.initial_max_streams_bidi = fiber::quic::kQuicMaxStreamLimit + 1;

    std::array<std::uint8_t, 64> buf{};
    fiber::quic::QuicWriteCursor out(buf.data(), buf.size());
    auto written =
            fiber::quic::quic_create_transport_params(fiber::quic::QuicTransportParamOwner::Client, &out, params);

    EXPECT_FALSE(written.has_value());

    fiber::quic::QuicWriteCursor param_out(buf.data(), buf.size());
    ASSERT_TRUE(fiber::quic::quic_write_varint(param_out, fiber::quic::kQuicTpInitialMaxStreamsBidi).has_value());
    ASSERT_TRUE(fiber::quic::quic_write_varint(param_out, fiber::quic::quic_varint_len(params.initial_max_streams_bidi))
                        .has_value());
    ASSERT_TRUE(fiber::quic::quic_write_varint(param_out, params.initial_max_streams_bidi).has_value());

    fiber::quic::QuicReadCursor in(buf.data(), param_out.offset());
    fiber::quic::QuicTransportParams parsed{};
    auto read = fiber::quic::quic_parse_transport_params(fiber::quic::QuicTransportParamOwner::Client, in, parsed);

    EXPECT_FALSE(read.has_value());
}

TEST(QuicTransportParamsCodecTest, RejectsInvalidConstrainedParamsOnParse) {
    struct InvalidParam {
        std::uint64_t id;
        std::uint64_t value;
    };
    constexpr std::array<InvalidParam, 5> invalid_params{{
            {.id = fiber::quic::kQuicTpMaxUdpPayloadSize, .value = fiber::quic::kMinInitialDatagramSize - 1},
            {.id = fiber::quic::kQuicTpMaxUdpPayloadSize, .value = fiber::quic::kQuicMaxUdpPayloadSize + 1},
            {.id = fiber::quic::kQuicTpAckDelayExponent, .value = 21},
            {.id = fiber::quic::kQuicTpMaxAckDelay, .value = 1ULL << 14U},
            {.id = fiber::quic::kQuicTpActiveConnectionIdLimit, .value = 1},
    }};

    for (const InvalidParam invalid: invalid_params) {
        std::array<std::uint8_t, 32> buf{};
        fiber::quic::QuicWriteCursor out(buf.data(), buf.size());
        ASSERT_TRUE(fiber::quic::quic_write_varint(out, invalid.id).has_value());
        ASSERT_TRUE(fiber::quic::quic_write_varint(out, fiber::quic::quic_varint_len(invalid.value)).has_value());
        ASSERT_TRUE(fiber::quic::quic_write_varint(out, invalid.value).has_value());

        fiber::quic::QuicReadCursor in(buf.data(), out.offset());
        fiber::quic::QuicTransportParams parsed{};
        auto read = fiber::quic::quic_parse_transport_params(fiber::quic::QuicTransportParamOwner::Client, in, parsed);

        EXPECT_FALSE(read.has_value()) << "transport parameter id=" << invalid.id << " value=" << invalid.value;
    }
}

TEST(QuicTransportParamsCodecTest, RejectsInvalidConstrainedParamsOnCreate) {
    const auto expect_invalid = [](const fiber::quic::QuicTransportParams &params) {
        std::array<std::uint8_t, 256> buf{};
        fiber::quic::QuicWriteCursor out(buf.data(), buf.size());
        auto written =
                fiber::quic::quic_create_transport_params(fiber::quic::QuicTransportParamOwner::Client, &out, params);
        EXPECT_FALSE(written.has_value());
    };

    fiber::quic::QuicTransportParams params{};
    params.max_udp_payload_size = fiber::quic::kMinInitialDatagramSize - 1;
    expect_invalid(params);

    params = {};
    params.max_udp_payload_size = fiber::quic::kQuicMaxUdpPayloadSize + 1;
    expect_invalid(params);

    params = {};
    params.ack_delay_exponent = 21;
    expect_invalid(params);

    params = {};
    params.max_ack_delay = 1ULL << 14U;
    expect_invalid(params);

    params = {};
    params.active_connection_id_limit = 1;
    expect_invalid(params);
}

TEST(QuicTransportParamsCodecTest, AcceptsConstrainedParamBoundaries) {
    fiber::quic::QuicTransportParams params{};
    params.max_udp_payload_size = fiber::quic::kMinInitialDatagramSize;
    params.ack_delay_exponent = 20;
    params.max_ack_delay = (1ULL << 14U) - 1;
    params.active_connection_id_limit = 2;

    std::array<std::uint8_t, 256> buf{};
    fiber::quic::QuicWriteCursor out(buf.data(), buf.size());
    auto written =
            fiber::quic::quic_create_transport_params(fiber::quic::QuicTransportParamOwner::Client, &out, params);
    ASSERT_TRUE(written.has_value());

    fiber::quic::QuicReadCursor in(buf.data(), out.offset());
    fiber::quic::QuicTransportParams parsed{};
    auto read = fiber::quic::quic_parse_transport_params(fiber::quic::QuicTransportParamOwner::Client, in, parsed);

    ASSERT_TRUE(read.has_value());
    EXPECT_EQ(parsed.max_udp_payload_size, params.max_udp_payload_size);
    EXPECT_EQ(parsed.ack_delay_exponent, params.ack_delay_exponent);
    EXPECT_EQ(parsed.max_ack_delay, params.max_ack_delay);
    EXPECT_EQ(parsed.active_connection_id_limit, params.active_connection_id_limit);
}

// ---------------------------------------------------------------------------
// version_information (RFC 9368 §3/§4).

namespace {

// Hand-built version_information wire: varint id 0x11, varint length, then
// Chosen Version + Available Versions, each 4 bytes big-endian.
std::vector<std::uint8_t> version_information_bytes(const std::uint32_t *versions, std::size_t count) {
    std::vector<std::uint8_t> body;
    const auto push32 = [&body](std::uint32_t value) {
        body.push_back(static_cast<std::uint8_t>(value >> 24U));
        body.push_back(static_cast<std::uint8_t>(value >> 16U));
        body.push_back(static_cast<std::uint8_t>(value >> 8U));
        body.push_back(static_cast<std::uint8_t>(value));
    };
    for (std::size_t i = 0; i < count; ++i) {
        push32(versions[i]);
    }
    std::vector<std::uint8_t> wire;
    wire.push_back(0x11);
    // varint length: 34 entries make a 136-byte body, past the one-byte form.
    const std::size_t len = body.size();
    if (len < 64) {
        wire.push_back(static_cast<std::uint8_t>(len));
    } else {
        wire.push_back(static_cast<std::uint8_t>(0x40U | (len >> 8U)));
        wire.push_back(static_cast<std::uint8_t>(len & 0xffU));
    }
    wire.insert(wire.end(), body.begin(), body.end());
    return wire;
}

std::vector<std::uint8_t> version_information_bytes(std::initializer_list<std::uint32_t> versions) {
    return version_information_bytes(versions.begin(), versions.size());
}

std::vector<std::uint8_t> version_information_bytes(const std::vector<std::uint32_t> &versions) {
    return version_information_bytes(versions.data(), versions.size());
}

} // namespace

TEST(QuicTransportParamsCodecTest, VersionInformationRoundTripsBothDirections) {
    // Client: Chosen + compatible versions, Chosen included (RFC 9368 §3).
    fiber::quic::QuicTransportParams client_params{};
    client_params.version_information.present = true;
    client_params.version_information.chosen = fiber::quic::kQuicVersion2;
    client_params.version_information.available_count = 2;
    client_params.version_information.available = {fiber::quic::kQuicVersion2, fiber::quic::kQuicVersion1};

    std::array<std::uint8_t, 256> buf{};
    fiber::quic::QuicWriteCursor out(buf.data(), buf.size());
    auto written = fiber::quic::quic_create_transport_params(fiber::quic::QuicTransportParamOwner::Client, &out,
                                                             client_params);
    ASSERT_TRUE(written.has_value());

    fiber::quic::QuicTransportParams parsed{};
    fiber::quic::QuicReadCursor in(buf.data(), *written);
    ASSERT_TRUE(fiber::quic::quic_parse_transport_params(fiber::quic::QuicTransportParamOwner::Client, in, parsed));
    ASSERT_TRUE(parsed.version_information.present);
    EXPECT_EQ(parsed.version_information.chosen, fiber::quic::kQuicVersion2);
    ASSERT_EQ(parsed.version_information.available_count, 2U);
    EXPECT_EQ(parsed.version_information.available[0], fiber::quic::kQuicVersion2);
    EXPECT_EQ(parsed.version_information.available[1], fiber::quic::kQuicVersion1);

    // Server: Chosen + Fully Deployed Versions; the Chosen Version may be
    // absent from the list (RFC 9368 §5: a version being retired).
    fiber::quic::QuicTransportParams server_params{};
    server_params.version_information.present = true;
    server_params.version_information.chosen = fiber::quic::kQuicVersion1;
    server_params.version_information.available_count = 1;
    server_params.version_information.available[0] = fiber::quic::kQuicVersion2;

    fiber::quic::QuicWriteCursor out2(buf.data(), buf.size());
    written = fiber::quic::quic_create_transport_params(fiber::quic::QuicTransportParamOwner::Server, &out2,
                                                        server_params);
    ASSERT_TRUE(written.has_value());
    fiber::quic::QuicReadCursor in2(buf.data(), *written);
    ASSERT_TRUE(fiber::quic::quic_parse_transport_params(fiber::quic::QuicTransportParamOwner::Server, in2, parsed));
    ASSERT_TRUE(parsed.version_information.present);
    EXPECT_EQ(parsed.version_information.chosen, fiber::quic::kQuicVersion1);
    ASSERT_EQ(parsed.version_information.available_count, 1U);

    // A lone Chosen Version (empty Available list) is legal from a server.
    fiber::quic::QuicTransportParams lone{};
    lone.version_information.present = true;
    lone.version_information.chosen = fiber::quic::kQuicVersion2;
    fiber::quic::QuicWriteCursor out3(buf.data(), buf.size());
    written = fiber::quic::quic_create_transport_params(fiber::quic::QuicTransportParamOwner::Server, &out3, lone);
    ASSERT_TRUE(written.has_value());
    fiber::quic::QuicReadCursor in3(buf.data(), *written);
    ASSERT_TRUE(fiber::quic::quic_parse_transport_params(fiber::quic::QuicTransportParamOwner::Server, in3, parsed));
    EXPECT_EQ(parsed.version_information.available_count, 0U);
}

TEST(QuicTransportParamsCodecTest, RejectsMalformedVersionInformation) {
    const std::uint32_t v2 = fiber::quic::kQuicVersion2;
    const std::uint32_t v1 = fiber::quic::kQuicVersion1;

    struct Case {
        const char *name;
        std::vector<std::uint8_t> wire;
    };
    // The available-list bound exists only to keep QuicVersionInfo fixed-size;
    // picoquic's real 14-version list must parse, so the rejection case sits
    // past the 32-entry cap.
    std::vector<std::uint32_t> over_bound(34, v2);
    over_bound[0] = v1;
    const std::vector<Case> cases = {
            {.name = "too short", .wire = version_information_bytes({})},
            {.name = "not multiple of four", .wire = {0x11, 0x05, 0x6b, 0x33, 0x43, 0xcf, 0x00}},
            {.name = "zero chosen", .wire = version_information_bytes({0U, v1})},
            {.name = "zero available", .wire = version_information_bytes({v2, 0U})},
            {.name = "thirty-three available entries", .wire = version_information_bytes(over_bound)},
    };
    for (const Case &test: cases) {
        fiber::quic::QuicTransportParams parsed{};
        fiber::quic::QuicReadCursor in(test.wire.data(), test.wire.size());
        EXPECT_FALSE(fiber::quic::quic_parse_transport_params(fiber::quic::QuicTransportParamOwner::Server, in, parsed))
                << test.name;
    }
}

TEST(QuicTransportParamsCodecTest, ParsesDeploymentSizedVersionInformation) {
    // The server list a real deployment sends: picoquic advertises v1, v2,
    // v2-draft-01, nine draft numbers, and two internal aliases — 13
    // Available Versions. An 8-entry parse cap turned exactly this peer into
    // a TRANSPORT_PARAMETER_ERROR close on our client (QIR v2 testcase); the
    // codec must absorb fat lists up to its 32-entry bound.
    const std::vector<std::uint32_t> picoquic_list{
            fiber::quic::kQuicVersion1,
            fiber::quic::kQuicVersion1,
            fiber::quic::kQuicVersion2,
            0x709a50c4U,
            0xff000022U,
            0xff000021U,
            0xff000020U,
            0xff00001fU,
            0xff00001dU,
            0xff00001eU,
            0xff00001cU,
            0xff00001bU,
            0x50435131U,
            0x50435130U,
    };
    const auto wire = version_information_bytes(picoquic_list);

    fiber::quic::QuicTransportParams parsed{};
    fiber::quic::QuicReadCursor in(wire.data(), wire.size());
    ASSERT_TRUE(fiber::quic::quic_parse_transport_params(fiber::quic::QuicTransportParamOwner::Server, in, parsed));
    EXPECT_TRUE(parsed.version_information.present);
    EXPECT_EQ(parsed.version_information.chosen, fiber::quic::kQuicVersion1);
    EXPECT_EQ(parsed.version_information.available_count, 13U);
    EXPECT_EQ(parsed.version_information.available[1], fiber::quic::kQuicVersion2);
    EXPECT_EQ(parsed.version_information.available[12], 0x50435130U);
}

TEST(QuicTransportParamsCodecTest, ServerRejectsClientChosenMissingFromAvailable) {
    // RFC 9368 §3: the client's Available Versions MUST contain the Chosen
    // Version; owner is the sender of the transport parameters (Client).
    const auto wire = version_information_bytes({fiber::quic::kQuicVersion2, fiber::quic::kQuicVersion1});

    fiber::quic::QuicTransportParams parsed{};
    fiber::quic::QuicReadCursor client_params(wire.data(), wire.size());
    EXPECT_FALSE(fiber::quic::quic_parse_transport_params(fiber::quic::QuicTransportParamOwner::Client, client_params,
                                                          parsed));

    // The same list from a server (Chosen may be outside Available) parses.
    fiber::quic::QuicReadCursor server_params(wire.data(), wire.size());
    EXPECT_TRUE(fiber::quic::quic_parse_transport_params(fiber::quic::QuicTransportParamOwner::Server, server_params,
                                                         parsed));
}

TEST(QuicTransportParamsCodecTest, RejectsDuplicateVersionInformation) {
    auto wire = version_information_bytes({fiber::quic::kQuicVersion2, fiber::quic::kQuicVersion2});
    const auto again = version_information_bytes({fiber::quic::kQuicVersion2, fiber::quic::kQuicVersion2});
    wire.insert(wire.end(), again.begin(), again.end());

    fiber::quic::QuicTransportParams parsed{};
    fiber::quic::QuicReadCursor in(wire.data(), wire.size());
    EXPECT_FALSE(fiber::quic::quic_parse_transport_params(fiber::quic::QuicTransportParamOwner::Server, in, parsed));
}
