#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <future>
#include <limits>
#include <memory>
#include <new>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <fiber/async/Sleep.h>
#include <fiber/async/Spawn.h>
#include <fiber/common/json/JsonEncode.h>
#include <fiber/common/json/JsonParser.h>
#include <fiber/common/mem/BufPool.h>
#include <fiber/common/mem/IoBufChain.h>
#include <fiber/event/EventLoopGroup.h>
#include <fiber/http/ClientHttp3Exchange.h>
#include <fiber/http/Http3Client.h>
#include <fiber/http/HttpExchange.h>
#include <fiber/http/HttpHeaders.h>
#include <fiber/http/Server.h>
#include <fiber/http/endpoint/Http3Endpoint.h>
#include <fiber/net/IpAddress.h>
#include <fiber/net/SocketAddress.h>
#include <fiber/net/TlsCredential.h>
#include <fiber/net/TlsServerHandshakeConfig.h>
#include <fiber/net/TrustStore.h>
#include <fiber/quic/QuicQlog.h>
#include <fiber/quic/QuicQlogFileSink.h>
#include <fiber/quic/QuicUdpEndpoint.h>
#include <fiber/quic/QuicVersion.h>
#include "QuicTestLoop.h"
#include "QuicTestTlsCertificate.h"

namespace {

using namespace std::chrono_literals;
using fiber::json::Generator;
using fiber::json::JsonParser;
using fiber::json::StringSink;
using fiber::net::IpAddress;
using fiber::net::SocketAddress;
using fiber::quic::kQuicVersion1;
using fiber::quic::kQuicVersion2;
using fiber::quic::QuicCloseFrameKind;
using fiber::quic::QuicCloseInfo;
using fiber::quic::QuicCloseSource;
using fiber::quic::QuicCongestionState;
using fiber::quic::QuicConnectionId;
using fiber::quic::QuicConnectionRole;
using fiber::quic::QuicConnectionState;
using fiber::quic::QuicEncryptionLevel;
using fiber::quic::QuicFrameType;
using fiber::quic::QuicInputFrame;
using fiber::quic::QuicLossTimerMode;
using fiber::quic::QuicOutputFrame;
using fiber::quic::QuicPacerState;
using fiber::quic::QuicPacketType;
using fiber::quic::QuicQlogCongestionState;
using fiber::quic::QuicQlogDirectoryFactory;
using fiber::quic::QuicQlogFrameCollector;
using fiber::quic::QuicQlogFrameSummary;
using fiber::quic::QuicQlogKeyTrigger;
using fiber::quic::QuicQlogKeyType;
using fiber::quic::QuicQlogLossTimerEvent;
using fiber::quic::QuicQlogLossTrigger;
using fiber::quic::QuicQlogPacketDropTrigger;
using fiber::quic::QuicQlogSink;
using fiber::quic::QuicQlogSinkOps;
using fiber::quic::QuicQlogTrace;
using fiber::quic::QuicQlogTraceInit;
using fiber::quic::QuicRttState;
using fiber::quic::QuicTime;
using fiber::quic::QuicTransportSettings;

struct MemoryQlogSink {
    std::vector<std::string> records{};
    bool fail_writes = false;
    int flush_count = 0;
    int destroy_count = 0;

    static bool write_record(void *ctx, const char *data, std::size_t len) noexcept {
        auto *self = static_cast<MemoryQlogSink *>(ctx);
        if (self->fail_writes) {
            return false;
        }
        self->records.emplace_back(data, len);
        return true;
    }

    static void flush(void *ctx) noexcept { ++static_cast<MemoryQlogSink *>(ctx)->flush_count; }

    static void destroy(void *ctx) noexcept { ++static_cast<MemoryQlogSink *>(ctx)->destroy_count; }

    QuicQlogSink as_sink() noexcept {
        static const QuicQlogSinkOps kOps{
                .write_record = &MemoryQlogSink::write_record,
                .flush = &MemoryQlogSink::flush,
                .destroy = &MemoryQlogSink::destroy,
        };
        return QuicQlogSink{.ctx = this, .ops = &kOps};
    }
};

void assert_valid_json_seq_record(std::string_view record) {
    ASSERT_GE(record.size(), 4U);
    EXPECT_EQ(record.front(), '\x1e');
    EXPECT_EQ(record.back(), '\n');

    const std::string_view json_body = record.substr(1, record.size() - 2);
    JsonParser parser;
    ASSERT_TRUE(parser.feed(json_body.data(), json_body.size()));
    parser.finish();
    for (;;) {
        const JsonParser::Status status = parser.next();
        if (status == JsonParser::Status::Token) {
            continue;
        }
        ASSERT_EQ(status, JsonParser::Status::Complete) << "Invalid JSON record: " << json_body;
        break;
    }
}

std::vector<std::string> split_json_seq_file(const std::filesystem::path &path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream buffer;
    buffer << in.rdbuf();
    const std::string content = buffer.str();

    std::vector<std::string> records;
    std::size_t pos = 0;
    while (pos < content.size()) {
        const std::size_t nl = content.find('\n', pos);
        if (nl == std::string::npos) {
            records.push_back(content.substr(pos));
            break;
        }
        records.push_back(content.substr(pos, nl - pos + 1));
        pos = nl + 1;
    }
    return records;
}

QuicConnectionId make_cid(std::initializer_list<std::uint8_t> bytes) {
    std::vector<std::uint8_t> raw(bytes);
    auto cid = QuicConnectionId::from_bytes(raw.data(), raw.size());
    EXPECT_TRUE(cid.has_value());
    return cid.value_or(QuicConnectionId{});
}

TEST(JsonEncodeUintegerTest, EncodesZeroInt64MaxAndUint64Max) {
    std::string out;
    StringSink sink(out);
    Generator gen(sink);

    ASSERT_EQ(gen.array_open(), Generator::Result::OK);
    ASSERT_EQ(gen.uinteger(0), Generator::Result::OK);
    ASSERT_EQ(gen.uinteger(static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())),
              Generator::Result::OK);
    ASSERT_EQ(gen.uinteger(std::numeric_limits<std::uint64_t>::max()), Generator::Result::OK);
    ASSERT_EQ(gen.array_close(), Generator::Result::OK);

    EXPECT_EQ(out, "[0,9223372036854775807,18446744073709551615]");

    JsonParser parser;
    ASSERT_TRUE(parser.feed(out.data(), out.size()));
    parser.finish();
    for (;;) {
        const JsonParser::Status status = parser.next();
        if (status == JsonParser::Status::Token) {
            continue;
        }
        ASSERT_EQ(status, JsonParser::Status::Complete);
        break;
    }
}

TEST(QuicQlogTest, EmitsValidHeaderAndCoreEvents) {
    MemoryQlogSink mem_sink;
    const auto t0 = std::chrono::steady_clock::time_point{1000ms};
    const QuicConnectionId odcid = make_cid({0x01, 0x02, 0xab, 0xcd, 0xef, 0x09, 0x10, 0x20});
    const QuicConnectionId scid = make_cid({0xaa, 0xbb, 0xcc, 0xdd});

    {
        QuicQlogTrace trace(mem_sink.as_sink(), QuicQlogTraceInit{
                                                        .role = QuicConnectionRole::Server,
                                                        .odcid = odcid,
                                                        .reference_time = t0,
                                                });
        ASSERT_TRUE(trace.open());
        ASSERT_EQ(mem_sink.records.size(), 1U);
        assert_valid_json_seq_record(mem_sink.records[0]);
        EXPECT_NE(mem_sink.records[0].find("\"qlog_format\":\"JSON-SEQ\""), std::string::npos);
        EXPECT_NE(mem_sink.records[0].find("\"qlog_version\":\"0.3\""), std::string::npos);
        EXPECT_NE(mem_sink.records[0].find("\"type\":\"server\""), std::string::npos);
        EXPECT_NE(mem_sink.records[0].find("\"ODCID\":\"0102abcdef091020\""), std::string::npos);

        const SocketAddress local(IpAddress::loopback_v4(), 443);
        const SocketAddress remote(IpAddress::loopback_v4(), 54321);
        EXPECT_TRUE(trace.emit_connection_started(t0 + 1ms, local, remote, kQuicVersion1, scid, odcid));
        EXPECT_TRUE(trace.emit_connection_state_updated(t0 + 2ms, QuicConnectionState::Init,
                                                        QuicConnectionState::Handshaking));
        EXPECT_TRUE(trace.emit_parameters_set(t0 + 3ms, true, QuicTransportSettings{}));

        QuicOutputFrame out_stream{};
        out_stream.type = QuicFrameType::Stream;
        out_stream.u.stream.stream_id = 4;
        out_stream.u.stream.offset = 128;
        out_stream.u.stream.length = 512;
        out_stream.u.stream.fin = true;

        QuicOutputFrame out_ack{};
        out_ack.type = QuicFrameType::AckEcn;
        out_ack.u.ack.largest = 10;
        out_ack.u.ack.delay = 25;
        out_ack.u.ack.first_range = 4;
        out_ack.u.ack.ect0 = 5;
        out_ack.u.ack.ce = 1;

        const std::array<QuicQlogFrameSummary, 2> sent_frames{
                QuicQlogFrameSummary::from_output(out_stream),
                QuicQlogFrameSummary::from_output(out_ack),
        };
        EXPECT_TRUE(trace.emit_packet_sent(t0 + 5ms, QuicPacketType::Short, 7, 1200, sent_frames, "default"));

        QuicInputFrame in_crypto{};
        in_crypto.type = QuicFrameType::Crypto;
        in_crypto.u.crypto.offset = 0;
        in_crypto.u.crypto.length = 256;
        const std::array<QuicQlogFrameSummary, 1> recv_frames{QuicQlogFrameSummary::from_input(in_crypto)};
        EXPECT_TRUE(trace.emit_packet_received(t0 + 6ms, QuicPacketType::Initial, 0, 1200, recv_frames));

        EXPECT_TRUE(trace.emit_packet_dropped(t0 + 7ms, QuicPacketType::Short, 64,
                                              QuicQlogPacketDropTrigger::PayloadDecryptError));
        EXPECT_TRUE(trace.emit_packet_lost(t0 + 8ms, QuicPacketType::Short, 7, QuicQlogLossTrigger::TimeThreshold));
        EXPECT_TRUE(trace.emit_loss_timer_updated(t0 + 9ms, QuicQlogLossTimerEvent::Set, QuicLossTimerMode::Pto,
                                                  QuicEncryptionLevel::Application, QuicTime{120}));
        EXPECT_TRUE(trace.emit_congestion_state_updated(t0 + 10ms, QuicQlogCongestionState::SlowStart,
                                                        QuicQlogCongestionState::Recovery, "packet_lost"));
        EXPECT_TRUE(trace.emit_key_updated(t0 + 11ms, QuicQlogKeyType::Server1RttSecret, 1,
                                           QuicQlogKeyTrigger::RemoteUpdate));
        EXPECT_TRUE(trace.emit_key_discarded(t0 + 12ms, QuicQlogKeyType::ServerHandshakeSecret, 0,
                                             QuicQlogKeyTrigger::Tls));

        const std::array<std::uint32_t, 2> versions{kQuicVersion1, kQuicVersion2};
        EXPECT_TRUE(trace.emit_version_information(t0 + 13ms, kQuicVersion2, versions, versions));

        const QuicCloseInfo close_info{
                .source = QuicCloseSource::Local,
                .frame_kind = QuicCloseFrameKind::Application,
                .error_code = 0x100,
                .frame_type = 0,
        };
        EXPECT_TRUE(trace.emit_connection_closed(t0 + 14ms, close_info));

        EXPECT_EQ(trace.emitted_events(), 13U);
        EXPECT_EQ(trace.dropped_events(), 0U);
    }

    EXPECT_EQ(mem_sink.flush_count, 1);
    EXPECT_EQ(mem_sink.destroy_count, 1);
    ASSERT_EQ(mem_sink.records.size(), 14U);
    for (const std::string &record: mem_sink.records) {
        assert_valid_json_seq_record(record);
    }

    // STREAM frames place their length under raw.length per the QLog StreamFrame schema.
    EXPECT_NE(mem_sink.records[4].find(
                      R"("frame_type":"stream","stream_id":4,"offset":128,"fin":true,"raw":{"length":512})"),
              std::string::npos);

    // Security check: key_updated never logs raw key material.
    EXPECT_EQ(mem_sink.records[10].find("\"new\""), std::string::npos);
    EXPECT_NE(mem_sink.records[10].find("\"key_type\":\"server_1rtt_secret\""), std::string::npos);
    EXPECT_NE(mem_sink.records[10].find("\"generation\":1"), std::string::npos);
    EXPECT_NE(mem_sink.records[12].find("\"chosen_version\":\"6b3343cf\""), std::string::npos);
}

TEST(QuicQlogTest, RecoveryMetricsDeduplicatesAndEmitsDeltaOnly) {
    MemoryQlogSink mem_sink;
    const auto t0 = std::chrono::steady_clock::time_point{5000ms};
    QuicQlogTrace trace(mem_sink.as_sink(), QuicQlogTraceInit{
                                                    .role = QuicConnectionRole::Client,
                                                    .odcid = make_cid({0x11, 0x22, 0x33, 0x44}),
                                                    .reference_time = t0,
                                            });

    QuicRttState rtt{};
    rtt.min_rtt = QuicTime{10};
    rtt.avg_rtt = QuicTime{15};
    rtt.rttvar = QuicTime{3};
    rtt.latest_rtt = QuicTime{12};

    QuicCongestionState cg{};
    cg.window = 14720;
    cg.in_flight = 2400;
    cg.ssthresh = 65536;

    QuicPacerState pacer{};
    pacer.rate_bytes_per_second = 1250000;

    ASSERT_TRUE(trace.maybe_emit_recovery_metrics(t0 + 10ms, rtt, cg, pacer, 0));
    ASSERT_EQ(mem_sink.records.size(), 2U);
    assert_valid_json_seq_record(mem_sink.records.back());
    EXPECT_NE(mem_sink.records.back().find("\"congestion_window\":14720"), std::string::npos);
    EXPECT_NE(mem_sink.records.back().find("\"min_rtt\":10"), std::string::npos);

    // Identical state produces no duplicate event.
    EXPECT_FALSE(trace.maybe_emit_recovery_metrics(t0 + 20ms, rtt, cg, pacer, 0));
    EXPECT_EQ(mem_sink.records.size(), 2U);

    // Changing only bytes_in_flight emits only that delta field.
    cg.in_flight = 3600;
    ASSERT_TRUE(trace.maybe_emit_recovery_metrics(t0 + 30ms, rtt, cg, pacer, 0));
    ASSERT_EQ(mem_sink.records.size(), 3U);
    assert_valid_json_seq_record(mem_sink.records.back());
    EXPECT_NE(mem_sink.records.back().find("\"bytes_in_flight\":3600"), std::string::npos);
    EXPECT_EQ(mem_sink.records.back().find("\"congestion_window\""), std::string::npos);
    EXPECT_EQ(mem_sink.records.back().find("\"min_rtt\""), std::string::npos);
}

TEST(QuicQlogTest, TruncatesOversizedFrameListAndCountsSinkDrops) {
    MemoryQlogSink mem_sink;
    const auto t0 = std::chrono::steady_clock::time_point{100ms};
    QuicQlogTrace trace(mem_sink.as_sink(), QuicQlogTraceInit{
                                                    .role = QuicConnectionRole::Server,
                                                    .odcid = make_cid({0xde, 0xad, 0xbe, 0xef}),
                                                    .reference_time = t0,
                                            });

    std::vector<QuicQlogFrameSummary> many_frames;
    many_frames.reserve(300);
    for (std::uint64_t i = 0; i < 300; ++i) {
        QuicQlogFrameSummary frame{};
        frame.type = QuicFrameType::Stream;
        frame.u.stream = QuicQlogFrameSummary::Stream{
                .stream_id = i * 4,
                .offset = i * 100,
                .length = 100,
                .fin = false,
        };
        many_frames.push_back(frame);
    }

    ASSERT_TRUE(trace.emit_packet_sent(t0 + 5ms, QuicPacketType::Short, 42, 1400, many_frames));
    ASSERT_EQ(mem_sink.records.size(), 2U);
    assert_valid_json_seq_record(mem_sink.records.back());
    EXPECT_NE(mem_sink.records.back().find("\"frames_truncated\":true"), std::string::npos);

    mem_sink.fail_writes = true;
    EXPECT_FALSE(trace.emit_packet_dropped(t0 + 6ms, QuicPacketType::Short, 100, QuicQlogPacketDropTrigger::Unknown));
    EXPECT_EQ(trace.dropped_events(), 1U);
}

TEST(QuicQlogTest, FrameCollectorMarksTruncatedPastCapAndHandlesReentrancy) {
    static_assert(sizeof(QuicQlogFrameSummary) == 64);

    MemoryQlogSink mem_sink;
    const auto t0 = std::chrono::steady_clock::time_point{200ms};
    QuicQlogTrace trace(mem_sink.as_sink(), QuicQlogTraceInit{
                                                    .role = QuicConnectionRole::Server,
                                                    .odcid = make_cid({0xaa, 0xbb, 0xcc, 0xdd}),
                                                    .reference_time = t0,
                                            });

    {
        QuicQlogFrameCollector collector;
        QuicInputFrame ping{};
        ping.type = QuicFrameType::Ping;
        for (std::size_t i = 0; i < fiber::quic::kQuicQlogMaxPacketFrames + 6; ++i) {
            collector.push_input(ping);
        }
        EXPECT_EQ(collector.frames().size(), fiber::quic::kQuicQlogMaxPacketFrames);
        EXPECT_TRUE(collector.truncated());

        // A nested collector while the scratch buffer is in use fails closed
        // without corrupting the outer collector's frames.
        QuicQlogFrameCollector nested;
        nested.push_input(ping);
        EXPECT_TRUE(nested.frames().empty());
        EXPECT_TRUE(nested.truncated());
        EXPECT_EQ(collector.frames().size(), fiber::quic::kQuicQlogMaxPacketFrames);

        ASSERT_TRUE(trace.emit_packet_received(t0 + 1ms, QuicPacketType::Short, 1, 1200, collector.frames(),
                                               collector.truncated()));
        ASSERT_EQ(mem_sink.records.size(), 2U);
        assert_valid_json_seq_record(mem_sink.records.back());
        EXPECT_NE(mem_sink.records.back().find("\"frames_truncated\":true"), std::string::npos);
    }

    // After the outer collector releases the scratch buffer, a fresh collector
    // reuses it cleanly.
    QuicQlogFrameCollector reused;
    QuicOutputFrame out_stream{};
    out_stream.type = QuicFrameType::Stream;
    out_stream.u.stream.stream_id = 8;
    out_stream.u.stream.offset = 16;
    out_stream.u.stream.length = 32;
    out_stream.u.stream.fin = true;
    reused.push_output(out_stream);
    EXPECT_EQ(reused.frames().size(), 1U);
    EXPECT_FALSE(reused.truncated());
    ASSERT_TRUE(
            trace.emit_packet_sent(t0 + 2ms, QuicPacketType::Short, 2, 1200, reused.frames(), {}, reused.truncated()));
    ASSERT_EQ(mem_sink.records.size(), 3U);
    assert_valid_json_seq_record(mem_sink.records.back());
    EXPECT_EQ(mem_sink.records.back().find("\"frames_truncated\""), std::string::npos);
    EXPECT_NE(mem_sink.records.back().find(
                      R"("frame_type":"stream","stream_id":8,"offset":16,"fin":true,"raw":{"length":32})"),
              std::string::npos);
}

TEST(QuicQlogFileSinkTest, DirectoryFactoryEnforcesNamingLimitsSamplingAndFlushesOnClose) {
    const auto unique_tag = std::chrono::steady_clock::now().time_since_epoch().count();
    const std::filesystem::path temp_dir =
            std::filesystem::temp_directory_path() / ("fiber_quic_qlog_test_" + std::to_string(unique_tag));
    ASSERT_TRUE(std::filesystem::create_directories(temp_dir));

    const QuicConnectionId cid1 = make_cid({0x0a, 0x1b, 0x2c, 0x3d});
    const QuicConnectionId cid2 = make_cid({0x4e, 0x5f, 0x60, 0x71});
    const SocketAddress peer(IpAddress::loopback_v4(), 12345);
    const auto t0 = std::chrono::steady_clock::time_point{2000ms};

    {
        QuicQlogDirectoryFactory dir_factory(QuicQlogDirectoryFactory::Options{
                .directory = temp_dir.string(),
                .sample_rate = 1,
                .max_active_traces = 1,
                .max_bytes_per_trace = 512,
                .async_writer = false,
        });
        auto factory = dir_factory.factory();
        ASSERT_TRUE(factory.valid());

        QuicQlogSink sink1 =
                factory.open_connection(factory.ctx, QuicConnectionRole::Server, cid1, peer, kQuicVersion1);
        ASSERT_TRUE(sink1.valid());
        EXPECT_EQ(dir_factory.active_traces(), 1U);

        // Second concurrent connection is rejected by max_active_traces=1.
        QuicQlogSink sink_rejected =
                factory.open_connection(factory.ctx, QuicConnectionRole::Client, cid2, peer, kQuicVersion1);
        EXPECT_FALSE(sink_rejected.valid());
        EXPECT_EQ(dir_factory.rejected_traces(), 1U);

        {
            QuicQlogTrace trace(sink1, QuicQlogTraceInit{
                                               .role = QuicConnectionRole::Server,
                                               .odcid = cid1,
                                               .reference_time = t0,
                                       });
            EXPECT_TRUE(trace.emit_connection_state_updated(t0 + 1ms, QuicConnectionState::Init,
                                                            QuicConnectionState::Handshaking));
            // Exceed 512-byte max_bytes_per_trace cap cleanly.
            bool hit_drop = false;
            for (int i = 0; i < 20; ++i) {
                if (!trace.emit_packet_dropped(t0 + std::chrono::milliseconds(i + 2), QuicPacketType::Short, 1200,
                                               QuicQlogPacketDropTrigger::Unknown)) {
                    hit_drop = true;
                    break;
                }
            }
            EXPECT_TRUE(hit_drop);
            EXPECT_GT(trace.dropped_events(), 0U);
        }

        // Trace destruction releases the active slot so the next open succeeds.
        EXPECT_EQ(dir_factory.active_traces(), 0U);
        QuicQlogSink sink2 =
                factory.open_connection(factory.ctx, QuicConnectionRole::Client, cid2, peer, kQuicVersion2);
        ASSERT_TRUE(sink2.valid());
        {
            QuicQlogTrace trace2(sink2, QuicQlogTraceInit{
                                                .role = QuicConnectionRole::Client,
                                                .odcid = cid2,
                                                .reference_time = t0,
                                        });
            EXPECT_TRUE(trace2.emit_packet_lost(t0 + 5ms, QuicPacketType::Initial, 0,
                                                QuicQlogLossTrigger::ReorderingThreshold));
        }
        EXPECT_EQ(dir_factory.active_traces(), 0U);
        EXPECT_EQ(dir_factory.opened_traces(), 2U);
    }

    const std::filesystem::path file1 = temp_dir / "0a1b2c3d_0_server.sqlog";
    const std::filesystem::path file2 = temp_dir / "4e5f6071_1_client.sqlog";
    ASSERT_TRUE(std::filesystem::exists(file1));
    ASSERT_TRUE(std::filesystem::exists(file2));
    EXPECT_LE(std::filesystem::file_size(file1), 512U);

    const auto records1 = split_json_seq_file(file1);
    ASSERT_GE(records1.size(), 2U);
    for (const std::string &rec: records1) {
        assert_valid_json_seq_record(rec);
    }

    const auto records2 = split_json_seq_file(file2);
    ASSERT_EQ(records2.size(), 2U);
    for (const std::string &rec: records2) {
        assert_valid_json_seq_record(rec);
    }

    // Sampling: sample_rate=2 opens only 1 in 2 connections.
    {
        QuicQlogDirectoryFactory sampled(QuicQlogDirectoryFactory::Options{
                .directory = temp_dir.string(),
                .sample_rate = 2,
                .max_active_traces = 4,
                .max_bytes_per_trace = 4096,
                .async_writer = false,
        });
        auto f = sampled.factory();
        QuicQlogSink s0 = f.open_connection(f.ctx, QuicConnectionRole::Server, cid1, peer, kQuicVersion1);
        QuicQlogSink s1 = f.open_connection(f.ctx, QuicConnectionRole::Server, cid2, peer, kQuicVersion1);
        EXPECT_TRUE(s0.valid());
        EXPECT_FALSE(s1.valid());
        if (s0.valid()) {
            s0.ops->destroy(s0.ctx);
        }
        EXPECT_EQ(sampled.active_traces(), 0U);
    }

    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
}

void destroy_e2e_connection(void * /*unused*/, fiber::quic::QuicConnection &connection) noexcept { delete &connection; }

void destroy_e2e_stream(void * /*unused*/, fiber::quic::QuicStream &stream) noexcept { delete &stream; }

fiber::quic::QuicStream *make_e2e_stream() noexcept {
    return new (std::nothrow) fiber::quic::QuicStream(nullptr, destroy_e2e_stream);
}

fiber::quic::QuicPeerStreamResult create_e2e_stream(void * /*unused*/, std::uint64_t /*unused*/,
                                                    fiber::quic::QuicConnection & /*unused*/) noexcept {
    return fiber::quic::QuicPeerStreamResult::accept(make_e2e_stream());
}

fiber::quic::QuicConnection::Lease
create_e2e_server_connection(void * /*unused*/, fiber::quic::QuicUdpEndpoint &endpoint,
                             const fiber::quic::QuicConnection::Options &options) noexcept {
    fiber::quic::QuicConnection::Options owned = options;
    owned.on_destroy = destroy_e2e_connection;
    owned.ops.create_peer_stream = create_e2e_stream;
    return fiber::quic::QuicConnection::Lease::adopt(new (std::nothrow) fiber::quic::QuicConnection(endpoint, owned));
}

bool contains_event(const std::vector<std::string> &records, std::string_view event_name) {
    const std::string needle = R"("name":")" + std::string(event_name) + "\"";
    for (const std::string &rec: records) {
        if (rec.find(needle) != std::string::npos) {
            return true;
        }
    }
    return false;
}

TEST(QuicQlogE2ETest, CapturesLiveHandshakeStreamAndCloseEvents) {
    const auto unique_tag = std::chrono::steady_clock::now().time_since_epoch().count();
    const std::filesystem::path temp_dir =
            std::filesystem::temp_directory_path() / ("fiber_quic_qlog_e2e_" + std::to_string(unique_tag));
    ASSERT_TRUE(std::filesystem::create_directories(temp_dir));

    fiber::test::QuicTestTlsFile cert_file("qlog_cert", fiber::test::kQuicTestCertificatePem);
    fiber::test::QuicTestTlsFile key_file("qlog_key", fiber::test::kQuicTestPrivateKeyPem);
    ASSERT_TRUE(cert_file.valid());
    ASSERT_TRUE(key_file.valid());

    fiber::net::TlsCredentialOptions cred_opts{};
    cred_opts.certificate_chain = fiber::net::TlsPemSource::from_file(cert_file.path());
    cred_opts.private_key = fiber::net::TlsPemSource::from_file(key_file.path());
    auto cred = fiber::net::TlsCredential::create(cred_opts);
    ASSERT_TRUE(cred.has_value());

    constexpr std::string_view kAlpn[] = {"fiber-qlog-test"};
    fiber::net::TlsServerParam server_tls{};
    server_tls.configure_callback = &fiber::net::configure_tls_with_credential;
    server_tls.configure_ctx = &*cred;
    server_tls.min_version = 0x0304;
    server_tls.max_version = 0x0304;
    server_tls.alpn = kAlpn;

    QuicQlogDirectoryFactory server_qlog(QuicQlogDirectoryFactory::Options{
            .directory = temp_dir.string(),
            .sample_rate = 1,
            .max_active_traces = 8,
            .max_bytes_per_trace = std::size_t{1024} * 1024,
    });
    QuicQlogDirectoryFactory client_qlog(QuicQlogDirectoryFactory::Options{
            .directory = temp_dir.string(),
            .sample_rate = 1,
            .max_active_traces = 8,
            .max_bytes_per_trace = std::size_t{1024} * 1024,
    });

    fiber::event::EventLoopGroup group(1);
    group.start();
    fiber::event::EventLoop &loop = group.at(0);

    std::promise<bool> done_promise;
    auto done_future = done_promise.get_future();

    fiber::async::spawn(loop, [&]() -> fiber::async::DetachedTask {
        bool ok = false;
        fiber::quic::QuicUdpEndpoint server_ep(loop);
        fiber::quic::QuicUdpEndpoint client_ep(loop);

        fiber::quic::QuicUdpEndpoint::EndpointOptions server_ep_opts{};
        server_ep_opts.bind_addr = SocketAddress(IpAddress::loopback_v4(), 0);
#if FIBER_ENABLE_QLOG
        server_ep_opts.qlog = server_qlog.factory();
#endif

        fiber::quic::QuicUdpEndpoint::ServerAdmissionOptions server_adm{};
        server_adm.tls = &server_tls;
        server_adm.create_connection = create_e2e_server_connection;

        fiber::quic::QuicUdpEndpoint::EndpointOptions client_ep_opts{};
        client_ep_opts.bind_addr = SocketAddress(IpAddress::loopback_v4(), 0);
#if FIBER_ENABLE_QLOG
        client_ep_opts.qlog = client_qlog.factory();
#endif

        if (server_ep.init(server_ep_opts, server_adm) && server_ep.start() && client_ep.init(client_ep_opts) &&
            client_ep.start()) {
            auto identity = client_ep.allocate_client_identity();
            if (identity) {
                fiber::quic::QuicConnection::Options client_opts{};
                client_opts.role = QuicConnectionRole::Client;
                client_opts.local_addr = client_ep.local_addr();
                client_opts.remote_addr = server_ep.local_addr();
                client_opts.original_destination_connection_id = identity->original_destination_connection_id;
                client_opts.initial_destination_connection_id = identity->original_destination_connection_id;
                client_opts.remote_connection_id = identity->original_destination_connection_id;
                client_opts.local_connection_id = identity->local_connection_id;
                client_opts.max_local_bidirectional_streams = 0;
                client_opts.max_local_unidirectional_streams = 0;
                client_opts.ops.create_peer_stream = create_e2e_stream;

                fiber::quic::QuicConnection conn(client_ep, client_opts);
                fiber::quic::QuicClientConnectParams connect_params{};
                connect_params.tls.security.verify_peer = false;
                connect_params.tls.min_version = 0x0304;
                connect_params.tls.max_version = 0x0304;
                connect_params.tls.alpn = kAlpn;
                connect_params.tls.server_name = "localhost";
                connect_params.allow_insecure = true;

                if (conn.connect(connect_params)) {
                    auto confirmed = co_await conn.wait_confirmed(5s);
                    if (confirmed) {
                        fiber::quic::QuicStream local_stream;
                        auto attached =
                                conn.try_attach_local_stream(local_stream, fiber::quic::QuicStreamType::Bidirectional);
                        if (attached) {
                            constexpr char kPayload[] = "hello-qlog-phase2";
                            auto written = co_await fiber::test::quic_stream_write(**attached, kPayload,
                                                                                   sizeof(kPayload) - 1, true, 5s);
                            ok = written.has_value() && *written == sizeof(kPayload) - 1;
                        }
                        conn.close_immediately();
                        co_await conn.wait_closed();
                    } else {
                        conn.close_immediately();
                        co_await conn.wait_closed();
                    }
                }
            }
        }

        co_await client_ep.shutdown();
        co_await server_ep.shutdown();
        done_promise.set_value(ok);
        co_return;
    });

    ASSERT_EQ(done_future.wait_for(10s), std::future_status::ready);
    EXPECT_TRUE(done_future.get());
    group.stop();
    group.join();

    server_qlog.drain();
    client_qlog.drain();
    EXPECT_EQ(server_qlog.active_traces(), 0U);
    EXPECT_EQ(client_qlog.active_traces(), 0U);

    std::vector<std::filesystem::path> client_files;
    std::vector<std::filesystem::path> server_files;
    for (const auto &entry: std::filesystem::directory_iterator(temp_dir)) {
        const std::string name = entry.path().filename().string();
        if (name.ends_with("_client.sqlog")) {
            client_files.push_back(entry.path());
        } else if (name.ends_with("_server.sqlog")) {
            server_files.push_back(entry.path());
        }
    }

    if constexpr (fiber::quic::kQuicQlogCompiled) {
        EXPECT_EQ(client_qlog.opened_traces(), 1U);
        EXPECT_EQ(server_qlog.opened_traces(), 1U);
        ASSERT_EQ(client_files.size(), 1U);
        ASSERT_EQ(server_files.size(), 1U);

        for (const std::filesystem::path &path: {client_files[0], server_files[0]}) {
            const auto records = split_json_seq_file(path);
            ASSERT_GT(records.size(), 8U) << "Too few QLog records in " << path;
            for (const std::string &rec: records) {
                assert_valid_json_seq_record(rec);
            }
            EXPECT_TRUE(contains_event(records, "quic:connection_started")) << path;
            EXPECT_TRUE(contains_event(records, "quic:parameters_set")) << path;
            EXPECT_TRUE(contains_event(records, "quic:connection_state_updated")) << path;
            EXPECT_TRUE(contains_event(records, "quic:packet_sent")) << path;
            EXPECT_TRUE(contains_event(records, "quic:packet_received")) << path;
            EXPECT_TRUE(contains_event(records, "recovery:metrics_updated")) << path;
            EXPECT_TRUE(contains_event(records, "recovery:loss_timer_updated")) << path;
            EXPECT_TRUE(contains_event(records, "security:key_updated")) << path;
            EXPECT_TRUE(contains_event(records, "security:key_discarded")) << path;
            EXPECT_TRUE(contains_event(records, "quic:connection_id_updated")) << path;
            if (path == client_files[0]) {
                EXPECT_TRUE(contains_event(records, "quic:stream_state_updated")) << path;
            }
            EXPECT_TRUE(contains_event(records, "quic:connection_closed")) << path;
        }
    } else {
        EXPECT_EQ(client_qlog.opened_traces(), 0U);
        EXPECT_EQ(server_qlog.opened_traces(), 0U);
        EXPECT_TRUE(client_files.empty());
        EXPECT_TRUE(server_files.empty());
    }

    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
}

TEST(QuicQlogTest, EmitsPhase3CidPathMtuStreamAndHttp3Events) {
    MemoryQlogSink mem;
    const auto t0 = std::chrono::steady_clock::now();
    QuicQlogTrace trace(mem.as_sink(), QuicQlogTraceInit{
                                               .role = QuicConnectionRole::Server,
                                               .odcid = make_cid({0xaa, 0xbb, 0xcc, 0xdd}),
                                               .reference_time = t0,
                                       });

    const QuicConnectionId old_cid = make_cid({0x01, 0x02, 0x03, 0x04});
    const QuicConnectionId new_cid = make_cid({0x05, 0x06, 0x07, 0x08});
    const SocketAddress local_addr(IpAddress::loopback_v4(), 4433);
    const SocketAddress remote_addr(IpAddress::loopback_v4(), 54321);

    EXPECT_TRUE(trace.emit_connection_id_updated(t0 + 1ms, true, &old_cid, &new_cid, 2));
    EXPECT_TRUE(trace.emit_mtu_updated(t0 + 2ms, 1200, 1452, true));
    EXPECT_TRUE(trace.emit_path_assigned(t0 + 3ms, 7, local_addr, remote_addr, true, "validated"));
    EXPECT_TRUE(trace.emit_stream_state_updated(t0 + 4ms, 4, true, fiber::quic::QuicQlogStreamSide::Sending,
                                                fiber::quic::QuicQlogStreamState::Send,
                                                fiber::quic::QuicQlogStreamState::DataSent));
    EXPECT_TRUE(trace.emit_http_parameters_set(t0 + 5ms, true,
                                               fiber::quic::QuicQlogHttp3Settings{
                                                       .qpack_max_table_capacity = 4096,
                                                       .qpack_blocked_streams = 16,
                                                       .max_field_section_size = 65536,
                                                       .enable_connect_protocol = true,
                                               }));
    EXPECT_TRUE(trace.emit_http_frame_created(t0 + 6ms, 4, 0x01U, 32));
    EXPECT_TRUE(trace.emit_http_frame_parsed(t0 + 7ms, 4, 0x00U, 128));
    EXPECT_TRUE(trace.emit_http_frame_parsed(t0 + 8ms, 4, 0x21U, 5));

    ASSERT_EQ(mem.records.size(), 9U);
    for (const std::string &rec: mem.records) {
        assert_valid_json_seq_record(rec);
    }

    EXPECT_NE(mem.records[1].find(R"("name":"quic:connection_id_updated")"), std::string::npos);
    EXPECT_NE(mem.records[1].find(R"("old":"01020304")"), std::string::npos);
    EXPECT_NE(mem.records[1].find(R"("new":"05060708")"), std::string::npos);
    EXPECT_NE(mem.records[1].find(R"("sequence_number":2)"), std::string::npos);

    EXPECT_NE(mem.records[2].find(R"("name":"quic:mtu_updated")"), std::string::npos);
    EXPECT_NE(mem.records[2].find(R"("old":1200,"new":1452,"done":true)"), std::string::npos);

    EXPECT_NE(mem.records[3].find(R"("name":"quic:path_assigned")"), std::string::npos);
    EXPECT_NE(mem.records[3].find(R"("path_id":"7")"), std::string::npos);
    EXPECT_NE(mem.records[3].find(R"("validated":true)"), std::string::npos);
    EXPECT_NE(mem.records[3].find(R"("trigger":"validated")"), std::string::npos);

    EXPECT_NE(mem.records[4].find(R"("name":"quic:stream_state_updated")"), std::string::npos);
    EXPECT_NE(mem.records[4].find(R"("stream_id":4,"stream_type":"bidirectional","stream_side":"sending")"),
              std::string::npos);
    EXPECT_NE(mem.records[4].find(R"("old":"send","new":"data_sent")"), std::string::npos);

    EXPECT_NE(mem.records[5].find(R"("name":"http:parameters_set")"), std::string::npos);
    EXPECT_NE(mem.records[5].find(R"("max_field_section_size":65536)"), std::string::npos);
    EXPECT_NE(mem.records[5].find(R"("enable_connect_protocol":true)"), std::string::npos);

    EXPECT_NE(mem.records[6].find(R"("name":"http:frame_created")"), std::string::npos);
    EXPECT_NE(mem.records[6].find(R"("frame_type":"headers")"), std::string::npos);

    EXPECT_NE(mem.records[7].find(R"("name":"http:frame_parsed")"), std::string::npos);
    EXPECT_NE(mem.records[7].find(R"("frame_type":"data")"), std::string::npos);

    EXPECT_NE(mem.records[8].find(R"("frame_type":"unknown","raw_frame_type":33)"), std::string::npos);
}

TEST(QuicQlogE2ETest, CapturesLiveHttp3RequestAndPhase3Events) {
    const auto unique_tag = std::chrono::steady_clock::now().time_since_epoch().count();
    const std::filesystem::path temp_dir =
            std::filesystem::temp_directory_path() / ("fiber_h3_qlog_e2e_" + std::to_string(unique_tag));
    ASSERT_TRUE(std::filesystem::create_directories(temp_dir));

    fiber::test::QuicTestTlsFile cert_file("h3_qlog_cert", fiber::test::kQuicTestCertificatePem);
    fiber::test::QuicTestTlsFile key_file("h3_qlog_key", fiber::test::kQuicTestPrivateKeyPem);
    ASSERT_TRUE(cert_file.valid());
    ASSERT_TRUE(key_file.valid());

    fiber::net::TlsCredentialOptions cred_opts{};
    cred_opts.certificate_chain = fiber::net::TlsPemSource::from_file(cert_file.path());
    cred_opts.private_key = fiber::net::TlsPemSource::from_file(key_file.path());
    auto cred = fiber::net::TlsCredential::create(cred_opts);
    ASSERT_TRUE(cred.has_value());

    QuicQlogDirectoryFactory server_qlog(QuicQlogDirectoryFactory::Options{
            .directory = temp_dir.string(),
            .sample_rate = 1,
            .max_active_traces = 8,
            .max_bytes_per_trace = std::size_t{1024} * 1024,
    });
    QuicQlogDirectoryFactory client_qlog(QuicQlogDirectoryFactory::Options{
            .directory = temp_dir.string(),
            .sample_rate = 1,
            .max_active_traces = 8,
            .max_bytes_per_trace = std::size_t{1024} * 1024,
    });

    fiber::event::EventLoopGroup server_group(1);
    fiber::event::EventLoopGroup client_group(1);
    server_group.start();
    client_group.start();

    constexpr std::string_view kSecretReqBody = "super-secret-body-payload";
    constexpr std::string_view kSecretHeaderVal = "top-secret-header-value";
    constexpr std::string_view kSecretRespBody = "h3-qlog-response-body";

    fiber::http::Server server(server_group.at(0), fiber::http::HttpHandler{});
    fiber::http::HttpServerTlsOptions tls_opts{};
    tls_opts.configure_callback = &fiber::net::configure_tls_with_credential;
    tls_opts.configure_ctx = &*cred;

    fiber::http::Http3Endpoint::Options ep_opts{};
    ep_opts.address = {IpAddress::loopback_v4(), 0};
    ep_opts.tls = tls_opts;
#if FIBER_ENABLE_QLOG
    ep_opts.http3.qlog = server_qlog.factory();
#endif
    ep_opts.handler = [kSecretRespBody](fiber::http::HttpExchange &exchange) -> fiber::async::Task<void> {
        bool complete = false;
        while (!complete) {
            auto chunk = co_await exchange.read_body(static_cast<std::size_t>(16 * 1024), 5s);
            if (!chunk) {
                co_return;
            }
            complete = chunk->complete();
        }
        fiber::http::HttpHeaders headers(exchange.pool());
        headers.set("content-length", std::to_string(kSecretRespBody.size()));
        auto sent = co_await exchange.send_header({
                .kind = fiber::http::OutgoingHeaderKind::Final,
                .status_code = 200,
                .headers = &headers,
                .body = fiber::http::HttpBodySpec::ContentLength(kSecretRespBody.size()),
                .end_stream = false,
        });
        if (!sent) {
            co_return;
        }
        (void) co_await exchange.write_all(reinterpret_cast<const std::uint8_t *>(kSecretRespBody.data()),
                                           kSecretRespBody.size(), true, 5s);
        co_return;
    };

    auto *h3_endpoint = server.add_endpoint<fiber::http::Http3Endpoint>(std::move(ep_opts));
    ASSERT_NE(h3_endpoint, nullptr);
    ASSERT_TRUE(server.start().has_value());

    std::promise<void> serve_done_promise;
    auto serve_done_future = serve_done_promise.get_future();
    fiber::async::spawn(server_group.at(0), [&server, &serve_done_promise]() -> fiber::async::DetachedTask {
        co_await server.serve();
        serve_done_promise.set_value();
        co_return;
    });

    const SocketAddress server_addr = h3_endpoint->local_addr();
    ASSERT_NE(server_addr.port(), 0);

    std::promise<bool> client_ok_promise;
    auto client_ok_future = client_ok_promise.get_future();
    const std::string &cert_path = cert_file.path();
    fiber::async::spawn(client_group.at(0), [&]() -> fiber::async::DetachedTask {
        bool ok = false;
        fiber::quic::QuicUdpEndpoint client_ep(client_group.at(0));
        fiber::quic::QuicUdpEndpoint::EndpointOptions c_opts{};
        c_opts.bind_addr = {IpAddress::loopback_v4(), 0};
#if FIBER_ENABLE_QLOG
        c_opts.qlog = client_qlog.factory();
#endif
        auto trust_store = fiber::net::TrustStore::create(fiber::net::TrustStoreOptions::from_file(cert_path));
        if (client_ep.init(c_opts).has_value() && trust_store.has_value() && client_ep.start().has_value()) {
            fiber::http::Http3Client::Options client_options{};
            client_options.tls.trust_store = trust_store->get();
            client_options.tls.verify_peer = true;
            fiber::http::Http3Client client(client_ep, client_options);

            fiber::http::Http3ClientConnectOptions connect_opts{};
            connect_opts.remote_addr = server_addr;
            connect_opts.server_name = "localhost";
            connect_opts.handshake_timeout = 5s;
            fiber::http::Http3ClientConnection conn(client, connect_opts);
            if (auto connected = co_await conn.connect(); connected.has_value()) {
                {
                    fiber::mem::BufPool pool;
                    fiber::http::HttpHeaders req_headers(pool);
                    req_headers.set("x-secret-token", kSecretHeaderVal);
                    req_headers.set("content-length", std::to_string(kSecretReqBody.size()));
                    fiber::http::ClientHttp3Exchange exchange = conn.open_exchange(pool);
                    auto sent_hdr = co_await exchange.send_request_header(
                            {
                                    .method = fiber::http::HttpMethod::Post,
                                    .scheme = "https",
                                    .authority = "localhost",
                                    .path = "/qlog-phase3",
                                    .headers = &req_headers,
                            },
                            false, 5s);
                    if (sent_hdr.has_value()) {
                        auto sent_body = co_await exchange.write_all(
                                reinterpret_cast<const std::uint8_t *>(kSecretReqBody.data()), kSecretReqBody.size(),
                                true, 5s);
                        if (sent_body.has_value() && *sent_body == kSecretReqBody.size()) {
                            auto resp_head = co_await exchange.read_header(5s);
                            if (resp_head.has_value() && *resp_head != nullptr && (*resp_head)->status_code == 200) {
                                std::size_t received_bytes = 0;
                                bool complete = false;
                                while (!complete) {
                                    auto chunk = co_await exchange.read_body(static_cast<std::size_t>(16 * 1024), 5s);
                                    if (!chunk) {
                                        break;
                                    }
                                    received_bytes += chunk->readable_bytes();
                                    complete = chunk->complete();
                                }
                                ok = complete && received_bytes == kSecretRespBody.size();
                            }
                        }
                    }
                }
                conn.shutdown(fiber::http::Http3ErrorCode::NoError);
                co_await fiber::async::sleep(30ms);
                co_await client_ep.shutdown();
                co_await conn.wait_closed();
            } else {
                co_await client_ep.shutdown();
            }
        }
        client_ok_promise.set_value(ok);
        co_return;
    });

    ASSERT_EQ(client_ok_future.wait_for(15s), std::future_status::ready);
    EXPECT_TRUE(client_ok_future.get());

    server.stop();
    ASSERT_EQ(serve_done_future.wait_for(10s), std::future_status::ready);
    serve_done_future.get();

    client_group.stop();
    client_group.join();
    server_group.stop();
    server_group.join();

    server_qlog.drain();
    client_qlog.drain();
    EXPECT_EQ(server_qlog.active_traces(), 0U);
    EXPECT_EQ(client_qlog.active_traces(), 0U);

    std::vector<std::filesystem::path> client_files;
    std::vector<std::filesystem::path> server_files;
    for (const auto &entry: std::filesystem::directory_iterator(temp_dir)) {
        const std::string name = entry.path().filename().string();
        if (name.ends_with("_client.sqlog")) {
            client_files.push_back(entry.path());
        } else if (name.ends_with("_server.sqlog")) {
            server_files.push_back(entry.path());
        }
    }

    if constexpr (fiber::quic::kQuicQlogCompiled) {
        EXPECT_EQ(client_qlog.opened_traces(), 1U);
        EXPECT_EQ(server_qlog.opened_traces(), 1U);
        ASSERT_EQ(client_files.size(), 1U);
        ASSERT_EQ(server_files.size(), 1U);

        for (const std::filesystem::path &path: {client_files[0], server_files[0]}) {
            const auto records = split_json_seq_file(path);
            ASSERT_GT(records.size(), 12U) << "Too few QLog records in " << path;
            for (const std::string &rec: records) {
                assert_valid_json_seq_record(rec);
                EXPECT_EQ(rec.find(kSecretReqBody), std::string::npos) << path;
                EXPECT_EQ(rec.find(kSecretHeaderVal), std::string::npos) << path;
                EXPECT_EQ(rec.find(kSecretRespBody), std::string::npos) << path;
            }
            EXPECT_TRUE(contains_event(records, "quic:connection_id_updated")) << path;
            EXPECT_TRUE(contains_event(records, "quic:stream_state_updated")) << path;
            EXPECT_TRUE(contains_event(records, "http:parameters_set")) << path;
            EXPECT_TRUE(contains_event(records, "http:frame_created")) << path;
            EXPECT_TRUE(contains_event(records, "http:frame_parsed")) << path;
        }
    } else {
        EXPECT_EQ(client_qlog.opened_traces(), 0U);
        EXPECT_EQ(server_qlog.opened_traces(), 0U);
        EXPECT_TRUE(client_files.empty());
        EXPECT_TRUE(server_files.empty());
    }

    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
}

TEST(QuicQlogFileSinkTest, AsyncDirectoryFactoryDrainsValidRecordsAndCountsBackpressureDrops) {
    const auto unique_tag = std::chrono::steady_clock::now().time_since_epoch().count();
    const std::filesystem::path temp_dir =
            std::filesystem::temp_directory_path() / ("fiber_quic_qlog_async_" + std::to_string(unique_tag));
    ASSERT_TRUE(std::filesystem::create_directories(temp_dir));

    {
        QuicQlogDirectoryFactory factory(QuicQlogDirectoryFactory::Options{
                .directory = temp_dir.string(),
                .sample_rate = 1,
                .max_active_traces = 4,
                .max_bytes_per_trace = std::size_t{256} * 1024,
                .async_writer = true,
                .async_max_queued_chunks = 8,
        });

        const SocketAddress remote(IpAddress::loopback_v4(), 4433);
        const QuicConnectionId odcid = make_cid({0xde, 0xad, 0xbe, 0xef});
        const auto t0 = std::chrono::steady_clock::now();

        {
            QuicQlogSink sink = factory.open_connection(QuicConnectionRole::Server, odcid, remote, kQuicVersion1);
            ASSERT_TRUE(sink.valid());
            QuicQlogTrace trace(sink, QuicQlogTraceInit{
                                              .role = QuicConnectionRole::Server,
                                              .odcid = odcid,
                                              .reference_time = t0,
                                      });
            QuicQlogFrameSummary frame{};
            frame.type = QuicFrameType::Stream;
            frame.u.stream.stream_id = 0;
            frame.u.stream.length = 1200;
            // Emit enough events (> 20 KiB) to span multiple 16 KiB async chunks.
            for (std::uint64_t pn = 0; pn < 200; ++pn) {
                frame.u.stream.offset = pn * 1200;
                EXPECT_TRUE(trace.emit_packet_sent(t0 + std::chrono::milliseconds(pn), QuicPacketType::Short, pn, 1232,
                                                   std::span<const QuicQlogFrameSummary>(&frame, 1)));
            }
        }

        factory.drain();
        EXPECT_EQ(factory.active_traces(), 0U);
        EXPECT_EQ(factory.opened_traces(), 1U);
        EXPECT_EQ(factory.async_dropped_records(), 0U);
        EXPECT_EQ(factory.async_dropped_chunks(), 0U);
    }

    const std::filesystem::path expected_path = temp_dir / "deadbeef_0_server.sqlog";
    ASSERT_TRUE(std::filesystem::exists(expected_path));
    const auto records = split_json_seq_file(expected_path);
    ASSERT_EQ(records.size(), 201U);
    for (const std::string &rec: records) {
        assert_valid_json_seq_record(rec);
    }

    // Verify backpressure drops records when async chunk pool capacity is 0 without leaking FDs.
    {
        QuicQlogDirectoryFactory drop_factory(QuicQlogDirectoryFactory::Options{
                .directory = temp_dir.string(),
                .sample_rate = 1,
                .max_active_traces = 4,
                .max_bytes_per_trace = std::size_t{64} * 1024,
                .async_writer = true,
                .async_max_queued_chunks = 0,
        });
        const SocketAddress remote(IpAddress::loopback_v4(), 4433);
        const QuicConnectionId odcid2 = make_cid({0xca, 0xfe, 0xba, 0xbe});
        const auto t0 = std::chrono::steady_clock::now();
        {
            QuicQlogSink sink = drop_factory.open_connection(QuicConnectionRole::Client, odcid2, remote, kQuicVersion1);
            ASSERT_TRUE(sink.valid());
            QuicQlogTrace trace(sink, QuicQlogTraceInit{
                                              .role = QuicConnectionRole::Client,
                                              .odcid = odcid2,
                                              .reference_time = t0,
                                      });
            EXPECT_FALSE(trace.emit_packet_dropped(t0 + 1ms, QuicPacketType::Short, 1200,
                                                   QuicQlogPacketDropTrigger::Unknown));
            EXPECT_GE(trace.dropped_events(), 1U);
        }
        drop_factory.drain();
        EXPECT_EQ(drop_factory.active_traces(), 0U);
        EXPECT_GE(drop_factory.async_dropped_chunks(), 1U);
        EXPECT_GE(drop_factory.async_dropped_records(), 1U);
    }

    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
}

TEST(QuicQlogFileSinkTest, AsyncWriterConcurrentStopAndSubmitCloseDoesNotRaceFdClose) {
    const auto unique_tag = std::chrono::steady_clock::now().time_since_epoch().count();
    const std::filesystem::path temp_dir =
            std::filesystem::temp_directory_path() / ("fiber_quic_qlog_stop_race_" + std::to_string(unique_tag));
    ASSERT_TRUE(std::filesystem::create_directories(temp_dir));

    for (int iter = 0; iter < 16; ++iter) {
        const std::filesystem::path file_path = temp_dir / ("trace_" + std::to_string(iter) + ".sqlog");
        const int fd = ::open(file_path.c_str(), O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
        ASSERT_GE(fd, 0);

        fiber::quic::QuicQlogAsyncWriter writer(fiber::quic::QuicQlogAsyncWriter::Options{
                .max_queued_chunks = 64,
        });
        ASSERT_TRUE(writer.start());
        std::atomic<std::size_t> active{1};

        std::string expected;
        for (int i = 0; i < 32; ++i) {
            auto *chunk = writer.acquire_chunk();
            ASSERT_NE(chunk, nullptr);
            const char fill = static_cast<char>('a' + (i % 26));
            chunk->data.fill(fill);
            chunk->len = 1024;
            expected.append(1024, fill);
            writer.submit_chunk(fd, chunk);
        }

        auto *tail = writer.acquire_chunk();
        ASSERT_NE(tail, nullptr);
        constexpr std::string_view kTail = "END_MARKER\n";
        std::memcpy(tail->data.data(), kTail.data(), kTail.size());
        tail->len = kTail.size();
        expected.append(kTail);

        std::thread stopper([&]() { writer.stop(); });
        writer.submit_close(fd, tail, &active);
        stopper.join();

        EXPECT_EQ(active.load(std::memory_order_acquire), 0U);
        EXPECT_EQ(writer.write_errors(), 0U);

        std::ifstream ifs(file_path, std::ios::binary);
        std::string actual((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        EXPECT_EQ(actual, expected);
    }

    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
}

TEST(QuicQlogFileSinkTest, AsyncWriterSubmitAfterStopCleansUpChunksAndRunsInlineClose) {
    const auto unique_tag = std::chrono::steady_clock::now().time_since_epoch().count();
    const std::filesystem::path temp_dir =
            std::filesystem::temp_directory_path() / ("fiber_quic_qlog_after_stop_" + std::to_string(unique_tag));
    ASSERT_TRUE(std::filesystem::create_directories(temp_dir));

    const std::filesystem::path file_path = temp_dir / "after_stop.sqlog";
    const int fd = ::open(file_path.c_str(), O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
    ASSERT_GE(fd, 0);

    fiber::quic::QuicQlogAsyncWriter writer(fiber::quic::QuicQlogAsyncWriter::Options{
            .max_queued_chunks = 4,
    });
    ASSERT_TRUE(writer.start());
    auto *dropped_chunk = writer.acquire_chunk();
    auto *close_chunk = writer.acquire_chunk();
    ASSERT_NE(dropped_chunk, nullptr);
    ASSERT_NE(close_chunk, nullptr);
    dropped_chunk->len = 4;
    constexpr std::string_view kPayload = "inline-close\n";
    std::memcpy(close_chunk->data.data(), kPayload.data(), kPayload.size());
    close_chunk->len = kPayload.size();

    writer.stop();

    std::atomic<std::size_t> active{1};
    writer.submit_chunk(fd, dropped_chunk);
    writer.submit_close(fd, close_chunk, &active);
    EXPECT_EQ(active.load(std::memory_order_acquire), 0U);
    EXPECT_EQ(writer.write_errors(), 0U);

    std::ifstream ifs(file_path, std::ios::binary);
    std::string actual((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    EXPECT_EQ(actual, kPayload);

    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
}

TEST(QuicQlogDirectoryFactoryDeathTest, DestructorAssertsWhenActiveTracesRemain) {
    const auto unique_tag = std::chrono::steady_clock::now().time_since_epoch().count();
    const std::filesystem::path temp_dir =
            std::filesystem::temp_directory_path() / ("fiber_quic_qlog_death_" + std::to_string(unique_tag));
    ASSERT_TRUE(std::filesystem::create_directories(temp_dir));

    EXPECT_DEATH(
            {
                QuicQlogSink leaked{};
                {
                    QuicQlogDirectoryFactory factory(QuicQlogDirectoryFactory::Options{
                            .directory = temp_dir.string(),
                            .sample_rate = 1,
                            .max_active_traces = 4,
                            .async_writer = false,
                    });
                    const SocketAddress remote(IpAddress::loopback_v4(), 4433);
                    const QuicConnectionId odcid = make_cid({0x01, 0x02, 0x03, 0x04});
                    leaked = factory.open_connection(QuicConnectionRole::Server, odcid, remote, kQuicVersion1);
                }
                if (leaked.ops != nullptr && leaked.ops->destroy != nullptr) {
                    leaked.ops->destroy(leaked.ctx);
                }
            },
            "active_traces_");

    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
}

template<typename T>
concept HasQlogMember = requires(T t) { t.qlog; };

TEST(QuicQlogObjectSizeTest, ConnectionAndStreamOverheadStaysBounded) {
    static_assert(HasQlogMember<fiber::http::Http3ServerOptions> == fiber::quic::kQuicQlogCompiled);
    static_assert(HasQlogMember<fiber::quic::QuicUdpEndpoint::EndpointOptions> == fiber::quic::kQuicQlogCompiled);

    // QuicConnection carries at most one raw pointer (+8 B) under FIBER_ENABLE_QLOG=ON
    // and +0 B under FIBER_ENABLE_QLOG=OFF. QuicStream adds +0 B (its 1-byte send-state
    // tracker fits inside existing alignment padding).
    const std::size_t conn_size = sizeof(fiber::quic::QuicConnection);
    const std::size_t stream_size = sizeof(fiber::quic::QuicStream);
    EXPECT_LE(conn_size, std::size_t{13312});
    EXPECT_LE(stream_size, std::size_t{512});
    EXPECT_LE(sizeof(fiber::quic::QuicQlogTrace *), std::size_t{8});
    EXPECT_LE(sizeof(fiber::quic::QuicQlogTrace), std::size_t{256});
    static_assert(sizeof(fiber::quic::QuicQlogAsyncWriter::OpNode) == 32);
    static_assert(sizeof(fiber::quic::QuicQlogAsyncWriter::Chunk) == fiber::quic::kQuicQlogAsyncChunkSize);
}

TEST(QuicQlogTest, InlineJsonWriterFormatsFixedPointTimeEscapesStringsAndGuardsWorstCaseAckEcn) {
    MemoryQlogSink mem_sink;
    const auto t0 = std::chrono::steady_clock::time_point{1000ms};
    QuicQlogTrace trace(mem_sink.as_sink(), QuicQlogTraceInit{
                                                    .role = QuicConnectionRole::Server,
                                                    .odcid = make_cid({0x01, 0x02, 0x03, 0x04}),
                                                    .reference_time = t0,
                                                    .vantage_name = "fiber\"node\\\n\t\x01",
                                            });
    ASSERT_EQ(mem_sink.records.size(), 1U);
    assert_valid_json_seq_record(mem_sink.records[0]);
    EXPECT_NE(mem_sink.records[0].find(R"("name":"fiber\"node\\\n\t\u0001")"), std::string::npos);

    // Fixed-point relative time: integer ms, trimmed fractional ms, full 3-digit fractional ms.
    EXPECT_TRUE(trace.emit_packet_dropped(t0 + 5000us, QuicPacketType::Short, 64, QuicQlogPacketDropTrigger::Unknown));
    EXPECT_NE(mem_sink.records.back().find(R"("time":5,)"), std::string::npos);

    EXPECT_TRUE(trace.emit_packet_dropped(t0 + 5120us, QuicPacketType::Short, 64, QuicQlogPacketDropTrigger::Unknown));
    EXPECT_NE(mem_sink.records.back().find(R"("time":5.12,)"), std::string::npos);

    EXPECT_TRUE(trace.emit_packet_dropped(t0 + 5001us, QuicPacketType::Short, 64, QuicQlogPacketDropTrigger::Unknown));
    EXPECT_NE(mem_sink.records.back().find(R"("time":5.001,)"), std::string::npos);

    // Worst-case AckEcn frames (all uint64_max fields ~258 B each) must truncate cleanly
    // without overflowing the 8 KiB record buffer or dropping the event.
    std::vector<QuicQlogFrameSummary> huge_acks;
    huge_acks.reserve(64);
    for (int i = 0; i < 64; ++i) {
        QuicQlogFrameSummary f{};
        f.type = QuicFrameType::AckEcn;
        f.u.ack = QuicQlogFrameSummary::Ack{
                .largest = std::numeric_limits<std::uint64_t>::max(),
                .delay = std::numeric_limits<std::uint64_t>::max(),
                .first_range = std::numeric_limits<std::uint64_t>::max(),
                .range_count = std::numeric_limits<std::uint64_t>::max(),
                .ect0 = std::numeric_limits<std::uint64_t>::max(),
                .ect1 = std::numeric_limits<std::uint64_t>::max(),
                .ce = std::numeric_limits<std::uint64_t>::max(),
        };
        huge_acks.push_back(f);
    }
    ASSERT_TRUE(trace.emit_packet_sent(t0 + 6ms, QuicPacketType::Short, 1, 1200, huge_acks, "quote\"trigger"));
    EXPECT_EQ(trace.dropped_events(), 0U);
    assert_valid_json_seq_record(mem_sink.records.back());
    EXPECT_NE(mem_sink.records.back().find(R"("trigger":"quote\"trigger")"), std::string::npos);
    EXPECT_NE(mem_sink.records.back().find(R"("frames_truncated":true)"), std::string::npos);
}

TEST(QuicQlogFileSinkTest, AsyncDefaultAvoidsOdcidCollisionAndCoalescesWritevChunks) {
    const auto unique_tag = std::chrono::steady_clock::now().time_since_epoch().count();
    const std::filesystem::path temp_dir =
            std::filesystem::temp_directory_path() / ("fiber_quic_qlog_odcid_seq_" + std::to_string(unique_tag));
    ASSERT_TRUE(std::filesystem::create_directories(temp_dir));

    QuicQlogDirectoryFactory::Options opts{};
    EXPECT_TRUE(opts.async_writer);
    opts.directory = temp_dir.string();
    opts.sample_rate = 1;
    opts.max_active_traces = 4;

    const QuicConnectionId same_odcid = make_cid({0xaa, 0xbb, 0xcc, 0xdd});
    const SocketAddress remote(IpAddress::loopback_v4(), 4433);
    const auto t0 = std::chrono::steady_clock::now();

    {
        QuicQlogDirectoryFactory factory(std::move(opts));
        for (int run = 0; run < 2; ++run) {
            QuicQlogSink sink = factory.open_connection(QuicConnectionRole::Server, same_odcid, remote, kQuicVersion1);
            ASSERT_TRUE(sink.valid());
            QuicQlogTrace trace(sink, QuicQlogTraceInit{
                                              .role = QuicConnectionRole::Server,
                                              .odcid = same_odcid,
                                              .reference_time = t0,
                                      });
            QuicQlogFrameSummary frame{};
            frame.type = QuicFrameType::Stream;
            frame.u.stream.stream_id = 0;
            frame.u.stream.length = 1200;
            // Emit ~48 KiB (> 3 chunks) so writev batching and submit_and_acquire_chunk are exercised.
            for (std::uint64_t pn = 0; pn < 400; ++pn) {
                frame.u.stream.offset = pn * 1200;
                EXPECT_TRUE(trace.emit_packet_sent(t0 + std::chrono::milliseconds(pn), QuicPacketType::Short, pn, 1232,
                                                   std::span<const QuicQlogFrameSummary>(&frame, 1)));
            }
        }
        factory.drain();
        EXPECT_EQ(factory.active_traces(), 0U);
        EXPECT_EQ(factory.opened_traces(), 2U);
    }

    const std::filesystem::path first_file = temp_dir / "aabbccdd_0_server.sqlog";
    const std::filesystem::path second_file = temp_dir / "aabbccdd_1_server.sqlog";
    ASSERT_TRUE(std::filesystem::exists(first_file));
    ASSERT_TRUE(std::filesystem::exists(second_file));
    for (const auto &path: {first_file, second_file}) {
        const auto records = split_json_seq_file(path);
        ASSERT_EQ(records.size(), 401U) << path;
        for (const std::string &rec: records) {
            assert_valid_json_seq_record(rec);
        }
    }

    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
}

TEST(QuicQlogFileSinkTest, AsyncWriterDecouplesStagingFromQueuedQuotaAndBoundsIdleCache) {
    const auto unique_tag = std::chrono::steady_clock::now().time_since_epoch().count();
    const std::filesystem::path temp_dir =
            std::filesystem::temp_directory_path() / ("fiber_quic_qlog_quota_cache_" + std::to_string(unique_tag));
    ASSERT_TRUE(std::filesystem::create_directories(temp_dir));

    // 1. Decoupled staging quota lets 8 active sinks stage concurrently even when max_queued_chunks == 2,
    //    and bounds retained free chunks after a burst to max_cached_chunks == 3.
    {
        const std::filesystem::path file_path = temp_dir / "burst.sqlog";
        const int fd = ::open(file_path.c_str(), O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
        ASSERT_GE(fd, 0);

        fiber::quic::QuicQlogAsyncWriter writer(fiber::quic::QuicQlogAsyncWriter::Options{
                .max_queued_chunks = 2,
                .max_staging_chunks = 8,
                .max_cached_chunks = 3,
        });
        ASSERT_TRUE(writer.start());

        std::array<fiber::quic::QuicQlogAsyncWriter::Chunk *, 8> staged{};
        for (auto *&chunk: staged) {
            chunk = writer.acquire_chunk();
            ASSERT_NE(chunk, nullptr);
        }
        EXPECT_EQ(writer.staged_chunks(), 8U);
        EXPECT_EQ(writer.queued_chunks(), 0U);
        // 9th staging acquisition exceeds max_staging_chunks.
        EXPECT_EQ(writer.acquire_chunk(), nullptr);
        EXPECT_EQ(writer.dropped_chunks(), 1U);

        // Recycle all 8 staging chunks (empty) -> cache must stay bounded at 3.
        for (auto *chunk: staged) {
            writer.submit_chunk(fd, chunk);
        }
        EXPECT_EQ(writer.staged_chunks(), 0U);
        EXPECT_LE(writer.cached_chunks(), 3U);

        // Close FD cleanly via writer.
        std::atomic<std::size_t> active{1};
        writer.submit_close(fd, nullptr, &active);
        writer.drain();
        EXPECT_EQ(active.load(std::memory_order_acquire), 0U);
        EXPECT_EQ(writer.queued_chunks(), 0U);
        EXPECT_LE(writer.cached_chunks(), 3U);
        writer.stop();
    }

    // 2. Peak burst of 32 queued chunks trims idle cache down to max_cached_chunks == 4 after drain.
    {
        const std::filesystem::path file_path = temp_dir / "peak_trim.sqlog";
        const int fd = ::open(file_path.c_str(), O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
        ASSERT_GE(fd, 0);

        fiber::quic::QuicQlogAsyncWriter writer(fiber::quic::QuicQlogAsyncWriter::Options{
                .max_queued_chunks = 64,
                .max_staging_chunks = 32,
                .max_cached_chunks = 4,
        });
        ASSERT_TRUE(writer.start());

        std::array<fiber::quic::QuicQlogAsyncWriter::Chunk *, 32> burst{};
        for (auto *&chunk: burst) {
            chunk = writer.acquire_chunk();
            ASSERT_NE(chunk, nullptr);
            chunk->data[0] = 'x';
            chunk->len = 1;
        }
        for (auto *chunk: burst) {
            writer.submit_chunk(fd, chunk);
        }
        writer.drain();
        EXPECT_EQ(writer.written_chunks(), 32U);
        EXPECT_EQ(writer.staged_chunks(), 0U);
        EXPECT_EQ(writer.queued_chunks(), 0U);
        EXPECT_LE(writer.cached_chunks(), 4U);

        std::atomic<std::size_t> active{1};
        writer.submit_close(fd, nullptr, &active);
        writer.drain();
        EXPECT_EQ(active.load(std::memory_order_acquire), 0U);
        writer.stop();
    }

    // 3. QuicQlogDirectoryFactory decouples max_active_traces staging from async_max_queued_chunks.
    {
        QuicQlogDirectoryFactory factory(QuicQlogDirectoryFactory::Options{
                .directory = temp_dir.string(),
                .sample_rate = 1,
                .max_active_traces = 8,
                .max_bytes_per_trace = std::size_t{64} * 1024,
                .async_writer = true,
                .async_max_queued_chunks = 2,
                .async_max_cached_chunks = 3,
        });

        const SocketAddress remote(IpAddress::loopback_v4(), 4433);
        const auto t0 = std::chrono::steady_clock::now();
        {
            std::array<std::unique_ptr<QuicQlogTrace>, 8> traces{};
            for (std::uint8_t i = 0; i < 8; ++i) {
                const QuicConnectionId odcid = make_cid({0x10, 0x20, 0x30, i});
                QuicQlogSink sink = factory.open_connection(QuicConnectionRole::Server, odcid, remote, kQuicVersion1);
                ASSERT_TRUE(sink.valid());
                traces[i] = std::make_unique<QuicQlogTrace>(sink, QuicQlogTraceInit{
                                                                          .role = QuicConnectionRole::Server,
                                                                          .odcid = odcid,
                                                                          .reference_time = t0,
                                                                  });
            }
            for (std::size_t i = 0; i < traces.size(); ++i) {
                EXPECT_TRUE(traces[i]->emit_packet_dropped(t0 + std::chrono::milliseconds(i + 1), QuicPacketType::Short,
                                                           1200, QuicQlogPacketDropTrigger::Unknown));
                EXPECT_EQ(traces[i]->dropped_events(), 0U);
            }
            EXPECT_EQ(factory.async_dropped_chunks(), 0U);
            EXPECT_EQ(factory.async_dropped_records(), 0U);
            // Close in pairs with drain() so the 2-chunk queued I/O backlog never overflows on teardown.
            for (std::size_t i = 0; i < traces.size(); ++i) {
                traces[i].reset();
                if ((i % 2U) == 1U) {
                    factory.drain();
                }
            }
        }
        factory.drain();
        EXPECT_EQ(factory.active_traces(), 0U);
        EXPECT_EQ(factory.opened_traces(), 8U);
        EXPECT_EQ(factory.async_dropped_chunks(), 0U);
        EXPECT_EQ(factory.async_dropped_records(), 0U);
    }

    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
}

} // namespace
