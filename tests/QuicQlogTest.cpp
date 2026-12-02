#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include <fiber/common/json/JsonEncode.h>
#include <fiber/common/json/JsonParser.h>
#include <fiber/net/IpAddress.h>
#include <fiber/net/SocketAddress.h>
#include <fiber/quic/QuicQlog.h>
#include <fiber/quic/QuicQlogFileSink.h>
#include <fiber/quic/QuicVersion.h>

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
        frame.stream_id = i * 4;
        frame.offset = i * 100;
        frame.length = 100;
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

    const std::filesystem::path file1 = temp_dir / "0a1b2c3d_server.sqlog";
    const std::filesystem::path file2 = temp_dir / "4e5f6071_client.sqlog";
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

} // namespace
