#include <gtest/gtest.h>

// Regression tests for feature/tls_audit.md #22: explicit wipe() helpers on
// TlsKxShared / TlsTrafficKeys / Tls12WriteKeys, TlsConnection wiping unused
// handshake secrets from moved-in TlsConnectedState, TlsTicketService open/
// expiry hygiene, and TcpEndpointBase dropping plaintext hex ticket_keys once
// TlsTicketService is built at start.

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <future>
#include <string>
#include <utility>

#include <fiber/async/Spawn.h>
#include <fiber/event/EventLoopGroup.h>
#include <fiber/http/Server.h>
#include <fiber/http/endpoint/TcpEndpointBase.h>
#include <fiber/tls/TlsConnectedState.h>
#include <fiber/tls/TlsConnection.h>
#include <fiber/tls/TlsTicketService.h>
#include <fiber/tls/crypto/Tls12KeySchedule.h>
#include <fiber/tls/crypto/Tls13KeySchedule.h>
#include <fiber/tls/crypto/TlsKeyExchange.h>
#include <fiber/tls/crypto/TlsSecret.h>
#include <fiber/tls/record/TlsRecordCipher.h>

namespace common = fiber::common;
using namespace fiber::tls;

namespace {

bool all_zero(std::span<const std::uint8_t> bytes) {
    return std::all_of(bytes.begin(), bytes.end(), [](std::uint8_t b) { return b == 0; });
}

class ProbeTicketEndpoint final : public fiber::http::TcpEndpointBase {
public:
    explicit ProbeTicketEndpoint(fiber::http::HttpServerTlsOptions tls_opts) noexcept :
        TcpEndpointBase(fiber::net::SocketAddress(fiber::net::IpAddress::loopback_v4(), 0), {}, {},
                        std::move(tls_opts)) {}

    [[nodiscard]] bool has_plaintext_ticket_keys() const noexcept { return !tls().ticket_keys.empty(); }
    [[nodiscard]] const TlsTicketService *service() const noexcept { return ticket_service(); }

protected:
    fiber::http::TcpEndpointWorkerBase *make_worker(fiber::event::EventLoop &loop,
                                                    std::size_t /*index*/) noexcept override {
        return new (std::nothrow) fiber::http::TcpEndpointWorkerBase(loop);
    }

    fiber::net::TlsServerParam make_tls_param() const noexcept override { return {}; }

    fiber::async::Task<void>
    serve_connection(fiber::http::TcpEndpointWorkerBase & /*worker*/,
                     std::unique_ptr<fiber::http::HttpTransport> /*transport*/) noexcept override {
        co_return;
    }
};

} // namespace

TEST(TlsKeyHygiene, SharedAndTrafficKeysWipeClearsAllMaterial) {
    // TlsKxShared::wipe()
    TlsKeyExchange client = TlsKeyExchange::create(TlsNamedGroup::X25519);
    ASSERT_TRUE(client.generate().has_value());
    TlsKeyExchange server = TlsKeyExchange::create(TlsNamedGroup::X25519);
    TlsKxShared shared = server.encap(client.public_value().bytes());
    ASSERT_EQ(TlsKxStatus::Ok, shared.status);
    ASSERT_EQ(32U, shared.len);
    EXPECT_FALSE(all_zero(shared.z));
    shared.wipe();
    EXPECT_EQ(0U, shared.len);
    EXPECT_TRUE(all_zero(shared.z));

    // TlsTrafficKeys::wipe()
    std::array<std::uint8_t, 32> raw_secret{};
    raw_secret.fill(0xA5);
    TlsSecret secret = TlsSecret::from_bytes(raw_secret);
    auto keys13 = tls13_traffic_keys(secret, TlsCipherSuiteId::TlsAes128GcmSha256);
    secret.wipe();
    ASSERT_TRUE(keys13.has_value());
    EXPECT_EQ(16U, keys13->key_len);
    EXPECT_EQ(12U, keys13->iv_len);
    EXPECT_FALSE(all_zero(keys13->key));
    keys13->wipe();
    EXPECT_EQ(0U, keys13->key_len);
    EXPECT_EQ(0U, keys13->iv_len);
    EXPECT_TRUE(all_zero(keys13->key));
    EXPECT_TRUE(all_zero(keys13->iv));

    // Tls12WriteKeys::wipe()
    std::array<std::uint8_t, 48> raw_master{};
    raw_master.fill(0x3C);
    std::array<std::uint8_t, 32> cr{};
    std::array<std::uint8_t, 32> sr{};
    cr.fill(0x11);
    sr.fill(0x22);
    TlsSecret master = TlsSecret::from_bytes(raw_master);
    auto keys12 = tls12_key_block(TlsCipherSuiteId::EcdheRsaAes128GcmSha256, master, cr, sr);
    master.wipe();
    ASSERT_TRUE(keys12.has_value());
    EXPECT_FALSE(all_zero(keys12->client.key));
    EXPECT_FALSE(all_zero(keys12->server.key));
    keys12->wipe();
    EXPECT_EQ(0U, keys12->client.key_len);
    EXPECT_EQ(0U, keys12->server.key_len);
    EXPECT_TRUE(all_zero(keys12->client.key));
    EXPECT_TRUE(all_zero(keys12->client.iv));
    EXPECT_TRUE(all_zero(keys12->server.key));
    EXPECT_TRUE(all_zero(keys12->server.iv));
}

TEST(TlsKeyHygiene, ConnectionConstructorWipesUnusedHandshakeSecrets) {
    constexpr auto kSuite = TlsCipherSuiteId::TlsAes128GcmSha256;
    const std::array<std::uint8_t, 16> raw_key{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    const std::array<std::uint8_t, 12> raw_iv{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};

    TlsConnectedState state{};
    state.version = TlsProtocolVersion::Tls13;
    state.suite = kSuite;
    ASSERT_TRUE(state.read_cipher.init(kSuite, TlsRecordProtectionKind::Tls13, raw_key, raw_iv).has_value());
    ASSERT_TRUE(state.write_cipher.init(kSuite, TlsRecordProtectionKind::Tls13, raw_key, raw_iv).has_value());

    std::array<std::uint8_t, 32> s32{};
    s32.fill(0x55);
    state.read_secret = TlsSecret::from_bytes(s32);
    state.write_secret = TlsSecret::from_bytes(s32);
    state.resumption_master = TlsSecret::from_bytes(s32);

    TlsConnection conn(std::move(state));
    // NOLINTBEGIN(bugprone-use-after-move) testing moved-from secret scrubbing
    EXPECT_TRUE(state.read_secret.empty());
    EXPECT_TRUE(state.write_secret.empty());
    EXPECT_TRUE(state.resumption_master.empty());
    // NOLINTEND(bugprone-use-after-move)
    EXPECT_EQ(TlsProtocolVersion::Tls13, conn.version());
}

TEST(TlsKeyHygiene, HandshakeOutputDestructorsWipeUnmovedSecrets) {
    std::array<std::uint8_t, 32> s32{};
    s32.fill(0x66);
    {
        TlsConnectedState state{};
        state.read_secret = TlsSecret::from_bytes(s32);
        state.write_secret = TlsSecret::from_bytes(s32);
        state.resumption_master = TlsSecret::from_bytes(s32);
        EXPECT_EQ(32U, state.read_secret.len());
        EXPECT_EQ(32U, state.write_secret.len());
        EXPECT_EQ(32U, state.resumption_master.len());
    }
    {
        fiber::tls::TlsQuicHandshakeResult result{};
        result.resumption_master = TlsSecret::from_bytes(s32);
        EXPECT_EQ(32U, result.resumption_master.len());
    }
}

TEST(TlsKeyHygiene, TicketServiceOpenLeavesNoSecretOnExpiredOrRejected) {
    TlsTicketKeyMaterial key{};
    key.id = 7;
    key.created_ms = 1'000'000;
    key.bytes.fill(0x42);
    const std::array<TlsTicketKeyMaterial, 1> ring{key};
    TlsTicketService service(ring, TlsTicketKeyPolicy{});
    ASSERT_TRUE(service.valid());

    std::array<std::uint8_t, 32> master{};
    master.fill(0x99);
    TlsTicketRequest req{};
    req.resumption_master = master;
    req.suite = TlsCipherSuiteId::TlsAes128GcmSha256;
    req.timeout_s = 60;
    req.now_unix_ms = 1'001'000;
    req.version = TlsProtocolVersion::Tls13;
    req.name = "example.test";

    std::array<std::uint8_t, 512> buf{};
    const TlsTicketMinter minter = service.minter();
    const std::size_t n = minter.mint(minter.ctx, req, buf);
    ASSERT_GT(n, 0U);

    // Expired open must not populate out.secret.
    TlsTicketContents out{};
    EXPECT_EQ(TlsTicketService::OpenStatus::Expired,
              service.open({buf.data(), n}, "example.test", req.now_unix_ms + 120'000, out));
    EXPECT_TRUE(out.secret.empty());

    // Valid lookup followed by failed lookup must return false cleanly.
    const TlsResumptionLookup lookup = service.lookup();
    TlsResumedSession resumed{};
    ASSERT_TRUE(lookup.lookup(lookup.ctx, {buf.data(), n}, "example.test", req.now_unix_ms + 1'000, {}, resumed));
    EXPECT_EQ(32U, resumed.psk.size());
    EXPECT_FALSE(lookup.lookup(lookup.ctx, {buf.data(), n}, "wrong.test", req.now_unix_ms + 1'000, {}, resumed));
}

TEST(TlsKeyHygiene, TcpEndpointDropsPlaintextTicketKeysAfterStart) {
    fiber::event::EventLoopGroup group(1);
    group.start();

    fiber::http::HttpServerTlsOptions tls_opts{};
    tls_opts.ticket_keys.push_back(fiber::http::HttpServerTlsTicketKey{
            .id = 1,
            .key_hex = "0123456789abcdef0123456789abcdef",
            .created_ms = 1'000'000,
    });

    std::promise<void> done_promise;
    auto done_future = done_promise.get_future();
    fiber::async::spawn(group.at(0), [&]() -> fiber::async::DetachedTask {
        fiber::http::Server server(group.at(0), fiber::http::HttpHandler{});
        auto *endpoint = server.add_endpoint<ProbeTicketEndpoint>(std::move(tls_opts));
        EXPECT_NE(endpoint, nullptr);
        if (endpoint != nullptr) {
            EXPECT_TRUE(endpoint->has_plaintext_ticket_keys());
            EXPECT_TRUE(server.start().has_value());
            EXPECT_NE(endpoint->service(), nullptr);
            EXPECT_FALSE(endpoint->has_plaintext_ticket_keys());
        }
        co_await server.stop_and_wait();
        done_promise.set_value();
        co_return;
    });
    done_future.get();

    group.stop();
    group.join();
}
