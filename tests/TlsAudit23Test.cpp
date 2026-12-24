#include <gtest/gtest.h>

// Regression tests for feature/tls_audit.md #23 (items 1-3): ALPN/SNI/PSK/
// KeyShare/RI/Cert13-ext RFC checks, pre-fork CCS, QUIC callback ordering,
// RFC 8446 §5.1 key-boundary alignment, TLS 1.2 RI echo rules, and
// TlsRecordCipher sequence exhaustion protection.

#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <string_view>
#include <vector>

#include "LoopTestSupport.h"
#include "TlsCertFixtures.h"
#include "tls/handshake/TlsClientHandshakeEngine.h"
#include "tls/handshake/TlsServerHandshakeEngine.h"

#include <fiber/common/IoError.h>
#include <fiber/common/mem/IoBuf.h>
#include <fiber/tls/TlsConfig.h>
#include <fiber/tls/TlsConnectedState.h>
#include <fiber/tls/TlsConnection.h>
#include <fiber/tls/TlsVersion.h>
#include <fiber/tls/crypto/TlsCertificate.h>
#include <fiber/tls/crypto/TlsSignature.h>
#include <fiber/tls/handshake/TlsExtensionCodec.h>
#include <fiber/tls/handshake/TlsHandshakeCodec.h>
#include <fiber/tls/handshake/TlsHandshakeMessage.h>
#include <fiber/tls/record/TlsRecord.h>
#include <fiber/tls/record/TlsRecordCipher.h>
#include <fiber/tls/record/TlsRecordFramer.h>

namespace common = fiber::common;
using namespace fiber::tls;

namespace fiber::tls {

struct TlsRecordCipherTestAccess {
    static void set_sequence(TlsRecordCipher &cipher, std::uint64_t seq) noexcept { cipher.seq_ = seq; }
};

} // namespace fiber::tls

namespace {

void put_u16(std::vector<std::uint8_t> &out, std::uint16_t v) {
    out.push_back(static_cast<std::uint8_t>(v >> 8U));
    out.push_back(static_cast<std::uint8_t>(v));
}

std::vector<std::uint8_t> make_ext(std::uint16_t type, std::span<const std::uint8_t> payload) {
    std::vector<std::uint8_t> out;
    put_u16(out, type);
    put_u16(out, static_cast<std::uint16_t>(payload.size()));
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

std::vector<std::uint8_t> make_ch_body(std::span<const std::uint8_t> suites, std::span<const std::uint8_t> compression,
                                       std::span<const std::uint8_t> extensions) {
    std::vector<std::uint8_t> out;
    put_u16(out, 0x0303);
    out.insert(out.end(), 32, 0x11); // random
    out.push_back(0); // session_id len
    put_u16(out, static_cast<std::uint16_t>(suites.size()));
    out.insert(out.end(), suites.begin(), suites.end());
    out.push_back(static_cast<std::uint8_t>(compression.size()));
    out.insert(out.end(), compression.begin(), compression.end());
    if (!extensions.empty()) {
        put_u16(out, static_cast<std::uint16_t>(extensions.size()));
        out.insert(out.end(), extensions.begin(), extensions.end());
    }
    return out;
}

std::vector<std::uint8_t> wrap_record(TlsContentType type, std::uint16_t version,
                                      std::span<const std::uint8_t> payload) {
    std::vector<std::uint8_t> out(kTlsRecordHeaderSize + payload.size());
    tls_encode_record_header(out.data(), type, version, static_cast<std::uint16_t>(payload.size()));
    if (!payload.empty()) {
        std::memcpy(out.data() + kTlsRecordHeaderSize, payload.data(), payload.size());
    }
    return out;
}

fiber::mem::IoBuf buf_from(std::span<const std::uint8_t> bytes) {
    auto buf = fiber::mem::IoBuf::allocate(bytes.size());
    if (!bytes.empty()) {
        std::memcpy(buf.writable_data(), bytes.data(), bytes.size());
        buf.commit(bytes.size());
    }
    return buf;
}

std::span<const char> text_span(std::string_view s) { return {s.data(), s.size()}; }

} // namespace

TEST(TlsAudit23Codec, RejectsEmptyAlpnAndGuardsEmptyContains) {
    // TlsAlpnCursor rejects 0-length protocol name.
    const std::array<std::uint8_t, 1> zero_entry{0x00};
    TlsAlpnCursor cursor(zero_entry);
    std::string_view name;
    EXPECT_EQ(common::IoErr::Invalid, cursor.next(name).error());

    // ClientHello ALPN rejects empty list and 0-length entry.
    const std::array<std::uint8_t, 2> suites{0x13, 0x01};
    const std::array<std::uint8_t, 1> comp{0x00};
    const std::array<std::uint8_t, 2> empty_alpn_payload{0x00, 0x00};
    const auto empty_ext = make_ext(static_cast<std::uint16_t>(TlsExtensionType::Alpn), empty_alpn_payload);
    const auto empty_ch = make_ch_body(suites, comp, empty_ext);
    TlsClientHello hello;
    EXPECT_EQ(common::IoErr::Invalid, tls_decode_client_hello(empty_ch.data(), empty_ch.size(), hello).error());

    const std::array<std::uint8_t, 3> zero_name_payload{0x00, 0x01, 0x00};
    const auto zero_ext = make_ext(static_cast<std::uint16_t>(TlsExtensionType::Alpn), zero_name_payload);
    const auto zero_ch = make_ch_body(suites, comp, zero_ext);
    EXPECT_EQ(common::IoErr::Invalid, tls_decode_client_hello(zero_ch.data(), zero_ch.size(), hello).error());

    // TlsAlpnProtocolsView::contains never calls memcmp with null/zero length.
    const TlsAlpnProtocolsView zero_view(zero_entry);
    EXPECT_FALSE(zero_view.contains(std::string_view{}));
    EXPECT_FALSE(zero_view.contains("h2"));
    const std::array<std::uint8_t, 3> h2_wire{0x02, 'h', '2'};
    const TlsAlpnProtocolsView valid_view(h2_wire);
    EXPECT_FALSE(valid_view.contains(std::string_view{}));
    EXPECT_TRUE(valid_view.contains("h2"));
}

TEST(TlsAudit23Codec, ServerNameRejectsEmptyListEmptyHostAndDuplicateHost) {
    const std::array<std::uint8_t, 2> suites{0x13, 0x01};
    const std::array<std::uint8_t, 1> comp{0x00};
    TlsClientHello hello;

    // Empty ServerNameList.
    const std::array<std::uint8_t, 2> empty_list{0x00, 0x00};
    auto ch = make_ch_body(suites, comp, make_ext(0, empty_list));
    EXPECT_EQ(common::IoErr::Invalid, tls_decode_client_hello(ch.data(), ch.size(), hello).error());

    // Empty host_name.
    const std::array<std::uint8_t, 5> empty_host{0x00, 0x03, 0x00, 0x00, 0x00};
    ch = make_ch_body(suites, comp, make_ext(0, empty_host));
    EXPECT_EQ(common::IoErr::Invalid, tls_decode_client_hello(ch.data(), ch.size(), hello).error());

    // Duplicate host_name entries.
    const std::array<std::uint8_t, 10> dup_host{0x00, 0x08, 0x00, 0x00, 0x01, 'a', 0x00, 0x00, 0x01, 'b'};
    ch = make_ch_body(suites, comp, make_ext(0, dup_host));
    EXPECT_EQ(common::IoErr::Invalid, tls_decode_client_hello(ch.data(), ch.size(), hello).error());
}

TEST(TlsAudit23Codec, PreSharedKeyRejectsEmptyListsEmptyIdentityAndShortBinder) {
    const std::array<std::uint8_t, 2> suites{0x13, 0x01};
    const std::array<std::uint8_t, 1> comp{0x00};
    TlsClientHello hello;

    // 0 identities + 0 binders.
    const std::array<std::uint8_t, 4> empty_psk{0x00, 0x00, 0x00, 0x00};
    auto ch = make_ch_body(suites, comp, make_ext(41, empty_psk));
    EXPECT_EQ(common::IoErr::Invalid, tls_decode_client_hello(ch.data(), ch.size(), hello).error());

    // Empty identity (len = 0) with 32-byte binder.
    std::vector<std::uint8_t> zero_id{0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x21, 0x20};
    zero_id.insert(zero_id.end(), 32, 0xAA);
    ch = make_ch_body(suites, comp, make_ext(41, zero_id));
    EXPECT_EQ(common::IoErr::Invalid, tls_decode_client_hello(ch.data(), ch.size(), hello).error());

    // 31-byte binder (< 32 B minimum).
    std::vector<std::uint8_t> short_binder{0x00, 0x07, 0x00, 0x01, 0x55, 0x00, 0x00, 0x00, 0x01, 0x00, 0x20, 0x1F};
    short_binder.insert(short_binder.end(), 31, 0xBB);
    ch = make_ch_body(suites, comp, make_ext(41, short_binder));
    EXPECT_EQ(common::IoErr::Invalid, tls_decode_client_hello(ch.data(), ch.size(), hello).error());
}

TEST(TlsAudit23Codec, KeyShareRejectsDuplicateClientGroupAndZeroLenServerShare) {
    const std::array<std::uint8_t, 2> suites{0x13, 0x01};
    const std::array<std::uint8_t, 1> comp{0x00};
    TlsClientHello ch_out;

    // Two X25519 entries in ClientHello key_share.
    const std::array<std::uint8_t, 12> dup_ks{0x00, 0x0A, 0x00, 0x1D, 0x00, 0x01, 0xAA, 0x00, 0x1D, 0x00, 0x01, 0xBB};
    const auto ch = make_ch_body(suites, comp, make_ext(51, dup_ks));
    EXPECT_EQ(common::IoErr::Invalid, tls_decode_client_hello(ch.data(), ch.size(), ch_out).error());

    // ServerHello with 4-byte {group, len=0} key_share must be rejected.
    auto make_sh = [](std::span<const std::uint8_t> ks_payload) {
        std::vector<std::uint8_t> sh;
        put_u16(sh, 0x0303);
        sh.insert(sh.end(), 32, 0x22);
        sh.push_back(0);
        put_u16(sh, 0x1301);
        sh.push_back(0);
        const auto ext = make_ext(51, ks_payload);
        put_u16(sh, static_cast<std::uint16_t>(ext.size()));
        sh.insert(sh.end(), ext.begin(), ext.end());
        return sh;
    };
    const std::array<std::uint8_t, 4> zero_sh_ks{0x00, 0x1D, 0x00, 0x00};
    const auto bad_sh = make_sh(zero_sh_ks);
    TlsServerHello sh_out;
    EXPECT_EQ(common::IoErr::Invalid, tls_decode_server_hello(bad_sh.data(), bad_sh.size(), sh_out).error());

    // 2-byte HRR selected_group form remains valid.
    const std::array<std::uint8_t, 2> hrr_ks{0x00, 0x1D};
    const auto hrr_sh = make_sh(hrr_ks);
    ASSERT_TRUE(tls_decode_server_hello(hrr_sh.data(), hrr_sh.size(), sh_out).has_value());
    EXPECT_TRUE(sh_out.has_key_share);
    EXPECT_EQ(0x001DU, sh_out.key_share_group);
    EXPECT_TRUE(sh_out.key_share.empty());
}

TEST(TlsAudit23Codec, RenegotiationInfoAndCertificate13ExtensionsValidated) {
    const std::array<std::uint8_t, 2> suites{0xC0, 0x2F};
    const std::array<std::uint8_t, 1> comp{0x00};
    TlsClientHello hello;

    // Empty RI payload (missing 1-byte vector length) -> Invalid.
    auto ch = make_ch_body(suites, comp, make_ext(0xFF01, {}));
    EXPECT_EQ(common::IoErr::Invalid, tls_decode_client_hello(ch.data(), ch.size(), hello).error());

    // Mismatched RI length byte -> Invalid.
    const std::array<std::uint8_t, 2> bad_ri{0x02, 0x00};
    ch = make_ch_body(suites, comp, make_ext(0xFF01, bad_ri));
    EXPECT_EQ(common::IoErr::Invalid, tls_decode_client_hello(ch.data(), ch.size(), hello).error());

    // Non-empty valid RI format decodes and preserves raw bytes for the engine.
    const std::array<std::uint8_t, 2> non_empty_ri{0x01, 0xAA};
    ch = make_ch_body(suites, comp, make_ext(0xFF01, non_empty_ri));
    ASSERT_TRUE(tls_decode_client_hello(ch.data(), ch.size(), hello).has_value());
    EXPECT_TRUE(hello.has_renegotiation_info);
    ASSERT_EQ(2U, hello.renegotiation_info.size());
    EXPECT_EQ(0x01U, hello.renegotiation_info[0]);

    // Certificate13 per-entry extensions: malformed and duplicate rejected.
    auto make_cert13 = [](std::span<const std::uint8_t> entry_exts) {
        std::vector<std::uint8_t> body;
        body.push_back(0); // context len
        const std::size_t entry_len = 3 + 2 + 2 + entry_exts.size();
        body.push_back(static_cast<std::uint8_t>(entry_len >> 16U));
        body.push_back(static_cast<std::uint8_t>(entry_len >> 8U));
        body.push_back(static_cast<std::uint8_t>(entry_len));
        body.push_back(0);
        body.push_back(0);
        body.push_back(2);
        body.push_back(0x30);
        body.push_back(0x00);
        put_u16(body, static_cast<std::uint16_t>(entry_exts.size()));
        body.insert(body.end(), entry_exts.begin(), entry_exts.end());
        return body;
    };
    TlsCertificate13 cert_out;
    const std::array<std::uint8_t, 2> valid_ext_payload{0x01, 0x02};
    const auto valid_ext = make_ext(5, valid_ext_payload);
    const auto good_cert = make_cert13(valid_ext);
    EXPECT_TRUE(tls_decode_certificate_13(good_cert.data(), good_cert.size(), cert_out).has_value());

    const std::array<std::uint8_t, 3> truncated_ext{0x00, 0x05, 0x00};
    const auto bad_cert = make_cert13(truncated_ext);
    EXPECT_EQ(common::IoErr::Invalid, tls_decode_certificate_13(bad_cert.data(), bad_cert.size(), cert_out).error());

    std::vector<std::uint8_t> dup_ext = valid_ext;
    dup_ext.insert(dup_ext.end(), valid_ext.begin(), valid_ext.end());
    const auto dup_cert = make_cert13(dup_ext);
    EXPECT_EQ(common::IoErr::Invalid, tls_decode_certificate_13(dup_cert.data(), dup_cert.size(), cert_out).error());
}

TEST(TlsAudit23Fsm, PreForkCcsIsUnexpectedMessageOnBothEndpoints) {
    fiber::test::run_in_loop([](fiber::mem::IoBufNodePool &) {
        const std::array<std::uint8_t, 1> ccs_payload{0x01};
        const auto ccs_rec = wrap_record(TlsContentType::ChangeCipherSpec, kTlsRecordVersionTls12, ccs_payload);

        // Client pre-fork CCS.
        TlsClientConfig ccfg{};
        ccfg.verify_peer = false;
        TlsClientHandshakeEngine client(ccfg, nullptr);
        ASSERT_FALSE(client.failed());
        auto cevent = client.feed(buf_from(ccs_rec));
        ASSERT_TRUE(cevent.has_value());
        EXPECT_EQ(TlsClientHandshakeEngine::Event::Failed, *cevent);
        EXPECT_EQ(TlsAlertDesc::UnexpectedMessage, client.failure_alert());

        // Server pre-fork CCS.
        auto chain = TlsCertificateChain::parse_pem_bundle(text_span(certfix::kLeafRsaPem));
        auto key = TlsPrivateKey::parse_pem(text_span(certfix::kRsa2048KeyPem));
        ASSERT_TRUE(chain.has_value() && key.has_value());
        TlsServerConfig scfg{};
        scfg.chain = &*chain;
        scfg.key = &*key;
        TlsServerHandshakeEngine server(scfg, nullptr, nullptr);
        ASSERT_FALSE(server.failed());
        auto sevent = server.feed(buf_from(ccs_rec));
        ASSERT_TRUE(sevent.has_value());
        EXPECT_EQ(TlsServerHandshakeEngine::Event::Failed, *sevent);
        EXPECT_EQ(TlsAlertDesc::UnexpectedMessage, server.failure_alert());
    });
}

TEST(TlsAudit23Fsm, QuicPeerTransportParamsCallbackSkippedOnInvalidClientHello) {
    fiber::test::run_in_loop([](fiber::mem::IoBufNodePool &) {
        auto chain = TlsCertificateChain::parse_pem_bundle(text_span(certfix::kLeafRsaPem));
        auto key = TlsPrivateKey::parse_pem(text_span(certfix::kRsa2048KeyPem));
        ASSERT_TRUE(chain.has_value() && key.has_value());

        struct Sink {
            bool params_called = false;
            TlsAlertDesc alert = TlsAlertDesc::CloseNotify;
        } sink;
        TlsQuicCallbacks cb{};
        cb.set_secret = [](void *, TlsQuicLevel, bool, TlsCipherSuiteId, std::span<const std::uint8_t>) noexcept {
            return true;
        };
        cb.add_handshake_data = [](void *, TlsQuicLevel, std::span<const std::uint8_t>) noexcept { return true; };
        cb.on_peer_transport_params = [](void *ctx, std::span<const std::uint8_t>) noexcept {
            static_cast<Sink *>(ctx)->params_called = true;
        };
        cb.send_alert = [](void *ctx, TlsAlertDesc desc) noexcept { static_cast<Sink *>(ctx)->alert = desc; };
        cb.ctx = &sink;

        static constexpr std::string_view kAlpn[] = {"h3"};
        TlsServerConfig scfg{};
        scfg.chain = &*chain;
        scfg.key = &*key;
        scfg.alpn = kAlpn;
        scfg.min_version = kTlsVersionTls13;
        scfg.max_version = kTlsVersionTls13;
        scfg.quic = &cb;

        // Build a QUIC CH with 0x39 transport params + 1.3 supported_versions,
        // but NON-NULL compression method: must fail before on_peer_transport_params.
        const std::array<std::uint8_t, 2> suites{0x13, 0x01};
        const std::array<std::uint8_t, 1> bad_comp{0x01};
        const std::array<std::uint8_t, 3> sv_payload{0x02, 0x03, 0x04};
        const std::array<std::uint8_t, 2> tp_payload{0x01, 0x00};
        std::vector<std::uint8_t> exts =
                make_ext(static_cast<std::uint16_t>(TlsExtensionType::SupportedVersions), sv_payload);
        const auto tp_ext = make_ext(static_cast<std::uint16_t>(TlsExtensionType::QuicTransportParameters), tp_payload);
        exts.insert(exts.end(), tp_ext.begin(), tp_ext.end());
        const auto ch_body = make_ch_body(suites, bad_comp, exts);
        std::vector<std::uint8_t> ch_msg(kTlsHandshakeHeaderSize + ch_body.size());
        ASSERT_TRUE(tls_encode_handshake_message(TlsHandshakeType::ClientHello, ch_body, ch_msg).has_value());

        TlsServerHandshakeEngine server(scfg, nullptr, nullptr);
        fiber::mem::IoBufChain chain_in;
        ASSERT_TRUE(chain_in.append(buf_from(ch_msg)));
        auto ev = server.feed_quic(TlsQuicLevel::Initial, chain_in);
        ASSERT_TRUE(ev.has_value());
        EXPECT_EQ(TlsServerHandshakeEngine::Event::Failed, *ev);
        EXPECT_EQ(TlsAlertDesc::IllegalParameter, sink.alert);
        EXPECT_FALSE(sink.params_called);
    });
}

TEST(TlsAudit23Fsm, TrailingBytesInKeyBoundaryRecordRejected) {
    fiber::test::run_in_loop([](fiber::mem::IoBufNodePool &) {
        // 1. Server rejects ClientHello followed by trailing bytes in the same record.
        auto chain = TlsCertificateChain::parse_pem_bundle(text_span(certfix::kLeafRsaPem));
        auto key = TlsPrivateKey::parse_pem(text_span(certfix::kRsa2048KeyPem));
        ASSERT_TRUE(chain.has_value() && key.has_value());

        TlsClientConfig ccfg{};
        ccfg.verify_peer = false;
        TlsClientHandshakeEngine client(ccfg, nullptr);
        fiber::mem::IoBufChain ch_wire = client.take_output();
        // Extract the ClientHello handshake message out of the first record.
        std::vector<std::uint8_t> ch_rec_bytes;
        while (auto *front = ch_wire.first_readable()) {
            ch_rec_bytes.insert(ch_rec_bytes.end(), front->readable_data(), front->readable_data() + front->readable());
            ch_wire.consume_and_compact(front->readable());
        }
        ASSERT_GT(ch_rec_bytes.size(), kTlsRecordHeaderSize);
        std::vector<std::uint8_t> ch_plus_trailing(ch_rec_bytes.begin() + kTlsRecordHeaderSize, ch_rec_bytes.end());
        ch_plus_trailing.push_back(0x00); // 1 trailing byte inside the same Handshake record
        const auto bad_rec = wrap_record(TlsContentType::Handshake, kTlsRecordVersionTls12, ch_plus_trailing);

        TlsServerConfig scfg{};
        scfg.chain = &*chain;
        scfg.key = &*key;
        TlsServerHandshakeEngine server(scfg, nullptr, nullptr);
        auto ev = server.feed(buf_from(bad_rec));
        ASSERT_TRUE(ev.has_value());
        EXPECT_EQ(TlsServerHandshakeEngine::Event::Failed, *ev);
        EXPECT_EQ(TlsAlertDesc::UnexpectedMessage, server.failure_alert());

        // 2. TlsConnection rejects KeyUpdate with trailing bytes in the same record.
        constexpr auto kSuite = TlsCipherSuiteId::TlsAes128GcmSha256;
        const std::array<std::uint8_t, 16> raw_key{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
        const std::array<std::uint8_t, 12> raw_iv{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
        TlsConnectedState state{};
        state.version = TlsProtocolVersion::Tls13;
        state.suite = kSuite;
        ASSERT_TRUE(state.read_cipher.init(kSuite, TlsRecordProtectionKind::Tls13, raw_key, raw_iv).has_value());
        ASSERT_TRUE(state.write_cipher.init(kSuite, TlsRecordProtectionKind::Tls13, raw_key, raw_iv).has_value());
        std::array<std::uint8_t, 32> app_secret{};
        app_secret.fill(0x33);
        state.client_app_secret = TlsSecret::from_bytes(app_secret);
        state.server_app_secret = TlsSecret::from_bytes(app_secret);
        TlsConnection conn(TlsConnectionRole::Client, std::move(state));

        TlsRecordCipher peer_write;
        ASSERT_TRUE(peer_write.init(kSuite, TlsRecordProtectionKind::Tls13, raw_key, raw_iv).has_value());
        // KeyUpdate (5 bytes) + 1 trailing byte in the same sealed Handshake record.
        const std::array<std::uint8_t, 6> ku_trailing{
                static_cast<std::uint8_t>(TlsHandshakeType::KeyUpdate), 0, 0, 1, 0, 0xFF};
        const std::size_t ct_len = peer_write.seal_output_size(ku_trailing.size());
        std::vector<std::uint8_t> ct(ct_len);
        const auto sealed = peer_write.seal(TlsContentType::Handshake, ku_trailing, ct);
        ASSERT_EQ(TlsRecordCipher::Status::Ok, sealed.status);
        const auto rec_wire = wrap_record(TlsContentType::ApplicationData, kTlsRecordVersionTls12, ct);
        auto wire_buf = buf_from(rec_wire);
        const TlsRecordSpan span{
                .offset = kTlsRecordHeaderSize,
                .length = static_cast<std::uint16_t>(ct_len),
                .legacy_version = kTlsRecordVersionTls12,
                .type = TlsContentType::ApplicationData,
        };
        conn.on_records(wire_buf, {&span, 1});
        EXPECT_TRUE(conn.failed());
    });
}

TEST(TlsAudit23Fsm, Tls12ServerRenegotiationInfoEchoRules) {
    fiber::test::run_in_loop([](fiber::mem::IoBufNodePool &) {
        auto chain = TlsCertificateChain::parse_pem_bundle(text_span(certfix::kLeafRsaPem));
        auto key = TlsPrivateKey::parse_pem(text_span(certfix::kRsa2048KeyPem));
        ASSERT_TRUE(chain.has_value() && key.has_value());

        TlsServerConfig scfg{};
        scfg.chain = &*chain;
        scfg.key = &*key;
        scfg.min_version = kTlsVersionTls12;
        scfg.max_version = kTlsVersionTls12;

        const std::array<std::uint8_t, 1> comp{0x00};
        const std::array<std::uint8_t, 4> groups{0x00, 0x02, 0x00, 0x1D};
        const std::array<std::uint8_t, 4> sigalgs{0x00, 0x02, 0x04, 0x01}; // RsaPkcs1Sha256
        std::vector<std::uint8_t> base_exts = make_ext(10, groups);
        const auto sig_ext = make_ext(13, sigalgs);
        base_exts.insert(base_exts.end(), sig_ext.begin(), sig_ext.end());

        auto run_ch = [&](std::span<const std::uint8_t> suites, std::span<const std::uint8_t> exts,
                          TlsServerHandshakeEngine &server) {
            const auto ch_body = make_ch_body(suites, comp, exts);
            std::vector<std::uint8_t> ch_msg(kTlsHandshakeHeaderSize + ch_body.size());
            EXPECT_TRUE(tls_encode_handshake_message(TlsHandshakeType::ClientHello, ch_body, ch_msg).has_value());
            return server.feed(buf_from(wrap_record(TlsContentType::Handshake, kTlsRecordVersionTls12, ch_msg)));
        };

        // 1. Non-empty RI on initial handshake -> HandshakeFailure.
        {
            const std::array<std::uint8_t, 2> suites{0xC0, 0x2F};
            std::vector<std::uint8_t> exts = base_exts;
            const std::array<std::uint8_t, 2> bad_ri{0x01, 0xAA};
            const auto ri_ext = make_ext(0xFF01, bad_ri);
            exts.insert(exts.end(), ri_ext.begin(), ri_ext.end());
            TlsServerHandshakeEngine server(scfg, nullptr, nullptr);
            auto ev = run_ch(suites, exts, server);
            ASSERT_TRUE(ev.has_value());
            EXPECT_EQ(TlsServerHandshakeEngine::Event::Failed, *ev);
            EXPECT_EQ(TlsAlertDesc::HandshakeFailure, server.failure_alert());
        }

        auto decode_first_sh = [](fiber::mem::IoBufChain out, std::vector<std::uint8_t> &wire) {
            wire.clear();
            while (auto *front = out.first_readable()) {
                wire.insert(wire.end(), front->readable_data(), front->readable_data() + front->readable());
                out.consume_and_compact(front->readable());
            }
            TlsServerHello sh{};
            EXPECT_GT(wire.size(), kTlsRecordHeaderSize + kTlsHandshakeHeaderSize);
            const auto hdr =
                    tls_decode_handshake_header(wire.data() + kTlsRecordHeaderSize, wire.size() - kTlsRecordHeaderSize);
            EXPECT_TRUE(hdr.has_value());
            if (hdr.has_value()) {
                EXPECT_EQ(TlsHandshakeType::ServerHello, hdr->type);
                EXPECT_TRUE(tls_decode_server_hello(wire.data() + kTlsRecordHeaderSize + kTlsHandshakeHeaderSize,
                                                    hdr->length, sh)
                                    .has_value());
            }
            return sh;
        };

        // 2. Neither RI ext nor 0x00FF SCSV -> SH must NOT echo RI.
        {
            const std::array<std::uint8_t, 2> suites{0xC0, 0x2F};
            TlsServerHandshakeEngine server(scfg, nullptr, nullptr);
            auto ev = run_ch(suites, base_exts, server);
            ASSERT_TRUE(ev.has_value());
            EXPECT_EQ(TlsServerHandshakeEngine::Event::None, *ev);
            std::vector<std::uint8_t> wire;
            const TlsServerHello sh = decode_first_sh(server.take_output(), wire);
            EXPECT_FALSE(sh.has_renegotiation_info);
        }

        // 3. 0x00FF SCSV in cipher_suites (no RI ext) -> SH MUST echo empty RI.
        {
            const std::array<std::uint8_t, 4> suites_with_scsv{0xC0, 0x2F, 0x00, 0xFF};
            TlsServerHandshakeEngine server(scfg, nullptr, nullptr);
            auto ev = run_ch(suites_with_scsv, base_exts, server);
            ASSERT_TRUE(ev.has_value());
            EXPECT_EQ(TlsServerHandshakeEngine::Event::None, *ev);
            std::vector<std::uint8_t> wire;
            const TlsServerHello sh = decode_first_sh(server.take_output(), wire);
            EXPECT_TRUE(sh.has_renegotiation_info);
            ASSERT_EQ(1U, sh.renegotiation_info.size());
            EXPECT_EQ(0x00U, sh.renegotiation_info[0]);
        }
    });
}

TEST(TlsAudit23Record, CipherSequenceExhaustionPreventsWrap) {
    constexpr auto kSuite = TlsCipherSuiteId::TlsAes128GcmSha256;
    const std::array<std::uint8_t, 16> raw_key{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    const std::array<std::uint8_t, 12> raw_iv{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};

    TlsRecordCipher writer;
    TlsRecordCipher reader;
    ASSERT_TRUE(writer.init(kSuite, TlsRecordProtectionKind::Tls13, raw_key, raw_iv).has_value());
    ASSERT_TRUE(reader.init(kSuite, TlsRecordProtectionKind::Tls13, raw_key, raw_iv).has_value());

    constexpr std::uint64_t kMaxSeq = std::numeric_limits<std::uint64_t>::max();
    TlsRecordCipherTestAccess::set_sequence(writer, kMaxSeq - 1);
    TlsRecordCipherTestAccess::set_sequence(reader, kMaxSeq - 1);

    const std::array<std::uint8_t, 4> plain{'p', 'i', 'n', 'g'};
    std::vector<std::uint8_t> ct(writer.seal_output_size(plain.size()));
    const auto last_ok = writer.seal(TlsContentType::ApplicationData, plain, ct);
    ASSERT_EQ(TlsRecordCipher::Status::Ok, last_ok.status);
    EXPECT_EQ(kMaxSeq, writer.sequence());

    std::vector<std::uint8_t> opened(reader.open_output_size(ct.size()));
    const auto open_ok = reader.open(TlsContentType::ApplicationData, kTlsRecordVersionTls12,
                                     static_cast<std::uint16_t>(ct.size()), ct, opened);
    ASSERT_EQ(TlsRecordCipher::Status::Ok, open_ok.status);
    EXPECT_EQ(kMaxSeq, reader.sequence());

    // At UINT64_MAX, all seal/open variants must refuse without wrapping to 0.
    EXPECT_EQ(TlsRecordCipher::Status::SeqExhausted, writer.seal(TlsContentType::ApplicationData, plain, ct).status);
    EXPECT_EQ(kMaxSeq, writer.sequence());

    std::array<std::uint8_t, 4> ct_body{};
    std::array<std::uint8_t, 17> ct_tag{};
    EXPECT_EQ(TlsRecordCipher::Status::SeqExhausted,
              writer.seal_scatter(TlsContentType::ApplicationData, plain, ct_body, {}, ct_tag).status);
    EXPECT_EQ(kMaxSeq, writer.sequence());

    EXPECT_EQ(TlsRecordCipher::Status::SeqExhausted,
              reader.open(TlsContentType::ApplicationData, kTlsRecordVersionTls12,
                          static_cast<std::uint16_t>(ct.size()), ct, opened)
                      .status);
    EXPECT_EQ(kMaxSeq, reader.sequence());

    EXPECT_EQ(TlsRecordCipher::Status::SeqExhausted,
              reader.open_scatter(TlsContentType::ApplicationData, kTlsRecordVersionTls12,
                                  static_cast<std::uint16_t>(ct.size()), {},
                                  std::span<const std::uint8_t>{ct.data(), ct.size() - 16},
                                  std::span<const std::uint8_t>{ct.data() + ct.size() - 16, 16}, opened)
                      .status);
    EXPECT_EQ(kMaxSeq, reader.sequence());
}
