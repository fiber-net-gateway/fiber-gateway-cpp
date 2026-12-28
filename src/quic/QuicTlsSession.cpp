#include <fiber/quic/QuicTlsSession.h>

#include <fiber/quic/QuicUdpEndpoint.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <memory>
#include <new>
#include <span>
#include <utility>
#include <vector>

#include <fiber/common/Assert.h>
#include <fiber/net/TlsCredential.h>
#include <fiber/net/TlsServerHandshakeConfig.h>
#include <fiber/net/TrustStore.h>
#include <fiber/net/detail/TlsClientStaging.h>
#include <fiber/quic/QuicConnection.h>
#include <fiber/quic/QuicCursor.h>
#include <fiber/quic/QuicFrame.h>
#if FIBER_ENABLE_QLOG
#include <fiber/quic/QuicQlog.h>
#endif
#include <fiber/tls/TlsConfig.h>
#include <fiber/tls/TlsTicketService.h>
#include <fiber/tls/crypto/Tls13KeySchedule.h>
#include <fiber/tls/crypto/TlsSecret.h>
#include "quic/QuicCrypto.h"
#include "quic/QuicTransportParamsCodec.h"
#include "tls/handshake/TlsClientHandshakeEngine.h"
#include "tls/handshake/TlsServerHandshakeEngine.h"

namespace fiber::quic {

namespace {

using net::detail::system_now_unix_ms;

// Post-handshake CRYPTO is a raw handshake-message stream (10 §7). One bound
// covers the buffered tail and each message: NSTs are the only legal content
// and real tickets are a few hundred bytes.
constexpr std::size_t kMaxPostHandshakeBytes = static_cast<const std::size_t>(64 * 1024);
constexpr std::size_t kTlsHandshakeHeaderSize = 4;

[[nodiscard]] tls::TlsQuicLevel tls_level_from_encryption(QuicEncryptionLevel level) noexcept {
    switch (level) {
        case QuicEncryptionLevel::Initial:
            return tls::TlsQuicLevel::Initial;
        case QuicEncryptionLevel::EarlyData:
            return tls::TlsQuicLevel::EarlyData;
        case QuicEncryptionLevel::Handshake:
            return tls::TlsQuicLevel::Handshake;
        case QuicEncryptionLevel::Application:
            return tls::TlsQuicLevel::Application;
    }
    return tls::TlsQuicLevel::Application;
}

[[nodiscard]] QuicEncryptionLevel encryption_level_from_tls(tls::TlsQuicLevel level) noexcept {
    switch (level) {
        case tls::TlsQuicLevel::Initial:
            return QuicEncryptionLevel::Initial;
        case tls::TlsQuicLevel::EarlyData:
            return QuicEncryptionLevel::EarlyData;
        case tls::TlsQuicLevel::Handshake:
            return QuicEncryptionLevel::Handshake;
        case tls::TlsQuicLevel::Application:
            return QuicEncryptionLevel::Application;
    }
    return QuicEncryptionLevel::Application;
}

[[nodiscard]] std::optional<QuicCryptoSuite> quic_suite_from_tls(tls::TlsCipherSuiteId suite) noexcept {
    switch (suite) {
        case tls::TlsCipherSuiteId::TlsAes128GcmSha256:
            return QuicCryptoSuite::Aes128GcmSha256;
        case tls::TlsCipherSuiteId::TlsAes256GcmSha384:
            return QuicCryptoSuite::Aes256GcmSha384;
        case tls::TlsCipherSuiteId::TlsChacha20Poly1305Sha256:
            return QuicCryptoSuite::ChaCha20Poly1305Sha256;
        default:
            // 1.2-only suites can't be negotiated with the engines pinned to
            // 1.3 in QUIC mode.
            return std::nullopt;
    }
}

// RFC 8446 §4.6.1 NewSessionTicket body: u32 lifetime + u32 ticket_age_add +
// opaque nonce<0..255> + opaque ticket<1..65535> + extensions. Only the
// early_data extension (42, u32) is defined; anything unknown is skipped per
// §4.1.1 extension tolerance (the receipt path stores no unknown state).
struct NstDecoded {
    std::uint32_t lifetime_s = 0;
    std::uint32_t ticket_age_add = 0;
    std::span<const std::uint8_t> nonce{};
    std::span<const std::uint8_t> ticket{};
    std::uint32_t max_early_data = 0;
};

[[nodiscard]] bool decode_new_session_ticket(std::span<const std::uint8_t> body, NstDecoded &out) noexcept {
    if (body.size() < 11) { // 4 + 4 + 1 + 2 + 0 (empty extension block)
        return false;
    }
    std::size_t off = 0;
    const auto be16 = [&body](std::size_t at) noexcept {
        return static_cast<std::uint16_t>((static_cast<std::uint16_t>(body[at]) << 8) | body[at + 1]);
    };
    const auto be32 = [&body](std::size_t at) noexcept {
        return (static_cast<std::uint32_t>(body[at]) << 24) | (static_cast<std::uint32_t>(body[at + 1]) << 16) |
               (static_cast<std::uint32_t>(body[at + 2]) << 8) | static_cast<std::uint32_t>(body[at + 3]);
    };
    out.lifetime_s = be32(off);
    off += 4;
    out.ticket_age_add = be32(off);
    off += 4;
    const std::size_t nonce_len = body[off++];
    if (off + nonce_len + 2 > body.size()) {
        return false;
    }
    out.nonce = body.subspan(off, nonce_len);
    off += nonce_len;
    const std::size_t ticket_len = be16(off);
    off += 2;
    if (off + ticket_len + 2 > body.size() || ticket_len == 0) {
        return false;
    }
    out.ticket = body.subspan(off, ticket_len);
    off += ticket_len;
    const std::size_t ext_block = be16(off);
    off += 2;
    if (off + ext_block != body.size()) {
        return false;
    }
    const std::size_t ext_end = off + ext_block;
    while (off + 4 <= ext_end) {
        const std::uint16_t type = be16(off);
        const std::uint16_t len = be16(off + 2);
        off += 4;
        if (off + len > ext_end) {
            return false;
        }
        if (type == 42 && len == 4) { // early_data
            out.max_early_data = be32(off);
        }
        off += len;
    }
    return off == ext_end;
}

struct QuicServerTransportParamsWire {
    std::size_t len = 0;
    std::size_t zero_rtt_len = 0; // the leading slice governing early data — the 0-RTT gate's binding
};

// version_information (RFC 9368 §3): mandatory on v2 connections (RFC 9369
// §4), absent on v1 — v1-only peers predate it and §8 keeps them tolerated.
// Client: Available Versions = versions this first flight is compatible with,
// descending preference; without compatible negotiation the v2 first flight
// speaks only v2. Server: the Fully Deployed Versions of this build.
void fill_version_information(QuicConnection &connection, QuicTransportParams &params,
                              QuicTransportParamOwner owner) noexcept {
    // v2 connections always carry it (RFC 9369 §4); a v1 connection carries
    // it when the client advertises a multi-version preference — the invite
    // for compatible version negotiation (feature/quic_v2.md C1).
    const bool client_advertises =
            owner == QuicTransportParamOwner::Client && connection.version_preference().size() > 1;
    if (connection.version() != kQuicVersion2 && !client_advertises) {
        return;
    }
    params.version_information.present = true;
    params.version_information.chosen = connection.version();
    if (owner == QuicTransportParamOwner::Client && connection.version() == kQuicVersion2) {
        params.version_information.available_count = 1;
        params.version_information.available[0] = kQuicVersion2;
        return;
    }
    if (owner == QuicTransportParamOwner::Client) {
        // Available Versions = versions this first flight is compatible with,
        // descending preference (RFC 9368 §3) — the preference list itself.
        std::uint8_t count = 0;
        for (const std::uint32_t preferred: connection.version_preference()) {
            if (count >= params.version_information.available.size()) {
                break;
            }
            params.version_information.available[count++] = preferred;
        }
        params.version_information.available_count = count;
        return;
    }
    if (owner == QuicTransportParamOwner::Server) {
        // Fully Deployed Versions of this deployment (RFC 9368 §5): the
        // endpoint's configured list.
        std::uint8_t count = 0;
        for (const std::uint32_t supported: connection.endpoint().supported_versions()) {
            if (count >= params.version_information.available.size()) {
                break;
            }
            params.version_information.available[count++] = supported;
        }
        params.version_information.available_count = count;
    }
}

[[nodiscard]] common::IoResult<std::size_t>
create_client_transport_params(QuicConnection &connection, std::uint8_t *out, std::size_t out_cap) noexcept {
    const QuicTransportSettings &settings = connection.local_transport();
    QuicTransportParams params{};
    params.max_idle_timeout = static_cast<std::uint64_t>(settings.max_idle_timeout.count());
    params.max_udp_payload_size = settings.max_udp_payload_size;
    params.initial_max_data = settings.initial_max_data;
    params.initial_max_stream_data_bidi_local = settings.initial_max_stream_data_bidi_local;
    params.initial_max_stream_data_bidi_remote = settings.initial_max_stream_data_bidi_remote;
    params.initial_max_stream_data_uni = settings.initial_max_stream_data_uni;
    params.initial_max_streams_bidi = settings.initial_max_streams_bidi;
    params.initial_max_streams_uni = settings.initial_max_streams_uni;
    params.ack_delay_exponent = settings.ack_delay_exponent;
    params.max_ack_delay = static_cast<std::uint64_t>(settings.max_ack_delay.count());
    params.active_connection_id_limit = settings.active_connection_id_limit;
    params.disable_active_migration = settings.disable_active_migration;
    params.has_initial_source_connection_id = true;
    params.initial_source_connection_id = connection.local_connection_id();
    fill_version_information(connection, params, QuicTransportParamOwner::Client);

    QuicWriteCursor writer(out, out_cap);
    return quic_create_transport_params(QuicTransportParamOwner::Client, &writer, params);
}

[[nodiscard]] common::IoResult<QuicServerTransportParamsWire>
create_server_transport_params(QuicConnection &connection, std::uint8_t *out, std::size_t out_cap) noexcept {
    const QuicTransportSettings &settings = connection.local_transport();
    QuicTransportParams params{};
    params.max_idle_timeout = static_cast<std::uint64_t>(settings.max_idle_timeout.count());
    params.max_udp_payload_size = settings.max_udp_payload_size;
    params.initial_max_data = settings.initial_max_data;
    params.initial_max_stream_data_bidi_local = settings.initial_max_stream_data_bidi_local;
    params.initial_max_stream_data_bidi_remote = settings.initial_max_stream_data_bidi_remote;
    params.initial_max_stream_data_uni = settings.initial_max_stream_data_uni;
    params.initial_max_streams_bidi = settings.initial_max_streams_bidi;
    params.initial_max_streams_uni = settings.initial_max_streams_uni;
    params.ack_delay_exponent = settings.ack_delay_exponent;
    params.max_ack_delay = static_cast<std::uint64_t>(settings.max_ack_delay.count());
    params.active_connection_id_limit = settings.active_connection_id_limit;
    params.disable_active_migration = settings.disable_active_migration;
    params.has_original_destination_connection_id = true;
    params.original_destination_connection_id = connection.original_destination_connection_id();
    params.has_initial_source_connection_id = true;
    params.initial_source_connection_id = connection.local_connection_id();
    auto reset_token =
            connection.stateless_reset_token_for(connection.local_connection_id(), params.stateless_reset_token);
    if (reset_token) {
        params.has_stateless_reset_token = true;
    }
    if (connection.retried()) {
        if (connection.handshake_state() == nullptr) {
            return std::unexpected(common::IoErr::NoMem);
        }
        params.has_retry_source_connection_id = true;
        params.retry_source_connection_id = connection.retry_source_connection_id();
    }
    fill_version_information(connection, params, QuicTransportParamOwner::Server);

    QuicWriteCursor writer(out, out_cap);
    std::size_t zero_rtt_len = 0;
    auto len = quic_create_transport_params(QuicTransportParamOwner::Server, &writer, params, &zero_rtt_len);
    if (!len) {
        return std::unexpected(len.error());
    }
    return QuicServerTransportParamsWire{.len = *len, .zero_rtt_len = zero_rtt_len};
}

// Zero-config ticket parity (10 §8): the pre-10 BoringSSL path minted NSTs
// from the process-shared SSL_CTX's default ticket keys, so every
// server connection in the process could open each other's tickets. A param
// without ticket_service keeps that shape: one process-wide random key, born
// at first use, minting for the process lifetime (like the system trust
// store, intentionally never destroyed; 08's injected-rotation contract
// remains the deployment path). An entropy failure leaves null — minter and
// lookup stay unwired, the documented safe degradation (no NST, no
// resumption).
const tls::TlsTicketService *default_ticket_service() noexcept {
    const auto build = []() noexcept -> tls::TlsTicketService * {
        std::array<tls::TlsTicketKeyMaterial, 1> keys{};
        if (!tls::TlsTicketService::random_key(1, system_now_unix_ms(), keys[0])) {
            return nullptr;
        }
        constexpr std::uint32_t kTenYears = 10U * 365U * 86400U;
        const tls::TlsTicketKeyPolicy policy{.key_lifetime_s = kTenYears, .key_retention_s = kTenYears};
        return new (std::nothrow) tls::TlsTicketService(keys, policy);
    };
    static tls::TlsTicketService *const held = build();
    return held != nullptr && held->valid() ? held : nullptr;
}

} // namespace

struct QuicTlsSession::HandshakeBase : common::NonCopyable, common::NonMovable {
    enum class PeerParamsState : std::uint8_t { Empty, Parsed, Invalid };

    tls::TlsQuicCallbacks quic_cb{};
    std::array<std::uint8_t, 512> local_transport_params{}; // 0x39 we send
    std::size_t local_transport_params_len = 0;
    // Parsed once on arrival (used by compatible version negotiation and
    // apply_peer_transport_params without a raw staging copy or double parse).
    QuicTransportParams peer_transport_params{};
    common::IoErr peer_transport_params_error = common::IoErr::None;
    PeerParamsState peer_transport_params_state = PeerParamsState::Empty;
    // Highest level CRYPTO data was fed to the engine at; the engine never
    // goes back a level (RFC 9001 §4.1.3), so provide_crypto_data gates on it.
    tls::TlsQuicLevel provided_level = tls::TlsQuicLevel::Initial;
};

struct QuicTlsSession::ClientHandshake final : HandshakeBase {
    tls::TlsClientConfig cfg{};
    std::array<std::uint8_t, 16> ip_bytes{}; // client verify_ip backing
    std::unique_ptr<std::uint8_t[]> resumption_identity{}; // offer.identity owning backing
    std::size_t resumption_identity_len = 0;
    tls::TlsSecret resumption_psk{}; // offer.psk owning backing
    tls::TlsSessionOffer offer{}; // staged resumption offer (spans borrow members)
    // Declared last so the engine is destroyed before the staged config/offer
    // spans it borrows.
    std::optional<tls::TlsClientHandshakeEngine> engine_storage;

    ~ClientHandshake() {
        engine_storage.reset();
        resumption_psk.wipe();
    }

    [[nodiscard]] tls::TlsClientHandshakeEngine &engine() noexcept {
        FIBER_ASSERT(engine_storage.has_value());
        return *engine_storage;
    }
};

struct QuicTlsSession::ServerHandshake final : HandshakeBase {
    tls::TlsServerConfig cfg{};
    tls::TlsServerConfigSource selector{};
    tls::TlsTicketMinter minter{};
    tls::TlsResumptionLookup lookup{};
    const net::TlsServerParam *server_param = nullptr; // selector re-stage source
    // A credential the configure callback handed over through add_credential:
    // held until the done-transition or terminal failure releases this state.
    net::TlsCredential credential_owner;
    common::IoErr callback_error = common::IoErr::None;
    // Declared last so the engine is destroyed before cfg / credential_owner.
    std::optional<tls::TlsServerHandshakeEngine> engine_storage;

    [[nodiscard]] tls::TlsServerHandshakeEngine &engine() noexcept {
        FIBER_ASSERT(engine_storage.has_value());
        return *engine_storage;
    }
};

struct QuicTlsSession::PostHandshakeState : common::NonCopyable, common::NonMovable {
    // Client NST->PSK base; wiped and never populated on servers.
    tls::TlsSecret resumption_master{};
    // Post-handshake consumer (10 §7): app-level CRYPTO bytes after the
    // engine is done, as a raw handshake-message stream.
    mem::IoBufChain post_buf{};

    ~PostHandshakeState() {
        resumption_master.wipe();
        post_buf.clear();
    }
};

QuicTlsSession::QuicTlsSession(QuicConnection &connection) noexcept : connection_(connection) {}

QuicTlsSession::~QuicTlsSession() {
    // The engines' chains resolve the current loop's node pool — this runs on
    // the connection's loop, where the connection (and its session member)
    // die. Release the handshake state (engine before its borrowed staging and
    // credentials), then wipe and release any post-handshake state.
    release_on_close();
}

void QuicTlsSession::destroy_handshake() noexcept {
    if (handshake_ == nullptr) {
        return;
    }
    HandshakeBase *hs = std::exchange(handshake_, nullptr);
    if (is_client()) {
        delete static_cast<ClientHandshake *>(hs);
    } else {
        delete static_cast<ServerHandshake *>(hs);
    }
}

void QuicTlsSession::clear_post_handshake() noexcept { delete std::exchange(post_handshake_, nullptr); }

QuicTlsSession::PostHandshakeState *QuicTlsSession::ensure_post_handshake() noexcept {
    if (post_handshake_ == nullptr) {
        post_handshake_ = new (std::nothrow) PostHandshakeState();
    }
    return post_handshake_;
}

void QuicTlsSession::release_on_close() noexcept {
    destroy_handshake();
    clear_post_handshake();
}

// =====================================================================
// callback trampolines
// =====================================================================

bool QuicTlsSession::quic_set_secret_thunk(void *ctx, tls::TlsQuicLevel level, bool write_secret,
                                           tls::TlsCipherSuiteId suite, std::span<const std::uint8_t> secret) noexcept {
    return static_cast<QuicTlsSession *>(ctx)->on_quic_set_secret(level, write_secret, suite, secret);
}

bool QuicTlsSession::quic_add_data_thunk(void *ctx, tls::TlsQuicLevel level,
                                         std::span<const std::uint8_t> data) noexcept {
    return static_cast<QuicTlsSession *>(ctx)->on_quic_add_data(level, data);
}

void QuicTlsSession::quic_peer_params_thunk(void *ctx, std::span<const std::uint8_t> params) noexcept {
    static_cast<QuicTlsSession *>(ctx)->on_quic_peer_params(params);
}

void QuicTlsSession::quic_send_alert_thunk(void *ctx, tls::TlsAlertDesc alert) noexcept {
    static_cast<QuicTlsSession *>(ctx)->on_quic_alert(alert);
}

// =====================================================================
// init — config staging + engine construction (10 §8)
// =====================================================================

// (Re)build the server's transport-parameter staging: the wire bytes in
// hs.local_transport_params plus the config's borrowed spans — the 0-RTT
// consistency context is a prefix view of the same stable buffer (10 §6.1).
common::IoResult<void> QuicTlsSession::restage_server_transport_params(ServerHandshake &hs) noexcept {
    auto transport_params_wire = create_server_transport_params(connection_, hs.local_transport_params.data(),
                                                                hs.local_transport_params.size());
    if (!transport_params_wire) {
        return std::unexpected(transport_params_wire.error());
    }
    hs.local_transport_params_len = transport_params_wire->len;
    hs.cfg.quic_transport_params = {hs.local_transport_params.data(), hs.local_transport_params_len};
    hs.cfg.quic_early_data_context = {hs.local_transport_params.data(), transport_params_wire->zero_rtt_len};
    return {};
}

void QuicTlsSession::on_version_transition() noexcept {
    // Server role only; the client's parameters left with its first flight.
    ServerHandshake *hs = server_handshake();
    if (hs == nullptr) {
        return;
    }
    // C3 (feature/quic_v2.md §11.1): a switched connection rejects 0-RTT —
    // the client's early flight is original-version-labeled and cannot be
    // read under the negotiated version's keys; refusing early data makes
    // the client retransmit it at 1-RTT (RFC 9368 §2.2 sanctions the loss).
    hs->cfg.enable_early_data = false;
    auto restaged = restage_server_transport_params(*hs);
    FIBER_ASSERT(restaged.has_value());
    // The engine holds its own config copy (the mounted sub-flow references
    // it) — rebind the staged spans and the early-data verdict there too.
    hs->engine().on_quic_version_transition(hs->cfg.quic_transport_params, hs->cfg.quic_early_data_context);
}

common::IoResult<void> QuicTlsSession::init_server(const net::TlsServerParam &options) noexcept {
    if (initialized()) {
        return std::unexpected(common::IoErr::Already);
    }
    if (is_client() || !options.enabled()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    // ALPN is mandatory in QUIC (RFC 9001 §8.1) — the engine would answer
    // no_application_protocol to every client; fail the configuration instead.
    if (options.alpn.empty()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (options.client_certificate_mode != net::TlsClientCertificateMode::None && options.trust_store == nullptr) {
        return std::unexpected(common::IoErr::Invalid);
    }

    auto hs = std::unique_ptr<ServerHandshake>(new (std::nothrow) ServerHandshake());
    if (!hs) {
        return std::unexpected(common::IoErr::NoMem);
    }

    hs->quic_cb = tls::TlsQuicCallbacks{.set_secret = &QuicTlsSession::quic_set_secret_thunk,
                                        .add_handshake_data = &QuicTlsSession::quic_add_data_thunk,
                                        .on_peer_transport_params = &QuicTlsSession::quic_peer_params_thunk,
                                        .send_alert = &QuicTlsSession::quic_send_alert_thunk,
                                        .ctx = this};

    if (options.trust_store != nullptr) {
        hs->cfg.client_trust = &options.trust_store->tls_store();
    }
    hs->cfg.require_client_cert = options.client_certificate_mode == net::TlsClientCertificateMode::Required;
    hs->cfg.alpn = options.alpn;
    hs->cfg.min_version = tls::kTlsVersionTls13; // QUIC is TLS 1.3 only (10 §3.4)
    hs->cfg.max_version = tls::kTlsVersionTls13;
    hs->cfg.enable_early_data = options.enable_early_data;
    hs->cfg.keylog = options.keylog;
    hs->cfg.keylog_ctx = options.keylog_ctx;
    hs->cfg.now_unix_ms = system_now_unix_ms();
    hs->cfg.quic = &hs->quic_cb;
    // The staging spans (transport params + 0-RTT context) are set last:
    // restage writes into the built config.
    auto restaged = restage_server_transport_params(*hs);
    if (!restaged) {
        return std::unexpected(restaged.error());
    }

    hs->server_param = &options;
    hs->selector.select = [](void *ctx,
                             const tls::TlsClientHello &client_hello) noexcept -> const tls::TlsServerConfig * {
        return static_cast<QuicTlsSession *>(ctx)->select_server_config(client_hello);
    };
    hs->selector.ctx = this;
    // Session tickets (09 §6 / 10 §8): the service's adapters are staged here
    // so the engine borrows them for the handshake. Unconfigured falls back to
    // the process-wide default service (pre-10 parity); only an entropy
    // failure leaves null — no NST, no resumption, which the engine treats
    // natively.
    const tls::TlsTicketService *tickets =
            options.ticket_service != nullptr ? options.ticket_service : default_ticket_service();
    if (tickets != nullptr) {
        hs->minter = tickets->minter();
        hs->lookup = tickets->lookup();
    }
    // Credentials arrive per ClientHello through the selector, so the
    // template config passes only the selector-mode invariant checks.
    auto &engine = hs->engine_storage.emplace(hs->cfg, tickets != nullptr ? &hs->lookup : nullptr,
                                              tickets != nullptr ? &hs->minter : nullptr, &hs->selector);
    if (engine.failed()) { // construction-terminal (config invariant)
        record_alert(static_cast<std::uint8_t>(engine.failure_alert()));
        return std::unexpected(common::IoErr::Invalid);
    }
    handshake_ = hs.release();
    initialized_ = true;
    return {};
}

const tls::TlsServerConfig *QuicTlsSession::select_server_config(const tls::TlsClientHello &client_hello) noexcept {
    // The 09 §4.1 shim (TlsStreamFd::select_server_config's QUIC twin): the
    // net configure callback stages credentials into the template config
    // under the documented param borrow; its error latches for
    // drive_handshake to report after the engine's handshake_failure.
    ServerHandshake *hs = server_handshake();
    FIBER_ASSERT(hs != nullptr);
    hs->callback_error = common::IoErr::None;
    hs->cfg.chain = nullptr;
    hs->cfg.key = nullptr;
    hs->credential_owner.reset();
    std::size_t credential_count = 0;
    net::TlsServerHandshakeConfig config(hs->cfg, credential_count, hs->credential_owner);
    const tls::TlsClientHelloView view = client_hello.view();
    (void) metadata_.set_sni(view.server_name);
    common::IoErr error = hs->server_param->configure_callback(hs->server_param->configure_ctx, config, view);
    if (error == common::IoErr::None && credential_count == 0) {
        error = common::IoErr::Invalid;
    }
    if (error != common::IoErr::None) {
        hs->credential_owner.reset(); // nothing will read it: release now
        hs->callback_error = error;
        return nullptr; // the engine answers handshake_failure
    }
    return &hs->cfg;
}

common::IoResult<void> QuicTlsSession::init_client(const net::TlsClientParam &param, bool allow_insecure,
                                                   const tls::TlsSessionState *session) noexcept {
    if (initialized() || !is_client() || param.alpn.empty()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    const bool verify_peer = param.security.verify_peer;
    if (!verify_peer && !allow_insecure) {
        return std::unexpected(common::IoErr::Permission);
    }
    if (verify_peer && param.server_name.empty() && param.verify_name.empty()) {
        return std::unexpected(common::IoErr::Invalid);
    }

    auto hs = std::unique_ptr<ClientHandshake>(new (std::nothrow) ClientHandshake());
    if (!hs) {
        return std::unexpected(common::IoErr::NoMem);
    }

    auto transport_params_len = create_client_transport_params(connection_, hs->local_transport_params.data(),
                                                               hs->local_transport_params.size());
    if (!transport_params_len) {
        return std::unexpected(transport_params_len.error());
    }
    hs->local_transport_params_len = *transport_params_len;

    hs->quic_cb = tls::TlsQuicCallbacks{.set_secret = &QuicTlsSession::quic_set_secret_thunk,
                                        .add_handshake_data = &QuicTlsSession::quic_add_data_thunk,
                                        .on_peer_transport_params = &QuicTlsSession::quic_peer_params_thunk,
                                        .send_alert = &QuicTlsSession::quic_send_alert_thunk,
                                        .ctx = this};

    if (auto staged = net::detail::TlsClientStager::stage(param, hs->cfg, hs->ip_bytes); !staged) {
        return std::unexpected(staged.error());
    }
    hs->cfg.min_version = tls::kTlsVersionTls13; // QUIC is TLS 1.3 only (10 §3.4)
    hs->cfg.max_version = tls::kTlsVersionTls13;
    hs->cfg.quic = &hs->quic_cb;
    hs->cfg.quic_transport_params = {hs->local_transport_params.data(), hs->local_transport_params_len};

    // Resumption staging (10 §6.2): the borrowed receipt's identity and PSK
    // are copied into the handshake state, and the offer spans point at that
    // copy — the param's session only lives until connect() returns, the
    // handshake continues long after.
    const bool has_offer = session != nullptr && !session->empty();
    if (has_offer) {
        const std::span<const std::uint8_t> id = session->identity();
        hs->resumption_identity.reset(new (std::nothrow) std::uint8_t[id.size()]);
        if (!hs->resumption_identity) {
            return std::unexpected(common::IoErr::NoMem);
        }
        std::memcpy(hs->resumption_identity.get(), id.data(), id.size());
        hs->resumption_identity_len = id.size();
        hs->resumption_psk = tls::TlsSecret::from_bytes(session->psk.bytes());
        hs->offer.identity = {hs->resumption_identity.get(), hs->resumption_identity_len};
        hs->offer.obfuscated_ticket_age = session->obfuscated_ticket_age(hs->cfg.now_unix_ms);
        hs->offer.suite = session->suite;
        hs->offer.psk = hs->resumption_psk.bytes();
        hs->offer.max_early_data = session->max_early_data;
    }

    // Construction emits the ClientHello through the callbacks (and, with an
    // offer, exports the early write secret for 0-RTT packets) — the Initial
    // keys and packet spaces must already exist, which connect() guarantees.
    auto &engine = hs->engine_storage.emplace(hs->cfg, has_offer ? &hs->offer : nullptr);
    if (engine.failed()) { // construction-terminal (entropy / allocation)
        record_alert(static_cast<std::uint8_t>(engine.failure_alert()));
        return std::unexpected(common::IoErr::Invalid);
    }
    handshake_ = hs.release();
    initialized_ = true;
    return {};
}

// =====================================================================
// callbacks → QUIC layer
// =====================================================================

bool QuicTlsSession::on_quic_set_secret(tls::TlsQuicLevel level, bool write_secret, tls::TlsCipherSuiteId suite,
                                        std::span<const std::uint8_t> secret) noexcept {
    if (secret.empty() || level == tls::TlsQuicLevel::Initial) {
        return false;
    }
    const auto quic_suite = quic_suite_from_tls(suite);
    if (!quic_suite) {
        return false;
    }
    negotiated_suite_ = suite; // the hs/app exports carry the negotiated suite
    suite_negotiated_ = true;
    const QuicEncryptionLevel quic_level = encryption_level_from_tls(level);
    auto installed =
            connection_.install_encryption_secret(quic_level, write_secret, *quic_suite, secret.data(), secret.size());
#if FIBER_ENABLE_QLOG
    if (installed) {
        if (QuicQlogTrace *qlog = connection_.qlog()) {
            const bool is_client_secret =
                    (connection_.role() == QuicConnectionRole::Client) ? write_secret : !write_secret;
            QuicQlogKeyType key_type =
                    is_client_secret ? QuicQlogKeyType::Client1RttSecret : QuicQlogKeyType::Server1RttSecret;
            if (quic_level == QuicEncryptionLevel::EarlyData) {
                key_type = is_client_secret ? QuicQlogKeyType::Client0RttSecret : QuicQlogKeyType::Server0RttSecret;
            } else if (quic_level == QuicEncryptionLevel::Handshake) {
                key_type = is_client_secret ? QuicQlogKeyType::ClientHandshakeSecret
                                            : QuicQlogKeyType::ServerHandshakeSecret;
            }
            (void) qlog->emit_key_updated(connection_.loop().now(), key_type, 0, QuicQlogKeyTrigger::Tls);
        }
    }
#endif
    if (installed && quic_level == QuicEncryptionLevel::Application &&
        connection_.role() == QuicConnectionRole::Client && connection_.app_crypto().read_ready() &&
        connection_.app_crypto().write_ready()) {
#if FIBER_ENABLE_QLOG
        const bool had_early = connection_.early_write_ready();
#endif
        connection_.discard_encryption_level(QuicEncryptionLevel::EarlyData);
#if FIBER_ENABLE_QLOG
        if (had_early) {
            if (QuicQlogTrace *qlog = connection_.qlog()) {
                (void) qlog->emit_key_discarded(connection_.loop().now(), QuicQlogKeyType::Client0RttSecret, 0,
                                                QuicQlogKeyTrigger::Tls);
            }
        }
#endif
    }
    return installed.has_value();
}

bool QuicTlsSession::on_quic_add_data(tls::TlsQuicLevel level, std::span<const std::uint8_t> data) noexcept {
    if (data.data() == nullptr && !data.empty()) {
        return false;
    }
    if (data.empty()) {
        return true;
    }
    const QuicEncryptionLevel quic_level = encryption_level_from_tls(level);
    auto space_result = connection_.ensure_packet_number_space(quic_level);
    if (!space_result) {
        return false;
    }
    QuicPacketNumberSpace &space = **space_result;
    // Coalesce consecutive unsent CRYPTO chunks at the tail of this level's
    // pending queue so multi-emit flights/NSTs share one QuicOutputFrame and
    // wire CRYPTO frame header (oversized frames are split transparently at
    // packetization time).
    constexpr std::size_t kMaxCoalescedCryptoFrameBytes = 16384;
    if (QuicOutputFrame *tail = space.pending_frames.back();
        tail != nullptr && tail->type == QuicFrameType::Crypto && !tail->pto_probe && tail->data &&
        tail->u.crypto.offset + tail->data.readable() == space.crypto_sent) {
        const std::size_t existing = tail->data.readable();
        if (tail->data.unique() && tail->data.writable() >= data.size()) {
            std::memcpy(tail->data.writable_data(), data.data(), data.size());
            tail->data.commit(data.size());
            tail->encoded_len = 0;
            space.crypto_sent += data.size();
            return true;
        }
        // This callback runs re-entrantly inside the TLS engine (feed_quic /
        // constructor), so allocation failures must not call connection_.close()
        // here — close() destroys the active engine synchronously via
        // release_on_close(). Returning false fails the engine with
        // internal_error so drive_handshake() / init_client() closes after the
        // engine unwinds.
        if (existing <= kMaxCoalescedCryptoFrameBytes && data.size() <= kMaxCoalescedCryptoFrameBytes - existing) {
            mem::IoBuf merged = mem::IoBuf::allocate(existing + data.size());
            if (!merged) {
                return false;
            }
            std::memcpy(merged.writable_data(), tail->data.readable_data(), existing);
            std::memcpy(merged.writable_data() + existing, data.data(), data.size());
            merged.commit(existing + data.size());
            tail->data = std::move(merged);
            tail->encoded_len = 0;
            space.crypto_sent += data.size();
            return true;
        }
    }
    QuicOutputFrame *frame = space.alloc_frame();
    if (frame == nullptr) {
        return false;
    }
    frame->type = QuicFrameType::Crypto;
    frame->u.crypto.offset = space.crypto_sent;
    auto copied = quic_output_frame_set_owned_data(*frame, data.data(), data.size());
    if (!copied) {
        space.release_frame(*frame);
        return false;
    }
    space.crypto_sent += data.size();
    space.pending_frames.push_back(*frame);
    return true;
}

// Compatible version negotiation decision (RFC 9368 §2.3, feature/
// quic_v2.md §11.2 / C2): server role, at the client's transport parameters
// — which the outer engine extracts before the 1.3 engine derives any
// secret, so the transition precedes every key export (and the early-data
// verdict). Selection: the first endpoint-supported version the client's
// Available Versions lists that differs from the original.
void QuicTlsSession::maybe_compatible_version_transition(const QuicTransportParams &parsed) noexcept {
    if (server_handshake() == nullptr || connection_.version_transitioned() ||
        !connection_.endpoint().compatible_version_negotiation()) {
        return;
    }
    const QuicVersionInfo &vi = parsed.version_information;
    if (!vi.present) {
        return;
    }
    const std::uint32_t original = connection_.original_version();
    for (const std::uint32_t supported: connection_.endpoint().supported_versions()) {
        if (supported == original) {
            continue;
        }
        for (std::uint8_t i = 0; i < vi.available_count; ++i) {
            if (vi.available[i] == supported) {
                if (connection_.transition_version(supported).has_value()) {
                    connection_.endpoint().note_compatible_version_switch();
                }
                return;
            }
        }
    }
}

void QuicTlsSession::on_quic_peer_params(std::span<const std::uint8_t> params) noexcept {
    HandshakeBase *hs = handshake_base();
    FIBER_ASSERT(hs != nullptr);
    if (params.empty()) {
        hs->peer_transport_params_state = HandshakeBase::PeerParamsState::Empty;
        hs->peer_transport_params_error = common::IoErr::None;
        return;
    }
    const QuicTransportParamOwner owner =
            client_handshake() != nullptr ? QuicTransportParamOwner::Server : QuicTransportParamOwner::Client;
    QuicReadCursor reader(params.data(), params.size());
    auto parsed = quic_parse_transport_params(owner, reader, hs->peer_transport_params);
    if (!parsed) {
        // Defer the connection close to apply_peer_transport_params() — this
        // callback cannot close the connection re-entrantly inside the engine.
        hs->peer_transport_params_state = HandshakeBase::PeerParamsState::Invalid;
        hs->peer_transport_params_error = parsed.error();
        return;
    }
    hs->peer_transport_params_state = HandshakeBase::PeerParamsState::Parsed;
    hs->peer_transport_params_error = common::IoErr::None;
    maybe_compatible_version_transition(hs->peer_transport_params);
}

void QuicTlsSession::on_quic_alert(tls::TlsAlertDesc alert) noexcept { record_alert(static_cast<std::uint8_t>(alert)); }

// =====================================================================
// handshake drive
// =====================================================================

common::IoResult<void> QuicTlsSession::provide_crypto_data(QuicEncryptionLevel level, mem::IoBufChain &data) noexcept {
    FIBER_ASSERT(!data.complete());
    if (!initialized()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    auto provide_post_handshake = [&]() noexcept -> common::IoResult<void> {
        // RFC 9001 §4.1.3: once the handshake completes, post-handshake TLS
        // messages are only valid at the 1-RTT Application level.
        if (level != QuicEncryptionLevel::Application) {
            if (data.readable_bytes() == 0) {
                return {};
            }
            clear_post_handshake();
            record_alert(static_cast<std::uint8_t>(tls::TlsAlertDesc::UnexpectedMessage));
            if (auto alert = take_pending_alert(); alert.has_value()) {
                connection_.close_crypto_error(*alert);
            }
            return std::unexpected(common::IoErr::Invalid);
        }
        return append_post_handshake(data);
    };
    if (result_taken_) {
        return provide_post_handshake();
    }
    if (handshake_failed_) {
        return std::unexpected(terminal_error_);
    }
    if (handshake_ == nullptr) {
        return std::unexpected(common::IoErr::Canceled);
    }
    const tls::TlsQuicLevel tls_level = tls_level_from_encryption(level);
    ClientHandshake *client_hs = client_handshake();
    ServerHandshake *server_hs = server_handshake();
    FIBER_ASSERT(client_hs != nullptr || server_hs != nullptr);
    const bool done = client_hs != nullptr ? client_hs->engine().done() : server_hs->engine().done();
    if (done) {
        // Transfer the engine tail before accepting later CRYPTO bytes, including
        // callers that provide again before drive_handshake performs the handoff.
        const bool failed = client_hs != nullptr ? client_hs->engine().failed() : server_hs->engine().failed();
        if (failed) {
            return fail_terminal();
        }
        auto finished = finish_handshake();
        if (!finished) {
            return finished;
        }
        return provide_post_handshake();
    }
    HandshakeBase *hs = handshake_;
    // RFC 9001 §4.1.3: the engine consumes CRYPTO data level by level and
    // never returns to a lower one. A conforming peer cannot produce new
    // bytes below the highest level already fed -- each level's keys follow
    // from the data before it -- so they come from a misbehaving peer (e.g.
    // a 1-RTT CRYPTO frame ahead of the client Finished): unexpected_message.
    if (static_cast<std::uint8_t>(tls_level) < static_cast<std::uint8_t>(hs->provided_level)) {
        if (data.readable_bytes() == 0) {
            return {};
        }
        destroy_handshake();
        handshake_failed_ = true;
        terminal_error_ = common::IoErr::Invalid;
        record_alert(static_cast<std::uint8_t>(tls::TlsAlertDesc::UnexpectedMessage));
        if (auto alert = take_pending_alert(); alert.has_value()) {
            connection_.close_crypto_error(*alert);
        }
        return std::unexpected(common::IoErr::Invalid);
    }
    hs->provided_level = tls_level;
    if (client_hs != nullptr) {
        auto fed = client_hs->engine().feed_quic(tls_level, data);
        if (!fed) {
            return std::unexpected(fed.error());
        }
    } else {
        auto fed = server_hs->engine().feed_quic(tls_level, data);
        if (!fed) {
            return std::unexpected(fed.error());
        }
    }
    return {};
}

common::IoResult<void> QuicTlsSession::drive_handshake() noexcept {
    if (!initialized()) {
        return std::unexpected(common::IoErr::Invalid);
    }
    if (result_taken_) {
        return process_post_handshake(); // the engine is released past the done-transition
    }
    if (handshake_failed_) {
        return std::unexpected(terminal_error_);
    }
    if (handshake_ == nullptr) {
        return std::unexpected(common::IoErr::Canceled);
    }
    ClientHandshake *client_hs = client_handshake();
    ServerHandshake *server_hs = server_handshake();
    FIBER_ASSERT(client_hs != nullptr || server_hs != nullptr);
    const bool failed = client_hs != nullptr ? client_hs->engine().failed() : server_hs->engine().failed();
    if (failed) {
        return fail_terminal();
    }
    const bool done = client_hs != nullptr ? client_hs->engine().done() : server_hs->engine().done();
    if (done) {
        auto finished = finish_handshake();
        if (!finished) {
            return finished;
        }
        return process_post_handshake();
    }
    auto applied = apply_peer_transport_params();
    if (!applied && applied.error() != common::IoErr::WouldBlock) {
        return std::unexpected(applied.error());
    }
    return std::unexpected(common::IoErr::WouldBlock);
}

common::IoResult<void> QuicTlsSession::finish_handshake() noexcept {
    // The single handoff point (10 §8): terminal result, engine tail, peer
    // transport parameters, then the client's early-data verdict — all before
    // the caller marks the connection Established.
    ClientHandshake *client_hs = client_handshake();
    ServerHandshake *server_hs = server_handshake();
    FIBER_ASSERT(client_hs != nullptr || server_hs != nullptr);
    const bool client_role = client_hs != nullptr;
    tls::TlsQuicHandshakeResult result =
            client_role ? client_hs->engine().take_quic_result() : server_hs->engine().take_quic_result();
    negotiated_suite_ = result.suite;
    suite_negotiated_ = true;
    if (client_role) {
        if (!result.resumption_master.empty()) {
            if (PostHandshakeState *post = ensure_post_handshake(); post != nullptr) {
                post->resumption_master = std::move(result.resumption_master);
            } else {
                result.resumption_master.wipe();
            }
        }
    } else {
        // Server never consumes post-handshake NSTs: wipe sensitive master immediately.
        result.resumption_master.wipe();
    }
    metadata_ = std::move(result.metadata);
    session_resumed_ = result.session_resumed;
    early_data_accepted_ = result.early_data_accepted;
    auto leftover = take_engine_leftover();
    auto applied = leftover ? apply_peer_transport_params() : common::IoResult<void>{};
    // The engine and handshake staging are spent: the server's NST went out
    // with the final flight and post-handshake CRYPTO belongs to the consumer.
    // Release the handshake state — engine, transport-parameter staging,
    // resumption offer, and any retained credential — rather than pinning
    // ~64-72 KiB for the connection's lifetime. This runs on the connection's
    // loop, as the engine's node-pool affinity requires.
    destroy_handshake();

    auto fail_finish = [&](common::IoErr err) noexcept -> common::IoResult<void> {
        clear_post_handshake();
        handshake_failed_ = true;
        return std::unexpected(err);
    };

    if (!leftover) {
        return fail_finish(leftover.error());
    }
    if (!applied && applied.error() != common::IoErr::WouldBlock) {
        return fail_finish(applied.error());
    }
    if (!connection_.peer_transport_params_received()) {
        // RFC 9001 §8.2: the handshake cannot complete without the peer's
        // transport parameters.
        connection_.close(QuicErrorCode::TransportParameterError);
        return fail_finish(common::IoErr::Invalid);
    }
    if (client_role && connection_.early_data_attempted()) {
        if (early_data_accepted_) {
            auto accepted = connection_.on_early_data_accepted();
            if (!accepted) {
                connection_.close(QuicErrorCode::TransportParameterError);
                return fail_finish(accepted.error());
            }
        } else {
            // 0-RTT was refused (PSK rejected, or accepted without early
            // data). The engine already continued down the 1-RTT path (10
            // 定谳 5: no rollback, no re-drive); the QUIC layer just drops
            // the early state before anything 1-RTT observes it.
            connection_.on_early_data_rejected();
        }
    }
    result_taken_ = true;
    return {};
}

common::IoResult<void> QuicTlsSession::fail_terminal() noexcept {
    tls::TlsAlertDesc alert = tls::TlsAlertDesc::InternalError;
    common::IoErr callback_error = common::IoErr::None;
    if (ClientHandshake *client_hs = client_handshake()) {
        alert = client_hs->engine().failure_alert();
    } else if (ServerHandshake *server_hs = server_handshake()) {
        alert = server_hs->engine().failure_alert();
        callback_error = server_hs->callback_error;
    } else {
        FIBER_ASSERT(false);
    }
    // Release the handshake engine, staged buffers, and any retained credential
    // immediately instead of holding ~64-72 KiB through Closing/Draining.
    destroy_handshake();
    clear_post_handshake();
    handshake_failed_ = true;

    record_alert(static_cast<std::uint8_t>(alert));
    common::IoErr error = common::IoErr::Invalid;
    switch (alert) { // certificate family = verification failure (10 §8: no X509 long codes)
        case tls::TlsAlertDesc::BadCertificate:
        case tls::TlsAlertDesc::UnsupportedCertificate:
        case tls::TlsAlertDesc::CertificateRevoked:
        case tls::TlsAlertDesc::CertificateExpired:
        case tls::TlsAlertDesc::CertificateUnknown:
        case tls::TlsAlertDesc::UnknownCa:
        case tls::TlsAlertDesc::AccessDenied:
            verify_failed_ = true;
            error = common::IoErr::Permission;
            break;
        default:
            break;
    }
    // The server's configure callback latches its own error — report that in
    // place of the generic failure, without a crypto close (the callback
    // already decided how the connection dies).
    if (callback_error != common::IoErr::None) {
        terminal_error_ = callback_error;
        return std::unexpected(callback_error);
    }
    // RFC 9000 §20.1: communicate the alert as a CONNECTION_CLOSE carrying
    // CRYPTO_ERROR = 0x0100 | alert (the mapping already specializes
    // no_application_protocol=120 and missing_extension=109).
    if (auto pending = take_pending_alert(); pending.has_value()) {
        connection_.close_crypto_error(*pending);
    }
    terminal_error_ = error;
    return std::unexpected(error);
}

common::IoResult<void> QuicTlsSession::apply_peer_transport_params() noexcept {
    if (connection_.peer_transport_params_received()) {
        return {};
    }
    const HandshakeBase *hs = handshake_base();
    FIBER_ASSERT(hs != nullptr);
    if (hs->peer_transport_params_state == HandshakeBase::PeerParamsState::Empty) {
        return std::unexpected(common::IoErr::WouldBlock);
    }
    if (hs->peer_transport_params_state == HandshakeBase::PeerParamsState::Invalid) {
        // close() releases the handshake engine synchronously (release_on_close),
        // so the latched parse error must leave `hs` before the connection closes.
        // Observed as a heap-use-after-free under ASan: a peer sending malformed
        // transport parameters trips it on both roles.
        const common::IoErr parse_error = hs->peer_transport_params_error;
        connection_.close(QuicErrorCode::TransportParameterError);
        return std::unexpected(parse_error);
    }
    const bool client_role = client_handshake() != nullptr;
    const QuicTransportParams &params = hs->peer_transport_params;
    // RFC 9368 §4, role-split under compatible version negotiation
    // (feature/quic_v2.md §11.2): the server validates the client's Chosen
    // Version against the version the client actually used (the ORIGINAL —
    // it legitimately differs from the negotiated one), while the client
    // validates the server's Chosen Version against the NEGOTIATED version
    // (RFC 9369 §4.1).
    if (params.version_information.present) {
        const std::uint32_t expected_chosen = client_role ? connection_.version() : connection_.original_version();
        if (params.version_information.chosen != expected_chosen) {
            connection_.close(QuicErrorCode::VersionNegotiationError);
            return std::unexpected(common::IoErr::Invalid);
        }
    }
    if (client_role) {
        // Downgrade prevention (RFC 9368 §4): a client that acted on a
        // Version Negotiation packet re-derives its choice from the server's
        // authenticated Version Information — a mismatch means the VN packet
        // that drove the fallback was spoofed.
        const QuicVersionInfo &vi = params.version_information;
        const std::span<const std::uint32_t> server_available{vi.available.data(), vi.available_count};
        if (!quic_version_negotiation_consistent(connection_.version_preference(), connection_.version(),
                                                 server_available, vi.present,
                                                 connection_.version_negotiation_reacted())) {
            connection_.close(QuicErrorCode::VersionNegotiationError);
            return std::unexpected(common::IoErr::Invalid);
        }
    }
    auto applied = connection_.apply_peer_transport_params(params);
    if (!applied) {
        connection_.close(QuicErrorCode::TransportParameterError);
        return std::unexpected(applied.error());
    }
    return {};
}

common::IoResult<void> QuicTlsSession::append_post_handshake(mem::IoBufChain &data) noexcept {
    FIBER_ASSERT(!data.complete());
    const std::size_t incoming = data.readable_bytes();
    if (incoming == 0) {
        return {};
    }
    const std::size_t buffered = post_handshake_ != nullptr ? post_handshake_->post_buf.readable_bytes() : 0;
    if (incoming > kMaxPostHandshakeBytes - buffered) {
        clear_post_handshake();
        record_alert(static_cast<std::uint8_t>(tls::TlsAlertDesc::DecodeError));
        if (auto alert = take_pending_alert()) {
            connection_.close_crypto_error(*alert);
        }
        return std::unexpected(common::IoErr::MessageTooLarge);
    }
    PostHandshakeState *post = ensure_post_handshake();
    if (post == nullptr) {
        return std::unexpected(common::IoErr::NoMem);
    }
    const bool appended = post->post_buf.append_chain(std::move(data));
    FIBER_ASSERT(appended);
    return {};
}

common::IoResult<void> QuicTlsSession::take_engine_leftover() noexcept {
    mem::IoBufChain leftover;
    if (ClientHandshake *client_hs = client_handshake()) {
        leftover = client_hs->engine().take_inbound_leftover();
    } else if (ServerHandshake *server_hs = server_handshake()) {
        leftover = server_hs->engine().take_inbound_leftover();
    } else {
        FIBER_ASSERT(false);
    }
    return append_post_handshake(leftover);
}

// =====================================================================
// post-handshake consumer (10 §7)
// =====================================================================

common::IoResult<void> QuicTlsSession::process_post_handshake() noexcept {
    if (!result_taken_) {
        return std::unexpected(common::IoErr::Invalid);
    }
    return pump_post_handshake();
}

common::IoResult<void> QuicTlsSession::pump_post_handshake() noexcept {
    if (post_handshake_ == nullptr) {
        return {};
    }
    const auto fatal = [this](std::uint8_t alert) noexcept {
        clear_post_handshake();
        record_alert(alert);
        if (auto pending = take_pending_alert(); pending.has_value()) {
            connection_.close_crypto_error(*pending);
        }
        return std::unexpected(common::IoErr::Invalid);
    };
    while (post_handshake_ != nullptr && post_handshake_->post_buf.readable_bytes() >= kTlsHandshakeHeaderSize) {
        mem::IoBufChain &post_buf = post_handshake_->post_buf;
        std::array<std::uint8_t, kTlsHandshakeHeaderSize> header{};
        std::size_t copied = 0;
        for (const mem::IoBufNode *node = post_buf.front_node(); copied < header.size(); node = node->next) {
            const std::size_t take = std::min(node->buf.readable(), header.size() - copied);
            if (take != 0) {
                std::memcpy(header.data() + copied, node->buf.readable_data(), take);
                copied += take;
            }
        }
        const std::uint8_t type = header[0];
        const std::size_t body_len = (static_cast<std::size_t>(header[1]) << 16) |
                                     (static_cast<std::size_t>(header[2]) << 8) | static_cast<std::size_t>(header[3]);
        if (body_len > kMaxPostHandshakeBytes - kTlsHandshakeHeaderSize) {
            return fatal(static_cast<std::uint8_t>(tls::TlsAlertDesc::DecodeError));
        }
        const std::size_t message_len = kTlsHandshakeHeaderSize + body_len;
        if (post_buf.readable_bytes() < message_len) {
            break; // partial message — wait for the rest, without materializing it
        }
        // Once complete, discard the header and materialize only a straddling
        // body. The chain owns a contiguous body's storage until dispatch returns.
        post_buf.consume_and_compact(kTlsHandshakeHeaderSize);
        mem::IoBuf scratch;
        std::span<const std::uint8_t> body;
        if (body_len != 0) {
            const mem::IoBuf *front = post_buf.first_readable();
            FIBER_ASSERT(front != nullptr);
            if (front->readable() >= body_len) {
                body = {front->readable_data(), body_len};
            } else {
                scratch = mem::IoBuf::allocate(body_len);
                if (!scratch) {
                    return std::unexpected(common::IoErr::NoMem);
                }
                copied = 0;
                for (const mem::IoBufNode *node = post_buf.front_node(); copied < body_len; node = node->next) {
                    const std::size_t take = std::min(node->buf.readable(), body_len - copied);
                    if (take != 0) {
                        std::memcpy(scratch.writable_data() + copied, node->buf.readable_data(), take);
                        copied += take;
                    }
                }
                scratch.commit(body_len);
                body = {scratch.readable_data(), body_len};
            }
        }
        switch (static_cast<tls::TlsHandshakeType>(type)) {
            case tls::TlsHandshakeType::NewSessionTicket:
                if (!is_client()) {
                    return fatal(static_cast<std::uint8_t>(tls::TlsAlertDesc::UnexpectedMessage));
                }
                if (auto res = handle_new_session_ticket(body); !res) {
                    return res;
                }
                break;
            case tls::TlsHandshakeType::KeyUpdate:
                // RFC 9001 §6: key update is packet-layer only (the key_phase
                // bit); the TLS message is prohibited on QUIC connections —
                // fatal, exactly like BoringSSL's dispatcher (10 定谳 4).
            default:
                return fatal(static_cast<std::uint8_t>(tls::TlsAlertDesc::UnexpectedMessage));
        }
        if (post_handshake_ != nullptr) {
            post_handshake_->post_buf.consume_and_compact(body_len);
        }
    }
    return {};
}

common::IoResult<void> QuicTlsSession::handle_new_session_ticket(std::span<const std::uint8_t> body) noexcept {
    NstDecoded nst{};
    if (!decode_new_session_ticket(body, nst)) {
        clear_post_handshake();
        record_alert(static_cast<std::uint8_t>(tls::TlsAlertDesc::DecodeError));
        if (auto pending = take_pending_alert(); pending.has_value()) {
            connection_.close_crypto_error(*pending);
        }
        return std::unexpected(common::IoErr::Invalid);
    }
    if (post_handshake_ == nullptr || post_handshake_->resumption_master.empty()) {
        return {};
    }
    // The receipt (10 §6.2): PSK = resumption_master + ticket_nonce
    // (tls13_resumption_psk), everything else straight off the wire plus the
    // connection's own handshake facts.
    auto psk = tls13_resumption_psk(post_handshake_->resumption_master, nst.nonce);
    if (!psk) {
        return {}; // allocation failure: no receipt this ticket, connection unaffected
    }
    tls::TlsSessionState state{};
    if (!state.set_identity(nst.ticket)) {
        return {}; // allocation failure: no receipt this ticket, connection unaffected
    }
    state.psk = std::move(psk).value();
    state.suite = negotiated_suite_;
    state.ticket_age_add = nst.ticket_age_add;
    state.ticket_lifetime_s = nst.lifetime_s;
    state.max_early_data = nst.max_early_data;
    const std::span<const std::uint8_t> alpn = metadata_.alpn_bytes();
    if (!alpn.empty()) {
        std::memcpy(state.alpn.data(), alpn.data(), alpn.size());
    }
    state.alpn_len = static_cast<std::uint16_t>(alpn.size());
    state.issued_ms = system_now_unix_ms();
    (void) connection_.on_new_tls_session(std::move(state)); // store-and-return contract
    return {};
}

// =====================================================================
// accessors
// =====================================================================

// Handshake state is live until the done-transition or terminal failure
// releases it.
bool QuicTlsSession::initialized() const noexcept { return initialized_; }

bool QuicTlsSession::handshake_done() const noexcept { return result_taken_; }

bool QuicTlsSession::session_reused() const noexcept { return result_taken_ && session_resumed_; }

std::string_view QuicTlsSession::selected_alpn() const noexcept { return metadata_.alpn(); }

std::string_view QuicTlsSession::server_name() const noexcept { return metadata_.sni(); }

std::optional<tls::TlsInfoView> QuicTlsSession::tls_info() const noexcept {
    if (!result_taken_ && !suite_negotiated_) {
        return std::nullopt;
    }
    return tls::TlsInfoView{
            .version = tls::TlsProtocolVersion::Tls13,
            .cipher = negotiated_suite_,
            .sni = server_name(),
            .alpn = selected_alpn(),
            .session_resumed = result_taken_ ? session_resumed_ : connection_.early_data_accepted(),
            .early_data_accepted = result_taken_ ? early_data_accepted_ : connection_.early_data_accepted(),
    };
}

long QuicTlsSession::peer_verify_result() const noexcept {
    // No X509 long codes survive the engine swap (10 §8) — a nonzero value
    // still marks certificate verification as the failure reason.
    return verify_failed_ && last_alert_.has_value() ? static_cast<long>(*last_alert_) : 0;
}

void QuicTlsSession::record_alert(std::uint8_t alert) noexcept {
    pending_alert_ = alert;
    last_alert_ = alert;
}

std::optional<std::uint8_t> QuicTlsSession::take_pending_alert() noexcept {
    std::optional<std::uint8_t> alert = pending_alert_;
    pending_alert_.reset();
    return alert;
}

QuicTlsSession::HandshakeBase *QuicTlsSession::handshake_base() noexcept { return handshake_; }

QuicTlsSession::ClientHandshake *QuicTlsSession::client_handshake() noexcept {
    return is_client() ? static_cast<ClientHandshake *>(handshake_) : nullptr;
}

QuicTlsSession::ServerHandshake *QuicTlsSession::server_handshake() noexcept {
    return !is_client() ? static_cast<ServerHandshake *>(handshake_) : nullptr;
}

bool QuicTlsSession::is_client() const noexcept { return connection_.role() == QuicConnectionRole::Client; }

} // namespace fiber::quic
