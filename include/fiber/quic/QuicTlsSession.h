#ifndef FIBER_QUIC_QUIC_TLS_SESSION_H
#define FIBER_QUIC_QUIC_TLS_SESSION_H

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include <fiber/common/mem/IoBufChain.h>
#include "../common/IoError.h"
#include "../common/NonCopyable.h"
#include "../common/NonMovable.h"
#include "../net/TlsParams.h"
#include "../tls/TlsInfo.h"
#include "../tls/TlsTypes.h"

namespace fiber::tls {
enum class TlsQuicLevel : std::uint8_t;
struct TlsClientHello;
struct TlsServerConfig;
struct TlsSessionState;
} // namespace fiber::tls

namespace fiber::quic {

enum class QuicEncryptionLevel : std::uint8_t;
class QuicConnection;
struct QuicTransportParams;

// The QUIC-side TLS driver (10 §8): one in-tree handshake engine per role,
// run in its QUIC mode (TlsQuicCallbacks on the config). Records stay
// plaintext forever — every traffic secret is exported to the QUIC layer via
// connection.install_encryption_secret, outbound handshake messages land directly in
// CRYPTO frames, and the handshake tail is handed over through
// take_quic_result() instead of a TlsConnectedState — at which point the
// engine is released. After the handshake, app-level CRYPTO bytes feed the
// post-handshake consumer (10 §7):
// NewSessionTicket receipts on the client, fatal unexpected_message for
// everything else (KeyUpdate is packet-layer-only in QUIC, RFC 9001 §6).
//
// Contract face (init/provide/drive/post-handshake/alpn/alert stash) is the
// pre-10 shape; the engines must run and die on the connection's loop
// (IoBufChain node-pool affinity), which is where every entry point runs.
class QuicTlsSession : public common::NonCopyable, public common::NonMovable {
public:
    explicit QuicTlsSession(QuicConnection &connection) noexcept;
    ~QuicTlsSession();

    [[nodiscard]] common::IoResult<void> init_server(const net::TlsServerParam &options) noexcept;
    // Compatible version negotiation (feature/quic_v2.md §11.2): rebuild the
    // server's transport-parameter staging after a version transition — the
    // version_information Chosen Version becomes the negotiated version. The
    // client's parameters left with its first flight and are never re-staged.
    void on_version_transition() noexcept;

private:
    struct HandshakeBase;
    struct ClientHandshake;
    struct ServerHandshake;
    struct PostHandshakeState;

    [[nodiscard]] common::IoResult<void> restage_server_transport_params(ServerHandshake &hs) noexcept;
    void maybe_compatible_version_transition(const QuicTransportParams &parsed) noexcept;

public:
    [[nodiscard]] common::IoResult<void> init_client(const net::TlsClientParam &param, bool allow_insecure,
                                                     const tls::TlsSessionState *session = nullptr) noexcept;
    // Takes all nodes after validation, leaving data empty even if TLS then fails.
    // Runs on the connection loop; data must not carry the stream-complete flag.
    [[nodiscard]] common::IoResult<void> provide_crypto_data(QuicEncryptionLevel level, mem::IoBufChain &data) noexcept;
    [[nodiscard]] common::IoResult<void> drive_handshake() noexcept;
    [[nodiscard]] common::IoResult<void> process_post_handshake() noexcept;
    // Release active handshake engine/staging and post-handshake buffers once
    // the connection enters Closing/Draining/Detached, while keeping latched
    // metadata, negotiated suite, and alert/verify diagnostics intact.
    void release_on_close() noexcept;

    [[nodiscard]] bool initialized() const noexcept;
    [[nodiscard]] bool handshake_done() const noexcept;
    [[nodiscard]] bool session_reused() const noexcept;
    [[nodiscard]] std::string_view selected_alpn() const noexcept;
    [[nodiscard]] std::string_view server_name() const noexcept;
    [[nodiscard]] std::optional<tls::TlsInfoView> tls_info() const noexcept;
    [[nodiscard]] long peer_verify_result() const noexcept;
    [[nodiscard]] std::optional<std::uint8_t> last_alert() const noexcept { return last_alert_; }
    // Capture a fatal alert reported by the engine's send_alert callback
    // during the handshake. drive_handshake() consumes it via
    // take_pending_alert() to emit a CRYPTO_ERROR close (RFC 9000 §20.1) —
    // never re-entrantly from inside the engine.
    void record_alert(std::uint8_t alert) noexcept;
    [[nodiscard]] std::optional<std::uint8_t> take_pending_alert() noexcept;

private:
    // TlsQuicCallbacks trampolines — static, ctx is the QuicTlsSession.
    static bool quic_set_secret_thunk(void *ctx, tls::TlsQuicLevel level, bool write_secret,
                                      tls::TlsCipherSuiteId suite, std::span<const std::uint8_t> secret) noexcept;
    static bool quic_add_data_thunk(void *ctx, tls::TlsQuicLevel level, std::span<const std::uint8_t> data) noexcept;
    static void quic_peer_params_thunk(void *ctx, std::span<const std::uint8_t> params) noexcept;
    static void quic_send_alert_thunk(void *ctx, tls::TlsAlertDesc alert) noexcept;

    // Callback bodies (the thunks forward here).
    [[nodiscard]] bool on_quic_set_secret(tls::TlsQuicLevel level, bool write_secret, tls::TlsCipherSuiteId suite,
                                          std::span<const std::uint8_t> secret) noexcept;
    [[nodiscard]] bool on_quic_add_data(tls::TlsQuicLevel level, std::span<const std::uint8_t> data) noexcept;
    void on_quic_peer_params(std::span<const std::uint8_t> params) noexcept;
    void on_quic_alert(tls::TlsAlertDesc alert) noexcept;
    // The 09 §4.1 selector shim: stages credentials per ClientHello through
    // the net configure callback.
    [[nodiscard]] const tls::TlsServerConfig *select_server_config(const tls::TlsClientHello &client_hello) noexcept;

    [[nodiscard]] common::IoResult<void> finish_handshake() noexcept; // done-transition handoff + gates
    [[nodiscard]] common::IoResult<void> fail_terminal() noexcept; // Failed event → error mapping (+ close)
    [[nodiscard]] common::IoResult<void> apply_peer_transport_params() noexcept;
    [[nodiscard]] common::IoResult<void> take_engine_leftover() noexcept;
    [[nodiscard]] common::IoResult<void> append_post_handshake(mem::IoBufChain &data) noexcept;
    [[nodiscard]] common::IoResult<void> pump_post_handshake() noexcept;
    [[nodiscard]] common::IoResult<void> handle_new_session_ticket(std::span<const std::uint8_t> body) noexcept;

    void destroy_handshake() noexcept;
    void clear_post_handshake() noexcept;
    [[nodiscard]] PostHandshakeState *ensure_post_handshake() noexcept;

    [[nodiscard]] HandshakeBase *handshake_base() noexcept;
    [[nodiscard]] ClientHandshake *client_handshake() noexcept;
    [[nodiscard]] ServerHandshake *server_handshake() noexcept;

    [[nodiscard]] bool is_client() const noexcept;

    friend struct QuicTlsSessionTestAccess;

    QuicConnection &connection_; // borrowed; the session is a member
    // Owns the active role-specific handshake state (staging + engine) until
    // the done-transition, terminal failure, or connection close releases it.
    // Static-dispatched by connection_.role() in destroy_handshake().
    HandshakeBase *handshake_ = nullptr;
    // Lazily allocated post-handshake state (client resumption_master + raw
    // post-handshake CRYPTO stream buffer). Remains null on steady-state
    // servers.
    PostHandshakeState *post_handshake_ = nullptr;

    // Handshake tail (take_quic_result), latched once at the done-transition.
    tls::TlsMetadataStorage metadata_{};
    tls::TlsCipherSuiteId negotiated_suite_ = tls::TlsCipherSuiteId::TlsAes128GcmSha256;
    common::IoErr terminal_error_ = common::IoErr::None;

    // Alert stashed by record_alert() (set from inside the engine) and
    // drained by drive_handshake() once the engine call returns, so
    // connection close state is never mutated re-entrantly.
    std::optional<std::uint8_t> pending_alert_;
    std::optional<std::uint8_t> last_alert_;
    bool initialized_ = false;
    bool suite_negotiated_ = false;
    bool session_resumed_ = false;
    bool early_data_accepted_ = false;
    bool result_taken_ = false; // the done-transition ran
    bool handshake_failed_ = false; // terminal failure released the handshake state
    bool verify_failed_ = false; // a certificate alert ended the handshake
};

} // namespace fiber::quic

#endif // FIBER_QUIC_QUIC_TLS_SESSION_H
