#ifndef FIBER_TLS_TLS_CONNECTED_STATE_H
#define FIBER_TLS_TLS_CONNECTED_STATE_H

// Handshake output DTO (06 §5.3). Movable, not copyable. The two record
// ciphers and TLS 1.3 KeyUpdate secrets arrive endpoint-oriented by MOVE from
// the engine (read_* = peer's write direction, write_* = our write direction),
// with sequence numbers already past the handshake flight — record-protection
// continuity across the handshake→connection boundary is structural (05 move
// semantics: 1.3 app records start from a fresh instance at seq=0, 1.2 keeps
// counting on the same key_block instances). The destructor wipes any secret
// still present (moved-out secrets are empty and skipped).

#include "TlsInfo.h"
#include "TlsVersion.h"
#include "crypto/TlsSecret.h"
#include "handshake/TlsCipherSuites.h"
#include "record/TlsRecordCipher.h"

namespace fiber::tls {

struct TlsConnectedState {
    TlsRecordCipher read_cipher; // 1.3: peer app0 / 1.2: peer key_block write keys
    TlsRecordCipher write_cipher; // 1.3: own app0 / 1.2: own key_block write keys
    TlsMetadataStorage metadata{}; // negotiated ALPN + SNI (inline up to 56 B)
    TlsProtocolVersion version = TlsProtocolVersion::Tls13;
    TlsCipherSuiteId suite = TlsCipherSuiteId::TlsAes128GcmSha256;
    bool session_resumed = false;
    bool early_data_accepted = false;
    TlsSecret read_secret{}; // 1.3 KeyUpdate read-side base (peer app0); empty on 1.2
    TlsSecret write_secret{}; // 1.3 KeyUpdate write-side base (own app0); empty on 1.2
    TlsSecret resumption_master{}; // 1.3 NST→PSK derivation base (08); empty on 1.2

    TlsConnectedState() noexcept = default;
    TlsConnectedState(const TlsConnectedState &) = delete;
    TlsConnectedState &operator=(const TlsConnectedState &) = delete;
    TlsConnectedState(TlsConnectedState &&) noexcept = default;
    TlsConnectedState &operator=(TlsConnectedState &&) noexcept = default;
    ~TlsConnectedState() noexcept {
        if (!read_secret.empty()) {
            read_secret.wipe();
        }
        if (!write_secret.empty()) {
            write_secret.wipe();
        }
        if (!resumption_master.empty()) {
            resumption_master.wipe();
        }
    }
};

// QUIC-mode handshake output (feature/tls/10 §8): the single handoff at the
// handshake tail when the engine runs under TlsQuicCallbacks. No record
// ciphers and no TlsConnectedState — the QUIC layer owns every post-
// handshake byte (app data is STREAM frames; post-handshake TLS messages
// are the QUIC layer's own consumer). The resumption master is delivered
// here because QUIC tickets are consumed by the QUIC layer's session cache
// (the engine hands it over and keeps nothing).
struct TlsQuicHandshakeResult {
    TlsMetadataStorage metadata{}; // negotiated ALPN + SNI (inline up to 56 B)
    TlsCipherSuiteId suite = TlsCipherSuiteId::TlsAes128GcmSha256;
    bool session_resumed = false;
    bool early_data_accepted = false;
    TlsSecret resumption_master{}; // NST→PSK derivation base (08 schedule); wiped on destruction

    TlsQuicHandshakeResult() noexcept = default;
    TlsQuicHandshakeResult(const TlsQuicHandshakeResult &) = delete;
    TlsQuicHandshakeResult &operator=(const TlsQuicHandshakeResult &) = delete;
    TlsQuicHandshakeResult(TlsQuicHandshakeResult &&) noexcept = default;
    TlsQuicHandshakeResult &operator=(TlsQuicHandshakeResult &&) noexcept = default;
    ~TlsQuicHandshakeResult() noexcept {
        if (!resumption_master.empty()) {
            resumption_master.wipe();
        }
    }
};

} // namespace fiber::tls

#endif // FIBER_TLS_TLS_CONNECTED_STATE_H
