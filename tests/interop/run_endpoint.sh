#!/bin/bash

# quic-interop-runner endpoint entrypoint (feature/quic_interop_runner_plan.md
# §1.3). Same shape as the base image's script: routing, then the role's
# binary. Exit 0 = all downloads complete; 127 = testcase unsupported.

set -u

SERVER_BIN=/usr/local/bin/fiber_quic_interop_server
CLIENT_BIN=/usr/local/bin/fiber_quic_interop_client

SUPPORTED_SERVER_TESTS="handshake transfer retry resumption zerortt v2 http3 ecn chacha20 multiconnect"
SUPPORTED_CLIENT_TESTS="handshake transfer retry resumption zerortt v2 http3 ecn chacha20 keyupdate multiconnect"

log() { echo "[fiber-endpoint] $*"; }

# --- ns-3 network detection ---------------------------------------------------
# Under the runner this container lives on 193.167.(0|100).x with the sim as
# its router. Anything else (a plain `docker run` for debugging) skips the
# route setup and the sim wait.
IN_SIM=0
for addr in $(hostname -I); do
    case "$addr" in
        193.167.0.*|193.167.100.*) IN_SIM=1 ;;
    esac
done

if [ "$IN_SIM" -eq 1 ]; then
    if ! /setup.sh; then
        log "/setup.sh failed"
        exit 1
    fi
else
    mkdir -p /logs/qlog
fi

# --- testcase whitelist (the runner's compliance check relies on 127) --------

case "${ROLE:-}" in
    server)
        TESTCASE_ENV="${TESTCASE:-${TESTCASE_SERVER:-}}"
        SUPPORTED_TESTS="$SUPPORTED_SERVER_TESTS"
        ;;
    client)
        TESTCASE_ENV="${TESTCASE:-${TESTCASE_CLIENT:-}}"
        SUPPORTED_TESTS="$SUPPORTED_CLIENT_TESTS"
        ;;
    *)
        log "ROLE must be server or client"
        exit 1
        ;;
esac

if [ -z "$TESTCASE_ENV" ]; then
    log "no TESTCASE given"
    exit 127
fi

if ! printf ' %s \n' "$SUPPORTED_TESTS" | grep -Fq " $TESTCASE_ENV "; then
    log "unsupported testcase: $TESTCASE_ENV"
    exit 127
fi

# --- common options -----------------------------------------------------------

KEYLOG_ARGS=()
if [ -n "${SSLKEYLOGFILE:-}" ]; then
    KEYLOG_ARGS=(--keylog "$SSLKEYLOGFILE")
fi
QLOG_ARGS=()
if [ -n "${QLOGDIR:-}" ]; then
    mkdir -p "$QLOGDIR"
    QLOG_ARGS=(--qlog-dir "$QLOGDIR")
fi

if [ "$ROLE" == "server" ]; then
    # --- server --------------------------------------------------------------

    # /www, /downloads and /certs are compose mounts; the binaries' defaults
    # already point there. Bind the dual-stack [::]:443.
    ARGS=(--bind '[::]:443')

    case "$TESTCASE_ENV" in
        http3)
            # The h3 testcases run the full HTTP/3 stack.
            ARGS+=(--mode h3)
            ;;
        v2)
            # RFC 9368 compatible version negotiation: server prefers v2, so
            # a v1 Initial advertising v2 transitions the connection to v2.
            ARGS+=(--versions v2,v1)
            ;;
        retry)
            # The retry testcase requires address validation.
            ARGS+=(--retry)
            ;;
        zerortt)
            # The zerortt testcase needs the server to accept 0-RTT.
            ARGS+=(--enable-0rtt)
            ;;
        handshake|transfer|resumption|ecn|chacha20|multiconnect)
            # Plain hq-interop serving; defaults cover it. chacha20 only
            # narrows what the CLIENT offers — the server just negotiates it.
            ;;
    esac

    if [ -n "${SERVER_PARAMS:-}" ]; then
        read -r -a EXTRA_SERVER_ARGS <<< "$SERVER_PARAMS"
        ARGS+=("${EXTRA_SERVER_ARGS[@]}")
    fi
    ARGS+=("${KEYLOG_ARGS[@]+"${KEYLOG_ARGS[@]}"}")
    ARGS+=("${QLOG_ARGS[@]+"${QLOG_ARGS[@]}"}")

    log "server starting: $TESTCASE_ENV ${ARGS[*]}"
    exec "$SERVER_BIN" "${ARGS[@]}"
fi

# --- client ---------------------------------------------------------------------

if [ -z "${REQUESTS:-}" ]; then
    log "no REQUESTS given"
    exit 1
fi

# Wait for the simulator to start up.
if [ "$IN_SIM" -eq 1 ]; then
    if ! /wait-for-it.sh sim:57832 -s -t 30; then
        log "simulator did not become ready"
        exit 1
    fi
fi

ARGS=(--out /downloads)

# The runner mounts its test CA at /certs: use real verification rather than
# --insecure whenever it is there (the leaf SANs cover server/server4/6/46).
if [ -f /certs/ca.pem ]; then
    ARGS+=(--ca-file /certs/ca.pem)
else
    ARGS+=(--insecure)
fi

case "$TESTCASE_ENV" in
    http3)
        ARGS+=(--mode h3)
        ;;
    v2)
        # Start on v1 and advertise v1,v2 (RFC 9368): the server transitions.
        ARGS+=(--versions v1,v2)
        ;;
    resumption)
        # URL[0] on a full handshake, the rest on the resumed connection.
        ARGS+=(--resume)
        ;;
    zerortt)
        # Resumption plus 0-RTT requests on the second connection.
        ARGS+=(--zerortt)
        ;;
    chacha20)
        # Offer only ChaCha20-Poly1305 in the ClientHello.
        ARGS+=(--cipher chacha20)
        ;;
    keyupdate)
        # Locally-initiated key update, firing mid-transfer (the server side
        # of this testcase is a plain transfer).
        ARGS+=(--key-update)
        ;;
    multiconnect)
        # handshakeloss / handshakecorruption: one fresh connection per URL.
        ARGS+=(--multiconnect)
        ;;
    handshake|transfer|retry|ecn)
        # Plain hq-interop downloads; defaults cover it. connectionmigration
        # never appears here: the runner sends the client TESTCASE=transfer
        # (passive migration via the server's preferred address).
        ;;
esac

if [ -n "${CLIENT_PARAMS:-}" ]; then
    read -r -a EXTRA_CLIENT_ARGS <<< "$CLIENT_PARAMS"
    ARGS+=("${EXTRA_CLIENT_ARGS[@]}")
fi
ARGS+=("${KEYLOG_ARGS[@]+"${KEYLOG_ARGS[@]}"}")
ARGS+=("${QLOG_ARGS[@]+"${QLOG_ARGS[@]}"}")

# REQUESTS is a space-separated URL list.
read -r -a URLS <<< "$REQUESTS"

log "client starting: $TESTCASE_ENV ${ARGS[*]} $REQUESTS"
exec "$CLIENT_BIN" "${URLS[@]}" "${ARGS[@]}"
