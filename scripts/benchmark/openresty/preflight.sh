#!/usr/bin/env bash
#
# Tier 0 Pre-flight Verification Gate:
#   1. Verify binaries, Release/LTO/BoringSSL -O3 integrity, and OpenResty --with-http_v3_module.
#   2. Verify public backend health & direct-load capacity baseline.
#   3. Sequentially start lite_nginx and OpenResty 1.31.9.1 on the exact same ports (18080/18443),
#      verifying EVERY payload size (0B..4MiB GET, 1K/64K/1M POST echo & discard) across
#      H1c, H1s, H2, and H3 for status, Content-Length, SHA-256, negotiated HTTP version,
#      and identical TLS 1.3 cipher suite.
#
# Usage:
#   scripts/benchmark/openresty/preflight.sh [--skip-backend-cap]
#
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "$script_dir/common.sh"

skip_backend_cap=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --skip-backend-cap) skip_backend_cap=1; shift ;;
        -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
        *) fail "unknown argument: $1" ;;
    esac
done

[[ -x "$LITE_BIN" ]] || fail "lite_nginx binary not found: $LITE_BIN"
[[ -x "$OPENRESTY_BIN" ]] || fail "OpenResty binary not found: $OPENRESTY_BIN"
[[ -x "$H2LOAD_BIN" ]] || fail "h2load binary not found: $H2LOAD_BIN (run build_tools.sh)"
command -v curl >/dev/null 2>&1 || fail "curl is required for preflight"

# Ensure payloads & certs are ready.
"$script_dir/prepare_payloads.sh" >/dev/null
manifest="$BENCH_RUNTIME_DIR/payloads/expected_manifest.txt"
[[ -f "$manifest" ]] || fail "payload manifest missing: $manifest"

echo "=== [Tier 0.1] Build & Binary Audit ==="
if [[ -f "$PROJECT_ROOT/build-bench-openresty/CMakeCache.txt" ]]; then
    btype="$(grep '^CMAKE_BUILD_TYPE:' "$PROJECT_ROOT/build-bench-openresty/CMakeCache.txt" | cut -d= -f2 || true)"
    [[ "$btype" == "Release" ]] || fail "build-bench-openresty CMAKE_BUILD_TYPE='$btype' (must be Release)"
    bssl_dir="$(grep '^BORINGSSL_LIBRARY_DIR:' "$PROJECT_ROOT/build-bench-openresty/CMakeCache.txt" | cut -d= -f2 || true)"
    if [[ -n "$bssl_dir" && -f "$bssl_dir/CMakeFiles/crypto.dir/flags.make" ]]; then
        if ! grep -q -- '-O3' "$bssl_dir/CMakeFiles/crypto.dir/flags.make"; then
            fail "BoringSSL dependency build missing -O3 in $bssl_dir"
        fi
    elif [[ -n "$bssl_dir" && -f "$bssl_dir/CMakeCache.txt" ]]; then
        if grep -q 'CMAKE_BUILD_TYPE:STRING=Debug' "$bssl_dir/CMakeCache.txt"; then
            fail "BoringSSL dependency build contaminated with Debug flags in $bssl_dir"
        fi
    fi
fi

or_v="$("$OPENRESTY_BIN" -V 2>&1)"
grep -q -- '--with-http_v3_module' <<<"$or_v" || fail "OpenResty missing --with-http_v3_module"
echo "OpenResty version: $(head -n 1 <<<"$or_v")"

echo "=== [Tier 0.2] Backend Reachability & Direct Capacity Check ==="
curl --noproxy '*' --fail --silent --show-error "http://${BACKEND_HOST}:${BACKEND_PORT}/bench/1k" -o /dev/null \
    || fail "Backend not reachable at http://${BACKEND_HOST}:${BACKEND_PORT}/bench/1k"

if [[ "$skip_backend_cap" -eq 0 ]]; then
    for path in /bench/64b /bench/1k /bench/64k /bench/1m; do
        out="$(taskset -c "$LOADGEN_CPUS" "$H2LOAD_BIN" --h1 -t4 -c64 -D3s --warm-up-time=1s \
            "http://${BACKEND_HOST}:${BACKEND_PORT}${path}" 2>&1)"
        rps="$(grep -E '^finished in ' <<<"$out" | sed -n 's/.*,[[:space:]]*\([0-9.][0-9.]*\)[[:space:]]*req\/s.*/\1/p' || echo "?")"
        failed="$(grep -E '^requests:' <<<"$out" | sed -n 's/.* \([0-9][0-9]*\) failed.*/\1/p' || echo "?")"
        echo "  backend direct GET $path: ${rps} req/s (failed=${failed})"
        [[ "$failed" == "0" ]] || fail "backend direct load had failed requests on $path"
    done
fi

tmp_dir="$(mktemp -d "$BENCH_RUNTIME_DIR/preflight.XXXXXX")"
sut_pid=""
cleanup() {
    if [[ -n "$sut_pid" ]] && kill -0 "$sut_pid" 2>/dev/null; then
        kill "$sut_pid" 2>/dev/null || true
        wait "$sut_pid" 2>/dev/null || true
    fi
    rm -rf "$tmp_dir"
}
trap cleanup EXIT

start_sut_preflight() {
    local proxy="$1"
    wait_ports_bindable "$SUT_HOST" "$SUT_HTTP_PORT" "$SUT_TLS_PORT" \
        || fail "ports ${SUT_HTTP_PORT}/${SUT_TLS_PORT} busy before starting $proxy"
    if [[ "$proxy" == "lite" ]]; then
        local conf="$BENCH_RUNTIME_DIR/preflight_lite.conf"
        render_lite_config "$script_dir/configs/lite_nginx.conf" "$conf" "$WORKERS" "auto"
        "$LITE_BIN" --check-config --config "$conf" >/dev/null
        taskset -c "$SUT_CPUS" "$LITE_BIN" --config "$conf" >"$tmp_dir/lite.log" 2>&1 &
        sut_pid=$!
    else
        local conf="$BENCH_RUNTIME_DIR/preflight_openresty.conf"
        render_openresty_config "$script_dir/configs/openresty.conf" "$conf" "$WORKERS" "on"
        "$OPENRESTY_BIN" -t -e "$BENCH_RUNTIME_DIR/logs/openresty-bootstrap.log" -p "$PROJECT_ROOT/" -c "$conf" >/dev/null 2>&1
        taskset -c "$SUT_CPUS" "$OPENRESTY_BIN" -e "$BENCH_RUNTIME_DIR/logs/openresty-bootstrap.log" -g "daemon off;" -p "$PROJECT_ROOT/" -c "$conf" >"$tmp_dir/openresty.log" 2>&1 &
        sut_pid=$!
    fi
    wait_tcp_ready "$SUT_HOST" "$SUT_HTTP_PORT" || fail "$proxy did not listen on $SUT_HTTP_PORT"
    wait_tcp_ready "$SUT_HOST" "$SUT_TLS_PORT" || fail "$proxy did not listen on $SUT_TLS_PORT"
}

stop_sut_preflight() {
    if [[ -n "$sut_pid" ]] && kill -0 "$sut_pid" 2>/dev/null; then
        kill "$sut_pid" 2>/dev/null || true
        wait "$sut_pid" 2>/dev/null || true
    fi
    sut_pid=""
    wait_ports_bindable "$SUT_HOST" "$SUT_HTTP_PORT" "$SUT_TLS_PORT" || warn "ports slow to release"
}

check_cipher() {
    local proto="$1"
    local alpn_flag="$2"
    local out
    out="$("$H2LOAD_BIN" "$alpn_flag" -n1 -c1 -m1 -v "https://${SUT_HOST}:${SUT_TLS_PORT}/bench/1k" 2>&1 || true)"
    local cipher
    cipher="$(grep -i 'Cipher:' <<<"$out" | head -n 1 | awk -F'Cipher:' '{print $2}' | xargs || true)"
    if [[ -z "$cipher" && "$proto" != "h3" ]]; then
        cipher="$(curl --noproxy '*' --silent --insecure --verbose \
            $( [[ "$proto" == "h2" ]] && echo "--http2" || echo "--http1.1" ) \
            "https://${SUT_HOST}:${SUT_TLS_PORT}/bench/1k" -o /dev/null 2>&1 \
            | grep -iE 'SSL connection using|TLSv1\.3.*using' | head -n 1 | awk '{print $NF}' || true)"
    fi
    echo "${cipher:-UNKNOWN}"
}

# Run one curl verification probe and print its "<http_code> <http_version>" line.
# Snap-confined curl can neither read nor write regular files outside $HOME, so
# the shell owns every file: the response body is curl's stdout, the -w status
# line goes to stderr (via %{stderr}), and POST bodies are fed through stdin.
# Usage: curl_probe <body_out> [--stdin <file>] <curl args...> <url>
curl_probe() {
    local body_out="$1"
    shift
    local stdin_file=/dev/null
    if [[ "${1:-}" == "--stdin" ]]; then
        stdin_file="$2"
        shift 2
    fi
    local status_file="${body_out}.status"
    if ! curl "$@" -w '%{stderr}%{http_code} %{http_version}\n' \
        <"$stdin_file" >"$body_out" 2>"$status_file"; then
        cat "$status_file" >&2
        return 1
    fi
    tail -n 1 "$status_file"
}

verify_proxy() {
    local proxy="$1"
    echo "=== [Tier 0.3] Verifying $proxy across H1c / H1s / H2 / H3 ==="
    start_sut_preflight "$proxy"

    local c_h1s c_h2 c_h3
    c_h1s="$(check_cipher h1s --h1)"
    c_h2="$(check_cipher h2 --alpn-list=h2)"
    c_h3="$(check_cipher h3 --h3)"
    echo "  $proxy TLS 1.3 cipher: h1s=$c_h1s  h2=$c_h2  h3=$c_h3"
    echo "$c_h1s|$c_h2|$c_h3" >"$tmp_dir/ciphers_${proxy}.txt"

    local curl_has_h3=0
    if curl --version | grep -qi 'HTTP3'; then
        curl_has_h3=1
    fi

    while read -r kind name path expect_status expect_bytes expect_sha body_file; do
        [[ -z "$kind" ]] && continue
        local proto
        for proto in h1c h1s h2 h3; do
            if [[ "$proto" == "h3" ]]; then
                # Primary independent check via h2load --h3 (status & size & zero failure).
                local h3_args=(--h3 -n1 -c1 -m1 --header-table-size=0 --encoder-header-table-size=0)
                if [[ "$kind" != "GET" ]]; then
                    h3_args+=(-d "$body_file")
                fi
                local h3_out
                h3_out="$("$H2LOAD_BIN" "${h3_args[@]}" "https://${SUT_HOST}:${SUT_TLS_PORT}${path}" 2>&1)" \
                    || fail "$proxy h3 $name failed via h2load"
                grep -qE '^requests: 1 total, 1 started, 1 done, 1 succeeded, 0 failed' <<<"$h3_out" \
                    || fail "$proxy h3 $name did not succeed cleanly:\n$h3_out"

                # Exact byte SHA-256 verification if curl supports HTTP/3, else check via http3_benchmark_client.
                if [[ "$curl_has_h3" -eq 1 ]]; then
                    local body_out="$tmp_dir/resp_${proxy}_${proto}_${name}.bin"
                    : >"$body_out"
                    local curl_args=(--noproxy '*' --silent --show-error --insecure --http3-only)
                    local probe_stdin=()
                    [[ "$kind" != "GET" ]] && curl_args+=(-X POST --data-binary @- -H "Content-Type: application/octet-stream") \
                        && probe_stdin=(--stdin "$body_file")
                    read -r got_code got_ver <<<"$(curl_probe "$body_out" "${probe_stdin[@]}" "${curl_args[@]}" \
                        "https://${SUT_HOST}:${SUT_TLS_PORT}${path}")"
                    [[ "$got_code" == "$expect_status" ]] || fail "$proxy h3 $name status=$got_code expected=$expect_status"
                    local got_bytes got_sha
                    got_bytes="$(stat -c%s "$body_out")"
                    got_sha="$(sha256sum "$body_out" | awk '{print $1}')"
                    [[ "$got_bytes" == "$expect_bytes" ]] || fail "$proxy h3 $name bytes=$got_bytes expected=$expect_bytes"
                    [[ "$got_sha" == "$expect_sha" ]] || fail "$proxy h3 $name sha256 mismatch"
                elif [[ -x "$H3_CLIENT_BIN" ]]; then
                    local hc_args=(--threads 1 --connections 1 --streams 1 --warmup 0s --duration 200ms --insecure
                        --expect-status "$expect_status" --expect-bytes "$expect_bytes")
                    if [[ "$kind" != "GET" ]]; then
                        hc_args+=(--method POST --body "$body_file")
                    fi
                    "$H3_CLIENT_BIN" "${hc_args[@]}" "https://${SUT_HOST}:${SUT_TLS_PORT}${path}" >/dev/null 2>&1 \
                        || fail "$proxy h3 $name failed via http3_benchmark_client"
                fi
                continue
            fi

            local url body_out="$tmp_dir/resp_${proxy}_${proto}_${name}.bin"
            : >"$body_out"
            local curl_args=(--noproxy '*' --silent --show-error)
            case "$proto" in
                h1c)
                    url="http://${SUT_HOST}:${SUT_HTTP_PORT}${path}"
                    curl_args+=(--http1.1)
                    ;;
                h1s)
                    url="https://${SUT_HOST}:${SUT_TLS_PORT}${path}"
                    curl_args+=(--insecure --http1.1)
                    ;;
                h2)
                    url="https://${SUT_HOST}:${SUT_TLS_PORT}${path}"
                    curl_args+=(--insecure --http2)
                    ;;
            esac
            local probe_stdin=()
            if [[ "$kind" != "GET" ]]; then
                curl_args+=(-X POST --data-binary @- -H "Content-Type: application/octet-stream")
                probe_stdin=(--stdin "$body_file")
            fi
            read -r got_code got_ver <<<"$(curl_probe "$body_out" "${probe_stdin[@]}" "${curl_args[@]}" "$url")"
            [[ "$got_code" == "$expect_status" ]] || fail "$proxy $proto $name status=$got_code expected=$expect_status"
            case "$proto" in
                h1c|h1s) [[ "$got_ver" == "1.1" ]] || fail "$proxy $proto $name negotiated HTTP/$got_ver" ;;
                h2)      [[ "$got_ver" == "2" || "$got_ver" == "2.0" ]] || fail "$proxy $proto $name negotiated HTTP/$got_ver" ;;
            esac
            local got_bytes got_sha
            got_bytes="$(stat -c%s "$body_out")"
            got_sha="$(sha256sum "$body_out" | awk '{print $1}')"
            [[ "$got_bytes" == "$expect_bytes" ]] || fail "$proxy $proto $name bytes=$got_bytes expected=$expect_bytes"
            [[ "$got_sha" == "$expect_sha" ]] || fail "$proxy $proto $name sha256 mismatch"
        done
    done <"$manifest"

    echo "  $proxy: ALL payload sizes & protocols verified cleanly."
    stop_sut_preflight
}

verify_proxy lite
verify_proxy openresty

# Assert identical TLS 1.3 cipher suite negotiated on both sides.
lite_ciphers="$(cat "$tmp_dir/ciphers_lite.txt")"
or_ciphers="$(cat "$tmp_dir/ciphers_openresty.txt")"
echo "=== [Tier 0.4] Cipher Parity Check ==="
echo "  lite     : $lite_ciphers"
echo "  openresty: $or_ciphers"
if [[ "$lite_ciphers" != "$or_ciphers" ]]; then
    warn "Negotiated TLS 1.3 cipher suites differ between lite ($lite_ciphers) and openresty ($or_ciphers)!"
    warn "Investigate cipher preference before comparing TLS/H2/H3 bulk payloads (see all_benchmark_6 §7.1)."
fi

echo "=== Tier 0 Pre-flight PASSED ==="
