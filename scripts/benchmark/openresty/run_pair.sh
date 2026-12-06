#!/usr/bin/env bash
#
# Execute one paired AB (lite -> openresty) or BA (openresty -> lite) benchmark run
# for a single (tier, protocol, scenario) with full cgroup/proc/SNMP/clock accounting.
#
# Usage:
#   run_pair.sh \
#     --out-dir DIR \
#     --pair-id N \
#     --order ab|ba \
#     --tier 1|2|3|4|5 \
#     --proto h1c|h1s|h2|h3 \
#     --scenario NAME \
#     --method GET|POST \
#     --path /bench/1k \
#     [--body FILE] \
#     [--expect-status 200] \
#     [--expect-bytes 1024] \
#     [--header "Key: Value"] \
#     [--tool h2load|wrk|h3client] \
#     [--threads N] [--conns N] [--streams N] \
#     [--rps N] [--requests N] [--handshake] \
#     [--duration 20s] [--warmup 5s] \
#     [--lite-conf PATH] [--or-conf PATH] \
#     [--or-bin PATH] [--lite-bin PATH] \
#     [--quic-gso on|off] [--steal auto|off] \
#     [--h3-no-gso] [--h3-pacing on|off]
#
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "$script_dir/common.sh"

out_dir=""
pair_id=1
order="ab"
tier=1
proto=""
scenario=""
method="GET"
req_path=""
body_file=""
expect_status=200
expect_bytes=""
extra_headers=()
tool="h2load"
threads=4
conns=32
streams=16
target_rps=0
total_requests=0
handshake_mode=0
duration="$DURATION"
warmup="$WARMUP"
lite_conf_tpl="$script_dir/configs/lite_nginx.conf"
or_conf_tpl="$script_dir/configs/openresty.conf"
lite_bin_override="$LITE_BIN"
or_bin_override="$OPENRESTY_BIN"
quic_gso="on"
steal_mode="auto"
h3_no_gso=0
h3_pacing="off"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out-dir)       out_dir="$2"; shift 2 ;;
        --pair-id)       pair_id="$2"; shift 2 ;;
        --order)         order="$2"; shift 2 ;;
        --tier)          tier="$2"; shift 2 ;;
        --proto)         proto="$2"; shift 2 ;;
        --scenario)      scenario="$2"; shift 2 ;;
        --method)        method="$2"; shift 2 ;;
        --path)          req_path="$2"; shift 2 ;;
        --body)          body_file="$2"; shift 2 ;;
        --expect-status) expect_status="$2"; shift 2 ;;
        --expect-bytes)  expect_bytes="$2"; shift 2 ;;
        --header)        extra_headers+=("$2"); shift 2 ;;
        --tool)          tool="$2"; shift 2 ;;
        --threads)       threads="$2"; shift 2 ;;
        --conns)         conns="$2"; shift 2 ;;
        --streams)       streams="$2"; shift 2 ;;
        --rps)           target_rps="$2"; shift 2 ;;
        --requests)      total_requests="$2"; shift 2 ;;
        --handshake)     handshake_mode=1; shift ;;
        --duration)      duration="$2"; shift 2 ;;
        --warmup)        warmup="$2"; shift 2 ;;
        --lite-conf)     lite_conf_tpl="$2"; shift 2 ;;
        --or-conf)       or_conf_tpl="$2"; shift 2 ;;
        --lite-bin)      lite_bin_override="$2"; shift 2 ;;
        --or-bin)        or_bin_override="$2"; shift 2 ;;
        --quic-gso)      quic_gso="$2"; shift 2 ;;
        --steal)         steal_mode="$2"; shift 2 ;;
        --h3-no-gso)     h3_no_gso=1; shift ;;
        --h3-pacing)     h3_pacing="$2"; shift 2 ;;
        -h|--help)       sed -n '2,28p' "$0"; exit 0 ;;
        *)               fail "unknown argument: $1" ;;
    esac
done

[[ -n "$out_dir" && -n "$proto" && -n "$scenario" && -n "$req_path" ]] \
    || fail "missing required arguments (--out-dir, --proto, --scenario, --path)"

mkdir -p "$out_dir"
out_dir="$(cd "$out_dir" && pwd)"

start_clockwatch() {
    local log_file="$1"
    python3 - "$log_file" >/dev/null 2>&1 <<'PY' &
import signal, sys, time
log_file = sys.argv[1]
stop = False
def handler(*_):
    global stop
    stop = True
signal.signal(signal.SIGTERM, handler)
signal.signal(signal.SIGINT, handler)
max_drift = 0.0
prev_real = time.time()
prev_mono = time.monotonic()
while not stop:
    time.sleep(0.2)
    now_real = time.time()
    now_mono = time.monotonic()
    drift = abs((now_real - prev_real) - (now_mono - prev_mono))
    if drift > max_drift:
        max_drift = drift
    prev_real, prev_mono = now_real, now_mono
with open(log_file, "w", encoding="utf-8") as f:
    f.write(f"max_clock_step_sec={max_drift:.6f}\n")
PY
    echo $!
}

run_single_proxy() {
    local proxy="$1"
    local prefix="$out_dir/p${pair_id}_${proxy}"
    local unit_name=""
    local sut_pid=""
    local used_systemd=0

    wait_ports_bindable "$SUT_HOST" "$SUT_HTTP_PORT" "$SUT_TLS_PORT" \
        || fail "ports ${SUT_HTTP_PORT}/${SUT_TLS_PORT} still busy before ${proxy} pair ${pair_id}"

    local rendered_conf=""
    if [[ "$proxy" == "lite" ]]; then
        rendered_conf="$BENCH_RUNTIME_DIR/run_lite_${pair_id}.conf"
        render_lite_config "$lite_conf_tpl" "$rendered_conf" "$WORKERS" "$steal_mode"
    else
        rendered_conf="$BENCH_RUNTIME_DIR/run_openresty_${pair_id}.conf"
        render_openresty_config "$or_conf_tpl" "$rendered_conf" "$WORKERS" "$quic_gso"
    fi

    if can_use_systemd_user; then
        used_systemd=1
        unit_name="fiber-bench-${proxy}-$$-${pair_id}"
        systemctl --user stop "$unit_name" >/dev/null 2>&1 || true
        systemctl --user reset-failed "$unit_name" >/dev/null 2>&1 || true
        if [[ "$proxy" == "lite" ]]; then
            systemd-run --user --quiet \
                --unit="$unit_name" \
                --property="AllowedCPUs=$SUT_CPUS" \
                --property="CPUQuota=$SUT_CPU_QUOTA" \
                --property="CPUAccounting=yes" \
                --property="MemoryAccounting=yes" \
                --property="LimitNOFILE=65536" \
                --working-directory="$PROJECT_ROOT" \
                --property="StandardOutput=file:${prefix}.sut.log" \
                --property="StandardError=file:${prefix}.sut.err" \
                taskset -c "$SUT_CPUS" "$lite_bin_override" --config "$rendered_conf"
        else
            systemd-run --user --quiet \
                --unit="$unit_name" \
                --property="AllowedCPUs=$SUT_CPUS" \
                --property="CPUQuota=$SUT_CPU_QUOTA" \
                --property="CPUAccounting=yes" \
                --property="MemoryAccounting=yes" \
                --property="LimitNOFILE=65536" \
                --working-directory="$PROJECT_ROOT" \
                --property="StandardOutput=file:${prefix}.sut.log" \
                --property="StandardError=file:${prefix}.sut.err" \
                taskset -c "$SUT_CPUS" "$or_bin_override" -e "$BENCH_RUNTIME_DIR/logs/openresty-bootstrap.log" -g "daemon off;" -p "$PROJECT_ROOT/" -c "$rendered_conf"
        fi
        sut_pid="$(systemctl --user show "$unit_name" --property=MainPID --value)"
    else
        if [[ "$proxy" == "lite" ]]; then
            taskset -c "$SUT_CPUS" "$lite_bin_override" --config "$rendered_conf" \
                >"${prefix}.sut.log" 2>"${prefix}.sut.err" &
            sut_pid=$!
        else
            taskset -c "$SUT_CPUS" "$or_bin_override" -e "$BENCH_RUNTIME_DIR/logs/openresty-bootstrap.log" -g "daemon off;" -p "$PROJECT_ROOT/" -c "$rendered_conf" \
                >"${prefix}.sut.log" 2>"${prefix}.sut.err" &
            sut_pid=$!
        fi
    fi

    wait_tcp_ready "$SUT_HOST" "$SUT_HTTP_PORT" || {
        [[ "$used_systemd" -eq 1 ]] && systemctl --user stop "$unit_name" >/dev/null 2>&1 || kill "$sut_pid" 2>/dev/null || true
        fail "$proxy failed to listen on $SUT_HTTP_PORT"
    }
    wait_tcp_ready "$SUT_HOST" "$SUT_TLS_PORT" || {
        [[ "$used_systemd" -eq 1 ]] && systemctl --user stop "$unit_name" >/dev/null 2>&1 || kill "$sut_pid" 2>/dev/null || true
        fail "$proxy failed to listen on $SUT_TLS_PORT"
    }
    sleep 0.3

    # Start clock-step monitor and take BEFORE snapshots.
    local cw_pid
    cw_pid="$(start_clockwatch "${prefix}.clockwatch")"
    snapshot_snmp "${prefix}.snmp.before"
    snapshot_netdev "${prefix}.netdev.before"
    snapshot_sut_proc "$proxy" "$sut_pid" "${prefix}.proc.before.json"
    snapshot_backend_proc "${prefix}.backend.before.json"
    [[ "$used_systemd" -eq 1 ]] && snapshot_cgroup "$unit_name" "${prefix}.cgroup.before"

    local start_ns end_ns
    start_ns="$(date +%s%N)"

    local url
    if [[ "$proto" == "h1c" ]]; then
        url="http://${SUT_HOST}:${SUT_HTTP_PORT}${req_path}"
    else
        url="https://${SUT_HOST}:${SUT_TLS_PORT}${req_path}"
    fi

    local load_rc=0
    case "$tool" in
        h2load)
            local cmd=("$H2LOAD_BIN" -t "$threads" -c "$conns")
            case "$proto" in
                h1c|h1s) cmd+=(--h1 -m 1) ;;
                h2)      cmd+=(--alpn-list=h2 -m "$streams") ;;
                h3)
                    cmd+=(--h3 -m "$streams" --header-table-size=0 --encoder-header-table-size=0)
                    [[ "$h3_no_gso" -eq 1 ]] && cmd+=(--no-udp-gso)
                    ;;
                *) fail "unsupported proto '$proto'" ;;
            esac

            if [[ "$handshake_mode" -eq 1 ]]; then
                # Short-lived full-handshake mode: 1 connection & 1 request per client
                # (avoids RFC 9113/9114-prohibited Connection: close header on H2/H3).
                local n_req="$total_requests"
                [[ "$n_req" -gt 0 ]] || n_req="$conns"
                cmd=("$H2LOAD_BIN" -t "$threads" -c "$n_req" -n "$n_req" -m 1)
                case "$proto" in
                    h1c|h1s) cmd+=(--h1) ;;
                    h2)      cmd+=(--alpn-list=h2) ;;
                    h3)
                        cmd+=(--h3 --header-table-size=0 --encoder-header-table-size=0)
                        [[ "$h3_no_gso" -eq 1 ]] && cmd+=(--no-udp-gso)
                        ;;
                esac
            else
                cmd+=(-D "$duration" --warm-up-time="$warmup")
                if [[ "$target_rps" -gt 0 ]]; then
                    # h2load --rps is per-client; divide aggregate target_rps across conns.
                    local per_client_rps
                    per_client_rps="$(python3 -c "print(f'{${target_rps}/${conns}:.4f}')")"
                    cmd+=(--rps="$per_client_rps" --log-file="${prefix}.req.tsv")
                fi
            fi

            if [[ "$method" == "POST" && -n "$body_file" ]]; then
                cmd+=(-d "$body_file" -H "Content-Type: application/octet-stream")
            fi
            local hdr
            for hdr in "${extra_headers[@]}"; do
                cmd+=(-H "$hdr")
            done
            cmd+=("$url")

            echo "CMD: ${cmd[*]}" >"${prefix}.cmd.txt"
            taskset -c "$LOADGEN_CPUS" "${cmd[@]}" >"${prefix}.load.txt" 2>&1 || load_rc=$?
            if [[ -f "${prefix}.req.tsv" ]]; then
                python3 - "${prefix}.req.tsv" "${prefix}.lat.json" <<'PY'
import json, math, sys
tsv_path, out_path = sys.argv[1], sys.argv[2]
vals = []
with open(tsv_path, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        parts = line.split()
        if len(parts) >= 3:
            try:
                status = int(parts[1])
                dur_us = int(parts[2])
            except ValueError:
                continue
            if 200 <= status < 300 and dur_us >= 0:
                vals.append(dur_us)
vals.sort()
n = len(vals)
def pct(p):
    if n == 0:
        return None
    idx = min(n - 1, max(0, int(math.ceil(p * n)) - 1))
    return vals[idx] / 1000.0
summary = {
    "count": n,
    "p50_ms": pct(0.50),
    "p90_ms": pct(0.90),
    "p95_ms": pct(0.95),
    "p99_ms": pct(0.99),
    "p999_ms": pct(0.999),
    "max_ms": (vals[-1] / 1000.0) if n else None,
    "mean_ms": (sum(vals) / n / 1000.0) if n else None,
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(summary, f, indent=2)
PY
                rm -f "${prefix}.req.tsv"
            fi
            ;;
        wrk)
            [[ -x "$WRK_BIN" ]] || fail "wrk not found at $WRK_BIN"
            local cmd=("$WRK_BIN" -t "$threads" -c "$conns" -d "$duration" --latency)
            local hdr
            for hdr in "${extra_headers[@]}"; do
                cmd+=(-H "$hdr")
            done
            if [[ "$method" == "POST" && -n "$body_file" ]]; then
                # Expect caller passed wrk lua script via --body or match generated lua script.
                local lua_script="$body_file"
                if [[ "$body_file" != *.lua ]]; then
                    local key
                    key="$(basename "$body_file" | sed 's/^request_//; s/\.bin$//')"
                    if [[ "$req_path" == *discard* ]]; then
                        lua_script="$BENCH_RUNTIME_DIR/payloads/wrk_post_discard_${key}.lua"
                    else
                        lua_script="$BENCH_RUNTIME_DIR/payloads/wrk_post_echo_${key}.lua"
                    fi
                fi
                cmd+=(-s "$lua_script" "http://${SUT_HOST}:${SUT_HTTP_PORT}")
            else
                cmd+=("$url")
            fi
            echo "CMD: ${cmd[*]}" >"${prefix}.cmd.txt"
            taskset -c "$LOADGEN_CPUS" "${cmd[@]}" >"${prefix}.load.txt" 2>&1 || load_rc=$?
            if [[ -f "${prefix}.req.tsv" ]]; then
                python3 - "${prefix}.req.tsv" "${prefix}.lat.json" <<'PY'
import json, math, sys
tsv_path, out_path = sys.argv[1], sys.argv[2]
vals = []
with open(tsv_path, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        parts = line.split()
        if len(parts) >= 3:
            try:
                status = int(parts[1])
                dur_us = int(parts[2])
            except ValueError:
                continue
            if 200 <= status < 300 and dur_us >= 0:
                vals.append(dur_us)
vals.sort()
n = len(vals)
def pct(p):
    if n == 0:
        return None
    idx = min(n - 1, max(0, int(math.ceil(p * n)) - 1))
    return vals[idx] / 1000.0
summary = {
    "count": n,
    "p50_ms": pct(0.50),
    "p90_ms": pct(0.90),
    "p95_ms": pct(0.95),
    "p99_ms": pct(0.99),
    "p999_ms": pct(0.999),
    "max_ms": (vals[-1] / 1000.0) if n else None,
    "mean_ms": (sum(vals) / n / 1000.0) if n else None,
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(summary, f, indent=2)
PY
                rm -f "${prefix}.req.tsv"
            fi
            ;;
        h3client)
            [[ -x "$H3_CLIENT_BIN" ]] || fail "http3_benchmark_client not found at $H3_CLIENT_BIN"
            local cmd=(
                "$H3_CLIENT_BIN"
                --threads "$threads"
                --connections "$conns"
                --streams "$streams"
                --warmup "$warmup"
                --duration "$duration"
                --drain 5s
                --insecure
                --pacing "$h3_pacing"
                --expect-status "$expect_status"
                --json "${prefix}.h3.json"
            )
            [[ -n "$expect_bytes" ]] && cmd+=(--expect-bytes "$expect_bytes")
            if [[ "$target_rps" -gt 0 ]]; then
                cmd+=(--mode rate --rps "$target_rps")
            else
                cmd+=(--mode closed)
            fi
            if [[ "$method" == "POST" && -n "$body_file" ]]; then
                cmd+=(--method POST --body "$body_file")
            fi
            cmd+=("$url")
            echo "CMD: ${cmd[*]}" >"${prefix}.cmd.txt"
            taskset -c "$LOADGEN_CPUS" "${cmd[@]}" >"${prefix}.load.txt" 2>&1 || load_rc=$?
            if [[ -f "${prefix}.req.tsv" ]]; then
                python3 - "${prefix}.req.tsv" "${prefix}.lat.json" <<'PY'
import json, math, sys
tsv_path, out_path = sys.argv[1], sys.argv[2]
vals = []
with open(tsv_path, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        parts = line.split()
        if len(parts) >= 3:
            try:
                status = int(parts[1])
                dur_us = int(parts[2])
            except ValueError:
                continue
            if 200 <= status < 300 and dur_us >= 0:
                vals.append(dur_us)
vals.sort()
n = len(vals)
def pct(p):
    if n == 0:
        return None
    idx = min(n - 1, max(0, int(math.ceil(p * n)) - 1))
    return vals[idx] / 1000.0
summary = {
    "count": n,
    "p50_ms": pct(0.50),
    "p90_ms": pct(0.90),
    "p95_ms": pct(0.95),
    "p99_ms": pct(0.99),
    "p999_ms": pct(0.999),
    "max_ms": (vals[-1] / 1000.0) if n else None,
    "mean_ms": (sum(vals) / n / 1000.0) if n else None,
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(summary, f, indent=2)
PY
                rm -f "${prefix}.req.tsv"
            fi
            ;;
        *)
            fail "unsupported --tool '$tool'"
            ;;
    esac

    end_ns="$(date +%s%N)"

    # Take AFTER snapshots before stopping SUT.
    [[ "$used_systemd" -eq 1 ]] && snapshot_cgroup "$unit_name" "${prefix}.cgroup.after"
    snapshot_sut_proc "$proxy" "$sut_pid" "${prefix}.proc.after.json"
    snapshot_backend_proc "${prefix}.backend.after.json"
    snapshot_snmp "${prefix}.snmp.after"
    snapshot_netdev "${prefix}.netdev.after"

    kill "$cw_pid" 2>/dev/null || true
    wait "$cw_pid" 2>/dev/null || true

    # Stop SUT cleanly.
    if [[ "$used_systemd" -eq 1 ]]; then
        systemctl --user stop "$unit_name" >/dev/null 2>&1 || true
        systemctl --user reset-failed "$unit_name" >/dev/null 2>&1 || true
    else
        kill "$sut_pid" 2>/dev/null || true
        wait "$sut_pid" 2>/dev/null || true
    fi

    # Write structured run metadata.
    python3 - "$prefix" "$pair_id" "$order" "$tier" "$proto" "$scenario" "$proxy" "$tool" \
        "$method" "$req_path" "$threads" "$conns" "$streams" "$target_rps" "$handshake_mode" \
        "$duration" "$warmup" "$WORKERS" "$quic_gso" "$steal_mode" "$load_rc" "$start_ns" "$end_ns" "$used_systemd" <<'PY'
import json, os, sys
(prefix, pair_id, order, tier, proto, scenario, proxy, tool,
 method, req_path, threads, conns, streams, target_rps, handshake_mode,
 duration, warmup, workers, quic_gso, steal_mode, load_rc, start_ns, end_ns, used_systemd) = sys.argv[1:]
meta = {
    "pair_id": int(pair_id),
    "order": order,
    "tier": int(tier),
    "proto": proto,
    "scenario": scenario,
    "proxy": proxy,
    "tool": tool,
    "method": method,
    "path": req_path,
    "threads": int(threads),
    "connections": int(conns),
    "streams": int(streams),
    "target_rps": int(target_rps),
    "handshake_mode": bool(int(handshake_mode)),
    "duration": duration,
    "warmup": warmup,
    "workers": int(workers),
    "quic_gso": quic_gso,
    "steal_mode": steal_mode,
    "load_exit_code": int(load_rc),
    "wall_elapsed_sec": (int(end_ns) - int(start_ns)) / 1e9,
    "sut_host": os.environ.get("SUT_HOST", ""),
    "backend_host": os.environ.get("BACKEND_HOST", ""),
    "used_systemd_cgroup": bool(int(used_systemd)),
}
with open(f"{prefix}.meta.json", "w", encoding="utf-8") as f:
    json.dump(meta, f, indent=2)
PY

    wait_ports_bindable "$SUT_HOST" "$SUT_HTTP_PORT" "$SUT_TLS_PORT" || warn "ports slow to release after $proxy"
    sleep "$COOLDOWN_SEC"
}

if [[ "$order" == "ab" ]]; then
    run_single_proxy lite
    run_single_proxy openresty
elif [[ "$order" == "ba" ]]; then
    run_single_proxy openresty
    run_single_proxy lite
else
    fail "invalid --order '$order' (expected ab or ba)"
fi
