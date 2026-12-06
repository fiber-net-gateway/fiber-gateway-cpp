#!/usr/bin/env bash
#
# Top-level orchestrator for the lite_nginx vs OpenResty 1.31.9.1 benchmark suite.
#
# Usage:
#   run_matrix.sh --tier 1 [--profile quick|full] [--pairs 5] [--protos h1c,h1s,h2,h3] [--h3-tool h2load|h3client]
#   run_matrix.sh --tier 2 --tier1-dir DIR [--pairs 3] [--protos h1c,h1s,h2,h3]
#   run_matrix.sh --tier 3 [--pairs 5] [--protos h1s,h2,h3]
#   run_matrix.sh --tier 4 [--pairs 5] [--protos h1c,h2,h3]
#   run_matrix.sh --tier 5 [--pairs 3] [--ablations A1,A2,A3,A6]
#
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "$script_dir/common.sh"

tier=1
profile="quick"
pairs=5
protos_csv=""
h3_tool="h2load"
tier1_dir=""
ablations_csv="A2,A3,A6"
run_tag=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --tier)       tier="$2"; shift 2 ;;
        --profile)    profile="$2"; shift 2 ;;
        --pairs)      pairs="$2"; shift 2 ;;
        --protos)     protos_csv="$2"; shift 2 ;;
        --h3-tool)    h3_tool="$2"; shift 2 ;;
        --tier1-dir)  tier1_dir="$2"; shift 2 ;;
        --ablations)  ablations_csv="$2"; shift 2 ;;
        --tag)        run_tag="$2"; shift 2 ;;
        -h|--help)    sed -n '2,12p' "$0"; exit 0 ;;
        *)            fail "unknown argument: $1" ;;
    esac
done

# Verify backend is running before starting a multi-minute matrix.
curl --noproxy '*' --fail --silent "http://${BACKEND_HOST}:${BACKEND_PORT}/bench/1k" -o /dev/null \
    || fail "Backend not reachable at http://${BACKEND_HOST}:${BACKEND_PORT}/bench/1k"

"$script_dir/prepare_payloads.sh" >/dev/null
payload_dir="$BENCH_RUNTIME_DIR/payloads"

git_sha="$(git -C "$PROJECT_ROOT" rev-parse --short HEAD 2>/dev/null || echo nogit)"
ts="$(date +%Y%m%d-%H%M%S)"
run_name="${ts}-${git_sha}-tier${tier}${run_tag:+-$run_tag}"
run_root="$BENCH_RESULTS_ROOT/$run_name"
mkdir -p "$run_root"

capture_environment_snapshot "$run_root/environment"
echo "Results directory (append-only): $run_root"

# Check kernel UDP rmem_max to choose safe H3 concurrency automatically.
rmem_max="$(sysctl -n net.core.rmem_max 2>/dev/null || echo 212992)"

pair_order() {
    local idx="$1"
    if (( idx % 2 == 1 )); then
        echo "ab"
    else
        echo "ba"
    fi
}

# Resolve per-protocol concurrency parameters according to payload size and rmem_max.
# Emits: "<tool> <threads> <conns> <streams>"
resolve_load_params() {
    local proto="$1"
    local size_bytes="$2"
    local is_large=0
    local is_huge=0
    (( size_bytes >= 262144 )) && is_large=1
    (( size_bytes >= 4194304 )) && is_huge=1

    case "$proto" in
        h1c)
            if [[ "$is_huge" -eq 1 ]]; then echo "h2load 4 64 1"
            elif [[ "$is_large" -eq 1 ]]; then echo "h2load 4 128 1"
            else echo "h2load 4 256 1"; fi
            ;;
        h1s)
            if [[ "$is_large" -eq 1 ]]; then echo "h2load 4 64 1"
            else echo "h2load 4 128 1"; fi
            ;;
        h2)
            if [[ "$is_huge" -eq 1 ]]; then echo "h2load 4 16 4"
            elif [[ "$is_large" -eq 1 ]]; then echo "h2load 4 16 8"
            else echo "h2load 4 32 8"; fi
            ;;
        h3)
            # Ensure >= 4*WORKERS independent UDP source ports to avoid SO_REUSEPORT lottery.
            local h3_conns=$(( WORKERS * 4 ))
            (( h3_conns < 16 )) && h3_conns=16
            local h3_threads=8
            if [[ "$h3_tool" == "h3client" ]]; then
                # http3_benchmark_client binds one UDP socket per thread; match threads to h3_conns.
                h3_threads="$h3_conns"
            fi
            if (( rmem_max < 1048576 )); then
                # Conservative zero-drop settings for low-rmem_max hosts (e.g. 208 KiB WSL2).
                if [[ "$is_large" -eq 1 ]]; then echo "$h3_tool $h3_threads $h3_conns 1"
                elif (( size_bytes >= 65536 )); then echo "$h3_tool $h3_threads $h3_conns 2"
                else echo "$h3_tool $h3_threads $h3_conns 4"; fi
            else
                if [[ "$is_huge" -eq 1 ]]; then echo "$h3_tool $h3_threads $h3_conns 2"
                elif [[ "$is_large" -eq 1 ]]; then echo "$h3_tool $h3_threads $h3_conns 4"
                else echo "$h3_tool $h3_threads $((h3_conns * 2)) 8"; fi
            fi
            ;;
        *) fail "unknown protocol: $proto" ;;
    esac
}

run_tier1() {
    local protos_str="${protos_csv:-h1c,h1s,h2,h3}"
    IFS=',' read -r -a protos <<<"$protos_str"

    # Format: "name method path size_bytes body_file expect_status expect_bytes"
    local scenarios=()
    if [[ "$profile" == "quick" ]]; then
        scenarios=(
            "get64b         GET  /bench/64b     64      -                           200 64"
            "get1k          GET  /bench/1k      1024    -                           200 1024"
            "get16k         GET  /bench/16k     16384   -                           200 16384"
            "get64k         GET  /bench/64k     65536   -                           200 65536"
            "get1m          GET  /bench/1m      1048576 -                           200 1048576"
            "post_echo_1k   POST /bench/echo    1024    $payload_dir/request_1k.bin 200 1024"
            "post_echo_64k  POST /bench/echo    65536   $payload_dir/request_64k.bin 200 65536"
            "post_echo_1m   POST /bench/echo    1048576 $payload_dir/request_1m.bin 200 1048576"
        )
    elif [[ "$profile" == "full" ]]; then
        scenarios=(
            "get0             GET  /bench/0       0       -                           200 0"
            "get64b           GET  /bench/64b     64      -                           200 64"
            "get1k            GET  /bench/1k      1024    -                           200 1024"
            "get4k            GET  /bench/4k      4096    -                           200 4096"
            "get16k           GET  /bench/16k     16384   -                           200 16384"
            "get64k           GET  /bench/64k     65536   -                           200 65536"
            "get256k          GET  /bench/256k    262144  -                           200 262144"
            "get1m            GET  /bench/1m      1048576 -                           200 1048576"
            "get4m            GET  /bench/4m      4194304 -                           200 4194304"
            "post_echo_1k     POST /bench/echo    1024    $payload_dir/request_1k.bin 200 1024"
            "post_echo_64k    POST /bench/echo    65536   $payload_dir/request_64k.bin 200 65536"
            "post_echo_1m     POST /bench/echo    1048576 $payload_dir/request_1m.bin 200 1048576"
            "post_discard_64k POST /bench/discard 65536   $payload_dir/request_64k.bin 204 0"
            "post_discard_1m  POST /bench/discard 1048576 $payload_dir/request_1m.bin 204 0"
        )
    else
        fail "unknown --profile '$profile' (expected quick or full)"
    fi

    local p scen name method path sz body est ebytes
    for p in "${protos[@]}"; do
        for scen in "${scenarios[@]}"; do
            read -r name method path sz body est ebytes <<<"$scen"
            read -r tool th co st <<<"$(resolve_load_params "$p" "$sz")"
            local case_dir="$run_root/tier1/${p}/${name}"
            local pair_idx
            for pair_idx in $(seq 1 "$pairs"); do
                local ord
                ord="$(pair_order "$pair_idx")"
                echo ">>> [Tier 1] proto=$p scenario=$name pair=$pair_idx/$pairs order=$ord (${tool} t=$th c=$co m=$st)"
                local args=(
                    --out-dir "$case_dir" --pair-id "$pair_idx" --order "$ord"
                    --tier 1 --proto "$p" --scenario "$name"
                    --method "$method" --path "$path"
                    --expect-status "$est" --expect-bytes "$ebytes"
                    --tool "$tool" --threads "$th" --conns "$co" --streams "$st"
                )
                [[ "$body" != "-" ]] && args+=(--body "$body")
                "$script_dir/run_pair.sh" "${args[@]}"
            done
        done
    done
}

run_tier2() {
    [[ -n "$tier1_dir" ]] || fail "--tier 2 requires --tier1-dir pointing to a summarized Tier 1 result directory"
    local summary_json="$tier1_dir/summary.json"
    if [[ ! -f "$summary_json" ]]; then
        python3 "$script_dir/summarize.py" "$tier1_dir" >/dev/null
    fi
    [[ -f "$summary_json" ]] || fail "summary.json not found in $tier1_dir"

    local protos_str="${protos_csv:-h1c,h1s,h2,h3}"
    IFS=',' read -r -a protos <<<"$protos_str"
    local rep_scenarios=(
        "get1k         GET  /bench/1k   1024    -                            200 1024"
        "get64k        GET  /bench/64k  65536   -                            200 65536"
        "post_echo_64k POST /bench/echo 65536   $payload_dir/request_64k.bin 200 65536"
        "get1m         GET  /bench/1m   1048576 -                            200 1048576"
    )
    local pcts=(30 50 70 85)

    local p scen name method path sz body est ebytes pct
    for p in "${protos[@]}"; do
        for scen in "${rep_scenarios[@]}"; do
            read -r name method path sz body est ebytes <<<"$scen"
            local r_common
            r_common="$(python3 - "$summary_json" "$p" "$name" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
p, s = sys.argv[2], sys.argv[3]
for row in data.get("tier1", []):
    if row["proto"] == p and row["scenario"] == s:
        l = row.get("lite_rps_median") or 0
        o = row.get("openresty_rps_median") or 0
        rc = min(l, o)
        print(int(rc))
        sys.exit(0)
print(0)
PY
)"
            if (( r_common <= 0 )); then
                warn "skipping Tier 2 $p/$name: no valid Tier 1 R_common in $summary_json"
                continue
            fi
            read -r tool th co st <<<"$(resolve_load_params "$p" "$sz")"
            for pct in "${pcts[@]}"; do
                local target_rps=$(( r_common * pct / 100 ))
                (( target_rps < 10 )) && target_rps=10
                local tag="${name}_p${pct}"
                local case_dir="$run_root/tier2/${p}/${tag}"
                local pair_idx
                for pair_idx in $(seq 1 "$pairs"); do
                    local ord
                    ord="$(pair_order "$pair_idx")"
                    echo ">>> [Tier 2] proto=$p scenario=$tag offered_rps=$target_rps (${pct}% of $r_common) pair=$pair_idx/$pairs"
                    local args=(
                        --out-dir "$case_dir" --pair-id "$pair_idx" --order "$ord"
                        --tier 2 --proto "$p" --scenario "$tag"
                        --method "$method" --path "$path"
                        --expect-status "$est" --expect-bytes "$ebytes"
                        --tool "$tool" --threads "$th" --conns "$co" --streams "$st"
                        --rps "$target_rps"
                    )
                    [[ "$body" != "-" ]] && args+=(--body "$body")
                    "$script_dir/run_pair.sh" "${args[@]}"
                done
            done
        done
    done
}

run_tier3() {
    local protos_str="${protos_csv:-h1s,h2,h3}"
    IFS=',' read -r -a protos <<<"$protos_str"
    local p pair_idx proto_idx=0
    local base_tls_port="$SUT_TLS_PORT"
    for p in "${protos[@]}"; do
        local case_dir="$run_root/tier3/${p}/handshake_1k"
        local n_req=1000
        [[ "$p" == "h3" ]] && n_req=400
        for pair_idx in $(seq 1 "$pairs"); do
            local ord
            ord="$(pair_order "$pair_idx")"
            # Rotate TLS port per pair on TCP handshakes so consecutive 1000-conn bursts
            # stay below narrow ephemeral port ranges (e.g. 4096 ports) while keeping
            # both proxies in each AB/BA pair on the exact same port.
            local pair_tls_port="$base_tls_port"
            if [[ "$p" != "h3" ]]; then
                pair_tls_port=$(( base_tls_port + proto_idx * 20 + (pair_idx - 1) * 2 ))
            fi
            echo ">>> [Tier 3] proto=$p full-handshake n=$n_req c=$n_req port=$pair_tls_port pair=$pair_idx/$pairs order=$ord"
            SUT_TLS_PORT="$pair_tls_port" "$script_dir/run_pair.sh" \
                --out-dir "$case_dir" --pair-id "$pair_idx" --order "$ord" \
                --tier 3 --proto "$p" --scenario "handshake_1k" \
                --method GET --path /bench/1k \
                --tool h2load --threads 4 --conns "$n_req" --streams 1 \
                --requests "$n_req" --handshake
        done
        proto_idx=$(( proto_idx + 1 ))
    done
}

run_tier4() {
    local protos_str="${protos_csv:-h1c,h2,h3}"
    IFS=',' read -r -a protos <<<"$protos_str"
    local scenarios=(
        "s1_local_json      /script/s1/42"
        "s2_canary_proxy    /script/s2"
        "s3_rule_sign_proxy /script/s3"
    )
    local p scen name path pair_idx
    for p in "${protos[@]}"; do
        read -r tool th co st <<<"$(resolve_load_params "$p" 1024)"
        for scen in "${scenarios[@]}"; do
            read -r name path <<<"$scen"
            local case_dir="$run_root/tier4/${p}/${name}"
            for pair_idx in $(seq 1 "$pairs"); do
                local ord
                ord="$(pair_order "$pair_idx")"
                echo ">>> [Tier 4] proto=$p scenario=$name pair=$pair_idx/$pairs order=$ord"
                "$script_dir/run_pair.sh" \
                    --out-dir "$case_dir" --pair-id "$pair_idx" --order "$ord" \
                    --tier 4 --proto "$p" --scenario "$name" \
                    --method GET --path "$path" \
                    --header "X-Trace-Id: bench-trace-001" \
                    --header "X-Canary: 1" \
                    --header "User-Agent: fiber-bench/1.0" \
                    --tool "$tool" --threads "$th" --conns "$co" --streams "$st" \
                    --lite-conf "$script_dir/configs/lite_nginx_script.conf" \
                    --or-conf "$script_dir/configs/openresty_lua.conf"
            done
        done
    done
}

run_tier5() {
    IFS=',' read -r -a ablations <<<"$ablations_csv"
    local ab pair_idx
    for ab in "${ablations[@]}"; do
        case "$ab" in
            A1)
                if [[ ! -x "$OPENRESTY_BSSL_BIN" ]]; then
                    warn "skipping A1: $OPENRESTY_BSSL_BIN not built (run build_openresty.sh --mode boringssl)"
                    continue
                fi
                for p in h2 h3; do
                    for spec in "get64k GET /bench/64k 65536 -" "get1m GET /bench/1m 1048576 -"; do
                        read -r name method path sz body <<<"$spec"
                        read -r tool th co st <<<"$(resolve_load_params "$p" "$sz")"
                        local case_dir="$run_root/tier5/A1_boringssl/${p}/${name}"
                        for pair_idx in $(seq 1 "$pairs"); do
                            echo ">>> [Tier 5 A1 BoringSSL] proto=$p scenario=$name pair=$pair_idx/$pairs"
                            "$script_dir/run_pair.sh" \
                                --out-dir "$case_dir" --pair-id "$pair_idx" --order "$(pair_order "$pair_idx")" \
                                --tier 5 --proto "$p" --scenario "A1_${name}" \
                                --method "$method" --path "$path" \
                                --tool "$tool" --threads "$th" --conns "$co" --streams "$st" \
                                --or-bin "$OPENRESTY_BSSL_BIN"
                        done
                    done
                done
                ;;
            A2)
                for p in h1c h2 h3; do
                    read -r tool th co st <<<"$(resolve_load_params "$p" 1048576)"
                    local case_dir="$run_root/tier5/A2_reqbuf_on/${p}/post_echo_1m"
                    for pair_idx in $(seq 1 "$pairs"); do
                        echo ">>> [Tier 5 A2 reqbuf=on] proto=$p post_echo_1m pair=$pair_idx/$pairs"
                        "$script_dir/run_pair.sh" \
                            --out-dir "$case_dir" --pair-id "$pair_idx" --order "$(pair_order "$pair_idx")" \
                            --tier 5 --proto "$p" --scenario "A2_post_echo_1m" \
                            --method POST --path /bench/echo --body "$payload_dir/request_1m.bin" \
                            --tool "$tool" --threads "$th" --conns "$co" --streams "$st" \
                            --or-conf "$script_dir/configs/openresty_reqbuf.conf"
                    done
                done
                ;;
            A3)
                local lite_nogso="${LITE_NOGSO_BIN:-$PROJECT_ROOT/build-bench-openresty-nogso/apps/lite_nginx}"
                [[ -x "$lite_nogso" ]] || {
                    warn "skipping A3: $lite_nogso not found (build with -DFIBER_ENABLE_UDP_GSO=OFF)"
                    continue
                }
                for spec in "get1k GET /bench/1k 1024 -" "get64k GET /bench/64k 65536 -"; do
                    read -r name method path sz body <<<"$spec"
                    read -r tool th co st <<<"$(resolve_load_params h3 "$sz")"
                    local case_dir="$run_root/tier5/A3_gso_off/h3/${name}"
                    for pair_idx in $(seq 1 "$pairs"); do
                        echo ">>> [Tier 5 A3 GSO=off] h3 $name pair=$pair_idx/$pairs"
                        "$script_dir/run_pair.sh" \
                            --out-dir "$case_dir" --pair-id "$pair_idx" --order "$(pair_order "$pair_idx")" \
                            --tier 5 --proto h3 --scenario "A3_${name}" \
                            --method "$method" --path "$path" \
                            --tool "$tool" --threads "$th" --conns "$co" --streams "$st" \
                            --lite-bin "$lite_nogso" --quic-gso off --h3-no-gso
                    done
                done
                ;;
            A6)
                for p in h1c h2; do
                    read -r tool th co st <<<"$(resolve_load_params "$p" 1024)"
                    local case_dir="$run_root/tier5/A6_steal_off/${p}/get1k"
                    for pair_idx in $(seq 1 "$pairs"); do
                        echo ">>> [Tier 5 A6 steal=off] $p get1k pair=$pair_idx/$pairs"
                        "$script_dir/run_pair.sh" \
                            --out-dir "$case_dir" --pair-id "$pair_idx" --order "$(pair_order "$pair_idx")" \
                            --tier 5 --proto "$p" --scenario "A6_get1k" \
                            --method GET --path /bench/1k \
                            --tool "$tool" --threads "$th" --conns "$co" --streams "$st" \
                            --steal off
                    done
                done
                ;;
            *)
                warn "unknown ablation '$ab' (supported: A1, A2, A3, A6)"
                ;;
        esac
    done
}

case "$tier" in
    1) run_tier1 ;;
    2) run_tier2 ;;
    3) run_tier3 ;;
    4) run_tier4 ;;
    5) run_tier5 ;;
    *) fail "unsupported --tier '$tier' (expected 1..5)" ;;
esac

echo "=== Summarizing $run_root ==="
python3 "$script_dir/summarize.py" "$run_root"
echo "Done. Report: $run_root/report.md"
