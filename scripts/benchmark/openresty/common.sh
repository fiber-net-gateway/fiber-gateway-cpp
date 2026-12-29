#!/usr/bin/env bash
# Shared helpers for the lite_nginx vs OpenResty 1.31.9.1 benchmark suite.
set -euo pipefail

BENCH_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$BENCH_SCRIPT_DIR/../../.." && pwd)"
BENCH_TEMP_DIR="$PROJECT_ROOT/temp"
BENCH_RUNTIME_DIR="${BENCH_RUNTIME_DIR:-$BENCH_TEMP_DIR/openresty-benchmark-runtime}"
BENCH_TOOLS_DIR="${BENCH_TOOLS_DIR:-$BENCH_TEMP_DIR/openresty-benchmark-tools}"
BENCH_RESULTS_ROOT="${BENCH_RESULTS_ROOT:-$BENCH_TEMP_DIR/openresty-benchmark-results}"

LITE_BIN="${LITE_BIN:-$PROJECT_ROOT/build-bench-openresty/apps/lite_nginx}"
OPENRESTY_BIN="${OPENRESTY_BIN:-$BENCH_TEMP_DIR/openresty-1.31.9.1-openssl/nginx/sbin/nginx}"
OPENRESTY_BSSL_BIN="${OPENRESTY_BSSL_BIN:-$BENCH_TEMP_DIR/openresty-1.31.9.1-boringssl/nginx/sbin/nginx}"
BACKEND_BIN="${BACKEND_BIN:-$PROJECT_ROOT/build-bench-openresty/example/http_benchmark_backend}"
H3_CLIENT_BIN="${H3_CLIENT_BIN:-$PROJECT_ROOT/build-bench-openresty/example/http3_benchmark_client}"
H2LOAD_BIN="${H2LOAD_BIN:-$BENCH_TOOLS_DIR/bin/h2load}"
WRK_BIN="${WRK_BIN:-$BENCH_TOOLS_DIR/bin/wrk}"

# Detect WSL2 networkingMode=mirrored where 127.0.0.1 is hijacked onto the
# Hyper-V virtual NIC loopback0 (MTU 1500, ~560 MiB/s cap). In that mode,
# 127.0.0.2 still picks src=127.0.0.1 so return packets still hit loopback0;
# only a local non-127 IPv4 whose forward+return route is `local <ip> dev lo ... src <ip>`
# stays purely on Linux kernel loopback (MTU 65536).
detect_default_bench_host() {
    if command -v ip >/dev/null 2>&1; then
        local route_127
        route_127="$(ip route get 127.0.0.1 ipproto tcp 2>/dev/null || true)"
        if grep -q 'dev loopback0' <<<"$route_127"; then
            local cand
            # Prefer private host-only bridge IPs (e.g. docker0 172.17.0.1) over LAN IPs.
            for cand in $(ip -4 -o addr show scope global 2>/dev/null | awk '{sub(/\/.*/, "", $4); print $2, $4}' | awk '
                $1 ~ /^(docker|br-)/ { print "0", $2; next }
                { print "1", $2 }
            ' | sort | awk '{print $2}'); do
                local r
                r="$(ip route get "$cand" ipproto tcp 2>/dev/null || true)"
                if grep -q "local ${cand} dev lo" <<<"$r" && grep -q "src ${cand}" <<<"$r"; then
                    echo "$cand"
                    return 0
                fi
            done
        fi
    fi
    echo "127.0.0.1"
}

DEFAULT_BENCH_HOST="$(detect_default_bench_host)"
export SUT_HOST="${SUT_HOST:-$DEFAULT_BENCH_HOST}"
export SUT_HTTP_PORT="${SUT_HTTP_PORT:-18080}"
export SUT_TLS_PORT="${SUT_TLS_PORT:-18443}"
export BACKEND_HOST="${BACKEND_HOST:-$DEFAULT_BENCH_HOST}"
export BACKEND_PORT="${BACKEND_PORT:-19001}"

SUT_CPUS="${SUT_CPUS:-0,2,4,6}"
SUT_CPU_QUOTA="${SUT_CPU_QUOTA:-400%}"
LOADGEN_CPUS="${LOADGEN_CPUS:-8,10,12,14}"
BACKEND_CPUS="${BACKEND_CPUS:-16,18}"
WORKERS="${WORKERS:-4}"
DURATION="${DURATION:-20s}"
WARMUP="${WARMUP:-5s}"
COOLDOWN_SEC="${COOLDOWN_SEC:-3}"
USE_SYSTEMD_RUN="${USE_SYSTEMD_RUN:-auto}"

CERT_PATH="${CERT_PATH:-$PROJECT_ROOT/build/http3-demo/cert.pem}"
KEY_PATH="${KEY_PATH:-$PROJECT_ROOT/build/http3-demo/key.pem}"

fail() {
    echo "error: $*" >&2
    exit 1
}

warn() {
    echo "warn: $*" >&2
}

can_use_systemd_user() {
    if [[ "$USE_SYSTEMD_RUN" == "off" ]]; then
        return 1
    fi
    command -v systemd-run >/dev/null 2>&1 || return 1
    command -v systemctl >/dev/null 2>&1 || return 1
    systemctl --user show-environment >/dev/null 2>&1 || return 1
    return 0
}

wait_ports_bindable() {
    local host="$1"
    shift
    local ports=("$@")
    local attempt
    for attempt in $(seq 1 40); do
        if python3 - "$host" "${ports[@]}" <<'PY'
import socket, sys
host = sys.argv[1]
for p in sys.argv[2:]:
    port = int(p)
    for typ in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        s = socket.socket(socket.AF_INET, typ)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
        except OSError:
            sys.exit(1)
        finally:
            s.close()
PY
        then
            return 0
        fi
        sleep 0.25
    done
    return 1
}

wait_tcp_ready() {
    local host="$1"
    local port="$2"
    local attempt
    for attempt in $(seq 1 60); do
        if python3 - "$host" "$port" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(0.2)
try:
    s.connect((sys.argv[1], int(sys.argv[2])))
    sys.exit(0)
except OSError:
    sys.exit(1)
finally:
    s.close()
PY
        then
            return 0
        fi
        sleep 0.1
    done
    return 1
}

render_lite_config() {
    local template="$1"
    local output="$2"
    local workers="${3:-$WORKERS}"
    local steal="${4:-auto}"
    mkdir -p "$(dirname "$output")"
    # Resolve relative certificate and script_file paths to absolute paths so the
    # rendered config can live inside BENCH_RUNTIME_DIR.
    local template_dir
    template_dir="$(cd "$(dirname "$template")" && pwd)"
    python3 - "$template" "$template_dir" "$output" "$workers" "$steal" \
        "$SUT_HOST" "$SUT_HTTP_PORT" "$SUT_TLS_PORT" "$BACKEND_HOST" "$BACKEND_PORT" <<'PY'
import os, re, sys

tpl, tpl_dir, out, workers, steal, sut_host, http_port, tls_port, be_host, be_port = sys.argv[1:]
with open(tpl, "r", encoding="utf-8") as f:
    text = f.read()

text = re.sub(r"worker_processes\s+\d+;", f"worker_processes {workers};", text)
text = re.sub(r"steal\s+\w+;", f"steal {steal};", text)
text = re.sub(r"listen\s+[^;\s]+:18080;", f"listen {sut_host}:{http_port};", text)
text = re.sub(r"listen\s+[^;\s]+:18443\s+ssl\s+http3;", f"listen {sut_host}:{tls_port} ssl http3;", text)
text = re.sub(r"server\s+127\.0\.0\.1:19001;", f"server {be_host}:{be_port};", text)

def ensure_server_name(match):
    names = match.group(1).split()
    if sut_host not in names:
        names.append(sut_host)
    return "server_name " + " ".join(names) + ";"

text = re.sub(r"server_name\s+([^;]+);", ensure_server_name, text)

def abs_directive(match):
    key, rel = match.group(1), match.group(2)
    if os.path.isabs(rel):
        return match.group(0)
    resolved = os.path.normpath(os.path.join(tpl_dir, rel))
    return f"{key} {resolved};"

text = re.sub(r"\b(certificate|certificate_key|script_file)\s+([^;\s]+);", abs_directive, text)
with open(out, "w", encoding="utf-8") as f:
    f.write(text)
PY
}

render_openresty_config() {
    local template="$1"
    local output="$2"
    local workers="${3:-$WORKERS}"
    local quic_gso="${4:-on}"
    mkdir -p "$(dirname "$output")"
    local template_dir
    template_dir="$(cd "$(dirname "$template")" && pwd)"
    python3 - "$template" "$template_dir" "$output" "$workers" "$quic_gso" \
        "$SUT_HOST" "$SUT_HTTP_PORT" "$SUT_TLS_PORT" "$BACKEND_HOST" "$BACKEND_PORT" <<'PY'
import os, re, sys

tpl, tpl_dir, out, workers, gso, sut_host, http_port, tls_port, be_host, be_port = sys.argv[1:]
with open(tpl, "r", encoding="utf-8") as f:
    text = f.read()

text = re.sub(r"worker_processes\s+\d+;", f"worker_processes {workers};", text)
text = re.sub(r"quic_gso\s+\w+;", f"quic_gso {gso};", text)
text = re.sub(r"listen\s+[^;\s]+:18080;", f"listen {sut_host}:{http_port};", text)
text = re.sub(r"listen\s+[^;\s]+:18443\s+ssl;", f"listen {sut_host}:{tls_port} ssl;", text)
text = re.sub(r"listen\s+[^;\s]+:18443\s+quic\s+reuseport;", f"listen {sut_host}:{tls_port} quic reuseport;", text)
text = re.sub(r"server\s+127\.0\.0\.1:19001;", f"server {be_host}:{be_port};", text)

def ensure_server_name(match):
    names = match.group(1).split()
    if sut_host not in names:
        names.append(sut_host)
    return "server_name " + " ".join(names) + ";"

text = re.sub(r"server_name\s+([^;]+);", ensure_server_name, text)

def abs_ssl(match):
    key, rel = match.group(1), match.group(2)
    if os.path.isabs(rel):
        return match.group(0)
    resolved = os.path.normpath(os.path.join(tpl_dir, rel))
    return f"{key} {resolved};"

text = re.sub(r"\b(ssl_certificate|ssl_certificate_key)\s+([^;\s]+);", abs_ssl, text)

with open(out, "w", encoding="utf-8") as f:
    f.write(text)
PY
}

snapshot_snmp() {
    local out="$1"
    if [[ -r /proc/net/snmp ]]; then
        cp /proc/net/snmp "$out"
    fi
}

snapshot_netdev() {
    local out="$1"
    if [[ -r /proc/net/dev ]]; then
        cp /proc/net/dev "$out"
    fi
}

snapshot_sut_proc() {
    local proxy="$1"
    local main_pid="$2"
    local out="$3"
    python3 - "$proxy" "$main_pid" "$out" <<'PY'
import glob, json, os, sys

proxy, main_pid_str, out = sys.argv[1], sys.argv[2], sys.argv[3]
main_pid = int(main_pid_str)

def parse_stat(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = f.read()
    except OSError:
        return None
    rp = raw.rfind(")")
    if rp < 0:
        return None
    pid = int(raw[:raw.find("(")].strip())
    fields = raw[rp + 2:].split()
    # fields[0] is state (index 3 in 1-based /proc/pid/stat)
    # minflt=10 (idx 7), majflt=12 (idx 9), utime=14 (idx 11), stime=15 (idx 12), rss=24 (idx 21)
    return {
        "id": pid,
        "minflt": int(fields[7]),
        "majflt": int(fields[9]),
        "utime": int(fields[11]),
        "stime": int(fields[12]),
        "rss_pages": int(fields[21]),
    }

workers = []
all_units = []
if proxy == "lite":
    for st in sorted(glob.glob(f"/proc/{main_pid}/task/*/stat")):
        rec = parse_stat(st)
        if rec is None:
            continue
        all_units.append(rec)
        if rec["id"] != main_pid:
            workers.append(rec)
else:
    # OpenResty master + child worker processes
    master_rec = parse_stat(f"/proc/{main_pid}/stat")
    if master_rec is not None:
        all_units.append(master_rec)
    for st in sorted(glob.glob("/proc/[0-9]*/stat")):
        try:
            with open(st, "r", encoding="utf-8") as f:
                raw = f.read()
            rp = raw.rfind(")")
            if rp < 0:
                continue
            fields = raw[rp + 2:].split()
            ppid = int(fields[1])
            if ppid == main_pid:
                rec = parse_stat(st)
                if rec is not None:
                    workers.append(rec)
                    all_units.append(rec)
        except OSError:
            continue

rss_kb = 0
for rec in (all_units if proxy != "lite" else [all_units[0]] if all_units else []):
    rss_kb += rec["rss_pages"] * (os.sysconf("SC_PAGE_SIZE") // 1024)

# Proportional Set Size summed over the distinct processes of the service
# (one for lite_nginx, master + workers for OpenResty). Unlike the RSS sum it
# does not double-count pages shared between processes, so it is the fair
# memory fallback on hosts without a delegated memory cgroup.
def read_pss_kb(pid):
    try:
        with open(f"/proc/{pid}/smaps_rollup", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("Pss:"):
                    return int(line.split()[1])
    except (OSError, ValueError):
        return None
    return None

process_ids = [main_pid] if proxy == "lite" else [rec["id"] for rec in all_units]
pss_kb = 0
for pid in process_ids:
    value = read_pss_kb(pid)
    if value is None:
        pss_kb = None
        break
    pss_kb += value

payload = {
    "proxy": proxy,
    "main_pid": main_pid,
    "clk_tck": os.sysconf("SC_CLK_TCK"),
    "rss_kb": rss_kb,
    "pss_kb": pss_kb,
    "workers": workers,
    "all_units": all_units,
}
with open(out, "w", encoding="utf-8") as f:
    json.dump(payload, f, indent=2)
PY
}

snapshot_cgroup() {
    local unit="$1"
    local out_prefix="$2"
    local cgroup
    cgroup="$(systemctl --user show "$unit" --property=ControlGroup --value 2>/dev/null || true)"
    if [[ -z "$cgroup" ]]; then
        return 0
    fi
    local cgroup_path="/sys/fs/cgroup$cgroup"
    local metric
    for metric in cpu.stat memory.current memory.peak memory.events pids.current; do
        if [[ -r "$cgroup_path/$metric" ]]; then
            cp "$cgroup_path/$metric" "${out_prefix}.${metric}"
        fi
    done
}

find_backend_pid() {
    local pid=""
    pid="$(pgrep -n -f "http_benchmark_backend.*${BACKEND_PORT}" 2>/dev/null || pgrep -n -x "http_benchmark_backend" 2>/dev/null || true)"
    echo "$pid"
}

snapshot_backend_proc() {
    local out="$1"
    local bpid
    bpid="$(find_backend_pid)"
    if [[ -z "$bpid" ]]; then
        echo '{"found": false}' >"$out"
        return 0
    fi
    snapshot_sut_proc "lite" "$bpid" "$out"
}

capture_environment_snapshot() {
    local env_dir="$1"
    mkdir -p "$env_dir"
    uname -a >"$env_dir/uname.txt"
    lscpu >"$env_dir/lscpu.txt" 2>&1 || true
    free -h >"$env_dir/memory.txt" 2>&1 || true
    ulimit -a >"$env_dir/ulimit.txt" 2>&1 || true
    {
        sysctl net.core.rmem_max net.core.wmem_max net.core.somaxconn \
               net.ipv4.ip_local_port_range net.ipv4.tcp_max_syn_backlog 2>/dev/null || true
    } >"$env_dir/sysctl.txt"
    {
        echo "git_head=$(git -C "$PROJECT_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
        echo "git_branch=$(git -C "$PROJECT_ROOT" rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)"
        echo "git_dirty=$(git -C "$PROJECT_ROOT" status --porcelain 2>/dev/null | wc -l)"
        echo "timestamp_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "sut_host=$SUT_HOST"
        echo "backend_host=$BACKEND_HOST"
        echo "sut_cpus=$SUT_CPUS"
        echo "sut_cpu_quota=$SUT_CPU_QUOTA"
        echo "loadgen_cpus=$LOADGEN_CPUS"
        echo "backend_cpus=$BACKEND_CPUS"
        echo "workers=$WORKERS"
        echo "duration=$DURATION"
        echo "warmup=$WARMUP"
    } >"$env_dir/run_env.txt"
    if command -v ip >/dev/null 2>&1; then
        {
            echo "# ip route get 127.0.0.1 ipproto tcp"
            ip route get 127.0.0.1 ipproto tcp 2>&1 || true
            echo "# ip route get $SUT_HOST ipproto tcp"
            ip route get "$SUT_HOST" ipproto tcp 2>&1 || true
            echo "# ip route get $SUT_HOST ipproto udp"
            ip route get "$SUT_HOST" ipproto udp 2>&1 || true
            echo "# ip route get $BACKEND_HOST ipproto tcp"
            ip route get "$BACKEND_HOST" ipproto tcp 2>&1 || true
        } >"$env_dir/routing.txt"
    fi
    {
        for bin in "$LITE_BIN" "$OPENRESTY_BIN" "$OPENRESTY_BSSL_BIN" "$BACKEND_BIN" "$H2LOAD_BIN" "$H3_CLIENT_BIN"; do
            if [[ -x "$bin" ]]; then
                sha256sum "$(readlink -f "$bin")"
            fi
        done
    } >"$env_dir/binaries.sha256"
    if [[ -x "$OPENRESTY_BIN" ]]; then
        "$OPENRESTY_BIN" -V >"$env_dir/openresty-V.txt" 2>&1 || true
    fi
    if [[ -f "$PROJECT_ROOT/build-bench-openresty/CMakeCache.txt" ]]; then
        grep -E '^(CMAKE_BUILD_TYPE|CMAKE_C_COMPILER|CMAKE_CXX_COMPILER|FIBER_ENABLE_LTO|FIBER_USE_JEMALLOC|FIBER_USE_LIBCXX|FIBER_ENABLE_UDP_GSO|FIBER_DEPS_DIR):' \
            "$PROJECT_ROOT/build-bench-openresty/CMakeCache.txt" >"$env_dir/lite_cmake_flags.txt" || true
    fi
}
