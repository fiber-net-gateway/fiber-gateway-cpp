#!/usr/bin/env bash
# Drives the official quic-interop-runner (temp/quic-interop-runner) against the in-tree
# QUIC/H3 stack, and archives the evidence.
#
# Usage:
#   scripts/run_quic_interop.sh [--smoke] [--role server|client|both] [--peers IMPL,IMPL,...]
#                               [--tests TEST,TEST,...] [--build] [--image IMAGE]
#                               [--out-dir DIR] [--save-files] [--debug]
#
# Options:
#   --smoke        regression baseline: fiber as server vs ngtcp2,picoquic plus fiber as
#                  client vs ngtcp2,nginx over the 10 core scenarios (~3-5 min)
#   --role         which direction(s) fiber plays (default: both)
#   --peers        comma-separated peer implementations (default: ngtcp2,picoquic,quiche,
#                  quic-go when fiber is the server; ngtcp2,picoquic,quiche,quic-go,nginx
#                  when fiber is the client)
#   --tests        comma-separated runner test names (default: full verified matrix per
#                  direction — 21 server scenarios incl. rebind-port/rebind-addr; 20 client
#                  scenarios incl. connectionmigration)
#   --build        rebuild the interop image first; on failure retries once, falling back
#                  to the in-tree BoringSSL seed under temp/_deps/ (offline mode)
#   --image        image tag to build, register and run (default: fiber-quic-interop:latest)
#   --out-dir      results directory (default: temp/interop-results/<timestamp>)
#   --save-files   pass -f to the runner: keep downloaded files of failed tests
#   --debug        pass -d to the runner
#
# Environment auto-detected up front: docker + docker compose v2, tshark (expected in
# ~/.local/bin; 4.5+ recommended), the runner workspace with its .venv, and the image.
# The fiber entry in the runner implementations_quic.json is (re)registered idempotently.
#
# Artifacts per direction under --out-dir: results-<label>.json, matrix-<label>.md,
# run-<label>.log and logs-<label>/ (the full runner log tree); failed-pcap-index.txt
# lists the sim pcaps, key logs and endpoint output of every failed cell. Only one run
# at a time is supported: the endpoints bind fixed local ports.
#
# Exit status: 0 = every ran cell succeeded (unsupported cells are not failures),
#              1 = at least one cell failed, 2 = environment or usage error.

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNNER_DIR="$REPO_ROOT/temp/quic-interop-runner"

IMAGE="fiber-quic-interop:latest"
ROLE="both"
PEERS=""
TESTS=""
OUT_DIR=""
SMOKE=0
BUILD=0
SAVE_FILES=0
DEBUG=0

DEFAULT_SERVER_PEERS="ngtcp2,picoquic,quiche,quic-go"       # fiber is the server, these the clients
DEFAULT_CLIENT_PEERS="ngtcp2,picoquic,quiche,quic-go,nginx" # fiber is the client, these the servers
DEFAULT_SERVER_TESTS="handshake,transfer,longrtt,multiplexing,retry,resumption,zerortt,http3,v2,chacha20,keyupdate,ecn,amplificationlimit,handshakeloss,transferloss,handshakecorruption,transfercorruption,blackhole,ipv6,rebind-port,rebind-addr"
DEFAULT_CLIENT_TESTS="handshake,transfer,longrtt,multiplexing,retry,resumption,zerortt,http3,v2,chacha20,keyupdate,ecn,amplificationlimit,handshakeloss,transferloss,handshakecorruption,transfercorruption,blackhole,ipv6,connectionmigration"
SMOKE_TESTS="handshake,transfer,http3,retry,resumption,zerortt,v2,chacha20,keyupdate,ecn"

need_value() {
  if [[ $# -lt 2 ]]; then
    echo "error: $1 requires a value" >&2
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --smoke) SMOKE=1; shift ;;
    --build) BUILD=1; shift ;;
    --save-files) SAVE_FILES=1; shift ;;
    --debug) DEBUG=1; shift ;;
    --role) need_value "$@"; ROLE="$2"; shift 2 ;;
    --peers) need_value "$@"; PEERS="$2"; shift 2 ;;
    --tests) need_value "$@"; TESTS="$2"; shift 2 ;;
    --image) need_value "$@"; IMAGE="$2"; shift 2 ;;
    --out-dir) need_value "$@"; OUT_DIR="$2"; shift 2 ;;
    -h|--help) sed -n '2,38p' "$0"; exit 0 ;;
    *) echo "error: unknown argument: $1 (see --help)" >&2; exit 2 ;;
  esac
done

case "$ROLE" in
  server|client|both) ;;
  *) echo "error: --role must be server, client or both" >&2; exit 2 ;;
esac

if (( SMOKE )); then
  SRV_PEERS="${PEERS:-ngtcp2,picoquic}"
  CLI_PEERS="${PEERS:-ngtcp2,nginx}"
  SRV_TESTS="${TESTS:-$SMOKE_TESTS}"
  CLI_TESTS="${TESTS:-$SMOKE_TESTS}"
else
  SRV_PEERS="${PEERS:-$DEFAULT_SERVER_PEERS}"
  CLI_PEERS="${PEERS:-$DEFAULT_CLIENT_PEERS}"
  SRV_TESTS="${TESTS:-$DEFAULT_SERVER_TESTS}"
  CLI_TESTS="${TESTS:-$DEFAULT_CLIENT_TESTS}"
fi

if [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="$REPO_ROOT/temp/interop-results/$(date +%Y%m%d-%H%M%S)"
fi
[[ "$OUT_DIR" = /* ]] || OUT_DIR="$REPO_ROOT/$OUT_DIR"

# Temp directory for offline BoringSSL seed builds (uses BuildKit's per-Dockerfile
# .dockerignore so git-tracked .dockerignore in the repo is never modified).
SEED_BUILD_DIR=""
cleanup() {
  if [[ -n "$SEED_BUILD_DIR" && -d "$SEED_BUILD_DIR" ]]; then
    rm -rf "$SEED_BUILD_DIR"
  fi
}
trap cleanup EXIT

check_env() {
  local fail=0 v major minor

  if [[ ! -f "$RUNNER_DIR/run.py" || ! -x "$RUNNER_DIR/.venv/bin/python" ]]; then
    echo "error: quic-interop-runner workspace missing or incomplete: $RUNNER_DIR" >&2
    echo "       (expects run.py and .venv/bin/python; see feature/quic_interop_runner_plan.md)" >&2
    fail=1
  fi
  if ! command -v python3 >/dev/null 2>&1; then
    echo "error: python3 not found (used for registration and result analysis)" >&2
    fail=1
  fi
  if ! command -v tshark >/dev/null 2>&1; then
    echo "error: tshark not found on PATH (Wireshark lives in ~/.local/bin on this host)" >&2
    fail=1
  else
    v="$(tshark --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
    major="${v%%.*}"
    minor="${v#*.}"
    minor="${minor%%.*}"
    echo "tshark:  ${v:-unknown}"
    if [[ -n "$v" && ( "$major" -lt 4 || ( "$major" -eq 4 && "$minor" -lt 5 ) ) ]]; then
      echo "warning: tshark $v is older than 4.5; QUIC dissection (v2, keyupdate) may mislead" >&2
    fi
  fi
  if ! v="$(docker version --format '{{.Server.Version}}' 2>/dev/null)"; then
    echo "error: docker daemon not reachable" >&2
    fail=1
  else
    echo "docker:  $v"
  fi
  if ! v="$(docker compose version --format '{{.Version}}' 2>/dev/null)"; then
    echo "error: docker compose v2 plugin not available" >&2
    fail=1
  else
    echo "compose: $v"
  fi
  if (( ! BUILD )) && ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    echo "error: image $IMAGE not present (pass --build to create it)" >&2
    fail=1
  fi
  (( fail )) && exit 2
  return 0
}

build_image() {
  echo "building $IMAGE ..."
  if ( cd "$REPO_ROOT" && docker build -t "$IMAGE" -f tests/interop/Dockerfile . ); then
    return 0
  fi
  echo "warning: docker build failed; retrying once" >&2
  if [[ -d "$REPO_ROOT/temp/_deps/boringssl-src" ]]; then
    echo "retry uses the in-tree BoringSSL seed (temp/_deps/boringssl-src, offline mode)"
    if seed_build; then
      return 0
    fi
  elif ( cd "$REPO_ROOT" && docker build -t "$IMAGE" -f tests/interop/Dockerfile . ); then
    return 0
  fi
  return 1
}

seed_build() {
  local seed_dir
  seed_dir="$(mktemp -d "${TMPDIR:-/tmp}/fiber-interop-seed.XXXXXX")" || return 1
  SEED_BUILD_DIR="$seed_dir"
  sed 's|^# @BORINGSSL_SEED@$|COPY temp/_deps/boringssl-src temp/_deps/boringssl-src|' \
    "$REPO_ROOT/tests/interop/Dockerfile" > "$seed_dir/Dockerfile" || return 1
  cp "$REPO_ROOT/.dockerignore" "$seed_dir/Dockerfile.dockerignore" || return 1
  if ! grep -qx '!temp/_deps/boringssl-src' "$seed_dir/Dockerfile.dockerignore"; then
    printf '%s\n' '!temp/_deps/boringssl-src' >> "$seed_dir/Dockerfile.dockerignore"
  fi
  ( cd "$REPO_ROOT" && docker build -t "$IMAGE" -f "$seed_dir/Dockerfile" . )
  local rc=$?
  rm -rf "$seed_dir"
  SEED_BUILD_DIR=""
  return "$rc"
}

register_fiber() {
  IMPL_JSON="$RUNNER_DIR/implementations_quic.json" FIBER_IMAGE="$IMAGE" \
    python3 -I -c '
import json, os, sys, tempfile
path = os.environ["IMPL_JSON"]
entry = {
    "image": os.environ["FIBER_IMAGE"],
    "url": "local: fiber-gateway-cpp (in-tree QUIC/H3)",
    "role": "both",
}
try:
    with open(path) as f:
        current = f.read()
    obj = json.loads(current)
except (OSError, ValueError) as ex:
    print("cannot read " + path + ": " + str(ex), file=sys.stderr)
    sys.exit(1)
obj["fiber"] = entry
new = json.dumps(obj, indent=2)
if new != current:
    tmp_fd, tmp_path = tempfile.mkstemp(prefix=".impl.", dir=os.path.dirname(path))
    try:
        with os.fdopen(tmp_fd, "w") as f:
            f.write(new)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    print("registered fiber entry in " + path)
else:
    print("fiber entry already registered")
' || exit 2
}

FAILED=0

run_direction() {
  local label="$1" servers="$2" clients="$3" tests="$4"
  local log_dir="$OUT_DIR/logs-$label"
  local json_path="$OUT_DIR/results-$label.json"
  local run_log="$OUT_DIR/run-$label.log"
  local rc
  if [[ -e "$log_dir" ]]; then
    echo "error: $log_dir already exists — pick a fresh --out-dir" >&2
    exit 2
  fi

  echo
  echo "=== $label: servers=$servers clients=$clients tests=$tests ==="
  local flags=(-s "$servers" -c "$clients" -t "$tests" -l "$log_dir" -j "$json_path" -m)
  if (( SAVE_FILES )); then
    flags+=(-f true)
  fi
  if (( DEBUG )); then
    flags+=(-d)
  fi
  ( cd "$RUNNER_DIR" && PATH="$HOME/.local/bin:$PATH" .venv/bin/python run.py "${flags[@]}" ) 2>&1 | tee "$run_log"
  rc=${PIPESTATUS[0]}
  if [[ ! -f "$json_path" ]]; then
    echo "error: run.py exited $rc with no results JSON for $label — unknown test name? (see $run_log)" >&2
    exit 2
  fi
  # run.py exits with the number of failed test cases, so any rc alongside a
  # results JSON is a completed run; the per-cell verdicts come from the JSON.

  grep '^|' "$run_log" > "$OUT_DIR/matrix-$label.md" || true

  # The runner JSON is a flat matrix: rows iterate clients (outer) x servers (inner),
  # so row k is clients[k / len(servers)] x servers[k % len(servers)].
  RESULTS_JSON="$json_path" LOG_DIR="$log_dir" \
  INDEX_PATH="$OUT_DIR/failed-pcap-index.txt" DIRECTION="$label" \
    python3 -I -c '
import json, os, sys
with open(os.environ["RESULTS_JSON"]) as f:
    data = json.load(f)
log_dir = os.environ["LOG_DIR"]
direction = os.environ["DIRECTION"]
servers = data["servers"]
clients = data["clients"]
succeeded = failed = unsupported = 0
failed_cells = []
for row_idx, row in enumerate(data["results"]):
    client = clients[row_idx // len(servers)]
    server = servers[row_idx % len(servers)]
    cell = server + "_" + client
    for t in row:
        r = t["result"]
        if r == "succeeded":
            succeeded += 1
        elif r == "unsupported":
            unsupported += 1
        else:
            failed += 1
            failed_cells.append((cell, t["name"]))
print("[%s] cells: %d succeeded, %d failed, %d unsupported" % (direction, succeeded, failed, unsupported))
with open(os.environ["INDEX_PATH"], "a") as idx:
    idx.write("## %s\n" % direction)
    for cell, name in failed_cells:
        print("[%s] FAILED %s / %s" % (direction, cell, name))
        idx.write("%s/%s (failed)\n" % (cell, name))
        tdir = os.path.join(log_dir, cell, name)
        if not os.path.isdir(tdir):
            idx.write("  (no log directory copied)\n")
            continue
        paths = []
        for sub in ("sim", "client", "server"):
            d = os.path.join(tdir, sub)
            if os.path.isdir(d):
                for root, dirs, files in os.walk(d):
                    dirs.sort()
                    for fn in sorted(files):
                        p = os.path.join(root, fn)
                        if os.path.isfile(p):
                            paths.append(p)
        out = os.path.join(tdir, "output.txt")
        if os.path.isfile(out):
            paths.append(out)
        for p in paths:
            idx.write("  %s (%d bytes)\n" % (p, os.path.getsize(p)))
sys.exit(1 if failed else 0)
' | tee -a "$OUT_DIR/summary.txt"
  rc=${PIPESTATUS[0]}
  if (( rc != 0 )); then
    FAILED=1
  fi
  return 0
}

# --- main ---

PATH="$HOME/.local/bin:$PATH"
check_env

if (( BUILD )); then
  build_image || { echo "error: image build failed" >&2; exit 2; }
fi

register_fiber

mkdir -p "$OUT_DIR"
: > "$OUT_DIR/summary.txt"
{
  echo "# quic-interop run $(date -Is)"
  echo "# server-tests: $SRV_TESTS"
  echo "# client-tests: $CLI_TESTS"
} > "$OUT_DIR/failed-pcap-index.txt"

DIR_LABELS=() DIR_SERVERS=() DIR_CLIENTS=() DIR_TESTS=()
case "$ROLE" in
  server|both)
    DIR_LABELS+=("fiber-server")
    DIR_SERVERS+=("fiber")
    DIR_CLIENTS+=("$SRV_PEERS")
    DIR_TESTS+=("$SRV_TESTS")
    ;;
esac
case "$ROLE" in
  client|both)
    DIR_LABELS+=("fiber-client")
    DIR_SERVERS+=("$CLI_PEERS")
    DIR_CLIENTS+=("fiber")
    DIR_TESTS+=("$CLI_TESTS")
    ;;
esac

echo "image:    $IMAGE"
echo "out-dir:  $OUT_DIR"
echo "role:     $ROLE (directions: ${DIR_LABELS[*]})"

for i in "${!DIR_LABELS[@]}"; do
  run_direction "${DIR_LABELS[i]}" "${DIR_SERVERS[i]}" "${DIR_CLIENTS[i]}" "${DIR_TESTS[i]}"
done

echo
echo "artifacts in $OUT_DIR:"
ls -1 "$OUT_DIR"
if (( FAILED )); then
  echo "RESULT: FAIL — failed-cell evidence indexed in $OUT_DIR/failed-pcap-index.txt"
  exit 1
fi
echo "RESULT: PASS"
exit 0
