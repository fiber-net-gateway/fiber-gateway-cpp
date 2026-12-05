#!/usr/bin/env bash
#
# Prepare deterministic POST request bodies, expected GET/POST SHA-256 manifests,
# wrk Lua scripts, runtime temp directories, and TLS certificates.
#
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
project_root="$(cd "$script_dir/../../.." && pwd)"
runtime_dir="${BENCH_RUNTIME_DIR:-$project_root/temp/openresty-benchmark-runtime}"
payload_dir="$runtime_dir/payloads"
cert_dir="$project_root/build/http3-demo"
cert_path="$cert_dir/cert.pem"
key_path="$cert_dir/key.pem"

mkdir -p \
    "$runtime_dir/client-body" \
    "$runtime_dir/proxy" \
    "$runtime_dir/logs" \
    "$payload_dir"

if [[ ! -s "$cert_path" || ! -s "$key_path" ]]; then
    echo "Generating TLS certificate in $cert_dir"
    "$project_root/scripts/gen_cert.sh"
fi

# Generate deterministic payloads and exact reference hashes matching example/http_benchmark_backend.cpp.
python3 - "$payload_dir" <<'PY'
import hashlib
import os
import sys

out_dir = sys.argv[1]

# Exact patterns from example/http_benchmark_backend.cpp:
# - /bench/1k  : 'a' * 1024
# - /bench/64k : 'b' * 65536
# - /bench/1m  : 'c' * 1048576
# - /bench/0, 64b, 4k, 16k, 256k, 4m : ('A' + (i % 26)) slice
pattern_az = bytes(ord('A') + (i % 26) for i in range(4 * 1024 * 1024))

get_specs = [
    ("get0", "/bench/0", 0, b""),
    ("get64b", "/bench/64b", 64, pattern_az[:64]),
    ("get1k", "/bench/1k", 1024, b"a" * 1024),
    ("get4k", "/bench/4k", 4 * 1024, pattern_az[:4 * 1024]),
    ("get16k", "/bench/16k", 16 * 1024, pattern_az[:16 * 1024]),
    ("get64k", "/bench/64k", 64 * 1024, b"b" * (64 * 1024)),
    ("get256k", "/bench/256k", 256 * 1024, pattern_az[:256 * 1024]),
    ("get1m", "/bench/1m", 1024 * 1024, b"c" * (1024 * 1024)),
    ("get4m", "/bench/4m", 4 * 1024 * 1024, pattern_az),
]

post_specs = [
    ("request_1k.bin", 1024, bytes(ord('0') + (i % 10) for i in range(1024))),
    ("request_64k.bin", 64 * 1024, bytes(ord('a') + (i % 26) for i in range(64 * 1024))),
    ("request_1m.bin", 1024 * 1024, bytes(ord('A') + (i % 26) for i in range(1024 * 1024))),
]

manifest_lines = []
for name, path, size, data in get_specs:
    assert len(data) == size
    digest = hashlib.sha256(data).hexdigest()
    manifest_lines.append(f"GET {name} {path} 200 {size} {digest}")

for fname, size, data in post_specs:
    assert len(data) == size
    fpath = os.path.join(out_dir, fname)
    with open(fpath, "wb") as f:
        f.write(data)
    digest = hashlib.sha256(data).hexdigest()
    key = fname.replace("request_", "").replace(".bin", "")
    manifest_lines.append(f"POST_ECHO post_echo_{key} /bench/echo 200 {size} {digest} {fpath}")
    if key in ("64k", "1m"):
        empty_sha = hashlib.sha256(b"").hexdigest()
        manifest_lines.append(f"POST_DISCARD post_discard_{key} /bench/discard 204 0 {empty_sha} {fpath}")

manifest_path = os.path.join(out_dir, "expected_manifest.txt")
with open(manifest_path, "w", encoding="utf-8") as f:
    f.write("\n".join(manifest_lines) + "\n")

# Generate wrk POST Lua scripts for optional H1c cross-check.
for fname, _, _ in post_specs:
    key = fname.replace("request_", "").replace(".bin", "")
    fpath = os.path.join(out_dir, fname)
    for endpoint, tag in (("/bench/echo", f"wrk_post_echo_{key}.lua"),
                          ("/bench/discard", f"wrk_post_discard_{key}.lua")):
        lua_path = os.path.join(out_dir, tag)
        with open(lua_path, "w", encoding="utf-8") as f:
            f.write(
                f'local fh = assert(io.open("{fpath}", "rb"))\n'
                f'local body = fh:read("*a")\n'
                f'fh:close()\n'
                f'wrk.method = "POST"\n'
                f'wrk.path = "{endpoint}"\n'
                f'wrk.body = body\n'
                f'wrk.headers["Content-Type"] = "application/octet-stream"\n'
            )

print(f"Prepared {len(manifest_lines)} manifest entries in {manifest_path}")
PY

echo "Runtime directory ready: $runtime_dir"
