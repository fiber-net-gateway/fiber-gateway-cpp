#!/usr/bin/env bash
#
# Prepare benchmark load-generation tools under temp/openresty-benchmark-tools/bin/:
#   - h2load (nghttp2 >= 1.65 with ngtcp2 + nghttp3 for H1c, H1s, H2, and H3)
#   - wrk    (optional H1c historical cross-check)
#   - curl   (recorded for Tier 0 preflight)
#
# By default this script reuses repository-cached builds under temp/http3-bench-tools/
# and temp/bench/bin/ when they pass capability checks, and prints/runs source build
# steps if missing.
#
# Usage:
#   scripts/benchmark/openresty/build_tools.sh [--force-rebuild]
#
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
project_root="$(cd "$script_dir/../../.." && pwd)"
temp_dir="$project_root/temp"
tools_dir="$temp_dir/openresty-benchmark-tools"
bin_dir="$tools_dir/bin"

force_rebuild=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --force-rebuild)
            force_rebuild=1
            shift
            ;;
        -h|--help)
            sed -n '2,18p' "$0"
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

fail() {
    echo "error: $*" >&2
    exit 1
}

check_h2load_caps() {
    local bin="$1"
    [[ -x "$bin" ]] || return 1
    local help_text
    help_text="$("$bin" --help 2>&1 || true)"
    grep -q -- '--h1' <<<"$help_text" || return 1
    grep -q -- '--h3' <<<"$help_text" || return 1
    grep -q -- '--rps=' <<<"$help_text" || return 1
    grep -q -- '--warm-up-time=' <<<"$help_text" || return 1
    grep -q -- '--log-file=' <<<"$help_text" || return 1
    grep -q -- '--header-table-size=' <<<"$help_text" || return 1
    return 0
}

mkdir -p "$bin_dir"

h2load_target="$bin_dir/h2load"
h2load_resolved=""

if [[ "$force_rebuild" -eq 0 ]]; then
    for candidate in \
        "$h2load_target" \
        "$temp_dir/http3-bench-tools/build/nghttp2-bssl/src/h2load" \
        "$temp_dir/http3-bench-tools/install/bin/h2load" \
        "$(command -v h2load 2>/dev/null || true)"; do
        if [[ -n "$candidate" ]] && check_h2load_caps "$candidate"; then
            h2load_resolved="$(readlink -f "$candidate")"
            break
        fi
    done
fi

if [[ -n "$h2load_resolved" ]]; then
    echo "Using H1/H2/H3-capable h2load: $h2load_resolved"
    if [[ "$(readlink -f "$h2load_target" 2>/dev/null || true)" != "$h2load_resolved" ]]; then
        ln -sfn "$h2load_resolved" "$h2load_target"
    fi
else
    echo "Building H3-capable h2load (ngtcp2 + nghttp3 + nghttp2) from source..."
    command -v cmake >/dev/null 2>&1 || fail "cmake is required to build h2load"
    command -v ninja >/dev/null 2>&1 || command -v make >/dev/null 2>&1 || fail "ninja or make is required"

    src_root="$tools_dir/src"
    install_root="$tools_dir/install"
    build_root="$tools_dir/build"
    mkdir -p "$src_root" "$install_root" "$build_root"

    boringssl_src="${BORINGSSL_SRC:-$temp_dir/bench-openresty-deps/boringssl-src}"
    if [[ ! -f "$boringssl_src/include/openssl/ssl.h" && -f "$temp_dir/_deps/boringssl-src/include/openssl/ssl.h" ]]; then
        boringssl_src="$temp_dir/_deps/boringssl-src"
    fi
    boringssl_build="${BORINGSSL_BUILD:-}"
    if [[ -z "$boringssl_build" ]]; then
        for candidate in \
            "$project_root/build-bench-openresty/_deps/boringssl-build" \
            "$temp_dir/bench-openresty-deps/boringssl-build" \
            "$project_root/build/_deps/boringssl-build" \
            "$temp_dir/_deps/boringssl-build"; do
            if [[ -f "$candidate/libssl.a" ]]; then
                boringssl_build="$candidate"
                break
            fi
        done
    fi
    [[ -n "$boringssl_build" && -f "$boringssl_build/libssl.a" ]] || fail "BoringSSL build required to build H3 h2load"

    # Prefer cached git trees under temp/http3-bench-tools/src if available.
    for repo in nghttp3 ngtcp2 nghttp2; do
        if [[ ! -d "$src_root/$repo" ]]; then
            if [[ -d "$temp_dir/http3-bench-tools/src/$repo" ]]; then
                ln -sfn "$temp_dir/http3-bench-tools/src/$repo" "$src_root/$repo"
            else
                case "$repo" in
                    nghttp3) git clone --depth 1 --recurse-submodules --shallow-submodules --branch v1.17.0 https://github.com/ngtcp2/nghttp3.git "$src_root/nghttp3" ;;
                    ngtcp2)  git clone --depth 1 --recurse-submodules --shallow-submodules --branch v1.24.0 https://github.com/ngtcp2/ngtcp2.git "$src_root/ngtcp2" ;;
                    nghttp2) git clone --depth 1 --recurse-submodules --shallow-submodules --branch v1.69.0 https://github.com/nghttp2/nghttp2.git "$src_root/nghttp2" ;;
                esac
            fi
        fi
    done

    jobs="$(nproc 2>/dev/null || echo 4)"

    cmake -S "$src_root/nghttp3" -B "$build_root/nghttp3" \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX="$install_root" \
        -DENABLE_LIB_ONLY=ON \
        -DENABLE_SHARED_LIB=OFF \
        -DENABLE_STATIC_LIB=ON
    cmake --build "$build_root/nghttp3" -j"$jobs"
    cmake --install "$build_root/nghttp3"

    cmake -S "$src_root/ngtcp2" -B "$build_root/ngtcp2" \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX="$install_root" \
        -DENABLE_LIB_ONLY=ON \
        -DENABLE_SHARED_LIB=OFF \
        -DENABLE_STATIC_LIB=ON \
        -DENABLE_OPENSSL=OFF \
        -DENABLE_BORINGSSL=ON \
        -DBORINGSSL_INCLUDE_DIR="$boringssl_src/include" \
        -DBORINGSSL_LIBRARIES="$boringssl_build/libssl.a;$boringssl_build/libcrypto.a"
    cmake --build "$build_root/ngtcp2" -j"$jobs"
    cmake --install "$build_root/ngtcp2"

    PKG_CONFIG_PATH="$install_root/lib/pkgconfig:$install_root/lib64/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}" \
    cmake -S "$src_root/nghttp2" -B "$build_root/nghttp2" \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX="$install_root" \
        -DENABLE_APP=ON \
        -DENABLE_HTTP3=ON \
        -DENABLE_LIB_ONLY=OFF \
        -DOPENSSL_INCLUDE_DIR="$boringssl_src/include" \
        -DOPENSSL_SSL_LIBRARY="$boringssl_build/libssl.a" \
        -DOPENSSL_CRYPTO_LIBRARY="$boringssl_build/libcrypto.a" \
        -DLIBNGHTTP3_INCLUDE_DIR="$install_root/include" \
        -DLIBNGHTTP3_LIBRARY="$install_root/lib/libnghttp3.a" \
        -DLIBNGTCP2_INCLUDE_DIR="$install_root/include" \
        -DLIBNGTCP2_LIBRARY="$install_root/lib/libngtcp2.a" \
        -DLIBNGTCP2_CRYPTO_BORINGSSL_INCLUDE_DIR="$install_root/include" \
        -DLIBNGTCP2_CRYPTO_BORINGSSL_LIBRARY="$install_root/lib/libngtcp2_crypto_boringssl.a"
    cmake --build "$build_root/nghttp2" --target h2load -j"$jobs"

    h2load_built="$build_root/nghttp2/src/h2load"
    check_h2load_caps "$h2load_built" || fail "built h2load does not expose required H1/H2/H3 flags"
    ln -sfn "$h2load_built" "$h2load_target"
fi

# Optional wrk cross-check tool.
wrk_target="$bin_dir/wrk"
for candidate in \
    "$wrk_target" \
    "$temp_dir/bench/bin/wrk" \
    "$(command -v wrk 2>/dev/null || true)"; do
    if [[ -n "$candidate" && -x "$candidate" ]]; then
        wrk_resolved="$(readlink -f "$candidate")"
        if [[ "$(readlink -f "$wrk_target" 2>/dev/null || true)" != "$wrk_resolved" ]]; then
            ln -sfn "$wrk_resolved" "$wrk_target"
        fi
        break
    fi
done

manifest="$tools_dir/tool-versions.txt"
{
    echo "timestamp=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "h2load_path=$(readlink -f "$h2load_target")"
    echo "h2load_version=$("$h2load_target" --version 2>&1 | head -n 1)"
    echo "h2load_sha256=$(sha256sum "$(readlink -f "$h2load_target")" | awk '{print $1}')"
    if [[ -x "$wrk_target" ]]; then
        echo "wrk_path=$(readlink -f "$wrk_target")"
        echo "wrk_sha256=$(sha256sum "$(readlink -f "$wrk_target")" | awk '{print $1}')"
    else
        echo "wrk_path=MISSING"
    fi
    if command -v curl >/dev/null 2>&1; then
        echo "curl_path=$(command -v curl)"
        echo "curl_version=$(curl --version | head -n 1)"
        if curl --version | grep -qi 'HTTP3'; then
            echo "curl_http3=yes"
        else
            echo "curl_http3=no"
        fi
    fi
} | tee "$manifest"
