#!/usr/bin/env bash
#
# Build OpenResty 1.31.9.1 with HTTP/1.1, HTTP/2, and HTTP/3 (--with-http_v3_module).
#
# Usage:
#   scripts/benchmark/openresty/build_openresty.sh [--mode openssl|boringssl]
#
# Modes:
#   openssl    (default) Primary production baseline: OpenResty 1.31.9.1 + OpenSSL 3.5.x
#              (native QUIC API + full LuaJIT/ngx_lua/lua-resty-openssl support).
#   boringssl  Crypto-parity ablation baseline: OpenResty 1.31.9.1 linked against the
#              exact same BoringSSL build used by fiber_lib/lite_nginx.
#
# Optional environment overrides:
#   OPENRESTY_VERSION  (default: 1.31.9.1)
#   OPENSSL_VERSION    (default: 3.5.10)
#   PCRE2_VERSION      (default: 10.44)
#   OPENRESTY_URL / OPENSSL_URL / PCRE2_URL
#   BORINGSSL_SRC      (default: temp/bench-openresty-deps/boringssl-src)
#   BORINGSSL_BUILD    (default: temp/bench-openresty-deps/boringssl-build)
#   CC                 C compiler (default: clang / gcc auto-detect)
#   JOBS               Parallel make jobs (default: nproc)
#
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
project_root="$(cd "$script_dir/../../.." && pwd)"
temp_dir="$project_root/temp"
src_cache="$temp_dir/openresty-benchmark-src"

mode="openssl"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode)
            [[ $# -ge 2 ]] || { echo "error: --mode requires an argument" >&2; exit 2; }
            mode="$2"
            shift 2
            ;;
        -h|--help)
            sed -n '2,25p' "$0"
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

case "$mode" in
    openssl|boringssl) ;;
    *) echo "error: unsupported --mode '$mode' (expected openssl or boringssl)" >&2; exit 2 ;;
esac

openresty_version="${OPENRESTY_VERSION:-1.31.9.1}"
openssl_version="${OPENSSL_VERSION:-3.5.10}"
pcre2_version="${PCRE2_VERSION:-10.44}"

openresty_url="${OPENRESTY_URL:-https://openresty.org/download/openresty-${openresty_version}.tar.gz}"
openssl_url="${OPENSSL_URL:-https://github.com/openssl/openssl/releases/download/openssl-${openssl_version}/openssl-${openssl_version}.tar.gz}"
pcre2_url="${PCRE2_URL:-https://github.com/PCRE2Project/pcre2/releases/download/pcre2-${pcre2_version}/pcre2-${pcre2_version}.tar.gz}"

install_dir="$temp_dir/openresty-${openresty_version}-${mode}"
build_work="$src_cache/work-${openresty_version}-${mode}"
zlib_source_dir="$temp_dir/zlib-reference/1.3.2"

fail() {
    echo "error: $*" >&2
    exit 1
}

find_c_compiler() {
    if [[ -n "${CC:-}" ]]; then
        command -v "$CC" >/dev/null 2>&1 || fail "CC is not executable: $CC"
        command -v "$CC"
        return
    fi
    local candidate
    for candidate in clang clang-22 clang-21 clang-20 clang-19 gcc cc; do
        if command -v "$candidate" >/dev/null 2>&1; then
            command -v "$candidate"
            return
        fi
    done
    fail "no C compiler found; install clang/gcc or set CC"
}

download_tarball() {
    local url="$1"
    local dest="$2"
    if [[ -f "$dest" ]] && tar -tzf "$dest" >/dev/null 2>&1; then
        echo "Using cached archive: $dest"
        return 0
    fi
    mkdir -p "$(dirname "$dest")"
    local partial="${dest}.part"
    echo "Downloading $url -> $dest"
    if command -v curl >/dev/null 2>&1; then
        # Stream to stdout so the shell owns the target file: snap-confined curl
        # cannot create files outside $HOME.
        curl --fail --location --retry 3 --output - "$url" >"$partial"
    elif command -v wget >/dev/null 2>&1; then
        wget --output-document="$partial" "$url"
    else
        fail "curl or wget is required"
    fi
    tar -tzf "$partial" >/dev/null || fail "downloaded archive is invalid: $url"
    mv "$partial" "$dest"
}

extract_once() {
    local archive="$1"
    local target_dir="$2"
    local marker="$3"
    if [[ -e "$target_dir/$marker" ]]; then
        echo "Using extracted source: $target_dir"
        return 0
    fi
    rm -rf "$target_dir"
    mkdir -p "$(dirname "$target_dir")"
    tar -xzf "$archive" -C "$(dirname "$target_dir")"
    [[ -e "$target_dir/$marker" ]] || fail "expected $target_dir/$marker after extracting $archive"
}

command -v make >/dev/null 2>&1 || fail "make is required"
command -v tar >/dev/null 2>&1 || fail "tar is required"
command -v perl >/dev/null 2>&1 || fail "perl is required by OpenResty/OpenSSL configure"

c_compiler="$(find_c_compiler)"
if [[ -n "${JOBS:-}" ]]; then
    [[ "$JOBS" =~ ^[1-9][0-9]*$ ]] || fail "JOBS must be a positive integer"
    make_jobs="$JOBS"
else
    make_jobs="$(nproc 2>/dev/null || echo 4)"
fi

mkdir -p "$src_cache"

# Prepare zlib sources: prefer pinned reference, fall back to GitHub zlib release.
if [[ ! -f "$zlib_source_dir/configure" ]]; then
    if ! "$project_root/scripts/prepare_zlib_reference.sh"; then
        zlib_version="${ZLIB_VERSION:-1.3.1}"
        zlib_url="${ZLIB_URL:-https://github.com/madler/zlib/releases/download/v${zlib_version}/zlib-${zlib_version}.tar.gz}"
        zlib_archive="$src_cache/zlib-${zlib_version}.tar.gz"
        download_tarball "$zlib_url" "$zlib_archive"
        zlib_source_dir="$src_cache/zlib-${zlib_version}"
        extract_once "$zlib_archive" "$zlib_source_dir" "configure"
    fi
fi

# Download OpenResty and PCRE2 archives.
or_archive="$src_cache/openresty-${openresty_version}.tar.gz"
pcre2_archive="$src_cache/pcre2-${pcre2_version}.tar.gz"
download_tarball "$openresty_url" "$or_archive"
download_tarball "$pcre2_url" "$pcre2_archive"

pcre2_dir="$src_cache/pcre2-${pcre2_version}"
extract_once "$pcre2_archive" "$pcre2_dir" "configure"

# Prepare a fresh per-mode OpenResty source tree so openssl/boringssl builds never collide.
rm -rf "$build_work"
mkdir -p "$build_work"
tar -xzf "$or_archive" -C "$build_work"
or_src="$build_work/openresty-${openresty_version}"
[[ -x "$or_src/configure" ]] || fail "OpenResty configure script not found in $or_src"

configure_args=(
    "--prefix=$install_dir"
    "-j$make_jobs"
    "--with-cc=$c_compiler"
    --with-http_ssl_module
    --with-http_v2_module
    --with-http_v3_module
    "--with-pcre=$pcre2_dir"
    --with-pcre-jit
    "--with-zlib=$zlib_source_dir"
    --with-stream
    --with-stream_ssl_module
    --with-stream_ssl_preread_module
)

if [[ "$mode" == "openssl" ]]; then
    openssl_archive="$src_cache/openssl-${openssl_version}.tar.gz"
    download_tarball "$openssl_url" "$openssl_archive"
    openssl_dir="$src_cache/openssl-${openssl_version}"
    extract_once "$openssl_archive" "$openssl_dir" "Configure"

    configure_args+=(
        "--with-cc-opt=-O2"
        "--with-openssl=$openssl_dir"
        "--with-openssl-opt=enable-quic"
    )
else
    boringssl_src="${BORINGSSL_SRC:-$temp_dir/bench-openresty-deps/boringssl-src}"
    if [[ ! -f "$boringssl_src/include/openssl/ssl.h" && -f "$temp_dir/_deps/boringssl-src/include/openssl/ssl.h" ]]; then
        boringssl_src="$temp_dir/_deps/boringssl-src"
    fi
    boringssl_build="${BORINGSSL_BUILD:-}"
    if [[ -z "$boringssl_build" ]]; then
        for candidate in \
            "$project_root/build-bench-openresty/_deps/boringssl-build" \
            "$temp_dir/bench-openresty-deps/boringssl-build"; do
            if [[ -f "$candidate/libssl.a" && -f "$candidate/libcrypto.a" ]]; then
                boringssl_build="$candidate"
                break
            fi
        done
    fi
    if [[ -z "$boringssl_build" || ! -f "$boringssl_build/libssl.a" || ! -f "$boringssl_build/libcrypto.a" ]]; then
        # Fallback to default build or legacy _deps if dedicated bench build not yet built.
        for candidate in \
            "$project_root/build/_deps/boringssl-build" \
            "$temp_dir/_deps/boringssl-build"; do
            if [[ -f "$candidate/libssl.a" && -f "$candidate/libcrypto.a" ]]; then
                echo "WARNING: dedicated build-bench-openresty BoringSSL not found; falling back to $candidate" >&2
                boringssl_build="$candidate"
                break
            fi
        done
    fi
    if [[ -z "$boringssl_build" || ! -f "$boringssl_build/libssl.a" || ! -f "$boringssl_build/libcrypto.a" ]]; then
        fail "BoringSSL build not found. Build lite_nginx first or set BORINGSSL_SRC and BORINGSSL_BUILD."
    fi
    [[ -f "$boringssl_src/include/openssl/ssl.h" ]] || fail "BoringSSL headers missing at $boringssl_src/include"

    # C++ runtime required by BoringSSL's static archives. libstdc++ by default;
    # set BORINGSSL_CXX_RUNTIME="-lc++ -lc++abi" when the BoringSSL build is a
    # libc++ build (FIBER_USE_LIBCXX=ON), otherwise the link fails on std::__1::*
    # and __cxa_* symbols.
    boringssl_cxx_runtime="${BORINGSSL_CXX_RUNTIME:--lstdc++}"

    # Disable encrypted-session if BoringSSL API diverges; core proxy + LuaJIT remain enabled.
    configure_args+=(
        "--with-cc-opt=-O2 -I$boringssl_src/include"
        "--with-ld-opt=-L$boringssl_build -Wl,--no-as-needed $boringssl_cxx_runtime"
        --without-http_encrypted_session_module
    )
fi

echo "Configuring OpenResty ${openresty_version} (mode=${mode}, cc=${c_compiler}, jobs=${make_jobs})"
(
    export CC="$c_compiler"
    cd "$or_src"
    ./configure "${configure_args[@]}"
    make -j"$make_jobs"
    make install
)

or_bin="$install_dir/nginx/sbin/nginx"
[[ -x "$or_bin" ]] || fail "OpenResty binary not found after install: $or_bin"

echo
echo "=== Installed OpenResty binary info ==="
version_out="$("$or_bin" -V 2>&1)"
echo "$version_out"

if ! grep -q -- '--with-http_v3_module' <<<"$version_out"; then
    fail "installed OpenResty does not have --with-http_v3_module"
fi

sha256sum "$or_bin" | tee "$install_dir/binary.sha256"
echo "$version_out" >"$install_dir/nginx-V.txt"
echo
echo "OpenResty ${openresty_version} (${mode}) is ready at: $or_bin"
