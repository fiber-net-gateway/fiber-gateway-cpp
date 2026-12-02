#!/usr/bin/env bash
# Prepare pinned external tools and corpora for HTTP/2 bidirectional cross-validation
# under temp/http2-interop-tools/:
#   - h2spec (v2.6.0 official release)
#   - http2jp/hpack-test-case (pinned commit)
#   - h2harness (built from scripts/interop/http2_harness)
#
# Usage: scripts/interop/prepare_http2_interop_tools.sh [--force]

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TOOLS_DIR="${REPO_ROOT}/temp/http2-interop-tools"
HARNESS_SRC="${REPO_ROOT}/scripts/interop/http2_harness"

H2SPEC_VERSION="v2.6.0"
HPACK_CORPUS_REPO="https://github.com/http2jp/hpack-test-case.git"
HPACK_CORPUS_COMMIT="8a1406e7d14bfcb6c046021f13cc15cfb162726d"

FORCE=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --force) FORCE=1; shift ;;
        -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

command -v go >/dev/null || { echo "go not found on PATH" >&2; exit 2; }
command -v git >/dev/null || { echo "git not found on PATH" >&2; exit 2; }
command -v curl >/dev/null || { echo "curl not found on PATH" >&2; exit 2; }

mkdir -p "${TOOLS_DIR}"

# 1. h2spec
H2SPEC_BIN="${TOOLS_DIR}/h2spec"
if [[ ${FORCE} -eq 1 || ! -x "${H2SPEC_BIN}" ]]; then
    OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
    ARCH="$(uname -m)"
    case "${ARCH}" in
        x86_64) ARCH="amd64" ;;
        aarch64|arm64) ARCH="arm64" ;;
    esac
    TARBALL="${TOOLS_DIR}/h2spec_${OS}_${ARCH}.tar.gz"
    URL="https://github.com/summerwind/h2spec/releases/download/${H2SPEC_VERSION}/h2spec_${OS}_${ARCH}.tar.gz"
    echo "==> Downloading h2spec ${H2SPEC_VERSION} (${OS}/${ARCH})"
    curl -fsSL "${URL}" -o "${TARBALL}"
    tar -xzf "${TARBALL}" -C "${TOOLS_DIR}" h2spec
    chmod +x "${H2SPEC_BIN}"
    rm -f "${TARBALL}"
else
    echo "==> Reusing existing ${H2SPEC_BIN}"
fi

# 2. http2jp/hpack-test-case
HPACK_DIR="${TOOLS_DIR}/hpack-test-case"
if [[ ${FORCE} -eq 1 && -d "${HPACK_DIR}" ]]; then
    rm -rf "${HPACK_DIR}"
fi
if [[ ! -d "${HPACK_DIR}/.git" ]]; then
    echo "==> Cloning http2jp/hpack-test-case (${HPACK_CORPUS_COMMIT})"
    git clone --no-checkout --filter=blob:none "${HPACK_CORPUS_REPO}" "${HPACK_DIR}"
    git -C "${HPACK_DIR}" checkout "${HPACK_CORPUS_COMMIT}"
else
    echo "==> Reusing existing ${HPACK_DIR}"
fi

# 3. h2harness (always rebuild so local changes take effect)
HARNESS_BIN="${TOOLS_DIR}/h2harness"
echo "==> Building h2harness into ${HARNESS_BIN}"
(
    cd "${HARNESS_SRC}"
    go build -o "${HARNESS_BIN}" ./cmd/h2harness
)

echo "==> Ready:"
echo "  h2spec:     ${H2SPEC_BIN} ($("${H2SPEC_BIN}" --version 2>&1 | head -n 1 || true))"
echo "  hpack-data: ${HPACK_DIR}"
echo "  h2harness:  ${HARNESS_BIN}"
if [[ -x "${REPO_ROOT}/temp/nginx-install/sbin/nginx" ]]; then
    echo "  nginx:      ${REPO_ROOT}/temp/nginx-install/sbin/nginx (present)"
else
    echo "  nginx:      not built yet (run scripts/build_nginx.sh before Phase 2)"
fi
