#!/usr/bin/env bash
# HTTP/2 bidirectional cross-validation matrix and metrics runner.
#
# Usage:
#   scripts/interop/http2_matrix.sh [--probe PATH] [--hpack-probe PATH]
#                                   [--axis server|client|hpack|all]
#                                   [--peer h2spec|curl|h2load|nginx|hpack|all]
#                                   [--filter REGEX] [--json REPORT_PATH]
#                                   [--keep] [--verbose]
# Exit status: 0 = all gate metrics passed, 1 = gate failure, 2 = setup/argument error.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "${SCRIPT_DIR}/http2_matrix.py" "$@"
