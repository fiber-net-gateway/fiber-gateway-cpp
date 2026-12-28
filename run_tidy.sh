#!/usr/bin/env bash

set -euo pipefail

# Lint with clang-tidy using the repo .clang-tidy config. Mirrors format_code.sh
# conventions: changed-files-by-default, -a for
# everything, third-party excludes. Requires a build tree with
# compile_commands.json (every tree configured since CMAKE_EXPORT_COMPILE_COMMANDS
# has one; plain `cmake -S . -B build` provides it).
#
# Only translation units (.cpp/.cc/.cxx) are passed to clang-tidy — with -p a
# header argument cannot be resolved to a compile command. Headers are checked
# via TUs. Selecting any header checks the project TUs that transitively
# include it, computed from the build tree's dependency records (.ninja_deps
# via `ninja -t deps` for Ninja trees, or .o.d files for Makefiles trees; a
# TU's findings depend only on its own text and the headers it includes, so the
# closure is sufficient). TUs without a dependency record are kept
# conservatively; with no usable records at all, all project TUs are checked.

# CLANG_TIDY in the environment (a command or a path) skips detection.
REQUESTED_TIDY="${CLANG_TIDY:-}"
CLANG_TIDY=""
TIDY_MAJOR=""
TIDY_VERSION=""
# ExcludeHeaderFilterRegex in .clang-tidy needs LLVM 19.
TIDY_MIN_MAJOR=19
# The major the check set was baselined on; wildcard check sets change across
# majors, so others may report checks the baseline never ran.
TIDY_BASELINE_MAJOR=20
RUNNER=""
APPLY=""
CHECK_ALL=0
HEADER_SELECTED=0
FORMAT_AND_FIX=0
BUILD_DIR="build"
JOBS="$(nproc)"
if (( JOBS > 12 )); then
    JOBS=12
fi

TU_PATHS=(
    "*.cpp"
    "*.cc"
    "*.cxx"
    ":(glob,exclude)**/third_party/**"
    ":(glob,exclude)**/3rdparty/**"
    ":(glob,exclude)**/vendor/**"
    ":(glob,exclude)**/external/**"
    ":(glob,exclude)**/deps/**"
    # Generated sources carry a directory .clang-tidy with Checks: '-*', which
    # makes clang-tidy hard-error ("no checks enabled"); they are not linted.
    ":(glob,exclude)**/generated/**"
)
HDR_PATHS=(
    "*.h"
    "*.hh"
    "*.hpp"
    "*.hxx"
    ":(glob,exclude)**/third_party/**"
    ":(glob,exclude)**/3rdparty/**"
    ":(glob,exclude)**/vendor/**"
    ":(glob,exclude)**/external/**"
    ":(glob,exclude)**/deps/**"
    ":(glob,exclude)**/generated/**"
)

usage() {
    cat <<'EOF'
Usage: ./run_tidy.sh [-a] [-f] [-p build-dir] [-j jobs] [file or dir ...]

Checks changed project translation units with clang-tidy (mirrors format_code.sh).
Positional files/dirs replace the changed-file selection. Selecting any header
(changed, untracked, deleted, or explicit, including within a directory) checks
the project translation units that transitively include it, from the build
tree's dependency records (.ninja_deps or .o.d; all project TUs when no records
are usable). Build the tree so the records cover its TUs.

Options:
  -a         Check all tracked project translation units (src, apps, tests,
             example, fuzz).
  -f         Apply fixes, run ./format_code.sh over the result, then re-check;
             exits 1 if unfixable findings remain.
  -p DIR     Build directory containing compile_commands.json (default: build).
  -j N       Parallel jobs (default: min(nproc, 12)).

clang-tidy is picked from the environment: $CLANG_TIDY if set; else the one
matching the compile db's clang major (clang-tidy-N on PATH, then beside the
compiler); else clang-tidy-20 (the validated check-set baseline); else the
newest clang-tidy-N on PATH, then clang-tidy. LLVM 19+ is required.
run-clang-tidy and clang-apply-replacements follow the chosen version.
Requires a Clang build tree (SelectToolchain.cmake picks clang automatically).

Exit codes: 0 = clean, 1 = findings remain, 2 = environment/config error.
EOF
}

while getopts ":afp:j:h" opt; do
    case "${opt}" in
        a)
            CHECK_ALL=1
            ;;
        f)
            FORMAT_AND_FIX=1
            ;;
        p)
            BUILD_DIR="${OPTARG}"
            ;;
        j)
            JOBS="${OPTARG}"
            ;;
        h)
            usage
            exit 0
            ;;
        :)
            echo "run_tidy.sh: option -${OPTARG} requires an argument" >&2
            exit 2
            ;;
        \?)
            echo "run_tidy.sh: unknown option: -${OPTARG}" >&2
            usage >&2
            exit 2
            ;;
    esac
done
shift $((OPTIND - 1))

REPO_ROOT="$(git rev-parse --show-toplevel)"
ORIG_DIR="$(pwd)"
cd "${REPO_ROOT}"

# Locate the compile database. A relative -p is resolved against the caller's
# cwd first, then the repo root. Tool detection only takes a hint from it; it
# is required once there are translation units to check.
DB=""
if [[ "${BUILD_DIR}" == /* ]]; then
    db_candidates=("${BUILD_DIR}")
else
    db_candidates=("${ORIG_DIR}/${BUILD_DIR}" "${REPO_ROOT}/${BUILD_DIR}")
fi
for candidate in "${db_candidates[@]}"; do
    if [[ -f "${candidate}/compile_commands.json" ]]; then
        DB="$(realpath "${candidate}/compile_commands.json")"
        break
    fi
done

db_compiler=""
if [[ -n "${DB}" ]]; then
    db_compiler="$( (grep -m1 -o '"command": *\[\? *"[^"]*"' "${DB}" || true) | head -1 | sed 's/.*"\([^"]*\)"$/\1/' | awk '{print $1}')"
fi
db_compiler_base="$(basename "${db_compiler:-unknown}")"
db_major=""
case "${db_compiler_base}" in
    g++*|gcc*|*-g++*|*-gcc*|unknown)
        ;;
    *)
        # The compiler's own report covers unversioned names (c++ or clang++
        # resolving to some clang); the name's suffix covers a clang-N that
        # no longer runs.
        db_major="$( ("${db_compiler}" --version 2>/dev/null || true) | grep -oE 'clang version [0-9]+' | head -1 | grep -oE '[0-9]+$' || true)"
        if [[ -z "${db_major}" && "${db_compiler_base}" == *clang* && "${db_compiler_base}" =~ -([0-9]+)$ ]]; then
            db_major="${BASH_REMATCH[1]}"
        fi
        ;;
esac

declare -A rejected_tidy=()

# Accepts clang-tidy candidate $1 (a command or a path) when it reports LLVM
# TIDY_MIN_MAJOR or later and, given $2, exactly major $2.
try_tidy() {
    local path version major
    path="$(command -v "$1" 2>/dev/null || true)"
    if [[ -z "${path}" || ! -f "${path}" || ! -x "${path}" ]]; then
        return 1
    fi
    version="$( ("${path}" --version 2>/dev/null || true) | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1 || true)"
    major="${version%%.*}"
    if [[ -z "${major}" ]] || (( major < TIDY_MIN_MAJOR )); then
        rejected_tidy["${path}"]="${version:-unknown version}"
        return 1
    fi
    if [[ -n "${2:-}" && "${major}" != "$2" ]]; then
        return 1
    fi
    CLANG_TIDY="${path}"
    TIDY_VERSION="${version}"
    TIDY_MAJOR="${major}"
}

# Majors N of every clang-tidy-N on PATH, newest first.
installed_tidy_majors() {
    local dir file
    local -a dirs
    IFS=: read -r -a dirs <<< "${PATH}"
    for dir in "${dirs[@]}"; do
        for file in "${dir:-.}"/clang-tidy-[0-9]*; do
            if [[ "${file##*/}" =~ ^clang-tidy-([0-9]+)$ ]]; then
                printf '%s\n' "${BASH_REMATCH[1]}"
            fi
        done
    done | sort -n -r -u
}

if [[ -n "${REQUESTED_TIDY}" ]]; then
    if [[ "${REQUESTED_TIDY}" == */* && "${REQUESTED_TIDY}" != /* ]]; then
        REQUESTED_TIDY="${ORIG_DIR}/${REQUESTED_TIDY}" # given relative to the caller, not the repo root
    fi
    if ! try_tidy "${REQUESTED_TIDY}"; then
        echo "run_tidy.sh: CLANG_TIDY=${REQUESTED_TIDY} is not a usable clang-tidy (need LLVM ${TIDY_MIN_MAJOR}+)" >&2
        exit 2
    fi
else
    # The db's clang is best parsed by the clang-tidy of the same release: its
    # frontend matches the flags and the libc++ headers the tree was
    # configured with. An LLVM tree off PATH keeps it beside the compiler.
    if [[ -n "${db_major}" ]]; then
        tidy_candidates=("clang-tidy-${db_major}")
        db_compiler_path="$(command -v "${db_compiler}" 2>/dev/null || true)"
        if [[ "${db_compiler_path}" == /* ]]; then
            db_compiler_dir="$(dirname "${db_compiler_path}")"
            tidy_candidates+=("${db_compiler_dir}/clang-tidy-${db_major}" "${db_compiler_dir}/clang-tidy"
                              "$(dirname "$(realpath "${db_compiler_path}")")/clang-tidy")
        fi
        for candidate in "${tidy_candidates[@]}"; do
            if try_tidy "${candidate}" "${db_major}"; then
                break
            fi
        done
    fi
    if [[ -z "${CLANG_TIDY}" ]]; then
        try_tidy "clang-tidy-${TIDY_BASELINE_MAJOR}" || true
    fi
    if [[ -z "${CLANG_TIDY}" ]]; then
        while IFS= read -r major; do
            if try_tidy "clang-tidy-${major}"; then
                break
            fi
        done < <(installed_tidy_majors)
    fi
    if [[ -z "${CLANG_TIDY}" ]]; then
        try_tidy clang-tidy || true
    fi
fi

if [[ -z "${CLANG_TIDY}" ]]; then
    echo "run_tidy.sh: no usable clang-tidy found (need LLVM ${TIDY_MIN_MAJOR}+; set CLANG_TIDY to pick one)" >&2
    for path in "${!rejected_tidy[@]}"; do
        echo "run_tidy.sh:   rejected ${path}: version ${rejected_tidy[${path}]}" >&2
    done
    exit 2
fi

# Companion tools must come from the chosen clang-tidy's release: the
# versioned name, or the unversioned one beside it (e.g. /usr/lib/llvm-N/bin).
TIDY_DIR="$(dirname "$(realpath "${CLANG_TIDY}")")"
find_companion() {
    if command -v "$1-${TIDY_MAJOR}" >/dev/null 2>&1; then
        command -v "$1-${TIDY_MAJOR}"
    elif [[ -f "${TIDY_DIR}/$1" && -x "${TIDY_DIR}/$1" ]]; then
        printf '%s\n' "${TIDY_DIR}/$1"
    fi
}

RUNNER="$(find_companion run-clang-tidy)"
# Preferred: run-clang-tidy dedups conflicting fixes to the same header across
# TUs (src shares headers heavily). Without it, -f falls back to sequential
# per-file fixing, which is safe but cannot merge header fixes.
if (( FORMAT_AND_FIX == 1 )); then
    APPLY="$(find_companion clang-apply-replacements)"
    if [[ -z "${APPLY}" ]]; then
        RUNNER=""
    fi
fi

declare -A seen=()
files=()
headers=()
project_tus=()

is_tu() {
    case "$1" in
        *.cpp|*.cc|*.cxx) return 0 ;;
        *) return 1 ;;
    esac
}

# Excluded from linting: vendored trees, and generated sources (their
# directory .clang-tidy with Checks: '-*' makes clang-tidy hard-error with
# "no checks enabled").
is_third_party() {
    case "$1" in
        */third_party/*|*/3rdparty/*|*/vendor/*|*/external/*|*/deps/*|*/generated/*) return 0 ;;
        *) return 1 ;;
    esac
}

add_tu() {
    local path
    path="$(realpath -m "$1")"
    if [[ -f "${path}" ]] && is_tu "${path}" && ! is_third_party "${path}" && [[ -z "${seen[${path}]+x}" ]]; then
        seen["${path}"]=1
        files+=("${path}")
    fi
}

select_file() {
    if is_third_party "$1"; then
        return
    fi
    case "$1" in
        *.h|*.hh|*.hpp|*.hxx)
            HEADER_SELECTED=1
            headers+=("$1")
            ;;
        *) add_tu "$1" ;;
    esac
}

# For a header selection: add the project TUs whose recorded build dependencies
# (.ninja_deps via `ninja -t deps`, or .o.d files) mention any selected header
# (the transitive include closure — a TU can only gain findings through headers
# it includes), plus project TUs with no record (not built in this tree; cannot
# be ruled out). Returns 1 when nothing usable was recorded, so the caller can
# fall back to checking every project TU.
expand_header_closure() {
    if [[ -z "${DB}" ]]; then
        return 1
    fi
    local deps_dir
    deps_dir="$(dirname "${DB}")"

    local -a header_paths=()
    local header
    for header in "${headers[@]}"; do
        header_paths+=("$(realpath -m "${header}")")
    done

    local -A recorded=()
    local -A in_closure=()
    local source_kind=""

    if [[ -f "${deps_dir}/.ninja_deps" ]] && command -v ninja >/dev/null 2>&1; then
        local patterns
        patterns="$(mktemp)"
        printf '%s\n' "${header_paths[@]}" >"${patterns}"
        local kind tu
        while IFS=$'\t' read -r kind tu; do
            [[ -n "${tu}" ]] || continue
            recorded["${tu}"]=1
            if [[ "${kind}" == "H" ]]; then
                in_closure["${tu}"]=1
            fi
        done < <(
            (ninja -C "${deps_dir}" -t deps 2>/dev/null || true) | awk -v base="${deps_dir}" -v hdr_file="${patterns}" '
                function normpath(p,    i, n, parts, out, k, res) {
                    if (substr(p, 1, 1) != "/") {
                        p = base "/" p
                    }
                    n = split(p, parts, "/")
                    k = 0
                    for (i = 1; i <= n; i++) {
                        if (parts[i] == "" || parts[i] == ".") {
                            continue
                        }
                        if (parts[i] == "..") {
                            if (k > 0) {
                                k--
                            }
                            continue
                        }
                        out[++k] = parts[i]
                    }
                    res = ""
                    for (i = 1; i <= k; i++) {
                        res = res "/" out[i]
                    }
                    return res == "" ? "/" : res
                }
                BEGIN {
                    while ((getline h < hdr_file) > 0) {
                        if (h != "") {
                            want[h] = 1
                        }
                    }
                    close(hdr_file)
                    tu = ""
                    first = 0
                }
                /^$/ {
                    tu = ""
                    first = 0
                    next
                }
                /^[^ ]/ {
                    tu = ""
                    first = 1
                    next
                }
                /^    / {
                    p = substr($0, 5)
                    if (first) {
                        first = 0
                        if (p ~ /\.(cpp|cc|cxx)$/) {
                            tu = normpath(p)
                            recorded[tu] = 1
                        }
                        next
                    }
                    if (tu != "" && !(tu in hit)) {
                        if (p in want) {
                            hit[tu] = 1
                        } else if (index(p, "/..") > 0 || index(p, "/.") > 0 || substr(p, 1, 1) != "/") {
                            if (normpath(p) in want) {
                                hit[tu] = 1
                            }
                        }
                    }
                }
                END {
                    for (t in recorded) {
                        print (t in hit ? "H" : "R") "\t" t
                    }
                }
            '
        )
        rm -f "${patterns}"
        if (( ${#recorded[@]} > 0 )); then
            source_kind=".ninja_deps"
        fi
    fi

    if [[ -z "${source_kind}" ]]; then
        local -a dep_files=()
        local path
        while IFS= read -r -d '' path; do
            dep_files+=("${path}")
        done < <(find "${deps_dir}" -name '*.o.d' -print0 2>/dev/null)
        if (( ${#dep_files[@]} == 0 )); then
            return 1
        fi

        # Dep lists are absolute paths one per line ("path \\"), so fixed-string
        # path matching is sound up to pathological names ("Foo.h.old"); a stray
        # match only over-includes a TU, the safe direction.
        local patterns
        patterns="$(mktemp)"
        printf '%s\n' "${header_paths[@]}" >"${patterns}"
        local -A hit_files=()
        local file
        while IFS= read -r file; do
            hit_files["${file}"]=1
        done < <(grep -lF -f "${patterns}" "${dep_files[@]}" 2>/dev/null)
        rm -f "${patterns}"

        # The first dependency of a record is the TU it was compiled from.
        local dep_file tu
        for dep_file in "${dep_files[@]}"; do
            tu="$(sed -n '2{s/^ *//; s/ *\\$//; s/ *$//; p}' "${dep_file}")"
            [[ -n "${tu}" ]] || continue
            recorded["${tu}"]=1
            if [[ -n "${hit_files[${dep_file}]+x}" ]]; then
                in_closure["${tu}"]=1
            fi
        done
        source_kind=".o.d"
    fi

    local closure=0 missing=0 skipped=0 path
    for path in "${project_tus[@]}"; do
        if [[ -n "${in_closure[${path}]+x}" ]]; then
            add_tu "${path}"
            closure=$((closure + 1))
        elif [[ -z "${recorded[${path}]+x}" ]]; then
            add_tu "${path}" # no dep record — cannot rule the TU out
            missing=$((missing + 1))
        else
            skipped=$((skipped + 1))
        fi
    done

    if (( ${#in_closure[@]} == 0 )); then
        return 1 # nothing includes the selection (brand-new header?) or path drift; go wide
    fi
    echo "run_tidy.sh: header selected — checking ${closure} TU(s) in its include closure from ${deps_dir} ${source_kind} records (${skipped} outside the closure skipped, ${missing} without records kept)" >&2
    return 0
}

if (( $# > 0 )); then
    # Explicit files/dirs replace the changed-file selection.
    for arg in "$@"; do
        local_path="${arg}"
        if [[ "${local_path}" != /* ]]; then
            local_path="${ORIG_DIR}/${local_path}"
        fi
        local_path="$(realpath -m "${local_path}")"
        if [[ -d "${local_path}" ]]; then
            while IFS= read -r -d '' path; do
                select_file "${path}"
            done < <(find "${local_path}" -type f \( -name '*.cpp' -o -name '*.cc' -o -name '*.cxx' \
                -o -name '*.h' -o -name '*.hh' -o -name '*.hpp' -o -name '*.hxx' \) -print0)
        else
            if [[ ! -f "${local_path}" ]]; then
                echo "run_tidy.sh: requested file does not exist: ${arg}" >&2
                exit 2
            fi
            select_file "${local_path}"
        fi
    done
elif (( CHECK_ALL == 0 )); then
    while IFS= read -r -d '' path; do
        add_tu "${REPO_ROOT}/${path}"
    done < <(git diff --name-only -z --diff-filter=ACMRT HEAD -- "${TU_PATHS[@]}")
    while IFS= read -r -d '' path; do
        add_tu "${REPO_ROOT}/${path}"
    done < <(git ls-files --others --exclude-standard -z -- "${TU_PATHS[@]}")
fi

# Untracked files need the same treatment as diffed ones in the default mode.
if (( $# == 0 && CHECK_ALL == 0 )); then
    while IFS= read -r -d '' path; do
        select_file "${REPO_ROOT}/${path}"
    done < <( { git diff --name-only -z --diff-filter=ACDMRT HEAD -- "${HDR_PATHS[@]}"; git ls-files --others --exclude-standard -z -- "${HDR_PATHS[@]}"; } )
fi

if (( CHECK_ALL == 1 && $# == 0 )); then
    while IFS= read -r -d '' path; do
        add_tu "${REPO_ROOT}/${path}"
    done < <(git ls-files -z -- "${TU_PATHS[@]}")
elif (( HEADER_SELECTED == 1 )); then
    while IFS= read -r -d '' path; do
        project_tus+=("${REPO_ROOT}/${path}")
    done < <( { git ls-files -z -- "${TU_PATHS[@]}"; git ls-files --others --exclude-standard -z -- "${TU_PATHS[@]}"; } )
    if ! expand_header_closure; then
        echo "run_tidy.sh: header selected — no usable dependency records; checking all project translation units (including indirect consumers)" >&2
        for path in "${project_tus[@]}"; do
            add_tu "${path}"
        done
    fi
fi

if (( ${#files[@]} == 0 )); then
    if (( CHECK_ALL == 1 )); then
        echo "run_tidy.sh: no project translation units to check"
    else
        echo "run_tidy.sh: no changed project translation units to check"
    fi
    exit 0
fi

if [[ -z "${DB}" ]]; then
    echo "run_tidy.sh: no compile_commands.json under '${BUILD_DIR}' — configure a build tree first (cmake -S . -B ${BUILD_DIR})" >&2
    exit 2
fi
BUILD_DIR_ABS="$(dirname "${DB}")"

# Guard: a GCC-configured db can carry driver flags clang-tidy cannot parse;
# SelectToolchain.cmake prefers Clang, so reconfiguring fixes it.
case "${db_compiler_base}" in
    g++*|gcc*|*-g++*|*-gcc*)
        echo "run_tidy.sh: compile db in ${BUILD_DIR_ABS} was configured with ${db_compiler_base};" \
             "reconfigure with Clang (default via cmake -S . -B ${BUILD_DIR})" >&2
        exit 2
        ;;
esac
if [[ -n "${db_major}" && "${db_major}" != "${TIDY_MAJOR}" ]]; then
    echo "run_tidy.sh: warning: db compiler ${db_compiler_base} (major ${db_major}) differs from ${CLANG_TIDY} (major ${TIDY_MAJOR}); mismatched versions may misparse" >&2
fi

# Membership pre-filter: TUs missing from the db (brand-new files before a
# reconfigure, stale GLOB) would otherwise be silently skipped.
declare -A db_set=()
while IFS= read -r db_file; do
    db_set["${db_file}"]=1
done < <(grep -oE '"file": *"[^"]*"' "${DB}" | sed 's/^"file": *"//; s/"$//')

present=()
dropped=0
for f in "${files[@]}"; do
    if [[ -n "${db_set[${f}]+x}" ]]; then
        present+=("${f}")
    else
        dropped=$((dropped + 1))
    fi
done
if (( dropped > 0 )); then
    echo "run_tidy.sh: ${dropped} file(s) not in compile db (configure/build the tree first?) — skipping them" >&2
fi
if (( ${#present[@]} == 0 )); then
    echo "run_tidy.sh: no requested translation units found in the compile db" >&2
    exit 2
fi
files=("${present[@]}")

printf 'run_tidy.sh: using %s (LLVM %s)\n' "${CLANG_TIDY}" "${TIDY_VERSION}"
if (( TIDY_MAJOR != TIDY_BASELINE_MAJOR )); then
    echo "run_tidy.sh: note: the check set was baselined on clang-tidy ${TIDY_BASELINE_MAJOR}.x; checks new in ${TIDY_MAJOR} may report findings it never had" >&2
fi
printf 'run_tidy.sh: checking %d translation unit(s) at -j%s (db: %s)\n' "${#files[@]}" "${JOBS}" "${BUILD_DIR_ABS}"

LOG="${BUILD_DIR_ABS}/tidy.log"

run_check() {
    if [[ -n "${RUNNER}" ]]; then
        "${RUNNER}" -p "${BUILD_DIR_ABS}" \
            -clang-tidy-binary "$(command -v "${CLANG_TIDY}")" \
            -j "${JOBS}" -quiet -- "${files[@]}"
    else
        printf '%s\n' "${files[@]}" | xargs -P "${JOBS}" -n 1 \
            "${CLANG_TIDY}" -p="${BUILD_DIR_ABS}" -quiet
    fi
}

# Diagnostics printed as "error:" but ending in "[check,-warnings-as-errors]"
# are lint findings promoted by the WarningsAsErrors policy — findings, not
# environment problems. Only other ": error:" lines are frontend errors.
count_escalated() {
    (grep ': error: ' "$1" | grep -c -- ',-warnings-as-errors]$' || true)
}

count_frontend_errors() {
    (grep ': error: ' "$1" | grep -vc -- ',-warnings-as-errors]$' || true)
}

summarize() {
    local log="$1"
    local warnings escalated errors
    warnings="$( (grep -cE ': warning: ' "${log}" || true) )"
    escalated="$(count_escalated "${log}")"
    errors="$(count_frontend_errors "${log}")"
    echo "==== clang-tidy summary: $((warnings + escalated)) finding(s) (${escalated} promoted to error), ${errors} frontend error(s) ===="
    if (( warnings + escalated > 0 )); then
        echo "-- per check --"
        grep -E ': (warning|error): .* \[[^]]+\]$' "${log}" | sed 's/,-warnings-as-errors\]$/]/' |
            grep -oE '\[[^]]+\]$' | tr -d '[]' | sort | uniq -c | sort -rn | head -25 || true
        echo "-- top files --"
        grep -E ': (warning|error): ' "${log}" | cut -d: -f1 | sort | uniq -c | sort -rn | head -10 || true
    fi
    echo "full log: ${log}"
}

if (( FORMAT_AND_FIX == 1 )); then
    FIX_LOG="${BUILD_DIR_ABS}/tidy-fix.log"
    echo "run_tidy.sh: fixing (log: ${FIX_LOG})"
    if [[ -n "${RUNNER}" ]]; then
        runner_fix_args=(-p "${BUILD_DIR_ABS}" -clang-tidy-binary "$(command -v "${CLANG_TIDY}")" -j "${JOBS}" -quiet -fix)
        if [[ -n "${APPLY}" ]]; then
            runner_fix_args+=(-clang-apply-replacements-binary "$(command -v "${APPLY}")")
        fi
        runner_fix_args+=(-- "${files[@]}")
        set +e
        "${RUNNER}" "${runner_fix_args[@]}" 2>&1 | tee "${FIX_LOG}"
        fix_rc=${PIPESTATUS[0]}
        set -e
    else
        echo "run_tidy.sh: no run-clang-tidy found — fixing sequentially per file (no cross-TU header merge)" >&2
        set +e
        : > "${FIX_LOG}"
        for f in "${files[@]}"; do
            "${CLANG_TIDY}" -p="${BUILD_DIR_ABS}" -quiet -fix -- "$f" 2>&1 | tee -a "${FIX_LOG}"
        done
        fix_rc=0
        set -e
    fi
    fix_frontend="$(count_frontend_errors "${FIX_LOG}")"
    if (( fix_rc != 0 && fix_frontend > 0 )); then
        summarize "${FIX_LOG}"
        echo "run_tidy.sh: fix pass failed (environment/config error)" >&2
        exit 2
    fi
    "${REPO_ROOT}/format_code.sh"
fi

set +e
run_check 2>&1 | tee "${LOG}"
check_rc=${PIPESTATUS[0]}
set -e

summarize "${LOG}"

final_errors="$(count_frontend_errors "${LOG}")"
final_warnings="$( (grep -cE ': warning: ' "${LOG}" || true) )"
final_escalated="$(count_escalated "${LOG}")"
if (( check_rc != 0 && final_errors == 0 && final_warnings == 0 && final_escalated == 0 )); then
    echo "run_tidy.sh: clang-tidy invocation failed (environment/config error)" >&2
    exit 2
fi
if (( final_errors > 0 )); then
    echo "run_tidy.sh: frontend errors present — fix the environment/config before trusting the counts" >&2
    exit 2
fi
if (( final_warnings + final_escalated > 0 )); then
    exit 1
fi
exit 0
