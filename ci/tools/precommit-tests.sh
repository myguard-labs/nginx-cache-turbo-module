#!/usr/bin/env bash
# ci/tools/precommit-tests.sh -- run ONLY the tests mapped to the changed paths.
#
# The pre-commit hook must stay fast, so it never runs a whole suite: no
# run_all(), no ci/tests/unit/run.sh, no test_runtime.py. Each changed path is
# looked up in the reviewed map ci/tools/precommit-test-map.tsv and only the
# commands that row names are run (CI-P4). CI keeps the full suites.
#
# Usage:
#   precommit-tests.sh --staged            changed = `git diff --cached` names;
#                                          when a row is selected, any tracked
#                                          path differing between index and
#                                          working tree (unstaged edit, or a
#                                          staged deletion still on disk) is
#                                          exit 1: rows run on the working tree
#   precommit-tests.sh --files F [F...]    changed = the listed repo paths
#   options: --dry-run   list what would run, run nothing (--staged keeps the
#                        unstaged-edit check and its exit code)
#            --map FILE  alternate map (default ci/tools/precommit-test-map.tsv)
#
# Map format (TSV, '#' comments): <glob[|glob...]> <TAB> <needs> <TAB> <command>
#   needs    none | build | testkit | clang
#              build  = a configured PLAIN nginx build under .build/ (runtime
#                       tests, @area, @make-check)
#              testkit = a TESTKIT build (dir nginx-*-testkit, or one with
#                       ngx_http_test_ref_module.so) for the stats tests. When
#                       both flavors coexist each row gets its own: the newest
#                       of each flavor. A row whose flavor is missing is a loud
#                       SKIP (FAIL under require), never run on the other one.
#                       @prober is narrower: only a plain stage named
#                       nginx-<version>-testkit (no -asan, -coverage or
#                       -valgrind suffix).
#              clang  = clang on PATH
#   command  run with `bash -c` from the repo root. Helpers available:
#              ut NAME EXTRACT|- [cc flags]   extract + compile + run unit NAME
#              $ROOT $PCT_TMP $NGX_SRC $NGX_OBJS (+ NGINX_SRC/OBJS/VERSION)
#            or one of the selector built-ins:
#              @area A [A...]    run_named.py over every test in areas/A.py
#              @make-check       make -C ci/tests/unit check (nginx tree)
#              @prober           testkit-run.sh over TESTKIT_SCENARIOS_PLAIN
#                                (ci/tools/testkit-scenarios.sh, the CI PR list)
#                                on the testkit build, port PRECOMMIT_TEST_PORT.
#                                Needs the testkit checkout (TESTKIT_ROOT,
#                                default $ROOT/../nginx-module-testkit) and
#                                redis-server and redis-cli on PATH: a missing
#                                one is a loud SKIP (FAIL under require); a
#                                build older than src/*.c, src/*.h or config
#                                FAILS.
#   Capability gating (same as run_all in ci/tools/test_runtime.py): tests that
#   run_all calls only under `if ng.fault_injection:` are derived mechanically
#   (ci/tools/fault_only_tests.py). On a build whose `nginx -V` lacks
#   -DNGX_HTTP_CACHE_TURBO_TEST_FAULTS=1 an @area run drops them with one
#   visible "SKIP fault-only" line each; on a fault build they run and
#   run_named.py gets --fault-injection (as CI passes it).
#   HTTP/2 arms: run_all has no gate for them (CI always builds with http_v2),
#   so the set is the narrowest source rule (h2_only_names: a test block that
#   names an h2 abort kind, require_http2, the hostile_http2 matrix, ...).
#   On a build whose `nginx -V` lacks
#   --with-http_v2_module (ci-build.sh's default `nginx` mode) an @area run drops
#   them with one "*** SKIP *** (NOT RUN) http2-only <test>" line each (rc 0); under
#   PRECOMMIT_TESTS=require the group FAILS instead. On an http_v2 build they run
#   and still fail when broken. Without this gate @area hostile_http2 would be a
#   silent PASS in <1s on a plain build (the matrix only prints its own
#   "H2-ARM skip" line); its budget row is measured on an http_v2 build.
#   An @area group FAILS (every mode but off) when an existing build is older
#   than the module sources it exercises or than `config` (stale build): the
#   line names the newer file and the rebuild command. A stale build can only give a false
#   pass or a false failure; the fix is always a rebuild.
#   An unmatched src/ path falls back to @make-check; any other unmatched
#   path (docs, workflows, ...) selects nothing.
#   @warning-baseline  (map row for src/*.c|src/*.h) runs
#              ci/tools/warning_baseline_gate.py over ROOT with the build's
#              compile_commands.json ($BUILD_DIR first, then $ROOT) and
#              ci/tools/warning-baseline.json. It prints an explicit
#              "SKIP warning-baseline: <reason>" when it cannot run (no
#              database, or the gate's exit 2: broken replay, compiler major
#              mismatch) and FAILS in require mode; a new warning (exit 1)
#              always fails. Never selected for a change without a C file.
#
# Env:
#   PRECOMMIT_TESTS=auto|require|off   require: a missing build/tool FAILS
#                                      instead of printing a loud SKIP
#   PRECOMMIT_BUILD_DIR  (default $ROOT/.build when unset; made absolute once
#                        validated, so a relative value survives the cd to $ROOT)
#                        An EXPLICIT override fails closed, never a SKIP:
#                        set but empty, missing or not a directory = exit 2;
#                        a directory holding no configured build for a
#                        build|testkit row = FAIL (exit 1) even in auto mode.
#                        Unset and no build under $ROOT/.build keeps the loud
#                        auto-mode SKIP (require mode FAILS). PRECOMMIT_TESTS=off
#                        is checked first and stays the only opt-out.
#   PRECOMMIT_TEST_PORT  base of the local port bands (default 20224)
#   PRECOMMIT_TEST_SHARDS @area shard count, 1..8 (default 4)
#                        An @area group runs as up to SHARDS parallel
#                        run_named.py processes (never more than its test
#                        count). Test i of the group (file order, after
#                        fault-only gating) goes to shard i mod SHARDS, so the
#                        assignment is deterministic and every test runs
#                        exactly once; each shard keeps the file order of its
#                        tests. Shard s owns its own nginx, origin, L2 servers
#                        and fixture tree on the 64-port band
#                        PORT + 64*s .. PORT + 64*s + 63 (the CI band width of
#                        ci/tools/lint-ci-ports.sh; fixture offsets reach +59).
#                        Default bands 20224-20735 (8 shards max) sit clear of
#                        every CI TEST_BASE_PORT band (19072-19711 and 23040-23679), the ci/t
#                        pinned ports and the bench tool defaults; selector
#                        tests check that. A band reaching the ephemeral range
#                        or past 65535 is a usage error: at once when
#                        PRECOMMIT_TEST_PORT or PRECOMMIT_TEST_SHARDS is set
#                        (an explicit value fails closed, also for a docs-only
#                        change), only when an @area group is selected when both
#                        defaults are in use. SHARDS=1 is the old
#                        single-process run. Any failing shard fails the group
#                        and names the first test of that shard that did not
#                        pass.
#   PRECOMMIT_REDIS_SERVER / PRECOMMIT_MEMCACHED_SERVER
#                        L2 server binaries handed to run_named.py when a
#                        selected @area test takes a redis*/mc fixture
#                        (default: redis-server / memcached on PATH; missing =
#                        loud SKIP, FAIL under require)
#   PRECOMMIT_AREA_BUDGETS  per-area wall budget file (default
#                        ci/tools/precommit-area-budgets.tsv; for tests). ADVISORY:
#                        an @area group whose wall time exceeds its budget
#                        prints one stderr WARN (area, wall, budget, source);
#                        a missing row prints a note and a malformed file a
#                        WARN. A budget never changes the exit code, skips or
#                        narrows a test. Area wall = the whole @area row: test
#                        enumeration, fault gating, every shard and the log
#                        replay; not the other rows, linters or hook overhead.
#                        WARN only when wall > budget (equal is within budget).
#   PRECOMMIT_ROOT       (default: repo containing this script; for tests)
#
# Exit: 0 all selected tests passed (or none selected / loud SKIP),
#       1 a test failed, a stale build, or require-mode could not run, 2 usage.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${PRECOMMIT_ROOT:-$(cd "$HERE/../.." && pwd)}"
MAP="$ROOT/ci/tools/precommit-test-map.tsv"
MODE="${PRECOMMIT_TESTS:-auto}"
BUILD_EXPLICIT=0
[ "${PRECOMMIT_BUILD_DIR+x}" = x ] && BUILD_EXPLICIT=1
BUILD_DIR="${PRECOMMIT_BUILD_DIR:-$ROOT/.build}"
PORT="${PRECOMMIT_TEST_PORT:-20224}"
TESTKIT="${TESTKIT_ROOT:-$ROOT/../nginx-module-testkit}"
SHARDS="${PRECOMMIT_TEST_SHARDS:-4}"
BAND_EXPLICIT=0
{ [ "${PRECOMMIT_TEST_PORT+x}" = x ] || [ "${PRECOMMIT_TEST_SHARDS+x}" = x ]; } && BAND_EXPLICIT=1
SHARD_MAX=8
PORT_BAND=64
SHARD_PIDS=()
# SHARD_REAPED[pid]=1 once that shard leader has been reaped: its plain pid may
# then belong to an unrelated process, so shards_signal/shards_wait use only its
# process group (a shard still running keeps the plain-pid fallback for the
# instant before its launcher has called setpgrp). Group cleanup is thereby
# tracked apart from leader startup, per shard.
declare -A SHARD_REAPED=()
# A non-interactive shell starts `&` jobs with SIGINT ignored, and python then
# never installs its KeyboardInterrupt handler: the cleanup's `kill -INT` would
# be a no-op and the shard (and its fixtures) would not stop. This launcher puts
# the default disposition back, then execs the real command. It also makes the
# shard its own process-group leader (pgid == the shard pid, kept across exec)
# so cleanup() can signal and reap every descendant (nginx, L2 fixtures) at once.
UNIGNORE=(python3 -c 'import os, signal, sys
os.setpgrp()
signal.signal(signal.SIGINT, signal.SIG_DFL)
os.execvp(sys.argv[1], sys.argv[1:])')
DRY=0
SRC_MODE=""
FILES=()

usage() { sed -n '2,/^set -uo/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//' >&2; exit 2; }

while (($# > 0)); do
    case "$1" in
        --staged) SRC_MODE=staged ;;
        --files) SRC_MODE=files ;;
        --dry-run) DRY=1 ;;
        --map) shift; (($# > 0)) || usage; MAP="$1" ;;
        -h|--help) usage ;;
        -*) echo "precommit-tests: unknown option $1" >&2; usage ;;
        *) if [ "$SRC_MODE" = files ]; then FILES+=("$1"); else usage; fi ;;
    esac
    shift
done
[ -n "$SRC_MODE" ] || usage

case "$MODE" in
    auto|require) ;;
    off) echo "precommit-tests: PRECOMMIT_TESTS=off -- no tests run" >&2; exit 0 ;;
    *) echo "precommit-tests: PRECOMMIT_TESTS must be auto|require|off" >&2; exit 2 ;;
esac

if [ "$BUILD_EXPLICIT" = 1 ]; then
    # An explicit override must name a real directory; an empty value would
    # otherwise silently fall back to the default and hide the mistake.
    if [ -z "$PRECOMMIT_BUILD_DIR" ]; then
        echo "precommit-tests: PRECOMMIT_BUILD_DIR is set but empty (unset it to use \$ROOT/.build)" >&2; exit 2
    fi
    [ -d "$PRECOMMIT_BUILD_DIR" ] \
        || { echo "precommit-tests: PRECOMMIT_BUILD_DIR is not a directory: $PRECOMMIT_BUILD_DIR" >&2; exit 2; }
    # Commands run after `cd "$ROOT"`: a relative override must not be resolved
    # against that directory.
    BUILD_DIR="$(CDPATH="" cd -- "$PRECOMMIT_BUILD_DIR" && pwd -P)" \
        || { echo "precommit-tests: cannot resolve PRECOMMIT_BUILD_DIR: $PRECOMMIT_BUILD_DIR" >&2; exit 2; }
fi

case "$SHARDS" in
    ''|*[!0-9]*) echo "precommit-tests: PRECOMMIT_TEST_SHARDS must be 1..$SHARD_MAX, got '$SHARDS'" >&2; exit 2 ;;
esac
# Bash arithmetic wraps at 64 bits: reject over-wide decimal text first.
SHARDS="${SHARDS#"${SHARDS%%[!0]*}"}"
SHARDS="${SHARDS:-0}"
if [ "${#SHARDS}" -gt 3 ]; then
    echo "precommit-tests: PRECOMMIT_TEST_SHARDS must be 1..$SHARD_MAX, got '$SHARDS'" >&2; exit 2
fi
SHARDS=$((10#${SHARDS}))
if [ "$SHARDS" -lt 1 ] || [ "$SHARDS" -gt "$SHARD_MAX" ]; then
    echo "precommit-tests: PRECOMMIT_TEST_SHARDS must be 1..$SHARD_MAX, got $SHARDS" >&2; exit 2
fi
case "$PORT" in
    ''|*[!0-9]*) echo "precommit-tests: PRECOMMIT_TEST_PORT must be numeric, got '$PORT'" >&2; exit 2 ;;
esac
PORT="${PORT#"${PORT%%[!0]*}"}"
PORT="${PORT:-0}"
if [ "${#PORT}" -gt 5 ]; then
    echo "precommit-tests: port bands $PORT.. leave the safe listener range 1024..65535" >&2; exit 2
fi
PORT=$((10#${PORT}))
# The whole band set must stay below the kernel ephemeral range (as in
# ci/tools/max-port.sh) so an outgoing connection can never own a fixture port.
PORT_HI=$((PORT + PORT_BAND * SHARDS - 1))
check_band() {
    local floor=32768
    if [ -r /proc/sys/net/ipv4/ip_local_port_range ]; then
        read -r floor _ </proc/sys/net/ipv4/ip_local_port_range
    fi
    if [ "$PORT" -lt 1024 ] || [ "$PORT_HI" -gt 65535 ] || [ "$PORT_HI" -ge "$floor" ]; then
        echo "precommit-tests: port bands $PORT..$PORT_HI ($SHARDS x $PORT_BAND) leave the safe listener range 1024..$((floor - 1))" >&2
        return 1
    fi
}
# An explicit override fails closed up front; the built-in defaults are only
# checked once an @area group needs them (a docs-only change never fails on a
# host whose ephemeral range happens to start inside the default bands).
if [ "$BAND_EXPLICIT" = 1 ]; then
    check_band || exit 2
fi

PCT_TMP="$(mktemp -d "${TMPDIR:-/tmp}/precommit-tests.XXXXXX")"
# Stop every shard process group before the scratch tree goes away: SIGINT to
# the whole group first (run_named.py stops its fixtures on KeyboardInterrupt),
# SIGTERM after a 5 s grace, SIGKILL after 2 s more, so no shard descendant
# (a hung nginx, an L2 fixture server) survives the hook. Each shard leads its
# own group (see UNIGNORE); the plain pid of a shard that is not yet reaped is
# signalled only when the group signal fails, for the instant before the
# launcher has called setpgrp. INT and
# TERM are ignored while cleaning up: a second signal would otherwise run its
# `exit` trap inside this one and abandon the escalation and the scratch removal
# (the exit status of the first signal is kept). Invoked by the EXIT trap only,
# hence the SC2317/SC2329 waiver.
# shellcheck disable=SC2317,SC2329
cleanup() {
    trap '' INT TERM
    if [ "${#SHARD_PIDS[@]}" -gt 0 ]; then
        shards_signal INT
        shards_wait 50 || shards_signal TERM
        shards_wait 20 || shards_signal KILL
        shards_wait 20 || true
        wait "${SHARD_PIDS[@]}" 2>/dev/null
        # run_area clears SHARD_PIDS once it has replayed the shard logs, so
        # shards still registered here were stopped before that replay: show
        # their captured stderr (a traceback may be the only copy) before the
        # scratch tree holding it is removed.
        shards_replay_stderr
    fi
    rm -rf "${PCT_TMP:?}"
}
# Replay the captured stderr of every shard that wrote some, in shard order.
# shellcheck disable=SC2317,SC2329
shards_replay_stderr() {
    local f
    for f in "$PCT_TMP"/shard.*.err; do
        [ -s "$f" ] || continue
        echo "precommit-tests: interrupted; captured stderr of ${f##*/}:" >&2
        cat "$f" >&2
    done
    return 0
}
# Send signal $1 to every shard group (and leader pid).
# shellcheck disable=SC2317,SC2329
shards_signal() {
    local p
    for p in "${SHARD_PIDS[@]}"; do
        # A group signal that succeeded already reached the leader; a second,
        # direct one could interrupt the leader's own teardown.
        kill -"$1" -- "-$p" 2>/dev/null && continue
        [ -n "${SHARD_REAPED[$p]:-}" ] || kill -"$1" "$p" 2>/dev/null
    done
    return 0
}
# Poll up to $1 x 0.1 s until no shard group has a live member; 1 if some remain.
# shellcheck disable=SC2317,SC2329
shards_wait() {
    local i p alive
    for ((i = 0; i < $1; i++)); do
        alive=0
        for p in "${SHARD_PIDS[@]}"; do
            # The leader pid counts too: before the launcher's setpgrp the
            # group does not exist yet but the shard is already running.
            if kill -0 -- "-$p" 2>/dev/null; then alive=1; break; fi
            if [ -z "${SHARD_REAPED[$p]:-}" ] && kill -0 "$p" 2>/dev/null; then alive=1; break; fi
        done
        [ "$alive" = 0 ] && return 0
        sleep 0.1
    done
    return 1
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [ "$SRC_MODE" = staged ]; then
    # Materialise first so a failing git is an error, not a silently empty list.
    git -C "$ROOT" diff --cached --name-only --diff-filter=ACMR >"$PCT_TMP/staged" \
        || { echo "precommit-tests: git diff --cached failed" >&2; exit 2; }
    mapfile -t FILES <"$PCT_TMP/staged"
fi
[ -r "$MAP" ] || { echo "precommit-tests: map not readable: $MAP" >&2; exit 2; }

# --- select: ordered, de-duplicated "needs<TAB>command" rows -----------------
SEL=()
declare -A SEEN=()
add() {
    local key="$1"$'\t'"$2"
    [ -n "${SEEN[$key]:-}" ] && return
    SEEN[$key]=1
    SEL+=("$key")
}

for f in "${FILES[@]}"; do
    hit=0
    while IFS=$'\t' read -r globs needs cmd || [ -n "$globs" ]; do
        case "$globs" in ''|'#'*) continue ;; esac
        IFS='|' read -ra gl <<<"$globs"
        for g in "${gl[@]}"; do
            # $g is a reviewed glob from the map; unquoted on purpose.
            # shellcheck disable=SC2254
            case "$f" in
                $g) add "$needs" "$cmd"; hit=1; break ;;
            esac
        done
    done <"$MAP"
    if [ "$hit" = 0 ]; then
        case "$f" in
            src/*) add build "@make-check" ;;
        esac
    fi
done

if [ "${#SEL[@]}" -eq 0 ]; then
    echo "precommit-tests: no tests mapped for ${#FILES[@]} changed path(s); nothing to run"
    exit 0
fi

# --staged selects from the index but every row runs against the WORKING TREE.
# A tracked path that differs between the two would test the unstaged edit
# instead of the staged commit, so fail closed (untracked and gitignored files
# such as .build are not listed by `git diff`). No snapshot, no stash.
# A path staged for deletion (or renamed away) is absent from the index, so
# `git diff` cannot list it; a copy still on disk would be tested anyway.
if [ "$SRC_MODE" = staged ]; then
    git -C "$ROOT" diff --name-only >"$PCT_TMP/unstaged" \
        || { echo "precommit-tests: git diff failed" >&2; exit 2; }
    git -C "$ROOT" diff --cached --no-renames --diff-filter=D --name-only -z \
        >"$PCT_TMP/staged-del" \
        || { echo "precommit-tests: git diff --cached failed" >&2; exit 2; }
    while IFS= read -r -d '' p; do
        if [ -e "$ROOT/$p" ] || [ -L "$ROOT/$p" ]; then
            printf '%s\n' "$p" >>"$PCT_TMP/unstaged"
        fi
    done <"$PCT_TMP/staged-del"
    if [ -s "$PCT_TMP/unstaged" ]; then
        n_unstaged="$(wc -l <"$PCT_TMP/unstaged")"
        {
            echo "precommit-tests: FAIL: $n_unstaged tracked path(s) differ between the index and the working tree:"
            head -n 10 "$PCT_TMP/unstaged" | sed 's/^/  /'
            [ "$n_unstaged" -le 10 ] || echo "  ... and $((n_unstaged - 10)) more"
            echo "precommit-tests: the hook tests the working tree, so these unstaged edits would be tested instead of the staged commit; stage them or set them aside (PRECOMMIT_TESTS=off is the only opt-out)"
        } >&2
        exit 1
    fi
fi

# The implicit default bands matter only to a selected @area group.
if [ "$BAND_EXPLICIT" = 0 ]; then
    for row in "${SEL[@]}"; do
        case "${row#*$'\t'}" in
            "@area "*|@prober) check_band || exit 2; break ;;
        esac
    done
fi

# --- build discovery ---------------------------------------------------------
# Two flavors can coexist under $BUILD_DIR: a plain build and a testkit build
# (NGX_TEST_HARNESS + ngx_http_test_ref_module.so). A testkit build breaks
# @area (ngx_test_probe_json) and @make-check (pahole), while the stats rows
# need it, so each row selects its own flavor (needs `build` = plain, `testkit`
# = testkit); the newest build of each flavor wins (sort -V). Flavor = directory
# name ending in -testkit, or a built ngx_http_test_ref_module.so.
PLAIN_DIR=""
TESTKIT_DIR=""
# The newest plain stage; testkit-run.sh cannot use an instrumented one.
PROBER_DIR=""
if [ -d "$BUILD_DIR" ]; then
    find -L "$BUILD_DIR" -maxdepth 1 -type d -name 'nginx-*' >"$PCT_TMP/builds" 2>/dev/null
    sort -V "$PCT_TMP/builds" >"$PCT_TMP/builds.sorted"
    while IFS= read -r d; do
        [ -x "$d/objs/nginx" ] || continue
        [[ "${d##*/}" =~ ^nginx-[0-9]+(\.[0-9]+)*-testkit$ ]] && PROBER_DIR="$d"
        case "$d" in
            *-testkit) TESTKIT_DIR="$d" ;;
            *) if [ -e "$d/objs/ngx_http_test_ref_module.so" ]; then TESTKIT_DIR="$d"; else PLAIN_DIR="$d"; fi ;;
        esac
    done <"$PCT_TMP/builds.sorted"
fi

# Derive every build-dependent variable from the build dir $1 ("" = none).
use_build() {
    NGX_DIR="$1"
    NGX_SRC="${NGX_DIR:+$NGX_DIR/src}"
    NGX_OBJS="${NGX_DIR:+$NGX_DIR/objs}"
    MODULE=""
    if [ -n "$NGX_DIR" ]; then
        MODULE="$(find "$NGX_DIR/objs" -maxdepth 1 -name 'ngx_http_cache_turbo*module.so' 2>/dev/null | head -1)"
    fi
    # A static (--add-module, e.g. asan) build already contains the module; passing
    # --module to it fails "module already loaded". Detect it from the configure
    # line: `nginx -V` lists --add-module=<path> only for statically built modules.
    #   Only an --add-module= path that is this module's source tree counts (a
    #   third-party static module does not satisfy it).
    STATIC_MODULE=0
    NGX_CONF_ARGS=""
    if [ -n "$NGX_DIR" ] && [ -x "$NGX_OBJS/nginx" ]; then
        NGX_CONF_ARGS="$("$NGX_OBJS/nginx" -V 2>&1)"
        while IFS= read -r tok; do
            mdir="${tok#--add-module=}"
            if compgen -G "$mdir/src/ngx_http_cache_turbo*.c" >/dev/null; then
                STATIC_MODULE=1
            fi
        done < <(tr ' ' '\n' <<<"$NGX_CONF_ARGS" | grep '^--add-module=' || true)
    fi
    # Fault injection is a build property (ci-build.sh adds the define to cc-opt).
    HAS_FAULTS=0
    if [ -n "$NGX_CONF_ARGS" ] && grep -q 'NGX_HTTP_CACHE_TURBO_TEST_FAULTS=1' <<<"$NGX_CONF_ARGS"; then
        HAS_FAULTS=1
    fi
    # HTTP/2 is a build property too: the abort arms need --with-http_v2_module
    # (ci-build.sh's default `nginx` mode clears it; see h2_only_names).
    HAS_H2=0
    # A whole configure argument, never a substring (e.g. --prefix=/x/--with-http_v2_module).
    if [ -n "$NGX_CONF_ARGS" ] && grep -qE -- '(^|[[:space:]])--with-http_v2_module([[:space:]]|$)' <<<"$NGX_CONF_ARGS"; then
        HAS_H2=1
    fi
    MODULE_ARG=()
    if [ -n "$MODULE" ] && [ "$STATIC_MODULE" = 0 ]; then
        MODULE_ARG=(--module "$MODULE")
    fi
    # The unit scripts/Makefile read these names (see ci/tests/unit/run.sh).
    NGINX_SRC="$NGX_SRC"
    NGINX_OBJS="$NGX_OBJS"
    NGINX_VERSION="$(basename "${NGX_DIR:-nginx-}")"
    NGINX_VERSION="${NGINX_VERSION#nginx-}"
    NGINX_VERSION="${NGINX_VERSION%-testkit}"
    export NGX_SRC NGX_OBJS NGINX_SRC NGINX_OBJS NGINX_VERSION
}

# Select the build a row runs against from its `needs` value and command.
select_build() {
    case "$1" in
        testkit)
            if [ "${2:-}" = "@prober" ]; then
                use_build "$PROBER_DIR"
            else
                use_build "$TESTKIT_DIR"
            fi ;;
        *) use_build "$PLAIN_DIR" ;;
    esac
}
export ROOT PCT_TMP
select_build build

# Compile + run one pure unit test from ci/tests/unit (flags as in run.sh).
# Invoked from map commands via `bash -c` (export -f), hence the SC2317 and SC2329 waivers.
# shellcheck disable=SC2317,SC2329
ut() {
    local name="$1" ext="$2"
    shift 2
    local d="$ROOT/ci/tests/unit"
    [ "$ext" = "-" ] || bash "$d/extract_$ext.sh" || return 1
    "${CC:-cc}" -g -O0 -Wall -Wextra -Werror -I"$d" "$d/test_$name.c" \
        -o "$PCT_TMP/test_$name" "$@" || return 1
    "$PCT_TMP/test_$name"
}
export -f ut

area_tests() {
    # Historical #395 reproduction is manual-only.
    sed -n 's/^def \(test_[A-Za-z0-9_]*\)(.*/\1/p' "$ROOT/ci/tools/areas/$1.py" |
        sed '/^test_warm_admin_no_uri_proxy_pass_no_ubsan_abort$/d'
}

# Tests of an area file whose signature takes an L2 fixture (redis*, mc). The
# signature may span lines, so collect from `def test_` up to the closing `)`.
area_l2_tests() {
    awk '
        /^def test_/ { name = $0; sub(/^def /, "", name); sub(/\(.*/, "", name); sig = ""; open = 1 }
        open { line = $0; sub(/[ \t]*#.*$/, "", line); sig = sig line }
        open && line ~ /\)[ ]*(->.*)?:[ ]*$/ {
            open = 0
            if (sig ~ /[(, ](mc|redis|redis_auth|redis_tls|redis_tls_untrusted|redis_tls_expired)[:,) =]/) print name
        }' "$ROOT/ci/tools/areas/$1.py"
}

# Tests the full suite runs only under `if ng.fault_injection:` (one per line).
# Failing to derive them is an error: running ungated would reintroduce the
# false failures, and skipping silently would hide coverage.
fault_only_names() {
    python3 -I "$HERE/fault_only_tests.py" --root "$ROOT"
}

# HTTP/2-dependent tests of area file $1: the tests that reach
# AbortNode.require_http2() (ci/tools/abort_fixture.py) or the hostile_http2
# matrix. require_http2 ASSERTS on a build without --with-http_v2_module, and
# the matrix only prints its own "H2-ARM skip" verdict and PASSES (a silent
# no-op), so both are gated here. run_all() has no gate for them (CI always
# builds with http_v2), so there is no set to derive from it; the narrowest
# mechanical rule is the test's own source: a `def test_*` block (up to the next
# top-level line) that names an h2 abort kind (h2_rst_stream, h2_close,
# HTTP2_KINDS), require_http2, http2_style, H2Client, `_h2_`, `_http2(` or
# `hostile_http2_` (comment-only lines are ignored). A test that loops over HTTP/1 and HTTP/2 kinds is dropped
# whole: it would fail whole on such a build.
h2_only_names() {
    awk '
        function flush() { if (name != "" && hit) print name }
        /^[A-Za-z_@#]/ && !/^def test_/ { flush(); name = ""; hit = 0 }
        /^def test_/ { flush(); name = $0; sub(/^def /, "", name); sub(/\(.*/, "", name); hit = 0 }
        name != "" && !/^[[:space:]]*#/ && /h2_rst_stream|h2_close|HTTP2_KINDS|require_http2|http2_style|H2Client|_h2_|_http2\(|hostile_http2_/ { hit = 1 }
        END { flush() }' "$ROOT/ci/tools/areas/$1.py"
}

# An override may be a bare name on PATH or a path; resolve it like the default.
REDIS_BIN="$(command -v "${PRECOMMIT_REDIS_SERVER:-redis-server}" 2>/dev/null || true)"
MC_BIN="$(command -v "${PRECOMMIT_MEMCACHED_SERVER:-memcached}" 2>/dev/null || true)"

# Advisory per-area wall budget (never changes the exit code). $1 = the @area
# key (as in the map), $2 = wall seconds ("?" = unknown). One awk per @area
# group, none per test. Budget file (TSV, '#' comments):
#   area <TAB> budget_s <TAB> measured_s <TAB> date <TAB> runner/env note
area_budget_report() {
    local key="$1" wall="$2" _k bud meas day file="${PRECOMMIT_AREA_BUDGETS:-$HERE/precommit-area-budgets.tsv}" out st
    local label="${file#"$ROOT"/}"
    if [ "$wall" = "?" ]; then
        echo "precommit-tests: note area $key wall unknown (no EPOCHREALTIME); budget not checked" >&2
        return 0
    fi
    if [ ! -r "$file" ]; then
        echo "precommit-tests: WARN area budget file not readable: $label; area $key wall ${wall}s not checked (advisory)" >&2
        return 0
    fi
    out="$(awk -F'\t' -v a="$key" -v w="$wall" '
        /^[[:space:]]*(#|$)/ { next }
        { if (NF < 2 || $1 == "" || $2 !~ /^[0-9]+$/) { bad = bad (bad == "" ? "" : ",") NR; next }
          if ($1 == a && !found) { found = 1; b = $2; m = ($3 == "" ? "?" : $3); d = ($4 == "" ? "?" : $4) } }
        END {
            if (bad != "") print "BAD " bad
            if (!found) print "NONE"
            else print (w + 0 > b + 0 ? "OVER " : "OK ") b " " m " " d
        }' "$file" 2>/dev/null)" || out=""
    [ -n "$out" ] || { echo "precommit-tests: WARN area budget file unreadable: $label; area $key wall ${wall}s not checked (advisory)" >&2; return 0; }
    while IFS= read -r st; do
        case "$st" in
            "BAD "*) echo "precommit-tests: WARN malformed area budget row(s) at line ${st#BAD } of $label (ignored; advisory)" >&2 ;;
            NONE) echo "precommit-tests: note area $key wall ${wall}s has no budget row in $label (advisory; see CONTRIBUTING.md to add one)" >&2 ;;
            OVER*)
                read -r _k bud meas day <<<"$st"
                echo "precommit-tests: WARN area $key wall ${wall}s exceeds budget ${bud}s (source $label, measured ${meas:-?}s on ${day:-?}; advisory, exit code unchanged; never narrow mappings or drop tests, re-measure per CONTRIBUTING.md)" >&2 ;;
            OK*)
                read -r _k bud _ <<<"$st"
                echo "precommit-tests: area $key wall ${wall}s within budget ${bud}s" ;;
        esac
    done <<<"$out"
    return 0
}

# The first module source or `config` newer than file $1; empty when none is.
stale_source() {
    find "$ROOT/src" "$ROOT/config" -maxdepth 1 \( -name '*.c' -o -name '*.h' -o -name config \) \
        -newer "$1" 2>/dev/null | head -1
}

# Echo a reason and return non-zero when an @area group cannot give a truthful
# result: 1 = missing tool (loud SKIP, FAIL under require), 2 = stale build
# (always FAIL: a build older than the sources it tests fails on the NEW
# behaviour (a pre-preset build 404s `servarr`) or skips, and the fix is a
# rebuild, never a skip).
area_ok() {
    local a ref stale l2=0
    ref="${MODULE:-$NGX_OBJS/nginx}"
    for a in ${1#@area }; do
        [ -n "$(area_l2_tests "$a" | head -1)" ] && l2=1
    done
    stale="$(stale_source "$ref")"
    if [ -n "$stale" ]; then
        echo "stale build: ${stale#"$ROOT"/} is newer than ${ref#"$ROOT"/}; rebuild with ci/tools/ci-build.sh"
        return 2
    fi
    if [ "$l2" = 1 ]; then
        [ -x "$REDIS_BIN" ] || { echo "an L2 test is selected but redis-server is not available (set PRECOMMIT_REDIS_SERVER)"; return 1; }
        [ -x "$MC_BIN" ] || { echo "an L2 test is selected but memcached is not available (set PRECOMMIT_MEMCACHED_SERVER)"; return 1; }
    fi
    return 0
}

# Same contract as area_ok, for the @prober row.
prober_ok() {
    local ref stale
    ref="${MODULE:-$NGX_OBJS/nginx}"
    stale="$(stale_source "$ref")"
    if [ -n "$stale" ]; then
        echo "stale build: ${stale#"$ROOT"/} is newer than ${ref#"$ROOT"/}; rebuild with ci/tools/testkit-stage.sh"
        return 2
    fi
    [ -x "$TESTKIT/ci/prober/run-scenario.sh" ] \
        || { echo "no nginx-module-testkit checkout at $TESTKIT (set TESTKIT_ROOT)"; return 1; }
    # The scenarios look these up on PATH themselves; PRECOMMIT_REDIS_SERVER
    # only reaches run_named.py.
    local tool
    for tool in redis-server redis-cli; do
        command -v "$tool" >/dev/null 2>&1 \
            || { echo "$tool is not on PATH; the prober scenarios need it"; return 1; }
    done
    return 0
}

# The plain scenario list CI runs on a pull request, against the testkit build.
run_prober() (
    cd "$ROOT" || exit 1
    # shellcheck source=ci/tools/testkit-scenarios.sh
    . ci/tools/testkit-scenarios.sh || exit 1
    BUILD_ROOT="$(dirname "$NGX_DIR")" TESTKIT_ROOT="$TESTKIT" ci/tools/testkit-run.sh \
        --version "$NGINX_VERSION" --port "$PORT" -- "${TESTKIT_SCENARIOS_PLAIN[@]}"
)

# Preflight a `needs` value for command $2; echo a reason and return 1 when unmet.
need_ok() {
    case "$1" in
        none) return 0 ;;
        build) [ -n "$NGX_DIR" ] || { echo "no configured PLAIN nginx build under $BUILD_DIR (build with ci/tools/ci-build.sh; a -testkit build does not satisfy it)"; return 1; } ;;
        testkit) if [ "${2:-}" = "@prober" ] && [ -z "$NGX_DIR" ]; then
                     echo "no plain testkit stage nginx-<version>-testkit under $BUILD_DIR (build with ci/tools/testkit-stage.sh; an instrumented stage does not satisfy it)"
                     return 1
                 fi
                 [ -n "$NGX_DIR" ] || { echo "no configured TESTKIT nginx build under $BUILD_DIR (a nginx-*-testkit dir or one with ngx_http_test_ref_module.so; a plain build does not satisfy it)"; return 1; } ;;
        clang) command -v clang >/dev/null 2>&1 || { echo "clang not on PATH"; return 1; } ;;
        *) echo "unknown needs value '$1' in map"; return 1 ;;
    esac
}

# Names of shard $1 of $2 from the list that follows: test i goes to shard
# i mod $2, in list order (deterministic; every name lands in exactly one shard).
shard_names() {
    local s="$1" k="$2" i=0 n
    shift 2
    for n in "$@"; do
        [ $((i % k)) -eq "$s" ] && printf '%s\n' "$n"
        i=$((i + 1))
    done
    return 0
}

# EPOCHREALTIME with a "." decimal separator whatever LC_NUMERIC says; empty
# before bash 5.0 (the wall time then prints as "?").
now() {
    local t="${EPOCHREALTIME:-}"
    printf '%s' "${t/,/.}"
}

# Run the named tests of one @area group: one run_named.py, or up to $SHARDS
# in parallel, each on its own port band with its own fixtures (run_named.py
# makes its own TemporaryDirectory, under a per-shard TMPDIR inside $PCT_TMP;
# SHARDS=1 runs in the foreground and is never force-stopped by cleanup).
# Shard output is buffered and replayed in
# shard order so the log stays readable and deterministic; each summary line
# carries the shard's wall time (bash >= 5.1 `wait -n -p`; "?" on older bash).
# Reads srv/faultflag from run_one.
run_area() {
    local k="$SHARDS" s n p r rc=0 first passed t0 fin wall total cnt sn=() shard_lists=() pending=() left=()
    local -A rc_of=() end_of=()
    [ "$k" -le "$#" ] || k="$#"
    if [ "$k" -le 1 ]; then
        python3 ci/tools/run_named.py --nginx-binary "$NGX_OBJS/nginx" \
            ${MODULE_ARG[@]+"${MODULE_ARG[@]}"} --port "$PORT" ${srv[@]+"${srv[@]}"} \
            ${faultflag[@]+"${faultflag[@]}"} "$@"
        return
    fi
    # Prepare every shard (name partition and TMPDIR) before launching any
    # runner, and verify the partition covers exactly the selected tests: a
    # failed or short write must never drop tests from a shard that then
    # reports PASS, nor start a runner whose TemporaryDirectory falls back
    # outside $PCT_TMP. On failure nothing has been launched.
    total=0
    for ((s = 0; s < k; s++)); do
        # The shard's TemporaryDirectory fixture tree lives under $PCT_TMP so a
        # forcibly stopped shard (SIGTERM/SIGKILL skips its teardown) cannot
        # leak it: the EXIT trap's rm -rf of $PCT_TMP reaches it. No fixture
        # binds a unix socket (loopback TCP only), so the deeper path has no
        # 107-byte sun_path limit to hit.
        shard_lists[s]="$(shard_names "$s" "$k" "$@")"
        # k <= $# makes every shard non-empty; an empty list would read as one
        # empty element through the here-string, so refuse it explicitly.
        if [ -z "${shard_lists[s]}" ]; then
            echo "precommit-tests: shard $((s + 1))/$k has no tests; no shard was started" >&2
            return 1
        fi
        mapfile -t sn <<<"${shard_lists[s]}"
        cnt=${#sn[@]}
        if ! printf '%s\n' "${sn[@]}" >"$PCT_TMP/shard.$s.names" 2>/dev/null \
            || [ "$(wc -l <"$PCT_TMP/shard.$s.names" 2>/dev/null || echo -1)" -ne "$cnt" ] \
            || ! mkdir -p "$PCT_TMP/shard.$s.tmp" 2>/dev/null \
            || [ ! -d "$PCT_TMP/shard.$s.tmp" ]; then
            echo "precommit-tests: cannot prepare shard $((s + 1))/$k under $PCT_TMP; no shard was started" >&2
            return 1
        fi
        total=$((total + cnt))
    done
    if [ "$total" -ne "$#" ]; then
        echo "precommit-tests: shard preparation covers $total of $# selected tests; no shard was started" >&2
        return 1
    fi
    # An earlier group's captured shard output is stale: remove it before any
    # launch so an interrupt replays only this group's stderr (a shard not yet
    # launched must not show a previous group's log).
    rm -f "${PCT_TMP:?}"/shard.*.out "${PCT_TMP:?}"/shard.*.err 2>/dev/null
    t0="$(now)"
    for ((s = 0; s < k; s++)); do
        mapfile -t sn <<<"${shard_lists[s]}"
        TMPDIR="$PCT_TMP/shard.$s.tmp" PRECOMMIT_SHARD_TMP="$PCT_TMP/shard.$s.tmp" PYTHONUNBUFFERED=1 "${UNIGNORE[@]}" python3 ci/tools/run_named.py --nginx-binary "$NGX_OBJS/nginx" \
            ${MODULE_ARG[@]+"${MODULE_ARG[@]}"} --port "$((PORT + PORT_BAND * s))" \
            ${srv[@]+"${srv[@]}"} ${faultflag[@]+"${faultflag[@]}"} "${sn[@]}" \
            >"$PCT_TMP/shard.$s.out" 2>"$PCT_TMP/shard.$s.err" &
        SHARD_PIDS+=("$!")
    done
    if ((BASH_VERSINFO[0] > 5 || (BASH_VERSINFO[0] == 5 && BASH_VERSINFO[1] >= 1))); then
        pending=("${SHARD_PIDS[@]}")
        while [ "${#pending[@]}" -gt 0 ]; do
            fin=""
            wait -n -p fin "${pending[@]}"
            r=$?
            # No pid back means nothing left to reap; take the rest one by one.
            [ -n "${fin:-}" ] || break
            rc_of[$fin]="$r"
            SHARD_REAPED[$fin]=1
            end_of[$fin]="$(now)"
            left=()
            for s in "${pending[@]}"; do [ "$s" = "$fin" ] || left+=("$s"); done
            pending=("${left[@]}")
        done
    fi
    for s in "${SHARD_PIDS[@]}"; do
        if [ -z "${rc_of[$s]:-}" ]; then
            wait "$s"
            rc_of[$s]="$?"
            SHARD_REAPED[$s]=1
        fi
    done
    for ((s = 0; s < k; s++)); do
        fin="${SHARD_PIDS[$s]}"
        r="${rc_of[$fin]}"
        wall="?"
        [ -z "${end_of[$fin]:-}" ] || wall="$(awk -v a="$t0" -v b="${end_of[$fin]}" 'BEGIN { printf "%.1fs", b - a }')"
        p=$((PORT + PORT_BAND * s))
        n=$(wc -l <"$PCT_TMP/shard.$s.names")
        cat "$PCT_TMP/shard.$s.out"
        cat "$PCT_TMP/shard.$s.err" >&2
        if [ "$r" -eq 0 ]; then
            echo "precommit-tests: shard $((s + 1))/$k PASS ($n tests, $wall, ports $p-$((p + PORT_BAND - 1)))"
            continue
        fi
        rc=1
        sed -n 's/^PASS //p' "$PCT_TMP/shard.$s.out" >"$PCT_TMP/shard.$s.passed"
        first="$(grep -vxF -f "$PCT_TMP/shard.$s.passed" "$PCT_TMP/shard.$s.names" | head -1)"
        passed=$(wc -l <"$PCT_TMP/shard.$s.passed")
        if [ -n "$first" ]; then
            echo "precommit-tests: FAIL shard $((s + 1))/$k (rc $r, $wall, ports $p-$((p + PORT_BAND - 1))): $first did not pass ($passed/$n passed before it)" >&2
        else
            echo "precommit-tests: FAIL shard $((s + 1))/$k (rc $r, $wall, ports $p-$((p + PORT_BAND - 1))): all $n tests passed, then teardown/log check failed" >&2
        fi
    done
    # Every leader is reaped, but a leader that died by SIGKILL/SIGTERM/OOM can
    # leave group members (a fixture server) running with nothing for the EXIT
    # trap to signal once the pids are cleared. Escalate any group that still has
    # a live member; empty groups are left alone. Group-only: a reaped leader's
    # plain pid may have been recycled by an unrelated process.
    shards_wait 1 || {
        shards_signal INT
        shards_wait 50 || shards_signal TERM
        shards_wait 20 || shards_signal KILL
        shards_wait 20 || true
    }
    SHARD_PIDS=()
    SHARD_REAPED=()
    return "$rc"
}

# The warning-baseline gate for staged C changes. Same auto/require contract as
# the other rows: a gate that cannot run prints one explicit SKIP line (FAIL
# under PRECOMMIT_TESTS=require); a new warning always fails. Returns 0 or 1 and
# counts a SKIP in $skipped (this runs in the main shell, not a subshell).
warning_baseline() {
    local gate="$ROOT/ci/tools/warning_baseline_gate.py" base="$ROOT/ci/tools/warning-baseline.json"
    local db="" cand out grc why
    for cand in "$BUILD_DIR/compile_commands.json" "$ROOT/compile_commands.json"; do
        if [ -f "$cand" ]; then db="$cand"; break; fi
    done
    why=""
    if [ -z "$db" ]; then
        why="no compile_commands.json under $BUILD_DIR or $ROOT (capture one with CT_COMPILE_COMMANDS_DIR and ci/tools/record_compile.py --merge)"
    elif [ ! -f "$gate" ] || [ ! -f "$base" ]; then
        why="gate or baseline missing (ci/tools/warning_baseline_gate.py, ci/tools/warning-baseline.json)"
    else
        out="$(python3 "$gate" "$ROOT" "$db" "$base" 2>&1)"
        grc=$?
        case "$grc" in
            0) printf 'precommit-tests: warning-baseline %s\n' "$(printf '%s\n' "$out" | tail -1)"; return 0 ;;
            1)
                # Exit 1 is a verdict only when the gate printed one. A crash
                # (uncaught exception) also exits 1 with a traceback and no
                # verdict: that is "cannot run", never a new warning.
                if grep -q '^Traceback (most recent call last)' <<<"$out"; then
                    why="gate crashed (exit 1): $(printf '%s\n' "$out" | tail -1)"
                else
                    printf '%s\n' "$out" >&2
                    return 1
                fi ;;
            *) why="gate exit $grc: $(printf '%s\n' "$out" | tail -1)" ;;
        esac
    fi
    if [ "$MODE" = require ]; then
        echo "precommit-tests: FAIL (PRECOMMIT_TESTS=require): warning-baseline cannot run: $why" >&2
        return 1
    fi
    echo "precommit-tests: SKIP warning-baseline: $why" >&2
    skipped=$((skipped + 1))
    return 0
}

run_one() {
    local cmd="$1" a n names=() all=() l2=() srv=() kept=() faultflag=() old_pahole_skip
    cd "$ROOT" || return 1
    case "$cmd" in
        "@area "*)
            for a in ${cmd#@area }; do
                area_tests "$a" >"$PCT_TMP/names" || return 1
                mapfile -t names <"$PCT_TMP/names"
                [ "${#names[@]}" -gt 0 ] || { echo "area $a has no tests" >&2; return 1; }
                all+=("${names[@]}")
                area_l2_tests "$a" >"$PCT_TMP/l2names" || return 1
                mapfile -t names <"$PCT_TMP/l2names"
                [ "${#names[@]}" -eq 0 ] || l2+=("${names[@]}")
            done
            # L2-needing tests take redis*/mc fixtures that run_named.py only
            # builds when told where the servers are; without them the fixture
            # is None and the test crashes on it. Same flags CI passes.
            [ "${#l2[@]}" -eq 0 ] || srv=(--redis-server "$REDIS_BIN" --memcached-server "$MC_BIN")
            if [ "$HAS_FAULTS" = 1 ]; then
                faultflag=(--fault-injection)
            else
                fault_only_names >"$PCT_TMP/gated" || { echo "precommit-tests: cannot derive the fault-only test set (see fault_only_tests.py)" >&2; return 1; }
                for n in "${all[@]}"; do
                    if grep -qxF -- "$n" "$PCT_TMP/gated"; then
                        echo "precommit-tests: SKIP fault-only $n (build lacks NGX_HTTP_CACHE_TURBO_TEST_FAULTS; the full suite gates it the same way)"
                    else
                        kept+=("$n")
                    fi
                done
                all=("${kept[@]}")
                [ "${#all[@]}" -gt 0 ] || { echo "precommit-tests: every test of @area ${cmd#@area } is fault-only; nothing runs on this build"; return 0; }
            fi
            # HTTP/2 arms need http_v2 in the build: loud SKIP each in auto mode,
            # FAIL under require (a skipped arm must never look like coverage).
            if [ "$HAS_H2" != 1 ]; then
                : >"$PCT_TMP/h2gated"
                # Only tests still selected count: one the fault gate above
                # already dropped (loudly) must not also fail require here.
                for a in ${cmd#@area }; do h2_only_names "$a"; done >"$PCT_TMP/h2all"
                for n in "${all[@]}"; do
                    grep -qxF -- "$n" "$PCT_TMP/h2all" && echo "$n" >>"$PCT_TMP/h2gated"
                done
                if [ -s "$PCT_TMP/h2gated" ]; then
                    if [ "$MODE" = require ]; then
                        echo "precommit-tests: FAIL (PRECOMMIT_TESTS=require): build lacks --with-http_v2_module; $(wc -l <"$PCT_TMP/h2gated") HTTP/2 test(s) of @area ${cmd#@area } cannot run (first: $(head -1 "$PCT_TMP/h2gated"))" >&2
                        return 1
                    fi
                    kept=()
                    for n in "${all[@]}"; do
                        if grep -qxF -- "$n" "$PCT_TMP/h2gated"; then
                            echo "precommit-tests: *** SKIP *** (NOT RUN) http2-only $n (build lacks --with-http_v2_module; rebuild with HTTP/2 to run it)"
                        else
                            kept+=("$n")
                        fi
                    done
                    all=("${kept[@]}")
                    [ "${#all[@]}" -gt 0 ] || { echo "precommit-tests: every test of @area ${cmd#@area } is http2-only; nothing runs on this build"; return 0; }
                fi
            fi
            run_area "${all[@]}" ;;
        "@make-check")
            # An old host pahole may SKIP the layout check, except under
            # PRECOMMIT_TESTS=require where it must stay a FAIL.
            old_pahole_skip=1
            [ "$MODE" != require ] || old_pahole_skip=""
            make -C ci/tests/unit --no-print-directory check \
                NGINX_SRC="$NGX_SRC" NGINX_OBJS="$NGX_OBJS" \
                SHM_PAHOLE_OLD_TOOL_SKIP="$old_pahole_skip" ;;
        *) # The command is reviewed map text; run it as a script file, not as
           # an interpolated string for a nested shell.
           printf '%s\n' "$cmd" >"$PCT_TMP/cmd.sh"
           bash "$PCT_TMP/cmd.sh" ;;
    esac
}

dry_describe() {
    local cmd="$1" a n f
    case "$cmd" in
        "@area "*)
            for a in ${cmd#@area }; do
                n=$(area_tests "$a" | wc -l)
                if f="$(fault_only_names 2>/dev/null)"; then
                    printf '%s\n' "$f" >"$PCT_TMP/dry-gated"
                    f=$(area_tests "$a" | grep -cxF -f "$PCT_TMP/dry-gated")
                else
                    f="?"
                fi
                echo "run_named.py ci/tools/areas/$a.py ($n tests, fault-only=$f gated on build capability)"
            done
            printf '  shards [%s]: up to %s parallel run_named.py (test i -> shard i mod %s), ports %s-%s\n' \
                "${cmd#@area }" "$SHARDS" "$SHARDS" "$PORT" "$PORT_HI" ;;
        "@warning-baseline")
            echo "warning_baseline_gate.py over compile_commands.json (SKIP when none; FAIL under require)" ;;
        "@prober")
            echo "testkit-run.sh: TESTKIT_SCENARIOS_PLAIN, port $PORT, testkit $TESTKIT" ;;
        *) echo "$cmd" ;;
    esac
}

rc=0
skipped=0
for row in "${SEL[@]}"; do
    needs="${row%%$'\t'*}"
    cmd="${row#*$'\t'}"
    select_build "$needs" "$cmd"
    if [ "$DRY" = 1 ]; then
        printf 'PLAN [%s] %s\n' "$needs" "$(dry_describe "$cmd")"
        case "$needs" in
            build|testkit)
                none_msg="none: row would SKIP/FAIL"
                printf '  build [%s]: %s\n' "$needs" "${NGX_DIR:-$none_msg}" ;;
        esac
        continue
    fi
    if ! why="$(need_ok "$needs" "$cmd")"; then
        if [ "$MODE" = require ]; then
            echo "precommit-tests: FAIL (PRECOMMIT_TESTS=require): $why; needed by: $cmd" >&2
            rc=1
        elif [ "$BUILD_EXPLICIT" = 1 ] && { [ "$needs" = build ] || [ "$needs" = testkit ]; }; then
            echo "precommit-tests: FAIL (explicit PRECOMMIT_BUILD_DIR): $why; needed by: $cmd" >&2
            rc=1
        else
            echo "precommit-tests: *** SKIP *** (NOT RUN): $why; needed by: $cmd" >&2
            skipped=$((skipped + 1))
        fi
        continue
    fi
    case "$cmd" in
        "@warning-baseline")
            echo "precommit-tests: RUN $cmd"
            warning_baseline || { echo "precommit-tests: FAIL: $cmd" >&2; rc=1; }
            continue ;;
        "@area "*|"@prober")
            if [ "$cmd" = "@prober" ]; then
                why="$(prober_ok)"; aok=$?
            else
                why="$(area_ok "$cmd")"; aok=$?
            fi
            if [ "$aok" -ne 0 ]; then
                if [ "$aok" = 2 ]; then
                    echo "precommit-tests: FAIL (stale build): $why; needed by: $cmd" >&2
                    rc=1
                elif [ "$MODE" = require ]; then
                    echo "precommit-tests: FAIL (PRECOMMIT_TESTS=require): $why; needed by: $cmd" >&2
                    rc=1
                else
                    echo "precommit-tests: *** SKIP *** (NOT RUN): $why; needed by: $cmd" >&2
                    skipped=$((skipped + 1))
                fi
                continue
            fi ;;
    esac
    echo "precommit-tests: RUN $cmd"
    area_t0="$(now)"
    if [ "$cmd" = "@prober" ]; then
        run_prober || { echo "precommit-tests: FAIL: $cmd" >&2; rc=1; }
    elif ! run_one "$cmd"; then
        echo "precommit-tests: FAIL: $cmd" >&2
        rc=1
    fi
    case "$cmd" in
        "@area "*)
            area_wall="?"
            [ -z "$area_t0" ] || [ -z "$(now)" ] || area_wall="$(awk -v a="$area_t0" -v b="$(now)" 'BEGIN { printf "%.3f", b - a }')"
            area_budget_report "${cmd#@area }" "$area_wall" ;;
    esac
done

[ "$skipped" -eq 0 ] || echo "precommit-tests: *** $skipped selected test group(s) SKIPPED -- coverage NOT provided ***" >&2
exit "$rc"
