#!/usr/bin/env bash
#
# Measure gcov line+branch coverage of the cache-turbo MODULE sources by
# running the full runtime suite against a gcov-instrumented nginx.
#
#   ci/tools/coverage.sh [flavor] [version]
#     flavor : nginx | angie   (default nginx)
#     version: upstream version (default .github/versions.env NGINX_VERSION)
#
# Steps:
#   1. ci-build.sh <flavor> <version> coverage  -> instrumented .so + binary,
#      .gcno emitted under objs/addon/src/.
#   2. run test_runtime.py (the full suite: L2 redis+memcached + fault
#      injection) against that binary. nginx flushes .gcda on graceful SIGTERM
#      exit, so every worker's arcs land next to the .gcno.
#   3. gcovr over objs/addon/src, filtered to the module's own src/ tree only
#      (nginx core objects are instrumented too but are not our coverage target).
#
# Env:
#   COVERAGE_FAIL_UNDER  - if set, gcovr exits non-zero below this line %.
#                          Unset by default: this is a REPORT, not a gate (the
#                          repo policy is meaningful tests over a % threshold,
#                          see feedback-coverage-badge-vs-test-integrity). CI
#                          uploads the HTML/summary; it does not fail on a number.
#   REDIS_SERVER / MEMCACHED_SERVER - binary paths (default /usr/bin/...).
#   COVERAGE_OUT         - output dir (default coverage-report under the module).
#   TESTKIT_ROOT         - when set, also stage nginx-module-testkit coverage,
#                          run the canonical scenario matrix, and publish
#                          prober-only plus merged runtime+prober reports.
#   TEST_BASE_PORT       - base port handed to test_runtime.py --port (default
#                          18880, the suite's own default). CI sets this to a
#                          band exclusive to the coverage job so it cannot
#                          collide with another runtime-bearing job on the
#                          same shared self-hosted runner (AUD-CIPORT1).
#   CT_COVERAGE_PLAN / CT_COVERAGE_CAPTURE - opt-in predeclared capture plan
#                          and absent output directory. Requires all three
#                          profiles (TESTKIT_ROOT). This records provenance;
#                          independent seal acceptance and baseline qualification
#                          remain separate. Default report behavior is unchanged.
#
set -euo pipefail

MODULE_DIR="$PWD"
# shellcheck source=ci/tools/versions-env.sh
. "$MODULE_DIR/ci/tools/versions-env.sh"
load_versions_env "$MODULE_DIR/.github/versions.env"

if ! command -v gcovr >/dev/null 2>&1; then
    echo "coverage: gcovr is required" >&2
    exit 2
fi
GCOVR_MAJOR="$(gcovr --version | awk 'NR == 1 { split($2, v, "."); print v[1] }')"
if [ -z "$GCOVR_MAJOR" ] || [ "$GCOVR_MAJOR" -lt 7 ]; then
    echo "coverage: gcovr >= 7 is required for GCC 14 gcov output" >&2
    exit 2
fi

FLAVOR="${1:-nginx}"
VERSION="${2:-${NGINX_VERSION:-1.31.1}}"
ROOT="${BUILD_ROOT:-$PWD/.build}"
DIR="${FLAVOR}-${VERSION}"
OBJDIR="$ROOT/$DIR/objs"
ADDON="$OBJDIR/addon/src"
OUT="${COVERAGE_OUT:-$MODULE_DIR/coverage-report}"
REDIS_SERVER="${REDIS_SERVER:-/usr/bin/redis-server}"
MEMCACHED_SERVER="${MEMCACHED_SERVER:-/usr/bin/memcached}"
TEST_BASE_PORT="${TEST_BASE_PORT:-18880}"

CAPTURE_ACTIVE=0
CAPTURE_TOOL="$MODULE_DIR/ci/coverage/gate/capture.py"
if [ -n "${CT_COVERAGE_PLAN:-}${CT_COVERAGE_CAPTURE:-}" ]; then
    if [ -z "${CT_COVERAGE_PLAN:-}" ] || [ -z "${CT_COVERAGE_CAPTURE:-}" ] || [ -z "${TESTKIT_ROOT:-}" ]; then
        echo "coverage: capture requires plan, fresh output directory and TESTKIT_ROOT" >&2
        exit 2
    fi
    # nginx configure re-parses --with-cc through eval "/bin/sh -c ...", so
    # CC="$CT_COVERAGE_CAPTURE/bin/compiler" must not need shell quoting.
    # Reject before start creates any file (spaces and metacharacters alike).
    case "$CT_COVERAGE_CAPTURE" in
        *[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@%+=:,./-]*)
            echo "coverage: capture directory must not need shell quoting (nginx configure re-parses CC)" >&2
            exit 2
            ;;
    esac
    env -u OPENROUTER_API_KEY PYTHONDONTWRITEBYTECODE=1 python3 "$CAPTURE_TOOL" start \
        "$CT_COVERAGE_PLAN" "$CT_COVERAGE_CAPTURE"
    export CT_COVERAGE_PHASE=runtime CT_NO_CCACHE=1 PYTHONDONTWRITEBYTECODE=1
    export CT_COVERAGE_CONFIGURE_HOOK=1
    export CC="$CT_COVERAGE_CAPTURE/bin/compiler"
    CAPTURE_ACTIVE=1
fi

capture_run() {
    local identifier="$1"
    shift
    if [ "$CAPTURE_ACTIVE" -eq 1 ]; then
        env -u OPENROUTER_API_KEY python3 "$CAPTURE_TOOL" execute \
            "$CT_COVERAGE_CAPTURE" "$identifier" -- "$@"
    else
        "$@"
    fi
}

capture_checkpoint() {
    if [ "$CAPTURE_ACTIVE" -eq 1 ]; then
        env -u OPENROUTER_API_KEY python3 "$CAPTURE_TOOL" checkpoint "$CT_COVERAGE_CAPTURE" "$1"
    fi
}

capture_report() {
    if [ "$CAPTURE_ACTIVE" -eq 1 ]; then
        env -u OPENROUTER_API_KEY python3 "$CAPTURE_TOOL" report "$CT_COVERAGE_CAPTURE" "$@"
    else
        gcovr "$@"
    fi
}

# 1. instrumented build
capture_run runtime-build bash "$MODULE_DIR/ci/tools/ci-build.sh" "$FLAVOR" "$VERSION" coverage

if [ ! -d "$ADDON" ]; then
    echo "coverage: no instrumented module objects at $ADDON" >&2
    exit 1
fi

# Fresh counters: drop any .gcda from a previous run so the report reflects
# THIS suite only.
find "$ADDON" -name '*.gcda' -delete 2>/dev/null || true

# 2. run the full runtime suite against the instrumented binary. Faults on so
# the fault-injection paths are exercised and counted. TEST_NGINX_TIMEOUT must
# be generous or clean tests "fail" on slow instrumented seeding.
export TEST_NGINX_TIMEOUT="${TEST_NGINX_TIMEOUT:-30}"
capture_run runtime-tests python3 "$MODULE_DIR/ci/tools/test_runtime.py" \
    --nginx-binary "$OBJDIR/$([ "$FLAVOR" = angie ] && echo angie || echo nginx)" \
    --module "$OBJDIR/ngx_http_cache_turbo_module.so" \
    --redis-server "$REDIS_SERVER" \
    --memcached-server "$MEMCACHED_SERVER" \
    --port "$TEST_BASE_PORT" \
    --fault-injection

# 2b. extracted production-slice unit tests cover boundary/error paths the HTTP
# suite cannot drive deterministically. COVERAGE=1 emits their instrumented
# objects under ci/tests/unit, separate from the booted-nginx object tree.
UNIT_DIR="$MODULE_DIR/ci/tests/unit"
if [ "$CAPTURE_ACTIVE" -eq 1 ]; then
    export CT_COVERAGE_PHASE=unit
    export STATS_NEGOTIATE_TEST_OUT="${STATS_NEGOTIATE_TEST_OUT:-$UNIT_DIR/capture-negotiate}"
    export STATS_ADAPTER_TEST_OUT="${STATS_ADAPTER_TEST_OUT:-$UNIT_DIR/capture-adapter}"
    export CAPACITY_TEST_OUT="${CAPACITY_TEST_OUT:-$UNIT_DIR/stats-capacity-coverage}"
    export STATS_TEST_OUT="${STATS_TEST_OUT:-$UNIT_DIR/stats-schema-coverage}"
    export REGISTRY_TEST_OUT="${REGISTRY_TEST_OUT:-$UNIT_DIR/capture-registry}"
    export VHOST_CACHE_TEST_OUT="${VHOST_CACHE_TEST_OUT:-$UNIT_DIR/capture-cache}"
    export NGINX_SRC="${NGINX_SRC:-$ROOT/$DIR/src}"
    export NGINX_OBJS="${NGINX_OBJS:-$OBJDIR}"
    # Validate against the admitted plan, before counters or driver outputs are
    # touched. Witness drivers retain files without gaining coverage credit.
    env -u OPENROUTER_API_KEY python3 - "$CAPTURE_TOOL" "$CT_COVERAGE_CAPTURE" "$MODULE_DIR" "$ROOT/$DIR" "$OUT" <<'PY'
import importlib.util
import os
import shutil
import sys

spec = importlib.util.spec_from_file_location("unit_capture", sys.argv[1])
capture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capture)
directory, state = capture._state(sys.argv[2])
plan = state["plan"]
root, tree, out = map(capture._path, sys.argv[3:])
unit = capture._path(str(root / "ci/tests/unit"))
if plan["source_root"] != str(root):
    raise SystemExit("coverage: unit source root differs from plan")
runtime, profile, _testkit = plan["profiles"]
configure = runtime.get("configure")
if configure is None or configure["directory"] != str(tree):
    raise SystemExit("coverage: unit requires fresh runtime configure tree")
capture._configured(directory, plan, "runtime")
if (
    os.environ.get("NGINX_SRC") != str(tree / "src")
    or os.environ.get("NGINX_OBJS") != str(tree / "objs")
    or not (tree / "src").is_dir()
    or not (tree / "objs/ngx_auto_config.h").is_file()
):
    raise SystemExit("coverage: unit requires fresh SHM source and auto-config")
includes = [
    "-I" + str(tree / p) for p in ("src/core", "src/event", "src/os/unix", "objs")
]
builds = profile.get("build_inputs", [])
if {entry["output"] for entry in builds} != {
    str(unit / p) for p in ("layout_check.o", "ngx_rbtree.san.o")
}:
    raise SystemExit("coverage: unit requires both fresh SHM build inputs")
for entry in builds:
    if [arg for arg in entry["arguments"] if arg.startswith("-I")] != includes:
        raise SystemExit("coverage: unit SHM include roots differ from fresh tree")
if os.environ.get("UNIT_WIDTH_ONLY", "0") != "0":
    raise SystemExit("coverage: UNIT_WIDTH_ONLY cannot capture complete units")
# Same default as run.sh: unset and empty BLOB_CC both mean clang.
if not shutil.which(os.environ.get("BLOB_CC") or "clang"):
    raise SystemExit("coverage: complete units require an available BLOB compiler")
flags = "-m32" if plan["platform"] == "unix32" else ""
for name, value in os.environ.items():
    if (
        (name in ("CFLAGS", "LDFLAGS", "GCOV_PREFIX", "GCOV_PREFIX_STRIP") and value)
        or (name == "UNIT_CFLAGS" and value != flags)
        or name.startswith("CTRL_")
        or name.endswith(("_CASE", "_MUTATION"))
        or name
        in (
            "STATS_ADAPTER_ADMIN_SOURCE",
            "STATS_ADAPTER_MODULE_SOURCE",
            "NGX_SRC",
            "EXTRACTOR",
        )
    ):
        raise SystemExit("coverage: unsupported unit capture environment: " + name)
if os.environ.get("UNIT_CFLAGS", "") != flags:
    raise SystemExit("coverage: unit ABI flags differ from plan")
hooks = (
    ("STATS_NEGOTIATE_TEST_OUT", "capture-negotiate", "test_stats_negotiate"),
    ("STATS_ADAPTER_TEST_OUT", "capture-adapter", "test_stats_adapter"),
    ("CAPACITY_TEST_OUT", "stats-capacity-coverage", "test_stats_capacity"),
    ("STATS_TEST_OUT", "stats-schema-coverage", "test_stats_schema"),
    ("REGISTRY_TEST_OUT", "capture-registry", "test_stats_vhost_registry"),
    ("VHOST_CACHE_TEST_OUT", "capture-cache", "test_stats_vhost_cache"),
)
inputs = {item["path"] for item in plan["inputs"]}
for index, (variable, basename, driver) in enumerate(hooks):
    destination = capture._path(os.environ.get(variable, ""))
    if destination != unit / basename or destination.exists():
        raise SystemExit(
            "coverage: retained unit output must be exact, fresh and inside scan root: "
            + variable
        )
    if not {str(unit / (driver + suffix)) for suffix in (".py", ".c")} <= inputs:
        raise SystemExit("coverage: unit driver omitted from static inputs: " + driver)
    if index < 4:
        matches = [
            entry
            for entry in profile["compiles"]
            if entry["source"] == str(unit / (driver + ".c"))
        ]
        if (
            len(matches) != 1
            or matches[0]["output"] != str(destination / driver)
            or matches[0]["arguments"].count("-o") != 1
            or matches[0]["arguments"][-1] == "-o"
            or matches[0]["arguments"][matches[0]["arguments"].index("-o") + 1]
            != matches[0]["output"]
        ):
            raise SystemExit(
                "coverage: retained unit output differs from plan: " + variable
            )
        if any(
            capture._path(matches[0][key]).parent != destination
            for key in ("notes", "counters")
        ):
            raise SystemExit(
                "coverage: retained unit notes/counters outside output directory"
            )
expected_steps = [
    {"id": "unit-tests", "argv": ["bash", str(unit / "run.sh")]},
    {
        "id": "unit-stats-control",
        "argv": ["python3", str(unit / "test_stats_coverage.py")],
    },
    {
        "id": "unit-capacity-control",
        "argv": ["python3", str(unit / "test_capacity_coverage.py")],
    },
]
if profile["steps"] != expected_steps:
    raise SystemExit("coverage: unit selected commands differ from wrapper")
expected_report = [
    str(unit),
    "--root",
    str(root),
    "--filter",
    str(root / "src") + "/",
    "--object-directory",
    str(unit),
    "--gcov-ignore-errors=all",
    "--merge-mode-functions=merge-use-line-min",
    "--branches",
    "--decisions",
    "--print-summary",
    "--html-details",
    str(out / "unit/index.html"),
    "--xml",
    str(out / "unit/coverage.xml"),
    "--txt",
    str(out / "unit/coverage.txt"),
    "--json-pretty",
    "--json",
    str(out / "unit/coverage.json"),
]
if profile["report"] != {
    "path": str(out / "unit/coverage.json"),
    "arguments": expected_report,
}:
    raise SystemExit("coverage: unit report scan/flags differ from wrapper")
PY
fi
# Fresh unit counters: drop any .gcda from a previous run so the unit report
# reflects THIS run only.
find "$UNIT_DIR" -name '*.gcda' -delete 2>/dev/null || true
STATS_TEST_OUT="$UNIT_DIR/stats-schema-coverage" COVERAGE=1 capture_run unit-tests bash "$UNIT_DIR/run.sh"
capture_run unit-stats-control python3 "$UNIT_DIR/test_stats_coverage.py"
capture_run unit-capacity-control python3 "$UNIT_DIR/test_capacity_coverage.py"

# 3. report. Filter to the module's own sources; branch coverage included.
#
# The instrumented build also emits .gcda for every nginx CORE object (they
# link the same --coverage runtime). gcovr walks ALL of them and errors on the
# core sources because they live under the unpacked nginx tree, not our root
# ("Cannot open source file src/core/ngx_palloc.c"). We only care about the
# module's six objects under addon/src, so:
#   addon/src as a positional path    restricts the object scan to those,
#   --object-directory addon/src      resolves their notes/data files,
#       spelled the portable way ON PURPOSE: the --gcov-object-directory alias
#       only exists on gcovr >= 7.0. CI pins gcovr 7.2, while the portable
#       spelling also keeps local supported releases working.
#   --filter src/                      restricts the report to our sources,
#   --gcov-ignore-errors=all           tolerates gcov's "cannot open source"
#       on the nginx HEADERS the module includes (ngx_string.h, etc. — pulled
#       into every module .gcda). Without it gcovr discards the WHOLE datafile
#       on a single unresolved header and silently drops module.c/redis.c/
#       memcached.c from the report (=all keeps them; module sources still
#       resolve fine against $MODULE_DIR/src).
mkdir -p "$OUT"
GCOVR_ARGS=(
    "$ADDON"
    --root "$MODULE_DIR"
    --filter "$MODULE_DIR/src/"
    --object-directory "$ADDON"
    --gcov-ignore-errors=all
    --merge-mode-functions=merge-use-line-min
    --branches
    --decisions
    --print-summary
    --html-details "$OUT/index.html"
    --xml "$OUT/coverage.xml"
    --txt "$OUT/coverage.txt"
    --json-pretty
    --json "$OUT/coverage.json"
)
if [ -n "${COVERAGE_FAIL_UNDER:-}" ]; then
    GCOVR_ARGS+=(--fail-under-line "$COVERAGE_FAIL_UNDER")
fi

if [ "$CAPTURE_ACTIVE" -eq 1 ]; then export CT_COVERAGE_PHASE=runtime; fi
capture_report "${GCOVR_ARGS[@]}"
capture_checkpoint runtime
echo "coverage: suite report written to $OUT (index.html, coverage.xml, coverage.txt)"

# 2c. extracted-unit report. The positional search path is intentional:
# --object-directory helps gcov resolve files but does not restrict its scan.
# Filtering to src/ excludes the test drivers and shims.
UNIT_OUT="$OUT/unit"
mkdir -p "$UNIT_OUT"
if [ "$CAPTURE_ACTIVE" -eq 1 ]; then export CT_COVERAGE_PHASE=unit; fi
capture_report \
    "$UNIT_DIR" \
    --root "$MODULE_DIR" \
    --filter "$MODULE_DIR/src/" \
    --object-directory "$UNIT_DIR" \
    --gcov-ignore-errors=all \
    --merge-mode-functions=merge-use-line-min \
    --branches \
    --decisions \
    --print-summary \
    --html-details "$UNIT_OUT/index.html" \
    --xml "$UNIT_OUT/coverage.xml" \
    --txt "$UNIT_OUT/coverage.txt" \
    --json-pretty \
    --json "$UNIT_OUT/coverage.json"
python3 - "$UNIT_OUT/coverage.json" <<'PY'
import json
import sys

required = {
    "ngx_http_cache_turbo_warm_file_prereq_error",
    "ngx_http_cache_turbo_mc_op_fail",
}
data = json.load(open(sys.argv[1], encoding="utf-8"))
covered = {
    function["name"]
    for source in data["files"]
    for function in source.get("functions", [])
    if function.get("execution_count", 0) > 0
}
missing = sorted(required - covered)
if missing:
    raise SystemExit("coverage: extracted unit functions missing: " + ", ".join(missing))
PY
echo "coverage: extracted-unit report written to $UNIT_OUT"
capture_checkpoint unit

# 4. Optional nginx-module-testkit profile. CI supplies TESTKIT_ROOT from its
# pinned sibling checkout. Keep the raw profiles separate so a reviewer can
# tell which harness reaches a function, then merge their tracefiles to expose
# functions missed by BOTH suites instead of comparing two percentages by eye.
if [ -n "${TESTKIT_ROOT:-}" ]; then
    TESTKIT_ROOT="$(cd "$TESTKIT_ROOT" && pwd)"
    export TESTKIT_ROOT

    if [ "$CAPTURE_ACTIVE" -eq 1 ]; then export CT_COVERAGE_PHASE=testkit; fi
    capture_run testkit-build bash "$MODULE_DIR/ci/tools/testkit-stage.sh" \
        --flavor "$FLAVOR" --version "$VERSION" --coverage

    TESTKIT_ADDON="$ROOT/${FLAVOR}-${VERSION}-testkit-coverage/objs/addon/src"
    find "$TESTKIT_ADDON" -name '*.gcda' -delete 2>/dev/null || true

    # shellcheck disable=SC1091
    source "$MODULE_DIR/ci/tools/testkit-scenarios.sh"
    capture_run testkit-tests bash "$MODULE_DIR/ci/tools/testkit-run.sh" \
        --flavor "$FLAVOR" --version "$VERSION" --coverage \
        --port "$TEST_BASE_PORT" -- "${TESTKIT_SCENARIOS_ALL[@]}"

    TESTKIT_OUT="$OUT/testkit"
    mkdir -p "$TESTKIT_OUT"
    capture_report \
        "$TESTKIT_ADDON" \
        --root "$MODULE_DIR" \
        --filter "$MODULE_DIR/src/" \
        --object-directory "$TESTKIT_ADDON" \
        --gcov-ignore-errors=all \
        --merge-mode-functions=merge-use-line-min \
        --branches \
        --decisions \
        --print-summary \
        --html-details "$TESTKIT_OUT/index.html" \
        --xml "$TESTKIT_OUT/coverage.xml" \
        --txt "$TESTKIT_OUT/coverage.txt" \
        --json-pretty \
        --json "$TESTKIT_OUT/coverage.json"
    capture_checkpoint testkit

    COMBINED_OUT="$OUT/combined"
    mkdir -p "$COMBINED_OUT"
    if [ "$CAPTURE_ACTIVE" -eq 1 ]; then export CT_COVERAGE_PHASE=merge; fi
    capture_report \
        --root "$MODULE_DIR" \
        --add-tracefile "$OUT/coverage.json" \
        --add-tracefile "$TESTKIT_OUT/coverage.json" \
        --add-tracefile "$UNIT_OUT/coverage.json" \
        --merge-mode-functions=merge-use-line-min \
        --branches \
        --decisions \
        --print-summary \
        --html-details "$COMBINED_OUT/index.html" \
        --xml "$COMBINED_OUT/coverage.xml" \
        --txt "$COMBINED_OUT/coverage.txt" \
        --json-pretty \
        --json "$COMBINED_OUT/coverage.json"
    echo "coverage: testkit and runtime + testkit + unit reports written under $TESTKIT_OUT and $COMBINED_OUT"
fi

if [ "$CAPTURE_ACTIVE" -eq 1 ]; then
    env -u OPENROUTER_API_KEY python3 "$CAPTURE_TOOL" finish "$CT_COVERAGE_CAPTURE"
fi
