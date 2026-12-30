#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/asan-soak.sh MODE TIMES -- COMMAND... -- the whole runtime suite in one
# piece on an ASan build, TIMES times, and stop at the first failure.
#
# In one piece, because some defects need the load of the whole suite on one server.
# MODE: multi (master and workers, every allocation failure tried) or single (one
# process). COMMAND is ci/tools/test_runtime.py with its --port; the other options
# are added here.
#
# Env: SERVER_BINARY, TEST_BASE_PORT. Logs and hang captures go to
# ci-hang-artifacts/run-N/. Exit: 0 every run passed, 2 bad usage, otherwise 1.
set -euo pipefail

usage() { echo "usage: asan-soak.sh multi|single TIMES -- COMMAND..." >&2; exit 2; }
[ "$#" -ge 4 ] || usage
[ "$3" = "--" ] || usage
mode="$1" times="$2"
shift 3
[[ "$times" =~ ^([1-9]|1[0-2])$ ]] || { echo "asan-soak: TIMES must be 1 to 12, got '$times'" >&2; exit 2; }
: "${SERVER_BINARY:?}" "${TEST_BASE_PORT:?}"
case "$mode" in
    # A healthy run takes 25 minutes.
    multi) flags=(--sanitizer) soft=5400; export CT_ALLOC_SWEEP=full ;;
    single) flags=(--single-process) soft=2700 ;;
    *) usage ;;
esac

for run in $(seq 1 "$times"); do
    echo "=== asan-soak: run $run of $times ($mode) ==="
    # A crashed run can leave a server behind. Only this job's own ports.
    for port in $(seq "$TEST_BASE_PORT" $((TEST_BASE_PORT + 63))); do
        fuser -k -TERM "$port/tcp" 2>/dev/null || true
    done
    dir="$PWD/ci-hang-artifacts/run-$run"
    mkdir -p "$dir"
    # One shell around the command and tee: see observed-suite.sh.
    # shellcheck disable=SC2016 # expanded by the inner shell
    CT_TEST_BREADCRUMB="$dir/current-test.txt" CT_HANG_HARD_SECONDS=$((soft + 300)) \
        bash ci/tools/ci-hang-guard.sh "$soft" "$dir" -- \
        bash -c 'set -o pipefail; log="$1"; shift; "$@" 2>&1 | tee "$log"' suite "$dir/runtime-suite.log" \
        "$@" --outcome-dir "$dir" --timings --fault-injection \
        --nginx-binary "$SERVER_BINARY" "${flags[@]}" \
        --redis-server /usr/bin/redis-server --memcached-server /usr/bin/memcached
    # A fixture that did not start skips its tests and leaves the suite green.
    bash ci/tools/assert-fixtures.sh "$dir/runtime-suite.log"
done
echo "asan-soak: $times of $times runs clean"
