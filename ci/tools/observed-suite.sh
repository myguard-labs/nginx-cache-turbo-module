#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/observed-suite.sh -- the runtime suite in groups that run at the same
# time, with proof that every group ran its part of the list and all its fixtures.
#
#   observed-suite.sh run  MODE [--roster pr] --shards N -- COMMAND...
#   observed-suite.sh gate MODE [--roster pr] --shards N
#
# MODE: debug   plain build, the module is a file ($SERVER_MODULE)
#       multi   ASan build with the module in it, master and workers
#       single  the same build in one process
# COMMAND is ci/tools/test_runtime.py with its --port; the other options are added
# here. Group K takes the 64 ports from PORT + 64 * (K - 1).
#
# `gate` belongs in a step of its own, with CT_ASAN_RUNTIME set to the output
# `observation` of the `run` step: a run that says nothing about itself is red.
#
# Env: SERVER_BINARY, SERVER_MODULE (debug). Logs and hang captures go to
# ci-hang-artifacts/group-K/. Exit: 0 all groups passed, otherwise not.
set -euo pipefail

usage() { echo "usage: observed-suite.sh run|gate MODE [--roster pr] --shards N [-- COMMAND...]" >&2; exit 2; }
[ "$#" -ge 4 ] || usage
stage="$1" mode="$2"
shift 2
select=()
while [ "$#" -gt 0 ] && [ "$1" != -- ]; do select+=("$1"); shift; done
[ "${#select[@]}" -ge 2 ] && [ "${select[-2]}" = --shards ] || usage
shards="${select[-1]}"

: "${SERVER_BINARY:?}"
dir="$PWD/ci-hang-artifacts/group-@GROUP@"
log="$dir/runtime-suite.log"
case "$mode" in
    debug)
        flags=(--module "${SERVER_MODULE:?}")
        select+=(--module "$SERVER_MODULE")
        # A slow group must not lose nginx to a diagnostic SIGQUIT.
        export CT_HANG_QUIT=0
        ;;
    multi) flags=(--sanitizer) ;;
    single) flags=(--single-process) ;;
    *) usage ;;
esac

[ "${select[0]}" != --roster ] || flags+=(--roster "${select[1]}")

if [ "$stage" = gate ]; then
    [ "$#" -eq 0 ] || usage
    exec python3 ci/tools/ci_asan_observation.py gate "$mode" "${select[@]}" "$SERVER_BINARY" "$log"
fi
[ "$stage" = run ] && [ "$#" -gt 1 ] || usage
shift

# The guard labels its backtrace with the test named in this file.
export CT_TEST_BREADCRUMB="$dir/current-test.txt"
# After 25 minutes the guard captures backtraces; at 30 it ends the group. A healthy
# group takes about five.
export CT_HANG_HARD_SECONDS=1800
# One shell around the command and tee: nginx must stay below the process that the
# guard watches, and the status must be that of the suite, not of tee.
# shellcheck disable=SC2016 # expanded by the inner shell
exec python3 ci/tools/ci_asan_observation.py run "$mode" "${select[@]}" "$SERVER_BINARY" "$log" \
    bash ci/tools/ci-hang-guard.sh 1500 "$dir" -- \
    bash -c 'set -o pipefail; log="$1"; shift; "$@" 2>&1 | tee "$log" >/dev/null' suite "$log" \
    "$@" --shard "@GROUP@/$shards" --outcome-dir "$dir" --timings --fault-injection \
    --nginx-binary "$SERVER_BINARY" "${flags[@]}" \
    --redis-server /usr/bin/redis-server --memcached-server /usr/bin/memcached
