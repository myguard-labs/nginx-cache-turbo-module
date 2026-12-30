#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/lifetime-control.sh -- the lifetime queries and their gate still find the
# use after release in the test fixture. Without this, an empty result proves nothing.
#
# Env: CODEQL (path of the CodeQL command). Exit: 0 found and refused, 1 not.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
fixture=ci/codeql/nginx-lifetime/test/UseAfterRequestRelease
rule=myguard/nginx-lifetime/use-after-request-release
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT

"${CODEQL:?}" database create "$work/db" --language=cpp --source-root="$PWD" \
    --command="gcc -c $fixture/test.c -o $work/fixture.o"
"$CODEQL" database analyze "$work/db" ci/codeql/nginx-lifetime/lifetime.qls \
    --format=sarifv2.1.0 --output="$work/fixture.sarif"
echo '[]' >"$work/baseline.json"
rc=0
python3 ci/tools/codeql-lifetime-gate.py "$work/fixture.sarif" "$work/baseline.json" \
    --expect-rule "$rule" >"$work/gate.txt" || rc=$?
cat "$work/gate.txt"
if [ "$rc" -ne 1 ] || ! grep -qE "^NEW [1-9][0-9]* $rule " "$work/gate.txt"; then
    echo "lifetime-control: the gate accepted the fixture (exit $rc)" >&2
    exit 1
fi
