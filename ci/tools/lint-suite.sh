#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/lint-suite.sh -- the checks of this repository's own scripts, runtime suite
# and documentation that ci/linter/run-all.sh does not have. They need no nginx.
#
# Every check runs, also after one failed. Exit: 0 all passed, 1 otherwise.
set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 1
rc=0
check() { echo "--- $*"; "$@" || { echo "::error::failed: $*"; rc=1; }; }

# shellcheck disable=SC2329 # check calls it
corrupt_download_is_refused() {
    local dir out rc=0
    dir="$(mktemp -d)"
    printf corrupt >"$dir/nginx-1.31.1.tar.gz"
    out="$(bash ci/tools/verify-download.sh "$dir/nginx-1.31.1.tar.gz" 2>&1)" || rc=$?
    rm -rf "${dir:?}"
    # The message too: a script that cannot start also fails.
    [ "$rc" -eq 1 ] && [[ "$out" == *"checksum mismatch for nginx-1.31.1.tar.gz"* ]]
}

# Every severity. ci/linter/lint-sh.sh stops at warnings.
check shellcheck ci/tools/*.sh ci/fuzz/*.sh ci/linter/*.sh ci/tests/tools/*.sh
check python3 -m py_compile ci/tools/test_runtime.py ci/tools/areas/*.py
check bash ci/tools/lint-ci-ports.sh
check python3 ci/tools/lint-orphan-tests.py
check python3 ci/tools/lint-doc-preset-count.py
check python3 ci/tools/lint-admin-buffer-budget.py
check python3 ci/tools/lint-readme-metrics.py
check python3 ci/tools/test-tls-fixture-cleanup.py
check corrupt_download_is_refused
[ "$rc" -ne 0 ] || echo "lint-suite: ok"
exit "$rc"
