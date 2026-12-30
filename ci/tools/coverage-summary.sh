#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/coverage-summary.sh DIR -- the totals of the reports that coverage.sh wrote
# to DIR, as Markdown for $GITHUB_STEP_SUMMARY.
#
# Exit: 0 printed, 1 one of the reports is missing.
set -euo pipefail

dir="${1:?usage: coverage-summary.sh DIR}"
rc=0
while read -r report title; do
    if [ -s "$dir/$report" ]; then
        printf '### %s\n\n%s\n\n' "$title" "$(tail -n 20 "$dir/$report" | sed 's/^/    /')"
    else
        echo "coverage-summary: no $dir/$report" >&2
        rc=1
    fi
done <<'REPORTS'
coverage.txt Runtime suite
unit/coverage.txt Unit tests
testkit/coverage.txt Testkit scenarios
combined/coverage.txt Runtime suite and testkit scenarios
REPORTS
exit "$rc"
