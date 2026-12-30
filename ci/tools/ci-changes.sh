#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/ci-changes.sh -- which pull request checks does this change need?
#
#   ci/tools/ci-changes.sh [BASE]    compare HEAD with BASE (default: HEAD^1,
#                                    the base side of GitHub's merge commit)
#
# Prints, and appends to $GITHUB_OUTPUT when that is set:
#   code=true|false     anything but documentation: build, tests, scanners
#   source=true|false   the module or how it is built and tested: ASan, fuzz replay,
#                       testkit scenarios
#   stats=true|false    the captured statistics or how the collectors read them
#
# The first two lists name what may be SKIPPED, so a path nobody thought of runs the
# check. The third names what the collectors use: they read captured files, not the
# module, and stats-contract.json is what ties those files to the module.
# Any event but pull_request has no base and selects everything.
# Exit: 0 decided, 1 the diff cannot be computed (never answered with "false").
#
# Extend: add a pattern below and a case to ci/tests/tools/test-ci-changes.sh.
set -euo pipefail

DOCS='(\.md|^CHANGES|^LICENSE)$'
NOT_SOURCE='^(ci/(linter|ast-grep|ast-grep-local|codeql|coverage|t|tests/tools|tests/fixtures/stats-capture|tools/stats-scrapers)/|ci/tools/stats_scrapers\.py$|ci/tests/test_(asan|codeql|coverage|gitleaks|lint|precommit|stats_scrapers)[a-z_]*\.py$|contrib/|\.githooks/|\.vale/|\.vale\.ini$|\.pre-commit-config\.yaml$|\.yamllint$|\.perlcriticrc$|\.clang-tidy$|\.gitignore$|\.markdownlint-cli2\.jsonc$|ruff\.toml$|\.github/workflows/(bump|ci-deep|codeql|lint|security-scanners|stats-scrapers|valgrind)\.yml$)'
STATS='^(contrib/|ci/tests/(fixtures/stats-|stats-contract\.json$|capture_stats_fixtures\.py$|test_stats_scrapers\.py$)|ci/tools/(stats-scrapers/|stats_scrapers\.py$|ci-changes\.sh$)|\.github/workflows/(ci|stats-scrapers)\.yml$)'

emit() {
    echo "code=$1"
    echo "source=$2"
    echo "stats=$3"
    if [ -n "${GITHUB_OUTPUT:-}" ]; then
        printf 'code=%s\nsource=%s\nstats=%s\n' "$1" "$2" "$3" >>"$GITHUB_OUTPUT"
    fi
}
answer() { [ -n "$1" ] && echo true || echo false; }

if [ "$#" -eq 0 ] && [ "${GITHUB_EVENT_NAME:-pull_request}" != pull_request ]; then
    emit true true true
    exit 0
fi

base="${1:-HEAD^1}"
# --no-renames: moving a source file to a .md name must still count as source.
if ! changed="$(git diff --name-only --no-renames --end-of-options "$base" HEAD --)"; then
    echo "ci-changes: cannot diff $base..HEAD, refusing to guess" >&2
    exit 1
fi

code_paths="$(grep -vE "$DOCS" <<<"$changed" | grep . || true)"
source_paths="$(grep -vE "$NOT_SOURCE" <<<"$code_paths" | grep . || true)"
stats_paths="$(grep -E "$STATS" <<<"$code_paths" || true)"
# sed reads to the end. `head` would close the pipe and end a large change here.
printf 'changed:\n%s\n' "${changed:-  (nothing)}" | sed -n '1,200p'
emit "$(answer "$code_paths")" "$(answer "$source_paths")" "$(answer "$stats_paths")"
