#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/linter/lint-docs-drift.sh -- .github/CI.md names every workflow, the
# README and the documents name none that is gone, and docs/technical-readme.md
# names every source file.
#
# The rule and the reasoning live in ci/linter/workflow_policy.py (subcommand
# `docs`); this wrapper exists so run-all.sh picks the check up by glob and
# LINT_ONLY=docs-drift selects it.
#
# Both drift directions are silent and neither fails anything else:
#   * a workflow that .github/CI.md does not name is a gate nobody knows exists, so
#     nobody notices when a later refactor deletes it;
#   * a row or badge for a workflow that no longer exists is a dead link and
#     a documented guarantee the repo does not actually have.
#
# Structural facts only -- no exact job counts, no durations, no subtest tallies.
# Those are the brittle claims that make a drift check annoying enough to delete,
# and the ones a lane-timing comment already owns.
#
# Usage: ci/linter/lint-docs-drift.sh
# Extend: add a structural fact to check_docs(); resist adding a count.

ROOT="$(git rev-parse --show-toplevel)" || exit 2
# shellcheck source=ci/linter/lib.sh
. "$ROOT/ci/linter/lib.sh"

need python3 "apt-get install python3"
# The file list can omit deletions, including a removed link target.
exec python3 "$ROOT/ci/linter/workflow_policy.py" docs
