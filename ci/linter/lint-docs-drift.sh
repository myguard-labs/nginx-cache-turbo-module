#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/linter/lint-docs-drift.sh -- README.md and .github/workflows/ describe the
# same pipeline, and docs/technical-readme.md names every workflow and source
# file and no file that is gone.
#
# The rule and the reasoning live in ci/linter/workflow_policy.py (subcommand
# `docs`); this wrapper exists so run-all.sh picks the check up by glob and
# LINT_ONLY=docs-drift selects it.
#
# Both drift directions are silent and neither fails anything else:
#   * a workflow added with no README row is a gate nobody knows exists, so
#     nobody notices when a later refactor deletes it;
#   * a README row for a workflow that no longer exists is a badge that 404s and
#     a documented guarantee the repo does not actually have.
# This is a TEMPLATE repo: its README is the specification nine sibling modules
# are rolled out against, so a stale claim there propagates.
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
