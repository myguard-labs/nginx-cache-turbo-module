#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/linter/lint-ci-cadence.sh -- a workflow_call member has no trigger of its own:
# ci.yml and ci-deep.yml decide when it runs.
#
# The rule and the reasoning live in ci/linter/workflow_policy.py (subcommand
# `cadence`); this wrapper exists so run-all.sh picks the check up by glob and
# LINT_ONLY=ci-cadence selects it.
#
# Usage: ci/linter/lint-ci-cadence.sh [files...]   Env: LINT_MODE=staged|all
# Extend: relax the rule in workflow_policy.py, not with a bypass here.

# shellcheck source=ci/linter/lib.sh
. "$(git rev-parse --show-toplevel)/ci/linter/lib.sh"

lint_files_into FILES '^\.github/workflows/.*\.ya?ml$' "$@"
[ "${#FILES[@]}" -gt 0 ] || { echo "lint-ci-cadence: no workflow files to check"; exit 0; }

need python3 "apt-get install python3"
# Whole-tree by nature: the question is which workflows are members of the
# ci.yml tree, so the file list only decides whether this checker is relevant.
lint_workflow_policy cadence
