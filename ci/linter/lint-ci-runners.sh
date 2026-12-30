#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/linter/lint-ci-runners.sh -- every `runs-on` is a hosted runner or the one
# approved pool selector, and `pull_request_target` is not used.
#
# The rule and the reasoning live in ci/linter/workflow_policy.py (subcommand
# `runners`); this wrapper exists so run-all.sh picks the check up by glob and
# LINT_ONLY=ci-runners selects it, like every other checker here.
#
# The self-hosted runners are persistent and shared with package builds. The selector
# keeps a fork on hosted runners as long as the fork does not change the workflows;
# the approval setting for outside contributors has to stop one that does.
#
# actionlint does not check this: it reads labels only from a literal `runs-on`. A typo
# in a label is a job that waits forever for a runner.
#
# Usage: ci/linter/lint-ci-runners.sh [files...]   Env: LINT_MODE=staged|all
# Extend: the approved selector is APPROVED_SELECTOR in workflow_policy.py.

# shellcheck source=ci/linter/lib.sh
. "$(git rev-parse --show-toplevel)/ci/linter/lib.sh"

# Composite actions count too: the `home` check reads them, so an action-only
# change must not be skipped as irrelevant.
lint_files_into FILES '^\.github/(workflows|actions)/.*\.ya?ml$' "$@"
[ "${#FILES[@]}" -gt 0 ] || { echo "lint-ci-runners: no workflow or action files to check"; exit 0; }

need python3 "apt-get install python3"
# The check is whole-tree by nature -- a runner policy is a property of the SET
# of workflows, not of one file -- so the file list above is only used to decide
# whether this checker is RELEVANT to the change, never to narrow what it reads.
#
# The `home` subcommand rides on this wrapper: it is the same "properties of the
# runner a workflow lands on" family, and a separate lint-*.sh would need its own
# LINT_ONLY entry in the lint workflow. It forbids ~/.cache, ~/.local and their
# $HOME spellings in workflows and composite actions (read-only pool homes).
rc=0
(lint_workflow_policy runners) || rc=$?
home_rc=0
(lint_workflow_policy home) || home_rc=$?
# 2 (could not run) outranks 1 (findings) outranks 0.
[ "$rc" -eq 2 ] || [ "$home_rc" -eq 2 ] && exit 2
[ "$rc" -ne 0 ] || [ "$home_rc" -ne 0 ] && exit 1
exit 0
