#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Replay every recorded regression unit (ci/fuzz/regressions/<target>/) and
# every checked-in corpus seed (the `corpus` column of targets.tsv, the tracked
# NN_* files) through its already-built fuzz binary. Shared by
# fuzzing.yml and the commit hook's @fuzz-replay so they cannot drift: a seeded crash, or a seed that starts
# trapping after a parser change, is caught before a long fuzz budget loads the
# corpus at startup and dies on it.
#
# Each unit or seed is replayed as a single input (no -max_total_time):
# libFuzzer runs the file once and exits non-zero if it still reproduces.
# Per-file, because libFuzzer stops at the first crashing input of a batch.
#
# Usage: ci/fuzz/replay-regressions.sh   (binaries ./<target> next to this file)
# Env:   FUZZ_TARGETS_TSV overrides the registry (see targets.sh; tests).
#        FUZZ_BIN_DIR is the directory holding the fuzz binaries (default: the
#        directory of this file; the commit hook builds into a temp dir).
# Exit:  0 all clean; 1 on a crashing unit or seed, a missing or empty
#        regressions or corpus directory, a missing binary or an
#        empty/unreadable registry.
set -euo pipefail

# A git hook exports GIT_DIR (and GIT_INDEX_FILE) without GIT_WORK_TREE, which
# makes git treat the current directory as the work tree: pin the caller's
# directory as the work tree, and make relative GIT_* paths absolute, before
# the cd below so the index paths still match.
for _v in GIT_DIR GIT_INDEX_FILE GIT_WORK_TREE; do
  case "${!_v:-}" in
    "" | /*) ;;
    *) export "$_v=$PWD/${!_v}" ;;
  esac
done
if [ -n "${GIT_DIR:-}" ] && [ -z "${GIT_WORK_TREE:-}" ]; then
  export GIT_WORK_TREE="$PWD"
fi
# An explicit relative FUZZ_BIN_DIR is relative to the caller (the commit hook
# builds into a mktemp dir under a possibly relative TMPDIR): resolve it
# before the cd below. Unset keeps the script directory.
if [ -n "${FUZZ_BIN_DIR:-}" ]; then
  case "$FUZZ_BIN_DIR" in
    /*) ;;
    *) FUZZ_BIN_DIR="$PWD/$FUZZ_BIN_DIR" ;;
  esac
fi
cd "$(dirname "${BASH_SOURCE[0]}")"

bindir="${FUZZ_BIN_DIR:-.}"
total=0
failed=0
# Target list from the registry ci/fuzz/targets.tsv (shared with CI Deep).
# Iterating regressions/*/ instead would skip a deleted target directory.
bash targets.sh validate
# Own assignment so a failing or empty `names` stops the gate rather than
# leaving the loop with nothing to replay.
names="$(bash targets.sh names)" || { echo "::error::cannot list fuzz targets"; exit 1; }
[ -n "$names" ] || { echo "::error::no fuzz targets in the registry"; exit 1; }
mapfile -t bins <<<"$names"
# A directory that no target reads would never be replayed.
for dir in regressions/*/; do
  grep -qxF -- "$(basename "$dir")" <<<"$names" || {
    echo "❌ $dir belongs to no target of targets.tsv"
    failed=$((failed + 1))
  }
done
for bin in "${bins[@]}"; do
  dir="regressions/$bin/"
  [ -d "$dir" ] || { echo "❌ $bin: regressions directory $dir is missing"; failed=$((failed + 1)); continue; }
  [ -x "$bindir/$bin" ] || { echo "❌ no such fuzz target: $bin"; exit 1; }
  # Real units only: README.md is not one. An empty target fails below, so
  # this gate cannot go vacuous again.
  # Own assignment: a failing find must fail the target, not end a process
  # substitution unseen after one clean unit (pipefail carries find's status).
  units="$(find "$dir" -type f ! -name 'README.md' | sort)" || {
    echo "❌ $bin: cannot enumerate regression units in $dir"
    failed=$((failed + 1))
    continue
  }
  n=0
  bad=0
  while IFS= read -r unit; do
    [ -n "$unit" ] || continue
    n=$((n + 1))
    total=$((total + 1))
    # One unit per invocation, status checked individually. Do NOT batch
    # these through xargs: xargs reports its own 123 rather than the target's
    # exit code, so a crashing unit reads as a pass.
    set +e
    out=$("$bindir/$bin" -runs=1 "$unit" 2>&1)
    rc=$?
    set -e
    if [ "$rc" -ne 0 ]; then
      bad=$((bad + 1))
      failed=$((failed + 1))
      echo "❌ $bin: $unit still reproduces (exit $rc)"
      printf '%s\n' "$out" | tail -30
    fi
  done <<<"$units"
  if [ "$n" -eq 0 ]; then
    # Fail closed: every target keeps at least one pinned unit
    # (regressions/README.md). A deleted unit must not read as a pass.
    failed=$((failed + 1))
    echo "❌ $bin: no recorded regressions (every target needs >= 1 unit)"
  elif [ "$bad" -eq 0 ]; then
    echo "✓ $bin: all $n replayed clean"
  fi
done
[ "$failed" -eq 0 ] || {
  echo "❌ $failed regression target failure(s) (reproducing, missing or empty)"
  exit 1
}
echo "replayed $total recorded regression(s) across all targets, all clean"

# Phase 2: the checked-in corpus seeds. Only the tracked NN_* seeds count
# (libFuzzer's local discoveries in these directories are gitignored), and
# every target needs at least one, like its regressions directory. In a git
# checkout the seeds are listed from the index, so an untracked NN_* file
# cannot satisfy the minimum here and then fail CI's clean checkout; without
# a usable checkout (tarball, ownership refusal) the directory is listed.
# Git mode needs this script to be tracked in the enclosing index: a module
# unpacked inside an unrelated checkout must not read that foreign index.
use_git=0
if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1 \
  && git ls-files --error-unmatch -- replay-regressions.sh >/dev/null 2>&1; then
  use_git=1
fi
list_seeds() {
  # The registry may spell the corpus `./corpus` or `corpus/`; git prints
  # `corpus/NN_x`, so normalize (collapse //, drop leading ./ and trailing /)
  # for both the pathspec and the prefix compare.
  local c
  c="$(printf '%s\n' "$1" | sed -e 's#//*#/#g' -e ':a' -e 's#^\./\(.\)#\1#' -e 'ta' -e 's#/*$##')"
  [ -n "$c" ] || c=.
  if [ "$use_git" -eq 1 ]; then
    # Plain directory pathspec filtered by awk, not `:(glob)` magic: a caller
    # exporting GIT_LITERAL_PATHSPECS would turn the magic into a literal name.
    # A path with an embedded newline cannot be carried line-wise: fail the
    # listing (closed) instead of splitting it into fragments that name other
    # files and silently skip the real seed.
    git ls-files -z -- "$c/" \
      | awk -v RS='\0' -v d="$c/" '
          index($0, "\n") { bad = 1; next }
          index($0, d) == 1 && substr($0, length(d) + 1) ~ /^[0-9][0-9]_[^\/]*$/ { print }
          END { exit bad }' \
      | sort
  else
    find "$c" -maxdepth 1 -type f -name '[0-9][0-9]_*' -print0 \
      | awk -v RS='\0' 'index($0, "\n") { bad = 1; next } { print } END { exit bad }' \
      | sort
  fi
}
seeds=0
cfailed=0
rows="$(bash targets.sh rows)" || { echo "::error::cannot list fuzz target corpora"; exit 1; }
while IFS=$'\t' read -r bin _ corpus _; do
  [ -n "$bin" ] || continue
  [ -d "$corpus" ] || { echo "❌ $bin: corpus directory $corpus is missing"; cfailed=$((cfailed + 1)); continue; }
  seedlist="$(list_seeds "$corpus")" || {
    echo "❌ $bin: cannot enumerate corpus seeds in $corpus"
    cfailed=$((cfailed + 1))
    continue
  }
  n=0
  bad=0
  while IFS= read -r seed; do
    [ -n "$seed" ] || continue
    n=$((n + 1))
    seeds=$((seeds + 1))
    set +e
    out=$("$bindir/$bin" -runs=1 "$seed" 2>&1)
    rc=$?
    set -e
    if [ "$rc" -ne 0 ]; then
      bad=$((bad + 1))
      cfailed=$((cfailed + 1))
      echo "❌ $bin: corpus seed $seed traps (exit $rc)"
      printf '%s\n' "$out" | tail -30
    fi
  done <<<"$seedlist"
  if [ "$n" -eq 0 ]; then
    cfailed=$((cfailed + 1))
    echo "❌ $bin: no checked-in corpus seeds in $corpus (every target needs >= 1)"
  elif [ "$bad" -eq 0 ]; then
    echo "✓ $bin: all $n corpus seed(s) replayed clean"
  fi
done <<<"$rows"
[ "$cfailed" -eq 0 ] || {
  echo "❌ $cfailed corpus seed failure(s) (trapping, missing or empty)"
  exit 1
}
echo "replayed $seeds checked-in corpus seed(s) across all targets, all clean"
