#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Replay every recorded regression unit (ci/fuzz/regressions/<target>/) and
# every checked-in corpus seed (the `corpus` column of targets.tsv, the tracked
# NN_* files) through its already-built fuzz binary. Shared by the Static
# "Replay recorded regressions" step, the Deep fuzz lanes and the commit hook's
# @fuzz-replay so they cannot drift: a seeded crash, or a seed that starts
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
for bin in "${bins[@]}"; do
  dir="regressions/$bin/"
  [ -d "$dir" ] || { echo "❌ $bin: regressions directory $dir is missing"; failed=$((failed + 1)); continue; }
  [ -x "$bindir/$bin" ] || { echo "❌ no such fuzz target: $bin"; exit 1; }
  # Real units only: README.md is not one. An empty target fails below, so
  # this gate cannot go vacuous again.
  n=0
  bad=0
  while IFS= read -r unit; do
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
  done < <(find "$dir" -type f ! -name 'README.md' | sort)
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
# every target needs at least one, like its regressions directory.
seeds=0
cfailed=0
rows="$(bash targets.sh rows)" || { echo "::error::cannot list fuzz target corpora"; exit 1; }
while IFS=$'\t' read -r bin _ corpus _; do
  [ -n "$bin" ] || continue
  [ -d "$corpus" ] || { echo "❌ $bin: corpus directory $corpus is missing"; cfailed=$((cfailed + 1)); continue; }
  n=0
  bad=0
  while IFS= read -r seed; do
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
  done < <(find "$corpus" -maxdepth 1 -type f -name '[0-9][0-9]_*' | sort)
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
