#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Replay every recorded regression unit (ci/fuzz/regressions/<target>/) through
# its already-built fuzz binary. Shared by the Static "Replay recorded
# regressions" step and the Deep fuzz lanes so the two cannot drift: a seeded
# crash is caught before a long fuzz budget is spent rediscovering it.
#
# Each unit is replayed as a single input (no -max_total_time): libFuzzer runs
# the file once and exits non-zero if it still reproduces.
#
# Usage: ci/fuzz/replay-regressions.sh   (binaries ./<target> next to this file)
# Env:   FUZZ_TARGETS_TSV overrides the registry (see targets.sh; tests).
# Exit:  0 all clean; 1 on a crashing unit, a missing or empty regressions
#        directory, a missing binary or an empty/unreadable registry.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

total=0
failed=0
# Target list from the registry ci/fuzz/targets.tsv (shared with the "Run each
# target 60s" step and Deep). Iterating regressions/*/ instead would silently
# skip a deleted target directory.
bash targets.sh validate
# Own assignment so a failing or empty `names` stops the gate rather than
# leaving the loop with nothing to replay.
names="$(bash targets.sh names)" || { echo "::error::cannot list fuzz targets"; exit 1; }
[ -n "$names" ] || { echo "::error::no fuzz targets in the registry"; exit 1; }
mapfile -t bins <<<"$names"
for bin in "${bins[@]}"; do
  dir="regressions/$bin/"
  [ -d "$dir" ] || { echo "❌ $bin: regressions directory $dir is missing"; failed=$((failed + 1)); continue; }
  [ -x "./$bin" ] || { echo "❌ no such fuzz target: $bin"; exit 1; }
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
    out=$("./$bin" -runs=1 "$unit" 2>&1)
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
