#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/clang-analyze.sh -- `clang --analyze` with its default checkers over every
# source in compile_commands.json (ci/tools/compile-database.sh). clang-tidy runs only
# the checks that .clang-tidy names.
#
# Exit: 0 clean, 1 a warning or a file that did not compile, 2 no database.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
[ -f compile_commands.json ] || { echo "clang-analyze: run ci/tools/compile-database.sh first" >&2; exit 2; }
python3 - <<'PY'
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor


def analyze(entry):
    """The output of one file, and whether it is clean."""
    words = entry["arguments"][1:]
    keep = [word for i, word in enumerate(words)
            if word not in ("-c", "-o", "-Werror") and (i == 0 or words[i - 1] != "-o")]
    # The build is by gcc; clang does not know all of its options.
    run = subprocess.run(["clang", "--analyze", "-Xanalyzer", "-analyzer-output=text",
                          "-Wno-unknown-warning-option", "-Wno-ignored-optimization-argument", *keep],
                         cwd=entry["directory"], capture_output=True, text=True, check=False)
    return run.stdout + run.stderr, run.returncode == 0 and "warning:" not in run.stderr


with open("compile_commands.json", encoding="utf-8") as stream:
    entries = [e for e in json.load(stream) if os.path.dirname(os.path.realpath(e["file"])) == os.path.realpath("src")]
if not entries:
    sys.exit("clang-analyze: no source of src/ in the database")
failed = 0
with ThreadPoolExecutor(os.cpu_count()) as pool:
    for entry, (text, clean) in zip(entries, pool.map(analyze, entries), strict=True):
        if not clean:
            failed += 1
            print(f"::error file=src/{os.path.basename(entry['file'])}::clang --analyze\n{text}")
print(f"clang-analyze: {len(entries) - failed} of {len(entries)} files clean")
sys.exit(1 if failed else 0)
PY
