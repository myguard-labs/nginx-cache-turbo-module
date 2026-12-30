#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/compile-database.sh -- build the module against nginx $NGINX_VERSION and
# write compile_commands.json with the flags of that build, for the analyzers.
#
# The database must name every src/*.c: an analyzer skips a file that is not in it.
# Env: NGINX_VERSION. Exit: 0 written and complete, otherwise not.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
tree="${BUILD_ROOT:-$PWD/.build}/nginx-${NGINX_VERSION:?}"
# Only a compile that runs is recorded, so make must not find old objects.
rm -rf "${tree:?}/objs/addon" "${tree:?}"/objs/*.so
capture="$(mktemp -d)"
trap 'rm -rf "${capture:?}"' EXIT
CT_COMPILE_COMMANDS_DIR="$capture" bash ci/tools/ci-build.sh nginx "$NGINX_VERSION" module
python3 ci/tools/record_compile.py --merge "$capture" compile_commands.json

python3 - <<'PY'
import json
import pathlib
import sys

want = {path.resolve() for path in pathlib.Path("src").glob("*.c")}
with open("compile_commands.json", encoding="utf-8") as stream:
    got = {pathlib.Path(entry["file"]).resolve() for entry in json.load(stream)}
missing = sorted(path.name for path in want - got)
if missing or not want:
    sys.exit(f"compile-database: not recorded: {', '.join(missing) or 'no src/*.c found'}")
print(f"compile-database: all {len(want)} sources recorded")
PY
