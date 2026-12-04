# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""The stats coverage control must compile with the caller's selected CC."""

import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

CONTROL = Path(__file__).resolve().parent / "unit/test_stats_coverage.py"


@pytest.mark.skipif(not shutil.which("cc") or not shutil.which("gcovr"),
                    reason="needs cc and gcovr")
def test_selected_compiler_runs_behind_the_wrapper(tmp_path):
    marker = tmp_path / "marker"
    selected = tmp_path / "selected cc"
    selected.write_text('#!/bin/sh\necho used >> "$SELECTED_MARK"\nexec cc "$@"\n')
    selected.chmod(0o755)
    env = dict(os.environ, CC=shlex.quote(str(selected)), SELECTED_MARK=str(marker))
    subprocess.run([sys.executable, str(CONTROL)], env=env, check=True, capture_output=True)
    assert marker.exists(), "selected CC was never invoked behind the wrapper"
