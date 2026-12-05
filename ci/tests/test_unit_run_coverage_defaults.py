# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""The unit runner keeps negotiate/adapter coverage output only in coverage mode."""

import os
import subprocess
from pathlib import Path

import pytest

UNIT = Path(__file__).resolve().parent / "unit"
STUB = """import os, sys
name = os.path.basename(sys.argv[0])
var = {"test_stats_negotiate.py": "STATS_NEGOTIATE_TEST_OUT",
       "test_stats_adapter.py": "STATS_ADAPTER_TEST_OUT"}.get(name)
with open(os.environ["LOG"], "a") as log:
    log.write(name + "=" + (os.environ.get(var, "") if var else "") + "\\n")
"""
STUBS = (
    "test_stats_negotiate.py",
    "test_stats_adapter.py",
    "test_stats_vhost_registry.py",
    "test_stats_vhost_cache.py",
    "test_backend_outage_log.py",
)


def run_section(tmp_path, **env_extra):
    runner = (UNIT / "run.sh").read_text()
    section = runner.split("# --- bounded raw-query", 1)[1].split("# --- capacity sampling", 1)[0]
    section = section.split("\n", 1)[1]
    for name in STUBS:
        (tmp_path / name).write_text(STUB)
    env = {k: v for k, v in os.environ.items() if k != "COVERAGE" and not k.endswith("_TEST_OUT")}
    env.update(DIR=str(tmp_path), LOG=str(tmp_path / "log"), **env_extra)
    subprocess.run(["bash", "-eu", "-c", section], env=env, check=True)
    got = dict(line.split("=", 1) for line in (tmp_path / "log").read_text().splitlines())
    assert "test_backend_outage_log.py" in got
    return got


def test_coverage_mode_uses_persistent_defaults(tmp_path):
    got = run_section(tmp_path, COVERAGE="1")
    assert got["test_stats_negotiate.py"] == str(tmp_path / "capture-negotiate")
    assert got["test_stats_adapter.py"] == str(tmp_path / "capture-adapter")


def test_coverage_mode_keeps_caller_override(tmp_path):
    got = run_section(tmp_path, COVERAGE="1", STATS_NEGOTIATE_TEST_OUT="/x/neg",
                      STATS_ADAPTER_TEST_OUT="/x/ada")
    assert got["test_stats_negotiate.py"] == "/x/neg"
    assert got["test_stats_adapter.py"] == "/x/ada"


@pytest.mark.parametrize("coverage", ["0", "unset"])
def test_plain_mode_stays_temporary(tmp_path, coverage):
    got = run_section(tmp_path, **({} if coverage == "unset" else {"COVERAGE": coverage}))
    assert got["test_stats_negotiate.py"] == ""
    assert got["test_stats_adapter.py"] == ""
    assert got["test_stats_vhost_registry.py"] == ""
