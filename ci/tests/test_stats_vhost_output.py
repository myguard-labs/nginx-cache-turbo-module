"""Run the configuration CLI with absolute and relative output directories."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("relative,leaf", [(False, "config"), (True, "config"),
                                           (False, "config checks")],
                         ids=["absolute", "relative", "spaced"])
def test_vhost_config_output_paths(tmp_path, relative, leaf):
    binary = os.environ.get("CT_TEST_NGINX_BINARY")
    module = os.environ.get("CT_TEST_NGINX_MODULE")
    if not binary or not module:
        pytest.skip("set CT_TEST_NGINX_BINARY and CT_TEST_NGINX_MODULE for actual nginx -t")
    output = Path("artifacts", leaf) if relative else tmp_path / "artifacts" / leaf
    command = [sys.executable, str(ROOT / "ci/tests/test_stats_vhost_config.py"),
               "--nginx-binary", str(Path(binary).resolve()),
               "--module", str(Path(module).resolve()), "--output", str(output)]
    done = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stdout + done.stderr
    rows = json.loads((tmp_path / "artifacts" / leaf / "results.json").read_text())
    assert len(rows) == 38
    assert any(row["expected_success"] for row in rows)
    assert any(not row["expected_success"] for row in rows)
    for row in rows:
        assert Path(row["command"][2]).is_absolute()
        assert Path(row["command"][4]).is_absolute()
        assert (row["exit"] == 0) == row["expected_success"]
    diagnostic = (tmp_path / "artifacts" / leaf / "legacy-bad-admission/output.log").read_text()
    assert 'cache_turbo_zone: bad admission value "admission=maybe"' in diagnostic
