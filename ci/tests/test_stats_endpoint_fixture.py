# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Exercise the endpoint runner's configuration and owned-process lifecycle."""
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SOURCE = Path(__file__).with_name("test_stats_endpoint.py")


def load_runner():
    spec = importlib.util.spec_from_file_location("endpoint_fixture_runner", SOURCE)
    module = importlib.util.module_from_spec(spec)
    source = Path(os.environ.get("ENDPOINT_CONTROL_SOURCE", SOURCE)).read_text()
    exec(compile(source, str(SOURCE), "exec"), module.__dict__)  # noqa: S102 -- isolated control source
    return module


@pytest.fixture
def scenario(tmp_path, monkeypatch):
    runner = load_runner()
    state = {"events": [], "dirty": False, "timeout": False, "failure": False, "returncode": 0}
    output = tmp_path / 'out "quoted" space'

    class Origin:
        def __init__(self, *args, **kwargs):
            self._thread = object()

        def start(self):
            state["events"].append("start")

        def stop(self):
            state["events"].append("stop")
            self._thread = None

    class Process:
        pid = 123
        returncode = None

        def poll(self):
            return None

        def terminate(self):
            state["events"].append("terminate")

        def wait(self, timeout=None):
            state["events"].append("wait")
            if timeout and state["timeout"]:
                raise subprocess.TimeoutExpired("nginx", timeout)
            self.returncode = -9 if state["timeout"] else state["returncode"]

        def kill(self):
            state["events"].append("kill")

    def run(*args, **kwargs):
        (output / "error.log").write_text("[alert] bad" if state["dirty"] else "clean")
        return subprocess.CompletedProcess(args[0], 0)

    def framing(*args):
        if state["failure"]:
            raise ValueError("execution failed")

    class Socket:
        def setsockopt(self, *args):
            pass

        def bind(self, address):
            pass

        def close(self):
            pass

    monkeypatch.setattr(runner.socket, "socket", Socket)
    monkeypatch.setattr(runner, "Origin", Origin)
    monkeypatch.setattr(runner.subprocess, "run", run)
    monkeypatch.setattr(runner.subprocess, "Popen", lambda *a, **kw: Process())
    monkeypatch.setattr(runner, "raw", lambda *a, **kw: (200, b'{"hits":0,"misses":0,"used_bytes":0}', {}))
    monkeypatch.setattr(runner, "frozen_bodies", lambda *a: {})
    monkeypatch.setattr(runner, "framing", framing)
    monkeypatch.setattr(sys, "argv", ["fixture", "--nginx-binary", "/fake/nginx", "--module",
                                     str(tmp_path / 'module "quoted".so'), "--testkit-module",
                                     str(tmp_path / "test kit.so"), "--output", str(output),
                                     "--port", "0", "--case", "framing-eof"])
    return runner, state, output


def test_config_quotes_paths(scenario):
    runner, _, output = scenario
    runner.main()
    config = (output / "nginx.conf").read_text()
    assert f'load_module "{output.parent}/module \\"quoted\\".so";' in config
    assert f'load_module "{output.parent}/test kit.so";' in config
    assert 'out \\"quoted\\" space/nginx.pid";' in config
    assert 'out \\"quoted\\" space/error.log" info;' in config
    assert runner.nginx_quote(Path('/tmp/a\\b')) == '"/tmp/a\\\\b"'


@pytest.mark.parametrize("failure", [False, True])
def test_timeout_kills_reaps_and_stops_origin(scenario, failure):
    runner, state, output = scenario
    state.update(timeout=True, failure=failure)
    if failure:
        with pytest.raises(ValueError, match="execution failed"):
            runner.main()
    else:
        # A forced kill after the stop timeout is not a clean exit.
        with pytest.raises(AssertionError, match="native-exit"):
            runner.main()
    assert state["events"] == ["start", "terminate", "wait", "kill", "wait", "stop"]
    assert json.loads((output / "cleanup.json").read_text())["origin_stopped"] is True


def test_dirty_log_fails_without_pass(scenario, capsys):
    runner, state, _ = scenario
    state["dirty"] = True
    with pytest.raises(AssertionError, match="clean-native-log"):
        runner.main()
    assert "PASS" not in capsys.readouterr().out
    assert state["events"][-1] == "stop"


def test_clean_log_prints_pass(scenario, capsys):
    runner, state, _ = scenario
    runner.main()
    assert "stats-endpoint: PASS framing-eof" in capsys.readouterr().out
    assert state["events"] == ["start", "terminate", "wait", "stop"]


@pytest.mark.parametrize("returncode", [-11, -6, 1])
def test_abnormal_exit_fails_without_pass(scenario, capsys, returncode):
    runner, state, output = scenario
    state["returncode"] = returncode
    with pytest.raises(AssertionError, match="native-exit"):
        runner.main()
    assert "PASS" not in capsys.readouterr().out
    assert json.loads((output / "cleanup.json").read_text())["nginx_returncode"] == returncode
