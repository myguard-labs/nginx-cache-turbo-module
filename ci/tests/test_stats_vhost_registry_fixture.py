"""Failure-path controls for the native vhost fixtures."""

import contextlib
import importlib.util
import os
import signal
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import ClassVar
from unittest.mock import Mock, call

import pytest
import test_stats_vhost_config as config
import test_stats_vhost_registry as registry


@pytest.mark.parametrize("code,success,accepted", [(0, True, True), (1, False, True),
                                                   (-11, False, False), (2, False, False),
                                                   (0, False, False), (1, True, False)])
def test_config_exit_status(tmp_path, monkeypatch, code, success, accepted):
    monkeypatch.setattr(config, "configuration_cases", lambda: [("case", "", "", success)])
    monkeypatch.setattr(config.subprocess, "run", lambda *a, **k: SimpleNamespace(
        returncode=code, stdout="", stderr=""))
    monkeypatch.setattr("sys.argv", ["fixture", "--nginx-binary", "nginx", "--module", "m.so",
                                     "--output", str(tmp_path / "out")])
    if accepted:
        config.main()
    else:
        with pytest.raises(AssertionError):
            config.main()


@pytest.mark.parametrize("failure", ["send", "snapshot", None])
def test_hold_socket_ownership(monkeypatch, failure):
    server = registry.Server.__new__(registry.Server)
    server.port = 1234
    connection = Mock()
    if failure == "send":
        connection.sendall.side_effect = OSError("send")
    server.snapshot = Mock(side_effect=RuntimeError("snapshot") if failure == "snapshot" else None)
    monkeypatch.setattr(registry.socket, "create_connection", lambda *a, **k: connection)
    if failure:
        with pytest.raises((OSError, RuntimeError)):
            server.hold()
        connection.close.assert_called_once_with()
    else:
        assert server.hold() is connection
        connection.close.assert_not_called()


def test_timeout_kills_owned_process_group(monkeypatch):
    server = registry.Server.__new__(registry.Server)
    server.process = Mock(pid=4321)
    server.process.poll.return_value = None
    server.process.communicate.side_effect = [subprocess.TimeoutExpired("nginx", 15), (None, None)]
    killpg = Mock()
    monkeypatch.setattr(registry.os, "killpg", killpg)
    with pytest.raises(AssertionError, match="fixture-shutdown"):
        server.stop()
    server.process.send_signal.assert_called_once_with(signal.SIGQUIT)
    killpg.assert_called_once_with(4321, signal.SIGKILL)
    assert server.process.communicate.call_count == 2


def test_start_creates_owned_process_group(tmp_path, monkeypatch):
    server = registry.Server.__new__(registry.Server)
    server.root = tmp_path
    server.args = SimpleNamespace(nginx_binary="nginx")
    server.config = tmp_path / "nginx.conf"
    server.snapshot = Mock(return_value={"pid": 1})
    process = Mock(pid=4321)
    popen = Mock(return_value=process)
    monkeypatch.setattr(registry.subprocess, "Popen", popen)
    monkeypatch.setattr(registry, "wait_for", lambda *args: True)
    assert server.start() == {"pid": 1}
    assert popen.call_args.kwargs["start_new_session"] is True


def test_timeout_handles_already_exited_group(monkeypatch):
    server = registry.Server.__new__(registry.Server)
    server.process = Mock(pid=4321)
    server.process.poll.return_value = None
    server.process.communicate.side_effect = [subprocess.TimeoutExpired("nginx", 15), (None, None)]
    monkeypatch.setattr(registry.os, "killpg", Mock(side_effect=ProcessLookupError))
    with pytest.raises(AssertionError, match="fixture-shutdown"):
        server.stop()
    assert server.process.communicate.call_count == 2


def group_probe(alive):
    """os.killpg double: signal 0 reports whether the owned group survives."""
    def killpg(pgid, sig):
        if sig == 0 and not alive:
            raise ProcessLookupError(pgid)
    return Mock(side_effect=killpg)


@pytest.mark.parametrize("returncode,alive", [(1, False), (-11, False), (1, True),
                                              (0, True), (0, False)])
def test_reaped_master_checks_owned_group(tmp_path, monkeypatch, returncode, alive):
    server = registry.Server.__new__(registry.Server)
    server.root = tmp_path
    (tmp_path / "error.log").write_text("")
    server.process = Mock(pid=4321, returncode=returncode)
    server.process.poll.return_value = returncode
    server.process.communicate.return_value = (None, None)
    killpg = group_probe(alive)
    monkeypatch.setattr(registry.os, "killpg", killpg)
    if returncode or alive:
        with pytest.raises(AssertionError, match="master-clean-exit" if returncode
                           else "owned-workers-exited"):
            server.stop()
        assert killpg.call_args_list == [call(4321, 0), call(4321, signal.SIGKILL)]
    else:
        server.stop()
        assert killpg.call_args_list == [call(4321, 0)]
    server.process.send_signal.assert_not_called()


@pytest.mark.parametrize("returncode", [0, 1])
def test_foreign_reused_group_is_not_owned(tmp_path, monkeypatch, returncode):
    # The reaped master's PGID reused by a group this user cannot signal.
    server = registry.Server.__new__(registry.Server)
    server.root = tmp_path
    (tmp_path / "error.log").write_text("")
    server.process = Mock(pid=4321, returncode=returncode)
    server.process.poll.return_value = returncode
    server.process.communicate.return_value = (None, None)
    monkeypatch.setattr(registry.os, "killpg", Mock(side_effect=PermissionError(1, "EPERM")))
    assert not registry.owned_group_alive(4321)
    if returncode:
        with pytest.raises(AssertionError, match="master-clean-exit"):
            server.stop()
    else:
        server.stop()


# A child subreaper adopts the orphaned survivor, so a killed survivor is
# reaped here instead of staying a zombie of an init that may never reap it
# (a zombie still answers killpg(pgid, 0)). It runs the group leader, reaps
# it, then reaps every adopted member of that group once told to.
SURVIVOR_REAPER = """
import ctypes, os, subprocess, sys
libc = ctypes.CDLL(None, use_errno=True)
if libc.prctl(36, 1, 0, 0, 0):  # PR_SET_CHILD_SUBREAPER
    raise OSError(ctypes.get_errno(), "PR_SET_CHILD_SUBREAPER")
leader = subprocess.Popen(["sh", "-c", "sleep 30 & exit 0"], start_new_session=True)
print(leader.pid, leader.wait(timeout=15), flush=True)
sys.stdin.readline()
reaped = 0
while True:
    try:
        os.waitpid(-leader.pid, 0)
    except ChildProcessError:
        break
    reaped += 1
print(reaped, flush=True)
"""


def test_zero_exit_survivor_is_found_after_master_reap(tmp_path):
    # Real group: the leader exits 0 and is reaped; its child keeps the group.
    reaper = subprocess.Popen([sys.executable, "-c", SURVIVOR_REAPER], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True)
    pgid = None
    try:
        pgid, returncode = map(int, reaper.stdout.readline().split())
        server = registry.Server.__new__(registry.Server)
        server.root = tmp_path
        (tmp_path / "error.log").write_text("")
        server.process = Mock(pid=pgid, returncode=returncode)
        server.process.poll.return_value = returncode
        server.process.communicate.return_value = (None, None)
        assert returncode == 0
        assert not registry.children(pgid)  # /proc is gone after the reap.
        assert registry.owned_group_alive(pgid)
        with pytest.raises(AssertionError, match="owned-workers-exited"):
            server.stop()
        reaped, _ = reaper.communicate("reap\n", timeout=15)
        assert int(reaped) == 1, "the survivor was not adopted and reaped"
        assert not registry.owned_group_alive(pgid), "survivor was not killed"
    finally:
        if pgid is not None:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(pgid, signal.SIGKILL)
        # Release the helper's stdin wait so it can reap the adopted survivor
        # before it exits; kill it only when that bounded cleanup times out.
        if reaper.poll() is None:
            try:
                reaper.communicate("reap\n", timeout=15)
            except subprocess.TimeoutExpired:
                reaper.kill()
                reaper.communicate()


class LowestFreePort:
    """socket.socket double: bind(0) reuses the lowest port no open socket holds."""

    held: ClassVar[set[int]] = set()  # Shared on purpose: one host port space.

    def __init__(self, *args):
        self.port = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def bind(self, address):
        self.port = min(set(range(5000, 5010)) - self.held)
        self.held.add(self.port)

    def getsockname(self):
        return ("127.0.0.1", self.port)

    def close(self):
        self.held.discard(self.port)


def load_cache_fixture():
    # By path: ci/tests/unit/test_stats_vhost_cache.py shares the module name, so
    # a bare import returns whichever one pytest collected first.
    spec = importlib.util.spec_from_file_location(
        "stats_vhost_cache_fixture", Path(__file__).with_name("test_stats_vhost_cache.py"))
    if spec is None or spec.loader is None:
        raise ImportError("cannot load stats_vhost_cache_fixture")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_fixture_ports_are_reserved_together(tmp_path, monkeypatch):
    cache = load_cache_fixture()
    monkeypatch.setattr(registry.socket, "socket", LowestFreePort)
    monkeypatch.setattr(LowestFreePort, "held", set())
    args = SimpleNamespace(output=tmp_path)
    server = registry.Server(args, "registry")
    assert len({server.port, server.tls_port}) == 2
    cached = cache.CacheServer(args, "cache")
    assert len({cached.port, cached.tls_port, cached.origin_port}) == 3


def test_rejected_reload_diagnostic_uses_byte_offset(tmp_path, monkeypatch):
    server = registry.Server.__new__(registry.Server)
    server.root = tmp_path
    log = tmp_path / "error.log"
    # Two bytes per character: a character slice at st_size skips the new line.
    log.write_text("é" * 4096, encoding="utf-8")

    def rejected(_sig):
        with log.open("ab") as stream:
            stream.write(b"[emerg] vhosts capacity change requires restart\n")

    server.process = Mock(pid=4321)
    server.process.send_signal.side_effect = rejected
    server.snapshot = Mock(return_value={"pid": 7})
    server.configure = Mock()
    monkeypatch.setattr(registry, "children", lambda pid: {7})

    def once(predicate, name):
        result = predicate()
        if not result:
            raise AssertionError(f"{name}: transition not observed")
        return result

    monkeypatch.setattr(registry, "wait_for", once)
    assert server.reload(["alpha"], 2, reject=True) == {"pid": 7}
    server.process.send_signal.assert_called_once_with(signal.SIGHUP)


def test_unreapable_master_keeps_original_assertion(monkeypatch):
    """A master that never reaps after SIGKILL must not turn the in-flight
    fixture-shutdown assertion into TimeoutExpired."""
    server = registry.Server.__new__(registry.Server)
    server.process = Mock(pid=4321)
    server.process.poll.return_value = None
    server.process.communicate.side_effect = subprocess.TimeoutExpired("nginx", 15)
    monkeypatch.setattr(registry.os, "killpg", Mock())
    with pytest.raises(AssertionError, match="fixture-shutdown"):
        server.stop()
    assert server.process.communicate.call_count == 2
    assert server.process.communicate.call_args.kwargs == {"timeout": 15}


def test_start_fails_unreapable_master_keeps_assertion(tmp_path, monkeypatch):
    server = registry.Server.__new__(registry.Server)
    server.root = tmp_path
    server.args = SimpleNamespace(nginx_binary="nginx")
    server.config = tmp_path / "nginx.conf"
    process = Mock(pid=4321)
    process.wait.side_effect = subprocess.TimeoutExpired("nginx", 15)
    process.poll.return_value = None
    process.communicate.side_effect = subprocess.TimeoutExpired("nginx", 15)
    monkeypatch.setattr(registry.subprocess, "Popen", Mock(return_value=process))
    monkeypatch.setattr(registry.os, "killpg", Mock())
    with pytest.raises(AssertionError, match="startup-refused: master kept running"):
        server.start_fails()
