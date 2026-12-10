# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Forced shutdown of a test server must not orphan its worker.

An nginx master forks workers. SIGKILL aimed at the master alone reparents
the worker to init, where it keeps the test port and its cwd for the rest of
the runner's life. spawn_group() starts the server as a session leader and
kill_group() signals the whole group, including a runner wrapper
(valgrind, rr) that sits between the harness and the master.
"""
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import test_runtime_base as base

# A stand-in master: forks one worker, records its pid, and ignores SIGTERM
# so the harness has to take the forced path.
MASTER = (
    "import os, signal, sys, time\n"
    "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
    "pid = os.fork()\n"
    "if pid == 0:\n"
    "    while True:\n"
    "        time.sleep(1)\n"
    "open(sys.argv[1], 'w').write(str(pid))\n"
    "while True:\n"
    "    time.sleep(1)\n"
)


def _group_members(pgid):
    """Live (non-zombie) pids in a process group, read from /proc."""
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            # bytes: a task name may hold invalid UTF-8
            stat = Path("/proc", entry, "stat").read_bytes()
        except OSError:
            continue
        fields = stat[stat.rindex(b")") + 2:].split()
        if fields[0] != b"Z" and int(fields[2]) == pgid:
            found.append(int(entry))
    return found


def _wait_until(predicate, budget=5.0):
    deadline = time.monotonic() + budget
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


class QuickTimeout:
    """Real child whose first graceful wait times out at once, so the forced
    path runs without the production 15s grace."""

    def __init__(self, process):
        self._process = process
        self._expired = False

    def __getattr__(self, name):
        return getattr(self._process, name)

    def wait(self, timeout=None):
        if timeout == 15 and not self._expired:
            self._expired = True
            raise subprocess.TimeoutExpired("master", timeout)
        return self._process.wait(timeout=timeout)


@pytest.mark.parametrize("wrapped", [False, True], ids=["direct", "runner-wrapper"])
def test_forced_stop_leaves_no_group_member(tmp_path, wrapped):
    pidfile = tmp_path / "worker.pid"
    command = [sys.executable, "-c", MASTER, str(pidfile)]
    if wrapped:
        # a runner wrapper runs the master as a child, not via exec; this
        # one also ignores SIGTERM so the forced path is taken
        command = ["sh", "-c", "trap '' TERM; \"$@\"; exit $?", "wrapper"] + command
    process = base.spawn_group(command, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    pgid = process.pid
    worker = None
    try:
        assert _wait_until(pidfile.exists), "stand-in master never forked"
        assert _wait_until(lambda: pidfile.read_text() != "")
        worker = int(pidfile.read_text())
        assert os.getpgid(worker) == pgid
        nginx = object.__new__(base.Nginx)
        nginx.process = QuickTimeout(process)
        nginx._capture_shutdown = lambda: None
        nginx.diagnostics = lambda: ""
        # a forced kill is a failed shutdown: rc -SIGKILL still raises
        with pytest.raises(RuntimeError, match=r"nginx exited with -9"):
            base.Nginx.stop(nginx)
        assert nginx.process is None
        assert _wait_until(lambda: not _group_members(pgid)), (
            f"process group {pgid} survived forced stop: {_group_members(pgid)}")
    finally:
        for pid in _group_members(pgid):
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if process.poll() is None:
            process.kill()
        process.wait()


def test_kill_group_reaped_leader_is_noop(monkeypatch):
    """A reaped leader's pid may name an unrelated group: never signal it."""
    process = base.spawn_group([sys.executable, "-c", "pass"])
    process.wait()
    assert _wait_until(lambda: not _group_members(process.pid))
    calls = []
    monkeypatch.setattr(base.os, "killpg", lambda *args: calls.append(args))
    base.kill_group(process)
    assert calls == []


def test_kill_group_tolerates_vanished_group(monkeypatch):
    """The group can vanish between the returncode check and the signal."""
    process = base.spawn_group([sys.executable, "-c", "import time; time.sleep(30)"])
    calls = []

    def vanished(pid, sig):
        calls.append((pid, sig))
        raise ProcessLookupError

    monkeypatch.setattr(base.os, "killpg", vanished)
    try:
        assert process.returncode is None   # unreaped leader: killpg is attempted
        base.kill_group(process)            # ProcessLookupError must not escape
        assert calls == [(process.pid, signal.SIGKILL)]
    finally:
        monkeypatch.undo()
        base.kill_group(process)
        process.wait()


def test_kill_group_untracked_process_falls_back_to_kill():
    process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        base.kill_group(process)
        assert _wait_until(lambda: process.poll() is not None)
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()
