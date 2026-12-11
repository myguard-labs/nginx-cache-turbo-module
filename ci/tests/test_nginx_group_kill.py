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
import types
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


@pytest.mark.parametrize("wrapped", [False, True], ids=["direct", "runner-wrapper"])
def test_forced_stop_leaves_no_group_member(tmp_path, monkeypatch, wrapped):
    monkeypatch.setattr(base, "STOP_GRACE_S", 0.3)  # force the SIGKILL path quickly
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
        nginx.process = process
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


# Wrapper leader that dies on SIGTERM and leaves a worker in its group.
WRAPPER = (
    "import os, sys, time\n"
    "pid = os.fork()\n"
    "if pid == 0:\n"
    "    while True:\n"
    "        time.sleep(1)\n"
    "open(sys.argv[1], 'w').write(str(pid))\n"
    "while True:\n"
    "    time.sleep(1)\n"
)
# Master that records its worker and exits at once (worker outlives it).
DYING_MASTER = (
    "import os, sys, time\n"
    "pid = os.fork()\n"
    "if pid == 0:\n"
    "    while True:\n"
    "        time.sleep(1)\n"
    "open(sys.argv[1], 'w').write(str(pid))\n"
)


def _stop_stand_in(process):
    nginx = object.__new__(base.Nginx)
    nginx.process = process
    nginx._capture_shutdown = lambda: None
    nginx.diagnostics = lambda: ""
    return nginx


def _cleanup(process, pgid):
    for pid in _group_members(pgid):
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    if process.poll() is None:
        process.kill()
    process.wait()


def test_graceful_leader_exit_still_sweeps_survivors(tmp_path):
    """A wrapper that exits on SIGTERM must not leave its worker behind."""
    pidfile = tmp_path / "worker.pid"
    process = base.spawn_group([sys.executable, "-c", WRAPPER, str(pidfile)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pgid = process.pid
    try:
        assert _wait_until(lambda: pidfile.exists() and pidfile.read_text() != "")
        worker = int(pidfile.read_text())
        assert os.getpgid(worker) == pgid
        nginx = _stop_stand_in(process)
        base.Nginx.stop(nginx)   # leader dies of SIGTERM: rc -15 is a clean stop
        assert nginx.process is None
        assert _wait_until(lambda: not _group_members(pgid)), (
            f"worker survived the leader's graceful exit: {_group_members(pgid)}")
    finally:
        _cleanup(process, pgid)


def test_stop_sweeps_worker_of_already_exited_unreaped_master(tmp_path):
    """Master exited (zombie, unreaped) while its worker lives: stop() must
    still kill the worker, which needs the pgid kept reserved until then."""
    pidfile = tmp_path / "worker.pid"
    process = base.spawn_group([sys.executable, "-c", DYING_MASTER, str(pidfile)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pgid = process.pid
    try:
        assert _wait_until(lambda: pidfile.exists() and pidfile.read_text() != "")
        worker = int(pidfile.read_text())
        # zombie observed without reaping it (process.poll() would reap)
        assert _wait_until(lambda: os.waitid(
            os.P_PID, pgid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None)
        assert process.returncode is None
        assert _group_members(pgid) == [worker]
        nginx = _stop_stand_in(process)
        base.Nginx.stop(nginx)   # master rc 0
        assert _wait_until(lambda: not _group_members(pgid)), (
            f"worker of exited master survived stop: {_group_members(pgid)}")
    finally:
        _cleanup(process, pgid)


def test_stop_reaped_leader_sends_no_group_signal(monkeypatch):
    """Preserve: a leader already reaped never routes to killpg on stop."""
    process = base.spawn_group([sys.executable, "-c", "pass"])
    process.wait()
    calls = []
    monkeypatch.setattr(base.os, "killpg", lambda *args: calls.append(args))
    nginx = _stop_stand_in(process)
    base.Nginx.stop(nginx)
    assert calls == []
    assert base.wait_sweep_group(process, 1) == 0
    assert calls == []


def test_reap_spawned_sweeps_survivors_of_sigterm_leader(tmp_path, monkeypatch):
    """The atexit fallback reaper has the same gap as stop()."""
    pidfile = tmp_path / "worker.pid"
    process = base.spawn_group([sys.executable, "-c", WRAPPER, str(pidfile)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pgid = process.pid
    try:
        assert _wait_until(lambda: pidfile.exists() and pidfile.read_text() != "")
        monkeypatch.setattr(base, "_SPAWNED", [process])
        base._reap_spawned()
        assert process.returncode is not None
        assert _wait_until(lambda: not _group_members(pgid)), (
            f"worker survived _reap_spawned: {_group_members(pgid)}")
    finally:
        _cleanup(process, pgid)


def test_reap_spawned_sweeps_worker_of_exited_unreaped_master(tmp_path, monkeypatch):
    """_reap_spawned() must not poll() an exited leader before the sweep."""
    pidfile = tmp_path / "worker.pid"
    process = base.spawn_group([sys.executable, "-c", DYING_MASTER, str(pidfile)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pgid = process.pid
    try:
        assert _wait_until(lambda: pidfile.exists() and pidfile.read_text() != "")
        assert _wait_until(lambda: os.waitid(
            os.P_PID, pgid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None)
        assert process.returncode is None
        monkeypatch.setattr(base, "_SPAWNED", [process])
        base._reap_spawned()
        assert process.returncode is not None
        assert _wait_until(lambda: not _group_members(pgid)), (
            f"worker of exited master survived _reap_spawned: {_group_members(pgid)}")
    finally:
        _cleanup(process, pgid)


def test_reap_spawned_sweeps_when_observe_deadline_hits_before_leader_exit(
        tmp_path, monkeypatch):
    """Race: the observe loop times out with the leader still alive, then the
    leader dies before the poll()/wait() below. The sweep must already have
    happened while the leader was unreaped, not be skipped by the reap."""
    pidfile = tmp_path / "worker.pid"
    process = base.spawn_group([sys.executable, "-c", MASTER, str(pidfile)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pgid = process.pid
    try:
        assert _wait_until(lambda: pidfile.exists() and pidfile.read_text() != "")
        ticks = iter(range(0, 10_000_000, 1000))
        monkeypatch.setattr(base, "time", types.SimpleNamespace(
            monotonic=lambda: next(ticks), sleep=time.sleep))
        real_poll = process.poll
        state = {"first": True}

        def racing_poll():
            if state["first"]:
                state["first"] = False
                # leader alone dies now and becomes an unreaped zombie
                os.kill(process.pid, signal.SIGKILL)
                assert _wait_until(lambda: os.waitid(
                    os.P_PID, process.pid,
                    os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None)
            return real_poll()

        monkeypatch.setattr(process, "poll", racing_poll)
        monkeypatch.setattr(base, "_SPAWNED", [process])
        base._reap_spawned()
        assert process.returncode is not None
        assert _wait_until(lambda: not _group_members(pgid)), (
            f"worker survived the deadline/exit race: {_group_members(pgid)}")
    finally:
        _cleanup(process, pgid)
