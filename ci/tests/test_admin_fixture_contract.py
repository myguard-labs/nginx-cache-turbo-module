# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Controls for admin runtime fixture observations and cleanup."""
import socket
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from areas import admin


@pytest.mark.parametrize("body", [b"", b"unexpected"])
def test_head_wire_reads_body(body):
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        def serve():
            conn, _ = server.accept()
            with conn:
                conn.recv(4096)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n" + body)
        thread = threading.Thread(target=serve)
        thread.start()
        status, actual, headers = admin._fetch_head_wire(server.getsockname()[1], "/stats")
        thread.join()
    assert (status, actual, headers["content-type"]) == (200, body, "application/json")


def test_shutdown_timeout_kills_and_reaps():
    class Process:
        def __init__(self):
            self.events = []
        def terminate(self):
            self.events.append("terminate")
        def wait(self, timeout=None):
            self.events.append(("wait", timeout))
            if timeout:
                raise subprocess.TimeoutExpired("server", timeout)
            return -9
        def kill(self):
            self.events.append("kill")
    process = Process()
    assert admin._stop_admin_server(process) == -9
    assert process.events == ["terminate", ("wait", 10), "kill", ("wait", None)]


def test_shutdown_reaps_real_process():
    process = subprocess.Popen(
        [sys.executable, "-c", "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); print('ready', flush=True); time.sleep(30)"],
        stdout=subprocess.PIPE, text=True,
    )
    try:
        assert process.stdout.readline().strip() == "ready"
        class ShortGrace:
            def terminate(self):
                process.terminate()
            def wait(self, timeout=None):
                return process.wait(timeout=0.05 if timeout else None)
            def kill(self):
                process.kill()
        assert admin._stop_admin_server(ShortGrace()) != 0
        assert process.poll() is not None
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        process.stdout.close()


def test_shutdown_normal_and_already_exited():
    class Process:
        def send_signal(self, sig):
            assert sig == 3
            raise ProcessLookupError
        def wait(self, timeout=None):
            assert timeout == 10
            return 0
    assert admin._stop_admin_server(Process(), 3) == 0


@pytest.mark.parametrize("probe_reaches_origin", [True, False])
def test_expired_probe_occurs_after_scrapes(monkeypatch, probe_reaches_origin):
    origin = SimpleNamespace(fail=False, hits=0, hits_for=lambda needle: origin.hits)
    events = []
    state = '{"breaker_state":"open"}'
    def fetch(port, path, **kwargs):
        events.append(path)
        if path.startswith("/o45/"):
            if origin.fail and (events.count(path) == 2 or probe_reaches_origin):
                origin.hits += 1
            return (503 if origin.fail else 200), "", {}
        return 200, ('cache_turbo_breaker_state{zone="o45z"} 1\n'
                     if "prometheus" in path else state), {}
    monkeypatch.setattr(admin, "fetch", fetch)
    monkeypatch.setattr(admin, "_fetch_head_wire", lambda *args: (200, b"", {}))
    monkeypatch.setattr(admin.time, "sleep", lambda seconds: events.append(seconds))
    monkeypatch.setattr(admin, "drain_origin", lambda origin: None)
    if probe_reaches_origin:
        admin.test_admin_expired_breaker_scrape(SimpleNamespace(port=1), origin)
        assert events.index(2.3) < events.index("/_cache_o45?autotune=1") < len(events) - 1
        assert events[-1] == "/o45/c239-expired"
    else:
        with pytest.raises(AssertionError, match="expired breaker probe did not reach origin"):
            admin.test_admin_expired_breaker_scrape(SimpleNamespace(port=1), origin)
    assert not origin.fail
