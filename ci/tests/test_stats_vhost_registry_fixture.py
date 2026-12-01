"""Failure-path controls for the native vhost fixtures."""

import signal
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock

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


@pytest.mark.parametrize("returncode", [1, -11])
def test_abnormal_master_exit_kills_owned_group(tmp_path, monkeypatch, returncode):
    server = registry.Server.__new__(registry.Server)
    server.root = tmp_path
    (tmp_path / "error.log").write_text("")
    server.process = Mock(pid=4321, returncode=returncode)
    server.process.poll.return_value = returncode
    server.process.communicate.return_value = (None, None)
    killpg = Mock()
    monkeypatch.setattr(registry.os, "killpg", killpg)
    with pytest.raises(AssertionError, match="master-clean-exit"):
        server.stop()
    server.process.send_signal.assert_not_called()
    killpg.assert_called_once_with(4321, signal.SIGKILL)
