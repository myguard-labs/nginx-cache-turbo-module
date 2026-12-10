"""Self-test: the abort fixture's HTTP/2 PING barrier
(ci/tools/abort_fixture.py `H2Client.ping` / `wait_ping_ack`)."""

import socket
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import abort_fixture as af


def _client() -> tuple[af.H2Client, socket.socket]:
    mine, peer = socket.socketpair()
    client = af.H2Client.__new__(af.H2Client)
    client.sock, client.buf = mine, b""
    return client, peer


def test_ping_frame_is_type6_stream0_8_bytes() -> None:
    client, peer = _client()
    client.ping(b"12345678")
    assert peer.recv(64) == af._h2_frame(6, 0, 0, b"12345678")


def test_ping_rejects_wrong_payload_length() -> None:
    client, _peer = _client()
    with pytest.raises(AssertionError):
        client.ping(b"short")


def test_wait_ping_ack_skips_other_frames_and_acks_settings() -> None:
    client, peer = _client()
    peer.sendall(af._h2_frame(af.H2_SETTINGS, 0, 0)
                 + af._h2_frame(6, 0, 0, b"12345678")       # a PING, not an ACK
                 + af._h2_frame(6, af.H2_FLAG_ACK, 0, b"12345678"))
    client.wait_ping_ack(b"12345678")
    peer.settimeout(2)                  # a missing SETTINGS ACK fails, not hangs
    assert peer.recv(64) == af._h2_frame(af.H2_SETTINGS, af.H2_FLAG_ACK, 0)


def test_wait_ping_ack_rejects_wrong_payload_and_goaway() -> None:
    client, peer = _client()
    peer.sendall(af._h2_frame(6, af.H2_FLAG_ACK, 0, b"87654321"))
    with pytest.raises(AssertionError):
        client.wait_ping_ack(b"12345678")
    client, peer = _client()
    peer.sendall(af._h2_frame(af.H2_GOAWAY, 0, 0, b"\0" * 8))
    with pytest.raises(AssertionError):
        client.wait_ping_ack(b"12345678")


def test_wait_ping_ack_is_a_deadline_not_an_idle_timeout() -> None:
    client, peer = _client()
    stop = threading.Event()

    def chatter() -> None:
        # unrelated frames every 10ms: an idle timeout would never fire
        while not stop.is_set():
            try:
                peer.sendall(af._h2_frame(af.H2_WINDOW_UPDATE, 0, 0, b"\0\0\0\1"))
            except OSError:
                return
            time.sleep(0.01)

    thread = threading.Thread(target=chatter, daemon=True)
    thread.start()
    began = time.monotonic()
    try:
        with pytest.raises(AssertionError, match="no PING ACK"):
            client.wait_ping_ack(b"12345678", timeout=0.2)
    finally:
        stop.set()
        thread.join(2)
    assert time.monotonic() - began < 1.5


def test_wait_ping_ack_silent_peer_times_out_as_assertion() -> None:
    client, _peer = _client()
    with pytest.raises(AssertionError, match="no PING ACK"):
        client.wait_ping_ack(b"12345678", timeout=0.1)
