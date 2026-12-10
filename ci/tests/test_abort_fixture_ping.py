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
    assert client.buf == b""            # it read past the PING to the real ACK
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
        end = time.monotonic() + 3.0     # bounded: a regression must fail, not hang
        while not stop.is_set() and time.monotonic() < end:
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


def _send_split(peer: socket.socket, data: bytes, pieces: int,
                gap: float) -> threading.Thread:
    step = max(1, len(data) // pieces)

    def run() -> None:
        try:
            for i in range(0, len(data), step):
                peer.sendall(data[i:i + step])
                time.sleep(gap)
        except OSError:
            return

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


def test_wait_ping_ack_split_ack_past_deadline_times_out() -> None:
    # 17-byte ACK in 4 pieces, 0.15s apart: every recv() is inside a fresh
    # 0.3s timeout, but the whole frame lands after ~0.45s > the 0.3s deadline
    client, peer = _client()
    ack = af._h2_frame(6, af.H2_FLAG_ACK, 0, b"12345678")
    scale = af.sanitizer_time_scale()   # wait_ping_ack scales its deadline
    thread = _send_split(peer, ack, 4, 0.15 * scale)
    began = time.monotonic()
    try:
        with pytest.raises(AssertionError, match="no PING ACK"):
            client.wait_ping_ack(b"12345678", timeout=0.3)
        elapsed = time.monotonic() - began
    finally:
        thread.join(2)
    assert elapsed < 0.6 * scale


def test_wait_ping_ack_split_ack_inside_deadline_succeeds() -> None:
    client, peer = _client()
    ack = af._h2_frame(6, af.H2_FLAG_ACK, 0, b"12345678")
    thread = _send_split(peer, ack, 4, 0.02 * af.sanitizer_time_scale())
    try:
        client.wait_ping_ack(b"12345678", timeout=3.0)
    finally:
        thread.join(2)


def test_wait_ping_ack_restores_socket_timeout() -> None:
    client, peer = _client()
    client.sock.settimeout(7.5)
    peer.sendall(af._h2_frame(6, af.H2_FLAG_ACK, 0, b"12345678"))
    client.wait_ping_ack(b"12345678")
    assert client.sock.gettimeout() == 7.5


def test_read_frame_buffered_frame_past_deadline_times_out() -> None:
    client, _peer = _client()
    client.buf = af._h2_frame(6, af.H2_FLAG_ACK, 0, b"12345678")
    with pytest.raises(TimeoutError):
        client._read_frame(time.monotonic() - 1)
    assert client._read_frame(time.monotonic() + 5)[0] == 6


def test_wait_ping_ack_ignores_ack_on_nonzero_stream() -> None:
    client, peer = _client()
    peer.sendall(af._h2_frame(6, af.H2_FLAG_ACK, 3, b"12345678"))   # malformed
    with pytest.raises(AssertionError, match="no PING ACK"):
        client.wait_ping_ack(b"12345678", timeout=0.1)
    peer.sendall(af._h2_frame(6, af.H2_FLAG_ACK, 0, b"12345678"))
    client.wait_ping_ack(b"12345678")
