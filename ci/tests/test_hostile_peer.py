"""Self-tests: every primitive of ci/tools/hostile_peer.py."""

import contextlib
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import hostile_peer as hp  # noqa: E402
from hostile_peer import Peer, Step  # noqa: E402


def resp(*args: bytes) -> bytes:
    out = b"*%d\r\n" % len(args)
    for a in args:
        out += b"$%d\r\n%s\r\n" % (len(a), a)
    return out


def dial(peer: Peer) -> socket.socket:
    if peer.unix_path:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(3)
        s.connect(peer.unix_path)
        return s
    return socket.create_connection(("127.0.0.1", peer.port), 3)


def recv_all(s: socket.socket) -> bytes:
    """Read until EOF; a reset counts as the end with whatever arrived."""
    buf = b""
    while True:
        try:
            d = s.recv(4096)
        except ConnectionResetError:
            return buf + b"<RST>"
        if not d:
            return buf
        buf += d


def test_reply_bytes_verbatim_and_prefix_match() -> None:
    with Peer([[Step(expect=b"GET ct:", reply=b"$3\r\nabc\r\n")]]) as p:
        with dial(p) as s:
            s.sendall(resp(b"get", b"ct:key"))
            assert s.recv(64) == b"$3\r\nabc\r\n"
        assert p.mismatches == []


def test_prefix_mismatch_recorded_and_closes() -> None:
    with Peer([[Step(expect=b"SET ", reply=b"+OK\r\n")]]) as p:
        with dial(p) as s:
            s.sendall(resp(b"GET", b"k"))
            assert recv_all(s) == b""       # closed without the reply
        (idx, want, got), = p.mismatches
        assert (idx, want, got.args) == (0, b"SET ", (b"GET", b"k"))


def test_mismatch_ignore_still_replies() -> None:
    step = Step(expect=b"SET ", reply=b"+OK\r\n", on_mismatch="ignore")
    with Peer([[step]]) as p, dial(p) as s:
        s.sendall(resp(b"GET", b"k"))
        assert s.recv(16) == b"+OK\r\n"
        assert len(p.mismatches) == 1


def test_chunking_with_per_chunk_delay() -> None:
    # Byte content and pacing only: TCP does not preserve write boundaries, so
    # chunk sizes are asserted at the send side (test_send_chunk_boundaries).
    reply = b"$10\r\n0123456789\r\n"
    with Peer([[Step(reply=reply, chunk=4, delay=0.05)]]) as p, dial(p) as s:
        t0 = time.monotonic()
        s.sendall(resp(b"GET", b"k"))
        s.settimeout(3)
        got = b""
        while len(got) < len(reply):
            d = s.recv(4096)
            assert d
            got += d
        elapsed = time.monotonic() - t0
    assert got == reply
    # 17 bytes / 4 = 5 chunks, each preceded by 50 ms
    assert elapsed >= 0.2


def test_drip_records_client_close_during_the_delay() -> None:
    """A client that closes mid-drip is recorded closed while the peer waits
    for its next chunk, not one whole drip delay later: a send after the FIN
    still succeeds, only the one after it fails."""
    with Peer([[Step(reply=b"x" * 8, chunk=1, delay=0.3)]]) as p:
        s = dial(p)
        s.sendall(resp(b"GET", b"k"))
        assert s.recv(1) == b"x"                 # first chunk, at ~0.3 s
        t_close = time.monotonic()
        s.close()
        assert p.wait_for_closed(1, timeout=3.0)
        closed = p.connections[0].closed
    assert closed is not None
    # Without the watch: next send at +0.3 s succeeds, +0.6 s fails.
    assert closed - t_close < 0.2, closed - t_close


def test_drip_watch_never_consumes_a_pipelined_command() -> None:
    """Bytes the client sends during a drip are not a close: the drip runs
    to the end and the pipelined command still gets its own reply."""
    script = [Step(reply=b"abcd", chunk=1, delay=0.05),
              Step(reply=b"+OK\r\n")]
    with Peer([script]) as p, dial(p) as s:
        s.sendall(resp(b"GET", b"k") + resp(b"GET", b"j"))
        s.settimeout(3)
        got = b""
        while len(got) < len(b"abcd+OK\r\n"):
            d = s.recv(4096)
            assert d
            got += d
        assert got == b"abcd+OK\r\n"
        assert [c.args for c in p.commands()] == [(b"GET", b"k"),
                                                  (b"GET", b"j")]


def test_drip_watch_sees_a_command_pipelined_mid_drip() -> None:
    """A command the client sends while the drip is paused takes the
    peek-sees-data branch of _pause: the watch does not treat it as a close,
    the drip runs to the end, and the pipelined command gets its own reply."""
    script = [Step(reply=b"abcd", chunk=1, delay=0.2),
              Step(reply=b"+OK\r\n")]
    with Peer([script]) as p, dial(p) as s:
        s.sendall(resp(b"GET", b"k"))
        s.settimeout(3)
        assert s.recv(1) == b"a"            # first chunk: the drip is running
        s.sendall(resp(b"GET", b"j"))       # lands inside a later pause
        assert p.connections[0].closed is None
        got = b"a"
        while len(got) < len(b"abcd+OK\r\n"):
            d = s.recv(4096)
            assert d
            got += d
        assert got == b"abcd+OK\r\n"
        assert [c.args for c in p.commands()] == [(b"GET", b"k"),
                                                  (b"GET", b"j")]


class _RecSock:
    def __init__(self) -> None:
        self.sent: list[bytes] = []
        self.at: list[float] = []

    def sendall(self, b: bytes) -> None:
        self.sent.append(bytes(b))
        self.at.append(time.monotonic())


def recv_n(s: socket.socket, n: int) -> bytes:
    """Read exactly n bytes of the stream (a recv may return part of a reply
    or several replies at once)."""
    buf = b""
    while len(buf) < n:
        d = s.recv(n - len(buf))
        assert d, f"EOF after {len(buf)} of {n} bytes"
        buf += d
    return buf


def test_send_chunk_boundaries() -> None:
    reply = b"$10\r\n0123456789\r\n"
    p = Peer([[]])
    rec = _RecSock()
    assert p._send(rec, Step(reply=reply, chunk=4))        # type: ignore[arg-type]
    assert [len(c) for c in rec.sent] == [4, 4, 4, 4, 1]
    assert b"".join(rec.sent) == reply
    one = _RecSock()
    assert p._send(one, Step(reply=reply))                 # type: ignore[arg-type]
    assert one.sent == [reply]


def test_late_unsolicited_bytes_after_delay() -> None:
    rec = _RecSock()
    p = Peer([[]])
    assert p._send(rec, Step(reply=b"+OK\r\n", late=b"$-1\r\n",  # type: ignore[arg-type]
                             late_delay=0.15))
    assert rec.sent == [b"+OK\r\n", b"$-1\r\n"]   # reply first, late separately
    # The delay sits BETWEEN the two writes (not before the first one).
    assert rec.at[1] - rec.at[0] >= 0.15
    none = _RecSock()
    assert p._send(none, Step(reply=b"+OK\r\n"))     # type: ignore[arg-type]
    assert none.sent == [b"+OK\r\n"]                 # no late write by default
    with pytest.raises(ValueError):
        Step(late=b"x", late_delay=-1)
    with Peer([[Step(reply=b"+OK\r\n", late=b":1\r\n", late_delay=0.1)]]) as q, \
            dial(q) as s:
        s.sendall(resp(b"SET", b"k", b"v"))
        s.settimeout(3)
        # Stream read: a recv may return both replies, or part of the first.
        assert recv_n(s, 9) == b"+OK\r\n:1\r\n"


def test_late_gap_check_catches_a_delay_before_the_first_write() -> None:
    """Negative control: the total-elapsed assertion the test used to make
    passes for a sender that sleeps 150 ms and then writes both replies back
    to back; the inter-write gap check does not."""
    reg = _RecSock()
    t0 = time.monotonic()
    time.sleep(0.15)                      # regressed: delay before reply 1
    reg.sendall(b"+OK\r\n")
    reg.sendall(b"$-1\r\n")
    assert time.monotonic() - t0 >= 0.15           # old oracle: passes
    assert reg.at[1] - reg.at[0] < 0.15            # new oracle: fails it


def test_negative_data_length_rejected() -> None:
    rd = hp._Reader(None)                                  # type: ignore[arg-type]
    rd.buf = b"abc"
    with pytest.raises(hp._ProtocolError):
        rd.exact(-2)
    assert rd.buf == b"abc"
    assert rd.exact(0) == b""                              # zero stays valid
    with Peer([[Step(reply=b"+OK\r\n")]]) as p, dial(p) as s:
        s.sendall(b"*1\r\n$-2\r\nPING\r\n")
        assert recv_all(s) in (b"", b"<RST>")              # closed, no reply
        assert p.wait_for_closed(1)
        assert p.commands() == []
    with Peer([[Step(reply=b"STORED\r\n")]], proto="memcached") as p, dial(p) as s:
        s.sendall(b"set k 0 0 -2\r\nhi\r\n")
        assert recv_all(s) in (b"", b"<RST>")
        assert p.wait_for_closed(1)
        assert p.commands() == []
    with Peer([[Step(reply=b"+OK\r\n")]]) as p, dial(p) as s:   # $0 valid
        s.sendall(b"*1\r\n$0\r\n\r\n")
        assert s.recv(16) == b"+OK\r\n"


def test_responder_valueerror_recorded_in_errors() -> None:
    def respond(_cmd: hp.Command) -> Step | None:
        raise ValueError("responder bug")
    with Peer(responder=respond) as p, dial(p) as s:
        s.sendall(resp(b"PING"))
        assert recv_all(s) in (b"", b"<RST>")
        assert p.wait_for_closed(1)
        assert len(p.errors) == 1 and isinstance(p.errors[0], ValueError)
        assert not isinstance(p.errors[0], hp._ProtocolError)


def test_malformed_client_input_is_silent() -> None:
    for payload in (b"*1\r\n$-2\r\nPING\r\n", b"*x\r\n", b"*1\r\n$zz\r\n",
                    b"*1\r\n+OK\r\n"):
        with Peer([[Step(reply=b"+OK\r\n")]]) as p, dial(p) as s:
            s.sendall(payload)
            assert recv_all(s) in (b"", b"<RST>")
            assert p.wait_for_closed(1)
            assert p.errors == []


def test_bad_script_selection_still_closes_connection() -> None:
    def boom(_i: int) -> list[Step]:
        raise RuntimeError("selector")

    for peer in (Peer(boom), Peer([])):
        with peer as p, dial(p) as s:
            assert p.wait_for_closed(1)
            assert recv_all(s) in (b"", b"<RST>")
            assert p.connections[0].closed is not None
            assert p._socks == set()
            assert len(p.errors) == 1


def test_close_after_reply() -> None:
    with Peer([[Step(reply=b"+OK\r\n", then=hp.CLOSE)]]) as p, dial(p) as s:
        s.sendall(resp(b"PING"))
        assert recv_all(s) == b"+OK\r\n"
        assert p.wait_for_closed(1)


def test_truncated_reply_then_close() -> None:
    with Peer([[Step(reply=b"$10\r\nabc", then=hp.CLOSE)]]) as p, dial(p) as s:
        s.sendall(resp(b"GET", b"k"))
        assert recv_all(s) == b"$10\r\nabc"


def test_rst_after_reply() -> None:
    with Peer([[Step(reply=b"+OK\r\n", then=hp.RST)]]) as p, dial(p) as s:
        s.sendall(resp(b"PING"))
        out = recv_all(s)
    assert out in (b"<RST>", b"+OK\r\n<RST>")     # reset, never a clean EOF


def test_never_reply_holds_connection_open() -> None:
    with Peer([[Step(never=True)]]) as p, dial(p) as s:
        s.sendall(resp(b"GET", b"k"))
        s.settimeout(0.4)
        with pytest.raises(TimeoutError):
            s.recv(16)
        assert p.commands()[0].args == (b"GET", b"k")
        assert not p.wait_for_closed(1, timeout=0.2)  # still open


def test_half_close_then_connection_keeps_reading() -> None:
    steps = [Step(reply=b"+A\r\n", then=hp.HALF_CLOSE),
             Step(reply=b"+B\r\n")]
    with Peer([steps]) as p, dial(p) as s:
        s.sendall(resp(b"X"))
        s.settimeout(3)
        assert s.recv(16) == b"+A\r\n"
        assert s.recv(16) == b""                      # FIN from the peer
        s.sendall(resp(b"Y"))                         # our write side is open
        assert p.wait_for_commands(2)
        assert p.commands()[1].args == (b"Y",)


def test_script_exhausted_closes_and_none_keeps_open() -> None:
    with Peer([[Step(reply=b"+1\r\n")]]) as p, dial(p) as s:
        s.sendall(resp(b"A"))
        assert s.recv(16) == b"+1\r\n"
        s.sendall(resp(b"B"))
        assert recv_all(s) == b""
    with Peer([[]], on_exhausted=hp.NONE) as p, dial(p) as s:
        s.sendall(resp(b"A"))
        s.settimeout(0.3)
        with pytest.raises(TimeoutError):
            s.recv(16)


def test_unix_socket() -> None:
    with tempfile.TemporaryDirectory() as d:
        path = str(Path(d) / "peer.sock")
        with Peer([[Step(reply=b"+OK\r\n")]], unix_path=path) as p:
            assert p.address == path
            with dial(p) as s:
                s.sendall(resp(b"PING"))
                assert s.recv(16) == b"+OK\r\n"


def test_caller_given_and_ephemeral_port() -> None:
    with Peer([[]]) as p:
        assert p.port > 0
        free = p.port
    with Peer([[Step(reply=b"+OK\r\n")]], port=free) as p2, dial(p2) as s:
        assert p2.port == free
        s.sendall(resp(b"PING"))
        assert s.recv(16) == b"+OK\r\n"


def test_records_connections_and_commands_thread_safely() -> None:
    scripts = [[Step(reply=b"+OK\r\n")] * 2, [Step(reply=b"+OK\r\n")]]
    with Peer(scripts) as p:
        a, b = dial(p), dial(p)
        a.sendall(resp(b"SET", b"k", b"v\r\nx"))      # binary-safe argument
        a.recv(16)
        b.sendall(resp(b"DEL", b"k"))
        b.recv(16)
        a.sendall(b"PING\r\n")                        # inline command
        a.recv(16)
        a.close()
        b.close()
        assert p.wait_for_closed(2)
        assert p.accepted == 2
        recs = p.connections
        assert [c.args for c in recs[0].commands] == \
            [(b"SET", b"k", b"v\r\nx"), (b"PING",)]
        assert [c.args for c in recs[1].commands] == [(b"DEL", b"k")]
        assert [c.conn for c in p.commands()] == [0, 0, 1]


def test_script_selector_callable_per_connection() -> None:
    def pick(i: int) -> list[Step]:
        return [Step(reply=b"+%d\r\n" % i)]
    with Peer(pick) as p:
        for want in (b"+0\r\n", b"+1\r\n"):
            with dial(p) as s:
                s.sendall(resp(b"X"))
                assert s.recv(16) == want


def test_responder_mode() -> None:
    def respond(cmd: hp.Command) -> Step | None:
        return Step(reply=b":%d\r\n" % len(cmd.args))
    with Peer(responder=respond) as p, dial(p) as s:
        s.sendall(resp(b"A", b"B", b"C"))
        assert s.recv(16) == b":3\r\n"


def test_memcached_lines_and_data_block() -> None:
    steps = [Step(expect=b"SET k", reply=b"STORED\r\n"),
             Step(expect=b"get k", reply=b"VALUE k 0 2\r\nhi\r\nEND\r\n")]
    with Peer([steps], proto="memcached") as p, dial(p) as s:
        s.sendall(b"set k 0 0 5\r\nab\r\nc\r\n")      # data holds CRLF
        assert s.recv(16) == b"STORED\r\n"
        s.sendall(b"get k\r\n")
        assert s.recv(64) == b"VALUE k 0 2\r\nhi\r\nEND\r\n"
        cmds = p.commands()
        assert cmds[0].data == b"ab\r\nc" and cmds[1].data is None
        assert p.mismatches == []


def test_stop_unblocks_held_connection_and_is_idempotent() -> None:
    p = Peer([[Step(never=True)]]).start()
    s = dial(p)
    s.sendall(resp(b"GET", b"k"))
    assert p.wait_for_commands(1)
    p.stop()
    p.stop()
    s.settimeout(3)
    assert recv_all(s) in (b"", b"<RST>")
    s.close()


def test_invalid_construction_rejected() -> None:
    with pytest.raises(ValueError):
        Step(then="explode")
    with pytest.raises(ValueError):
        Step(chunk=-1)
    with pytest.raises(ValueError):
        Peer()
    with pytest.raises(ValueError):
        Peer([[]], proto="http")


def test_unix_socket_file_removed_so_path_is_reusable() -> None:
    with tempfile.TemporaryDirectory() as d:
        path = str(Path(d) / "peer.sock")
        for _ in range(2):
            with Peer([[Step(reply=b"+OK\r\n")]], unix_path=path) as p:
                with dial(p) as s:
                    s.sendall(resp(b"PING"))
                    assert s.recv(16) == b"+OK\r\n"
            assert not Path(path).exists()


def test_responder_mismatch_index_is_command_ordinal() -> None:
    with Peer(responder=lambda c: Step(expect=b"SET ", reply=b"+OK\r\n",
                                       on_mismatch="ignore")) as p:
        with dial(p) as s:
            s.sendall(resp(b"SET", b"k", b"v"))
            s.recv(16)
            s.sendall(resp(b"GET", b"k"))
            s.recv(16)
        assert [m[0] for m in p.mismatches] == [1]


# --------------------------------------------------------------------------- #
# TLS wrapper (HARD-L4)
# --------------------------------------------------------------------------- #

HELLO = b"\x16\x03\x01\x00\x05hello"     # a TLS handshake record (0x16...)


@pytest.fixture(scope="module")
def tls_paths(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    d = tmp_path_factory.mktemp("tls")
    key, crt = d / "k.pem", d / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(key), "-out", str(crt), "-days", "1",
                    "-subj", "/CN=localhost"], check=True, timeout=30,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return {"cert": str(crt), "key": str(key)}


def tls_peer(paths: dict[str, str], script: list[Step] | None = None,
             **tls_kw: object) -> Peer:
    ctx = None
    if tls_kw.get("hello", hp.H_SERVE) == hp.H_SERVE:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(paths["cert"], paths["key"])
    return Peer([script or []], tls=hp.Tls(ctx=ctx, **tls_kw))  # type: ignore[arg-type]


def tls_dial(peer: Peer, paths: dict[str, str]) -> ssl.SSLSocket:
    cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    cctx.load_verify_locations(paths["cert"])
    cctx.check_hostname = False
    raw = socket.create_connection(("127.0.0.1", peer.port), 3)
    raw.settimeout(3)
    return cctx.wrap_socket(raw)


@contextlib.contextmanager
def tls_pair(paths: dict[str, str], script: list[Step]):
    with tls_peer(paths, script) as p, tls_dial(p, paths) as c:
        yield c


def test_tls_serve_records_handshake_and_decrypted_commands(
        tls_paths: dict[str, str]) -> None:
    with tls_peer(tls_paths,
                  [Step(expect=b"GET k", reply=b"$-1\r\n")]) as p:
        with tls_dial(p, tls_paths) as c:
            c.sendall(resp(b"GET", b"k"))
            assert c.recv(64) == b"$-1\r\n"
        assert p.wait_for_closed(1)
        (rec,) = p.connections
        assert rec.handshaked and rec.hello_seen and not rec.plaintext
        assert [x.line for x in rec.commands] == [b"GET k"]
        assert p.mismatches == []


def test_tls_plaintext_client_recorded_and_never_served(
        tls_paths: dict[str, str]) -> None:
    with tls_peer(tls_paths, [Step(reply=b"+OK\r\n")]) as p:
        with dial(p) as s:
            s.sendall(resp(b"GET", b"k"))
            assert recv_all(s) == b""
        assert p.wait_for_closed(1)
        (rec,) = p.connections
        assert rec.plaintext.startswith(b"*2\r\n") and not rec.handshaked
        assert not rec.hello_seen and rec.commands == []


def test_tls_hello_stall_holds_open_until_client_closes(
        tls_paths: dict[str, str]) -> None:
    with tls_peer(tls_paths, hello=hp.H_STALL) as p:
        with dial(p) as s:
            s.sendall(HELLO)
            s.settimeout(0.3)
            with pytest.raises(TimeoutError):
                s.recv(16)                  # never answered
            assert p.connections[0].closed is None
        assert p.wait_for_closed(1)
        assert p.connections[0].hello_seen and not p.connections[0].handshaked


def test_tls_hello_plaintext_reply_alert_close_rst(
        tls_paths: dict[str, str]) -> None:
    cases = [({"hello": hp.H_PLAINTEXT, "hello_reply": b"$-1\r\n"},
              b"$-1\r\n"),
             ({"hello": hp.H_ALERT}, hp.ALERT_HANDSHAKE_FAILURE),
             ({"hello": hp.H_CLOSE}, b""),
             ({"hello": hp.H_RST}, b"<RST>")]
    for kw, want in cases:
        with tls_peer(tls_paths, **kw) as p:     # type: ignore[arg-type]
            with dial(p) as s:
                s.sendall(HELLO)
                assert recv_all(s) == want, kw
            assert p.wait_for_closed(1)
            assert p.connections[0].hello_seen


def test_tls_endings_close_notify_vs_truncation_vs_raw_alert(
        tls_paths: dict[str, str]) -> None:
    half = b"$40\r\nHL2"
    # close_notify: the client sees a clean TLS EOF after the partial reply.
    with tls_pair(tls_paths, [Step(reply=half, then=hp.CLOSE_NOTIFY)]) as c:
        c.sendall(resp(b"GET", b"k"))
        assert c.recv(64) == half
        assert c.recv(64) == b""
    # bare FIN: no close_notify, a strict client sees the truncation.
    with tls_pair(tls_paths, [Step(reply=half, then=hp.CLOSE)]) as c:
        c.suppress_ragged_eofs = False  # pyright: ignore[reportAttributeAccessIssue]
        c.sendall(resp(b"GET", b"k"))
        assert c.recv(64) == half
        with pytest.raises(ssl.SSLEOFError):
            c.recv(64)
    # plaintext alert record in the encrypted stream: undecryptable.
    with tls_pair(tls_paths, [Step(reply=half, then=hp.RAW_ALERT)]) as c:
        c.sendall(resp(b"GET", b"k"))
        assert c.recv(64) == half
        with pytest.raises(ssl.SSLError):
            c.recv(64)


def test_tls_failed_handshake_recorded_and_closed(
        tls_paths: dict[str, str]) -> None:
    with tls_peer(tls_paths) as p:
        with dial(p) as s:
            s.sendall(HELLO + b"x" * 40)      # a TLS record, not a ClientHello
            recv_all(s)
        assert p.wait_for_closed(1)
        (rec,) = p.connections
        assert rec.hello_seen and not rec.handshaked and rec.tls_error


def test_tls_construction_rejected() -> None:
    with pytest.raises(ValueError):
        hp.Tls(hello="bogus")
    with pytest.raises(ValueError):
        hp.Tls(hello=hp.H_SERVE)             # serve needs a context
    with pytest.raises(ValueError):
        Step(then="bogus")
    Step(then=hp.CLOSE_NOTIFY)
    Step(then=hp.RAW_ALERT)
