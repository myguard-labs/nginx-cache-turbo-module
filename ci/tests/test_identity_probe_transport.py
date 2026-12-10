"""Local controls for contrib/cache-turbo-identity-probe.py (no nginx, no Redis).

A stdlib socket server on 127.0.0.1 answers per identity header, so the probe's
truncated-body and third-fetch Set-Cookie checks run end to end.
"""
import contextlib
import io
import socketserver
import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "contrib"))
import importlib.util

_spec = importlib.util.spec_from_file_location(
    "identity_probe", ROOT / "contrib" / "cache-turbo-identity-probe.py")
probe = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(probe)


class Server:
    """Serves replies[i] to request i (body, set-cookie, declared-length)."""

    def __init__(self, replies):
        self.replies = list(replies)
        outer = self

        class H(socketserver.StreamRequestHandler):
            def handle(self):
                while self.rfile.readline().strip():
                    pass
                body, cookie, declared = outer.replies.pop(0)
                head = f"HTTP/1.1 200 OK\r\nContent-Length: {declared}\r\n"
                if cookie:
                    head += f"Set-Cookie: {cookie}\r\n"
                self.wfile.write((head + "\r\n").encode() + body)

        self.srv = socketserver.TCPServer(("127.0.0.1", 0), H)
        self.srv.daemon_threads = True
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return f"http://127.0.0.1:{self.srv.server_address[1]}/x"

    def __exit__(self, *a):
        self.srv.shutdown()
        self.srv.server_close()


def run(replies):
    out = io.StringIO()
    with Server(replies) as url, contextlib.redirect_stdout(out):
        rc = probe.main([url, "-A", "X-Id: a", "-B", "X-Id: b",
                         "--timeout", "5"])
    return rc, out.getvalue()


def seq(items):
    return [(b, c, len(b)) for b, c in items]


class TruncatedBody(unittest.TestCase):
    def test_short_body_is_transport_error(self):
        # Content-Length: 5 but only "AB" then close; distinct prefixes per id
        r = [(b"AB", None, 5), (b"CD", None, 5)] * 3
        rc, out = run(r)
        self.assertEqual(rc, 2, out)
        self.assertTrue(out.startswith("ERROR"), out)
        self.assertIn("truncated", out)

    def test_complete_body_control(self):
        rc, out = run(seq([(b"AAAAA", None), (b"BBBBB", None)] * 3))
        self.assertEqual(rc, 0, out)
        self.assertTrue(out.startswith("OK"), out)


class ThirdFetchCookie(unittest.TestCase):
    def test_cookie_from_other_identity_on_repeat_is_leak(self):
        r = seq([(b"a", "sa=1"), (b"b", "sb=1"), (b"a", "sb=1"),
                 (b"b", "sb=1"), (b"a", "sa=1"), (b"b", "sb=1")])
        rc, out = run(r)
        self.assertEqual(rc, 1, out)
        self.assertTrue(out.startswith("LEAK"), out)
        self.assertIn("sb=1", out)

    def test_same_identity_repeated_cookie_is_ok(self):
        r = seq([(b"a", "sa=1"), (b"b", "sb=1"), (b"a", "sa=1")] * 2)
        rc, out = run(r)
        self.assertEqual(rc, 0, out)
        self.assertTrue(out.startswith("OK"), out)


if __name__ == "__main__":
    unittest.main()
