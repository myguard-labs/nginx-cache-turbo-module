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


def run(replies, extra=(), a="X-Id: a", b="X-Id: b"):
    out = io.StringIO()
    err = io.StringIO()
    with Server(replies) as url, contextlib.redirect_stdout(out), \
            contextlib.redirect_stderr(err):
        rc = probe.main([url, "-A", a, "-B", b, "--timeout", "5", *extra])
    return rc, out.getvalue() + err.getvalue()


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
        self.assertIn("sb", out)
        self.assertNotIn("sb=1", out)
        self.assertNotIn("=", out.split("LEAK", 1)[1].split("Set-Cookie", 1)[1])

    def test_same_identity_repeated_cookie_is_ok(self):
        r = seq([(b"a", "sa=1"), (b"b", "sb=1"), (b"a", "sa=1"),
                 (b"b", "sb=1"), (b"a", "sa=1"), (b"b", "sb=1")])
        rc, out = run(r)
        self.assertEqual(rc, 0, out)
        self.assertTrue(out.startswith("OK"), out)

    def test_previous_clean_fixture_order_was_a_leak_control(self):
        # round 2 (requests B,A,B) answered a,b,a: B receives A's body
        r = seq([(b"a", "sa=1"), (b"b", "sb=1"), (b"a", "sa=1")] * 2)
        rc, out = run(r)
        self.assertEqual(rc, 1, out)
        self.assertTrue(out.startswith("LEAK"), out)


class CrossRound(unittest.TestCase):
    def test_cross_round_body_leak(self):
        # request 4 is B and receives A's earlier body
        rc, out = run(seq([(b"a", None), (b"b", None), (b"a", None),
                           (b"a", None), (b"b", None), (b"a", None)]))
        self.assertEqual(rc, 1, out)
        self.assertEqual(out.count("LEAK"), 1, out)
        self.assertIn("request 4", out)

    def test_cross_round_cookie_leak(self):
        # A,B,A,B,A,B answered sa,sb,sa,sa,sb,sa with distinct bodies
        cs = ["sa=1", "sb=1", "sa=1", "sa=1", "sb=1", "sa=1"]
        bodies = [b"a1", b"b1", b"a2", b"b2", b"a3", b"b3"]
        rc, out = run(seq(list(zip(bodies, cs, strict=True))))
        self.assertEqual(rc, 1, out)
        self.assertEqual(out.count("LEAK"), 1, out)
        self.assertIn("sa", out)
        self.assertNotIn("sa=1", out)

    def test_malformed_cookie_never_echoes_text(self):
        r = seq([(b"a1", "TOKEN; Path=/"), (b"b1", None), (b"a2", "TOKEN; Path=/"),
                 (b"b2", "TOKEN; Path=/"), (b"a3", None), (b"b3", None)])
        rc, out = run(r)
        self.assertEqual(rc, 1, out)
        self.assertNotIn("TOKEN", out)
        self.assertNotIn("Path", out)
        self.assertIn("<unnamed-cookie>", out)


class NoSecretsInOutput(unittest.TestCase):
    TOK_A = "tokA-9f3c1d"
    TOK_B = "tokB-77e2ab"

    def test_set_cookie_value_and_attrs_never_printed(self):
        r = seq([(b"a", "sa=SECRETA; Path=/; HttpOnly"),
                 (b"b", "sb=SECRETB; Secure"),
                 (b"a", "sb=SECRETB; Secure")] * 2)
        for extra in ((), ("-v",)):
            r2 = list(r)
            rc, out = run(r2, extra)
            self.assertEqual(rc, 1, out)
            for secret in ("SECRETA", "SECRETB", "HttpOnly", "Path=/"):
                self.assertNotIn(secret, out)

    def test_identity_header_values_never_printed(self):
        for extra in ((), ("-v",)):
            for r, want in ((seq([(b"x", None)] * 6), 1),
                            (seq([(b"a", None), (b"b", None)] * 3), 0)):
                rc, out = run(r, extra, f"Authorization: {self.TOK_A}",
                              f"Authorization: {self.TOK_B}")
                self.assertEqual(rc, want, out)
                self.assertNotIn(self.TOK_A, out)
                self.assertNotIn(self.TOK_B, out)

    def test_error_paths_never_print_header_values(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = probe.main(["http://127.0.0.1:1/x", "-A",
                             f"Authorization {self.TOK_A}", "-B", "X: b"])
        self.assertEqual(rc, 2)
        self.assertTrue(out.getvalue().startswith("ERROR"))
        self.assertNotIn(self.TOK_A, out.getvalue())

    def _main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = probe.main(argv)
        return rc, out.getvalue() + err.getvalue()

    def test_newline_in_header_value_never_printed(self):
        for sep in ("\r\n", "\n", "\r", "\x00", "\x07"):
            rc, out = self._main(["http://127.0.0.1:1/x", "-A",
                                  f"X-Id: ok{sep}{self.TOK_A}", "-B", "X-Id: b"])
            self.assertEqual(rc, 2, out)
            self.assertTrue(out.startswith("ERROR"), out)
            self.assertNotIn(self.TOK_A, out)
            self.assertIn("identity A", out)
            self.assertIn("X-Id", out)

    def test_newline_in_value_past_validation_is_not_echoed(self):
        # library-built exception text must never reach the output
        orig = probe.parse_headers
        probe.parse_headers = lambda items, who: [
            ("X-Id", f"a\r\n{self.TOK_A}" if who == "A" else "b")]
        try:
            rc, out = self._main(["http://127.0.0.1:%d/x" % self._port(),
                                  "-A", "X: a", "-B", "X: b"])
        finally:
            probe.parse_headers = orig
        self.assertEqual(rc, 2, out)
        self.assertNotIn(self.TOK_A, out)

    @staticmethod
    def _port():
        import socket
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        return port

    def test_url_userinfo_never_printed(self):
        url = f"http://user:SECRETPW@127.0.0.1:{self._port()}/x"
        rc, out = self._main([url, "-A", "X: a", "-B", "X: b",
                              "--timeout", "2"])
        self.assertEqual(rc, 2, out)
        self.assertTrue(out.startswith("ERROR"), out)
        self.assertNotIn("SECRETPW", out)
        self.assertNotIn("user:", out)

    def test_bad_header_name_not_echoed(self):
        rc, out = self._main(["http://127.0.0.1:1/x", "-A",
                              f"Bad Name{self.TOK_A}: v", "-B", "X: b"])
        self.assertEqual(rc, 2, out)
        self.assertNotIn(self.TOK_A, out)


if __name__ == "__main__":
    unittest.main()
