"""Loopback HTTP regression cases. Run with a fresh nginx build in isolated Docker."""

import collections
import concurrent.futures
import contextlib
import email.utils
import http.client
import http.server
import io
import json
import os
import pathlib
import re
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import unittest.mock

LAST = "Wed, 21 Oct 2015 07:28:00 GMT"
RENEWAL_POLICY = {
    # (stored Cache-Control, validating Cache-Control)
    "/renew-error-add": ("max-age=1", "max-age=1, stale-if-error=30"),
    "/renew-error-drop": ("max-age=1, stale-if-error=30", "max-age=1"),
    "/renew-error-zero": ("max-age=1, stale-if-error=30",
                          "max-age=1, stale-if-error=0"),
    "/renew-error-keep": ("max-age=1, stale-if-error=4", None),
    "/renew-error-must": ("max-age=1", "max-age=1, must-revalidate, stale-if-error=30"),
    "/renew-error-proxy": ("max-age=1", "max-age=1, proxy-revalidate, stale-if-error=30"),
    "/renew-error-default": ("max-age=1, must-revalidate", "max-age=1"),
    "/renew-swr": ("max-age=1, must-revalidate", "max-age=1, stale-while-revalidate=30"),
    "/renew-swr-zero": ("max-age=1, must-revalidate", "max-age=1, stale-while-revalidate=0"),
    "/renew-swr-default": ("max-age=1, must-revalidate", "max-age=1"),
    "/renew-no-store": ("max-age=1", "no-store, max-age=60"),
    "/renew-expired": (None, None),
    "/renew-background": ("max-age=1", "max-age=1"),
}
ROOT = pathlib.Path(__file__).resolve().parents[3]


class Origin(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def policy(self, count, status):
        if self.path in RENEWAL_POLICY:
            return RENEWAL_POLICY[self.path][status == 304]
        policy = "public, max-age=60"
        if self.path == "/renew-omitted" and count == 1:
            policy = "public, max-age=1, stale-if-error=20"
        elif (self.path == "/changed" or self.path.startswith("/renew")) and count == 1:
            policy = "public, max-age=1"
        elif self.path == "/renew-private" and count == 2:
            policy = "private, max-age=60"
        elif self.path == "/renew-vary-same" and count > 1:
            policy = "max-age=60"
        elif self.path.startswith("/strict"):
            policy = "public, max-age=1, must-revalidate"
        elif self.path.startswith("/shared"):
            policy = "public, s-maxage=1"
        elif self.path == "/ordinary":
            policy = "public, max-age=1"
        elif self.path == "/age-header":
            policy = "public, max-age=3600"
        elif self.path == "/aged":
            policy = "public, max-age=56"
        return policy

    def burst_ready(self, state, count):
        if self.path == "/burst/control":
            if count > 1:
                state.overlap.set()
            return state.overlap.wait(timeout=4)
        if self.path.startswith("/burst"):
            time.sleep(0.02)
            return state.release_fill.wait(timeout=5)
        return True

    def renewal_headers(self, status, count):
        if self.path == "/renew-expired" and status == 304:
            self.send_header("Expires", LAST)
        if self.path == "/renew-targeted-retained" and status != 304:
            self.send_header("CDN-Cache-Control", "s-maxage=1")
        if self.path in ("/renew-targeted-max", "/renew-targeted-client") and status != 304:
            self.send_header("CDN-Cache-Control", "max-age=1")
        if (self.path == "/renew-targeted-added" and status == 304
                and count == 2):
            self.send_header("Surrogate-Control", "max-age=2")
        if (self.path == "/renew-opt-in-confirmed"
                or (self.path == "/renew-opt-in" and status != 304)):
            self.send_header("X-Cache-Opt-In", "yes")
        if self.path in ("/renew", "/renew-omitted"):
            if status == 304:
                self.send_header("x-revision", "new first")
                self.send_header("X-Revision", "new second")
                self.send_header("X-Added", "now present")
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "keep-alive, X-Ephemeral \t")
                self.send_header("cOnNeCtIoN", "  X-hOp-tRaCe\t, keep-alive")
                self.send_header("X-Ephemeral", "for this response")
                self.send_header("X-Hop-Trace", "for this hop")
                if self.path == "/renew":
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    for i in range(9):
                        self.send_header("Link", f'</asset-{i}>; rel="preload"')
            else:
                self.send_header("X-Revision", "old")
                self.send_header("X-Retained", "from the stored response")
                self.send_header("Content-Type", "application/octet-stream")
        if self.path == "/renew-size" and status == 304:
            self.send_header("X-Large", "a" * 1024)
        if self.path.startswith("/renew-vary"):
            vary = "Accept-Encoding"
            if self.path == "/renew-vary-change" and status == 304:
                vary = "Accept-Language"
            if self.path != "/renew-vary-add" or status == 304:
                self.send_header("Vary", vary)
            if self.path == "/renew-vary-short" and status != 304:
                self.send_header("Vary", "Accept-Language")

    def do_GET(self):
        state = self.server
        with state.lock:
            state.calls[self.path] += 1
            count = state.calls[self.path]
        if not self.burst_ready(state, count):
            self.send_error(504, "Timed out waiting for overlapping requests")
            return
        body = "A"
        if self.path == "/changed" and count > 1:
            body = "B"
        if self.path.startswith("/lang"):
            body = self.headers.get("Accept-Language", "")
        tag = f'"{body}"'
        validators = self.headers.get_all("If-None-Match", [])
        same = tag in validators
        full_status = 301 if self.path == "/renew-status" else 200
        status = 503 if state.down else 304 if same else full_status
        payload = body.encode() if status == full_status else b""
        with state.lock:
            state.full[self.path] += status == full_status
            state.validators[self.path].update(
                validators, self.headers.get_all("If-Modified-Since", []))
        policy = self.policy(count, status)
        self.send_response(status)
        if status != 503:
            self.send_header("ETag", tag)
            self.send_header("Last-Modified", LAST)
            if policy is not None and (self.path != "/renew-omitted" or status != 304):
                self.send_header("Cache-Control", policy)
            if self.path in ("/age-header", "/aged"):
                self.send_header("Age", "55")
            if self.path.startswith("/lang"):
                self.send_header("Vary", "Accept-Language")
            self.renewal_headers(status, count)
        if status != 304:
            self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class CacheFixture(unittest.TestCase):
    def setUp(self):
        self.home = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.nginx = pathlib.Path(os.environ["CT_NGINX"]).resolve(strict=True)
        self.module = pathlib.Path(os.environ["CT_MODULE"]).resolve(strict=True)
        (self.home / "logs").mkdir()
        self.origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        self.origin.socket.listen(128)
        self.origin.calls = collections.Counter()
        self.origin.full = collections.Counter()
        self.origin.validators = collections.defaultdict(set)
        self.origin.down = False
        self.origin.lock = threading.Lock()
        self.origin.overlap = threading.Event()
        self.origin.release_fill = threading.Event()
        self.addCleanup(self.origin.server_close)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.cmd = [str(self.nginx), "-p", str(self.home), "-c", "nginx.conf"]

    def configure(self, extra="", default=False, server=""):
        policy = "" if default else "cache_turbo_cache_control honor;"
        config = f"""
        load_module "{self.module}";
        worker_processes 2;
        events {{ worker_connections 512; }}
        http {{
            access_log off;
            cache_turbo_zone name=ct 16m;
            server {{
                listen 127.0.0.1:{self.port};
                {server}
                location = /stats {{ cache_turbo_admin ct; }}
                location / {{
                    cache_turbo ct;
                    {policy}
                    {extra}
                    proxy_pass http://127.0.0.1:{self.origin.server_port};
                }}
            }}
        }}"""
        (self.home / "nginx.conf").write_text(config)
        return subprocess.run(
            [*self.cmd, "-t"], text=True, capture_output=True, check=False
        )

    def start(self, extra="", default=False, server=""):
        check = self.configure(extra, default, server)
        self.assertEqual(check.returncode, 0, check.stderr)
        thread = threading.Thread(target=self.origin.serve_forever, args=(0.02,))
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.origin.shutdown)
        proc = self.enterContext(subprocess.Popen([*self.cmd, "-g", "daemon off;"]))
        self.addCleanup(proc.terminate)
        for _ in range(200):
            self.assertIsNone(proc.poll(), "nginx exited during startup")
            with (
                contextlib.suppress(ConnectionRefusedError),
                socket.create_connection(("127.0.0.1", self.port), timeout=1),
            ):
                return
            time.sleep(0.01)
        self.fail("nginx did not start")

    def get(self, path, method="GET", **headers):
        with contextlib.closing(
            http.client.HTTPConnection("127.0.0.1", self.port, timeout=8)
        ) as conn:
            conn.request(method, path, headers=headers)
            response = conn.getresponse()
            return response.status, response.read(), response.headers

    def prime(self, path):
        status, body, headers = self.get(path)
        full_status = 301 if path == "/renew-status" else 200
        self.assertEqual((status, body, headers["ETag"]), (full_status, b"A", '"A"'))
        self.assertEqual(self.origin.calls[path], 1)
        return headers

    def renew(self, path, tag):
        original = self.prime(path)
        time.sleep(2)
        status, body, headers = self.get(path, **{"If-None-Match": tag})
        self.assertEqual(
            (status, body, headers["ETag"], self.origin.calls[path]), (304, b"", tag, 2)
        )
        return original


class Responses(CacheFixture):
    def test_H1_different_validator(self):
        self.start("cache_turbo_stale_mult 1;")
        self.renew("/changed", '"B"')
        status, body, headers = self.get("/changed")
        self.assertEqual((status, body, headers["ETag"]), (200, b"B", '"B"'))

        # B was absent locally, so the first unconditional read may refill
        # it. The next one must hit B without going to the origin again.
        count = self.origin.calls["/changed"]
        status, body, headers = self.get("/changed")
        self.assertEqual(
            (status, body, headers["ETag"], headers["X-Cache"]),
            (200, b"B", '"B"', "HIT"),
        )
        self.assertEqual(self.origin.calls["/changed"], count)

    def test_H1_replacement_control(self):
        self.start("cache_turbo_stale_mult 1;")
        self.prime("/changed")
        time.sleep(2)
        self.assertEqual(
            self.get("/changed", **{"If-None-Match": '"A"'})[:2], (200, b"B")
        )
        self.assertEqual(self.get("/changed")[2]["X-Cache"], "HIT")
        self.assertEqual(self.origin.calls["/changed"], 2)

    def test_H2_metadata(self):
        self.start("cache_turbo_stale_mult 1;")
        original = self.renew("/renew", '"A"')
        time.sleep(2)
        status, body, headers = self.get("/renew")
        self.assertEqual(self.origin.calls["/renew"], 2)
        self.assertEqual(headers["X-Cache"], "HIT")
        self.assertEqual(
            (status, body, headers["Cache-Control"]), (200, b"A", "public, max-age=60")
        )
        self.assertEqual(headers.get_all("X-Revision"), ["new first", "new second"])
        self.assertEqual(headers["X-Added"], "now present")
        self.assertEqual(headers.get_all("Link"), [
            f'</asset-{i}>; rel="preload"' for i in range(9)
        ])
        self.assertEqual(headers["X-Retained"], "from the stored response")
        self.assertIsNone(headers["X-Ephemeral"])
        self.assertIsNone(headers["X-Hop-Trace"])
        self.assertEqual(headers["Content-Type"], "text/plain; charset=utf-8")
        self.assertEqual(headers["Content-Length"], "1")
        self.assertEqual(headers["Last-Modified"], LAST)
        old_date = email.utils.parsedate_to_datetime(original["Date"])
        new_date = email.utils.parsedate_to_datetime(headers["Date"])
        self.assertGreaterEqual((new_date - old_date).total_seconds(), 1)

    def test_H2_omitted_fields(self):
        self.start("cache_turbo_valid 5; cache_turbo_stale_mult 1;")
        self.renew("/renew-omitted", '"A"')
        status, body, headers = self.get("/renew-omitted")
        self.assertEqual((status, body, headers["X-Cache"]), (200, b"A", "HIT"))
        self.assertEqual(headers["Cache-Control"], "public, max-age=1, stale-if-error=20")
        self.assertEqual(headers["Content-Type"], "application/octet-stream")
        self.assertEqual(headers["X-Added"], "now present")
        self.assertEqual(self.origin.calls["/renew-omitted"], 2)

    def test_H2_same_vary(self):
        self.start("cache_turbo_stale_mult 1;")
        self.renew("/renew-vary-same", '"A"')
        status, body, headers = self.get("/renew-vary-same")
        self.assertEqual((status, body, headers["X-Cache"]), (200, b"A", "HIT"))
        self.assertEqual(headers["Vary"], "Accept-Encoding")
        self.assertEqual(headers["Cache-Control"], "max-age=60")
        self.assertEqual(self.origin.calls["/renew-vary-same"], 2)

    def test_H2_refuses_incompatible_replacement(self):
        self.start("cache_turbo_stale_mult 1; cache_turbo_max_size 512;")
        for path in (
            "/renew-vary-add", "/renew-vary-change", "/renew-vary-short",
            "/renew-size", "/renew-private",
        ):
            with self.subTest(path=path):
                self.renew(path, '"A"')
                status, body, headers = self.get(path)
                self.assertEqual((status, body), (200, b"A"))
                self.assertNotEqual(headers["X-Cache"], "HIT")
                self.assertEqual(self.origin.calls[path], 3)

    def test_H2_revalidation_policy(self):
        self.start()
        self.renew("/strict-renew", '"A"')
        time.sleep(2)
        result = self.get("/strict-renew")
        self.assertEqual((result[0], result[2]["X-Cache"]), (200, None))
        self.assertEqual(self.origin.calls["/strict-renew"], 3)

    def test_H2_stored_status_ttl(self):
        self.start(
            "cache_turbo_cache_control respect; cache_turbo_valid 15s; "
            "cache_turbo_valid 301 2s; cache_turbo_stale_mult 1;",
            default=True,
        )
        self.prime("/renew-status")
        time.sleep(3)
        self.assertEqual(self.get("/renew-status", **{"If-None-Match": '"A"'})[0], 304)
        self.assertEqual(self.origin.calls["/renew-status"], 2)
        status, body, headers = self.get("/renew-status")
        self.assertEqual((status, body, headers["X-Cache"]), (301, b"A", "HIT"))
        time.sleep(3)
        status, body, headers = self.get("/renew-status")
        self.assertEqual((status, body, headers["X-Cache"]), (301, b"A", None))
        self.assertEqual(self.origin.calls["/renew-status"], 3)

    def test_H2_refuses_no_store(self):
        self.start("cache_turbo_stale_mult 1;")
        self.renew("/renew-no-store", '"A"')
        status, body, headers = self.get("/renew-no-store")
        self.assertEqual((status, body, headers["X-Cache"]), (200, b"A", None))
        self.assertEqual(self.origin.calls["/renew-no-store"], 3)

    def test_H2_ignore_no_store(self):
        self.start(
            "cache_turbo_cache_control ignore; cache_turbo_valid 2s; "
            "cache_turbo_stale_mult 1;",
            default=True,
        )
        self.prime("/renew-no-store")
        time.sleep(3)
        self.assertEqual(self.get("/renew-no-store", **{"If-None-Match": '"A"'})[0], 304)
        status, body, headers = self.get("/renew-no-store")
        self.assertEqual((status, body, headers["X-Cache"]), (200, b"A", "HIT"))
        self.assertEqual(headers["Cache-Control"], "no-store, max-age=60")
        self.assertEqual(self.origin.calls["/renew-no-store"], 2)
        time.sleep(3)
        self.assertEqual(self.get("/renew-no-store")[2]["X-Cache"], None)
        self.assertEqual(self.origin.calls["/renew-no-store"], 3)

    def test_H2_swr_windows(self):
        self.start("cache_turbo_stale_mult 4; cache_turbo_beta 5000;")
        cases = {
            "/renew-swr": "STALE",
            "/renew-swr-zero": None,
            "/renew-swr-default": "STALE",
        }
        for path in cases:
            self.prime(path)
        time.sleep(2)
        for path in cases:
            self.assertEqual(self.get(path, **{"If-None-Match": '"A"'})[0], 304)
            self.assertEqual(self.origin.calls[path], 2)
        time.sleep(2)
        for path, expected in cases.items():
            with self.subTest(path=path):
                status, body, headers = self.get(path)
                self.assertEqual((status, body, headers["X-Cache"]), (200, b"A", expected))
                if expected is None:
                    self.assertEqual(self.origin.calls[path], 3)

    def test_H2_zero_error_window_overrides_retention(self):
        self.start("cache_turbo_stale_mult 1; cache_turbo_keep_stale 30s;")
        cases = {
            "/renew-error-zero": (503, b"", None),
            "/renew-error-default": (200, b"A", "STALE-IF-ERROR"),
        }
        for path in cases:
            self.prime(path)
        time.sleep(2)
        for path in cases:
            self.assertEqual(self.get(path, **{"If-None-Match": '"A"'})[0], 304)
            self.assertEqual(self.origin.calls[path], 2)
        time.sleep(2)
        self.origin.down = True
        for path, expected in cases.items():
            with self.subTest(path=path):
                status, body, headers = self.get(path)
                self.assertEqual((status, body, headers["X-Cache"]), expected)
                self.assertEqual(self.origin.calls[path], 3)

    def test_H2_error_windows(self):
        self.start("cache_turbo_stale_mult 1; cache_turbo_keep_stale off;")
        cases = {
            "/renew-error-add": (200, b"A", "STALE-IF-ERROR"),
            "/renew-error-keep": (200, b"A", "STALE-IF-ERROR"),
            "/renew-error-drop": (503, b"", None),
        }
        for path in cases:
            self.prime(path)
        time.sleep(3)
        for path in cases:
            self.assertEqual(self.get(path, **{"If-None-Match": '"A"'})[0], 304)
            self.assertEqual(self.origin.calls[path], 2)
        time.sleep(2)
        self.origin.down = True
        for path, expected in cases.items():
            with self.subTest(path=path):
                status, body, headers = self.get(path)
                self.assertEqual((status, body, headers["X-Cache"]), expected)
                self.assertEqual(self.origin.calls[path], 3)

    def test_H2_strict_windows(self):
        self.start("cache_turbo_stale_mult 4; cache_turbo_keep_stale 30s;")
        paths = ("/renew-error-must", "/renew-error-proxy")
        for path in paths:
            self.prime(path)
        time.sleep(4)
        for path in paths:
            self.assertEqual(self.get(path, **{"If-None-Match": '"A"'})[0], 304)
            self.assertEqual(self.origin.calls[path], 2)
        time.sleep(2)
        self.origin.down = True
        for path in paths:
            with self.subTest(path=path):
                status, body, headers = self.get(path)
                self.assertEqual((status, body, headers["X-Cache"]), (503, b"", None))
                self.assertEqual(self.origin.calls[path], 3)

    def test_H2_expires_deadline(self):
        self.start(
            "cache_turbo_valid 1s; cache_turbo_stale_mult 1; cache_turbo_keep_stale off;"
        )
        self.renew("/renew-expired", '"A"')
        status, body, headers = self.get("/renew-expired")
        self.assertEqual((status, body, headers["X-Cache"]), (200, b"A", None))
        self.assertEqual(self.origin.calls["/renew-expired"], 3)

    def test_H2_targeted_freshness(self):
        self.start("cache_turbo_stale_mult 1;")
        retained = ("/renew-targeted-retained", "/renew-targeted-max")
        added = "/renew-targeted-added"
        for path in (*retained, added):
            self.prime(path)
        time.sleep(2)
        for path in (*retained, added):
            self.assertEqual(self.get(path, **{"If-None-Match": '"A"'})[0], 304)
            self.assertEqual(self.origin.calls[path], 2)

        # The stored CDN policy was consumed on the original fill. A 304
        # without it cannot prove the public max-age governs the renewed entry.
        for path in retained:
            with self.subTest(path=path):
                self.assertIsNone(self.get(path)[2]["X-Cache"])
                self.assertEqual(self.origin.calls[path], 3)

        # The first 304 supplied a new edge TTL, which wins over public max-age.
        # After that TTL expires, a second 304 omits the consumed edge policy.
        status, body, headers = self.get(added)
        self.assertEqual((status, body, headers["X-Cache"]), (200, b"A", "HIT"))
        self.assertIsNone(headers["Surrogate-Control"])
        time.sleep(3)
        self.assertEqual(self.get(added, **{"If-None-Match": '"A"'})[0], 304)
        self.assertEqual(self.origin.calls[added], 3)
        self.assertIsNone(self.get(added)[2]["X-Cache"])
        self.assertEqual(self.origin.calls[added], 4)

    def poll_refreshes(self, requests):
        """Read each path through several refreshes; no client may wait."""
        self.start("cache_turbo_stale_mult 4; cache_turbo_beta 5000;")
        for path in requests:
            self.prime(path)
        seen = {path: collections.Counter() for path in requests}
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            for path, headers in requests.items():
                status, body, reply = self.get(path, **headers)
                self.assertIn((status, body), ((200, b"A"), (304, b"")))
                seen[path][reply["X-Cache"]] += 1
            time.sleep(0.05)
        for path in requests:
            with self.subTest(path=path):
                self.assertEqual(seen[path][None], 0, "a client waited for the origin")
                self.assertGreater(seen[path]["HIT"], 0)
                self.assertGreater(self.origin.calls[path], 2)

    def test_H2_targeted_background_refresh_fetches_body(self):
        # A 304 cannot renew a targeted TTL, so each refresh must bring a body,
        # whatever copy the client that triggered it holds.
        paths = {
            "/renew-targeted-max": {},
            # The last two are only as long as the validators' names.
            "/renew-targeted-client": {
                "If-None-Match": '"A"', "If-Modified-Since": LAST,
                "X-Request-Tag": "1", "X-Forwarded-Proto": "http",
            },
        }
        self.poll_refreshes(paths)
        for path in paths:
            self.assertEqual(self.origin.full[path], self.origin.calls[path])
            self.assertEqual(self.origin.validators[path], set())

    def test_H2_known_background_refresh_revalidates(self):
        path = "/renew-background"
        self.poll_refreshes({path: {}})
        self.assertEqual(self.origin.full[path], 1)
        self.assertEqual(self.origin.validators[path], {'"A"'})

    def test_H2_requires_origin_opt_in(self):
        self.start("cache_turbo_stale_mult 1; cache_turbo_require_header X-Cache-Opt-In;")
        self.renew("/renew-opt-in", '"A"')
        self.assertIsNone(self.get("/renew-opt-in")[2]["X-Cache"])
        self.assertEqual(self.origin.calls["/renew-opt-in"], 3)
        self.renew("/renew-opt-in-confirmed", '"A"')
        status, body, headers = self.get("/renew-opt-in-confirmed")
        self.assertEqual((status, body, headers["X-Cache"]), (200, b"A", "HIT"))
        self.assertIsNone(headers["X-Cache-Opt-In"])
        self.assertEqual(self.origin.calls["/renew-opt-in-confirmed"], 2)

    def test_H3_expired(self):
        self.start()
        for key in ("/strict", "/shared"):
            self.prime(key)
        time.sleep(2)
        for key in ("/strict", "/shared"):
            with self.subTest(key=key):
                status, body, headers = self.get(key)
                self.assertEqual(
                    (status, body, headers["X-Cache"], self.origin.calls[key]),
                    (200, b"A", None, 2),
                )

    def test_H3_outage(self):
        self.start("cache_turbo_stale_mult 1;")
        for key in ("/ordinary", "/strict", "/shared"):
            self.prime(key)
        time.sleep(2)
        self.origin.down = True
        status, body, headers = self.get("/ordinary")
        self.assertEqual(
            (status, body, headers["X-Cache"]), (200, b"A", "STALE-IF-ERROR")
        )
        for key in ("/strict", "/shared"):
            with self.subTest(key=key):
                self.assertEqual(self.get(key)[0], 503)
                self.assertEqual(self.origin.calls[key], 2)

    def test_H4_age(self):
        self.start()
        self.prime("/age-header")
        headers = self.get("/age-header")[2]
        self.assertEqual(headers["X-Cache"], "HIT")
        self.assertGreaterEqual(int(headers["Age"]), 55)

    def test_H4_remaining_lifetime(self):
        self.start("cache_turbo_stale_mult 1;")
        self.prime("/aged")
        self.prime("/zero")
        time.sleep(2)
        self.assertEqual(self.get("/zero")[2]["X-Cache"], "HIT")
        self.assertEqual(self.get("/aged")[0], 200)
        self.assertEqual(self.origin.calls["/aged"], 2)

    def _conditional_head(self, headers):
        # http.client deliberately discards HEAD payloads. Read through
        # connection close to check framing as well as validator precedence.
        request = ["HEAD /conditional HTTP/1.1", "Host: 127.0.0.1", "Connection: close"]
        request.extend(f"{k}: {v}" for k, v in headers.items())
        with socket.create_connection(("127.0.0.1", self.port), timeout=8) as sock:
            sock.sendall(("\r\n".join(request) + "\r\n\r\n").encode("ascii"))
            with sock.makefile("rb") as stream:
                raw, sep, body = stream.read().partition(b"\r\n\r\n")
        self.assertTrue(sep)
        self.assertEqual(body, b"")
        status, fields = raw.split(b"\r\n", 1)
        return (
            int(status.split()[1]),
            body,
            http.client.parse_headers(io.BytesIO(fields + sep)),
        )

    def test_H5_validator_precedence(self):
        self.start()
        self.prime("/conditional")
        for method in ("GET", "HEAD"):
            for tag, date, expected in (
                ('"A"', LAST, 304),
                ('"B"', None, 200),
                (None, LAST, 304),
                ('"B"', LAST, 200),
                ('W/"A"', LAST, 304),
                ('*', LAST, 304),
                ('invalid', LAST, 200),
                (None, "invalid", 200),
            ):
                with self.subTest(method=method, tag=tag, date=date):
                    headers = {
                        k: v
                        for k, v in (
                            ("If-None-Match", tag),
                            ("If-Modified-Since", date),
                        )
                        if v
                    }
                    if method == "HEAD":
                        status, body, response = self._conditional_head(headers)
                    else:
                        status, body, response = self.get(
                            "/conditional", method, **headers
                        )
                    self.assertEqual(response["X-Cache"], "HIT")
                    self.assertEqual(status, expected)
                    self.assertEqual(
                        body, b"A" if method == "GET" and expected == 200 else b""
                    )
        self.assertEqual(self.origin.calls["/conditional"], 1)


class Settings(CacheFixture):
    def start(self, extra="", default=False, server=""):
        if self._testMethodName.startswith("test_C1_"):
            # A worker's sanitizer report or crash changes no response and no
            # exit status seen here. Cleanups run last-in first-out, so this
            # one reads the logs after nginx has exited.
            self.addCleanup(self._assert_clean_logs)
            report = f":log_path={self.home}/sanitizer"
            self.enterContext(unittest.mock.patch.dict(os.environ, {
                name: os.environ.get(name, "") + report
                for name in ("ASAN_OPTIONS", "UBSAN_OPTIONS")}))
        super().start(extra, default, server)

    def _assert_clean_logs(self):
        reports = [path.read_text(errors="replace")
                   for path in self.home.glob("sanitizer.*")]
        self.assertEqual(reports, [])
        log = (self.home / "logs" / "error.log").read_text(errors="replace")
        # "Can't open file": a worker could not write its report file.
        for marker in ("[alert]", "[emerg]", "Sanitizer", "runtime error:",
                       "Can't open file"):
            self.assertNotIn(marker, log)

    def ok(self, path, **headers):
        """get() that requires a 200: an error answer has no X-Cache either."""
        status, body, response = self.get(path, **headers)
        self.assertEqual(status, 200, (path, headers, body))
        return status, body, response

    def test_C1_language(self):
        self.start()
        self._languages()

    def test_C1_script(self):
        self.start()
        self._languages(("zh-Hans", "zh-Hant"))

    def test_C1_case_and_weights(self):
        self.start()
        self._shared("pt-BR,pt;q=0.9", "PT-br;q=0.5")
        self.assertEqual(self.origin.calls["/lang"], 1)

    def test_C1_long_tags(self):
        self.start()
        self._languages(("x" * 34 + "a", "x" * 34 + "b"))
        tags = ["y" * 36, "z" * 36, "y" * 64, "y" * 65]
        tags += ["en-x-" + "a" * 75 + end for end in "ab"]
        for lang in tags:
            _, body, response = self.ok("/lang-over", **{"Accept-Language": lang})
            self.assertEqual((body, response["X-Cache"]), (lang.encode(), None))
        for lang in tags:
            _, body, response = self.ok(
                "/lang-over", **{"Accept-Language": lang.upper() + ",de"})
            self.assertEqual((body, response["X-Cache"]), (lang.encode(), "HIT"))
        self.assertEqual(self.origin.calls["/lang-over"], len(tags))

    def test_C1_control_byte(self):
        """A byte below the space ends the tag, from the lowest to the highest."""
        self.start()
        for byte in ("\x01", "\x1f"):
            with self.subTest(byte=byte):
                self._shared("pt", "pt" + byte + "x")

    def test_C1_leading_delimiters(self):
        """An origin ignores these bytes, so the class must ignore them too."""
        self.start()
        for number, lead in enumerate(("\t", ",", "\t, ,\t", "," * 40)):
            with self.subTest(lead=lead):
                path = f"/lang-lead{number}"
                bodies = []
                for lang in ("pt-BR", "de-DE"):
                    _, body, response = self.ok(
                        path, **{"Accept-Language": lead + lang})
                    self.assertIsNone(response["X-Cache"])
                    self.assertTrue(body.endswith(lang.encode()), body)
                    bodies.append(body)
                _, body, response = self.ok(path)
                self.assertEqual((body, response["X-Cache"]), (b"", None))
                for lang, stored in zip(("PT-br", "de-DE"), bodies, strict=True):
                    _, body, response = self.ok(path, **{"Accept-Language": lang})
                    self.assertEqual((body, response["X-Cache"]), (stored, "HIT"))
                self.assertEqual(self.origin.calls[path], 3)

    def test_C1_leading_delimiters_long_tag(self):
        """Skipped bytes do not count as part of a long tag."""
        self.start()
        self._shared("x" * 35, "\t," + "x" * 35)
        self.ok("/lang-over", **{"Accept-Language": "y" * 36})
        response = self.ok("/lang-over", **{"Accept-Language": "\t" + "y" * 36})[2]
        self.assertEqual(response["X-Cache"], "HIT")

    def test_C1_only_delimiters(self):
        self.start()
        self.assertEqual(self.ok("/lang")[1], b"")
        for value in ("", ",", "\t", "\t, ,\t", "," * 40):
            with self.subTest(value=value):
                _, body, response = self.ok("/lang", **{"Accept-Language": value})
                self.assertEqual((body, response["X-Cache"]), (b"", "HIT"))

    def test_C1_coarse_keeps_leading_bytes(self):
        """`primary` keeps the keys of earlier releases, odd bytes included."""
        self.start("cache_turbo_vary_language primary;")
        self.ok("/lang", **{"Accept-Language": "pt-BR"})
        self.assertEqual(self.ok("/lang")[1], b"")
        _, body, response = self.ok("/lang", **{"Accept-Language": "\tpt-PT"})
        self.assertEqual((body, response["X-Cache"]), (b"pt-PT", None))
        response = self.ok("/lang", **{"Accept-Language": "\tpt-BR"})[2]
        self.assertEqual(response["X-Cache"], "HIT")
        response = self.ok("/lang", **{"Accept-Language": ",pt-BR"})[2]
        self.assertEqual(response["X-Cache"], "HIT")
        self.assertEqual(self.origin.calls["/lang"], 3)

    def test_C1_coarse(self):
        self.start("cache_turbo_vary_language primary;")
        for other in ("pt-PT", "pt", "PT,en", "pt;q=0.5"):
            self._shared("pt-BR", other)
        self.assertEqual(self.origin.calls["/lang"], 1)
        self.assertEqual(self.ok("/lang", **{"Accept-Language": ""})[1], b"")

    def test_C1_inheritance(self):
        proxy = f"proxy_pass http://127.0.0.1:{self.origin.server_port};"
        self.start(
            f"""
            location /lang-inherited {{ {proxy} }}
            location /lang-override {{ cache_turbo_vary_language tag; {proxy} }}
            """,
            server="cache_turbo_vary_language primary;",
        )
        for path, shared in (("/lang", "HIT"), ("/lang-inherited", "HIT"),
                             ("/lang-override", None)):
            with self.subTest(path=path):
                self.ok(path, **{"Accept-Language": "pt-BR"})
                response = self.ok(path, **{"Accept-Language": "pt-PT"})[2]
                self.assertEqual(response["X-Cache"], shared)

    def test_C1_ignored_axis_with_key(self):
        """The README recipe: the locale is in the key, the axis is ignored."""
        self.start('cache_turbo_key "$host$request_uri|$http_accept_language";'
                   "cache_turbo_vary_ignore Accept-Language;")
        self._languages()

    def test_C1_invalid_mode(self):
        check = self.configure("cache_turbo_vary_language region;")
        self.assertEqual(check.returncode, 1, check.stderr)
        self.assertIn('invalid value "region"', check.stderr)

    def _shared(self, first, second):
        self.ok("/lang", **{"Accept-Language": first})
        _, body, response = self.ok("/lang", **{"Accept-Language": second})
        self.assertEqual((body, response["X-Cache"]), (first.encode(), "HIT"))

    def _languages(self, pair=("pt-BR", "pt-PT")):
        for count, lang in enumerate(pair, 1):
            headers = {"Accept-Language": lang}
            self.assertEqual(self.get("/lang", **headers)[:2], (200, lang.encode()))
            status, body, response = self.get("/lang", **headers)
            self.assertEqual(
                (status, body, response["X-Cache"]), (200, lang.encode(), "HIT")
            )
            self.assertEqual(self.origin.calls["/lang"], count)

    def test_C1_explicit_control(self):
        self.start('cache_turbo_key "$host$request_uri|$http_accept_language";')
        self._languages()

    def test_C2_readme_interval(self):
        syntax = re.findall(
            r"^\s*(cache_turbo_vary_marker_revalidate\s+[^;\s]+;)",
            (ROOT / "README.md").read_text(),
            re.MULTILINE,
        )
        self.assertTrue(syntax, "Keep an executable example in the directive reference")
        for directive in syntax:
            with self.subTest(directive=directive):
                check = self.configure(directive)
                self.assertEqual(check.returncode, 0, check.stderr)

    def test_C2_full_example(self):
        example = (
            (ROOT / "README.md")
            .read_text()
            .split("## Full example (the works)")[1]
            .split("```nginx")[1]
            .split("```")[0]
        )
        settings = re.findall(
            r"^\s*(cache_turbo_(?:key|normalize_vary|auto_vary)\s+[^;]+;)",
            example,
            re.MULTILINE,
        )
        self.assertTrue(
            any(line.split()[0] == "cache_turbo_key" for line in settings),
            "Full example must exercise the configured cache key",
        )
        check = self.configure(" ".join(settings))
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertNotIn("[warn]", check.stderr)

    def test_C4_preset_inheritance(self):
        proxy = f"proxy_pass http://127.0.0.1:{self.origin.server_port};"
        self.start(f"""
            cache_turbo_preset conservative;
            add_header X-Beta $cache_turbo_beta always;
            location /inherited/ {{ {proxy} }}
            location /override/ {{ cache_turbo_preset aggressive; {proxy} }}
            location /explicit/ {{ cache_turbo_beta 700; {proxy} }}
        """)
        for path, beta in (("/inherited/a", "500"),
                           ("/override/a", "3000"),
                           ("/explicit/a", "700")):
            with self.subTest(path=path):
                status, _, headers = self.get(path)
                self.assertEqual(status, 200)
                self.assertEqual(headers["X-Beta"], beta)

    def test_C4_preset_default(self):
        self.start("add_header X-Beta $cache_turbo_beta always;")
        status, _, headers = self.get("/default")
        self.assertEqual(status, 200)
        self.assertEqual(headers["X-Beta"], "1000")

    def _retry_after_inheritance(self, parent, child, expected):
        self.start(f"""
            cache_turbo_breaker on;
            cache_turbo_breaker_threshold 1;
            cache_turbo_breaker_open 17s;
            {parent}
            location /child/ {{ {child} proxy_pass http://127.0.0.1:{self.origin.server_port}; }}
        """)
        self.origin.down = True
        status, _, _ = self.get("/child/trip")
        self.assertEqual(status, 503)
        self.assertEqual(self.origin.calls["/child/trip"], 1)
        status, _, headers = self.get("/child/cold")
        self.assertEqual(status, 503)
        self.assertEqual(self.origin.calls["/child/cold"], 0)
        self.assertEqual(headers.get("Retry-After"), expected)

    def test_C4_retry_after_inherited(self):
        self._retry_after_inheritance("cache_turbo_breaker_retry_after 7s;", "", "7")

    def test_C4_retry_after_override(self):
        self._retry_after_inheritance("cache_turbo_breaker_retry_after 7s;",
                                      "cache_turbo_breaker_retry_after 9s;", "9")

    def test_C4_retry_after_default(self):
        self._retry_after_inheritance("", "cache_turbo_breaker_open 13s;", "13")

    def test_C4_retry_after_zero(self):
        self._retry_after_inheritance("cache_turbo_breaker_retry_after 7s;",
                                      "cache_turbo_breaker_retry_after 0;", None)

    def test_C4_numeric_limits(self):
        for name, low, high in [
            ("min_uses", 1, 32),
            ("stale_mult", 1, 8),
            ("warm_max", 1, 4096),
            ("warm_rate", 1, 1000),
            ("min_uses_window", 0, 86400),
            ("l2_negative_ttl", 0, 60),
            ("vary_marker_revalidate", 0, 60),
        ]:
            for n in sorted({-1, 0, 1, high, high + 1}):
                with self.subTest(option=name, value=n):
                    check = self.configure(f"cache_turbo_{name} {n};")
                    self.assertEqual(
                        check.returncode == 0, low <= n <= high, check.stderr
                    )
                    if check.returncode:
                        self.assertIn("cache_turbo_" + name, check.stderr)
            with self.subTest(option=name, duplicate=True):
                check = self.configure(f"cache_turbo_{name} 1; " * 2)
                self.assertNotEqual(check.returncode, 0)
                self.assertIn("duplicate", check.stderr)

    def test_C2_interval(self):
        for value, valid in (
            ("0", True),
            ("1", True),
            ("2", True),
            ("60", True),
            ("61", False),
            ("-1", False),
        ):
            with self.subTest(value=value):
                check = self.configure(f"cache_turbo_vary_marker_revalidate {value};")
                self.assertEqual(check.returncode == 0, valid, check.stderr)

    def test_C2_raw_key_warning(self):
        lookalike = "set $cache_turbo_normalized_args_extra x; "
        lookalike += "cache_turbo_key $cache_turbo_normalized_args_extra;"
        braced_lookalike = "set $cache_turbo_normalized_args_extra x; "
        braced_lookalike += "cache_turbo_key ${cache_turbo_normalized_args_extra};"
        for key in ("", "cache_turbo_key $uri;", lookalike, braced_lookalike):
            with self.subTest(key=key):
                check = self.configure(
                    f"{key} cache_turbo_normalize_vary encoding device;"
                )
                self.assertEqual(check.returncode, 0, check.stderr)
                self.assertNotIn("partitioned TWICE", check.stderr)

    def test_C2_normalized_key_warnings(self):
        for variable in (
            "$cache_turbo_normalized_args",
            "${cache_turbo_normalized_args}",
            "$CACHE_TURBO_NORMALIZED_ARGS",
            "${CACHE_TURBO_NORMALIZED_ARGS}",
            "$Cache_Turbo_Normalized_Args",
            "${Cache_Turbo_Normalized_Args}",
        ):
            for axis in ("encoding", "device"):
                with self.subTest(variable=variable, axis=axis):
                    check = self.configure(
                        f"cache_turbo_key $uri{variable}; "
                        f"cache_turbo_normalize_vary {axis};"
                    )
                    self.assertEqual(check.returncode, 0, check.stderr)
                    self.assertIn(f"includes '{axis}'", check.stderr)

    def test_C2_auto_vary_off(self):
        check = self.configure(
            "cache_turbo_key $cache_turbo_normalized_args; "
            "cache_turbo_normalize_vary encoding device; cache_turbo_auto_vary off;"
        )
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertNotIn("partitioned TWICE", check.stderr)
        check = self.configure(
            "cache_turbo_auto_vary off; cache_turbo_key_encoded_origin on;"
        )
        self.assertNotEqual(check.returncode, 0, check.stderr)
        self.assertIn("cache_turbo_key_encoded_origin requires cache_turbo_auto_vary",
                      check.stderr)

    def test_C3_defaults(self):
        self.start(default=True)
        self.prime("/default")
        self.assertEqual(self.get("/default")[2]["X-Cache"], "HIT")
        self.assertEqual(
            self.get("/unseen", **{"Cache-Control": "only-if-cached"})[0], 504
        )
        self.assertEqual(self.origin.calls["/unseen"], 0)

    def test_C3_backend_selection(self):
        check = self.configure("cache_turbo_backend wordpress;", True)
        self.assertEqual(check.returncode, 0, check.stderr)
        for name in ("auto", "generic"):
            with self.subTest(name=name):
                check = self.configure(f"cache_turbo_backend {name};", True)
                self.assertNotEqual(check.returncode, 0)
                self.assertIn("cache_turbo_backend", check.stderr)


class Bursts(CacheFixture):
    def test_P1_unlocked_control(self):
        self.start("cache_turbo_lock off;", default=True)
        barrier = threading.Barrier(8, timeout=10)

        def request(_):
            barrier.wait()
            self.assertEqual(self.get("/burst/control")[:2], (200, b"A"))

        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            list(pool.map(request, range(8)))
        self.assertGreater(self.origin.calls["/burst/control"], 1)
        self.assertEqual(self._waits(), 0)

    def _waits(self):
        status, body, _ = self.get("/stats")
        self.assertEqual(status, 200)
        return json.loads(body)["lock_waits"]

    def test_P1_collapse(self):
        self.start(default=True)
        barrier = threading.Barrier(32, timeout=10)

        def request(path):
            barrier.wait()
            start = time.monotonic()
            status, body, headers = self.get(path)
            self.assertEqual((status, body), (200, b"A"))
            return headers["X-Cache"], time.monotonic() - start

        with concurrent.futures.ThreadPoolExecutor(32) as pool:
            for i in range(3):
                key = f"/burst/{i}"
                before = self._waits()
                self.origin.release_fill.clear()
                try:
                    pending = [pool.submit(request, key) for _ in range(32)]
                    deadline = time.monotonic() + 3
                    while self._waits() <= before:
                        if time.monotonic() >= deadline:
                            self.fail(f"No lock waiter observed for {key} within 3s")
                        time.sleep(0.005)
                finally:
                    self.origin.release_fill.set()
                first = [future.result() for future in pending]
                self.assertEqual(self.origin.calls[key], 1)
                self.assertEqual(sum(hit == "HIT" for hit, _ in first), 31)
                repeat = list(pool.map(request, [key] * 32))
                self.assertEqual(sum(hit == "HIT" for hit, _ in repeat), 32)
                self.assertEqual(self.origin.calls[key], 1)
                print(
                    "Gated origin (at least 20ms), cold burst median (ms)",
                    round(sorted(ms for _, ms in first)[15] * 1000, 1),
                )
