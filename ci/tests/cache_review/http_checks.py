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
import struct
import subprocess
import tempfile
import threading
import time
import unittest

LAST = "Wed, 21 Oct 2015 07:28:00 GMT"
ROOT = pathlib.Path(__file__).resolve().parents[3]
RENEWAL_POLICY = {
    "/renew-policy/must": ("max-age=2, must-revalidate", None),
    "/renew-policy/proxy": ("max-age=2, proxy-revalidate", None),
    "/renew-policy/shared": ("s-maxage=2, max-age=40", None),
    "/renew-policy/cdn": (None, "s-maxage=2, max-age=40"),
    "/renew-policy/superseded": ("s-maxage=40", "max-age=2"),
}


def unused_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Origin(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def policy(self, count):
        policy = "public, max-age=60"
        if (
            self.path == "/renew-omitted" or self.path in RENEWAL_POLICY
        ) and count == 1:
            policy = "public, max-age=1, stale-if-error=20"
        elif (self.path == "/changed" or self.path.startswith("/renew")) and count == 1:
            policy = "public, max-age=1"
        elif self.path == "/renew-private" and count == 2:
            policy = "private, max-age=60"
        elif self.path == "/renew-vary-same" and count > 1:
            policy = "max-age=60"
        elif self.path.startswith("/strict"):
            policy = "public, max-age=1, must-revalidate"
        elif self.path == "/shared":
            policy = "public, s-maxage=2, max-age=40"
        elif self.path == "/shared-cdn":
            policy = "public, max-age=40"
        elif self.path.startswith("/shared-breaker/"):
            policy = "public, s-maxage=4, max-age=40"
        elif self.path in ("/shared-superseded", "/shared-cdn-superseded"):
            policy = "public, s-maxage=40"
        elif self.path == "/ordinary":
            policy = "public, max-age=2"
        elif self.path == "/age-header":
            policy = "public, max-age=3600"
        elif self.path == "/aged":
            policy = "public, max-age=56"
        if self.path.startswith("/shared") or self.path == "/ordinary":
            policy += ", stale-if-error=20"
            if self.server.swr:
                policy += ", stale-while-revalidate=20"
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

    def renewal_headers(self, status):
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
            body = self.headers["Accept-Language"]
        tag = f'"{body}"'
        same = self.headers.get("If-None-Match") == tag
        status = 503 if state.down else 304 if same else 200
        payload = body.encode() if status == 200 else b""
        policy = self.policy(count)
        self.send_response(status)
        if status != 503:
            self.send_header("ETag", tag)
            self.send_header("Last-Modified", LAST)
            if status == 304 and self.path in RENEWAL_POLICY:
                replacement, targeted = RENEWAL_POLICY[self.path]
                if replacement is not None:
                    self.send_header("Cache-Control", replacement)
                if targeted is not None:
                    self.send_header("CDN-Cache-Control", targeted)
            elif self.path != "/renew-omitted" or status != 304:
                self.send_header("Cache-Control", policy)
            if self.path == "/shared-cdn":
                self.send_header("CDN-Cache-Control", "s-maxage=2, max-age=40")
            if self.path == "/shared-superseded":
                self.send_header("CDN-Cache-Control", "max-age=2")
            if self.path == "/shared-cdn-superseded":
                self.send_header("CDN-Cache-Control", "s-maxage=40")
                self.send_header("Surrogate-Control", "max-age=2")
            if self.path in ("/age-header", "/aged"):
                self.send_header("Age", "55")
            if self.path.startswith("/lang"):
                self.send_header("Vary", "Accept-Language")
            self.renewal_headers(status)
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
        self.origin.down = False
        self.origin.swr = False
        self.origin.lock = threading.Lock()
        self.origin.overlap = threading.Event()
        self.origin.release_fill = threading.Event()
        self.addCleanup(self.origin.server_close)
        self.port = unused_port()
        self.cmd = [str(self.nginx), "-p", str(self.home), "-c", "nginx.conf"]

    def configure(self, extra="", default=False):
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

    def start(self, extra="", default=False):
        check = self.configure(extra, default)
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
        self.assertEqual((status, body, headers["ETag"]), (200, b"A", '"A"'))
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

    def test_H3_expired(self):
        self.start("cache_turbo_breaker off;")
        self.origin.swr = True
        keys = ("/shared", "/shared-cdn")
        for key in (*keys, "/strict"):
            self.prime(key)
        for key in keys:
            self.assertEqual(self.get(key)[2]["X-Cache"], "HIT")
        time.sleep(3)
        for key in (*keys, "/strict"):
            with self.subTest(key=key):
                status, body, headers = self.get(key)
                self.assertEqual(
                    (status, body, headers["X-Cache"], self.origin.calls[key]),
                    (200, b"A", None, 2),
                )

    def test_H3_outage(self):
        self.start("cache_turbo_stale_mult 1; cache_turbo_breaker off;")
        strict = ("/strict", "/shared", "/shared-cdn")
        fallbacks = ("/ordinary", "/shared-superseded", "/shared-cdn-superseded")
        for key in (*strict, *fallbacks):
            self.prime(key)
        time.sleep(3)
        self.origin.down = True
        for key in strict:
            with self.subTest(key=key):
                status, body, headers = self.get(key)
                self.assertEqual(
                    (status, body, headers["X-Cache"], self.origin.calls[key]),
                    (503, b"", None, 2),
                )
        for key in fallbacks:
            with self.subTest(key=key):
                self.assert_H3_error_fallback(key)

    def test_H3_renewal_outage(self):
        self.start("cache_turbo_stale_mult 1; cache_turbo_breaker off;")
        for key in RENEWAL_POLICY:
            self.prime(key)
        time.sleep(2)
        for key in RENEWAL_POLICY:
            with self.subTest(renew=key):
                status, body, _ = self.get(key, **{"If-None-Match": '"A"'})
                self.assertEqual((status, body, self.origin.calls[key]), (304, b"", 2))
                status, body, headers = self.get(key)
                self.assertEqual(
                    (status, body, headers["X-Cache"], self.origin.calls[key]),
                    (200, b"A", "HIT", 2),
                )
                self.assertIsNone(headers["CDN-Cache-Control"])

        time.sleep(3)
        self.origin.down = True
        for key in RENEWAL_POLICY:
            with self.subTest(outage=key):
                status, body, headers = self.get(key)
                expected = (
                    (200, b"A", "STALE-IF-ERROR", 3)
                    if key == "/renew-policy/superseded"
                    else (503, b"", None, 3)
                )
                self.assertEqual(
                    (status, body, headers["X-Cache"], self.origin.calls[key]),
                    expected,
                )

    def assert_H3_error_fallback(self, key):
        status, body, headers = self.get(key)
        self.assertEqual(
            (status, body, headers["X-Cache"], self.origin.calls[key]),
            (200, b"A", "STALE-IF-ERROR", 2),
        )

    def test_H3_ignore(self):
        self.start(
            "cache_turbo_cache_control ignore; cache_turbo_valid 2s; "
            "cache_turbo_stale_mult 1; cache_turbo_keep_stale 20s; "
            "cache_turbo_breaker off;",
            default=True,
        )
        self.prime("/shared")
        time.sleep(3)
        self.origin.down = True
        self.assert_H3_error_fallback("/shared")

    def test_H3_respect(self):
        self.start(
            "cache_turbo_cache_control respect; cache_turbo_valid 2s; "
            "cache_turbo_stale_mult 1; cache_turbo_breaker off;",
            default=True,
        )
        keys = ("/shared", "/shared-cdn")
        for key in keys:
            self.prime(key)
        time.sleep(3)
        self.origin.down = True
        for key in keys:
            with self.subTest(key=key):
                self.assert_H3_error_fallback(key)

    def start_H3_breaker(self, extra="", default=False):
        self.start(
            "cache_turbo_breaker on; cache_turbo_breaker_threshold 1; "
            "cache_turbo_stale_mult 1; cache_turbo_lock off; " + extra,
            default=default,
        )

    def trip_H3_breaker(self):
        self.origin.down = True
        self.assertEqual(self.get("/trip")[0], 503)
        self.assertEqual(self.origin.calls["/trip"], 1)
        self.assertEqual(json.loads(self.get("/stats")[1])["breaker_state"], "open")

    def assert_H3_breaker_reply(self, key, expected, only=False, body=b"A"):
        request = {"Cache-Control": "only-if-cached"} if only else {}
        status, payload, headers = self.get(key, **request)
        actual = (status, headers["X-Cache"], self.origin.calls[key])
        self.assertEqual(actual, (*expected, 1))
        if status == 200:
            self.assertEqual(payload, body)

    def test_H3_breaker_l1(self):
        self.start_H3_breaker()
        strict = ("/shared", "/shared-cdn", "/strict")
        ordinary = ("/ordinary", "/shared-superseded", "/shared-cdn-superseded")
        for key in (*ordinary, *strict):
            self.prime(key)
        self.trip_H3_breaker()
        for key in strict[:2]:
            self.assert_H3_breaker_reply(key, (200, "HIT"))
        time.sleep(3)
        for only in (False, True):
            for key in strict:
                with self.subTest(key=key, only=only):
                    error = (504, None) if only else (503, "BREAKER-503")
                    self.assert_H3_breaker_reply(key, error, only)
            for key in ordinary:
                with self.subTest(key=key, only=only):
                    self.assert_H3_breaker_reply(key, (200, "STALE-BREAKER"), only)

    def check_H3_breaker_static_ttl(self, mode):
        self.start_H3_breaker(f"cache_turbo_cache_control {mode}; cache_turbo_valid 2s;", default=True)
        self.prime("/shared")
        self.trip_H3_breaker()
        time.sleep(3)
        self.assert_H3_breaker_reply("/shared", (200, "STALE-BREAKER"))

    def test_H3_breaker_respect(self):
        self.check_H3_breaker_static_ttl("respect")

    def test_H3_breaker_ignore(self):
        self.check_H3_breaker_static_ttl("ignore")

    def start_H3_redis(self):
        from test_runtime_base import RedisServer

        redis = RedisServer(pathlib.Path("/usr/bin/redis-server"), self.home / "redis", unused_port())
        self.addCleanup(redis.stop)
        redis.start()
        return redis

    def prime_H3_redis(self, redis, path):
        from test_runtime_base import l2_key, wait_for

        key = l2_key(path)
        self.prime(path)
        self.assertTrue(wait_for(lambda: redis.cli("EXISTS", key) == "1"), key)
        blob = redis.get_raw(key)
        self.assertIsNotNone(blob)
        return key, blob

    def test_H3_breaker_l2(self):
        from test_runtime_base import wait_for_l2_absent

        redis = self.start_H3_redis()
        self.start_H3_breaker(
            f"cache_turbo_redis 127.0.0.1:{redis.port}; cache_turbo_key $uri; "
            "cache_turbo_purge on; cache_turbo_auto_vary off; cache_turbo_l2_negative_ttl 0;"
        )
        strict = ("/shared", "/shared-cdn")
        ordinary = ("/ordinary", "/shared-cdn-superseded")
        records = {path: self.prime_H3_redis(redis, path) for path in (*strict, *ordinary)}
        for path, (key, blob) in records.items():
            self.assertEqual(self.get(path, method="PURGE")[0], 200)
            wait_for_l2_absent(redis, key, what=path)
            if path == strict[0]:
                redis.set_raw(key, blob, 60_000)
                self.assert_H3_breaker_reply(path, (200, "HIT"))
                self.assertEqual(json.loads(self.get("/stats")[1])["l2_hits"], 1)
                self.assertEqual(self.get(path, method="PURGE")[0], 200)
                wait_for_l2_absent(redis, key, what=path)
            # Keep the fixture in Redis beyond the stamped freshness window.
            aged = blob[:24] + struct.pack("<q", int(time.time()) - 90) + blob[32:]
            redis.set_raw(key, aged, 60_000)
            self.assertEqual(redis.get_raw(key), aged)

        self.trip_H3_breaker()
        for only in (False, True):
            for key in strict:
                with self.subTest(key=key, only=only):
                    error = (504, None) if only else (503, "BREAKER-503")
                    self.assert_H3_breaker_reply(key, error, only)
            for key in ordinary:
                with self.subTest(key=key, only=only):
                    self.assert_H3_breaker_reply(key, (200, "STALE-BREAKER"), only)

    def test_H3_breaker_reentry(self):
        from abort_fixture import DelayProxy
        from test_runtime_base import wait_for_l2_absent

        redis = self.start_H3_redis()
        proxy = DelayProxy(unused_port(), redis.port)
        self.addCleanup(proxy.stop)
        proxy.start()
        self.start_H3_breaker(
            f"cache_turbo_redis 127.0.0.1:{proxy.port} timeout=7s; cache_turbo_key $uri; "
            "cache_turbo_auto_vary off; cache_turbo_l2_negative_ttl 0; "
            "cache_turbo_bypass_stale_uri /shared-breaker;"
        )
        _, ordinary = self.prime_H3_redis(redis, "/ordinary")
        expired = "/shared-breaker/expired"
        replaced = "/shared-breaker/replaced"
        records = {path: self.prime_H3_redis(redis, path) for path in (expired, replaced)}
        for key, _ in records.values():
            redis.cli("DEL", key)
            wait_for_l2_absent(redis, key, what=key)

        self.trip_H3_breaker()
        self.assert_H3_breaker_reply(expired, (200, "STALE-BREAKER"), only=True)
        replacement = ordinary[:24] + struct.pack("<q", int(time.time()) - 90) + ordinary[32:]
        redis.set_raw(records[replaced][0], replacement[:-1] + b"B", 60_000)
        markers = {path: (key + "\r\n").encode() for path, (key, _) in records.items()}
        proxy.watch(list(markers.values()))
        for marker in markers.values():
            proxy.hold(marker, 4.25)

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            no_body = pool.submit(self.assert_H3_breaker_reply, expired, (504, None), True)
            use_l2 = pool.submit(self.assert_H3_breaker_reply, replaced, (200, "STALE-BREAKER"), False, b"B")
            for path, marker in markers.items():
                proxy.wait_seen(marker)
                created, ttl = struct.unpack_from("<qI", records[path][1], 24)
                self.assertLess(time.time(), created + ttl, f"{path} did not park while fresh")
            no_body.result()
            use_l2.result()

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
    def test_C1_language(self):
        self.start()
        self._languages()

    def _languages(self):
        for count, lang in enumerate(("pt-BR", "pt-PT"), 1):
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
