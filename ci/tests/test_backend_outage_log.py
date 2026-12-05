#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Backend reachability log records against real Redis, memcached and origin outages.

A real redis-server and memcached are stopped and restarted, and a refused
origin port stands in for an unreachable origin. The fixture reads only the
cycle error log (`error_log ... notice`, never debug: debug logging in nginx
core's upstream path aborts a sanitizer worker) and the exported counters, and
checks the whole record contract: exactly one `unreachable` record per outage,
`still unreachable` summaries no faster than cache_turbo_backend_log_interval
with exact cumulative suppressed counts, exactly one `recovered` notice, no
record for a returned origin 5xx, none under `off` (counters still move), no
endpoint, port or address in any record, and the directive's range check.
Runs on a plain module build (--module) or a static sanitizer build (no module).
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path

from test_stats_endpoint import nginx_quote, raw
from test_stats_vhost_cache import reserve_ports
from test_stats_vhost_registry import Server, children, require, wait_for

INTERVAL = 3  # seconds; the shortest useful value is 1, this leaves a burst room
POLL = 0.02
DEADLINE = 20
FAILURE_REASONS = ("connect", "timeout", "protocol", "auth_tls")
TINY_IDENTITIES = tuple(f"z{index:03}" + "x" * 251 for index in range(8))
LABEL = r'"(?:[^"\\]|\\.)*"|-'
RECORD = re.compile(
    r"^(?P<ts>\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(?P<level>\w+)\] \d+#\d+: "
    r"cache_turbo: backend (?P<kind>unreachable|still unreachable|recovered): "
    rf"zone=(?P<zone>{LABEL}) vhost=(?P<vhost>{LABEL}) backend=(?P<backend>\w+)"
    r"(?: reason=(?P<reason>\w+))?(?: outage=(?P<outage>\d+)s)?"
    r"(?: suppressed=(?P<suppressed>\d+))?$")


class OutageServer(Server):
    """One nginx with one vhost per scenario; reuses the maintained lifecycle."""

    EXTRA_PORTS = 3  # origin, redis, memcached

    def __init__(self, args, name):
        super().__init__(args, name)
        self.origin_port, self.redis_port, self.memcached_port = self.extra_ports
        self.dead_origin = None

    def configure(self, interval=f"{INTERVAL}s"):
        o, d = self.origin_port, self.dead_origin
        tiny_size = 8 * os.sysconf("SC_PAGE_SIZE")
        redis = f"cache_turbo_redis 127.0.0.1:{self.redis_port} timeout=500ms connect_backoff=0;"
        mc = (f"cache_turbo_memcached 127.0.0.1:{self.memcached_port} "
              "timeout=500ms connect_backoff=0;")

        def location(name, upstream, extra=""):
            return (f"location /{name}/ {{ cache_turbo_key $uri; cache_turbo_valid 600s; "
                    f"cache_turbo_lock off; {extra} proxy_pass http://127.0.0.1:{upstream}; }} ")

        def vhost(label, locations, setting=f"cache_turbo_backend_log_interval {interval};",
                  zone="main", identity=None):
            return (f"server {{ listen 127.0.0.1:{self.port}; server_name {label}.test; "
                    f'cache_turbo_vhost "{identity or label}"; '
                    f"cache_turbo {zone}; {setting} {locations} }} ")

        def l2_locations(backend):
            return (location("x", o, backend)
                    + location("healthy", o, f"{backend} cache_turbo_no_store 1;"))

        servers = (
            f"server {{ listen 127.0.0.1:{self.port}; server_name adm.test; "
            'cache_turbo_vhost "adm"; cache_turbo main; '
            "location = /stats { cache_turbo off; cache_turbo_admin main; } "
            "location = /tiny-stats { cache_turbo off; cache_turbo_admin tiny; } } "
            + vhost("redisv", l2_locations(redis))
            + vhost("mcv", l2_locations(mc))
            # The origin breaker would answer 503 without contacting the dead
            # origin after five failures; the outage must keep seeing transport
            # failures, so it is off for this vhost.
            + vhost("originv", location("dead", d) + location("live", o),
                    f"cache_turbo_backend_log_interval {interval}; cache_turbo_breaker off;")
            + vhost("fivexx", location("o503", o))
            + vhost("offv", location("r", o, redis) + location("dead", d),
                    "cache_turbo_backend_log_interval off;")
        )
        servers += "".join(vhost(f"tiny{index}",
                                 location("tiny", o, "add_header X-CT-Status $cache_turbo_status;"),
                                 zone="tiny", identity=identity)
                           for index, identity in enumerate(TINY_IDENTITIES))
        module = (f"load_module {nginx_quote(self.args.module)};\n"
                  if self.args.module else "")
        text = (
            module + "daemon off; master_process on; worker_processes 1;\n"
            f"pid {nginx_quote(self.root / 'nginx.pid')}; error_log stderr notice;\n"
            "events { worker_connections 128; }\n"
            "http { access_log off; keepalive_timeout 0; "
            "cache_turbo_zone name=main 4m vhosts=8; "
            f"cache_turbo_zone name=tiny {tiny_size}; "
            f"server {{ listen 127.0.0.1:{o}; cache_turbo off; "
            "location / { add_header Cache-Control public,max-age=600; "
            'return 200 "origin-body:$uri"; } '
            'location /o503/ { return 503 "origin-503"; } } '
            + servers + " }\n")
        self.config.write_text(text)

    def start(self):
        with (self.root / "error.log").open("ab") as log:
            self.process = subprocess.Popen(  # pylint: disable=consider-using-with
                [str(self.args.nginx_binary), "-p", str(self.root), "-c", str(self.config)],
                stdout=subprocess.DEVNULL, stderr=log, start_new_session=True)
        wait_for(lambda: self.workers(), "worker-started")
        # Ordering, not a sleep: the admin export answers only once the worker serves.
        wait_for(lambda: self.counters("redisv") is not None, "export-ready")

    def workers(self):
        return children(self.process.pid)

    def get(self, host, path):
        status, body, _ = raw(self.port, path, host=f"{host}.test")
        return status, body

    def counters(self, label):
        """backend -> reason -> count for one vhost from the exported JSON, or None."""
        try:
            status, body, _ = raw(self.port, "/stats", host="adm.test")
        except OSError:
            return None
        if status != 200:
            return None
        for row in json.loads(body)["vhosts"]:
            if row["vhost"] == label:
                return row["backend_errors"]
        return None

    def failures(self, label, backend):
        """Failures that the reachability log counts: every reason but backoff/other."""
        row = (self.counters(label) or {}).get(backend, {})
        return sum(row.get(reason, 0) for reason in FAILURE_REASONS) + row.get("transport", 0)

    def wait_failures(self, label, backend, expected, what):
        deadline = time.monotonic() + DEADLINE
        actual = self.failures(label, backend)
        while actual < expected and time.monotonic() < deadline:
            time.sleep(POLL)
            actual = self.failures(label, backend)
        require(actual == expected, what, {"actual": actual, "expected": expected})

    def stable_failures(self, label, backend, floor):
        """The count once it is at least `floor` and unchanged over consecutive scrapes."""
        deadline = time.monotonic() + DEADLINE
        last, same = -1, 0
        while time.monotonic() < deadline:
            value = self.failures(label, backend)
            same = same + 1 if value == last and value >= floor else 0
            last = value
            if same >= 4:
                return value
            time.sleep(0.05)
        raise AssertionError(f"failures-stable: {label}/{backend} last={last}")

    def records(self, label=None, backend=None):
        found = []
        for line in (self.root / "error.log").read_text(errors="replace").split("\n"):
            if "cache_turbo: backend " not in line:
                continue
            match = RECORD.match(line)
            require(match, "record-format", line)
            row = match.groupdict()
            for name in ("zone", "vhost"):
                row[name] = None if row[name] == "-" else json.loads(row[name])
            if (label is None or row["vhost"] == label) and (
                    backend is None or row["backend"] == backend):
                found.append(row)
        return found

    def wait_record(self, kind, label, backend, count, what):
        deadline = time.monotonic() + DEADLINE
        while time.monotonic() < deadline:
            matched = [row for row in self.records(label, backend) if row["kind"] == kind]
            if len(matched) >= count:
                return matched
            time.sleep(POLL)
        raise AssertionError(f"{what}: {kind} x{count} not observed: "
                             f"{self.records(label, backend)}")

    def kinds(self, label, backend):
        return [row["kind"] for row in self.records(label, backend)]


class Daemon:
    """A real redis-server or memcached on a fixed loopback port."""

    def __init__(self, kind, port, root):
        self.kind, self.port, self.root = kind, port, root
        self.process = None

    def command(self):
        if self.kind == "redis":
            return [shutil.which("redis-server") or "redis-server", "--port", str(self.port),
                    "--bind", "127.0.0.1", "--save", "", "--appendonly", "no",
                    "--dir", str(self.root), "--loglevel", "warning"]
        command = [shutil.which("memcached") or "memcached", "-l", "127.0.0.1",
                   "-p", str(self.port), "-U", "0"]
        if os.geteuid() == 0:
            command.extend(("-u", "nobody"))
        return command

    def up(self):
        require(self.process is None, "daemon-state", self.kind)
        self.process = subprocess.Popen(  # pylint: disable=consider-using-with
            self.command(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait_for(self.answers, f"{self.kind}-ready")

    def answers(self):
        if self.process.poll() is not None:
            raise AssertionError(f"{self.kind}-exited: {self.process.returncode}")
        probe = b"PING\r\n" if self.kind == "redis" else b"version\r\n"
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=1) as peer:
                peer.settimeout(1)
                peer.sendall(probe)
                return peer.recv(64).startswith((b"+PONG", b"VERSION"))
        except OSError:
            return False

    def down(self):
        if self.process is None:
            return
        self.process.terminate()
        try:
            self.process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=15)
        self.process = None
        wait_for(lambda: not self.listening(), f"{self.kind}-stopped")

    def listening(self):
        try:
            socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
            return True
        except OSError:
            return False


def outage_cycle(server, label, backend, miss, recover_get, drive_up):
    """Down -> one error, bounded summaries with exact counts, up -> one notice.

    `miss(i)` sends one failing request for the outage; `recover_get(i)` sends
    one request that proves the backend reachable again after `drive_up()`."""
    quiet = server.records(label, backend)
    require(quiet == [], "no-record-while-healthy", quiet)
    miss(0)
    opened = server.wait_record("unreachable", label, backend, 1, f"{backend}-open")
    seen = time.monotonic()
    per_request = server.stable_failures(label, backend, 1)
    require(per_request in (1, 2), f"{backend}-failures-per-request", per_request)
    require(len(opened) == 1 and opened[0]["level"] == "error",
            f"{backend}-one-open-error", opened)
    require(opened[0]["suppressed"] is None and opened[0]["outage"] is None,
            f"{backend}-open-fields", opened[0])
    if backend == "origin":
        require(per_request == 1, "origin-one-transport-failure-per-request", per_request)
        require(opened[0]["reason"] == "transport", "origin-open-transport-reason", opened[0])

    # Offer bursts promptly, but a delayed runner can legitimately cross a
    # deadline during one. Accept such a summary only with the same spacing,
    # ordering and counted-failure checks as an explicitly paced summary.
    total, previous_count = per_request, 0
    summaries, mark, burst = [], seen, 3
    for index in range(12):
        if index != 0:
            if burst:
                burst -= 1
            else:
                wait_for_time(mark + INTERVAL + 0.1)
            miss(index)
            total += per_request
            server.wait_failures(label, backend, total, f"{backend}-failure-counted")

        rows = server.records(label, backend)
        require(rows[0] == opened[0]
                and all(row["kind"] == "still unreachable" for row in rows[1:]),
                f"{backend}-open-then-summaries", rows)
        for row in rows[len(summaries) + 1:]:
            previous = summaries[-1] if summaries else opened[0]
            count = int(row["suppressed"])
            require(previous_count < count < total, f"{backend}-summary-counted",
                    (row, previous_count, total))
            if backend == "origin":
                require(row["reason"] == "transport", "origin-summary-transport-reason", row)
                require(count == total - 1, "origin-summary-exact-suppressed", (row, total))
            previous_age, age = int(previous["outage"] or 0), int(row["outage"])
            # Whole-second ages measure elapsed monotonic time, unlike the
            # display timestamps. The controlled-clock unit pins the exact ms.
            require(age - previous_age >= INTERVAL, f"{backend}-summary-spacing",
                    (previous_age, age, previous["ts"], row["ts"]))
            require(row["level"] == "error" and age >= (len(summaries) + 1) * INTERVAL,
                    f"{backend}-summary-level-and-outage", row)
            summaries.append(row)
            previous_count, mark, burst = count, time.monotonic(), 2
        if len(summaries) >= 2:
            break
    require(len(summaries) >= 2, f"{backend}-bounded-summary-progress", summaries)

    # Back: exactly one notice, with every failure after the first suppressed.
    drive_up()
    recover_get(0)
    done = server.wait_record("recovered", label, backend, 1, f"{backend}-recover")
    require(len(done) == 1 and done[0]["level"] == "notice", f"{backend}-one-recovery", done)
    require(int(done[0]["suppressed"]) == total - 1, f"{backend}-recovery-suppressed",
            (done[0], total))
    require(int(done[0]["outage"]) >= 2 * INTERVAL, f"{backend}-recovery-outage", done[0])
    require(done[0]["reason"] is None, f"{backend}-recovery-no-reason", done[0])
    for index in range(1, 4):
        recover_get(index)
    server.wait_failures(label, backend, total, f"{backend}-no-new-failures")
    require(server.kinds(label, backend)[-1:] == ["recovered"]
            and server.kinds(label, backend).count("recovered") == 1
            and server.kinds(label, backend).count("unreachable") == 1,
            f"{backend}-exactly-once", server.records(label, backend))
    return server.records(label, backend)


def wait_for_time(moment):
    """Wait for the clock to pass `moment` (the interval must elapse; nothing else to observe)."""
    while True:
        left = moment - time.monotonic()
        if left <= 0:
            return
        time.sleep(min(left, 0.1))


def expect(server, host, path, status=200):
    code, body = server.get(host, path)
    require(code == status, "response-status", (host, path, code, body))
    if status == 200:
        require(body == ("origin-body:" + path).encode(), "response-body", (path, body))


def scenario_l2(server, daemon, label, backend):
    def miss(index):
        expect(server, label, f"/x/{backend}-miss-{index}")

    def recover_get(index):
        expect(server, label, f"/x/{backend}-ok-{index}")

    daemon.up()
    # Probe the healthy backend without starting an asynchronous SET that
    # could fail when the daemon stops after the HTTP response.
    expect(server, label, f"/healthy/{backend}")
    require(server.failures(label, backend) == 0, f"{backend}-healthy-no-failures")
    daemon.down()
    return outage_cycle(server, label, backend, miss, recover_get, daemon.up)


class BackendReplyListener(socketserver.TCPServer):
    allow_reuse_address = True


def check_transport_open(rows, backend, failures):
    require(rows and rows[0]["kind"] == "unreachable" and rows[0]["reason"] == "transport",
            f"{backend}-incomplete-transport", rows)
    elapsed = suppressed = 0
    for row in rows[1:]:
        require(row["kind"] == "still unreachable" and row["reason"] == "transport",
                f"{backend}-incomplete-summary", row)
        duration, count = int(row["outage"]), int(row["suppressed"])
        require(duration - elapsed >= INTERVAL and suppressed < count < failures,
                f"{backend}-incomplete-rate-limit", row)
        elapsed, suppressed = duration, count


def scenario_l2_transport(server, daemon, label, backend):
    """A complete server error and an EOF mid-reply both count as OTHER."""
    framed, incomplete, healthy = (b"-ERR unavailable\r\n", b"$5\r\nab", b"$-1\r\n")
    if backend == "memcached":
        framed, incomplete, healthy = (b"SERVER_ERROR unavailable\r\n", b"EN", b"END\r\n")
    initial = len(server.records(label, backend))
    daemon.down()
    reply = framed

    class Peer(socketserver.StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(2)
            line = self.rfile.readline()
            if backend == "redis":
                require(line == b"*2\r\n" and self.rfile.readline() == b"$3\r\n"
                        and self.rfile.readline() == b"GET\r\n", "redis-get-command")
                size = int(self.rfile.readline().removeprefix(b"$"))
                require(self.rfile.read(size + 2).endswith(b"\r\n"), "redis-get-key")
            else:
                require(line.startswith(b"get ") and line.endswith(b"\r\n"), "memcached-get")
            self.wfile.write(reply)

    def probe(name, payload, fails):
        nonlocal reply
        before = server.counters(label)[backend]
        reply = payload
        expect(server, label, f"/healthy/{backend}-{name}")
        after = server.counters(label)[backend]
        other = after["other"] - before["other"]
        require((other > 0 if fails else other == 0)
                and {k: v for k, v in before.items() if k != "other"}
                == {k: v for k, v in after.items() if k != "other"},
                f"{backend}-{name}-other-only", (before, after))
        return other

    with BackendReplyListener(("127.0.0.1", daemon.port), Peer) as listener:
        runner = threading.Thread(target=listener.serve_forever, kwargs={"poll_interval": POLL})
        runner.start()
        try:
            probe("framed-before", framed, True)
            require(len(server.records(label, backend)) == initial, f"{backend}-framed-no-open")
            failures = probe("incomplete", incomplete, True)
            failures += probe("incomplete-again", incomplete, True)
            before_error = server.records(label, backend)[initial:]
            check_transport_open(before_error, backend, failures)
            probe("framed-during", framed, True)
            require(server.records(label, backend)[initial:] == before_error,
                    f"{backend}-framed-no-recovery")
            probe("complete", healthy, False)
            probe("complete-again", healthy, False)
            rows = server.records(label, backend)[initial:]
            require(rows[:-1] == before_error and rows[-1]["kind"] == "recovered"
                    and int(rows[-1]["suppressed"]) == failures - 1,
                    f"{backend}-incomplete-one-recovery", rows)
            return rows
        finally:
            listener.shutdown()
            runner.join()


def scenario_origin(server):
    def dead(index):
        expect(server, "originv", f"/dead/o-{index}", 502)

    def live(index):
        expect(server, "originv", f"/live/o-{index}")

    expect(server, "originv", "/live/o-healthy")
    require(server.failures("originv", "origin") == 0, "origin-healthy-no-failures")
    return outage_cycle(server, "originv", "origin", dead, live, lambda: None)


def scenario_small_zone(server):
    """Long identities can consume whole pages, but small responses must still cache."""
    path = "/tiny/cache-probe"
    statuses = []
    for _ in range(2):
        status, body, headers = raw(server.port, path, host="tiny0.test")
        require(status == 200 and body == ("origin-body:" + path).encode(),
                "tiny-zone-response", (status, body))
        statuses.append(headers.get("x-ct-status", []))
    require(statuses == [["MISS"], ["HIT"]], "tiny-zone-miss-then-hit", statuses)
    status, body, _ = raw(server.port, "/tiny-stats", host="adm.test")
    require(status == 200, "tiny-zone-export", status)
    values = json.loads(body)
    identities = [row["vhost"] for row in values["vhosts"]]
    drops = values["vhost_registry_drops"]
    require(0 < len(identities) <= len(TINY_IDENTITIES)
            and len(identities) == len(set(identities))
            and set(identities) <= set(TINY_IDENTITIES)
            and len(identities) + drops == len(TINY_IDENTITIES),
            "tiny-zone-refuses-only-configured-identities", (identities, drops))
    if os.sysconf("SC_PAGE_SIZE") == 4096:
        require(drops > 0, "tiny-zone-default-registry-saturated", drops)
    require(values["entries"] == 1, "tiny-zone-cache-entry-stored", values["entries"])
    return {"statuses": [row[0] for row in statuses], "registered": len(identities), "drops": drops}


def scenario_5xx(server):
    for index in range(3):
        expect(server, "fivexx", f"/o503/{index}", 503)
    deadline = time.monotonic() + DEADLINE
    counters = server.counters("fivexx")
    while counters["origin"]["http_5xx"] < 3 and time.monotonic() < deadline:
        time.sleep(POLL)
        counters = server.counters("fivexx")
    require(counters["origin"]["http_5xx"] == 3 and counters["origin"]["transport"] == 0,
            "5xx-counters-move", counters)
    require(server.records("fivexx") == [], "5xx-no-record", server.records("fivexx"))


def scenario_off(server, redis):
    redis.down()
    for index in range(3):
        expect(server, "offv", f"/r/off-{index}")
        expect(server, "offv", f"/dead/off-{index}", 502)
    redis_failures = server.stable_failures("offv", "redis", 3)
    origin_failures = server.stable_failures("offv", "origin", 3)
    require(redis_failures >= 3 and origin_failures == 3, "off-counters-move",
            (redis_failures, origin_failures))
    require(server.records("offv") == [], "off-no-record", server.records("offv"))


def scan_records(server, secrets):
    rows = server.records()
    require(rows, "records-present")
    prefix = "cache_turbo: backend "
    text = "\n".join(
        line.partition(prefix)[2]
        for line in (server.root / "error.log").read_text(errors="replace").split("\n")
        if prefix in line)
    for secret in ("127.0.0.1", "localhost", ".test", "/x/", "/dead/", "/live/", *secrets):
        require(secret not in text, "record-leaks-endpoint-or-request", secret)
    require({row["zone"] for row in rows} == {"main"}, "record-zone")
    require({row["vhost"] for row in rows} <= {"redisv", "mcv", "originv"}, "record-vhosts",
            {row["vhost"] for row in rows})


def config_test(args, root):
    """`nginx -t` accepts off, 1s, 1h and a 1h location setting; rejects the rest."""
    module = f"load_module {nginx_quote(args.module)};\n" if args.module else ""

    def check(name, http="", server="", location=""):
        conf = root / f"cfg-{name}.conf"
        conf.write_text(
            module + "daemon off; master_process on; worker_processes 1;\n"
            "error_log stderr notice; events { worker_connections 8; }\n"
            f"http {{ access_log off; {http} cache_turbo_zone name=main 1m vhosts=2; "
            f"server {{ listen 127.0.0.1:65000; {server} cache_turbo_vhost a; cache_turbo main; "
            f"location / {{ {location} return 200 x; }} }} }}\n")
        # A short-lived `nginx -t` exits without tearing its cycle down, which
        # LeakSanitizer reports; leak checking stays on for the served runs.
        env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0", LSAN_OPTIONS="detect_leaks=0")
        done = subprocess.run(
            [str(args.nginx_binary), "-t", "-p", str(root), "-c", str(conf)],
            capture_output=True, text=True, timeout=30, check=False, env=env)
        return done.returncode, done.stderr

    def accept(name, **where):
        code, err = check(name, **where)
        require(code == 0, f"config-accepts-{name}", err[-500:])

    def reject(name, **where):
        code, err = check(name, **where)
        require(code != 0 and "cache_turbo_backend_log_interval" in err,
                f"config-rejects-{name}", (code, err[-500:]))

    for name, value in (("off", "off"), ("1s", "1s"), ("1h", "1h"), ("3600s", "3600s"),
                        ("1001ms", "1001ms")):
        accept(name, http=f"cache_turbo_backend_log_interval {value};")
    accept("server-1h", server="cache_turbo_backend_log_interval 1h;")
    accept("location-off", location="cache_turbo_backend_log_interval off;")
    for name, value in (("0s", "0s"), ("2h", "2h"), ("0", "0"), ("999ms", "999ms"),
                        ("3601s", "3601s"), ("junk", "junk"), ("negative", "-1s")):
        reject(name, http=f"cache_turbo_backend_log_interval {value};")
    reject("duplicate", http="cache_turbo_backend_log_interval 1s; "
                             "cache_turbo_backend_log_interval 2s;")
    reject("server-0s", server="cache_turbo_backend_log_interval 0s;")
    reject("location-2h", location="cache_turbo_backend_log_interval 2h;")
    return 15


def cleanup_fixture(server, daemons, held):
    """Attempt every release without replacing an in-flight scenario failure."""
    primary = sys.exc_info()[1]
    cleanup_error = None
    for release in (server.stop, *(d.down for d in daemons), *(s.close for s in held)):
        try:
            release()
        except Exception as exc:
            if primary is None and cleanup_error is None:
                cleanup_error = exc
            else:
                print(f"outage fixture cleanup failed: {exc}", file=sys.stderr)
    if cleanup_error is not None:
        raise cleanup_error


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx-binary", type=Path, required=True)
    parser.add_argument("--module", type=Path, default=None,
                        help="dynamic module; omit for a static sanitizer build")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.nginx_binary = args.nginx_binary.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    inputs = [args.nginx_binary, Path(__file__)] + ([args.module] if args.module else [])
    (args.output / "inputs.json").write_text(json.dumps(
        {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs},
        indent=2) + "\n")
    for tool in ("redis-server", "memcached"):
        require(shutil.which(tool), "tool-missing", tool)

    server = OutageServer(args, "outage")
    held = []
    daemons = []
    try:
        (server.dead_origin,) = reserve_ports(held, 1)
        redis = Daemon("redis", server.redis_port, server.root)
        memcached = Daemon("memcached", server.memcached_port, server.root)
        daemons.extend((redis, memcached))
        server.configure()
        server.start()
        small_zone = scenario_small_zone(server)
        cases = {}
        cases["redis"] = scenario_l2(server, redis, "redisv", "redis")
        cases["memcached"] = scenario_l2(server, memcached, "mcv", "memcached")
        cases["origin"] = scenario_origin(server)
        scenario_5xx(server)
        scenario_off(server, redis)
        cases["redis_transport"] = scenario_l2_transport(server, redis, "redisv", "redis")
        cases["memcached_transport"] = scenario_l2_transport(server, memcached, "mcv", "memcached")
        scan_records(server, [str(server.redis_port), str(server.memcached_port),
                              str(server.origin_port), str(server.dead_origin)])
        expected = sum(len(rows) for rows in cases.values())
        require(len(server.records()) == expected, "total-records", len(server.records()))
        (args.output / "records.json").write_text(json.dumps(cases, indent=2) + "\n")
    finally:
        cleanup_fixture(server, daemons, held)
    configs = config_test(args, server.root)
    counts = {name: len(rows) for name, rows in cases.items()}
    (args.output / "result.json").write_text(json.dumps(
        {"status": "PASS", "records": counts, "config_cases": configs,
         "small_zone": small_zone}) + "\n")
    print(f"backend outage log: records {counts}, origin 5xx none, off none, "
          f"{configs} config cases PASS")


if __name__ == "__main__":
    os.environ.pop("OPENROUTER_API_KEY", None)
    main()
