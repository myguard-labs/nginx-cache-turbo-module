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
import subprocess
import time
from pathlib import Path

from test_stats_endpoint import nginx_quote, raw
from test_stats_vhost_cache import reserve_ports
from test_stats_vhost_registry import Server, children, require, wait_for

INTERVAL = 3  # seconds; the shortest useful value is 1, this leaves a burst room
POLL = 0.02
DEADLINE = 20
FAILURE_REASONS = ("connect", "timeout", "protocol", "auth_tls")
RECORD = re.compile(
    r"^(?P<ts>\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(?P<level>\w+)\] \d+#\d+: "
    r"cache_turbo: backend (?P<kind>unreachable|still unreachable|recovered): "
    r'zone="(?P<zone>[^"]*)" vhost="(?P<vhost>[^"]*)" backend=(?P<backend>\w+)'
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
        redis = f"cache_turbo_redis 127.0.0.1:{self.redis_port} timeout=500ms connect_backoff=0;"
        mc = (f"cache_turbo_memcached 127.0.0.1:{self.memcached_port} "
              "timeout=500ms connect_backoff=0;")

        def location(name, upstream, l2=""):
            return (f"location /{name}/ {{ cache_turbo_key $uri; cache_turbo_valid 600s; "
                    f"cache_turbo_lock off; {l2} proxy_pass http://127.0.0.1:{upstream}; }} ")

        def vhost(label, locations, setting=f"cache_turbo_backend_log_interval {interval};"):
            return (f"server {{ listen 127.0.0.1:{self.port}; server_name {label}.test; "
                    f'cache_turbo_vhost "{label}"; cache_turbo main; {setting} {locations} }} ')

        servers = (
            f"server {{ listen 127.0.0.1:{self.port}; server_name adm.test; "
            'cache_turbo_vhost "adm"; cache_turbo main; '
            "location = /stats { cache_turbo off; cache_turbo_admin main; } } "
            + vhost("redisv", location("x", o, redis))
            + vhost("mcv", location("x", o, mc))
            # The origin breaker would answer 503 without contacting the dead
            # origin after five failures; the outage must keep seeing transport
            # failures, so it is off for this vhost.
            + vhost("originv", location("dead", d) + location("live", o),
                    f"cache_turbo_backend_log_interval {interval}; cache_turbo_breaker off;")
            + vhost("fivexx", location("o503", o))
            + vhost("offv", location("r", o, redis) + location("dead", d),
                    "cache_turbo_backend_log_interval off;")
        )
        module = (f"load_module {nginx_quote(self.args.module)};\n"
                  if self.args.module else "")
        text = (
            module + "daemon off; master_process on; worker_processes 1;\n"
            f"pid {nginx_quote(self.root / 'nginx.pid')}; error_log stderr notice;\n"
            "events { worker_connections 128; }\n"
            "http { access_log off; keepalive_timeout 0; "
            "cache_turbo_zone name=main 4m vhosts=8; "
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
        for line in (self.root / "error.log").read_text(errors="replace").splitlines():
            if "cache_turbo: backend " not in line:
                continue
            match = RECORD.match(line)
            require(match, "record-format", line)
            row = match.groupdict()
            row["epoch"] = time.mktime(time.strptime(row["ts"], "%Y/%m/%d %H:%M:%S"))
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
        return [shutil.which("memcached") or "memcached", "-l", "127.0.0.1",
                "-p", str(self.port), "-U", "0"]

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
    started = time.monotonic()
    miss(0)
    opened = server.wait_record("unreachable", label, backend, 1, f"{backend}-open")
    seen = time.monotonic()
    per_request = server.stable_failures(label, backend, 1)
    require(per_request in (1, 2), f"{backend}-failures-per-request", per_request)
    require(server.kinds(label, backend) == ["unreachable"], f"{backend}-one-initial-record",
            server.records(label, backend))
    require(opened[0]["level"] == "error", f"{backend}-open-level", opened[0])
    require(opened[0]["suppressed"] is None and opened[0]["outage"] is None,
            f"{backend}-open-fields", opened[0])
    # A burst inside the interval is fully suppressed: failures are counted,
    # no summary appears.
    total = per_request
    for index in range(1, 4):
        miss(index)
        total += per_request
    server.wait_failures(label, backend, total, f"{backend}-burst-counted")
    require(time.monotonic() - started < INTERVAL,
            f"{backend}-burst-inside-interval", time.monotonic() - started)
    require(server.kinds(label, backend) == ["unreachable"], f"{backend}-no-early-summary",
            server.records(label, backend))
    # The mark was written no later than `seen`: past seen + interval the next
    # failure is the one summary, carrying exactly the failures before it.
    summaries, mark, index = [], seen, 4
    for cycle in (1, 2):
        wait_for_time(mark + INTERVAL + 0.1)
        before = total
        miss(index)
        index += 1
        total += per_request
        found = server.wait_record("still unreachable", label, backend, cycle,
                                   f"{backend}-summary-{cycle}")
        mark = time.monotonic()
        server.wait_failures(label, backend, total, f"{backend}-summary-counted")
        require(len(found) == cycle, f"{backend}-one-summary-per-interval", found)
        summaries.append(found[-1])
        require(int(found[-1]["suppressed"]) == before, f"{backend}-summary-{cycle}-suppressed",
                (found[-1], before))
        require(found[-1]["level"] == "error", f"{backend}-summary-level", found[-1])
        require(int(found[-1]["outage"]) >= cycle * INTERVAL, f"{backend}-summary-outage",
                found[-1])
        if cycle == 1:
            # Failures after the summary stay inside the new interval.
            for _ in range(2):
                miss(index)
                index += 1
                total += per_request
            server.wait_failures(label, backend, total, f"{backend}-second-burst-counted")
            require(len([r for r in server.records(label, backend)
                         if r["kind"] == "still unreachable"]) == 1,
                    f"{backend}-summary-rate-limit", server.records(label, backend))
    first, second = summaries
    require(second["epoch"] - first["epoch"] >= INTERVAL, f"{backend}-summary-spacing",
            (first["ts"], second["ts"]))
    require(first["epoch"] - opened[0]["epoch"] >= INTERVAL, f"{backend}-first-summary-spacing",
            (opened[0]["ts"], first["ts"]))
    require(int(second["suppressed"]) > int(first["suppressed"]), f"{backend}-suppressed-grows",
            (first, second))
    require(server.kinds(label, backend) == ["unreachable", "still unreachable",
                                             "still unreachable"],
            f"{backend}-record-sequence", server.records(label, backend))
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
    # Positive control: a healthy backend counts and records nothing.
    expect(server, label, f"/x/{backend}-healthy")
    require(server.failures(label, backend) == 0, f"{backend}-healthy-no-failures")
    daemon.down()
    return outage_cycle(server, label, backend, miss, recover_get, daemon.up)


def scenario_origin(server):
    def dead(index):
        expect(server, "originv", f"/dead/o-{index}", 502)

    def live(index):
        expect(server, "originv", f"/live/o-{index}")

    expect(server, "originv", "/live/o-healthy")
    require(server.failures("originv", "origin") == 0, "origin-healthy-no-failures")
    return outage_cycle(server, "originv", "origin", dead, live, lambda: None)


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
    text = "\n".join(
        line for line in (server.root / "error.log").read_text(errors="replace").splitlines()
        if "cache_turbo: backend " in line)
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
        cases = {}
        cases["redis"] = scenario_l2(server, redis, "redisv", "redis")
        cases["memcached"] = scenario_l2(server, memcached, "mcv", "memcached")
        cases["origin"] = scenario_origin(server)
        scenario_5xx(server)
        scenario_off(server, redis)
        scan_records(server, [str(server.redis_port), str(server.memcached_port),
                              str(server.origin_port), str(server.dead_origin)])
        # Records stay exactly the three scenarios' four-record shape each.
        require(len(server.records()) == 12, "total-records", len(server.records()))
        (args.output / "records.json").write_text(json.dumps(
            {name: [{k: v for k, v in row.items() if k != "epoch"} for row in rows]
             for name, rows in cases.items()}, indent=2) + "\n")
    finally:
        for daemon in daemons:
            daemon.down()
        server.stop()
        for reserved in held:
            reserved.close()
    configs = config_test(args, server.root)
    counts = {name: len(rows) for name, rows in cases.items()}
    (args.output / "result.json").write_text(json.dumps(
        {"status": "PASS", "records": counts, "config_cases": configs}) + "\n")
    print(f"backend outage log: records {counts}, origin 5xx none, off none, "
          f"{configs} config cases PASS")


if __name__ == "__main__":
    os.environ.pop("OPENROUTER_API_KEY", None)
    main()
