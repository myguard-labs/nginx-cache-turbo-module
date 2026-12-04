#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Native cache attribution through real origin/store/hit paths in private Docker."""

import argparse
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import subprocess
import time
from pathlib import Path

from test_stats_endpoint import frozen_bodies, nginx_quote, raw
from test_stats_vhost_registry import Server, children, require, wait_for

# serve() declined before tagging the request, so $cache_turbo_status says MISS.
DECLINED_STATUS = "MISS"
# Held lifecycle headers finish after two holds, a reload (up to 2 x 15 s waits
# plus 5 s probes) and three 5 s exports. The fixture's own deadline stays well
# under nginx's header timer, so a slow run fails here instead of as a 408.
HELD_DEADLINE = 90
HEADER_TIMEOUT = 120


class CacheServer(Server):
    """Reuse maintained master lifecycle and fatal sanitizer/LSan checks."""

    EXTRA_PORTS = 1  # The origin, reserved together with HTTP and TLS.

    def __init__(self, args, name):
        super().__init__(args, name)
        (self.origin_port,) = self.extra_ports
        self.expected = {}
        self.zone = {"hit": 0, "miss": 0}
        self.witnesses = []
        self.actions = []

    def configure(self, labels, capacity):
        servers = []
        for index, label in enumerate(labels):
            literal = label.replace("\\", "\\\\").replace('"', '\\"')
            tls = f"listen 127.0.0.1:{self.tls_port} ssl;" if self.tls else ""
            probe = "location = /probe { cache_turbo off; cache_turbo_probe main; } " if index == 0 else ""
            servers.append(
                f"server {{ listen 127.0.0.1:{self.port}; {tls} "
                f"server_name s{index}.test alias{index}.test; "
                f'cache_turbo_vhost "{literal}"; cache_turbo main; '
                "add_header X-Fixture-Pid $pid always; "
                f"add_header X-Fixture-Route r{index} always; "
                f"{probe}"
                "location = /stats { cache_turbo off; cache_turbo_admin main; } "
                "location /cache/ { cache_turbo_key $uri; cache_turbo_valid 600s; "
                "cache_turbo_lock off; "
                "add_header X-Fixture-Pid $pid always; "
                f"add_header X-Fixture-Route r{index} always; "
                "add_header X-CT-Status $cache_turbo_status always; "
                f"proxy_pass http://127.0.0.1:{self.origin_port}; }} "
                "location /auth/ { cache_turbo_key $uri; cache_turbo_valid 600s; "
                "cache_turbo_lock off; cache_turbo_serve_authorized on; "
                f"add_header X-Fixture-Route r{index} always; "
                "add_header X-CT-Status $cache_turbo_status always; "
                f"proxy_pass http://127.0.0.1:{self.origin_port}; }} }}"
            )
        level = "debug" if self.args.require_pool_retirement_log else "notice"
        cert = (f"ssl_certificate {nginx_quote(self.root / 'cert.pem')}; "
                f"ssl_certificate_key {nginx_quote(self.root / 'key.pem')}; " if self.tls else "")
        text = (
            f"load_module {nginx_quote(self.args.testkit_module)};\n"
            f"load_module {nginx_quote(self.args.module)};\n"
            "daemon off; master_process on; worker_processes 1;\n"
            f"pid {nginx_quote(self.root / 'nginx.pid')}; error_log stderr {level};\n"
            "events { worker_connections 128; }\n"
            f"http {{ access_log off; keepalive_timeout 0; client_header_timeout {HEADER_TIMEOUT}s; "
            + cert + f"cache_turbo_zone name=main 4m vhosts={capacity}; "
            + f"server {{ listen 127.0.0.1:{self.origin_port}; cache_turbo off; "
            "location / { add_header Cache-Control public,max-age=600; "
            'return 200 "origin-body:$uri"; } '
            # Shareable for anonymous requests only (no public/s-maxage).
            "location /auth/ { add_header Cache-Control max-age=600; "
            'return 200 "origin-body:$uri"; } } '
            + " ".join(servers) + " }\n"
        )
        self.config.write_text(text)
        generation = len(list(self.root.glob("generation-*.conf")))
        (self.root / f"generation-{generation}.conf").write_text(text)
        for label in labels[:capacity]:
            self.expected.setdefault(label, {"hit": 0, "miss": 0})

    def exports(self, drops=0):
        """Independent integer/delta oracle, then exact public metric bytes."""
        status, body, _ = raw(self.port, "/stats", host="s0.test")
        require(status == 200, "cache-native-json-status", status)
        values = json.loads(body)
        actual = {row["vhost"]: row["requests"] for row in values["vhosts"]}
        require(len(actual) == len(values["vhosts"]), "cache-native-unique-vhosts")
        require(actual == self.expected, "cache-native-exact-vhost-delta",
                {"actual": actual, "expected": self.expected})
        require(values["hits"] == self.zone["hit"]
                and values["misses"] == self.zone["miss"],
                "cache-native-legacy-zone-delta", values)
        require(values["vhost_registry_drops"] == drops, "cache-native-exact-drops", values)
        for row in values["vhosts"]:
            require(all(value == 0 for reasons in row["backend_errors"].values()
                        for value in reasons.values()), "cache-native-no-backend-side-effects")
        expected = frozen_bodies(values, "main")
        for kind, target in (("json", "/stats"), ("prometheus", "/stats?format=prometheus")):
            status, body, _ = raw(self.port, target, host="s0.test")
            require(status == 200 and body == expected[kind], "cache-native-exact-wire", kind)
            (self.root / f"export-{len(self.witnesses)}-{kind}.body").write_bytes(body)
        self.witnesses.append(values)
        (self.root / "deltas.json").write_text(json.dumps(self.witnesses, indent=2) + "\n")
        return values

    def record_action(self, action):
        self.actions.append(action)
        (self.root / "actions.json").write_text(json.dumps(self.actions, indent=2) + "\n")

    def account(self, label, outcome, drops=0, vhost_outcome=None):
        self.zone[outcome] += 1
        if label in self.expected:
            self.expected[label][vhost_outcome or outcome] += 1
        self.exports(drops)

    def request(self, path, label, outcome, *, host="s0.test", route="r0", tls=None,
                sni=None, drops=0, request_headers=(), status_token=None, vhost_outcome=None):
        status, body, headers = raw(self.tls_port if tls else self.port, path,
                                    headers=request_headers, host=host, tls=tls, sni=sni)
        require(status == 200, "cache-native-response-status", status)
        require(headers.get("x-ct-status") == [status_token or outcome.upper()],
                "cache-native-actual-cache-classification", headers)
        require(headers.get("x-fixture-route") == [route], "cache-native-configured-route", headers)
        require(body == ("origin-body:" + path).encode(), "cache-native-origin-or-cache-body", body)
        self.record_action({"path": path, "host": host, "sni": sni, "tls": bool(tls),
                            "label": label, "outcome": outcome, "status": status,
                            "body": body.decode(), "headers": headers})
        self.account(label, outcome, drops, vhost_outcome)

    def complete(self, connection, path, label, outcome, old_pid, held_since):
        elapsed = time.monotonic() - held_since
        require(elapsed < HELD_DEADLINE, "cache-native-held-deadline", elapsed)
        connection.sendall(b"\r\n")
        response = http.client.HTTPResponse(connection)
        response.begin()
        body = response.read()
        require(response.status == 200 and body == ("origin-body:" + path).encode(),
                "cache-native-held-body")
        require(response.getheader("X-Fixture-Pid") == str(old_pid), "cache-native-old-worker-pid")
        require(response.getheader("X-CT-Status") == outcome.upper(), "cache-native-held-cache-path")
        require(response.getheader("X-Fixture-Route") == "r0", "cache-native-old-config-route")
        self.record_action({"path": path, "label": label, "outcome": outcome,
                            "old_pid": old_pid, "status": response.status,
                            "body": body.decode(), "headers": response.getheaders()})
        connection.close()
        self.account(label, outcome)


def attribution(args):
    server = CacheServer(args, "two-vhost")
    try:
        server.configure(["alpha", "beta"], 4)
        server.start()
        server.exports()
        server.request("/cache/shared", "alpha", "miss")
        server.request("/cache/shared", "beta", "hit", host="s1.test", route="r1")
        server.request("/cache/second", "beta", "miss", host="s1.test", route="r1")
        server.request("/cache/second", "alpha", "hit")
    finally:
        server.stop()


def declined_serve(args):
    """A fresh entry serve() refuses goes to origin: legacy zone hit, vhost miss."""
    server = CacheServer(args, "declined-serve")
    try:
        server.configure(["alpha", "beta"], 4)
        server.start()
        server.request("/auth/entry", "alpha", "miss")
        # No RFC 9111 3.5 reuse authorisation on the entry: serve() declines.
        server.request("/auth/entry", "alpha", "hit",
                       request_headers=(("Authorization", "Basic eDp5"),),
                       status_token=DECLINED_STATUS, vhost_outcome="miss")
        server.request("/auth/entry", "alpha", "hit")
    finally:
        server.stop()


def lifecycle(args):
    server = CacheServer(args, "reload")
    held = []
    try:
        server.configure(["alpha", "beta"], 4)
        initial = server.start()
        server.request("/cache/seed", "alpha", "miss")
        # Warm generation makes master pool retirement observable in debug.
        before = server.reload(["alpha", "beta"], 4)
        wait_for(lambda: children(server.process.pid) == {before["pid"]}, "cache-native-warm-retired")
        server.exports()
        held_since = time.monotonic()
        for path in ("/cache/seed", "/cache/old-miss"):
            held.append(server.hold(path))
        new = server.reload(["beta", "alpha", "gamma"], 4)
        require(new["pid"] != before["pid"] and before["pid"] in children(server.process.pid),
                "cache-native-both-generations-live")
        require(new["cycle_pool"] != before["cycle_pool"], "cache-native-new-config-pool")
        server.exports()
        if args.require_pool_retirement_log:
            require(re.search(rf"\[debug\] {server.process.pid}#\d+: free: {before['cycle_pool']}, unused:",
                              (server.root / "error.log").read_text()),
                    "cache-native-master-old-config-pool-destroyed")
        server.complete(held[0], "/cache/seed", "alpha", "hit", before["pid"], held_since)
        held.pop(0)
        server.complete(held[0], "/cache/old-miss", "alpha", "miss", before["pid"], held_since)
        held.pop(0)
        wait_for(lambda: before["pid"] not in children(server.process.pid), "cache-native-old-retired")
        server.request("/cache/old-miss", "beta", "hit")
        server.request("/cache/new-miss", "alpha", "miss", host="s1.test", route="r1")
        final = server.snapshot()
        old_slots = {row["label"]: row["pointer"] for row in initial["zone"]["registry"]["slots"]}
        slots = {row["label"]: row["pointer"] for row in final["zone"]["registry"]["slots"]}
        require(all(slots[key] == value for key, value in old_slots.items()),
                "cache-native-stable-slot-address")
    finally:
        for connection in held:
            connection.close()
        server.stop()


def routing(args):
    server = CacheServer(args, "host-sni")
    server.tls = True
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-addext", "subjectAltName=DNS:s0.test,DNS:s1.test,DNS:unknown.invalid",
                    "-subj", "/CN=fixture.test", "-keyout", str(server.root / "key.pem"),
                    "-out", str(server.root / "cert.pem")], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=server.root / "cert.pem")
    # Cover each fixture SNI while preserving the deliberate Host/SNI mismatches.
    labels = ['default"canonical\\label', "second"]
    try:
        server.configure(labels, 4)
        server.start()
        with socket.create_connection(("127.0.0.1", server.tls_port), timeout=5) as connection:
            try:
                with context.wrap_socket(connection, server_hostname="outside.invalid"):
                    pass
            except ssl.SSLCertVerificationError as error:
                require(error.verify_code == 62, "cache-native-tls-hostname-mismatch", error)
            else:
                require(False, "cache-native-tls-wrong-hostname-accepted")
        cases = [("forged.invalid", None, None, labels[0], "r0"),
                 ("alias1.test", None, None, "second", "r1"),
                 ("s0.test", context, "s1.test", labels[0], "r0"),
                 ("s1.test", context, "s0.test", "second", "r1"),
                 ("forged.invalid", context, "unknown.invalid", labels[0], "r0")]
        for index, (host, tls, sni, label, route) in enumerate(cases):
            for outcome in ("miss", "hit"):
                server.request(f"/cache/routing-{index}", label, outcome, host=host,
                               route=route, tls=tls, sni=sni)
        status, _, _ = raw(server.port, "/cache/invalid", host="invalid host")
        require(status == 400, "cache-native-invalid-host-rejected", status)
        server.exports()
    finally:
        server.stop()


def null_slots(args, capacity):
    server = CacheServer(args, f"capacity-{capacity}")
    try:
        server.configure(["alpha", "beta"], capacity)
        snapshot = server.start()
        require(snapshot["zone"]["registry"]["count"] == capacity,
                "cache-native-disabled-overflow-registry", snapshot)
        drops = 1 if capacity else 0
        server.exports(drops)
        for index, label in enumerate(("alpha", "beta")):
            for outcome in ("miss", "hit"):
                server.request(f"/cache/null-{index}", label, outcome, host=f"s{index}.test",
                               route=f"r{index}", drops=drops)
    finally:
        server.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("nginx-binary", "module", "testkit-module", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--require-pool-retirement-log", action="store_true")
    args = parser.parse_args()
    args.nginx_binary = args.nginx_binary.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    inputs = (args.nginx_binary, args.module, args.testkit_module, Path(__file__),
              Path(__file__).with_name("test_stats_vhost_registry.py"),
              Path(__file__).with_name("test_stats_endpoint.py"),
              Path(__file__).with_name("stats-contract.json"))
    (args.output / "inputs.json").write_text(json.dumps(
        {str(path): {"sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                     "size": path.stat().st_size, "mtime_ns": path.stat().st_mtime_ns}
         for path in inputs}, indent=2) + "\n")
    attribution(args)
    declined_serve(args)
    lifecycle(args)
    routing(args)
    for capacity in (0, 1):
        null_slots(args, capacity)
    (args.output / "result.json").write_text(json.dumps({"status": "PASS", "cases": 6}) + "\n")
    print("native cache attribution: exact deltas, declined serve, reload, Host/SNI, null slots PASS")


if __name__ == "__main__":
    os.environ.pop("OPENROUTER_API_KEY", None)
    main()
