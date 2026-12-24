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
import threading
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
BACKENDS = ("redis", "memcached")
REASONS = ("connect", "timeout", "protocol", "auth_tls", "backoff", "other")
SETTLE_DEADLINE = 15


def reserve_ports(held, count):
    """Bind `count` loopback ports without listening and append the sockets to
    `held`; the caller closes them in its cleanup. A connect to a bound,
    non-listening port is refused, and while the port stays bound no other
    socket (a Peer listener included) can be given it."""
    ports = []
    for _ in range(count):
        reserved = socket.socket()
        held.append(reserved)
        reserved.bind(("127.0.0.1", 0))
        ports.append(reserved.getsockname()[1])
    return ports


class Peer:
    """Inline stdlib L2 peer replying per command; records what it was sent.

    `replies` maps a command name (Redis: GET/SET/AUTH; memcached: get/set) or
    "*" to the reply bytes, and "raw" answers input that is no command; an
    absent entry keeps the connection silent (a timeout)."""

    def __init__(self, kind, replies):
        self.kind = kind
        self.replies = replies
        self.commands = []
        self.acked = []
        # Commands of each connection nginx closed, in close order.
        self.closed = []
        self.lock = threading.Lock()
        self.connections = []
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self.accept, daemon=True)
        self.thread.start()

    def next_command(self, buffer):
        """Pop one complete command off `buffer`: (name, True), ("", False) for
        non-command bytes (consumed), or None while the command is incomplete."""
        if self.kind == "redis":
            if not buffer.startswith(b"*"):
                buffer.clear()
                return "", False
            end = buffer.find(b"\r\n")
            if end < 0:
                return None
            try:
                count = int(buffer[1:end])
            except ValueError:
                buffer.clear()
                return "", False
            position, parts = end + 2, []
            for _ in range(count):
                line_end = buffer.find(b"\r\n", position)
                if line_end < 0 or buffer[position:position + 1] != b"$":
                    if line_end >= 0:
                        buffer.clear()
                        return "", False
                    return None
                try:
                    size = int(buffer[position + 1:line_end])
                except ValueError:
                    buffer.clear()
                    return "", False
                start = line_end + 2
                if len(buffer) < start + size + 2:
                    return None
                parts.append(bytes(buffer[start:start + size]))
                position = start + size + 2
            del buffer[:position]
            return (parts[0].decode(errors="replace") if parts else ""), True
        end = buffer.find(b"\r\n")
        if end < 0:
            return None
        fields = bytes(buffer[:end]).split(b" ")
        word = fields[0].decode(errors="replace")
        if word not in ("get", "set"):
            buffer.clear()
            return "", False
        total = end + 2
        if word == "set":
            try:
                total += int(fields[4]) + 2
            except (IndexError, ValueError):
                buffer.clear()
                return "", False
            if len(buffer) < total:
                return None
        del buffer[:total]
        return word, True

    def accept(self):
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            with self.lock:
                self.connections.append(connection)
            threading.Thread(target=self.serve, args=(connection,), daemon=True).start()

    def serve(self, connection):
        buffer = bytearray()
        served = []
        try:
            while True:
                data = connection.recv(65536)
                if not data:
                    # nginx closed this connection: the op that used it is over.
                    with self.lock:
                        self.closed.append(tuple(served))
                    return
                buffer += data
                # One reply per complete command; a segment boundary inside a
                # command never yields a reply or a count of its own.
                while buffer:
                    found = self.next_command(buffer)
                    if found is None:
                        break
                    name, is_command = found
                    if is_command:
                        served.append(name)
                        with self.lock:
                            self.commands.append(name)
                    # Bytes that are no command at all (a TLS ClientHello) get "raw".
                    reply = (self.replies.get(name, self.replies.get("*")) if is_command
                             else self.replies.get("raw"))
                    if isinstance(reply, tuple):
                        # Segments with a short gap: a reply split across reads.
                        for segment in reply:
                            connection.sendall(segment)
                            time.sleep(0.05)
                    elif reply is not None:
                        connection.sendall(reply)
                    if is_command and reply is not None:
                        # Recorded only after the whole reply was sent: the
                        # signal that the acknowledgement is on the wire.
                        with self.lock:
                            self.acked.append(name)
        except OSError:
            return

    def seen(self, name):
        with self.lock:
            return self.commands.count(name)

    def acknowledged(self, name):
        with self.lock:
            return self.acked.count(name)

    def completed(self, name):
        """Connections that carried `name` and that nginx has since closed."""
        with self.lock:
            return sum(1 for served in self.closed if name in served)

    def close(self):
        self.listener.close()
        with self.lock:
            for connection in self.connections:
                try:
                    connection.close()
                except OSError:
                    pass


def flatten(tree, prefix=()):
    """Nested counter dicts as {path: count}."""
    flat = {}
    for key, value in tree.items():
        if isinstance(value, dict):
            flat.update(flatten(value, prefix + (key,)))
        else:
            flat[prefix + (key,)] = value
    return flat


class CacheServer(Server):
    """Reuse maintained master lifecycle and fatal sanitizer/LSan checks."""

    EXTRA_PORTS = 1  # The origin, reserved together with HTTP and TLS.

    def __init__(self, args, name):
        super().__init__(args, name)
        (self.origin_port,) = self.extra_ports
        self.expected = {}
        # label -> backend -> reason -> n: every counter not listed is zero.
        self.errors = {}
        self.zone = {"hit": 0, "miss": 0}
        self.witnesses = []
        self.actions = []
        # HG-FOR-HOST-ANOMALY: label -> exact key_nodes_created, plus the zone
        # counter; None leaves the per-vhost node oracle to scenarios that set it.
        self.nodes = None
        self.zone_nodes = 0
        # Index of the server block that carries listen ... default_server.
        self.default_index = None

    def configure(self, labels, capacity, extra=None, origin_extra=""):
        extra = extra or {}
        servers = []
        for index, label in enumerate(labels):
            literal = label.replace("\\", "\\\\").replace('"', '\\"')
            tls = f"listen 127.0.0.1:{self.tls_port} ssl;" if self.tls else ""
            probe = "location = /probe { cache_turbo off; cache_turbo_probe main; } " if index == 0 else ""
            servers.append(
                f"server {{ listen 127.0.0.1:{self.port}"
                f"{' default_server' if index == self.default_index else ''}; {tls} "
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
                f"proxy_pass http://127.0.0.1:{self.origin_port}; }} "
                f"{extra.get(label, '')} }}"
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
            'return 200 "origin-body:$uri"; } '
            + origin_extra + "} "
            + " ".join(servers) + " }\n"
        )
        self.config.write_text(text)
        generation = len(list(self.root.glob("generation-*.conf")))
        (self.root / f"generation-{generation}.conf").write_text(text)
        for label in labels[:capacity]:
            self.expected.setdefault(label, {"hit": 0, "miss": 0})

    def stats(self):
        status, body, _ = raw(self.port, "/stats", host="s0.test")
        require(status == 200, "cache-native-json-status", status)
        return json.loads(body)

    def counter_pairs(self, values, drops):
        """The exported counters and the oracle's, as two flat dicts."""
        rows = {row["vhost"]: row for row in values["vhosts"]}
        actual = {"requests": {label: row["requests"] for label, row in rows.items()},
                  "errors": self.backend_errors(values),
                  "zone": {"hit": values["hits"], "miss": values["misses"]},
                  "drops": values["vhost_registry_drops"]}
        wanted = {"requests": self.expected, "errors": self.expected_errors(),
                  "zone": self.zone, "drops": drops}
        if self.nodes is not None:
            actual["nodes"] = {label: row["key_nodes_created"] for label, row in rows.items()}
            actual["zone_nodes"] = values["key_nodes_created"]
            wanted["nodes"], wanted["zone_nodes"] = self.nodes, self.zone_nodes
        return flatten(actual), flatten(wanted)

    def await_counters(self, drops):
        """A counter can move after the client has the last byte: the vhost hit
        is counted once serve() has sent the response, and a held request's old
        worker can still be there while the new worker answers /stats. So poll,
        with a deadline, until every counter is exactly the expected one, then
        return one more read for the caller to check exactly. Counters only
        grow, so one above its expected value fails at once."""
        deadline = time.monotonic() + SETTLE_DEADLINE
        while True:
            values = self.stats()
            actual, wanted = self.counter_pairs(values, drops)
            above = {key: (actual[key], value) for key, value in wanted.items()
                     if actual.get(key, 0) > value}
            require(not above, "cache-native-counter-above-expected", above)
            if actual == wanted:
                time.sleep(0.02)
                return self.stats()
            if time.monotonic() > deadline:
                return values
            time.sleep(0.02)

    def exports(self, drops=0):
        """Independent integer/delta oracle, then exact public metric bytes."""
        values = self.await_counters(drops)
        actual = {row["vhost"]: row["requests"] for row in values["vhosts"]}
        require(len(actual) == len(values["vhosts"]), "cache-native-unique-vhosts")
        require(actual == self.expected, "cache-native-exact-vhost-delta",
                {"actual": actual, "expected": self.expected})
        require(values["hits"] == self.zone["hit"]
                and values["misses"] == self.zone["miss"],
                "cache-native-legacy-zone-delta", values)
        require(values["vhost_registry_drops"] == drops, "cache-native-exact-drops", values)
        if self.nodes is not None:
            nodes = {row["vhost"]: row["key_nodes_created"] for row in values["vhosts"]}
            require(nodes == self.nodes, "cache-native-exact-vhost-key-nodes",
                    {"actual": nodes, "expected": self.nodes})
            require(values["key_nodes_created"] == self.zone_nodes,
                    "cache-native-exact-zone-key-nodes",
                    {"actual": values["key_nodes_created"], "expected": self.zone_nodes})
            require(sum(nodes.values()) <= values["key_nodes_created"],
                    "cache-native-vhost-key-nodes-at-most-zone", values)
        require(self.backend_errors(values) == self.expected_errors(),
                "cache-native-exact-backend-errors",
                {"actual": self.backend_errors(values), "expected": self.expected_errors()})
        expected = frozen_bodies(values, "main")
        for kind, target in (("json", "/stats"), ("prometheus", "/stats?format=prometheus")):
            status, body, _ = raw(self.port, target, host="s0.test")
            require(status == 200 and body == expected[kind], "cache-native-exact-wire", kind)
            (self.root / f"export-{len(self.witnesses)}-{kind}.body").write_bytes(body)
        self.witnesses.append(values)
        (self.root / "deltas.json").write_text(json.dumps(self.witnesses, indent=2) + "\n")
        return values

    def expected_errors(self):
        """Exact oracle: label -> origin/redis/memcached -> reason -> n, default zero."""
        result = {}
        for label in self.expected:
            planned = self.errors.get(label, {})
            result[label] = {"origin": {"transport": planned.get("origin", {}).get("transport", 0),
                                        "http_5xx": planned.get("origin", {}).get("http_5xx", 0)}}
            for backend in BACKENDS:
                result[label][backend] = {reason: planned.get(backend, {}).get(reason, 0)
                                          for reason in REASONS}
        return result

    @staticmethod
    def backend_errors(values):
        return {row["vhost"]: row["backend_errors"] for row in values["vhosts"]}

    def expect_error(self, label, backend, reason, count=1):
        bucket = self.errors.setdefault(label, {}).setdefault(backend, {})
        bucket[reason] = bucket.get(reason, 0) + count

    def record_action(self, action):
        self.actions.append(action)
        (self.root / "actions.json").write_text(json.dumps(self.actions, indent=2) + "\n")

    def account(self, label, outcome, drops=0, vhost_outcome=None, created=None):
        self.zone[outcome] += 1
        if label in self.expected:
            self.expected[label][vhost_outcome or outcome] += 1
        if self.nodes is not None:
            # Default: an ordinary miss stores exactly one new key node.
            created = (1 if outcome == "miss" else 0) if created is None else created
            self.zone_nodes += created
            if label in self.nodes:
                self.nodes[label] += created
        self.exports(drops)

    def request(self, path, label, outcome, *, host="s0.test", route="r0", tls=None,
                sni=None, drops=0, request_headers=(), status_token=None, vhost_outcome=None,
                created=None):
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
        self.account(label, outcome, drops, vhost_outcome, created)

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
        # A page belongs to its server: the same key from the other server is a
        # MISS that replaces it.
        server.request("/cache/shared", "beta", "miss", host="s1.test", route="r1")
        server.request("/cache/shared", "beta", "hit", host="s1.test", route="r1")
        server.request("/cache/second", "beta", "miss", host="s1.test", route="r1")
        server.request("/cache/second", "alpha", "miss")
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
        # Exact key nodes across both reloads: retained slots keep their
        # count, and old and new workers credit the same slot.
        server.nodes = {"alpha": 0, "beta": 0}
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
        server.nodes["gamma"] = 0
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


def unknown_host(args):
    """HG-FOR-HOST-ANOMALY: a labelled catch-all default_server owns the key
    nodes its unknown-Host misses create; the named vhost stays at zero."""
    server = CacheServer(args, "unknown-host")
    labels = ["named", "unknown-host"]

    def min_uses(route):
        return ("location /min/ { cache_turbo_key $uri; cache_turbo_valid 600s; "
                "cache_turbo_lock off; cache_turbo_min_uses 3; "
                f"add_header X-Fixture-Route {route} always; "
                "add_header X-CT-Status $cache_turbo_status always; "
                f"proxy_pass http://127.0.0.1:{server.origin_port}; }}")

    try:
        server.default_index = 1
        server.configure(labels, 4, extra={"named": min_uses("r0"),
                                           "unknown-host": min_uses("r1")})
        server.nodes = {label: 0 for label in labels}
        server.start()
        server.exports()
        status, body, _ = raw(server.port, "/stats?format=prometheus", host="s0.test")
        require(status == 200 and b'cache_turbo_vhost_key_nodes_created_total{zone="main",'
                b'vhost="unknown-host"} 0\n' in body, "cache-native-key-nodes-prom-baseline")
        unique = 3
        for index in range(unique):
            server.request(f"/cache/unknown-{index}", "unknown-host", "miss",
                           host=f"forged-{index}.invalid", route="r1")
        require(server.nodes == {"named": 0, "unknown-host": unique}
                and server.zone_nodes == unique, "cache-native-catch-all-owns-k-nodes",
                server.nodes)
        status, body, _ = raw(server.port, "/stats?format=prometheus", host="s0.test")
        require(status == 200 and b'cache_turbo_vhost_key_nodes_created_total{zone="main",'
                + f'vhost="unknown-host"}} {unique}\n'.encode() in body
                and b'cache_turbo_vhost_key_nodes_created_total{zone="main",'
                b'vhost="named"} 0\n' in body, "cache-native-key-nodes-prom-delta")
        # A repeat for a resident key creates nothing.
        server.request("/cache/unknown-0", "unknown-host", "hit", host="forged-0.invalid",
                       route="r1")
        # min_uses 3: the first miss creates the counter node; the second miss
        # reuses it and the third promotes it in place, so neither counts. A
        # below-threshold miss on a resident body-less counter node reads MISS
        # (PR #742 restored the documented contract).
        for created, token in ((1, "MISS"), (0, "MISS"), (0, "MISS")):
            server.request("/min/unknown", "unknown-host", "miss", host="forged-m.invalid",
                           route="r1", created=created, status_token=token)
        server.request("/min/unknown", "unknown-host", "hit", host="forged-m.invalid",
                       route="r1")
        # The named vhost is attributed only its own creation.
        server.request("/cache/named-0", "named", "miss")
        require(server.nodes == {"named": 1, "unknown-host": unique + 1}
                and server.zone_nodes == unique + 2, "cache-native-named-owns-its-node",
                server.nodes)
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


def l2_location(name, route, upstream_port, l2=""):
    return (f"location /{name}/ {{ cache_turbo_key $uri; cache_turbo_valid 600s; "
            f"cache_turbo_lock off; {l2} "
            f"add_header X-Fixture-Route r{route} always; "
            "add_header X-CT-Status $cache_turbo_status always; "
            f"proxy_pass http://127.0.0.1:{upstream_port}; }} ")


REDIS_OK = {"GET": b"$-1\r\n", "SET": b"+OK\r\n"}
MC_OK = {"get": b"END\r\n", "set": b"STORED\r\n"}


def backend_errors(args):
    """Real Redis/memcached faults and origin failures land in the issuing vhost only.

    Every MISS issues two L2 ops (the GET, then the write-through SET), so a
    peer that fails both counts twice; the peers record the commands they saw
    and the fixture checks that count against the oracle too."""
    server = CacheServer(args, "backend-errors")
    peers = []
    held = []
    try:
        # Refused ports stay bound (never listening) until the cleanup below,
        # so no peer started later can reuse one and turn a refusal into a
        # connection.
        dead = reserve_ports(held, 3)
        origin_dead = dead[2]
        silent = "timeout=250ms connect_backoff=0;"
        calm = "timeout=2000ms connect_backoff=0;"

        def peer(kind, replies):
            made = Peer(kind, replies)
            peers.append(made)
            return made

        r_timeout = peer("redis", {})
        r_protocol = peer("redis", {"GET": b"!bad\r\n", "SET": b"+OK\r\n"})
        r_other = peer("redis", {"*": b"-ERR boom\r\n"})
        r_pass = peer("redis", {"AUTH": b"-WRONGPASS invalid username-password pair\r\n"})
        r_tls = peer("redis", {"raw": b"-ERR plain text, not TLS\r\n", "*": b"-ERR plain text\r\n"})
        r_beta = peer("redis", {})
        # rediss to a peer that never answers the handshake: the connect timer
        # fires inside the handshake and must count timeout, not auth_tls.
        r_tlstime = peer("redis", {})
        m_srverr = peer("memcached", {"get": b"SERVER_ERROR out of memory\r\n", "set": b"STORED\r\n"})
        # An error line with bytes behind it is a framing violation, and an
        # unknown line answering a SET is not a reply the driver knows.
        r_errjunk = peer("redis", {"GET": b"-ERR boom\r\nJUNK\r\n", "SET": b"+OK\r\n"})
        # The same rule on the write drain: an -ERR answering the SET with
        # bytes behind it in one send is protocol, not other.
        r_seterrjunk = peer("redis", {"GET": b"$-1\r\n", "SET": b"-ERR x\r\nJUNK\r\n"})
        # A "-" then "ERR x\r\n" in two sends is one complete error line: other.
        r_split = peer("redis", {"GET": (b"-", b"ERR x\r\n"), "SET": b"+OK\r\n"})
        # An error reply that reaches the reply cap with no CRLF is protocol.
        r_cap = peer("redis", {"GET": b"-" + b"x" * 8192, "SET": b"+OK\r\n"})
        m_unknown = peer("memcached", {"get": b"END\r\n", "set": b"WHAT\r\n"})
        m_timeout = peer("memcached", {})
        # A bare LF ends the error line and the peer keeps the connection
        # open: protocol at once, not a later timeout.
        m_lf = peer("memcached", {"get": b"ERROR\n", "set": b"STORED\r\n"})
        m_get = peer("memcached", {"get": b"!bad\r\n", "set": b"STORED\r\n"})
        m_set = peer("memcached", {"get": b"END\r\n", "set": b"CLIENT_ERROR bad data chunk\r\n"})
        m_alpha = peer("memcached", {})
        # Healthy peers: the positive control that a working L2 counts nothing.
        r_ok = peer("redis", REDIS_OK)
        m_ok = peer("memcached", MC_OK)

        o = server.origin_port
        alpha = "".join((
            l2_location("rconn", 0, o, f"cache_turbo_redis 127.0.0.1:{dead[0]} {calm}"),
            l2_location("rtime", 0, o, f"cache_turbo_redis 127.0.0.1:{r_timeout.port} {silent}"),
            l2_location("rprot", 0, o, f"cache_turbo_redis 127.0.0.1:{r_protocol.port} {calm}"),
            l2_location("rother", 0, o, f"cache_turbo_redis 127.0.0.1:{r_other.port} {calm}"),
            l2_location("rerrjunk", 0, o, f"cache_turbo_redis 127.0.0.1:{r_errjunk.port} {calm}"),
            l2_location("rseterrjunk", 0, o,
                        f"cache_turbo_redis 127.0.0.1:{r_seterrjunk.port} {calm}"),
            l2_location("rsplit", 0, o, f"cache_turbo_redis 127.0.0.1:{r_split.port} {calm}"),
            l2_location("rcap", 0, o,
                        f"cache_turbo_max_size 1k; cache_turbo_redis 127.0.0.1:{r_cap.port} {calm}"),
            l2_location("rpass", 0, o,
                        f"cache_turbo_redis 127.0.0.1:{r_pass.port} password=secret {calm}"),
            l2_location("rtls", 0, o, f"cache_turbo_redis rediss://127.0.0.1:{r_tls.port} {calm}"),
            l2_location("rtlstime", 0, o,
                        f"cache_turbo_redis rediss://127.0.0.1:{r_tlstime.port} {silent}"),
            l2_location("rback", 0, o,
                        f"cache_turbo_redis 127.0.0.1:{dead[1]} timeout=2000ms connect_backoff=60000;"),
            l2_location("mconn", 0, o, f"cache_turbo_memcached 127.0.0.1:{dead[0]} {calm}"),
            l2_location("mswap", 0, o, f"cache_turbo_memcached 127.0.0.1:{m_alpha.port} {silent}"),
            l2_location("rok", 0, o, f"cache_turbo_redis 127.0.0.1:{r_ok.port} {calm}"),
            l2_location("odead", 0, origin_dead),
            l2_location("o503", 0, o),
        ))
        beta = "".join((
            l2_location("mconn", 1, o, f"cache_turbo_memcached 127.0.0.1:{dead[0]} {calm}"),
            l2_location("mtime", 1, o, f"cache_turbo_memcached 127.0.0.1:{m_timeout.port} {silent}"),
            l2_location("mlf", 1, o, f"cache_turbo_memcached 127.0.0.1:{m_lf.port} {calm}"),
            l2_location("mget", 1, o, f"cache_turbo_memcached 127.0.0.1:{m_get.port} {calm}"),
            l2_location("mset", 1, o, f"cache_turbo_memcached 127.0.0.1:{m_set.port} {calm}"),
            l2_location("msrv", 1, o, f"cache_turbo_memcached 127.0.0.1:{m_srverr.port} {calm}"),
            l2_location("munk", 1, o, f"cache_turbo_memcached 127.0.0.1:{m_unknown.port} {calm}"),
            l2_location("rswap", 1, o, f"cache_turbo_redis 127.0.0.1:{r_beta.port} {silent}"),
            l2_location("mok", 1, o, f"cache_turbo_memcached 127.0.0.1:{m_ok.port} {calm}"),
            l2_location("odead", 1, origin_dead),
            l2_location("o503", 1, o),
        ))
        server.configure(["alpha", "beta"], 4, extra={"alpha": alpha, "beta": beta},
                         origin_extra='location /o503/ { return 503 "origin-503"; } ')
        server.start()
        server.exports()

        def step(label, name, status=200, backend=None, reason=None, count=0, origin=None, also=(),
                 acked=None):
            index = 0 if label == "alpha" else 1
            path = f"/{name}/{len(server.actions)}"
            code, body, headers = raw(server.port, path, host=f"s{index}.test")
            require(code == status, "cache-native-fault-response-status", (path, code, body))
            require(headers.get("x-fixture-route") == [f"r{index}"], "cache-native-configured-route")
            if status == 200:
                require(body == ("origin-body:" + path).encode(), "cache-native-fault-body", body)
            server.record_action({"path": path, "label": label, "status": code,
                                  "expect": [backend or origin, reason, count]})
            if backend:
                server.expect_error(label, backend, reason, count)
            for more in also:
                server.expect_error(label, *more)
            if origin:
                server.expect_error(label, "origin", origin)
            # The write-through SET finishes after the response, so the export
            # is polled by exports() until the backend counters are exact.
            server.zone["miss"] += 1
            server.expected[label]["miss"] += 1
            if acked:
                # A successful SET adds nothing, so unchanged counters prove
                # nothing until nginx has finished the SET. With no L2
                # keepalive configured, nginx closes an op's connection only in
                # op_done, after it has counted the op's outcome (redis op_done,
                # memcached mc_op_done). So wait (bounded) until the peer sees
                # nginx close the connection that carried the SET, then scrape.
                # An acknowledgement nginx ignores holds that connection open
                # until the read timeout, which then counts as a timeout here.
                peer_ack, command = acked
                until = time.monotonic() + SETTLE_DEADLINE
                while peer_ack.completed(command) < 1 and time.monotonic() < until:
                    time.sleep(0.02)
                require(peer_ack.completed(command) == 1, "cache-native-set-completed",
                        (name, peer_ack.commands, peer_ack.closed))
                require(peer_ack.acknowledged(command) == 1, "cache-native-set-acknowledged",
                        (name, peer_ack.commands, peer_ack.acked))
            server.exports()

        # Redis faults on alpha: each miss = GET + write-through SET.
        step("alpha", "rconn", backend="redis", reason="connect", count=2)
        step("alpha", "rtime", backend="redis", reason="timeout", count=2)
        step("alpha", "rprot", backend="redis", reason="protocol", count=1)
        step("alpha", "rother", backend="redis", reason="other", count=2)
        # -ERR followed by more bytes: protocol, not other.
        step("alpha", "rerrjunk", backend="redis", reason="protocol", count=1)
        step("alpha", "rseterrjunk", backend="redis", reason="protocol", count=1)
        # A split -ERR is classified once complete (other); no CRLF by the reply cap is protocol.
        step("alpha", "rsplit", backend="redis", reason="other", count=1)
        step("alpha", "rcap", backend="redis", reason="protocol", count=1)
        # A Redis AUTH failure (-WRONGPASS in the preamble) is auth_tls (the
        # read_preamble tag); so is a TLS-refused connect (decision A5).
        step("alpha", "rpass", backend="redis", reason="auth_tls", count=2)
        step("alpha", "rtls", backend="redis", reason="auth_tls", count=2)
        # A handshake that times out is a timeout (the nginx SSL handler runs
        # on the timed-out event), not a TLS/auth failure.
        step("alpha", "rtlstime", backend="redis", reason="timeout", count=2)
        # Connect backoff: GET connects (counted), the write-through SET lands
        # inside the armed window. The next request skips three ops: the
        # marker GET and the object GET (a declined marker GET does not prove
        # L2 down), then the SET.
        step("alpha", "rback", backend="redis", reason="connect", count=1,
             also=(("redis", "backoff", 1),))
        step("alpha", "rback", backend="redis", reason="backoff", count=3)
        # Memcached on alpha, redis on beta: a swapped slot would show here.
        step("alpha", "mconn", backend="memcached", reason="connect", count=2)
        step("alpha", "mswap", backend="memcached", reason="timeout", count=2)
        step("beta", "rswap", backend="redis", reason="timeout", count=2)
        # Memcached faults on beta; auth_tls stays 0 for it by construction.
        step("beta", "mconn", backend="memcached", reason="connect", count=2)
        step("beta", "mtime", backend="memcached", reason="timeout", count=2)
        step("beta", "mget", backend="memcached", reason="protocol", count=1)
        # CLIENT_ERROR to the SET is a framed non-ack: other (decision A3).
        step("beta", "mlf", backend="memcached", reason="protocol", count=1)
        step("beta", "mset", backend="memcached", reason="other", count=1)
        # A SERVER_ERROR line answering the GET is a framed server error: other.
        step("beta", "msrv", backend="memcached", reason="other", count=1)
        # An unknown line answering the SET is protocol, the same rule as a GET.
        step("beta", "munk", backend="memcached", reason="protocol", count=1)
        # Healthy L2 on either backend counts nothing (positive control).
        step("alpha", "rok", acked=(r_ok, "SET"))
        step("beta", "mok", acked=(m_ok, "set"))
        # Origin: an unreachable origin (transport) and a returned 5xx.
        step("alpha", "o503", status=503, origin="http_5xx")
        step("beta", "odead", status=502, origin="transport")
        step("beta", "odead", status=502, origin="transport")
        step("beta", "o503", status=503, origin="http_5xx")
        step("alpha", "odead", status=502, origin="transport")
        # The peers saw exactly the ops the oracle counted (independent of the
        # exported counters). A failed marker GET proves L2 down, so the object
        # GET is skipped (GET + SET); a peer that answers misses sees the
        # marker GET, the object GET and the SET. The write-through SET may
        # still be in flight after the response, so wait (bounded) for every
        # peer to reach the oracle before requiring it.
        peer_ops = (("r_timeout", r_timeout, (1, 1)), ("r_protocol", r_protocol, (1, 1)),
                    ("r_other", r_other, (1, 1)), ("r_beta", r_beta, (1, 1)),
                    ("m_timeout", m_timeout, (1, 1)), ("m_lf", m_lf, (1, 1)),
                    ("m_get", m_get, (1, 1)),
                    ("m_set", m_set, (2, 1)), ("m_srverr", m_srverr, (1, 1)),
                    ("r_errjunk", r_errjunk, (1, 1)),
                    ("r_split", r_split, (1, 1)), ("r_cap", r_cap, (1, 1)),
                    ("r_seterrjunk", r_seterrjunk, (2, 1)), ("m_unknown", m_unknown, (2, 1)),
                    ("m_alpha", m_alpha, (1, 1)),
                    ("r_ok", r_ok, (2, 1)), ("m_ok", m_ok, (2, 1)))

        def seen_ops(made):
            read, write = ("GET", "SET") if made.kind == "redis" else ("get", "set")
            return made.seen(read), made.seen(write)

        deadline = time.monotonic() + SETTLE_DEADLINE
        while not all(seen_ops(made) == counts for _, made, counts in peer_ops):
            if time.monotonic() > deadline:
                break
            time.sleep(0.02)
        for name, made, counts in peer_ops:
            require(seen_ops(made) == counts, "cache-native-peer-ops",
                    (name, counts, made.commands))
        require(r_pass.seen("AUTH") == 2, "cache-native-peer-auth", r_pass.commands)
        result = server.exports()
        sums = {label: sum(value for backend in row.values() for value in backend.values())
                for label, row in server.backend_errors(result).items()}
        require(sums == {"alpha": 28, "beta": 14}, "cache-native-total-errors", sums)
    finally:
        server.stop()
        for made in peers:
            made.close()
        for reserved in held:
            reserved.close()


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
    backend_errors(args)
    lifecycle(args)
    routing(args)
    unknown_host(args)
    for capacity in (0, 1):
        null_slots(args, capacity)
    (args.output / "result.json").write_text(json.dumps({"status": "PASS", "cases": 8}) + "\n")
    print("native cache attribution: exact deltas, declined serve, backend errors, "
          "reload, Host/SNI, unknown-host key nodes, null slots PASS")


if __name__ == "__main__":
    os.environ.pop("OPENROUTER_API_KEY", None)
    main()
