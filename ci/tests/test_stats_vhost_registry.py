#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Real nginx master/worker registry lifecycle; requires a testkit stage build.

Observe probe bindings and actual public export without request attribution.
Run inside a disposable container.
"""

import argparse
import hashlib
import http.client
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import time
from pathlib import Path

from test_stats_endpoint import OM, TYPES, frozen_bodies, nginx_quote, raw


def require(condition, name, detail=""):
    """Keep causal assertion names in both successful and failed evidence."""
    if not condition:
        raise AssertionError(f"{name}: {detail}")


def wait_for(predicate, name):
    """Bound a transition, accepting only its observed terminal predicate."""
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(0.02)
    raise AssertionError(f"{name}: transition not observed")


def free_ports(count):
    """Distinct loopback ports, all reserved together while they are chosen."""
    listeners = [socket.socket() for _ in range(count)]
    try:
        for listener in listeners:
            listener.bind(("127.0.0.1", 0))
        return [listener.getsockname()[1] for listener in listeners]
    finally:
        for listener in listeners:
            listener.close()


def owned_group_alive(pgid):
    """The master's session group outlives the reaped master if workers survive."""
    try:
        os.killpg(pgid, 0)
    except (ProcessLookupError, PermissionError):
        # EPERM: the PGID was reused by a group with no member of ours.
        return False
    return True


def kill_and_reap(process, timeout=15):
    """SIGKILL the owned group and reap the master within a bound.

    Called while a failure is in flight: an unreapable master must not raise
    TimeoutExpired over the original assertion, so the bound is swallowed."""
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass  # The group already exited with its master.
    try:
        process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        pass  # Still unreaped: the caller's original failure is the diagnostic.


def children(master):
    """Only this fixture master's actual worker children are owned."""
    path = Path(f"/proc/{master}/task/{master}/children")
    if not path.exists():
        return set()
    result = set()
    for child in path.read_text(encoding="utf-8").split():
        process = Path(f"/proc/{child}/cmdline")
        try:
            if process.read_bytes().startswith((b"nginx: worker process", b"angie: worker process")):
                result.add(int(child))
        except FileNotFoundError:
            continue  # A child may retire between the children and cmdline reads.
    return result


class Server:
    """One private prefix, master, listener and append-only observation log."""

    EXTRA_PORTS = 0  # Subclass listeners chosen together with HTTP and TLS.

    def __init__(self, args, name):
        self.args = args
        self.root = (args.output / name).resolve()
        self.root.mkdir()
        (self.root / "logs").mkdir()
        self.config = self.root / "nginx.conf"
        self.port, self.tls_port, *self.extra_ports = free_ports(2 + self.EXTRA_PORTS)
        self.tls = False
        self.process = None
        self.observations = []
        # Every label that has fronted /probe; their slots keep bypass misses.
        self.probed = set()

    def configure(self, labels, capacity, size="4m"):
        option = "" if capacity is None else f" vhosts={capacity}"
        servers = []
        for index, label in enumerate(labels):
            # Labels are fixture-owned static literals, never client input.
            require("$" not in label, "fixture-static-label", label)
            literal = label.replace("\\", "\\\\").replace('"', '\\"')
            probe = (
                "location = /probe { cache_turbo_bypass on; "
                "cache_turbo_no_store on; cache_turbo_probe main; }"
                if index == 0
                else ""
            )
            if index == 0:
                self.probed.add(label)
            tls = f"listen 127.0.0.1:{self.tls_port} ssl;" if self.tls else ""
            servers.append(
                f"server {{ listen 127.0.0.1:{self.port}; {tls} "
                f"server_name s{index}.test alias{index}.test; "
                f'cache_turbo_vhost "{literal}"; cache_turbo main; {probe} '
                "location = /stats { cache_turbo off; cache_turbo_admin main; "
                f'add_header X-Fixture-Route r{index}; add_header X-Fixture-Pid $pid; }} '
                "}"
            )
        level = "debug" if self.args.require_pool_retirement_log else "notice"
        prefix = str(self.root).replace("\\", "\\\\").replace('"', '\\"')
        text = (
            f"load_module {nginx_quote(self.args.testkit_module)};\n"
            f"load_module {nginx_quote(self.args.module)};\n"
            "daemon off; master_process on; worker_processes 1;\n"
            f'pid "{prefix}/nginx.pid"; error_log stderr {level};\n'
            "events { worker_connections 64; }\n"
            # Held exports finish their header after the reload waits and seven
            # scrapes (up to 2 x 15 s + 7 x 5 s), so the timer must outlast them.
            "http { access_log off; client_header_timeout 120s; "
            "keepalive_timeout 0; "
            + (f'ssl_certificate "{prefix}/cert.pem"; ssl_certificate_key "{prefix}/key.pem"; '
               if self.tls else "")
            + " ".join(servers)
            + f" cache_turbo_zone name=main {size}{option}; }}\n"
        )
        self.config.write_text(text)
        number = len(list(self.root.glob("generation-*.conf")))
        (self.root / f"generation-{number}.conf").write_text(text)

    def start(self):
        # The inherited stderr remains open while nginx closes old-cycle logs.
        # A regular file also avoids blocking on a full debug-output pipe.
        with (self.root / "error.log").open("ab") as log:
            self.process = subprocess.Popen(  # pylint: disable=consider-using-with
                [str(self.args.nginx_binary), "-p", str(self.root), "-c", str(self.config)],
                stdout=subprocess.DEVNULL,
                stderr=log,
                start_new_session=True,
            )
        wait_for(lambda: children(self.process.pid), "worker-started")
        return self.snapshot()

    def start_fails(self):
        """A startup the configuration must refuse: the master exits non-zero."""
        with (self.root / "error.log").open("ab") as log:
            self.process = subprocess.Popen(  # pylint: disable=consider-using-with
                [str(self.args.nginx_binary), "-p", str(self.root), "-c", str(self.config)],
                stdout=subprocess.DEVNULL,
                stderr=log,
                start_new_session=True,
            )
        try:
            self.process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            kill_and_reap(self.process)
            raise AssertionError("startup-refused: master kept running") from None
        finally:
            if owned_group_alive(self.process.pid) or self.process.poll() is None:
                # Reaps within a bound on every path; never raises over a
                # failure already in flight.
                kill_and_reap(self.process)
        self.process.communicate(timeout=15)
        require(self.process.returncode != 0, "startup-refused-exit", self.process.returncode)
        return (self.root / "error.log").read_bytes()

    def snapshot(self):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.request("GET", "/probe", headers={"Host": "s0.test"})
            response = connection.getresponse()
            require(response.status == 200, "probe-response", response.status)
            result = json.loads(response.read())
        finally:
            connection.close()
        self.record(result)
        return result

    def record(self, result):
        self.observations.append(result)
        (self.root / "observations.json").write_text(json.dumps(self.observations, indent=2) + "\n")

    def hold(self, path="/probe", method="GET", accept="application/json"):
        connection = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            connection.sendall(
                (f"{method} {path} HTTP/1.1\r\nHost: s0.test\r\nConnection: close\r\n"
                 f"Accept: {accept}\r\nX-Held: yes\r\n").encode()
            )
            # Ordering, not a separate witness: the single worker (multi_accept
            # off, no deferred accept) accepts this connection first, and its
            # already-queued bytes are read in the next event-loop pass. The
            # probe below is accepted no earlier than that pass and can only be
            # read and answered in a later one, so a complete probe response
            # implies the held partial header was read; the connection stays
            # active rather than idle.
            self.snapshot()
        except BaseException:
            connection.close()
            raise
        return connection

    def reload(self, labels, capacity, reject=False):
        if reject:
            # Retiring workers from the preceding accepted reload may still
            # accept briefly. Reject against one fully established generation.
            wait_for(
                lambda: len(children(self.process.pid)) == 1, "prior-worker-generation-retired"
            )
        old = children(self.process.pid)
        serving_pid = self.snapshot()["pid"]
        log = self.root / "error.log"
        offset = log.stat().st_size
        self.configure(labels, capacity)
        self.process.send_signal(signal.SIGHUP)
        if reject:
            wait_for(
                lambda: (
                    # st_size is a byte offset: slice bytes, not decoded text.
                    b"vhosts capacity change requires restart"
                    in log.read_bytes()[offset:]
                ),
                "changed-capacity-rejected",
            )
            remaining = children(self.process.pid)
            require(
                remaining <= old and serving_pid in remaining,
                "failed-reload-preserves-workers",
                (old, remaining, serving_pid),
            )
        else:
            wait_for(lambda: children(self.process.pid) - old, "new-worker-generation")

            def new_snapshot():
                result = self.snapshot()
                return result if result["pid"] not in old else None

            return wait_for(new_snapshot, "new-worker-serving")
        result = self.snapshot()
        require(result["pid"] == serving_pid, "failed-reload-preserves-serving-worker")
        return result

    def stop(self):
        if self.process is None:
            return
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGQUIT)
        try:
            self.process.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            kill_and_reap(self.process)
            raise AssertionError("fixture-shutdown: graceful master did not exit") from None
        # The master is reaped, so its /proc children are gone: reparented
        # survivors are found by the owned session's process group instead,
        # after any exit status, and are reaped before the check fails.
        survivors = owned_group_alive(self.process.pid)
        if survivors or self.process.returncode != 0:
            try:
                os.killpg(self.process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass  # The group already exited with its master.
        stderr = (self.root / "error.log").read_bytes()
        (self.root / "stderr.log").write_bytes(stderr)
        require(self.process.returncode == 0, "master-clean-exit", self.process.returncode)
        require(not survivors, "owned-workers-exited")
        log = (self.root / "error.log").read_text(encoding="utf-8") + stderr.decode(
            errors="replace"
        )
        require(
            not any(
                x in log
                for x in (
                    "AddressSanitizer",
                    "runtime error:",
                    "LeakSanitizer",
                    "exited on signal",
                )
            ),
            "native-sanitizer-clean",
            log[-2000:],
        )


def registry(snapshot, labels, capacity, drops, assertion, probe, probed):
    """Check registry shape; only /probe bypasses may attribute vhost misses.

    `probe` is the serving configuration's probe-server label, registered or
    not. Its bypassed /probe request counts one vhost miss before the snapshot
    renders (docs/admin-stats-contract.md misses row). `probed` holds every
    label that has fronted /probe, whose slots keep earlier misses.
    """
    result = snapshot["zone"]["registry"]
    expected = [label.encode().hex() for label in labels]
    require(result["capacity"] == capacity, assertion + "-capacity", result)
    require(result["count"] == len(labels), assertion + "-count", result)
    require([row["label"] for row in result["slots"]] == expected, assertion + "-labels")
    require(result["drops"] == drops, assertion + "-drops", result["drops"])
    require(result["used_bytes"] == 0, "registry-not-payload-accounting")
    require(bool(int(result["table"], 16)) == bool(capacity), "bounded-registry-table")
    for row in result["slots"]:
        require(row["shared"] == 1, "shared-owned-label", row)
        require(row["hits"] == 0, "no-hit-attribution", row)
        if row["label"] == probe.encode().hex():
            require(row["misses"] >= 1, "probe-bypass-miss-attribution", row)
        elif row["label"] not in {label.encode().hex() for label in probed}:
            require(row["misses"] == 0, "no-request-attribution", row)
    return {row["label"]: row["pointer"] for row in result["slots"]}


def public_frame(status, body, headers, kind, expected, method, route, pid=None):
    """Transport EOF exposes forbidden HEAD/trailing bytes and incomplete GET."""
    require(status == 200, "public-status", status)
    require(headers.get("content-type") == [TYPES[kind]], "public-content-type", headers)
    require("transfer-encoding" not in headers, "public-no-chunking")
    require(headers.get("content-length") == [str(len(expected[kind]))], "public-length")
    require(headers.get("x-fixture-route") == [route], "configured-route", headers)
    if pid is not None:
        require(headers.get("x-fixture-pid") == [str(pid)], "public-worker-identity", headers)
    require(body == (b"" if method == "HEAD" else expected[kind]), "public-exact-body", kind)


def public_export(server, labels, drops, *, host="s0.test", route="r0", tls=None, sni=None,
                  target="/stats"):
    port = server.tls_port if tls else server.port
    status, body, headers = raw(port, target, host=host, tls=tls, sni=sni)
    require(status == 200, "public-json-status", status)
    values = json.loads(body)
    require([row["vhost"] for row in values["vhosts"]] == labels, "public-registered-labels")
    require(values["vhost_registry_drops"] == drops, "public-registry-drops", values)
    # These slots intentionally have no update sites yet; zero is wire proof,
    # never acceptance of cache/backend attribution.
    expected = frozen_bodies(values, "main")
    (server.root / "public-expected.json").write_text(json.dumps(values, indent=2) + "\n")
    public_frame(status, body, headers, "json", expected, "GET", route)
    rows = []
    for kind in TYPES:
        path = target + "?format=prometheus" if kind == "prometheus" else target
        fields = [("Accept", OM)] if kind == "openmetrics" else []
        for method in ("GET", "HEAD"):
            status, body, headers = raw(port, path, method, fields, host=host, tls=tls, sni=sni)
            (server.root / f"public-last-{kind}-{method}.body").write_bytes(body)
            public_frame(status, body, headers, kind, expected, method, route)
            rows.append({"kind": kind, "method": method, "length": len(body)})
    with (server.root / "public-witnesses.jsonl").open("a") as log:
        log.write(json.dumps({"host": host, "sni": sni, "target": target, "route": route,
                                  "labels": labels, "drops": drops, "frames": rows}) + "\n")
    return expected


def held_public(server, connection, kind, method, expected, old_pid):
    connection.sendall(b"\r\n")
    chunks = []
    size = 0
    while chunk := connection.recv(65536):
        size += len(chunk)
        require(size <= 16 * 1024 * 1024, "held-public-bound")
        chunks.append(chunk)
    header, body = b"".join(chunks).split(b"\r\n\r\n", 1)
    lines = header.decode("latin1").split("\r\n")
    headers = {}
    for line in lines[1:]:
        key, value = line.split(":", 1)
        headers.setdefault(key.lower(), []).append(value.strip())
    public_frame(int(lines[0].split()[1]), body, headers, kind, expected, method, "r0", old_pid)
    require(old_pid in children(server.process.pid), "exporting-old-worker-live")


def lifecycle(args):
    server = Server(args, "held-worker-lifecycle")
    held = None
    exports = []
    try:
        server.configure(["alpha", "alpha", "beta"], 4)
        before = server.start()
        original = registry(
            before, ["alpha", "beta"], 4, 0, "fresh-dedup", "alpha", server.probed
        )
        require(before["binding"] == original[b"alpha".hex()], "fresh-bound-before-serving")
        if args.require_pool_retirement_log:
            # Establish a second recorded cycle before testing its retirement.
            before = server.reload(["alpha", "alpha", "beta"], 4)
            require(
                registry(before, ["alpha", "beta"], 4, 0, "warm-reload", "alpha",
                         server.probed) == original,
                "warm-reload-retains-slots",
            )
            wait_for(
                lambda: children(server.process.pid) == {before["pid"]},
                "warm-worker-generation-retired",
            )
        held = server.hold()
        for kind in TYPES:
            for method in ("GET", "HEAD"):
                path = "/stats?format=prometheus" if kind == "prometheus" else "/stats"
                accept = OM if kind == "openmetrics" else "application/json"
                exports.append((server.hold(path, method, accept), kind, method))
        old_pid = before["pid"]
        new = server.reload(["beta", "gamma", "gamma"], 4)
        pointers = registry(
            new, ["alpha", "beta", "gamma"], 4, 0, "reload-append", "beta", server.probed
        )
        require(all(pointers[k] == v for k, v in original.items()), "retained-slot-address")
        require(new["binding"] == original[b"beta".hex()], "reordered-existing-binding")
        require(
            new["pid"] != old_pid and old_pid in children(server.process.pid),
            "held-old-worker-live",
        )
        require(new["cycle_pool"] != before["cycle_pool"], "new-configuration-pool")
        expected = public_export(server, ["alpha", "beta", "gamma"], 0)
        for connection, kind, method in exports:
            held_public(server, connection, kind, method, expected, old_pid)
            connection.close()
        exports.clear()
        if args.require_pool_retirement_log:
            # ngx_destroy_pool logs the exact old cycle pool in the master;
            # the held worker must still be using its forked configuration.
            require(
                re.search(
                    rf"\[debug\] {server.process.pid}#\d+: free: {before['cycle_pool']}, unused:",
                    (server.root / "error.log").read_text(encoding="utf-8"),
                ),
                "master-old-config-pool-destroyed",
            )
        held.sendall(b"\r\n")
        response = http.client.HTTPResponse(held)
        response.begin()
        require(response.status == 200, "old-worker-response")
        old = json.loads(response.read())
        server.record(old)
        held.close()
        held = None
        require(old["pid"] == old_pid, "held-request-old-process")
        require(old["cycle_pool"] == before["cycle_pool"], "held-old-config-pool")
        require(old["binding"] == before["binding"], "held-old-config-binding")
        require(
            registry(old, ["alpha", "beta", "gamma"], 4, 0, "cross-process-publication", "alpha",
                     server.probed)
            == pointers,
            "cross-process-same-slab",
        )
        wait_for(lambda: old_pid not in children(server.process.pid), "old-worker-retired")
        full = server.reload(["alpha", "beta", "gamma", "delta", "epsilon", "epsilon"], 4)
        retained = registry(
            full, ["alpha", "beta", "gamma", "delta"], 4, 1, "overflow-distinct-dedup", "alpha",
            server.probed,
        )
        public_export(server, ["alpha", "beta", "gamma", "delta"], 1)
        require(all(retained[k] == v for k, v in pointers.items()), "retired-config-label-lifetime")
        require(full["binding"] == before["binding"], "returned-label-original-binding")
        again = server.reload(["gamma", "epsilon", "epsilon", "zeta"], 4)
        require(
            registry(again, ["alpha", "beta", "gamma", "delta"], 4, 3, "drop-retention", "gamma",
                     server.probed)
            == retained,
            "overflow-no-registry-growth",
        )
        public_export(server, ["alpha", "beta", "gamma", "delta"], 3)
        for capacity in (5, 0):
            rejected = server.reload(["alpha"], capacity, reject=True)
            require(
                registry(
                    rejected,
                    ["alpha", "beta", "gamma", "delta"],
                    4,
                    3,
                    "changed-capacity-state-retained",
                    "gamma",
                    server.probed,
                )
                == retained,
                "failed-reload-retains-slots",
            )
    finally:
        for connection, _, _ in exports:
            connection.close()
        if held is not None:
            held.close()
        server.stop()


def boundary(args, capacity, wide=False):
    """`wide` fills every slot with a maximum-length label (CT-PROBE-BUFFER):
    the probe buffer is sized from the configured capacity, so a full registry
    of 255-byte labels must still come back as one complete document."""
    effective = 64 if capacity is None else capacity
    name = f"capacity-{effective}" if capacity is not None else "capacity-default"
    server = Server(args, name + ("-wide" if wide else ""))
    labels = [f"v{index:04}" + "w" * 250 if wide else f"v{index:04}"
              for index in range(max(effective, 1))]
    # The longest admitted static label is observed byte-for-byte in real slab.
    labels[0] = "L" * 255
    require(not wide or all(len(label) == 255 for label in labels), "wide-label-width")
    try:
        server.configure(labels + [labels[0], "overflow", "overflow"], capacity)
        first = server.start()
        accepted = labels if effective else []
        pointers = registry(first, accepted, effective, int(effective > 0), "boundary", labels[0],
                            server.probed)
        public_export(server, accepted, int(effective > 0))
        if wide:
            require(first["zone"]["registry"]["count"] == effective == len(first["zone"]["registry"]["slots"]),
                    "wide-registry-full", effective)
        if effective:
            require(first["binding"] == pointers[labels[0].encode().hex()], "boundary-binding")
        else:
            require(int(first["binding"], 16) == 0, "disabled-null-binding")
        second = server.reload(["overflow", labels[0], labels[0]], capacity)
        require(
            registry(second, accepted, effective, 2 if effective else 0, "boundary-reload",
                     "overflow", server.probed)
            == pointers,
            "full-registry-retained",
        )
        require(int(second["binding"], 16) == 0, "overflow-null-binding")
        public_export(server, accepted, 2 if effective else 0)
        for field in ("slab_reqs", "slab_fails", "slab_used", "slab_pages_free"):
            require(
                second["zone"][field] == first["zone"][field], "overflow-no-slab-allocation", field
            )
        if effective == 0:
            server.reload(labels, 1, reject=True)
            registry(server.snapshot(), [], 0, 0, "zero-transition-retained", "overflow",
                     server.probed)
    finally:
        server.stop()


def small_zone(args):
    """A minimum-size zone cannot hold 64 distinct 255-byte identities."""
    labels = [f"z{index:03}" + "x" * 251 for index in range(64)]
    server = Server(args, "small-zone-default")
    try:
        # Without `vhosts=` the fresh mapping drops what the slab cannot hold
        # and the cache still starts, as it did before the registry existed.
        server.configure(labels, None, size="32k")
        result = server.start()["zone"]["registry"]
        stored = [row["label"] for row in result["slots"]]
        require(result["capacity"] == 64, "small-zone-capacity", result["capacity"])
        require(result["count"] == len(stored) < 64, "small-zone-partial", result["count"])
        require(len(set(stored)) == len(stored)
                and set(stored) <= {label.encode().hex() for label in labels},
                "small-zone-configured-labels", stored)
        require(result["drops"] == 64 - result["count"], "small-zone-drops", result["drops"])
        status, body, _ = raw(server.port, "/stats", host="s0.test")
        require(status == 200, "small-zone-export-status", status)
        values = json.loads(body)
        require(values["vhost_registry_drops"] == result["drops"]
                and len(values["vhosts"]) == result["count"], "small-zone-export", values)
    finally:
        server.stop()
    # An explicit `vhosts=` keeps the strict contract: startup fails.
    strict = Server(args, "small-zone-explicit")
    strict.configure(labels, 64, size="32k")
    log = strict.start_fails()
    require(b"ngx_slab_alloc() failed: no memory" in log, "small-zone-explicit-slab", log[-2000:])


def routing(args):
    server = Server(args, "host-sni")
    server.tls = True
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=fixture.test", "-keyout", str(server.root / "key.pem"),
         "-out", str(server.root / "cert.pem")],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    labels = ['default"canonical\\label', "second", "third"]
    try:
        server.configure(labels, 4)
        initial = server.start()
        pointers = registry(initial, labels, 4, 0, "routing-initial", labels[0], server.probed)
        cases = [("s0.test", "r0"), ("alias1.test", "r1"), ("s2.test", "r2")]
        cases += [(f"forged-{index}.invalid", "r0") for index in range(8)]
        for host, route in cases:
            public_export(server, labels, 0, host=host, route=route)
        for sni, host, route in [
            ("s1.test", "s1.test", "r1"), ("alias1.test", "alias1.test", "r1"),
            ("s1.test", "s2.test", "r2"), ("s2.test", "s0.test", "r0"),
            *[(f"unknown-{index}.invalid", "forged.invalid", "r0") for index in range(8)],
        ]:
            public_export(server, labels, 0, host=host, route=route, tls=context, sni=sni)
        for tls, sni in ((None, None), (context, "s1.test")):
            public_export(server, labels, 0, host="forged.invalid", route="r2", tls=tls,
                          sni=sni, target="http://s2.test/stats")
        status, _, _ = raw(server.port, "/stats", host="invalid host")
        require(status == 400, "invalid-host-rejected", status)
        require(registry(server.snapshot(), labels, 4, 0, "routing-final", labels[0],
                         server.probed) == pointers,
                "routing-no-slot-growth")
        public_export(server, labels, 0)
    finally:
        server.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx-binary", type=Path, required=True)
    parser.add_argument("--module", type=Path, required=True)
    parser.add_argument("--testkit-module", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--require-pool-retirement-log",
        action="store_true",
        help="require a --with-debug binary's master pool-free trace",
    )
    args = parser.parse_args()
    # Hash and load the same files: nginx resolves load_module under -p.
    for name in ("nginx_binary", "module", "testkit_module"):
        setattr(args, name, getattr(args, name).resolve())
    args.output.mkdir(parents=True, exist_ok=False)
    identity = {
        str(path): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in (args.nginx_binary, args.module, args.testkit_module, Path(__file__),
                     Path(__file__).with_name("test_stats_endpoint.py"),
                     Path(__file__).with_name("stats-contract.json"))
    }
    (args.output / "inputs.json").write_text(json.dumps(identity, indent=2) + "\n")
    lifecycle(args)
    for capacity in (0, 1, None, 1024):
        boundary(args, capacity)
    for capacity in (1, 64, 1024):
        boundary(args, capacity, wide=True)
    small_zone(args)
    routing(args)
    (args.output / "result.json").write_text(json.dumps({"status": "PASS", "cases": 10}) + "\n")
    print("native vhost registry: public export, Host/SNI, lifecycle, capacities PASS")


if __name__ == "__main__":
    os.environ.pop("OPENROUTER_API_KEY", None)
    main()
