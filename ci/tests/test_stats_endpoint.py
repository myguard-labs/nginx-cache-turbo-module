#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Focused native stats selection/framing matrix; takes an already built nginx.

Run with --nginx-binary PATH (--module PATH | --static-module) --output DIR.
The output retains config, response witnesses and server logs. No aggregate
runtime runner is invoked. --case selects either causal framing control.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path

os.environ.pop("OPENROUTER_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from stats_crawler_cases import crawler_exposition, crawler_values
from test_runtime_base import Origin, config_check_env, fetch, fetch_dup

CONTRACT = json.loads((Path(__file__).parent / "stats-contract.json").read_text())
TYPES = {
    "json": "application/json",
    "prometheus": "text/plain; version=0.0.4; charset=utf-8",
    "openmetrics": "application/openmetrics-text; version=1.0.0; charset=utf-8",
}
OM = "application/openmetrics-text"
ROWS: list[dict] = []


def raw(port: int, path: str, method: str = "GET",
        headers: Sequence[tuple[str, str]] = (), *, host: str = "localhost",
        tls=None, sni: str | None = None) -> tuple[int, bytes, dict[str, list[str]]]:
    """Read to transport EOF, including bytes a HEAD-aware client would hide."""
    request = (f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n"
               "Connection: close\r\n" +
               "".join(f"{k}: {v}\r\n" for k, v in headers) +
               ("Content-Length: 0\r\n" if method in ("POST", "PUT", "DELETE") else "") +
               "\r\n").encode("latin1")
    conn = socket.create_connection(("127.0.0.1", port), timeout=5)
    if tls is not None:
        conn = tls.wrap_socket(conn, server_hostname=sni)
    with conn:
        conn.sendall(request)
        chunks = []
        size = 0
        while chunk := conn.recv(65536):
            size += len(chunk)
            # 1024 retained 255-byte labels plus all fixed families/full-width
            # counters fit below 16 MiB (C377 measured worst budget < 11 MiB).
            assert size <= 16 * 1024 * 1024, "response exceeds focused fixture bound"
            chunks.append(chunk)
    head, body = b"".join(chunks).split(b"\r\n\r\n", 1)
    lines = head.decode("latin1").split("\r\n")
    fields: dict[str, list[str]] = {}
    for line in lines[1:]:
        key, value = line.split(":", 1)
        fields.setdefault(key.lower(), []).append(value.strip())
    return int(lines[0].split()[1]), body, fields


def metric_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def frozen_bodies(values: dict, zone: str) -> dict[str, bytes]:
    """Use the independent shipped descriptor fixture, never renderer output."""
    registry = CONTRACT["vhost_registry"]
    assert list(values) == CONTRACT["json_keys"] + registry["json_keys"] + ["crawler"], \
        "frozen JSON keys/order"
    for key, kind in CONTRACT["json_types"].items():
        assert type(values[key]) is (str if kind == "string" else int), key
    assert type(values["vhost_registry_drops"]) is int and values["vhost_registry_drops"] >= 0
    assert type(values["vhosts"]) is list and len(values["vhosts"]) <= registry["max_slots"]
    for slot in values["vhosts"]:
        assert list(slot) == registry["slot_keys"], "frozen slot keys/order"
        assert type(slot["vhost"]) is str
        assert len(slot["vhost"].encode()) <= registry["max_label_bytes"]
        assert list(slot["requests"]) == registry["requests"]
        assert list(slot["backend_errors"]) == list(registry["backend_errors"])
        counters = list(slot["requests"].values())
        for backend, reasons in registry["backend_errors"].items():
            assert list(slot["backend_errors"][backend]) == reasons
            counters.extend(slot["backend_errors"][backend].values())
        counters.append(slot["key_nodes_created"])
        assert all(type(value) is int and value >= 0 for value in counters)
    label = metric_label(zone)
    lines: list[str] = []
    om_lines: list[str] = []

    def metadata(name: str, help_text: str, kind: str) -> None:
        # OpenMetrics names a counter family without its `_total` sample
        # suffix and escapes HELP like a label value; legacy Prometheus text
        # keeps the suffixed name and the raw HELP bytes.
        family = name.removesuffix("_total") if kind == "counter" else name
        lines.extend((f"# HELP {name} {help_text}\n", f"# TYPE {name} {kind}\n"))
        om_lines.extend((f"# HELP {family} {metric_label(help_text)}\n",
                         f"# TYPE {family} {kind}\n"))

    def sample(text: str) -> None:
        lines.append(text)
        om_lines.append(text)

    for family in CONTRACT["prometheus_families"]:
        name = family["name"]
        key = name.removeprefix("cache_turbo_").removesuffix("_total")
        key = {"regen_cost_ms": "cost_ms", "zone_alloc_failures": "alloc_failures"}.get(key, key)
        value = values[key]
        if key == "breaker_state":
            value = {"closed": 0, "open": 1, "half-open": 2}[value]
        metadata(name, family["help"], family["type"])
        sample(f'{name}{{zone="{label}"}} {value}\n')
    for family in registry["families"]:
        name = family["name"]
        metadata(name, family["help"], family["type"])
        if family["labels"] == ["zone"]:
            sample(f'{name}{{zone="{label}"}} {values["vhost_registry_drops"]}\n')
            continue
        for slot in values["vhosts"]:
            tags = f'zone="{label}",vhost="{metric_label(slot["vhost"])}"'
            if family["labels"] == ["zone", "vhost"]:
                sample(f'{name}{{{tags}}} {slot["key_nodes_created"]}\n')
            elif family["labels"][-1] == "result":
                for result, value in slot["requests"].items():
                    sample(f'{name}{{{tags},result="{result}"}} {value}\n')
            else:
                for backend, reasons in slot["backend_errors"].items():
                    for reason, value in reasons.items():
                        sample(f'{name}{{{tags},backend="{backend}",reason="{reason}"}} {value}\n')
    crawler = values["crawler"]
    assert list(crawler) == list(crawler_values(CONTRACT)), "frozen crawler keys/order"
    assert list(crawler["runs"]) == CONTRACT["crawler"]["results"], "frozen run labels/order"
    scalar_values = [value for key, value in crawler.items() if key != "runs"]
    assert all(type(value) is int and value >= 0
               for value in [*scalar_values, *crawler["runs"].values()])
    lines.extend(crawler_exposition(CONTRACT, crawler))
    om_lines.extend(crawler_exposition(CONTRACT, crawler, openmetrics=True))
    return {"json": (json.dumps(values, separators=(",", ":")) + "\n").encode(),
            "prometheus": "".join(lines).encode(),
            "openmetrics": ("".join(om_lines) + "# EOF\n").encode()}


def check_body(name: str, status: int, body: bytes, ctype: str,
               kind: str, expected: dict[str, bytes],
               escaping: str | None = None) -> None:
    assert status == 200, (name, status)
    if kind == "openmetrics":
        assert body.endswith(b"# EOF\n") and body.count(b"# EOF\n") == 1, \
            "openmetrics-exact-eof"
    else:
        assert b"# EOF\n" not in body, "legacy-no-eof"
    want = TYPES[kind]
    if escaping:  # CT-OM-ESCAPING: the negotiated scheme is echoed
        want = want.replace("; charset", f"; escaping={escaping}; charset")
    assert ctype == want, (name, "content-type", ctype)
    assert body == expected[kind], (name, "frozen-exact-body")
    ROWS.append({"name": name, "kind": kind, "status": status, "body_bytes": len(body)})


def framing(port: int, expected: dict[str, bytes], case: str) -> None:
    if case in ("all", "framing-eof"):
        status, body, headers = raw(port, "/stats", headers=[("Accept", OM)])
        check_body("framing-openmetrics", status, body, headers["content-type"][0],
                   "openmetrics", expected)
    if case == "framing-eof":
        return
    for kind, query, accept in (("json", "?format=json", OM),
                                ("prometheus", "?format=prometheus", OM),
                                ("openmetrics", "", OM)):
        get_status, get_body, get_headers = raw(port, "/stats" + query,
                                               headers=[("Accept", accept)])
        status, body, headers = raw(port, "/stats" + query, "HEAD", [("Accept", accept)])
        assert body == b"", "head-no-body"
        assert status == get_status == 200, (kind, "head-status")
        for key in ("content-type", "content-length", "vary"):
            assert headers[key] == get_headers[key], (kind, "head-get-header", key)
        assert int(headers["content-length"][0]) == len(get_body), "whole-body-content-length"
        tokens = {v.strip().lower() for field in headers["vary"] for v in field.split(",")}
        assert tokens == {"accept", "accept-encoding", "x-existing"}, "vary-preserves-tokens"
        check_body("framing-" + kind, get_status, get_body, get_headers["content-type"][0],
                   kind, expected)
        ROWS.append({"name": "head-" + kind, "status": status, "body_bytes": len(body),
                     "content_length": int(headers["content-length"][0]), "vary": headers["vary"]})


def selection(port: int, expected: dict[str, bytes]) -> None:
    def check(name, query="", fields=(), kind="json", escaping=None):
        status, body, headers = fetch_dup(port, "/stats" + ("?" + query if query else ""), list(fields))
        check_body(name, status, body.encode(), headers["content-type"], kind, expected, escaping)

    for query in ("", "x=1", "%66ormat=prometheus", "xformat=json", "&&x=1&&"):
        check("query-default:" + query, query)
    for query, kind in (("format=json", "json"), ("format=prometheus", "prometheus"),
                        ("FORMAT=prometheus", "prometheus"), ("Format=json", "json"),
                        ("x=1&format=prometheus&&y=2", "prometheus")):
        for accept in (OM, OM + ",", OM + ";q=1;x=" + "a" * 8193):
            check("query-override:" + query, query, [("Accept", accept)], kind)
    invalid = ("format", "format=", "format=unknown", "format=JSON", "format=%6ason",
               "format=json=", "format=json+", "format=json;x=1", "format=json&format=json",
               "format=prometheus&x=1&format=json", "format=json&format",
               "FORMAT=PROMETHEUS", "format=json&FORMAT=prometheus")
    for query in invalid:
        status, _, _ = fetch_dup(port, "/stats?" + query, [("Accept", OM)])
        assert status == 400, ("query-invalid", query, status)
        ROWS.append({"name": "query-invalid:" + query, "status": status})
    for size in (8191, 8192, 8193):
        query = "x=" + "a" * (size - 2)
        status, body, headers = fetch_dup(port, "/stats?" + query, [("Accept", OM)])
        assert status == (400 if size == 8193 else 200), ("query-byte-boundary", size, status)
        if size <= 8192:
            check_body("query-bytes:" + str(size), status, body.encode(), headers["content-type"],
                       "openmetrics", expected)
        else:
            ROWS.append({"name": "query-bytes:8193", "status": status})
    cases = [
        ("absent", [], "json"), ("empty", [("Accept", "")], "json"),
        ("om", [("Accept", OM)], "openmetrics"),
        ("plain", [("Accept", "text/plain")], "prometheus"),
        ("case-ows", [("aCcEpT", 'APPLICATION/OPENMETRICS-TEXT ; VERSION = "1.0.0" ; CHARSET=UTF-8 ; q=1.')], "openmetrics"),
        ("unequal", [("Accept", OM + ";q=0.5,text/plain;q=0.6")], "prometheus"),
        ("reverse", [("Accept", "text/plain;q=0.6," + OM + ";q=0.5")], "prometheus"),
        ("tie", [("Accept", "text/plain;q=0.5," + OM + ";q=0.5")], "openmetrics"),
        ("minimum", [("Accept", OM + ";q=0.001")], "openmetrics"),
        ("maximum-across-fields", [("Accept", OM), ("Accept", OM + ";q=0")], "openmetrics"),
        ("repeated-plain-wins", [("Accept", OM + ";q=0.1"), ("Accept", "text/plain;q=0.9")], "prometheus"),
        ("repeated-tie", [("Accept", "text/plain"), ("Accept", OM)], "openmetrics"),
        ("later-malformed", [("Accept", OM), ("Accept", "text/plain;")], "json"),
        ("quoted-extension", [("Accept", OM + ';q=1;x="a,b\\\"c"')], "openmetrics"),
        ("ignored-pre-q", [("Accept", OM + ";x=yes;q=1")], "json"),
        ("empty-elements", [("Accept", ", " + OM + ",,text/plain;q=0.1,")], "openmetrics"),
        ("quoted-pair", [("Accept", OM + ';version="1\\.0.0"')], "openmetrics"),
        ("prometheus-default-scrape", [("Accept", OM + ";version=1.0.0;escaping=allow-utf-8;q=0.5,"
                                        + OM + ";version=0.0.1;q=0.4,text/plain;version=1.0.0;"
                                        "escaping=allow-utf-8;q=0.3,text/plain;version=0.0.4;"
                                        "q=0.2,*/*;q=0.1")], "openmetrics"),
        ("escaping-underscores", [("Accept", OM + ";version=1.0.0;escaping=underscores")], "openmetrics"),
        ("escaping-values-quoted", [("Accept", OM + ';escaping="values"')], "openmetrics"),
        ("escaping-loser-range", [("Accept", OM + ";escaping=values;q=0.4," + OM +
                                   ";version=1.0.0;q=0.8")], "openmetrics"),
        ("escaping-dots", [("Accept", OM + ";version=1.0.0;escaping=dots")], "json"),
        ("specific-range-q0", [("Accept", OM + ";q=1," + OM + ";version=1.0.0;q=0,"
                                "text/plain;version=0.0.4;q=0.5")], "prometheus"),
    ]
    for value in ("application/json", "*/*", "application/*", OM + ";version=0.0.4",
                  "text/plain;version=1.0.0", OM + ";charset=latin1", OM + ";q=0,text/plain;q=0",
                  OM + ",,x", OM + ';x="unterminated', OM + ';q=1;x="bad\x7f"'):
        cases.append(("D1-D2:" + repr(value), [("Accept", value)], "json"))
    for q in (".5", "00", "-1", "2", "1.001", '"1"', "0.0001", "1e0", "1;q=1"):
        cases.append(("q-invalid:" + q, [("Accept", OM + ";q=" + q)], "json"))
    for q in ("0.", "0.000"):
        cases.append(("q-zero:" + q, [("Accept", OM + ";q=" + q)], "json"))
    for size in (8191, 8192, 8193):
        prefix = OM + ";q=1;x="
        value = prefix + "a" * (size - len(prefix))
        cases.append(("accept-bytes:" + str(size), [("Accept", value)],
                      "json" if size > 8192 else "openmetrics"))
        first = OM + ";q=1;x=" + "a" * 4000
        second = "text/plain;q=0;x="
        second += "a" * (size - len(first) - len(second))
        cases.append(("repeated-accept-bytes:" + str(size), [("Accept", first), ("Accept", second)],
                      "json" if size > 8192 else "openmetrics"))
    for count in (31, 32, 33):
        cases.append(("members:" + str(count), [("Accept", ",".join([OM] + ["x/y"] * (count - 1)))],
                      "json" if count > 32 else "openmetrics"))
        cases.append(("accept-fields:" + str(count), [("Accept", OM)] + [("Accept", "")] * (count - 1),
                      "json" if count > 32 else "openmetrics"))
    for count in (15, 16, 17):
        value = OM + ";q=1" + ";x=a" * (count - 1)
        cases.append(("parameters:" + str(count), [("Accept", value)],
                      "json" if count > 16 else "openmetrics"))
    echoed = {"prometheus-default-scrape": "allow-utf-8",
              "escaping-underscores": "underscores", "escaping-values-quoted": "values"}
    for name, fields, kind in cases:
        check(name, fields=fields, kind=kind, escaping=echoed.get(name))
    # Raw transport has exactly Host, Connection, Accept, then these entries.
    for count in (127, 128, 129):
        fields = [("Accept", OM)] + [("X-Unrelated", "a")] * (count - 3)
        status, body, headers = raw(port, "/stats", headers=fields)
        check_body("header-entries:" + str(count), status, body, headers["content-type"][0],
                   "json" if count > 128 else "openmetrics", expected)


def methods(port: int) -> None:
    """Create a real unpublished autotune verdict, then test side-effect order."""
    for i in range(102):
        status, _, _ = fetch(port, f"/cache/miss-{i}")
        assert status == 200, ("autotune-fixture-miss", i, status)
    def snapshot():
        status, body, _ = fetch(port, "/tune")
        assert status == 200
        return json.loads(body)
    before = snapshot()
    assert before["misses"] >= 100 and before["cost_ms"] >= 30, "observable-autotune-precondition"
    assert before["autotuned_beta"] == 0, "unpublished-autotune-precondition"
    for method, query in (("GET", "autotune=1"), ("HEAD", "autotune=1"),
                           ("GET", "action=autotune&value=1"),
                           ("HEAD", "action=autotune&value=1")):
        status, body, _ = raw(port, "/tune?" + query, method, [("Accept", OM)])
        assert status == 200 and (method != "HEAD" or body == b""), "safe-method-gate"
        assert snapshot() == before, "safe-method-no-side-effects"
    for method in ("PUT", "DELETE"):
        status, _, _ = raw(port, "/tune?action=autotune&value=1", method)
        assert status == 400, "autotune-requires-post"
        assert snapshot() == before, "unsafe-nonpost-no-autotune"
    for query in ("autotune=1", "action=autotune&value=0", "action=other&value=1"):
        status, _, _ = raw(port, "/tune?" + query, "POST")
        assert status == 400 and snapshot() == before, "explicit-post-action-gate"
    status, _, headers = raw(port, "/tune", "PATCH")
    assert status == 405 and headers["allow"] == ["GET, HEAD, POST, PUT, DELETE"], "method-allow"
    for query in ("format=invalid", "format=json&format=prometheus", "x=" + "a" * 8193):
        status, _, _ = raw(port, "/tune?action=autotune&value=1&" + query, "POST", [("Accept", OM)])
        assert status == 400, "invalid-query-status"
        assert snapshot() == before, "query-before-side-effects"
    status, body, headers = raw(port, "/tune?action=autotune&value=1", "POST", [("Accept", OM)])
    assert status == 200 and body.endswith(b"# EOF\n") and headers["content-type"] == [TYPES["openmetrics"]]
    after = snapshot()
    assert after["autotuned_beta"] > 0, "explicit-post-autotune-observable"
    ROWS.append({"name": "methods-and-query-before-side-effects", "before_beta": before["autotuned_beta"],
                 "after_beta": after["autotuned_beta"], "cost_ms": before["cost_ms"], "misses": before["misses"]})


def nginx_quote(path: Path) -> str:
    """Quote a filesystem path as one nginx configuration argument."""
    return '"' + str(path.resolve()).replace("\\", "\\\\").replace('"', '\\"') + '"'


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx-binary", type=Path, required=True)
    module_choice = parser.add_mutually_exclusive_group(required=True)
    module_choice.add_argument("--module", type=Path)
    module_choice.add_argument("--static-module", action="store_true")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--testkit-module", type=Path)
    parser.add_argument("--port", type=int, default=22590)
    parser.add_argument("--case", choices=("all", "framing-eof", "framing-head"), default="all")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "logs").mkdir()
    config = args.output.resolve() / "nginx.conf"
    load_module = f"load_module {nginx_quote(args.testkit_module)};\n" if args.testkit_module else ""
    load_module += f"load_module {nginx_quote(args.module)};\n" if args.module else ""
    config.write_text(load_module + f'''
        daemon off; master_process off; pid {nginx_quote(args.output / "nginx.pid")};
        error_log {nginx_quote(args.output / "error.log")} info;
        events {{ worker_connections 256; }}
        http {{ access_log off; client_header_buffer_size 32k;
          large_client_header_buffers 8 32k;
          cache_turbo_zone name=endpoint 1m;
          cache_turbo_zone name=tune 16m;
          cache_turbo_zone "name=a\\\\b\\\"c\\nd" 1m;
          server {{ listen 127.0.0.1:{args.port};
            location = /stats {{ cache_turbo_admin endpoint;
              add_header Vary "Accept-Encoding, X-Existing" always; }}
            location = /escaped {{ cache_turbo_admin "a\\\\b\\\"c\\nd"; }}
            location = /tune {{ cache_turbo_admin tune; }}
            location /cache/ {{ cache_turbo tune; cache_turbo_key $uri;
              cache_turbo_autotune on; cache_turbo_background_update off;
              proxy_pass http://127.0.0.1:{args.port + 1}/; }}
          }}
        }}\n''')
    command = [str(args.nginx_binary.resolve()), "-p", str(args.output.resolve()), "-c", str(config)]
    # Reserve both fixture ports before starting either owned process.
    reservations = []
    try:
        for port in (args.port, args.port + 1):
            sock = socket.socket()
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            reservations.append(sock)
            sock.bind(("127.0.0.1", port))
    finally:
        for sock in reservations:
            sock.close()
    origin = Origin(args.port + 1, delay=0.04)
    process = None
    forced = False
    origin.start()
    try:
        with (args.output / "stderr.log").open("wb") as log:
            checked = subprocess.run(command + ["-t"], stdout=log, stderr=log,
                                     env=config_check_env(), check=False)
            assert checked.returncode == 0, "native-config-check"
            # Keep nginx alive through endpoint checks; the outer finally records termination.  # pylint: disable=R1732
            process = subprocess.Popen(command, stdout=log, stderr=log)
            deadline = time.monotonic() + 10
            while True:
                assert process.poll() is None, "native-startup"
                try:
                    status, body, _ = raw(args.port, "/stats")
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.02)
            assert status == 200
            values = json.loads(body)
            expected = frozen_bodies(values, "endpoint")
            assert values["hits"] == values["misses"] == values["used_bytes"] == 0, "stable-empty-snapshot"
            framing(args.port, expected, args.case)
            if args.case == "all":
                selection(args.port, expected)
                _, escaped, _ = raw(args.port, "/escaped")
                escaped_expected = frozen_bodies(json.loads(escaped), 'a\\b"c\nd')
                for kind, query, fields in (("prometheus", "?format=prometheus", []),
                                            ("openmetrics", "", [("Accept", OM)])):
                    status, body, headers = raw(args.port, "/escaped" + query, headers=fields)
                    check_body("escaped-" + kind, status, body, headers["content-type"][0],
                               kind, escaped_expected)
                methods(args.port)
            (args.output / "responses.json").write_text(json.dumps(ROWS, indent=2) + "\n")
    finally:
        try:
            if process is not None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    forced = True
                    process.kill()
                    process.wait()
        finally:
            origin.stop()
            (args.output / "cleanup.json").write_text(json.dumps({"nginx_pid": process.pid if process else None,
                "nginx_returncode": process.returncode if process else None,
                # This fixture's cleanup contract is that stop clears Origin's thread handle.  # pylint: disable=W0212
                "origin_stopped": origin._thread is None}) + "\n")
    # Reached only when the checks succeeded, so an earlier failure is never
    # masked. SIGTERM is a graceful stop: the master exits 0. A crash or a
    # forced kill after the stop timeout is a failure.
    assert process is not None and not forced and process.returncode == 0, (
        "native-exit", process.returncode if process else None, forced)
    errors = (args.output / "error.log").read_text() + (args.output / "stderr.log").read_text()
    for marker in ("[alert]", "[emerg]", "AddressSanitizer", "runtime error:"):
        assert marker not in errors, ("clean-native-log", marker)
    print(f"stats-endpoint: PASS {args.case}; {len(ROWS)} response witnesses", flush=True)


if __name__ == "__main__":
    main()
