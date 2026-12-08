#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Capture the stats fixtures from a running module build.

Starts a real nginx with the module on loopback, drives a zone, one vhost and
the origin backend through hit, miss, 5xx and transport-failure traffic, then
writes the three /stats formats to ci/tests/fixtures/stats-capture/ (the
sibling stats-*.txt files are the unit adapter output, a different source):

    prometheus.txt         ?format=prometheus
    openmetrics.txt        Accept: application/openmetrics-text;version=1.0.0
    stats.json             ?format=json
    capture.json           provenance sidecar (command, module commit, nginx
                           version, traffic, normalization)

Run from the repository root with an already built nginx:

    python3 ci/tests/capture_stats_fixtures.py --nginx-binary PATH \\
        (--module PATH | --static-module) --output DIR [--check]

--check captures into DIR and compares against the committed fixtures instead
of writing them (exit 1 on any difference), proving the capture is reproducible.
The outputs are never edited by hand: rerun this script. The supplied nginx
and module must be built from the checked-out HEAD (the sidecar records HEAD as
the module commit; the script only verifies that src/ is clean, it cannot read
a revision out of the binary). Rebuild first when switching revisions.

Normalization (VOLATILE below): values that depend on timing or on the nginx
build, not on the module contract, are replaced by fixed constants in all three
formats before writing. Every other value is the raw measured counter.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

os.environ.pop("OPENROUTER_API_KEY", None)
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ci" / "tools"))
from test_runtime_base import Origin, config_check_env, fetch

FIXTURES = Path(__file__).with_name("fixtures") / "stats-capture"
ZONE = "zone"
VHOST = "example.test"
OM = "application/openmetrics-text;version=1.0.0"
# JSON key -> constant. Wall-clock regeneration cost and byte sizes that vary
# with nginx version, platform and allocator.
VOLATILE = {"cost_ms": 40, "used_bytes": 1024, "zone_reserved_bytes": 45056}
# Byte gauges whose raw value must agree across Prometheus, OpenMetrics and JSON.
CROSS_CHECKED = ("used_bytes", "zone_reserved_bytes")
TRAFFIC = ("GET /cache/a x3 (1 miss, 2 hits), GET /cache/b (miss), "
           "GET /cache/c with origin 503 (miss, origin http_5xx), "
           "GET /cache/d with origin connection drop (miss, origin transport)")
COMMAND = ("python3 ci/tests/capture_stats_fixtures.py --nginx-binary <objs>/nginx "
           "{module} --output <dir>")
MODULE_ARGS = {"dynamic": "--module <objs>/ngx_http_cache_turbo_module.so",
               "static": "--static-module"}


def require(condition: object, *what: object) -> None:
    """Explicit check that survives python -O (an assert would not)."""
    if not condition:
        raise RuntimeError("capture: " + " ".join(map(str, what)))


def nginx_quote(path: Path) -> str:
    return '"' + str(path.resolve()).replace("\\", "\\\\").replace('"', '\\"') + '"'


def raw_value(text: str, family: str) -> int:
    pattern = re.compile(rf'^cache_turbo_{re.escape(family)}\{{zone="{re.escape(ZONE)}"\}} (\d+)$',
                         re.MULTILINE)
    found = pattern.findall(text)
    require(len(found) == 1, "raw-family-count", family, len(found))
    return int(found[0])


def normalize(json_text: str, prom: str, om: str) -> tuple[str, str, str]:
    values = json.loads(json_text)
    # Compare the raw measurements before any constant replaces them, so the
    # normalization cannot hide a cross-format disagreement.
    for family in CROSS_CHECKED:
        require(family in values, "normalize-missing-json-key", family)
        # int() would truncate a JSON float and hide the disagreement.
        require(type(values[family]) is int, "raw-json-not-integer", family, values[family])
        raw = {values[family], raw_value(prom, family), raw_value(om, family)}
        require(len(raw) == 1, "raw-format-disagreement", family, sorted(raw))
    for key, constant in VOLATILE.items():
        # Never invent a metric the live endpoint did not emit.
        require(key in values, "normalize-missing-json-key", key)
        values[key] = constant
    for family, key in {"regen_cost_ms": "cost_ms", "used_bytes": "used_bytes",
                        "zone_reserved_bytes": "zone_reserved_bytes"}.items():
        pattern = re.compile(rf'^(cache_turbo_{family}\{{zone="{ZONE}"\}}) \d+$', re.MULTILINE)
        prom, n1 = pattern.subn(rf"\1 {VOLATILE[key]}", prom)
        om, n2 = pattern.subn(rf"\1 {VOLATILE[key]}", om)
        require(n1 == n2 == 1, "normalize-family", family, n1, n2)
    return json.dumps(values, separators=(",", ":")) + "\n", prom, om


def capture(args: argparse.Namespace) -> dict[str, str]:
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / "logs").mkdir(exist_ok=True)
    # nginx appends to error.log, so a reused directory would keep the failed
    # run's errors and make a clean retry fail. Clear both logs before this run.
    for name in ("error.log", "stderr.log"):
        (out / name).unlink(missing_ok=True)
    port = args.port
    load = f"load_module {nginx_quote(args.module)};\n" if args.module else ""
    config = out / "nginx.conf"
    config.write_text(load + f"""daemon off; master_process off;
pid {nginx_quote(out / "nginx.pid")};
error_log {nginx_quote(out / "error.log")} info;
events {{ worker_connections 64; }}
http {{ access_log off;
  cache_turbo_zone name={ZONE} 4m vhosts=8;
  server {{ listen 127.0.0.1:{port}; server_name {VHOST};
    cache_turbo_vhost {VHOST}; cache_turbo {ZONE};
    location = /stats {{ cache_turbo off; cache_turbo_admin {ZONE}; }}
    location /cache/ {{ cache_turbo_key $uri; cache_turbo_valid 600s;
      cache_turbo_lock off; proxy_pass http://127.0.0.1:{port + 1}; }}
  }}
}}
""")
    command = [str(args.nginx_binary.resolve()), "-p", str(out), "-c", str(config)]
    origin = Origin(port + 1)
    process = None
    origin.start()
    try:
        with (out / "stderr.log").open("wb") as log:
            checked = subprocess.run(command + ["-t"], stdout=log, stderr=log,
                                     env=config_check_env(), check=False)
            require(checked.returncode == 0, "native-config-check")
            process = subprocess.Popen(command, stdout=log, stderr=log)  # pylint: disable=R1732
            deadline = time.monotonic() + 10
            while True:
                require(process.poll() is None, "native-startup")
                try:
                    fetch(port, "/stats?format=json")
                    break
                except OSError:
                    require(time.monotonic() < deadline, "native-ready")
                    time.sleep(0.02)
            host = {"Host": VHOST}
            for path in ("/cache/a", "/cache/a", "/cache/a", "/cache/b"):
                require(fetch(port, path, host)[0] == 200, "status", path)
            origin.fail = True
            require(fetch(port, "/cache/c", host)[0] == 503, "status", "/cache/c")
            origin.fail = False
            origin.drop = True
            require(fetch(port, "/cache/d", host)[0] == 502, "status", "/cache/d")
            origin.drop = False
            status, raw_json, _ = fetch(port, "/stats?format=json")
            require(status == 200, "json-status", status)
            status, prom, headers = fetch(port, "/stats?format=prometheus")
            require(status == 200 and "version=0.0.4" in headers["content-type"], headers)
            status, om, headers = fetch(port, "/stats", {"Accept": OM})
            require(status == 200 and "openmetrics-text" in headers["content-type"], headers)
            version = subprocess.run([command[0], "-v"], capture_output=True,
                                     text=True, check=True).stderr.strip()
    finally:
        stop_nginx(process, origin)
    errors = (out / "error.log").read_text() + (out / "stderr.log").read_text()
    for marker in ("[alert]", "[emerg]", "AddressSanitizer", "runtime error:"):
        require(marker not in errors, "clean-native-log", marker)
    dirty = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain", "--", "src"],
                           capture_output=True, text=True, check=True).stdout
    require(not dirty.strip(), "module sources must be committed before a capture")
    commit = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                            capture_output=True, text=True, check=True).stdout.strip()
    j, p, o = normalize(raw_json, prom, om)
    provenance = {"command": COMMAND.format(module=MODULE_ARGS["dynamic" if args.module else "static"]), "module_commit": commit, "nginx": version,
                  "zone": ZONE, "vhost": VHOST, "traffic": TRAFFIC,
                  "normalized": VOLATILE,
                  "formats": {"prometheus.txt": "GET /stats?format=prometheus",
                              "openmetrics.txt": f"GET /stats, Accept: {OM}",
                              "stats.json": "GET /stats?format=json"}}
    return {"stats.json": j, "prometheus.txt": p, "openmetrics.txt": o,
            "capture.json": json.dumps(provenance, indent=2) + "\n"}


def stop_nginx(process, origin) -> None:
    """Stop nginx, killing it if it ignores SIGTERM, then always stop the origin."""
    try:
        if process is not None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
    finally:
        origin.stop()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--nginx-binary", type=Path, required=True)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--module", type=Path)
    choice.add_argument("--static-module", action="store_true")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--fixtures-dir", type=Path, default=FIXTURES)
    parser.add_argument("--port", type=int, default=22620)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    files = capture(args)
    if args.check:
        # The module commit differs once the fixtures themselves are committed,
        # so the sidecar is compared without it. The nginx version stays compared: a
        # capture from a different nginx is a different provenance, so rerun the
        # capture rather than accepting the drift.
        def strip(name: str, text: str) -> str:
            if name != "capture.json":
                return text
            data = json.loads(text)
            data.pop("module_commit")
            data.pop("command")  # --module vs --static-module differs by build
            return json.dumps(data, sort_keys=True)
        bad = [n for n, t in files.items()
               if strip(n, t) != strip(n, (args.fixtures_dir / n).read_text())]
        for name in bad:
            print(f"capture-differs: {name}", file=sys.stderr)
        print("stats-capture: " + ("DIFFERS" if bad else "reproducible"), flush=True)
        return 1 if bad else 0
    args.fixtures_dir.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (args.fixtures_dir / name).write_text(text)
    print("stats-capture: wrote " + ", ".join(files), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
