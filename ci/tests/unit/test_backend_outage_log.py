#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Compile the production reachability-log state machine and records.

The translation unit takes the vhost slot typedefs and the reach defines from
module.h, the L2 reason enum from internal.h and the complete reachability
state, writer and vhost_reach bodies plus the record name tables and
their build-time alignment checks from shm.c verbatim, then runs
ci/tests/unit/test_backend_outage_log.c under ASan/UBSan: single-worker
interval boundaries, exact suppressed totals, one recovery, independent
buckets, unrelated traffic, off, reload continuity, wrap, deterministic
interleavings, owner death, and real multi-thread and multi-process contention.

A source census pins the three production callers: Redis proves success
from a completed cursor walk or a clean reply, memcached uses a clean reply,
and the origin classifier covers transport failures and returned responses.

OUTAGE_LOG_ROOT points the driver at another source tree (negative controls).
"""

import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

UNIT = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("OUTAGE_LOG_ROOT", UNIT.parents[2])).resolve()
sys.path.insert(0, str(UNIT.parents[1] / "tools"))

from ci_guard_lifecycle import run_owned


def between(text, start, end):
    begin = text.index(start)
    return text[begin : text.index(end, begin) + len(end)]


def declaration(text, name):
    end = text.index("} " + name + ";") + len("} " + name + ";")
    return text[text.rindex("typedef struct", 0, end) : end]


def function(path, source, name):
    pos = source.index("\nngx_http_cache_turbo_" + name + "(")
    start = source.rfind("\n", 0, pos - 1) + 1
    end = source.index("\n}", pos) + 2
    return f'#line {source[:start].count(chr(10)) + 1} "{path}"\n' + source[start:end]


def census():
    redis = (ROOT / "src/ngx_http_cache_turbo_redis.c").read_text()
    memcached = (ROOT / "src/ngx_http_cache_turbo_memcached.c").read_text()
    filters = (ROOT / "src/ngx_http_cache_turbo_filters.c").read_text()
    for text, backend in ((redis, "REDIS"), (memcached, "MEMCACHED")):
        calls = re.findall(r"ngx_http_cache_turbo_vhost_reach\(([^;]*)\);", text)
        if len(calls) != 1:
            raise AssertionError(f"{backend}: one vhost_reach call expected")
        args = [" ".join(arg.split()) for arg in calls[0].split(",")]
        proof = ("op->is_scan ? op->scan_status == NGX_OK : op->clean"
                 if backend == "REDIS" else "op->clean")
        if args != ["op->clcf", "op->vhost", f"NGX_HTTP_CACHE_TURBO_REACH_{backend}",
                    "op->incomplete_reply ? NGX_HTTP_CACHE_TURBO_REACH_TRANSPORT : op->reason",
                    proof]:
            raise AssertionError((backend, args))
    calls = re.findall(r"ngx_http_cache_turbo_vhost_reach\(([^;]*)\);", filters)
    calls = [[arg.strip() for arg in call.split(",")] for call in calls]
    if calls != [
        ["clcf", "slot", "NGX_HTTP_CACHE_TURBO_REACH_ORIGIN", "NGX_HTTP_CACHE_TURBO_REACH_TRANSPORT", "0"],
        ["clcf", "slot", "NGX_HTTP_CACHE_TURBO_REACH_ORIGIN", "NGX_HTTP_CACHE_TURBO_L2_REASON_NONE", "1"],
    ]:
        raise AssertionError(f"ORIGIN: expected transport and proven-success vhost_reach calls, got {calls}")


def unit_source():
    header = (ROOT / "src/ngx_http_cache_turbo_module.h").read_text()
    internal = (ROOT / "src/ngx_http_cache_turbo_internal.h").read_text()
    shm_path = ROOT / "src/ngx_http_cache_turbo_shm.c"
    shm = shm_path.read_text()
    parts = ['#include "ngx_shim_backend_outage_log.h"']
    parts.append(declaration(header, "ngx_http_cache_turbo_vhost_backend_t"))
    parts.append(between(header, "#define NGX_HTTP_CACHE_TURBO_REACH_QUEUE", "\n"))
    parts.append(declaration(header, "ngx_http_cache_turbo_reach_event_t"))
    parts.append(declaration(header, "ngx_http_cache_turbo_vhost_reach_t"))
    parts.append(between(header, "#define NGX_HTTP_CACHE_TURBO_REACH_REDIS",
                         "#define NGX_HTTP_CACHE_TURBO_REACH_BACKENDS   3"))
    parts.append(declaration(header, "ngx_http_cache_turbo_vhost_slot_t"))
    parts.append(between(internal, "enum {\n    NGX_HTTP_CACHE_TURBO_L2_REASON_NONE", "};"))
    parts.append(between(header, "#define NGX_HTTP_CACHE_TURBO_REACH_TRANSPORT",
                         "#define NGX_HTTP_CACHE_TURBO_REACH_RECOVER    3"))
    parts.append(between(shm, "#define NGX_HTTP_CACHE_TURBO_REACH_COUNT", "\n\n"))
    parts.append(between(shm, "#define NGX_HTTP_CACHE_TURBO_REACH_LOG_VALUE",
                         "? 1 : -1];"))
    # The record name tables with their build-time alignment checks, so a
    # moved reason or backend index fails this compile as well as the module's.
    parts.append(between(shm, "static const char  *ngx_http_cache_turbo_reach_backends[]",
                         "== NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER + 1) ? 1 : -1];"))
    for name in ("reach_writers_destroy", "reach_writers_init", "reach_queue_at",
                 "reach_publish", "reach_finish", "reach_writer_lock",
                 "reach_repeat", "reach_due",
                 "reach_queue_full", "reach_enqueue", "reach_fail", "reach_ok",
                 "reach_label", "reach_log", "reach_unlock", "reach_drain_try",
                 "reach_drain", "reach_service", "vhost_reach"):
        parts.append(function(shm_path, shm, name))
    parts.append('#include "test_backend_outage_log.c"')
    return "\n\n".join(parts) + "\n"


def run_unit(binary, env, *, deadline=60):
    # Forked producers must be reaped even if the C harness stalls in a join
    # or wait after its last timed semaphore. The guard owns the whole group.
    result = run_owned([str(binary)], env, lambda _pid: None, hard=deadline)
    if result["status"]:
        print(f"backend outage unit failed: {result['reason']} "
              f"(status {result['status']}, deadline {deadline}s)", file=sys.stderr)
        raise SystemExit(result["status"])


def main():
    census()
    cc = shlex.split(os.environ.get("CC", "cc"))
    flags = ["-std=gnu99", "-g", "-O1", "-Wall", "-Wextra", "-Werror", "-pthread",
             "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
             "-fno-omit-frame-pointer", "-I", str(UNIT)]
    flags += shlex.split(os.environ.get("UNIT_CFLAGS", ""))
    with tempfile.TemporaryDirectory(prefix="ct-outage-log-") as tmp:
        source = Path(tmp) / "outage_log_unit.c"
        binary = Path(tmp) / "outage_log_unit"
        source.write_text(unit_source())
        subprocess.run([*cc, *flags, str(source), "-o", str(binary)], check=True)
        env = dict(os.environ, ASAN_OPTIONS="detect_leaks=1:abort_on_error=0",
                   UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1")
        run_unit(binary, env)


if __name__ == "__main__":
    main()
