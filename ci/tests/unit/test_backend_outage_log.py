#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Compile the production reachability-log state machine and records.

The translation unit takes the vhost slot typedefs and the reach defines from
module.h, the L2 reason enum from internal.h and the complete reach_seconds,
reach_fail, reach_ok and vhost_reach bodies plus the record name tables and
their build-time alignment checks from shm.c verbatim, then runs
ci/tests/unit/test_backend_outage_log.c under ASan/UBSan: single-worker
interval boundaries, exact suppressed totals, one recovery, independent
buckets, unrelated traffic, off, reload continuity, wrap, deterministic CAS
interleavings, and real multi-thread and multi-process contention.

A source census pins the three production call sites: redis and memcached
pass op->clean as the proof of success and the origin classifier maps a
transport failure and a returned response (5xx included) to one call each.

OUTAGE_LOG_ROOT points the driver at another source tree (negative controls).
"""

import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

UNIT = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("OUTAGE_LOG_ROOT", UNIT.parents[2])).resolve()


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
        assert len(calls) == 1, f"{backend}: one vhost_reach call expected"
        args = [arg.strip() for arg in calls[0].split(",")]
        assert args == ["op->clcf", "op->vhost", f"NGX_HTTP_CACHE_TURBO_REACH_{backend}",
                        "op->reason", "op->clean"], (backend, args)
    calls = re.findall(r"ngx_http_cache_turbo_vhost_reach\(([^;]*)\);", filters)
    calls = [[arg.strip() for arg in call.split(",")] for call in calls]
    assert calls == [
        ["clcf", "slot", "NGX_HTTP_CACHE_TURBO_REACH_ORIGIN", "NGX_HTTP_CACHE_TURBO_REACH_TRANSPORT", "0"],
        ["clcf", "slot", "NGX_HTTP_CACHE_TURBO_REACH_ORIGIN", "NGX_HTTP_CACHE_TURBO_L2_REASON_NONE", "1"],
    ], calls


def unit_source():
    header = (ROOT / "src/ngx_http_cache_turbo_module.h").read_text()
    internal = (ROOT / "src/ngx_http_cache_turbo_internal.h").read_text()
    shm_path = ROOT / "src/ngx_http_cache_turbo_shm.c"
    shm = shm_path.read_text()
    parts = ['#include "ngx_shim_backend_outage_log.h"']
    parts.append(declaration(header, "ngx_http_cache_turbo_vhost_backend_t"))
    parts.append(declaration(header, "ngx_http_cache_turbo_vhost_reach_t"))
    parts.append(between(header, "#define NGX_HTTP_CACHE_TURBO_REACH_REDIS",
                         "#define NGX_HTTP_CACHE_TURBO_REACH_BACKENDS   3"))
    parts.append(declaration(header, "ngx_http_cache_turbo_vhost_slot_t"))
    parts.append(between(internal, "enum {\n    NGX_HTTP_CACHE_TURBO_L2_REASON_NONE", "};"))
    parts.append(between(header, "#define NGX_HTTP_CACHE_TURBO_REACH_TRANSPORT",
                         "} ngx_http_cache_turbo_reach_event_t;"))
    parts.append(between(header, "ngx_uint_t ngx_http_cache_turbo_reach_fail(",
                         "ngx_uint_t reason, ngx_uint_t proven);"))
    parts.append(between(shm, "#define NGX_HTTP_CACHE_TURBO_REACH_COUNT", "\n"))
    # The record name tables with their build-time alignment checks, so a
    # moved reason or backend index fails this compile as well as the module's.
    parts.append(between(shm, "static const char  *ngx_http_cache_turbo_reach_backends[]",
                         "== NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER + 1) ? 1 : -1];"))
    for name in ("reach_seconds", "reach_fail", "reach_ok", "vhost_reach"):
        parts.append(function(shm_path, shm, name))
    parts.append('#include "test_backend_outage_log.c"')
    return "\n\n".join(parts) + "\n"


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
        subprocess.run([str(binary)], check=True, env=env)


if __name__ == "__main__":
    main()
