#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Exercise production request-accounting blocks and selected complete access bodies.

The block census deliberately pins legacy classification: L2 miss memoization
and only-if-cached's existing uncounted 504 are separate outcomes.
A legacy hit site records the vhost result only after serve(): a declined
serve goes to origin and counts as a vhost miss.
A second census covers the paths that never touch the zone hits/misses
counters: every stale_serves site records the vhost result from its serve()
(stale serve = vhost hit, a declined serve = miss), and the origin exits
(inline stale regeneration, breaker probe) record a vhost miss, exactly once.
A third census covers the origin classifier (filters.c
header_filter_account_origin plus the real transport_failure and
breaker_from_origin predicates it calls from module.c): an origin transport
failure or 5xx counts into the vhost slot exactly once per request.
Enclosing branches outside the selected complete bodies need native coverage.
"""

import hashlib
import json
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SITES = (
    ("veto_request", "misses"),
    *(("access_prologue", "misses"),) * 5,
    ("access_l1_serve_fresh", "hits"),
    ("access_l2_promote_serve", "hits"),
    ("access_breaker_gate", "misses"),
    ("access_min_uses", "misses"),
    ("cold_resume_locked", "misses"),
    ("access_cold", "misses"),
    ("access_cold", "hits"),
    ("access_cold", "misses"),
    ("access_cold", "hits"),
    ("access_cold", "misses"),
    ("access_cold", "misses"),
    ("access_handler", "misses"),
    ("cold_wait", "misses"),
    ("cold_wait", "misses"),
)


# Paths that account only the vhost; the zone counters keep their own bumps.
STALE_SITES = (
    ("access_l1_serve_stale", "hit"),
    ("access_l1_serve_stale", "hit"),
    ("access_l1_serve_stale", "hit"),
    ("access_only_if_cached", "hit"),
    ("access_l2_promote_serve", "hit"),
    ("access_breaker_gate", "hit"),
    ("cold_wait", "hit"),
)
EXIT_SITES = (
    ("access_l1_serve_stale", "miss"),
    ("access_l1_serve_stale", "miss"),
    ("access_breaker_gate", "miss"),
)


def declaration(text, name):
    end = text.index("} " + name + ";") + len("} " + name + ";")
    return text[text.rindex("typedef struct", 0, end) : end]


def function(source, name):
    pos = source.index("\nngx_http_cache_turbo_" + name + "(")
    start = source.rfind("\n", 0, pos) + 1
    end = source.index("\n}", pos) + 2
    return start, source[start:end]


def origin_bodies(mutation):
    """Slice the origin classifier and the real predicates it calls."""
    filters_path = ROOT / "src/ngx_http_cache_turbo_filters.c"
    module_path = ROOT / "src/ngx_http_cache_turbo_module.c"
    filters = filters_path.read_text()
    module = module_path.read_text()
    out = []
    for path, source, name in (
        (module_path, module, "transport_failure"),
        (module_path, module, "breaker_from_origin"),
        (filters_path, filters, "origin_failed_endpoint"),
        (filters_path, filters, "origin_attempt_failed"),
        (filters_path, filters, "header_filter_account_origin"),
    ):
        start, body = function(source, name)
        if name == "header_filter_account_origin":
            latch = "ctx->origin_outcome_counted = 1;"
            transport = "(void) ngx_atomic_fetch_add(&slot->origin_transport, 1);"
            status = "(void) ngx_atomic_fetch_add(&slot->origin_http_5xx, 1);"
            for needle in (latch, transport, status):
                assert body.count(needle) == 1, "origin classifier shape changed"
            if mutation == "origin_nolatch":
                body = body.replace(latch, "(void) ctx;")
            elif mutation == "origin_swap":
                body = body.replace(transport, "@T@").replace(status, transport)
                body = body.replace("@T@", status)
            elif mutation == "origin_omit":
                body = body.replace(transport, "(void) slot;")
            # The caller returns on an L1 hit (ctx->served) before the classifier,
            # so the hit path carries no new atomic: pin that ordering and that the
            # classifier is called exactly once.
            _, driver = function(source, "header_filter")
            call = "ngx_http_cache_turbo_header_filter_account_origin(r, ctx, clcf);"
            assert driver.count(call) == 1, "origin classifier call site changed"
            served = driver.index("ctx->served")
            assert served < driver.index(call) and "return" in driver[served : driver.index(call)], (
                "origin classifier must sit after the served early return"
            )
        out.append(f'#line {source[:start].count(chr(10)) + 1} "{path}"\n' + body)
    return out


def production():
    path = ROOT / "src/ngx_http_cache_turbo_access.c"
    source = path.read_text()
    header = (ROOT / "src/ngx_http_cache_turbo_module.h").read_text()
    types = "\n\n".join(
        declaration(header, name)
        for name in (
            "ngx_http_cache_turbo_vhost_backend_t",
            "ngx_http_cache_turbo_reach_event_t",
            "ngx_http_cache_turbo_vhost_reach_t",
            "ngx_http_cache_turbo_vhost_slot_t",
            "ngx_http_cache_turbo_vhost_binding_t",
        )
    )
    # CT-STATS-REACHABILITY-LOG: the backend indices and reason values the
    # origin classifier hands to vhost_reach come from production too.
    internal = (ROOT / "src/ngx_http_cache_turbo_internal.h").read_text()
    reasons = re.search(
        r"^enum \{\n    NGX_HTTP_CACHE_TURBO_L2_REASON_NONE = 0,.*?^\};",
        internal,
        re.MULTILINE | re.DOTALL,
    )
    assert reasons, "L2 reason enum not found"
    defines = re.findall(
        r"^#define NGX_HTTP_CACHE_TURBO_REACH_"
        r"(?:REDIS|MEMCACHED|ORIGIN|BACKENDS|TRANSPORT|QUEUE) +\d+$",
        header,
        re.MULTILINE,
    )
    assert len(defines) == 6, "reachability constants changed"
    states = re.findall(
        r"^#define NGX_HTTP_CACHE_TURBO_(?:BREAKER_CLOSED|BRK_ACT_PASS|CLAIMS_ASK) +\d+",
        header + internal,
        re.MULTILINE,
    )
    assert len(states) == 3, "breaker or claim constants changed"
    types = "\n".join(defines + states) + "\n" + reasons.group() + "\n\n" + types
    functions = list(re.finditer(r"\n(ngx_http_cache_turbo_\w+)\([^;]*?\n\{", source))
    pattern = re.compile(
        r"^ +\(void\) ngx_atomic_fetch_add\("
        r"&ngx_http_cache_turbo_zone_sh\(z\)->(hits|misses), 1\);",
        re.MULTILINE,
    )
    snippets, census = [], []
    mutation = os.environ.get("VHOST_CACHE_MUTATION", "")
    assert not mutation or mutation in {
        f"{kind}:{index}"
        for kind in ("omit", "wrong_slot", "serve_blind")
        for index in range(len(SITES))
        if kind != "serve_blind" or SITES[index][1] == "hits"
    } | {
        f"{kind}:{index}"
        for kind in ("vomit", "vwrong_slot", "vblind")
        for index in range(len(STALE_SITES) + len(EXIT_SITES))
    } | {"origin_nolatch", "origin_swap", "origin_omit"}, "unknown vhost cache mutation"
    for index, match in enumerate(pattern.finditer(source)):
        owner = next(f[1] for f in reversed(functions) if f.start() < match.start())
        kind = match[1]
        expected_owner, expected_kind = SITES[index]
        assert (owner, kind) == (
            "ngx_http_cache_turbo_" + expected_owner,
            expected_kind,
        ), "legacy classification census changed"
        if kind == "hits":
            # A hit records the vhost result from the serve() it precedes.
            serve = source.index("*out_rc = ngx_http_cache_turbo_serve(", match.end())
            serve_end = source.index(");", serve) + 2
            tail = re.match(
                r"\s*(ngx_http_cache_turbo_vhost_account_serve\(clcf, \*out_rc\);)"
                r"\s*return NGX_DONE;",
                source[serve_end:],
            )
            assert tail and "vhost_binding" not in source[match.end() : serve], (
                "vhost hit not recorded from the serve result at site " + str(index)
            )
            update = tail[1].replace("*out_rc", "serve_result")
            if mutation == "serve_blind:" + str(index):
                update = ("if (clcf->vhost_binding != NULL && clcf->vhost_binding->slot != NULL)"
                          " { (void) ngx_atomic_fetch_add(&clcf->vhost_binding->slot->hits, 1); }")
            elif mutation == "wrong_slot:" + str(index):
                update = "(void) ngx_atomic_fetch_add(&wrong_slot->hits, 1);"
            elif mutation == "omit:" + str(index):
                update = ""
            update_line = source[: serve_end + tail.start(1)].count("\n") + 1
            body = (source[match.start() : match.end()]
                    + f'\n#line {update_line} "{path}"\n' + update)
        else:
            # The adjacent update has one braced body, without nested statements.
            end = source.index("}", match.end()) + 1
            body = source[match.start() : end]
            expected = (
                r"\s*if \(clcf->vhost_binding != NULL\s*"
                r"&& clcf->vhost_binding->slot != NULL\)\s*\{\s*"
                r"\(void\) ngx_atomic_fetch_add\(&clcf->vhost_binding->slot->"
                + kind
                + r", 1\);\s*}"
            )
            assert re.fullmatch(expected, source[match.end() : end]), (
                "missing or non-direct bound-slot update at site " + str(index)
            )
            if mutation == "omit:" + str(index):
                body = source[match.start() : match.end()]
            elif mutation == "wrong_slot:" + str(index):
                body = body.replace("&clcf->vhost_binding->slot->", "&wrong_slot->")
        line = source[: match.start()].count("\n") + 1
        census.append({"site": index, "owner": owner, "result": kind, "line": line})
        snippets.append(
            f"static void site_{index}(ngx_http_cache_turbo_loc_conf_t *clcf, "
            "ngx_http_cache_turbo_zone_t *z) {\n"
            "    (void) clcf;\n"
            f'#line {line} "{path}"\n' + body + "\n}\n"
        )
    assert len(census) == len(SITES), "legacy classification site removed"
    # Second census: vhost-only accounting sites, mutable by name and index.
    account = re.compile(
        r"ngx_http_cache_turbo_vhost_account_serve\(clcf, (\*out_rc|sie_rc)\);"
    )
    vhost_sites = []
    for match in re.finditer(
        r"\(void\) ngx_atomic_fetch_add\("
        r"&ngx_http_cache_turbo_zone_sh\(z\)->stale_serves, 1\);",
        source,
    ):
        owner = next(f[1] for f in reversed(functions) if f.start() < match.start())
        serve = source.index("ngx_http_cache_turbo_serve(", match.end())
        serve_end = source.index(");", serve) + 2
        tail = re.match(
            r"\s*(" + account.pattern + r")\s*return (NGX_DONE|sie_rc);",
            source[serve_end:],
        )
        assert tail and "vhost_account" not in source[match.end() : serve], (
            "stale serve not accounted once from its serve result at line "
            + str(source[: match.start()].count("\n") + 1)
        )
        vhost_sites.append((owner, "hit", tail[1], tail[2], serve_end + tail.start(1)))
    for match in re.finditer(
        r"\*out_rc = NGX_DECLINED;\s*(" + account.pattern + ")", source
    ):
        owner = next(f[1] for f in reversed(functions) if f.start() < match.start())
        vhost_sites.append((owner, "miss", match[1], "", match.start(1)))
    vhost_sites.sort(key=lambda site: site[4])
    # Every terminal DECLINED exit of the stale arm and of the breaker probe
    # carries the accounting call; none may be added or lost unnoticed.
    for name, expected_count in (("access_l1_serve_stale", 2),):
        _, text = function(source, name)
        assert text.count("*out_rc = NGX_DECLINED;") == expected_count, name
    _, text = function(source, "access_breaker_gate")
    assert text.count("*out_rc = NGX_DECLINED;") == 1, "breaker probe exit"
    # The cold only-if-cached 504 (both caches exhausted) counts in neither the
    # zone nor the vhost hit/miss totals, as docs/admin-stats-contract.md says.
    # The slice spans the whole exit path: from the previous arm's return up
    # to and including the 504 exit's own return, so an update placed after
    # the status assignment is caught as well as one placed before it.
    _, text = function(source, "access_only_if_cached")
    assert text.count("*out_rc = NGX_HTTP_GATEWAY_TIME_OUT;") == 1, "one 504 exit"
    gateway = text.index("*out_rc = NGX_HTTP_GATEWAY_TIME_OUT;")
    exit_end = text.index("return NGX_DONE;", gateway) + len("return NGX_DONE;")
    exit_504 = text[text.rindex("return NGX_DONE;", 0, gateway) : exit_end]
    assert exit_504.count("return") == 2, "504 exit path has no other return"
    assert "fetch_add" not in exit_504 and "account" not in exit_504, (
        "cold only-if-cached 504 must count nothing"
    )
    expected_vhost = sorted(
        ("ngx_http_cache_turbo_" + owner, kind) for owner, kind in STALE_SITES + EXIT_SITES
    )
    found = sorted((owner, kind) for owner, kind, *_ in vhost_sites)
    assert found == expected_vhost, "vhost-only accounting site census changed"
    vhost_snippets, vhost_census = [], []
    for index, (owner, kind, update, _, position) in enumerate(vhost_sites):
        var = "serve_result" if kind == "hit" else "NGX_DECLINED"
        update = update.replace("*out_rc", var).replace("sie_rc", var)
        if mutation == "vomit:" + str(index):
            update = ""
        elif mutation == "vwrong_slot:" + str(index):
            update = "(void) ngx_atomic_fetch_add(&wrong_slot->hits, 1);"
        elif mutation == "vblind:" + str(index):
            update = ("if (clcf->vhost_binding != NULL && clcf->vhost_binding->slot != NULL)"
                      " { (void) ngx_atomic_fetch_add(&clcf->vhost_binding->slot->hits, 1); }")
        line = source[:position].count("\n") + 1
        vhost_census.append({"site": index, "owner": owner, "result": kind, "line": line})
        vhost_snippets.append(
            f"static void vsite_{index}(ngx_http_cache_turbo_loc_conf_t *clcf) {{\n"
            "    (void) clcf;\n"
            f'#line {line} "{path}"\n' + update + "\n}\n"
        )
    wrappers = "\n".join(snippets)
    wrappers += "\nstatic void (*const sites[])(ngx_http_cache_turbo_loc_conf_t *, "
    wrappers += (
        "ngx_http_cache_turbo_zone_t *) = {"
        + ",".join("site_" + str(i) for i in range(len(census)))
        + "};\n"
    )
    wrappers += "\n".join(vhost_snippets)
    wrappers += (
        "\nstatic void (*const vsites[])(ngx_http_cache_turbo_loc_conf_t *) = {"
        + ",".join("vsite_" + str(i) for i in range(len(vhost_census)))
        + "};\nstatic const int vhit_sites[] = {"
        + ",".join("1" if site["result"] == "hit" else "0" for site in vhost_census)
        + "};\n"
    )
    wrappers += (
        "static const int hit_sites[] = {"
        + ",".join("1" if kind == "hits" else "0" for _, kind in SITES)
        + "};\n"
    )
    bodies = []
    for name in (
        "vhost_account_serve",
        "access_l1_serve_fresh",
        "access_min_uses",
        "cold_resume_locked",
        "access_l2_failed",
        "place_decline",
        "access_handler",
    ):
        start, body = function(source, name)
        bodies.append(f'#line {source[:start].count(chr(10)) + 1} "{path}"\n' + body)
    bodies = origin_bodies(mutation) + bodies
    return types, wrappers, "\n\n".join(bodies), census + vhost_census


def run(output):
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    types, blocks, bodies, census = production()
    generated = {
        "cache_types.h": types,
        "cache_blocks.h": blocks,
        "cache_bodies.h": bodies,
    }
    for name, content in generated.items():
        (output / name).write_text(content + "\n")
    binary = output / "test_stats_vhost_cache"
    command = [
        *shlex.split(os.environ.get("CC", "cc")),
        "-std=c11",
        "-O0",
        "-g",
        "-Wall",
        "-Wextra",
        "-Werror",
        *shlex.split(os.environ.get("UNIT_CFLAGS", "")),
        "-I" + str(output),
        str(ROOT / "ci/tests/unit/test_stats_vhost_cache.c"),
        "-o",
        str(binary),
    ]
    subprocess.run(command, check=True)
    inputs = [
        ROOT / "src/ngx_http_cache_turbo_access.c",
        ROOT / "src/ngx_http_cache_turbo_filters.c",
        ROOT / "src/ngx_http_cache_turbo_module.c",
        ROOT / "src/ngx_http_cache_turbo_module.h",
        ROOT / "src/ngx_http_cache_turbo_internal.h",
        Path(__file__),
        ROOT / "ci/tests/unit/test_stats_vhost_cache.c",
    ]
    manifest = {
        "compile": command,
        "mutation": os.environ.get("VHOST_CACHE_MUTATION", ""),
        "census": census,
        "inputs": {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs},
        "generated": {
            name: hashlib.sha256((output / name).read_bytes()).hexdigest()
            for name in generated
        },
        "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "binary_size": binary.stat().st_size,
        "binary_mtime_ns": binary.stat().st_mtime_ns,
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print("compile:", shlex.join(command), flush=True)
    subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    destination = os.environ.get("VHOST_CACHE_TEST_OUT")
    if destination:
        run(Path(destination))
    else:
        with tempfile.TemporaryDirectory(
            prefix="cache-turbo-vhost-cache-"
        ) as directory:
            run(Path(directory))
