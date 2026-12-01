#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Exercise production request-accounting blocks and selected complete access bodies.

The block census deliberately pins legacy classification: stale serves, L2 miss
memoization and only-if-cached's existing uncounted 504 are separate outcomes.
A legacy hit site records the vhost result only after serve(): a declined
serve goes to origin and counts as a vhost miss.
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
    ("decline_ambiguous_request", "misses"),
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


def declaration(text, name):
    end = text.index("} " + name + ";") + len("} " + name + ";")
    return text[text.rindex("typedef struct", 0, end) : end]


def function(source, name):
    pos = source.index("\nngx_http_cache_turbo_" + name + "(")
    start = source.rfind("\n", 0, pos) + 1
    end = source.index("\n}", pos) + 2
    return start, source[start:end]


def production():
    path = ROOT / "src/ngx_http_cache_turbo_access.c"
    source = path.read_text()
    header = (ROOT / "src/ngx_http_cache_turbo_module.h").read_text()
    types = "\n\n".join(
        declaration(header, name)
        for name in (
            "ngx_http_cache_turbo_vhost_backend_t",
            "ngx_http_cache_turbo_vhost_slot_t",
            "ngx_http_cache_turbo_vhost_binding_t",
        )
    )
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
    }, "unknown vhost cache mutation"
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
    wrappers = "\n".join(snippets)
    wrappers += "\nstatic void (*const sites[])(ngx_http_cache_turbo_loc_conf_t *, "
    wrappers += (
        "ngx_http_cache_turbo_zone_t *) = {"
        + ",".join("site_" + str(i) for i in range(len(census)))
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
        "access_handler",
    ):
        start, body = function(source, name)
        bodies.append(f'#line {source[:start].count(chr(10)) + 1} "{path}"\n' + body)
    return types, wrappers, "\n\n".join(bodies), census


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
        ROOT / "src/ngx_http_cache_turbo_module.h",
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
