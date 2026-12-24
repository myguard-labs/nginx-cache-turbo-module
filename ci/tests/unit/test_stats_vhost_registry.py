#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Compile complete production registry/init bodies with bounded allocator seams."""

import hashlib
import json
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def declaration(text, name):
    """Take a complete production typedef, retaining its field layout."""
    end = text.index("} " + name + ";") + len("} " + name + ";")
    start = text.rindex("typedef struct", 0, end)
    return text[start:end]


def production():
    header_path = ROOT / "src/ngx_http_cache_turbo_module.h"
    source_path = ROOT / "src/ngx_http_cache_turbo_shm.c"
    header = header_path.read_text()
    source = source_path.read_text()
    types = []
    for name in (
        "ngx_http_cache_turbo_vhost_backend_t",
        "ngx_http_cache_turbo_reach_event_t",
        "ngx_http_cache_turbo_vhost_reach_t",
        "ngx_http_cache_turbo_vhost_slot_t",
        "ngx_http_cache_turbo_bg_owner_t",
        "ngx_http_cache_turbo_shctx_t",
        "ngx_http_cache_turbo_stripe_t",
        "ngx_http_cache_turbo_vhost_binding_t",
        "ngx_http_cache_turbo_zone_t",
    ):
        types.append(declaration(header, name))
    for name in (
        "ngx_http_cache_turbo_zone_pool",
        "ngx_http_cache_turbo_zone_sh",
        "ngx_http_cache_turbo_zone_mutex",
        "NGX_HTTP_CACHE_TURBO_BG_OWNERS",
        "NGX_HTTP_CACHE_TURBO_STRIPES",
        "NGX_HTTP_CACHE_TURBO_REACH_BACKENDS",
        "NGX_HTTP_CACHE_TURBO_REACH_QUEUE",
        "NGX_HTTP_CACHE_TURBO_VHOST_CACHE_PAGES",
        "NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED",
        "NGX_HTTP_CACHE_TURBO_FAULT_DISARMED",
        "NGX_HTTP_CACHE_TURBO_SKETCH_ROWS",
        "NGX_HTTP_CACHE_TURBO_SKETCH_MIN_WIDTH",
        "NGX_HTTP_CACHE_TURBO_SKETCH_MAX_WIDTH",
        "NGX_HTTP_CACHE_TURBO_SKETCH_SAMPLE",
    ):
        match = re.search(
            r"^#define " + name + r"\b(?:[^\n]*\\\n)*[^\n]*",
            header + source,
            re.MULTILINE,
        )
        if match is None:
            raise ValueError("missing production constant " + name)
        types.insert(0, match.group())
    snippets = []
    for text, path, names in (
        (header, header_path, ("zone_stripe",)),
        (
            source,
            source_path,
            (
                "vhost_same",
                "vhost_find",
                "vhost_validate",
                "reach_writers_destroy",
                "reach_writers_init",
                "vhost_alloc_locked",
                "vhost_register_locked",
                "vhost_register",
                "vhost_bind",
                "vhost_commit",
                "shm_init_zone",
                "shm_init_module",
            ),
        ),
    ):
        for name in names:
            pos = text.index("\nngx_http_cache_turbo_" + name + "(")
            start = text.rfind("\n", 0, pos) + 1
            end = text.index("\n}", pos) + 2
            line = text[:start].count("\n") + 1
            snippets.append(f'#line {line} "{path}"\n' + text[start:end])
    return "\n\n".join(types), "\n\n".join(snippets)


def run(output):
    output = output.resolve()
    types, implementation = production()
    mutation = os.environ.get("REGISTRY_MUTATION", "")
    changes = {
        "cache_headroom": ("p != NULL && implicit && pool->pfree < before",
                           "p != NULL && implicit && pool->pfree > before"),
        "capacity": ("sh->vhost_capacity != ctx->vhost_capacity", "((void) sh, 0)"),
        "drops": ("zone mutex. */\n            drops++;", "zone mutex. */\n            (void) drops;"),
        "reload_slab_error": ("if (slot == NULL && lenient) {", "if (slot == NULL && lenient > 1) {"),
        "implicit_strict": (
            "lenient = reused || ctx->vhost_capacity_implicit;",
            "lenient = reused;",
        ),
        "table_error": ("if (slots == NULL && !lenient) {", "if (slots == NULL) {"),
        "reset": ("old_count = sh->vhost_count;", "old_count = 0;"),
        "early_publish": (
            "staged[count++] = slot;",
            "staged[count++] = slot; sh->vhost_count = count;",
        ),
        "label_overrun": ("slot->identity.len);", "slot->identity.len + 64);"),
        "signed_overflow": (
            "\n    drops = 0;\n",
            "\n    drops = 0; { volatile int bound = 2147483647; bound += 1; }\n",
        ),
        "borrow_label": (
            "slot->identity.data = (u_char *) (slot + 1);",
            "slot->identity.data = pending[i]->identity.data;",
        ),
    }
    if mutation:
        before, after = changes[mutation]
        if implementation.count(before) != 1:
            raise ValueError("mutation site drift: " + mutation)
        implementation = implementation.replace(before, after)
    output.mkdir(parents=True, exist_ok=True)
    generated = {"registry_types.h": types, "registry_impl.h": implementation}
    for name, content in generated.items():
        (output / name).write_text(content + "\n")
    binary = output / "test_stats_vhost_registry"
    command = [
        *shlex.split(os.environ.get("CC", "cc")),
        "-std=c11",
        "-D_POSIX_C_SOURCE=200809L",
        "-O0",
        "-g",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-pthread",
        *shlex.split(os.environ.get("UNIT_CFLAGS", "")),
        "-I" + str(output),
        str(ROOT / "ci/tests/unit/test_stats_vhost_registry.c"),
        "-o",
        str(binary),
    ]
    subprocess.run(command, check=True)
    inputs = [
        ROOT / "src/ngx_http_cache_turbo_module.h",
        ROOT / "src/ngx_http_cache_turbo_shm.c",
        Path(__file__),
        ROOT / "ci/tests/unit/test_stats_vhost_registry.c",
    ]
    manifest = {
        "compile": command,
        "mutation": mutation,
        "inputs": {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs},
        "generated": {
            k: hashlib.sha256((output / k).read_bytes()).hexdigest() for k in generated
        },
        "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "binary_size": binary.stat().st_size,
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print("compile:", shlex.join(command), flush=True)
    # A regression can block on a lock deliberately held across reload.
    # The binary has no descendants, so kill and reap it on timeout.
    subprocess.run([str(binary)], check=True, timeout=30)


if __name__ == "__main__":
    destination = os.environ.get("REGISTRY_TEST_OUT")
    if destination:
        run(Path(destination))
    else:
        with tempfile.TemporaryDirectory(
            prefix="cache-turbo-vhost-registry-"
        ) as directory:
            run(Path(directory))
