#!/usr/bin/env python3
"""Compile actual configuration parser/collector functions with bounded seams."""

import hashlib
import json
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def production_functions():
    source = ROOT / "src/ngx_http_cache_turbo_conf.c"
    text = source.read_text()
    snippets = []
    marker = "static ngx_uint_t\nngx_http_cache_turbo_utf8_valid("
    start = text.index(marker)
    end = text.index("\n}", start) + 2
    line = text[:start].count("\n") + 1
    snippets.append(f'#line {line} "{source}"\n' + text[start:end])
    for name in ("vhost_collect", "vhost", "zone_option", "zone"):
        marker = "\nngx_http_cache_turbo_" + name + "("
        start = text.index(marker) + 1
        end = text.index("\n}", start) + 2
        line = text[:start].count("\n") + 1
        snippets.append(
            f'#line {line - 1} "{source}"\n' + "static char *\n" + text[start:end]
        )
    module = ROOT / "src/ngx_http_cache_turbo_module.c"
    module_text = module.read_text()
    start = module_text.index("static void *\nngx_http_cache_turbo_create_srv_conf(")
    end = module_text.index("\n}", start) + 2
    line = module_text[:start].count("\n") + 1
    snippets.append(f'#line {line} "{module}"\n' + module_text[start:end])
    generated = "\n\n".join(snippets) + "\n"
    return generated, source, module


def run(output):
    output = output.resolve()
    generated, source, module = production_functions()
    mutation = os.environ.get("VHOST_CONFIG_MUTATION", "")
    changes = {
        "upperbound": ("capacity > 1024", "capacity > 2048"),
        "disabled0": ("z->vhost_capacity == 0", "0"),
        "explicit_flag": ("ctx->vhost_capacity_implicit = 0;", "(void) 0;"),
        "variable": (
            "ngx_strlchr(value[1].data, value[1].data + value[1].len, '$') != NULL",
            "((void) ngx_strlchr(value[1].data, value[1].data + value[1].len, '$'), 0)",
        ),
        "utf8": ("cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)", "0"),
        "canonical": (
            "binding->identity = identity;",
            "binding->identity = scf->vhost_override;",
        ),
    }
    if mutation:
        old, new = changes[mutation]
        assert generated.count(old) == 1
        generated = generated.replace(old, new)
    output.mkdir(parents=True, exist_ok=True)
    (output / "vhost_config_impl.h").write_text(generated)
    binary = output / "test_stats_vhost_config"
    command = [
        *shlex.split(os.environ.get("CC", "cc")),
        "-std=c11",
        "-O0",
        "-g",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wno-unused-parameter",
        *shlex.split(os.environ.get("UNIT_CFLAGS", "")),
        "-I" + str(output),
        str(ROOT / "ci/tests/unit/test_stats_vhost_config.c"),
        "-o",
        str(binary),
    ]
    subprocess.run(command, check=True)
    metadata = {
        "source": str(source),
        "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "mutation": mutation,
        "compile": command,
        "binary_size": binary.stat().st_size,
        "binary_mtime_ns": binary.stat().st_mtime_ns,
        "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
    }
    metadata["inputs"] = {
        str(path): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in (
            source,
            module,
            ROOT / "src/ngx_http_cache_turbo_module.h",
            Path(__file__),
            ROOT / "ci/tests/unit/test_stats_vhost_config.c",
        )
    }
    metadata["generated_sha256"] = hashlib.sha256(generated.encode()).hexdigest()
    metadata["compile"] = command
    (output / "manifest.json").write_text(json.dumps(metadata, indent=2) + "\n")
    subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    os.environ.pop("OPENROUTER_API_KEY", None)
    destination = os.environ.get("VHOST_CONFIG_TEST_OUT")
    if destination:
        run(Path(destination))
    else:
        with tempfile.TemporaryDirectory(
            prefix="cache-turbo-vhost-config-"
        ) as directory:
            run(Path(directory))
