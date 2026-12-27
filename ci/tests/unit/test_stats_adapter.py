#!/usr/bin/env python3
"""Build the actual admin selection/framing seam with a minimal nginx shim."""
import hashlib
import json
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(output: Path) -> None:
    names = ["src/ngx_http_cache_turbo_admin.c", "src/ngx_http_cache_turbo_module.h",
             "src/ngx_http_cache_turbo_shm.c", "src/ngx_http_cache_turbo_stats_schema.h",
             "src/ngx_http_cache_turbo_negotiate.h", "ci/tests/unit/test_stats_adapter.c",
             "ci/tests/unit/test_stats_adapter.py", "src/ngx_http_cache_turbo_crawl_stats.h"]
    inputs = [ROOT / name for name in names]
    if os.environ.get("STATS_ADAPTER_ADMIN_SOURCE"):
        inputs[0] = Path(os.environ["STATS_ADAPTER_ADMIN_SOURCE"]).resolve()
    module, shm, admin = inputs[1].read_text(), inputs[2].read_text(), inputs[0].read_text()
    end = module.index("} ngx_http_cache_turbo_stats_t;") + len("} ngx_http_cache_turbo_stats_t;")
    start = module.rindex("typedef struct {", 0, end)
    constants = "\n".join(re.findall(
        r"^#define NGX_HTTP_CACHE_TURBO_BREAKER_(?:CLOSED|OPEN|HALF_OPEN)\s+\d+.*$",
        module, re.MULTILINE))
    macros = ""
    lines = module.splitlines(keepends=True)
    for macro in ("NGX_HTTP_CACHE_TURBO_BREAKER_STATE_BITS",
                  "NGX_HTTP_CACHE_TURBO_BREAKER_STATE_MASK", "ngx_http_cache_turbo_brk_state"):
        index = next(i for i, line in enumerate(lines)
                     if re.match(r"#define " + macro + r"\b", line))
        while True:
            macros += lines[index]
            if not lines[index].rstrip().endswith("\\"):
                break
            index += 1
    state_start = shm.index("const char *\nngx_http_cache_turbo_shm_breaker_state_str(")
    state_end = shm.index("\n}", state_start) + 2
    registry_start = module.index("/* Fixed backend reasons;")
    registry_end = module.index("} ngx_http_cache_turbo_vhost_slot_t;", registry_start)
    registry_end += len("} ngx_http_cache_turbo_vhost_slot_t;")
    (output / "stats_adapter_types.h").write_text(
        module[registry_start:registry_end] + "\n" + constants + "\n" + macros + module[start:end] + "\n" + shm[state_start:state_end])
    # Extract complete contiguous production functions, never a replacement.
    start = admin.index("static ct_stats_format_t\nngx_http_cache_turbo_admin_stats_select(")
    end = admin.index("\n\n/* GET  -> JSON stats", start)
    (output / "stats_adapter_impl.h").write_text(
        f'#line {admin.count(chr(10), 0, start) + 1} {json.dumps(str(inputs[0]))}\n' + admin[start:end])
    send_source = Path(os.environ.get("STATS_ADAPTER_MODULE_SOURCE",
                                     ROOT / "src/ngx_http_cache_turbo_module.c")).resolve()
    module_c = send_source.read_text()
    send_start = module_c.index("ngx_int_t\nngx_http_cache_turbo_send_body(")
    send_end = module_c.index("\n\n/* ----- warm", send_start)
    (output / "stats_adapter_send.h").write_text(
        f'#line {module_c.count(chr(10), 0, send_start) + 1} '
        f'{json.dumps(str(send_source))}\n' + module_c[send_start:send_end])
    inputs.append(send_source)
    env = os.environ.copy()
    env.pop("OPENROUTER_API_KEY", None)
    binary = output / "test_stats_adapter"
    command = [*shlex.split(env.get("CC", "cc")), "-std=c11", "-O2", "-g",
               "-Wall", "-Wextra", "-Werror", *shlex.split(env.get("CFLAGS", "")),
               *shlex.split(env.get("UNIT_CFLAGS", "")),
               *(["--coverage"] if env.get("COVERAGE") == "1" else []),
               "-I" + str(output), "-I" + str(ROOT / "src"), str(inputs[5]),
               "-o", str(binary), *shlex.split(env.get("LDFLAGS", ""))]
    manifest = {"inputs": {str(p): digest(p) for p in inputs}, "compile": command,
                "generated": {str(p): digest(p) for p in output.glob("*.h")}}
    print("compile:", shlex.join(command), flush=True)
    subprocess.run(command, check=True, env=env)
    manifest["binary"] = {"path": str(binary), "sha256": digest(binary),
                          "mtime_ns": binary.stat().st_mtime_ns, "size": binary.stat().st_size}
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    subprocess.run([str(binary), *shlex.split(env.get("STATS_ADAPTER_CASE", ""))],
                   check=True, env=env)


if __name__ == "__main__":
    destination = os.environ.get("STATS_ADAPTER_TEST_OUT")
    if destination:
        target = Path(destination).resolve()
        target.mkdir(parents=True, exist_ok=True)
        run(target)
    else:
        with tempfile.TemporaryDirectory(prefix="cache-turbo-stats-adapter-") as directory:
            run(Path(directory))
