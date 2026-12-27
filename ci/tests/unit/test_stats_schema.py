#!/usr/bin/env python3
"""Compile the shipped renderer and compare it to the frozen independent contract."""
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "ci/tools"))
from stats_crawler_cases import crawler_exposition, crawler_values


def run(output: Path) -> None:
    output = output.resolve()
    contract = json.loads((ROOT / "ci/tests/stats-contract.json").read_text())
    module = (ROOT / "src/ngx_http_cache_turbo_module.h").read_text()
    shm = (ROOT / "src/ngx_http_cache_turbo_shm.c").read_text()
    end = module.index("} ngx_http_cache_turbo_stats_t;") + len("} ngx_http_cache_turbo_stats_t;")
    start = module.rindex("typedef struct {", 0, end)
    struct = module[start:end]
    state_start = shm.index("const char *\nngx_http_cache_turbo_shm_breaker_state_str(")
    state_end = shm.index("\n}", state_start) + 2
    constants = "\n".join(re.findall(
        r"^#define NGX_HTTP_CACHE_TURBO_BREAKER_(?:CLOSED|OPEN|HALF_OPEN)\s+\d+.*$",
        module, re.MULTILINE))
    shim = '''#include <pthread.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <time.h>
typedef unsigned char u_char;
typedef uintptr_t ngx_atomic_uint_t;
typedef volatile uintptr_t ngx_atomic_t;
typedef uintptr_t ngx_uint_t;
typedef uintptr_t ngx_msec_t;
typedef intptr_t ngx_int_t;
typedef intptr_t ngx_flag_t;
typedef int ngx_pid_t;
typedef struct { size_t len; u_char *data; } ngx_str_t;
#define NGX_OK 0
#define NGX_ERROR -1
#define NGX_ATOMIC_T_LEN 20
#define NGX_TIME_T_LEN 20
#define ngx_string(s) {sizeof(s) - 1, (u_char *) s}
#define ngx_null_string {0, NULL}
#define ngx_memcpy memcpy
#define ngx_strlen strlen
'''
    for macro in ("NGX_HTTP_CACHE_TURBO_BREAKER_STATE_BITS",
                  "NGX_HTTP_CACHE_TURBO_BREAKER_STATE_MASK",
                  "ngx_http_cache_turbo_brk_state"):
        module_lines = module.splitlines(keepends=True)
        index = next(i for i, line in enumerate(module_lines)
                     if re.match(r"#define " + macro + r"\b", line))
        while True:
            definition = module_lines[index]
            shim += definition
            if not definition.rstrip().endswith("\\"):
                break
            index += 1
    registry_start = module.index("/* Fixed backend reasons;")
    registry_end = module.index("} ngx_http_cache_turbo_vhost_slot_t;", registry_start)
    registry_end += len("} ngx_http_cache_turbo_vhost_slot_t;")
    shim += module[registry_start:registry_end] + "\n"
    shim += constants + "\n" + struct + "\n" + shm[state_start:state_end] + "\n"
    shim += "static void seed_stats(ngx_http_cache_turbo_stats_t *st, int maximum) {\n"
    for i, key in enumerate(contract["json_keys"][:-1]):
        shim += f"st->{key} = maximum ? (ngx_atomic_uint_t) -1 : {i + 1};\n"
    shim += "}\n"
    (output / "stats_test_types.h").write_text(shim)
    binary = output / "test_stats_schema"
    # A replacement renderer header in the output directory is compiled only
    # under an explicit mutation switch; a header retained there from an
    # earlier mutation run must never shadow the current source renderer.
    mutation = os.environ.get("STATS_SCHEMA_MUTATION") == "1"
    header = output / "ngx_http_cache_turbo_stats_schema.h"
    if mutation and not header.exists():
        raise SystemExit(f"STATS_SCHEMA_MUTATION=1 needs {header}")
    if not mutation:
        header = ROOT / "src/ngx_http_cache_turbo_stats_schema.h"
    includes = ["-I" + str(output), "-I" + str(ROOT / "src")]
    command = shlex.split(os.environ.get("CC", "cc")) + [
        "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
        *shlex.split(os.environ.get("UNIT_CFLAGS", "")),
        *(["--coverage"] if os.environ.get("COVERAGE") == "1" else []),
        *(includes if mutation else includes[::-1]),
        str(ROOT / "ci/tests/unit/test_stats_schema.c"), "-o", str(binary)]
    inputs = [ROOT / "src/ngx_http_cache_turbo_module.h", ROOT / "src/ngx_http_cache_turbo_shm.c",
              ROOT / "ci/tests/stats-contract.json", ROOT / "ci/tests/unit/test_stats_schema.c",
              Path(__file__), header, output / "stats_test_types.h",
              ROOT / "src/ngx_http_cache_turbo_crawl_stats.h",
              ROOT / "ci/tools/stats_crawler_cases.py"]
    manifest = {"inputs": {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs},
                "compile": command}
    print("compile:", shlex.join(command), flush=True)
    subprocess.run(command, check=True)
    info = binary.stat()
    print(f"binary={binary} mtime_ns={info.st_mtime_ns} size={info.st_size}", flush=True)
    manifest["binary"] = {"path": str(binary), "mtime_ns": info.st_mtime_ns,
                          "size": info.st_size, "sha256": hashlib.sha256(binary.read_bytes()).hexdigest()}
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    assert [f["labels"] for f in contract["vhost_registry"]["families"]] == [
        ["zone"], ["zone", "vhost", "result"], ["zone", "vhost", "backend", "reason"],
        ["zone", "vhost"]]
    labels = ("", "main", "a-b.c_1", 'a"b', "a\\b", "a\nb", '"\\\n' * 1024)
    cases = [(mode, label, 0) for mode in
             ("sequence", "max", "min", "state0", "state1", "state2", "state3") for label in labels]
    cases += [(mode, label, count) for count in (1, 64, 1024)
              for mode in ("zero", "sequence", "max")
              for label in ("", "main", "__controls255", "__escape255")]
    measurements = []
    for mode, label, count in cases:
        result = subprocess.run([str(binary), mode, label, str(count)], check=False,
                                capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        budgets = [list(map(int, line.split()[1:])) for line in result.stderr.splitlines()
                   if line.startswith("STATS_BUDGET ")]
        assert len(budgets) == 2, "JSON and Prometheus budgets not measured"
        measurements.append({"mode": mode, "label": label, "count": count, "budgets": budgets})
        body, prometheus = result.stdout.split("\n", 1)
        values = json.loads(body)
        assert list(values) == contract["json_keys"] + contract["vhost_registry"]["json_keys"] + ["crawler"], \
            "JSON descriptor names/order/count changed"
        expected: str | int
        for i, key in enumerate(contract["json_keys"]):
            if key == "breaker_state":
                state = int(mode[-1]) if mode.startswith("state") else 2
                expected = ("closed", "open", "half-open", "unknown")[state]
            elif key == "lock_ttl":
                expected = -(2**63) if mode == "min" else 2**63 - 1
            else:
                expected = 2**64 - 1 if mode == "max" else i + 1
            assert type(values[key]) is type(expected) and values[key] == expected, \
                f"JSON value/type changed: {key}"
        registry = contract["vhost_registry"]
        assert values["vhost_registry_drops"] == (2**64 - 1 if mode == "max" and count else count)
        assert isinstance(values["vhosts"], list), "vhosts must render as a JSON array"
        assert len(values["vhosts"]) == count
        vlabel = {"__controls255": "\x01" * 255, "__escape255": '"' * 255}.get(label, label)
        for slot_index, slot in enumerate(values["vhosts"]):
            assert list(slot) == registry["slot_keys"]
            assert slot["vhost"] == (f"main-{slot_index:04d}" if count > 1 and label == "main" else vlabel)
            expected_values = [0 if mode == "zero" else 2**64 - 1 if mode == "max"
                               else slot_index * 100 + k + 1 for k in range(17)]
            assert list(slot["requests"]) == registry["requests"]
            assert list(slot["requests"].values()) == expected_values[:2]
            assert list(slot["backend_errors"]) == list(registry["backend_errors"])
            offset = 2
            for backend, reasons in registry["backend_errors"].items():
                assert list(slot["backend_errors"][backend]) == reasons
                assert list(slot["backend_errors"][backend].values()) == expected_values[offset:offset + len(reasons)]
                offset += len(reasons)
            assert slot["key_nodes_created"] == expected_values[16]
        crawler = crawler_values(contract, 2**64 - 1)
        if mode != "max":
            crawler["runs"] = {name: i for i, name in enumerate(crawler["runs"], 1)}
            for i, key in enumerate(list(crawler)[1:], 7):
                crawler[key] = i
        assert values["crawler"] == crawler, "crawler snapshot value or field changed"
        expected_json = values | {"crawler": crawler}
        assert body == json.dumps(expected_json, separators=(",", ":")), "JSON bytes changed"
        escaped = label.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
        lines: list[str] = []
        for family in contract["prometheus_families"]:
            name = family["name"]
            key = name.removeprefix("cache_turbo_").removesuffix("_total")
            if key == "regen_cost_ms":
                key = "cost_ms"
            elif key == "zone_alloc_failures":
                key = "alloc_failures"
            value = values[key] if key != "breaker_state" else state
            lines.extend((f"# HELP {name} {family['help']}\n",
                          f"# TYPE {name} {family['type']}\n",
                          f'{name}{{zone="{escaped}"}} {value}\n'))
        def esc(text: str) -> str:
            return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
        for f, family in enumerate(registry["families"]):
            name = family["name"]
            lines.extend((f"# HELP {name} {family['help']}\n",
                          f"# TYPE {name} {family['type']}\n"))
            if f == 0:
                lines.append(f'{name}{{zone="{escaped}"}} {values["vhost_registry_drops"]}\n')
                continue
            for slot in values["vhosts"]:
                prefix = f'{name}{{zone="{escaped}",vhost="{esc(slot["vhost"])}"'
                if f == 3:
                    lines.append(f'{prefix}}} {slot["key_nodes_created"]}\n')
                elif f == 1:
                    for result_name, value in slot["requests"].items():
                        lines.append(f'{prefix},result="{result_name}"}} {value}\n')
                else:
                    for backend, reasons in slot["backend_errors"].items():
                        for reason, value in reasons.items():
                            lines.append(f'{prefix},backend="{backend}",reason="{reason}"}} {value}\n')
        lines.extend(crawler_exposition(contract, crawler))
        assert prometheus == "".join(lines), "Prometheus descriptor bytes/value/escaping changed"
    (output / "budgets.json").write_text(json.dumps(measurements, indent=2) + "\n")
    print(f"stats-schema: {len(cases)} cases passed; legacy + registry contract, 0/1/64/1024 slots, max/min, escaping, short/overflow bounds")


if __name__ == "__main__":
    # An explicit output path retains candidate binaries for mutation evidence.
    destination = os.environ.get("STATS_TEST_OUT")
    if destination:
        target = Path(destination)
        target.mkdir(parents=True, exist_ok=True)
        run(target)
    else:
        with tempfile.TemporaryDirectory(prefix="cache-turbo-stats-schema-") as directory:
            run(Path(directory))
