#!/usr/bin/env python3
"""Build and execute the shipped pure selector without an nginx dependency."""
import hashlib
import json
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(output: Path) -> None:
    binary = output / "test_stats_negotiate"
    inputs = [ROOT / "src/ngx_http_cache_turbo_negotiate.h",
              ROOT / "ci/tests/unit/test_stats_negotiate.c", Path(__file__).resolve()]
    env = os.environ.copy()
    env.pop("OPENROUTER_API_KEY", None)
    command = [*shlex.split(env.get("CC", "cc")),
               "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
               *shlex.split(env.get("CFLAGS", "")),
               *shlex.split(env.get("UNIT_CFLAGS", "")),
               *(["--coverage"] if env.get("COVERAGE") == "1" else []),
               "-I" + str(ROOT / "src"), str(inputs[1]), "-o", str(binary),
               *shlex.split(env.get("LDFLAGS", ""))]
    manifest = {"inputs": {str(p): digest(p) for p in inputs}, "compile": command}
    print("compile:", shlex.join(command), flush=True)
    subprocess.run(command, check=True, env=env)
    manifest["binary"] = {"path": str(binary), "sha256": digest(binary)}
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"binary={binary} sha256={digest(binary)}", flush=True)
    subprocess.run([str(binary), *shlex.split(env.get("STATS_NEGOTIATE_CASE", ""))],
                   check=True, env=env)


if __name__ == "__main__":
    destination = os.environ.get("STATS_NEGOTIATE_TEST_OUT")
    if destination:
        target = Path(destination).resolve()
        target.mkdir(parents=True, exist_ok=True)
        run(target)
    else:
        with tempfile.TemporaryDirectory(prefix="cache-turbo-stats-negotiate-") as directory:
            run(Path(directory))
