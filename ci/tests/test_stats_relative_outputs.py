"""Exercise fixture output paths from a caller's working directory."""

import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
RUNNERS = [
    ("test_stats_capacity.py", "CAPACITY_TEST_OUT"),
    ("test_stats_schema.py", "STATS_TEST_OUT"),
    ("test_stats_vhost_cache.py", "VHOST_CACHE_TEST_OUT"),
    ("test_stats_vhost_config.py", "VHOST_CONFIG_TEST_OUT"),
    ("test_stats_vhost_registry.py", "REGISTRY_TEST_OUT"),
]


@pytest.mark.parametrize("script,variable", RUNNERS)
@pytest.mark.parametrize("kind", ["absolute", "relative", "spaces", "current"])
def test_unit_runner_output(tmp_path, script, variable, kind):
    destination = tmp_path / "output" if kind == "absolute" else Path(
        "." if kind == "current" else "output with spaces" if kind == "spaces" else "output"
    )
    env = os.environ.copy()
    env[variable] = str(destination)
    result = subprocess.run(
        [sys.executable, str(ROOT / "ci/tests/unit" / script)],
        cwd=tmp_path, env=env, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert (tmp_path / destination / script.removesuffix(".py")).is_file()


@pytest.mark.parametrize("kind", ["absolute", "relative", "spaces"])
def test_registry_prefix(tmp_path, monkeypatch, kind):
    spec = importlib.util.spec_from_file_location(
        "registry_fixture", ROOT / "ci/tests/test_stats_vhost_registry.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.chdir(tmp_path)
    output = tmp_path / "output" if kind == "absolute" else Path(
        "output with spaces" if kind == "spaces" else "output"
    )
    output.mkdir()
    server = module.Server(SimpleNamespace(
        output=output, testkit_module=Path("testkit.so"), module=Path("module.so"),
        require_pool_retirement_log=False,
    ), "fixture")
    assert server.root.is_absolute()
    assert server.root == (tmp_path / output / "fixture").resolve()
    assert server.config.is_absolute()
    server.tls = True
    server.configure(["example.test"], 1)
    config = server.config.read_text()
    assert f'pid "{server.root}/nginx.pid";' in config
    assert f'ssl_certificate "{server.root}/cert.pem";' in config
    assert f'ssl_certificate_key "{server.root}/key.pem";' in config
    # main() hands Path arguments; load_module is quoted and absolute.
    for name in ("testkit.so", "module.so"):
        assert f'load_module "{tmp_path.resolve() / name}";' in config
