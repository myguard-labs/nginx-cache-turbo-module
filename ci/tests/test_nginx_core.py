"""Check the shared input before running it and keep stock builds independent."""

import shutil
import subprocess
from pathlib import Path

import pytest
from nginx_core_fixture import ROOT, TOOLS, verified_tools


@pytest.mark.parametrize("change", ["edit", "missing", "extra", "symlink"])
def test_shared_tree_must_match_exactly(tmp_path, monkeypatch, change):
    core = shutil.copytree(TOOLS.parent, tmp_path / "shared core")
    monkeypatch.setenv("CT_NGINX_CORE", str(core))
    patch = core / "patches/nginx-1.22.1-http2-order.patch"
    if change == "edit":
        patch.write_bytes(patch.read_bytes() + b"\n")
    elif change == "missing":
        (core / "tools/check_single_process_sigmask.py").unlink()
    elif change == "extra":
        (core / "tools/areas.py").touch()
    else:
        patch.unlink()
        patch.symlink_to(TOOLS.parent / patch.relative_to(core))
    with pytest.raises(ValueError, match="content mismatch|unexpected symlink"):
        verified_tools(tmp_path)


def test_snapshot_survives_checkout_edits(tmp_path, monkeypatch):
    core = shutil.copytree(TOOLS.parent, tmp_path / "shared core")
    monkeypatch.setenv("CT_NGINX_CORE", str(core))
    staged = verified_tools(tmp_path)
    for name in ("tools/legacy_tls_errors.py", "patches/nginx-1.22.1-peer-tls-errors.patch"):
        (core / name).write_bytes(b"edited")
        assert (staged.parent / name).read_bytes() == (TOOLS.parent / name).read_bytes()
    with pytest.raises(FileExistsError):
        verified_tools(tmp_path)


def test_incomplete_scan_is_refused(tmp_path, monkeypatch):
    core = shutil.copytree(TOOLS.parent, tmp_path / "shared core")
    monkeypatch.setenv("CT_NGINX_CORE", str(core))
    hidden = core / "extra"
    hidden.mkdir()
    (hidden / "unexpected").touch()
    iterdir = Path.iterdir

    def scan(path):
        if path == hidden:
            raise PermissionError("cannot scan extra")
        return iterdir(path)

    monkeypatch.setattr(Path, "iterdir", scan)
    with pytest.raises(PermissionError, match="cannot scan extra"):
        verified_tools(tmp_path)


@pytest.fixture(name="build")
def build_selector(tmp_path, monkeypatch):
    """Run the real build selector with a local source and no download or compiler."""
    monkeypatch.delenv("CT_NGINX_CORE", raising=False)
    monkeypatch.setenv("BUILD_ROOT", str(tmp_path))
    (tmp_path / ".github/scripts").mkdir(parents=True)
    (tmp_path / "ci/tools").mkdir(parents=True)
    for name in ("versions-env.sh", "nginx_core.py"):
        shutil.copy(ROOT / "ci/tools" / name, tmp_path / "ci/tools")
    (tmp_path / ".github/versions.env").write_text(
        "NGINX_MAINLINE=1.31.3\nLEGACY_NGINX_VERSION=1.22.1\n")
    (tmp_path / ".github/scripts/fetch-verify.sh").write_text("echo fetch\n")
    source = tmp_path / "nginx-1.31.3"
    (source / "src/other").mkdir(parents=True)
    configure = source / "configure"
    configure.write_text("#!/bin/sh\necho configured\n")
    configure.chmod(0o755)
    (tmp_path / "angie-1.31.3").symlink_to(source)

    def invoke(flavor="nginx", version="1.31.3", mode="configure"):
        return subprocess.run(
            ["bash", ROOT / "ci/tools/ci-build.sh", flavor, version, mode],
            cwd=tmp_path, text=True, capture_output=True, check=False,
        )

    return invoke, source


@pytest.mark.parametrize("version,mode", [("1.22.1", "debug"), ("1.31.3", "asan")])
def test_shared_build_fails_before_fetch_without_checkout(build, version, mode):
    invoke, _ = build
    result = invoke(version=version, mode=mode)
    assert result.returncode != 0
    assert "CT_NGINX_CORE" in result.stderr
    assert "fetch" not in result.stdout


@pytest.mark.parametrize("suffix", ["c", "h"])
def test_stock_reuse_rejects_even_a_partial_transform(build, suffix):
    invoke, source = build
    stock = invoke()
    assert stock.returncode == 0, stock.stderr
    assert "configured" in stock.stdout
    partial = source / f"src/other/partial.{suffix}"
    if suffix == "h":
        partial.symlink_to(source / "header")
    partial.write_text("ngx_single_wait_masked = 1;\n")
    dirty = invoke()
    assert dirty.returncode != 0
    assert "use a separate BUILD_ROOT" in dirty.stderr
    assert "configured" not in dirty.stdout
    angie = invoke(flavor="angie")
    assert angie.returncode == 0, angie.stderr
    assert "configured" in angie.stdout


def test_stock_source_scan_error_stops_build(build):
    invoke, source = build
    (source / "src").rename(source / "absent")
    result = invoke()
    assert result.returncode != 0
    assert "configured" not in result.stdout


def test_stock_scan_ignores_linked_directories(build):
    invoke, source = build
    other = source.parent / "asan"
    other.mkdir()
    (other / "patched.c").write_text("ngx_single_wait_masked = 1;\n")
    (source / "src/other/linked").symlink_to(other, target_is_directory=True)
    result = invoke()
    assert result.returncode == 0, result.stderr
    assert "configured" in result.stdout


def test_stock_scan_refuses_unreadable_source(build):
    invoke, source = build
    (source / "src/other/missing.h").symlink_to(source / "absent")
    result = invoke()
    assert result.returncode != 0
    assert "configured" not in result.stdout
