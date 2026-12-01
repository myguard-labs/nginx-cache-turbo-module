# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""coverage.sh capture preflight: capture-path safety and BLOB_CC default."""

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
from test_coverage_capture import (  # noqa: F401  (wrapper_fixture is a fixture)
    run_retained_wrapper,
    wrapper_fixture,
    wrapper_plan,
)

# coverage.sh's capture-path gate (nginx configure re-parses CC unquoted).
SHELL_SAFE = re.compile(r"[A-Za-z0-9_@%+=:,./-]+")


@pytest.fixture
def capture_parent():
    """A fixture-owned capture parent whose full path passes the shell gate.

    tmp_path inherits --basetemp, which may itself need quoting; the plan and
    other test files stay under tmp_path.
    """
    root = tempfile.gettempdir()
    if not SHELL_SAFE.fullmatch(root):
        pytest.skip("the temporary directory itself needs shell quoting")
    parent = Path(tempfile.mkdtemp(prefix="ct-capture-", dir=root))
    assert SHELL_SAFE.fullmatch(str(parent)), parent
    yield parent
    shutil.rmtree(parent)


def run_wrapper(root, env, capture_dir):
    env = dict(env, CT_COVERAGE_PLAN=str(root.parent / "plan.json"),
               CT_COVERAGE_CAPTURE=str(capture_dir))
    return subprocess.run(
        ["bash", "ci/tools/coverage.sh", "nginx", "1.31.3"],
        cwd=root, env=env, capture_output=True, text=True, check=False,
    )


@pytest.mark.parametrize(
    "name",
    ["captured dir", "captured\tdir", "cap$HOME", "cap;true", "cap'q", 'cap"q',
     "cap`id`", "cap*", "cap(x)", "cap&x", "cap|x", "cap\\x", "capé"],
    ids=["space", "tab", "dollar", "semicolon", "squote", "dquote", "backtick",
         "glob", "paren", "amp", "pipe", "backslash", "non-ascii"],
)
def test_capture_dir_needing_shell_quoting_rejected_before_start(
    wrapper_fixture, capture_parent, name  # noqa: F811
):
    root, env, events, _reports = wrapper_fixture
    # Only the capture directory's own name needs quoting.
    capture_dir = capture_parent / name
    done = run_wrapper(root, env, capture_dir)
    assert done.returncode == 2, done.stderr
    assert "capture directory must not need shell quoting" in done.stderr
    assert not events.exists()
    assert not os.path.lexists(capture_dir)


def test_safe_capture_dir_characters_accepted(
    wrapper_fixture, capture_parent  # noqa: F811
):
    root, env, _events, _reports = wrapper_fixture
    capture_dir = capture_parent / "cap_1.0-x+y=z,a:b@c%d"
    done = run_wrapper(root, env, capture_dir)
    assert done.returncode == 0, done.stderr
    assert (capture_dir / "bin/compiler").exists()


@pytest.mark.parametrize("blob_cc", [None, ""], ids=["unset", "empty"])
def test_blob_cc_unset_or_empty_defaults_to_clang(
    wrapper_fixture, tmp_path, capture_parent, blob_cc  # noqa: F811
):
    root, env, _events, _reports = wrapper_fixture
    binaries = tmp_path / "default-compiler"
    binaries.mkdir()
    clang = binaries / "clang"
    clang.write_text("#!/bin/sh\nexit 0\n")
    clang.chmod(0o700)
    env["PATH"] = str(binaries) + ":" + env["PATH"]
    env.pop("BLOB_CC")
    if blob_cc is not None:
        env["BLOB_CC"] = blob_cc
    done = run_retained_wrapper(
        wrapper_fixture, tmp_path, wrapper_plan(root, env), capture_parent
    )
    assert done.returncode == 0, done.stderr
    assert "available BLOB compiler" not in done.stderr


def test_blob_cc_nonempty_unavailable_still_rejected(
    wrapper_fixture, tmp_path, capture_parent  # noqa: F811
):
    root, env, _events, _reports = wrapper_fixture
    env["BLOB_CC"] = str(tmp_path / "unavailable-compiler")
    done = run_retained_wrapper(
        wrapper_fixture, tmp_path, wrapper_plan(root, env), capture_parent
    )
    assert done.returncode != 0
    assert "available BLOB compiler" in done.stderr
