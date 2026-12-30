#!/usr/bin/env python3
"""Tests for the pre-commit test selector and its map-completeness lint (CI-P4).

The selector (ci/tools/precommit-tests.sh) must run ONLY the tests the reviewed
map names for the changed paths, SKIP loudly when a needed build is missing
(and fail under PRECOMMIT_TESTS=require), and never fall back to a whole suite.
The lint (ci/tools/lint-precommit-map.py) must fail when a src/*.c has no row.

Selector cases run against a throwaway repo root (PRECOMMIT_ROOT) with a
purpose-built map whose commands just echo a marker, so "ran / did not run" is
observable without any build. Real-map cases use --dry-run only.
"""

import ast
import builtins
import contextlib
import fnmatch
import io
import os
import pathlib
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from typing import ClassVar
from unittest import mock

import yaml

REPO = pathlib.Path(__file__).resolve().parent.parent.parent
SELECTOR = REPO / "ci" / "tools" / "precommit-tests.sh"
sys.path[:0] = [str(REPO / "ci/tools"), str(REPO / "ci/linter")]
import port_bands
import workflow_policy

LINT = REPO / "ci" / "tools" / "lint-precommit-map.py"
REAL_MAP = REPO / "ci" / "tools" / "precommit-test-map.tsv"


# Repository-location variables a git hook exports: a test that runs git in a
# scratch repo must never inherit them (a commit-time run would stage the
# scratch files into the real index).
GIT_LOCATION_VARS = ("GIT_INDEX_FILE", "GIT_DIR", "GIT_WORK_TREE", "GIT_PREFIX",
                     "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                     "GIT_COMMON_DIR", "GIT_NAMESPACE")


def clean_git_env():
    return {k: v for k, v in os.environ.items() if k not in GIT_LOCATION_VARS}


def sh(*args, root=None, env=None, cwd=None):
    e = clean_git_env()
    e.pop("PRECOMMIT_TESTS", None)
    # Unset by default: an explicit override is fail-closed (tested below).
    e.pop("PRECOMMIT_BUILD_DIR", None)
    # Host overrides would change the shard plan under test.
    e.pop("PRECOMMIT_TEST_PORT", None)
    e.pop("PRECOMMIT_TEST_SHARDS", None)
    if root is not None:
        e["PRECOMMIT_ROOT"] = str(root)
    e.update(env or {})
    return subprocess.run(
        ["bash", str(SELECTOR), *args],
        capture_output=True, text=True, env=e, cwd=cwd, check=False,
    )


class FakeRepo(unittest.TestCase):
    MAP = (
        "# comment\n"
        "src/a.c\tnone\techo RAN-A\n"
        "src/b.c\tnone\techo RAN-B\n"
        "src/a.c|src/b.c\tnone\techo RAN-SHARED\n"
        "src/needs_build.c\tbuild\techo RAN-BUILD\n"
        "ci/linter/*\tnone\techo RAN-LINTER\n"
        "src/bad.c\tnone\tfalse\n"
    )

    def setUp(self):
        # unittest cleanups span setUp and the test; a with block cannot.  # pylint: disable=R1732
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.root = pathlib.Path(self._td.name)
        (self.root / "map.tsv").write_text(self.MAP)

    def run_sel(self, *files, **kw):
        return sh("--map", str(self.root / "map.tsv"), "--files", *files,
                  root=self.root, **kw)

    def test_mapped_runs_only_its_rows(self):
        r = self.run_sel("src/a.c")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("RAN-A", r.stdout)
        self.assertIn("RAN-SHARED", r.stdout)
        self.assertNotIn("RAN-B", r.stdout)
        self.assertNotIn("RAN-LINTER", r.stdout)

    def test_duplicate_selection_runs_once(self):
        r = self.run_sel("src/a.c", "src/b.c")
        self.assertEqual(r.stdout.count("RAN-SHARED"), 2)  # RUN line + echo, not 4
        self.assertEqual(r.stdout.count("RAN-A"), 2)

    def test_glob_directory_row(self):
        r = self.run_sel("ci/linter/lint-c.sh")
        self.assertIn("RAN-LINTER", r.stdout)
        self.assertNotIn("RAN-A", r.stdout)

    def test_docs_only_runs_nothing(self):
        r = self.run_sel("README.md", "docs/x.md", ".github/workflows/ci.yml")
        self.assertEqual(r.returncode, 0)
        self.assertIn("nothing to run", r.stdout)
        self.assertNotIn("RAN-", r.stdout)

    def test_unmapped_src_falls_back_to_make_check_only(self):
        r = sh("--map", str(self.root / "map.tsv"), "--dry-run",
               "--files", "src/never_mapped.c", root=self.root)
        self.assertEqual(r.returncode, 0, r.stderr)
        plan = [ln for ln in r.stdout.splitlines() if ln.startswith("PLAN")]
        self.assertEqual(plan, ["PLAN [build] @make-check"])

    def test_missing_build_is_loud_skip(self):
        r = self.run_sel("src/needs_build.c")
        self.assertEqual(r.returncode, 0)
        self.assertNotIn("RAN-BUILD", r.stdout)
        self.assertIn("SKIP", r.stderr)
        self.assertIn("NOT RUN", r.stderr)
        self.assertIn("coverage NOT provided", r.stderr)

    def test_missing_build_require_fails(self):
        r = self.run_sel("src/needs_build.c", env={"PRECOMMIT_TESTS": "require"})
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("RAN-BUILD", r.stdout)
        self.assertIn("PRECOMMIT_TESTS=require", r.stderr)

    def test_present_build_runs_build_row(self):
        d = self.root / ".build" / "nginx-9.9.9" / "objs"
        d.mkdir(parents=True)
        nginx = d / "nginx"
        nginx.write_text("#!/bin/sh\n")
        nginx.chmod(0o755)
        r = self.run_sel("src/needs_build.c", env={"PRECOMMIT_TESTS": "require"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("RAN-BUILD", r.stdout)

    def test_explicit_empty_build_dir_is_usage_error(self):
        r = self.run_sel("src/needs_build.c", env={"PRECOMMIT_BUILD_DIR": ""})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("set but empty", r.stderr)
        self.assertNotIn("RAN-BUILD", r.stdout)

    def test_explicit_missing_build_dir_is_usage_error(self):
        r = self.run_sel("src/needs_build.c",
                         env={"PRECOMMIT_BUILD_DIR": str(self.root / "nope")})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("not a directory", r.stderr)

    def test_explicit_file_build_dir_is_usage_error(self):
        f = self.root / "plainfile"
        f.write_text("x")
        r = self.run_sel("src/needs_build.c", env={"PRECOMMIT_BUILD_DIR": str(f)})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("not a directory", r.stderr)

    def test_explicit_valid_build_dir_runs(self):
        d = self.root / "elsewhere" / "nginx-9.9.9" / "objs"
        d.mkdir(parents=True)
        (d / "nginx").write_text("#!/bin/sh\n")
        (d / "nginx").chmod(0o755)
        r = self.run_sel("src/needs_build.c",
                         env={"PRECOMMIT_BUILD_DIR": str(self.root / "elsewhere")})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("RAN-BUILD", r.stdout)
        self.assertNotIn("SKIP", r.stderr)

    def test_explicit_dir_without_build_fails_in_auto(self):
        scratch = self.root / "scratch"
        scratch.mkdir()
        r = self.run_sel("src/needs_build.c", env={"PRECOMMIT_BUILD_DIR": str(scratch)})
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertNotIn("RAN-BUILD", r.stdout)
        self.assertIn("FAIL (explicit PRECOMMIT_BUILD_DIR)", r.stderr)
        self.assertNotIn("*** SKIP ***", r.stderr)

    def test_explicit_dir_without_build_does_not_fail_none_rows(self):
        scratch = self.root / "scratch"
        scratch.mkdir()
        r = self.run_sel("src/a.c", env={"PRECOMMIT_BUILD_DIR": str(scratch)})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("RAN-A", r.stdout)

    def test_unset_build_dir_without_build_stays_loud_skip(self):
        r = self.run_sel("src/needs_build.c")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("*** SKIP ***", r.stderr)

    def test_off_precedes_explicit_empty_build_dir(self):
        r = self.run_sel("src/needs_build.c",
                         env={"PRECOMMIT_TESTS": "off", "PRECOMMIT_BUILD_DIR": ""})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("RAN-BUILD", r.stdout)

    def test_relative_build_dir_is_made_absolute(self):
        # Rows run after `cd $ROOT`: a relative override resolved there points
        # at the wrong tree (or none). Run from a cwd that is not the root.
        work = self.root / "work"
        objs = work / "rel" / "nginx-9.9.9" / "objs"
        objs.mkdir(parents=True)
        (objs / "nginx").write_text("#!/bin/sh\n")
        (objs / "nginx").chmod(0o755)
        (self.root / "abs.tsv").write_text(
            'src/needs_build.c\tbuild\techo OBJS=$NGX_OBJS && test -x "$NGX_OBJS/nginx"\n')
        r = sh("--map", str(self.root / "abs.tsv"), "--files", "src/needs_build.c",
               root=self.root, env={"PRECOMMIT_BUILD_DIR": "rel"}, cwd=work)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f"OBJS={os.path.realpath(objs)}\n", r.stdout)

    def test_relative_build_dir_ignores_cdpath(self):
        # An exported CDPATH must not redirect (or echo the target of) the
        # cwd-relative override: bash `cd rel` would pick $CDPATH/rel first.
        work = self.root / "work"
        objs = work / "rel" / "nginx-9.9.9" / "objs"
        objs.mkdir(parents=True)
        (objs / "nginx").write_text("#!/bin/sh\n")
        (objs / "nginx").chmod(0o755)
        decoy = self.root / "cdpath"
        (decoy / "rel").mkdir(parents=True)
        (self.root / "abs.tsv").write_text(
            'src/needs_build.c\tbuild\techo OBJS=$NGX_OBJS\n')
        r = sh("--map", str(self.root / "abs.tsv"), "--files", "src/needs_build.c",
               root=self.root, cwd=work,
               env={"PRECOMMIT_BUILD_DIR": "rel", "CDPATH": str(decoy)})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f"OBJS={os.path.realpath(objs)}\n", r.stdout)

    def test_relative_build_dir_still_fails_closed_when_missing(self):
        work = self.root / "work"
        work.mkdir()
        r = sh("--map", str(self.root / "map.tsv"), "--files", "src/needs_build.c",
               root=self.root, env={"PRECOMMIT_BUILD_DIR": "nope"}, cwd=work)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("not a directory", r.stderr)

    FLOOR_SHIM = ('read() {\n'
                  '  case "$2" in floor|EPHEMERAL_FLOOR) printf -v "$2" 20400; return 0;; esac\n'
                  '  builtin read "$@"\n}\n')

    def floor_env(self, **extra):
        """BASH_ENV shim: the kernel ephemeral floor reads 20400, inside the
        default bands (20224-20479), whatever this host's sysctl says."""
        shim = self.root / "floor-shim.sh"
        shim.write_text(self.FLOOR_SHIM)
        return dict(BASH_ENV=str(shim), **extra)

    def test_explicit_bad_port_fails_closed_for_a_docs_only_change(self):
        r = self.run_sel("README.md", env={"PRECOMMIT_TEST_PORT": "1023"})
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("port bands", r.stderr)
        r = self.run_sel("README.md", env={"PRECOMMIT_TEST_SHARDS": "9"})
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("PRECOMMIT_TEST_SHARDS must be 1..8", r.stderr)

    def test_explicit_port_equal_to_the_default_still_fails_closed(self):
        # Explicit means "set": the value 20224 is the default, but naming it
        # keeps the up-front check (the band overlaps the shimmed floor).
        r = self.run_sel("README.md", env=self.floor_env(PRECOMMIT_TEST_PORT="20224"))
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("safe listener range", r.stderr)

    def test_implicit_default_band_does_not_block_a_docs_only_change(self):
        r = self.run_sel("README.md", env=self.floor_env())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("nothing to run", r.stdout)
        self.assertNotIn("safe listener range", r.stderr)

    def test_implicit_default_band_is_checked_when_an_area_group_is_selected(self):
        (self.root / "area.tsv").write_text(
            "src/a.c\tnone\techo RAN-A\nsrc/area.c\tbuild\t@area fx\n")
        for extra in ((), ("--dry-run",)):
            r = sh("--map", str(self.root / "area.tsv"), *extra, "--files",
                   "src/a.c", "src/area.c", root=self.root, env=self.floor_env())
            self.assertEqual(r.returncode, 2, (extra, r.stdout + r.stderr))
            self.assertIn("safe listener range 1024..20399", r.stderr)
            self.assertNotIn("RAN-A", r.stdout)  # refused before any row ran

    FLAVOR_MAP = (
        "src/a.c\tbuild\techo RAN-PLAIN-ROW NGX_OBJS=$NGX_OBJS\n"
        "src/b.c\ttestkit\techo RAN-TESTKIT-ROW NGX_OBJS=$NGX_OBJS\n"
    )

    def fake_build(self, name):
        d = self.root / ".build" / name / "objs"
        d.mkdir(parents=True)
        nginx = d / "nginx"
        nginx.write_text("#!/bin/sh\n")
        nginx.chmod(0o755)
        return d

    def run_flavor(self, *files, **kw):
        (self.root / "flavor.tsv").write_text(self.FLAVOR_MAP)
        return sh("--map", str(self.root / "flavor.tsv"), "--files", *files,
                  root=self.root, **kw)

    def test_coexisting_flavors_route_each_row_to_its_own_build(self):
        plain = self.fake_build("nginx-9.9.9")
        kit = self.fake_build("nginx-9.9.9-testkit")  # sorts last, as in the field
        r = self.run_flavor("src/a.c", "src/b.c", env={"PRECOMMIT_TESTS": "require"})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f"RAN-PLAIN-ROW NGX_OBJS={plain}", r.stdout)
        self.assertIn(f"RAN-TESTKIT-ROW NGX_OBJS={kit}", r.stdout)

    def test_flavor_by_test_ref_module_without_suffix(self):
        d = self.fake_build("nginx-9.9.9")
        (d / "ngx_http_test_ref_module.so").write_text("")
        r = self.run_flavor("src/a.c", "src/b.c")
        self.assertIn("SKIP", r.stderr)  # plain row: only a testkit-flavor tree
        self.assertIn(f"RAN-TESTKIT-ROW NGX_OBJS={d}", r.stdout)
        self.assertNotIn("RAN-PLAIN-ROW", r.stdout)

    def test_only_testkit_build_skips_plain_row(self):
        self.fake_build("nginx-9.9.9-testkit")
        r = self.run_flavor("src/a.c")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("RAN-PLAIN-ROW", r.stdout)
        self.assertIn("*** SKIP ***", r.stderr)
        self.assertIn("PLAIN", r.stderr)
        r = self.run_flavor("src/a.c", env={"PRECOMMIT_TESTS": "require"})
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("RAN-PLAIN-ROW", r.stdout)
        self.assertIn("PRECOMMIT_TESTS=require", r.stderr)

    def test_only_plain_build_skips_testkit_row(self):
        self.fake_build("nginx-9.9.9")
        r = self.run_flavor("src/b.c")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("RAN-TESTKIT-ROW", r.stdout)
        self.assertIn("*** SKIP ***", r.stderr)
        self.assertIn("TESTKIT", r.stderr)
        r = self.run_flavor("src/b.c", env={"PRECOMMIT_TESTS": "require"})
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("RAN-TESTKIT-ROW", r.stdout)

    def test_dry_run_names_the_chosen_build_per_row(self):
        plain = self.fake_build("nginx-9.9.9")
        kit = self.fake_build("nginx-9.9.9-testkit")
        r = self.run_flavor("src/a.c", "src/b.c", env={"PRECOMMIT_TESTS": "auto"})
        self.assertEqual(r.returncode, 0)
        dr = sh("--map", str(self.root / "flavor.tsv"), "--dry-run", "--files",
                "src/a.c", "src/b.c", root=self.root)
        self.assertIn(f"build [build]: {plain.parent}", dr.stdout)
        self.assertIn(f"build [testkit]: {kit.parent}", dr.stdout)

    def test_failing_command_fails_selector(self):
        r = self.run_sel("src/bad.c")
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL", r.stderr)

    def test_off_mode_runs_nothing(self):
        r = self.run_sel("src/a.c", env={"PRECOMMIT_TESTS": "off"})
        self.assertEqual(r.returncode, 0)
        self.assertNotIn("RAN-A", r.stdout)

    def test_bad_mode_is_usage_error(self):
        r = self.run_sel("src/a.c", env={"PRECOMMIT_TESTS": "bogus"})
        self.assertEqual(r.returncode, 2)

    def test_dry_run_runs_nothing(self):
        r = sh("--map", str(self.root / "map.tsv"), "--dry-run",
               "--files", "src/a.c", root=self.root)
        self.assertIn("PLAN [none] echo RAN-A", r.stdout)
        self.assertNotIn("precommit-tests: RUN", r.stdout)

    def test_hook_exported_git_index_is_never_inherited(self):
        # Under `git commit` GIT_INDEX_FILE points at the real index; the
        # staged-mode test's scratch `git add` must not land there.
        decoy = self.root / "decoy.index"
        with mock.patch.dict(os.environ, {"GIT_INDEX_FILE": str(decoy)}):
            self.test_staged_mode_reads_git_index()
        self.assertFalse(decoy.exists(), "scratch git add used the inherited index")

    def test_staged_mode_reads_git_index(self):
        env = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}
        subprocess.run(["git", "init", "-q", str(self.root)], check=True, env={**clean_git_env(), **env})
        (self.root / "src").mkdir()
        (self.root / "src" / "b.c").write_text("x\n")
        (self.root / "notes.md").write_text("x\n")
        subprocess.run(["git", "-C", str(self.root), "add", "src/b.c", "notes.md"],
                       check=True, env={**clean_git_env(), **env})
        r = sh("--map", str(self.root / "map.tsv"), "--staged", root=self.root, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("RAN-B", r.stdout)
        self.assertNotIn("RAN-A", r.stdout)


class StagedVsWorktree(unittest.TestCase):
    GENV: ClassVar[dict[str, str]] = {"GIT_CONFIG_GLOBAL": "/dev/null",
                                      "GIT_CONFIG_SYSTEM": "/dev/null"}

    def git(self, *a, env=None):
        # A commit-time run inherits `-c core.hooksPath=...` through
        # GIT_CONFIG_PARAMETERS: keep the scratch repo's commits hook-free.
        subprocess.run(["git", "-c", "core.hooksPath=/dev/null",
                        "-c", "commit.gpgsign=false", "-C", str(self.root), *a],
                       check=True,
                       env={**clean_git_env(), **self.GENV, **(env or {})},
                       capture_output=True)

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()  # pylint: disable=R1732
        self.addCleanup(self._td.cleanup)
        self.root = pathlib.Path(self._td.name)
        (self.root / "map.tsv").write_text(FakeRepo.MAP)
        self.git("init", "-q")
        self.git("config", "user.email", "t@example.invalid")
        self.git("config", "user.name", "t")
        (self.root / "src").mkdir()
        (self.root / "src" / "a.c").write_text("a\n")
        (self.root / "src" / "b.c").write_text("b\n")
        (self.root / "notes.md").write_text("n\n")
        self.git("add", "src/a.c", "src/b.c", "notes.md")
        self.git("commit", "-q", "-m", "base")
        (self.root / "src" / "b.c").write_text("b2\n")
        self.git("add", "src/b.c")

    def staged(self, *extra, env=None, cwd=None):
        return sh("--map", str(self.root / "map.tsv"), "--staged", *extra,
                  root=self.root, env={**self.GENV, **(env or {})}, cwd=cwd)

    def dirty(self):
        (self.root / "src" / "a.c").write_text("a-unstaged\n")

    def test_clean_tree_runs_selected_rows(self):
        r = self.staged()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("RAN-B", r.stdout)

    def test_unstaged_tracked_edit_fails_closed(self):
        self.dirty()
        r = self.staged()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("src/a.c", r.stderr)
        self.assertIn("working tree", r.stderr)
        self.assertNotIn("RAN-", r.stdout)
        self.assertNotIn("precommit-tests: RUN", r.stdout)

    def test_dry_run_staged_has_same_exit(self):
        self.dirty()
        r = self.staged("--dry-run")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertNotIn("PLAN", r.stdout)

    def test_many_paths_are_capped_at_ten(self):
        for i in range(12):
            (self.root / f"f{i}.txt").write_text("1\n")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "more")
        (self.root / "src" / "b.c").write_text("b3\n")
        self.git("add", "src/b.c")
        for i in range(12):
            (self.root / f"f{i}.txt").write_text("2\n")
        r = self.staged()
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("12 tracked path(s)", r.stderr)
        self.assertIn("and 2 more", r.stderr)
        self.assertEqual(r.stderr.count(".txt"), 10)

    def test_untracked_file_is_ignored(self):
        (self.root / "extra.txt").write_text("x\n")
        r = self.staged()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("RAN-B", r.stdout)

    def test_off_is_the_opt_out(self):
        self.dirty()
        r = self.staged(env={"PRECOMMIT_TESTS": "off"})
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_no_selected_rows_ignores_unstaged_edit(self):
        self.git("reset", "-q", "src/b.c")
        self.git("checkout", "-q", "--", "src/b.c")
        (self.root / "notes.md").write_text("n2\n")
        self.git("add", "notes.md")
        self.dirty()
        r = self.staged()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("nothing to run", r.stdout)

    def test_staged_deletion_with_copy_on_disk_fails(self):
        self.git("rm", "-q", "--cached", "src/a.c")
        r = self.staged()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("src/a.c", r.stderr)
        self.assertNotIn("RAN-", r.stdout)

    def test_staged_rename_with_old_copy_on_disk_fails(self):
        self.git("mv", "src/a.c", "src/c.c")
        (self.root / "src" / "a.c").write_text("a\n")
        r = self.staged()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("src/a.c", r.stderr)

    def test_staged_symlink_deletion_left_on_disk_fails(self):
        (self.root / "src" / "l.c").symlink_to("missing-target")
        self.git("add", "src/l.c")
        self.git("commit", "-q", "-m", "link")
        (self.root / "src" / "b.c").write_text("b3\n")
        self.git("add", "src/b.c")
        self.git("rm", "-q", "--cached", "src/l.c")
        r = self.staged()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("src/l.c", r.stderr)

    def test_staged_deletion_gone_from_disk_runs(self):
        self.git("rm", "-q", "src/a.c")
        r = self.staged()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("RAN-B", r.stdout)

    def test_files_mode_is_unchanged(self):
        self.dirty()
        r = sh("--map", str(self.root / "map.tsv"), "--files", "src/b.c",
               root=self.root, env=self.GENV)
        self.assertEqual(r.returncode, 0, r.stderr)

    def hook_env(self):
        return {"GIT_DIR": str(self.root / ".git"),
                "GIT_INDEX_FILE": str(self.root / ".git" / "index")}

    def test_hook_env_below_root_clean_runs(self):
        r = self.staged(env=self.hook_env(), cwd=self.root / "src")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("RAN-B", r.stdout)

    def test_hook_env_below_root_unstaged_fails(self):
        self.dirty()
        r = self.staged(env=self.hook_env(), cwd=self.root / "src")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("src/a.c", r.stderr)


class WarningGate(unittest.TestCase):
    """@warning-baseline: ci/tools/warning_baseline_gate.py for staged C
    changes, or one explicit SKIP line (FAIL under require) when it cannot run.
    The gate itself is a fake that records its argv and exits as told."""

    FAKE_GATE = (
        "import os, pathlib, sys\n"
        "pathlib.Path(os.environ['GATE_LOG']).write_text(' '.join(sys.argv[1:]) + '\\n')\n"
        "print('compiler: fake 1')\n"
        "if os.environ.get('GATE_RAISE'):\n"
        "    raise RuntimeError(os.environ['GATE_RAISE'])\n"
        "print(os.environ.get('GATE_LINE', 'ok: 0 warnings'))\n"
        "sys.exit(int(os.environ.get('GATE_RC', '0')))\n")
    MAP = ("src/a.c|src/b.h\tnone\t@warning-baseline\n"
           "docs/*\tnone\techo RAN-DOC\n")

    def setUp(self):
        # unittest cleanups span setUp and the test; a with block cannot.  # pylint: disable=R1732
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.root = pathlib.Path(self._td.name)
        tools = self.root / "ci" / "tools"
        tools.mkdir(parents=True)
        (tools / "warning_baseline_gate.py").write_text(self.FAKE_GATE)
        (tools / "warning-baseline.json").write_text("{}\n")
        (self.root / "map.tsv").write_text(self.MAP)
        self.log = self.root / "gate.log"

    def run_sel(self, *files, env=None, db=True, **kw):
        if db:
            (self.root / "compile_commands.json").write_text("[]\n")
        e = {"GATE_LOG": str(self.log)}
        e.update(env or {})
        return sh("--map", str(self.root / "map.tsv"), "--files", *files,
                  root=self.root, env=e, **kw)

    def test_runs_the_gate_on_a_c_change(self):
        r = self.run_sel("src/a.c")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        root = self.root.resolve()
        self.assertEqual(
            self.log.read_text().split(),
            [str(root), str(root / "compile_commands.json"),
             str(root / "ci" / "tools" / "warning-baseline.json")])
        self.assertIn("warning-baseline ok: 0 warnings", r.stdout)
        self.assertNotIn("SKIP", r.stderr)
        self.assertEqual(self.run_sel("src/b.h").returncode, 0)  # a header too

    def test_gate_is_absent_for_a_non_c_change(self):
        r = self.run_sel("docs/x.md")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("RAN-DOC", r.stdout)
        self.assertFalse(self.log.exists(), "gate ran for a docs change")
        self.assertNotIn("warning-baseline", r.stdout + r.stderr)

    def test_build_dir_database_wins_over_the_root_one(self):
        bd = self.root / "bd"
        bd.mkdir()
        (bd / "compile_commands.json").write_text("[]\n")
        r = self.run_sel("src/a.c", env={"PRECOMMIT_BUILD_DIR": str(bd)})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.log.read_text().split()[1],
                         str(bd.resolve() / "compile_commands.json"))

    def test_no_database_is_an_explicit_skip_not_a_pass(self):
        r = self.run_sel("src/a.c", db=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("SKIP warning-baseline: no compile_commands.json", r.stderr)
        self.assertIn("coverage NOT provided", r.stderr)
        self.assertFalse(self.log.exists())

    def test_compiler_mismatch_exit_2_is_an_explicit_skip(self):
        line = "warning baseline gate: gcc major 14 differs from baseline"
        r = self.run_sel("src/a.c", env={"GATE_RC": "2", "GATE_LINE": line})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f"SKIP warning-baseline: gate exit 2: {line}", r.stderr)

    def test_require_mode_fails_when_the_gate_cannot_run(self):
        req = {"PRECOMMIT_TESTS": "require"}
        r = self.run_sel("src/a.c", db=False, env=req)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL (PRECOMMIT_TESTS=require): warning-baseline cannot run", r.stderr)
        r = self.run_sel("src/a.c", env=dict(req, GATE_RC="2"))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("warning-baseline cannot run: gate exit 2", r.stderr)

    def test_a_new_warning_fails_in_every_mode(self):
        for mode in ("auto", "require"):
            r = self.run_sel("src/a.c", env={
                "GATE_RC": "1", "GATE_LINE": "new: gcc src/x.c -Wshadow: m",
                "PRECOMMIT_TESTS": mode})
            self.assertEqual(r.returncode, 1, (mode, r.stdout + r.stderr))
            self.assertIn("new: gcc src/x.c -Wshadow: m", r.stderr)
            self.assertNotIn("SKIP", r.stderr)

    def test_a_gate_crash_is_cannot_run_not_a_new_warning(self):
        # An uncaught exception exits 1 with a traceback and no verdict line.
        env = {"GATE_RAISE": "boom-in-gate"}
        r = self.run_sel("src/a.c", env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("SKIP warning-baseline: gate crashed (exit 1): "
                      "RuntimeError: boom-in-gate", r.stderr)
        self.assertNotIn("new:", r.stderr)
        r = self.run_sel("src/a.c", env=dict(env, PRECOMMIT_TESTS="require"))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL (PRECOMMIT_TESTS=require): warning-baseline cannot run: "
                      "gate crashed (exit 1)", r.stderr)

    def test_missing_gate_script_is_a_skip_naming_it(self):
        (self.root / "ci" / "tools" / "warning_baseline_gate.py").unlink()
        r = self.run_sel("src/a.c")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("SKIP warning-baseline: gate or baseline missing", r.stderr)


class ProberRow(unittest.TestCase):
    def setUp(self):
        # unittest cleanups span setUp and the test.  # pylint: disable=R1732
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.root = pathlib.Path(self._td.name) / "repo"
        self.kit = pathlib.Path(self._td.name) / "kit"
        self.script(self.kit / "ci/prober/run-scenario.sh", "true")
        self.script(self.root / "ci/tools/testkit-run.sh",
                    'echo "RUN-PROBER $BUILD_ROOT $TESTKIT_ROOT $*"\n'
                    'exit "${FAKE_PROBER_RC:-0}"')
        self.script(self.root / "ci/tools/testkit-scenarios.sh",
                    "TESTKIT_SCENARIOS_PLAIN=(one two)")
        (self.root / "src").mkdir()
        self.source = self.root / "src/a.c"
        self.source.write_text("")
        os.utime(self.source, (1000, 1000))
        (self.root / "map.tsv").write_text("src/a.c\ttestkit\t@prober\n")
        self.bindir = pathlib.Path(self._td.name) / "bin"
        for tool in ("redis-server", "redis-cli"):
            self.script(self.bindir / tool, "true")

    @staticmethod
    def script(path, body):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"#!/usr/bin/env bash\n{body}\n")
        path.chmod(0o755)

    def build(self):
        nginx = self.root / ".build/nginx-9.9.9-testkit/objs/nginx"
        self.script(nginx, "true")
        return nginx

    def run_row(self, **env):
        env.setdefault("TESTKIT_ROOT", str(self.kit))
        env.setdefault("PATH", f"{self.bindir}:{os.environ['PATH']}")
        return sh("--map", str(self.root / "map.tsv"), "--files", "src/a.c",
                  root=self.root, env=env)

    def test_runs_the_plain_scenario_list_on_the_testkit_build(self):
        self.build()
        r = self.run_row(PRECOMMIT_TESTS="require")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f"RUN-PROBER {self.root}/.build {self.kit} "
                      "--version 9.9.9 --port 20224 -- one two", r.stdout)

    def test_failing_scenario_fails_the_hook(self):
        self.build()
        r = self.run_row(FAKE_PROBER_RC="3")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL: @prober", r.stderr)

    def test_missing_testkit_checkout_is_a_loud_skip(self):
        self.build()
        gone = str(self.kit) + "-gone"
        r = self.run_row(TESTKIT_ROOT=gone)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("*** SKIP ***", r.stderr)
        self.assertIn(gone, r.stderr)
        self.assertNotIn("RUN-PROBER", r.stdout)
        r = self.run_row(TESTKIT_ROOT=gone, PRECOMMIT_TESTS="require")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)

    def test_stale_build_fails_without_running(self):
        nginx = self.build()
        os.utime(nginx, (500, 500))
        r = self.run_row()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("stale build", r.stderr)
        self.assertNotIn("RUN-PROBER", r.stdout)

    def test_missing_testkit_build_is_a_loud_skip(self):
        r = self.run_row()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("*** SKIP ***", r.stderr)
        self.assertNotIn("RUN-PROBER", r.stdout)

    def test_config_newer_than_the_build_is_stale(self):
        nginx = self.build()
        config = self.root / "config"
        config.write_text("")
        os.utime(nginx, (2000, 2000))
        os.utime(config, (1500, 1500))
        r = self.run_row(PRECOMMIT_TESTS="require")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("RUN-PROBER", r.stdout)
        os.utime(config, (3000, 3000))
        r = self.run_row()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("stale build: config is newer", r.stderr)
        self.assertNotIn("RUN-PROBER", r.stdout)

    def path_without(self, missing):
        """A PATH with every host tool and both redis stubs, except `missing`."""
        farm = pathlib.Path(self._td.name) / f"no-{missing}"
        farm.mkdir()
        for d in (str(self.bindir), *os.environ["PATH"].split(os.pathsep)):
            for f in pathlib.Path(d).glob("*"):
                link = farm / f.name
                if (f.name != missing and not link.is_symlink()
                        and f.is_file() and os.access(f, os.X_OK)):
                    link.symlink_to(f.absolute())
        return str(farm)

    def test_missing_redis_tool_skips_or_fails_under_require(self):
        self.build()
        for tool in ("redis-server", "redis-cli"):
            with self.subTest(tool=tool):
                path = self.path_without(tool)
                r = self.run_row(PATH=path)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn("*** SKIP ***", r.stderr)
                self.assertIn(f"{tool} is not on PATH", r.stderr)
                self.assertNotIn("RUN-PROBER", r.stdout)
                r = self.run_row(PATH=path, PRECOMMIT_TESTS="require")
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertNotIn("RUN-PROBER", r.stdout)

    def instrumented_build(self, name):
        objs = self.root / ".build" / name / "objs"
        self.script(objs / "nginx", "true")
        (objs / "ngx_http_test_ref_module.so").write_text("")

    def test_instrumented_stage_is_never_the_prober_build(self):
        self.instrumented_build("nginx-10.0.0-testkit-asan")
        r = self.run_row()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("*** SKIP ***", r.stderr)
        self.assertIn("nginx-<version>-testkit", r.stderr)
        self.assertNotIn("RUN-PROBER", r.stdout)
        r = self.run_row(PRECOMMIT_TESTS="require")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertNotIn("RUN-PROBER", r.stdout)
        # Beside a plain stage the newer instrumented one is passed over, while
        # another testkit row still takes it.
        self.build()
        (self.root / "map.tsv").write_text(
            "src/a.c\ttestkit\t@prober\n"
            "src/a.c\ttestkit\techo OTHER-ROW $NGX_OBJS\n")
        r = self.run_row(PRECOMMIT_TESTS="require")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("--version 9.9.9 --port", r.stdout)
        self.assertIn("OTHER-ROW "
                      f"{self.root}/.build/nginx-10.0.0-testkit-asan/objs",
                      r.stdout)


class RealMap(unittest.TestCase):
    def plan(self, *files):
        r = sh("--dry-run", "--files", *files)
        self.assertEqual(r.returncode, 0, r.stderr)
        return [ln for ln in r.stdout.splitlines() if ln.startswith("PLAN")]

    def test_one_src_file_selects_only_its_mapped_tests(self):
        plan = self.plan("src/ngx_http_cache_turbo_vary.c")
        self.assertEqual(len(plan), 4, plan)
        self.assertIn("ut marker_store_key", plan[0])
        self.assertIn("variant_gen", plan[0])
        self.assertIn("areas/policy.py", plan[1])
        self.assertIn("warning_baseline_gate.py", plan[2])  # every src/*.c
        self.assertIn("TESTKIT_SCENARIOS_PLAIN", plan[3])  # every src/*.c
        for line in plan:
            self.assertNotIn("areas/core.py", line)
            self.assertNotIn("areas/l2.py", line)

    def test_source_and_fuzz_tooling_keep_their_other_checks(self):
        redis = "src/ngx_http_cache_turbo_redis.c"
        sitemap = "src/ngx_http_cache_turbo_sitemap.c"
        fuzz_tool = "ci/fuzz/run-concurrent.sh"
        for paths, required in (
            ((redis,), ("error_helpers", "warning_baseline_gate.py")),
            ((sitemap,), ("check-sitemap", "warning_baseline_gate.py")),
            ((fuzz_tool,), ("bash ci/fuzz/test_run_concurrent.sh",)),
            ((redis, sitemap, fuzz_tool), ("error_helpers", "check-sitemap",
                                          "warning_baseline_gate.py", "test_run_concurrent.sh")),
        ):
            with self.subTest(paths=paths):
                plan = "\n".join(self.plan(*paths))
                for check in required:
                    self.assertIn(check, plan)
                self.assertNotRegex(plan, r"fuzz[-_]replay|replay-regressions")
        self.assertEqual(self.plan("ci/fuzz/build.sh"), [])

    def test_hostile_peer_helper_selects_its_pytest_row(self):
        # c1072: editing the shared peer helper printed "no tests mapped".
        for path in ("ci/tools/hostile_peer.py", "ci/tests/test_hostile_peer.py"):
            plan = self.plan(path)
            self.assertEqual(len(plan), 1, plan)
            self.assertIn("python3 -m pytest -q ci/tests/test_hostile_peer.py",
                          plan[0])

    def test_identity_probe_and_stats_contract_select_their_tests(self):
        # Probe edits must run its pytest; a stats contract/schema edit must
        # select @area admin (test_admin_wire_contract reads the contract).
        probe = "python3 -m pytest -q ci/tests/test_identity_probe_transport.py"
        for path in ("contrib/cache-turbo-identity-probe.py",
                     "ci/tests/test_identity_probe_transport.py"):
            self.assertTrue(any(probe in ln for ln in self.plan(path)), path)
        for path in ("ci/tests/stats-contract.json",
                     "src/ngx_http_cache_turbo_stats_schema.h"):
            self.assertTrue(any("PLAN [build] run_named.py ci/tools/areas/admin.py"
                                in ln for ln in self.plan(path)), path)

    def test_prober_inputs_select_the_prober_row(self):
        # #813 broke a prober scenario from src/ and only CI ran it.
        for path in ("src/ngx_http_cache_turbo_access.c",
                     "src/ngx_http_cache_turbo_module.h", "config",
                     "ci/prober-scenarios/redis-connect-backoff/driver.sh",
                     "ci/tools/testkit-run.sh", "ci/tools/testkit-scenarios.sh"):
            plan = self.plan(path)
            self.assertTrue(any(ln.startswith("PLAN [testkit] testkit-run.sh")
                                for ln in plan), (path, plan))
        for path in ("README.md", "ci/tools/areas/admin.py"):
            self.assertNotIn("testkit-run.sh", "\n".join(self.plan(path)), path)

    def test_status_stats_sources_select_runtime_vhost_cache_test(self):
        # c1242 (PR #742 regression): a request-status change left main red
        # because the commit hook never ran the runtime stats test.
        runtime = 'test_stats_vhost_cache.py" --nginx-binary'
        for path in ("src/ngx_http_cache_turbo_access.c",
                     "src/ngx_http_cache_turbo_filters.c",
                     "src/ngx_http_cache_turbo_module.c",
                     "src/ngx_http_cache_turbo_module.h",
                     "src/ngx_http_cache_turbo_internal.h"):
            plan = self.plan(path)
            self.assertTrue(any(ln.startswith("PLAN [testkit]") and runtime in ln
                                for ln in plan), (path, plan))

    def test_make_check_arm_opts_in_to_old_pahole_skip(self):
        # Only the hook opts in; CI workflows must stay strict (c1075).
        text = SELECTOR.read_text(encoding="utf-8")
        arm = text.split('"@make-check")', 1)[1].split(";;", 1)[0]
        # Opted in only outside PRECOMMIT_TESTS=require (header contract).
        self.assertIn('old_pahole_skip=1', arm)
        self.assertIn('[ "$MODE" != require ] || old_pahole_skip=""', arm)
        self.assertIn('SHM_PAHOLE_OLD_TOOL_SKIP="$old_pahole_skip"', arm)
        for wf in (REPO / ".github").rglob("*"):
            if wf.is_file():
                self.assertNotIn("SHM_PAHOLE_OLD_TOOL_SKIP",
                                 wf.read_text(encoding="utf-8", errors="replace"))

    def test_selector_script_selects_every_test_that_exercises_it(self):
        # c1052: an unmapped consumer (test_fault_gate.py) let a script change
        # reach CI red. Every test that names the script must be selected.
        users = sorted(p.relative_to(REPO).as_posix()
                       for p in (REPO / "ci" / "tests").rglob("*.py")
                       if "precommit-tests.sh" in p.read_text(encoding="utf-8"))
        self.assertIn("ci/tests/test_precommit_tests.py", users)
        self.assertIn("ci/tests/test_fault_gate.py", users)
        plan = "\n".join(self.plan("ci/tools/precommit-tests.sh"))
        for user in users:
            self.assertIn(f"python3 {user}", plan)

    def test_no_c_change_never_selects_the_warning_gate(self):
        for f in ("README.md", "ci/tools/areas/admin.py", "ci/linter/lint-c.sh"):
            self.assertNotIn("warning_baseline", "\n".join(self.plan(f)), f)

    def test_docs_only_selects_nothing(self):
        # README.md is mapped (ci/tools/lint-readme-metrics.py), so it is not docs-only.
        r = sh("--dry-run", "--files", "docs/anything.md", "CHANGES")
        self.assertIn("nothing to run", r.stdout)
        self.assertNotIn("PLAN", r.stdout)

    def test_area_edit_selects_that_area_only(self):
        plan = self.plan("ci/tools/areas/admin.py")
        self.assertEqual(len(plan), 2, plan)
        self.assertRegex(
            plan[0],
            r"^PLAN \[build\] run_named\.py ci/tools/areas/admin\.py "
            r"\(\d+ tests, fault-only=\d+ gated on build capability\)$",
        )
        self.assertEqual(plan[1], "PLAN [none] python3 ci/tests/test_admin_stats_config.py")

    def test_linter_edit_selects_selftest(self):
        self.assertEqual(self.plan("ci/linter/lint-c.sh"),
                         ["PLAN [none] bash ci/linter/selftest.sh"])

    def test_unit_check_edit_selects_that_check(self):
        plan = self.plan("ci/tests/unit/check_ttl_width.sh")
        self.assertEqual(plan, ["PLAN [none] bash ci/tests/unit/check_ttl_width.sh"])

    def test_every_src_file_selects_something_and_never_a_whole_suite(self):
        whole = re.compile(r"run_all|test_runtime\.py|tests/unit/run\.sh")
        for src in sorted((REPO / "src").glob("*.c")):
            plan = self.plan(f"src/{src.name}")
            self.assertTrue(plan, f"{src.name}: nothing selected")
            for line in plan:
                self.assertIsNone(whole.search(line), line)

    def test_no_whole_suite_in_selector_or_map(self):
        # Selector may only reach the runtime suite through run_named.py, and
        # may never invoke run_all() or the monolithic unit driver.
        code = [ln for ln in SELECTOR.read_text().splitlines()
                if not ln.lstrip().startswith("#")]
        body = "\n".join(code)
        self.assertNotIn("run_all", body)
        self.assertNotIn("tests/unit/run.sh", body)
        self.assertNotRegex(body, r"test_runtime\.py")
        self.assertIn("run_named.py", body)
        rows = [ln for ln in REAL_MAP.read_text().splitlines()
                if ln.strip() and not ln.startswith("#")]
        for ln in rows:
            self.assertNotRegex(ln, r"run_all|test_runtime\.py|tests/unit/run\.sh")


class MapCompleteness(unittest.TestCase):
    def lint(self, map_path=None):
        args = [sys.executable, "-I", str(LINT)]
        if map_path:
            args += ["--map", str(map_path)]
        return subprocess.run(args, capture_output=True, text=True, check=False)

    def test_real_map_is_complete(self):
        r = self.lint()
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_removed_src_row_fails(self):
        # Drop every row whose glob list covers access.c, including the
        # multi-glob rows, so the file is left with no coverage at all.
        target = "src/ngx_http_cache_turbo_access.c"

        def covers(ln):
            if not ln.strip() or ln.startswith("#") or "\t" not in ln:
                return False
            globs = ln.split("\t", 1)[0].split("|")
            return any(fnmatch.fnmatchcase(target, g) for g in globs)

        with tempfile.TemporaryDirectory() as td:
            kept = [ln for ln in REAL_MAP.read_text().splitlines(keepends=True)
                    if not covers(ln)]
            self.assertLess(len(kept), len(REAL_MAP.read_text().splitlines()))
            m = pathlib.Path(td) / "map.tsv"
            m.write_text("".join(kept))
            r = self.lint(m)
            self.assertEqual(r.returncode, 1)
            self.assertIn("src/ngx_http_cache_turbo_access.c", r.stderr)

    def test_whole_suite_row_fails(self):
        with tempfile.TemporaryDirectory() as td:
            m = pathlib.Path(td) / "map.tsv"
            m.write_text(
                REAL_MAP.read_text() + "src/x.c\tbuild\tpython3 ci/tools/test_runtime.py\n"
            )
            r = self.lint(m)
            self.assertEqual(r.returncode, 1)
            self.assertIn("whole suite", r.stderr)

    def test_unknown_needs_and_area_fail(self):
        with tempfile.TemporaryDirectory() as td:
            m = pathlib.Path(td) / "map.tsv"
            m.write_text(REAL_MAP.read_text()
                         + "src/x.c\tmaybe\techo hi\nsrc/y.c\tbuild\t@area nosuch\n")
            r = self.lint(m)
            self.assertEqual(r.returncode, 1)
            self.assertIn("unknown needs 'maybe'", r.stderr)
            self.assertIn("no such area 'nosuch'", r.stderr)

    def test_malformed_row_fails(self):
        with tempfile.TemporaryDirectory() as td:
            m = pathlib.Path(td) / "map.tsv"
            m.write_text(REAL_MAP.read_text() + "src/x.c only-two-cols\n")
            self.assertEqual(self.lint(m).returncode, 1)

    def test_missing_map_is_usage_error(self):
        self.assertEqual(self.lint("/nonexistent/map.tsv").returncode, 2)


class AreaL2(unittest.TestCase):
    """L2 signature detection and server-override resolution (fake root)."""

    AREA = (
        "def test_first(\n"
        "    redis,  # note\n"
        "):  # note\n"
        "    pass\n"
        "def test_second():\n"
        "    pass\n"
    )

    def setUp(self):
        # unittest cleanups span setUp and the test; a with block cannot.  # pylint: disable=R1732
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.root = pathlib.Path(self._td.name)
        areas = self.root / "ci" / "tools" / "areas"
        areas.mkdir(parents=True)
        (areas / "fx.py").write_text(self.AREA)
        (self.root / "ci" / "tools" / "run_named.py").write_text(
            "import sys\nprint('RUN', *sys.argv[1:])\n")
        (self.root / "map.tsv").write_text("src/x.c\tbuild\t@area fx\n")
        objs = self.root / ".build" / "nginx-9.9.9" / "objs"
        objs.mkdir(parents=True)
        ngx = objs / "nginx"
        ngx.write_text("#!/bin/sh\n")
        ngx.chmod(0o755)
        self.bindir = self.root / "bin"
        self.bindir.mkdir()
        for n in ("fake-redis", "fake-mc"):
            f = self.bindir / n
            f.write_text("#!/bin/sh\n")
            f.chmod(0o755)
        self.path = f"{self.bindir}:{os.environ['PATH']}"

    def run_sel(self, env):
        e = {"PATH": self.path, "PRECOMMIT_TESTS": "require"}
        e.update(env)
        return sh("--map", str(self.root / "map.tsv"), "--files", "src/x.c",
                  root=self.root, env=e)

    def test_policy_clean_tag_index_precedes_drop_in_area_selection(self):
        # Exercise the actual selector with the real policy source and a stub
        # runner; no nginx or Redis state is needed to inspect its arguments.
        policy = REPO / "ci/tools/areas/policy.py"
        (self.root / "ci/tools/areas/fx.py").write_text(policy.read_text())
        ngx = self.root / ".build/nginx-9.9.9/objs/nginx"
        ngx.write_text("#!/bin/sh\necho NGX_HTTP_CACHE_TURBO_TEST_FAULTS=1\n")
        r = self.run_sel({"PRECOMMIT_REDIS_SERVER": "fake-redis",
                          "PRECOMMIT_MEMCACHED_SERVER": "fake-mc"})
        self.assertEqual(r.returncode, 0, r.stderr)
        runs = [line.split() for line in r.stdout.splitlines()
                if line.startswith("RUN ")]
        clean = "test_tagidx_purge_reports_degraded_after_dropped_index_write"
        mutator = "test_l9_tag_index_drop_is_observable"
        with_clean = [a for a in runs if clean in a]
        with_mutator = [a for a in runs if mutator in a]
        self.assertEqual((len(with_clean), len(with_mutator)), (1, 1), runs)
        # Different shards own different nginx zones, so the drop cannot reach
        # the clean leg; in one shard the clean leg must come first.
        if with_clean[0] is with_mutator[0]:
            args = with_clean[0]
            self.assertLess(args.index(clean), args.index(mutator))
        one = self.run_sel({"PRECOMMIT_REDIS_SERVER": "fake-redis",
                            "PRECOMMIT_MEMCACHED_SERVER": "fake-mc",
                            "PRECOMMIT_TEST_SHARDS": "1"})
        self.assertEqual(one.returncode, 0, one.stderr)
        args = next(line for line in one.stdout.splitlines()
                    if line.startswith("RUN ")).split()
        self.assertLess(args.index(clean), args.index(mutator))

    def test_trailing_comment_after_signature_still_lists_test(self):
        r = self.run_sel({"PRECOMMIT_REDIS_SERVER": "fake-redis",
                          "PRECOMMIT_MEMCACHED_SERVER": "fake-mc"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--redis-server", r.stdout)

    def test_bare_name_override_on_path_is_accepted(self):
        r = self.run_sel({"PRECOMMIT_REDIS_SERVER": "fake-redis",
                          "PRECOMMIT_MEMCACHED_SERVER": "fake-mc"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"--redis-server {self.bindir}/fake-redis", r.stdout)
        self.assertIn(f"--memcached-server {self.bindir}/fake-mc", r.stdout)

    def test_nonexistent_override_is_loud_failure(self):
        r = self.run_sel({"PRECOMMIT_REDIS_SERVER": "no-such-redis-bin",
                          "PRECOMMIT_MEMCACHED_SERVER": "fake-mc"})
        self.assertEqual(r.returncode, 1)
        self.assertIn("redis-server is not available", r.stderr)

    def test_config_newer_than_the_build_is_stale(self):
        config = self.root / "config"
        config.write_text("")
        ngx = self.root / ".build/nginx-9.9.9/objs/nginx"
        os.utime(ngx, (2000, 2000))
        os.utime(config, (1500, 1500))
        env = {"PRECOMMIT_REDIS_SERVER": "fake-redis",
               "PRECOMMIT_MEMCACHED_SERVER": "fake-mc"}
        r = self.run_sel(env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("RUN ", r.stdout)
        os.utime(config, (3000, 3000))
        r = self.run_sel(env)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("stale build: config is newer", r.stderr)
        self.assertNotIn("RUN ", r.stdout)

    def test_missing_redis_still_skips_in_auto(self):
        r = self.run_sel({"PRECOMMIT_TESTS": "auto",
                          "PRECOMMIT_REDIS_SERVER": "no-such-redis-bin",
                          "PRECOMMIT_MEMCACHED_SERVER": "fake-mc"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("*** SKIP *** (NOT RUN): an L2 test is selected but "
                      "redis-server is not available", r.stderr)
        self.assertNotIn("stale build", r.stderr)


FAKE_RUNNER = """\
import os
import sys
import time
args = sys.argv[1:]
port = args[args.index("--port") + 1]
names = [a for a in args if a.startswith("test_")]
print("RUN", *args)
if os.environ.get("FAKE_STDERR_MSG"):
    # Diagnostics a shard has written before it is interrupted (a traceback).
    print(os.environ["FAKE_STDERR_MSG"], port, file=sys.stderr, flush=True)
launch_log = os.environ.get("FAKE_LAUNCH_LOG")
if launch_log:
    with open(launch_log, "a", encoding="utf-8") as fh:
        fh.write(port + "\\n")
hang = os.environ.get("FAKE_HANG")
if os.environ.get("FAKE_HANG_PREFIX") and not any(
        n.startswith(os.environ["FAKE_HANG_PREFIX"]) for n in names):
    hang = None  # a runner of another group just runs its tests
if os.environ.get("FAKE_FAST_PORT") == port:
    hang = None  # this shard just runs its tests and exits (a completed shard)


def publish(path, text):
    # Atomic: a reader sees the whole pid or no file at all. The tmp name ends
    # in ".tmp", so it matches no pid-file glob of the test. FAKE_PUBLISH_STALL
    # widens the window between creating the tmp file and writing it.
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="ascii") as f:
        time.sleep(float(os.environ.get("FAKE_PUBLISH_STALL", "0")))
        f.write(text)
    os.replace(tmp, path)


if os.environ.get("FAKE_FIXTURE"):
    # Stand-in for run_named.py's TemporaryDirectory fixture tree, created in
    # the default temp dir (honours TMPDIR); a signal kill skips its teardown.
    import tempfile
    open(os.path.join(tempfile.mkdtemp(prefix="cache-turbo-named-"), "fx"), "w").close()
if hang:
    if os.environ.get("FAKE_STALL_PORT") == port:
        # A launcher that is already in its own group (setpgrp) but has not
        # published anything yet: the knob that makes that window deterministic.
        time.sleep(float(os.environ["FAKE_PRE_LEADER_STALL"]))
    # The leader pid (== its process-group id, the launcher calls setpgrp) is
    # published whether or not a descendant exists.
    publish(os.path.join(hang, "leader." + port), str(os.getpid()))
    if os.environ.get("FAKE_IGNORE_INT"):
        import signal
        signal.signal(signal.SIGINT, signal.SIG_IGN)
    if os.environ.get("FAKE_SPAWN"):
        # Stand-in for a hung nginx: a descendant that ignores INT and TERM.
        import subprocess
        child = subprocess.Popen([sys.executable, "-c",
            "import os, signal, sys, time\\n"
            "def publish(path, text):\\n"
            "    tmp = path + '.tmp'\\n"
            "    with open(tmp, 'w') as f:\\n"
            "        time.sleep(float(os.environ.get('FAKE_PUBLISH_STALL', '0')))\\n"
            "        f.write(text)\\n"
            "    os.replace(tmp, path)\\n"
            "if os.environ['FAKE_SPAWN'] == 'int':\\n"
            "    def on_int(*_):\\n"
            "        open(sys.argv[1] + '.int', 'w').close()\\n"
            "        sys.exit(0)\\n"
            "    signal.signal(signal.SIGINT, on_int)\\n"
            "else:\\n"
            "    signal.signal(signal.SIGINT, signal.SIG_IGN)\\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\\n"
            "publish(sys.argv[1], str(os.getpid()))\\n"
            "time.sleep(60)", os.path.join(hang, "child." + port)])
    # FAKE_PRE_ARM_SLEEP widens the window before the handler is armed. The
    # started mark must come after it, inside the try: the hook is interrupted
    # as soon as every started mark exists, and an earlier mark lets
    # KeyboardInterrupt land outside the handler (no intr mark).
    time.sleep(float(os.environ.get("FAKE_PRE_ARM_SLEEP", "0")))
    try:
        open(os.path.join(hang, "started." + port), "w").close()
        time.sleep(60)
    except KeyboardInterrupt:
        open(os.path.join(hang, "intr." + port), "w").close()
        sys.exit(130)
orphan = os.environ.get("FAKE_ORPHAN")
if orphan:
    # A group member that outlives its leader (a fixture server of a shard that
    # died by SIGKILL/OOM): the leader publishes its pid and exits.
    import subprocess
    child = subprocess.Popen([sys.executable, "-c",
        "import os, sys, time\\n"
        "tmp = sys.argv[1] + '.tmp'\\n"
        "with open(tmp, 'w') as f:\\n"
        "    f.write(str(os.getpid()))\\n"
        "os.replace(tmp, sys.argv[1])\\n"
        "time.sleep(60)", os.path.join(orphan, "orphan." + port)])
    deadline = time.time() + 10
    while not os.path.exists(os.path.join(orphan, "orphan." + port)):
        if time.time() > deadline:
            sys.exit(3)
        time.sleep(0.02)
for n in names:
    if n == os.environ.get("FAKE_FAIL"):
        print(f"Traceback: in {n}\\nAssertionError: boom", file=sys.stderr)
        sys.exit(1)
    print(f"PASS {n}")
if os.environ.get("FAKE_TEARDOWN_FAIL") == port:
    print("assert_clean_logs: [alert] found", file=sys.stderr)
    sys.exit(1)
"""


def selector_default(name):
    m = re.search(rf'^{name}="\$\{{PRECOMMIT_TEST_\w+:-(\d+)\}}"$',
                  SELECTOR.read_text(), re.MULTILINE)
    if m is None:
        m = re.search(rf"^{name}=(\d+)$", SELECTOR.read_text(), re.MULTILINE)
    return int(m.group(1))


CHILD_PID = "child.[0-9]*[0-9]"  # pid files of the fake descendants (not *.int)
LEADER_PID = "leader.[0-9]*[0-9]"  # pid files of the fake shard leaders
PROC = pathlib.Path("/proc")
# Wall time of a shard: a decimal, or "?" when the selector could not time it
# (bash < 5.1 has no `wait -n -p`; newer bash can return no pid).
WALL = r"(?:\d+\.\ds|\?)"


class AreaShards(unittest.TestCase):
    """Parallel @area shards: exact partition, failure propagation, disjoint
    port bands and unchanged gating (CI-P5-AREA-WALL)."""

    N = 11  # not a multiple of the default shard count

    def setUp(self):
        # unittest cleanups span setUp and the test; a with block cannot.  # pylint: disable=R1732
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.root = pathlib.Path(self._td.name)
        tools = self.root / "ci" / "tools"
        (tools / "areas").mkdir(parents=True)
        self.names = [f"test_t{i:02d}" for i in range(1, self.N + 1)]
        body = "".join(f"def {n}():\n    pass\n" for n in self.names[1:])
        (tools / "areas" / "fx.py").write_text(
            f"def {self.names[0]}(ng, redis):\n    pass\n" + body)
        (tools / "run_named.py").write_text(FAKE_RUNNER)
        (self.root / "map.tsv").write_text("src/x.c\tbuild\t@area fx\n")
        objs = self.root / ".build" / "nginx-9.9.9" / "objs"
        objs.mkdir(parents=True)
        self.ngx = objs / "nginx"
        self.ngx.write_text("#!/bin/sh\necho NGX_HTTP_CACHE_TURBO_TEST_FAULTS=1\n")
        self.ngx.chmod(0o755)
        bindir = self.root / "bin"
        bindir.mkdir()
        for n in ("fake-redis", "fake-mc"):
            f = bindir / n
            f.write_text("#!/bin/sh\n")
            f.chmod(0o755)
        self.env = {"PATH": f"{bindir}:{os.environ['PATH']}",
                    "PRECOMMIT_TESTS": "require",
                    "PRECOMMIT_REDIS_SERVER": "fake-redis",
                    "PRECOMMIT_MEMCACHED_SERVER": "fake-mc"}

    def run_sel(self, **env):
        e = dict(self.env)
        e.update(env)
        return sh("--map", str(self.root / "map.tsv"), "--files", "src/x.c",
                  root=self.root, env=e)

    @staticmethod
    def runs(r):
        """[(port, [names...], argv)] per run_named.py invocation."""
        out = []
        for line in r.stdout.splitlines():
            if line.startswith("RUN "):
                a = line.split()[1:]
                out.append((int(a[a.index("--port") + 1]),
                            [x for x in a if x.startswith("test_")], a))
        return out

    @property
    def launch_log(self):
        return self.root / "launches"

    def _shim(self, name, body):
        f = self.root / "bin" / name
        f.write_text("#!/bin/bash\n" + body)
        f.chmod(0o755)

    def _assert_prep_failure(self, r):
        # Runner stdout is redirected into shard files that a failed
        # preparation never replays, so check the launch marker file.
        self.assertFalse(self.launch_log.exists(), "a runner was launched")
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("precommit-tests: cannot prepare shard", r.stderr)
        self.assertIn("no shard was started", r.stderr)
        self.assertEqual(self.runs(r), [], r.stdout)  # no runner launched
        self.assertNotIn("PASS", r.stdout)

    def test_unusable_shard_tmpdir_fails_closed_before_any_launch(self):
        # mkdir of the LAST shard's tmp dir fails: no earlier shard may start.
        k = selector_default("SHARDS")
        self._shim("mkdir", f'case "${{*: -1}}" in *shard.{k - 1}.tmp) exit 1;; esac\n'
                            'exec /bin/mkdir "$@"\n')
        self._assert_prep_failure(self.run_sel(FAKE_LAUNCH_LOG=str(self.launch_log)))

    def test_unwritable_shard_names_fails_closed_before_any_launch(self):
        # A directory squats on the last shard's names path: the write fails.
        k = selector_default("SHARDS")
        self._shim("mktemp", 'd="$(/usr/bin/mktemp "$@")" || exit 1\n'
                             f'/bin/mkdir "$d/shard.{k - 1}.names"\n'
                             'printf "%s\\n" "$d"\n')
        self._assert_prep_failure(self.run_sel(FAKE_LAUNCH_LOG=str(self.launch_log)))

    def test_partition_runs_every_test_exactly_once(self):
        r = self.run_sel()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        runs = self.runs(r)
        k = selector_default("SHARDS")
        self.assertEqual(len(runs), k)
        flat = [n for _, names, _ in runs for n in names]
        self.assertEqual(sorted(flat), self.names)  # no drop, no duplicate
        self.assertEqual(len(flat), len(set(flat)))
        for s, (_, names, _) in enumerate(runs):
            self.assertEqual(names, self.names[s::k])  # round-robin, file order
            self.assertRegex(r.stdout, rf"shard {s + 1}/{k} PASS \({len(names)} tests, "
                                       rf"{WALL}, ports \d+-\d+\)")
        self.assertEqual(r.stdout.count("\nPASS test_"), self.N)

    def test_assignment_is_deterministic(self):
        a, b = self.run_sel(), self.run_sel()
        self.assertEqual(a.returncode, 0, a.stderr)

        def plan(r):  # shard wall times legitimately differ between runs
            return re.sub(rf"(?<=, ){WALL}(?=, ports)", "T", r.stdout)

        self.assertEqual(plan(a), plan(b))

    def test_shard_count_capped_by_test_count(self):
        r = self.run_sel(PRECOMMIT_TEST_SHARDS="8")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.runs(r)), 8)
        (self.root / "ci/tools/areas/fx.py").write_text(
            "def test_a():\n    pass\ndef test_b():\n    pass\n")
        r = self.run_sel(PRECOMMIT_TEST_SHARDS="8")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([names for _, names, _ in self.runs(r)],
                         [["test_a"], ["test_b"]])

    def test_one_shard_is_the_single_process_run(self):
        r = self.run_sel(PRECOMMIT_TEST_SHARDS="1")
        self.assertEqual(r.returncode, 0, r.stderr)
        runs = self.runs(r)
        self.assertEqual([(p, n) for p, n, _ in runs],
                         [(selector_default("PORT"), self.names)])
        self.assertNotIn("shard 1/1", r.stdout)

    def test_bad_shard_count_is_usage_error(self):
        # The last is 2**64 + 1: it must not wrap to 1 in 64-bit arithmetic.
        for bad in ("0", "9", "x", "-1", "08x", "18446744073709551617"):
            r = self.run_sel(PRECOMMIT_TEST_SHARDS=bad)
            self.assertEqual(r.returncode, 2, (bad, r.stderr))
            self.assertIn("PRECOMMIT_TEST_SHARDS must be 1..8", r.stderr)
            self.assertNotIn("RUN ", r.stdout)

    def test_band_beyond_safe_range_is_usage_error(self):
        floor = 32768
        rng = pathlib.Path("/proc/sys/net/ipv4/ip_local_port_range")
        if rng.exists():
            floor = int(rng.read_text(encoding="ascii").split()[0])
        # 4 bands of 64 end exactly at floor - 1: allowed; one more port is not.
        ok = self.run_sel(PRECOMMIT_TEST_PORT=str(floor - 256))
        self.assertEqual(ok.returncode, 0, ok.stderr)
        # 2**63 - 1: PORT_HI would wrap negative in 64-bit arithmetic.
        for bad in (str(floor - 255), "1023", "abc", "9223372036854775807"):
            r = self.run_sel(PRECOMMIT_TEST_PORT=bad)
            self.assertEqual(r.returncode, 2, (bad, r.stderr))
            self.assertNotIn("RUN ", r.stdout)

    def test_failing_shard_fails_group_and_names_the_test(self):
        k = selector_default("SHARDS")
        bad = self.names[5]  # shard index 5 % k
        r = self.run_sel(FAKE_FAIL=bad)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        s = 5 % k
        self.assertIn(f"FAIL shard {s + 1}/{k}", r.stderr)
        self.assertIn(f"{bad} did not pass", r.stderr)
        self.assertIn(f"in {bad}", r.stderr)  # the shard's own traceback
        self.assertIn("precommit-tests: FAIL: @area fx", r.stderr)
        # The other shards still ran to completion.
        for i, n in enumerate(self.names):
            if i % k != s:
                self.assertIn(f"PASS {n}", r.stdout)

    def interrupt_run(self, ignore_int=False, spawn=False, sig=signal.SIGINT,
                      fixture_tmp=None, pre_arm=None, then_sig=None, extra_env=None,
                      fast=0, ready_timeout=20, gate_file=None, to_group=False):
        """Start a hanging sharded run, send sig, return (rc, secs, marks).

        ignore_int makes the fake shards ignore SIGINT (a stuck shard); spawn
        gives each a descendant that ignores SIGINT and SIGTERM (spawn="int":
        one that handles SIGINT and records it in child.<port>.int).
        then_sig is sent to the selector alone 1 s after sig (a second signal
        while it is cleaning up); extra_env is added to the hook's environment.
        fixture_tmp (a test-owned dir) becomes the hook's TMPDIR and makes each
        fake shard create a TemporaryDirectory-style tree in its default temp.
        fast shards (FAKE_FAST_PORT in extra_env) finish at once and never hang;
        ready_timeout bounds the wait for the others' started marks; sig waits
        for gate_file (a path another actor writes) when given; to_group sends
        sig to the whole process group, like a terminal Ctrl-C (a foreground
        single run is a child that only the group signal reaches). The hook's
        stderr goes to self.hook_stderr."""
        k = selector_default("SHARDS") - fast
        marks = self.root / "marks"
        marks.mkdir()
        env = dict(os.environ, **self.env, PRECOMMIT_ROOT=str(self.root),
                   FAKE_HANG=str(marks))
        for v in ("PRECOMMIT_TEST_PORT", "PRECOMMIT_TEST_SHARDS", "PRECOMMIT_BUILD_DIR"):
            env.pop(v, None)
        if ignore_int:
            env["FAKE_IGNORE_INT"] = "1"
        if spawn:
            env["FAKE_SPAWN"] = "int" if spawn == "int" else "1"
        env.update(extra_env or {})
        if pre_arm is not None:
            env["FAKE_PRE_ARM_SLEEP"] = str(pre_arm)
        if fixture_tmp is not None:
            env["TMPDIR"] = str(fixture_tmp)
            env["FAKE_FIXTURE"] = "1"
        self.hook_stderr = self.root / "hook.stderr"
        err_f = open(self.hook_stderr, "wb")  # pylint: disable=R1732  # noqa: SIM115 (closed by addCleanup)
        self.addCleanup(err_f.close)
        # Start from a default SIGINT so the test does not depend on how the
        # test runner itself was started (children inherit the disposition).
        old = signal.signal(signal.SIGINT, signal.SIG_DFL)
        try:
            proc = subprocess.Popen(  # pylint: disable=R1732
                ["bash", str(SELECTOR), "--map", str(self.root / "map.tsv"),
                 "--files", "src/x.c"], env=env, cwd=self.root,
                stdout=subprocess.DEVNULL, stderr=err_f,
                start_new_session=True)
        finally:
            signal.signal(signal.SIGINT, old)
        with proc as p:
            try:
                deadline = time.monotonic() + ready_timeout
                while len(list(marks.glob("started.*"))) < k and time.monotonic() < deadline:
                    time.sleep(0.1)
                self.assertEqual(len(list(marks.glob("started.*"))), k,
                                 self.marks_diag(marks, None))
                if spawn:  # the descendants publish their pid after the leader
                    while (len(list(marks.glob(CHILD_PID))) < k
                           and time.monotonic() < deadline):
                        time.sleep(0.05)
                    self.assertEqual(len(list(marks.glob(CHILD_PID))), k,
                                     self.marks_diag(marks, None))
                while (gate_file is not None and not self.has_content(gate_file)
                       and time.monotonic() < deadline):
                    time.sleep(0.05)
                if gate_file is not None:
                    self.assertTrue(self.has_content(gate_file), "gate never opened")
                t0 = time.monotonic()
                if to_group:
                    os.killpg(p.pid, sig)
                else:
                    p.send_signal(sig)
                if then_sig is not None:
                    time.sleep(1)
                    p.send_signal(then_sig)
                rc = p.wait(timeout=20)
                return rc, time.monotonic() - t0, marks
            except BaseException:
                # A failed startup/wait must not leave `with proc` waiting for
                # fake shards that sleep for a minute: stop everything now.
                self.reap_children(marks, p.pid)
                raise
            finally:
                # On success the kill is deferred so the survivor assertions
                # run first (a group kill here would hide a leak).
                self.addCleanup(self.reap_children, marks, p.pid)

    @staticmethod
    def has_content(path):
        return path.is_file() and path.stat().st_size > 0

    @staticmethod
    def marks_diag(marks, secs):
        """Failure message naming which shard ports lack each mark."""
        k = selector_default("SHARDS")
        ports = [selector_default("PORT") + 64 * i for i in range(k)]
        miss = {kind: [x for x in ports if not (marks / f"{kind}.{x}").exists()]
                for kind in ("started", "intr")}
        return (f"secs={secs} shards={k} ports without started mark="
                f"{miss['started']} ports without intr mark={miss['intr']}")

    def assert_intr_marks(self, marks, secs):
        self.assertEqual(len(list(marks.glob("intr.*"))), selector_default("SHARDS"),
                         self.marks_diag(marks, secs))

    @staticmethod
    def owned_pids(marks):
        """Pids of every live process that inherited this test's FAKE_HANG
        marks dir: fake shards and their descendants, found from the process
        table, so a launcher that has entered its own group but never wrote
        leader.<port> is still ours. A zombie has no readable environment."""
        needle = b"FAKE_HANG=" + str(marks).encode()
        found = []
        try:
            entries = list(PROC.iterdir())
        except OSError:  # no /proc: the callers fall back to killpg / pid files
            return []
        for d in entries:
            if d.name.isdigit() and int(d.name) != os.getpid():
                with contextlib.suppress(OSError):
                    if needle in (d / "environ").read_bytes().split(b"\0"):
                        found.append(int(d.name))
        return found

    def require_proc(self):
        """Skip when /proc cannot be enumerated: owned_pids() then returns []
        and a survivor assertion on it would pass vacuously."""
        try:
            next(iter(PROC.iterdir()))
        except (OSError, StopIteration):
            self.skipTest("/proc is not enumerable; survivors cannot be observed")

    @staticmethod
    def reap_children(marks, sid):
        """Kill leftover fake descendants after the assertions have run (a
        group kill in the return path would hide a survivor). Ownership comes
        from the environment, not from the readiness files the fakes write."""
        with contextlib.suppress(ProcessLookupError):
            os.killpg(sid, signal.SIGKILL)
        for f in marks.glob(LEADER_PID):  # shards lead their own groups
            with contextlib.suppress(ValueError, ProcessLookupError, OSError):
                os.killpg(int(f.read_text()), signal.SIGKILL)
        for f in marks.glob(CHILD_PID):
            with contextlib.suppress(ValueError, ProcessLookupError, OSError):
                os.kill(int(f.read_text()), signal.SIGKILL)
        deadline = time.monotonic() + 5  # a launcher mid-fork may still spawn
        while time.monotonic() < deadline:
            pids = AreaShards.owned_pids(marks)
            if not pids:
                break
            for pid in pids:
                with contextlib.suppress(ProcessLookupError, OSError):
                    os.kill(pid, signal.SIGKILL)
            time.sleep(0.01)

    @staticmethod
    def alive(pid):
        """True for a live, non-zombie process. A missing process is dead; an
        unreadable /proc is never read as "dead" (kill 0 probes instead)."""
        if not (PROC / "self" / "stat").exists():
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return False
            except PermissionError:
                return True
            return True
        try:
            stat = (PROC / str(pid) / "stat").read_text(encoding="ascii")
        except (FileNotFoundError, ProcessLookupError):  # gone (ESRCH mid-read)
            return False
        return stat.rsplit(")", 1)[1].split()[0] != "Z"

    def assert_leaders_gone(self, marks):
        """Every fake shard leader (and so its group) is gone: a stuck leader
        must not survive the hook even when it has no descendant."""
        pids = [int(f.read_text(encoding="ascii")) for f in marks.glob(LEADER_PID)]
        self.assertEqual(len(pids), selector_default("SHARDS"))
        deadline = time.monotonic() + 3
        while any(self.alive(x) for x in pids) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual([x for x in pids if self.alive(x)], [])

    def assert_no_survivor(self, marks):
        self.assert_leaders_gone(marks)
        pids = [int(f.read_text(encoding="ascii")) for f in marks.glob(CHILD_PID)]
        self.assertEqual(len(pids), selector_default("SHARDS"))
        deadline = time.monotonic() + 3
        while any(self.alive(x) for x in pids) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual([x for x in pids if self.alive(x)], [])

    def test_interrupt_leaves_no_shard_descendant(self):
        # A descendant that ignores SIGINT and SIGTERM (a hung nginx) must be
        # killed with its shard's group; the hook still exits 130.
        rc, secs, marks = self.interrupt_run(ignore_int=True, spawn=True)
        self.assertEqual(rc, 130, self.marks_diag(marks, secs))
        self.assertLess(secs, 20, self.marks_diag(marks, secs))
        self.assert_no_survivor(marks)

    def test_terminate_leaves_no_shard_descendant(self):
        rc, secs, marks = self.interrupt_run(ignore_int=True, spawn=True,
                                             sig=signal.SIGTERM)
        self.assertEqual(rc, 143, self.marks_diag(marks, secs))
        self.assertLess(secs, 20, self.marks_diag(marks, secs))
        self.assert_no_survivor(marks)

    def test_forced_stop_leaves_no_shard_fixture_tree(self):
        # run_named.py's TemporaryDirectory teardown is skipped when the shard
        # is SIGTERM/SIGKILLed; its fixture tree must still sit under the hook's
        # scratch dir so the EXIT trap removes it. TMPDIR is test-owned, so the
        # assertion is deterministic and covers every depth.
        scratch = self.root / "scratch"
        scratch.mkdir()
        rc, secs, marks = self.interrupt_run(ignore_int=True, spawn=True,
                                             fixture_tmp=scratch)
        self.assertEqual(rc, 130, self.marks_diag(marks, secs))
        self.assert_no_survivor(marks)
        self.assertEqual(sorted(str(x) for x in scratch.rglob("cache-turbo-named-*")), [])
        self.assertEqual(list(scratch.iterdir()), [])  # the hook's own tree is gone too

    def test_interrupt_signals_the_whole_shard_group_gracefully(self):
        # The leader and its descendant both handle SIGINT: the group signal
        # must reach the descendant, not only the leader.
        rc, secs, marks = self.interrupt_run(spawn="int")
        self.assertEqual(rc, 130, self.marks_diag(marks, secs))
        self.assert_intr_marks(marks, secs)
        # Each descendant itself received SIGINT (not only the leader).
        self.assertEqual(len(list(marks.glob("child.*.int"))), selector_default("SHARDS"),
                         self.marks_diag(marks, secs))
        self.assert_no_survivor(marks)

    def test_a_second_signal_does_not_cut_cleanup_short(self):
        # A second INT/TERM during the escalation must not abandon it: the
        # descendants ignore INT and TERM, so only the KILL step stops them, and
        # the scratch tree is removed last. The first signal's status is kept.
        scratch = self.root / "scratch"
        scratch.mkdir()
        rc, secs, marks = self.interrupt_run(
            ignore_int=True, spawn=True, fixture_tmp=scratch,
            sig=signal.SIGINT, then_sig=signal.SIGTERM)
        self.assertEqual(rc, 130, self.marks_diag(marks, secs))
        self.assertGreater(secs, 4, self.marks_diag(marks, secs))  # full grace waited
        self.assert_no_survivor(marks)
        self.assertEqual(list(scratch.iterdir()), [])

    def kill_shim(self, reaped=False):
        """BASH_ENV shim that logs every signalling `kill` (not -0) to a file;
        with KILL_FAIL_GROUP set, a group kill (negative pid) fails unsent.
        reaped=True also makes `wait -n -p VAR` append the pid it reaped to
        $REAPED_LOG, so a test can wait for a shard to be reaped."""
        shim = self.root / "kill-shim.sh"
        shim.write_text(
            'kill() {\n'
            '  case "$1" in -0) builtin kill "$@"; return;; esac\n'
            '  printf "%s\\n" "$*" >> "$KILL_LOG"\n'
            '  if [ -n "${KILL_FAIL_GROUP:-}" ]; then\n'
            '    case "$*" in *" -"[0-9]*) return 1;; esac\n'
            '  fi\n'
            '  builtin kill "$@"\n'
            '}\n'
            + ('wait() {\n'
               '  builtin wait "$@"; local r=$?\n'
               '  if [ "$1" = -n ] && [ -n "${!3:-}" ]; then\n'
               '    printf "%s\\n" "${!3}" >> "$REAPED_LOG"\n'
               '  fi\n'
               '  return "$r"\n'
               '}\n' if reaped else ''))
        return shim, self.root / "kill.log"

    def test_leader_is_signalled_directly_only_when_the_group_signal_fails(self):
        shim, log = self.kill_shim()
        env = {"BASH_ENV": str(shim), "KILL_LOG": str(log)}
        rc, secs, marks = self.interrupt_run(extra_env=env)
        self.assertEqual(rc, 130, self.marks_diag(marks, secs))
        self.assert_intr_marks(marks, secs)
        calls = log.read_text().splitlines()
        self.assertTrue(any(re.fullmatch(r"-INT -- -\d+", c) for c in calls), calls)
        # the group signal reached every leader: no direct per-pid signal
        self.assertEqual([c for c in calls if re.fullmatch(r"-\w+ \d+", c)], [])

    def test_leader_is_signalled_directly_when_the_group_does_not_exist(self):
        # The instant before setpgrp there is no group: the plain pid is the
        # fallback, and the shards still stop.
        shim, log = self.kill_shim()
        env = {"BASH_ENV": str(shim), "KILL_LOG": str(log), "KILL_FAIL_GROUP": "1"}
        rc, secs, marks = self.interrupt_run(extra_env=env)
        self.assertEqual(rc, 130, self.marks_diag(marks, secs))
        self.assert_intr_marks(marks, secs)
        direct = [c for c in log.read_text().splitlines() if re.fullmatch(r"-INT \d+", c)]
        self.assertEqual(len(direct), selector_default("SHARDS"), direct)

    def test_group_member_outliving_its_shard_leader_is_stopped(self):
        # Every leader exits (as after SIGKILL/OOM) while a descendant in its
        # group keeps running: run_area must stop it before the pids are
        # cleared, by group only (a reaped leader's pid may be recycled).
        shim, log = self.kill_shim()
        marks = self.root / "marks"
        marks.mkdir()
        env = dict(self.env, FAKE_ORPHAN=str(marks), BASH_ENV=str(shim),
                   KILL_LOG=str(log))
        self.addCleanup(self.reap_orphans, marks)
        r = self.run_sel(**env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        pids = [int(f.read_text(encoding="ascii")) for f in marks.glob("orphan.[0-9]*[0-9]")]
        self.assertEqual(len(pids), selector_default("SHARDS"))
        deadline = time.monotonic() + 3
        while any(self.alive(x) for x in pids) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual([x for x in pids if self.alive(x)], [])
        calls = log.read_text().splitlines()
        self.assertTrue(any(re.fullmatch(r"-INT -- -\d+", c) for c in calls), calls)
        # never the plain pid once the leaders are reaped
        self.assertEqual([c for c in calls if re.fullmatch(r"-\w+ \d+", c)], [])

    @staticmethod
    def reap_orphans(marks):
        for f in marks.glob("orphan.[0-9]*[0-9]"):
            with contextlib.suppress(ValueError, ProcessLookupError, OSError):
                os.kill(int(f.read_text()), signal.SIGKILL)

    def test_reaped_shard_is_never_signalled_by_plain_pid(self):
        # Shard 0 completes and is reaped while the others still run; an
        # interrupt then must not fall back to its plain pid (the OS may have
        # recycled it), only probe/signal its group. The others, not yet
        # reaped, keep the plain-pid fallback for the pre-setpgrp window.
        shim, log = self.kill_shim(reaped=True)
        reaped_log = self.root / "reaped.log"
        env = {"BASH_ENV": str(shim), "KILL_LOG": str(log),
               "REAPED_LOG": str(reaped_log), "KILL_FAIL_GROUP": "1",
               "FAKE_FAST_PORT": str(selector_default("PORT"))}
        rc, secs, marks = self.interrupt_run(extra_env=env, fast=1,
                                             gate_file=reaped_log)
        self.assertEqual(rc, 130, self.marks_diag(marks, secs))
        reaped = reaped_log.read_text().split()
        self.assertEqual(len(reaped), 1, reaped)
        calls = log.read_text().splitlines()
        direct = [c.split()[1] for c in calls if re.fullmatch(r"-\w+ \d+", c)]
        running = [f.read_text(encoding="ascii") for f in marks.glob(LEADER_PID)]
        self.assertEqual(len(running), selector_default("SHARDS") - 1)
        self.assertNotIn(reaped[0], direct, calls)
        self.assertEqual(sorted(set(direct)), sorted(running), calls)
        # its group stays eligible for cleanup
        self.assertIn(f"-INT -- -{reaped[0]}", calls)

    def test_failed_startup_reaps_a_launcher_that_never_published(self):
        # One launcher enters its own group (setpgrp) and stalls before it
        # writes leader.<port>: the readiness wait times out and the test fails
        # its startup. Nothing it left may survive, though no readiness file
        # names it (ownership is tracked from the process table, not from marks).
        self.require_proc()
        base = selector_default("PORT")
        with self.assertRaises(AssertionError):
            self.interrupt_run(ready_timeout=3, extra_env={
                "FAKE_STALL_PORT": str(base), "FAKE_PRE_LEADER_STALL": "30"})
        marks = self.root / "marks"
        self.assertFalse((marks / f"leader.{base}").exists())
        deadline = time.monotonic() + 3
        while self.owned_pids(marks) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(self.owned_pids(marks), [])

    def test_interrupt_replays_captured_shard_stderr(self):
        # A shard's stderr is buffered in the hook's scratch tree and replayed
        # after the run; an interrupted run must not delete the only copy.
        rc, secs, marks = self.interrupt_run(
            extra_env={"FAKE_STDERR_MSG": "shard-traceback-marker"})
        self.assertEqual(rc, 130, self.marks_diag(marks, secs))
        err = self.hook_stderr.read_text(encoding="utf-8")
        base = selector_default("PORT")
        for s in range(selector_default("SHARDS")):
            self.assertIn(f"shard-traceback-marker {base + 64 * s}", err)

    def test_interrupt_replays_current_group_stderr_not_stale(self):
        # Group 1 (fx, SHARDS shards) finishes and leaves stderr in its shard
        # files; group 2 (fy, two tests so only two shards) is interrupted.
        # The replay must name group 2's two shard logs only, never group 1's
        # leftover shard.2/shard.3 logs.
        tools = self.root / "ci" / "tools" / "areas"
        (tools / "fy.py").write_text("def test_u01():\n    pass\ndef test_u02():\n    pass\n")
        (self.root / "map.tsv").write_text(
            "src/x.c\tbuild\t@area fx\nsrc/x.c\tbuild\t@area fy\n")
        k = selector_default("SHARDS")
        rc, secs, marks = self.interrupt_run(fast=k - 2, extra_env={
            "FAKE_HANG_PREFIX": "test_u",
            "FAKE_STDERR_MSG": "shard-stderr-marker"})
        self.assertEqual(rc, 130, self.marks_diag(marks, secs))
        err = self.hook_stderr.read_text(encoding="utf-8")
        replayed = re.findall(r"interrupted; captured stderr of (shard\.\d+\.err)", err)
        self.assertEqual(replayed, ["shard.0.err", "shard.1.err"], err)

    def test_interrupt_in_single_test_group_does_not_replay_prior_group_stderr(self):
        # Group 1 (fx, SHARDS shards) finishes and leaves stderr in its shard
        # files; group 2 (fz) has exactly one test, so it takes the single-run
        # path and is interrupted. Group 1's captured shard logs must not be
        # replayed as if they belonged to the interrupted run.
        tools = self.root / "ci" / "tools" / "areas"
        (tools / "fz.py").write_text("def test_z01():\n    pass\n")
        (self.root / "map.tsv").write_text(
            "src/x.c\tbuild\t@area fx\nsrc/x.c\tbuild\t@area fz\n")
        k = selector_default("SHARDS")
        rc, secs, marks = self.interrupt_run(fast=k - 1, to_group=True, extra_env={
            "FAKE_HANG_PREFIX": "test_z",
            "FAKE_STDERR_MSG": "stale-group-stderr-marker"})
        self.assertEqual(rc, 130, self.marks_diag(marks, secs))
        err = self.hook_stderr.read_text(encoding="utf-8")
        self.assertNotIn("interrupted; captured stderr of", err)

    def test_unreaped_launcher_check_skips_when_proc_is_unavailable(self):
        # The vacuous-pass guard: with /proc unlistable the test above skips
        # before launching anything; with a listable /proc it does not.
        real_iterdir = pathlib.Path.iterdir

        def iterdir(path):
            if path == PROC:
                raise FileNotFoundError(str(path))
            return real_iterdir(path)

        with mock.patch.object(pathlib.Path, "iterdir", iterdir), \
                self.assertRaises(unittest.SkipTest):
            self.require_proc()
        self.require_proc()  # normal path: no skip (the host has a /proc)

    def test_no_proc_falls_back_to_group_and_pid_file_kills(self):
        # With /proc unlistable owned_pids() finds nothing instead of raising,
        # and reap_children still stops the group and the published pids.
        marks = self.root / "marks"
        marks.mkdir()
        real_iterdir = pathlib.Path.iterdir

        def iterdir(path):
            if path == PROC:
                raise FileNotFoundError(str(path))
            return real_iterdir(path)

        with mock.patch.object(pathlib.Path, "iterdir", iterdir):
            self.assertEqual(self.owned_pids(marks), [])
            (sleeper,) = self.start_sleepers(1, self.addCleanup)
            (marks / "leader.20224").write_text(str(sleeper.pid), encoding="ascii")
            self.reap_children(marks, 2**22 + 1)  # no such group: ignored
        sleeper.wait(timeout=5)
        self.assertEqual(sleeper.returncode, -signal.SIGKILL)

    def test_fake_pid_files_are_published_atomically(self):
        # With a stall between creating and writing a pid file, a reader that
        # polls the published names must never see an empty or partial file.
        marks = self.root / "marks"
        marks.mkdir()
        env = dict(os.environ, FAKE_HANG=str(marks), FAKE_SPAWN="1",
                   FAKE_PUBLISH_STALL="0.5")
        proc = subprocess.Popen(  # pylint: disable=R1732
            [sys.executable, str(self.root / "ci" / "tools" / "run_named.py"),
             "--port", "20224", "test_t01"], env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True)
        self.addCleanup(proc.wait)
        self.addCleanup(self.reap_children, marks, proc.pid)
        seen = []
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            files = list(marks.glob(LEADER_PID)) + list(marks.glob(CHILD_PID))
            seen += [f.read_text(encoding="ascii") for f in files]
            if any(marks.glob(LEADER_PID)) and any(marks.glob(CHILD_PID)):
                break
            time.sleep(0.01)
        self.assertTrue(any(marks.glob(CHILD_PID)), "descendant never published")
        self.assertTrue(seen)
        self.assertEqual([x for x in seen if not x.isdigit()], [])

    def start_sleepers(self, n, register):
        """n sleepers, each in its own session; register(fn, arg) is called
        right after each Popen succeeds, before anything else can fail."""
        procs = []
        for _ in range(n):
            q = subprocess.Popen(["sleep", "60"], start_new_session=True)  # pylint: disable=R1732
            register(self.stop_proc, q)
            procs.append(q)
        return procs

    @staticmethod
    def stop_proc(q):
        q.kill()
        q.wait()

    def test_sleeper_cleanup_is_registered_before_the_next_launch(self):
        real, made, todo = subprocess.Popen, [], []

        def flaky(*a, **kw):
            if made:
                raise OSError("second launch fails")
            made.append(real(*a, **kw))
            return made[0]

        # Safety net only; it runs after the assertion below has been judged.
        self.addCleanup(lambda: [self.stop_proc(q) for q in made])
        with mock.patch.object(subprocess, "Popen", flaky), self.assertRaises(OSError):
            self.start_sleepers(2, lambda fn, arg: todo.append((fn, arg)))
        for fn, arg in todo:
            fn(arg)
        self.assertIsNotNone(made[0].poll(), "first sleeper still running")

    def test_unknown_wall_time_is_a_supported_pass(self):
        # With no pid from `wait -n -p` (bash < 5.1, or a lost race) the shard
        # lines carry "?" for the wall time; the group still passes.
        shim = self.root / "shim.sh"
        shim.write_text('wait() { if [ "$1" = -n ]; then unset "$3"; return 127; fi\n'
                        '        builtin wait "$@"; }\n')
        r = self.run_sel(BASH_ENV=str(shim))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        k = selector_default("SHARDS")
        for s in range(k):
            self.assertRegex(r.stdout, rf"shard {s + 1}/{k} PASS \(\d+ tests, {WALL}, ports")
        self.assertIn(", ?, ports", r.stdout)  # the fallback really was taken

    def test_liveness_probe_never_reads_unreadable_proc_as_exit(self):
        dead = subprocess.Popen(["true"])  # pylint: disable=R1732
        dead.wait()
        for proc in (PROC, self.root / "no-proc"):  # real procfs, then none
            with mock.patch.object(sys.modules[__name__], "PROC", proc):
                self.assertTrue(self.alive(os.getpid()), proc)
                self.assertFalse(self.alive(dead.pid), proc)

    def test_leader_survivor_check_sees_a_live_leader_group(self):
        # A stuck leader with no descendant must be seen by the survivor check
        # (and be killed by the cleanup), not only descendants' pid files.
        marks = self.root / "marks"
        marks.mkdir()
        k = selector_default("SHARDS")
        procs = self.start_sleepers(k, self.addCleanup)
        for i, q in enumerate(procs):
            (marks / f"leader.{20000 + i}").write_text(str(q.pid))
        with mock.patch.object(time, "monotonic", side_effect=iter(range(0, 1000, 2))), \
                mock.patch.object(time, "sleep"), self.assertRaises(AssertionError):
            self.assert_leaders_gone(marks)
        self.reap_children(marks, 2 ** 22)  # no such session: only the leaders
        for q in procs:
            q.wait(timeout=5)
        self.assert_leaders_gone(marks)

    def test_wait_n_without_a_pid_does_not_abort_a_passing_group(self):
        # `wait -n -p fin` can return 127 and leave `fin` unset; under set -u
        # the selector must not abort with an unbound variable. Forced here
        # with a BASH_ENV `wait` that mimics that return (the real race is not
        # deterministic).
        shim = self.root / "shim.sh"
        shim.write_text('wait() { if [ "$1" = -n ]; then unset "$3"; return 127; fi\n'
                        '        builtin wait "$@"; }\n')
        r = self.run_sel(BASH_ENV=str(shim))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("unbound variable", r.stderr)
        self.assertEqual(r.stdout.count("\nPASS test_"), self.N)

    def test_interrupt_reaches_every_running_shard_promptly(self):
        # A `&` job of a non-interactive shell starts with SIGINT ignored, and
        # python then never raises KeyboardInterrupt; the selector must undo
        # that or Ctrl-C waits for every shard to finish.
        rc, secs, marks = self.interrupt_run()
        self.assertEqual(rc, 130, self.marks_diag(marks, secs))
        self.assertLess(secs, 20, self.marks_diag(marks, secs))
        self.assert_intr_marks(marks, secs)
        self.assert_leaders_gone(marks)

    def test_interrupt_before_the_handler_is_armed_still_marks_every_shard(self):
        # Regression: a shard descheduled between its start and the armed
        # handler (here forced by a 1.5 s pre-arm sleep) must not publish its
        # started mark early, or the interrupt kills it outside the handler.
        rc, secs, marks = self.interrupt_run(pre_arm=1.5)
        self.assertEqual(rc, 130, self.marks_diag(marks, secs))
        self.assertLess(secs, 20, self.marks_diag(marks, secs))
        self.assert_intr_marks(marks, secs)
        self.assert_leaders_gone(marks)

    def test_interrupt_of_a_stuck_shard_is_bounded(self):
        # Shards that keep ignoring SIGINT are terminated after the grace
        # period instead of the hook waiting for the whole test list.
        rc, secs, marks = self.interrupt_run(ignore_int=True)
        self.assertEqual(rc, 130, self.marks_diag(marks, secs))
        self.assertGreater(secs, 4, self.marks_diag(marks, secs))  # grace was used
        self.assertLess(secs, 20, self.marks_diag(marks, secs))
        self.assertEqual(list(marks.glob("intr.*")), [],  # SIGINT was ignored
                         self.marks_diag(marks, secs))
        self.assert_leaders_gone(marks)  # no descendant: the leader groups

    def test_teardown_failure_of_a_shard_fails_group(self):
        k = selector_default("SHARDS")
        port = selector_default("PORT") + 64 * (k - 1)
        r = self.run_sel(FAKE_TEARDOWN_FAIL=str(port))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn(f"FAIL shard {k}/{k}", r.stderr)
        self.assertIn("teardown/log check failed", r.stderr)

    def test_each_shard_has_its_own_band_and_l2_servers(self):
        r = self.run_sel()
        self.assertEqual(r.returncode, 0, r.stderr)
        base = selector_default("PORT")
        runs = self.runs(r)
        self.assertEqual([p for p, _, _ in runs],
                         [base + 64 * s for s in range(len(runs))])
        for _, _, argv in runs:
            self.assertIn("--redis-server", argv)
            self.assertIn("--memcached-server", argv)
            self.assertIn("--fault-injection", argv)

    def test_fault_only_tests_are_dropped_before_partition(self):
        self.ngx.write_text("#!/bin/sh\necho plain\n")
        gated = self.names[2]
        (self.root / "ci/tools/test_runtime.py").write_text(
            "def run_all(ng, origin):\n"
            "    if ng.fault_injection:\n"
            f"        {gated}()\n")
        r = self.run_sel()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f"SKIP fault-only {gated}", r.stdout)
        kept = [n for n in self.names if n != gated]
        runs = sorted(self.runs(r))
        k = min(selector_default("SHARDS"), len(kept))
        self.assertEqual(len(runs), k)
        for s, (_, names, argv) in enumerate(runs):
            # the slice of the FILTERED list: partitioning first and dropping
            # the gated test afterwards would shift every later test's shard
            self.assertEqual(names, kept[s::k], argv)
            self.assertNotIn("--fault-injection", argv)

    def test_stale_build_fails_closed_except_off(self):
        src = self.root / "src"
        src.mkdir()
        (src / "ngx_http_cache_turbo_x.c").write_text("x\n")
        os.utime(self.ngx, (1, 1))
        for mode in ("auto", "require"):
            r = self.run_sel(PRECOMMIT_TESTS=mode)
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertIn("FAIL (stale build)", r.stderr)
            self.assertIn("ngx_http_cache_turbo_x.c", r.stderr)
            self.assertIn("ci/tools/ci-build.sh", r.stderr)
            self.assertNotIn("SKIP", r.stderr)
            self.assertEqual(self.runs(r), [])
        r = self.run_sel(PRECOMMIT_TESTS="off")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.runs(r), [])

    def test_dry_run_lists_shards_and_runs_nothing(self):
        r = sh("--map", str(self.root / "map.tsv"), "--dry-run", "--files",
               "src/x.c", root=self.root, env=self.env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.runs(r), [])
        self.assertRegex(r.stdout, r"\n  shards \[fx\]: up to 4 parallel "
                         r"run_named\.py \(test i -> shard i mod 4\), "
                         r"ports 20224-20479\n")


class Http2Gate(unittest.TestCase):
    """CT-PRECOMMIT-L2-H2-GATE: tests that need --with-http_v2_module are a loud
    SKIP on a build without it (FAIL under require) and still selected on one
    with it. The set comes from each test's own source (h2_only_names)."""

    # name -> body: an h2 kind in the name, a loop over kinds (name carries no
    # h2 marker), a require_http2 call, the hostile matrix (by name) and two
    # plain tests (an http1 one and one that only mentions "http" in a comment).
    BODIES: ClassVar[dict[str, str]] = {
        "test_l2_abort_redis_get_basic": "    pass\n",
        "test_l2_abort_redis_get_h2_close_before": "    run_abort_arm(1)\n",
        "test_l2_abort_cold_wait_before_first_wake":
            "    for kind in (\"http1_rst\", \"h2_rst_stream\"):\n        pass\n",
        "test_l2_abort_clean_one": "    rig.node.require_http2()\n",
        "test_hostile_http2_matrix": "    pass\n",
        "test_l2_abort_scan_walk_x": "    # http only; the h2 twin calls require_http2\n    pass\n",
    }
    H2: ClassVar[list[str]] = [
        "test_l2_abort_redis_get_h2_close_before", "test_l2_abort_cold_wait_before_first_wake",
        "test_l2_abort_clean_one", "test_hostile_http2_matrix"]
    PLAIN_NAMES: ClassVar[list[str]] = ["test_l2_abort_redis_get_basic", "test_l2_abort_scan_walk_x"]
    N = AreaShards.N

    def setUp(self):
        AreaShards.setUp(self)
        self.names = list(self.BODIES)
        self.write_area(self.names)
        self.set_build("NGX_HTTP_CACHE_TURBO_TEST_FAULTS=1")

    def write_area(self, names):
        (self.root / "ci/tools/areas/fx.py").write_text(
            "".join(f"def {n}():\n{self.BODIES[n]}" for n in names))

    def set_build(self, text):
        self.ngx.write_text(f"#!/bin/sh\necho '{text}'\n")

    def run_sel(self, **env):
        return AreaShards.run_sel(self, **env)

    def ran(self, r):
        return sorted(n for _, names, _ in AreaShards.runs(r) for n in names)

    def test_plain_build_skips_every_h2_arm_loudly_and_passes(self):
        r = self.run_sel(PRECOMMIT_TESTS="auto")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for n in self.H2:
            self.assertEqual(r.stdout.count(f"*** SKIP *** (NOT RUN) http2-only {n} "), 1, r.stdout)
        self.assertEqual(self.ran(r), sorted(self.PLAIN_NAMES))

    def test_plain_build_under_require_fails_and_runs_nothing(self):
        r = self.run_sel(PRECOMMIT_TESTS="require")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("PRECOMMIT_TESTS=require): build lacks --with-http_v2_module; 4 HTTP/2", r.stderr)
        self.assertEqual(self.ran(r), [])

    def test_flag_inside_another_argument_is_not_an_http2_build(self):
        self.set_build("--prefix=/tmp/--with-http_v2_module --with-debug")
        r = self.run_sel(PRECOMMIT_TESTS="require")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.ran(r), [])

    def test_http2_build_among_other_arguments_selects_every_arm(self):
        self.set_build("configure arguments: --with-debug --with-http_v2_module --with-http_ssl_module")
        r = self.run_sel(PRECOMMIT_TESTS="require")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.ran(r), sorted(self.names))

    def test_fault_dropped_h2_test_does_not_fail_require_again(self):
        # A test that is both h2-only and fault-only: the fault gate already
        # dropped it, so under require only the remaining h2 tests count.
        self.write_area(self.PLAIN_NAMES + [self.H2[0]])
        self.set_build("--with-debug")
        (self.root / "ci/tools/test_runtime.py").write_text(
            "def run_all(ng, origin):\n"
            "    if ng.fault_injection:\n"
            f"        {self.H2[0]}()\n")
        r = self.run_sel(PRECOMMIT_TESTS="require")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f"SKIP fault-only {self.H2[0]}", r.stdout)
        self.assertNotIn("http2-only", r.stdout)
        self.assertEqual(self.ran(r), sorted(self.PLAIN_NAMES))

    def test_http2_build_selects_every_h2_arm(self):
        self.set_build("--with-http_v2_module")
        r = self.run_sel(PRECOMMIT_TESTS="require")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("http2-only", r.stdout)
        self.assertEqual(self.ran(r), sorted(self.names))

    def test_failing_h2_arm_on_http2_build_still_fails(self):
        self.set_build("--with-http_v2_module")
        r = self.run_sel(FAKE_FAIL=self.H2[0])
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)

    def test_failing_plain_arm_still_fails_with_the_skips_present(self):
        r = self.run_sel(PRECOMMIT_TESTS="auto", FAKE_FAIL=self.PLAIN_NAMES[0])
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("http2-only " + self.H2[0], r.stdout)

    def test_area_of_only_h2_arms_is_a_loud_skip_on_a_plain_build(self):
        self.write_area(self.H2)
        r = self.run_sel(PRECOMMIT_TESTS="auto")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("every test of @area fx is http2-only", r.stdout)
        self.assertEqual(self.ran(r), [])


class AreaBudgets(unittest.TestCase):
    """Advisory per-area wall budgets (CT-PRECOMMIT-AREA-BUDGETS): a report
    only, never an exit-code change, a skipped test or a failure."""

    # A frozen clock (EPOCHREALTIME unset, then a plain variable) makes the
    # measured wall exactly 0.000s, so the budget boundary is exact.
    N = AreaShards.N
    FROZEN = "unset EPOCHREALTIME\nEPOCHREALTIME=100.000000\n"

    def setUp(self):
        AreaShards.setUp(self)
        self.budgets = self.root / "budgets.tsv"

    def run_sel(self, rows=None, frozen=False, **env):
        if rows is not None:
            self.budgets.write_text(rows)
        env["PRECOMMIT_AREA_BUDGETS"] = str(self.budgets)
        if frozen:
            shim = self.root / "clock.sh"
            shim.write_text(self.FROZEN)
            env["BASH_ENV"] = str(shim)
        return AreaShards.run_sel(self, **env)

    @staticmethod
    def row(budget):
        return f"fx\t{budget}\t1.0\t2026-12-03\ttest env\n"

    def test_over_budget_warns_and_keeps_exit_zero(self):
        r = self.run_sel(self.row(0))  # any real run takes more than 0s
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        m = re.search(r"WARN area fx wall (\d+\.\d{3})s exceeds budget 0s "
                      r"\(source ([^ ]+), measured 1\.0s on 2026-12-03; advisory", r.stderr)
        self.assertIsNotNone(m, r.stderr)
        self.assertEqual(r.stderr.count("WARN area fx"), 1)
        self.assertEqual(r.stdout.count("\nPASS test_"), self.N)  # nothing skipped

    def test_under_budget_is_silent(self):
        r = self.run_sel(self.row(100000))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("WARN", r.stderr)
        self.assertNotIn("note area", r.stderr)
        self.assertRegex(r.stdout, r"precommit-tests: area fx wall \d+\.\d{3}s within budget 100000s")

    def test_wall_equal_to_budget_is_within_budget(self):
        # The report is strictly "wall > budget": equal stays quiet.
        r = self.run_sel(self.row(0), frozen=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("WARN", r.stderr)
        self.assertIn("area fx wall 0.000s within budget 0s", r.stdout)

    def test_missing_row_is_a_note_not_a_failure(self):
        r = self.run_sel("other\t5\t1.0\t2026-12-03\tx\n")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertRegex(r.stderr, r"note area fx wall \d+\.\d{3}s has no budget row in ")
        self.assertNotIn("WARN", r.stderr)

    def test_malformed_budget_file_warns_and_never_fails(self):
        for body in ("fx\tabc\n", "fx\n", "garbage line\n", "fx\t-3\n", "fx\t1.5\n"):
            r = self.run_sel(body)
            self.assertEqual(r.returncode, 0, (body, r.stdout + r.stderr))
            self.assertIn("WARN malformed area budget row(s) at line 1", r.stderr, body)
            self.assertEqual(r.stdout.count("\nPASS test_"), self.N)

    def test_good_row_still_used_beside_a_malformed_one(self):
        r = self.run_sel("bad\tx\n" + self.row(0))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("malformed area budget row(s) at line 1", r.stderr)
        self.assertIn("exceeds budget 0s", r.stderr)

    def test_unreadable_budget_file_warns_and_never_fails(self):
        r = AreaShards.run_sel(self, PRECOMMIT_AREA_BUDGETS=str(self.root / "no-such.tsv"))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("WARN area budget file not readable", r.stderr)

    def test_empty_measured_or_date_field_prints_a_question_mark(self):
        for rows in ("fx\t0\t\t2026-12-03\tn\n", "fx\t0\t1.0\t\tn\n", "fx\t0\t\t\tn\n"):
            r = self.run_sel(rows)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            m = re.search(r"\(source [^ ]+, measured (\S+)s on (\S+); advisory", r.stderr)
            self.assertIsNotNone(m, (rows, r.stderr))
            self.assertEqual(m.groups(), ("1.0" if "1.0" in rows else "?",
                                          "2026-12-03" if "2026" in rows else "?"), rows)

    def test_failing_area_stays_failed_and_is_not_masked_by_the_report(self):
        for rows in (self.row(0), self.row(100000)):
            r = self.run_sel(rows, FAKE_FAIL=self.names[5])
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("precommit-tests: FAIL: @area fx", r.stderr)
        self.assertIn("exceeds budget 0s", self.run_sel(self.row(0), FAKE_FAIL=self.names[5]).stderr)


class RunNamedShardTmp(unittest.TestCase):
    """run_named.py creates its fixture tree exactly under $PRECOMMIT_SHARD_TMP
    (the selector's per-shard dir), never wherever tempfile's search lands."""

    RUNNER = REPO / "ci" / "tools" / "run_named.py"

    def setUp(self):
        # unittest cleanups span setUp and the test; a with block cannot.  # pylint: disable=R1732
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.root = pathlib.Path(self._td.name)
        # A fake nginx that records where the harness put the server tree (-p)
        # and fails the config test, so run_named stops right after creating it.
        self.ngx = self.root / "nginx"
        self.ngx.write_text('#!/bin/sh\necho "$@" >> "$FAKE_NGX_LOG"\nexit 1\n')
        self.ngx.chmod(0o755)
        self.log = self.root / "ngx.log"
        offs = (REPO / "ci" / "tools" / "nginx_config.py").read_text(encoding="utf-8")
        origin = int(re.search(r'"origin":\s*(\d+)', offs).group(1))
        with socket.socket() as sock:  # a free port for the origin fixture
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1] - origin

    def run_runner(self, shard_tmp, tmpdir):
        env = dict(os.environ, TMPDIR=str(tmpdir), FAKE_NGX_LOG=str(self.log))
        env.pop("PRECOMMIT_SHARD_TMP", None)
        if shard_tmp is not None:
            env["PRECOMMIT_SHARD_TMP"] = str(shard_tmp)
        return subprocess.run(
            [sys.executable, str(self.RUNNER), "--nginx-binary", str(self.ngx),
             "--port", str(self.port), "test_sanitizer_time_scale"],
            capture_output=True, text=True, env=env, check=False, timeout=60)

    def test_tree_is_created_under_the_shard_dir(self):
        shard, other = self.root / "shard", self.root / "other"
        shard.mkdir()
        other.mkdir()
        r = self.run_runner(shard, other)
        self.assertNotEqual(r.returncode, 0)  # the fake nginx fails -t
        self.assertIn("nginx -t failed", r.stderr)
        prefix = f"-p {shard.resolve()}{os.sep}cache-turbo-named-"
        self.assertIn(prefix, self.log.read_text(), r.stderr)
        self.assertEqual(list(other.iterdir()), [])  # nothing in the ambient TMPDIR

    def test_unusable_shard_dir_fails_startup_instead_of_falling_back(self):
        other = self.root / "other"
        other.mkdir()
        r = self.run_runner(self.root / "absent", other)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("FileNotFoundError", r.stderr)
        self.assertFalse(self.log.exists(), "nginx ran: the tree was put elsewhere")
        self.assertEqual(list(other.iterdir()), [])

    def test_without_a_shard_dir_the_default_tempdir_is_used(self):
        other = self.root / "other"
        other.mkdir()
        r = self.run_runner(None, other)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(f"-p {other.resolve()}{os.sep}cache-turbo-named-",
                      self.log.read_text(), r.stderr)


class PortFence(unittest.TestCase):
    """fence-ports.sh on a tree of its own."""

    def fence(self, tmp, *args, workflow="", holders=()):
        root = pathlib.Path(tmp)
        (root / "ci/tools").mkdir(parents=True)
        (root / ".github/workflows").mkdir(parents=True)
        for name in ("fence-ports.sh", "port_bands.py"):
            shutil.copy(REPO / "ci/tools" / name, root / "ci/tools")
        (root / ".github/workflows/w.yml").write_text(workflow)
        with tempfile.TemporaryFile("w+") as out:
            proc = subprocess.Popen(["bash", "ci/tools/fence-ports.sh", *args], cwd=root,
                                    env={**clean_git_env(), "TMPDIR": tmp},
                                    stdout=out, stderr=out, start_new_session=True)
            try:
                status = proc.wait(timeout=90)
                self.held = []
                for port in holders:
                    with socket.socket() as probe:
                        try:
                            probe.bind(("127.0.0.1", port))
                        except OSError:
                            self.held.append(port)
            finally:
                # The holder stays behind on purpose; take the group with it.
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
            out.seek(0)
            return status, out.read()

    @staticmethod
    def job(name, base):
        return f"  {name}:\n    env:\n      TEST_BASE_PORT: {base}\n"

    def test_holds_the_bands_of_the_other_jobs_only(self):
        own, _, _ = PortBands().bands()
        with tempfile.TemporaryDirectory() as tmp:
            workflow = "jobs:\n" + self.job("a", own) + self.job("b", own + 64)
            status, out = self.fence(tmp, str(own), workflow=workflow,
                                     holders=(own + 63, own + 64, own + 127, own + 128))
        self.assertEqual(status, 0, out)
        self.assertEqual(self.held, [own + 64, own + 127])
        self.assertIn("64 ports in 1 bands", out)

    def test_no_other_band_or_no_argument_fails(self):
        for args, workflow in ((("19264",), "jobs:\n" + self.job("a", 19264)),
                               (("19264",), ""), ((), "jobs:\n" + self.job("a", 19264))):
            with self.subTest(args=args, workflow=workflow), tempfile.TemporaryDirectory() as tmp:
                status, out = self.fence(tmp, *args, workflow=workflow)
                self.assertNotEqual(status, 0, out)

    def test_inline_python_imports_the_modules_it_uses(self):
        """A heredoc that reads sys.x without importing sys dies at run time."""
        seen = 0
        for path in sorted([*(REPO / ".github/workflows").glob("*.y*ml"),
                            *(REPO / "ci/tools").glob("*.sh")]):
            for block in re.findall(r"<<'(PY|PYTHON)'[^\n]*\n(.*?)\n[ \t]*\1\b",
                                    path.read_text(), re.DOTALL):
                tree = ast.parse(textwrap.dedent(block[1]))
                seen += 1
                bound = {alias.asname or alias.name.split(".")[0]
                         for node in ast.walk(tree)
                         if isinstance(node, (ast.Import, ast.ImportFrom))
                         for alias in node.names}
                bound |= {node.id for node in ast.walk(tree)
                          if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)}
                bound |= set(dir(builtins))
                used = {node.value.id for node in ast.walk(tree)
                        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)}
                with self.subTest(path.name, block=seen):
                    self.assertEqual(used - bound, set())
        self.assertGreater(seen, 0)


class PortBands(unittest.TestCase):
    """The default shard bands (all SHARD_MAX of them) stay clear of every CI
    band, the ci/t pinned ports and every other port literal in ci/."""

    def bands(self):
        base = selector_default("PORT")
        width = selector_default("PORT_BAND")
        return base, base + width * selector_default("SHARD_MAX") - 1, width

    def test_width_matches_ci_band_and_fixture_offsets(self):
        lo, hi, width = self.bands()
        lint = (REPO / "ci/tools/lint-ci-ports.sh").read_text()
        self.assertEqual(width, int(re.search(r"^BAND_WIDTH=(\d+)$", lint, re.MULTILINE).group(1)))
        cfg = (REPO / "ci/tools/nginx_config.py").read_text()
        table = cfg[cfg.index("PORT_OFFSETS"):]
        table = table[:table.index("\n}\n")]
        offsets = [int(x) for x in re.findall(r":\s*(\d+),", table)]
        self.assertTrue(offsets)
        self.assertLess(max(offsets), width)
        self.assertLess(hi, 32768)
        self.assertGreaterEqual(lo, 1024)

    @staticmethod
    def overlapping(ci, lo, hi):
        """The (base, width) bands of ci that share a port with lo..hi."""
        return sorted((base, width) for base, width in ci if base <= hi and lo < base + width)

    def test_clear_of_ci_bands(self):
        lo, hi, _ = self.bands()
        ci = {(base, width) for _, _, base, width in port_bands.workflow_bands(
            sorted((REPO / ".github/workflows").glob("*.y*ml")))}
        self.assertTrue(ci, "no CI bands found")
        self.assertEqual(self.overlapping(ci, lo, hi), [])

    def test_a_wide_band_that_starts_below_the_shard_bands_overlaps(self):
        lo, hi, width = self.bands()
        below = lo - width
        self.assertEqual(self.overlapping([(below, width)], lo, hi), [])
        self.assertEqual(self.overlapping([(below, 2 * width)], lo, hi), [(below, 2 * width)])

    def test_bands_do_not_depend_on_the_indentation(self):
        for path in sorted((REPO / ".github/workflows").glob("*.y*ml")):
            text = path.read_text()
            head, key, body = text.partition("\njobs:\n")
            deeper = "".join("  " + line if line.startswith(" ") else line
                             for line in body.splitlines(True))
            with self.subTest(path.name):
                self.assertEqual(port_bands.bands(head + key + deeper), port_bands.bands(text))

    def test_a_step_value_that_is_no_number_is_not_the_job_band(self):
        text = ("jobs:\n  a:\n    env:\n      TEST_BASE_PORT: 19600\n    steps:\n"
                "      - env:\n          TEST_BASE_PORT: ${{ vars.PORT }}\n"
                "        run: ci/tools/test_runtime.py --shards 2\n")
        self.assertEqual(port_bands.bands(text), [("a", 19600, 64)])

    def test_a_shard_count_on_a_continued_line_is_read(self):
        run = "ci/tools/test_runtime.py --shards \\\n  10\n"
        text = ("jobs:\n  a:\n    env:\n      TEST_BASE_PORT: 19600\n    steps:\n"
                "      - run: |\n          ci/tools/test_runtime.py --shards \\\n"
                "            10\n")
        self.assertEqual(port_bands.bands(text), [("a", 19600, 640)])
        self.assertEqual(port_bands.line_widths(text), {4: 640})
        groups, errors = workflow_policy._job_bands(
            "a", {"env": {"TEST_BASE_PORT": 19600}, "steps": [{"run": run}]})
        self.assertEqual(groups, {19600: 10})
        self.assertNotIn("without a literal count", " ".join(errors))

    SWEEP = ("jobs:\n  a:\n    env:\n      TEST_BASE_PORT: 19600\n    steps:\n"
             "      - run: |\n"
             "          for p in $(seq \"$TEST_BASE_PORT\" $((TEST_BASE_PORT + 63))); do\n"
             "            fuser -k -TERM \"${p}/tcp\" || true\n"
             "          done\n"
             "          ci/tools/test_runtime.py --port \"$TEST_BASE_PORT\"\n")

    def lint_ports(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "ci.yml"
            path.write_text(text)
            done = subprocess.run(["bash", str(REPO / "ci/tools/lint-ci-ports.sh"), str(path)],
                                  capture_output=True, text=True, env=clean_git_env(), check=False)
        return done.returncode, done.stdout + done.stderr

    def test_a_quoted_jobs_key_is_read_like_a_plain_one(self):
        for key in ("jobs", '"jobs"', "'jobs'"):
            with self.subTest(key):
                text = self.SWEEP.replace("jobs:", key + ":  # note")
                self.assertEqual(port_bands.bands(text), [("a", 19600, 64)])
                code, out = self.lint_ports(text)
                self.assertEqual(code, 0, out)
                self.assertIn("1 runtime-bearing jobs", out)
                unbanded = text.replace("      TEST_BASE_PORT: 19600\n", "      A: 1\n")
                code, out = self.lint_ports(unbanded)
                self.assertEqual(code, 1, out)
                self.assertIn("job 'a' binds a port", out)

    def test_a_job_key_is_read_quoted_and_at_any_depth(self):
        unbanded = self.SWEEP.replace("      TEST_BASE_PORT: 19600\n", "      A: 1\n")
        deeper = "".join("  " + line if line.startswith(" ") else line
                         for line in unbanded.splitlines(True))
        for text in (unbanded.replace("  a:", '  "a":'), deeper):
            with self.subTest(text[:20]):
                code, out = self.lint_ports(text)
                self.assertEqual(code, 1, out)
                self.assertIn("job 'a' binds a port", out)

    def test_every_yaml_spelling_gives_the_same_band(self):
        env = "    env:\n      TEST_BASE_PORT: 19600\n"
        shared = "x: &band\n  TEST_BASE_PORT: 19600\njobs:"
        for changes in (
                {"jobs:": "jobs :"},
                {"jobs:": "? jobs\n:"},
                {"jobs:": "jobs: &all"},
                {"jobs:": '"j\\u006fbs":'},
                {"  a:": "  a: &one"},
                {"  a:": "  ? a\n  :"},
                {"    steps:": "    steps: &s"},
                {"jobs:": shared, env: "    env: *band\n"},
                {"jobs:": shared, env: "    env:\n      <<: *band\n"},
                {env: "    env: {A: 1, TEST_BASE_PORT: 19600}\n"},
                {"TEST_BASE_PORT: 19600": '"TEST_BASE_PORT": "19600"'},
                {"TEST_BASE_PORT: 19600": "TEST_BASE_PORT : 19600"}):
            text = self.SWEEP
            for old, new in changes.items():
                self.assertIn(old, text)
                text = text.replace(old, new, 1)
            with self.subTest(changes):
                self.assertEqual(port_bands.bands(text), [("a", 19600, 64)])
                code, out = self.lint_ports(text)
                self.assertEqual(code, 0, out)
                self.assertIn("OK (1 distinct port bands, 1 runtime-bearing jobs", out)
                code, out = self.lint_ports(text.replace("TEST_BASE_PORT", "A", 1))
                self.assertEqual(code, 1, out)
                self.assertIn("job 'a' binds a port", out)

    def test_a_base_that_bash_reads_otherwise_is_no_band(self):
        for value in ("19_600", "019600", "010000", '"19_600"', '"019600"', '"010000"'):
            with self.subTest(value):
                text = self.SWEEP.replace("TEST_BASE_PORT: 19600", f"TEST_BASE_PORT: {value}")
                self.assertEqual(port_bands.bands(text), [])
                code, out = self.lint_ports(text)
                self.assertEqual(code, 1, out)
                self.assertIn("job 'a' binds a port", out)
                with tempfile.TemporaryDirectory() as tmp:
                    path = pathlib.Path(tmp) / "w.yml"
                    for base in ("19600", value):
                        path.write_text(self.SWEEP.replace("19600", base, 1)
                                        + f"      - env: {{TEST_BASE_PORT: {base}}}\n")
                        err = io.StringIO()
                        with (mock.patch.object(workflow_policy, "workflows", return_value=[path]),
                              contextlib.redirect_stdout(err), contextlib.redirect_stderr(err)):
                            workflow_policy.check_ports()
                        for line in (4, 11):
                            self.assertEqual(f"w.yml:{line} spells TEST_BASE_PORT" in err.getvalue(),
                                             base != "19600", err.getvalue())

    def test_every_test_nginx_port_of_a_prove_job_is_read(self):
        def step(port, base=""):
            return ("      - run: prove -r ci/t\n        env:\n"
                    f"          TEST_NGINX_PORT: {port}\n{base}")

        head = "jobs:\n  a:\n    env:\n      TEST_BASE_PORT: 19600\n    steps:\n"
        own_base = "          TEST_BASE_PORT: 19800\n"
        from_env = "${{ env.TEST_BASE_PORT }}"
        bare = "      - run: prove -r ci/t\n"
        job_env = head.replace("    steps:\n", "      TEST_NGINX_PORT: 19600\n    steps:\n")
        cases = {
            "both wired": (step("19600") + step(from_env), 0),
            "step with its own base": (step("19800", own_base), 0),
            "second is foreign": (step("19600") + step("1984"), 1),
            "first is foreign": (step("1984") + step("19600"), 1),
            "job base under a step base": (step("19600", own_base), 1),
            "none": (bare, 1),
            "second has none": (step("19600") + bare, 1),
            "first has none": (bare + step("19600"), 1),
            "set only inside the run text": (
                step("19600") + "      - run: TEST_NGINX_PORT=19600 prove -r ci/t\n", 1),
            "foreign, prove by its path": (
                step("19600") + step("1984").replace("prove", "/usr/bin/prove"), 1),
            "none, prove after a quoted hash": (
                step("19600") + "      - run: |\n          echo ' # x'; prove -r ci/t\n", 1),
            "a step without prove needs none": (
                step("19600") + "      - run: make\n      - run: '# prove later'\n", 0),
        }
        cases = {name: (head + steps, want) for name, (steps, want) in cases.items()}
        cases["job env covers every step"] = (job_env + bare + bare, 0)
        cases["step env wins over the job env"] = (job_env + bare + step("1984"), 1)
        for name, (workflow, want) in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                path = pathlib.Path(tmp) / "w.yml"
                path.write_text(workflow)
                out = io.StringIO()
                with (mock.patch.object(workflow_policy, "workflows", return_value=[path]),
                      contextlib.redirect_stdout(out), contextlib.redirect_stderr(out)):
                    code = workflow_policy.check_ports()
                self.assertEqual(code, want, out.getvalue())
                self.assertEqual("never passes it to prove" in out.getvalue(), bool(want),
                                 out.getvalue())

    def test_a_width_nobody_can_tell_is_refused(self):
        for old, new in (
                ("ci/tools/test_runtime.py", "TEST_BASE_PORT=20000 ci/tools/test_runtime.py"),
                ("ci/tools/test_runtime.py", "export TEST_BASE_PORT+=1; ci/tools/test_runtime.py"),
                ("--port", '--shards "$N" --port'),
                ("--port", "--shards 1$N --port"),
                ("jobs:", "jobs: [")):
            with self.subTest(new):
                text = self.SWEEP.replace(old, new, 1)
                with self.assertRaises((ValueError, yaml.YAMLError)):
                    port_bands.bands(text)
                code, out = self.lint_ports(text)
                self.assertEqual(code, 2, out)
                self.assertIn("port_bands:", out)

    def test_a_sweep_shared_by_bands_of_different_widths_is_refused(self):
        text = (self.SWEEP.replace("- run: |", "- run: &sweep |")
                + "  b:\n    env:\n      TEST_BASE_PORT: 19800\n    steps:\n      - run: *sweep\n")
        self.assertEqual(self.lint_ports(text)[0], 0)
        wide = text + "      - run: ci/tools/test_runtime.py --shards 2\n"
        self.assertEqual(port_bands.bands(wide), [("a", 19600, 64), ("b", 19800, 128)])
        code, out = self.lint_ports(wide)
        self.assertEqual(code, 2, out)
        self.assertIn("different widths", out)

    def test_steps_taken_from_another_job_count_for_this_job(self):
        text = (self.SWEEP.replace("steps:", "steps: &s") + "  b:\n    steps: *s\n")
        code, out = self.lint_ports(text)
        self.assertEqual(code, 1, out)
        self.assertIn("job 'b' binds a port", out)

    def test_script_text_is_not_read_as_yaml(self):
        run = "          ci/tools/test_runtime.py --shards 10\n"
        for script in (
                "          case $MODE in\n            name:*)" + run[9:-1] + " ;;\n          esac\n",
                "          cat \\\n          <<EOF\n          TEST_BASE_PORT: 20000\n          EOF\n" + run,
                "          cat <<EOF\n          - env:\n              TEST_BASE_PORT: 20000\n          EOF\n" + run):
            with self.subTest(script):
                text = ("jobs:\n  a:\n    env:\n      TEST_BASE_PORT: 19600\n    steps:\n"
                        "      - run: |\n" + script)
                self.assertEqual(port_bands.bands(text), [("a", 19600, 640)])
                self.assertEqual(port_bands.line_widths(text), {4: 640})

    def test_lines_are_those_of_the_file_in_every_scalar_style(self):
        script = 'seq "$TEST_BASE_PORT" $((TEST_BASE_PORT + 63))'
        for run, line in ((f"|\n\n          {script}\n", 8), (f">-\n          {script}\n", 7),
                          (f"|\n          {script}", 7), (f"'\n          {script}'\n", 7),
                          (f"{script}\n", 6)):
            with self.subTest(run):
                text = ("jobs:\n  a:\n    env:\n      TEST_BASE_PORT: 19600\n    steps:\n"
                        "      - run: " + run)
                self.assertEqual(port_bands.line_widths(text), {4: 64, line: 64})

    def test_a_sweep_read_only_in_part_is_refused(self):
        seq = '$(seq "$TEST_BASE_PORT" $((TEST_BASE_PORT + 63)))'
        for old, new, want in (
                (seq, "{19600..19800}", "fuser without"),
                ('fuser -k -TERM "${p}/tcp" || true\n',
                 'true\n          done\n          a\n          b\n          fuser "1/tcp" -k\n',
                 "fuser without"),
                ("          done\n", '          done\n          fuser -k "19700/tcp"\n', "fuser without"),
                ("          done\n", '          done; fuser -k "19700/tcp"\n', "fuser without"),
                (seq + '; do\n            fuser -k -TERM "${p}/tcp" || true\n          done\n',
                 seq + '; do  # note\n            true\n          done\n          fuser -k "1/tcp"\n',
                 "fuser without"),
                (seq, seq.replace("$(seq", "$( seq"), "fuser without"),
                (seq + "; do", "{1..9}; do # " + seq, "fuser without"),
                (seq, seq.replace("63", "063"), "not exactly"),
                (seq, seq + " $(seq 1 9)", "two $(seq"),
                (seq, seq.replace("63", "31"), "expected +63")):
            with self.subTest(new):
                code, out = self.lint_ports(self.SWEEP.replace(old, new))
                self.assertEqual(code, 1, out)
                self.assertIn(want, out)

    def test_text_that_only_looks_like_a_range_or_option_is_not_refused(self):
        for old, new, width in (
                ("; do\n", "; do # unlike $(seq 1 100)\n", 64),
                ("          for p in", "          # a comment\n          for p in", 64),
                ("            fuser", '            echo "done"\n            fuser', 64),
                ("- run: |", "- name: Check --shards option\n        run: |", 64),
                ("          done\n", "          done\n          cat \\\n          <<EOF\n          EOF\n", 64)):
            with self.subTest(new):
                text = self.SWEEP.replace(old, new, 1)
                self.assertEqual(port_bands.bands(text), [("a", 19600, width)])
                code, out = self.lint_ports(text)
                self.assertEqual(code, 0, out)

    def test_both_band_readers_agree(self):
        paths = sorted((REPO / ".github/workflows").glob("*.y*ml"))
        plain = sorted((pathlib.Path(path).name + ":" + job, base, width)
                       for path, job, base, width in port_bands.workflow_bands(paths))
        with contextlib.chdir(REPO):
            parsed = sorted(workflow_policy.port_bands())
        self.assertEqual(plain, parsed)

    def test_clear_of_pinned_and_documented_ports(self):
        lo, hi, _ = self.bands()
        hits = []
        pat = re.compile(r"(?<![\w.])(\d{4,5})(?![\w.])")
        for path in sorted((REPO / "ci").rglob("*")):
            if (not path.is_file() or path in (SELECTOR, pathlib.Path(__file__).resolve())
                    or path.suffix not in (".sh", ".py", ".t", ".pm", ".yml", ".md", "")):
                continue
            try:
                text = path.read_text()
            except (UnicodeDecodeError, OSError):
                continue
            for no, line in enumerate(text.splitlines(), 1):
                if "port" not in line.lower() and "listen" not in line.lower():
                    continue
                for m in pat.finditer(line):
                    if lo <= int(m.group(1)) <= hi:
                        hits.append(f"{path.relative_to(REPO)}:{no}: {line.strip()}")
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
