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

import contextlib
import fnmatch
import os
import pathlib
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parent.parent.parent
SELECTOR = REPO / "ci" / "tools" / "precommit-tests.sh"
LINT = REPO / "ci" / "tools" / "lint-precommit-map.py"
REAL_MAP = REPO / "ci" / "tools" / "precommit-test-map.tsv"


def sh(*args, root=None, env=None, cwd=None):
    e = dict(os.environ)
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

    def fuzz_root(self, names_script):
        """Throwaway root whose ci/fuzz build.sh succeeds and targets.sh runs
        `names_script`; the map's only row is the @fuzz-replay command."""
        fz = self.root / "ci" / "fuzz"
        (fz / "regressions" / "fuzz_ok").mkdir(parents=True)
        (fz / "regressions" / "fuzz_ok" / "unit1").write_text("x")
        (fz / "build.sh").write_text(
            '#!/bin/sh\nprintf "#!/bin/sh\\nexit 0\\n" > "$1/fuzz_ok"\n'
            'chmod +x "$1/fuzz_ok"\n')
        (fz / "targets.sh").write_text(names_script)
        (self.root / "fz.tsv").write_text("src/f.c\tnone\t@fuzz-replay\n")
        return sh("--map", str(self.root / "fz.tsv"), "--files", "src/f.c",
                  root=self.root)

    def test_fuzz_replay_passes_with_a_valid_listing(self):
        r = self.fuzz_root("#!/bin/sh\necho fuzz_ok\n")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_fuzz_replay_fails_when_target_listing_fails(self):
        r = self.fuzz_root("#!/bin/sh\necho fuzz_ok\nexit 1\n")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("cannot list targets", r.stderr)

    def test_fuzz_replay_fails_on_empty_listing(self):
        r = self.fuzz_root("#!/bin/sh\nexit 0\n")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("lists no targets", r.stderr)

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

    def test_staged_mode_reads_git_index(self):
        env = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}
        subprocess.run(["git", "init", "-q", str(self.root)], check=True, env={**os.environ, **env})
        (self.root / "src").mkdir()
        (self.root / "src" / "b.c").write_text("x\n")
        (self.root / "notes.md").write_text("x\n")
        subprocess.run(["git", "-C", str(self.root), "add", "src/b.c", "notes.md"],
                       check=True, env={**os.environ, **env})
        r = sh("--map", str(self.root / "map.tsv"), "--staged", root=self.root, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("RAN-B", r.stdout)
        self.assertNotIn("RAN-A", r.stdout)


class RealMap(unittest.TestCase):
    def plan(self, *files):
        r = sh("--dry-run", "--files", *files)
        self.assertEqual(r.returncode, 0, r.stderr)
        return [ln for ln in r.stdout.splitlines() if ln.startswith("PLAN")]

    def test_one_src_file_selects_only_its_mapped_tests(self):
        plan = self.plan("src/ngx_http_cache_turbo_vary.c")
        self.assertEqual(len(plan), 2, plan)
        self.assertIn("ut marker_store_key", plan[0])
        self.assertIn("variant_gen", plan[0])
        self.assertIn("areas/policy.py", plan[1])
        for line in plan:
            self.assertNotIn("areas/core.py", line)
            self.assertNotIn("areas/l2.py", line)

    def test_docs_only_selects_nothing(self):
        r = sh("--dry-run", "--files", "README.md", "docs/anything.md", "CHANGES")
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


FAKE_RUNNER = """\
import os
import sys
import time
args = sys.argv[1:]
port = args[args.index("--port") + 1]
names = [a for a in args if a.startswith("test_")]
print("RUN", *args)
launch_log = os.environ.get("FAKE_LAUNCH_LOG")
if launch_log:
    with open(launch_log, "a", encoding="utf-8") as fh:
        fh.write(port + "\\n")
hang = os.environ.get("FAKE_HANG")
if os.environ.get("FAKE_FIXTURE"):
    # Stand-in for run_named.py's TemporaryDirectory fixture tree, created in
    # the default temp dir (honours TMPDIR); a signal kill skips its teardown.
    import tempfile
    open(os.path.join(tempfile.mkdtemp(prefix="cache-turbo-named-"), "fx"), "w").close()
if hang:
    # The leader pid (== its process-group id, the launcher calls setpgrp) is
    # published whether or not a descendant exists.
    with open(os.path.join(hang, "leader." + port), "w") as f:
        f.write(str(os.getpid()))
    if os.environ.get("FAKE_IGNORE_INT"):
        import signal
        signal.signal(signal.SIGINT, signal.SIG_IGN)
    if os.environ.get("FAKE_SPAWN"):
        # Stand-in for a hung nginx: a descendant that ignores INT and TERM.
        import subprocess
        child = subprocess.Popen([sys.executable, "-c",
            "import os, signal, sys, time\\n"
            "if os.environ['FAKE_SPAWN'] == 'int':\\n"
            "    def on_int(*_):\\n"
            "        open(sys.argv[1] + '.int', 'w').close()\\n"
            "        sys.exit(0)\\n"
            "    signal.signal(signal.SIGINT, on_int)\\n"
            "else:\\n"
            "    signal.signal(signal.SIGINT, signal.SIG_IGN)\\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\\n"
            "open(sys.argv[1], 'w').write(str(os.getpid()))\\n"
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
        "open(sys.argv[1], 'w').write(str(os.getpid()))\\n"
        "time.sleep(60)", os.path.join(orphan, "orphan." + port)])
    deadline = time.time() + 10
    while not os.path.exists(os.path.join(orphan, "orphan." + port)):
        if time.time() > deadline:
            sys.exit(3)
        time.sleep(0.02)
    time.sleep(0.3)  # let the pid be written in full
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
                      fixture_tmp=None, pre_arm=None, then_sig=None, extra_env=None):
        """Start a hanging sharded run, send sig, return (rc, secs, marks).

        ignore_int makes the fake shards ignore SIGINT (a stuck shard); spawn
        gives each a descendant that ignores SIGINT and SIGTERM (spawn="int":
        one that handles SIGINT and records it in child.<port>.int).
        then_sig is sent to the selector alone 1 s after sig (a second signal
        while it is cleaning up); extra_env is added to the hook's environment.
        fixture_tmp (a test-owned dir) becomes the hook's TMPDIR and makes each
        fake shard create a TemporaryDirectory-style tree in its default temp."""
        k = selector_default("SHARDS")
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
        # Start from a default SIGINT so the test does not depend on how the
        # test runner itself was started (children inherit the disposition).
        old = signal.signal(signal.SIGINT, signal.SIG_DFL)
        try:
            proc = subprocess.Popen(  # pylint: disable=R1732
                ["bash", str(SELECTOR), "--map", str(self.root / "map.tsv"),
                 "--files", "src/x.c"], env=env, cwd=self.root,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True)
        finally:
            signal.signal(signal.SIGINT, old)
        with proc as p:
            try:
                deadline = time.monotonic() + 20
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
                    time.sleep(0.3)  # let every pid file be written in full
                t0 = time.monotonic()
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
    def reap_children(marks, sid):
        """Kill leftover fake descendants after the assertions have run (a
        group kill in the return path would hide a survivor)."""
        with contextlib.suppress(ProcessLookupError):
            os.killpg(sid, signal.SIGKILL)
        for f in marks.glob(LEADER_PID):  # shards lead their own groups
            with contextlib.suppress(ValueError, ProcessLookupError, OSError):
                os.killpg(int(f.read_text()), signal.SIGKILL)
        for f in marks.glob(CHILD_PID):
            with contextlib.suppress(ValueError, ProcessLookupError, OSError):
                os.kill(int(f.read_text()), signal.SIGKILL)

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

    def kill_shim(self):
        """BASH_ENV shim that logs every signalling `kill` (not -0) to a file;
        with fail_group set, a group kill (negative pid) fails unsent."""
        shim = self.root / "kill-shim.sh"
        shim.write_text(
            'kill() {\n'
            '  case "$1" in -0) builtin kill "$@"; return;; esac\n'
            '  printf "%s\\n" "$*" >> "$KILL_LOG"\n'
            '  if [ -n "${KILL_FAIL_GROUP:-}" ]; then\n'
            '    case "$*" in *" -"[0-9]*) return 1;; esac\n'
            '  fi\n'
            '  builtin kill "$@"\n'
            '}\n')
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
        procs = []
        for i in range(k):
            procs.append(subprocess.Popen(  # pylint: disable=R1732
                ["sleep", "60"], start_new_session=True))
            (marks / f"leader.{20000 + i}").write_text(str(procs[-1].pid))
        self.addCleanup(lambda: [(q.kill(), q.wait()) for q in procs])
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
        flat = [n for _, names, argv in self.runs(r) for n in names
                if "--fault-injection" not in argv]
        self.assertEqual(sorted(flat), [n for n in self.names if n != gated])

    def test_stale_build_is_skip_or_require_fail(self):
        src = self.root / "src"
        src.mkdir()
        (src / "ngx_http_cache_turbo_x.c").write_text("x\n")
        os.utime(self.ngx, (1, 1))
        r = self.run_sel(PRECOMMIT_TESTS="auto")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("*** SKIP *** (NOT RUN): stale build", r.stderr)
        self.assertEqual(self.runs(r), [])
        r = self.run_sel()
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("PRECOMMIT_TESTS=require): stale build", r.stderr)
        self.assertEqual(self.runs(r), [])

    def test_dry_run_lists_shards_and_runs_nothing(self):
        r = sh("--map", str(self.root / "map.tsv"), "--dry-run", "--files",
               "src/x.c", root=self.root, env=self.env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.runs(r), [])
        self.assertRegex(r.stdout, r"\n  shards \[fx\]: up to 4 parallel "
                         r"run_named\.py \(test i -> shard i mod 4\), "
                         r"ports 20224-20479\n")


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

    def test_clear_of_ci_bands(self):
        lo, hi, _ = self.bands()
        ci = set()
        for wf in sorted((REPO / ".github/workflows").glob("*.y*ml")):
            for m in re.finditer(r'TEST_BASE_PORT:\s*"?(\d+)', wf.read_text()):
                ci.add(int(m.group(1)))
        self.assertTrue(ci, "no CI bands found")
        for b in sorted(ci):
            self.assertTrue(b + 63 < lo or b > hi, f"CI band {b}-{b + 63} overlaps {lo}-{hi}")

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
