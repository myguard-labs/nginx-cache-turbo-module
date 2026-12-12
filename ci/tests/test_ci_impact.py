"""Pin the PR CI selection for linter and tooling-only paths.

Consumer evidence: a linter script, a top-level ci/tests/*.py and the
precommit map are read only by Static steps (lint, pytest, orphan-test lint),
which sit behind inputs.code or run ungated, so they select exactly `code`.
"""

import runpy
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NS = runpy.run_path(str(ROOT / "ci/tools/ci_impact.py"))
impact_for_path = NS["impact_for_path"]
FLAGS = NS["FLAGS"]
RUNTIME_LANES = {"asan", "build"}


def flags(path):
    return impact_for_path(path.encode())


class StaticOnlyTest(unittest.TestCase):
    def test_static_only_classes_select_code_only(self):
        for path in ("ci/linter/lint-nginx.sh", "ci/linter/run-all.sh",
                     "ci/linter/fixtures/policy/x/README.md",
                     "ci/tests/test_lint_nginx.py", "ci/tests/test_precommit_tests.py",
                     "ci/tests/stats_ops_cases.py",
                     "ci/tools/precommit-test-map.tsv", "ci/tools/precommit-tests.sh",
                     "ci/tools/precommit-area-budgets.tsv"):
            with self.subTest(path=path):
                self.assertEqual(flags(path), {"code"})

    def test_pr_760_paths_do_not_select_runtime_lanes(self):
        got = set()
        for path in ("ci/linter/lint-nginx.sh", "ci/tests/test_lint_nginx.py",
                     "ci/tools/precommit-test-map.tsv"):
            got |= flags(path)
        self.assertFalse(got & RUNTIME_LANES)


class SharedDependentTest(unittest.TestCase):
    def test_runtime_consumers_keep_every_lane_but_stats(self):
        for path in ("ci/tests/test_backend_outage_log.py", "ci/tests/test_stats_endpoint.py",
                     "ci/tests/test_stats_vhost_registry.py",
                     "ci/tests/test_stats_vhost_cache.py",
                     "ci/tests/unit/run.sh", "ci/tests/unit/test_vary_gen.c",
                     "ci/tests/unit/test_stats_vhost_cache.py", "ci/tests/fixtures/x.json",
                     "ci/tools/test_runtime.py", "ci/tools/areas/x.py"):
            with self.subTest(path=path):
                self.assertTrue(RUNTIME_LANES <= flags(path))

    def test_ci_policy_selects_every_lane(self):
        for path in ("ci/tools/ci_impact.py", "ci/tools/ci-gate-verdict.py"):
            with self.subTest(path=path):
                self.assertEqual(flags(path), FLAGS)

    def test_stats_lane_unchanged(self):
        self.assertEqual(flags("ci/tools/stats_scrapers.py"), {"code", "stats"})
        self.assertEqual(flags("ci/tests/test_stats_scrapers.py"), {"code", "stats"})
        self.assertNotIn("stats", flags("ci/linter/lint-nginx.sh"))


class FailClosedTest(unittest.TestCase):
    def test_docs_only_selects_nothing(self):
        self.assertEqual(flags("README.md"), set())

    def test_unknown_path_is_rejected(self):
        with self.assertRaises(ValueError):
            flags("zzz/new.txt")


class LinterNotARuntimeConsumerTest(unittest.TestCase):
    def test_runtime_workflows_do_not_name_linter_files(self):
        text = "".join((ROOT / ".github/workflows" / name).read_text(encoding="utf-8")
                       for name in ("asan.yml", "build-test.yml"))
        files = [p for p in (ROOT / "ci/linter").glob("*") if p.is_file()]
        self.assertTrue(files)
        for path in files:
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertNotIn("linter/" + path.name, text)
        self.assertNotIn("ci/linter", text)


if __name__ == "__main__":
    unittest.main()
