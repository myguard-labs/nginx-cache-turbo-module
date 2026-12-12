"""Pin the PR CI selection for linter and tooling-only paths.

Consumer evidence: a linter script, a top-level ci/tests/*.py and the
precommit map are read only by Static steps (lint, pytest, orphan-test lint),
which sit behind inputs.code or run ungated, so they select exactly `code`.
"""

import ast
import re
import runpy
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NS = runpy.run_path(str(ROOT / "ci/tools/ci_impact.py"))
impact_for_path = NS["impact_for_path"]
FLAGS = NS["FLAGS"]
RUNTIME_LANES = {"asan", "build"}
STATIC_CODE = NS["STATIC_CODE"]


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


WORKFLOWS = ROOT / ".github/workflows"
# Path-gated non-Static PR workflows and the lane flag each one runs behind.
RUNTIME_WORKFLOWS = {"asan.yml": {"asan"}, "build-test.yml": {"build"}, "codeql.yml": set(),
                     "codeql-lifetime.yml": {"lifetime"}, "stats-scrapers.yml": {"stats"}}
STEP_GATES = {"inputs.testkit": "testkit", "inputs.fuzz": "fuzz", "inputs.width": "width"}


def code_lines(text):
    return "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))


def static_steps():
    """Yield (gate flags, non-comment text) per static.yml step (line parser)."""
    steps, cur = [], None
    for ln in (WORKFLOWS / "static.yml").read_text(encoding="utf-8").splitlines():
        if ln.startswith("      - "):
            cur = []
            steps.append(cur)
        if cur is not None:
            cur.append(ln)
    for lines in steps:
        text = code_lines("\n".join(lines))
        cond = "".join(ln for ln in lines if ln.lstrip().startswith("if:"))
        yield {flag for key, flag in STEP_GATES.items() if key in cond}, text


def runtime_sources():
    """Yield (label, required flags, non-comment text) for every non-Static consumer."""
    for name, need in RUNTIME_WORKFLOWS.items():
        yield name, need, code_lines((WORKFLOWS / name).read_text(encoding="utf-8"))
    for sub in (".github/actions", ".github/scripts"):
        for path in sorted(p for p in (ROOT / sub).rglob("*") if p.is_file()):
            yield str(path.relative_to(ROOT)), set(), code_lines(
                path.read_text(encoding="utf-8", errors="replace"))
    for n, (need, text) in enumerate(static_steps()):
        if need:
            yield f"static.yml step {n}", need, text


def top_level_tests():
    return sorted((ROOT / "ci/tests").glob("*.py"))


class LinterNotARuntimeConsumerTest(unittest.TestCase):
    def test_runtime_workflows_do_not_name_linter_files(self):
        sources = list(runtime_sources())
        self.assertGreaterEqual(len(sources), len(RUNTIME_WORKFLOWS) + 1)
        files = [p for p in (ROOT / "ci/linter").glob("*") if p.is_file()]
        self.assertTrue(files)
        for label, _need, text in sources:
            with self.subTest(source=label):
                self.assertNotIn("ci/linter", text)
                for path in files:
                    self.assertNotIn("linter/" + path.name, text, path.name)


class StaticOnlyTestsHaveNoRuntimeReferenceTest(unittest.TestCase):
    def test_runtime_referenced_tests_select_their_lane(self):
        tests = top_level_tests()
        self.assertTrue(tests)
        hits = 0
        for label, need, text in runtime_sources():
            for path in tests:
                if not re.search(r"\b" + re.escape(path.stem) + r"\b", text):
                    continue
                hits += 1
                got = flags("ci/tests/" + path.name)
                with self.subTest(source=label, test=path.name):
                    self.assertNotEqual(got, STATIC_CODE)
                    self.assertTrue(need <= got, f"{path.name} needs {need}, maps to {got}")
        self.assertGreater(hits, 0)

    def test_runtime_tests_import_only_runtime_tests(self):
        names = {p.stem for p in top_level_tests()}
        checked = 0
        for path in top_level_tests():
            if flags("ci/tests/" + path.name) == STATIC_CODE:
                continue
            checked += 1
            imported = set()
            text = path.read_text(encoding="utf-8")
            for node in ast.walk(ast.parse(text)):
                if isinstance(node, ast.Import):
                    imported |= {a.name.split(".")[0] for a in node.names}
                elif isinstance(node, ast.ImportFrom):
                    if node.module:
                        imported.add(node.module.split(".")[0])
                    if node.level:
                        # Relative import: the module and each alias may name a sibling test.
                        imported |= {a.name for a in node.names}
            dynamic = [w for w in ("importlib", "runpy", "__import__") if w in text]
            for other in top_level_tests():
                if other == path or flags("ci/tests/" + other.name) != STATIC_CODE:
                    continue
                if not dynamic:
                    break
                with self.subTest(test=path.name, dynamic_load_of=other.stem):
                    self.assertFalse(
                        re.search(r"\b" + re.escape(other.stem) + r"\b", text),
                        f"{path.name} uses {dynamic} and mentions Static-only {other.stem}",
                    )
            for dep in sorted((imported & names) - {path.stem}):
                with self.subTest(test=path.name, imports=dep):
                    dep_flags = flags(f"ci/tests/{dep}.py")
                    self.assertNotEqual(dep_flags, STATIC_CODE)
                    # An edit to the import must select every lane the importer runs in.
                    self.assertLessEqual(flags("ci/tests/" + path.name), dep_flags)
        self.assertGreater(checked, 0)

    def test_conftest_is_absent_or_runtime(self):
        conftest = ROOT / "ci/tests/conftest.py"
        if conftest.exists():
            self.assertNotEqual(flags("ci/tests/conftest.py"), STATIC_CODE)


class RuntimeWorkflowCoverageTest(unittest.TestCase):
    def test_called_reusable_workflows_are_classified(self):
        text = code_lines((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
        called = set(re.findall(r"uses:\s*\./\.github/workflows/([\w.-]+\.yml)", text))
        self.assertTrue(called)
        for name in sorted(called - {"static.yml"}):
            with self.subTest(workflow=name):
                self.assertIn(name, RUNTIME_WORKFLOWS)


class StaticParserSanityTest(unittest.TestCase):
    def test_static_yml_layout_matches_line_parser(self):
        lines = (WORKFLOWS / "static.yml").read_text(encoding="utf-8").splitlines()
        start = lines.index("jobs:")
        jobs = [ln for ln in lines[start + 1:] if re.match(r"^  [A-Za-z_][\w-]*:\s*$", ln)]
        self.assertEqual(len(jobs), 1, jobs)
        for ln in lines:
            if ln.lstrip().startswith("if:"):
                value = ln.lstrip()[3:].strip()
                self.assertFalse(value.startswith((">", "|")), ln)


if __name__ == "__main__":
    unittest.main()
