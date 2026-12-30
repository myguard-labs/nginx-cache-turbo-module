"""CI-ASAN-DEEP-SPLIT guards: PR ASan runs a roster prefix, never a subset.

PR ASan runs run_all up to its single top-level ``if full_roster:`` block; the
block is the tail that only the full-roster callers (CI Deep, Build&Test) run.
A root moves tier but is never dropped: for every fixture and fault
configuration the full roster equals the pr roster followed by the moved tail.
"""

import ast
import hashlib
import itertools
import json
import pathlib
import sys
import unittest

import yaml

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import test_runtime as runtime

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"
SOURCE = pathlib.Path(runtime.__file__).read_bytes()
FIXTURES = (
    "fault_injection",
    "redis",
    "redis_auth",
    "redis_tls",
    "redis_tls_untrusted",
    "redis_tls_expired",
    "mc",
)
ANCHOR = "test_hostile_l2_matrix"
# The tail CI Deep alone runs under ASan, in ci_asan_observation._roster's
# encoding for the requested (all fixtures, fault injection) configuration.
# A root added to or removed from the tail moves this pin and the full pin in
# test_asan_observation.py together; a pr-only change moves ROSTER_PR there.
MOVED = {
    "count": 351,
    "sha256": "920443bb850e73ce8ce73ebaed9e41d5ccfff0a735c56c4f516753df08c2be25",
}


def _configs():
    for bits in itertools.product((False, True), repeat=len(FIXTURES)):
        yield dict(zip(FIXTURES, bits, strict=True))


def _tier_blocks(source):
    run_all, = [node for node in ast.parse(source).body
                if isinstance(node, ast.FunctionDef) and node.name == "run_all"]
    return [node for node in ast.walk(run_all)
            if isinstance(node, ast.If) and isinstance(node.test, ast.Name)
            and node.test.id == "full_roster"], run_all


class RosterPartition(unittest.TestCase):
    """Guard item 1: roots(full) == roots(pr) + moved, in every configuration."""

    def test_exactly_one_top_level_tier_block(self):
        blocks, run_all = _tier_blocks(SOURCE)
        self.assertEqual(len(blocks), 1)
        self.assertIn(blocks[0], run_all.body)
        self.assertEqual(blocks[0].orelse, [])

    def test_full_roster_is_pr_prefix_plus_moved_tail(self):
        configs = list(_configs())
        self.assertEqual(len(configs), 128)
        for config in configs:
            with self.subTest(config=config):
                full = runtime._expected_roots(SOURCE, {**config, "full_roster": True})
                pr = runtime._expected_roots(SOURCE, {**config, "full_roster": False})
                moved = full[len(pr):]
                self.assertEqual(full[:len(pr)], pr)  # prefix: nothing dropped or reordered
                self.assertTrue(moved)
                self.assertEqual(moved[0], ANCHOR)
                self.assertNotIn(ANCHOR, pr)

    def test_moved_tail_is_pinned(self):
        config = dict.fromkeys(FIXTURES, True)
        full = runtime._expected_roots(SOURCE, {**config, "full_roster": True})
        pr = runtime._expected_roots(SOURCE, {**config, "full_roster": False})
        moved = full[len(pr):]
        encoded = json.dumps(moved, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(
            {"count": len(moved), "sha256": hashlib.sha256(encoded).hexdigest()}, MOVED)


class TierBlockGrammar(unittest.TestCase):
    """_expected_roots accepts one top-level tier block and nothing else."""

    @staticmethod
    def _roots(body, full_roster=True):
        source = ("def run_all():\n" + body).encode()
        config = {**dict.fromkeys(FIXTURES, True), "full_roster": full_roster}
        return runtime._expected_roots(source, config)

    def test_top_level_block_selects_the_tail(self):
        body = (" test_a()\n"
                " if full_roster:\n"
                "  test_b()\n"
                "  if redis is not None:\n"
                "   test_c()\n")
        self.assertEqual(self._roots(body), ["test_a", "test_b", "test_c"])
        self.assertEqual(self._roots(body, full_roster=False), ["test_a"])

    def test_nested_or_repeated_blocks_are_rejected(self):
        for body in (
            " if redis is not None:\n  if full_roster:\n   test_a()\n",
            " if full_roster:\n  if full_roster:\n   test_a()\n",
            " if full_roster:\n  test_a()\n if full_roster:\n  test_b()\n",
            " if full_roster:\n  test_a()\n else:\n  test_b()\n",
            " if not full_roster:\n  test_a()\n",
        ):
            with self.subTest(body=body), self.assertRaises(ValueError):
                self._roots(body)

    def test_tier_key_is_required(self):
        source = b"def run_all():\n test_a()\n"
        with self.assertRaises(ValueError):
            runtime._expected_roots(source, dict.fromkeys(FIXTURES, True))


def _jobs(name):
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))["jobs"]


def _step(filename, job, script):
    step, = [step for step in _jobs(filename)[job]["steps"]
             if script in step.get("run", "") and " gate " not in step["run"]]
    return step


class Tiers(unittest.TestCase):
    """Which jobs run the pr tier and which the full roster."""

    def test_pull_request_asan_runs_the_pr_tier(self):
        step = _step("asan.yml", "asan", "observed-suite.sh")
        self.assertIn("observed-suite.sh run multi --roster pr ", step["run"])
        self.assertEqual(step["if"], "${{ inputs.iterations == 0 }}")
        self.assertNotIn("with", _jobs("ci.yml")["asan"])
        inputs = yaml.safe_load((WORKFLOWS / "asan.yml").read_text())[True]
        self.assertEqual(inputs["workflow_call"]["inputs"]["iterations"]["default"], 0)

    def test_build_and_test_runs_the_full_roster(self):
        step = _step("build-test.yml", "build-test", "observed-suite.sh")
        self.assertNotIn("--roster", step["run"])

    def test_deep_runs_the_full_roster_in_both_modes(self):
        job = _jobs("ci-deep.yml")["asan"]
        self.assertEqual(job["strategy"]["matrix"]["mode"], ["multi", "single"])
        self.assertEqual(job["with"]["mode"], "${{ matrix.mode }}")
        self.assertIn("matrix.mode == 'single' && '1' || github.event_name == 'schedule' && '8'",
                      job["with"]["iterations"])
        step = _step("asan.yml", "asan", "asan-soak.sh")
        self.assertEqual(step["if"], "${{ inputs.iterations != 0 }}")
        self.assertNotIn("--roster", step["run"])
        self.assertNotIn("--roster", (ROOT / "ci/tools/asan-soak.sh").read_text())


if __name__ == "__main__":
    unittest.main()
