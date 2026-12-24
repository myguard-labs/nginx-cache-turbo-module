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
import re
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
    "count": 329,
    "sha256": "d18a82119cd098cc4295229a688a9e200ee8d180a146725a0b7c70fc3c2720d0",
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


def _commands(run, tool):
    """Logical command lines (backslash continuations joined) naming ``tool``."""
    joined = run.replace("\\\n", " ")
    return [line.strip() for line in joined.splitlines() if tool in line
            and not line.strip().startswith("#")]


def _runtime_steps(jobs):
    """(job, step, logical test_runtime.py command) for every runtime call."""
    found = []
    for job_name, job in jobs.items():
        for step in job["steps"]:
            for command in _commands(step.get("run", ""), "ci/tools/test_runtime.py"):
                found.append((job_name, step, command))
    return found


class PrWiring(unittest.TestCase):
    """Guard item 2: PR ASan runs the pr tier, Build&Test the full roster."""

    def test_every_asan_call_selects_the_pr_roster(self):
        jobs = _jobs("asan.yml")
        runtime_calls = _runtime_steps(jobs)
        self.assertEqual(len(runtime_calls), 2)
        for job_name, _, command in runtime_calls:
            with self.subTest(job=job_name):
                self.assertIn(" --roster pr ", command + " ")
        seen = []
        for job_name, job in jobs.items():
            for step in job["steps"]:
                for command in _commands(step.get("run", ""), "ci_asan_observation.py"):
                    match = re.search(r"ci_asan_observation\.py (run|gate) (\w+)(.*)", command)
                    self.assertIsNotNone(match, command)
                    verb, mode, rest = match.groups()
                    seen.append((job_name, verb, mode))
                    with self.subTest(job=job_name, verb=verb):
                        # The guarded command is argparse REMAINDER: the flag
                        # must precede the binary positional or it is swallowed.
                        self.assertTrue(rest.startswith(" --roster pr"), command)
        self.assertEqual(sorted(seen), [
            ("asan-multi", "gate", "multi"), ("asan-multi", "run", "multi"),
            ("asan-single", "gate", "single"), ("asan-single", "run", "single")])

    def test_build_and_test_runs_the_full_roster(self):
        calls = _runtime_steps(_jobs("build-test.yml"))
        self.assertTrue(calls)
        for _, _, command in calls:
            self.assertNotIn("--roster", command)


class DeepSuperset(unittest.TestCase):
    """Guard item 3: CI Deep runs the full roster in both ASan modes."""

    jobs = _jobs("ci-deep.yml")
    asan = _jobs("asan.yml")

    @classmethod
    def _calls(cls):
        """The ASan runtime calls (steps named asan-*)."""
        return [c for c in _runtime_steps(cls.jobs) if c[1].get("name", "").startswith("asan-")]

    def test_no_deep_runtime_call_selects_a_tier(self):
        calls = _runtime_steps(self.jobs)
        self.assertTrue(calls)
        for job_name, step, command in calls:
            with self.subTest(job=job_name, step=step.get("name", step.get("id"))):
                self.assertNotIn("--roster", command)

    def _asan_env(self, mode):
        step, = [s for s in self.asan[f"asan-{mode}"]["steps"] if s.get("id") == "runtime"]
        return {k: step["env"][k] for k in ("ASAN_OPTIONS", "UBSAN_OPTIONS", "TEST_CT_TIMEOUT")}

    def test_one_single_process_and_sanitizer_steps(self):
        calls = self._calls()
        single = [c for c in calls if "--single-process" in c[2]]
        multi = [c for c in calls if "--sanitizer" in c[2]]
        self.assertEqual(len(single), 1)
        self.assertEqual(len(single) + len(multi), len(calls))
        self.assertEqual(sorted(j for j, _, _ in multi), ["D-fuzz-b", "D-fuzz-d", "D-soak"])
        for _, _, command in single:
            self.assertNotIn("--sanitizer", command)
        for _, _, command in multi:
            self.assertNotIn("--single-process", command)
        for _job, step, command in calls:
            with self.subTest(step=step["name"]):
                for flag in ("--fault-injection", "--redis-server", "--memcached-server",
                             "--outcome-dir"):
                    self.assertIn(flag, command)
                self.assertNotIn("--roster", command)

    def test_each_call_is_built_asserted_and_required(self):
        for job_name, step, _ in self._calls():
            with self.subTest(step=step["name"]):
                group = step["name"].split(" / ")[0]
                job = self.jobs[job_name]
                mode = "single" if group == "asan-single" else "multi"
                root = "${{ github.workspace }}/.build/deep/" + group
                self.assertEqual(step["env"]["BUILD_ROOT"], root)
                build = [s for s in job["steps"] if s["name"] == group + " / Build with sanitizers"]
                self.assertEqual(len(build), 1)
                self.assertIn('ci-build.sh nginx "$NGINX_VERSION" asan', build[0]["run"])
                self.assertEqual(build[0]["env"]["BUILD_ROOT"], root)
                for key, value in self._asan_env(mode).items():
                    self.assertEqual(step["env"][key], value, key)
                run = step["run"]
                self.assertIn("set -o pipefail", run)
                self.assertLess(run.index("set -o pipefail"), run.index("test_runtime.py"))
                self.assertIn("| tee ", run)
                self.assertGreater(run.index("assert-fixtures.sh"), run.index("| tee "))
                verdict, = [s for s in job["steps"] if s.get("id") == "verdict"]
                self.assertIn(step["id"], verdict["env"]["LANE_REQUIRED"].split())

    def test_multi_runs_at_schedule_and_default_and_single_is_unconditional(self):
        sys.path.insert(0, str(ROOT / "ci/tools"))
        import test_deep_lanes as lanes
        multi = [s for j, s, c in self._calls() if "--sanitizer" in c]
        for step in multi:
            # schedule: inputs.* is null, so the default 8 applies.
            self.assertEqual(step["env"]["SOAK_ITERATIONS"],
                             "${{ github.event.inputs.soak_iterations || 8 }}")
        counts = lanes.soak_repetitions(8)
        self.assertGreaterEqual(min(counts.values()), 1)
        self.assertEqual(sum(counts.values()), 8)
        single, = [s for j, s, c in self._calls() if "--single-process" in c]
        self.assertNotIn("soak_iterations", json.dumps(single).lower())
        self.assertEqual(single["if"],
                         "always() && steps.asan_single_06.outcome == 'success'")


if __name__ == "__main__":
    unittest.main()
