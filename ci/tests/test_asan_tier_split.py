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

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import test_runtime as runtime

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
    "count": 272,
    "sha256": "7b29bc293469b24a40b3b36c3dcedd7fa0752cc70cac83982f22da73349a7862",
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


if __name__ == "__main__":
    unittest.main()
