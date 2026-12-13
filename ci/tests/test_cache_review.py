"""Check the regression inventory without starting nginx or a backend."""

import collections
import pathlib
import re
import unittest

HERE = pathlib.Path(__file__).resolve().parent
EXPECTED = {
    # Minima include distinct scenarios and their controls.
    "H1": 2,
    "H2": 2,
    "H3": 2,
    "H4": 2,
    "H5": 1,
    "L1": 2,
    "L2": 2,
    "L3": 1,
    "L4": 3,
    "P1": 3,
    "P2": 2,
    "P3": 1,
    "P4": 2,
    "P5": 2,
    "C1": 3,
    "C2": 4,
    "C3": 3,
    "C4": 4,
    "C5": 1,
    "C6": 3,
}


def inventory():
    suite = unittest.TestLoader().discover(
        str(HERE / "cache_review"), pattern="*_checks.py"
    )

    def cases(group):
        for case in group:
            if isinstance(case, unittest.TestSuite):
                yield from cases(case)
            else:
                yield case

    found = collections.Counter()
    for case in cases(suite):
        match = re.fullmatch(r".+\.test_([HLPC][1-9])_\w+", case.id())
        if not match:
            raise ValueError(f"Unmapped case or import failure: {case.id()}")
        found[match[1]] += 1
    return found


class ReviewInventory(unittest.TestCase):
    def test_all_findings_have_checks(self):
        actual = inventory()
        self.assertEqual(set(actual), set(EXPECTED))
        for key, minimum in EXPECTED.items():
            with self.subTest(finding=key):
                self.assertGreaterEqual(actual[key], minimum)
