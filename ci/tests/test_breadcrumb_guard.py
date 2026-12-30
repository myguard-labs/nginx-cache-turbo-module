#!/usr/bin/env python3
"""Guard: every ci-hang-guard.sh-wrapped suite must export CT_TEST_BREADCRUMB.

`ci-hang-guard.sh` names the test that never finished by reading the file at
`$CT_TEST_BREADCRUMB` (written by test_runtime_base._write_breadcrumb via the
_instrument() wrapper) and copying it to `$ARTDIR/hanging-test.txt`.

`_write_breadcrumb()` does nothing when the variable is unset, so a caller of the
guard that forgets it loses that name without a word. Test 1 reads the callers,
because a test that sets the variable itself would pass without them. Test 2 covers
the enter/DONE pair through the real _instrument() wrapper.
"""

import os
import pathlib
import re
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO / "ci" / "tools"))

VAR = "CT_TEST_BREADCRUMB"


class TestBreadcrumbExported(unittest.TestCase):
    def test_every_caller_of_the_guard_sets_the_breadcrumb(self):
        paths = [*(REPO / ".github/workflows").glob("*.yml"), *(REPO / "ci/tools").glob("*.sh")]
        callers = {}
        for path in paths:
            code = "\n".join(line for line in path.read_text(encoding="utf-8").splitlines()
                             if not line.lstrip().startswith("#"))
            if re.search(r'ci/tools/ci-hang-guard\.sh ["$\d]', code):
                callers[path.name] = re.search(VAR + r'="\$dir/', code) is not None
        # The workflows start the suite through these two; more callers need a look here.
        self.assertEqual(callers, {"observed-suite.sh": True, "asan-soak.sh": True})


class TestBreadcrumbWrapper(unittest.TestCase):
    """The enter/DONE pair through the real _instrument() wrapper."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = pathlib.Path(self.tmp) / "current-test.txt"
        self._saved = os.environ.get(VAR)

    def tearDown(self):
        import shutil

        if self._saved is None:
            os.environ.pop(VAR, None)
        else:
            os.environ[VAR] = self._saved
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_instrument_writes_enter_then_done(self):
        import importlib

        os.environ[VAR] = str(self.path)
        import test_runtime_base

        importlib.reload(test_runtime_base)

        seen = {}

        def test_fake():
            seen["during"] = self.path.read_text(encoding="utf-8").strip()

        # _instrument() (MAINT-T1) only wraps modules named `test_runtime` or
        # `areas.*`, so register the fake in a synthetic area module -- that
        # exercises the real selection logic rather than bypassing it.
        import types

        mod = types.ModuleType("areas._breadcrumb_selftest")
        mod.test_fake = test_fake
        sys.modules[mod.__name__] = mod
        try:
            test_runtime_base._instrument(None)
            self.assertTrue(
                getattr(mod.test_fake, "_ct_instrumented", False),
                "_instrument() did not wrap the area test -- selection logic changed",
            )
            mod.test_fake()
        finally:
            sys.modules.pop(mod.__name__, None)

        self.assertIn("during", seen, "wrapped test never ran")
        self.assertTrue(
            seen["during"].startswith("test_fake "),
            f"breadcrumb on ENTER should name the test, got {seen['during']!r}",
        )
        self.assertEqual(
            self.path.read_text(encoding="utf-8").strip(),
            "DONE test_fake",
            "breadcrumb should record DONE on exit",
        )


if __name__ == "__main__":
    unittest.main()
