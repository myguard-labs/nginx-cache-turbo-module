# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Check the capacity compiler-failure control itself."""
import os
import tempfile
import unittest
from pathlib import Path

from test_capacity_coverage import UNIT, assert_compiler_failure


class CompilerFailureControlTest(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory(prefix="capacity-control-", dir=UNIT)
        self.addCleanup(self.directory.cleanup)
        self.base = Path(self.directory.name)
        (self.base / "test_stats_capacity.py").symlink_to(UNIT / "test_stats_capacity.py")
        self.env = os.environ.copy()
        self.env["DIR"] = str(self.base)

    def test_real_runner_reaches_failing_compiler(self) -> None:
        runner = (UNIT / "run.sh").read_text()
        section = runner.split("# --- capacity sampling:", 1)[1].split("\n", 1)[1].split("# --- auto-Vary", 1)[0]
        assert_compiler_failure(section, self.env, self.base)

    def test_real_runner_reaches_failing_compiler_in_spaced_path(self) -> None:
        runner = (UNIT / "run.sh").read_text()
        section = runner.split("# --- capacity sampling:", 1)[1].split("\n", 1)[1].split("# --- auto-Vary", 1)[0]
        spaced = self.base / "compiler dir with spaces"
        spaced.mkdir()
        assert_compiler_failure(section, self.env, spaced)

    def test_early_failure_does_not_satisfy_control(self) -> None:
        with self.assertRaisesRegex(AssertionError, "compiler was not invoked"):
            assert_compiler_failure("exit 42", self.env, self.base)

    def test_ignored_compiler_failure_does_not_satisfy_control(self) -> None:
        with self.assertRaisesRegex(AssertionError, "unexpected runner exit: 0"):
            # CC is shell-quoted (shlex.quote) for the runner; eval parses it the same way.
            assert_compiler_failure('eval "$CC" || true', self.env, self.base)

    def test_unrelated_error_after_invocation_does_not_satisfy_control(self) -> None:
        with self.assertRaisesRegex(AssertionError, "compiler failure was not reported"):
            assert_compiler_failure('eval "$CC" || exit 1', self.env, self.base)


if __name__ == "__main__":
    unittest.main()
