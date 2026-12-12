#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""lint-nginx finding transport: messages must print verbatim (fixture repos only)."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LINTER_DIR = ROOT / "ci/linter"
# Repository-location variables a git hook exports: a scratch-repo test must
# never inherit them (under `git commit` they would redirect git into the real
# repository and index).
GIT_LOCATION_VARS = ("GIT_INDEX_FILE", "GIT_DIR", "GIT_WORK_TREE", "GIT_PREFIX",
                     "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                     "GIT_COMMON_DIR", "GIT_NAMESPACE")
ALLOC_SUFFIX = "[libc-alloc: use ngx_palloc/ngx_pcalloc/ngx_pfree]"
WIDTH_SUFFIX = "[width: nginx style limit is 80 columns (advisory)]"


class LintNginxTests(unittest.TestCase):
    def setUp(self):
        # unittest cleanups span setUp and the test; a with block cannot.  # pylint: disable=R1732
        self.temp = tempfile.TemporaryDirectory(prefix="lint-nginx-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "src").mkdir()
        (self.root / "ci/linter").mkdir(parents=True)
        for name in ("lib.sh", "lint-nginx.sh"):
            shutil.copy(LINTER_DIR / name, self.root / "ci/linter" / name)
        self.env = os.environ.copy()
        for key in GIT_LOCATION_VARS:
            self.env.pop(key, None)
        self.env["LINT_MODE"] = "all"
        subprocess.run(["git", "init", "-q"], cwd=self.root, env=self.env,
                       check=True)

    def lint(self, source_name, text):
        (self.root / "src" / source_name).write_text(text)
        subprocess.run(["git", "add", "-A"], cwd=self.root, env=self.env,
                       check=True)
        result = subprocess.run(
            ["bash", "ci/linter/lint-nginx.sh"], cwd=self.root, env=self.env,
            capture_output=True, text=True, check=False,
        )
        return result.returncode, result.stdout + result.stderr

    def test_libc_alloc_message_is_verbatim(self):
        code, output = self.lint("x.c", "void f(void)\n{\n    char *p = malloc(8);\n}\n")
        self.assertEqual(code, 1, output)
        self.assertIn(ALLOC_SUFFIX, output)
        self.assertNotIn("sed", output)

    def test_advisory_width_hit_is_verbatim_and_nonblocking(self):
        line = "/* 50% & \\ " + "0" * 80 + " */"
        code, output = self.lint("y.c", line + "\n")
        self.assertEqual(code, 0, output)
        self.assertIn(line, output)
        self.assertIn(WIDTH_SUFFIX, output)
        self.assertIn("note: 1 advisory width finding(s)", output)

    def test_hit_text_with_printf_directives_is_literal(self):
        line = "char *p = malloc(8); /* %s \\n %d */"
        code, output = self.lint("x.c", line + "\n")
        self.assertEqual(code, 1, output)
        self.assertIn(f"1:{line}    {ALLOC_SUFFIX}", output)


if __name__ == "__main__":
    unittest.main()
