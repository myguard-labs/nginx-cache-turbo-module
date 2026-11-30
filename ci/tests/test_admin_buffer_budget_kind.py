# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause

"""Exercise descriptor kind validation against disposable schema copies."""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LINTER = Path(os.environ.get("ADMIN_BUDGET_LINTER", ROOT / "ci/tools/lint-admin-buffer-budget.py"))
SCHEMA = Path("src/ngx_http_cache_turbo_stats_schema.h")


class DescriptorKindTest(unittest.TestCase):
    def setUp(self):
        # unittest cleanups span setUp and the test; a with block cannot.  # pylint: disable=R1732
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for path in (SCHEMA, Path("src/ngx_http_cache_turbo_admin.c"),
                     Path("ci/tests/stats-contract.json")):
            dest = self.root / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, dest)
        dest = self.root / "ci/tools/lint-admin-buffer-budget.py"
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(LINTER, dest)

    def run_linter(self):
        return subprocess.run([sys.executable, str(self.root / "ci/tools/lint-admin-buffer-budget.py")],
                              capture_output=True, text=True, check=False)

    def test_setup_cleanup_removes_temporary_directory(self):
        temp_path = self.temp.name
        self.doCleanups()
        self.assertFalse(Path(temp_path).exists())

    def change_kind(self, key, kind):
        path = self.root / SCHEMA
        schema = path.read_text()
        pattern = (r'(\{ ngx_string\("' + re.escape(key) + r'"\),.*?CT_STATS_)'
                   r'(COUNTER|GAUGE|STATE)(, offsetof\(ngx_http_cache_turbo_stats_t, '
                   + re.escape(key) + r'\))')
        changed, count = re.subn(pattern, lambda match: match[1] + kind + match[3],
                                 schema, count=1, flags=re.DOTALL)
        self.assertEqual(count, 1)
        path.write_text(changed)

    def add_to_reply(self, statement):
        path = self.root / "src/ngx_http_cache_turbo_admin.c"
        admin = path.read_text()
        anchor = "    zone = clcf->admin_zone->shm.name;\n"
        self.assertEqual(admin.count(anchor), 1)
        path.write_text(admin.replace(anchor, anchor + statement + "\n", 1))

    def test_baseline_accepts_counter_gauge_and_breaker_state(self):
        result = self.run_linter()
        self.assertEqual(result.returncode, 0, result.stderr)
        schema = (self.root / SCHEMA).read_text()
        self.assertIn("CT_STATS_COUNTER, offsetof", schema)
        self.assertIn("CT_STATS_GAUGE, offsetof", schema)

    def test_breaker_state_rejects_non_state_kinds(self):
        original = (self.root / SCHEMA).read_text()
        for kind in ("GAUGE", "COUNTER", "INVALID"):
            with self.subTest(kind=kind):
                (self.root / SCHEMA).write_text(original)
                self.change_kind("breaker_state", kind)
                result = self.run_linter()
                self.assertNotEqual(result.returncode, 0, kind)
                self.assertIn(f"breaker_state: unrecognized descriptor type {kind}", result.stderr)

    def test_nonbreaker_rejects_state(self):
        self.change_kind("hits", "STATE")
        result = self.run_linter()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("hits: unrecognized descriptor type STATE", result.stderr)

    def test_capacity_comparisons_are_not_writes(self):
        path = self.root / "src/ngx_http_cache_turbo_admin.c"
        original = path.read_text()
        for operator in ("==", "!=", "<", "<=", ">", ">="):
            with self.subTest(operator=operator):
                path.write_text(original)
                self.add_to_reply(
                    f"    if (capacity {operator} 0) {{ return NGX_ERROR; }}")
                result = self.run_linter()
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_capacity_assignment_is_rejected(self):
        self.add_to_reply("    capacity = capacity;")
        result = self.run_linter()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("admin must not adjust the derived capacity", result.stderr)

    def test_capacity_compound_assignment_is_rejected(self):
        self.add_to_reply("    capacity += 1;")
        result = self.run_linter()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("admin must not adjust the derived capacity", result.stderr)

    def test_capacity_increment_is_rejected(self):
        self.add_to_reply("    capacity++;")
        result = self.run_linter()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("admin must not adjust the derived capacity", result.stderr)


if __name__ == "__main__":
    unittest.main()
