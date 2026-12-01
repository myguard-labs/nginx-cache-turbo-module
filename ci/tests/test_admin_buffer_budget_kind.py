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

    def test_capacity_every_compound_update_is_rejected(self):
        path = self.root / "src/ngx_http_cache_turbo_admin.c"
        original = path.read_text()
        for operator in ("-=", "+=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="):
            with self.subTest(operator=operator):
                path.write_text(original)
                self.add_to_reply(f"    capacity {operator} 1;")
                result = self.run_linter()
                self.assertNotEqual(result.returncode, 0, operator)
                self.assertIn("admin must not adjust the derived capacity", result.stderr)

    def test_capacity_shift_comparisons_are_not_writes(self):
        self.add_to_reply("    if ((capacity << 1) <= capacity || capacity >= (capacity >> 1)) { return NGX_ERROR; }")
        result = self.run_linter()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_capacity_prefix_updates_are_rejected(self):
        path = self.root / "src/ngx_http_cache_turbo_admin.c"
        original = path.read_text()
        for statement in ("    ++capacity;", "    --capacity;", "    (void) ++ capacity;"):
            with self.subTest(statement=statement):
                path.write_text(original)
                self.add_to_reply(statement)
                result = self.run_linter()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("admin must not adjust the derived capacity", result.stderr)

    def test_octal_descriptor_order_is_rejected(self):
        # C reads 010 as 8, which duplicates min_uses_skips; the lint must not read 10.
        path = self.root / SCHEMA
        schema = path.read_text()
        old = "offsetof(ngx_http_cache_turbo_stats_t, bypasses), 10 }"
        self.assertEqual(schema.count(old), 1)
        for spelling in ("010", "00", "08"):
            with self.subTest(spelling=spelling):
                path.write_text(schema.replace(old, old.replace("10 }", spelling + " }"), 1))
                result = self.run_linter()
                self.assertNotEqual(result.returncode, 0, spelling)
                self.assertIn("unparsed descriptor entry:", result.stderr)

    def test_zero_descriptor_order_spelling_still_parses(self):
        result = self.run_linter()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, hits), 0 }",
                      (self.root / SCHEMA).read_text())

    def edit_frame_modes(self, first, second):
        path = self.root / "src/ngx_http_cache_turbo_admin.c"
        admin = (ROOT / "src/ngx_http_cache_turbo_admin.c").read_text()
        a = "ngx_http_cache_turbo_admin_stats_frame(snapshot, zone, format, 1,"
        b = "ngx_http_cache_turbo_admin_stats_frame(snapshot, zone, format, 0,"
        self.assertEqual((admin.count(a), admin.count(b)), (1, 1))
        # Tokens first: swapping 1 and 0 in place would rematch the other call.
        admin = admin.replace(a, "@FIRST@").replace(b, "@SECOND@")
        path.write_text(admin.replace("@FIRST@", a[:-2] + f"{first},")
                        .replace("@SECOND@", b[:-2] + f"{second},"))

    def test_frame_call_modes_are_bound(self):
        for first, second in ((1, 1), (0, 0), (0, 1)):
            with self.subTest(first=first, second=second):
                self.edit_frame_modes(first, second)
                result = self.run_linter()
                self.assertNotEqual(result.returncode, 0, (first, second))
                self.assertIn("admin must measure, allocate and render the same bound",
                              result.stderr)

    def test_frame_call_modes_passing_control(self):
        self.edit_frame_modes(1, 0)
        result = self.run_linter()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_time_row_is_read_in_table_order(self):
        path = self.root / SCHEMA
        schema = path.read_text()
        row = ('    { ngx_string("lock_ttl"), ngx_null_string, ngx_null_string,\n'
               '      CT_STATS_TIME, 0, 0 }\n')
        first = '    { ngx_string("hits"),'
        self.assertEqual(schema.count(row), 1)
        self.assertEqual(schema.count(first), 1)
        moved = schema.replace(row, "", 1).replace(first, row + first, 1)
        # The required-text bind still finds the row; only order catches the move.
        path.write_text(moved.replace("0, 0 }\n    { ngx_string(\"hits\")",
                                      "0, 0 },\n    { ngx_string(\"hits\")", 1))
        result = self.run_linter()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("JSON descriptor names/order/count differ", result.stderr)


    def test_unparsed_descriptor_entry_is_rejected(self):
        path = self.root / SCHEMA
        schema = path.read_text()
        first = '    { ngx_string("hits"),'
        self.assertEqual(schema.count(first), 1)
        # Valid C, but without the space the row regex expects after "{".
        extra = ('    {ngx_string("extra_hits"), ngx_string("cache_turbo_extra_hits_total"),\n'
                 '      ngx_string("Extra."), CT_STATS_COUNTER,\n'
                 '      offsetof(ngx_http_cache_turbo_stats_t, hits), 99 },\n')
        path.write_text(schema.replace(first, extra + first, 1))
        result = self.run_linter()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('unparsed descriptor entry: {ngx_string("extra_hits")', result.stderr)

    def test_non_brace_descriptor_entry_is_rejected(self):
        path = self.root / SCHEMA
        schema = path.read_text()
        first = '    { ngx_string("hits"),'
        last = "CT_STATS_TIME, 0, 0 }\n};"
        self.assertEqual(schema.count(first), 1)
        self.assertEqual(schema.count(last), 1)
        # A macro row expands to another descriptor the scanner never sees.
        cases = {
            "leading": schema.replace(first, "    EXTRA_ROW,\n" + first, 1),
            "call": schema.replace(first, '    CT_ROW("extra", 1),\n' + first, 1),
            "trailing": schema.replace(last, "CT_STATS_TIME, 0, 0 },\n    EXTRA_ROW\n};", 1),
            "empty": schema.replace(first, "    ,\n" + first, 1),
        }
        for name, changed in cases.items():
            with self.subTest(case=name):
                path.write_text(changed)
                result = self.run_linter()
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn("unparsed descriptor entry:", result.stderr)

    def test_trailing_comma_after_last_entry_is_accepted(self):
        path = self.root / SCHEMA
        schema = path.read_text()
        last = "CT_STATS_TIME, 0, 0 }\n};"
        self.assertEqual(schema.count(last), 1)
        path.write_text(schema.replace(last, "CT_STATS_TIME, 0, 0 },\n};", 1))
        result = self.run_linter()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_unterminated_descriptor_table_is_rejected(self):
        path = self.root / SCHEMA
        schema = path.read_text()
        start = schema.index("ngx_http_cache_turbo_stats_descriptors[] = {")
        path.write_text(schema[:start] + schema[start:].replace("CT_STATS_TIME, 0, 0 }\n};", "CT_STATS_TIME, 0, 0", 1))
        result = self.run_linter()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unterminated descriptor initializer", result.stderr)

if __name__ == "__main__":
    unittest.main()
