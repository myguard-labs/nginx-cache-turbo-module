"""Self-test for the needle mirror check in ci/tools/lint-doc-preset-count.py.

Builds a tiny synthetic tree (conf.c array, presets.c arrays, README, one preset
doc) and runs the lint against it: the matching tree is green, a drifted needle
and a missing documented needle are red, and an ambiguous (prose) cell is skipped.
"""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

LINT = Path(__file__).resolve().parents[1] / "tools/lint-doc-preset-count.py"

CONF = """\
static struct {
    const char *name;
} ngx_http_cache_turbo_backend_names[] = {
    { "demo",        NGX_HTTP_CACHE_TURBO_BACKEND_DEMO,        0 },
    { "none",        NGX_HTTP_CACHE_TURBO_BACKEND_NONE,        0 },
    { NULL,          0,                                        0 }
};
"""

PRESETS = """\
/* "ignored" comment */
static const char *const  ct_demo_cookies[] = { "demo_sess=", "demo_tok", NULL };
static const char *const  ct_demo_uris[] = { "/admin/", "/login", NULL };
static const char *const  ct_demo_args[] = { NULL };
static const char *const  ct_demo_headers[] = { "X-Demo", NULL };
const ngx_http_cache_turbo_preset_t  ngx_http_cache_turbo_presets[] = {
    { NGX_HTTP_CACHE_TURBO_BACKEND_DEMO,
      ct_demo_cookies, ct_demo_uris, ct_demo_args, NULL, NULL,
      ct_demo_headers },
    { 0, NULL, NULL, NULL, NULL, NULL, NULL }
};
"""

README = "It named 1 of the 1 presets that now exist: `demo`.\n"

DOC = """\
| Check | Values |
|---|---|
| URI prefixes | {uris} |
| Query args | {args} |
| Cookie header substrings | {cookies} |
| Request headers | `X-Demo` |
"""

GOOD = {
    "uris": "`/admin/`, `/login`",
    "args": "—",
    "cookies": "`demo_sess=`, `demo_tok`",
}


class PresetNeedleLintTest(unittest.TestCase):
    def run_lint(self, presets=PRESETS, conf=CONF, lead="", **cells):
        fields = dict(GOOD, **cells)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "docs").mkdir()
            (root / "src/ngx_http_cache_turbo_conf.c").write_text(conf, encoding="utf-8")
            (root / "src/ngx_http_cache_turbo_presets.c").write_text(presets, encoding="utf-8")
            (root / "README.md").write_text(README, encoding="utf-8")
            (root / "docs/demo.md").write_text(lead + DOC.format(**fields), encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(LINT), str(root)],
                capture_output=True, text=True, check=False,
            )

    def test_matching_tree_is_green(self):
        res = self.run_lint()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("4 doc needle rows", res.stdout)

    def test_drifted_needle_is_red(self):
        res = self.run_lint(uris="`/admin/`, `/logon`")
        self.assertEqual(res.returncode, 1)
        self.assertIn("documents `/logon`", res.stderr)
        self.assertIn("missing `/login`", res.stderr)

    def test_missing_documented_needle_is_red(self):
        res = self.run_lint(cookies="`demo_sess=`")
        self.assertEqual(res.returncode, 1)
        self.assertIn("missing `demo_tok`", res.stderr)

    def test_extra_documented_arg_is_red(self):
        res = self.run_lint(args="`token`")
        self.assertEqual(res.returncode, 1)
        self.assertIn("documents `token`", res.stderr)

    def test_null_slot_row_is_still_checked(self):
        nulls = PRESETS.replace("ct_demo_uris, ct_demo_args", "NULL, NULL")
        ok = self.run_lint(presets=nulls, uris="\u2014", args="\u2014")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        bad = self.run_lint(presets=nulls, args="\u2014")
        self.assertEqual(bad.returncode, 1)
        self.assertIn("documents `/admin/`", bad.stderr)

    def test_unparsed_preset_row_is_red(self):
        conf = CONF.replace(
            '    { "none",',
            '    { "demo2",       NGX_HTTP_CACHE_TURBO_BACKEND_DEMO2,       0 },\n    { "none",')
        odd = PRESETS.replace(
            "    { 0, NULL",
            "    { NGX_HTTP_CACHE_TURBO_BACKEND_DEMO2,\n"
            "      ct_demo_cookies, ct_demo_uris, ct_demo_args, NULL, NULL,\n"
            "      ct_demo_headers, },\n    { 0, NULL")
        res = self.run_lint(presets=odd, conf=conf)
        self.assertEqual(res.returncode, 1)
        self.assertIn("did not parse", res.stderr)

    def test_prose_cell_is_skipped(self):
        res = self.run_lint(uris="`/admin/` and some other login paths")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("3 doc needle rows", res.stdout)

    def test_needle_table_after_a_needle_less_table_is_scanned(self):
        lead = "| Check | Values |\n|---|---|\n| Notes | see below |\n\n"
        res = self.run_lint(lead=lead)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("4 doc needle rows", res.stdout)
        bad = self.run_lint(lead=lead, uris="`/admin/`, `/logon`")
        self.assertEqual(bad.returncode, 1)
        self.assertIn("documents `/logon`", bad.stderr)


if __name__ == "__main__":
    unittest.main()
