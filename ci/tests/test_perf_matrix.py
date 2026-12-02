"""Controls for the verdict, MAD, margin and INCONCLUSIVE logic in
ci/tools/perf_matrix_stats.py (the pure half of ci/tools/perf-matrix.sh), plus
the schedule, --dry-run and --from-samples paths of the wrapper (no wrk)."""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "ci/tools/perf_matrix_stats.py"
WRAPPER = ROOT / "ci/tools/perf-matrix.sh"
_spec = importlib.util.spec_from_file_location("perf_matrix_stats", TOOL)
assert _spec is not None and _spec.loader is not None
pm = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pm)

OPTS = {
    "threads": 4,
    "wrk_cpu_count": 4,
    "mask_pct": 80.0,
    "idle_max_busy_pct": 10.0,
    "hit_min_pct": 99.9,
    "margin_pct": 3.0,
    "mad_mult": 3.0,
    "min_pairs": 3,
    "allow_no_idle": True,
}


def sample(side, pair, rps, *, cpu=150.0, hits=1000000, misses=0, stale=0, size="tiny"):
    return {
        "size": size,
        "side": side,
        "pair": pair,
        "rps": rps,
        "p50": "1ms",
        "p99": "2ms",
        "wrk_cpu_pct": cpu,
        "hits": hits,
        "misses": misses,
        "stale": stale,
    }


def matrix(base, cand, **kw):
    rows = []
    for i, (b, c) in enumerate(zip(base, cand, strict=True)):
        rows.append(sample("base", i, b, **kw))
        rows.append(sample("cand", i, c, **kw))
    return rows


BASE = [100000.0, 100100.0, 99900.0, 100050.0, 99950.0]


class StatsTests(unittest.TestCase):
    def test_median_and_mad(self):
        self.assertEqual(pm.median([3, 1, 2]), 2)
        self.assertEqual(pm.median([4, 1, 2, 3]), 2.5)
        self.assertEqual(pm.mad([1, 2, 3, 4, 100]), 1)
        self.assertEqual(pm.mad([5, 5, 5]), 0)

    def test_margin_is_max_of_pct_and_mad(self):
        # tight data: 3% of median wins
        self.assertAlmostEqual(pm.margin_for(BASE, 3, 3), 3000.0)
        # noisy data: 3 x MAD wins
        noisy = [100.0, 200.0, 300.0, 400.0, 500.0]
        self.assertEqual(pm.margin_for(noisy, 3, 3), 300.0)

    def test_verdict_boundary(self):
        base = [100.0] * 5
        v, _, margin = pm.verdict_for(base, [97.0] * 5, 3, 3)
        self.assertEqual((v, margin), ("PASS", 3.0))  # exactly at margin
        v, _, _ = pm.verdict_for(base, [96.99] * 5, 3, 3)
        self.assertEqual(v, "REGRESSION")  # just beyond
        v, _, _ = pm.verdict_for(base, [120.0] * 5, 3, 3)
        self.assertEqual(v, "PASS")  # improvement is not a regression

    def test_client_capacity_uses_usable_cores(self):
        self.assertEqual(pm.client_capacity_pct(100.0, 4, 1), 100.0)  # forced onto one core
        self.assertEqual(pm.client_capacity_pct(100.0, 4, 4), 25.0)

    def test_hit_ratio(self):
        self.assertIsNone(pm.hit_ratio_pct(0, 0, 0))
        self.assertEqual(pm.hit_ratio_pct(99, 1, 0), 99.0)
        self.assertEqual(pm.hit_ratio_pct(90, 10, 10), 100.0 * 100 / 110)

    def test_cpulist(self):
        self.assertEqual(pm.expand_cpulist("2,4-6,4"), [2, 4, 5, 6])
        self.assertEqual(pm.expand_cpulist("4-10:2"), [4, 6, 8, 10])
        self.assertEqual(pm.expand_cpulist("4-10:3,1"), [1, 4, 7, 10])
        for bad in ("", "a", "5-2", "1,,2", "-1", "4-10:0", "4-10:", "4-10:x", "4-10:-2"):
            with self.assertRaises(ValueError, msg=bad):
                pm.expand_cpulist(bad)


class AnalyzeTests(unittest.TestCase):
    def run_it(self, rows, idle=()):
        return pm.analyze(rows, list(idle), OPTS)

    def test_clean_aa_passes(self):
        res, code = self.run_it(matrix(BASE, BASE))
        self.assertEqual((res["verdict"], code), ("PASS", 0))
        self.assertEqual(res["sizes"]["tiny"]["inconclusive_reasons"], [])

    def test_regression(self):
        res, code = self.run_it(matrix(BASE, [x * 0.9 for x in BASE]))
        self.assertEqual((res["verdict"], code), ("REGRESSION", 1))

    def test_masked_client_is_inconclusive(self):
        res, code = self.run_it(matrix(BASE, BASE, cpu=400.0 * 0.85))
        self.assertEqual((res["verdict"], code), ("INCONCLUSIVE", 3))
        self.assertIn("MASKED", res["sizes"]["tiny"]["inconclusive_reasons"][0])

    def test_mask_boundary_unrounded(self):
        for cpu, want in ((319.0, 0), (320.0, 3), (320.04, 3)):
            with self.subTest(cpu=cpu):
                res, code = self.run_it(matrix(BASE, BASE, cpu=cpu))
                self.assertEqual(code, want, res["sizes"]["tiny"]["inconclusive_reasons"][:1])

    def test_nonpositive_wrk_cpu_is_inconclusive(self):
        for cpu in (0.0, -5.0):
            with self.subTest(cpu=cpu):
                res, code = self.run_it(matrix(BASE, BASE, cpu=cpu))
                self.assertEqual((res["verdict"], code), ("INCONCLUSIVE", 3))
                self.assertTrue(any("nonpositive wrk_cpu_pct" in r
                                    for r in res["sizes"]["tiny"]["inconclusive_reasons"]))
        _res, code = self.run_it(matrix(BASE, BASE, cpu=0.5))
        self.assertEqual(code, 0)

    def test_one_masked_sample_is_enough(self):
        rows = matrix(BASE, BASE)
        rows[3]["wrk_cpu_pct"] = 380.0
        _res, code = self.run_it(rows)
        self.assertEqual(code, 3)

    def test_inconclusive_beats_regression(self):
        rows = matrix(BASE, [x * 0.5 for x in BASE], cpu=390.0)
        res, code = self.run_it(rows)
        self.assertEqual((res["sizes"]["tiny"]["statistical_verdict"], code), ("REGRESSION", 3))

    def test_low_hit_ratio_is_inconclusive(self):
        res, code = self.run_it(matrix(BASE, BASE, hits=900000, misses=100000))
        self.assertEqual(code, 3)
        self.assertIn("hit ratio", res["sizes"]["tiny"]["inconclusive_reasons"][0])

    def test_zero_counter_delta_is_inconclusive(self):
        _res, code = self.run_it(matrix(BASE, BASE, hits=0))
        self.assertEqual(code, 3)

    def test_busy_pinned_cpu_is_inconclusive(self):
        idle = [{"sample": "tiny/base/pair0", "kind": "pre", "cpu": 2, "busy_pct": 100.0}]
        res, code = self.run_it(matrix(BASE, BASE), idle)
        self.assertEqual(code, 3)
        self.assertIn("cpu2", res["sizes"]["tiny"]["inconclusive_reasons"][0])

    def test_no_idle_evidence_is_inconclusive_unless_allowed(self):
        strict = dict(OPTS, allow_no_idle=False)
        res, code = pm.analyze(matrix(BASE, BASE), [], strict)
        self.assertEqual((res["verdict"], code), ("INCONCLUSIVE", 3))
        self.assertIn("no idle evidence", res["sizes"]["tiny"]["inconclusive_reasons"][0])
        self.assertIn("idle_note", res)
        res, code = pm.analyze(matrix(BASE, BASE), [], OPTS)
        self.assertEqual((res["verdict"], code), ("PASS", 0))
        self.assertIn("idle_note", res)
        # precedence: missing idle evidence beats a REGRESSION, like any reason
        res, code = pm.analyze(matrix(BASE, [x * 0.9 for x in BASE]), [], strict)
        self.assertEqual((res["sizes"]["tiny"]["statistical_verdict"], code), ("REGRESSION", 3))

    def test_idle_evidence_is_required_per_size(self):
        strict = dict(OPTS, allow_no_idle=False)
        rows = matrix(BASE, BASE, size="tiny") + matrix(BASE, BASE, size="medium")
        tiny_only = [{"sample": "tiny/base/pair0", "kind": "pre", "cpu": 2, "busy_pct": 1.0}]
        res, code = pm.analyze(rows, tiny_only, strict)
        self.assertEqual((res["verdict"], code), ("INCONCLUSIVE", 3))
        self.assertEqual(res["sizes"]["tiny"]["verdict"], "PASS")
        self.assertEqual(res["sizes"]["medium"]["verdict"], "INCONCLUSIVE")
        self.assertIn("no idle evidence", res["sizes"]["medium"]["inconclusive_reasons"][0])
        self.assertNotIn("idle_note", res)  # some idle evidence exists
        both = tiny_only + [{"sample": "medium/cand/pair1", "kind": "post", "cpu": 2, "busy_pct": 1.0}]
        res, code = pm.analyze(rows, both, strict)
        self.assertEqual((res["verdict"], code), ("PASS", 0))
        # the size is the whole prefix: "medium2/..." is not "medium"
        near = tiny_only + [{"sample": "medium2/base/pair0", "kind": "pre", "cpu": 2, "busy_pct": 1.0}]
        self.assertEqual(pm.analyze(rows, near, strict)[1], 3)
        res, code = pm.analyze(rows, tiny_only, OPTS)  # allow_no_idle
        self.assertEqual((res["verdict"], code), ("PASS", 0))

    def test_idle_at_threshold_is_clean(self):
        idle = [{"sample": "tiny/base/pair0", "kind": "pre", "cpu": 2, "busy_pct": 10.0}]
        self.assertEqual(self.run_it(matrix(BASE, BASE), idle)[1], 0)

    def test_too_few_or_unpaired_samples(self):
        self.assertEqual(self.run_it(matrix(BASE[:2], BASE[:2]))[1], 3)
        rows = matrix(BASE, BASE)[:-1]
        self.assertEqual(self.run_it(rows)[1], 3)
        self.assertEqual(self.run_it([])[1], 3)

    def test_mismatched_or_duplicate_pair_ids(self):
        rows = matrix(BASE, BASE)
        for r in rows:  # same count per side, but cand pair ids shifted by one
            if r["side"] == "cand":
                r["pair"] += 1
        self.assertEqual(self.run_it(rows)[1], 3)
        rows = matrix(BASE, BASE)
        rows[2]["pair"] = 0  # duplicate base pair id 0
        self.assertEqual(self.run_it(rows)[1], 3)

    def test_nonfinite_numbers_are_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            for bad in ("nan", "inf", "-inf"):
                tsv = Path(d) / "s.tsv"
                tsv.write_text(f"tiny\tbase\t0\t{bad}\t1ms\t2ms\t100\t5\t0\t0\n")
                with self.assertRaises(ValueError, msg=bad):
                    pm.load_samples(str(tsv))
                tsv.write_text(f"tiny\tbase\t0\t1000\t1ms\t2ms\t{bad}\t5\t0\t0\n")
                with self.assertRaises(ValueError, msg=bad):
                    pm.load_samples(str(tsv))
                idle = Path(d) / "i.tsv"
                idle.write_text(f"tiny/base/pair0\tpre\t2\t{bad}\n")
                with self.assertRaises(ValueError, msg=bad):
                    pm.load_idle(str(idle))

    def test_one_inconclusive_size_taints_the_run(self):
        rows = matrix(BASE, BASE) + matrix(BASE, BASE, size="medium", cpu=390.0)
        res, code = self.run_it(rows)
        self.assertEqual(code, 3)
        self.assertEqual(res["sizes"]["tiny"]["verdict"], "PASS")
        self.assertEqual(res["sizes"]["medium"]["verdict"], "INCONCLUSIVE")


class ProcStatTests(unittest.TestCase):
    def snap(self, d, name, busy, idle):
        p = Path(d) / name
        p.write_text(f"cpu  0 0 0 0 0 0 0 0\ncpu2 {busy} 0 0 {idle} 0 0 0 0 0 0\n")
        return str(p)

    def test_busy_pct(self):
        with tempfile.TemporaryDirectory() as d:
            a = self.snap(d, "a", 0, 0)
            b = self.snap(d, "b", 75, 25)
            r = pm.busy_pct(pm.read_cpu_ticks(a, [2]), pm.read_cpu_ticks(b, [2]), [2])
            self.assertEqual(r, [(2, 75.0)])
            with self.assertRaises(ValueError):
                pm.busy_pct(pm.read_cpu_ticks(a, [2]), pm.read_cpu_ticks(b, [2]), [3])
            with self.assertRaises(ValueError):  # no elapsed ticks is not "idle"
                pm.busy_pct(pm.read_cpu_ticks(a, [2]), pm.read_cpu_ticks(a, [2]), [2])

    def test_siblings(self):
        with tempfile.TemporaryDirectory() as d:
            t = Path(d) / "cpu2" / "topology"
            t.mkdir(parents=True)
            (t / "thread_siblings_list").write_text("2-3\n")
            self.assertEqual(pm.sibling_cpus([2], d), [2, 3])
            with self.assertRaises(OSError):  # unknown topology must not be skipped silently
                pm.sibling_cpus([5], d)


class CliTests(unittest.TestCase):
    def cli(self, *args):
        env = dict(os.environ)
        env.pop("OPENROUTER_API_KEY", None)
        return subprocess.run(
            [sys.executable, "-I", "-B", str(TOOL), *args],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_analyze_exit_codes_and_json(self):
        with tempfile.TemporaryDirectory() as d:
            tsv = Path(d) / "s.tsv"
            rows = matrix(BASE, BASE)
            tsv.write_text(
                "".join(
                    "\t".join(
                        str(r[k])
                        for k in ("size", "side", "pair", "rps", "p50", "p99")
                        + ("wrk_cpu_pct", "hits", "misses", "stale")
                    )
                    + "\n"
                    for r in rows
                )
            )
            out = Path(d) / "m.json"
            common = ["analyze", "--samples", str(tsv), "--threads", "4", "--allow-no-idle"]
            p = self.cli(*common, "--wrk-cpu-count", "4", "--out", str(out))
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(json.loads(out.read_text())["verdict"], "PASS")
            p = self.cli(*common, "--wrk-cpu-count", "1")
            self.assertEqual(p.returncode, 3)  # same wrk CPU, one usable core: MASKED

    def write_samples(self, d, rows):
        tsv = Path(d) / "s.tsv"
        keys = ("size", "side", "pair", "rps", "p50", "p99", "wrk_cpu_pct", "hits", "misses", "stale")
        tsv.write_text("".join("\t".join(str(r[k]) for k in keys) + "\n" for r in rows))
        return tsv

    def analyze_cli(self, tsv):
        return self.cli("analyze", "--samples", str(tsv), "--threads", "4",
                        "--wrk-cpu-count", "4", "--allow-no-idle")

    def test_negative_counter_delta_is_usage_error(self):
        with tempfile.TemporaryDirectory() as d:
            # positive control: normal samples PASS
            self.assertEqual(self.analyze_cli(self.write_samples(d, matrix(BASE, BASE))).returncode, 0)
            for field in ("hits", "misses", "stale"):
                kw = {"hits": 1000000, "misses": 0, "stale": 0}
                kw[field] = -100
                rows = matrix(BASE, BASE, **kw)
                p = self.analyze_cli(self.write_samples(d, rows))
                self.assertEqual(p.returncode, 2, (field, p.stdout, p.stderr))
                self.assertIn(f"negative {field}", p.stderr)
                self.assertIn("s.tsv:1:", p.stderr)
            # zero deltas stay INCONCLUSIVE, not a usage error
            zero = matrix(BASE, BASE, hits=0, misses=0, stale=0)
            self.assertEqual(self.analyze_cli(self.write_samples(d, zero)).returncode, 3)

    def test_unknown_side_is_usage_error(self):
        with tempfile.TemporaryDirectory() as d:
            rows = matrix(BASE, BASE)
            # a MASKED row under a misspelled side must not be dropped silently
            rows.insert(3, sample("cand_typo", 1, BASE[1], cpu=399.0))
            p = self.analyze_cli(self.write_samples(d, rows))
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            self.assertIn("s.tsv:4: side 'cand_typo' is not base or cand", p.stderr)
            for side in ("", "Base", "cand "):
                bad = matrix(BASE, BASE)
                bad[0] = sample(side, 0, BASE[0])
                p = self.analyze_cli(self.write_samples(d, bad))
                self.assertEqual(p.returncode, 2, (side, p.stderr))
                self.assertIn("s.tsv:1: side", p.stderr)
            # valid sides keep the normal path
            ok = self.write_samples(d, matrix(BASE, BASE))
            self.assertEqual(self.analyze_cli(ok).returncode, 0)

    def test_capture_inputs(self):
        with tempfile.TemporaryDirectory() as d:
            cap = Path(d) / "capture.tsv"
            cap.write_text("threads\t8\nwrk_cpu_count\t2\nserver_cpu\t2\nwrk_cpus\t4,6\n")
            self.assertEqual(pm.capture_inputs(None, None, str(cap)), (8, 2))
            self.assertEqual(pm.capture_inputs(8, 2, str(cap)), (8, 2))  # equal: accepted
            self.assertEqual(pm.capture_inputs(4, 4, None), (4, 4))
            for threads, count in ((4, None), (None, 4), (8, 4)):
                with self.assertRaisesRegex(ValueError, "differs from the capture"):
                    pm.capture_inputs(threads, count, str(cap))
            with self.assertRaisesRegex(ValueError, "required without --capture"):
                pm.capture_inputs(4, None, None)
            bad = {
                "threads\t0\nwrk_cpu_count\t2\n": "threads must be >= 1",
                "threads\tx\nwrk_cpu_count\t2\n": "capture.tsv:1: threads",
                "threads\t8\n": "missing capture key 'wrk_cpu_count'",
                "wrk_cpu_count\t2\n": "missing capture key 'threads'",
                "threads\t8\nwrk_cpu_count\t2\nthreads\t4\n": "capture.tsv:3: duplicate",
                "threads\t8\nwrk_cpu_count\t2\nmask_pct\t99\n": "capture.tsv:3: unknown",
                "threads\t8\nwrk_cpu_count\t2\nwrk_cpus\t4,6,8\n": "does not have wrk_cpu_count 2",
                "threads 8\n": "capture.tsv:1: want 2 fields",
            }
            for text, needle in bad.items():
                cap.write_text(text)
                with self.assertRaisesRegex(ValueError, needle, msg=text):
                    pm.load_capture(str(cap))
            with self.assertRaises(OSError):
                pm.load_capture(str(Path(d) / "missing.tsv"))

    def test_unexpected_exception_is_not_regression(self):
        with tempfile.TemporaryDirectory() as d:
            tsv = self.write_samples(d, matrix(BASE, BASE))
            code = (
                "import json, runpy, sys\n"
                "def boom(*a, **k):\n"
                "    raise RuntimeError('boom')\n"
                "json.dumps = boom\n"
                "sys.argv = [sys.argv[1], 'analyze', '--samples', sys.argv[2], '--threads', '4',\n"
                "            '--wrk-cpu-count', '4', '--allow-no-idle']\n"
                "runpy.run_path(sys.argv[0], run_name='__main__')\n"
            )
            p = subprocess.run([sys.executable, "-I", "-B", "-c", code, str(TOOL), str(tsv)],
                               capture_output=True, text=True, check=False)
            self.assertEqual(p.returncode, 2, p.stderr)
            self.assertIn("perf_matrix_stats: internal error: RuntimeError: boom", p.stderr)
            self.assertNotIn("Traceback", p.stderr)

    def test_bad_input_is_usage_error(self):
        with tempfile.TemporaryDirectory() as d:
            tsv = Path(d) / "s.tsv"
            tsv.write_text("tiny\tbase\n")
            p = self.cli("analyze", "--samples", str(tsv), "--threads", "4", "--wrk-cpu-count", "4")
            self.assertEqual(p.returncode, 2)


class ScheduleTests(unittest.TestCase):
    def test_alternation_order(self):
        got = pm.schedule(2, ["tiny", "medium"])
        self.assertEqual(
            got,
            [
                ("tiny", "base", 0), ("tiny", "cand", 0),
                ("medium", "base", 0), ("medium", "cand", 0),
                ("tiny", "cand", 1), ("tiny", "base", 1),
                ("medium", "cand", 1), ("medium", "base", 1),
            ],
        )  # fmt: skip

    def test_counts_and_balance(self):
        for pairs in (1, 2, 7, 8):
            got = pm.schedule(pairs, ["tiny"])
            self.assertEqual(len(got), 2 * pairs)
            self.assertEqual(sum(1 for g in got if g[1] == "base"), pairs)
            firsts = [got[i][1] for i in range(0, len(got), 2)]
            self.assertEqual(firsts.count("base"), (pairs + 1) // 2)  # odd count: base leads once more

    def test_invalid(self):
        with self.assertRaises(ValueError):
            pm.schedule(0, ["tiny"])
        with self.assertRaises(ValueError):
            pm.schedule(3, [])


class MutationControl(unittest.TestCase):
    """Negative control: the same checks must go red against a mutated MAD."""

    def test_mutated_mad_is_detected(self):
        src = TOOL.read_text()
        self.assertIn("def mad(", src)
        orig = pm.mad
        try:
            pm.mad = lambda values: 2 * orig(values)  # mutated formula
            with self.assertRaises(AssertionError):
                StatsTests("test_median_and_mad").test_median_and_mad()
            with self.assertRaises(AssertionError):
                StatsTests("test_margin_is_max_of_pct_and_mad").test_margin_is_max_of_pct_and_mad()
        finally:
            pm.mad = orig
        StatsTests("test_median_and_mad").test_median_and_mad()  # restored: green


class WrapperTests(unittest.TestCase):
    def run_wrapper(self, *args, env=None):
        extra = env or {}
        env = dict(os.environ)
        for k in (
            "SERVER_CPU", "WRK_CPUS", "DURATION", "WARMUP", "CONC", "THREADS", "MASK_PCT",
            "IDLE_MAX_BUSY_PCT", "HIT_MIN_PCT", "MARGIN_PCT", "MAD_MULT", "IDLE_WINDOW", "SETTLE",
        ):
            env.pop(k, None)
        env.update(extra)
        return subprocess.run(
            ["bash", str(WRAPPER), *args], capture_output=True, text=True, env=env, check=False
        )

    def test_dry_run_plan(self):
        p = self.run_wrapper("--dry-run", "--pairs", "2", "--base-bin", "A", "--cand-bin", "B")
        self.assertEqual(p.returncode, 0, p.stderr)
        lines = p.stdout.splitlines()
        self.assertIn("server_cpu=2 wrk_cpus=4,6,8,10", lines[0])
        self.assertEqual(len(lines), 1 + 8)
        self.assertIn("tiny/base/pair0", lines[1])
        self.assertIn("NGINX_CPUS=2 WRK_CPUS=4,6,8,10 WARMUP=2", lines[1])
        self.assertTrue(lines[1].endswith("bench.sh A 10 32"))
        self.assertIn("tiny/cand/pair1", lines[5])
        self.assertTrue(lines[5].endswith("bench.sh B 10 32"))

    def test_dry_run_defaults_to_eight_pairs(self):
        p = self.run_wrapper("--dry-run")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(len(p.stdout.splitlines()), 1 + 8 * 2 * 2)

    def test_from_samples_missing_explicit_idle_fails(self):
        with tempfile.TemporaryDirectory() as d:
            tsv = Path(d) / "s.tsv"
            tsv.write_text("")
            (Path(d) / "capture.tsv").write_text("threads\t4\nwrk_cpu_count\t4\n")
            p = self.run_wrapper("--from-samples", str(tsv), "--idle", str(Path(d) / "typo.tsv"))
            self.assertIn("typo.tsv", p.stderr)
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)

    def test_empty_sizes_is_usage_error(self):
        self.assertEqual(self.run_wrapper("--dry-run", "--sizes", "").returncode, 2)

    def test_nonfinite_threshold_and_unwritable_out_exit_2(self):
        with tempfile.TemporaryDirectory() as d:
            tsv = Path(d) / "s.tsv"
            tsv.write_text("")
            base = [sys.executable, "-I", "-B", str(TOOL), "analyze", "--samples", str(tsv),
                    "--threads", "4", "--wrk-cpu-count", "4"]
            bad = subprocess.run(base + ["--margin-pct", "inf"], capture_output=True, text=True, check=False)
            self.assertEqual(bad.returncode, 2, bad.stderr)
            out = subprocess.run(base + ["--out", d], capture_output=True, text=True, check=False)
            self.assertEqual(out.returncode, 2, out.stderr)

    def test_check_layout(self):
        with tempfile.TemporaryDirectory() as d:
            for c, sib in (("2", "2-3"), ("3", "2-3"), ("4", "4"), ("5", "5")):
                t = Path(d) / f"cpu{c}" / "topology"
                t.mkdir(parents=True)
                (t / "thread_siblings_list").write_text(sib + "\n")
            allowed = {2, 3, 4, 5}
            pm.check_layout([2], [4, 5], d, allowed)  # disjoint cores: valid
            with self.assertRaises(ValueError):  # SMT siblings
                pm.check_layout([2], [3], d, allowed)
            with self.assertRaises(ValueError):  # identical CPU
                pm.check_layout([4], [4], d, allowed)
            with self.assertRaises(ValueError):  # outside affinity
                pm.check_layout([2], [4, 5], d, {2, 4})

    def test_load_idle_none_is_no_evidence(self):
        self.assertEqual(pm.load_idle(None), [])
        with self.assertRaises(OSError):
            pm.load_idle("/nonexistent/idle.tsv")

    def test_usage_errors(self):
        self.assertEqual(self.run_wrapper("--bogus").returncode, 2)
        self.assertEqual(self.run_wrapper("--dry-run", "--pairs", "x").returncode, 2)
        self.assertEqual(self.run_wrapper("--dry-run", "--pairs", "0").returncode, 2)
        self.assertEqual(self.run_wrapper("--from-samples", "/nonexistent/s.tsv").returncode, 2)
        self.assertEqual(self.run_wrapper("--base-bin").returncode, 2)  # missing value

    def write_tsv(self, d, rows, capture="threads\t4\nwrk_cpu_count\t4\n"):
        tsv = Path(d) / "s.tsv"
        keys = ("size", "side", "pair", "rps", "p50", "p99", "wrk_cpu_pct", "hits", "misses", "stale")
        tsv.write_text("".join("\t".join(str(r[k]) for k in keys) + "\n" for r in rows))
        (Path(d) / "capture.tsv").write_text(capture)
        return tsv

    def test_from_samples_uses_captured_inputs(self):
        """A replay reuses the capture's THREADS and wrk CPU count: a capture
        MASKED at THREADS=8 WRK_CPUS=4,6 (190% of 200%) stays INCONCLUSIVE in
        a default shell (WRK_CPUS=4,6,8,10, where 190% would be 47.5%)."""
        with tempfile.TemporaryDirectory() as d:
            cap = "threads\t8\nwrk_cpu_count\t2\nserver_cpu\t2\nwrk_cpus\t4,6\n"
            tsv = self.write_tsv(d, matrix(BASE, BASE, cpu=190.0), capture=cap)
            out = Path(d) / "o"
            p = self.run_wrapper("--from-samples", str(tsv), "--allow-no-idle", "--out", str(out))
            self.assertEqual(p.returncode, 3, p.stdout + p.stderr)
            doc = json.loads((out / "matrix.json").read_text())
            self.assertEqual((doc["params"]["threads"], doc["params"]["wrk_cpu_count"]), (8, 2))
            reasons = doc["sizes"]["tiny"]["inconclusive_reasons"]
            self.assertIn("client MASKED (95.0% >= 80%)", reasons[0])
            # equal explicit replay inputs are accepted
            p = self.run_wrapper("--from-samples", str(tsv), "--allow-no-idle",
                                 env={"THREADS": "8", "WRK_CPUS": "4,6"})
            self.assertEqual(p.returncode, 3, p.stdout + p.stderr)
            # a differing replay shell is a usage error, not a new verdict
            for env, needle in (({"WRK_CPUS": "4,6,8,10"}, "wrk_cpu_count=4 differs"),
                                ({"THREADS": "4"}, "threads=4 differs"),
                                ({"THREADS": "2", "WRK_CPUS": "4,6"}, "threads=2 differs")):
                p = self.run_wrapper("--from-samples", str(tsv), "--allow-no-idle", env=env)
                self.assertEqual(p.returncode, 2, (env, p.stdout, p.stderr))
                self.assertIn(needle, p.stderr)
            # an explicit --capture elsewhere is used instead of the sibling file
            other = Path(d) / "elsewhere.tsv"
            other.write_text("threads\t4\nwrk_cpu_count\t4\n")
            p = self.run_wrapper("--from-samples", str(tsv), "--capture", str(other),
                                 "--allow-no-idle")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            # missing or malformed capture inputs: exit 2
            (Path(d) / "capture.tsv").unlink()
            p = self.run_wrapper("--from-samples", str(tsv), "--allow-no-idle")
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            self.assertIn("capture inputs not readable", p.stderr)
            (Path(d) / "capture.tsv").write_text("threads\t8\n")
            p = self.run_wrapper("--from-samples", str(tsv), "--allow-no-idle")
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            self.assertIn("missing capture key 'wrk_cpu_count'", p.stderr)
            # --capture without --from-samples is a usage error
            self.assertEqual(self.run_wrapper("--dry-run", "--capture", str(other)).returncode, 2)

    def test_from_samples_failure_removes_stale_matrix(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "o"
            out.mkdir()
            stale = out / "matrix.json"
            stale.write_text('{"verdict": "PASS"}\n')
            junk = Path(d) / "s.tsv"
            junk.write_text("tiny\tbase\n")
            (Path(d) / "capture.tsv").write_text("threads\t4\nwrk_cpu_count\t4\n")
            p = self.run_wrapper("--from-samples", str(junk), "--allow-no-idle", "--out", str(out))
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            self.assertFalse(stale.exists(), "failed replay left the previous verdict")
            # early input failures (missing samples or capture) drop it too
            (Path(d) / "capture.tsv").unlink()
            for samples in (junk, Path(d) / "missing.tsv"):
                stale.write_text('{"verdict": "PASS"}\n')
                p = self.run_wrapper("--from-samples", str(samples), "--out", str(out))
                self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
                self.assertFalse(stale.exists(), f"replay of {samples.name} left the verdict")
            # a malformed replay environment or an empty --capture drops it too
            ok = self.write_tsv(d, matrix(BASE, BASE))
            for args, env in ((("--allow-no-idle",), {"WRK_CPUS": "4,,6"}),
                              (("--capture", ""), {})):
                stale.write_text('{"verdict": "PASS"}\n')
                p = self.run_wrapper("--from-samples", str(ok), "--out", str(out), *args, env=env)
                self.assertEqual(p.returncode, 2, (args, env, p.stdout, p.stderr))
                self.assertFalse(stale.exists(), (args, env))

    def test_from_samples_verdicts(self):
        with tempfile.TemporaryDirectory() as d:
            ok = self.write_tsv(d, matrix(BASE, BASE))
            out = Path(d) / "o"
            p = self.run_wrapper("--from-samples", str(ok), "--allow-no-idle", "--out", str(out))
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(json.loads((out / "matrix.json").read_text())["verdict"], "PASS")
            bad = self.write_tsv(d, matrix(BASE, [x * 0.9 for x in BASE]))
            self.assertEqual(self.run_wrapper("--from-samples", str(bad), "--allow-no-idle").returncode, 1)
            masked = self.write_tsv(d, matrix(BASE, BASE, cpu=399.0))
            self.assertEqual(self.run_wrapper("--from-samples", str(masked), "--allow-no-idle").returncode, 3)

    def test_from_samples_negative_delta_is_usage_error(self):
        with tempfile.TemporaryDirectory() as d:
            bad = self.write_tsv(d, matrix(BASE, BASE, hits=1000000, misses=-100, stale=0))
            p = self.run_wrapper("--from-samples", str(bad), "--allow-no-idle")
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)

    def test_from_samples_idle_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            ok = self.write_tsv(d, matrix(BASE, BASE))
            # (a) no idle evidence: INCONCLUSIVE, reason names it
            out = Path(d) / "o"
            p = self.run_wrapper("--from-samples", str(ok), "--out", str(out))
            self.assertEqual(p.returncode, 3, p.stdout + p.stderr)
            doc = json.loads((out / "matrix.json").read_text())
            self.assertEqual(doc["verdict"], "INCONCLUSIVE")
            self.assertIn("no idle evidence", doc["sizes"]["tiny"]["inconclusive_reasons"][0])
            self.assertIn("idle_note", doc)
            # an empty idle file is the same as none
            empty = Path(d) / "empty.tsv"
            empty.write_text("")
            p = self.run_wrapper("--from-samples", str(ok), "--idle", str(empty))
            self.assertEqual(p.returncode, 3, p.stdout + p.stderr)
            # (b) explicit opt-out: PASS
            p = self.run_wrapper("--from-samples", str(ok), "--allow-no-idle")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            # (c) clean idle file passes without the flag
            idle = Path(d) / "idle.tsv"
            idle.write_text("tiny/base/pair0\tpre\t2\t1.00\n")
            p = self.run_wrapper("--from-samples", str(ok), "--idle", str(idle))
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            # (c2) idle rows for tiny only do not cover medium
            both = self.write_tsv(d, matrix(BASE, BASE, size="tiny") + matrix(BASE, BASE, size="medium"))
            p = self.run_wrapper("--from-samples", str(both), "--idle", str(idle))
            self.assertEqual(p.returncode, 3, p.stdout + p.stderr)
            idle2 = Path(d) / "idle2.tsv"
            idle2.write_text("tiny/base/pair0\tpre\t2\t1.00\nmedium/base/pair0\tpre\t2\t1.00\n")
            p = self.run_wrapper("--from-samples", str(both), "--idle", str(idle2))
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            p = self.run_wrapper("--from-samples", str(both), "--idle", str(idle), "--allow-no-idle")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            # (d) FAIL set: REGRESSION with the opt-out, INCONCLUSIVE without
            bad = self.write_tsv(d, matrix(BASE, [x * 0.9 for x in BASE]))
            self.assertEqual(self.run_wrapper("--from-samples", str(bad), "--allow-no-idle").returncode, 1)
            self.assertEqual(self.run_wrapper("--from-samples", str(bad)).returncode, 3)
            self.assertEqual(self.run_wrapper("--from-samples", str(bad), "--idle", str(idle)).returncode, 1)
            # (d) malformed input stays a usage error, flag or not
            junk = Path(d) / "junk.tsv"
            junk.write_text("tiny\tbase\n")
            self.assertEqual(self.run_wrapper("--from-samples", str(junk), "--allow-no-idle").returncode, 2)

    def _live_layout(self):
        """(server, wrk) CPUs that pass check-layout here, or None."""
        try:
            cpus = sorted(os.sched_getaffinity(0))
        except OSError:
            return None
        for server in cpus:
            for wrk in cpus:
                try:
                    pm.check_layout([server], [wrk], "/sys/devices/system/cpu")
                except (ValueError, OSError):
                    continue
                return server, wrk
        return None

    def test_live_run_infra_failures_exit_2(self):
        """A failing non-analyzer command in the live path is a tool error (2),
        never the documented REGRESSION status (1)."""
        if not (os.access("/usr/bin/time", os.X_OK) and Path("/usr/bin/taskset").exists()):
            self.skipTest("needs /usr/bin/time and taskset like a live run")
        layout = self._live_layout()
        if layout is None:
            self.skipTest("no non-sibling CPU pair in the affinity mask")
        server, wrk = layout
        cases = [
            ("samples.tsv", {}, "samples.tsv"),
            ("idle.tsv", {}, "idle.tsv"),
            (".stat.a", {}, "snapshot"),
            (None, {"IDLE_WINDOW": "bogus"}, "sleep"),
        ]
        for blocker, extra, needle in cases:
            with self.subTest(blocker=blocker, env=extra), tempfile.TemporaryDirectory() as d:
                out = Path(d) / "out"
                out.mkdir()
                stale = out / "matrix.json"  # a previous run's verdict
                stale.write_text('{"verdict": "PASS"}\n')
                if blocker:
                    (out / blocker).mkdir()  # a directory cannot be written as a file
                stub = Path(d) / "nginx"
                stub.write_text("#!/bin/sh\nexit 0\n")
                stub.chmod(0o755)
                env = dict(os.environ, SERVER_CPU=str(server), WRK_CPUS=str(wrk), **extra)
                env.pop("THREADS", None)
                p = subprocess.run(
                    ["bash", str(WRAPPER), "--base-bin", str(stub), "--cand-bin", str(stub),
                     "--pairs", "1", "--sizes", "tiny", "--out", str(out)],
                    capture_output=True, text=True, env=env, check=False,
                )
                self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
                self.assertIn("perf-matrix:", p.stderr)
                self.assertIn(needle, p.stderr)
                self.assertFalse(stale.exists(), "failed run left the previous verdict")
                if blocker == ".stat.a":  # capture inputs are written before sampling
                    self.assertEqual(
                        (out / "capture.tsv").read_text(),
                        f"threads\t1\nwrk_cpu_count\t1\nserver_cpu\t{server}\nwrk_cpus\t{wrk}\n",
                    )

    def bench_frac(self, cpu, **env_extra):
        env = {k: v for k, v in os.environ.items() if k not in ("THREADS", "WRK_CPUS")}
        env.update(BENCH_CPUFRAC_SELFTEST=str(cpu), **env_extra)
        p = subprocess.run(
            ["bash", str(ROOT / "ci/tools/bench.sh"), "nginx-unused"],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout.strip()

    def test_bench_masked_uses_pinned_client_cpus(self):
        # pinned: 8 threads on 2 CPUs -> denominator 200, not 800
        self.assertEqual(self.bench_frac(190, THREADS="8", WRK_CPUS="4,6"), "95 MASKED(wrk 95%)")
        # boundary: exactly 80% of the two usable CPUs is masked, 79% is not
        self.assertEqual(self.bench_frac(160, THREADS="8", WRK_CPUS="4,6"), "80 MASKED(wrk 80%)")
        self.assertEqual(self.bench_frac(158, THREADS="8", WRK_CPUS="4,6"), "79")
        # a range list counts its members; fewer threads than CPUs keeps THREADS
        self.assertEqual(self.bench_frac(190, THREADS="8", WRK_CPUS="4-5"), "95 MASKED(wrk 95%)")
        self.assertEqual(self.bench_frac(190, THREADS="2", WRK_CPUS="4-11"), "95 MASKED(wrk 95%)")
        # taskset stride syntax stays accepted: 4-10:2 is 4 CPUs
        self.assertEqual(self.bench_frac(320, THREADS="8", WRK_CPUS="4-10:2"), "80 MASKED(wrk 80%)")
        # unpinned: unchanged THREADS*100
        self.assertEqual(self.bench_frac(190, THREADS="8"), "24")
        self.assertEqual(self.bench_frac(640, THREADS="8"), "80 MASKED(wrk 80%)")
        # a malformed pin list is a usage error (2), not a silent uncapped run
        env = dict(os.environ, BENCH_CPUFRAC_SELFTEST="1", WRK_CPUS="4,,6")
        p = subprocess.run(["bash", str(ROOT / "ci/tools/bench.sh"), "x"],
                           capture_output=True, text=True, env=env, check=False)
        self.assertEqual(p.returncode, 2, p.stderr)

    def test_bench_masked_uses_unrounded_percentage(self):
        # 4 usable CPUs: 319 -> 79.75% rounds to 80 for display but is NOT masked
        self.assertEqual(self.bench_frac(319, THREADS="4"), "80")
        self.assertEqual(self.bench_frac(320, THREADS="4"), "80 MASKED(wrk 80%)")
        self.assertEqual(self.bench_frac(320.4, THREADS="4"), "80 MASKED(wrk 80%)")

    def test_from_samples_malformed(self):
        with tempfile.TemporaryDirectory() as d:
            tsv = Path(d) / "s.tsv"
            tsv.write_text("tiny\tbase\n")
            (Path(d) / "capture.tsv").write_text("threads\t4\nwrk_cpu_count\t4\n")
            p = self.run_wrapper("--from-samples", str(tsv))
            self.assertEqual(p.returncode, 2)
            self.assertIn("want 10 fields", p.stderr)


if __name__ == "__main__":
    unittest.main()
