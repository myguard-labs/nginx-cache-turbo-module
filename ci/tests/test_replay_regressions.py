#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""ci/fuzz/replay-regressions.sh over a fake target dir with stub binaries."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

FUZZ = Path(__file__).resolve().parents[1] / "fuzz"
SCRIPT = os.environ.get("REPLAY_SCRIPT", str(FUZZ / "replay-regressions.sh"))
HEADER = "name\tsource\tcorpus\tdict\textract\n"
# Stub libFuzzer binary: `./bin -runs=1 <unit>` fails when the unit says CRASH.
STUB = '#!/bin/sh\ngrep -q CRASH "$2" && { echo "ERROR: AddressSanitizer"; exit 77; }\nexit 0\n'


class ReplayRegressionsTest(unittest.TestCase):
    def make(self, units, seeds=None):
        """units: {target: None (no dir) | {filename: text}}; seeds: {target:
        None (no dir) | {filename: text}} (default one clean seed per target);
        returns the fake fuzz dir."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name)
        shutil.copy(SCRIPT, d / "replay-regressions.sh")
        shutil.copy(FUZZ / "targets.sh", d / "targets.sh")
        for f in ("h.c", "x.sh"):
            (d / f).write_text("")
        rows = HEADER
        for name, files in units.items():
            rows += f"{name}\th.c\tcorp_{name}\t-\tx.sh\n"
            have = {"01_seed": "ok"} if seeds is None else seeds.get(name, {})
            if have is not None:
                (d / f"corp_{name}").mkdir()
                for fn, text in have.items():
                    (d / f"corp_{name}" / fn).write_text(text)
            (d / name).write_text(STUB)
            (d / name).chmod(0o755)
            if files is None:
                continue
            (d / "regressions" / name).mkdir(parents=True)
            (d / "regressions" / name / "README.md").write_text("not a unit")
            for fn, text in files.items():
                (d / "regressions" / name / fn).write_text(text)
        (d / "targets.tsv").write_text(rows)
        return d

    def run_script(self, d, **extra):
        env = dict(os.environ)
        env.pop("FUZZ_TARGETS_TSV", None)
        env.pop("FUZZ_BIN_DIR", None)
        env.update(extra)
        return subprocess.run(["bash", str(d / "replay-regressions.sh")], env=env,
                              capture_output=True, text=True, check=False)

    def test_clean_units_pass_and_count_is_printed(self):
        r = self.run_script(self.make({"fuzz_a": {"u1": "ok", "u2": "ok"}, "fuzz_b": {"u3": "ok"}}))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("replayed 3 recorded regression(s)", r.stdout)
        self.assertIn("all clean", r.stdout)

    def test_crashing_unit_fails(self):
        r = self.run_script(self.make({"fuzz_a": {"u1": "ok", "u2": "CRASH"}, "fuzz_b": {"u3": "ok"}}))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("still reproduces", r.stdout)
        self.assertNotIn("all clean", r.stdout.splitlines()[-1])

    def test_empty_regressions_dir_fails(self):
        # README.md alone is not a unit.
        r = self.run_script(self.make({"fuzz_a": {"u1": "ok"}, "fuzz_b": {}}))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no recorded regressions", r.stdout)

    def test_missing_regressions_dir_fails(self):
        r = self.run_script(self.make({"fuzz_a": {"u1": "ok"}, "fuzz_b": None}))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("regressions directory", r.stdout)

    def test_missing_binary_fails(self):
        d = self.make({"fuzz_a": {"u1": "ok"}})
        (d / "fuzz_a").unlink()
        r = self.run_script(d)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no such fuzz target", r.stdout)

    def test_corpus_seeds_replayed_and_counted(self):
        d = self.make({"fuzz_a": {"u1": "ok"}, "fuzz_b": {"u2": "ok"}},
                      {"fuzz_a": {"01_x": "ok", "02_y": "ok"}, "fuzz_b": {"01_z": "ok"}})
        r = self.run_script(d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("all 2 corpus seed(s) replayed clean", r.stdout)
        self.assertIn("replayed 3 checked-in corpus seed(s)", r.stdout)

    def test_trapping_corpus_seed_fails_and_is_named(self):
        d = self.make({"fuzz_a": {"u1": "ok"}},
                      {"fuzz_a": {"01_x": "ok", "02_bad": "CRASH"}})
        r = self.run_script(d)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("corp_fuzz_a/02_bad traps (exit 77)", r.stdout)
        self.assertNotIn("checked-in corpus seed(s) across", r.stdout)

    def test_empty_corpus_dir_fails(self):
        # Only the tracked NN_* seeds count: a local discovery is not one.
        r = self.run_script(self.make({"fuzz_a": {"u1": "ok"}}, {"fuzz_a": {"deadbeef": "ok"}}))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no checked-in corpus seeds", r.stdout)

    def test_missing_corpus_dir_fails(self):
        r = self.run_script(self.make({"fuzz_a": {"u1": "ok"}}, {"fuzz_a": None}))
        self.assertNotEqual(r.returncode, 0)
        # targets.sh validate refuses the registry before any replay.
        self.assertIn("corp_fuzz_a", r.stdout + r.stderr)

    def test_bin_dir_env_selects_binaries(self):
        d = self.make({"fuzz_a": {"u1": "ok"}})
        bins = d / "elsewhere"
        bins.mkdir()
        shutil.move(str(d / "fuzz_a"), str(bins / "fuzz_a"))
        self.assertNotEqual(self.run_script(d).returncode, 0)
        r = self.run_script(d, FUZZ_BIN_DIR=str(bins))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_real_corpus_has_seeds_for_every_target(self):
        for row in (FUZZ / "targets.tsv").read_text().splitlines()[1:]:
            if not row or row.startswith("#"):
                continue
            name, _src, corpus = row.split("\t")[:3]
            seeds = list((FUZZ / corpus).glob("[0-9][0-9]_*"))
            self.assertTrue(seeds, name)

    def test_real_registry_has_units_for_every_target(self):
        names = [row.split("\t")[0] for row in (FUZZ / "targets.tsv").read_text().splitlines()[1:]
                 if row and not row.startswith("#")]
        for n in names:
            units = [p for p in (FUZZ / "regressions" / n).glob("*") if p.is_file() and p.name != "README.md"]
            self.assertTrue(units, n)


if __name__ == "__main__":
    unittest.main()
