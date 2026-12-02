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
    def make(self, units):
        """units: {target: None (no dir) | {filename: text}}; returns the fake fuzz dir."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name)
        shutil.copy(SCRIPT, d / "replay-regressions.sh")
        shutil.copy(FUZZ / "targets.sh", d / "targets.sh")
        for f in ("h.c", "x.sh"):
            (d / f).write_text("")
        (d / "corp").mkdir()
        rows = HEADER
        for name, files in units.items():
            rows += f"{name}\th.c\tcorp\t-\tx.sh\n"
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

    def run_script(self, d):
        env = dict(os.environ)
        env.pop("FUZZ_TARGETS_TSV", None)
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

    def test_real_registry_has_units_for_every_target(self):
        names = [row.split("\t")[0] for row in (FUZZ / "targets.tsv").read_text().splitlines()[1:]
                 if row and not row.startswith("#")]
        for n in names:
            units = [p for p in (FUZZ / "regressions" / n).glob("*") if p.is_file() and p.name != "README.md"]
            self.assertTrue(units, n)


if __name__ == "__main__":
    unittest.main()
