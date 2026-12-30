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

    def git_track(self, d, *paths):
        """Make d a git checkout and stage the script plus `paths` (the tracked seeds)."""
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        subprocess.run(["git", "init", "-q", str(d)], env=env, check=True)
        subprocess.run(["git", "-C", str(d), "add", "--", "replay-regressions.sh", *paths],
                       env=env, check=True)

    def fake_tool(self, d, name, body):
        """A stub `name` first on PATH; returns the PATH value to run with."""
        bindir = d / "fakebin"
        bindir.mkdir(exist_ok=True)
        (bindir / name).write_text("#!/bin/sh\n" + body)
        (bindir / name).chmod(0o755)
        return f"{bindir}:{os.environ['PATH']}"

    def run_script(self, d, cwd=None, **extra):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.pop("FUZZ_TARGETS_TSV", None)
        env.pop("FUZZ_BIN_DIR", None)
        env.update(extra)
        return subprocess.run(["bash", str(d / "replay-regressions.sh")], env=env, cwd=cwd,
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

    def test_directory_of_no_target_fails(self):
        d = self.make({"fuzz_a": {"u1": "ok"}, "fuzz_b": {"u2": "ok"}})
        (d / "regressions/fuzz_old").mkdir()
        r = self.run_script(d)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("regressions/fuzz_old/ belongs to no target", r.stdout)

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

    def test_untracked_corpus_seed_is_not_counted_or_replayed(self):
        # An untracked NN_* file must not satisfy the minimum nor be replayed
        # (CI's clean checkout would not have it).
        d = self.make({"fuzz_a": {"u1": "ok"}},
                      {"fuzz_a": {"01_x": "ok", "02_untracked": "CRASH"}})
        self.git_track(d, "corp_fuzz_a/01_x")
        r = self.run_script(d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("all 1 corpus seed(s) replayed clean", r.stdout)

    def test_literal_pathspecs_env_does_not_hide_tracked_seeds(self):
        # A hook environment may export GIT_LITERAL_PATHSPECS=1.
        d = self.make({"fuzz_a": {"u1": "ok"}},
                      {"fuzz_a": {"01_x": "ok", "02_untracked": "CRASH"}})
        self.git_track(d, "corp_fuzz_a/01_x")
        r = self.run_script(d, GIT_LITERAL_PATHSPECS="1")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("all 1 corpus seed(s) replayed clean", r.stdout)

    def test_hook_style_git_dir_env_keeps_the_index_view(self):
        # A git hook exports GIT_DIR/GIT_INDEX_FILE with no GIT_WORK_TREE and
        # runs from the repo root, while the script cds into its own directory.
        # Layout: <repo>/ci/fuzz/{script,corp_*}; seeds tracked at that depth.
        d = self.make({"fuzz_a": {"u1": "ok"}},
                      {"fuzz_a": {"01_x": "ok", "02_untracked": "CRASH"}})
        top = d.parent / (d.name + "_repo")
        self.addCleanup(shutil.rmtree, top, ignore_errors=True)
        (top / "ci").mkdir(parents=True)
        shutil.copytree(d, top / "ci" / "fuzz")
        clean = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        subprocess.run(["git", "init", "-q", str(top)], env=clean, check=True)
        subprocess.run(["git", "-C", str(top), "add", "--", "ci/fuzz/corp_fuzz_a/01_x",
                        "ci/fuzz/replay-regressions.sh"], env=clean, check=True)
        r = self.run_script(top / "ci" / "fuzz", cwd=top, GIT_DIR=".git",
                            GIT_INDEX_FILE=".git/index")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("all 1 corpus seed(s) replayed clean", r.stdout)

    def test_script_in_unrelated_outer_checkout_falls_back_to_find(self):
        # The module is unpacked inside an unrelated checkout that tracks other
        # files: the foreign index lists no seeds, so the script must not use
        # it. Untracked seeds are then listed by find and replayed.
        d = self.make({"fuzz_a": {"u1": "ok"}}, {"fuzz_a": {"01_x": "ok"}})
        top = d.parent / (d.name + "_outer")
        self.addCleanup(shutil.rmtree, top, ignore_errors=True)
        top.mkdir()
        (top / "unrelated.txt").write_text("x")
        clean = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        subprocess.run(["git", "init", "-q", str(top)], env=clean, check=True)
        subprocess.run(["git", "-C", str(top), "add", "--", "unrelated.txt"],
                       env=clean, check=True)
        shutil.copytree(d, top / "fuzz")
        r = self.run_script(top / "fuzz", cwd=top)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("all 1 corpus seed(s) replayed clean", r.stdout)
        self.assertNotIn("no checked-in corpus seeds", r.stdout)

    def test_only_untracked_corpus_seeds_fail_the_target(self):
        d = self.make({"fuzz_a": {"u1": "ok"}}, {"fuzz_a": {"01_x": "ok"}})
        self.git_track(d, "targets.tsv")
        r = self.run_script(d)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no checked-in corpus seeds", r.stdout)

    def test_tracked_crashing_corpus_seed_still_fails_in_git_mode(self):
        d = self.make({"fuzz_a": {"u1": "ok"}}, {"fuzz_a": {"01_bad": "CRASH"}})
        self.git_track(d, "corp_fuzz_a/01_bad")
        r = self.run_script(d)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("corp_fuzz_a/01_bad traps", r.stdout)

    def test_failing_regression_enumeration_fails_the_target(self):
        # find lists one clean unit, then fails: the old process substitution
        # dropped that status and reported the target clean.
        d = self.make({"fuzz_a": {"u1": "ok"}})
        path = self.fake_tool(d, "find", (
            'case "$*" in *regressions*) echo regressions/fuzz_a/u1; exit 3;; esac\n'
            'exec "$(PATH=${PATH#*:} command -v find)" "$@"\n'))
        r = self.run_script(d, PATH=path)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("cannot enumerate regression units", r.stdout)

    def test_failing_corpus_enumeration_fails_the_target(self):
        d = self.make({"fuzz_a": {"u1": "ok"}})
        path = self.fake_tool(d, "find", (
            'case "$*" in *corp_*) echo corp_fuzz_a/01_seed; exit 3;; esac\n'
            'exec "$(PATH=${PATH#*:} command -v find)" "$@"\n'))
        r = self.run_script(d, PATH=path)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("cannot enumerate corpus seeds", r.stdout)

    def test_failing_git_corpus_enumeration_fails_the_target(self):
        d = self.make({"fuzz_a": {"u1": "ok"}})
        self.git_track(d, "corp_fuzz_a/01_seed")
        path = self.fake_tool(d, "git", (
            'case "$*" in *"ls-files -z"*) echo corp_fuzz_a/01_seed; exit 5;; esac\n'
            'exec "$(PATH=${PATH#*:} command -v git)" "$@"\n'))
        r = self.run_script(d, PATH=path)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("cannot enumerate corpus seeds", r.stdout)

    def test_bin_dir_env_selects_binaries(self):
        d = self.make({"fuzz_a": {"u1": "ok"}})
        bins = d / "elsewhere"
        bins.mkdir()
        shutil.move(str(d / "fuzz_a"), str(bins / "fuzz_a"))
        self.assertNotEqual(self.run_script(d).returncode, 0)
        r = self.run_script(d, FUZZ_BIN_DIR=str(bins))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_relative_bin_dir_is_relative_to_the_caller(self):
        # A relative TMPDIR makes the hook's FUZZ_BIN_DIR relative to the
        # caller's directory, not to ci/fuzz (the script cds there).
        d = self.make({"fuzz_a": {"u1": "ok"}})
        bins = d / "elsewhere"
        bins.mkdir()
        shutil.move(str(d / "fuzz_a"), str(bins / "fuzz_a"))
        r = self.run_script(d, cwd=d.parent, FUZZ_BIN_DIR=f"{d.name}/elsewhere")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("all 1 corpus seed(s) replayed clean", r.stdout)

    def test_dot_slash_and_trailing_slash_corpus_columns_find_tracked_seeds(self):
        for spelling in ("./corp_fuzz_a", "corp_fuzz_a/", ".//corp_fuzz_a//", "././corp_fuzz_a"):
            with self.subTest(spelling=spelling):
                d = self.make({"fuzz_a": {"u1": "ok"}}, {"fuzz_a": {"01_x": "ok", "02_y": "ok"}})
                self.git_track(d, "corp_fuzz_a/01_x", "corp_fuzz_a/02_y")
                tsv = d / "targets.tsv"
                tsv.write_text(tsv.read_text().replace("\tcorp_fuzz_a\t", f"\t{spelling}\t"))
                r = self.run_script(d)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn("all 2 corpus seed(s) replayed clean", r.stdout)

    def test_newline_in_a_tracked_seed_name_fails_the_listing(self):
        # Line-wise listing would split "01_seed\nnotes" into fragments, replay
        # the clean 01_seed twice and never open the real file.
        for tracked in (True, False):
            with self.subTest(tracked=tracked):
                d = self.make({"fuzz_a": {"u1": "ok"}},
                              {"fuzz_a": {"01_seed": "ok", "01_seed\nnotes": "CRASH"}})
                if tracked:
                    self.git_track(d, "corp_fuzz_a/01_seed", "corp_fuzz_a/01_seed\nnotes")
                r = self.run_script(d)
                self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn("cannot enumerate corpus seeds", r.stdout)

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
