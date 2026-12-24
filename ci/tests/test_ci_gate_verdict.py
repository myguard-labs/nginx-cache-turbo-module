"""Exercise the PR selector and the required CI verdict with real Git inputs."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "ci/tools"
WORKFLOWS = ROOT / ".github/workflows"
FLAGS = {"asan", "build", "code", "fuzz", "testkit", "width", "lifetime", "stats"}
IDENTITY = ("-c", "user.name=CI fixture", "-c", "user.email=ci@example.invalid",
            "-c", "commit.gpgsign=false")
COMMIT = (*IDENTITY, "commit", "-qm", "fixture")


class Impact(unittest.TestCase):
    def setUp(self):
        # Build GitHub-shaped history without inheriting the caller's index,
        # config, hooks, attributes, merge rules or default object format.
        self.git_env = {key: value for key, value in os.environ.items()
                        if not key.startswith("GIT_")}
        self.git_env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                            GIT_ATTR_NOSYSTEM="1")
        tmp = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "repo"
        self.root.mkdir()
        self.git("init", "--template=", "--object-format=sha1", "-q")
        self.git("config", "core.attributesFile", os.devnull)
        self.change("src/before.c")
        self.base = self.git("rev-parse", "HEAD")

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root,
                                       text=True, env=self.git_env).strip()

    def change(self, *names):
        for name in names:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("change\n", encoding="utf-8")
        self.git("add", "--force", "--", *names)
        self.git(*COMMIT)

    def select(self, event="pull_request", base=None, head=None, *, use_checkout=False):
        output = self.root.parent / "impact-output"
        output.unlink(missing_ok=True)
        checkout = self.git("rev-parse", "HEAD")
        base = self.base if base is None else base
        head = checkout if head is None else head
        env = dict(self.git_env, GITHUB_OUTPUT=str(output), EVENT_NAME=event,
                   BASE_SHA=base, HEAD_SHA=head)
        symbolic = self.git("rev-parse", "--symbolic-full-name", "HEAD")
        fake_merge = event == "pull_request" and base == self.base and not use_checkout
        if fake_merge:
            merge = self.git(*IDENTITY, "commit-tree", f"{checkout}^{{tree}}",
                             "-p", base, "-p", checkout, "-m", "test merge")
            self.git("update-ref", "--no-deref", "HEAD", merge)
        env["GITHUB_SHA"] = self.git("rev-parse", "HEAD")
        try:
            run = subprocess.run([sys.executable, str(TOOLS / "ci_impact.py")], cwd=self.root,
                                 env=env, text=True, capture_output=True, check=False)
        finally:
            if fake_merge:
                if symbolic.startswith("refs/"):
                    self.git("symbolic-ref", "HEAD", symbolic)
                else:
                    self.git("update-ref", "--no-deref", "HEAD", checkout)
        lines = output.read_text().splitlines() if output.exists() else []
        flags = dict(line.split("=") for line in lines)
        return run, flags

    def assert_selection(self, expected, **kwargs):
        result, flags = self.select(**kwargs)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(flags, {flag: str(flag in expected).lower() for flag in FLAGS})

    def test_docs_only_and_empty(self):
        self.git(*COMMIT, "--allow-empty")
        self.assert_selection(set())
        self.change("README.md", "docs/guide.md", "ci/fuzz/README.md")
        self.assert_selection(set())

    def test_runtime_and_header_select_dependents(self):
        self.change("src/changes\nwith-space.h")
        self.assert_selection(FLAGS)

    def test_shared_inputs_select_dependents(self):
        for path in ("config", ".gitattributes", ".github/versions.env", ".github/scripts/load-versions.sh",
                     ".github/actions/build-cache/action.yml", "ci/tests/stats-contract.json",
                     "ci/tools/ci-gate-verdict.py"):
            with self.subTest(path=path):
                self.base = self.git("rev-parse", "HEAD")
                self.change(path)
                self.assert_selection(FLAGS)

    def test_workflow_and_gate_config_select_dependents(self):
        self.change(".github/workflows/ci.yml", "ci/tools/ci_impact.py")
        self.assert_selection(FLAGS)

    def test_focused_inputs_select_only_their_consumers(self):
        runtime = {"asan", "build", "code", "width"}
        for path, expected in (
            ("ci/tools/ci_guard_lifecycle.py", runtime),
            ("ci/tools/ci_child_observer.py", runtime),
            ("ci/tools/ci_hang_capture.py", runtime),
            ("ci/tools/ci-hang-guard.sh", runtime),
            ("ci/tools/assert-fixtures.sh", runtime | {"fuzz"}),
            ("ci/tools/areas/new.md", runtime),
            ("ci/fuzz/targets.tsv", {"code", "fuzz", "width"}),
            ("ci/fuzz/regressions/target/seed", {"code", "fuzz", "width"}),
            ("ci/fuzz/extract_parser.sh", {"build", "code", "fuzz", "width"}),
            ("ci/fuzz/ngx_shim_mc.h", {"build", "code", "fuzz", "width"}),
            ("ci/fuzz/atomic_out.sh", {"build", "code", "fuzz", "width"}),
            ("ci/codeql/nginx-lifetime/new.ql", {"code", "lifetime", "width"}),
            ("ci/prober-scenarios/reload/driver.sh", {"code", "testkit", "width"}),
            ("ci/tools/testkit-scenarios.sh", {"code", "testkit", "width"}),
        ):
            with self.subTest(path=path):
                self.base = self.git("rev-parse", "HEAD")
                self.change(path)
                self.assert_selection(expected)

    def test_stats_capture_fixture_selects_the_stats_job(self):
        runtime_free = {"code", "stats"}
        for path in ("ci/tests/fixtures/stats-capture/stats-capture.json",
                     "ci/tools/stats-scrapers/prometheus.yml", "ci/tools/stats_scrapers.py",
                     "ci/tests/test_stats_scrapers.py"):
            with self.subTest(path=path):
                self.base = self.git("rev-parse", "HEAD")
                self.change(path)
                self.assert_selection(runtime_free)
        self.base = self.git("rev-parse", "HEAD")
        self.change("contrib/stats-example.yml")
        self.assert_selection({"code", "stats"})

    def test_unrelated_changes_do_not_select_the_stats_job(self):
        for path in ("README.md", "docs/guide.md", "ci/tools/ci-build.sh",
                     "ci/tests/test_other.py", "ci/fuzz/targets.tsv", ".githooks/pre-commit"):
            with self.subTest(path=path):
                self.base = self.git("rev-parse", "HEAD")
                self.change(path)
                result, flags = self.select()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(flags["stats"], "false")

    def test_combines_focused_consumers(self):
        self.change("README.md", "ci/fuzz/targets.tsv", "ci/tools/areas/new.py")
        self.assert_selection({"asan", "build", "code", "fuzz", "width"})

    def test_source_and_fuzz_tooling_select_all_affected_lanes(self):
        self.change("src/ngx_http_cache_turbo_sitemap.c", "ci/fuzz/run-concurrent.sh")
        self.assert_selection(FLAGS)

    def test_renamed_source_has_both_paths_classified(self):
        (self.root / "docs").mkdir()
        self.git("mv", "src/before.c", "docs/renamed.md")
        self.git(*COMMIT)
        self.assert_selection(FLAGS)

    def test_base_rename_routes_the_actual_merged_path(self):
        old = "ci/prober-scenarios/reload/driver.sh"
        new = "ci/tools/reload-driver.sh"
        self.change(old)
        fork = self.git("rev-parse", "HEAD")
        (self.root / old).write_text("PR edit\n", encoding="utf-8")
        self.git("add", old)
        self.git(*COMMIT)
        head = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "-b", "moved-base", fork)
        (self.root / new).parent.mkdir()
        self.git("mv", old, new)
        self.git(*COMMIT)
        self.base = self.git("rev-parse", "HEAD")
        self.git(*IDENTITY, "merge", "--no-ff", "--no-edit", head)
        # Neither path touches a stats input, so the stats job stays unselected.
        self.assert_selection(FLAGS - {"stats"}, head=head, use_checkout=True)

    def test_checkout_must_be_the_event_merge(self):
        self.change("README.md")
        for options in ({"use_checkout": True}, {"head": self.base}):
            with self.subTest(options=options):
                result, flags = self.select(**options)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("event merge", result.stderr)
                self.assertFalse(flags)

    def test_unknown_does_not_publish_partial_outputs(self):
        self.change("README.md", "new-build-input/looks-like-docs.md")
        result, flags = self.select()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unmapped", result.stderr)
        self.assertFalse(flags)

    def test_root_name_does_not_alias_known_tool(self):
        self.change("testkit-run.sh")
        result, flags = self.select()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unmapped", result.stderr)
        self.assertFalse(flags)

    def policy_result(self, flags, results, reference=None):
        jobs = yaml.safe_load((WORKFLOWS / "ci.yml").read_text())["jobs"]
        step = next(s for s in jobs["gate"]["steps"]
                    if s.get("name") == "Require all checks for CI policy edits")
        env = dict(self.git_env, GITHUB_SHA=reference or self.git("rev-parse", "HEAD"),
                   ALL_SELECTED=flags, RESULTS=results)
        return subprocess.run(["bash", "-c", step["run"]], cwd=self.root, env=env,
                              capture_output=True, check=False).returncode

    def test_workflow_independently_rejects_skipped_checks_on_policy_change(self):
        successes = "success success success success success success"
        self.change("ci/tools/ci_impact.py")
        self.assertEqual(self.policy_result("true", successes), 0)
        self.assertNotEqual(self.policy_result("false", successes), 0)
        self.assertNotEqual(self.policy_result("true", successes.replace("success", "skipped", 1)), 0)
        self.assertNotEqual(self.policy_result("true", successes, reference="f" * 40), 0)

    def test_policy_guard_allows_unchanged_control_plane(self):
        self.change("README.md")
        self.assertEqual(self.policy_result("false", "skipped"), 0)

    def test_bad_diff_or_event_does_not_publish_outputs(self):
        self.change("README.md")
        for event, base, head in (("pull_request", "", None), ("pull_request", "f" * 40, None),
                                  ("pull_request", None, ""), ("push", None, None)):
            with self.subTest(event=event, base=base, head=head):
                result, flags = self.select(event, base, head)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(flags)

    def test_only_a_merge_of_the_head_onto_the_base_branch_is_accepted(self):
        def commit(*parents):
            args = [item for parent in parents for item in ("-p", parent)]
            return self.git(*IDENTITY, "commit-tree", f"{tree}^{{tree}}", *args, "-m", "c")

        self.change("README.md")
        tree = self.git("rev-parse", "HEAD")
        head = commit(self.base)
        moved = commit(self.base, commit(self.base))  # the base branch after a merge
        other = commit()
        for name, parents, base, accepted in (
            ("base moved on", (moved, head), self.base, True),
            ("parent behind the base", (self.base, head), moved, False),
            ("unrelated parent", (other, head), self.base, False),
            ("unknown base", (moved, head), "f" * 40, False),
            ("other head", (moved, other), self.base, False),
            ("parents swapped", (head, moved), self.base, False),
            ("third parent", (moved, head, other), self.base, False),
            ("no head parent", (moved,), self.base, False),
        ):
            with self.subTest(name):
                self.git("update-ref", "--no-deref", "HEAD", commit(*parents))
                result, flags = self.select(base=base, head=head, use_checkout=True)
                self.assertEqual(result.returncode == 0, accepted, result.stderr)
                self.assertEqual(bool(flags), accepted)

    def test_a_moved_base_counts_only_what_the_pull_request_changes(self):
        source = self.root / "src/before.c"
        old = source.read_text()
        source.write_text("newer\n")
        self.git("add", "src/before.c")
        self.git(*COMMIT)
        moved = self.git("rev-parse", "HEAD")
        for name, text, expected in (("restored to the old base", old, FLAGS),
                                     ("changed on the base branch only", "newer\n", set())):
            with self.subTest(name):
                self.git("reset", "-q", "--hard", moved)
                source.write_text(text)
                self.git("add", "src/before.c")
                self.change("README.md")
                tree = self.git("rev-parse", "HEAD^{tree}")
                head = self.git(*IDENTITY, "commit-tree", tree, "-p", self.base, "-m", "head")
                merge = self.git(*IDENTITY, "commit-tree", tree, "-p", moved, "-p", head, "-m", "m")
                self.git("reset", "-q", "--hard", merge)
                self.assert_selection(expected, base=self.base, head=head, use_checkout=True)

    def test_dispatch_requires_explicit_event(self):
        self.assert_selection(FLAGS, event="workflow_dispatch", base="", head="")


class Verdict(unittest.TestCase):
    @staticmethod
    def blob(enabled):
        return {"changes": {"result": "success", "outputs": {
                    k: str(k in enabled).lower() for k in FLAGS}},
                "static": {"result": "success"}, **{
                    job: {"result": "success" if flag in enabled else "skipped"}
                    for job, flag in (("asan", "asan"), ("build-test", "build"),
                                      ("lifetime", "lifetime"),
                                      ("stats-scrapers", "stats"))}}

    def run_gate(self, blob):
        text = blob if isinstance(blob, str) else json.dumps(blob)
        return subprocess.run([sys.executable, str(TOOLS / "ci-gate-verdict.py")],
                              input=text, capture_output=True, text=True, check=False).returncode

    def test_selected_jobs_succeed_and_only_unaffected_jobs_skip(self):
        for enabled in (FLAGS, set(), {"code", "width", "fuzz"}):
            with self.subTest(enabled=enabled):
                self.assertEqual(self.run_gate(self.blob(enabled)), 0)

    def test_required_jobs_cannot_disappear_fail_or_skip(self):
        for job in self.blob(FLAGS):
            for result in ("failure", "cancelled", "skipped", "other", None):
                with self.subTest(job=job, result=result):
                    blob = self.blob(FLAGS)
                    if result is None:
                        del blob[job]
                    else:
                        blob[job]["result"] = result
                    self.assertNotEqual(self.run_gate(blob), 0)

    def test_unselected_job_cannot_succeed_unexpectedly(self):
        blob = self.blob(set())
        blob["lifetime"]["result"] = "success"
        self.assertNotEqual(self.run_gate(blob), 0)

    def test_bad_impact_cannot_go_green(self):
        for flag in FLAGS:
            for value in ("", "True", False, None):
                with self.subTest(flag=flag, value=value):
                    blob = self.blob(set())
                    outputs = blob["changes"]["outputs"]
                    if value is None:
                        del outputs[flag]
                    else:
                        outputs[flag] = value
                    self.assertNotEqual(self.run_gate(blob), 0)

    def test_malformed_results_cannot_go_green(self):
        for blob in ("", "bad json", {}, [], None, {"changes": "success"}):
            with self.subTest(blob=blob):
                self.assertNotEqual(self.run_gate(blob), 0)


class Workflow(unittest.TestCase):
    def test_gate_needs_every_job_and_runs_even_on_failure(self):
        jobs = yaml.safe_load((WORKFLOWS / "ci.yml").read_text())["jobs"]
        self.assertEqual(set(jobs["gate"]["needs"]), jobs.keys() - {"gate"})
        self.assertEqual(jobs["gate"]["if"], "${{ always() }}")
        changes = jobs["changes"]
        self.assertEqual(changes["steps"][-1]["run"], "python3 ci/tools/ci_impact.py")
        self.assertEqual(changes["outputs"], {
            name: f"${{{{ steps.filter.outputs.{name} }}}}" for name in FLAGS})
        for lane, flag in (("asan", "asan"), ("build-test", "build"), ("lifetime", "lifetime"),
                           ("stats-scrapers", "stats")):
            self.assertIn(f"needs.changes.outputs.{flag} == 'true'", jobs[lane]["if"])
        guard = next(step for step in jobs["gate"]["steps"]
                     if step.get("name") == "Require all checks for CI policy edits")
        terms = " && ".join(f"needs.changes.outputs.{flag} == 'true'" for flag in sorted(FLAGS))
        self.assertEqual(" ".join(guard["env"]["ALL_SELECTED"].split()), "${{ " + terms + " }}")
        self.assertEqual(jobs["static"]["if"], "${{ !cancelled() }}")
        self.assertFalse(jobs["static"].get("continue-on-error", False))
        for flag in ("code", "width", "testkit", "fuzz"):
            expected = f"${{{{ needs.changes.outputs.{flag} == 'true' }}}}"
            self.assertEqual(jobs["static"]["with"][flag], expected)

    def test_pr_static_keeps_fuzz_build_and_smoke_without_recorded_replay(self):
        static = yaml.safe_load((WORKFLOWS / "static.yml").read_text())["jobs"]["static"]
        self.assertFalse(static.get("continue-on-error", False))
        steps = {step.get("run"): step for step in static["steps"]}
        for command in ('bash ci/fuzz/build.sh "$GITHUB_WORKSPACE/ci/fuzz"',
                        "ci/fuzz/auto_classify_empty_smoke"):
            with self.subTest(command=command):
                self.assertEqual(steps[command]["if"], "${{ inputs.fuzz }}")
                self.assertFalse(steps[command].get("continue-on-error", False))
        for command in steps:
            self.assertNotRegex(command or "", r"replay-regressions|max_total_time")

    def test_deep_fuzz_partitions_cover_the_registry(self):
        deep = yaml.safe_load((WORKFLOWS / "ci-deep.yml").read_text())["jobs"]

        def specs(part):
            return subprocess.check_output(["bash", "ci/fuzz/targets.sh", "specs", part],
                                           cwd=ROOT, text=True).splitlines()

        parts = []
        for label, part in (("D-fuzz-a", "a"), ("D-fuzz-b", "b"), ("D-compat", "c"),
                            ("D-fuzz-d", "d")):
            job = next(job for job in deep.values() if job["name"] == label)
            step = next(s for s in job["steps"] if f"targets.sh specs {part}" in s.get("run", ""))
            self.assertIn("run-concurrent.sh", step["run"])
            verdict = next(s for s in job["steps"] if s["name"] == "Lane verdict")
            self.assertIn(step["id"], verdict["env"]["LANE_REQUIRED"].split())
            group = specs(part)
            self.assertTrue(group)
            parts.extend(group)
        self.assertCountEqual(parts, specs("all"))


if __name__ == "__main__":
    unittest.main()
