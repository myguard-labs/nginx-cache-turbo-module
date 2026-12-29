"""Groups of the runtime roster: the cut, one group's run, and the joined receipt."""

import argparse
import contextlib
import copy
import importlib
import io
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "ci/tools"
sys.path[:0] = [str(TOOLS), str(ROOT / "ci/tests")]
import ci_asan_observation as observation
import run_named
import runtime_split
import test_runtime as runtime
import test_runtime_base as base

# As a module, so that pytest does not collect its test classes here again.
asan_tests = importlib.import_module("test_asan_observation")


def _roots(tier="full"):
    return observation._expected_roots_of(tier)


class Split(unittest.TestCase):
    def test_every_test_is_in_exactly_one_group_and_in_roster_order(self):
        for tier in ("full", "pr"):
            roots = _roots(tier)
            for profile in runtime_split.PROFILES:
                times = runtime_split.read_times(profile)
                for count in range(1, runtime_split.MAX_GROUPS + 1):
                    with self.subTest(tier=tier, profile=profile, count=count):
                        groups = runtime_split.split(roots, times, count)
                        self.assertEqual(len(groups), count)
                        self.assertTrue(all(groups))
                        self.assertEqual([name for group in groups for name in group], roots)

    def test_groups_are_balanced_to_within_one_test(self):
        for profile, tier, count in (("debug", "full", 4), ("single", "pr", 3), ("multi", "pr", 3)):
            with self.subTest(profile=profile):
                roots, times = _roots(tier), runtime_split.read_times(profile)
                known = [times[name] for name in roots if name in times]
                default = sum(known) / len(known)
                weights = [sum(times.get(name, default) for name in group)
                           for group in runtime_split.split(roots, times, count)]
                self.assertLessEqual(max(weights), sum(weights) / count + max(known))

    def test_untimed_tests_count_as_the_mean(self):
        roots = [f"test_{index}" for index in range(8)]
        self.assertEqual([len(g) for g in runtime_split.split(roots, {}, 4)], [2] * 4)
        times = dict.fromkeys(roots[:4], 3.0)  # The mean is 3, so the cut stays even.
        self.assertEqual([len(g) for g in runtime_split.split(roots, times, 2)], [4, 4])
        self.assertEqual([len(g) for g in runtime_split.split([*roots, "test_new"], times, 3)],
                         [3, 3, 3])

    def test_no_group_is_empty_when_one_test_has_all_the_time(self):
        roots = ["a", "b", "c", "d"]
        for heavy in roots:
            for other in (0.0, 0.1):
                times = {name: 100.0 if name == heavy else other for name in roots}
                for count in range(1, 5):
                    with self.subTest(heavy=heavy, other=other, count=count):
                        groups = runtime_split.split(roots, times, count)
                        self.assertTrue(all(groups))
                        self.assertEqual([name for group in groups for name in group], roots)

    def test_invalid_requests_are_refused(self):
        for roots, count in ((["a", "a"], 1), (["a"], 2), (["a"], 0), ([], 1)):
            with self.subTest(roots=roots, count=count), self.assertRaises(ValueError):
                runtime_split.split(roots, {}, count)
        with self.assertRaises(ValueError):
            runtime_split.read_times("unknown")

    def test_shard_argument(self):
        self.assertEqual(runtime_split.parse_shard("1/1"), (1, 1))
        self.assertEqual(runtime_split.parse_shard("4/4"), (4, 4))
        for text in ("0/4", "5/4", "1/17", "1", "1/", "/4", "-1/4", "a/b", "1/4 ", "1/2/3"):
            with self.subTest(text=text), self.assertRaises(argparse.ArgumentTypeError):
                runtime_split.parse_shard(text)

    def test_malformed_times_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "times"
            for text in ("test_a\t1\n", "test_a\t1\t2\t3\t4\n", "test_a\tx\t-\t-\n",
                         "test_a\tnan\t-\t-\n", "test_a\t-1\t-\t-\n",
                         "test_a\t1\t-\t-\ntest_a\t1\t-\t-\n"):
                path.write_text(text)
                with self.subTest(text=text), self.assertRaises(ValueError):
                    runtime_split.read_times("debug", path)
            path.write_text("# note\n\ntest_a\t1.5\t-\t0\n")
            self.assertEqual(runtime_split.read_times("debug", path), {"test_a": 1.5})
            self.assertEqual(runtime_split.read_times("single", path), {})
            self.assertEqual(runtime_split.read_times("multi", path), {"test_a": 0.0})

    def test_update_replaces_one_column_and_forgets_removed_tests(self):
        first, second = _roots()[:2]
        with tempfile.TemporaryDirectory() as directory:
            path, log = Path(directory) / "times", Path(directory) / "log"
            path.write_text(f"{first}\t1\t2\t3\ntest_removed_long_ago\t1\t1\t1\n")
            log.write_text(f"job\tstep\t2026-01-01T00:00:00Z TIMING {first} 7.123456s\n"
                           f"TIMING {second} 0.500000s\nTIMING TOP {second} 0.5s\n"
                           "TIMING test_not_in_the_roster 9.0s\n")
            self.assertEqual(runtime_split.update("debug", log, path), 2)
            self.assertEqual(runtime_split._read(path), {
                first: {"debug": 7.12, "single": 2.0, "multi": 3.0}, second: {"debug": 0.5}})
            log.write_text("nothing\n")
            with self.assertRaises(ValueError):
                runtime_split.update("debug", log, path)

    def _show(self, profile, count, *options):
        output = io.StringIO()
        with (mock.patch.object(sys, "argv", ["runtime_split.py", "show", profile,
                                             str(count), *options]),
              contextlib.redirect_stdout(output)):
            self.assertEqual(runtime_split.main(), 0)
        return output.getvalue().splitlines()

    def test_show_pr_roster_matches_the_runtime_request(self):
        args = types.SimpleNamespace(fault_injection=True, redis_server="redis",
                                     memcached_server="mc", roster="pr")
        roots = runtime._requested_roots(args)
        for profile in ("single", "multi"):
            with self.subTest(profile=profile):
                lines = self._show(profile, 3, "--roster", "pr")
                times = runtime_split.read_times(profile)
                self.assertEqual(lines[0], f"ROSTER pr {observation._roster(roots)['sha256']}")
                self.assertEqual(lines[1],
                                 f"{len(roots)} tests, "
                                 f"{sum(name not in times for name in roots)} without a time")
                groups = runtime_split.split(roots, times, 3)
                self.assertEqual(len(lines), 5)
                for index, group in enumerate(groups, 1):
                    self.assertTrue(lines[index + 1].startswith(f"{index}: {len(group)} tests,"))
                    self.assertTrue(lines[index + 1].endswith(f"{group[0]} .. {group[-1]}"))

    def test_show_default_keeps_full_roster_and_distinguishes_pr(self):
        for profile in runtime_split.PROFILES:
            with self.subTest(profile=profile):
                default = self._show(profile, 1)
                self.assertEqual(default, self._show(profile, 1, "--roster", "full"))
                self.assertEqual(default[0],
                                 f"ROSTER full {observation._roster(_roots())['sha256']}")
                self.assertNotEqual(default, self._show(profile, 1, "--roster", "pr"))

    def test_show_one_group_per_pr_test(self):
        roots = _roots("pr")
        lines = self._show("single", len(roots), "--roster", "pr")
        self.assertEqual(len(lines), len(roots) + 2)
        for index, name in enumerate(roots, 1):
            self.assertTrue(lines[index + 1].startswith(f"{index}: 1 tests,"))
            self.assertTrue(lines[index + 1].endswith(f"{name} .. {name}"))

    def test_show_invalid_group_count_is_refused(self):
        for count in (0, len(_roots("pr")) + 1):
            with self.subTest(count=count), self.assertRaisesRegex(ValueError, "cannot split"):
                self._show("single", count, "--roster", "pr")

    def test_update_cli_keeps_existing_full_roster_path(self):
        with (mock.patch.object(sys, "argv", ["runtime_split.py", "update", "single", "run.log"]),
              mock.patch.object(runtime_split, "update", return_value=395) as update,
              contextlib.redirect_stdout(io.StringIO()) as output):
            self.assertEqual(runtime_split.main(), 0)
        update.assert_called_once_with("single", "run.log")
        self.assertEqual(output.getvalue(), "395 times recorded for single\n")

    def test_invalid_roster_and_pr_update_are_refused_before_writing(self):
        for argv, message in ((["show", "single", "3", "--roster", "unknown"], "invalid choice"),
                              (["update", "single", "absent.log", "--roster", "pr"],
                               "--roster pr is only supported by show")):
            with (self.subTest(argv=argv),
                  mock.patch.object(sys, "argv", ["runtime_split.py", *argv]),
                  mock.patch.object(runtime_split, "update") as update,
                  contextlib.redirect_stderr(io.StringIO()) as stderr,
                  self.assertRaises(SystemExit) as error):
                runtime_split.main()
            self.assertEqual(error.exception.code, 2)
            self.assertIn(message, stderr.getvalue())
            update.assert_not_called()


class OneGroup(unittest.TestCase):
    ARGV = ("test_runtime.py", "--nginx-binary", "nginx", "--port", "20000")

    def _parse(self, *extra):
        with (mock.patch.object(sys, "argv", [*self.ARGV, *extra]),
              contextlib.redirect_stderr(io.StringIO())):
            return base.parse_args()

    def test_each_group_has_its_own_port_band(self):
        self.assertLess(max(base.PORT_OFFSETS.values()), runtime_split.PORT_BAND)
        self.assertEqual((self._parse().port, self._parse().shard), (20000, None))
        for index in range(1, 5):
            args = self._parse("--outcome-dir", "x", "--shard", f"{index}/4")
            self.assertEqual((args.port, args.shard), (20000 + 64 * (index - 1), (index, 4)))

    def test_a_group_needs_a_journal(self):
        for extra in (("--shard", "1/4"), ("--outcome-dir", "x", "--shard", "5/4")):
            with self.subTest(extra=extra), self.assertRaises(SystemExit) as error:
                self._parse(*extra)
            self.assertEqual(error.exception.code, 2)

    def test_run_named_refuses_a_group(self):
        argv = ["run_named.py", "--nginx-binary", "nginx", "--outcome-dir", "x",
                "--shard", "1/4", "test_miss_then_hit"]
        with (mock.patch.object(sys, "argv", argv),
              contextlib.redirect_stderr(io.StringIO()) as stderr):
            self.assertEqual(run_named.main(), 2)
        self.assertIn("--shard is not supported", stderr.getvalue())

    def test_groups_cover_the_requested_roster(self):
        for servers in (None, "server"):
            for tier in ("full", "pr"):
                for module, single, sanitizer in (
                        ("module", False, False), (None, True, False), (None, False, True)):
                    args = types.SimpleNamespace(
                        fault_injection=True, redis_server=servers, memcached_server=servers,
                        module=module, single_process=single, sanitizer=sanitizer, roster=tier)
                    run = []
                    for index in range(1, 4):
                        args.shard = (index, 3)
                        group, roster = runtime._shard_roots(args)
                        run += group
                    with self.subTest(servers=servers, tier=tier, module=module, single=single):
                        self.assertEqual(run, roster)
                        self.assertEqual(roster, runtime._requested_roots(args))
                        if servers:
                            self.assertEqual(roster, _roots(tier))

    def _group_run(self, group, roster, missing=None):
        """Run the real run_all with inert test bodies; return the decision and the calls."""
        calls = []

        def body(name):
            def test(*_args):
                calls.append(name)
            return test

        modules = [module for name, module in tuple(sys.modules.items()) if module is not None
                   and (name == "test_runtime" or name.startswith("areas."))]
        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            for module in modules:
                stack.enter_context(mock.patch.dict(vars(module)))
                for name in set(_roots()).intersection(vars(module)):
                    setattr(module, name, body(name))
            if missing:
                run_all = runtime.run_all

                def dropped(*args, **kwargs):
                    runtime.__dict__[missing] = lambda *_args: None
                    run_all(*args, **kwargs)
                runtime.run_all = dropped
            decision, _, _ = runtime._run_with_outcome(
                directory, types.SimpleNamespace(fault_injection=True),
                types.SimpleNamespace(hits=0), (object(),) * 6, None, shard=(group, roster))
        return decision, calls

    def test_a_group_runs_its_own_tests_only_in_order(self):
        roster = _roots()
        ran = []
        for group in runtime_split.split(roster, runtime_split.read_times("debug"), 4):
            decision, calls = self._group_run(group, roster)
            self.assertEqual((decision, calls), ("SUCCESS", group))
            ran += calls
        self.assertEqual(ran, roster)

    def test_a_test_missing_from_a_group_is_not_a_success(self):
        roster = _roots()
        group = runtime_split.split(roster, {}, 4)[2]
        decision, calls = self._group_run(group, roster, missing=group[5])
        self.assertEqual(decision, "UNKNOWN")
        self.assertEqual(Counter(group) - Counter(calls), Counter([group[5]]))

    def test_a_test_that_no_group_owns_is_not_a_success(self):
        roster = _roots()
        group = runtime_split.split(roster, {}, 4)[2]
        decision, calls = self._group_run(group, [name for name in roster if name != roster[0]])
        self.assertEqual((decision, calls[0]), ("UNKNOWN", roster[0]))


def _hex(number, length=32):
    return f"{number:0{length}x}"


class JoinedReceipt(unittest.TestCase):
    EXPECTED = {"mode": "debug", "commit": "a" * 40, "binary": "b" * 64}

    def _receipts(self, shards=4, tier="full", expected=None):
        receipts = []
        groups = observation._expected_groups(tier, "debug", shards)
        for index, group in enumerate(groups, 1):
            pid = 1000 * index
            fixtures = {name: pid + 10 + number for number, name in
                        enumerate(sorted(observation.FIXTURES))}
            fixtures.update(origin=pid + 2, fault_injection=fixtures["nginx"])
            receipts.append({
                "session": _hex(index), "guard_wait": 0, "log": _hex(index, 64),
                "runtime_pid": pid + 2,
                "observer": {"observer_pid": pid, "child_pid": pid + 1, "returncode": 0,
                             "run_id": _hex(100 + index)},
                "runtime": {"identity": dict(expected or self.EXPECTED), "parent": pid + 1,
                            "run_id": _hex(100 + index), "fixtures": fixtures,
                            "roster": observation._roster(group), "shard": [index, shards],
                            "suite_return": True, "journal": _hex(200 + index, 64)},
            })
        return receipts

    def _join(self, receipts, tier="full", shards=4):
        return observation._join_groups(receipts, self.EXPECTED, tier, shards)

    def test_all_groups_join_to_the_full_roster(self):
        for tier in ("full", "pr"):
            joined = self._join(self._receipts(tier=tier), tier)
            self.assertEqual(joined["roster"], observation._roster(_roots(tier)))
            self.assertEqual((joined["shards"], len(joined["groups"])), (4, 4))

    def test_dropped_doubled_and_foreign_receipts_are_refused(self):
        good = self._receipts()

        def changed(index, *path, value):
            receipts = copy.deepcopy(good)
            target = receipts[index]
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            return receipts

        other_run = copy.deepcopy(good)
        other_run[1]["runtime"]["run_id"] = _hex(999)
        shared = {}
        for what, path in (("session", ("session",)), ("journal", ("runtime", "journal"))):
            source = good[0]
            for key in path:
                source = source[key]
            shared[what] = changed(1, *path, value=source)
        shared["run"] = changed(1, "runtime", "run_id", value=good[0]["runtime"]["run_id"])
        shared["run"][1]["observer"]["run_id"] = good[0]["runtime"]["run_id"]
        shared["process"] = changed(1, "runtime", "fixtures", "redis",
                                    value=good[0]["runtime"]["fixtures"]["redis"])
        for name, receipts, message in (
            ("dropped", good[:3], "expected 4"),
            ("none", None, "expected 4"),
            ("one too many", [*good, good[0]], "expected 4"),
            ("doubled in place of another", [good[0], good[0], *good[2:]], "group 2"),
            ("swapped", [good[1], good[0], *good[2:]], "group 1"),
            ("cut in another number of groups", [*good[:3], self._receipts(3)[2]], "group 4"),
            ("other tier", self._receipts(tier="pr"), "group 1"),
            ("another run", other_run, "group 2"),
            ("another commit", changed(2, "runtime", "identity", "commit", value="c" * 40),
             "group 3"),
            ("another build", changed(2, "runtime", "identity", "binary", value="c" * 64),
             "group 3"),
            ("roster without one test",
             changed(3, "runtime", "roster",
                     value=observation._roster(observation._expected_groups(
                         "full", "debug", 4)[3][1:])), "group 4"),
            ("failed guard", changed(3, "guard_wait", value=1), "group 4"),
            ("failed child", changed(3, "observer", "returncode", value=1), "group 4"),
            ("no shard", changed(0, "runtime", "shard", value=None), "group 1"),
            *((f"shared {what}", receipts, f"share one {what}")
              for what, receipts in shared.items()),
        ):
            with self.subTest(name), self.assertRaisesRegex(ValueError, message):
                self._join(receipts)
        self._join(good)  # The controls did not change the good receipts.

    def test_a_cut_that_loses_or_repeats_a_test_is_refused(self):
        real = runtime_split.split
        for name, broken in (
            ("lost", lambda *a: [group[:-1] if i == 1 else group
                                 for i, group in enumerate(real(*a))]),
            ("repeated", lambda *a: [group + group[:1] if i == 1 else group
                                     for i, group in enumerate(real(*a))]),
        ):
            with (self.subTest(name), mock.patch.object(observation, "split", broken),
                  self.assertRaisesRegex(ValueError, "not the full roster")):
                observation._expected_groups("full", "debug", 4)


# The probe of the ASan workflow tests, with real run_all calls on inert test
# bodies, plus one planted fault in group 2.
CONTROL = r"""
control = os.environ["OBS_GROUP_CONTROL"]
spec = sys.argv[sys.argv.index("--shard") + 1]
if spec.startswith("2/"):
    import signal
    real_split = rt.split
    group = rt._shard_roots(rt.parse_args())[0]
    def plant(name, body):
        for module in tuple(sys.modules.values()):
            if module and (module is rt or module.__name__.startswith("areas.")):
                if name in vars(module):
                    setattr(module, name, body)
    if control == "failing test":
        def failing(*args):
            raise AssertionError("planted failure")
        plant(group[3], failing)
    elif control == "missing test":
        run_all = rt.run_all
        def without_one(*args, **kwargs):
            vars(rt)[group[3]] = noop
            run_all(*args, **kwargs)
        rt.run_all = without_one
    elif control == "hung test":
        import time
        plant(group[3], lambda *args: time.sleep(120))
    elif control == "killed runtime":
        plant(group[3], lambda *args: os.kill(os.getpid(), signal.SIGKILL))
    elif control in ("killed owner", "killed guard", "guard lost in a test"):
        # runtime, its shell, the lifecycle owner, the guard
        victim = os.getppid()
        for _ in range(1 if control == "killed owner" else 2):
            victim = int(open(f"/proc/{victim}/stat").read().rsplit(")", 1)[1].split()[1])
        def kill(*args):
            os.kill(victim, signal.SIGKILL)
            if control == "guard lost in a test":
                import time
                time.sleep(8)  # Still in this test when the group is reported.
        plant(group[3], kill)
    elif control == "smaller group":
        rt.split = lambda *a: [part[1:] for part in real_split(*a)]
    elif control == "runs group 1":
        rt.split = lambda *a: [real_split(*a)[0]] * 3
    elif control == "says group 1":
        spec = sys.argv.index("--shard") + 1
        sys.argv[spec] = "1/3"
        sys.argv[sys.argv.index("--port") + 1] = str(
            int(sys.argv[sys.argv.index("--port") + 1]) + 64)
    elif control == "receipt twice":
        import ci_asan_observation as channel
        send = channel.publish
        channel.publish = lambda *a: (send(*a), send(*a))
    elif control == "receipt of another run":
        os.environ["CT_OUTCOME_RUN_ID"] = "0" * 32
sys.exit(rt.main())
"""
GUARD = r"""
if os.environ["OBS_GROUP_CONTROL"] == "no receipt" and "group-2" in " ".join(sys.argv):
    import ci_child_observer
    ci_child_observer.publish = lambda *a: None
"""
COMMAND = r"""
set -o pipefail
python3 ci/tools/test_runtime.py --outcome-dir artifacts/group-@GROUP@ \
  --shard @GROUP@/3 --port "$TEST_BASE_PORT" --fault-injection --redis-server /bin/true \
  --memcached-server /bin/true --nginx-binary nginx-binary $MODE_FLAGS \
  2>&1 | tee artifacts/group-@GROUP@/suite.log > /dev/null
"""
MODES = {
    "debug": ("build", "--module module.so", ("--module", "module.so")),
    "single": ("asan-single", "--single-process", ()),
    "multi": ("asan-multi", "--sanitizer", ()),
}


class GroupedRun(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.head, cls.git_dir = subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD", "--absolute-git-dir"], text=True
        ).splitlines()

    def _workspace(self, directory, mode, control):
        workspace = Path(directory)
        (workspace / ".git").symlink_to(self.git_dir)
        (workspace / "ci").mkdir()
        (workspace / "ci/tools").symlink_to(TOOLS)
        (workspace / ".github").symlink_to(ROOT / ".github")
        for name in ("nginx-binary", "module.so"):
            (workspace / name).write_bytes(b"never executed")
        shim = workspace / "python3"
        probe = asan_tests.PROBE.replace(
            "    sys.argv.pop(0)\n", GUARD.replace("\n", "\n    ") + "\n    sys.argv.pop(0)\n", 1)
        self.assertEqual(probe.count("sys.exit(rt.main())\n"), 1)
        shim.write_text(f"#!{sys.executable}\n" + probe.replace("sys.exit(rt.main())\n", CONTROL))
        shim.chmod(0o700)
        return dict(
            os.environ, GITHUB_SHA=self.head, GITHUB_JOB=MODES[mode][0], GITHUB_RUN_ID="1114",
            GITHUB_RUN_ATTEMPT="2", RUNNER_NAME="local-control", MODE_FLAGS=MODES[mode][1],
            TEST_BASE_PORT=str(asan_tests._free_bands(3) - base.PORT_OFFSETS["origin"]),
            GITHUB_OUTPUT=str(workspace / "output"), OBS_TEST_TOOLS=str(TOOLS),
            OBS_TEST_CONTROL="success", OBS_GROUP_CONTROL=control,
            CT_TEST_BREADCRUMB="artifacts/group-@GROUP@/current-test.txt",
            PATH=f"{directory}:{os.environ['PATH']}", PYTHONDONTWRITEBYTECODE="1")

    def _call(self, stage, mode, env, directory, *command, tier="full", shards=3):
        return subprocess.run(
            [sys.executable, "ci/tools/ci_asan_observation.py", stage, mode, "--roster", tier,
             "--shards", str(shards), *MODES[mode][2], "nginx-binary",
             "artifacts/group-@GROUP@/suite.log", *command],
            cwd=directory, env=env, text=True, capture_output=True, timeout=90, check=False)

    def _run(self, mode, env, directory, tier="full", soft="60"):
        script = COMMAND if tier == "full" else COMMAND.replace("--shard", "--roster pr --shard")
        return self._call("run", mode, env, directory, "bash", "ci/tools/ci-hang-guard.sh", soft,
                          "artifacts/group-@GROUP@", "--", "bash", "-c", script, tier=tier)

    def test_three_groups_give_one_joined_receipt(self):
        for mode, tier in (("debug", "full"), ("single", "pr"), ("multi", "pr")):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                env = self._workspace(directory, mode, "success")
                result = self._run(mode, env, directory, tier)
                self.assertEqual(result.returncode, 0, result.stdout[-3000:] + result.stderr)
                output = Path(env["GITHUB_OUTPUT"]).read_text()
                self.assertEqual(output.count("observation="), 1)
                receipt = json.loads(output.removeprefix("observation="))
                self.assertEqual(receipt["roster"], asan_tests.ROSTERS[tier])
                self.assertEqual(sum(group["runtime"]["roster"]["count"]
                                     for group in receipt["groups"]), receipt["roster"]["count"])
                names = []
                for index in range(1, 4):
                    group = Path(directory, f"artifacts/group-{index}")
                    self.assertTrue((group / "current-test.txt").read_text().startswith("DONE "))
                    self.assertIn(f"===== GROUP {index}/3 wait=0", result.stdout)
                    journal, = group.glob("outcome-*/journal")
                    names += [record[4] for record in map(json.loads, journal.open())
                              if record[3] is None and record[5] == "entry"]
                self.assertEqual(names, _roots(tier))
                env["CT_ASAN_RUNTIME"] = output.removeprefix("observation=").strip()
                result = self._call("gate", mode, env, directory, tier=tier)
                self.assertEqual(result.returncode, 0, result.stderr)
                complete = json.loads(result.stdout.split(" OBSERVED ")[1])
                self.assertEqual(complete, {**receipt, "fixture_gate_wait": 0})
                self._check_gate_refusals(mode, env, directory, tier, receipt)

    def _check_gate_refusals(self, mode, env, directory, tier, receipt):
        def joined(**change):
            return {"CT_ASAN_RUNTIME": json.dumps({**receipt, **change})}

        groups = receipt["groups"]
        for change in (
            {"GITHUB_RUN_ID": "1115"}, {"GITHUB_RUN_ATTEMPT": "3"}, {"RUNNER_NAME": "other"},
            {"GITHUB_SHA": "0" * 40}, {"CT_ASAN_RUNTIME": ""}, {"CT_ASAN_RUNTIME": "{}"},
            joined(groups=groups[:2]), joined(groups=[groups[0], groups[0], groups[2]]),
            joined(groups=[*groups, groups[0]]), joined(roster=groups[0]["runtime"]["roster"]),
            joined(shards=2),
        ):
            with self.subTest(change=str(change)[:60]):
                result = self._call("gate", mode, {**env, **change}, directory, tier=tier)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertNotIn(" OBSERVED ", result.stdout)
        for change, reason in (
            ({"CT_ASAN_RUNTIME": ""}, "gave no joined receipt"),
            ({"GITHUB_RUN_ID": "1115"}, "group 1: receipt of another run, tree or build"),
            (joined(groups=[groups[0], groups[0], groups[2]]), "group 2: receipt of another group"),
        ):
            with self.subTest(reason=reason):
                result = self._call("gate", mode, {**env, **change}, directory, tier=tier)
                self.assertIn(reason, result.stdout + (result.stderr or ""))
        result = self._call("gate", mode, env, directory, tier=tier, shards=2)
        self.assertEqual(result.returncode, 1, result.stdout)
        log = Path(directory, "artifacts/group-2/suite.log")
        text = log.read_text()
        for changed, code in ((text + "x\n", 1), (text + "FIXTURE SKIPPED: x\n", 1), (None, 2)):
            if changed is None:
                log.unlink()
            else:
                log.write_text(changed)
            result = self._call("gate", mode, env, directory, tier=tier)
            self.assertEqual(result.returncode, code, result.stdout)
            self.assertNotIn(" OBSERVED ", result.stdout)

    def test_a_bad_group_names_its_test(self):
        third = runtime_split.split(_roots("full"), runtime_split.read_times("debug"), 3)[1][3]
        for control, marker in (
            ("failing test", "GUARD group=2/3 last test: DONE " + third),
            ("missing test", "OUTCOME NOT RUN (1): " + third),
            ("killed runtime", "GUARD group=2/3 last test: " + third + " "),
            ("guard lost in a test", "GUARD group=2/3 last test: " + third + " "),
            ("hung test", "GUARD group=2/3 last test: " + third + " "),
        ):
            with self.subTest(control), tempfile.TemporaryDirectory() as directory:
                env = self._workspace(directory, "debug", control)
                soft = "60"
                if control == "hung test":
                    soft = "10"
                    env.update(CT_HANG_HARD_SECONDS="15", CT_HANG_QUIT="0")
                result = self._run("debug", env, directory, soft=soft)
                text = result.stdout + result.stderr
                self.assertNotEqual(result.returncode, 0, text[-3000:])
                self.assertIn(marker, text)
                self.assertFalse(Path(env["GITHUB_OUTPUT"]).exists())

    def test_one_bad_group_makes_the_run_red(self):
        for control, marker in (
            ("failing test", "planted failure"),
            ("missing test", "OUTCOME UNKNOWN"),
            ("killed runtime", "GUARD group=2/3 wait=137"),
            ("killed owner", "GUARD group=2/3 wait=125"),
            ("killed guard", "GUARD group=2/3 wait=-9"),
            ("smaller group", "group 2: ASan fixture, roster"),
            ("runs group 1", "group 2: ASan fixture, roster"),
            ("says group 1", "group 2: receipt of another group"),
            ("receipt twice", "group 2: missing, duplicate or foreign receipt"),
            ("no receipt", "group 2: missing, duplicate or foreign receipt"),
            ("receipt of another run", "group 2: ASan fixture, roster"),
        ):
            with self.subTest(control), tempfile.TemporaryDirectory() as directory:
                env = self._workspace(directory, "debug", control)
                result = self._run("debug", env, directory)
                text = result.stdout + result.stderr
                self.assertNotEqual(result.returncode, 0, text[-3000:])
                self.assertIn(marker, text)
                self.assertFalse(Path(env["GITHUB_OUTPUT"]).exists())
                for index in (1, 3):  # The other groups still ran to their end.
                    self.assertIn(f"===== GROUP {index}/3 wait=0", text)

    def test_groups_that_would_share_files_are_refused_before_a_start(self):
        with (mock.patch.object(observation, "_wait_guards") as start,
              mock.patch.dict(os.environ, {observation.BREADCRUMB: "one-file"})):
            for log, command in (("log", ["guard", "@GROUP@"]), ("log-@GROUP@", ["guard"]),
                                 ("log-@GROUP@", ["guard", "@GROUP@"])):
                with self.subTest(log=log, command=command), self.assertRaises(ValueError):
                    observation.run_groups("debug", "binary", log, command, 2)
            with self.assertRaises(ValueError):
                observation.gate_groups("debug", "binary", "log", 2)
        start.assert_not_called()

    def test_a_group_that_cannot_start_stops_the_others(self):
        first = mock.Mock(pid=314)
        with (mock.patch.object(subprocess, "Popen", side_effect=[first, OSError("no process")]),
              self.assertRaisesRegex(OSError, "no process")):
            observation._wait_guards([(["one"], {}), (["two"], {})])
        self.assertEqual(first.mock_calls, [mock.call.terminate(), mock.call.wait()])

    def test_a_signal_reaches_every_guard(self):
        handlers = {}
        guards = [mock.Mock(pid=1), mock.Mock(pid=2)]
        guards[0].wait.side_effect = lambda: handlers[15](15, None) or 0
        guards[1].wait.return_value = -15

        def register(signum, handler):
            handlers[signum] = handler

        with (mock.patch.object(observation.signal, "signal", side_effect=register),
              mock.patch.object(subprocess, "Popen", side_effect=guards)):
            self.assertEqual(observation._wait_guards([(["one"], {}), (["two"], {})]),
                             [(1, 0), (2, -15)])
        for guard in guards:
            guard.send_signal.assert_called_once_with(15)


if __name__ == "__main__":
    unittest.main()
