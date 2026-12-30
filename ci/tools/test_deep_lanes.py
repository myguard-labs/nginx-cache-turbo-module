#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Check Deep's retained inventory and execute its lane verdict controls.

Inventory hashes cover original commands, step environments, actions and inputs.
Only lane wiring (paths, resolved matrix values and the registry-derived fuzz
partition) and comments in the fuzz step normalize away. The manifest is checked
against the current --workflow; after an intentional workflow edit, regenerate it
from that same workflow with --write-inventory.
The local runner models GitHub outcome guards; it does not run runtime checks.
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
LANES = {
    "D-soak": ["asan-soak", "memcheck"],
    "D-fuzz-a": ["fuzz-a", "coverage", "asan-single"],
    "D-fuzz-b": ["fuzz-b", "scanbench", "clang-analyze"],
    "D-compat": [
        "fuzz-c",
        "compat-mainline",
        "compat-stable",
        "compat-angie",
        "legacy-runtime",
        "testkit-sanitizer",
        "testkit-angie",
        "scanners",
    ],
    "D-fuzz-d": ["fuzz-d"],
}
PARSER = argparse.ArgumentParser(description=__doc__)
PARSER.add_argument(
    "--workflow", type=Path, default=ROOT / ".github/workflows/ci-deep.yml"
)
PARSER.add_argument("--write-inventory", type=Path)
ARGS, REST = PARSER.parse_known_args()
WORKFLOW = yaml.safe_load(ARGS.workflow.read_text(encoding="utf-8"))
MANIFEST = ROOT / "ci/tools/deep-check-inventory.json"
# WALL-125: the 8 multi-worker ASan repetitions run as identical copies of the
# asan-soak group that differ only in name and iteration selector: 1-4 in D-soak,
# 5-6 (asan-tail) in D-fuzz-b and 7..N (asan-last) in D-fuzz-d, each after its
# lane's fuzz wave. SOAK_SPLIT is (first, last) repetition; None = up to N.
SOAK_HEAD = 4
SOAK_SPLIT = {"asan-soak": (1, SOAK_HEAD), "asan-tail": (5, 6), "asan-last": (7, None)}
SOAK_SELECTOR = {
    "asan-soak": f'  [ "$i" -le {SOAK_HEAD} ] || continue\n',
    "asan-tail": (
        f'  [ "$i" -gt {SOAK_HEAD} ] || continue\n  [ "$i" -le 6 ] || continue\n'
    ),
    "asan-last": '  [ "$i" -gt 6 ] || continue\n',
}
SOAK_LANE = {"asan-soak": "D-soak", "asan-tail": "D-fuzz-b", "asan-last": "D-fuzz-d"}
# Copies of asan-soak outside the inventory (checked by equivalence instead).
SOAK_COPIES = [group for group in SOAK_LANE if group != "asan-soak"]
SUITE_STEP = "Run multi-worker fault-injection suite N times (fail-fast)"
BENCH_PREFLIGHT = 'ci/tools/max-port.sh "$TEST_BASE_PORT"\n'
# Measured group walls (seconds, first group step start to last group step end
# plus that group's Post steps) of the default Deep runs 49029819379 (main
# b8526425) and 49047289224 (main 9fdff510): the input of the 125m layout
# arithmetic. Each group takes the larger of its two walls, so a group that
# changes lanes carries its slowest observation (memcheck 683/792, legacy-runtime
# 1204/1264, compat-angie 386/450, coverage 1281/1138, scanners 316/261, ...).
MEASURED = {
    "fuzz-a": 3665,
    "coverage": 1281,
    "fuzz-b": 3715,
    "scanbench": 172,
    "clang-analyze": 254,
    "fuzz-c": 3679,
    "compat-mainline": 335,
    "compat-stable": 434,
    "compat-angie": 450,
    # The measured wall plus 60s for the module-only build against oldstable
    # nginx, which no measured run had yet.
    "legacy-runtime": 1264 + 60,
    "memcheck": 792,
    "testkit-sanitizer": 238,
    "testkit-angie": 211,
    "scanners": 316,
    "fuzz-d": 3721,
    # One full-roster single-process ASan run, once (suite step 1207s/1199s).
    "asan-single": 1328,
}
# Observed multi-worker ASan repetition costs (suite step / repetitions) of runs
# 49029819379 (7838s / 6 in D-soak, 2834s / 2 in D-fuzz-b) and 49047289224
# (5716s / 4 in D-soak, 2791s / 2 in D-fuzz-b, 2806s / 2 in D-fuzz-d), plus the
# slowest single repetition (iteration-marker wall) seen in either run:
# 49047289224 repetition 2 at 1450s (others 1432, 1438, 1397, 1401, 1390, 1412,
# 1394). The model charges every repetition at that worst one, not at a lane
# average, because a lane's repetitions run back to back and the slowest one
# repeats; the PR #762 roster tail made the old 9242s / 8 of run 46911893221
# stale.
SOAK_REP_OBSERVED = {
    "49029819379 D-soak reps 1-6": 7838 / 6,
    "49029819379 D-fuzz-b reps 7-8": 2834 / 2,
    "49047289224 D-soak reps 1-4": 5716 / 4,
    "49047289224 D-fuzz-b reps 5-6": 2791 / 2,
    "49047289224 D-fuzz-d reps 7-8": 2806 / 2,
    "49047289224 worst single rep (2)": 1450,
}
SOAK_REPEAT = 1450
# Group setup+post outside the suite step, measured in run 49047289224 (group
# wall minus suite step): asan-soak 5847 - 5716 = 131s plus D-soak's 102s abort
# soak, asan-tail 2881 - 2791 = 90s, asan-last 2954 - 2806 = 148s (its first
# measurement; replaces the 300s cold-build budget). Run 49029819379 had smaller
# asan-soak (54 + 101) and asan-tail (81) setups.
SOAK_SETUP = {"asan-soak": 131 + 102, "asan-tail": 90, "asan-last": 148}
# Set up job, checkout, verdict, complete: the largest job-minus-groups residual
# is 16s (D-compat, run 49029819379); run 49047289224 left 9-12s per lane (D-soak
# 10s besides its abort soak), so 20s still bounds it.
JOB_FIXED = 20
TARGET_WALL = 125 * 60
# Every lane's modeled default wall keeps at least this margin below the 125m
# contract (D-compat varied by up to 15m between green runs).
WALL_MARGIN = 5 * 60
# Full lane job times (s, job start to completion incl. post) of green Deep runs
# at the default inputs (3600s fuzz, 8 soak repetitions), only from runs whose
# group and repetition layout of that lane equals the current one. D-fuzz-b is
# unchanged since scheduled 47519320963, manual 47338317924, manual 48038465302
# (exact main 4803ba77), manual 49029819379 and manual 49047289224; D-fuzz-a
# and D-fuzz-d keep the PR #764 layout that 49047289224 ran. CALIBRATE swapped
# legacy-runtime (to D-compat) and memcheck (to D-soak), so D-soak's 7223s and
# D-compat's 6356s of 49047289224 measured a retired layout (git history and
# CALIBRATION_JOBS keep them); their estimate is the model until the first run
# of this layout.
LANE_SAMPLES = {
    "D-soak": {},
    "D-fuzz-a": {49047289224: 6140},
    "D-fuzz-b": {
        47519320963: 6452,
        47338317924: 6863,
        48038465302: 6063,
        49029819379: 6944,
        49047289224: 7034,
    },
    "D-compat": {},
    "D-fuzz-d": {49047289224: 6686},
}
# Calibration: the raw job times of run 49047289224 under the PR #764 layout it
# ran (asan-soak 1-4, abort soak and legacy-runtime in D-soak, asan-tail 5-6 in
# D-fuzz-b, asan-last 7-8 in D-fuzz-d, memcheck in D-compat, asan-single in
# D-fuzz-a). test_model_tracks_measured_jobs requires the model to bound each of
# them from above by at most CALIBRATION_SLACK.
CALIBRATION_RUN = 49047289224
CALIBRATION_LANES = {
    "D-soak": ["asan-soak", "legacy-runtime"],
    "D-fuzz-a": ["fuzz-a", "coverage", "asan-single"],
    "D-fuzz-b": ["fuzz-b", "scanbench", "clang-analyze"],
    "D-compat": [
        "fuzz-c",
        "compat-mainline",
        "compat-stable",
        "compat-angie",
        "memcheck",
        "testkit-sanitizer",
        "testkit-angie",
        "scanners",
    ],
    "D-fuzz-d": ["fuzz-d"],
}
CALIBRATION_SOAK = {
    "asan-soak": ("D-soak", 4),
    "asan-tail": ("D-fuzz-b", 2),
    "asan-last": ("D-fuzz-d", 2),
}
CALIBRATION_JOBS = {
    "D-soak": 7223,
    "D-fuzz-a": 6140,
    "D-fuzz-b": 7034,
    "D-compat": 6356,
    "D-fuzz-d": 6686,
}
CALIBRATION_SLACK = 0.10
# Timeout = estimate +50%, whole minutes up: ceil(1.5 * s / 60) = ceil(s / 40).
TIMEOUT_DIVISOR = 40
DEFAULT_FUZZ = 3600
DEFAULT_SOAK = 8
FUZZ_MAX = 14400  # "Select fuzz duration" rejects larger inputs.
# The "Validate soak_iterations" gate rejects anything above the largest value
# the budgets are proven for (1.5x the default); SOAK_MAX is derived from this
# grid and test_soak_iterations_cap_is_validated_and_fits checks every value in
# 0..SOAK_MAX against the lane limits.
SOAK_CHECKED = (
    0,
    1,
    SOAK_HEAD,
    SOAK_HEAD + 1,
    6,
    7,
    DEFAULT_SOAK,
    DEFAULT_SOAK + 1,
    12,
)
SOAK_MAX = max(SOAK_CHECKED)
FUZZ_CHECKED = (0, 1, DEFAULT_FUZZ - 1, DEFAULT_FUZZ, DEFAULT_FUZZ + 1, FUZZ_MAX)
FUZZ_LANES = {"D-fuzz-a": "a", "D-fuzz-b": "b", "D-compat": "c", "D-fuzz-d": "d"}
# Comparison operators GitHub expressions allow between an input and a number.
COMPARE = {
    ">": lambda a, b: a > b,
    ">=": lambda a, b: a >= b,
    "<": lambda a, b: a < b,
    "<=": lambda a, b: a <= b,
    "==": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
}
TERM = re.compile(r"inputs\.(fuzz_seconds|soak_iterations) (>=|<=|==|!=|>|<) (\d+)")
SELECT = re.compile(r"\$\{\{ (.+) && ([1-9]\d*) \|\| ([1-9]\d*) \}\}")


def protected(step, group):
    """Canonicalize only the documented lane-wiring substitutions."""
    data = {
        key: step[key] for key in ("run", "uses", "with", "env", "shell") if key in step
    }
    data = json.loads(json.dumps(data))
    env = dict(data.get("env", {}))
    for key in ("TEST_BASE_PORT", "BUILD_ROOT", "FUZZ_JOBS", "ZIPFBENCH_PORT"):
        env.pop(key, None)
    if env:
        data["env"] = env
    else:
        data.pop("env", None)
    if group.startswith("compat-"):
        label = group.removeprefix("compat-")
        flavor = "angie" if label == "angie" else "nginx"
        version = {
            "mainline": "NGINX_MAINLINE",
            "stable": "NGINX_STABLE",
            "angie": "ANGIE_VERSION",
        }[label]
        for values in (data.get("env", {}), data.get("with", {})):
            for key, value in values.items():
                if isinstance(value, str):
                    values[key] = value.replace("${{ matrix.flavor }}", flavor).replace(
                        "${{ matrix.version_key }}", version
                    )
    if "run" in data:
        # Lane wiring of the WALL-S1 split: the iteration selector and the
        # benchmark's band preflight. test_split_soak_inventory_and_failure and
        # test_benchmark_port_and_collision_failure execute both instead.
        run = data["run"].replace(SOAK_SELECTOR["asan-soak"], "")
        if step["name"] == "scanbench / Run Zipf hit-ratio benchmark":
            run = run.replace(BENCH_PREFLIGHT, "", 1)
        run = run.replace("$GITHUB_WORKSPACE/.build/", "${BUILD_ROOT}/")
        run = run.replace('build=".build/', 'build="${BUILD_ROOT}/')
        if step["name"].endswith("Fuzz targets concurrently"):
            run = re.sub(r"bash run-concurrent.sh[^\n]*", "bash run-concurrent.sh", run)
            # The registry-derived partition (specs/guard/mapfile lines) is lane
            # wiring, like the explicit list it replaced, and comments carry no
            # behaviour; test_fuzz_partition_reaches_the_runner executes the
            # guard and checks the arguments the runner receives instead.
            run = re.sub(
                r'^[ \t]*(#[^\n]*|specs=[^\n]*|\[ -n "\$specs" \][^\n]*'
                r"|mapfile -t specs[^\n]*)\n",
                "",
                run,
                flags=re.MULTILINE,
            )
        data["run"] = run
    for key, value in data.get("env", {}).items():
        if isinstance(value, str):
            data["env"][key] = value.replace("/.testkit-" + group, "/.testkit")
    if step["name"].endswith("Check out nginx-module-testkit"):
        data["with"]["path"] = ".testkit"
    if step["name"].endswith(("Upload crash artifacts", "Upload minimized corpus")):
        data["with"]["name"] = data["with"]["name"].removesuffix("-" + group)
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def inventory(document):
    records = {}
    for lane, groups in LANES.items():
        for group in groups:
            steps = [
                s
                for s in document["jobs"][lane]["steps"]
                if s["name"].startswith(group + " / ")
                and not s["name"].endswith(
                    ("Isolate build outputs", "Reset previous check environment")
                )
            ]
            records[group] = [
                {
                    "name": s["name"].split(" / ", 1)[-1],
                    "sha256": protected(s, group),
                }
                for s in steps
            ]
    return records


def enabled(condition, outcomes):
    """Interpret the deliberately narrow status-expression subset in Deep."""
    if condition == "always()":
        return True
    if not condition.startswith("always() && "):
        raise AssertionError("independent steps must use always(): " + condition)
    matches = re.findall(r"steps\.([\w-]+)\.outcome == '(success|failure)'", condition)
    if condition != "always() && " + " && ".join(
        f"steps.{sid}.outcome == '{value}'" for sid, value in matches
    ):
        raise AssertionError(condition)
    return all(outcomes.get(sid) == value for sid, value in matches)


def simulate(job, failure=None):
    outcomes = {}
    for step in job["steps"]:
        if step.get("id") == "verdict":
            break
        sid = step["id"]
        outcomes[sid] = (
            ("failure" if sid == failure else "success")
            if enabled(step.get("if", "always()"), outcomes)
            else "skipped"
        )
    return outcomes


def verdict(job, outcomes):
    step = next(s for s in job["steps"] if s.get("id") == "verdict")
    with tempfile.TemporaryDirectory() as tmp:
        output = Path(tmp) / "output"
        summary = Path(tmp) / "summary"
        script = Path(tmp) / "verdict.py"
        script.write_text(step["run"], encoding="utf-8")
        python3 = shutil.which("python3")
        if not python3:
            raise RuntimeError("python3 is required for the verdict control")
        (Path(tmp) / "python3").symlink_to(python3)
        shell = step["shell"]
        if shell == "python":
            shell = "python {0}"  # GitHub Actions built-in shell template.
        command = [part.replace("{0}", str(script)) for part in shlex.split(shell)]
        result = subprocess.run(
            command,
            env={
                **os.environ,
                **step["env"],
                "PATH": tmp,
                "GITHUB_OUTPUT": str(output),
                "GITHUB_STEP_SUMMARY": str(summary),
                "LANE_STEPS": json.dumps(
                    {sid: {"outcome": value} for sid, value in outcomes.items()}
                ),
            },
            text=True,
            capture_output=True,
            check=False,
        )
        return (
            result.returncode,
            output.read_text(encoding="utf-8"),
            summary.read_text(encoding="utf-8"),
            result.stdout,
        )


def failed_checks(output):
    """Return the verdict's failed= value; a missing key is a contract break."""
    if not output.startswith("failed="):
        raise AssertionError("verdict output lacks failed= prefix: " + repr(output))
    return output.removeprefix("failed=").strip()


def notify_step(job):
    """Find the Discord notification step by name, not by position."""
    return next(s for s in job["steps"] if s["name"].startswith("Notify Discord"))


def soak_group(group):
    """The ASan soak group's steps, in workflow order, from its own lane."""
    return [
        step
        for step in WORKFLOW["jobs"][SOAK_LANE[group]]["steps"]
        if step["name"].startswith(group + " / ")
    ]


def run_soak_suite(group, count, root, fail=False):
    """Run a soak group's real suite step with stub python3/fuser binaries.

    Returns the step result and the recorded runtime-suite argument lines.
    """
    step = next(s for s in soak_group(group) if s["name"].endswith(SUITE_STEP))
    record = root / f"record-{group}-{count}-{int(fail)}"
    record.unlink(missing_ok=True)
    env = {
        **os.environ,
        **step["env"],
        "PATH": str(root) + os.pathsep + os.environ["PATH"],
        "BUILD_ROOT": str(root),
        "NGINX_VERSION": "test",
        "SOAK_ITERATIONS": str(count),
        "TEST_BASE_PORT": "10000",
        "RUNNER_TEMP": str(root),
        "RECORD": str(record),
        "FAIL_SUITE": "1" if fail else "0",
    }
    result = subprocess.run(
        ["bash", "-e", "-c", step["run"]],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    lines = record.read_text(encoding="utf-8").splitlines() if record.exists() else []
    return result, lines


def soak_stubs(root):
    (root / "fuser").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (root / "python3").write_text(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$RECORD\"\n"
        '[ "${FAIL_SUITE:-0}" != 1 ]\n',
        encoding="utf-8",
    )
    for name in ("fuser", "python3"):
        (root / name).chmod(0o755)


def timeout_minutes(value, inputs):
    """Evaluate a job's timeout-minutes for one event's ``inputs`` context.

    Accepts a positive int or exactly ``${{ COND && LONG || SHORT }}`` where COND
    is one ``inputs.<name> OP <int>`` term or a parenthesized ``||`` list of them;
    anything else raises, so the budget checks cannot skip an unparsed shape.
    An absent input (schedule) is null, which GitHub compares as 0.
    """
    if isinstance(value, int) and not isinstance(value, bool):
        if value < 1:
            raise ValueError(f"timeout-minutes {value} is not positive")
        return value
    match = SELECT.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise ValueError(f"unparsed timeout-minutes shape: {value!r}")
    cond, long_limit, short_limit = match.groups()
    if cond.startswith("(") and cond.endswith(")"):
        terms = cond[1:-1].split(" || ")
    else:
        # Unparenthesized `a || b && L || S` groups as `a || (b && L) || S`.
        terms = [cond]
    hit = False
    for term in terms:
        parsed = TERM.fullmatch(term)
        if parsed is None:
            raise ValueError(f"unparsed timeout condition: {term!r}")
        name, op, number = parsed.groups()
        actual = inputs.get(name)
        hit |= COMPARE[op](0 if actual is None else actual, int(number))
    return int(long_limit) if hit else int(short_limit)


def soak_repetitions(iterations):
    """Repetitions each real soak selector runs for SOAK_ITERATIONS."""
    counts = {}
    with tempfile.TemporaryDirectory() as tmp:
        soak_stubs(Path(tmp))
        for group in SOAK_LANE:
            result, lines = run_soak_suite(group, iterations, Path(tmp))
            if result.returncode != 0:
                raise AssertionError(f"{group} x{iterations}: {result.stderr}")
            counts[group] = len(lines)
    return counts


def lane_model(lane, lanes, soak):
    """Modeled wall (s) of one lane: JOB_FIXED plus the measured group walls
    plus, per soak group ``{group: (home lane, repetitions)}`` homed here, its
    setup and one worst measured repetition each."""
    wall = JOB_FIXED + sum(
        MEASURED[group] for group in lanes[lane] if group not in SOAK_SETUP
    )
    for group, (home, reps) in soak.items():
        if home == lane:
            wall += SOAK_SETUP[group] + reps * SOAK_REPEAT
    return wall


def lane_wall(lane, lanes, soak_lanes, iterations=DEFAULT_SOAK):
    """Modeled wall (s) of one lane, repetitions counted by the real selectors."""
    reps = soak_repetitions(iterations)
    return lane_model(
        lane, lanes, {group: (home, reps[group]) for group, home in soak_lanes.items()}
    )


@functools.cache
def lane_estimate(lane):
    """Default-input job time (s): the largest measured job of the current
    layout, never below the current model."""
    return max(
        [lane_wall(lane, LANES, SOAK_LANE), *LANE_SAMPLES[lane].values()]
    )


def default_timeout(lane):
    """Estimated job time +50%, in whole minutes rounded up."""
    return -(-lane_estimate(lane) // TIMEOUT_DIVISOR)


def lane_work(lane, waves, seconds, reps, base):
    """Estimated job time (s) moved to other inputs: each fuzz wave runs
    ``seconds`` instead of the default and each soak repetition the lane gains
    or loses costs one worst measured repetition."""
    work = lane_estimate(lane) + waves * (seconds - DEFAULT_FUZZ)
    for group, home in SOAK_LANE.items():
        if home == lane:
            work += (reps[group] - base[group]) * SOAK_REPEAT
    return work


class DeepLanes(unittest.TestCase):
    def test_workflow_loaded(self):
        # Probe selected by test_reads_are_utf8 under a non-UTF-8 locale.
        self.assertIn("jobs", WORKFLOW)

    def test_reads_are_utf8(self):
        # Without explicit encodings the C locale decodes the workflow as ASCII.
        with tempfile.TemporaryDirectory() as tmp:
            workflow = Path(tmp) / "wf.yml"
            workflow.write_text("jobs:\n  x: sch\u00f6n\n", encoding="utf-8")
            result = subprocess.run(
                [
                    sys.executable,
                    "-X",
                    "utf8=0",
                    str(Path(__file__).resolve()),
                    "--workflow",
                    str(workflow),
                    "DeepLanes.test_workflow_loaded",
                ],
                env={
                    **os.environ,
                    "LC_ALL": "C",
                    "PYTHONCOERCECLOCALE": "0",
                    "PYTHONUTF8": "0",
                },
                text=True,
                capture_output=True,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_verdict_prefix_and_notify_lookup_controls(self):
        self.assertEqual(failed_checks("failed=a (failure)\n"), "a (failure)")
        with self.assertRaises(AssertionError):
            failed_checks("fail=a (failure)\n")
        job = {"steps": [{"name": "Notify Discord on lane failure"}, {"name": "x"}]}
        self.assertEqual(notify_step(job)["name"], "Notify Discord on lane failure")
        with self.assertRaises(StopIteration):
            notify_step({"steps": [{"name": "x"}]})

    def test_workflow_sync_stamps(self):
        # Use the shipped predicate (ci/tools/sync-stamp.sh:151-157), so the
        # focused pre-review controls catch generated metadata drift too.
        result = subprocess.run(
            ["bash", "ci/tools/sync-stamp.sh", "--check"],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_each_group_loads_version_pins_before_first_pin_use(self):
        # A group must not rely on an earlier group's GITHUB_ENV write: those
        # loads are success()-gated and may be skipped, leaving NGINX_VERSION
        # empty (continue-on-error then hides the refusal).
        pin_use = re.compile(
            r"NGINX_(VERSION|MAINLINE|STABLE)|LEGACY_NGINX_VERSION|ANGIE_VERSION"
        )
        for job in WORKFLOW["jobs"].values():
            seen = {}
            for step in job.get("steps", []):
                name = step.get("name", "")
                if " / " not in name:
                    continue
                group, short = name.split(" / ", 1)
                state = seen.setdefault(group, {"loaded": False, "bad": None})
                if short == "Load version pins":
                    state["loaded"] = True
                elif (
                    pin_use.search(json.dumps(step, sort_keys=True))
                    and not state["loaded"]
                    and state["bad"] is None
                ):
                    state["bad"] = name
            for group, state in seen.items():
                self.assertIsNone(
                    state["bad"],
                    f"{group}: {state['bad']} uses a version pin before the "
                    "group's own Load version pins step",
                )

    def test_original_inventory(self):
        expected = json.loads(MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(inventory(WORKFLOW), expected)

    def test_soak_uses_full_allocation_sweep(self):
        step = next(
            s
            for s in WORKFLOW["jobs"]["D-soak"]["steps"]
            if s["name"].endswith(
                "Run multi-worker fault-injection suite N times (fail-fast)"
            )
        )
        self.assertEqual(step["env"].get("CT_ALLOC_SWEEP"), "full")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            record = root / "invocation.json"
            stub = root / "python3"
            stub.write_text(
                "#!/usr/bin/python3\n"
                "import json, os, sys\n"
                "with open(os.environ['RECORD'], 'w') as output:\n"
                "    json.dump([os.environ.get('CT_ALLOC_SWEEP'), sys.argv[1:]], output)\n",
                encoding="utf-8",
            )
            stub.chmod(0o755)
            fuser = root / "fuser"
            fuser.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fuser.chmod(0o755)
            env = {
                **os.environ,
                **step["env"],
                "PATH": tmp + os.pathsep + os.environ["PATH"],
                "BUILD_ROOT": tmp,
                "NGINX_VERSION": "test",
                "SOAK_ITERATIONS": "1",
                "TEST_BASE_PORT": "10000",
                "RUNNER_TEMP": tmp,
                "RECORD": str(record),
            }
            result = subprocess.run(
                ["bash", "-e", "-c", step["run"]],
                cwd=ROOT,
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            sweep, arguments = json.loads(record.read_text(encoding="utf-8"))
            self.assertEqual(sweep, "full")
            self.assertEqual(arguments[0], "ci/tools/test_runtime.py")
            self.assertIn("--fault-injection", arguments)

    def test_split_soak_inventory_and_failure(self):
        """Repetitions 1-4 run in D-soak, 5-6 in D-fuzz-b and 7..N in D-fuzz-d:
        together exactly 1..N in order with unchanged sanitizer, leak and suite
        arguments; a failing suite fails its step in every lane."""
        for group in SOAK_SELECTOR:
            step = next(s for s in soak_group(group) if s["name"].endswith(SUITE_STEP))
            self.assertEqual(
                step["env"]["ASAN_OPTIONS"],
                "detect_leaks=1:halt_on_error=1:abort_on_error=1",
            )
            self.assertEqual(
                step["env"]["UBSAN_OPTIONS"], "halt_on_error=1:print_stacktrace=1"
            )
            self.assertEqual(step["env"]["CT_ALLOC_SWEEP"], "full")
            self.assertEqual(
                step["env"]["SOAK_ITERATIONS"],
                "${{ github.event.inputs.soak_iterations || 8 }}",
            )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            soak_stubs(root)
            for count in sorted({*SOAK_CHECKED, 2, 3, 10, 11}):
                seen = []
                for group in SOAK_SELECTOR:
                    with self.subTest(count=count, group=group):
                        result, lines = run_soak_suite(group, count, root)
                        self.assertEqual(
                            result.returncode, 0, result.stdout + result.stderr
                        )
                        first, last = SOAK_SPLIT[group]
                        top = count if last is None else min(count, last)
                        expected = max(0, top - first + 1)
                        self.assertEqual(len(lines), expected)
                        for line in lines:
                            self.assertIn("--fault-injection --sanitizer", line)
                            self.assertIn("--port 10000", line)
                            self.assertIn("--redis-server /usr/bin/redis-server", line)
                            self.assertIn(
                                "--memcached-server /usr/bin/memcached", line
                            )
                        seen.extend(re.findall(r"iteration (\d+)/", result.stdout))
                        if count == 8:
                            failed, _ = run_soak_suite(group, count, root, fail=True)
                            self.assertNotEqual(failed.returncode, 0)
                self.assertEqual(list(map(int, seen)), list(range(1, count + 1)))

    def test_split_setup_and_invocations_are_equivalent(self):
        """Each copy is the asan-soak group with only its name and its
        complementary iteration selector changed."""
        original = soak_group("asan-soak")
        self.assertEqual(len(original), 10)

        def normalized(step, group):
            step = json.loads(json.dumps(step))
            if "run" in step:
                step["run"] = step["run"].replace(SOAK_SELECTOR[group], "")
            return (
                json.dumps(step, sort_keys=True)
                .replace(group.replace("-", "_"), "asan_soak")
                .replace(group, "asan-soak")
            )

        for group in SOAK_COPIES:
            relocated = soak_group(group)
            self.assertEqual(len(relocated), len(original), group)
            for left, right in zip(original, relocated, strict=True):
                self.assertEqual(normalized(left, "asan-soak"), normalized(right, group))

    def test_split_tail_runs_after_the_fuzz_wave(self):
        """Steps run sequentially: each copy starts only after its lane's
        FUZZ_JOBS=3 fuzz wave has returned, so the lane keeps at most three
        processes, and is the lane's last group."""
        for group in SOAK_COPIES:
            lane = SOAK_LANE[group]
            steps = WORKFLOW["jobs"][lane]["steps"]
            names = [s["name"] for s in steps]
            fuzz = next(
                i for i, n in enumerate(names) if n.endswith(" / Fuzz targets concurrently")
            )
            self.assertEqual(steps[fuzz]["env"]["FUZZ_JOBS"], "3")
            tail = [i for i, n in enumerate(names) if n.startswith(group + " / ")]
            self.assertTrue(tail, group)
            self.assertGreater(min(tail), fuzz)
            self.assertEqual(tail, list(range(min(tail), max(tail) + 1)))
            self.assertEqual(names[max(tail) + 1], "Lane verdict")

    def test_model_tracks_measured_jobs(self):
        """The model reproduces the last measured run under the layout it ran:
        every lane's modeled job time bounds the measured one from above by at
        most CALIBRATION_SLACK, and one repetition costs at least the worst
        observed one, so stale inputs cannot pass the fit check vacuously."""
        self.assertEqual(set(CALIBRATION_JOBS), set(LANES))
        self.assertEqual(
            sorted(g for groups in CALIBRATION_LANES.values() for g in groups),
            sorted(g for groups in LANES.values() for g in groups),
        )
        for lane, measured in CALIBRATION_JOBS.items():
            with self.subTest(lane=lane, run=CALIBRATION_RUN):
                model = lane_model(lane, CALIBRATION_LANES, CALIBRATION_SOAK)
                self.assertGreaterEqual(model, measured, f"model {model:.0f}s")
                self.assertLessEqual(
                    model, measured * (1 + CALIBRATION_SLACK), f"model {model:.0f}s"
                )
        self.assertGreaterEqual(SOAK_REPEAT, max(SOAK_REP_OBSERVED.values()))
        # A lane sample of the current layout bounds the estimate from below.
        for lane, samples in LANE_SAMPLES.items():
            for run, seconds in samples.items():
                self.assertGreaterEqual(lane_estimate(lane), seconds, f"{lane} {run}")

    def test_measured_layout_fits_target_wall(self):
        """Every lane fits 125m minus WALL_MARGIN with the recorded group walls;
        the previous (PR #764, calibration) layout under the same constants
        overruns that margin in D-soak, and the original WALL-S1 destination
        (tail, coverage, scanbench, analyzer in D-compat) overruns 125m, so
        the estimate discriminates."""
        for lane in LANES:
            wall = lane_estimate(lane)
            self.assertLessEqual(
                wall, TARGET_WALL - WALL_MARGIN, f"{lane}: {wall / 60:.1f}m"
            )
        previous = {
            lane: lane_model(lane, CALIBRATION_LANES, CALIBRATION_SOAK)
            for lane in LANES
        }
        self.assertGreater(previous["D-soak"], TARGET_WALL - WALL_MARGIN)
        lanes = {lane: list(groups) for lane, groups in LANES.items()}
        moved = ("coverage", "scanbench", "clang-analyze")
        for group in moved:
            for groups in lanes.values():
                if group in groups:
                    groups.remove(group)
        lanes["D-compat"].extend(moved)
        compat = lane_wall("D-compat", lanes, {**SOAK_LANE, "asan-tail": "D-compat"})
        self.assertGreater(compat, TARGET_WALL)

    def test_benchmark_port_and_collision_failure(self):
        """The benchmark listens in its lane's own band and stops before launch
        when the band preflight fails."""
        bases = {
            lane: job["env"]["TEST_BASE_PORT"]
            for lane, job in WORKFLOW["jobs"].items()
            if "TEST_BASE_PORT" in job.get("env", {})
        }
        self.assertEqual(bases["D-fuzz-b"], 19648)
        self.assertEqual(len(set(bases.values())), len(bases), bases)
        job = WORKFLOW["jobs"]["D-fuzz-b"]
        step = next(s for s in job["steps"] if s["id"] == "scanbench_05")
        self.assertEqual(step["env"]["ZIPFBENCH_PORT"], "${{ env.TEST_BASE_PORT }}")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tools = root / "ci/tools"
            tools.mkdir(parents=True)
            (tools / "max-port.sh").write_text(
                '#!/bin/sh\nexit "$PORT_STATUS"\n', encoding="utf-8"
            )
            (tools / "zipfbench.sh").write_text(
                '#!/bin/sh\ntouch "$RECORD"\n', encoding="utf-8"
            )
            for script in tools.iterdir():
                script.chmod(0o755)
            record = root / "started"
            env = {
                **os.environ,
                "TEST_BASE_PORT": str(bases["D-fuzz-b"]),
                "NGINX_BINARY": "nginx",
                "MODULE_SO": "module",
                "RECORD": str(record),
            }
            for status in ("1", "0"):
                result = subprocess.run(
                    ["bash", "-e", "-c", step["run"]],
                    cwd=root,
                    env={**env, "PORT_STATUS": status},
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(result.returncode == 0, status == "0")
                self.assertEqual(record.exists(), status == "0")

    def test_timeout_expression_controls(self):
        """The evaluator's null, boundary and shape-rejection behavior."""
        shape = "${{ inputs.fuzz_seconds > 3600 && 600 || 123 }}"
        self.assertEqual(timeout_minutes(shape, {}), 123)
        self.assertEqual(timeout_minutes(shape, {"fuzz_seconds": 3600}), 123)
        self.assertEqual(timeout_minutes(shape, {"fuzz_seconds": 3601}), 600)
        either = (
            "${{ (inputs.fuzz_seconds > 3600 || inputs.soak_iterations > 8)"
            " && 600 || 172 }}"
        )
        self.assertEqual(timeout_minutes(either, {}), 172)
        self.assertEqual(timeout_minutes(either, {"soak_iterations": 9}), 600)
        # Null compares as 0, so `!= 3600` selects the long branch on schedule.
        wrong = "${{ inputs.fuzz_seconds != 3600 && 600 || 123 }}"
        self.assertEqual(timeout_minutes(wrong, {}), 600)
        self.assertEqual(timeout_minutes(185, {}), 185)
        for bad in (
            0,
            True,
            "240",
            (
                "${{ inputs.fuzz_seconds > 3600 || inputs.soak_iterations > 8"
                " && 600 || 172 }}"
            ),
            "${{ inputs.fuzz_second > 3600 && 600 || 123 }}",
            "${{ github.event.inputs.fuzz_seconds > 3600 && 600 || 123 }}",
            "${{ inputs.fuzz_seconds > 3600 && 600 || 0 }}",
            "${{ !inputs.fuzz_seconds && 123 || 600 }}",
        ):
            with self.assertRaises(ValueError, msg=repr(bad)):
                timeout_minutes(bad, {})

    def test_lanes_and_budgets(self):
        self.assertEqual(list(WORKFLOW["jobs"]), list(LANES))
        dispatch = WORKFLOW[True]["workflow_dispatch"]["inputs"]
        self.assertEqual(dispatch["soak_iterations"]["default"], DEFAULT_SOAK)
        self.assertEqual(dispatch["fuzz_seconds"]["default"], DEFAULT_FUZZ)
        # Number-typed inputs compare numerically in timeout-minutes.
        self.assertEqual(dispatch["soak_iterations"]["type"], "number")
        self.assertEqual(dispatch["fuzz_seconds"]["type"], "number")
        self.assertEqual(
            WORKFLOW["concurrency"],
            {"group": "ci-deep-${{ github.ref }}", "cancel-in-progress": False},
        )
        # Always the checked-in registry: drop any inherited override.
        env = {k: v for k, v in os.environ.items() if k != "FUZZ_TARGETS_TSV"}

        def specs(part):
            return subprocess.run(
                ["bash", str(ROOT / "ci/fuzz/targets.sh"), "specs", part],
                check=True,
                capture_output=True,
                text=True,
                env=env,
            ).stdout.split()

        registry = specs("all")
        k = -(-len(registry) // 4)
        expected = {
            "a": registry[:k],
            "b": registry[k : 2 * k],
            "c": registry[2 * k : 3 * k],
            "d": registry[3 * k :],
        }
        parts = {}
        waves = {"D-soak": 0}
        for lane, part in FUZZ_LANES.items():
            job = WORKFLOW["jobs"][lane]
            step = next(
                s
                for s in job["steps"]
                if s["name"].endswith("Fuzz targets concurrently")
            )
            # The lane derives its targets from the registry: no hard-coded list.
            self.assertIn("targets.sh specs " + part, step["run"])
            self.assertNotIn("fuzz_resp_parser", step["run"])
            self.assertEqual(expected[part], specs(part))
            parts[part] = specs(part)
            self.assertEqual(
                step["env"]["FUZZ_JOBS"], "3", f"{lane}: CPU budget is 3 per runner"
            )
            jobs = int(step["env"]["FUZZ_JOBS"])
            # One wave of fuzz_seconds per lane is the CI-D1 65m clause at 3600s.
            self.assertEqual(
                -(-len(parts[part]) // jobs),
                1,
                f"{lane}: part {part} has {len(parts[part])} targets, "
                f"more than one wave of {jobs}",
            )
            waves[lane] = -(-len(parts[part]) // jobs)
            self.assert_fuzz_input(job)
        flat = parts["a"] + parts["b"] + parts["c"] + parts["d"]
        self.assertEqual(len(flat), len(set(flat)), "a target is doubled")
        self.assertEqual(
            sorted(flat), sorted(registry), "a target is dropped from the union"
        )
        self.assert_lane_timeouts(
            {lane: job["timeout-minutes"] for lane, job in WORKFLOW["jobs"].items()},
            waves,
        )

    def assert_fuzz_input(self, job):
        """The timeout model's effective duration and 1..FUZZ_MAX range."""
        select = next(
            s for s in job["steps"] if s["name"].endswith("Select fuzz duration")
        )
        self.assertEqual(
            select["env"]["FUZZ_SECONDS_INPUT"],
            f"${{{{ inputs.fuzz_seconds || '{DEFAULT_FUZZ}' }}}}",
        )
        self.assertIn('[ "$FUZZ_SECONDS_INPUT" -lt 1 ]', select["run"])
        self.assertIn(f'[ "$FUZZ_SECONDS_INPUT" -gt {FUZZ_MAX} ]', select["run"])

    def assert_lane_timeouts(self, limits, waves):
        """Default and scheduled runs get exactly the measured estimate +50%;
        every other accepted input gets at least its work +50% and, past 3600s,
        today's floor of one wave per part plus 120m (+45m in a lane that runs a
        soak copy)."""
        for lane in LANES:
            for name, inputs in (
                ("schedule", {}),
                (
                    "dispatch defaults",
                    {"fuzz_seconds": DEFAULT_FUZZ, "soak_iterations": DEFAULT_SOAK},
                ),
            ):
                self.assertEqual(
                    timeout_minutes(limits[lane], inputs),
                    default_timeout(lane),
                    f"{lane}: {name} limit is not the measured estimate +50%",
                )
        soaks = range(SOAK_MAX + 1)
        reps = {n: soak_repetitions(n) for n in soaks}
        base = reps[DEFAULT_SOAK]
        for fuzz in FUZZ_CHECKED:
            # `inputs.fuzz_seconds || '3600'`: a 0 input runs the default.
            seconds = fuzz or DEFAULT_FUZZ
            for soak in soaks:
                inputs = {"fuzz_seconds": fuzz, "soak_iterations": soak}
                for lane in LANES:
                    limit = timeout_minutes(limits[lane], inputs)
                    work = lane_work(lane, waves[lane], seconds, reps[soak], base)
                    self.assertGreaterEqual(
                        limit,
                        -(-work // TIMEOUT_DIVISOR),
                        f"{lane}: {inputs} needs {work:.0f}s +50%, limit {limit}m",
                    )
                    if seconds > DEFAULT_FUZZ and lane in FUZZ_LANES:
                        floor = waves[lane] * seconds / 60 + 120
                        if lane in {SOAK_LANE[group] for group in SOAK_COPIES}:
                            floor += 45
                        self.assertGreaterEqual(limit, floor, f"{lane}: {inputs}")

    def test_soak_iterations_cap_is_validated_and_fits(self):
        """Every job that consumes soak_iterations gates it first, fail closed,
        at the largest value the lane limits are proven for."""
        consumers = [
            lane
            for lane, job in WORKFLOW["jobs"].items()
            if any("SOAK_ITERATIONS" in step.get("env", {}) for step in job["steps"])
        ]
        self.assertEqual(sorted(consumers), sorted(SOAK_LANE.values()))
        for lane in consumers:
            job = WORKFLOW["jobs"][lane]
            with self.subTest(lane=lane):
                gate = job["steps"][0]
                self.assertEqual(gate["id"], "soak_cap")
                self.assertTrue(gate["name"].startswith("Validate soak_iterations"))
                # The gate validates exactly the expression the consumers read.
                for step in job["steps"]:
                    if "SOAK_ITERATIONS" in step.get("env", {}):
                        self.assertEqual(
                            gate["env"]["SOAK_ITERATIONS_INPUT"],
                            step["env"]["SOAK_ITERATIONS"],
                        )
                self.assertEqual(
                    gate["env"]["SOAK_ITERATIONS_INPUT"],
                    f"${{{{ github.event.inputs.soak_iterations || {DEFAULT_SOAK} }}}}",
                )
                # Nothing runs before the gate and checkout waits for it, so
                # no lane work starts on a rejected value.
                self.assertEqual(job["steps"][1]["id"], "checkout")
                self.assertEqual(
                    job["steps"][1]["if"],
                    "always() && steps.soak_cap.outcome == 'success'",
                )
                verdict_step = next(s for s in job["steps"] if s.get("id") == "verdict")
                self.assertIn("soak_cap", verdict_step["env"]["LANE_REQUIRED"].split())
                accepted = {}
                for value in (
                    "0",
                    "1",
                    str(SOAK_MAX - 1),
                    str(SOAK_MAX),
                    str(SOAK_MAX + 1),
                    "000012",
                    "99999999999999999999",
                    "",
                    "-1",
                    "8.5",
                    "1e1",
                    "x",
                ):
                    result = subprocess.run(
                        [
                            "bash",
                            "--noprofile",
                            "--norc",
                            "-eo",
                            "pipefail",
                            "-c",
                            gate["run"],
                        ],
                        env={**os.environ, "SOAK_ITERATIONS_INPUT": value},
                        text=True,
                        capture_output=True,
                        check=False,
                    )
                    accepted[value] = result.returncode == 0
                    if result.returncode:
                        self.assertEqual(result.returncode, 2, value)
                        self.assertIn("::error::soak_iterations", result.stdout)
                self.assertEqual(
                    {v for v, ok in accepted.items() if ok},
                    {"0", "1", str(SOAK_MAX - 1), str(SOAK_MAX)},
                )
        # Accepted values 0..SOAK_MAX all fit the lane limits (checked for each
        # value, not just SOAK_CHECKED, in assert_lane_timeouts).
        self.assertEqual(SOAK_MAX, max(SOAK_CHECKED))

    def test_fuzz_partition_reaches_the_runner(self):
        """Run each lane's real step with a stub run-concurrent.sh and compare the
        arguments it receives with the registry partition."""
        env = {k: v for k, v in os.environ.items() if k != "FUZZ_TARGETS_TSV"}
        fuzz = ROOT / "ci/fuzz"
        for lane, part in FUZZ_LANES.items():
            step = next(
                s
                for s in WORKFLOW["jobs"][lane]["steps"]
                if s["name"].endswith("Fuzz targets concurrently")
            )
            expected = subprocess.run(
                ["bash", str(fuzz / "targets.sh"), "specs", part],
                check=True,
                capture_output=True,
                text=True,
                env=env,
            ).stdout.split()
            with self.subTest(lane=lane), tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                (work / "ci/fuzz").mkdir(parents=True)
                for entry in fuzz.iterdir():
                    if entry.name != "run-concurrent.sh":
                        (work / "ci/fuzz" / entry.name).symlink_to(entry)
                record = work / "args"
                (work / "ci/fuzz/run-concurrent.sh").write_text(
                    '#!/bin/sh\nprintf "%s\\n" "$@" > "$RECORD"\n', encoding="utf-8"
                )
                result = subprocess.run(
                    ["bash", "-e", "-c", step["run"]],
                    cwd=work,
                    env={**env, "RECORD": str(record)},
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(record.read_text(encoding="utf-8").split(), expected)
                # Negative control: a registry the step cannot list stops the lane
                # before the runner is reached.
                record.unlink()
                result = subprocess.run(
                    ["bash", "-e", "-c", step["run"]],
                    cwd=work,
                    env={
                        **env,
                        "RECORD": str(record),
                        "FUZZ_TARGETS_TSV": str(work / "missing.tsv"),
                    },
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(record.exists(), "runner ran with no target list")

    def test_fuzz_manifest_digests_match(self):
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        digest = {
            g: next(
                r["sha256"]
                for r in manifest[g]
                if r["name"] == "Fuzz targets concurrently"
            )
            for g in ("fuzz-a", "fuzz-b", "fuzz-c", "fuzz-d")
        }
        self.assertEqual(digest["fuzz-a"], digest["fuzz-b"])
        self.assertEqual(digest["fuzz-a"], digest["fuzz-c"])
        self.assertEqual(digest["fuzz-a"], digest["fuzz-d"])

    def test_fuzz_replay_precedes_fuzz_and_is_required(self):
        """Each fuzz lane replays recorded regressions between build and fuzz."""
        for lane, group in {
            "D-fuzz-a": "fuzz-a",
            "D-fuzz-b": "fuzz-b",
            "D-compat": "fuzz-c",
            "D-fuzz-d": "fuzz-d",
        }.items():
            job = WORKFLOW["jobs"][lane]
            steps = job["steps"]
            names = [s["name"] for s in steps]
            build = names.index(group + " / Build fuzz targets")
            replay = names.index(group + " / Replay recorded regressions")
            fuzz = names.index(group + " / Fuzz targets concurrently")
            self.assertTrue(build < replay < fuzz, group)
            self.assertEqual(
                steps[replay]["run"].strip(), "bash ci/fuzz/replay-regressions.sh"
            )
            rid = steps[replay]["id"]
            self.assertIn(
                f"steps.{steps[build]['id']}.outcome == 'success'", steps[replay]["if"]
            )
            self.assertIn(f"steps.{rid}.outcome == 'success'", steps[fuzz]["if"])
            verdict_step = next(s for s in steps if s.get("id") == "verdict")
            self.assertIn(rid, verdict_step["env"]["LANE_REQUIRED"].split())

    def test_actions_and_private_outputs(self):
        for lane, job in WORKFLOW["jobs"].items():
            checkout = next(s for s in job["steps"] if s.get("id") == "checkout")
            self.assertEqual(checkout["with"]["persist-credentials"], False)
            if lane == "D-compat":
                self.assertEqual(checkout["with"]["fetch-depth"], 0)
            for step in job["steps"]:
                if "uses" in step and not step["uses"].startswith("./"):
                    self.assertRegex(step["uses"], r"@[0-9a-f]{40}$")
                if " / " not in step["name"]:
                    continue
                group = step["name"].split(" / ")[0]
                self.assertEqual(
                    step["env"]["BUILD_ROOT"],
                    "${{ github.workspace }}/.build/deep/" + group,
                )
                if "TESTKIT_ROOT" in step["env"]:
                    self.assertEqual(
                        step["env"]["TESTKIT_ROOT"],
                        "${{ github.workspace }}/.testkit-" + group,
                    )
                if step["name"].endswith("Check out nginx-module-testkit"):
                    self.assertEqual(step["with"]["path"], ".testkit-" + group)
                if step["name"].endswith(
                    "Restore build caches"
                ) and not group.startswith("fuzz-"):
                    index = job["steps"].index(step)
                    isolate = job["steps"][index + 1]
                    self.assertTrue(isolate["name"].endswith("Isolate build outputs"))
                    self.assertIn(
                        'ln -s "$GITHUB_WORKSPACE/.build/$archive"', isolate["run"]
                    )

    def test_success_failure_skip_missing_and_notification(self):
        for lane, job in WORKFLOW["jobs"].items():
            with self.subTest(lane=lane):
                steps = job["steps"]
                final = next(s for s in steps if s.get("id") == "verdict")
                required = set(final["env"]["LANE_REQUIRED"].split())
                ids = {s["id"] for s in steps if "id" in s and s["id"] != "verdict"}
                optional = {
                    s["id"]
                    for s in steps
                    if s["name"].endswith(
                        (
                            "Upload crash artifacts",
                            "Upload minimized corpus",
                            "Upload hang-capture artifacts",
                        )
                    )
                }
                self.assertEqual(required, ids - optional)
                self.assertEqual(set(final["env"]["LANE_OPTIONAL"].split()), optional)
                self.assertEqual(final["if"], "always()")
                notifications = [
                    s for s in steps if s["name"].startswith("Notify Discord")
                ]
                self.assertEqual(len(notifications), 1)
                self.assertEqual(
                    notifications[0]["if"],
                    "failure() && github.event_name == 'schedule'",
                )
                self.assertIn(
                    "steps.verdict.outputs.failed",
                    notifications[0]["env"]["FAILED_CHECKS"],
                )
                good = simulate(job)
                self.assertEqual(verdict(job, good)[0], 0)
                for sid in optional:
                    changed = {**good, sid: "failure"}
                    self.assertEqual(verdict(job, changed)[0], 1)
                for outcome in ("failure", "skipped", "missing"):
                    changed = dict(good)
                    changed["checkout"] = outcome
                    rc, output, _, _ = verdict(job, changed)
                    self.assertEqual(rc, 1)
                    self.assertIn("checkout (" + outcome + ")", output)
                # Every setup/check failure must leave later independent groups
                # enabled, while prerequisite chains must skip stale artifacts.
                for sid in required:
                    outcomes = simulate(job, sid)
                    self.assertEqual(outcomes[sid], "failure")
                    rc, output, _, _ = verdict(job, outcomes)
                    self.assertEqual(rc, 1, sid)
                    self.assertIn(sid + " (failure)", output)
                    if sid in ("soak_cap", "checkout"):
                        # The input gate precedes checkout: either failing
                        # leaves no later step running.
                        self.assertTrue(
                            all(
                                v == "skipped"
                                for k, v in outcomes.items()
                                if k not in ("soak_cap", sid)
                                and not (sid == "checkout" and k == "soak_cap")
                            )
                        )
                    else:
                        group = sid.rsplit("_", 1)[0]
                        for other in required - {"soak_cap", "checkout"}:
                            if other.rsplit("_", 1)[0] != group:
                                self.assertEqual(
                                    outcomes[other], "success", (sid, other)
                                )
                # Each protected prerequisite edge must actually prevent execution.
                for step in steps:
                    if " / " in step["name"]:
                        self.assertIs(step["continue-on-error"], True)
                        for dependency in re.findall(
                            r"steps\.([\w-]+)\.outcome == 'success'", step["if"]
                        ):
                            outcomes = simulate(job, dependency)
                            self.assertEqual(outcomes[step["id"]], "skipped")

    def test_archive_links_and_environment_reset(self):
        for job in WORKFLOW["jobs"].values():
            for step in job["steps"]:
                if step["name"].endswith("Isolate build outputs"):
                    with tempfile.TemporaryDirectory() as tmp:
                        workspace = Path(tmp)
                        build = workspace / ".build/deep/check"
                        env = {
                            **os.environ,
                            "BUILD_ROOT": str(build),
                            "GITHUB_WORKSPACE": tmp,
                            "ARCHIVE_FLAVOR": "nginx",
                            "ARCHIVE_VERSION": "1.31.3",
                        }
                        subprocess.run(
                            ["bash", "-euo", "pipefail", "-c", step["run"]],
                            env=env,
                            check=True,
                            capture_output=True,
                        )
                        archive = build / "nginx-1.31.3.tar.gz"
                        self.assertTrue(archive.is_symlink())
                        archive.write_text("verified source fixture", encoding="utf-8")
                        self.assertEqual(
                            (workspace / ".build/nginx-1.31.3.tar.gz").read_text(
                                encoding="utf-8"
                            ),
                            "verified source fixture",
                        )
                if step["name"].endswith("Reset previous check environment"):
                    with tempfile.TemporaryDirectory() as tmp:
                        output = Path(tmp) / "env"
                        subprocess.run(
                            ["bash", "-euo", "pipefail", "-c", step["run"]],
                            env={**os.environ, "GITHUB_ENV": str(output)},
                            check=True,
                            capture_output=True,
                        )
                        self.assertEqual(
                            dict(
                                line.split("=", 1)
                                for line in output.read_text(
                                    encoding="utf-8"
                                ).splitlines()
                            ),
                            dict.fromkeys(
                                (
                                    "MATRIX_VERSION",
                                    "TEST_NGINX_BINARY",
                                    "TEST_NGINX_LOAD_MODULES",
                                    "NGINX_BINARY",
                                    "MODULE_SO",
                                    "NGINX_SRC_TREE",
                                ),
                                "",
                            ),
                        )

    def test_one_notification_names_checks_and_escapes_payload(self):
        for lane, job in WORKFLOW["jobs"].items():
            step = notify_step(job)
            with tempfile.TemporaryDirectory() as tmp:
                bindir = Path(tmp)
                curl = bindir / "curl"
                capture = bindir / "calls"
                curl.write_text(
                    "#!/usr/bin/env python3\nimport json, os, sys\n"
                    "with open(os.environ['CAPTURE'], 'a') as out:\n"
                    "    out.write(json.dumps(sys.argv[1:]) + '\\n')\n",
                    encoding="utf-8",
                )
                curl.chmod(0o755)
                env = {
                    **os.environ,
                    "PATH": tmp + ":" + os.environ["PATH"],
                    "CAPTURE": str(capture),
                    "DISCORD_BOT_TOKEN": "fixture",
                    "DISCORD_CHANNEL_BUILDS": "fixture",
                    "GH_REPO": "owner/repo",
                    "GH_SERVER_URL": "https://example.test",
                    "GH_RUN_ID": "123",
                    "LANE_NAME": lane,
                    "FAILED_CHECKS": 'first (failure), second "quoted" (skipped)',
                }
                subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", step["run"]],
                    env=env,
                    check=True,
                    capture_output=True,
                )
                calls = capture.read_text(encoding="utf-8").splitlines()
                self.assertEqual(len(calls), 1)
                args = json.loads(calls[0])
                content = json.loads(args[args.index("-d") + 1])["content"]
                self.assertIn(lane + " FAILED: " + env["FAILED_CHECKS"], content)
                self.assertIn("/owner/repo/actions/runs/123", content)
                # Checkout failure produces the largest prerequisite-skip list.
                rc, output, summary, _ = verdict(job, simulate(job, "checkout"))
                self.assertEqual(rc, 1)
                env["FAILED_CHECKS"] = failed_checks(output)
                subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", step["run"]],
                    env=env,
                    check=True,
                    capture_output=True,
                )
                calls = capture.read_text(encoding="utf-8").splitlines()
                self.assertEqual(len(calls), 2)
                args = json.loads(calls[-1])
                content = json.loads(args[args.index("-d") + 1])["content"]
                self.assertLessEqual(
                    len(content), 2000, "Discord rejects oversized content"
                )
                self.assertIn("checkout (failure)", content)
                self.assertTrue(content.endswith("/owner/repo/actions/runs/123"))
                self.assertIn("checkout: failure", summary)
                if lane == "D-compat":
                    self.assertRegex(
                        content, r"; [1-9][0-9]* more checks in run summary"
                    )
                    self.assertIn("scanners_10: skipped", summary)
                env["DISCORD_BOT_TOKEN"] = ""
                subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", step["run"]],
                    env=env,
                    check=True,
                    capture_output=True,
                )
                self.assertEqual(
                    len(capture.read_text(encoding="utf-8").splitlines()), 2
                )

    def test_asan_single_runs_under_hang_guard_with_upload(self):
        """The moved single-process tail keeps asan.yml's hang guard and capture upload."""
        lane = next(lane for lane, groups in LANES.items() if "asan-single" in groups)
        steps = WORKFLOW["jobs"][lane]["steps"]
        run = next(s for s in steps if s.get("id") == "asan_single_07")
        self.assertIn(
            "CT_HANG_HARD_SECONDS=3000 bash ci/tools/ci-hang-guard.sh 2700", run["run"]
        )
        self.assertIn("set -o pipefail", run["run"])
        self.assertIn("assert-fixtures.sh", run["run"])
        artifacts = "ci-hang-artifacts-single"
        self.assertEqual(
            run["env"]["CT_TEST_BREADCRUMB"],
            "${{ github.workspace }}/" + artifacts + "/current-test.txt",
        )
        self.assertIn(artifacts, run["run"])
        upload = next(s for s in steps if s.get("id") == "asan_single_08")
        self.assertTrue(upload["if"].startswith("always()"))
        self.assertTrue(upload["uses"].startswith("actions/upload-artifact@"))
        self.assertEqual(upload["with"]["path"], artifacts + "/")
        final = next(s for s in steps if s.get("id") == "verdict")
        self.assertIn("asan_single_08", final["env"]["LANE_OPTIONAL"].split())
        self.assertNotIn("asan_single_08", final["env"]["LANE_REQUIRED"].split())

    def test_analyzer_advisory_is_accounted_and_independent(self):
        job = WORKFLOW["jobs"]["D-compat"]
        step = next(
            s
            for s in job["steps"]
            if s["name"] == "scanners / gcc -fanalyzer (advisory)"
        )
        self.assertEqual(step["id"], "scanners_analyzer")
        self.assertEqual(
            step["if"], "always() && steps.scanners_06.outcome == 'success'"
        )
        final = next(s for s in job["steps"] if s.get("id") == "verdict")
        self.assertIn(step["id"], final["env"]["LANE_REQUIRED"].split())
        good = simulate(job)
        self.assertEqual(good[step["id"]], "success")
        self.assertEqual(verdict(job, good)[0], 0)
        failed = simulate(job, step["id"])
        self.assertEqual(failed["scanners_09"], "success")
        self.assertEqual(failed["scanners_10"], "success")
        self.assertEqual(verdict(job, failed)[0], 1)
        self.assertEqual(simulate(job, "scanners_06")[step["id"]], "skipped")
        missing = dict(good)
        del missing[step["id"]]
        self.assertEqual(verdict(job, missing)[0], 1)
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "bash"
            stub.write_text(
                '#!/bin/sh\necho analyzer-ran\nexit "$STUB_EXIT"\n', encoding="utf-8"
            )
            stub.chmod(0o755)
            for exit_code in ("0", "1"):
                result = subprocess.run(
                    ["/bin/bash", "-euo", "pipefail", "-c", step["run"]],
                    env={
                        **os.environ,
                        "PATH": tmp,
                        "GITHUB_WORKSPACE": tmp,
                        "STUB_EXIT": exit_code,
                    },
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("analyzer-ran", result.stdout)
                self.assertEqual("::warning::" in result.stdout, exit_code == "1")

    def test_scanners_and_angie_controls_are_independent(self):
        job = WORKFLOW["jobs"]["D-compat"]
        siblings = [
            s
            for s in job["steps"]
            if s["name"].split(" / ")[-1]
            in (
                "gitleaks (full history scan)",
                "flawfinder (gate on >=4)",
                "clang-tidy (cert-*, security.*)",
                "semgrep (gate on >=WARNING)",
                "Representative scenario asserts on Angie",
                "Representative scenario SKIPs on an unstaged Angie tree",
            )
        ]
        for step in siblings:
            outcomes = simulate(job, step["id"])
            for other in siblings:
                if other != step:
                    self.assertEqual(outcomes[other["id"]], "success")
        configure = next(
            s
            for s in job["steps"]
            if s["name"].endswith("Configure nginx src tree (clang-tidy headers)")
        )
        outcomes = simulate(job, configure["id"])
        for step in siblings:
            if "clang-tidy (" not in step["name"]:
                self.assertEqual(outcomes[step["id"]], "success")


if __name__ == "__main__":
    if ARGS.write_inventory:
        ARGS.write_inventory.write_text(
            json.dumps(
                inventory(WORKFLOW),
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    else:
        unittest.main(argv=[sys.argv[0], *REST])
