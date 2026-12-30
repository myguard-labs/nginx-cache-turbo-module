#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Repo-policy checks over .github/workflows/ that no off-the-shelf linter makes.

    ci/linter/workflow_policy.py runners     runner trust boundary + pool labels
    ci/linter/workflow_policy.py ports       per-job test port bands
    ci/linter/workflow_policy.py docs        CI.md, README and technical readme <-> tree drift
    ci/linter/workflow_policy.py cadence     ci.yml and ci-deep.yml start every member
    ci/linter/workflow_policy.py secrets     typed per-member secrets, no inherit
    ci/linter/workflow_policy.py home        no runner-home cache/tool paths
    ci/linter/workflow_policy.py inputs      numbers of a manual run reach a member as numbers

Each subcommand is wrapped by a ci/linter/lint-*.sh so run-all.sh picks it up by
glob and a human can select it with LINT_ONLY. Exit: 0 clean, 1 findings,
2 could not run.

WHY THESE ARE NOT actionlint OR zizmor RULES. Both of those read a workflow
against GENERAL knowledge -- syntax, and a catalogue of known attack shapes.
The checks here encode facts about THIS repo that no general tool can know:
which self-hosted labels exist, that the runners are persistent and shared with
package builds, which port band each job owns, which files document the
pipeline, that ci.yml is the single orchestrator, and that a member's secret
surface is declared at the member. They are the checks that go red when a NEW workflow is
added without the property every existing one happens to have -- the case where
copying an existing file is the only thing standing between the repo and a
regression, and nothing enforces the copy.
"""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
from collections import deque
from collections.abc import Callable

try:
    import yaml
except ModuleNotFoundError:  # pragma: no cover - exercised by the selftest doc
    print(
        "workflow_policy: PyYAML not installed (apt-get install python3-yaml).\n"
        "  Refusing to run rather than degrading to a regex scan: every check\n"
        "  here was bypassable by VALID YAML while it parsed workflows by\n"
        "  regex, which is the vacuous-gate shape this file exists to prevent.",
        file=sys.stderr,
    )
    raise SystemExit(2) from None

# WORKFLOW_POLICY_ROOT points the checks at a fixture tree instead of the repo.
# It exists so ci/linter/selftest.sh can assert the FAILING direction of every
# check against a committed, readable fixture -- rather than by planting a file
# in the live .github/workflows/ and hoping the cleanup runs. A check whose red
# path is never exercised is indistinguishable from one that cannot go red.
ROOT = pathlib.Path(
    os.environ.get("WORKFLOW_POLICY_ROOT")
    or pathlib.Path(__file__).resolve().parents[2]
)
WORKFLOWS = ROOT / ".github" / "workflows"


class PolicyError(Exception):
    """Could not run the check (exit 2) -- never confused with "clean"."""


# The pool label lives in the POOL variable, with a hosted fallback where it is not
# set. A pull request from a fork gets a hosted runner, as long as it leaves the
# workflows alone: GitHub runs its copy of them. So the approval setting for fork
# pull requests must be "all external contributors", and a reviewer reads the
# workflow changes before approving. `pull_request_target` stays forbidden below.
APPROVED_SELECTOR = "${{ fromJSON(!github.event.pull_request.head.repo.fork && vars.POOL || '[\"ubuntu-latest\"]') }}"
SELF_HOSTED_ALLOWED = True

HOSTED = re.compile(r"ubuntu-(?:latest|[0-9]+\.[0-9]+)")

# The runtime driver. A job that starts it is a "runtime-bearing" job and owes
# the port-band declaration checked below.
RUNTIME_DRIVER = "ci/tools/test_runtime.py"

# The band verifier, and everything that BINDS the band. The ordering check
# below needs both: a verify step is only a guard for the binders that come
# after it, and `prove` is a binder even though it is not the runtime driver.
BAND_VERIFIER = "ci/tools/max-port.sh"
# Word-bounded on purpose: a bare "prove" substring also matches `approve`,
# `improve` and `prover`, and a run block that merely says "improve the fixture"
# is not a binder. A shell comment inside a run block still counts -- treating a
# commented-out binder as absent is the safe direction here, since the finding is
# about the step that DOES bind.
BINDERS = (
    re.escape(RUNTIME_DRIVER),
    r"(?<![\w./-])prove(?![\w./-])",
    re.escape("ci/tools/coverage.sh"),
)
# RETARGET (adoption step 32), carried over from this repo's own
# ci/tools/lint-ci-ports.sh checks 3: two ways a line NAMES a binder without
# being one. Both were exemptions in the bash checker this file replaces, and
# dropping them in the port produced two findings that are false by inspection
# -- which is the failure mode a ported checker is supposed to avoid, since a
# gate red on arrival gets bypassed rather than read.
#
# 1. `python3 -m py_compile ci/tools/test_runtime.py` checks syntax. It starts
#    no server and binds no port, so the validation job owes no band.
# 2. A line mentioning the driver only inside a COMMENT is prose. _body()
#    already strips comments via the YAML round-trip for the mapping keys, but
#    a `run:` block's shell comments survive into the dumped scalar.
NON_BINDING_RE = re.compile(r"py_compile")
BINDER_RE = re.compile("|".join(BINDERS))
# `prove` alone, for the pass-through check below: it is the one binder whose
# band arrives through an env var (TEST_NGINX_PORT) rather than an argument.
PROVE_RE = re.compile(r"(?<![\w./-])prove(?![\w./-])")


def workflows() -> list[pathlib.Path]:
    """Every workflow file, BOTH extensions.

    GitHub reads `*.yml` and `*.yaml` alike. Globbing one of them made all three
    checks below skip a `.yaml` workflow entirely -- an undocumented, unchecked,
    possibly self-hosted PR entry point that reported clean.
    """
    return sorted(
        [*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")],
        key=lambda p: p.name,
    )


def load(path: pathlib.Path) -> dict:
    """Parse a workflow. A file that will not parse is exit 2, never clean."""
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise PolicyError(f"{path.name}: unparsable YAML: {exc}") from exc
    if not isinstance(doc, dict):
        raise PolicyError(f"{path.name}: top level is not a mapping")
    return doc


def events(doc: dict) -> set[str]:
    """The trigger names, from any of the three legal `on:` spellings.

    `on: [pull_request]`, `on: pull_request` and the indented mapping form mean
    exactly the same thing to GitHub. Only the mapping form was recognised
    before, so the two others walked past the runner-trust check.

    PyYAML resolves the bare key `on` to the boolean True (YAML 1.1 truthiness),
    so the True key is where the node actually lands unless it was quoted.
    """
    node = doc.get("on", doc.get(True))
    if isinstance(node, str):
        return {node}
    if isinstance(node, list):
        return {str(e) for e in node}
    if isinstance(node, dict):
        return {str(k) for k in node}
    return set()


def jobs(doc: dict) -> list[tuple[str, dict]]:
    """(name, node) for every job. A non-mapping `jobs:` yields nothing."""
    node = doc.get("jobs")
    if not isinstance(node, dict):
        return []
    return [(str(k), v) for k, v in node.items() if isinstance(v, dict)]


def selector(node) -> str:
    """Render a `runs-on:` node back to one comparable string.

    The list and mapping forms are rendered rather than flattened so that a
    `runs-on: [self-hosted, some-pool]` fails the membership test as ONE finding
    naming the whole selector, instead of one confusing finding per label.
    """
    if isinstance(node, str):
        return node.strip()
    if isinstance(node, list):
        return "[" + ", ".join(selector(v) for v in node) + "]"
    if isinstance(node, dict):
        return "{" + ", ".join(f"{k}: {selector(v)}" for k, v in node.items()) + "}"
    return str(node)


def report(name: str, errors: list[str], ok_msg: str) -> int:
    if errors:
        print(f"{name}: {len(errors)} finding(s)", file=sys.stderr)
        for e in errors:
            print(f"  {e}", file=sys.stderr)
        return 1
    print(f"{name}: {ok_msg}")
    return 0


# --------------------------------------------------------------------------
# runners


def check_runners() -> int:
    errors: list[str] = []
    for path in workflows():
        doc = load(path)
        trigger = events(doc)

        # pull_request_target runs with the BASE repo's secrets against the
        # HEAD's code. There is no configuration of it that is safe here, so it
        # is refused outright rather than conditioned.
        if "pull_request_target" in trigger:
            errors.append(f"{path.name}: pull_request_target is forbidden")

        # PR-REACHABLE, not just pull_request-triggered. Every heavy workflow in
        # this repo is `workflow_call`-only and reached from ci.yml, whose sole
        # trigger IS pull_request -- and a called workflow inherits the caller's
        # event payload, so `github.event.pull_request.head.repo.fork` is
        # populated inside it. A check that only looked for a literal
        # `pull_request:` trigger would therefore pass every single one of them
        # while checking nothing, which is precisely the vacuous-gate shape this
        # repo keeps re-learning.
        pr_reachable = bool(trigger & {"pull_request", "workflow_call"})

        wf_jobs = jobs(doc)
        if not wf_jobs:
            if pr_reachable:
                errors.append(f"{path.name}: PR-reachable workflow declares no jobs")
            continue
        for job, node in wf_jobs:
            # A `uses:` job is a call into another workflow, which carries its
            # own runs-on and is checked as its own file. It owes no runner.
            if "uses" in node:
                continue
            if "runs-on" not in node:
                # Only a PR-reachable job OWES a runner declaration here: that is
                # the trust question. A schedule-only job without one is invalid
                # to GitHub itself and is not this check's business.
                if pr_reachable:
                    errors.append(
                        f"{path.name}:{job} is PR-reachable and declares no runs-on"
                    )
                continue
            runner = selector(node["runs-on"])
            approved = SELF_HOSTED_ALLOWED and runner == APPROVED_SELECTOR
            if approved or HOSTED.fullmatch(runner):
                continue
            if pr_reachable:
                errors.append(
                    f"{path.name}:{job} has runs-on: {runner} -- must be "
                    "GitHub-hosted or the approved vars.POOL selector "
                    "(see APPROVED_SELECTOR in ci/linter/workflow_policy.py)"
                )
                continue
            # NOT PR-reachable, so there is no fork-trust question to answer --
            # but the membership test still runs, because nothing else in the
            # toolchain checks these labels at all.
            #
            # actionlint validates runner labels only for a LITERAL `runs-on`.
            # Every self-hosted selector in this repo is a `fromJSON(...)`
            # ternary, so actionlint goes QUIET on all of them regardless of
            # what .github/actionlint.yaml declares -- and silence reads exactly
            # like a pass. The exact-string membership test above is what
            # actually catches a mistyped pool label, so skipping it for
            # schedule-only workflows left bump.yml and ci-deep.yml (six
            # selectors) with no label checking anywhere. Measured 2026-08-02:
            # `builder` -> `misspelled-pool` in build-test.yml was reported, the
            # same edit in bump.yml and ci-deep.yml was silent on both this
            # check and actionlint.
            #
            # A typo here does not fail at lint time or at dispatch time. It
            # fails as a queued job that never picks up a runner, on a weekly
            # schedule nobody is watching.
            errors.append(
                f"{path.name}:{job} has runs-on: {runner} -- not the approved "
                "selector. This workflow is not PR-reachable, so the finding is "
                "about selector shape, not fork trust "
                "(see APPROVED_SELECTOR in ci/linter/workflow_policy.py)"
            )
    return report(
        "lint-ci-runners",
        errors,
        "no pull_request_target; every runs-on is hosted or the vars.POOL selector",
    )


# --------------------------------------------------------------------------
# ports


def _body(node: dict) -> str:
    """A job node re-serialised, for the substring questions asked below.

    The job SPLIT is structural (see jobs()); only the "does this job mention
    the driver / --port" questions are textual, and those are asked of this
    normalised dump rather than of the file. Two consequences, both wanted: a
    comment can no longer hide a job from the split -- `runtime: # note` used
    to yield ZERO jobs and a cheerful "no runtime-bearing jobs" -- and a port
    mentioned only in a comment no longer counts as a declaration.
    """
    dumped = yaml.safe_dump(node, default_flow_style=False, sort_keys=False)
    # Drop shell comments and non-binding invocations before the substring
    # questions are asked (see NON_BINDING_RE). Prose that merely NAMES the
    # driver must not make a job runtime-bearing: this repo's validation job
    # discusses ci/tools/test_runtime.py in a comment and only ever runs
    # py_compile over it, and counting that as a bind demands a port band for
    # a syntax check. Stripping is the safe direction -- it can only ever make
    # this checker ask for less, never approve a real binder it cannot see,
    # because a real binder is not written inside a comment.
    # Split on the ESCAPED newlines too. safe_dump folds a multi-line `run:`
    # into one quoted scalar containing literal "\n", so a naive per-dumped-line
    # strip would cut at the first '#' and discard every real command after it
    # -- including the `--port $TEST_BASE_PORT` that proves a job is wired.
    # Verified on build-test.yml:prove, whose fencing step is exactly that
    # shape. Fail direction matters: losing real text here would make a
    # misconfigured job look clean.
    kept = []
    for line in re.split(r"\\n|\n", dumped):
        code = line.split("#", 1)[0]
        if NON_BINDING_RE.search(code):
            continue
        kept.append(code)
    return "\n".join(kept)


def _steps(node: dict) -> list[str]:
    """Each step's `run:` text, in declaration order. Non-run steps keep their
    slot as an empty string so an index comparison stays an ORDER comparison."""
    out: list[str] = []
    for step in node.get("steps") or []:
        if not isinstance(step, dict):
            out.append("")
            continue
        run = step.get("run")
        out.append(run if isinstance(run, str) else "")
    return out


def _order_finding(where: str, node: dict) -> str | None:
    """A band verifier that runs after something has already bound the band.

    The verify step is not a property of the job, it is a property of a
    POSITION: it can only speak for the steps below it. `build-test.yml` shipped
    it between `prove` and the runtime suite, which reads as guarded and left
    the first binder unguarded -- the failure max-port.sh exists to name still
    arrived inside `prove` as a bind error or a timeout with no cause attached.
    Only jobs that already carry the verifier are checked here; whether a
    binding job must carry one at all is the declaration check above.
    """
    runs = _steps(node)
    verify = next((i for i, r in enumerate(runs) if BAND_VERIFIER in r), None)
    if verify is None:
        return None
    first_bind = next((i for i, r in enumerate(runs) if BINDER_RE.search(r)), None)
    if first_bind is None or first_bind > verify:
        return None
    # Same step: a multi-line `run:` block may legitimately verify and then bind.
    # Index order cannot separate those, so fall back to position within the text.
    if first_bind == verify:
        run = runs[verify]
        # Bound to a local so the None case is handled rather than assumed.
        # first_bind == verify means BINDER_RE already matched this step, so
        # `bind` cannot be None in practice -- but calling .start() straight off
        # the search result makes that an invariant mypy cannot see, and a
        # future edit to BINDER_RE would turn it into an AttributeError
        # traceback inside a linter, i.e. exit 2 "could not run" for what is
        # really a clean step.
        bind = BINDER_RE.search(run)
        if bind is None or run.index(BAND_VERIFIER) < bind.start():
            return None
        return (
            f"{where} binds the band earlier in the same step than it runs "
            f"{BAND_VERIFIER} (step {verify + 1}) -- verify first, then bind"
        )
    return (
        f"{where} runs {BAND_VERIFIER} at step {verify + 1}, after step "
        f"{first_bind + 1} has already bound the band -- the verifier only "
        "guards the steps below it, so move it above the FIRST binder"
    )


# One 64-port band; a step that runs the suite with --shards N owns N of them.
BAND_WIDTH = 64
SHARDS_RE = re.compile(r"--shards(?:\s+|=)(\S+)")


def _odd_bases(path: pathlib.Path) -> list[str]:
    """Each TEST_BASE_PORT that bash arithmetic reads as another number than YAML does.

    A leading zero is octal there and an underscore an error. The loaded
    document no longer has the spelling, so this reads the nodes.
    """
    found = set()
    stack = [yaml.compose(path.read_text(encoding="utf-8"))]
    seen = set()
    while stack:
        node = stack.pop()
        if id(node) in seen or not isinstance(node, yaml.CollectionNode):
            continue
        seen.add(id(node))
        for item in node.value:
            pair = item if isinstance(item, tuple) else (None, item)
            stack += [part for part in pair if part is not None]
            if (pair[0] is not None and pair[0].value == "TEST_BASE_PORT"
                    and re.fullmatch(r"0[0-9_]+|[0-9]+_[0-9_]*", str(pair[1].value))):
                found.add((pair[1].start_mark.line + 1, pair[1].value))
    return [f"{path.name}:{line} spells TEST_BASE_PORT {value}, which bash arithmetic "
            "does not read as that number" for line, value in sorted(found)]


def _step_base(step: dict, job_base: int | None) -> int | None:
    env = step.get("env")
    if not isinstance(env, dict) or "TEST_BASE_PORT" not in env:
        return job_base
    value = str(env["TEST_BASE_PORT"])
    return int(value) if value.isdigit() else None


def _nginx_ports(node: dict) -> list[tuple[str | None, int | None]]:
    """(TEST_NGINX_PORT, TEST_BASE_PORT) in force, per step with prove or a port."""
    env = node.get("env")
    job_env = env if isinstance(env, dict) else {}
    job_base = _step_base(node, None)
    values = []
    for step in node.get("steps") or []:
        if not isinstance(step, dict):
            continue
        env = step.get("env")
        step_env = env if isinstance(env, dict) else {}
        run = str(step.get("run") or "")
        # A step that names the port is judged however it spells prove.
        if ("TEST_NGINX_PORT" not in step_env
                and not PROVE_RE.search(re.sub(r"(?m)^\s*#.*", "", run))):
            continue
        port = step_env.get("TEST_NGINX_PORT", job_env.get("TEST_NGINX_PORT"))
        values.append((None if port is None else str(port), _step_base(step, job_base)))
    return values


def _job_bands(where: str, node: dict) -> tuple[dict[int, int], list[str]]:
    """{base: group count} of one job, and what is wrong with its sharded bands."""
    env = node.get("env")
    value = str(env.get("TEST_BASE_PORT", "")) if isinstance(env, dict) else ""
    job_base = int(value) if value.isdigit() else None
    groups = {job_base: 1} if job_base is not None else {}
    runs: dict[int, list[str]] = {}
    errors = []
    for step in node.get("steps") or []:
        if not isinstance(step, dict):
            continue
        base = _step_base(step, job_base)
        run = step.get("run")
        code = re.sub(r"(?m)(^|\s)#.*", "", run) if isinstance(run, str) else ""
        # The gate step repeats --shards but binds nothing.
        # The shell joins a line that ends in a backslash with the next one.
        joined = code.replace("\\\n", "")
        counts = SHARDS_RE.findall(joined) if RUNTIME_DRIVER in joined else []
        if counts and (base is None or not all(c.strip("\"'").isdigit() for c in counts)):
            errors.append(f"{where} runs --shards without a literal count and "
                          "a literal TEST_BASE_PORT, so its band has no known width")
            continue
        if base is None:
            continue
        groups[base] = max([groups.get(base, 1), *(int(c.strip("\"'")) for c in counts)])
        runs.setdefault(base, []).append(code)
    for base, count in groups.items():
        if count < 2:
            continue
        width = BAND_WIDTH * count
        sweep = re.compile(r'seq "\$TEST_BASE_PORT" \$\(\(TEST_BASE_PORT \+ '
                           + str(width - 1) + r'\)\)')
        if not any(sweep.search(code) and "fuser" in code for code in runs.get(base, [])):
            errors.append(f"{where} runs {count} groups from {base} but no step sweeps "
                          f"all {width} ports (TEST_BASE_PORT + {width - 1}) with fuser")
        verify = re.compile(re.escape(BAND_VERIFIER) + rf' "\$TEST_BASE_PORT" {width}\b')
        text = "\n".join(line for code in runs.get(base, [])
                         for line in code.splitlines() if not NON_BINDING_RE.search(line))
        checked, bound = verify.search(text), BINDER_RE.search(text)
        if not checked or (bound and bound.start() < checked.start()):
            errors.append(f"{where} runs {count} groups from {base} but never runs "
                          f'{BAND_VERIFIER} "$TEST_BASE_PORT" {width} before the '
                          "first binder of that band")
    return groups, errors


def port_bands() -> list[tuple[str, int, int]]:
    """[("file:job", base, width)] of every band the workflows declare."""
    result = []
    for path in workflows():
        for job, node in jobs(load(path)):
            groups, _ = _job_bands(f"{path.name}:{job}", node)
            result += [(f"{path.name}:{job}", base, BAND_WIDTH * count)
                       for base, count in groups.items()]
    return result


def check_ports() -> int:
    errors: list[str] = []
    bands: list[tuple[int, int, str]] = []  # (first, last, "file:job")
    banded = 0

    for path in workflows():
        doc = load(path)
        errors += _odd_bases(path)
        for job, node in jobs(doc):
            body = _body(node)
            declared = re.search(r"(?m)^\s*TEST_BASE_PORT:\s*[\"']?(\d+)", body)
            starts_runtime = RUNTIME_DRIVER in body
            binds_band = BINDER_RE.search(body) is not None
            where = f"{path.name}:{job}"

            order = _order_finding(where, node)
            if order:
                errors.append(order)

            # THE CHECK THAT MATTERS MOST. A new runtime-bearing job added later
            # with no band is invisible to the uniqueness check below (it
            # declares nothing to collide), silently takes the driver's default
            # --port, and reintroduces exactly the cross-job collision the bands
            # exist to prevent: two jobs pinned to the same runner, disjoint
            # concurrency groups, nothing serialising them, both binding 18880.
            # Any BINDER (not just the runtime driver) owes this declaration --
            # `prove` and coverage.sh are binders too (see BINDERS above), and a
            # job whose only binder is `prove` was exempt here while still being
            # treated as a binder by the ordering check. That gap is a live
            # negative-control failure downstream: deleting a prove-only job's
            # band left this check GREEN.
            if binds_band and not declared:
                errors.append(
                    f"{where} binds a port (via "
                    f"{RUNTIME_DRIVER if starts_runtime else 'prove/coverage.sh'}) "
                    "without declaring TEST_BASE_PORT -- it would take the "
                    "default port and collide with any other runtime job on "
                    "the same runner"
                )
                continue

            if not declared:
                continue

            groups, band_errors = _job_bands(where, node)
            errors += band_errors
            banded += 1
            for base, count in groups.items():
                last = base + BAND_WIDTH * count - 1
                for first, end, other in bands:
                    if base <= end and first <= last:
                        errors.append(
                            f"{where} and {other} both claim TEST_BASE_PORT "
                            f"ports {max(base, first)}..{min(last, end)} -- bands "
                            "must be disjoint across ALL workflows"
                        )
                bands.append((base, last, where))

            # The same requirement for a `prove` binder. Test::Nginx reads
            # TEST_NGINX_PORT and knows nothing about TEST_BASE_PORT, so a job
            # can declare a unique band, satisfy every check above, and still
            # bind 1984. Distinct from the driver case only in which variable
            # carries the value: there it is an argument, here an env var.
            if PROVE_RE.search(body):
                # Every prove step is judged: its own env wins over the job
                # env, and a step with neither binds the 1984 default.
                values = _nginx_ports(node)
                # Either spelling is correct: an expression referring to the
                # band, or the literal band value. What matters is that the
                # number prove binds is the one this job declared -- a
                # TEST_NGINX_PORT naming some OTHER port is the same defect as
                # not setting it at all.
                wired = all(
                    value is not None and (
                        "TEST_BASE_PORT" in value
                        or value.strip() in ({str(base)} if base else {str(b) for b in groups}))
                    for value, base in values
                )
                # RETARGET (adoption step 32): TEST_NGINX_RANDOMIZE is the one
                # case where a runtime-bearing job legitimately does NOT bind
                # its declared band, and this repo's prove job uses it. It is
                # what makes `prove -jN` safe: Test::Nginx's Util.pm
                # gen_rand_port picks a port PER PARALLEL JOB and binds only
                # ports it has proved free, so pinning TEST_NGINX_PORT would
                # re-share the resource the randomization just separated and
                # reintroduce the collision the bands exist to prevent. The
                # band is still declared and still fenced (build-test.yml:prove
                # holds every sibling band while it runs), which is what
                # reserves this job's territory on the shared runner.
                #
                # Carried over from ci/tools/lint-ci-ports.sh, which had this
                # exemption; the skeleton's checker does not, because the
                # skeleton's prove job does not randomize.
                if re.search(r"(?m)^\s*TEST_NGINX_RANDOMIZE:", body):
                    wired = True
                if not wired:
                    errors.append(
                        f"{where} declares TEST_BASE_PORT but never passes it "
                        "to prove as TEST_NGINX_PORT -- Test::Nginx does not "
                        "read TEST_BASE_PORT, so it would bind its 1984 "
                        "default anyway"
                    )

            # A declared band that is not passed through is decoration: the
            # driver still binds its default.
            if starts_runtime and "--port" not in body:
                errors.append(
                    f"{where} declares TEST_BASE_PORT but never passes --port; "
                    "the driver would bind its default anyway"
                )
            if starts_runtime and "TEST_BASE_PORT" not in body.split("--port")[-1][:40]:
                errors.append(
                    f"{where} passes --port with something other than "
                    "$TEST_BASE_PORT -- the declaration and the bind must be "
                    "the same value or they drift"
                )

    return report(
        "lint-ci-ports",
        errors,
        f"{banded} runtime job(s), all with distinct port bands"
        if banded
        else "no runtime-bearing jobs",
    )


# --------------------------------------------------------------------------
# docs


TECHNICAL_README = "docs/technical-readme.md"
CI_GUIDE = ".github/CI.md"
# A path under one of these four directories. The lookbehind skips URLs and
# longer paths; a leading ./ or ../ (a markdown link from docs/) is allowed.
REPO_PATH_PREFIX = r"(?:\.{1,2}/)*((?:\.github/workflows|src|ci|docs)/"
NAMED_PATH = re.compile(rf"(?<![\w./+-]){REPO_PATH_PREFIX}[\w.*/{{}}<>+-]+)")
CODE_SPAN_PATH = re.compile(rf"`{REPO_PATH_PREFIX}[^`\n]+)`")
INLINE_CODE = re.compile(r"(?<!`)(?P<inline_ticks>`+)(?!`)[^\n]*?(?<!`)(?P=inline_ticks)(?!`)")
# Match the earliest enclosure so delimiters in a comment cannot open a
# fence, and comment markers in code stay literal.
MARKDOWN_ENCLOSURE = re.compile(
    r"^ {0,3}(?:(?P<ticks>`{3,})(?!`)[^`\n]*|(?P<tildes>~{3,})(?!~)[^\n]*)\n"
    r"[\s\S]*?(?:^ {0,3}(?(ticks)(?P=ticks)`*|(?P=tildes)~*)[ \t]*$|\Z)"
    rf"|(?P<code>{INLINE_CODE.pattern})|<!--[\s\S]*?(?:-->|\Z)",
    re.MULTILINE,
)
# Source files are also named without their directory.
NAMED_SOURCE = re.compile(r"(?<![\w./-])ngx_http_cache_turbo_\w+\.[ch](?!\w)")
BARE_WORKFLOW_ROW = re.compile(r"^\|[ \t]*`?([\w.+-]+\.ya?ml)`?(?=[ \t|])", re.MULTILINE)
WORKFLOW_TABLE = re.compile(
    r"^\|[ \t]*Workflow(?: and job)?[ \t]*\|[^\n]*\n((?:\|[^\n]*(?:\n|\Z))*)",
    re.MULTILINE,
)
# Match simple relative destinations and discard fragments and titles.
LOCAL_DOC_DESTINATION = r"(<[\w.+-][\w./ ,+\-]*(?:#[^<>\n]*)?>|[\w.+-][\w./,+-]*(?:#[^\s)]*)?)"
LOCAL_DOC_TITLE = r"""(?:[ \t]+(?:"[^"\n]*"|'[^'\n]*'|\([^)\n]*\)))?[ \t]*"""
LOCAL_DOC_LINK = re.compile(
    rf"\[[^\]\n]*\]\({LOCAL_DOC_DESTINATION}{LOCAL_DOC_TITLE}\)"
)
LOCAL_DOC_REFERENCE = re.compile(
    rf"^[ \t]{{0,3}}\[[^\]\n]+\]:[ \t]+{LOCAL_DOC_DESTINATION}{LOCAL_DOC_TITLE}$",
    re.MULTILINE,
)


def visible_markdown(text: str) -> str:
    return MARKDOWN_ENCLOSURE.sub(lambda match: match["code"] or "\n", text)


def requires_directory(target: str) -> bool:
    return target.rsplit("/", 1)[-1] in {"", ".", ".."}


def staged_docs_git(
    *args: str, env: dict[str, str] | None = None, filesystem: bool = False
) -> str:
    try:
        data = subprocess.check_output(["git", "-C", str(ROOT), *args], env=env)
        return os.fsdecode(data) if filesystem else data.decode("utf-8")
    except (OSError, UnicodeError, subprocess.CalledProcessError) as exc:
        raise PolicyError(f"cannot read docs from the Git index: {exc}") from exc


def staged_docs_tree() -> str:
    source = staged_docs_git(
        "rev-parse", "--path-format=absolute", "--git-path", "index", filesystem=True
    ).rstrip("\n")
    try:
        with tempfile.TemporaryDirectory(prefix="cache-turbo-docs-index-") as directory:
            index = pathlib.Path(directory) / "index"
            shutil.copyfile(source, index)
            # Freeze one view for both file inventories and document content.
            env = {**os.environ, "GIT_INDEX_FILE": str(index)}
            return staged_docs_git("write-tree", env=env).strip()
    except OSError as exc:
        raise PolicyError(f"cannot snapshot the Git index for docs: {exc}") from exc


def resolve_staged_path(
    path: pathlib.PurePosixPath,
    indexed_paths: set[pathlib.PurePosixPath],
    indexed_dirs: set[pathlib.PurePosixPath],
    symlinks: dict[pathlib.PurePosixPath, str],
) -> pathlib.PurePosixPath | None:
    root = pathlib.PurePosixPath(".")
    resolved = root
    pending = deque(path.parts)
    followed = 0
    while pending:
        part = pending.popleft()
        if part in {"", "."}:
            continue
        if part == "..":
            if resolved == root:
                return None
            resolved = resolved.parent
            continue
        candidate = resolved / part
        target = symlinks.get(candidate)
        if target is not None:
            if not target or followed == 40:
                return None
            if target.startswith("/"):
                directory_target = requires_directory(target)
                try:
                    target = pathlib.PurePosixPath(target).relative_to(ROOT.resolve()).as_posix()
                except ValueError:
                    return None
                if directory_target:
                    target += "/."
                resolved = root
            pending.extendleft(reversed(target.split("/")))
            followed += 1
            continue
        if candidate not in indexed_paths or (pending and candidate not in indexed_dirs):
            return None
        resolved = candidate
    return resolved


def guide_findings(
    guide: str,
    text: str | None,
    required: set[str],
    workflow_names: set[str],
    sources: set[str],
    path_exists: Callable[[pathlib.PurePosixPath, bool], bool],
) -> list[str]:
    """The guide names every required file, and no file that is gone."""
    if text is None:
        return [f"{guide} is missing"]
    errors: list[str] = []
    markdown = visible_markdown(text.replace("\r\n", "\n"))

    for name in sorted(required):
        # Whole names only: scan.yml is also the end of security-scan.yml.
        prefix = ""
        if name in workflow_names:
            prefix = r"(?:\.github/workflows/)?"
        elif "/" not in name:
            prefix = r"(?:src/)?"
        reference = rf"(?<![\w./+-])(?:\.[.]?/)*{prefix}{re.escape(name)}(?![\w/+-]|\.\w)"
        if not re.search(reference, markdown):
            errors.append(f"{name} is not named in {guide}")

    prose = LOCAL_DOC_REFERENCE.sub("", LOCAL_DOC_LINK.sub("", markdown))
    code_paths = set(CODE_SPAN_PATH.findall(prose))
    prose_paths = {m.rstrip(".") for m in NAMED_PATH.findall(CODE_SPAN_PATH.sub("", prose))}
    for ref in sorted(code_paths | prose_paths):
        # A glob or a placeholder is not the name of one file.
        if not set(ref) & set("*{}<>") and not path_exists(pathlib.PurePosixPath(ref), requires_directory(ref)):
            errors.append(f"{guide} names {ref}, which does not exist")
    root_sources = {name for name in sources if "/" not in name}
    for name in sorted(set(NAMED_SOURCE.findall(prose)) - root_sources):
        errors.append(f"{guide} names {name}, which is not in src/")
    workflow_rows = {
        name for table in WORKFLOW_TABLE.findall(markdown) for name in BARE_WORKFLOW_ROW.findall(table)
    }
    for name in sorted(workflow_rows - workflow_names):
        errors.append(f"{guide} names {name}, which is not in .github/workflows/")
    doc_dir = pathlib.PurePosixPath(guide).parent
    link_text = INLINE_CODE.sub("", markdown)
    local_targets = set(LOCAL_DOC_LINK.findall(link_text)) | set(LOCAL_DOC_REFERENCE.findall(link_text))
    for destination in sorted(local_targets):
        target = destination.strip("<>").partition("#")[0]
        if not path_exists(doc_dir / target, requires_directory(target)):
            errors.append(f"{guide} links to {target}, which does not exist")
    return errors


def check_docs() -> int:
    """Every workflow is documented, and every documented workflow exists.

    The drift this catches is silent in both directions and neither direction
    fails anything else: a workflow added without a row in .github/CI.md is a gate
    nobody knows exists (so nobody notices when it is later removed), and a row or
    badge for a deleted workflow is a dead link and a claim of coverage the repo
    does not have. The technical readme does the same for the source files. Structural facts only -- deliberately NOT exact job counts or
    durations, which are the brittle claims that get a drift check deleted.
    """
    errors: list[str] = []
    path_exists: Callable[[pathlib.PurePosixPath, bool], bool]
    if os.environ.get("LINT_MODE") == "staged":
        tree = staged_docs_tree()
        file_list = staged_docs_git("ls-tree", "-r", "-z", tree, filesystem=True)
        entries = {
            pathlib.PurePosixPath(name): meta.split()[0]
            for entry in file_list.split("\0") if entry
            for meta, name in [entry.split("\t", 1)]
        }
        paths = set(entries)
        indexed_dirs = {parent for path in paths for parent in path.parents}
        if pathlib.PurePosixPath(".github/workflows") not in indexed_dirs:
            raise PolicyError("no staged .github/workflows directory")
        indexed_paths = paths | indexed_dirs
        symlinks = {
            path: staged_docs_git("show", f"{tree}:{path}", filesystem=True)
            for path, mode in entries.items() if mode == "120000"
        }

        def resolve(path: pathlib.PurePosixPath) -> pathlib.PurePosixPath | None:
            return resolve_staged_path(path, indexed_paths, indexed_dirs, symlinks)

        def index_path_exists(path: pathlib.PurePosixPath, directory: bool) -> bool:
            target = resolve(path)
            return target is not None and (not directory or target in indexed_dirs)

        def index_is_file(path: pathlib.PurePosixPath) -> bool:
            target = resolve(path)
            return target is not None and entries.get(target) in {"100644", "100755"}

        def read_staged_doc(name: str) -> str | None:
            path = resolve(pathlib.PurePosixPath(name))
            if path is not None and entries.get(path) in {"100644", "100755"}:
                return staged_docs_git("show", f"{tree}:{path}")
            return None

        names = {
            p.name for p in paths
            if p.parent == pathlib.PurePosixPath(".github/workflows")
            and p.suffix in {".yml", ".yaml"} and index_is_file(p)
        }
        sources = {
            p.name if len(p.parts) == 2 else p.as_posix()
            for p in paths if p.parts[0] == "src" and p.suffix in {".c", ".h"} and index_is_file(p)
        }
        path_exists = index_path_exists
        text = read_staged_doc("README.md")
        guides = {name: read_staged_doc(name) for name in (CI_GUIDE, TECHNICAL_README)}
    else:
        def working_path_exists(path: pathlib.PurePosixPath, directory: bool) -> bool:
            candidate = ROOT / path
            exists = candidate.is_dir() if directory else candidate.exists()
            return exists and candidate.resolve().is_relative_to(ROOT.resolve())

        def working_is_file(path: pathlib.PurePosixPath) -> bool:
            return (ROOT / path).is_file() and working_path_exists(path, False)

        def read_working_doc(name: str) -> str | None:
            if working_is_file(pathlib.PurePosixPath(name)):
                return (ROOT / name).read_text(encoding="utf-8")
            return None

        names = {p.name for p in workflows() if working_is_file(p.relative_to(ROOT))}
        sources = {
            p.name if p.parent == ROOT / "src" else p.relative_to(ROOT).as_posix()
            for p in (ROOT / "src").rglob("*.[ch]") if working_is_file(p.relative_to(ROOT))
        }
        path_exists = working_path_exists
        text = read_working_doc("README.md")
        guides = {name: read_working_doc(name) for name in (CI_GUIDE, TECHNICAL_README)}
    if text is None:
        print("lint-docs-drift: no README.md", file=sys.stderr)
        return 2

    # Only PATH-QUALIFIED references. A bare "ci.yml" in prose could mean any
    # file; ".github/workflows/ci.yml" is unambiguously a claim that this repo
    # has that workflow, which is the claim worth checking.
    for ref in sorted(set(re.findall(r"\.github/workflows/([\w.-]+\.ya?ml)", text))):
        if ref not in names:
            errors.append(
                f"README.md references .github/workflows/{ref}, which does not "
                "exist -- a dead link or a stale badge"
            )
    for guide, required in ((CI_GUIDE, names), (TECHNICAL_README, sources)):
        errors += guide_findings(guide, guides[guide], required, names, sources, path_exists)
    return report(
        "lint-docs-drift",
        errors,
        f"{len(names)} workflow(s) documented in {CI_GUIDE}, {len(sources)} source(s) in {TECHNICAL_README}",
    )


# --------------------------------------------------------------------------
# cadence


def check_cadence() -> int:
    """A `workflow_call` member carries no second entry point of its own.

    `workflow_call` does not suppress a member's own triggers. With `push:` or
    `pull_request:` it runs twice per change, on two concurrency keys that cannot
    cancel each other, and both runs are green. With `schedule:` it runs beside
    CI Deep, outside its verdict, and nobody notices when it is red.
    """
    errors: list[str] = []
    for path in workflows():
        trigger = events(load(path))
        if "workflow_call" not in trigger:
            continue
        for dupe in sorted(trigger - {"workflow_call"}):
            errors.append(
                f"{path.name} is a workflow_call member and also carries "
                f"`{dupe}:` -- let ci.yml or ci-deep.yml call it instead"
            )
    return report(
        "lint-ci-cadence",
        errors,
        "every workflow_call member is started by a caller only",
    )


# --------------------------------------------------------------------------
# secrets


def check_secrets() -> int:
    """A member declares the secrets it needs, by name and typed; no `inherit`.

    `workflow_call: {}` with no `secrets:` stanza is not "this member needs no
    secrets" -- it is "this member can never receive one". An undeclared secret
    is simply not passed, so a member that starts needing a token gets an empty
    string and fails somewhere downstream of the cause: a checkout that 404s, a
    curl that 401s. Nothing says the secret was dropped at the call boundary.

    The stance this enforces is (a) of the two available: every member names the
    secrets it needs with `required: true`, and callers wire them explicitly.
    The rejected alternative is `secrets: inherit` at the caller, which is less
    boilerplate and widens every member's blast radius to the caller's FULL
    secret set -- including the ones that member has no business reading. A
    member's secret surface should be visible at the member.

    `required: true` over `required: false` is the load-bearing half. A false
    (or omitted) `required` restores exactly the silent-empty-string failure
    this check exists to prevent; true makes GitHub refuse to start the call.

    NOTE FOR AN ADOPTER: this repo declares no secrets, and that is the correct
    state for it -- every job is `contents: read` over a public tree. The check
    is therefore VACUOUSLY GREEN here by design, and its value is entirely in
    the moment an adopter adds the first one. It is not a no-op: the caller-side
    half below goes red on `secrets: inherit` and on a secret passed to a member
    that never declared it, both of which are reachable in this repo today.
    """
    errors: list[str] = []
    declared: dict[str, set[str]] = {}

    for path in workflows():
        data = load(path)
        # Same `on:`-spelling quirk events() documents: PyYAML resolves the bare
        # key to True. Only the mapping form can carry a secrets: block.
        node = data.get("on", data.get(True))
        # `workflow_call:` (null) and `workflow_call: {}` are the same workflow
        # to GitHub. Both must register as members, or a caller passing a secret
        # to a null-spelled member reads as "unknown member" and goes unchecked.
        if not isinstance(node, dict) or "workflow_call" not in node:
            continue
        call = node["workflow_call"]
        if call is not None and not isinstance(call, dict):
            raise PolicyError(f"{path.name}: workflow_call is not a mapping")
        secrets = (call or {}).get("secrets") or {}
        if not isinstance(secrets, dict):
            raise PolicyError(f"{path.name}: workflow_call.secrets is not a mapping")
        declared[path.name] = set(secrets)
        for name, spec in sorted(secrets.items()):
            # These two branches must not overlap. An earlier split tested
            # `"required" not in spec` here and the VALUE below, but every spec
            # missing the key yields None from .get(), and `None is not True`,
            # so the value branch decided both cases and deleting this one
            # changed no verdict -- a mutant that survived every fixture. This
            # branch now owns only the not-a-mapping shape, which .get() cannot
            # be asked about at all; the value branch owns every mapping.
            if not isinstance(spec, dict):
                errors.append(
                    f"{path.name} declares secret `{name}` untyped -- give it "
                    "`required: true`, or a member that stops being passed it "
                    "fails on an empty string instead of refusing to start"
                )
            elif spec.get("required") is not True:
                errors.append(
                    f"{path.name} declares secret `{name}` with "
                    # str(): a YAML-facing message must not print Python's
                    # `False` for what the author wrote as `false`.
                    f"`required: {str(spec.get('required')).lower()}` -- use "
                    "`required: true`; "
                    "an optional secret reintroduces the silent empty string"
                )

    # Caller side. `uses: ./.github/workflows/X.yml` with a `secrets:` block.
    for path in workflows():
        for job, spec in (load(path).get("jobs") or {}).items():
            if not isinstance(spec, dict):
                continue
            uses = spec.get("uses")
            if not isinstance(uses, str):
                continue
            passed = spec.get("secrets")
            local = uses.startswith("./.github/workflows/")
            # `inherit` is judged BEFORE the local-member filter, because the
            # blast radius it hands over is worst for the calls this filter used
            # to drop: `owner/repo/.github/workflows/x.yml@ref` sends the
            # caller's entire secret set to ANOTHER REPOSITORY. Everything below
            # this point compares against `declared`, which only knows local
            # members, so the rest of the loop stays local-only.
            if passed == "inherit":
                errors.append(
                    f"{path.name} job `{job}` uses `secrets: inherit` -- name "
                    "the secrets the member needs instead; inherit hands it the "
                    "caller's entire secret set, including ones it never reads"
                )
                continue
            if passed is not None and not isinstance(passed, dict):
                # Shape is judged BEFORE the local-member filter, for the same
                # reason `inherit` is: `secrets:` that is neither a mapping nor
                # `inherit` is a caller GitHub will refuse, and dropping it here
                # because the member happens to live in another repository
                # reports CLEAN over a call that cannot work. The filter below
                # exists only to gate `declared` lookups, which are meaningless
                # for an external member -- it was never meant to gate validity.
                #
                # Without this, a bare string reaching `set(passed)` below is
                # iterated CHARACTER by character, reporting a finding per
                # letter -- red for the wrong reason.
                raise PolicyError(
                    f"{path.name} job `{job}`: `secrets:` is neither a mapping "
                    f"nor `inherit` ({type(passed).__name__})"
                )
            if not local:
                continue
            member = uses.rsplit("/", 1)[-1]
            # The other direction: a member that REQUIRES a secret nobody wires.
            # GitHub refuses to start that call, which is the loud failure
            # `required: true` was chosen for -- but it fails on the first run
            # after merge, and the pairing is checkable here at review time.
            # `inherit` and every non-mapping shape have already been rejected
            # above, so `passed` here is a mapping or None -- None meaning the
            # caller wires nothing, which is exactly what this loop reports.
            supplied = set(passed) if passed is not None else set()
            for name in sorted(declared.get(member, set()) - supplied):
                errors.append(
                    f"{path.name} job `{job}` calls {member}, which requires "
                    f"secret `{name}`, but does not pass it -- GitHub refuses "
                    "to start the call"
                )
            if passed is None:
                continue
            if member not in declared:
                # Not our business here: `docs`/`cadence` cover missing members.
                continue
            for name in sorted(set(passed) - declared[member]):
                errors.append(
                    f"{path.name} job `{job}` passes secret `{name}` to "
                    f"{member}, which does not declare it -- it is silently "
                    "dropped at the call boundary"
                )

    total = sum(len(v) for v in declared.values())
    return report(
        "lint-ci-secrets",
        errors,
        f"{len(declared)} workflow_call member(s), {total} typed secret(s), no inherit",
    )


# --------------------------------------------------------------------------
# home

# A pool slot can have its home directory read-only or shared with another job,
# so a workflow or composite action that reads or writes ~/.cache, ~/.local or
# the $HOME equivalents fails (or cross-contaminates) on that slot. Caches and
# user-installed tools go under $RUNNER_TEMP instead (see the build-cache action).
HOME_PATH_RE = re.compile(
    r"(?:~|\$HOME|\$\{HOME\}|/home/runner)/\.(?:cache|local)(?![\w-])"
)
COMMENT_RE = re.compile(r"(?:^|\s)#.*$")


def home_files() -> list[pathlib.Path]:
    actions = ROOT / ".github" / "actions"
    found = list(workflows())
    if actions.is_dir():
        found += sorted(
            [*actions.rglob("action.yml"), *actions.rglob("action.yaml")],
            key=lambda p: str(p),
        )
    return found


def check_home() -> int:
    errors: list[str] = []
    files = home_files()
    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise PolicyError(f"{path.name}: unreadable: {exc}") from exc
        for n, line in enumerate(text.splitlines(), 1):
            code = COMMENT_RE.sub("", line)
            m = HOME_PATH_RE.search(code)
            if m:
                errors.append(
                    f"{path.relative_to(ROOT)}:{n}: `{m.group(0)}` -- use a path "
                    "under $RUNNER_TEMP, not the runner home directory"
                )
    return report(
        "lint-ci-home",
        errors,
        f"{len(files)} workflow/action file(s), no runner-home cache or tool path",
    )


def check_inputs() -> int:
    """A number from `workflow_dispatch` reaches a member through fromJSON().

    GitHub hands the inputs of a manual run over as strings, `type: number`
    included. A member that declares the input as a number then refuses to
    start: the run shows no job and no log for that call.

    One shape only, a single fromJSON() around the whole value, also where an
    input is just a condition: an expression is not worth parsing here.
    """
    errors: list[str] = []
    numbers: dict[str, set[str]] = {}

    for path in workflows():
        node = (data := load(path)).get("on", data.get(True))
        call = node.get("workflow_call") if isinstance(node, dict) else None
        inputs = call.get("inputs") if isinstance(call, dict) else None
        numbers[path.name] = {
            name
            for name, spec in (inputs or {}).items()
            if isinstance(spec, dict) and spec.get("type") == "number"
        }

    for path in workflows():
        data = load(path)
        if "workflow_dispatch" not in events(data):
            continue
        for job, spec in jobs(data):
            uses = spec.get("uses")
            if not isinstance(uses, str) or not uses.startswith("./"):
                continue
            passed = spec.get("with") or {}
            for name in sorted(
                numbers.get(uses.rsplit("/", 1)[1], set()) & set(passed)
            ):
                value = str(passed[name])
                wrapped = re.fullmatch(r"\$\{\{\s*fromJSON\([^()]*\)\s*\}\}", value)
                if re.search(r"\binputs\b", value) and not wrapped:
                    errors.append(
                        f"{path.name} job `{job}` passes `{name}` as text -- "
                        "wrap the whole expression in fromJSON()"
                    )

    return report(
        "lint-ci-inputs", errors, "every number of a manual run goes through fromJSON"
    )


COMMANDS = {
    "runners": check_runners,
    "ports": check_ports,
    "docs": check_docs,
    "cadence": check_cadence,
    "secrets": check_secrets,
    "inputs": check_inputs,
    "home": check_home,
}


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] not in COMMANDS:
        print(f"usage: {argv[0]} {{{'|'.join(COMMANDS)}}}", file=sys.stderr)
        return 2
    staged_docs = argv[1] == "docs" and os.environ.get("LINT_MODE") == "staged"
    if not staged_docs and not WORKFLOWS.is_dir():
        print(f"no {WORKFLOWS} -- wrong tree?", file=sys.stderr)
        return 2
    try:
        return COMMANDS[argv[1]]()
    except PolicyError as exc:
        # 2, not 1: the check did not RUN. A workflow this file cannot parse is
        # also a workflow GitHub may read differently, so reporting "clean" or
        # even "findings" over the rest of the tree would be a claim the run
        # cannot support.
        print(f"workflow_policy: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
