#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Select PR checks from the tested merge commit diff and publish GitHub job outputs.

Uses EVENT_NAME, BASE_SHA, HEAD_SHA, GITHUB_SHA and GITHUB_OUTPUT. Manual CI
dispatch selects every lane. Unmapped paths and failed diffs return nonzero without
publishing a partial decision. Extend impact_for_path when adding consumers.
"""

import argparse
import os
import re
import subprocess
import sys

FLAGS = frozenset({"asan", "build", "code", "fuzz", "testkit", "width", "lifetime", "stats"})
# Only the stats-scrapers job consumes the captures, the harness and its configs.
NO_STATS = FLAGS - {"stats"}
STATS_CODE = frozenset({"code", "stats"})
RUNTIME = frozenset({"asan", "build", "code", "width"})
TESTKIT = frozenset({"code", "testkit", "width"})
STATIC_CODE = frozenset({"code"})
FUZZ_SMOKE = frozenset({"code", "fuzz", "width"})
EXACT_IMPACT = {
    b"config": FLAGS,
    b".gitattributes": FLAGS,
    b".github/versions.env": FLAGS,
    b"ci/tests/stats-contract.json": FLAGS,
    # CI policy files: the gate requires every lane when they change.
    b"ci/tools/ci_impact.py": FLAGS,
    b"ci/tools/ci-gate-verdict.py": FLAGS,
    b"ci/tools/stats_scrapers.py": STATS_CODE,
    b"ci/tests/test_stats_scrapers.py": STATS_CODE,
    # Top-level ci/tests/*.py is Static-only (pytest glob) except the runtime
    # consumers below: Build&Test runs the outage-log test, Static's testkit
    # step runs the stats ones, and the outage test imports two of them.
    **dict.fromkeys((b"ci/tests/test_backend_outage_log.py", b"ci/tests/test_stats_endpoint.py",
                     b"ci/tests/test_stats_vhost_registry.py",
                     b"ci/tests/test_stats_vhost_cache.py"), NO_STATS),
    # The precommit selector, map and budgets are read only by Static lint
    # and pytest (lint-orphan-tests, lint-fault-gate, test_precommit_tests).
    **dict.fromkeys((b"ci/tools/precommit-test-map.tsv", b"ci/tools/precommit-tests.sh",
                     b"ci/tools/precommit-area-budgets.tsv"), STATIC_CODE),
    b"ci/tools/assert-fixtures.sh": RUNTIME | {"fuzz"},
    b"ci/fuzz/targets.tsv": FUZZ_SMOKE,
    b"ci/tests/unit/check_testkit_contract.sh": TESTKIT,
    **{b"ci/tools/" + name: RUNTIME for name in (
        b"abort_fixture.py", b"ci-hang-guard.sh", b"ci_child_observer.py",
        b"ci_guard_lifecycle.py", b"ci_hang_capture.py", b"hostile_peer.py",
        b"nginx_config.py", b"origin.py", b"test_runtime.py", b"test_runtime_base.py",
    )},
    **{b"ci/tools/" + name: TESTKIT for name in (
        b"testkit-stage.sh", b"testkit-run.sh", b"testkit-scenarios.sh", b"testkit-host-guard.sh",
    )},
    **dict.fromkeys((b".clang-tidy", b".perlcriticrc", b".pre-commit-config.yaml",
                     b".vale.ini", b".yamllint", b".markdownlint-cli2.jsonc",
                     b"ruff.toml", b".github/actionlint.yaml"),
                    STATIC_CODE),
    **dict.fromkeys((b"BENCHMARK.md", b"CHANGES", b"CONTRIBUTING.md", b"LICENSE",
                     b"PERF-PROFILE.md", b"README.md", b"refactor.md", b".gitignore",
                     b".github/pull_request_template.md", b"ci/fuzz/README.md",
                     b"ci/fuzz/regressions/README.md"), frozenset()),
}
# More-specific CI directories precede the shared CI fallback. Other CI
# harness files may be imported by several lanes, so select every consumer.
PREFIX_IMPACT: tuple[tuple[bytes | tuple[bytes, ...], frozenset[str]], ...] = (
    ((b"src/", b".github/workflows/", b".github/actions/", b".github/scripts/"), FLAGS),
    (b"ci/tools/areas/", RUNTIME),
    (b"ci/prober-scenarios/", TESTKIT),
    (b"ci/fuzz/regressions/", FUZZ_SMOKE),
    # Build & Test's unit Makefile also consumes fuzz shims and slicers.
    (b"ci/fuzz/", FUZZ_SMOKE | {"build"}),
    (b"ci/codeql/nginx-lifetime/", frozenset({"code", "lifetime", "width"})),
    ((b"ci/tests/fixtures/stats-capture/", b"ci/tools/stats-scrapers/"), STATS_CODE),
    # Linter scripts are consumed only by Static steps (see consumer evidence).
    (b"ci/linter/", STATIC_CODE),
    (b"ci/", NO_STATS),
    (b"contrib/", STATIC_CODE | {"stats"}),
    ((b".githooks/", b".vale/"), STATIC_CODE),
    (b".github/ISSUE_TEMPLATE/", frozenset()),
)
SHA = re.compile(r"[0-9a-f]{40}")


def impact_for_path(path):
    """Return required inputs for a path, or reject an unclassified input."""
    if path in EXACT_IMPACT:
        return EXACT_IMPACT[path]
    # Top-level ci/tests/*.py only; ci/tests/unit/ and fixtures stay on ci/.
    if path.startswith(b"ci/tests/") and path.endswith(b".py") and b"/" not in path[9:]:
        return STATIC_CODE
    for prefix, impact in PREFIX_IMPACT:
        if path.startswith(prefix):
            return impact
    if path.startswith(b"docs/") and path.endswith(b".md"):
        return frozenset()
    raise ValueError(f"unmapped change {path!r}; map its CI consumers before merging")


def select(event, base, head, merge):
    if event == "workflow_dispatch":
        return FLAGS
    if event != "pull_request" or not all(SHA.fullmatch(sha) for sha in (base, head, merge)):
        raise ValueError("a pull_request needs full base, head and merge commit SHAs")
    # The source branch need not contain a rename made on the base branch.
    # Classify the merged paths that the jobs actually test, and verify that
    # the checkout is the event commit of this PR head on the base branch. The
    # event can name an older base commit than the one GitHub merged onto; the
    # change under test is the difference to the latter.
    checkout = subprocess.check_output(
        ["git", "show", "-s", "--format=%H %P", "HEAD", "--"], text=True
    ).split()
    if (len(checkout) != 3 or checkout[::2] != [merge, head]
            or (checkout[1] != base and subprocess.run(
                ["git", "merge-base", "--is-ancestor", base, checkout[1]],
                check=False).returncode != 0)):
        raise ValueError("checkout is not the event merge of the PR base and head")
    # Do not let rename detection hide the previous location of a consumer.
    diff = subprocess.check_output(
        ["git", "diff", "--name-only", "--no-renames", "-z", checkout[1], merge, "--"]
    )
    selected = set()
    for path in diff.split(b"\0")[:-1]:
        selected.update(impact_for_path(path))
    return selected


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        selected = select(os.getenv("EVENT_NAME", ""), os.getenv("BASE_SHA", ""),
                          os.getenv("HEAD_SHA", ""), os.getenv("GITHUB_SHA", ""))
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            for_flag = (f"{flag}={str(flag in selected).lower()}\n" for flag in sorted(FLAGS))
            output.write("".join(for_flag))
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"CI impact: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
