"""The serial group of serial_group.py stays complete and in use."""

from __future__ import annotations

import ast
import os
import re
import shlex
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest
import yaml
from serial_group import FIXED, PARALLEL, SERIAL, serial_key

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parents[1]
SKIPPED = ("serial_group.py", "test_serial_group.py")
# Signals, process groups, fork, port binds, directory changes, upper time limits.
SHARED = re.compile(
    r"killpg|os\.kill\(|send_signal|start_new_session|setpgrp|os\.setsid|os\.fork\b"
    r"|signal\.signal\(|\.bind\(|os\.chdir\(|assertLess(?:Equal)?\((?:time\.monotonic|elapsed)"
    r"|^\s*assert (?:time\.monotonic\(\)[^<>]*|elapsed )<"
)


# A bind that does not take a literal port 0.
FIXED_BIND = re.compile(r"\.bind\((?!\(\s*[^,()]+,\s*0\s*\)\))")


def unit_counts(name, text, pattern=SHARED):
    """Matching lines of one file as {"file::unit" or "file": count}."""
    spans = []
    for node in ast.parse(text).body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            first = min(item.lineno for item in [node, *node.decorator_list])
            spans.append((first, node.end_lineno, f"{name}::{node.name}"))
    counts = Counter()
    for number, line in enumerate(text.splitlines(), 1):
        if pattern.search(line):
            counts[next((key for first, last, key in spans if first <= number <= last), name)] += 1
    return counts


def unreviewed(sources, parallel=PARALLEL, fixed=FIXED):
    """Problems for {filename: source}; empty when every match is accounted for."""
    problems = []
    for name, text in sorted(sources.items()):
        if name in SERIAL or name in SKIPPED:
            continue
        counts = unit_counts(name, text)
        units = set(counts) | {key for key in parallel if key.partition("::")[0] == name}
        for key in sorted(units - set(SERIAL)):
            listed = parallel.get(key, (0, ""))[0]
            if counts[key] != listed:
                problems.append(
                    f"{key}: {counts[key]} lines signal, bind, chdir or time, {listed} listed")
        # The count above stays the same when port 0 becomes a fixed port.
        binds = unit_counts(name, text, FIXED_BIND)
        units = set(binds) | {key for key in fixed if key.partition("::")[0] == name}
        for key in sorted(units - set(SERIAL)):
            listed = fixed.get(key, (0, ""))[0]
            if binds[key] != listed:
                problems.append(
                    f"{key}: {binds[key]} lines bind something other than port 0, {listed} listed")
    return problems


def test_every_shared_resource_use_is_listed():
    sources = {path.name: path.read_text(encoding="utf-8") for path in TESTS.glob("*.py")}
    assert not unreviewed(sources), (
        "add the file or class to SERIAL in ci/tests/serial_group.py, or after a look "
        "update its PARALLEL count and reason: " + "; ".join(unreviewed(sources))
    )


def test_a_new_signalling_file_is_reported():
    assert unreviewed({"test_new.py": "os.killpg(pid, 9)\n"})
    assert unreviewed({"test_new.py": "sock.bind(('127.0.0.1', 8080))\n"})
    assert not unreviewed({"test_new.py": "assert 1\n"})


def test_a_line_that_leaves_the_serial_class_is_reported():
    name = "test_precommit_tests.py"
    serial = "class AreaShards:\n    def test_one(self):\n        os.killpg(1, 9)\n"
    other = "class Other:\n    def test_two(self):\n        os.killpg(1, 9)\n"
    listed = {f"{name}::Other": (1, "why")}
    assert not unreviewed({name: serial + other}, listed)
    moved = "class AreaShards:\n    pass\n" + other + serial.replace("AreaShards", "Moved")
    assert unreviewed({name: moved}, listed)
    # A listed unit that lost its line is reported too.
    assert unreviewed({name: serial}, listed)


def test_an_exempt_bind_that_takes_a_fixed_port_is_reported():
    # The line count per unit stays the same, only the port changes.
    name = "test_new.py"
    listed = {f"{name}::Server": (1, "binds port 0")}
    free = "class Server:\n    def start(self):\n        s.bind(('127.0.0.1', 0))\n"
    assert not unreviewed({name: free}, listed, {})
    for fixed in ("8080", "port", "PORT + 1"):
        planted = free.replace(", 0))", f", {fixed}))")
        assert unreviewed({name: planted}, listed, {}), fixed
    reviewed = {f"{name}::Server": (1, "why")}
    assert not unreviewed({name: free.replace(", 0))", ", port))")}, listed, reviewed)


def test_listed_entries_exist():
    for key, reason in SERIAL.items():
        name, _, classname = key.partition("::")
        tree = ast.parse((TESTS / name).read_text(encoding="utf-8"))
        classes = {node.name for node in tree.body if isinstance(node, ast.ClassDef)}
        assert not classname or classname in classes, key
        assert reason, key
    for key, (count, reason) in [*PARALLEL.items(), *FIXED.items()]:
        assert (TESTS / key.partition("::")[0]).is_file() and count > 0 and reason, key


def test_serial_key():
    assert serial_key("test_precommit_tests.py", "AreaShards")
    assert serial_key("test_guard_lifecycle.py", "GuardLifecycleTests")
    assert serial_key("test_precommit_tests.py", "PortBands") is None
    assert serial_key("test_coverage_parse.py", "") is None


def test_xdist_puts_listed_tests_in_the_serial_group(tmp_path):
    # xdist reads the marker in its own collection hook. A marker added after
    # that hook changes nothing, so look at what a real run does.
    pytest.importorskip("xdist")
    for name in ("test_guard_lifecycle.py", "test_other.py"):
        (tmp_path / name).write_text("def test_one():\n    pass\n", encoding="utf-8")
    command = [sys.executable, "-m", "pytest", "-v", "-n2", "--dist=loadgroup",
               "-p", "ci.tests.serial_group", "-p", "no:cacheprovider",
               "--rootdir", str(tmp_path), str(tmp_path)]
    run = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True,
                         timeout=120, env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert run.returncode == 0, run.stdout + run.stderr
    assert "test_guard_lifecycle.py::test_one@serial" in run.stdout, run.stdout
    assert "test_other.py::test_one@" not in run.stdout, run.stdout


def test_workflow_keeps_the_serial_group_on_one_worker():
    # Without the plugin or --dist=loadgroup the group is ignored without a word.
    # Without --max-worker-restart=0 a crashed worker can hang a loadgroup run.
    jobs = yaml.safe_load((ROOT / ".github/workflows/lint.yml").read_text(encoding="utf-8"))["jobs"]
    command, = [step["run"] for step in jobs["tooling-tests"]["steps"]
                if " -m pytest " in step.get("run", "")]
    needed = {"-n4", "--dist=loadgroup", "--max-worker-restart=0", "ci.tests.serial_group"}
    assert needed <= set(shlex.split(command, comments=True))
