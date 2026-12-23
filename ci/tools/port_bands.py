#!/usr/bin/env python3
"""The test port bands the workflows declare, read without PyYAML.

A step that runs the suite with --shards N owns N bands of BAND_WIDTH ports,
one behind the other, starting at its TEST_BASE_PORT (step env, else job env).
A TEST_BASE_PORT that is not a number gives no band.

    port_bands.py FILE...    print "file <TAB> line <TAB> width" for every line
                             that declares a TEST_BASE_PORT or adds to one
"""

import re
import sys
from pathlib import Path

BAND_WIDTH = 64
DRIVER = "ci/tools/test_runtime.py"
# An env key, in block or flow style. "$TEST_BASE_PORT:" in a script is not one.
_DECLARED = re.compile(
    r"(?m)(?:^[ \t]*(?:-[ \t]+)?|[{,][ \t]*)TEST_BASE_PORT:[ \t]*"
    r"(\$\{\{.*?\}\}|[^,}\n]*)")
_ADDED = re.compile(r"TEST_BASE_PORT\s*\+")
_SHARDS = re.compile(r"--shards(?:\s+|=)[\"']?(\d+)")
_KEY = re.compile(r"\s*[\"']?([A-Za-z0-9_-]+)[\"']?:$")


def _jobs(text):
    """Yield (name, lines outside steps, [lines of each step]) for every job.

    A line is (number, text). The depths are those the file itself uses.
    """
    job = job_depth = key_depth = item_depth = None
    outer, steps, inside, in_jobs = [], [], False, False
    for number, raw in enumerate(text.splitlines(), 1):
        line = re.sub(r"(^|\s)#.*", "", raw).rstrip()
        if not line:
            continue
        body = line.lstrip(" ")
        depth = len(line) - len(body)
        if depth == 0:
            if job:
                yield job, outer, steps
            job, job_depth, in_jobs = None, None, line == "jobs:"
            continue
        if not in_jobs:
            continue
        job_depth = depth if job_depth is None else job_depth
        if depth == job_depth and _KEY.match(line):
            if job:
                yield job, outer, steps
            job, outer, steps, inside = _KEY.match(line).group(1), [], [], False
            key_depth = None
        elif job:
            key_depth = depth if key_depth is None else key_depth
            item = body.startswith("- ")
            if depth == key_depth and not item:
                inside, item_depth = body == "steps:", None
                outer.append((number, line))
            elif inside and item and item_depth in (None, depth):
                item_depth = depth
                steps.append([(number, line)])
            elif inside and steps:
                steps[-1].append((number, line))
            else:
                outer.append((number, line))
    if job:
        yield job, outer, steps


def _base(body, fallback):
    """The literal TEST_BASE_PORT of body, fallback if it declares none."""
    found = _DECLARED.search(body)
    if not found:
        return fallback
    value = re.fullmatch(r"[\"']?(\d+)[\"']?", found.group(1).strip())
    return int(value.group(1)) if value else None


def _read(text):
    """({(job, base): groups}, [(line number, job, base)]) of one workflow."""
    found, lines = {}, []

    def note(job, part, base):
        for number, line in part:
            if _DECLARED.search(line) or _ADDED.search(line):
                lines.append((number, job, base))

    for job, outer, steps in _jobs(text):
        common = _base("\n".join(line for _, line in outer), None)
        note(job, outer, common)
        if common is not None:
            found[job, common] = 1
        for step in steps:
            body = "\n".join(line for _, line in step)
            base = _base(body, common)
            note(job, step, base)
            if base is None:
                continue
            # The gate step repeats --shards but binds nothing.
            # The shell joins a line that ends in a backslash with the next one.
            joined = body.replace("\\\n", "")
            counts = _SHARDS.findall(joined) if DRIVER in joined else []
            groups = max(map(int, counts), default=1)
            found[job, base] = max(found.get((job, base), 1), groups)
    return found, lines


def bands(text):
    """[(job, base, width)] of one workflow, each (job, base) once."""
    return [(job, base, BAND_WIDTH * groups)
            for (job, base), groups in _read(text)[0].items()]


def line_widths(text):
    """{line number: width of the band that line declares or adds to}."""
    found, lines = _read(text)
    return {number: BAND_WIDTH * found[job, base]
            for number, job, base in lines if (job, base) in found}


def workflow_bands(paths):
    """[(path, job, base, width)] over several workflow files."""
    return [(str(path), *band) for path in paths
            for band in bands(Path(path).read_text(encoding="utf-8"))]


if __name__ == "__main__":
    for path in sys.argv[1:]:
        for row in line_widths(Path(path).read_text(encoding="utf-8")).items():
            print(path, *row, sep="\t")
