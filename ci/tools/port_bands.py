#!/usr/bin/env python3
"""The test port bands the workflows declare.

A step that runs the suite with --shards N owns N bands of BAND_WIDTH ports,
one behind the other, starting at its TEST_BASE_PORT (step env, else job env).
A TEST_BASE_PORT that is not a number gives no band. A band nobody can tell from
the file is refused (ValueError): a --shards count that is not a number, or a
port the script sets itself.

    port_bands.py FILE...    print one row for every line of every job, with tabs
                             between file, line, width, base, job and text. Width
                             and base are 0 unless the line declares a
                             TEST_BASE_PORT or adds to one.
"""

import re
import sys
from pathlib import Path

import yaml

BAND_WIDTH = 64
DRIVER = "ci/tools/test_runtime.py"
_ADDED = re.compile(r"TEST_BASE_PORT\s*\+")
_ASSIGNED = re.compile(r"(?<![\w$])TEST_BASE_PORT\+?=")
_COMMENT = re.compile(r"(^|\s)#.*", re.MULTILINE)
# The whole word behind --shards: "1$N" is not the number 1.
_SHARDS = re.compile(r"--shards(?:\s+|=)([\"']?)(\d+)\1(?![^\s;|&)])")
_merge = yaml.constructor.SafeConstructor().flatten_mapping


def _fields(node):
    """{name: (key node, value node)} of a mapping, {} of anything else."""
    if not isinstance(node, yaml.MappingNode):
        return {}
    _merge(node)
    return {key.value: (key, value) for key, value in node.value
            if isinstance(key, yaml.ScalarNode)}


def _child(node, name):
    return _fields(node).get(name, (None, None))[1]


def _lines(node):
    """The line numbers of a node, those of the aliases in it included."""
    if isinstance(node, yaml.ScalarNode):
        # A block scalar ends at the start of the line behind it.
        last = node.end_mark.line + (node.style not in ("|", ">"))
        return set(range(node.start_mark.line + 1, last + 1))
    parts = [part for item in node.value
             for part in (item if isinstance(item, tuple) else (item,))]
    return set().union(*map(_lines, parts))


def _base(node, fallback):
    """(TEST_BASE_PORT of the env of a job or step, the lines that declare it)."""
    key, value = _fields(_child(node, "env")).get("TEST_BASE_PORT", (None, None))
    if key is None:
        return fallback, set()
    # Bash arithmetic reads a leading zero as octal and knows no underscores.
    number = isinstance(value, yaml.ScalarNode) and re.fullmatch(r"[1-9][0-9]*", value.value)
    return int(value.value) if number else None, _lines(key)


def _groups(run):
    """How many bands the script of a step uses."""
    # The shell joins a line that ends in a backslash with the next one.
    code = _COMMENT.sub("", run.value).replace("\\\n", "")
    where = f"line {run.start_mark.line + 1}"
    if _ASSIGNED.search(code):
        raise ValueError(f"{where}: the script sets TEST_BASE_PORT itself")
    # The gate step repeats --shards but binds nothing.
    if DRIVER not in code:
        return 1
    counts = [int(count) for _, count in _SHARDS.findall(code)]
    if len(counts) != len(re.findall(r"--shards(?![\w-])", code)):
        raise ValueError(f"{where}: a --shards count that is not a number")
    return max(counts, default=1)


def _read(text):
    """({(job, base): groups}, {(line, job, base)}, {job: its lines})."""
    source = text.splitlines()
    found, ports, spans = {}, set(), {}
    # Without a last newline a block scalar would end one line early.
    ended = text if text.endswith("\n") else text + "\n"
    root = yaml.compose(ended, Loader=yaml.SafeLoader)
    for job, (key, node) in _fields(_child(root, "jobs")).items():
        spans[job] = _lines(key) | _lines(node)
        common, declared = _base(node, None)
        ports |= {(line, job, common) for line in declared}
        if common is not None:
            found[job, common] = 1
        steps = _child(node, "steps")
        for step in steps.value if isinstance(steps, yaml.SequenceNode) else []:
            base, lines = _base(step, common)
            run, groups = _child(step, "run"), 1
            if isinstance(run, yaml.ScalarNode):
                groups = _groups(run)
                lines |= {line for line in _lines(run)
                          if _ADDED.search(_COMMENT.sub("", source[line - 1]))}
            ports |= {(line, job, base) for line in lines}
            if base is not None:
                found[job, base] = max(found.get((job, base), 1), groups)
    return found, {port for port in ports if port[2] is not None}, spans


def bands(text):
    """[(job, base, width)] of one workflow, each (job, base) once."""
    return [(job, base, BAND_WIDTH * groups)
            for (job, base), groups in _read(text)[0].items()]


def line_widths(text):
    """{line number: width of the band that line declares or adds to}."""
    found, ports, _ = _read(text)
    widths = {}
    for line, job, base in sorted(ports):
        width = BAND_WIDTH * found[job, base]
        if widths.setdefault(line, width) != width:
            raise ValueError(f"line {line}: shared by bands of different widths")
    return widths


def rows(text):
    """[(line number, width, base, job, text)] of every line of every job."""
    source, widths, (_, ports, spans) = text.splitlines(), line_widths(text), _read(text)
    return [(line, widths[line] if base else 0, base, job, source[line - 1])
            for job, lines in spans.items() for line in sorted(lines)
            for base in sorted(b for n, j, b in ports if (n, j) == (line, job)) or [0]]


def workflow_bands(paths):
    """[(path, job, base, width)] over several workflow files."""
    return [(str(path), *band) for path in paths
            for band in bands(Path(path).read_text(encoding="utf-8"))]


if __name__ == "__main__":
    for path in sys.argv[1:]:
        try:
            for row in rows(Path(path).read_text(encoding="utf-8")):
                print(path, *row, sep="\t")
        except (ValueError, yaml.YAMLError) as error:
            sys.exit(f"port_bands: {path}: {error}")
