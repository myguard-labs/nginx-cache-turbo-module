# Copyright (C) 2027 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Read GCC v2 branch counters without collapsing graph edges into line ordinals."""

import json
import posixpath
from collections import defaultdict
from typing import NamedTuple

from gccexit import _checked as checked_artifact
from gccexit import _existing as existing_path
from gccexit import _reader as read_gcc


class Edge(NamedTuple):
    function: str
    origin: int
    destination: int


class Counts(NamedTuple):
    hits: int
    fallthrough: bool
    throw: bool


class Site(NamedTuple):
    hits: int
    edges: dict
    terminal_calls: frozenset


def counter(value):
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError('invalid GCC edge or counter')
    return value


def _selected_lines(raw, source_root, wanted):
    directory = raw['current_working_directory']
    rows = defaultdict(list)
    for file in raw['files']:
        path = posixpath.normpath(posixpath.join(directory, file['file']))
        path = posixpath.relpath(path, source_root)
        if path not in wanted:
            continue
        for line in file['lines']:
            number = counter(line['line_number'])
            if number in wanted[path]:
                rows[path, number].append(line)
    return rows


def _read_site(location, lines):
    edges = {}
    terminal_calls = set()
    for line in lines:
        function = line.get('function_name')
        for arc in line['branches']:
            if not isinstance(function, str) or not function:
                raise ValueError('GCC branch has no function identity')
            edge = Edge(function, counter(arc['source_block_id']),
                        counter(arc['destination_block_id']))
            if edge in edges:
                raise ValueError(f'duplicate GCC branch at {location}: {edge}')
            if not all(isinstance(arc[key], bool) for key in ('fallthrough', 'throw')):
                raise ValueError('invalid GCC edge flags')
            edges[edge] = Counts(counter(arc['count']), arc['fallthrough'], arc['throw'])
        terminal_calls.update(
            (function, counter(call['source_block_id'])) for call in line['calls']
            if counter(call['destination_block_id']) == 1 and counter(call['returned']) == 0
        )
    return Site(sum(counter(line['count']) for line in lines), edges, frozenset(terminal_calls))


def read_edges(reader, data_path, source_root, wanted):
    """Return each physical edge, indexed by source line and owning function."""
    raw = json.loads(read_gcc(
        reader, '--json-format', '--stdout', '--branch-counts', '--branch-probabilities', data_path,
    ))
    if raw['format_version'] != '2':
        raise ValueError('GCC coverage requires JSON v2 with block identities')
    return {location: _read_site(location, lines)
            for location, lines in _selected_lines(raw, source_root, wanted).items()}


def snapshot_reader(path, sha256, target):
    """Use the verified reader bytes even if the original tool is replaced."""
    data = checked_artifact(existing_path(path), sha256)
    with target.open('xb') as output:
        output.write(data)
    target.chmod(0o500)
    return target
