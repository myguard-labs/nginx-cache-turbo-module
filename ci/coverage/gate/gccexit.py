# Copyright (C) 2027 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Verify GCC exit attribution from immutable, independently inventoried stock inputs.

The caller supplies the trusted inventory digest separately from the JSON. Its
schema is version 1 with `tools` (gcov and gcov-dump SHA-256), then `base` and
`candidate` (revision, combined profile digest and the three stock phases).
Each phase identifies the compile revision, original compiler source root,
matching retained source root, phase profile, and complete raw scan inventory.
See Proof and Phase for field names. Keep the tool and artifact paths immutable
through verification. A legacy inventory does not serve as a capture.py seal.
"""

import hashlib
import json
import posixpath
import re
import subprocess
from collections import defaultdict
from itertools import zip_longest
from pathlib import Path
from typing import NamedTuple

_DIGEST = re.compile(r'[0-9a-f]{64}')
_REVISION = re.compile(r'[0-9a-f]{40}')
_FUNCTION = re.compile(
    r'\s*01000000:\s+\d+:FUNCTION ident=\d+, lineno_checksum=0x[0-9a-f]+, '
    r"cfg_checksum=0x[0-9a-f]+, `([^']+)' (.+):(\d+):\d+-(\d+):\d+"
)
_BLOCK = re.compile(r'\s*block (\d+):(.*)')
_LABEL = re.compile(r"`([^']+)':(\d+(?:, \d+)*)")
_ARC = re.compile(r' (\d+):([0-9a-f]+)(?:\([a-z,]+\)|\))?')
_RECORD = re.compile(r'\s*(014[135]0000):\s+\d+:[A-Z]+(?: .*|)')


def _fields(data, fields):
    if not isinstance(data, dict) or set(data) != set(fields.split()):
        raise ValueError(f'GCC proof requires fields {fields}')


def _absolute(name):
    if name == '/':
        return Path(name)
    if not isinstance(name, str) or not name.startswith('/') or any(
        part in ('', '.', '..') for part in name[1:].split('/')
    ):
        raise ValueError('GCC proof requires a canonical absolute path')
    return Path(name)


def _existing(name):
    path = _absolute(name)
    if path.resolve(strict=True) != path:
        raise ValueError(f'GCC proof path is an alias: {path}')
    return path


def _checked(path, expected):
    if not path.is_file() or path.is_symlink():
        raise ValueError(f'GCC proof artifact is not a regular file: {path}')
    if not isinstance(expected, str) or not _DIGEST.fullmatch(expected):
        raise ValueError('GCC proof invalid SHA-256')
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f'GCC proof SHA-256 mismatch: {path}')
    return data


def _reader(binary, *args):
    process = subprocess.run(
        [binary, *args], check=False, capture_output=True, env={'LC_ALL': 'C'}, timeout=30,
    )
    if process.returncode or process.stderr:
        raise ValueError(f'GCC proof reader failed: {binary.name} {args[-1]}')
    return process.stdout


def _merge(result, line, count, branches):
    old_count, old_branches = result.get(line, (0, ()))
    result[line] = old_count + count, [a + b for a, b in zip_longest(old_branches, branches, fillvalue=0)]


def _counts(record):
    return {line: (count, record['branches'].get(line, [])) for line, count in record['lines'].items()}


class Function(NamedTuple):
    name: str
    source: str
    start: int
    end: int
    labels: dict
    exits: dict


def _dump(binary, notes, target):
    """Keep functions that own, or have a GCC line attribution in, target."""
    current = None
    directory = None
    functions = []
    kind = None
    for raw in _reader(binary, '-l', notes).decode('utf-8').splitlines():
        value = raw.removeprefix(f'{notes}:')
        if value.startswith('cwd: '):
            directory = str(_absolute(value.removeprefix('cwd: ')))
        elif match := _FUNCTION.fullmatch(value):
            if directory is None:
                raise ValueError('GCC proof notes omit the compilation directory')
            name, source, start, end = match.groups()
            source = posixpath.normpath(posixpath.join(directory, source))
            current = Function(name, source, int(start), int(end), defaultdict(list), {})
            functions.append(current)
            kind = None
        elif match := _RECORD.fullmatch(value):
            kind = match[1]
        elif match := _BLOCK.fullmatch(value):
            if current is None:
                raise ValueError('GCC proof block without a function')
            block, body = int(match[1]), match[2]
            if kind == '01450000' and (label := _LABEL.fullmatch(body)):
                source = posixpath.normpath(posixpath.join(directory, label[1]))
                current.labels[block].extend((source, int(n)) for n in label[2].split(', '))
            elif kind == '01430000' and (arcs := _ARC.findall(body)) and _ARC.sub('', body) == '':
                if any(end == '1' and not int(flags, 16) & 2 for end, flags in arcs):
                    current.exits[block] = arcs
            else:
                raise ValueError(f'GCC proof cannot read block attribution in {notes.name}: {value.strip()[:160]}')
        elif not value.startswith(('note:magic ', 'stamp ', 'checksum ')):
            raise ValueError(f'GCC proof cannot read notes record: {notes}')
    if directory is None or (not functions and notes.with_suffix('.gcda').exists()):
        raise ValueError(f'GCC proof incomplete notes: {notes}')
    return [function for function in functions if function.source == target or any(
        source == target for labels in function.labels.values() for source, _ in labels
    )]


class Phase:
    def __init__(self, data, decode, parse, tools):
        _fields(data, 'revision gcc_source_root source_root profile profile_sha256 scan raw')
        self.revision = data['revision']
        if not isinstance(self.revision, str) or not _REVISION.fullmatch(self.revision):
            raise ValueError('GCC proof phase requires a full compile revision')
        self.gcc_root = _absolute(data['gcc_source_root'])
        self.source = _existing(data['source_root'])
        self.scan = _existing(data['scan'])
        self.tools = tools
        self.records = parse(decode(_checked(_existing(data['profile']), data['profile_sha256'])), self.source)
        raw = data['raw']
        if not self.scan.is_dir() or not isinstance(raw, dict):
            raise ValueError('GCC proof invalid raw scan inventory')
        files = {str(path.relative_to(self.scan)): path for path in self.scan.rglob('*')
                 if path.suffix in ('.gcno', '.gcda')}
        if files.keys() != raw.keys() or not files:
            raise ValueError('GCC proof raw counter census mismatch')
        for name, file in files.items():
            _checked(file, raw[name])
            partner = str(Path(name).with_suffix('.gcno'))
            if partner not in files:
                raise ValueError('GCC proof counter lacks matching notes')
        self.notes = sorted(file for file in files.values() if file.suffix == '.gcno')
        self.replayed = {}

    def replay(self, path):
        if path in self.replayed:
            return self.replayed[path]
        target = str(self.gcc_root / path)
        functions, counters, merged = [], {}, {}
        for notes in self.notes:
            relevant = _dump(self.tools['gcov-dump'], notes, target)
            if not relevant:
                continue
            data = notes.with_suffix('.gcda')
            if not data.is_file():
                raise ValueError(f'GCC proof missing counters for contributing notes: {notes}')
            functions.extend((notes, f) for f in relevant)
            raw = json.loads(_reader(
                self.tools['gcov'], '--json-format', '--stdout', '--branch-counts',
                '--branch-probabilities', data,
            ))
            rows = defaultdict(list)
            for file in raw['files']:
                if posixpath.normpath(posixpath.join(raw['current_working_directory'], file['file'])) != target:
                    continue
                for row in file['lines']:
                    line = row['line_number']
                    rows[line].append(row)
                    _merge(merged, line, row['count'], [branch['count'] for branch in row['branches']])
            counters[notes] = rows
        record = self.records.get(str(self.source / path), {'lines': {}, 'branches': {}})
        if merged != _counts(record):
            raise ValueError(f'GCC proof raw counters do not reconstruct phase file: {path}')
        result = functions, counters, record
        self.replayed[path] = result
        return result

    def exit(self, root, path, blob, line, git):
        source = self.source / path
        if (
            source.resolve(strict=True) != source or source.read_bytes() != blob
            or git(root, 'show', f'{self.revision}:{path}') != blob
        ):
            raise ValueError(f'GCC proof source identity mismatch: {path}')
        target = str(self.gcc_root / path)
        functions, counters, report = self.replay(path)
        matches = [(notes, f) for notes, f in functions if f.source == target and f.end == line]
        labeled = [(notes, f.name, block) for notes, f in functions for block, labels in f.labels.items()
                   if (target, line) in labels]
        count = report['lines'].get(line)
        if not matches and not labeled and count is None:
            return None
        if len(matches) != 1 or report['branches'].get(line):
            raise ValueError(f'GCC proof ambiguous or branched exit: {path}:{line}')
        (notes, function), = matches
        if len(function.exits) != 1:
            raise ValueError(f'GCC proof has no unique exit block: {path}:{line}')
        block, arcs = next(iter(function.exits.items()))
        expected = [] if count is None else [(target, line)]
        if (
            block < 2 or arcs != [('1', '0001')] or function.labels.get(block, []) != expected
            or labeled != ([] if count is None else [(notes, function.name, block)])
        ):
            raise ValueError(f'GCC proof exit is not solely attributed as reported: {path}:{line}')
        raw_lines = counters[notes].get(line, [])
        if count is None and raw_lines:
            raise ValueError(f'GCC proof raw counter unexpectedly attributes {path}:{line}')
        if count is not None and (len(raw_lines) != 1 or any(
            raw_lines[0].get(field) for field in ('branches', 'calls', 'conditions')
        ) or raw_lines[0]['count'] != count or raw_lines[0]['function_name'] != function.name):
            raise ValueError(f'GCC proof raw counter disagrees with phase report: {path}:{line}')
        return function.name, function.start


class Proof:
    def __init__(self, inventory, digest, readers, merged, decode, parse, git, phases):
        data = decode(_checked(Path(inventory).resolve(strict=True), digest))
        _fields(data, 'schema_version tools base candidate')
        _fields(data['tools'], 'gcov gcov-dump')
        if type(data['schema_version']) is not int or data['schema_version'] != 1:
            raise ValueError('GCC proof unsupported inventory version')
        tools = {name: Path(path).resolve(strict=True) for name, path in readers.items()}
        for name, path in tools.items():
            _checked(path, data['tools'][name])
        self.git = git
        self.merged = merged
        self.sides = []
        for label, (profile_hash, _) in zip(('base', 'candidate'), merged, strict=True):
            side = data[label]
            _fields(side, 'revision profile_sha256 phases')
            _fields(side['phases'], ' '.join(phases))
            if side['profile_sha256'] != profile_hash:
                raise ValueError(f'GCC proof {label} combined profile mismatch')
            self.sides.append((side['revision'], tuple(
                Phase(side['phases'][phase], decode, parse, tools) for phase in phases
            )))

    def __call__(self, root, revisions, path, blobs, lines):
        if tuple(rev for rev, _ in self.sides) != revisions:
            raise ValueError('GCC proof comparison revision mismatch')
        merged_function = None
        for old_phase, new_phase in zip(*(phases for _, phases in self.sides), strict=True):
            old, new = (phase.exit(root, path, blob, line, self.git)
                        for phase, blob, line in zip((old_phase, new_phase), blobs, lines, strict=True))
            if old is None and new is None:
                continue
            if old is None or new is None or old[0] != new[0] or (
                merged_function is not None and merged_function != (old, new)
            ):
                raise ValueError(f'GCC proof phases disagree on the corresponding function: {path}')
            merged_function = old, new
        if merged_function is None:
            return None
        for (_, phases), (_, records) in zip(self.sides, self.merged, strict=True):
            merged = {}
            for phase in phases:
                record = phase.records.get(str(phase.source / path))
                if record is None:
                    continue
                for line, (count, branches) in _counts(record).items():
                    _merge(merged, line, count, branches)
            if merged != _counts(records[path]):
                raise ValueError(f'GCC proof phase reports do not reconstruct combined file: {path}')
        return tuple(start for _, start in merged_function)
