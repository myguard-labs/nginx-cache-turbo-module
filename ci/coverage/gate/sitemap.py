# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Map unchanged coverage sites of a base and a candidate profile to common keys.

map_sites() takes two gate.parse_profile() record sets, the repository roots
they were captured in and the base and candidate commits. It returns two
Site-keyed mappings with identical keys for baseline.lost_coverage(). Keys use
candidate line numbers; base lines are shifted through the zero-context,
rename-free `git diff` hunks between the two commits.

Only lines outside changed hunks of regular, non-binary files present in both
commits are mapped. Added, deleted, renamed (seen as delete plus add), type
changed, binary and changed lines are excluded, never compared. Binary means a
file the diff between the two commits lists as binary; a file whose blob is
identical in both commits is not diffed, so it maps line for line identically
whatever its content (binary included). Its sites cannot shift, and any record
mismatch on it still fails closed as drift below. An unchanged
line that is executable in one profile but not the other, or whose branch
count differs, raises ValueError naming the site. The optional GCC verifier
can establish that a standalone function-ending brace is a synthetic exit
site for which GCC changed only the line attribution.

What the result does NOT prove:
- An empty mapping, or an empty lost_coverage() result over it, does not show
  that either profile is complete. Sites missing from both profiles, untracked
  files and files absent from either commit are invisible here.
- It does not show that both profiles used the same compiler, flags, testkit or
  test selection. Equal executability and branch counts are necessary checks,
  not proof of comparability.
- It says nothing about changed or added sites; their coverage is the separate
  changed-site check's job.
- It does not check that each root held its commit at capture time when
  explicit commits are supplied; the caller vouches for that pairing.
"""

import os
import re
import subprocess
from collections.abc import Mapping
from itertools import pairwise

Site = tuple[str, int, int | None]  # module-relative path, line, optional branch index

SAFE_PATH = re.compile(r'[A-Za-z0-9_./-]+\Z')
HUNK = re.compile(rb'@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@(?: .*)?\Z')
REGULAR_MODES = (b'100644', b'100755')


def _env():
    # Every inherited GIT_* variable is dropped: a superset of run.py's
    # REPOSITORY_ENV, which also removes GIT_DIFF_OPTS and GIT_EXTERNAL_DIFF.
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env['GIT_OPTIONAL_LOCKS'] = '0'
    return env


def _git(root, *args):
    try:
        return subprocess.run(
            ['git', '-C', root, *args], check=True, capture_output=True, env=_env()
        ).stdout
    except (OSError, subprocess.CalledProcessError) as err:
        raise ValueError(f'git {args[0]} failed in {root}') from err


def _commit(root, rev):
    if not isinstance(rev, str) or not rev or rev.startswith('-') or '\x00' in rev:
        raise ValueError(f'invalid commit {rev!r}')
    return _git(root, 'rev-parse', '--verify', '--end-of-options', rev + '^{commit}').strip().decode('ascii')


def _head(root):
    if _git(root, 'status', '--porcelain=v1', '-z', '--untracked-files=no'):
        raise ValueError(f'tracked changes in {root}; HEAD does not describe its profile')
    return _commit(root, 'HEAD')


def _safe(path):
    if not SAFE_PATH.fullmatch(path) or path.startswith('/') or any(
        part in ('', '.', '..') for part in path.split('/')
    ):
        raise ValueError(f'unsafe path {path!r}')
    return path


def _count(value, where):
    if type(value) is not int or value < 0:
        raise ValueError(f'invalid execution count at {where}')
    return value


def _records(records, root):
    """Re-key parse_profile records by safe root-relative path and validate them."""
    if not isinstance(records, Mapping):
        raise ValueError('records must be a mapping')
    out = {}
    for key, record in records.items():
        if not isinstance(key, str) or not os.path.isabs(key) or os.path.realpath(key) != key:
            raise ValueError(f'record path {key!r} is not a canonical absolute path')
        if os.path.commonpath((root, key)) != root or key == root:
            raise ValueError(f'record path {key!r} is outside {root}')
        path = _safe(os.path.relpath(key, root).replace(os.sep, '/'))
        if path in out:
            raise ValueError(f'duplicate record path {path}')
        if not isinstance(record, Mapping) or set(record) != {'lines', 'branches'}:
            raise ValueError(f'invalid record for {path}')
        lines, branches = record['lines'], record['branches']
        if not isinstance(lines, Mapping) or not isinstance(branches, Mapping):
            raise ValueError(f'invalid record for {path}')
        for line, count in lines.items():
            if type(line) is not int or line < 1:
                raise ValueError(f'invalid line number {line!r} in {path}')
            _count(count, (path, line, None))
        for line, counts in branches.items():
            if line not in lines or not isinstance(counts, list):
                raise ValueError(f'invalid branches at {(path, line, None)}')
            for index, count in enumerate(counts):
                _count(count, (path, line, index))
        out[path] = record
    return out


def _regular_files(root, commit):
    files = set()
    for entry in _git(root, 'ls-tree', '-r', '-z', '--full-tree', commit).split(b'\0'):
        if not entry:
            continue
        meta, _, name = entry.partition(b'\t')
        if meta.split(b' ')[0] in REGULAR_MODES:
            files.add(name.decode('utf-8', 'surrogateescape'))
    return files


DIFF = ('--no-renames', '--no-ext-diff', '--no-textconv', '--no-color', '--no-relative')


def _changes(root, base, candidate):
    """Return (modified paths, excluded paths) between two commits."""
    modified, excluded = set(), set()
    fields = _git(root, 'diff', '--name-status', '-z', *DIFF, base, candidate, '--').split(b'\0')
    if fields[-1:] != [b''] or len(fields) % 2 != 1:
        raise ValueError('unparseable git name-status output')
    for status, name in zip(fields[:-1:2], fields[1:-1:2], strict=True):
        path = _safe(name.decode('utf-8', 'surrogateescape'))
        (modified if status == b'M' else excluded).add(path)
    for entry in _git(root, 'diff', '--numstat', '-z', *DIFF, base, candidate, '--').split(b'\0'):
        if entry.startswith(b'-\t-\t'):
            path = _safe(entry[4:].decode('utf-8', 'surrogateescape'))
            modified.discard(path)
            excluded.add(path)
    return modified, excluded


def _hunks(root, base, candidate, paths):
    """Parse -U0 hunks as {path: [(old_start, old_count, new_start, new_count)]}."""
    result = {path: [] for path in paths}
    if not paths:
        return result
    output = _git(
        root, 'diff', '-U0', '--inter-hunk-context=0', '--diff-algorithm=myers',
        '--src-prefix=a/', '--dst-prefix=b/', *DIFF, base, candidate, '--', *sorted(paths),
    )
    current, remove, add = None, 0, 0
    for line in output.split(b'\n'):
        if remove or add:
            if line.startswith(b'-') and remove:
                remove -= 1
            elif line.startswith(b'+') and add:
                add -= 1
            elif not line.startswith(b'\\'):
                raise ValueError(f'unparseable diff body in {current}')
            continue
        if line.startswith(b'diff --git '):
            parts = line.split(b' ')
            name = parts[2][2:].decode('utf-8', 'surrogateescape') if len(parts) == 4 else ''
            if (
                len(parts) != 4 or not parts[2].startswith(b'a/') or parts[3] != b'b/' + parts[2][2:]
                or name not in result or result[name]
            ):
                raise ValueError(f'unexpected diff header {line!r}')
            current = name
        elif line.startswith(b'@@'):
            match = HUNK.fullmatch(line)
            if match is None or current is None:
                raise ValueError(f'unparseable hunk header in {current}')
            old, new = int(match[1]), int(match[3])
            remove = 1 if match[2] is None else int(match[2])
            add = 1 if match[4] is None else int(match[4])
            result[current].append((old, remove, new, add))
        elif line.startswith((b'-', b'+', b' ')) and current is not None and not line.startswith((b'--- ', b'+++ ')):
            raise ValueError(f'unexpected diff line in {current}')
    if remove or add:
        raise ValueError(f'truncated diff for {current}')
    for path, hunks in result.items():
        for (o1, r1, n1, a1), (o2, _, n2, _) in pairwise(hunks):
            if o1 + max(r1, 1) > o2 or n1 + max(a1, 1) > n2:
                raise ValueError(f'unordered or overlapping hunks in {path}')
    return result


def _shift(line, hunks, side):
    """Map a line across hunks from `side` (0 = base, 2 = candidate); None if changed."""
    delta = 0
    for hunk in hunks:
        start, count, other = hunk[side], hunk[side + 1], hunk[3 - side]
        if count and start <= line < start + count:
            return None
        if (count and start + count <= line) or (not count and start < line):
            delta += other - count
    return line + delta


def _synthetic_exit(proof, root, revisions, path, lines, changes):
    blobs = tuple(_git(root, 'show', f'{rev}:{path}') for rev in revisions)
    for blob, line in zip(blobs, lines, strict=True):
        source = blob.split(b'\n')
        if line > len(source) or source[line - 1].strip() != b'}':
            return False
    starts = proof(root, revisions, path, blobs, lines)
    if starts is None:
        return False
    old_start, new_start = starts
    old_end, new_end = lines
    return _shift(old_start, changes, 0) == new_start and any(
        old_start <= old < old_end and new_start <= new < new_end
        for old, _, new, _ in changes
    )


def map_sites(
    base_records, candidate_records, *, candidate_root, base_root=None, base=None,
    candidate=None, gcc_exit=None,
):
    """Return (base, candidate) Site -> count mappings with identical keys.

    base_root defaults to candidate_root. A missing commit defaults to the HEAD
    of its root, which must then have no tracked changes. The diff runs in
    candidate_root, where both commits must resolve.
    """
    candidate_root = os.path.realpath(candidate_root)
    base_root = candidate_root if base_root is None else os.path.realpath(base_root)
    base = _head(base_root) if base is None else base
    candidate = _head(candidate_root) if candidate is None else candidate
    base, candidate = _commit(candidate_root, base), _commit(candidate_root, candidate)
    old, new = _records(base_records, base_root), _records(candidate_records, candidate_root)
    present = _regular_files(candidate_root, base) & _regular_files(candidate_root, candidate)
    modified, excluded = _changes(candidate_root, base, candidate)
    paths = sorted((set(old) | set(new)) & present - excluded)
    hunks = _hunks(candidate_root, base, candidate, modified & set(paths))
    empty = {'lines': {}, 'branches': {}}
    base_sites, candidate_sites = {}, {}
    for path in paths:
        before, after = old.get(path, empty), new.get(path, empty)
        changes = hunks.get(path, [])
        pairs = {}
        for line in before['lines']:
            mapped = _shift(line, changes, 0)
            if mapped is not None:
                pairs[mapped] = line
        for line in after['lines']:
            source = _shift(line, changes, 2)
            if source is not None:
                pairs.setdefault(line, source)
                if pairs[line] != source:
                    raise ValueError(f'inconsistent line mapping at {(path, line, None)}')
        for line, source in sorted(pairs.items()):
            site = (path, line, None)
            if _shift(source, changes, 0) != line:
                raise ValueError(f'inconsistent line mapping at {site}')
            old_branches = before['branches'].get(source, [])
            new_branches = after['branches'].get(line, [])
            present_lines = (source in before['lines'], line in after['lines'])
            if present_lines[0] != present_lines[1]:
                if (
                    gcc_exit is not None and changes and path in old and path in new
                    and not old_branches and not new_branches
                    and _synthetic_exit(
                        gcc_exit, candidate_root, (base, candidate), path, (source, line), changes,
                    )
                ):
                    continue
                raise ValueError(f'executability drift at {site} (base line {source})')
            if len(old_branches) != len(new_branches):
                raise ValueError(f'branch count drift at {site} (base line {source})')
            base_sites[site] = before['lines'][source]
            candidate_sites[site] = after['lines'][line]
            for index, (was, now) in enumerate(zip(old_branches, new_branches, strict=True)):
                base_sites[(path, line, index)] = was
                candidate_sites[(path, line, index)] = now
    return base_sites, candidate_sites
