# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Obtain and qualify the base coverage profile for the lost-coverage check.

Route: a same-job base build. The Deep coverage job builds and runs the base
commit in its own detached worktree, after the candidate, with the same
toolchain, testkit checkout and capture plan shape. A prior artifact from an
earlier run was rejected: Deep has no run at an arbitrary base commit,
artifacts expire, runner image updates change the compiler between runs, and
trusting another run's bytes needs separate run provenance. The cost against
the CI Deep wall is recorded in CONTRIBUTING.md (Coverage base profile).

prepare() checks out the base commit into a fresh worktree whose root is
disjoint from the candidate root. require_comparable() takes the two capture
plans (capture.py's plan schema) and fails closed unless both profiles used
the same platform, tool bytes, compiler and gcovr versions, flags, testkit
commit, test commands, selected tests and merge recipe, and the base profile
was captured at the commit the candidate names as its base. Each side's own
source root is replaced by a placeholder before comparison, so only paths
inside that root may differ. A path outside both roots must be identical.

What a pass does NOT prove:
- It compares declared plans. Plan and capture validity, sealing and seal
  acceptance stay with capture.py and seal.py; call this only on plans whose
  captures finished.
- Comparable plans are necessary, not sufficient: sitemap.map_sites() still
  fails closed on executability or branch-count drift at unchanged sites.
- It does not choose the base commit; the caller supplies it.
"""

import argparse
import contextlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    'coverage_fixture_seal', Path(__file__).with_name('seal.py')
)
if _SPEC is None or _SPEC.loader is None:
    raise ImportError('unable to load coverage seal module')
_seal = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_seal)

PLAN_FIELDS = 'schema_version source_root identity inputs profiles merge tools platform'
TOOLS = ('compiler', 'linker', 'gcov', 'gcovr', 'dependency_extractor')
CONFIG = (
    'compiler_version', 'gcovr_version', 'flags', 'testkit_commit',
    'test_commands', 'selected_tests', 'merge_recipe',
)
ROOT = '<source-root>'
SHA256 = re.compile(r'[0-9a-f]{64}')


def _root(value, name):
    if (not isinstance(value, str) or not os.path.isabs(value)
            or os.path.normpath(value) != value or value == '/'):
        raise ValueError(f'{name}: source_root must be a normalized absolute path')
    return value


def _disjoint(one, two):
    common = os.path.commonpath((one, two))
    if common in (one, two):
        raise ValueError('base and candidate source roots must be disjoint')


def _plan(plan, name):
    """Validate the fields compared here; returns the plan's source root."""
    _seal._object(plan, PLAN_FIELDS, name)  # pylint: disable=protected-access
    if type(plan['schema_version']) is not int or plan['schema_version'] != 1:
        raise ValueError(f'{name}: unsupported capture plan version')
    root = _root(plan['source_root'], name)
    if plan['platform'] not in ('unix64', 'unix32'):
        raise ValueError(f'{name}: invalid platform')
    _seal._object(plan['tools'], ' '.join(TOOLS), f'{name}.tools')  # pylint: disable=protected-access
    for tool in TOOLS:
        entry = plan['tools'][tool]
        _seal._object(entry, 'path sha256', f'{name}.tools.{tool}')  # pylint: disable=protected-access
        if not isinstance(entry['sha256'], str) or not SHA256.fullmatch(entry['sha256']):
            raise ValueError(f'{name}.tools.{tool}: invalid sha256')
    # Same synthetic role census capture.py uses: validates identity and config
    # without inventing materialized files.
    check = dict(plan['identity']) if isinstance(plan['identity'], dict) else plan['identity']
    _seal._object(check, 'candidate base config', f'{name}.identity')  # pylint: disable=protected-access
    check.update(
        source_root=root,
        files=[{'path': r, 'roles': [r], 'sha256': '0' * 64} for r in sorted(_seal.REQUIRED)],
    )
    _seal._identity(check, root, f'{name}.identity')  # pylint: disable=protected-access
    return root


def _normalize(value, root):
    """Replace whole-path occurrences of root with ROOT in every string.

    A path starts the string, follows a one-letter option (-I/path) or follows
    '=', ':', ',' or whitespace, and ends at '/', one of those separators or the
    end. Anything else, such as /x/w/base under root /w/base, stays literal. A
    path whose remainder has an empty, '.' or '..' segment may leave the root
    (/w/base/../deps), so it also stays literal and must match exactly.
    """
    if isinstance(value, str):
        pattern = r'(\A-[A-Za-z]|\A|[=:,\s])' + re.escape(root) + r'((?:/[^=:,\s]*)?)(?=[=:,\s]|\Z)'

        def replace(match):
            tail = match[2].split('/')[1:]
            if any(part in ('', '.', '..') for part in tail):
                return match[0]
            return match[1] + ROOT + match[2]

        return re.sub(pattern, replace, value)
    if isinstance(value, list):
        return [_normalize(item, root) for item in value]
    return value


def require_comparable(base_plan, candidate_plan):
    """Return (base commit, candidate commit) or raise ValueError naming every mismatch."""
    base_root = _plan(base_plan, 'base plan')
    candidate_root = _plan(candidate_plan, 'candidate plan')
    _disjoint(base_root, candidate_root)
    mismatches = []
    if base_plan['platform'] != candidate_plan['platform']:
        mismatches.append('platform')
    for tool in TOOLS:
        if base_plan['tools'][tool]['sha256'] != candidate_plan['tools'][tool]['sha256']:
            mismatches.append(f'tools.{tool}')
    base_config = base_plan['identity']['config']
    candidate_config = candidate_plan['identity']['config']
    for field in CONFIG:
        before = _normalize(base_config[field], base_root)
        if before != _normalize(candidate_config[field], candidate_root):
            mismatches.append(f'config.{field}')
    base_commit = base_plan['identity']['candidate']['head']
    if base_commit != candidate_plan['identity']['base']['head']:
        mismatches.append('base commit')
    if mismatches:
        raise ValueError('base profile is not comparable: ' + ', '.join(mismatches))
    return base_commit, candidate_plan['identity']['candidate']['head']


def _git(root, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env['GIT_OPTIONAL_LOCKS'] = '0'
    try:
        return subprocess.run(
            ['git', '-C', root, *args], check=True, capture_output=True, env=env, text=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError) as err:
        raise ValueError(f'git {args[0]} failed in {root}') from err


def prepare(candidate_root, base, base_root):
    """Check out commit `base` detached at the absent, disjoint base_root; return its full id."""
    candidate_root = os.path.realpath(candidate_root)
    if not isinstance(base, str) or re.fullmatch(r'[0-9a-f]{40}', base) is None:
        raise ValueError('base must be a full commit id')
    if os.path.lexists(base_root):
        raise ValueError(f'base root {base_root} already exists')
    parent = os.path.realpath(os.path.dirname(os.path.abspath(base_root)))
    base_root = os.path.join(parent, os.path.basename(os.path.abspath(base_root)))
    _disjoint(base_root, candidate_root)
    commit = _git(candidate_root, 'rev-parse', '--verify', '--end-of-options', base + '^{commit}')
    _git(candidate_root, 'worktree', 'add', '--detach', '--', base_root, commit)
    try:
        dirty = _git(base_root, 'status', '--porcelain=v1', '--untracked-files=all')
        if _git(base_root, 'rev-parse', 'HEAD') != commit or dirty:
            raise ValueError(f'base worktree {base_root} does not hold a clean {commit}')
    except BaseException:
        # Do not leave a failed base worktree registered in the candidate's .git.
        # A cleanup failure must not mask the original error.
        for args in (('worktree', 'remove', '--force', '--', base_root), ('worktree', 'prune')):
            with contextlib.suppress(ValueError):
                _git(candidate_root, *args)
        raise
    return commit


def _load(path, name):
    with open(path, 'rb') as handle:
        return _seal._document(handle.read(), PLAN_FIELDS, name)  # pylint: disable=protected-access


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n', 1)[0])
    sub = parser.add_subparsers(dest='command', required=True)
    check = sub.add_parser('check', help='fail unless the base plan is comparable')
    check.add_argument('base_plan')
    check.add_argument('candidate_plan')
    prep = sub.add_parser('prepare', help='check out the base commit in a fresh worktree')
    prep.add_argument('--root', required=True)
    prep.add_argument('--base', required=True)
    prep.add_argument('--out', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'check':
            base, candidate = require_comparable(
                _load(args.base_plan, 'base plan'), _load(args.candidate_plan, 'candidate plan')
            )
            result = {'status': 'comparable', 'base': base, 'candidate': candidate}
        else:
            result = {'status': 'prepared', 'base': prepare(args.root, args.base, args.out)}
    except (OSError, ValueError) as err:
        print(json.dumps({'status': 'unavailable', 'reason': str(err)}, indent=2))
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
