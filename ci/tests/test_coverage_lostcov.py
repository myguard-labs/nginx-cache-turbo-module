# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

CLI = Path(__file__).parents[1] / 'coverage/gate/lostcov.py'
ENV = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
SOURCE = ''.join(f'int f{i};\n' for i in range(1, 9))


def git(root, *args):
    return subprocess.run(
        ['git', '-C', str(root), '-c', 'user.name=t', '-c', 'user.email=t@example.invalid',
         '-c', 'commit.gpgsign=false', *args],
        check=True, capture_output=True, text=True, env=ENV,
    ).stdout.strip()


def profile(lines):
    return {'gcovr/format_version': '0.6', 'files': [{
        'file': 'src/a.c', 'functions': [],
        'lines': [{'line_number': n, 'count': c, 'branches': []} for n, c in lines],
    }]}


@pytest.fixture(name='repo')
def repo_fixture(tmp_path):
    root = Path(os.path.realpath(tmp_path)) / 'candidate'
    root.mkdir()
    git(root, 'init', '-q', '-b', 'main')
    (root / 'src').mkdir()
    (root / 'src/a.c').write_text(SOURCE)
    git(root, 'add', '-A')
    git(root, 'commit', '-q', '-m', 'base')
    base = git(root, 'rev-parse', 'HEAD')
    (root / 'src/a.c').write_text('int g0;\n' + SOURCE)
    git(root, 'commit', '-q', '-am', 'candidate')
    return root, base


def run(repo, tmp_path, base_doc, candidate_doc, *extra):
    root, base = repo
    base_root = tmp_path / 'base'
    if not base_root.exists():
        git(root, 'worktree', 'add', '-q', '--detach', str(base_root), base)
    paths = {}
    for name, doc in (('base', base_doc), ('candidate', candidate_doc)):
        paths[name] = tmp_path / f'{name}.json'
        if isinstance(doc, (dict, list)):
            paths[name].write_text(json.dumps(doc))
        elif doc is not None:
            paths[name].write_text(doc)
    done = subprocess.run(
        [sys.executable, '-I', str(CLI), '--base-profile', str(paths['base']),
         '--candidate-profile', str(paths['candidate']), '--base-root', str(base_root),
         '--candidate-root', str(root), '--base-rev', base, *extra],
        capture_output=True, text=True, check=False,
    )
    return done.returncode, json.loads(done.stdout)


# Base line 3 shifts to candidate line 4 after the one-line insertion.
BASE = [(1, 1), (3, 5), (4, 0)]
GOOD = [(1, 1), (2, 1), (4, 5), (5, 0)]
LOST = [(1, 1), (2, 1), (4, 0), (5, 0)]


def test_identical_profiles_are_green(repo, tmp_path):
    status, result = run(repo, tmp_path, profile(BASE), profile(GOOD))
    assert status == 0
    assert result == {'status': 'ok', 'compared': 3, 'lost': []}


def test_lost_site_is_red_then_restored_green(repo, tmp_path):
    status, result = run(repo, tmp_path, profile(BASE), profile(LOST))
    assert status == 1
    assert result['status'] == 'lost'
    assert result['lost'] == [{'path': 'src/a.c', 'line': 4, 'branch': None}]
    status, result = run(repo, tmp_path, profile(BASE), profile(GOOD))
    assert status == 0 and result['lost'] == []


@pytest.mark.parametrize(
    ('base_doc', 'candidate_doc', 'reason'),
    [
        ('{not json', None, 'profile unreadable'),
        ('{"a": 1, "a": 2}', None, 'duplicate JSON key'),
        ('{"gcovr/format_version": NaN}', None, 'invalid JSON constant'),
        ({'gcovr/format_version': '0.5', 'files': []}, None, 'unsupported gcovr format'),
        ({'gcovr/format_version': '0.6', 'files': 'x'}, None, 'base profile invalid'),
        (profile([]), profile([]), 'no comparable sites'),
        (None, None, 'base profile unreadable'),
    ],
    ids=['syntax', 'duplicate-key', 'nan', 'format', 'files-type', 'empty-mapping', 'missing-base'],
)
def test_unusable_input_fails_closed(repo, tmp_path, base_doc, candidate_doc, reason):
    candidate_doc = profile(GOOD) if candidate_doc is None else candidate_doc
    status, result = run(repo, tmp_path, base_doc, candidate_doc)
    assert status == 2
    assert result['status'] == 'unavailable'
    assert reason in result['reason']


def test_missing_candidate_and_map_error_fail_closed(repo, tmp_path):
    status, result = run(repo, tmp_path, profile(BASE), None)
    assert status == 2 and 'candidate profile unreadable' in result['reason']
    # Executability drift at an unchanged line is a map_sites error.
    status, result = run(repo, tmp_path, profile(BASE), profile([(1, 1), (2, 1), (4, 5), (5, 0), (6, 1)]))
    assert status == 2 and 'executability drift' in result['reason']
