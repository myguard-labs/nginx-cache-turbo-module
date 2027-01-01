# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
from itertools import zip_longest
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


GCC_SOURCE = '''extern void side(int);
void f(int x, int y)
{
    if (x > 0) {
        side(x);
#ifndef OMIT_STMT
        if (y > 0) {
            side(y);
        }
#endif
    }
}
'''
GCC_CANDIDATE = GCC_SOURCE.replace('        side(x);', '''        if (y == -1) {
            return;
        }
        side(x);''')
GCC_DRIVER = '''extern void f(int, int);
static volatile int total;
void side(int value) { total += value; }
int main(int argc, char **argv)
{
    f(0, 0);
    f(1, argc > 1 && argv[1][0] == 's' ? 0 : 1);
    if (argc == 1 || argv[1][0] == 's') {
        f(1, 0);
    }
    return 0;
}
'''


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, document):
    path.write_text(json.dumps(document))
    return sha(path)


def command(*args, cwd=None):
    return subprocess.run(args, cwd=cwd, check=True, capture_output=True, text=True).stdout


def gcc_phase(files, scan, root, source, rev, flags, arguments):
    scan.mkdir()
    command(files['gcc'], '-O0', '--coverage', *flags, '-c', source, '-o', scan / 'sample.o', cwd='/')
    command(files['gcc'], '--coverage', scan / 'sample.o', files['driver'], '-o', scan / 'sample')
    command(scan / 'sample', *arguments)
    raw = json.loads(command(files['gcov'], '--json-format', '--stdout', '--branch-counts',
                             '--branch-probabilities', scan / 'sample.gcda'))
    lines = {}
    for file in raw['files']:
        if Path(file['file']) != root / 'src/a.c':
            continue
        for line in file['lines']:
            lines[line['line_number']] = (line['count'], [branch['count'] for branch in line['branches']])
    report = scan / 'profile.json'
    return {
        'revision': rev, 'source_root': str(root), 'gcc_source_root': str(root),
        'profile': str(report), 'profile_sha256': save(report, gcc_profile(lines)), 'scan': str(scan),
        'raw': {f.name: sha(f) for f in scan.glob('sample.gc*')},
    }, lines


def gcc_profile(lines):
    report = profile([(line, count) for line, (count, _) in sorted(lines.items())])
    for row in report['files'][0]['lines']:
        row['branches'] = [
            {'count': count, 'blockno': i, 'fallthrough': False, 'throw': False}
            for i, count in enumerate(lines[row['line_number']][1])
        ]
    return report


def gcc_side(files, folder, root, revision, flags=(), arguments=()):
    folder.mkdir()
    merged, phases = {}, {}
    for phase in ('runtime', 'unit', 'testkit'):
        source = files['unit'] if phase == 'unit' else root / 'src/a.c'
        phases[phase], lines = gcc_phase(files, folder / phase, root, source, revision, flags, arguments)
        for line, (count, branches) in lines.items():
            previous, old_branches = merged.get(line, (0, ()))
            merged[line] = previous + count, [a + b for a, b in zip_longest(old_branches, branches, fillvalue=0)]
    report = gcc_profile(merged)
    path = folder / 'profile.json'
    return {'revision': revision, 'profile_sha256': save(path, report), 'phases': phases}, path


@pytest.fixture(scope='module', name='gcc_braces')
def gcc_braces_fixture(tmp_path_factory):
    home = tmp_path_factory.mktemp('gcc-braces').resolve()
    files = {name: Path(shutil.which(name)).resolve() for name in ('gcc', 'gcov', 'gcov-dump')}
    driver = home / 'driver.c'
    driver.write_text(GCC_DRIVER)
    files['driver'] = home / 'driver.o'
    command(files['gcc'], '-c', driver, '-o', files['driver'])
    files['unit'] = home / 'unit.c'
    files['unit'].write_text('''static volatile int sum;
void f(int x, int y)
{
    sum = x;
#line 6 "unit_fixture.inc"
    sum += y;
}
''')
    root = home / 'candidate'
    (root / 'src').mkdir(parents=True)
    git(root, 'init', '-q', '-b', 'main')
    source = root / 'src/a.c'
    source.write_text(GCC_SOURCE)
    git(root, 'add', '-A')
    git(root, 'commit', '-q', '-m', 'base')
    base = git(root, 'rev-parse', 'HEAD')
    source.write_text(GCC_CANDIDATE)
    git(root, 'commit', '-q', '-am', 'candidate')
    candidate = git(root, 'rev-parse', 'HEAD')
    old_root = home / 'base'
    git(root, 'worktree', 'add', '-q', '--detach', str(old_root), base)
    old, old_report = gcc_side(files, home / 'old', old_root, base)
    new, new_report = gcc_side(files, home / 'new', root, candidate)
    lost, lost_report = gcc_side(files, home / 'lost', root, candidate, arguments=('lose-branch',))
    skipped, skipped_report = gcc_side(files, home / 'skipped', root, candidate, arguments=('skip-line',))
    drift, drift_report = gcc_side(files, home / 'drift', root, candidate, flags=('-DOMIT_STMT',))
    return files, (old_root, root), (old, old_report), {
        'new': (new, new_report), 'lost': (lost, lost_report), 'drift': (drift, drift_report),
        'skipped': (skipped, skipped_report),
    }


def gcc_run(fixture, tmp_path, change=None, variant='new'):
    files, (base_root, root), (base, base_report), candidates = fixture
    candidate, candidate_report = candidates[variant]
    proof = {
        'schema_version': 1, 'tools': {name: sha(files[name]) for name in ('gcov', 'gcov-dump')},
        'base': copy.deepcopy(base), 'candidate': copy.deepcopy(candidate),
    }
    if change == 'brace-branch':
        report = json.loads(base_report.read_bytes())
        row = next(r for r in report['files'][0]['lines'] if r['line_number'] == 12)
        row['branches'] = [{'count': 1, 'blockno': 0, 'fallthrough': False, 'throw': False}]
        base_report = tmp_path / 'base-with-branch.json'
        proof['base']['profile_sha256'] = save(base_report, report)
    elif change == 'missing-phase':
        del proof['base']['phases']['unit']
    elif change == 'wrong-source':
        proof['candidate']['phases']['unit']['source_root'] = str(base_root)
    elif change == 'wrong-revision':
        proof['candidate']['revision'] = base['revision']
    elif change == 'wrong-reader':
        proof['tools']['gcov-dump'] = '0' * 64
    elif change == 'changed-counter':
        proof['base']['phases']['runtime']['raw']['sample.gcda'] = '0' * 64
    elif change == 'omitted-note':
        del proof['base']['phases']['unit']['raw']['sample.gcno']
    elif change == 'substituted-phase':
        other = candidates['drift'][0]['phases']['runtime']
        proof['candidate']['phases']['runtime'].update(scan=other['scan'], raw=other['raw'])
    receipt = tmp_path / 'proof.json'
    digest = save(receipt, proof)
    options = [] if change == 'no-proof' else [
        '--gcc-proof', str(receipt), '--gcc-proof-sha256', '0' * 64 if change == 'wrong-digest' else digest,
        '--gcov', str(files['gcov']), '--gcov-dump', str(files['gcov-dump']),
    ]
    result = subprocess.run(
        [sys.executable, '-I', str(CLI), '--base-profile', str(base_report),
         '--candidate-profile', str(candidate_report), '--base-root', str(base_root),
         '--candidate-root', str(root), '--base-rev', base['revision'],
         '--candidate-rev', candidate['revision'], *options],
        capture_output=True, text=True, check=False,
    )
    return result.returncode, json.loads(result.stdout)


def test_real_gcc_exit_attribution(gcc_braces, tmp_path):
    code, verdict = gcc_run(gcc_braces, tmp_path, 'no-proof')
    assert code == 2 and "15, None) (base line 12)" in verdict['reason']
    code, verdict = gcc_run(gcc_braces, tmp_path)
    assert code == 0 and verdict == {'status': 'ok', 'compared': 9, 'lost': []}


@pytest.mark.parametrize(('change', 'reason'), [
    ('wrong-digest', 'SHA-256 mismatch'), ('wrong-reader', 'SHA-256 mismatch'),
    ('missing-phase', 'requires fields runtime unit testkit'), ('wrong-source', 'source identity mismatch'),
    ('wrong-revision', 'comparison revision mismatch'), ('changed-counter', 'SHA-256 mismatch'),
    ('omitted-note', 'raw counter census mismatch'), ('brace-branch', 'executability drift'),
    ('substituted-phase', 'raw counters do not reconstruct phase file'),
])
def test_invalid_gcc_proof_fails_closed(gcc_braces, tmp_path, change, reason):
    code, verdict = gcc_run(gcc_braces, tmp_path, change)
    assert code == 2 and reason in verdict['reason']


def test_gcc_proof_preserves_genuine_drift_and_lost_branch(gcc_braces, tmp_path):
    code, verdict = gcc_run(gcc_braces, tmp_path, variant='drift')
    assert code == 2 and "10, None) (base line 7)" in verdict['reason']
    code, verdict = gcc_run(gcc_braces, tmp_path, variant='lost')
    assert code == 1 and verdict == {
        'status': 'lost', 'compared': 9, 'lost': [{'path': 'src/a.c', 'line': 10, 'branch': 1}],
    }
    code, verdict = gcc_run(gcc_braces, tmp_path, variant='skipped')
    assert code == 1 and verdict == {'status': 'lost', 'compared': 9, 'lost': [
        {'path': 'src/a.c', 'line': 10, 'branch': 0}, {'path': 'src/a.c', 'line': 11, 'branch': None},
    ]}
