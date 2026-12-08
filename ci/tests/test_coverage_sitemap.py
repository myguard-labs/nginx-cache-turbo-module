# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
import importlib.util
import os
import subprocess
from pathlib import Path

import pytest

GATE = Path(__file__).parents[1] / 'coverage/gate'


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, GATE / file)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sitemap = load('coverage_sitemap', 'sitemap.py')
baseline = load('coverage_baseline', 'baseline.py')
gate = load('coverage_gate', 'gate.py')

ENV = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}


def git(root, *args):
    return subprocess.run(
        ['git', '-C', str(root), '-c', 'user.name=t', '-c', 'user.email=t@example.invalid',
         '-c', 'commit.gpgsign=false', *args],
        check=True, capture_output=True, text=True, env=ENV,
    ).stdout.strip()


class Repo:
    def __init__(self, root):
        Path(root).mkdir()
        self.root = Path(os.path.realpath(root))
        git(self.root, 'init', '-q', '-b', 'main')

    def commit(self, files, remove=()):
        for name, body in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body)
        for name in remove:
            (self.root / name).unlink()
        git(self.root, 'add', '-A')
        git(self.root, 'commit', '-q', '--allow-empty', '-m', 'c')
        return git(self.root, 'rev-parse', 'HEAD')

    def records(self, files):
        """{relative path: (lines, branches)} -> parse_profile-shaped records."""
        return {
            str(self.root / name): {'lines': dict(lines), 'branches': dict(branches)}
            for name, (lines, branches) in files.items()
        }

    def map(self, base_records, candidate_records, base, candidate):
        return sitemap.map_sites(
            self.records(base_records), self.records(candidate_records),
            candidate_root=self.root, base=base, candidate=candidate,
        )


def text(count, prefix='l'):
    return ''.join(f'{prefix}{i}\n' for i in range(1, count + 1))


@pytest.fixture(name='repo')
def repo_fixture(tmp_path):
    return Repo(tmp_path / 'repo')


def test_identical_commits_map_identity(repo):
    head = repo.commit({'src/a.c': text(5)})
    profile = {'src/a.c': ({1: 3, 2: 0, 4: 1}, {2: [0, 1]})}
    base, candidate = repo.map(profile, profile, head, head)
    expected = {
        ('src/a.c', 1, None): 3, ('src/a.c', 2, None): 0, ('src/a.c', 4, None): 1,
        ('src/a.c', 2, 0): 0, ('src/a.c', 2, 1): 1,
    }
    assert base == candidate == expected
    # Defaulted commits resolve to the clean HEAD of the root.
    assert sitemap.map_sites(repo.records(profile), repo.records(profile), candidate_root=repo.root) == (expected, expected)


def test_hunk_shifts_later_base_lines(repo):
    old = repo.commit({'src/a.c': text(10)})
    lines = text(10).splitlines(keepends=True)
    lines[2:2] = ['new1\n', 'new2\n', 'new3\n']  # insert after base line 2
    new = repo.commit({'src/a.c': ''.join(lines)})
    base, candidate = repo.map(
        {'src/a.c': ({2: 1, 8: 4}, {8: [1, 0]})},
        {'src/a.c': ({2: 1, 4: 0, 11: 5}, {11: [0, 0]})},
        old, new,
    )
    assert base == {('src/a.c', 2, None): 1, ('src/a.c', 11, None): 4, ('src/a.c', 11, 0): 1, ('src/a.c', 11, 1): 0}
    assert candidate == {('src/a.c', 2, None): 1, ('src/a.c', 11, None): 5, ('src/a.c', 11, 0): 0, ('src/a.c', 11, 1): 0}


def test_shift_arithmetic_across_mixed_hunks():
    # base: delete 2-3, replace 6 by two lines, insert one line after 9
    hunks = [(2, 2, 1, 0), (6, 1, 4, 2), (9, 0, 9, 1)]
    mapped = {line: sitemap._shift(line, hunks, 0) for line in range(1, 12)}
    assert mapped == {1: 1, 2: None, 3: None, 4: 2, 5: 3, 6: None, 7: 6, 8: 7, 9: 8, 10: 10, 11: 11}
    for line, target in mapped.items():
        if target is not None:
            assert sitemap._shift(target, hunks, 2) == line
    assert [sitemap._shift(line, hunks, 2) for line in (4, 5, 9)] == [None, None, None]


def test_changed_added_deleted_and_renamed_are_excluded(repo):
    old = repo.commit({
        'src/a.c': text(6), 'src/gone.c': text(3), 'src/moved.c': text(3, 'm'), 'src/same.c': text(2),
    })
    lines = text(6).splitlines(keepends=True)
    lines[2] = 'changed\n'  # line 3 changed, line 4 deleted below
    del lines[3]
    git(repo.root, 'mv', 'src/moved.c', 'src/renamed.c')
    new = repo.commit({'src/a.c': ''.join(lines), 'src/added.c': text(3)}, remove=['src/gone.c'])
    # Every line is executable but none drifts at an unchanged position.
    base_profile = {
        'src/a.c': ({i: 1 for i in range(1, 7)}, {}),
        'src/same.c': ({1: 1}, {}),
    }
    candidate_profile = {
        'src/a.c': ({i: 1 for i in range(1, 6)}, {3: [1]}),
        'src/added.c': ({1: 1}, {}),
        'src/renamed.c': ({1: 1}, {}),
        'src/same.c': ({1: 1}, {}),
    }
    base_profile['src/gone.c'] = ({1: 1}, {})
    base_profile['src/moved.c'] = ({1: 9}, {})
    base, candidate = repo.map(base_profile, candidate_profile, old, new)
    assert set(base) == set(candidate) == {
        ('src/a.c', 1, None), ('src/a.c', 2, None), ('src/a.c', 4, None), ('src/a.c', 5, None),
        ('src/same.c', 1, None),
    }
    assert base[('src/a.c', 4, None)] == 1  # base line 5 shifted up by the deletion


def test_binary_and_untracked_files_are_excluded(repo):
    (repo.root / 'src').mkdir()
    (repo.root / 'src/b.c').write_bytes(b'\0bin\n')
    old = repo.commit({'src/a.c': text(2)})
    (repo.root / 'src/b.c').write_bytes(b'\0bin2\n')
    new = repo.commit({})
    (repo.root / 'src/untracked.c').write_text(text(2))
    profile = {'src/b.c': ({1: 1}, {}), 'src/untracked.c': ({1: 1}, {}), 'src/a.c': ({1: 2}, {})}
    other = {'src/b.c': ({2: 1}, {}), 'src/untracked.c': ({2: 0}, {}), 'src/a.c': ({1: 0}, {})}
    base, candidate = repo.map(profile, other, old, new)
    assert base == {('src/a.c', 1, None): 2} and candidate == {('src/a.c', 1, None): 0}



def test_unchanged_binary_file_maps_identically(repo):
    """A binary blob identical in both commits is not diffed, so it maps 1:1."""
    (repo.root / 'src').mkdir()
    (repo.root / 'src/b.c').write_bytes(b'\0bin\nline2\n')
    head = repo.commit({'src/a.c': text(2)})
    assert git(repo.root, 'diff', '--numstat', head, head) == ''
    profile = {'src/b.c': ({1: 1, 2: 0}, {2: [0, 1]})}
    other = {'src/b.c': ({1: 0, 2: 3}, {2: [1, 0]})}
    base, candidate = repo.map(profile, other, head, head)
    assert base == {
        ('src/b.c', 1, None): 1, ('src/b.c', 2, None): 0,
        ('src/b.c', 2, 0): 0, ('src/b.c', 2, 1): 1,
    }
    assert candidate == {
        ('src/b.c', 1, None): 0, ('src/b.c', 2, None): 3,
        ('src/b.c', 2, 0): 1, ('src/b.c', 2, 1): 0,
    }
    assert baseline.lost_coverage(base, candidate) == {('src/b.c', 1, None), ('src/b.c', 2, 1)}
    with pytest.raises(ValueError, match=r"executability drift at \('src/b.c', 2, None\)"):
        repo.map(profile, {'src/b.c': ({1: 1}, {})}, head, head)

@pytest.mark.parametrize(
    ('base_profile', 'candidate_profile', 'message'),
    [
        ({'src/a.c': ({5: 1}, {})}, {'src/a.c': ({}, {})}, r"executability drift at \('src/a.c', 8, None\) \(base line 5\)"),
        ({'src/a.c': ({}, {})}, {'src/a.c': ({8: 0}, {})}, r"executability drift at \('src/a.c', 8, None\)"),
        ({'src/a.c': ({5: 1}, {})}, {}, r"executability drift at \('src/a.c', 8, None\)"),
        ({'src/a.c': ({5: 1}, {5: [1, 0]})}, {'src/a.c': ({8: 1}, {8: [1]})}, r"branch count drift at \('src/a.c', 8, None\)"),
        ({'src/a.c': ({5: 1}, {})}, {'src/a.c': ({8: 1}, {8: [0]})}, r"branch count drift at \('src/a.c', 8, None\)"),
    ],
    ids=['base-only', 'candidate-only', 'file-missing', 'branch-count', 'branches-added'],
)
def test_drift_at_unchanged_line_fails_closed(repo, base_profile, candidate_profile, message):
    old = repo.commit({'src/a.c': text(10)})
    new = repo.commit({'src/a.c': 'x\ny\nz\n' + text(10)})
    with pytest.raises(ValueError, match=message):
        repo.map(base_profile, candidate_profile, old, new)


def test_drift_inside_changed_hunk_is_excluded(repo):
    old = repo.commit({'src/a.c': text(4)})
    new = repo.commit({'src/a.c': 'l1\nX\nl3\nl4\n'})
    base, candidate = repo.map({'src/a.c': ({2: 1}, {2: [1]})}, {'src/a.c': ({}, {})}, old, new)
    assert base == candidate == {}


def test_end_to_end_lost_unchanged_site_after_shift(repo, tmp_path, monkeypatch):
    source = ''.join(f'int f{i};\n' for i in range(1, 9))
    old = repo.commit({'src/a.c': source})
    repo.commit({'src/a.c': 'int g0;\nint g1;\n' + source})
    base_root = Path(os.path.realpath(tmp_path / 'base'))
    git(repo.root, 'worktree', 'add', '-q', '--detach', str(base_root), old)

    def profile(root, lines):
        monkeypatch.chdir(root)
        return gate.parse_profile({'gcovr/format_version': '0.6', 'files': [{
            'file': 'src/a.c', 'functions': [],
            'lines': [{'line_number': n, 'count': c, 'branches': [
                {'blockno': 0, 'count': b, 'fallthrough': False, 'throw': False} for b in branch
            ]} for n, c, branch in lines],
        }]})

    # Base line 6 is hit; after the two-line insertion it is candidate line 8.
    base_records = profile(base_root, [(3, 1, []), (6, 4, [2, 1])])
    candidate_records = profile(repo.root, [(1, 1, []), (5, 1, []), (8, 0, [0, 1])])
    base, candidate = sitemap.map_sites(
        base_records, candidate_records, candidate_root=repo.root, base_root=base_root,
    )
    assert baseline.lost_coverage(base, candidate) == {('src/a.c', 8, None), ('src/a.c', 8, 0)}
    # An unshifted map would compare base line 6 against candidate line 6.
    assert ('src/a.c', 6, None) not in base


def test_invalid_input_is_rejected(repo, tmp_path):
    head = repo.commit({'src/a.c': text(2), 'src/b c.c': text(1)})
    good = {'lines': {1: 1}, 'branches': {}}
    root = str(repo.root)
    cases = [
        ({str(tmp_path / 'outside.c'): good}, 'outside'),
        ({'src/a.c': good}, 'canonical absolute'),
        ({root + '/src/../src/a.c': good}, 'canonical absolute'),
        ({root + '/src/b c.c': good}, 'unsafe path'),
        ({root + '/src/a.c': {'lines': {1: -1}, 'branches': {}}}, 'invalid execution count'),
        ({root + '/src/a.c': {'lines': {1: True}, 'branches': {}}}, 'invalid execution count'),
        ({root + '/src/a.c': {'lines': {0: 1}, 'branches': {}}}, 'invalid line number'),
        ({root + '/src/a.c': {'lines': {1: 1}, 'branches': {2: [1]}}}, 'invalid branches'),
        ({root + '/src/a.c': {'lines': {1: 1}}}, 'invalid record'),
        ([], 'must be a mapping'),
    ]
    for records, message in cases:
        with pytest.raises(ValueError, match=message):
            sitemap.map_sites(records, {}, candidate_root=repo.root, base=head, candidate=head)
    for rev in ('-n', '', 'nope', head + '^^^'):
        with pytest.raises(ValueError):
            sitemap.map_sites({}, {}, candidate_root=repo.root, base=rev, candidate=head)


def test_symlinked_record_path_is_rejected(repo):
    head = repo.commit({'src/a.c': text(2)})
    (repo.root / 'link.c').symlink_to(repo.root / 'src/a.c')
    with pytest.raises(ValueError, match='canonical absolute'):
        sitemap.map_sites({str(repo.root / 'link.c'): {'lines': {}, 'branches': {}}}, {},
                          candidate_root=repo.root, base=head, candidate=head)


def test_dirty_root_cannot_default_to_head(repo):
    repo.commit({'src/a.c': text(2)})
    (repo.root / 'src/a.c').write_text('dirty\n')
    with pytest.raises(ValueError, match='tracked changes'):
        sitemap.map_sites({}, {}, candidate_root=repo.root)


def test_inherited_git_repository_variables_are_ignored(repo, tmp_path, monkeypatch):
    other = Repo(tmp_path / 'other')
    other.commit({'src/a.c': 'other\n'})
    old = repo.commit({'src/a.c': text(3)})
    new = repo.commit({'src/a.c': 'x\n' + text(3)})
    monkeypatch.setenv('GIT_DIR', str(other.root / '.git'))
    monkeypatch.setenv('GIT_DIFF_OPTS', '--unified=5')
    base, _ = repo.map({'src/a.c': ({2: 1}, {})}, {'src/a.c': ({3: 1}, {})}, old, new)
    assert base == {('src/a.c', 3, None): 1}
