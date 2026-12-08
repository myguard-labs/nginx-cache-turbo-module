# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
import copy
import importlib.util
import json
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


baseprofile = load('coverage_baseprofile', 'baseprofile.py')
sitemap = load('coverage_sitemap', 'sitemap.py')
baseline = load('coverage_baseline', 'baseline.py')

ENV = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
BASE, CANDIDATE = 'b' * 40, 'c' * 40


def git(root, *args):
    return subprocess.run(
        ['git', '-C', str(root), '-c', 'user.name=t', '-c', 'user.email=t@example.invalid',
         '-c', 'commit.gpgsign=false', *args],
        check=True, capture_output=True, text=True, env=ENV,
    ).stdout.strip()


def plan(root, head, base, **config):
    """A capture plan carrying only what require_comparable reads, rooted at root."""
    steps = [['bash', f'{root}/ci/tools/ci-build.sh', 'nginx'],
             ['python3', f'{root}/ci/tools/test_runtime.py', '--testkit=/opt/testkit']]
    document = {
        'schema_version': 1,
        'source_root': root,
        'platform': 'unix64',
        'inputs': [], 'profiles': [], 'merge': {},
        'tools': {tool: {'path': f'/usr/bin/{tool}', 'sha256': '1' * 64} for tool in baseprofile.TOOLS},
        'identity': {
            'candidate': {'head': head, 'merge_base': base},
            'base': {'head': base},
            'config': {
                'compiler_version': 'gcc 14.2.0',
                'gcovr_version': '7.2',
                'flags': ['--coverage', '-O0', f'-I{root}/src', f'-fprofile-prefix-map={root}=.'],
                'testkit_commit': 'e' * 40,
                'test_commands': steps,
                'selected_tests': ['runtime-build', 'runtime-tests'],
                'merge_recipe': 'runtime,testkit,unit',
            },
        },
    }
    document['identity']['config'].update(config)
    return document


def pair(**config):
    """(base plan, candidate plan) for disjoint sibling roots; config edits the base."""
    return (plan('/w/base', BASE, BASE, **config), plan('/w/candidate', CANDIDATE, BASE))


def test_comparable_profiles_return_the_commit_pair():
    assert baseprofile.require_comparable(*pair()) == (BASE, CANDIDATE)


MISMATCHES = [
    ('config.compiler_version', lambda p: p['identity']['config'].update(compiler_version='gcc 14.3.0')),
    ('config.gcovr_version', lambda p: p['identity']['config'].update(gcovr_version='8.0')),
    ('config.flags', lambda p: p['identity']['config']['flags'].append('-O2')),
    ('config.testkit_commit', lambda p: p['identity']['config'].update(testkit_commit='f' * 40)),
    ('config.test_commands', lambda p: p['identity']['config']['test_commands'][1].append('--fault-injection')),
    ('config.selected_tests', lambda p: p['identity']['config'].update(selected_tests=['runtime-build', 'other'])),
    ('config.merge_recipe', lambda p: p['identity']['config'].update(merge_recipe='runtime')),
    ('tools.compiler', lambda p: p['tools']['compiler'].update(sha256='2' * 64)),
    ('tools.gcov', lambda p: p['tools']['gcov'].update(sha256='2' * 64)),
    ('platform', lambda p: p.update(platform='unix32')),
    ('base commit', lambda p: p['identity']['candidate'].update(head='d' * 40)),
]


@pytest.mark.parametrize(('field', 'edit'), MISMATCHES, ids=[m[0] for m in MISMATCHES])
def test_each_provenance_difference_fails_closed(field, edit):
    base, candidate = pair()
    baseprofile.require_comparable(base, candidate)
    edit(base)
    with pytest.raises(ValueError, match=f'not comparable: {field}$'):
        baseprofile.require_comparable(base, candidate)


def test_every_mismatch_is_named():
    base, candidate = pair(testkit_commit='f' * 40, merge_recipe='x')
    base['tools']['gcovr']['sha256'] = '3' * 64
    with pytest.raises(ValueError, match='not comparable: tools.gcovr, config.testkit_commit, config.merge_recipe$'):
        baseprofile.require_comparable(base, candidate)


def test_cross_root_references_are_not_normalized():
    # A base built against the candidate source (or the reverse) keeps the
    # other root literally, so it cannot pass as comparable.
    base, candidate = pair()
    base['identity']['config']['flags'][2] = '-I/w/candidate/src'
    with pytest.raises(ValueError, match='config.flags'):
        baseprofile.require_comparable(base, candidate)
    base, candidate = pair()
    candidate['identity']['config']['flags'][2] = '-I/w/base/src'
    with pytest.raises(ValueError, match='config.flags'):
        baseprofile.require_comparable(base, candidate)


@pytest.mark.parametrize('tail', ['/../deps', '/./src', '//src', '/src/'], ids=['dotdot', 'dot', 'empty', 'trailing'])
def test_paths_that_may_leave_the_root_are_not_normalized(tail):
    # /w/base/../deps and /w/candidate/../deps name different directories
    # outside each checkout; replacing the root would make them look equal.
    base, candidate = pair()
    base['identity']['config']['flags'][2] = f'-I/w/base{tail}'
    candidate['identity']['config']['flags'][2] = f'-I/w/candidate{tail}'
    with pytest.raises(ValueError, match='not comparable: config.flags$'):
        baseprofile.require_comparable(base, candidate)
    assert baseprofile._normalize(f'-I/w/base{tail}', '/w/base') == f'-I/w/base{tail}'


def test_outside_paths_must_match_exactly():
    base, candidate = pair()
    base['identity']['config']['test_commands'][1][2] = '--testkit=/opt/testkit2'
    with pytest.raises(ValueError, match='config.test_commands'):
        baseprofile.require_comparable(base, candidate)


def test_root_is_replaced_only_as_a_whole_path():
    assert baseprofile._normalize(['/w/base', '/w/base/x', '-I/w/base/x', 'a=/w/base:'], '/w/base') == [
        '<source-root>', '<source-root>/x', '-I<source-root>/x', 'a=<source-root>:']
    assert baseprofile._normalize(['/w/based/x', '/x/w/base/y', '/w/base.old', '-Ix/w/base', '--I/w/base'],
                                  '/w/base') == ['/w/based/x', '/x/w/base/y', '/w/base.old', '-Ix/w/base', '--I/w/base']
    assert baseprofile._normalize(['/w/base /w/base', 7], '/w/base') == ['<source-root> <source-root>', 7]


@pytest.mark.parametrize(('base_root', 'candidate_root'), [
    ('/w/repo', '/w/repo'), ('/w/repo/base', '/w/repo'), ('/w/repo', '/w/repo/candidate')])
def test_overlapping_roots_are_rejected(base_root, candidate_root):
    with pytest.raises(ValueError, match='must be disjoint'):
        baseprofile.require_comparable(plan(base_root, BASE, BASE), plan(candidate_root, CANDIDATE, BASE))


@pytest.mark.parametrize(('edit', 'message'), [
    (lambda p: p.pop('merge'), 'invalid fields'),
    (lambda p: p.update(schema_version=2), 'unsupported capture plan version'),
    (lambda p: p.update(source_root='w/base'), 'normalized absolute path'),
    (lambda p: p.update(source_root='/w/base/'), 'normalized absolute path'),
    (lambda p: p.update(platform='win'), 'invalid platform'),
    (lambda p: p['tools'].pop('linker'), 'tools: invalid fields'),
    (lambda p: p['tools']['gcov'].update(sha256='G' * 64), 'invalid sha256'),
    (lambda p: p['identity']['config'].update(selected_tests=['a', 'a']), 'duplicate'),
    (lambda p: p['identity']['config'].update(testkit_commit='main'), 'invalid git identity'),
    (lambda p: p['identity']['config'].update(flags='-O0'), 'expected string array'),
    (lambda p: p['identity'].update(extra=1), 'identity: invalid fields'),
])
def test_malformed_plans_are_rejected(edit, message):
    base, candidate = pair()
    for victim in (base, candidate):
        broken = copy.deepcopy(victim)
        edit(broken)
        args = (broken, candidate) if victim is base else (base, broken)
        with pytest.raises(ValueError, match=message):
            baseprofile.require_comparable(*args)


def test_cli_check_exit_status(tmp_path, capsys):
    base, candidate = pair()
    (tmp_path / 'base.json').write_text(json.dumps(base))
    (tmp_path / 'candidate.json').write_text(json.dumps(candidate))
    argv = ['check', str(tmp_path / 'base.json'), str(tmp_path / 'candidate.json')]
    assert baseprofile.main(argv) == 0
    assert json.loads(capsys.readouterr().out) == {'status': 'comparable', 'base': BASE, 'candidate': CANDIDATE}
    base['identity']['config']['flags'] = ['-O2']
    (tmp_path / 'base.json').write_text(json.dumps(base))
    assert baseprofile.main(argv) == 2
    assert json.loads(capsys.readouterr().out)['reason'] == 'base profile is not comparable: config.flags'
    (tmp_path / 'base.json').write_text('{"schema_version": 1, "schema_version": 1}')
    assert baseprofile.main(argv) == 2
    assert 'duplicate JSON key' in json.loads(capsys.readouterr().out)['reason']
    assert baseprofile.main(['check', str(tmp_path / 'missing.json'), str(tmp_path / 'candidate.json')]) == 2


@pytest.fixture(name='repo')
def repo_fixture(tmp_path):
    root = tmp_path / 'candidate'
    root.mkdir()
    root = Path(os.path.realpath(root))
    git(root, 'init', '-q', '-b', 'main')
    (root / 'src').mkdir()
    (root / 'src/a.c').write_text('a\nb\nc\n')
    git(root, 'add', '-A')
    git(root, 'commit', '-q', '-m', 'base')
    base = git(root, 'rev-parse', 'HEAD')
    (root / 'src/a.c').write_text('new\na\nb\nc\n')
    git(root, 'commit', '-q', '-am', 'candidate')
    return root, base, git(root, 'rev-parse', 'HEAD')


def test_prepare_then_compare_then_map(repo, tmp_path):
    root, base, candidate = repo
    out = tmp_path / 'base'
    assert baseprofile.prepare(root, base, str(out)) == base
    assert (out / 'src/a.c').read_text() == 'a\nb\nc\n'
    base_plan = plan(str(out), base, base)
    candidate_plan = plan(str(root), candidate, base)
    pair_commits = baseprofile.require_comparable(base_plan, candidate_plan)
    assert pair_commits == (base, candidate)
    old = {str(out / 'src/a.c'): {'lines': {1: 1, 3: 2}, 'branches': {}}}
    new = {str(root / 'src/a.c'): {'lines': {1: 1, 2: 1, 4: 0}, 'branches': {}}}
    mapped = sitemap.map_sites(old, new, candidate_root=root, base_root=out,
                               base=pair_commits[0], candidate=pair_commits[1])
    assert baseline.lost_coverage(*mapped) == {('src/a.c', 4, None)}


def test_prepare_rejects_unsafe_requests(repo, tmp_path):
    root, base, _ = repo
    with pytest.raises(ValueError, match='full commit id'):
        baseprofile.prepare(root, base[:12], str(tmp_path / 'short'))
    with pytest.raises(ValueError, match='full commit id'):
        baseprofile.prepare(root, '--orphan', str(tmp_path / 'opt'))
    (tmp_path / 'taken').mkdir()
    with pytest.raises(ValueError, match='already exists'):
        baseprofile.prepare(root, base, str(tmp_path / 'taken'))
    with pytest.raises(ValueError, match='must be disjoint'):
        baseprofile.prepare(root, base, str(root / 'nested'))
    with pytest.raises(ValueError, match='git rev-parse failed'):
        baseprofile.prepare(root, '0' * 40, str(tmp_path / 'unknown'))
    assert not (tmp_path / 'unknown').exists()
    assert baseprofile.main(['prepare', '--root', str(root), '--base', base[:7], '--out', str(tmp_path / 'x')]) == 2


def worktrees(root):
    return [line for line in git(root, 'worktree', 'list', '--porcelain').splitlines() if line.startswith('worktree ')]


@pytest.mark.parametrize('failure', ['dirty', 'head', 'status-error'])
def test_failed_prepare_leaves_no_registered_worktree(repo, tmp_path, monkeypatch, failure):
    root, base, _ = repo
    out = tmp_path / 'base'
    real = baseprofile._git  # pylint: disable=protected-access

    def faulty(where, *args):
        result = real(where, *args)
        if str(where) == str(out):
            if failure == 'dirty' and args[0] == 'status':
                return ' M src/a.c'
            if failure == 'head' and args[0] == 'rev-parse':
                return 'f' * 40
            if failure == 'status-error' and args[0] == 'status':
                raise ValueError('git status failed')
        return result

    monkeypatch.setattr(baseprofile, '_git', faulty)
    match = 'git status failed' if failure == 'status-error' else 'does not hold a clean'
    with pytest.raises(ValueError, match=match):
        baseprofile.prepare(root, base, str(out))
    assert worktrees(root) == [f'worktree {root}']
    assert not out.exists()


def test_cleanup_failure_does_not_mask_the_original_error(repo, tmp_path, monkeypatch):
    root, base, _ = repo
    out = tmp_path / 'base'
    real = baseprofile._git  # pylint: disable=protected-access

    def faulty(where, *args):
        if args[0] == 'worktree' and args[1] in ('remove', 'prune'):
            raise ValueError('cleanup failed')
        if str(where) == str(out) and args[0] == 'status':
            return ' M src/a.c'
        return real(where, *args)

    monkeypatch.setattr(baseprofile, '_git', faulty)
    with pytest.raises(ValueError, match='does not hold a clean'):
        baseprofile.prepare(root, base, str(out))
