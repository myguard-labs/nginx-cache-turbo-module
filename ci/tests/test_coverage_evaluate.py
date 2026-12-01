import importlib.util
from datetime import date
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location('coverage_gate', Path(__file__).parents[1] / 'coverage/gate/gate.py')
if SPEC is None:
    raise ImportError('could not create coverage_gate module spec')
if SPEC.loader is None:
    raise ImportError('coverage_gate module spec has no loader')
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)


@pytest.fixture
def project(tmp_path, monkeypatch):
    (tmp_path / 'src').mkdir()
    (tmp_path / 'src/a.c').write_text('int x;')
    monkeypatch.chdir(tmp_path)
    return tmp_path


def exclusion(**changes):
    entry = {'path': 'src/a.c', 'line': 2, 'modes': ['stable', 'branch'],
             'reason': 'unreachable error path', 'owner': 'maintainer', 'expires': date(9999, 1, 1)}
    entry.update(changes)
    return entry


def run(project, lines, branches, mode='branch', exclusions=None):
    records = {str(project / 'src/a.c'): {'lines': lines, 'branches': branches}}
    return gate.evaluate(records, str(project), {}, [], mode, exclusions or {})[0]


def test_covered_line(project):
    assert run(project, {1: 1}, {}, 'stable') == []


def test_covered_branches(project):
    assert run(project, {1: 1}, {1: [1, 2]}) == []


@pytest.mark.usefixtures('project')
def test_required_rationale():
    _, problems = gate.load_exclusions({'version': 1, 'exclusions': [exclusion()]}, 'stable')
    assert problems == []


def test_uncovered_sites_and_modes(project):
    assert run(project, {1: 0}, {1: [1, 0, 2]}) == [
        'src/a.c:1: line never executed', 'src/a.c:1: branch 1 never executed']
    assert run(project, {1: 0}, {1: [0]}, 'stable') == ['src/a.c:1: line never executed']
    assert run(project, {}, {}, 'stable') == []
    assert run(project, {}, {}) == ['branch mode report carries no branch data']


@pytest.mark.parametrize(('text', 'expected'), [('', False), (' /* a */ // b\n ', False),
    ('"//"', True), ("'/'", True), ('/* unterminated', True), ('//x\nint x;', True)])
def test_lexical_screen(text, expected):
    assert gate._has_code(text) is expected


def test_exact_exclusions(project):
    entry = exclusion()
    branch = exclusion(branch=1, modes=['branch'])
    selected, problems = gate.load_exclusions({'version': 1, 'exclusions': [entry, branch]}, 'branch')
    assert problems == []
    assert run(project, {2: 0}, {2: [1, 0]}, exclusions=selected) == []
    assert 'exclusion' in run(project, {3: 1}, {3: [1]}, exclusions=selected)[0]
    assert 'stale' in run(project, {2: 1}, {2: [1, 0]}, exclusions=selected)[0]
    selected, problems = gate.load_exclusions({'version': 1, 'exclusions': [branch]}, 'stable')
    assert selected == {} and problems == []


@pytest.mark.parametrize('entries', [
    [exclusion(), exclusion()], [exclusion(expires=date(2000, 1, 1))],
    [exclusion(reason=' ')], [exclusion(path='../a.c')], [exclusion(line=0)],
    [exclusion(modes=['unknown'])], [exclusion(branch=0, modes=['stable'])],
    [exclusion(expires='9999-01-01')], [exclusion(owner=None)],
])
def test_invalid_exclusions(entries):
    _, problems = gate.load_exclusions({'version': 1, 'exclusions': entries}, 'branch')
    assert problems and all('exclusion' in problem for problem in problems)


def test_invalid_schema_and_mode():
    assert gate.load_exclusions({}, 'stable')[1]
    assert gate.load_exclusions({'version': 1, 'exclusions': []}, 'other')[1]


def test_exclusion_matches_through_aliased_root(project, tmp_path_factory):
    alias = tmp_path_factory.mktemp('alias') / 'root'
    alias.symlink_to(project)
    records = {str(project / 'src/a.c'): {'lines': {1: 1, 2: 0}, 'branches': {}}}
    problems = gate.evaluate(records, str(alias), {}, [], 'stable',
                             {'src/a.c': [{'line': 2}]})[0]
    assert problems == []
