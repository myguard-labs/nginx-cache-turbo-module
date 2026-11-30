import importlib.util
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location('coverage_gate', Path(__file__).parents[1] / 'coverage/gate/gate.py')
if SPEC is None or SPEC.loader is None:
    raise ImportError('cannot load coverage gate module')
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)


@pytest.fixture(name='project')
def project_fixture(tmp_path, monkeypatch):
    (tmp_path / 'src').mkdir()
    (tmp_path / 'src/a.c').write_text('a')
    (tmp_path / 'src/b.h').write_text('b')
    (tmp_path / 'other.c').write_text('c')
    monkeypatch.chdir(tmp_path)
    return tmp_path


def branch(count, block=0):
    return {'blockno': block, 'count': count, 'fallthrough': False, 'throw': False}


def line(number=1, count=1, branches=None):
    return {'line_number': number, 'count': count, 'branches': branches or []}


def file(name, lines=None):
    return {'file': str(name), 'functions': [], 'lines': lines or []}


def profile(*files):
    return {'gcovr/format_version': '0.6', 'files': list(files)}


def test_real_shape_counters(project):
    doc = profile(file('src/a.c', [line(215, 3, [branch(0), branch(1, 1), branch(0, 2), branch(4, 2)])]),
                  file(project / 'src/b.h', [line(1, 0)]), file('other.c'))
    records = gate.parse_profile(doc)
    assert records[str(project / 'src/a.c')] == {'lines': {215: 3}, 'branches': {215: [0, 1, 0, 4]}}
    assert records[str(project / 'src/b.h')]['lines'] == {1: 0}
    assert records[str(project / 'other.c')] == {'lines': {}, 'branches': {}}
    assert gate.classify(project / 'src/a.c', project) == 'owned'
    assert gate.classify(project / 'other.c', project) == 'unowned'


def test_path_rejection(project, tmp_path):
    (project / 'src/alias.c').symlink_to('a.c')
    (project / 'src/escape.c').symlink_to(tmp_path.parent / 'outside.c')
    for name in ('src/alias.c', 'src/escape.c', '../outside.c', 'src/../other.c', 'src//a.c'):
        with pytest.raises((ValueError, TypeError)):
            gate.parse_profile(profile(file(name)))
    assert gate.classify(project / 'src/alias.c', project) == 'unowned'


def test_contained_path_is_accepted(project):
    assert str(project / 'src/a.c') in gate.parse_profile(profile(file('src/a.c')))


def test_duplicate_file_and_line(project):
    with pytest.raises(ValueError, match='duplicate file'):
        gate.parse_profile(profile(file('src/a.c'), file(project / 'src/a.c')))
    with pytest.raises(ValueError, match='duplicate line'):
        gate.parse_profile(profile(file('src/a.c', [line(), line()])))


@pytest.mark.parametrize('bad', [None, {}, {'gcovr/format_version': '0.5', 'files': []},
                                  {'gcovr/format_version': '0.6', 'files': None}])
def test_bad_document(bad):
    with pytest.raises((ValueError, TypeError)):
        gate.parse_profile(bad)


@pytest.mark.parametrize('change', [
    lambda f: f.pop('functions'), lambda f: f.pop('lines'), lambda f: f.pop('file'),
    lambda f: f['lines'][0].pop('branches'), lambda f: f['lines'][0].pop('count'),
    lambda f: f['lines'][0].update(count=True), lambda f: f['lines'][0].update(count=-1),
    lambda f: f['lines'][0].update(line_number=0), lambda f: f['lines'][0].update(line_number=True),
    lambda f: f['lines'][0]['branches'][0].update(count=False),
    lambda f: f['lines'][0]['branches'][0].update(blockno=-1),
    lambda f: f['lines'][0]['branches'][0].update(throw=0),
])
@pytest.mark.usefixtures('project')
def test_invalid_unowned_records(change):
    item = file('other.c', [line(branches=[branch(1)])])
    change(item)
    with pytest.raises((ValueError, TypeError)):
        gate.parse_profile(profile(item))


def test_trailing_separator_rejected():
    with pytest.raises(ValueError, match='trailing separator'):
        gate.parse_profile(profile(file('src/a.c/')))


def test_non_regular_and_unsupported_paths(project):
    (project / 'src/other.txt').write_text('text')
    with pytest.raises(ValueError, match='not a regular file'):
        gate.parse_profile(profile(file('src')))
    assert gate.classify(project / 'src/other.txt', project) == 'unowned'
    assert gate.parse_profile(profile()) == {}


@pytest.mark.parametrize('change', [
    lambda f: f['lines'][0].pop('line_number'),
    lambda f: f['lines'][0].update(count=1.5),
    lambda f: f['lines'][0].update(count='1'),
    lambda f: f['lines'][0].update(branches={}),
    lambda f: f['lines'][0].update(branches=[None]),
])
@pytest.mark.usefixtures('project')
def test_more_invalid_line_boundaries(change):
    item = file('src/a.c', [line()])
    change(item)
    with pytest.raises((ValueError, TypeError)):
        gate.parse_profile(profile(item))
