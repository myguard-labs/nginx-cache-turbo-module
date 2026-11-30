import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location('seal', Path(__file__).parents[1] / 'coverage/gate/seal.py')
if SPEC is None or SPEC.loader is None:
    raise ImportError('cannot load coverage seal module')
seal = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(seal)


def encode(value):
    return json.dumps(value).encode()


@pytest.fixture(name="bundle")
def coverage_bundle(tmp_path):
    roles = sorted(seal.REQUIRED | {'untracked', 'generated'})
    files = []
    for role in roles:
        path = tmp_path / role
        data = (role + '\n').encode()
        path.write_bytes(data)
        files.append({'path': role, 'sha256': hashlib.sha256(data).hexdigest(), 'roles': [role]})
    identity = {
        'source_root': str(tmp_path), 'candidate': {'head': 'a' * 40, 'merge_base': 'b' * 40},
        'base': {'head': 'b' * 40},
        'config': {'compiler_version': 'gcc', 'gcovr_version': '7.2', 'flags': ['-O0'],
                   'testkit_commit': 'c' * 40, 'test_commands': [['pytest', 'ci']],
                   'selected_tests': ['unit'], 'merge_recipe': 'combine'},
        'files': files,
    }
    manifest = {'schema_version': 1, 'before': copy.deepcopy(identity), 'after': copy.deepcopy(identity)}
    expected = {'schema_version': 1, 'identity': copy.deepcopy(identity)}
    return tmp_path, manifest, expected


def check(bundle):
    root, manifest, expected = bundle
    return seal.verify_seal(root, encode(manifest), encode(expected))


def test_report_identity(bundle):
    root, _, _ = bundle
    path = root / 'candidate_report'
    if os.environ.get('C322_REPORT_CONTROL') == '1':
        st = path.stat()
        content = path.read_bytes()
        path.write_bytes(bytes([content[0] ^ 1]) + content[1:])
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
        assert path.stat().st_mtime_ns == st.st_mtime_ns
    error = None
    try:
        check(bundle)
    except ValueError as exc:
        error = str(exc)
    assert error is None, f'report-identity: {error}'


@pytest.mark.parametrize('field,value', [('schema_version', True), ('schema_version', 2), ('extra', 1)])
def test_manifest_schema(bundle, field, value):
    bundle[1][field] = value
    with pytest.raises(ValueError):
        check(bundle)


@pytest.mark.parametrize('kind,diagnostic', [
    ('duplicate', 'duplicate JSON key'), ('nonfinite', 'nonfinite JSON constant'),
    ('encoding', 'utf-8'), ('syntax', 'Expecting'),
])
def test_invalid_json(bundle, kind, diagnostic):
    data = encode(bundle[1])
    if kind == 'duplicate':
        data = data.replace(b'"schema_version": 1', b'"schema_version": 1, "schema_version": 1', 1)
    elif kind == 'nonfinite':
        data = data.replace(b'"compiler_version": "gcc"', b'"compiler_version": NaN', 1)
    elif kind == 'encoding':
        data = b'\xff'
    else:
        data = b'{'
    with pytest.raises(ValueError, match=diagnostic):
        seal.verify_seal(bundle[0], data, encode(bundle[2]))


@pytest.mark.parametrize('section,field,value', [
    ('candidate', 'head', 'A' * 40), ('base', 'head', '0' * 39),
    ('config', 'compiler_version', ''), ('config', 'gcovr_version', 7),
    ('config', 'flags', [False]), ('config', 'testkit_commit', 'x' * 40),
    ('config', 'test_commands', [[]]), ('config', 'selected_tests', ['x', 'x']),
    ('config', 'merge_recipe', ''),
])
def test_identity_fields(bundle, section, field, value):
    for identity in (bundle[1]['before'], bundle[1]['after'], bundle[2]['identity']):
        identity[section][field] = value
    with pytest.raises(ValueError, match=rf'before\.{section}\.{field}:'):
        check(bundle)


@pytest.mark.parametrize('section,field,value', [
    ('candidate', 'head', 'd' * 40), ('base', 'head', 'd' * 40),
    ('config', 'compiler_version', 'other'),
])
def test_trusted_identity_mismatch(bundle, section, field, value):
    for snapshot in ('before', 'after'):
        bundle[1][snapshot][section][field] = value
    with pytest.raises(ValueError, match='trusted expected identity mismatch'):
        check(bundle)


@pytest.mark.parametrize('role', ['candidate_report', 'base_report', 'dependency', 'raw_index'])
def test_changed_bytes(bundle, role):
    (bundle[0] / role).write_bytes(b'changed')
    with pytest.raises(ValueError, match=role):
        check(bundle)


def test_unequal_snapshots(bundle):
    bundle[1]['after']['candidate']['head'] = 'd' * 40
    with pytest.raises(ValueError, match='before/after'):
        check(bundle)


def test_removed_dependency_from_both_snapshots(bundle):
    for snapshot in ('before', 'after'):
        bundle[1][snapshot]['files'] = [x for x in bundle[1][snapshot]['files'] if x['path'] != 'dependency']
    with pytest.raises(ValueError, match='dependency'):
        check(bundle)


@pytest.mark.parametrize('path', ['/absolute', '../escape', 'a/../b', 'a//b', 'a/', './a', 'a\\b', 'a\x00b'])
def test_bad_path(bundle, path):
    for identity in (bundle[1]['before'], bundle[1]['after'], bundle[2]['identity']):
        identity['files'][0]['path'] = path
    with pytest.raises(ValueError, match=r'before\.files: invalid path'):
        check(bundle)


@pytest.mark.parametrize('change', ['duplicate_path', 'duplicate_role', 'unknown_role', 'bad_hash', 'missing_field', 'conflict', 'missing_role'])
def test_inventory_schema(bundle, change):
    files = bundle[1]['before']['files']
    if change == 'duplicate_path':
        files.insert(0, copy.deepcopy(files[0]))
    elif change == 'duplicate_role':
        files[0]['roles'] *= 2
    elif change == 'unknown_role':
        files[0]['roles'] = ['wrong']
    elif change == 'bad_hash':
        files[0]['sha256'] = 'A' * 64
    elif change == 'missing_field':
        del files[0]['sha256']
    elif change == 'conflict':
        files[0]['roles'] = ['tracked', 'untracked']
    else:
        files[:] = [x for x in files if x['path'] != 'gcno']
    bundle[1]['after']['files'] = copy.deepcopy(files)
    bundle[2]['identity']['files'] = copy.deepcopy(files)
    diagnostic = {
        'duplicate_path': 'duplicate or unsorted path', 'duplicate_role': 'invalid roles',
        'unknown_role': 'invalid roles', 'bad_hash': 'invalid sha256',
        'missing_field': 'invalid fields', 'conflict': 'conflicting roles',
        'missing_role': 'required role gcno',
    }[change]
    with pytest.raises(ValueError, match=diagnostic):
        check(bundle)


def test_missing_file(bundle):
    (bundle[0] / 'dependency').unlink()
    with pytest.raises(ValueError, match='dependency') as exc:
        check(bundle)
    assert isinstance(exc.value.__cause__, OSError)


def test_unreadable_file(bundle, monkeypatch):
    original = Path.read_bytes
    def read(path):
        if path.name == 'dependency':
            raise PermissionError('dependency denied')
        return original(path)
    monkeypatch.setattr(Path, 'read_bytes', read)
    with pytest.raises(ValueError, match='dependency denied'):
        check(bundle)


def test_nonregular_file(bundle):
    path = bundle[0] / 'dependency'
    path.unlink()
    path.mkdir()
    with pytest.raises(ValueError, match='not a regular file'):
        check(bundle)


def test_symlink(bundle):
    path = bundle[0] / 'dependency'
    path.unlink()
    path.symlink_to(bundle[0] / 'tracked')
    with pytest.raises(ValueError, match='symlink'):
        check(bundle)


def test_duplicate_inode(bundle):
    path = bundle[0] / 'dependency'
    path.unlink()
    os.link(bundle[0] / 'combined_input', path)
    with pytest.raises(ValueError, match='duplicate filesystem identity'):
        check(bundle)
