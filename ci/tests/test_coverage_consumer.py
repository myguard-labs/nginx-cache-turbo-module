"""Integration with the vendored changed-coverage consumer, using disposable repositories.

The consumer is vendored at ci/coverage/gate/vendor/changed-coverage, so every
test here runs on a runner without the superrepo; a missing vendored file is a
failure, never a skip. The single documented exclusion is
test_vendored_consumer_matches_host_tool, which skips off-host (no
/opt/myguard/tools/changed-coverage) and fails on the host when the copy drifts.
"""
import hashlib
import importlib.util
import json
import os
import runpy
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
VENDORED = ROOT / 'ci/coverage/gate/vendor/changed-coverage'
HOST_CONSUMER = Path('/opt/myguard/tools/changed-coverage')
CONSUMER = Path(os.environ.get('CHANGED_COVERAGE', str(VENDORED)))
CONSUMER_SHA256 = 'f51418ecd2c65f037acb0f0cade0efacd669668c14c594facf12f4cf89758f1d'
# Only tests that run the pinned consumer request this fixture.
host_consumer = pytest.mark.usefixtures('pinned_consumer')


@pytest.fixture
def pinned_consumer():
    assert CONSUMER.is_file(), f'pinned consumer {CONSUMER} is missing (vendored copy: {VENDORED})'
    assert hashlib.sha256(CONSUMER.read_bytes()).hexdigest() == CONSUMER_SHA256
    return CONSUMER


def test_vendored_consumer_matches_host_tool():
    if not HOST_CONSUMER.is_file():
        pytest.skip(f'{HOST_CONSUMER} absent: the drift check only runs on a host with the superrepo')
    assert hashlib.sha256(HOST_CONSUMER.read_bytes()).hexdigest() == hashlib.sha256(VENDORED.read_bytes()).hexdigest(), \
        'vendored changed-coverage drifted from the host tool: re-vendor it (see ci/coverage/gate/vendor/README.md)'


def load_runner(spec):
    if spec is None:
        raise ImportError('unable to load coverage runner spec')
    if spec.loader is None:
        raise ImportError('coverage runner spec has no loader')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


spec = importlib.util.spec_from_file_location('coverage_run', ROOT / 'ci/coverage/gate/run.py')
runner = load_runner(spec)


def test_default_consumer_is_the_vendored_copy_inside_the_repo():
    default = Path(runner.CONSUMER)
    assert default == VENDORED
    assert default.is_file()
    assert ROOT in default.parents
    assert not str(default).startswith('/opt/myguard')
    assert runner.run.__defaults__ == (runner.CONSUMER,)


def test_explicit_consumer_is_honored(repo):
    missing = repo.parent / 'no-such-consumer'
    result, code = check(repo, report(repo), consumer=missing)
    assert code == 2 and result['status'] == 'unavailable', result
    assert 'no-such-consumer' in result['reason']


def git(root, *args):
    return subprocess.run(['git', '-C', str(root), *args], check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path, monkeypatch):
    for key in os.environ:
        if key.startswith('GIT_'):
            monkeypatch.delenv(key)
    git(tmp_path, 'init', '-q')
    git(tmp_path, 'config', 'user.name', 'Fixture')
    git(tmp_path, 'config', 'user.email', 'fixture@example.invalid')
    # A repository-local hooksPath overrides a developer's global one, so a
    # host pre-commit hook cannot block the fixture commits.
    hooks = tmp_path / '.git/fixture-hooks'
    hooks.mkdir()
    git(tmp_path, 'config', 'core.hooksPath', str(hooks))
    (tmp_path / 'src').mkdir()
    (tmp_path / 'src/a.c').write_text('int a;\nint b;\n')
    (tmp_path / 'ci/coverage/gate').mkdir(parents=True)
    shutil.copy(ROOT / 'ci/coverage/gate/gate.py', tmp_path / 'ci/coverage/gate/gate.py')
    git(tmp_path, 'add', '.')
    git(tmp_path, '-c', 'commit.gpgsign=false', 'commit', '-qm', 'base')
    return tmp_path


def report(repo, counts=(1, 1), branch=1, path='src/a.c'):
    doc = {'gcovr/format_version': '0.6', 'files': [{'file': path, 'functions': [], 'lines': [
        {'line_number': 1, 'count': counts[0], 'branches': []},
        {'line_number': 2, 'count': counts[1], 'branches': [{'blockno': 0, 'count': branch, 'fallthrough': False, 'throw': False}]},
    ]}]}
    target = repo.parent / (repo.name + '-report.json')
    target.write_text(json.dumps(doc))
    return target


def check(repo, profile, mode='branch', consumer=CONSUMER):
    return runner.run(repo, 'HEAD', profile, mode, str(consumer))


def change(repo):
    (repo / 'src/a.c').write_text('int a;\nint changed;\n')


@host_consumer
def test_repeated_consumer_does_not_create_bytecode(repo, monkeypatch):
    monkeypatch.delenv("PYTHONDONTWRITEBYTECODE", raising=False)
    change(repo)
    profile = report(repo)
    for _ in range(2):
        result, code = check(repo, profile)
        assert code == 0 and result["status"] == "pass", result
        assert not (repo / "ci/coverage/gate/__pycache__").exists()


@host_consumer
def test_changed_branch_pass_and_gap(repo):
    change(repo)
    profile = report(repo)
    result, code = check(repo, profile)
    assert code == 0 and result['status'] == 'pass', result
    report(repo, branch=0)
    result, code = check(repo, profile)
    assert code == 1 and any('src/a.c:2: branch 0' in gap for gap in result['gaps'])


def _branch_projection(_root, _revisions, original, gaps, _inputs):
    assert any('src/a.c:2: branch 0' in gap for gap in gaps)
    data = json.loads(original.read_bytes())
    data['files'][0]['lines'][1]['branches'][0]['count'] = 1
    return data


def _declaration_evidence(root, original, header, present):
    identify = runpy.run_path(str(VENDORED))['source_identity']
    declarations = {str(header.relative_to(root)): hashlib.sha256(header.read_bytes()).hexdigest()}
    return {
        'schema': 'changed-coverage-c-declarations-v1',
        'source': identify(str(root), 'HEAD'),
        'profile_sha256': hashlib.sha256(original).hexdigest(),
        'declaration_headers': declarations if present else {},
    }


@host_consumer
@pytest.mark.parametrize(('case', 'expected'), [
    ('present', 0), ('missing', 1), ('wrong-source', 2),
])
def test_branch_replay_preserves_declaration_evidence(repo, monkeypatch, case, expected):
    change(repo)
    header = repo / 'src/decls.h'
    header.write_text('extern int declaration;\n')
    git(repo, 'add', str(header))
    profile = report(repo, branch=0)
    original = profile.read_bytes()
    evidence = _declaration_evidence(repo, original, header, case != 'missing')
    if case == 'wrong-source':
        evidence['source']['head'] = '0' * 40
    raw = json.dumps(evidence).encode()
    proof = repo.parent / 'header-evidence.json'
    proof.write_bytes(raw)
    evidence_path = str(proof)
    if case == 'present':
        monkeypatch.chdir(repo.parent)
        evidence_path = os.path.relpath(proof, repo)
    monkeypatch.setenv('CHANGED_COVERAGE_HEADER_EVIDENCE', evidence_path)
    monkeypatch.setenv('CHANGED_COVERAGE_HEADER_EVIDENCE_SHA256', hashlib.sha256(raw).hexdigest())
    monkeypatch.setitem(sys.modules, 'branchproof', SimpleNamespace(
        commit_id=lambda root, ref: git(root, 'rev-parse', ref),
        ProofInputs=lambda *inputs: inputs,
        rebuild=_branch_projection,
    ))
    args = SimpleNamespace(root=repo, base='HEAD', profile=profile, mode='branch')
    result, code = runner.run_with_proof(args, ('plan', 'digest', 'gcov', 'gcov-dump'))
    assert code == expected, result
    if case == 'missing':
        assert result['gaps'] == ['src/decls.h: executable file is absent from the report']
    if case == 'wrong-source':
        assert result['reason'] == 'declaration evidence: source identity mismatch'
    assert profile.read_bytes() == original
    assert proof.read_bytes() == raw


@host_consumer
def test_changed_line_gap_and_outside_advisory(repo):
    change(repo)
    profile = report(repo, counts=(0, 0))
    result, code = check(repo, profile)
    assert code == 1 and any('src/a.c:2: line' in gap for gap in result['gaps'])
    assert any('src/a.c:1: line' in gap for gap in result['outside_diff'])
    report(repo, counts=(0, 1))
    result, code = check(repo, profile)
    assert code == 0 and result['status'] == 'pass' and result['outside_diff']


@host_consumer
def test_not_applicable_and_deletion(repo):
    assert check(repo, repo / 'absent')[0]['status'] == 'not_applicable'
    (repo / 'src/a.c').unlink()
    result, code = check(repo, repo / 'absent')
    assert code == 0 and result['status'] == 'not_applicable'


@host_consumer
@pytest.mark.parametrize('content', [None, '{'])
def test_bad_report_unavailable(repo, content):
    change(repo)
    profile = repo.parent / (repo.name + '-report.json')
    if content is not None:
        profile.write_text(content)
    result, code = check(repo, profile)
    assert code == 2 and result['status'] == 'unavailable'


@host_consumer
def test_missing_executable_file(repo):
    change(repo)
    profile = report(repo)
    profile.write_text(json.dumps({'gcovr/format_version': '0.6', 'files': []}))
    result, code = check(repo, profile)
    assert code == 1 and 'absent from the report' in result['gaps'][0]


@host_consumer
def test_untracked_and_rename(repo):
    (repo / 'src/new.c').write_text('int new_file;\n')
    profile = report(repo, path='src/new.c')
    result, code = check(repo, profile)
    assert code == 0 and result['files'] == ['src/new.c']
    (repo / 'src/new.c').unlink()
    git(repo, 'mv', 'src/a.c', 'src/moved.c')
    profile = report(repo, path='src/moved.c')
    result, code = check(repo, profile)
    assert code == 2 and result == {'status': 'unavailable', 'reason': 'unsafe rename attribution'}


@host_consumer
@pytest.mark.parametrize('name', ['R0', 'R100', 'R999'])
def test_status_like_filename_is_not_a_rename(repo, name):
    path = repo / name
    path.write_text('before\n')
    git(repo, 'add', name)
    git(repo, '-c', 'commit.gpgsign=false', 'commit', '-qm', 'add filename')
    path.write_text('after\n')
    result, code = check(repo, repo / 'absent')
    assert code == 0 and result['status'] == 'not_applicable', result


@host_consumer
def test_unsafe_path_unavailable(repo):
    (repo / 'src/bad:name.c').write_text('int bad;\n')
    result, code = check(repo, repo / 'absent')
    assert code == 2 and result['status'] == 'unavailable'


def test_consumer_failure_unavailable(repo, tmp_path):
    bad = tmp_path / 'failed-consumer'
    bad.write_text("#!/bin/sh\nprintf '%s' '{\"status\":\"pass\"}'\nexit 7\n")
    bad.chmod(0o755)
    result, code = check(repo, repo / 'absent', consumer=bad)
    assert code == 2 and result['status'] == 'unavailable'
    assert result['reason'] == 'invalid consumer result or exit status'


@host_consumer
def test_binary_path_unavailable(repo):
    (repo / 'src/a.c').write_bytes(b'int a;\x00binary\n')
    result, code = check(repo, repo / 'absent')
    assert code == 2 and result['status'] == 'unavailable'


def test_malformed_consumer_output_unavailable(repo, tmp_path):
    bad = tmp_path / 'malformed-consumer'
    bad.write_text('#!/bin/sh\nprintf invalid\n')
    bad.chmod(0o755)
    result, code = check(repo, repo / 'absent', consumer=bad)
    assert code == 2 and result['status'] == 'unavailable'


@host_consumer
def test_symlink_path_unavailable(repo):
    (repo / 'src/link.c').symlink_to('a.c')
    result, code = check(repo, repo / 'absent')
    assert code == 2 and result['status'] == 'unavailable'


@pytest.mark.parametrize('document', [{}, {'status': None}, {'status': []}, {'status': {}}])
def test_malformed_consumer_status_unavailable(repo, tmp_path, document):
    bad = tmp_path / 'bad-status-consumer'
    bad.write_text('#!/bin/sh\nprintf %s ' + "'" + json.dumps(document) + "'")
    bad.chmod(0o755)
    result, code = check(repo, repo / 'absent', consumer=bad)
    assert code == 2 and result['status'] == 'unavailable'


def test_repo_ignores_inherited_git_environment(tmp_path_factory, monkeypatch, request):
    sentinel = tmp_path_factory.mktemp('sentinel')
    clean_env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    subprocess.run(['git', 'init', '-q', str(sentinel)], check=True, env=clean_env)
    config = sentinel / '.git/config'
    original = config.read_bytes()
    index = sentinel / 'external-index'
    monkeypatch.setenv('GIT_DIR', str(sentinel / '.git'))
    monkeypatch.setenv('GIT_WORK_TREE', str(sentinel))
    monkeypatch.setenv('GIT_INDEX_FILE', str(index))
    fixture = request.getfixturevalue('repo')
    assert (fixture / '.git').is_dir()
    assert config.read_bytes() == original
    assert not index.exists()
    assert git(fixture, 'rev-parse', '--show-toplevel') == str(fixture)


def test_runner_ignores_inherited_repository_selection(repo, tmp_path_factory, monkeypatch):
    # GIT_DIR/GIT_WORK_TREE would make `git -C root` inspect this clean
    # repository instead, so the unsafe path in root would pass attribution.
    tmp_path = tmp_path_factory.mktemp('outside')
    other = tmp_path / 'other'
    subprocess.run(['git', 'init', '-q', str(other)], check=True)
    subprocess.run(['git', '-C', str(other), '-c', 'user.name=F', '-c', 'user.email=f@example.invalid',
                    '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null',
                    'commit', '-q', '--allow-empty', '-m', 'clean'], check=True)
    monkeypatch.setenv('GIT_DIR', str(other / '.git'))
    monkeypatch.setenv('GIT_WORK_TREE', str(other))
    (repo / 'src/bad:name.c').write_text('int bad;\n')
    result, code = check(repo, repo / 'absent')
    assert code == 2 and result == {'status': 'unavailable', 'reason': 'unsafe Git path attribution'}
    (repo / 'src/bad:name.c').unlink()
    seen = tmp_path / 'consumer-env'
    fake = tmp_path / 'env-consumer'
    fake.write_text(
        '#!/bin/sh\nprintf "%s|%s" "${GIT_DIR-unset}" "${GIT_WORK_TREE-unset}" > '
        + shlex.quote(str(seen)) + "\nprintf '%s' '{\"status\":\"pass\"}'\n"
    )
    fake.chmod(0o755)
    result, code = check(repo, repo / 'absent', consumer=fake)
    assert code == 0 and result == {"status": "pass"}, result
    assert seen.read_text() == 'unset|unset'


def test_loaderless_spec_is_rejected_before_module_creation(monkeypatch):
    spec = importlib.machinery.ModuleSpec('coverage_run', loader=None)
    called = False

    def unexpected_module_from_spec(_spec):
        nonlocal called
        called = True
        raise AssertionError('module_from_spec must not run without a loader')

    monkeypatch.setattr(importlib.util, 'module_from_spec', unexpected_module_from_spec)
    with pytest.raises(ImportError, match='coverage runner spec has no loader'):
        load_runner(spec)
    assert not called


def test_repo_ignores_global_hooks(tmp_path_factory, monkeypatch, request):
    home = tmp_path_factory.mktemp('home')
    hooks = home / 'hooks'
    hooks.mkdir()
    hook = hooks / 'pre-commit'
    hook.write_text('#!/bin/sh\nexit 1\n')
    hook.chmod(0o755)
    (home / '.gitconfig').write_text(f'[core]\n\thooksPath = {hooks}\n')
    monkeypatch.setenv('HOME', str(home))
    monkeypatch.delenv('XDG_CONFIG_HOME', raising=False)
    fixture = request.getfixturevalue('repo')
    assert git(fixture, 'rev-list', '--count', 'HEAD') == '1'
