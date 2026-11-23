"""Fixture-only seal validation; caller trusts expectations and immutable inputs."""
import hashlib
import json
import re
import stat
from pathlib import Path

ROLES = {'binary_diff', 'raw_index', 'tracked', 'untracked', 'dependency', 'generated', 'module', 'gcno', 'gcda', 'candidate_report', 'base_report', 'combined_input', 'test_results', 'exclusions'}
SINGLE = {'binary_diff', 'raw_index', 'candidate_report', 'base_report', 'test_results', 'exclusions'}
REQUIRED = SINGLE | {'tracked', 'dependency', 'module', 'gcno', 'gcda', 'combined_input'}


def _object(value, keys, name):
    if not isinstance(value, dict) or set(value) != set(keys.split()):
        raise ValueError(f'{name}: invalid fields')


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'duplicate JSON key: {key}')
        result[key] = value
    return result


def _constant(value):
    raise ValueError(f'nonfinite JSON constant: {value}')


def _document(data, keys, name):
    try:
        if not isinstance(data, bytes):
            raise ValueError('expected bytes')  # noqa: TRY004 - contract requires ValueError
        doc = json.loads(data.decode('utf-8'), object_pairs_hook=_pairs, parse_constant=_constant)
        _object(doc, keys, name)
        if type(doc['schema_version']) is not int or doc['schema_version'] != 1:
            raise ValueError('unsupported schema_version')
        return doc
    except (UnicodeError, ValueError) as exc:
        raise ValueError(f'{name}: {exc}') from exc


def _string(value, name):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f'{name}: expected nonempty string')


def _git(value, name):
    if not isinstance(value, str) or re.fullmatch(r'[0-9a-f]{40}', value) is None:
        raise ValueError(f'{name}: invalid git identity')


def _identity(value, root, name):
    _object(value, 'source_root candidate base config files', name)
    if value['source_root'] != str(root):
        raise ValueError(f'{name}: source_root mismatch')
    _object(value['candidate'], 'head merge_base', f'{name}.candidate')
    _object(value['base'], 'head', f'{name}.base')
    for field, item in value['candidate'].items():
        _git(item, f'{name}.candidate.{field}')
    _git(value['base']['head'], f'{name}.base.head')
    config = value['config']
    _object(config, 'compiler_version gcovr_version flags testkit_commit test_commands selected_tests merge_recipe', f'{name}.config')
    for field in ('compiler_version', 'gcovr_version', 'merge_recipe'):
        _string(config[field], f'{name}.config.{field}')
    _git(config['testkit_commit'], f'{name}.config.testkit_commit')
    if not isinstance(config['flags'], list) or any(not isinstance(x, str) for x in config['flags']):
        raise ValueError(f'{name}.config.flags: expected string array')
    commands = config['test_commands']
    if not isinstance(commands, list) or not commands:
        raise ValueError(f'{name}.config.test_commands: expected commands')
    for command in commands:
        if not isinstance(command, list) or not command:
            raise ValueError(f'{name}.config.test_commands: expected argv')
        for arg in command:
            _string(arg, f'{name}.config.test_commands')
    tests = config['selected_tests']
    if not isinstance(tests, list) or not tests:
        raise ValueError(f'{name}.config.selected_tests: expected tests')
    for test in tests:
        _string(test, f'{name}.config.selected_tests')
    if len(set(tests)) != len(tests):
        raise ValueError(f'{name}.config.selected_tests: duplicate')
    files = value['files']
    if not isinstance(files, list) or not files:
        raise ValueError(f'{name}.files: expected inventory')
    paths, counts = [], dict.fromkeys(ROLES, 0)
    for item in files:
        _object(item, 'path sha256 roles', f'{name}.files')
        path, digest, roles = item['path'], item['sha256'], item['roles']
        if (not isinstance(path, str) or not path or path.startswith('/') or '\\' in path or '\x00' in path
                or any(part in ('', '.', '..') for part in path.split('/'))):
            raise ValueError(f'{name}.files: invalid path {path!r}')
        if not isinstance(digest, str) or re.fullmatch(r'[0-9a-f]{64}', digest) is None:
            raise ValueError(f'{name}.files: invalid sha256 for {path}')
        if (not isinstance(roles, list) or not roles
                or any(not isinstance(role, str) or role not in ROLES for role in roles)
                or roles != sorted(set(roles))):
            raise ValueError(f'{name}.files: invalid roles for {path}')
        if {'tracked', 'untracked'} <= set(roles) or {'candidate_report', 'base_report'} <= set(roles):
            raise ValueError(f'{name}.files: conflicting roles for {path}')
        for role in roles:
            counts[role] += 1
        paths.append(path)
    if paths != sorted(set(paths)):
        raise ValueError(f'{name}.files: duplicate or unsorted path')
    for role in REQUIRED:
        if counts[role] == 0 or (role in SINGLE and counts[role] != 1):
            raise ValueError(f'{name}.files: required role {role}')


def verify_seal(root: Path, manifest_json: bytes, expected_json: bytes) -> None:
    """Verify a materialized fixture against independent trusted expectations.

    Root, ancestors, entries and bytes must remain immutable through consumption.
    Hashes do not authenticate producers or establish real compiler closure.
    """
    try:
        try:
            root = Path(root)
        except TypeError as exc:
            raise ValueError('source_root: invalid path') from exc
        resolved = root.resolve(strict=True)
        if not root.is_absolute() or root != resolved or not resolved.is_dir():
            raise ValueError('source_root: expected canonical directory')
        manifest = _document(manifest_json, 'schema_version before after', 'manifest')
        expected = _document(expected_json, 'schema_version identity', 'expected')
        for name, identity in (('before', manifest['before']), ('after', manifest['after']), ('expected', expected['identity'])):
            _identity(identity, root, name)
        if manifest['before'] != manifest['after']:
            raise ValueError('before/after identity mismatch')
        if manifest['before'] != expected['identity']:
            raise ValueError('trusted expected identity mismatch')
        seen = set()
        for item in expected['identity']['files']:
            path = root
            for part in item['path'].split('/'):
                path = path / part
                if path.is_symlink():
                    raise ValueError(f"{item['path']}: symlink")
            info = path.stat()
            if not stat.S_ISREG(info.st_mode):
                raise ValueError(f"{item['path']}: not a regular file")
            if not path.resolve(strict=True).is_relative_to(root):
                raise ValueError(f"{item['path']}: outside source_root")
            inode = (info.st_dev, info.st_ino)
            if inode in seen:
                raise ValueError(f"{item['path']}: duplicate filesystem identity")
            seen.add(inode)
            if hashlib.sha256(path.read_bytes()).hexdigest() != item['sha256']:
                raise ValueError(f"{item['path']}: {'/'.join(item['roles'])} identity mismatch")
    except OSError as exc:
        raise ValueError(f'filesystem identity error: {exc}') from exc
