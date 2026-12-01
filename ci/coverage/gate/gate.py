"""Parse and evaluate gcovr 7.2 from the repository root; no completeness or provenance acceptance."""

import os
from pathlib import Path


def _path(name, root):
    if not isinstance(name, str) or not name or '\x00' in name:
        raise ValueError('invalid profile path')
    if name.endswith('/'):
        raise ValueError('profile path has trailing separator')
    path = Path(name)
    if '..' in path.parts or '.' in name.split('/') or '//' in name:
        raise ValueError('noncanonical profile path')
    root = os.path.realpath(root)
    absolute = os.path.abspath(os.path.join(root, name))
    real = os.path.realpath(absolute)
    if os.path.commonpath((root, real)) != root or absolute != real:
        raise ValueError('profile path escapes root or is an alias')
    if not os.path.isfile(real):
        raise ValueError('profile path is not a regular file')
    return real


def classify(path, root):
    """Classify canonical regular C and header files in the root src directory."""
    try:
        root = os.path.realpath(root)
        path = _path(os.fspath(path), root)
    except (ValueError, TypeError, OSError):
        return 'unowned'
    relative = os.path.relpath(path, root)
    if relative.startswith('src' + os.sep) and Path(relative).suffix in ('.c', '.h'):
        return 'owned'
    return 'unowned'


def _integer(value, minimum):
    if type(value) is not int or value < minimum:
        raise ValueError('invalid counter or line number')
    return value


def parse_profile(document):
    """Validate a gcovr 0.6 document; cwd must be the repository root."""
    if not isinstance(document, dict) or document.get('gcovr/format_version') != '0.6':
        raise ValueError('unsupported gcovr format')
    files = document.get('files')
    if not isinstance(files, list):
        raise TypeError('files must be a list')
    records = {}
    for entry in files:
        if not isinstance(entry, dict) or not isinstance(entry.get('functions'), list):
            raise TypeError('invalid file record')
        path = _path(entry.get('file'), os.getcwd())
        if path in records:
            raise ValueError('duplicate file')
        lines = entry.get('lines')
        if not isinstance(lines, list):
            raise TypeError('lines must be a list')
        record = {'lines': {}, 'branches': {}}
        for line in lines:
            if not isinstance(line, dict):
                raise TypeError('invalid line record')
            number = _integer(line.get('line_number'), 1)
            count = _integer(line.get('count'), 0)
            if number in record['lines']:
                raise ValueError('duplicate line')
            branches = line.get('branches')
            if not isinstance(branches, list):
                raise TypeError('branches must be a list')
            counts = []
            for branch in branches:
                if not isinstance(branch, dict):
                    raise TypeError('invalid branch')
                _integer(branch.get('blockno'), 0)
                if type(branch.get('fallthrough')) is not bool or type(branch.get('throw')) is not bool:
                    raise ValueError('invalid branch flags')
                counts.append(_integer(branch.get('count'), 0))
            record['lines'][number] = count
            if counts:
                record['branches'][number] = counts
        records[path] = record
    return records


def _has_code(source_text):
    """Conservatively detect non-comment C tokens, including malformed comments."""
    i = 0
    while i < len(source_text):
        if source_text[i].isspace():
            i += 1
        elif source_text.startswith('//', i):
            end = source_text.find('\n', i + 2)
            i = len(source_text) if end < 0 else end + 1
        elif source_text.startswith('/*', i):
            end = source_text.find('*/', i + 2)
            if end < 0:
                return True
            i = end + 2
        else:
            return True
    return False


def load_exclusions(document, mode):
    """Load version 1 exact-site exclusions; malformed entries are blocking."""
    from datetime import date, datetime, timezone

    problems = []
    result = {}
    if mode not in ('stable', 'branch'):
        return {}, ['exclusion: invalid mode']
    if not isinstance(document, dict) or set(document) - {'version', 'exclusions'} or type(document.get('version')) is not int or document['version'] != 1 or not isinstance(document.get('exclusions'), list):
        return {}, ['exclusion: invalid schema']
    seen = set()
    for entry in document['exclusions']:
        try:
            if not isinstance(entry, dict) or set(entry) - {'path', 'line', 'branch', 'modes', 'reason', 'owner', 'expires'}:
                raise ValueError('invalid fields')
            path = entry['path']
            if not isinstance(path, str) or os.path.isabs(path) or classify(path, os.getcwd()) != 'owned' or os.path.relpath(_path(path, os.getcwd()), os.getcwd()) != path:
                raise ValueError('invalid owned path')
            line = _integer(entry['line'], 1)
            branch = _integer(entry['branch'], 0) if 'branch' in entry else None
            modes = entry['modes']
            if not isinstance(modes, list) or not modes or len(set(modes)) != len(modes) or any(m not in ('stable', 'branch') for m in modes) or (branch is not None and modes != ['branch']):
                raise ValueError('invalid modes')
            for key in ('reason', 'owner'):
                if not isinstance(entry[key], str) or not entry[key].strip():
                    raise ValueError('missing metadata')
            expires = entry['expires']
            if type(expires) is not date or expires < datetime.now(timezone.utc).date():
                raise ValueError('invalid or expired date')
            site = (path, line, branch)
            if site in seen:
                raise ValueError('duplicate site')
            seen.add(site)
            if mode in modes:
                result.setdefault(path, []).append(entry)
        except (KeyError, TypeError, ValueError, OSError) as err:
            problems.append(f'exclusion: {err}')
    return result, problems


def evaluate(records, root, _unused, _also_unused, mode, exclusions):
    """Evaluate reported sites; completeness requires separate producer evidence."""
    problems = []
    stats = {'lines': 0, 'branches': 0}
    if mode not in ('stable', 'branch'):
        return ['exclusion: invalid mode'], stats
    # classify() accepts canonical paths under the resolved root; key the
    # exclusion lookup against that same root, not an aliased spelling.
    root = os.path.realpath(root)
    by_rel = {}
    for path, record in records.items():
        if classify(path, root) != 'owned':
            problems.append('exclusion: invalid record path')
            continue
        by_rel[os.path.relpath(path, root)] = record
    valid = set()
    for path, entries in exclusions.items():
        record = by_rel.get(path)
        for entry in entries:
            line, branch = entry['line'], entry.get('branch')
            if record is None or line not in record['lines'] or (branch is not None and branch >= len(record['branches'].get(line, []))):
                problems.append(f'{path}:{line}: exclusion does not match a reported site')
            else:
                count = record['lines'][line] if branch is None else record['branches'][line][branch]
                if count != 0:
                    problems.append(f'{path}:{line}: exclusion is stale (site is covered)')
                else:
                    valid.add((path, line, branch))
    for path, record in by_rel.items():
        for line, count in record['lines'].items():
            stats['lines'] += 1
            if count == 0 and (path, line, None) not in valid:
                problems.append(f'{path}:{line}: line never executed')
        if mode == 'branch':
            for line, counts in record['branches'].items():
                for index, count in enumerate(counts):
                    stats['branches'] += 1
                    if count == 0 and (path, line, index) not in valid:
                        problems.append(f'{path}:{line}: branch {index} never executed')
    if mode == 'branch' and not any(r['branches'] for r in by_rel.values()):
        problems.append('branch mode report carries no branch data')
    return problems, stats
