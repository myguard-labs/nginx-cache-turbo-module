# Copyright (C) 2027 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Rebuild selected changed-site branch vectors from reviewed GCC edge identities.

A proof digest authenticates the admission census and the reviewed source-edge
correspondence. A correspondence supplies identities, never counts. All counts
come from the pinned reader and every contributing physical edge is accounted
for. Profiles using the standard positional format still run without a proof.
"""

import hashlib
import json
import re
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import NamedTuple

import gccbranches
from gccexit import _ARC as NOTE_ARC
from gccexit import _BLOCK as NOTE_BLOCK
from gccexit import _FUNCTION as NOTE_FUNCTION
from gccexit import _RECORD as NOTE_RECORD
from gccexit import _REVISION as REVISION
from gccexit import _absolute as canonical_path
from gccexit import _checked as checked_artifact
from gccexit import _dump as note_functions
from gccexit import _existing as existing_path
from gccexit import _fields as check_fields
from gccexit import _reader as read_gcc
from sitemap import _commit as commit_id
from sitemap import _git as git
from sitemap import _safe as safe_path

FILTERS = 'src/ngx_http_cache_turbo_filters.c'
CONF = 'src/ngx_http_cache_turbo_conf.c'
INVARIANT_SOURCE = '1a1da2c14904c8edf0fbca9ae57308a7d9e6baaa'
STOCK_PHASES = {'runtime', 'unit', 'testkit'}
COVERAGE_GAP = re.compile(r'(src/[^:]+):([1-9][0-9]*): (?:line|branch [0-9]+) never executed')
FATAL_SANITIZER = re.compile(
    r'__builtin___ubsan_handle_(?:nonnull_arg|type_mismatch_v1|pointer_overflow)_abort \(.*\);'
)

# Each named invariant is verified against the committed statements that
# establish it. The reviewed correspondence identifies which GCC edge is the
# impossible outcome. A zero in the profile is never evidence of impossibility.
INVARIANTS = {
    'backend-enabled': (
        {FILTERS: ('clcf->backend != NULL && clcf->redis_enable',)},
        {CONF: ('conf->backend = conf->redis_enable',
                'ngx_http_cache_turbo_merge_l2_backend_vtables(conf);')},
    ),
    'captured-status': (
        {FILTERS: ('rc == NGX_OK && !clcf->ignore_cc && !policy.targeted_ttl',)},
        {FILTERS: ('ngx_http_cache_turbo_status_ttl(clcf, r->headers_out.status) >= 0',
                   'ctx->capture_status = r->headers_out.status;',
                   'ttl = ngx_http_cache_turbo_status_ttl(clcf, status);\n    if (ttl < 0) {')},
    ),
    'warm-resident': (
        {FILTERS: ('ctx->warm && ctx->refresh_blob != NULL',)},
        {FILTERS: ('ctn->len == 0 || (ctx->warm && ctn->data != ctx->refresh_blob)',
                   'rc = ngx_http_cache_turbo_304_retire(r, ctx, &plan, blob, len,')},
    ),
}

# These coverage-pass blocks are the reviewed false outcomes of the
# named source predicates in the supported GCC 15 builds.
INVARIANT_EDGES = {
    'backend-enabled': {
        ('ngx_http_cache_turbo_304_renew', 51, 63), ('ngx_http_cache_turbo_304_renew', 113, 135),
        ('ngx_http_cache_turbo_body_filter_store_tail', 7, 14),
        ('ngx_http_cache_turbo_body_filter_store_tail', 7, 12),
    },
    'captured-status': {('ngx_http_cache_turbo_body_filter_windows', 9, 13)},
    'warm-resident': {
        ('ngx_http_cache_turbo_304_retire', 24, 35), ('ngx_http_cache_turbo_304_retire', 57, 114),
    },
}
# Reviewed notes for the production, Testkit, SHM and marker builds. The
# acquisition stamp is omitted so a reproducible build gives the same digest.
INVARIANT_NOTES = frozenset({
    'c8f26d439182ba5c1be73efb1a599e9c48180d1fad3cd43d6eec31e6da36f09a',
    '7e94b0da063dd807591066df258e6fcf168f628e6e1f672930fa3f5d6e6a3e05',
    'dc9939e831c366b3c988611a0248700b081e20a3ece9c938aea0ce05a646e71f',
    'f62090b8fd139171f58b790422b4c0726bbcca20f7f36042bdf1b1963a7d86f1',
    '5a1deef1303e918d6f02692847eada15e9e6c5f307a5728f45730f2219313759',
})


def _unique(items):
    values = dict(items)
    if len(values) != len(items):
        raise ValueError('duplicate key in GCC branch proof')
    return values


def _json(data):
    try:
        return json.loads(data, object_pairs_hook=_unique)
    except RecursionError as err:
        raise ValueError('GCC proof JSON nesting exceeds the parser limit') from err


def _source(root, revision, path):
    if not isinstance(path, str) or not path.startswith('src/') or not path.endswith(('.c', '.h')):
        raise ValueError('GCC branch proof requires an owned source path')
    safe_path(path)
    local = Path(root, path)
    if local.resolve(strict=True) != local:
        raise ValueError('GCC branch proof source path is aliased')
    data = local.read_bytes()
    if git(root, 'show', f'{revision}:{path}') != data:
        raise ValueError(f'GCC branch proof source mismatch: {path}')
    return data.decode().splitlines()


def _verify_invariant(rule, path, text, root, revision):
    if git(root, 'rev-parse', f'{revision}:src').decode().strip() != INVARIANT_SOURCE:
        raise ValueError(f'GCC branch invariant needs review on this production tree: {rule}')
    anchors, sources = INVARIANTS[rule]
    if not any(anchor in text for anchor in anchors.get(path, ())):
        raise ValueError(f'GCC branch invariant is out of scope: {rule}')
    for source, tokens in sources.items():
        committed = '\n'.join(_source(root, revision, source))
        if not all(token in committed for token in tokens):
            raise ValueError(f'GCC branch invariant changed: {rule}')


def _note_arcs(reader, path):
    arcs = {}
    function = kind = None
    for row in read_gcc(reader, '-l', path).decode().splitlines():
        value = row.removeprefix(f'{path}:')
        if match := NOTE_FUNCTION.fullmatch(value):
            function, kind = match[1], None
        elif match := NOTE_RECORD.fullmatch(value):
            kind = match[1]
        elif kind == '01430000' and (match := NOTE_BLOCK.fullmatch(value)):
            edges = NOTE_ARC.findall(match[2])
            if not edges or NOTE_ARC.sub('', match[2]):
                raise ValueError('GCC sanitizer witness cannot read successor arcs')
            arcs[function, int(match[1])] = [(int(dest), int(flags, 16)) for dest, flags in edges]
    return arcs


def _compiler_blocks(dump):
    blocks = defaultdict(list)
    function = block = None
    for row in dump.decode().splitlines():
        if match := re.match(r'^;; Function \S+ \(([^,]+),', row):
            function, block = match[1], None
        elif match := re.match(r'^;;   basic block (\d+), loop depth ', row):
            key = function, int(match[1])
            block = None if key in blocks else key
            blocks.setdefault(key, [])
        elif block is not None:
            if row == '}':
                block = None
            else:
                blocks[block].append(row.strip())
    return blocks


def _read_shadow(original, witness):
    check_fields(witness, 'notes notes_sha256 dump dump_sha256')
    shadow = checked_artifact(existing_path(witness['notes']), witness['notes_sha256'])
    native = original.read_bytes()
    # GCC 15 writes a per-build acquisition stamp in bytes 8..11. All
    # the remaining bytes bind the function, source locations and graph.
    if not native.startswith(b'oncg*25B') or native[:8] != shadow[:8] or native[12:] != shadow[12:]:
        raise ValueError('GCC sanitizer witness does not reproduce the original notes')
    dump = checked_artifact(existing_path(witness['dump']), witness['dump_sha256'])
    return _compiler_blocks(dump)


def _compiler_abort(rows):
    statements = [row for row in rows if row and not row.startswith((';;', '# DEBUG'))]
    successors = [row for row in rows if row.startswith(';;    succ:')]
    return (len(statements) == 1 and FATAL_SANITIZER.fullmatch(statements[0])
            and len(successors) == 1
            and re.fullmatch(r';;    succ:\s+EXIT\b.*\(FAKE\)', successors[0]))


def abort_blocks(arcs, blocks):
    """Find exact source blocks with a compiler-only, fake-exit successor."""
    terminal = {key for key, edges in arcs.items()
                if edges == [(1, 3)] and _compiler_abort(blocks.get(key, ()))}
    proven = set()
    for (function, origin), edges in arcs.items():
        destinations = {target for target, flags in edges if not flags & 2}
        if len(destinations) != 2 or not (block := blocks.get((function, origin))):
            continue
        jumps = {int(match[1]) for row in block if (match := re.match(r'goto <bb (\d+)>;', row))}
        if jumps != destinations:
            continue
        aborts = [target for target in destinations if (function, target) in terminal]
        if len(aborts) == 1:
            proven.add((function, origin, aborts[0]))
    return proven


def decision_digest(blocks, function, origin, destination):
    """Bind a reviewed source outcome to the two corresponding compiler blocks."""
    decision = blocks[function, origin]
    if not any(row.startswith('if (') for row in decision) or not any(
        re.match(rf'goto <bb {destination}>;', row) for row in decision
    ):
        raise ValueError('GCC branch witness does not identify a conditional successor')
    successor = blocks[function, destination]
    return hashlib.sha256(json.dumps([destination, decision, successor]).encode()).hexdigest()


class RawEvidence(NamedTuple):
    sites: dict
    aborts: dict
    blocks: dict
    notes: dict


def _capture_files(capture, target):
    if not isinstance(capture['raw'], dict):
        raise ValueError('GCC capture raw census must be an object')
    scan = existing_path(capture['scan'])
    files = {str(path.relative_to(scan)): path for path in scan.rglob('*')
             if path.suffix in ('.gcno', '.gcda')}
    if not files or files.keys() != capture['raw'].keys():
        raise ValueError('GCC branch capture census mismatch')
    copies = {}
    for name, path in files.items():
        copy = target / name
        copy.parent.mkdir(parents=True, exist_ok=True)
        with copy.open('xb') as output:
            output.write(checked_artifact(path, capture['raw'][name]))
        copies[name] = copy
    return copies


def _capture_shadows(evidence, capture, files, reader):
    if not isinstance(capture['shadows'], dict):
        raise ValueError('GCC capture shadows must be an object')
    for file, witness in capture['shadows'].items():
        note = str(Path(file).with_suffix('.gcno'))
        if file not in files or files[file].suffix != '.gcda' or note not in files:
            raise ValueError('GCC compiler witness lacks a matching counter and notes')
        key = capture['name'], file
        blocks = _read_shadow(files[note], witness)
        evidence.blocks[key] = blocks
        evidence.aborts[key] = abort_blocks(_note_arcs(reader, files[note]), blocks)


def _validate_profiles(files, gcc_root, wanted, reader):
    for file, path in files.items():
        if path.suffix == '.gcda' and str(Path(file).with_suffix('.gcno')) not in files:
            raise ValueError(f'GCC capture counter lacks notes: {file}')
        if path.suffix != '.gcno' or str(Path(file).with_suffix('.gcda')) in files:
            continue
        if any(note_functions(reader, path, f'{gcc_root}/{target}') for target in wanted):
            raise ValueError(f'GCC branch capture lacks counters for {file}')


def _read_capture(evidence, capture, wanted, readers, target):
    files = _capture_files(capture, target)
    gcc_root = str(canonical_path(capture['gcc_root']))
    _capture_shadows(evidence, capture, files, readers[1])
    _validate_profiles(files, gcc_root, wanted, readers[1])
    for file, path in files.items():
        if path.suffix == '.gcda':
            sites = gccbranches.read_edges(readers[0], path, gcc_root, wanted)
            if sites:
                notes = files[str(Path(file).with_suffix('.gcno'))].read_bytes()
                digest = hashlib.sha256(notes[:8] + notes[12:]).hexdigest()
                evidence.notes[capture['name'], file] = digest
            for location, site in sites.items():
                if capture['line_only']:
                    site = site._replace(edges={}, terminal_calls=frozenset())
                evidence.sites[location][capture['name'], file] = site


def read_captures(root, revision, wanted, readers, captures):
    """Re-read every physical edge in the selected locations of the retained scans."""
    evidence = RawEvidence(defaultdict(dict), {}, {}, {})
    seen = set()
    branch_phases = set()
    production = git(root, 'rev-parse', f'{revision}:src')
    for capture in captures:
        check_fields(capture, 'name revision gcc_root scan raw shadows line_only')
        name, compiled = capture['name'], capture['revision']
        if not isinstance(name, str) or not name or name in seen:
            raise ValueError('invalid or duplicate GCC capture name')
        seen.add(name)
        if not REVISION.fullmatch(compiled) or not isinstance(capture['line_only'], bool):
            raise ValueError('invalid GCC capture revision or role')
        if not capture['line_only']:
            branch_phases.add(name)
        if git(root, 'rev-parse', f'{compiled}:src') != production:
            raise ValueError('GCC capture production source mismatch')
        with tempfile.TemporaryDirectory(prefix='capture-', dir=readers[0].parent) as tmp:
            _read_capture(evidence, capture, wanted, readers, Path(tmp))
    if not STOCK_PHASES <= branch_phases:
        raise ValueError('GCC branch proof requires the runtime, unit and Testkit branches')
    return evidence


def _source_outcome(groups, outcomes, identity, edge, label):
    if not isinstance(label, str) or not label:
        raise ValueError('GCC source edge requires a decision identity')
    origin = identity[:2]
    polarity = identity[2], edge.fallthrough, edge.throw
    if outcomes.setdefault(label, polarity) != polarity:
        raise ValueError('different GCC functions or polarities cannot share a decision outcome')
    if origin in groups[label]:
        raise ValueError('distinct edges from one compilation cannot share a decision outcome')
    groups[label][origin] = edge.hits


def _invariant_outcome(identity, edge, rule, check_invariant, note):
    check_invariant(rule)
    if note not in INVARIANT_NOTES or identity[2:] not in INVARIANT_EDGES[rule]:
        raise ValueError('GCC edge is outside its supported-state invariant')
    if edge.hits or edge.fallthrough or edge.throw:
        raise ValueError('GCC edge contradicts its supported-state invariant')


def _verify_guards(location, guards, raw, aborts):
    for (cap, file, function, origin), pair in guards.items():
        site = raw[cap, file]
        block = function, origin
        siblings = {edge.destination for edge in site.edges if edge[:2] == block}
        destinations = {target for target, _ in pair}
        proven = aborts.get((cap, file), set())
        terminal = any(hits == 0 and (*block, target) in proven
                       and (function, target) in site.terminal_calls for target, hits in pair)
        if len(destinations) != 2 or siblings != destinations or not terminal:
            raise ValueError(f'GCC branch proof lacks an abort guard at {location}')


class SourceOutcomes(NamedTuple):
    groups: dict
    labels: dict
    physical: dict


def _proof_edge(fields):
    capture, file, function, origin, destination = fields
    if not all(isinstance(value, str) and value for value in (capture, file, function)):
        raise ValueError('GCC proof edge requires a capture, file and function')
    return capture, file, function, gccbranches.counter(origin), gccbranches.counter(destination)


def _source_outcomes(location, edges, evidence, check_invariant):
    raw = evidence.sites.get(location, {})
    physical = {(*build, *edge): hits
                for build, site in raw.items() for edge, hits in site.edges.items()}
    groups, guards = defaultdict(dict), defaultdict(list)
    labels, polarities = {}, {}
    for *identity_fields, kind, value in edges:
        identity = _proof_edge(identity_fields)
        edge = physical[identity]
        if identity in labels:
            raise ValueError(f'GCC branch proof repeats an edge at {location}')
        labels[identity] = value if kind == 'source' else None
        if kind == 'source':
            _source_outcome(groups, polarities, identity, edge, value)
        elif kind == 'invariant':
            _invariant_outcome(identity, edge, value, check_invariant, evidence.notes[identity[:2]])
        elif kind == 'sanitizer' and value is None:
            guards[identity[:4]].append((identity[-1], edge.hits))
        else:
            raise ValueError('invalid GCC branch proof edge class')
    if labels.keys() != physical.keys():
        raise ValueError(f'GCC branch proof omits a physical edge at {location}')
    _verify_guards(location, guards, raw, evidence.aborts)
    if edges and not groups and not guards:
        raise ValueError('an invariant cannot remove all outcomes of a branch site')
    return SourceOutcomes(groups, labels, physical)


def _blend_outcomes(location, blend, outcomes, compiler_blocks):
    witnessed = {}
    for *identity_fields, reviewed in blend:
        identity = _proof_edge(identity_fields)
        outcome = outcomes.labels[identity]
        blocks = compiler_blocks[identity[:2]]
        bound = decision_digest(blocks, *identity[2:])
        if outcome not in outcomes.groups or outcome in witnessed or reviewed != bound:
            raise ValueError(f'GCC branch proof has an invalid decision witness at {location}')
        witnessed[outcome] = outcomes.physical[identity].hits
    if witnessed.keys() != outcomes.groups.keys():
        raise ValueError(f'GCC branch proof lacks reviewed decision witnesses at {location}')
    return [count for _, count in sorted(witnessed.items())]


def resolve_site(location, item, evidence, check_invariant):
    """Validate the census and derive a branch vector from exact raw counts."""
    outcomes = _source_outcomes(location, item['edges'], evidence, check_invariant)
    raw = evidence.sites.get(location, {})
    hits = 0
    if item['line_witness'] is not None:
        hits = raw[tuple(item['line_witness'])].hits
        if hits == 0:
            raise ValueError(f'GCC proof line witness was not executed: {location}')
    if item['blend']:
        return hits, _blend_outcomes(location, item['blend'], outcomes, evidence.blocks)

    # Never blend incomplete vectors without reviewed evidence of the exact source decisions.
    groups = sorted(outcomes.groups.items())
    vectors = ([values.get(key, 0) for _, values in groups] for key in sorted(raw))
    return hits, max(vectors, key=lambda counts: sum(count > 0 for count in counts), default=[])


def _selected_sites(data, root, revision, gaps):
    wanted = defaultdict(set)
    plans = {}
    eligible = {(match[1], int(match[2])) for gap in gaps if (match := COVERAGE_GAP.fullmatch(gap))}
    for item in data:
        check_fields(item, 'path line edges line_witness blend')
        path, line = item['path'], gccbranches.counter(item['line'])
        source = _source(root, revision, path)
        if not 1 <= line <= len(source) or line in wanted[path]:
            raise ValueError('invalid or duplicate GCC branch proof source line')
        if (path, line) not in eligible:
            raise ValueError(f'GCC branch proof site is outside the changed gaps: {path}:{line}')
        wanted[path].add(line)
        plans[path, line] = item, source[line - 1]
    if not plans:
        raise ValueError('empty GCC branch proof')
    return plans, wanted


def _replace_branches(profile, plans, wanted, repair):
    seen = set()
    for file in profile['files']:
        path = file['file']
        if path not in wanted:
            continue
        for line in file['lines']:
            location = path, line['line_number']
            if location not in plans:
                continue
            item, _ = plans[location]
            if line['branches'] and not item['edges']:
                raise ValueError('GCC proof cannot replace branches without physical edges')
            hits, counts = repair(location)
            line['branches'] = [
                {'blockno': index, 'count': count, 'throw': False, 'fallthrough': False}
                for index, count in enumerate(counts)
            ]
            line['count'] = max(line['count'], hits)
            seen.add(location)
    if seen != plans.keys():
        raise ValueError('GCC branch proof selected a line outside the report')
    return profile


class ProofInputs(NamedTuple):
    path: str
    digest: str
    gcov: str
    gcov_dump: str


def rebuild(root, revisions, original, gaps, inputs):
    """Project a reviewed, exact physical branch census onto the maintained report."""
    data = _json(checked_artifact(existing_path(inputs.path), inputs.digest))
    check_fields(data,
                 'version base revision profile_sha256 gcov_sha256 gcov_dump_sha256 captures sites')
    if gccbranches.counter(data['version']) != 1:
        raise ValueError('unsupported GCC branch proof version')
    base, revision = revisions
    if data['revision'] != revision or data['base'] != base or revision != commit_id(root, 'HEAD'):
        raise ValueError('GCC branch proof revision mismatch')
    profile = _json(checked_artifact(Path(original), data['profile_sha256']))
    plans, wanted = _selected_sites(data['sites'], root, revision, gaps)
    with tempfile.TemporaryDirectory(prefix='ct-coverage-tools-') as tmp:
        readers = (
            gccbranches.snapshot_reader(inputs.gcov, data['gcov_sha256'], Path(tmp, 'gcov')),
            gccbranches.snapshot_reader(inputs.gcov_dump, data['gcov_dump_sha256'],
                                        Path(tmp, 'gcov-dump')),
        )
        evidence = read_captures(root, revision, wanted, readers, data['captures'])

    def repair(location):
        item, text = plans[location]

        def check(rule):
            _verify_invariant(rule, location[0], text, root, revision)

        return resolve_site(location, item, evidence, check)

    return _replace_branches(profile, plans, wanted, repair)
