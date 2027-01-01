# Copyright (C) 2027 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Controls for physical GCC edge identities and conservative adjudication."""

import hashlib
import importlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

GATE = Path(__file__).parents[1] / 'coverage/gate'
SOURCE = 'src/a.c'
LOCATION = SOURCE, 3


@pytest.fixture(name='modules')
def gcc_modules(monkeypatch):
    monkeypatch.syspath_prepend(str(GATE))
    return importlib.import_module('gccbranches'), importlib.import_module('branchproof')


def test_explicit_empty_proof_option_is_unavailable(tmp_path):
    result = subprocess.run([
        sys.executable, GATE / 'run.py', '--root', tmp_path, '--base', 'HEAD',
        '--profile', tmp_path / 'unused.json', '--mode', 'branch', '--gcc-branch-proof', '',
    ], capture_output=True, check=False)
    assert result.returncode == 2
    assert json.loads(result.stdout)['reason'].startswith('GCC branch proof requires')


def test_reader_replacement_cannot_change_verified_bytes(modules, tmp_path):
    gcc, _ = modules
    original = tmp_path / 'reader'
    original.write_bytes(b'verified reader')
    verified = gcc.snapshot_reader(str(original), hashlib.sha256(original.read_bytes()).hexdigest(),
                                   tmp_path / 'snapshot')
    original.write_bytes(b'replacement')
    assert verified.read_bytes() == b'verified reader'
    assert verified.stat().st_mode & 0o777 == 0o500


def test_proof_cannot_match_an_intervening_head(modules, monkeypatch, tmp_path):
    _, adjudicator = modules
    proof = tmp_path / 'proof.json'
    proof.write_text(json.dumps({
        'version': 1, 'base': 'base', 'revision': 'transient', 'profile_sha256': '',
        'gcov_sha256': '', 'gcov_dump_sha256': '', 'captures': [], 'sites': [],
    }))
    digest = hashlib.sha256(proof.read_bytes()).hexdigest()
    inputs = adjudicator.ProofInputs(str(proof), digest, '', '')
    monkeypatch.setattr(adjudicator, 'commit_id', lambda *_: 'transient')
    with pytest.raises(ValueError, match='revision mismatch'):
        adjudicator.rebuild(str(tmp_path), ('base', 'initial'),
                            tmp_path / 'profile.json', [], inputs)


def test_v2_keeps_prior_zero_distinct_from_hit_at_same_ordinal(modules, monkeypatch):
    gcc, _ = modules
    doc = {'format_version': '2', 'current_working_directory': '/source', 'files': [
        {'file': '/source/src/a.c', 'lines': [{
            'line_number': 3, 'function_name': 'check', 'count': 1,
            'branches': [
                {'source_block_id': 2, 'destination_block_id': 3, 'count': 0,
                 'fallthrough': True, 'throw': False},
                {'source_block_id': 2, 'destination_block_id': 4, 'count': 1,
                 'fallthrough': False, 'throw': False},
            ],
            'calls': [{'source_block_id': 3, 'destination_block_id': 1, 'returned': 0}],
        }]},
    ]}
    monkeypatch.setattr(gcc, 'read_gcc', lambda *args: json.dumps(doc).encode())
    actual = gcc.read_edges('reader', 'data', '/source', {SOURCE: {3}})[LOCATION]
    assert actual.edges[gcc.Edge('check', 2, 3)].hits == 0
    assert actual.edges[gcc.Edge('check', 2, 4)].hits == 1
    assert actual.terminal_calls == {('check', 3)}
    doc['files'][0]['lines'][0]['branches'].append(doc['files'][0]['lines'][0]['branches'][0])
    with pytest.raises(ValueError, match='duplicate GCC branch'):
        gcc.read_edges('reader', 'data', '/source', {SOURCE: {3}})
    doc['format_version'] = '1'
    with pytest.raises(ValueError, match='JSON v2'):
        gcc.read_edges('reader', 'data', '/source', {SOURCE: {3}})


def example(modules):
    gcc, adjudicator = modules
    branches = [
        ('runtime', 'a.gcda', 'check', 2, 3, 'source', 'reject'),
        ('runtime', 'a.gcda', 'check', 2, 4, 'source', 'accept'),
        ('unit', 'a.gcda', 'check', 2, 3, 'sanitizer', None),
        ('unit', 'a.gcda', 'check', 2, 4, 'sanitizer', None),
        ('unit', 'a.gcda', 'check', 4, 5, 'source', 'reject'),
        ('unit', 'a.gcda', 'check', 4, 6, 'source', 'accept'),
    ]
    plan = {'edges': branches, 'line_witness': None, 'blend': []}
    captures = {LOCATION: {
        ('runtime', 'a.gcda'): gcc.Site(4, {
            gcc.Edge('check', 2, 3): gcc.Counts(0, True, False),
            gcc.Edge('check', 2, 4): gcc.Counts(4, False, False),
        }, frozenset()),
        ('unit', 'a.gcda'): gcc.Site(1, {
            gcc.Edge('check', 2, 3): gcc.Counts(0, True, False),
            gcc.Edge('check', 2, 4): gcc.Counts(1, False, False),
            gcc.Edge('check', 4, 5): gcc.Counts(1, True, False),
            gcc.Edge('check', 4, 6): gcc.Counts(0, False, False),
        }, frozenset({('check', 3)})),
    }}
    aborts = {('unit', 'a.gcda'): {('check', 2, 3)}}
    blocks = {
        ('runtime', 'a.gcda'): {
            ('check', 2): ['if (matches)', 'goto <bb 4>;'],
            ('check', 4): ['return 1;'],
        },
        ('unit', 'a.gcda'): {
            ('check', 4): ['if (!matches)', 'goto <bb 5>;'],
            ('check', 5): ['return 0;'],
        },
    }
    return plan, adjudicator.RawEvidence(captures, aborts, blocks, {})


def test_source_outcome_measured_in_other_graph_keeps_real_zero_red(modules):
    gcc, adjudicator = modules
    plan, evidence = example(modules)
    assert 0 in adjudicator.resolve_site(LOCATION, plan, evidence, None)[1]
    blend = plan['blend']
    for capture, origin, destination in [('runtime', 2, 4), ('unit', 4, 5)]:
        block = evidence.blocks[capture, 'a.gcda']
        blend.append((capture, 'a.gcda', 'check', origin, destination,
                      adjudicator.decision_digest(block, 'check', origin, destination)))
    assert adjudicator.resolve_site(LOCATION, plan, evidence, None) == (0, [4, 1])
    raw = evidence.sites[LOCATION]['unit', 'a.gcda'].edges
    raw[gcc.Edge('check', 4, 5)] = gcc.Counts(0, True, False)
    assert adjudicator.resolve_site(LOCATION, plan, evidence, None) == (0, [4, 0])
    evidence.blocks['unit', 'a.gcda']['check', 4][0] = 'if (unrelated)'
    with pytest.raises(ValueError, match='invalid decision witness'):
        adjudicator.resolve_site(LOCATION, plan, evidence, None)


def test_tied_incomplete_vectors_are_independent_of_scan_order(modules):
    _, adjudicator = modules
    plan, evidence = example(modules)
    first = adjudicator.resolve_site(LOCATION, plan, evidence, None)
    evidence.sites[LOCATION] = dict(reversed(list(evidence.sites[LOCATION].items())))
    assert first == adjudicator.resolve_site(LOCATION, plan, evidence, None) == (0, [4, 0])


@pytest.mark.parametrize(('statement', 'note_flags', 'proven'), [
    ('__builtin___ubsan_handle_nonnull_arg_abort (&data);', 3, True),
    ('abort ();', 3, False),
    ('__builtin___ubsan_handle_nonnull_arg_abort (&data);', 1, False),
])
def test_sanitizer_terminal_requires_builtin_and_fake_exit(modules, statement, note_flags, proven):
    _, adjudicator = modules
    arcs = {('check', 2): [(3, 0), (4, 1)], ('check', 3): [(1, note_flags)]}
    blocks = {
        ('check', 2): ['if (!pointer)', 'goto <bb 3>;', 'else', 'goto <bb 4>;'],
        ('check', 3): [statement, ';;    succ:       EXIT [never (guessed)]  (FAKE)'],
    }
    assert (('check', 2, 3) in adjudicator.abort_blocks(arcs, blocks)) is proven


def test_invariant_requires_reviewed_notes_and_zero_raw_count(modules, monkeypatch):
    gcc, adjudicator = modules
    _, evidence = example(modules)
    build = 'runtime', 'a.gcda'
    allowed = gcc.Edge('check', 2, 4)
    evidence.sites[LOCATION] = {build: evidence.sites[LOCATION][build]}
    evidence.notes[build] = 'reviewed-graph'
    monkeypatch.setattr(adjudicator, 'INVARIANT_EDGES', {'bound': {allowed}})
    monkeypatch.setattr(adjudicator, 'INVARIANT_NOTES', {'reviewed-graph'})
    plan = {'line_witness': None, 'blend': [], 'edges': [
        (*build, 'check', 2, 3, 'source', 'reject'),
        (*build, *allowed, 'invariant', 'bound'),
    ]}
    checked = []
    with pytest.raises(ValueError, match='contradicts its supported-state invariant'):
        adjudicator.resolve_site(LOCATION, plan, evidence, checked.append)
    assert checked == ['bound']
    evidence.sites[LOCATION][build].edges[allowed] = gcc.Counts(0, False, False)
    assert adjudicator.resolve_site(LOCATION, plan, evidence, checked.append) == (0, [0])
    evidence.notes[build] = 'reused-block-numbers'
    with pytest.raises(ValueError, match='outside its supported-state invariant'):
        adjudicator.resolve_site(LOCATION, plan, evidence, checked.append)


@pytest.mark.parametrize(('defect', 'reason'), [
    ('omission', 'omits a physical edge'),
    ('duplicate', 'repeats an edge'),
    ('collapse', 'cannot share a decision outcome'),
    ('float-id', 'invalid GCC edge or counter'),
    ('boolean-id', 'invalid GCC edge or counter'),
    ('literal-abort', 'lacks an abort guard'),
])
def test_incomplete_or_misclassified_correspondence_fails_closed(modules, defect, reason):
    _, adjudicator = modules
    plan, evidence = example(modules)
    edges = plan['edges']
    if defect == 'omission':
        edges.pop()
    elif defect == 'duplicate':
        edges.append(edges[-1])
    elif defect == 'collapse':
        edges[-1] = (*edges[-1][:-1], 'reject')
    elif defect == 'float-id':
        edges[0] = (*edges[0][:3], 2.0, *edges[0][4:])
    elif defect == 'boolean-id':
        edges[0] = (*edges[0][:3], True, *edges[0][4:])
    else:
        evidence.aborts.clear()
    with pytest.raises(ValueError, match=reason):
        adjudicator.resolve_site(LOCATION, plan, evidence, None)
