# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Fail when an unchanged site hit in the base profile is never hit in the candidate.

Command line driver for gate.parse_profile(), sitemap.map_sites() and
baseline.lost_coverage(). Each gcovr 0.6 JSON profile is parsed from inside the
root it was captured in, because gate.parse_profile() resolves paths against the
current directory. The verdict is deterministic JSON on stdout.

Exit status: 0 only when the mapped sites hold no loss; 1 when at least one
site is lost (listed under "lost"); 2 when the verdict is unavailable: a missing,
unreadable or malformed profile, a duplicate JSON key, a parse_profile or
map_sites error, or an empty mapping. An empty mapping is refused rather than
reported green: the library only promises "no loss among the supplied sites",
and zero sites means nothing was compared.

What a pass does NOT prove: see the sitemap.py and baseline.py docstrings.
Profile provenance and comparability stay with baseprofile.py and capture.py.
"""

import argparse
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(f'coverage_{name}', Path(__file__).with_name(f'{name}.py'))
    if spec is None or spec.loader is None:
        raise ImportError(f'unable to load coverage {name} module')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate = _load('gate')
sitemap = _load('sitemap')
baseline = _load('baseline')


def _object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f'duplicate JSON key {key!r}')
        out[key] = value
    return out


def _reject(constant):
    raise ValueError(f'invalid JSON constant {constant}')


def _decode(data):
    return json.loads(data.decode('utf-8'), object_pairs_hook=_object, parse_constant=_reject)


def _read_profile(path, name):
    try:
        data = Path(path).read_bytes()
        return hashlib.sha256(data).hexdigest(), _decode(data)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as err:
        raise ValueError(f'{name} profile unreadable: {path}') from err


def _profile(document, root, name='phase'):
    here = os.getcwd()
    try:
        os.chdir(root)
        return gate.parse_profile(document)
    except (OSError, TypeError) as err:
        raise ValueError(f'{name} profile invalid: {err}') from err
    finally:
        os.chdir(here)


def _site(site):
    path, line, branch = site
    return {'path': path, 'line': line, 'branch': branch}


def run(args):
    """Return (exit status, result document)."""
    base_root = os.path.realpath(args.base_root)
    candidate_root = os.path.realpath(args.candidate_root)
    base_hash, base_doc = _read_profile(args.base_profile, 'base')
    candidate_hash, candidate_doc = _read_profile(args.candidate_profile, 'candidate')
    base_records = _profile(base_doc, base_root, 'base')
    candidate_records = _profile(candidate_doc, candidate_root, 'candidate')
    proof_args = (args.gcc_proof, args.gcc_proof_sha256, args.gcov, args.gcov_dump)
    gcc_exit = None
    if any(proof_args):
        if not all(proof_args):
            raise ValueError('GCC proof requires the inventory, its trusted digest and both GCC readers')
        try:
            gcc_exit = _load('gccexit').Proof(
                *proof_args[:2], {'gcov': args.gcov, 'gcov-dump': args.gcov_dump},
                ((base_hash, sitemap._records(base_records, base_root)),
                 (candidate_hash, sitemap._records(candidate_records, candidate_root))),
                _decode, _profile, sitemap._git, _load('capture').PROFILES,
            )
        except (KeyError, TypeError) as err:
            raise ValueError('GCC proof invalid inventory or phase report') from err
    base, candidate = sitemap.map_sites(
        base_records, candidate_records, candidate_root=candidate_root, base_root=base_root,
        base=args.base_rev, candidate=args.candidate_rev, gcc_exit=gcc_exit,
    )
    if not base:
        raise ValueError('no comparable sites: an empty mapping proves nothing')
    lost = sorted(baseline.lost_coverage(base, candidate), key=lambda s: (s[0], s[1], -1 if s[2] is None else s[2]))
    result = {'status': 'lost' if lost else 'ok', 'compared': len(base), 'lost': [_site(s) for s in lost]}
    return (1 if lost else 0), result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n', 1)[0])
    parser.add_argument('--base-profile', required=True, help='gcovr JSON captured in the base root')
    parser.add_argument('--candidate-profile', required=True, help='gcovr JSON captured in the candidate root')
    parser.add_argument('--base-root', required=True, help='checkout the base profile was captured in')
    parser.add_argument('--candidate-root', required=True, help='checkout the candidate profile was captured in')
    parser.add_argument('--base-rev', help='base commit (default: HEAD of the clean base root)')
    parser.add_argument('--candidate-rev', help='candidate commit (default: HEAD of the clean candidate root)')
    parser.add_argument('--gcc-proof', help='independently inventoried GCC stock inputs for both profiles')
    parser.add_argument('--gcc-proof-sha256', help='trusted SHA-256 of the GCC proof inventory')
    parser.add_argument('--gcov', help='absolute path to the pinned gcov executable')
    parser.add_argument('--gcov-dump', help='absolute path to the pinned gcov-dump executable')
    args = parser.parse_args(argv)
    try:
        status, result = run(args)
    except (OSError, ValueError, subprocess.TimeoutExpired) as err:
        print(json.dumps({'status': 'unavailable', 'reason': str(err)}, indent=2))
        return 2
    print(json.dumps(result, indent=2))
    return status


if __name__ == '__main__':
    sys.exit(main())
