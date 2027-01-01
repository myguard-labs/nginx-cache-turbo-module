#!/usr/bin/env python3
"""Run the maintained changed-coverage consumer from the repository root.

The consumer defaults to the vendored copy at vendor/changed-coverage next to
this file; coverage provenance is separate work. Unsafe Git names cannot be attributed
reliably by the consumer and therefore fail closed.
"""
import argparse
import hashlib
import importlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

CONSUMER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'vendor', 'changed-coverage')
SAFE_PATH = re.compile(rb'[A-Za-z0-9_./-]+\Z')
HEADER_EVIDENCE = 'CHANGED_COVERAGE_HEADER_EVIDENCE'
HEADER_EVIDENCE_SHA256 = 'CHANGED_COVERAGE_HEADER_EVIDENCE_SHA256'
# Inherited variables that make Git ignore `-C root` and select another
# repository, index or object store (Git's own `rev-parse --local-env-vars`).
REPOSITORY_ENV = (
    'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_CONFIG', 'GIT_CONFIG_PARAMETERS',
    'GIT_CONFIG_COUNT', 'GIT_OBJECT_DIRECTORY', 'GIT_DIR', 'GIT_WORK_TREE',
    'GIT_IMPLICIT_WORK_TREE', 'GIT_GRAFT_FILE', 'GIT_INDEX_FILE',
    'GIT_NO_REPLACE_OBJECTS', 'GIT_REPLACE_REF_BASE', 'GIT_PREFIX',
    'GIT_SHALLOW_FILE', 'GIT_COMMON_DIR',
)


def run(root, base, profile, mode, consumer=CONSUMER):
    return _run(root, base, profile, mode, (consumer, os.environ))


def _run(root, base, profile, mode, execution):
    root = os.path.realpath(root)
    consumer, env = execution
    env = {k: v for k, v in env.items() if k not in REPOSITORY_ENV}
    try:
        def git(*args):
            return subprocess.run(['git', '-C', root, *args], check=True, capture_output=True, env=env).stdout

        fork = git('merge-base', base, 'HEAD').strip().decode('ascii')
        statuses = git('diff', '--name-status', '-z', '--find-renames', fork, '--').split(b'\0')
        fields = iter(statuses[:-1])
        for status in fields:
            if re.fullmatch(rb'R[0-9]+', status):
                raise ValueError('unsafe rename attribution')
            next(fields)  # path
            if status.startswith(b'C'):
                next(fields)  # copy destination
        if any(item.startswith(b'-\t-\t') for item in git('diff', '--numstat', '-z', fork, '--').split(b'\0')):
            raise ValueError('unsafe binary diff attribution')
        untracked = git('ls-files', '-o', '--exclude-standard', '-z')
        paths = git('diff', '--name-only', '-z', fork, '--') + untracked
        if any(not SAFE_PATH.fullmatch(path) for path in paths.split(b'\0') if path):
            raise ValueError('unsafe Git path attribution')
        for path in paths.split(b'\0'):
            if path and os.path.islink(os.path.join(os.fsencode(root), path)):
                raise ValueError('unsafe symlink attribution')
        for path in untracked.split(b'\0'):
            if path:
                full = os.path.join(os.fsencode(root), path)
                if os.path.islink(full) or not os.path.isfile(full):
                    raise ValueError('unsafe untracked file attribution')
                with open(full, 'rb') as source:
                    if b'\0' in source.read(8192):
                        raise ValueError('unsafe binary file attribution')
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        done = subprocess.run([consumer, '--root', root, '--base', base, '--profile', os.path.abspath(profile), '--mode', mode], cwd=root, env=env, capture_output=True, text=True, check=False)
        result = json.loads(done.stdout)
        codes = {'pass': 0, 'not_applicable': 0, 'gaps': 1, 'unavailable': 2}
        if not isinstance(result, dict) or not isinstance(result.get('status'), str) or result['status'] not in codes or done.returncode != codes[result['status']]:
            raise ValueError('invalid consumer result or exit status')
        return result, done.returncode
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError) as err:
        return {'status': 'unavailable', 'reason': str(err)}, 2


def _project_declaration_evidence(env, root, original, projection):
    """Carry authenticated header declarations through the branch projection."""
    if HEADER_EVIDENCE not in env and HEADER_EVIDENCE_SHA256 not in env:
        return env
    # The original consumer already validated these exact bytes, including
    # their source identity. The next consumer checks that identity again.
    raw = Path(root, env[HEADER_EVIDENCE]).read_bytes()
    if hashlib.sha256(raw).hexdigest() != env[HEADER_EVIDENCE_SHA256]:
        raise ValueError('declaration evidence changed during GCC branch replay')
    evidence = json.loads(raw)
    if evidence['profile_sha256'] != hashlib.sha256(original.read_bytes()).hexdigest():
        raise ValueError('declaration evidence does not identify the original branch report')
    evidence['profile_sha256'] = hashlib.sha256(projection.read_bytes()).hexdigest()
    derived = json.dumps(evidence).encode()
    target = projection.with_name('declarations.json')
    target.write_bytes(derived)
    return {**env, HEADER_EVIDENCE: str(target),
            HEADER_EVIDENCE_SHA256: hashlib.sha256(derived).hexdigest()}


def run_with_proof(args, proof_inputs):
    """Keep the original report immutable and recheck the audited projection."""
    try:
        if args.mode != 'branch' or not all(proof_inputs):
            raise ValueError('GCC branch proof requires branch mode, a digest and both readers')
        root = os.path.realpath(args.root)
        branchproof = importlib.import_module('branchproof')
        revisions = branchproof.commit_id(root, args.base), branchproof.commit_id(root, 'HEAD')
        original = Path(args.profile).resolve(strict=True)
        env = os.environ.copy()
        with tempfile.TemporaryDirectory(prefix='ct-coverage-') as tmp:
            snapshot = Path(tmp, 'original.json')
            stamp = original.stat()
            snapshot.write_bytes(original.read_bytes())
            os.utime(snapshot, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
            result, code = _run(root, revisions[0], snapshot, args.mode, (CONSUMER, env))
            if code == 2:
                return result, code
            data = branchproof.rebuild(
                root, revisions, snapshot, result['gaps'],
                branchproof.ProofInputs(*proof_inputs),
            )
            profile = Path(tmp, 'profile.json')
            profile.write_text(json.dumps(data), encoding='utf-8')
            os.utime(profile, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
            if branchproof.commit_id(root, 'HEAD') != revisions[1]:
                raise ValueError('GCC branch proof source revision changed during replay')
            result = _run(root, revisions[0], profile, args.mode,
                          (CONSUMER, _project_declaration_evidence(env, root, snapshot, profile)))
            if branchproof.commit_id(root, 'HEAD') != revisions[1]:
                raise ValueError('GCC branch proof source revision changed during replay')
            return result
    except (OSError, ValueError, KeyError, TypeError,
            RecursionError, subprocess.SubprocessError) as err:
        return {'status': 'unavailable', 'reason': str(err)}, 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True)
    parser.add_argument('--base', required=True)
    parser.add_argument('--profile', required=True)
    parser.add_argument('--mode', choices=('stable', 'branch'), required=True)
    parser.add_argument('--gcc-branch-proof', help='reviewed GCC branch correspondence')
    parser.add_argument('--gcc-branch-proof-sha256', help='trusted correspondence digest')
    parser.add_argument('--gcov', help='absolute path to the pinned GCC v2 reader')
    parser.add_argument('--gcov-dump', help='absolute path to the pinned GCC notes reader')
    args = parser.parse_args()
    proof_args = args.gcc_branch_proof, args.gcc_branch_proof_sha256, args.gcov, args.gcov_dump
    if any(value is not None for value in proof_args):
        result, code = run_with_proof(args, proof_args)
    else:
        result, code = run(args.root, args.base, args.profile, args.mode)
    print(json.dumps(result, indent=2))
    return code


if __name__ == '__main__':
    sys.exit(main())
