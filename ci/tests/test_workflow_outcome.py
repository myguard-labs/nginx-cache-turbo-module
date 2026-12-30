"""Check how the workflows start the runtime suite and what becomes of its status."""

import json
import math
import os
import re
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
SUITE = ROOT / 'ci/tools/observed-suite.sh'
SOAK = ROOT / 'ci/tools/asan-soak.sh'

# Stands in for python3. As the observer it starts the guarded command of group 2,
# as the suite it records its arguments and ends with PRODUCER_STATUS.
PRODUCER = '''#!/usr/bin/python3
import json, os, pathlib, sys
args = sys.argv[1:]
name = pathlib.Path(args[0]).name
if name == 'ci_child_observer.py':
    os.execv(sys.executable, [sys.executable, *args])
record = pathlib.Path(os.environ['RECORDS'], name + '.json')
record.write_text(json.dumps([args[1:], os.environ.get('CT_HANG_QUIT'),
                              os.environ.get('CT_ALLOC_SWEEP')]))
if name == 'ci_asan_observation.py':
    if args[1] == 'gate':
        sys.exit(int(os.environ['PRODUCER_STATUS']))
    child = [arg.replace('@GROUP@', '2') for arg in args[args.index('bash'):]]
    os.makedirs('ci-hang-artifacts/group-2', exist_ok=True)
    os.environ['CT_TEST_BREADCRUMB'] = os.environ['CT_TEST_BREADCRUMB'].replace('@GROUP@', '2')
    os.execvp(child[0], child)
assert name == 'test_runtime.py', args
assert pathlib.Path(args[args.index('--outcome-dir') + 1]).is_dir()
print('suite output')
sys.exit(int(os.environ['PRODUCER_STATUS']))
'''


def value(args, flag):
    return args[args.index(flag) + 1] if flag in args else None


def steps_of(filename, job):
    workflow = yaml.safe_load((ROOT / '.github/workflows' / filename).read_text())
    return workflow['jobs'][job], workflow['jobs'][job]['steps']


def constant(path, pattern):
    found, = re.findall(pattern, path.read_text(), re.MULTILINE)
    return int(found)


class Budgets(unittest.TestCase):
    soft = constant(SUITE, r'ci-hang-guard\.sh (\d+) ')
    hard = constant(SUITE, r'^export CT_HANG_HARD_SECONDS=(\d+)$')

    def test_capture_starts_after_a_healthy_run_and_has_time_to_finish(self):
        # The slowest healthy group: a quarter of the whole list took 828 s once.
        self.assertGreater(self.soft, 828)
        # A capture took 7.4 s, and the guard keeps some time for TERM and KILL.
        grace = 2 * min(2., self.hard / 5)
        self.assertGreaterEqual(self.hard - grace - self.soft, 8)

    def test_jobs_outlive_the_guard(self):
        # Otherwise the runner kills the job and the hang captures are lost.
        job, steps = steps_of('asan.yml', 'asan')
        runtime, = [step for step in steps if step.get('id') == 'runtime']
        self.assertGreater(runtime['timeout-minutes'] * 60, self.hard)
        self.assertGreater(job['timeout-minutes'], runtime['timeout-minutes'] + 15)
        job, _ = steps_of('build-test.yml', 'build-test')
        # Build and units, presets, post steps.
        self.assertGreaterEqual(job['timeout-minutes'], math.ceil(self.hard / 60) + 10 + 10 + 5)

    def test_logs_are_kept_after_a_failure(self):
        for filename, job in (('asan.yml', 'asan'), ('build-test.yml', 'build-test')):
            _, steps = steps_of(filename, job)
            upload, = [step for step in steps
                       if step.get('with', {}).get('path') == 'ci-hang-artifacts/']
            self.assertEqual(upload['if'], 'always()', filename)


class Wiring(unittest.TestCase):
    def test_run_and_gate_ask_for_the_same_list_and_groups(self):
        for filename, name, want in (
            ('build-test.yml', 'build-test', ['debug', '--shards', '8']),
            ('asan.yml', 'asan', ['multi', '--roster', 'pr', '--shards', '8']),
        ):
            with self.subTest(job=name):
                _, steps = steps_of(filename, name)
                run, gate = [step for step in steps if 'observed-suite.sh' in step.get('run', '')]
                self.assertEqual(run['id'], 'runtime')
                self.assertEqual(gate['env']['CT_ASAN_RUNTIME'],
                                 '${{ steps.runtime.outputs.observation }}')
                # A gate that is skipped when the suite says nothing would be green.
                self.assertEqual(gate.get('if'), run.get('if'))
                words = shlex.split(run['run'])
                self.assertEqual(words[:3], ['bash', 'ci/tools/observed-suite.sh', 'run'])
                self.assertEqual(words[3:words.index('--')], want)
                self.assertEqual(shlex.split(gate['run'])[2:], ['gate', *want])


class Wrappers(unittest.TestCase):
    def setUp(self):
        self.workspace = Path(self.enterContext(
            tempfile.TemporaryDirectory(prefix='workflow outcome ')))
        tools = self.workspace / 'ci/tools'
        tools.mkdir(parents=True)
        for name in ('ci-hang-guard.sh', 'assert-fixtures.sh'):
            (tools / name).symlink_to(ROOT / 'ci/tools' / name)
        bindir = self.workspace / 'bin'
        bindir.mkdir()
        (bindir / 'python3').write_text(PRODUCER)
        (bindir / 'fuser').write_text('#!/bin/sh\nexit 1\n')
        for path in bindir.iterdir():
            path.chmod(0o755)
        self.env = dict(os.environ, PATH=f'{bindir}:' + os.environ['PATH'],
                        RECORDS=str(self.workspace), SERVER_BINARY='/s/nginx',
                        SERVER_MODULE='/s/module.so', TEST_BASE_PORT='1234', PRODUCER_STATUS='0')
        for name in ('CT_HANG_QUIT', 'CT_ALLOC_SWEEP'):
            self.env.pop(name, None)

    def call(self, script, *args, **env):
        return subprocess.run(['bash', str(script), *args], cwd=self.workspace,
                              env={**self.env, **env}, capture_output=True, text=True,
                              timeout=20, check=False)

    def record(self, name):
        return json.loads((self.workspace / f'{name}.json').read_text())

    def test_groups_get_the_options_that_the_observer_expects(self):
        for mode, roster in (('debug', []), ('multi', ['--roster', 'pr']), ('single', [])):
            with self.subTest(mode=mode):
                select = [mode, *roster, '--shards', '4']
                result = self.call(SUITE, 'run', *select, '--', 'python3',
                                   'ci/tools/test_runtime.py', '--port', '1234')
                self.assertEqual(result.returncode, 0, result.stderr)
                observer, quit_, _ = self.record('ci_asan_observation.py')
                body, _, _ = self.record('test_runtime.py')
                self.assertEqual(observer[:len(select) + 1], ['run', *select])
                self.assertEqual(value(body, '--shard'), '2/4')
                self.assertEqual(value(body, '--port'), '1234')
                self.assertEqual(value(body, '--roster'), value(select, '--roster'))
                self.assertEqual(value(body, '--module'),
                                 '/s/module.so' if mode == 'debug' else None)
                self.assertEqual('--sanitizer' in body, mode == 'multi')
                self.assertEqual('--single-process' in body, mode == 'single')
                self.assertEqual(value(body, '--nginx-binary'), '/s/nginx')
                for flag in ('--timings', '--fault-injection', '--redis-server',
                             '--memcached-server'):
                    self.assertIn(flag, body)
                # Only the debug build is slow enough to lose nginx to a SIGQUIT.
                self.assertEqual(quit_, '0' if mode == 'debug' else None)
                log = self.workspace / 'ci-hang-artifacts/group-2/runtime-suite.log'
                self.assertEqual(log.read_text(), 'suite output\n')
                result = self.call(SUITE, 'gate', *select)
                self.assertEqual(result.returncode, 0, result.stderr)
                gate, _, _ = self.record('ci_asan_observation.py')
                self.assertEqual(gate, ['gate', *observer[1:observer.index('bash')]])

    def test_status_of_the_suite_and_the_gate_comes_through(self):
        run = ('run', 'debug', '--shards', '4', '--', 'python3', 'ci/tools/test_runtime.py')
        for args in (run, ('gate', 'debug', '--shards', '4')):
            self.assertEqual(self.call(SUITE, *args, PRODUCER_STATUS='23').returncode, 23)

    def test_bad_usage(self):
        for args in ((), ('run', 'debug', '--shards', '4'), ('run', 'debug', '--shards', '4', '--'),
                     ('gate', 'debug', '--shards', '4', '--', 'true'), ('gate', 'debug', '4', '4'),
                     ('gate', 'other', '--shards', '4')):
            with self.subTest(args=args):
                self.assertEqual(self.call(SUITE, *args).returncode, 2)

    def test_soak_runs_the_whole_list_and_stops_at_a_failure(self):
        command = ('--', 'python3', 'ci/tools/test_runtime.py', '--port', '1234')
        for mode, flag, sweep in (('multi', '--sanitizer', 'full'),
                                  ('single', '--single-process', None)):
            with self.subTest(mode=mode):
                result = self.call(SOAK, mode, '2', *command)
                self.assertEqual(result.returncode, 0, result.stderr)
                body, _, got = self.record('test_runtime.py')
                self.assertIn(flag, body)
                self.assertEqual(got, sweep)
                self.assertIn('--fault-injection', body)
                self.assertNotIn('--roster', body)
                self.assertNotIn('--shard', body)
                self.assertIn('run 2 of 2', result.stdout)
        result = self.call(SOAK, 'multi', '2', *command, PRODUCER_STATUS='23')
        self.assertEqual(result.returncode, 23)
        self.assertNotIn('run 2 of 2', result.stdout)
        for times in ('0', '13', 'x'):
            self.assertEqual(self.call(SOAK, 'multi', times, *command).returncode, 2)


if __name__ == '__main__':
    unittest.main()
