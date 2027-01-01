"""Exercise the actual ASan shell, live channel and waits with benign test bodies."""

import contextlib
import hashlib
import importlib
import io
import json
import os
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "ci/tools"
WORKFLOW = ROOT / ".github/workflows/asan.yml"
sys.path.insert(0, str(TOOLS))
import test_runtime_base as base

# Independent pin from the unchanged, both-mode c1112 manifest. Tests replay
# those calls through real _instrument and live journal consumption. To avoid
# running a native suite locally, only the fixtures and test bodies are inert.
# PR #710 (HG-URLFILE-CONFINE) registers 5 url_file confinement tests
# (disabled_without_warm_dir, rejects_absolute_and_malformed, rejects_traversal,
# rejects_symlinks, warm_dir_config_check): 603 -> 608. The hg-urlfile
# follow-up registers test_warm_url_file_rejects_hardlink: 608 -> 609.
# HG-EQUIV-BREAKER-AUTH registers test_breaker_open_vetoes_credentialed_stale:
# 609 -> 610. HG-EQUIV-STALE-AUTH registers
# test_stale_windows_veto_credentialed_requests: 610 -> 611.
# HG-EQUIV-L2-PROMOTE-AUTH registers
# test_l2_promote_vetoes_credentialed_requests: 611 -> 612.
# HG-DECEPT-SUFFIX registers test_web_cache_deception_suffix: 612 -> 613.
# HG-FWD-HOST-PROTO and HG-FWD-ORIGINAL-TARGET register
# test_forwarded_host_proto_never_cross_served and
# test_original_target_headers_never_cross_served: 613 -> 615.
# HG-STATUS-ERR-DEFAULT registers test_default_status_policy_never_stores_errors
# and test_nginx_generated_errors_never_cached: 615 -> 617.
# HG-STATUS-3XX-DEFAULT registers
# test_default_status_policy_never_stores_redirects: 617 -> 618.
# Redirect cache and trusted-hop coverage adds one root: 618 -> 619.
# The current root is test_redirect_cache_and_trusted_hop_config.
# HG-AUTHORITY-SCHEME-PORT registers test_authority_scheme_port_key: 619 -> 620.
# HG-AUTHORITY-HOST-FORMS registers test_authority_host_forms_key_identity:
# 620 -> 621.
# HG-ADMIN-AUTHN-TEST registers test_admin_behind_auth_basic: 621 -> 622.
# HG-DIFF-ORIGIN-IDENTITY registers
# test_origin_target_identity_never_cross_served: 622 -> 623.
# HG-DIFF-NATIVE-STACK registers test_native_stack_origin_target_identity:
# 623 -> 624.
# HG-AUTHORITY-ZONE-WARN registers test_zone_authority_warning: 624 -> 625.
# HG-CARD-MINUSES-FLOOD registers test_min_uses_unique_key_flood_bounded and
# HG-CARD-BYPASS-FLOOD registers test_bypass_flood_counts_match_origin:
# 625 -> 627.
# HG-CARD-TELEMETRY registers test_metadata_nodes_key_nodes_created: 627 -> 628.
# HG-HDR-REPLAY-L1 registers
# test_security_nav_headers_replay_byte_identical_l1: 628 -> 629.
# HG-HDR-REPLAY-L2 registers
# test_security_nav_headers_replay_byte_identical_l2: 629 -> 630.
# HG-L2-REDIS-ACL registers test_l2_redis_acl_least_privilege: 630 -> 631.
# HG-PHP-TEMPLATE-LINT registers test_php_fpm_template_config: 631 -> 632.
# HG-FOR-REASON-SAFE registers test_status_vars_carry_only_vocabulary: 632 -> 633.
# HG-FOR-CANARY registers test_identity_probe_script: 633 -> 634.
# HG-FOR-CONTROL-AUDIT registers test_admin_audit_log_lines: 634 -> 635.
# HG-FOR-CONTROL-AUDIT-L2 registers 5 audit-line walk tests: 635 -> 640.
# HG-WARM-MAX-POSTED registers test_warm_max_counts_posted_failures: 640 -> 641.
# HG-URLFILE-WARMDIR-LOOP-RUNTIME registers test_warm_url_file_warm_dir_loop_runtime: 641 -> 642.
# STATS-SCRAPE-ORDER registers test_admin_stats_scrape_vhost_le_zone: 642 -> 643.
# HG-MINUSES-STATUS-EXPIRED registers test_min_uses_status_is_miss: 643 -> 644.
# HG-CARD-BYPASS-STORE-FLOOD registers test_bypass_store_flood_bounded: 644 -> 645.
# WS-DIRECTIVES registers 4 warm_sitemap/_interval/_rate config tests: 645 -> 649.
# WS-FETCH registers 2 TEST_FAULTS warm fetch client tests: 649 -> 651.
# WS-FETCH-TLS registers test_warm_fetch_tls: 651 -> 652.
# WS-SCHEDULER registers test_warm_crawl_pipeline and
# test_warm_crawl_lifecycle: 652 -> 654.
# WS-CONF-ERR-ECHO-CAP registers test_warm_sitemap_long_value_reason_visible:
# 654 -> 655.
# WS-PATH-READ-THREAD-RUNTIME registers the TEST_FAULTS
# test_warm_sitemap_path_read_off_loop: 655 -> 656. CT1213 adds one
# registered test: 656 -> 657.
# CT1213-H5 registers test_conditional_inm_mismatch_beats_ims: 657 -> 658.
# CT1213 crash-route removes one PR root: 658 -> 657.
# CT1213-H2b registers test_sie_added_on_304 and test_declined_304_refresh in
# both tiers: 657 -> 659.
# CT1213-C1 registers 6 auto-Vary language tests in the full tier: 659 -> 665.
# CT-KEY-DELIM-URI registers 9 key delimiter tests: 665 -> 674,
# 9 of them in the PR tier too: 386 -> 395.
# CT1213-L3 registers 10 marker retry tests in the full tier: 674 -> 684.
# CT1222A-XACCEL registers 13 X-Accel-Redirect tests in both tiers:
# 684 -> 697 and 395 -> 408.
# CT-TAG-304-RENEW registers 4 tag renewal tests in the full tier: 697 -> 701.
# The cookie index adds 5 tests to both tiers: 701 -> 706 and 408 -> 413.
# The marker fix adds 3 tests: 706 -> 709.
# The range and Cache-Control fixes add their tests: 709 -> 713 and 413 -> 416.
# The admission fix adds 5 tests: 713 -> 718 and 416 -> 421.
# The refused-page fix adds 15 tests: 718 -> 733 and 421 -> 436.
# The refresh redirect fix adds 4 to the full roster: 733 -> 737.
# The shared crawl rate adds 1 test: 737 -> 738 and 436 -> 437.
# The list-file comma fix adds 4 tests: 738 -> 742 and 437 -> 441.
# The refresh slot tests add 7 to the full roster: 742 -> 749.
# The Expires tests add 5: 749 -> 754 and 441 -> 446.
# The purge tests for a failed L2 delete: 754 -> 756 and 446 -> 446.
# The purge tests for a failed L2 delete: 756 -> 768 and 446 -> 446.
# The purge tests for a failed L2 delete: 768 -> 773 and 446 -> 446.
# The purge tests for a failed L2 delete: 773 -> 773 and 446 -> 446.
# The tests for a page bound to its place: 773 -> 798 and 446 -> 470.
# CRAWL-MINUSES adds test_warm_crawl_min_uses and test_warm_crawl_mark_private: 798 -> 800 and 470 -> 472.
# confck adds two runtime tests: full 800 -> 802, PR 472 -> 473.
# The cookie name tests: 802 -> 807 and 473 -> 478.
# The auth_request and satisfy tests: 807 -> 812 and 478 -> 483.
# The refusal tests: 812 -> 832 and 483 -> 503.
# The validator header field tests: 832 -> 839 and 503 -> 509.
# The argument order tests add calls to both tiers: 839 -> 847 and 509 -> 517.
# The purge generation tests: 847 -> 860 and 517 -> 520.
# The breaker and answers that error_page takes add 8 tests: 860 -> 868 and 520 -> 528.
# CT1222W-ADMIN-REPLIES adds the reply table tests and the first-page UNLINK test: 868 -> 871 and 528 -> 528.
# The guide purge test: 871 -> 872 and 528 -> 529.
# The nested "off" and repeat tests: 872 -> 879.
# WS-METRICS adds test_warm_crawl_metrics: full 879 -> 880, PR 529 -> 530.
# The Memcached variant purge test adds one root to the full roster.
# Remove four live forged-cache tests from the full roster.
ROSTER = {
    "count": 877,
    "sha256": "c13749d7855a0231e2179094988e1f1146d5a26167b06817a5290a83de0345b0",
}
# CI-ASAN-DEEP-SPLIT (c1274): the pr tier runs roots 1-530, the prefix before
# run_all's `if full_roster:` block; CI Deep keeps the full roster above.
ROSTER_PR = {
    "count": 530,
    "sha256": "c1a3a2e5b46aac5ce0644245183e7d323e85983de9b8fa1d9a23c2e08753022c",
}
ROSTERS = {"full": ROSTER, "pr": ROSTER_PR}

PROBE = r"""
import os, pathlib, sys
sys.path.insert(0, os.environ["OBS_TEST_TOOLS"])
control = os.environ["OBS_TEST_CONTROL"]
if pathlib.Path(sys.argv[1]).name == "ci_child_observer.py":
    import ci_child_observer as guard
    sys.argv.pop(0)
    if control == "missing observer":
        guard.publish = lambda *a: None
    if control == "guard cleanup fails":
        run_owned = guard.run_owned
        def cleanup_failure(*args, **kw):
            result = run_owned(*args, **kw)
            assert result["code"] == 0
            return {**result, "status": 125}
        guard.run_owned = cleanup_failure
    sys.exit(guard.main())
if sys.argv[1] != "ci/tools/test_runtime.py":
    os.execv(sys.executable, [sys.executable, *sys.argv[1:]])
if control == "empty pipeline":
    sys.exit(0)
import test_runtime as rt
from test_runtime_base import _OutcomeJournal
sys.argv.pop(0)
if control == "status only":
    publish = _OutcomeJournal.publish
    def serialized(self, path):
        publish(self, path)
        return pathlib.Path(path).read_bytes()
    _OutcomeJournal.publish = serialized
if control == "gate rejects skip":
    print("FIXTURE SKIPPED: benign test control", flush=True)
if control == "stale run ID":
    os.environ["CT_OUTCOME_RUN_ID"] = "0" * 32

class Fixture:
    hits = 0
    next_pid = 2 ** 20
    def __init__(self, *args, **kwargs):
        self.started = False
        self.fault_injection = kwargs.get("fault_injection", False)
        Fixture.next_pid += 1
        self.pid = Fixture.next_pid
    def start(self):
        self.started = True
    def observe_ready(self):
        assert self.started
        return self.pid
    def stop(self):
        self.started = False
    def write_config(self):
        pass
    def config_test(self):
        pass
    def assert_clean_logs(self):
        if control == "runtime teardown fails":
            raise RuntimeError("benign teardown failure")

class MemcachedFixture(Fixture):
    def start(self, *, observe_startup=False):
        assert observe_startup is True, "ASan runtime did not opt into the startup binding"
        super().start()

if "--shard" in sys.argv:  # Each group has its own fixture processes.
    Fixture.next_pid += 100 * int(sys.argv[sys.argv.index("--shard") + 1].split("/")[0])
rt.RedisServer = rt.Nginx = Fixture
rt.MemcachedServer = MemcachedFixture
rt.gen_tls_certs = lambda *a: {"ca": "", "ca_key": ""}
rt.gen_tls_expired_cert = lambda *a: {}
if control == "requested fixture absent":
    rt._start_tls_fixtures = lambda *a: (None, None, None)
elif control == "readiness unobserved":
    def readiness_failure(self):
        raise RuntimeError("fixture cannot prove readiness")
    Fixture.observe_ready = readiness_failure

roots = rt._expected_roots(pathlib.Path(rt.__file__).read_bytes(),
                          {**rt.REQUESTED, "full_roster": True})
def noop(*args):
    pass
for module in tuple(sys.modules.values()):
    if module and (module is rt or module.__name__.startswith("areas.")):
        for name in sorted(set(roots).intersection(vars(module))):
            setattr(module, name, noop)
if control == "root fails":
    def failed(*args):
        raise RuntimeError("benign root failure")
    for module in tuple(sys.modules.values()):
        if module and (module is rt or module.__name__.startswith("areas.")):
            if roots[0] in vars(module):
                setattr(module, roots[0], failed)
if control == "suite did not return":
    run_all = rt.run_all
    def no_return(*args, **kwargs):
        run_all(*args, **kwargs)
        raise RuntimeError("all roots returned, but not the suite")
    rt.run_all = no_return
sys.exit(rt.main())
"""


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _local_ports():
    return map(int, Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split())


def _band_ports(count):
    """First ports above the workflow bands, and those of them outside the kernel's range."""
    first, last = _local_ports()
    width = 64 * (count - 1)
    every = range(24000, 65536 - width)
    return every, [port for port in every if port + width < first or port > last]


# The band reservations of this process, held until it exits.
_RESERVED = []


def _free_bands(count):
    """A port that is free together with the same port of the next count - 1 groups.

    The run binds these ports only later. They come from outside the range the
    kernel hands out, so that no bind(0) or connect() gets one in between. A
    host whose range leaves no room gets any free band. Other test processes
    draw from the same ports, so each port is also claimed by name: an abstract
    unix socket, which has the reach of a TCP port and ends with the process.
    """
    every, outside = _band_ports(count)
    ports = outside or every
    for _ in range(100):
        port = random.choice(ports)
        try:
            with contextlib.ExitStack() as claims:
                for index in range(count):
                    claim = claims.enter_context(socket.socket(socket.AF_UNIX))
                    claim.bind(f"\0cache-turbo-test-port-{port + 64 * index}")
                    with socket.socket() as probe:
                        probe.bind(("127.0.0.1", port + 64 * index))
                _RESERVED.append(claims.pop_all())
        except (OSError, OverflowError):
            continue
        return port
    raise RuntimeError(f"no free ports for {count} groups")


class FreeBands(unittest.TestCase):
    def test_no_band_port_is_one_the_kernel_hands_out(self):
        first, last = _local_ports()
        for count in (3, 4):
            if not _band_ports(count)[1]:
                self.skipTest("the kernel's port range leaves no room for the bands")
            for _ in range(20):
                port = _free_bands(count)
                for index in range(count):
                    self.assertNotIn(port + 64 * index, range(first, last + 1))

    def test_a_band_is_not_given_out_twice(self):
        first = _free_bands(4)
        taken = {first + 64 * index for index in range(4)}
        draws = [first, first + 64]  # The same band, then one that overlaps it.
        choice = random.choice
        with mock.patch.object(random, "choice",
                               lambda ports: draws.pop(0) if draws else choice(ports)):
            second = _free_bands(4)
        self.assertEqual(draws, [])
        self.assertFalse(taken & {second + 64 * index for index in range(4)})


def _require_redis_tls():
    # Probe configuration without opening a listener or needing certificates.
    # A capable server gets as far as requiring the deliberately absent cert.
    server = subprocess.run(
        ["redis-server", "-"], input='port 0\nsave ""\nappendonly no\ntls-replication yes\n',
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=5, check=False,
    )
    lines = server.stdout.splitlines()
    if server.returncode == 1 and (
        any(line.endswith("# Failed finding TLS support.") for line in lines)
        or ">>> 'tls-replication yes'\nBad directive or wrong number of arguments" in server.stdout
    ):
        raise unittest.SkipTest("redis-server has no built-in TLS support")
    if server.returncode != 1 or not any(
        line.endswith("# No tls-cert-file configured!") for line in lines
    ):
        raise RuntimeError(
            f"unexpected redis-server TLS probe exit {server.returncode}: {server.stdout}"
        )

    client = subprocess.run(
        ["redis-cli", "--tls", "--help"], capture_output=True, text=True, timeout=5, check=False,
    )
    unsupported = "Unrecognized option or bad number of args for: '--tls'"
    if client.returncode == 1 and client.stderr.strip() == unsupported:
        raise unittest.SkipTest("redis-cli has no TLS support")
    if client.returncode != 0:
        raise RuntimeError(
            f"unexpected redis-cli TLS probe exit {client.returncode}: {client.stderr}"
        )


def _memcached_command_for_user(command):
    command = list(command)
    if os.geteuid() == 0:
        command.extend(("-u", "nobody"))
    return command


class GuardSignalForwarding(unittest.TestCase):
    def setUp(self):
        self.observation = importlib.import_module("ci_asan_observation")
        self.enterContext(mock.patch.object(self.observation, "identity"))
        self.enterContext(mock.patch.object(socket, "socket"))
        self.stdout = self.enterContext(redirect_stdout(io.StringIO()))

        # Model only callback ordering. No OS handlers or child are changed.
        self.previous = {signal.SIGINT: mock.Mock(), signal.SIGTERM: mock.Mock()}
        self.handlers = self.previous.copy()

        self.register = self.enterContext(
            mock.patch.object(signal, "signal", side_effect=self._set_handler),
        )
        self.spawn = self.enterContext(mock.patch.object(subprocess, "Popen"))
        self.child = self.spawn.return_value
        self.child.pid = 314

    def _run_guard(self):
        return self.observation.run("single", "unused binary", "unused log", ["guard"])

    def _set_handler(self, signum, handler):
        previous = self.handlers[signum]
        self.handlers[signum] = handler
        return previous

    def _deliver(self, signum):
        self.handlers[signum](signum, None)

    def _assert_restored(self):
        self.assertEqual(self.handlers, self.previous)
        for handler in self.previous.values():
            handler.assert_not_called()

    def test_early_signals_reach_owned_guard_in_order_before_wait(self):
        sigint, sigterm = signal.SIGINT, signal.SIGTERM

        def spawn(*_args, **_kwargs):
            self._deliver(sigint)
            self._deliver(sigterm)
            self.child.send_signal.assert_not_called()
            return self.child

        def send_signal(signum):
            if signum == sigint and self.child.send_signal.call_count == 1:
                self._deliver(sigint)  # Arrives while the startup backlog is being drained.

        def wait():
            self.assertEqual(
                self.child.send_signal.call_args_list,
                [mock.call(sigint), mock.call(sigterm), mock.call(sigint)],
                "queued callbacks must reach the owned guard in order before wait",
            )
            self._deliver(sigterm)
            return -sigterm

        self.spawn.side_effect = spawn
        self.child.send_signal.side_effect = send_signal
        self.child.wait.side_effect = wait
        with mock.patch.dict(os.environ, {"TEST_GUARD": "yes"}):
            self.assertEqual(self._run_guard(), 128 + sigterm)
        self.assertEqual(self.spawn.call_count, 1)
        self.assertEqual(self.spawn.call_args.args, (["guard"],))
        self.assertEqual(self.spawn.call_args.kwargs["env"]["TEST_GUARD"], "yes")
        self.assertEqual(self.child.mock_calls, [
            mock.call.send_signal(sigint), mock.call.send_signal(sigterm),
            mock.call.send_signal(sigint), mock.call.wait(), mock.call.send_signal(sigterm),
        ])
        self.assertEqual(self.stdout.getvalue(), f"ASAN GUARD wait={-sigterm}\n")
        self._assert_restored()

    def test_wait_failure_restores_both_handlers(self):
        self.child.wait.side_effect = OSError("guard wait failed")
        with self.assertRaisesRegex(OSError, "guard wait failed"):
            self._run_guard()
        self.child.wait.assert_called_once_with()
        self.child.send_signal.assert_not_called()
        self._assert_restored()

    def test_spawn_failure_restores_both_handlers(self):
        def spawn(*_args, **_kwargs):
            self._deliver(signal.SIGINT)
            self._deliver(signal.SIGTERM)
            raise OSError("guard spawn failed")

        self.spawn.side_effect = spawn
        with self.assertRaisesRegex(OSError, "guard spawn failed"):
            self._run_guard()
        self.child.wait.assert_not_called()
        self.child.send_signal.assert_not_called()
        self._assert_restored()

    def test_registration_failure_restores_first_handler_without_spawn(self):
        def register(signum, handler):
            if signum == signal.SIGTERM:
                raise ValueError("handler registration failed")
            return self._set_handler(signum, handler)

        self.register.side_effect = register
        with self.assertRaisesRegex(ValueError, "handler registration failed"):
            self._run_guard()
        self.spawn.assert_not_called()
        self._assert_restored()

    def test_startup_forward_failure_still_waits_and_restores_handlers(self):
        def spawn(*_args, **_kwargs):
            self._deliver(signal.SIGTERM)
            return self.child

        self.spawn.side_effect = spawn
        self.child.send_signal.side_effect = OSError("guard forward failed")
        with self.assertRaisesRegex(OSError, "guard forward failed"):
            self._run_guard()
        self.assertEqual(self.child.mock_calls, [
            mock.call.send_signal(signal.SIGTERM), mock.call.wait(),
        ])
        self._assert_restored()


class AsanWorkflowObservation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.jobs = yaml.safe_load(WORKFLOW.read_text())["jobs"]
        cls.head, cls.git_dir = subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD", "--absolute-git-dir"], text=True
        ).splitlines()

    def _workspace(self, directory, mode, control):
        workspace = Path(directory)
        (workspace / ".git").symlink_to(self.git_dir)
        (workspace / "ci").mkdir()
        (workspace / "ci/tools").symlink_to(TOOLS)
        (workspace / ".github").symlink_to(ROOT / ".github")
        binary = workspace / ".build/nginx-test/objs/nginx"
        binary.parent.mkdir(parents=True)
        binary.write_bytes(b"benign binary identity, never executed")
        shim = workspace / "python3"
        shim.write_text(f"#!{sys.executable}\n" + PROBE)
        shim.chmod(0o700)
        env = dict(os.environ, GITHUB_WORKSPACE=directory, GITHUB_SHA=self.head,
                   GITHUB_JOB="build-test" if mode == "debug" else "asan", GITHUB_RUN_ID="1114", GITHUB_RUN_ATTEMPT="2",
                   RUNNER_NAME="local-control", SERVER_BINARY=str(binary),
                   SERVER_MODULE=str(binary.with_name("ngx_http_cache_turbo_module.so")),
                   TEST_BASE_PORT=str(_free_bands(8) - base.PORT_OFFSETS["origin"]),
                   GITHUB_OUTPUT=str(workspace / "output"),
                   OBS_TEST_TOOLS=str(TOOLS), OBS_TEST_CONTROL=control,
                   PATH=f"{directory}:{os.environ['PATH']}", PYTHONDONTWRITEBYTECODE="1")
        env.pop("CT_ASAN_RUNTIME", None)
        log = workspace / "ci-hang-artifacts/group-1/runtime-suite.log"
        if control == "tee fails":
            log.mkdir(parents=True)
        return env, workspace, log

    def _execute(self, command, env, workspace):
        return subprocess.run(
            ["bash", "-e", "-o", "pipefail", "-c", command],
            cwd=workspace, env=env, text=True, capture_output=True, timeout=30, check=False)

    def _commands(self, mode):
        jobs = self.jobs
        if mode == "debug":
            jobs = yaml.safe_load((ROOT / ".github/workflows/build-test.yml").read_text())["jobs"]
        steps = jobs["build-test" if mode == "debug" else "asan"]["steps"]
        guard, = [step for step in steps if step.get("id") == "runtime"]
        gate, = [step for step in steps if step.get("name", "").startswith("Every group ran")]
        # The gate has no condition of its own, so it needs a successful run step.
        self.assertEqual(gate.get("if"), guard.get("if"))
        self.assertEqual(gate["env"]["CT_ASAN_RUNTIME"], "${{ steps.runtime.outputs.observation }}")
        commands = guard["run"], gate["run"]
        # CI has groups for multi only; the wrapper and the observer take both.
        return tuple(c.replace(" multi ", f" {mode} ") for c in commands)

    def _runtime(self, command, env, workspace, code, guard=0, groups=8):
        """Run the step: it ends with code, and a guard that ended with guard."""
        result = self._execute(command, env, workspace)
        self.assertEqual(result.returncode, code, result.stdout[-3000:] + result.stderr[-3000:])
        label = "RUNTIME" if env["GITHUB_JOB"] == "build-test" else "ASAN"
        waits = re.findall(rf"{label} GUARD group=\d/{groups} wait=(-?\d+)", result.stdout)
        self.assertEqual(len(waits), groups, result.stdout[-3000:])
        if guard:
            self.assertIn(str(guard), waits)
        else:
            self.assertEqual(set(waits), {"0"}, result.stdout[-6000:] + result.stderr[-2000:])
        self.assertNotIn(" OBSERVED", result.stdout)
        output = workspace / "output"
        if output.exists():
            env["CT_ASAN_RUNTIME"] = output.read_text().removeprefix("observation=").strip()
        return result

    def test_both_modes_complete_only_after_separate_actual_gate(self):
        for mode in ("single", "multi"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                env, workspace, _ = self._workspace(directory, mode, "success")
                runtime, gate = self._commands(mode)
                self._runtime(runtime, env, workspace, 0)
                self._check_receipt(env, workspace, mode, ROSTER_PR, 8)
                first = json.loads(env["CT_ASAN_RUNTIME"])
                self.assertNotIn("fixture_gate_wait", first)
                result = self._execute(gate, env, workspace)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("ASAN FIXTURE GATE wait=0", result.stdout)
                complete = json.loads(result.stdout.split("ASAN OBSERVED ")[1])
                self.assertEqual(complete, {**first, "fixture_gate_wait": 0})

    def _check_receipt(self, env, workspace, mode, roster, shards):
        first = json.loads(env["CT_ASAN_RUNTIME"])
        self.assertEqual((first["shards"], first["roster"]), (shards, roster))
        self.assertEqual(len(first["groups"]), shards)
        for index, group in enumerate(first["groups"], 1):
            self.assertEqual(group["guard_wait"], 0)
            self.assertEqual(group["observer"]["returncode"], 0)
            self.assertEqual(group["runtime"]["shard"], [index, shards])
            self.assertEqual(group["runtime"]["identity"]["mode"], mode)
            self.assertEqual(group["runtime"]["identity"]["commit"], self.head)
            journal, = (workspace / f"ci-hang-artifacts/group-{index}").glob("outcome-*/journal")
            self.assertEqual(group["runtime"]["journal"],
                             hashlib.sha256(journal.read_bytes()).hexdigest())
        self.assertEqual(sum(group["runtime"]["roster"]["count"] for group in first["groups"]),
                         roster["count"])

    def test_the_build_job_completes_through_its_own_commands(self):
        with tempfile.TemporaryDirectory() as directory:
            env, workspace, _ = self._workspace(directory, "debug", "success")
            (workspace / ".build/nginx-test/objs/ngx_http_cache_turbo_module.so").write_bytes(b"m")
            runtime, gate = self._commands("debug")
            self._runtime(runtime, env, workspace, 0)
            self._check_receipt(env, workspace, "debug", ROSTERS["full"], 8)
            result = self._execute(gate, env, workspace)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("RUNTIME OBSERVED ", result.stdout)

    def test_both_modes_fail_closed_at_the_actual_boundaries(self):
        for mode in ("single", "multi"):
            runtime, gate = self._commands(mode)
            for control, code, guard, marker in (
                ("empty pipeline", 1, 0, "missing, duplicate or foreign receipt"),
                ("missing observer", 1, 0, "missing, duplicate or foreign receipt"),
                ("stale run ID", 1, 0, "fixture, roster, runtime or child observation mismatch"),
                ("readiness unobserved", 1, 0, "ASAN FIXTURES unobserved"),
                ("requested fixture absent", 1, 1, "OUTCOME UNKNOWN"),
                ("status only", 1, 1, "OUTCOME UNKNOWN"),
                ("root fails", 1, 1, "OUTCOME UNKNOWN"),
                ("suite did not return", 1, 1, "OUTCOME UNKNOWN"),
                ("runtime teardown fails", 1, 1, "OUTCOME UNKNOWN"),
                ("tee fails", 1, 1, "Is a directory"),
                ("guard cleanup fails", 125, 125, "TERMINATION EXITED"),
                ("gate rejects skip", 0, 0, "FIXTURE SKIPPED"),
            ):
                with self.subTest(mode=mode, control=control), tempfile.TemporaryDirectory() as directory:
                    runtime, gate = self._commands(mode)
                    env, workspace, _ = self._workspace(directory, mode, control)
                    if control == "requested fixture absent":
                        # The failing root is in the full-roster tail the PR tier
                        # no longer runs; the pr tier is the next test.
                        runtime, gate = self._tier_commands(mode, "full", "full")
                    result = self._runtime(runtime, env, workspace, code, guard)
                    self.assertIn(marker, result.stdout + result.stderr)
                    if code:
                        self.assertNotIn("CT_ASAN_RUNTIME", env)
                        continue  # This is GitHub's skipped gate; never a zero wait.
                    result = self._execute(gate, env, workspace)
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn("ASAN FIXTURE GATE wait=1", result.stdout)
                    self.assertNotIn("ASAN OBSERVED", result.stdout)

    def test_both_modes_pr_tier_fails_closed_on_an_absent_requested_fixture(self):
        # The pr prefix runs every root but skips the absent-TLS ones, so no root
        # raises; the roster join still refuses the observation.
        for mode in ("single", "multi"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                runtime, gate = self._commands(mode)
                env, workspace, _ = self._workspace(directory, mode, "requested fixture absent")
                result = self._runtime(runtime, env, workspace, 1)
                self.assertIn("missing, duplicate or foreign receipt",
                              result.stdout + result.stderr)
                self.assertNotIn("CT_ASAN_RUNTIME", env)
                result = self._execute(gate, env, workspace)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertNotIn("ASAN OBSERVED", result.stdout)

    def _tier_commands(self, mode, observed, child, gated=None):
        """The commands of the workflow with another roster. The wrapper gives the child
        the roster of the observer, so only a pr child of a full observer can differ."""
        runtime, gate = (command.replace("--roster pr ", "") for command in self._commands(mode))
        self.assertNotIn("--roster", runtime + gate)
        select = lambda command, tier: (command if tier == "full" else
                                        command.replace(f" {mode} ", f" {mode} --roster pr "))
        runtime = select(runtime, observed)
        if child != observed:
            self.assertEqual((observed, child), ("full", "pr"))
            script = "ci/tools/test_runtime.py"
            self.assertEqual(runtime.count(script), 1)
            runtime = runtime.replace(script, f"{script} --roster pr")
        return runtime, select(gate, gated or observed)

    def test_both_modes_complete_each_roster_tier(self):
        for mode in ("single", "multi"):
            for tier in ("full", "pr"):
                with (self.subTest(mode=mode, tier=tier),
                      tempfile.TemporaryDirectory() as directory):
                    env, workspace, _ = self._workspace(directory, mode, "success")
                    runtime, gate = self._tier_commands(mode, tier, tier)
                    self._runtime(runtime, env, workspace, 0)
                    first = json.loads(env["CT_ASAN_RUNTIME"])
                    self.assertEqual(first["roster"], ROSTERS[tier])
                    result = self._execute(gate, env, workspace)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    complete = json.loads(result.stdout.split("ASAN OBSERVED ")[1])
                    self.assertEqual(complete, {**first, "fixture_gate_wait": 0})

    def test_both_modes_reject_a_roster_tier_mismatch(self):
        marker = "fixture, roster, runtime or child observation mismatch"
        for mode in ("single", "multi"):
            with (self.subTest(mode=mode, observed="full", child="pr"),
                  tempfile.TemporaryDirectory() as directory):
                env, workspace, _ = self._workspace(directory, mode, "success")
                runtime, gate = self._tier_commands(mode, "full", "pr")
                result = self._runtime(runtime, env, workspace, 1)
                self.assertIn("ASAN OBSERVATION incomplete: group 1: ASan " + marker,
                              result.stderr)
                self.assertNotIn("CT_ASAN_RUNTIME", env)
                result = self._execute(gate, env, workspace)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertNotIn("ASAN OBSERVED", result.stdout)
            # A full receipt cannot pass a pr gate: the gate re-derives its roster.
            with (self.subTest(mode=mode, observed="full", gated="pr"),
                  tempfile.TemporaryDirectory() as directory):
                env, workspace, _ = self._workspace(directory, mode, "success")
                runtime, gate = self._tier_commands(mode, "full", "full", "pr")
                self._runtime(runtime, env, workspace, 0)
                result = self._execute(gate, env, workspace)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("ASAN FIXTURE GATE wait=0", result.stdout)
                self.assertIn(marker, result.stderr)
                self.assertNotIn("ASAN OBSERVED", result.stdout)

    def test_both_modes_reject_unbound_fixture_gate_invocations(self):
        for mode in ("single", "multi"):
            runtime, gate = self._commands(mode)
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                env, workspace, log = self._workspace(directory, mode, "success")
                self._runtime(runtime, env, workspace, 0)
                for change in (
                    {"GITHUB_RUN_ATTEMPT": "3"}, {"GITHUB_RUN_ID": "1115"},
                    {"RUNNER_NAME": "different"}, {"CT_ASAN_RUNTIME": "{}"},
                    {"CT_ASAN_RUNTIME": ""}, {"GITHUB_SHA": "0" * 40},
                ):
                    with self.subTest(change=change):
                        result = self._execute(gate, dict(env, **change), workspace)
                        self.assertEqual(result.returncode, 1, result.stdout)
                        self.assertNotIn("ASAN OBSERVED", result.stdout)
                binary = workspace / ".build/nginx-test/objs/nginx"
                binary.write_bytes(b"different binary identity")
                result = self._execute(gate, env, workspace)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertNotIn("ASAN OBSERVED", result.stdout)
                binary.write_bytes(b"benign binary identity, never executed")
                log.write_text("")
                result = self._execute(gate, env, workspace)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("ASAN FIXTURE GATE wait=0", result.stdout)
                self.assertNotIn("ASAN OBSERVED", result.stdout)
                log.unlink()
                result = self._execute(gate, env, workspace)
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn("ASAN FIXTURE GATE wait=2", result.stdout)
                self.assertNotIn("ASAN OBSERVED", result.stdout)


class FixtureOwners(unittest.TestCase):
    def test_origin_requires_live_owned_listener(self):
        origin = base.Origin(_free_port())
        self.addCleanup(origin.stop)
        with self.assertRaises(RuntimeError):
            origin.observe_ready()
        origin.start()
        self.assertEqual(origin.observe_ready(), os.getpid())
        origin.stop()
        with self.assertRaises(RuntimeError):
            origin.observe_ready()

    @unittest.skipUnless(all(shutil.which(x) for x in ("redis-server", "redis-cli")),
                         "requires redis-server and redis-cli")
    def test_plain_and_auth_redis_prove_the_endpoint_is_owned(self):
        with tempfile.TemporaryDirectory() as directory:
            self._assert_redis_profiles(Path(directory), ({}, {"password": "test-not-a-secret"}))

    @unittest.skipUnless(all(shutil.which(x) for x in ("redis-server", "redis-cli", "openssl")),
                         "requires redis-server, redis-cli and openssl")
    def test_tls_redis_prove_the_endpoint_is_owned(self):
        _require_redis_tls()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            trusted = base.gen_tls_certs(root / "trusted")
            untrusted = base.gen_tls_certs(root / "untrusted")
            expired = base.gen_tls_expired_cert(root / "expired", trusted["ca_key"], trusted["ca"])
            self._assert_redis_profiles(
                root, ({"tls_certs": c} for c in (trusted, untrusted, expired))
            )

    def _assert_redis_profiles(self, root, profiles):
        for i, options in enumerate(profiles):
            with self.subTest(profile=i):
                server = base.RedisServer(
                    Path("redis-server"), root / str(i), _free_port(), **options,
                )
                try:
                    server.start()
                    self.assertEqual(server.observe_ready(), server.process.pid)
                    with (
                        mock.patch.object(server, "cli", return_value="process_id:0"),
                        self.assertRaisesRegex(RuntimeError, "owned process"),
                    ):
                        server.observe_ready()
                finally:
                    process = server.process
                    try:
                        server.stop()
                    finally:
                        if process is not None:
                            process.stdout.close()
                with self.assertRaises(RuntimeError):
                    server.observe_ready()

    def test_redis_tls_capability_only_skips_evidenced_absence(self):
        capable = "123:M 01 Jan 2000 00:00:00.000 # No tls-cert-file configured!\n"
        for absent in ("123:M 01 Jan 2000 00:00:00.000 # Failed finding TLS support.\n",
                       ">>> 'tls-replication yes'\nBad directive or wrong number of arguments\n"):
            with (self.subTest(absent=absent), mock.patch.object(
                subprocess, "run", return_value=SimpleNamespace(returncode=1, stdout=absent),
            ) as run):
                with self.assertRaisesRegex(
                    unittest.SkipTest, "redis-server has no built-in TLS support",
                ):
                    _require_redis_tls()
                run.assert_called_once()
        for unexpected in ("Failed to configure TLS. Check logs for more info.\n",
                           ">>> 'port 0'\nBad directive or wrong number of arguments\n"):
            with (
                self.subTest(unexpected=unexpected),
                mock.patch.object(
                    subprocess, "run",
                    return_value=SimpleNamespace(returncode=1, stdout=unexpected),
                ),
                self.assertRaisesRegex(RuntimeError, "unexpected redis-server TLS probe"),
            ):
                _require_redis_tls()
        for code, stderr, error in (
            (0, "", None),
            (1, "Unrecognized option or bad number of args for: '--tls'\n", unittest.SkipTest),
            (1, "Unable to initialize OpenSSL\n", RuntimeError),
        ):
            with (self.subTest(stderr=stderr), mock.patch.object(subprocess, "run", side_effect=[
                SimpleNamespace(returncode=1, stdout=capable),
                SimpleNamespace(returncode=code, stderr=stderr),
            ])):
                if error is None:
                    _require_redis_tls()
                else:
                    with self.assertRaises(error):
                        _require_redis_tls()

    def test_memcached_rejects_flush_ack_from_different_session(self):
        process = SimpleNamespace(pid=1234, poll=lambda: None)
        flush = mock.MagicMock()
        flush.__enter__.return_value = flush
        flush.makefile.return_value = io.BytesIO(b"OK\r\nSTAT pid 5678\r\nEND\r\n")
        later = mock.MagicMock()
        later.__enter__.return_value = later
        later.makefile.return_value = io.BytesIO(b"STAT pid 1234\r\nEND\r\n")
        server = base.MemcachedServer(Path("memcached"), 12345)
        with (mock.patch.object(base.subprocess, "Popen", return_value=process),
              mock.patch.object(base, "_track", side_effect=lambda child: child),
              mock.patch.object(base, "wait_port"),
              mock.patch.object(base.socket, "create_connection",
                                side_effect=[flush, later]) as connect):
            server.start(observe_startup=True)
            with self.assertRaisesRegex(RuntimeError, "owned process"):
                server.observe_ready()
        connect.assert_called_once_with(("127.0.0.1", 12345), 5)
        self.assertEqual(flush.sendall.call_args_list,
                         [mock.call(b"flush_all\r\n"), mock.call(b"stats\r\n")])

    def test_memcached_start_reads_complete_flush_line(self):
        class FragmentedStream(io.RawIOBase):
            def __init__(self, reply):
                self.fragments = [reply[:1], reply[1:]]

            def readable(self):
                return True

            def readinto(self, buffer):
                fragment = self.fragments.pop(0) if self.fragments else b""
                buffer[:len(fragment)] = fragment
                return len(fragment)

        process = SimpleNamespace(pid=1234, poll=lambda: None)
        for reply, stats, error in (
            (b"OK\r\n", b"STAT pid 1234\r\nEND\r\n", None),
            (b"ERROR\r\n", b"", "acknowledge"),
            (b"OK\r", b"", "acknowledge"),
            (b"O" * 128 + b"\r\n", b"", "acknowledge"),
        ):
            with self.subTest(reply=reply, stats=stats):
                conn = mock.MagicMock()
                conn.__enter__.return_value = conn
                stream = io.BufferedReader(FragmentedStream(reply + stats))
                conn.makefile.return_value = stream
                server = base.MemcachedServer(Path("memcached"), 12345)
                with (mock.patch.object(base.subprocess, "Popen", return_value=process),
                      mock.patch.object(base, "_track", side_effect=lambda child: child),
                      mock.patch.object(base, "wait_port"),
                      mock.patch.object(base.socket, "create_connection", return_value=conn),
                      mock.patch.object(stream, "readline", wraps=stream.readline) as readline):
                    server.start(observe_startup=True)
                    if error is None:
                        self.assertEqual(server.observe_ready(), 1234)
                    else:
                        with self.assertRaisesRegex(RuntimeError, error):
                            server.observe_ready()
                sent = [mock.call(b"flush_all\r\n")]
                if stats:
                    sent.append(mock.call(b"stats\r\n"))
                self.assertEqual(conn.sendall.call_args_list, sent)
                self.assertEqual(readline.call_args_list[0], mock.call(128))

    def test_memcached_observation_requires_complete_stats_with_one_exact_owned_pid(self):
        process = SimpleNamespace(pid=1234, poll=lambda: None)
        pid = b"STAT pid 1234\r\n"
        other = b"STAT uptime 7\r\n"
        end = b"END\r\n"
        for case, stats, accepted in (
            ("reordered", other + pid + other + end, True),
            ("last allowed line", other * 254 + pid + end, True),
            ("missing PID", other + end, False),
            ("wrong PID", b"STAT pid 5678\r\n" + end, False),
            ("noncanonical PID", b"STAT pid 01234\r\n" + end, False),
            ("malformed PID", b"STAT pid nope\r\n" + end, False),
            ("truncated PID", pid[:-1], False),
            ("duplicate PID", pid + pid + end, False),
            ("duplicate malformed PID", pid + b"STAT pid\r\n" + end, False),
            ("missing terminator", pid, False),
            ("invalid stats line", pid + b"ERROR\r\n" + end, False),
            ("overlong stats line", pid + b"STAT uptime " + b"1" * 1024 + b"\r\n" + end, False),
            ("exhausted line budget", pid + other * 255 + end, False),
        ):
            with self.subTest(case=case):
                conn = mock.MagicMock()
                conn.__enter__.return_value = conn
                conn.makefile.return_value = io.BytesIO(b"OK\r\n" + stats)
                server = base.MemcachedServer(Path("memcached"), 12345)
                with (mock.patch.object(base.subprocess, "Popen", return_value=process),
                      mock.patch.object(base, "_track", side_effect=lambda child: child),
                      mock.patch.object(base, "wait_port"),
                      mock.patch.object(base.socket, "create_connection", return_value=conn)):
                    server.start(observe_startup=True)
                    if accepted:
                        self.assertEqual(server.observe_ready(), 1234)
                    else:
                        with self.assertRaisesRegex(RuntimeError, "owned process"):
                            server.observe_ready()

    def test_memcached_ordinary_start_propagates_raw_flush_error(self):
        server = base.MemcachedServer(Path("memcached"), 12345)
        conn = mock.MagicMock()
        conn.__enter__.return_value = conn
        conn.recv.side_effect = TimeoutError("raw flush timed out")
        with (mock.patch.object(base.subprocess, "Popen"),
              mock.patch.object(base, "_track"), mock.patch.object(base, "wait_port"),
              mock.patch.object(base.socket, "create_connection", return_value=conn),
              self.assertRaisesRegex(TimeoutError, "raw flush timed out")):
            server.start()
        conn.recv.assert_called_once_with(65536)
        conn.makefile.assert_not_called()

    def test_memcached_observed_start_propagates_flush_read_error(self):
        server = base.MemcachedServer(Path("memcached"), 12345)
        conn = mock.MagicMock()
        conn.__enter__.return_value = conn
        conn.makefile.return_value.__enter__.return_value.readline.side_effect = (
            TimeoutError("observed flush timed out")
        )
        with (mock.patch.object(base.subprocess, "Popen"),
              mock.patch.object(base, "_track"), mock.patch.object(base, "wait_port"),
              mock.patch.object(base.socket, "create_connection", return_value=conn),
              self.assertRaisesRegex(TimeoutError, "observed flush timed out")):
            server.start(observe_startup=True)
        conn.sendall.assert_called_once_with(b"flush_all\r\n")
        conn.recv.assert_not_called()

    def test_memcached_stats_timeout_only_fails_observation(self):
        process = SimpleNamespace(pid=1234, poll=lambda: None)
        conn = mock.MagicMock()
        conn.__enter__.return_value = conn
        readline = conn.makefile.return_value.__enter__.return_value.readline
        readline.side_effect = [b"OK\r\n", TimeoutError("stats timed out")]
        server = base.MemcachedServer(Path("memcached"), 12345)
        with (mock.patch.object(base.subprocess, "Popen", return_value=process),
              mock.patch.object(base, "_track", side_effect=lambda child: child),
              mock.patch.object(base, "wait_port"),
              mock.patch.object(base.socket, "create_connection", return_value=conn) as connect):
            server.start(observe_startup=True)
            with self.assertRaisesRegex(TimeoutError, "stats timed out"):
                server.observe_ready()
        connect.assert_called_once_with(("127.0.0.1", 12345), 5)

    def test_memcached_normal_restart_only_flushes_and_discards_prior_binding(self):
        first = mock.Mock(pid=1234)
        first.poll.return_value = None
        restarted = SimpleNamespace(pid=1234, poll=lambda: None)
        observed = mock.MagicMock()
        observed.__enter__.return_value = observed
        observed.makefile.return_value = io.BytesIO(b"OK\r\nSTAT pid 1234\r\nEND\r\n")
        unobserved = mock.MagicMock()
        unobserved.__enter__.return_value = unobserved
        unobserved.recv.return_value = b"O"
        unobserved.makefile.side_effect = AssertionError("ordinary startup must use raw recv")
        server = base.MemcachedServer(Path("memcached"), 12345)
        with (mock.patch.object(base.subprocess, "Popen", side_effect=[first, restarted]),
              mock.patch.object(base, "_track", side_effect=lambda child: child),
              mock.patch.object(base, "wait_port"),
              mock.patch.object(base.socket, "create_connection",
                                side_effect=[observed, unobserved]) as connect):
            server.start(observe_startup=True)
            self.assertEqual(server.observe_ready(), 1234)
            first.poll.return_value = 1
            with self.assertRaisesRegex(RuntimeError, "owned process"):
                server.observe_ready()
            server.stop()
            with self.assertRaisesRegex(RuntimeError, "acknowledge"):
                server.observe_ready()
            server.start()
            with self.assertRaisesRegex(RuntimeError, "acknowledge"):
                server.observe_ready()
        unobserved.sendall.assert_called_once_with(b"flush_all\r\n")
        unobserved.settimeout.assert_called_once_with(5)
        unobserved.recv.assert_called_once_with(65536)
        unobserved.makefile.assert_not_called()
        self.assertEqual(connect.call_count, 2)

    def test_memcached_launch_arguments_follow_effective_user(self):
        command = ["memcached", "-p", "12345"]
        for uid, expected in ((0, [*command, "-u", "nobody"]), (1000, command)):
            with self.subTest(uid=uid), mock.patch.object(os, "geteuid", return_value=uid):
                self.assertEqual(_memcached_command_for_user(command), expected)
                self.assertEqual(command, ["memcached", "-p", "12345"])

    @unittest.skipUnless(shutil.which("memcached"), "requires memcached")
    def test_memcached_requires_acknowledgment_and_owned_responder(self):
        server = base.MemcachedServer(Path("memcached"), _free_port())
        self.addCleanup(server.stop)
        popen = subprocess.Popen
        def launch(command, **kwargs):
            return popen(_memcached_command_for_user(command), **kwargs)
        with mock.patch.object(base.subprocess, "Popen", side_effect=launch):
            server.start(observe_startup=True)
        self.addCleanup(server.process.stdout.close)
        self.assertEqual(server.observe_ready(), server.process.pid)
        wrong_process = SimpleNamespace(pid=server.process.pid, poll=lambda: None)
        with (mock.patch.object(server, "process", wrong_process),
              self.assertRaisesRegex(RuntimeError, "owned process")):
            server.observe_ready()

    @contextmanager
    def _nginx_process(self, single, roles=(), server="nginx"):
        # A harmless process substitutes for nginx so the fixture observer
        # still exercises real pid files, executable and /proc child ownership.
        hold = """
import subprocess, sys, time
children = []
try:
    for title in sys.argv[1:]:
        children.append(subprocess.Popen([title, "20"], executable="/bin/sleep"))
    # Popen returns during exec, a moment before /proc shows the new title.
    for child in children:
        while child.poll() is None and not open(f"/proc/{child.pid}/cmdline", "rb").read():
            time.sleep(0.01)
    print("ready", flush=True)
    sys.stdin.readline()
finally:
    for child in children:
        child.terminate()
        child.wait()
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "conf/nginx.conf"
            config.parent.mkdir()
            config.write_text("cache_turbo_test_restore_alloc_fail on;\n")
            ng = base.Nginx(Path(sys.executable), None, root, 0, 0, "", single)
            with subprocess.Popen(
                [sys.executable, "-c", hold, *(f"{server}: {role}" for role in roles)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
            ) as process:
                try:
                    self.assertEqual(process.stdout.readline().strip(), "ready")
                    ng.process = process
                    yield ng, root / "nginx.pid", config
                finally:
                    process.communicate("\n", timeout=5)

    def test_nginx_four_owned_workers_are_ready_with_cache_helpers(self):
        roles = ["worker process"] * 4 + ["cache manager process", "cache loader process"]
        with self._nginx_process(False, roles) as (ng, pid_file, _config):
            pid_file.write_text(str(ng.process.pid))
            self.assertEqual(len(ng.worker_pids()), 6)  # Legacy reload sees all direct children.
            with mock.patch.object(base.time, "monotonic", side_effect=[0, 5]):
                self.assertEqual(ng.observe_ready(), ng.process.pid)

    def test_angie_workers_have_a_number(self):
        for last, ready in (("worker process #1", True),
                            ("worker process is shutting down #1", False)):
            with self.subTest(last), \
                    self._nginx_process(False, ["worker process #1"] * 3 + [last],
                                        "angie") as (ng, pid_file, _config):
                pid_file.write_text(str(ng.process.pid))
                self.assertEqual(ng._observation_worker_count(ng.process.pid), 3 + ready)

    def test_nginx_cache_helper_cannot_fill_missing_worker_slot(self):
        roles = ["worker process"] * 3 + ["cache manager process"]
        with self._nginx_process(False, roles) as (ng, pid_file, _config):
            pid_file.write_text(str(ng.process.pid))
            self.assertEqual(len(ng.worker_pids()), 4)
            with (
                mock.patch.object(base.time, "monotonic", side_effect=[0, 5]),
                self.assertRaisesRegex(RuntimeError, "topology"),
            ):
                ng.observe_ready()

    def test_nginx_single_process_waits_for_matching_pid(self):
        with self._nginx_process(True) as (ng, pid_file, _config):
            self.assertFalse(pid_file.exists())
            def write_pid(_interval):
                pid_file.write_text(str(ng.process.pid))
            with (mock.patch.object(base.time, "monotonic", side_effect=[0, 0.1]),
                  mock.patch.object(base.time, "sleep", side_effect=write_pid) as pause):
                self.assertEqual(ng.observe_ready(), ng.process.pid)
            pause.assert_called_once_with(0.05)

    def test_nginx_rejects_persistent_pid_file_mismatch(self):
        with self._nginx_process(True) as (ng, pid_file, _config):
            for value in (None, "not-a-pid", "1"):
                with self.subTest(value=value):
                    if value is not None:
                        pid_file.write_text(value)
                    with (
                        mock.patch.object(base.time, "monotonic", side_effect=[0, 0.1, 5]),
                        mock.patch.object(base.time, "sleep") as pause,
                        self.assertRaisesRegex(RuntimeError, "pid file"),
                    ):
                        ng.observe_ready()
                    pause.assert_called_once_with(0.05)

    def test_nginx_readiness_checks_owned_executable_and_fault_config(self):
        with self._nginx_process(True) as (ng, pid_file, config):
            pid_file.write_text(str(ng.process.pid))
            self.assertEqual(ng.observe_ready(), ng.process.pid)
            with (
                mock.patch.object(ng, "binary", Path("/bin/true")),
                mock.patch.object(base.time, "monotonic", side_effect=[0, 5]),
                self.assertRaisesRegex(RuntimeError, "executable"),
            ):
                ng.observe_ready()
            config.write_text("")
            with self.assertRaisesRegex(RuntimeError, "fault config"):
                ng.observe_ready()


if __name__ == "__main__":
    unittest.main()
