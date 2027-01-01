"""Caller manifest and optional outcome lifecycle controls."""

import contextlib
import io
import itertools
import pathlib
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import test_runtime as runtime


class CallerOutcomeTests(unittest.TestCase):
    def test_manifest_matches_real_caller_for_all_fixture_states(self):
        source = pathlib.Path(runtime.__file__).read_bytes()
        keys = (
            "redis",
            "redis_auth",
            "redis_tls",
            "mc",
            "redis_tls_untrusted",
            "redis_tls_expired",
        )
        flags = (*keys, "fault_injection", "full_roster")
        full = runtime._expected_roots(source, dict.fromkeys(flags, True))
        pr = runtime._expected_roots(source, {**dict.fromkeys(flags, True), "full_roster": False})
        names = set(full)
        for bits in itertools.product((False, True), repeat=8):
            config = dict(zip(flags, bits, strict=True))
            seen = []
            stubs = {
                name: (lambda *args, name=name, seen=seen: seen.append(name)) for name in names
            }
            refs = [object() if config[k] else None for k in keys]
            with mock.patch.multiple(runtime, **stubs):
                runtime.run_all(
                    types.SimpleNamespace(fault_injection=config["fault_injection"]),
                    object(),
                    *refs,
                    full_roster=config["full_roster"],
                )
            self.assertEqual(runtime._expected_roots(source, config), seen)
        # These additions extend the current roster; the historical 588-call
        # qualification remains evidence for its original caller only. The
        # non-stats roster is pinned at 646 (WS-SCHEDULER adds test_warm_crawl_pipeline and test_warm_crawl_lifecycle, 644 -> 646; WS-FETCH-TLS adds test_warm_fetch_tls, 643 -> 644; WS-FETCH adds test_warm_fetch_loopback_outcomes and test_warm_fetch_anonymous_after_client_cookie, 641 -> 643; WS-DIRECTIVES adds 4 warm_sitemap/_interval/_rate config tests, 637 -> 641; HG-CARD-BYPASS-STORE-FLOOD adds test_bypass_store_flood_bounded, 636 -> 637; HG-MINUSES-STATUS-EXPIRED adds test_min_uses_status_is_miss, 635 -> 636; STATS-SCRAPE-ORDER adds test_admin_stats_scrape_vhost_le_zone, 634 -> 635; HG-URLFILE-WARMDIR-LOOP-RUNTIME adds test_warm_url_file_warm_dir_loop_runtime, 633 -> 634; HG-WARM-MAX-POSTED adds test_warm_max_counts_posted_failures, 632 -> 633; HG-FOR-CONTROL-AUDIT-L2 adds 5 audit-line walk tests, 627 -> 632; HG-FOR-CONTROL-AUDIT adds test_admin_audit_log_lines, 626 -> 627; HG-FOR-CANARY adds test_identity_probe_script, 625 -> 626; HG-FOR-REASON-SAFE adds test_status_vars_carry_only_vocabulary, 624 -> 625; HG-PHP-TEMPLATE-LINT adds test_php_fpm_template_config, 623 -> 624; HG-L2-REDIS-ACL adds test_l2_redis_acl_least_privilege, 622 -> 623; HG-HDR-REPLAY-L2 adds test_security_nav_headers_replay_byte_identical_l2, 621 -> 622; HG-HDR-REPLAY-L1 adds test_security_nav_headers_replay_byte_identical_l1, 620 -> 621; HG-CARD-TELEMETRY adds test_metadata_nodes_key_nodes_created, 619 -> 620): PR #710
        # (HG-URLFILE-CONFINE) adds 5 url_file confinement tests to 595, the
        # hg-urlfile follow-up adds test_warm_url_file_rejects_hardlink,
        # HG-EQUIV-BREAKER-AUTH adds test_breaker_open_vetoes_credentialed_stale
        # HG-EQUIV-STALE-AUTH adds test_stale_windows_veto_credentialed_requests
        # HG-EQUIV-L2-PROMOTE-AUTH adds
        # test_l2_promote_vetoes_credentialed_requests and HG-DECEPT-SUFFIX
        # adds test_web_cache_deception_suffix; HG-FWD-HOST-PROTO and
        # HG-FWD-ORIGINAL-TARGET add test_forwarded_host_proto_never_cross_served
        # and test_original_target_headers_never_cross_served; HG-STATUS-ERR-DEFAULT
        # adds test_default_status_policy_never_stores_errors and
        # test_nginx_generated_errors_never_cached; HG-STATUS-3XX-DEFAULT adds
        # test_default_status_policy_never_stores_redirects; the redirect
        # cache and trusted-hop slot now runs test_redirect_cache_and_trusted_hop_config;
        # HG-AUTHORITY-SCHEME-PORT adds test_authority_scheme_port_key and
        # HG-AUTHORITY-HOST-FORMS adds test_authority_host_forms_key_identity and
        # HG-ADMIN-AUTHN-TEST adds test_admin_behind_auth_basic and
        # HG-DIFF-ORIGIN-IDENTITY adds test_origin_target_identity_never_cross_served and
        # HG-DIFF-NATIVE-STACK adds test_native_stack_origin_target_identity and
        # HG-AUTHORITY-ZONE-WARN adds test_zone_authority_warning; HG-CARD-MINUSES-FLOOD adds
        # test_min_uses_unique_key_flood_bounded and HG-CARD-BYPASS-FLOOD adds
        # test_bypass_flood_counts_match_origin; WS-CONF-ERR-ECHO-CAP adds
        # test_warm_sitemap_long_value_reason_visible; WS-PATH-READ-THREAD-RUNTIME
        # adds test_warm_sitemap_path_read_off_loop; CT1213-C1 adds 6 auto-Vary
        # language tests, 651 -> 657;
        # CT-KEY-DELIM-URI adds 9 key delimiter tests, 657 -> 666.
        # CT1213-L3 adds 10 marker retry tests, 666 -> 676.
        # CT1222A-XACCEL adds 13 X-Accel-Redirect tests, 676 -> 689.
        # CT-TAG-304-RENEW adds 4 tag renewal tests, 689 -> 693.
        # The cookie index adds 5 tests to both tiers: 693 -> 698.
        # The marker fix adds 3 tests: 698 -> 701.
        # The range and Cache-Control fixes add their tests: 701 -> 705.
        # The admission fix adds 5 tests: 705 -> 710.
        # The refused-page fix: 710 -> 725.
        # The refresh-redirect tests: 725 -> 729.
        # The shared crawl rate adds 1 test: 729 -> 730.
        # The list-file comma fix adds 4 tests: 730 -> 734.
        # The refresh slot tests: 734 -> 741.
        # The Expires tests: 741 -> 746.
        # The purge tests for a failed L2 delete: {f0} -> {f1} and {p0} -> {p1}.: 746 -> 748.
        # The purge tests for a failed L2 delete: {f0} -> {f1} and {p0} -> {p1}.: 748 -> 760.
        # The purge tests for a failed L2 delete: {f0} -> {f1} and {p0} -> {p1}.: 760 -> 765.
        # The purge tests for a failed L2 delete: {f0} -> {f1} and {p0} -> {p1}.: 765 -> 765.
        # The tests for a page bound to its place: {f0} -> {f1} and {p0} -> {p1}.: 765 -> 790.
        # CRAWL-MINUSES: 790 -> 792.
        # confck: 792 -> 794.
        # The cookie name tests: 802 -> 807 and 473 -> 478.: 794 -> 799.
        # The auth_request and satisfy tests: 807 -> 812 and 478 -> 483.: 799 -> 804.
        # The refusal tests: 812 -> 832 and 483 -> 503.: 804 -> 824.
        # The validator header field tests: 832 -> 839 and 503 -> 509.: 824 -> 831.
        # The argument order tests: 831 -> 839.
        # The purge generation tests: 847 -> 860 and 517 -> 520, without stats roots 839 -> 852.
        # The breaker and answers that error_page takes: 852 -> 860.
        # CT1222W-ADMIN-REPLIES: 860 -> 863.
        # The guide purge test: 871 -> 872 and 528 -> 529, without stats roots 863 -> 864.
        # The nested "off" and repeat tests: 864 -> 871.
        # WS-METRICS adds test_warm_crawl_metrics: 871 -> 872.
        stats_roots = (
            "test_admin_wire_contract",
            "test_admin_stats_capacity",
            "test_admin_raw_zone_labels",
            "test_admin_stats_reload_restart",
            "test_admin_expired_breaker_scrape",
            "test_stats_outcomes_store_refresh",
            "test_stats_refresh_store_head",
            "test_l2_outcome_counters",
        )
        for name in stats_roots:
            self.assertEqual(full.count(name), 1, name)
        # Remove four live forged-cache tests from the full roster.
        self.assertEqual(len([name for name in full if name not in stats_roots]), 869)
        # CI-ASAN-DEEP-SPLIT (c1274): PR ASan runs the 530-root prefix before
        # run_all's `if full_roster:` block; test_l2_outcome_counters is in the
        # moved tail, so the pr non-stats count is 530 - 7 = 523.
        for roster in (full, pr):
            self.assertEqual(roster.count("test_redirect_cache_and_trusted_hop_config"), 1)
            self.assertEqual(roster.count("test_warm_crawl_metrics"), 1)
        self.assertEqual(len(pr), 530)
        self.assertEqual(len([name for name in pr if name not in stats_roots]), 523)

    def test_manifest_rejects_unsupported_inactive_branch(self):
        source = b"def run_all():\n    if redis is not None:\n        arbitrary()\n"
        config = dict.fromkeys(
            (
                "redis",
                "redis_auth",
                "redis_tls",
                "mc",
                "redis_tls_untrusted",
                "redis_tls_expired",
                "fault_injection",
                "full_roster",
            ),
            False,
        )
        with self.assertRaises(ValueError):
            runtime._expected_roots(source, config)

    def test_lifecycle_success_failure_unknown_and_exception(self):
        ng = types.SimpleNamespace(fault_injection=False)
        refs = (None,) * 6
        roots = runtime._expected_roots(
            pathlib.Path(runtime.__file__).read_bytes(),
            dict.fromkeys(
                (
                    "redis",
                    "redis_auth",
                    "redis_tls",
                    "mc",
                    "redis_tls_untrusted",
                    "redis_tls_expired",
                    "fault_injection",
                ),
                False,
            )
            | {"full_roster": True},
        )
        for mode in ("success", "inner", "incomplete", "exception", "io"):
            journal = []

            def instrument(origin, timings, facade, recorder, journal=journal):  # pylint: disable=W0102,W0613
                # Retain the patched runtime callback signature; only recorder is used here.
                # Snapshot the per-iteration journal for the patched caller.
                journal.append(recorder)

            def run(*args, journal=journal, mode=mode, full_roster=True):  # pylint: disable=W0102,W0613
                # Retain the patched runtime callback signature.
                # Snapshot the per-iteration journal and mode for the patched run.
                j = journal[0]
                if j is None:
                    return
                for name in roots:
                    token = j.enter(name)
                    if mode == "inner" and name == roots[0]:
                        child = j.enter("test_inner")
                        j.finish(child, "test_inner", "exception")
                    j.finish(token, name, "return")
                if mode == "incomplete":
                    j.enter("extra")
                if mode == "exception":
                    raise LookupError("original")

            with (
                self.subTest(mode=mode),
                tempfile.TemporaryDirectory() as directory,
                mock.patch.object(runtime, "_instrument", instrument),
                mock.patch.object(runtime, "run_all", run),
                contextlib.redirect_stdout(io.StringIO()) as output,
            ):
                if mode == "io":
                    # A regular file where the outcome directory belongs is unusable.
                    target = directory + "/occupied"
                    pathlib.Path(target).write_text("x", encoding="utf-8")
                else:
                    target = directory
                if mode == "exception":
                    with self.assertRaisesRegex(LookupError, "original"):
                        runtime._run_with_outcome(target, ng, object(), refs, None)
                else:
                    result, _, _ = runtime._run_with_outcome(target, ng, object(), refs, None)
                    self.assertEqual(
                        result,
                        {
                            "success": "SUCCESS",
                            "inner": "FAILURE",
                            "incomplete": "UNKNOWN",
                            "io": "UNKNOWN",
                        }[mode],
                    )
                if mode == "exception":
                    self.assertIn("OUTCOME UNKNOWN", output.getvalue())

    def test_missing_outcome_parent_is_created(self):
        """CI passes a not-yet-existing outcome dir (asan-soak.sh): create it."""
        ng = types.SimpleNamespace(fault_injection=False)
        refs = (None,) * 6
        with (
            tempfile.TemporaryDirectory() as directory,
            mock.patch.object(runtime, "_instrument", lambda *a: None),
            mock.patch.object(runtime, "run_all"),
        ):
            target = directory + "/deep/outcome-1"
            result = runtime._run_with_outcome(target, ng, object(), refs, None)
            self.assertTrue(pathlib.Path(target).is_dir())
            self.assertIsNotNone(result[1])
            self.assertTrue(result[1].parent.parent == pathlib.Path(target))

    def test_outcome_path_is_regular_file_stays_unknown(self):
        ng = types.SimpleNamespace(fault_injection=False)
        refs = (None,) * 6
        with (
            tempfile.TemporaryDirectory() as directory,
            mock.patch.object(runtime, "_instrument", lambda *a: None),
            mock.patch.object(runtime, "run_all"),
        ):
            target = pathlib.Path(directory) / "occupied"
            target.write_text("x", encoding="utf-8")
            self.assertEqual(
                runtime._run_with_outcome(str(target), ng, object(), refs, None)[0], "UNKNOWN"
            )

    def test_manifest_invalid_inputs(self):
        config = dict.fromkeys(
            (
                "redis",
                "redis_auth",
                "redis_tls",
                "mc",
                "redis_tls_untrusted",
                "redis_tls_expired",
                "fault_injection",
                "full_roster",
            ),
            False,
        )
        for source, flags in (
            (b"def run_all(): pass", {}),
            (b"def another(): pass", config),
            (b"def run_all():\n if redis:\n  test_a()", config),
        ):
            with self.subTest(source=source), self.assertRaises(ValueError):
                runtime._expected_roots(source, flags)

    def test_journal_read_failure_and_instrument_failure(self):
        ng = types.SimpleNamespace(fault_injection=False)
        refs = (None,) * 6
        original = pathlib.Path.read_bytes

        def read(path):
            if path.name == "journal":
                raise OSError("read failed")
            return original(path)

        with (
            tempfile.TemporaryDirectory() as directory,
            mock.patch.object(pathlib.Path, "read_bytes", read),
            mock.patch.object(runtime, "_instrument"),
            mock.patch.object(runtime, "run_all"),
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(
                runtime._run_with_outcome(directory, ng, object(), refs, None)[0], "UNKNOWN"
            )
            # An unreadable journal is no evidence: it names no test as not run.
            self.assertNotIn("NOT RUN", output.getvalue())
        with (
            tempfile.TemporaryDirectory() as directory,
            mock.patch.object(runtime, "_instrument", side_effect=LookupError("instrument")),
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            with self.assertRaisesRegex(LookupError, "instrument"):
                runtime._run_with_outcome(directory, ng, object(), refs, None)
            self.assertIn("OUTCOME UNKNOWN", output.getvalue())

    def test_caller_reports_once_on_run_exception(self):
        ng = types.SimpleNamespace(fault_injection=False)
        report = mock.Mock()
        with (
            tempfile.TemporaryDirectory() as directory,
            mock.patch.object(runtime, "_instrument"),
            mock.patch.object(runtime, "run_all", side_effect=LookupError("original")),
            self.assertRaisesRegex(LookupError, "original"),
        ):
            runtime._run_with_outcome(directory, ng, object(), (None,) * 6, None, report)
        report.assert_called_once()
        self.assertEqual(report.call_args.args[0], "UNKNOWN")

    def test_empty_outcome_dir_rejected_before_setup(self):
        import test_runtime_base as base

        with mock.patch.object(sys, "argv", ["runtime", "--nginx-binary", "/bin/true"]):
            self.assertIsNone(base.parse_args().outcome_dir)
        with (
            mock.patch.object(sys, "argv", ["runtime", "--nginx-binary", "/bin/true",
                                            "--outcome-dir", ""]),
            mock.patch.object(runtime, "_main") as setup,
            contextlib.redirect_stderr(io.StringIO()) as stderr,
            self.assertRaises(SystemExit) as error,
        ):
            runtime.main()
        self.assertEqual(error.exception.code, 2)
        self.assertIn("--outcome-dir", stderr.getvalue())
        setup.assert_not_called()

    def test_cli_option_and_actual_post_setup_fixtures(self):
        import test_runtime_base as base

        with mock.patch.object(
            sys,
            "argv",
            ["runtime", "--nginx-binary", "/bin/true", "--outcome-dir", "/tmp/outcomes"],
        ):
            self.assertEqual(base.parse_args().outcome_dir, "/tmp/outcomes")
        args = types.SimpleNamespace(
            nginx_binary="/bin/true",
            module=None,
            port=18880,
            redis_server="/bin/true",
            memcached_server="/bin/true",
            runner="",
            single_process=False,
            fault_injection=True,
            sanitizer=False,
            timings=False,
            outcome_dir="/tmp",
            roster="full",
            shard=None,
        )
        ng, origin, mc = mock.Mock(unsafe=True), mock.Mock(), mock.Mock()
        redis, auth, tls, untrusted, expired = (mock.Mock() for _ in range(5))
        runner = mock.Mock(return_value=("SUCCESS", "journal", "status"))
        certs = {"ca": "ca", "ca_key": "key"}
        with (
            mock.patch.multiple(
                runtime,
                parse_args=mock.Mock(return_value=args),
                Nginx=mock.Mock(return_value=ng),
                Origin=mock.Mock(return_value=origin),
                MemcachedServer=mock.Mock(return_value=mc),
                RedisServer=mock.Mock(side_effect=[redis, auth, tls, untrusted, expired]),
                gen_tls_certs=mock.Mock(return_value=certs),
                gen_tls_expired_cert=mock.Mock(),
                _start_tls_fixtures=mock.Mock(return_value=(None, None, None)),
                _run_with_outcome=runner,
            ),
            mock.patch.object(runtime.time, "sleep"),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(runtime.main(), 0)
        self.assertEqual(runner.call_args.args[3], (redis, auth, None, mc, None, None))
        self.assertIs(runner.call_args.kwargs["full_roster"], True)
        self.assertIs(runner.call_args.args[1], ng)

    def test_real_instrumentation_and_receipt(self):
        observed = []

        def test_probe():
            observed.append("called")

        def run(*args, full_roster=True):  # pylint: disable=W0613
            # Accept the arguments passed by the patched runtime call site.
            runtime.test_probe()

        modules = [
            m
            for name, m in sys.modules.copy().items()
            if m is not None and (name == "test_runtime" or name.startswith("areas."))
        ]
        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            for module in modules:
                stack.enter_context(mock.patch.dict(vars(module)))
            stack.enter_context(mock.patch.object(runtime, "test_probe", test_probe, create=True))
            stack.enter_context(mock.patch.object(runtime, "run_all", run))
            stack.enter_context(
                mock.patch.object(runtime, "_expected_roots", return_value=["test_probe"])
            )
            ng = types.SimpleNamespace(fault_injection=False)
            origin = types.SimpleNamespace(hits=0)
            decision, journal, status = runtime._run_with_outcome(
                directory, ng, origin, (None,) * 6, None
            )
            self.assertEqual(decision, "SUCCESS")
            self.assertEqual(observed, ["called"])
            self.assertTrue(journal.is_file())
            self.assertTrue(status.is_file())
            self.assertEqual(journal.parent.stat().st_mode & 0o777, 0o700)

    def test_tests_that_did_not_run_are_named(self):
        ran = []

        def test_probe():
            ran.append("test_probe")

        def test_broken():
            raise LookupError("planted")

        def run(*args, **kwargs):
            runtime.test_probe()
            runtime.test_broken()

        def skip(*args, **kwargs):
            runtime.test_probe()

        modules = [
            m
            for name, m in sys.modules.copy().items()
            if m is not None and (name == "test_runtime" or name.startswith("areas."))
        ]
        roots = ["test_probe", "test_broken", "test_later", "test_last", "test_later"]
        line = "OUTCOME NOT RUN ({}): {}"
        def idle(*args, **kwargs):
            pass

        for body, want in (
            (idle, line.format(5, " ".join(roots))),
            (skip, line.format(4, "test_broken test_later test_last test_later")),
            (run, line.format(3, "test_later test_last test_later")),
        ):
            output = io.StringIO()
            with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
                for module in modules:
                    stack.enter_context(mock.patch.dict(vars(module)))
                for name, fn in (("test_probe", test_probe), ("test_broken", test_broken)):
                    stack.enter_context(mock.patch.object(runtime, name, fn, create=True))
                stack.enter_context(mock.patch.object(runtime, "run_all", body))
                stack.enter_context(
                    mock.patch.object(runtime, "_expected_roots", return_value=roots)
                )
                stack.enter_context(contextlib.redirect_stdout(output))
                ng = types.SimpleNamespace(fault_injection=False)
                with contextlib.suppress(LookupError):
                    runtime._run_with_outcome(
                        directory, ng, types.SimpleNamespace(hits=0), (None,) * 6, None
                    )
            self.assertIn(want, output.getvalue().splitlines())

        # Nothing is named when every test ran.
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            for module in modules:
                stack.enter_context(mock.patch.dict(vars(module)))
            stack.enter_context(mock.patch.object(runtime, "test_probe", test_probe, create=True))
            stack.enter_context(mock.patch.object(runtime, "run_all", skip))
            stack.enter_context(
                mock.patch.object(runtime, "_expected_roots", return_value=["test_probe"])
            )
            stack.enter_context(contextlib.redirect_stdout(output))
            ng = types.SimpleNamespace(fault_injection=False)
            decision = runtime._run_with_outcome(
                directory, ng, types.SimpleNamespace(hits=0), (None,) * 6, None
            )[0]
        self.assertEqual(decision, "SUCCESS")
        self.assertNotIn("NOT RUN", output.getvalue())

    def test_main_lifecycle_and_error_paths(self):
        for mode in (
            "disabled",
            "success",
            "failure",
            "unknown",
            "setup",
            "runerror",
            "posterror",
            "cleanup",
            "cleanup_disabled",
            "cleanup_multiple",
            "timings",
            "missing_binary",
        ):
            args = types.SimpleNamespace(
                nginx_binary="/nonexistent/c213" if mode == "missing_binary" else "/bin/true",
                module=None,
                port=18880,
                redis_server=None,
                memcached_server=None,
                runner="",
                single_process=False,
                fault_injection=False,
                sanitizer=False,
                timings=mode == "timings",
                outcome_dir=None if mode in ("disabled", "cleanup_disabled") else "/tmp",
                roster="pr" if mode in ("disabled", "timings") else "full",
                shard=None,
            )
            ng, origin = mock.Mock(unsafe=True), mock.Mock()
            if mode == "setup":
                origin.start.side_effect = LookupError("setup")
            if mode == "posterror":
                ng.assert_clean_logs.side_effect = LookupError("post")
            if mode in ("cleanup", "cleanup_disabled", "cleanup_multiple"):
                origin.stop.side_effect = LookupError("cleanup")
            if mode == "cleanup_multiple":
                ng.stop.side_effect = [None, LookupError("first cleanup")]
            result = {"failure": "FAILURE", "unknown": "UNKNOWN"}.get(mode, "SUCCESS")
            runner = mock.Mock(return_value=(result, "journal", "status"))
            if mode == "runerror":
                runner.side_effect = LookupError("run")
            with (
                self.subTest(mode=mode),
                mock.patch.multiple(
                    runtime,
                    parse_args=mock.Mock(return_value=args),
                    Nginx=mock.Mock(return_value=ng),
                    Origin=mock.Mock(return_value=origin),
                    _run_with_outcome=runner,
                    _instrument=mock.Mock(),
                    run_all=mock.Mock(),
                ),
                mock.patch.object(runtime.time, "sleep"),
                contextlib.redirect_stdout(io.StringIO()) as output,
                contextlib.redirect_stderr(io.StringIO()),
            ):
                if mode in ("failure", "unknown"):
                    with self.assertRaisesRegex(RuntimeError, result):
                        runtime.main()
                elif mode == "missing_binary":
                    with self.assertRaises(FileNotFoundError):
                        runtime.main()
                elif mode in (
                    "setup",
                    "runerror",
                    "posterror",
                    "cleanup",
                    "cleanup_disabled",
                    "cleanup_multiple",
                ):
                    with self.assertRaises(LookupError):
                        runtime.main()
                else:
                    self.assertEqual(runtime.main(), 0)
                if mode in (
                    "setup",
                    "runerror",
                    "posterror",
                    "cleanup",
                    "cleanup_multiple",
                    "missing_binary",
                ):
                    self.assertIn("OUTCOME UNKNOWN", output.getvalue())
                if mode in ("success", "failure", "unknown", "timings"):
                    self.assertIn("OUTCOME " + result, output.getvalue())
                self.assertEqual(
                    ng.stop.call_count,
                    0 if mode == "missing_binary" else 1 if mode in ("setup", "runerror") else 2,
                )
                self.assertLessEqual(output.getvalue().count("OUTCOME "), 1)
                if mode in ("disabled", "success", "timings"):
                    call = (runtime.run_all if mode == "disabled" else runner).call_args
                    self.assertIs(call.kwargs["full_roster"], args.roster == "full")


if __name__ == "__main__":
    unittest.main()
