#!/usr/bin/env python3
"""cache-turbo runtime suite — façade.

MAINT-T1 split the 19k-line suite into per-area modules under ci/tools/areas/.
This module stays the entry point and the importable name every tool already
uses:

* ``run_all()`` below remains the single reachability root walked by
  ci/tools/lint-orphan-tests.py, and it keeps BARE-NAME calls -- the lint only
  collects ``ast.Call`` whose func is an ``ast.Name``, so ``mod.test_foo(ng)``
  would be invisible to it.
* Every test stays reachable as ``test_runtime.<name>`` for
  ci/tools/run_named.py, which does ``getattr(T, name)``.

Both properties come from the star-imports below; keep them.
"""

from __future__ import annotations

import ast
import hashlib
import secrets
import traceback

from areas.admin import *
from areas.admission import *
from areas.authreq import *
from areas.breaker import *
from areas.cookie import *
from areas.core import *
from areas.faults import *
from areas.hostile_bounds import *
from areas.hostile_http import *
from areas.hostile_http2 import *
from areas.hostile_l2 import *
from areas.hostile_l2_tls import *
from areas.hostile_origin import *
from areas.http import *
from areas.l2 import *
from areas.l2 import (
    test_l2_memcached_cold_purge_reports_incomplete,
    test_l2_memcached_variant_purge_refills,
)
from areas.place import *
from areas.policy import *
from areas.refusal import *
from areas.tune import *
from areas.xaccel import *
from ci_asan_observation import REQUESTED, SESSION, RuntimeObservation
from runtime_split import read_times, split

# Underscore-prefixed names are NOT re-exported by `import *`, so the
# private helpers this module actually calls are imported explicitly.
from test_runtime_base import *
from test_runtime_base import (
    MemcachedServer,
    Nginx,
    Origin,
    RedisServer,
    _check_port_registry,
    _consume_outcome,
    _instrument,
    _not_run_roots,
    _OutcomeJournal,
    _start_tls_fixtures,
)


def run_all(ng: Nginx, origin: Origin,
            redis: RedisServer | None = None,
            redis_auth: RedisServer | None = None,
            redis_tls: RedisServer | None = None,
            mc: MemcachedServer | None = None,
            redis_tls_untrusted: RedisServer | None = None,
            redis_tls_expired: RedisServer | None = None,
            *, full_roster: bool = True) -> None:
    test_sanitizer_time_scale()  # FLAKE-ASAN-TIMING-BAND: pure, no fixtures
    test_miss_then_hit(ng)
    test_surrogate_key_emit_on_miss_and_hit(ng)
    if redis is not None:
        # /skoff/ carries a cache_turbo_redis (its tag needs the L2 consumer to
        # keep the COR-0 warning quiet), so it only exists in a Redis run.
        test_surrogate_key_off_by_default(ng)
    test_surrogate_key_origin_header_survives_hit(ng)
    test_surrogate_key_empty_tag_no_header(ng)
    test_surrogate_key_dedup_from_arg(ng)
    test_post_passthrough_uncached(ng, origin)
    test_get_head_request_body_bypasses_cache(ng, origin)
    test_method_override_headers_bypass_cache(ng, origin)
    test_malformed_get_body_framing_rejected_before_cache(ng, origin)
    test_origin_target_identity_never_cross_served(ng, origin)  # HG-DIFF-ORIGIN-IDENTITY
    test_native_stack_origin_target_identity(ng, origin)  # HG-DIFF-NATIVE-STACK
    test_key_delim_language_variant(ng)
    test_key_delim_device_variant(ng)
    test_key_delim_vary_marker(ng)
    test_key_delim_purge(ng)
    test_key_delim_admin_key_purge(ng)
    test_key_delim_header_value(ng)
    test_key_delim_literal_percent_distinct(ng)
    test_uri_key_warning(ng)
    test_uri_key_try_files_pages_apart(ng, origin)
    test_uri_key_repeated_names(ng, origin)
    test_uri_key_semicolon_argument(ng, origin)
    test_uri_key_language_weights(ng, origin)
    test_uri_key_language_bad_tag(ng, origin)
    if redis is not None:
        test_key_delim_l2_names(ng, redis)
        test_cookie_name_ordinary_key(ng, redis)
        test_uri_key_unchanged_requests(ng, redis)
        test_uri_key_old_l2_entry(ng, origin, redis)
    if ng.fault_injection:
        test_key_delim_alloc_failure(ng)
    test_xaccel_l1_no_replay(ng)
    if redis is not None:
        test_xaccel_redis_no_replay(ng, redis)
    if mc is not None:
        test_xaccel_memcached_no_replay(ng, mc)
    test_xaccel_other_first_passes(ng)
    test_xaccel_public_copy_not_served(ng)
    test_xaccel_other_internal_redirects_cached(ng)
    test_xaccel_concurrent_l1(ng)
    if redis is not None:
        test_xaccel_concurrent_redis(ng, redis)
        test_xaccel_after_error_page_redis_lock(ng, redis)
    if mc is not None:
        test_xaccel_concurrent_memcached(ng, mc)
    test_xaccel_min_uses_no_replay(ng)
    test_xaccel_no_stale_replay(ng)
    if ng.fault_injection:
        test_xaccel_mark_alloc_failure(ng)
        test_refused_note_alloc_failure(ng)
    test_refused_by_backend_l1(ng)
    test_refused_by_nginx_l1(ng)
    test_refused_concurrent_l1(ng)
    if redis is not None:
        test_refused_by_backend_redis(ng, redis)
        test_refused_by_nginx_redis(ng, redis)
        test_refused_concurrent_redis(ng, redis)
    if mc is not None:
        test_refused_by_backend_memcached(ng, mc)
        test_refused_by_nginx_memcached(ng, mc)
        test_refused_concurrent_memcached(ng, mc)
    test_refused_other_error_pages_keep_key(ng)
    test_refused_http2_plain_requests(ng)
    test_refused_http2_methods(ng)
    test_refused_proxy_cache_replay(ng)
    test_refused_stale_refresh(ng)
    test_cookie_key_purge_one_variant(ng)
    test_cookie_key_purge_auto_vary(ng)
    test_cookie_index_duplicates(ng)
    test_cookie_index_cost(ng)
    test_cookie_name_member(ng)
    test_cookie_name_key(ng)
    test_cookie_name_args(ng)
    test_method_override_underscore_bypass(ng)
    if ng.fault_injection:
        test_cookie_index_alloc_failure(ng)
    test_admission_new_page_stored_while_room(ng)
    test_admission_full_zone_frequency_decides(ng)
    test_admission_full_zone_auto_vary(ng)
    test_admission_off_full_zone(ng)
    test_min_uses_window_counts_again(ng)
    test_place_refused_l1(ng)
    test_place_one_fetch_l1(ng)
    test_place_stale_error_page_l1(ng)
    if redis is not None:
        test_place_refused_redis(ng, redis)
        test_place_one_fetch_redis(ng, redis)
        test_place_stale_error_page_redis(ng, redis)
    if mc is not None:
        test_place_refused_memcached(ng, mc)
        test_place_one_fetch_memcached(ng, mc)
    test_place_look_alikes(ng)
    test_place_head_store(ng)
    test_place_only_if_cached(ng)
    test_place_renewed_error_page_keeps_its_code(ng)
    test_place_refresh_in_own_location(ng)
    test_place_refused_named_refresh(ng)
    test_place_dead_backend(ng)
    if redis is not None:
        test_place_open_breaker_asks_again(ng, redis)
        test_place_probe_outcome_counts(ng, redis)
        test_place_probe_counts_retries(ng, redis)
        test_place_probe_retries_per_upstream(ng, redis)
    test_place_error_page_for_breaker_only(ng)
    test_place_error_page_authorized(ng)
    test_place_error_page_authorized_crowd(ng)
    test_place_error_page_from_head(ng)
    test_place_hit_sends_no_mirror_request(ng)
    test_min_uses_window_time_units(ng)
    test_authreq_gate(ng)
    test_authreq_gate_cached_subrequest(ng)
    test_authreq_gate_after_try_files(ng)
    test_authreq_satisfy_any(ng)
    test_authreq_satisfy_all(ng)
    test_refusal_controls(ng)
    test_refusal_head_page_fresh(ng)
    test_refusal_head_page_stale(ng)
    test_refusal_login(ng)
    test_refusal_open_breaker_fresh(ng)
    test_refusal_open_breaker_stale(ng)
    test_refusal_open_breaker_kept(ng)
    test_refusal_only_if_cached(ng)
    test_refusal_after_waiting(ng)
    test_refusal_wait_timeout(ng)
    test_refusal_only_if_cached_open_breaker(ng)
    test_refusal_head_login(ng)
    test_refusal_partial_answer(ng)
    test_refusal_breaker_page_after_error(ng)
    if redis is not None:
        test_refusal_head_page_fresh_redis(ng, redis)
        test_refusal_head_page_stale_redis(ng, redis)
        test_refusal_login_redis(ng, redis)
        test_refusal_open_breaker_redis(ng, redis)
        test_refusal_only_if_cached_redis(ng, redis)
    if mc is not None:
        test_refusal_head_page_fresh_memcached(ng, mc)
    test_compressed_edge_identity_capture(ng)
    test_header_fidelity(ng)
    test_downstream_charset_conversion_repeats_on_hit(ng)
    test_security_nav_headers_replay_byte_identical_l1(ng, origin)  # HG-HDR-REPLAY-L1
    if ng.fault_injection:
        test_restore_allocation_failure_fails_closed(ng, origin)
        test_file_backed_delegate_never_stores(ng, origin)
        test_store_failure_cleans_up_cold_stub(ng, origin)
        test_dead_pool_alloc_trap(ng)                        # BP-B1
        test_fault_alloc_countdown(ng)                       # BP-C1
        test_alloc_fail_sweep(ng, redis)                     # BP-C2
    test_max_size_not_cached(ng)
    test_suppress_native_variable(ng)
    test_auto_classify(ng, origin)
    test_auto_classify_suppress_native_interaction(ng, origin)
    test_woocommerce_wc_ajax(ng, origin)
    test_header_auth_rest_surfaces(ng, origin)
    test_phpbb_preset(ng, origin)
    test_redmine_key_arg_bypasses_without_cookie(ng, origin)
    test_redmine_public_content_stays_cacheable(ng, origin)
    test_cookie_pred_multiple_matching_cookies(ng, origin)
    test_cookie_prefilter_negative_control(ng, origin)  # S231-PERF-AUTOCLASSIFY
    test_cookie_prefilter_counter_oracle(ng, origin)     # S231-PERF-AUTOCLASSIFY
    test_2026_preset_expansion(ng, origin)
    test_internal_redirect_key_and_veto(ng, origin)
    test_auto_classify_more(ng, origin)
    test_arg_prefilter_negative_control(ng, origin)
    test_arg_prefilter_mangling_regression(ng, origin)
    test_arg_prefilter_counter_oracle(ng, origin)
    test_arg_span_overflow_boundary(ng, origin)  # AUD4-PERF-ARG64
    test_q2_multibuffer_oversize(ng, origin)
    test_suppress_native_inert_on_plain_location(ng)
    test_suppress_native_e2e_proxy_cache(ng)
    test_invalid_backend_name(ng)
    test_invalid_cache_turbo_mode(ng)
    test_auto_and_generic_are_removed(ng)
    test_breaker_directives_accepted(ng)                     # O4.4
    test_breaker_policy_divergence_warns(ng)                 # O4.4-d
    test_breaker_policy_identical_no_warning(ng)              # O4.4-d
    test_zone_authority_warning(ng)                          # HG-AUTHORITY-ZONE-WARN
    test_breaker_open_zero_rejected(ng)                      # O4.4 / O4.3-a
    test_breaker_arming_gated_on_breaker_enable(ng, origin)  # O4.4
    test_breaker_shipped_default_trips_and_serves_stale(ng, origin)  # S231-DEFAULTS
    test_breaker_counters(ng, origin)                        # S7.1 breaker_serves/origin_failures
    test_breaker_retry_after_auto_tracks_breaker_open(ng, origin)  # BRK-RA1
    test_prometheus_breaker_metrics(ng, origin)               # H7.3a breaker_opens_total/breaker_state on prometheus
    test_double_partition_encoding_warns(ng)                  # P1-7
    test_double_partition_device_warns(ng)                    # P1-7
    test_double_partition_both_warns(ng)                      # P1-7
    test_p4_5_chained_serve_bytes_identical(ng, origin)       # P4-5 multi-buf zero-copy serve
    test_p4_5_chained_serve_terminates_on_keepalive(ng, origin)  # P4-5 last_buf termination
    test_p4_5_chained_serve_head_and_empty_body(ng, origin)   # P4-5 non-chained arms
    test_p4_5_chained_serve_slow_client_drain(ng, origin)     # P4-5 blob refcount across a slow drain
    test_breaker_arming_sites_gated_white_box(ng, origin)    # O4.4-i (L1)
    test_bypass_stale_serves_fallback_when_breaker_open(ng, origin)  # S232-BYPASS-STALE
    test_bypass_stale_never_serves_on_normal_path(ng, origin)        # S232 safety control
    test_bypass_stale_scoped_not_blanket(ng, origin)                 # S232 scope control
    test_bypass_stale_absent_directive_has_no_fallback(ng, origin)   # S232 default-unchanged control
    test_breaker_probe_error_page(ng)
    test_breaker_probe_accel_redirect(ng)
    test_breaker_probe_client_leaves(ng)
    test_breaker_probe_try_files(ng)
    test_breaker_error_page_counts(ng)
    test_breaker_error_page_after_more_redirects(ng)
    test_breaker_error_page_retries(ng)
    test_breaker_error_page_of_refresh(ng)
    test_breaker_open_vetoes_credentialed_stale(ng, origin)          # HG-EQUIV-BREAKER-AUTH
    if redis is not None:
        # O4.4-i (L2). Needs a real Redis: without an L2 backend the L2 arming
        # path never executes and every delta reads 0, so the test would pass
        # while proving nothing. Guarded rather than unconditional for that
        # reason -- a no-Redis run must SKIP it, not fake it.
        test_breaker_l2_arming_site_gated_white_box(ng, origin, redis)
    test_breaker_lifecycle_open_zero_contact_close(ng, origin)  # O4.5
    test_breaker_off_negative_control_origin_climbs(ng, origin)  # O4.5
    test_breaker_record_position_and_sense(ng, origin)          # O4.5 / O4.2-f
    test_breaker_record_native_proxy_cache_hit_no_record(ng)    # O4.2-f
    test_backend_separators(ng)
    test_backend_malformed_pipes(ng)
    test_backend_none_is_exclusive(ng)
    test_backend_none_overrides_inherited(ng, origin)
    test_valid_status_rejects_304(ng)
    test_empty_l2_prefix_rejected(ng)
    test_duplicate_l2_directive_rejected(ng)
    test_backend_prefix_rejected(ng)
    test_keepalive_cap_rejected(ng)
    test_s8_scan_resistant_config_rejects(ng)
    test_lock_ttl_zero_rejected(ng)                          # O4.4-b
    test_lock_ttl_oversized_clamped_not_rejected(ng)          # O4.4-b
    test_admin_lock_ttl_oversized_reads_back_clamped(ng)      # O4.4-b read-back
    test_min_uses_window_range_rejected(ng)                   # P3-6
    test_redis_tls_empty_ca_and_name_rejected(ng)
    test_keep_stale_config_parse(ng)                        # S2.1
    test_use_stale_config_parse(ng)                         # S4.1
    test_memcached_keepalive_invalid_rejected(ng)
    test_memcached_keepalive_cap_rejected(ng)
    test_memcached_keepalive_timeout_invalid_rejected(ng)
    test_redis_timeout_zero_rejected(ng)                     # S231-L2-TIMEOUT0
    test_redis_param_reject_keeps_own_diagnostic(ng)         # MAINT-C1b
    test_memcached_timeout_zero_rejected(ng)                 # S231-L2-TIMEOUT0
    test_redis_connect_backoff_config_parse(ng)               # S231-L2-BACKOFF
    test_redis_connect_backoff_fails_fast(ng, origin)          # S231-L2-BACKOFF
    test_redis_connect_backoff_disabled_never_arms(ng, origin) # S231-L2-BACKOFF
    test_cold_wait_poll_timer_no_uaf(ng, origin)                # S231-COLDWAIT-UAF
    test_l2_abort_cold_wait_parks(ng, origin)  # CT-RESUME-FINALIZE-UAF
    test_l2_abort_cold_wait_before_first_wake(ng, origin)  # CT-RESUME-FINALIZE-UAF
    if ng.fault_injection:  # the park tripwire is a TEST_FAULTS build feature
        test_l2_stale_park_resume_cold_wait(ng, origin)  # BP-B2
    test_l2_abort_cold_wait_http1_rst_before(ng, origin)  # CT-RESUME-FINALIZE-UAF
    test_l2_abort_cold_wait_http1_rst_after(ng, origin)  # CT-RESUME-FINALIZE-UAF
    test_l2_abort_cold_wait_http1_rst_boundary(ng, origin)  # CT-RESUME-FINALIZE-UAF
    test_l2_abort_cold_wait_http1_fin_before(ng, origin)  # CT-RESUME-FINALIZE-UAF
    test_l2_abort_cold_wait_http1_fin_after(ng, origin)  # CT-RESUME-FINALIZE-UAF
    test_l2_abort_cold_wait_http1_fin_boundary(ng, origin)  # CT-RESUME-FINALIZE-UAF
    test_l2_abort_cold_wait_h2_rst_stream_before(ng, origin)  # CT-RESUME-FINALIZE-UAF
    test_l2_abort_cold_wait_h2_rst_stream_after(ng, origin)  # CT-RESUME-FINALIZE-UAF
    test_l2_abort_cold_wait_h2_rst_stream_boundary(ng, origin)  # CT-RESUME-FINALIZE-UAF
    test_l2_abort_cold_wait_h2_close_before(ng, origin)  # CT-RESUME-FINALIZE-UAF
    test_l2_abort_cold_wait_h2_close_after(ng, origin)  # CT-RESUME-FINALIZE-UAF
    test_l2_abort_cold_wait_h2_close_boundary(ng, origin)  # CT-RESUME-FINALIZE-UAF
    test_l2_abort_cold_wait_clean_http1(ng, origin)  # CT-RESUME-FINALIZE-UAF
    test_l2_abort_cold_wait_clean_http2(ng, origin)  # CT-RESUME-FINALIZE-UAF
    if ng.fault_injection:  # the warm park is the TEST_FAULTS .delay-fstat sleep
        test_l2_abort_admin_warm_http1_rst_before(ng, origin)  # CT-RESUME-FINALIZE-UAF
        test_l2_abort_admin_warm_http1_fin_before(ng, origin)  # CT-RESUME-FINALIZE-UAF
        test_l2_abort_admin_warm_h2_rst_stream_before(ng, origin)  # CT-RESUME-FINALIZE-UAF
        test_l2_abort_admin_warm_h2_close_boundary(ng, origin)  # CT-RESUME-FINALIZE-UAF
        test_l2_abort_admin_warm_clean_http1(ng, origin)  # CT-RESUME-FINALIZE-UAF
        test_l2_reentry_admin_warm_poke(ng, origin)  # BP-D1
    test_l2_reentry_cold_wait_poke(ng, origin)  # CT-PARKED-REENTRY
    test_l2_reentry_cold_wait_rst(ng, origin)  # CT-PARKED-REENTRY
    test_l2_reentry_cold_wait_clean(ng, origin)  # CT-PARKED-REENTRY
    test_l2_reentry_cold_wait_control(ng, origin)  # CT-PARKED-REENTRY
    test_l2_shutdown_cold_wait_http1(ng, origin)  # CT-PARKED-SHUTDOWN
    test_memcached_connect_backoff_fails_fast(ng, origin)       # S231-L2-BACKOFF
    test_memcached_replyless_peer_arms_backoff(ng)              # release audit
    test_valid_dup_status_warns(ng)
    test_tag_without_l2_warns(ng)
    test_tag_without_l2_but_surrogate_key_no_warn(ng)
    test_cache_control_invalid_mode_rejected(ng)
    test_cache_control_duplicate_rejected(ng)
    test_valid_status_rejects_out_of_range_code(ng)
    test_valid_rejects_bad_time(ng)
    test_require_header_rejects_invalid_name(ng)
    test_require_header_duplicate_rejected(ng)
    test_redis_bad_db_rejected(ng)
    test_redis_db_cap_rejected(ng)
    test_l2_prefix_charset_rejected(ng)
    test_no_cache_set_cookie(ng)
    test_p58_default_off_set_cookie_still_refused(ng)
    test_p58_listed_cookie_is_stored(ng)
    test_p58_stored_blob_carries_no_set_cookie(ng)
    test_p58_all_listed_multi_is_stored(ng)
    test_p58_one_unlisted_refuses(ng)
    test_p58_key_cookie_vetoes_the_relax(ng)
    test_p58_backend_preset_vetoes_the_relax(ng)
    test_p58_malformed_set_cookie_fails_closed(ng)
    test_no_cache_cc_private(ng)
    test_no_cache_cc_nostore(ng)
    test_no_cache_authorization(ng)
    test_refuse_set_cookie_counter(ng, origin)                # P0-1
    test_refuse_cache_control_counter(ng, origin)              # P0-1
    test_refuse_authorization_counter(ng, origin)               # P0-1
    test_serve_authorized_reads_public_anonymous_entry(ng, origin)     # P3-4
    test_serve_authorized_refuses_non_shareable_entry(ng, origin)      # P3-4
    test_serve_authorized_never_stores_under_credentials(ng, origin)   # P3-4
    test_serve_authorized_off_by_default_still_refuses_lookup(ng, origin)
    test_stale_windows_veto_credentialed_requests(ng, origin)        # HG-EQUIV-STALE-AUTH
    test_web_cache_deception_suffix(ng, origin)                      # HG-DECEPT-SUFFIX
    test_forwarded_host_proto_never_cross_served(ng, origin)         # HG-FWD-HOST-PROTO
    test_default_status_policy_never_stores_errors(ng, origin)       # HG-STATUS-ERR-DEFAULT
    test_nginx_generated_errors_never_cached(ng, origin)             # HG-STATUS-ERR-DEFAULT
    test_authority_scheme_port_key(ng, origin)                       # HG-AUTHORITY-SCHEME-PORT
    test_authority_host_forms_key_identity(ng, origin)               # HG-AUTHORITY-HOST-FORMS
    test_default_status_policy_never_stores_redirects(ng, origin)    # HG-STATUS-3XX-DEFAULT
    test_redirect_location_never_reflects_attacker_authority(ng, origin)  # HG-STATUS-REDIRECT-REFLECT
    test_original_target_headers_never_cross_served(ng, origin)      # HG-FWD-ORIGINAL-TARGET
    test_default_key_varies_by_host(ng)
    test_default_key_distinguishes_sessionids(ng)
    test_default_key_distinguishes_tracking_args(ng)
    test_explicit_normalized_key_still_aliases_stripped_args(ng)
    test_explicit_normalized_key_is_inherited(ng)
    test_default_key_admin_purge_reconstruction(ng)
    test_r31_normalize_max_args_over_cap_serves_and_keys_consistently(ng)
    test_r31_normalize_max_args_config_bounds(ng)
    test_php_fpm_template_config(ng)
    test_cache_redirect(ng)
    test_cache_negative_404(ng)
    test_head_not_stored(ng)
    test_origin_method_hits_falsifiable(ng, origin)  # P5-6-r1a
    test_store_head_populates_head_only_url(ng, origin)          # P5-6-r2
    test_store_head_fixture_no_method_collapse(ng, origin)       # P5-6-r1
    test_head_derived_entry_never_served_to_get(ng, origin)      # P5-6-r1
    test_honor_cache_control(ng)
    test_honor_expires_absolute_ttl(ng)                    # upstream_ttl Expires arm
    test_cdn_cache_control_ttl_outranks_cache_control(ng)   # RFC 9213
    test_surrogate_control_ttl_outranks_cdn_and_cache_control(ng)  # RFC 9213
    test_surrogate_control_split_header_ttl(ng)             # AUD2-CC-TARGETED
    test_cdn_cache_control_split_header_ttl(ng)             # AUD2-CC-TARGETED
    test_cdn_cache_control_no_store_refuses(ng)             # RFC 9213
    test_targeted_cache_control_stripped_from_serve(ng)     # RFC 9213
    test_age_header(ng)
    test_request_no_cache(ng, origin)
    test_must_revalidate(ng)
    test_must_revalidate_split_header(ng)
    test_proxy_revalidate(ng)
    test_precise_maxage_token_parse(ng)
    test_ignore_cache_control_overrides_floor(ng, origin)
    test_ignore_cc_must_revalidate_keeps_stale_window(ng, origin)
    test_hits_for_exact_beyond_ring_size(ng, origin)        # A1: hits_for() Counter
    test_valid_zero_is_forever(ng, origin)
    test_honor_ttl_clamped_to_max(ng, origin)              # STAB-5 TTL clamp
    test_vary_encoding_qvalue(ng, origin)
    test_auto_vary_unknown_axis_uncacheable(ng, origin)
    test_vary_ignore_makes_named_axis_cacheable(ng, origin)           # P3-3
    test_vary_ignore_negative_control_without_directive(ng, origin)   # P3-3
    test_vary_ignore_axis_excluded_from_variant_key(ng, origin)       # P3-3
    test_vary_ignore_does_not_disable_other_unknown_axes(ng, origin)  # P3-3
    test_refuse_vary_unsafe_counter(ng, origin)                        # P0-1
    test_refuse_vary_unsafe_excludes_named_vetoes(ng, origin)          # P0-1
    test_auto_vary_stale_marker_reachable(ng, origin)
    test_206_never_cached(ng, origin)
    test_refuse_partial_counter(ng, origin)                    # P0-1
    test_refuse_head_counter(ng, origin)                       # P0-1
    test_refuse_require_header_counter(ng, origin)             # P0-1
    test_refuse_encoded_counter(ng, origin)                    # P0-1
    test_range_hit_matches_miss(ng, origin)
    test_range_suffix_hit_matches_miss(ng, origin)
    test_range_unsatisfiable_hit_matches_miss(ng, origin)
    test_range_not_offered_on_304(ng, origin)
    test_range_on_sie_serve(ng, origin)
    test_range_multipart_pages(ng)
    test_range_sie_bytes(ng)
    test_cache_control_malformed_refused(ng)
    test_expires_decides_storage(ng)
    test_expires_past_counts_as_cache_control_refusal(ng)
    test_expires_past_crowd_costs_no_more_than_max_age_0(ng)
    test_expires_past_refresh_keeps_a_deadline(ng)
    test_expires_passes_while_body_arrives(ng)
    test_explicit_raw_key_distinct_sessionids(ng, origin)
    test_conditional_inm_304(ng, origin)
    test_conditional_inm_list_short_first(ng, origin)
    test_conditional_inm_star(ng)
    test_conditional_inm_mismatch_full(ng)
    test_conditional_ims_304(ng)
    test_conditional_ims_old_full(ng)
    test_conditional_inm_beats_ims(ng)
    test_conditional_inm_mismatch_beats_ims(ng, origin)
    test_conditional_fields_hit(ng)
    test_conditional_fields_other_status(ng)
    test_conditional_if_modified_since_modes(ng)
    test_conditional_fields_filters_hit_matches_miss(ng)
    test_conditional_fields_stale_and_renewed(ng)
    test_conditional_fields_sie(ng)
    test_rfc6_stale_conditional_full(ng, origin)
    test_rfc3_date_stable_across_hits(ng)
    test_rfc1_only_if_cached_miss_504(ng, origin)
    test_rfc1_only_if_cached_hit(ng, origin)
    test_rfc1_request_no_store(ng, origin)
    test_request_cache_control_multifield_restrictive(ng, origin)
    test_cache_control_delta_grammar(ng, origin)
    test_rfc1_request_max_age_zero_revalidates(ng, origin)
    test_rfc1_request_max_age_n(ng, origin)
    test_rfc1_request_min_fresh(ng, origin)
    test_rfc1_request_max_stale(ng, origin)
    test_p4_multi_directive_single_resolve(ng, origin)
    test_rfc2_swr_duration_extends_stale(ng, origin)
    test_purge_method(ng)
    test_cor5_l1only_variant_purge(ng, origin)
    test_cor5_l1only_variant_purge_gen_wrap(ng, origin)
    test_cache_and_purge_respect_access_control(ng)
    test_bypass(ng)
    test_bypass_uri(ng)
    test_bypass_flood_counts_match_origin(ng, origin)  # HG-CARD-BYPASS-FLOOD
    test_bypass_store_flood_bounded(ng, origin)  # HG-CARD-BYPASS-STORE-FLOOD
    test_bypass_uri_inert_after_internal_redirect(ng, origin)
    test_ctx_survives_error_page_internal_redirect(ng, origin)
    test_require_header(ng)
    test_key_cookie(ng)
    test_dynamic_response_header_not_cached(ng)
    test_status_variable(ng)
    test_status_vars_carry_only_vocabulary(ng)   # HG-FOR-REASON-SAFE
    test_identity_probe_script(ng)               # HG-FOR-CANARY
    test_status_stale(ng, origin)
    test_status_expired(ng, origin)
    test_serve_reason_variable(ng, origin)                   # S7.2 unfolded serve reason
    test_nocache_breaker_open_honours_cache(ng, origin)              # S231-NOCACHE-OUTAGE
    test_nocache_breaker_closed_still_revalidates(ng, origin)        # S231-NOCACHE-OUTAGE negctrl
    test_nocache_only_if_cached_still_504(ng, origin)                # S231-NOCACHE-OUTAGE regression pin
    test_nocache_breaker_open_varying_url_serves_correct_variant(ng, origin)  # S231-NOCACHE-OUTAGE ordering
    test_request_cc_serve_verdict_fresh(ng, origin)
    test_request_cc_serve_verdict_stale(ng, origin)
    test_request_cache_control_same_line_and_quotes(ng, origin)
    test_cc_mode_inheritance_child_preset_overrides_parent_ignore(ng, origin)
    test_no_store(ng)
    test_native_cache_headers_stripped(ng)
    test_many_headers_survive_list_part_spill(ng)
    test_admin_purge_post_with_body(ng)
    test_concurrent_hits_no_deadlock(ng)
    test_lru_eviction(ng, origin)
    test_evict_blind_negative_control_closed_breaker_evicts_normally(ng, origin)  # S231-EVICT-BLIND, must run BEFORE the breaker trips
    test_evict_blind_second_chance(ng, origin)                    # S231-EVICT-BLIND
    test_p1_coarse_lru_splice_keeps_hot_key_resident(ng, origin)
    test_s8_scan_resistant_keeps_hot_key(ng, origin)
    test_s8_default_on_is_scan_resistant(ng, origin)
    test_s8_explicit_off_restores_flat_lru(ng, origin)
    test_s8_reload_on_to_off_drains_protected(ng, origin)
    test_s8_scan_still_stores_and_evicts(ng, origin)
    test_admin_wire_contract(ng)
    if ng.fault_injection:
        test_admin_stats_scrape_vhost_le_zone(ng)  # STATS-SCRAPE-ORDER
    test_admin_stats_capacity(ng)
    test_admin_raw_zone_labels(ng)
    test_admin_stats_reload_restart(ng)
    test_admin_expired_breaker_scrape(ng, origin)
    test_admin_stats(ng)
    test_admin_prometheus(ng)
    test_admin_unsupported_method_405(ng)
    test_admin_purge_key(ng)
    test_admin_purge_guide_recipe(ng, origin)
    test_admin_gating(ng)
    test_admin_behind_auth_basic(ng, origin)
    test_warm_populates(ng, origin)
    test_stats_outcomes_store_refresh(ng, origin)
    test_stats_refresh_store_head(ng, origin)  # CT-STATS-REFRESH-SH-IT
    test_warm_root_and_trailing_slash_still_warm(ng, origin)
    # Historical #395 reproduction is manual-only.
    test_gen_refresh_keeps_local_purge_generation(ng, origin)
    test_gen_warm_after_purge_is_served(ng, origin)
    test_gen_warm_keeps_purge_generation(ng, origin)
    test_warm_multi(ng, origin)
    test_warm_no_url(ng)
    test_warm_max_bound_enforced(ng, origin)
    test_warm_url_file_populates(ng, origin)
    test_warm_url_file_no_trailing_newline(ng, origin)
    test_warm_url_file_bound_enforced(ng, origin)
    test_warm_url_file_comma_line(ng, origin)
    test_warm_url_file_encoded_comma(ng, origin)
    test_warm_url_file_comma_crlf(ng, origin)
    test_warm_url_query_comma_splits(ng, origin)
    test_warm_url_file_missing(ng)
    test_admin_audit_log_lines(ng, origin)
    if ng.fault_injection:
        test_warm_max_counts_posted_failures(ng, origin)  # HG-WARM-MAX-POSTED
    test_warm_url_file_fifo_does_not_block_worker(ng)
    if ng.fault_injection:
        test_warm_url_file_io_stages_run_off_event_loop(ng)
    test_warm_url_file_empty(ng, origin)
    test_warm_url_file_oversize_rejected(ng)
    test_warm_url_file_overlong_line_rejected(ng)
    test_warm_url_file_binary_no_crash(ng, origin)
    test_warm_url_file_disabled_without_warm_dir(ng, origin)
    test_warm_url_file_rejects_absolute_and_malformed(ng, origin)
    test_warm_url_file_rejects_traversal(ng, origin)
    test_warm_url_file_rejects_symlinks(ng, origin)
    test_warm_url_file_rejects_hardlink(ng, origin)
    test_warm_url_file_warm_dir_loop_runtime(ng, origin)
    test_warm_dir_config_check(ng)
    test_warm_sitemap_url_host_config(ng)
    test_warm_sitemap_url_syntax_refused(ng)
    test_warm_sitemap_path_config(ng)
    test_warm_sitemap_long_value_reason_visible(ng)
    test_warm_interval_rate_config(ng)
    test_warm_crawl_pipeline(ng)
    test_warm_crawl_lifecycle(ng)
    test_warm_crawl_shared_rate(ng)
    test_warm_crawl_metrics(ng)
    test_warm_crawl_min_uses(ng)
    test_warm_crawl_mark_private(ng)
    if ng.fault_injection:  # WS-FETCH: the trigger is a TEST_FAULTS directive
        test_warm_sitemap_path_read_off_loop(ng)  # WS-PATH-READ-THREAD-RUNTIME
        test_warm_fetch_loopback_outcomes(ng)
        test_warm_fetch_tls(ng)
        test_warm_fetch_anonymous_after_client_cookie(ng)
    test_warm_strips_key_cookie(ng, origin)
    test_admin_warm_rebuilds_headers_from_allowlist(ng, origin)
    test_warm_rejects_traversal(ng, origin)
    test_warm_rejects_embedded_nul(ng, origin)
    test_warm_normal_url_still_warms(ng, origin)
    test_stale_serves_stale(ng, origin)
    test_swr_parent_disconnect_refresh_drop_lifecycle(ng, origin)
    test_single_flight(ng, origin)
    test_cold_single_flight(ng, origin)
    test_cold_lock_off_stampedes(ng, origin)
    test_min_uses_lock_merged_concurrent_claim(ng, origin)
    test_min_uses(ng, origin)
    test_min_uses_status_is_miss(ng, origin)
    test_min_uses_off_by_default(ng)
    test_min_uses_band_aggressive(ng, origin)
    test_min_uses_band_balanced_is_1(ng, origin)
    test_min_uses_unique_key_flood_bounded(ng, origin)  # HG-CARD-MINUSES-FLOOD
    test_metadata_nodes_key_nodes_created(ng, origin)  # HG-CARD-TELEMETRY
    test_min_uses_directive_beats_band(ng, origin)
    test_min_uses_rejects_out_of_range(ng)
    test_stale_if_error(ng, origin)
    test_stale_serves_stale_origin_hard_dead(ng, origin)
    test_sie_serve_on_error(ng, origin)                     # RFC-2 CTB4 serve-on-error
    test_sie_added_on_304(ng, origin)
    test_declined_304_refresh(ng, origin)
    test_sie_identity_snapshot_clears_error_content_encoding(ng, origin)  # AUD30
    test_cold_wait_loser_serves_stale_on_lock_timeout(ng, origin)  # P1-8 timed-out loser serves SIE snapshot
    test_cold_wait_loser_no_snapshot_goes_to_origin(ng, origin)    # P1-8 control: no snapshot -> origin unchanged
    test_sie_serve_on_error_unbuffered(ng, origin)          # AUD-SIE-BODY proxy_buffering off
    if ng.fault_injection:
        test_sie_midbody_rescue(ng, origin)                 # S231-SIE-MIDBODY pre-flush rescue
        test_sie_midbody_rescue_declines_on_length_mismatch(ng, origin)  # S231-SIE-MIDBODY framing guard
    test_unbuf_streamed_store_and_hit(ng)                   # UNBUF streamed store + HIT round-trip
    test_unbuf_oversize_abort_mid_stream(ng, origin)        # UNBUF oversize mid-stream abort
    test_sie_serves_counter(ng, origin)                     # S7.1 sie_serves counter
    test_sie_serve_releases_miss_lock(ng, origin)           # CT-SIE-LOCK-HELD
    test_plain_5xx_releases_miss_lock(ng, origin)           # CT-SIE-LOCK-HELD companion
    test_sie_origin_recovers_serves_fresh(ng, origin)       # RFC-2 success not hijacked
    test_keep_stale_serves_dead_origin(ng, origin)          # S2.2 keep_stale fallback
    test_keep_stale_shipped_default_serves_dead_origin(ng, origin)  # S231-DEFAULTS
    test_keep_stale_loses_to_response_sie(ng, origin)       # S2.2 / D-1 precedence
    test_use_stale_http_404(ng, origin)                     # S4.2 mask selects trigger
    test_use_stale_any_5xx_bit(ng, origin)                  # S4.2 ANY_5XX bit
    test_use_stale_off(ng, origin)                          # S4.2 off = empty mask
    test_use_stale_403_429(ng, origin)                      # S4.2 non-5xx tokens
    test_use_stale_error_transport_only(ng, origin)         # P5-5 transport-vs-origin 5xx
    test_hostile_origin_framing_matrix(ng, origin)          # HOSTILE-ORIGIN-MATRIX
    if full_roster:  # PR ASan ends here; CI Deep runs the full roster (c1274)
        test_hostile_l2_matrix(ng)                              # HARD-L2
        test_hostile_l2_tls_matrix(ng)                          # HARD-L4
        test_hostile_http_matrix(ng)                            # HARD-R1
        test_hostile_http2_matrix(ng)                           # HARD-R2
        test_hostile_bounds_matrix(ng)                          # HARD-R4
        if redis is not None:
            test_hostile_origin_replay_matrix(ng, redis)        # HARD-O1
        test_keep_stale_no_reaper_lru_only_reclaim(ng, origin)  # S2.3 no-reaper contract
        test_5xx_never_overwrites_cached_body(ng, origin)       # O6/S3.1 5xx-never-clobbers
        test_5xx_cta_bypass_never_overwrites_cached_body(ng, origin)  # AUD-5XX-CTA
        test_background_update_off_regenerates_inline(ng, origin)
        test_refresh_redirect_keeps_connection(ng)
        test_refresh_redirect_http2(ng)
        test_refresh_redirect_burst(ng)
        test_refresh_ssi_page_keeps_include(ng)
        test_refresh_slot_slow_client(ng)
        test_refresh_slot_slow_client_http2(ng)
        test_refresh_slot_worker_killed(ng)
        test_refresh_refused_gives_lease_back(ng)
        test_refresh_declined_304_gives_lease_back(ng)
        test_refresh_slot_covers_error_page(ng)
        test_refresh_slot_named_location(ng)
        test_swr_refresh_injects_stored_validators(ng, origin)  # P1-4
        test_swr_refresh_no_validator_stays_unconditional(ng, origin)  # P1-4
        test_swr_refresh_304_keeps_entry_and_serves_it(ng, origin)  # P1-4 safety
        test_normalize_arg_order(ng, origin)
        test_normalize_arg_order_many_permutations(ng, origin)
        test_normalize_strips_tracking(ng, origin)
        test_normalize_strip_custom(ng, origin)
        test_normalize_strip_all(ng, origin)
        test_normalize_distinct_args_differ(ng, origin)
        test_normalize_vary_encoding(ng, origin)
        test_normalize_vary_device(ng, origin)
        test_normalize_vary_both(ng, origin)
        test_normalize_vary_off_by_default(ng, origin)
        test_normalize_vary_encoding_zstd(ng, origin)
        test_invalid_normalize_vary_token(ng)
        test_auto_vary_encoding(ng, origin)
        test_auto_vary_encoding_collapses_when_body_unencoded(ng, origin)      # P1-1
        test_auto_vary_encoding_precompressed_still_never_cached(ng, origin)  # P1-1
        test_key_encoded_origin_caches_and_keys_by_ae_class(ng, origin)        # P3-2
        test_key_encoded_origin_sie_restores_content_encoding(ng, origin)      # AUD30
        test_key_encoded_origin_serve_guard_refuses_wrong_ae_class(ng, origin)  # P3-2
        test_key_encoded_origin_requires_auto_vary(ng)                         # P3-2
        test_auto_vary_marker_probe_selects_correct_variant(ng, origin)
        test_c3_marker_counter_tracks_store_and_purge(ng, origin)
        test_c3_auto_vary_resolves_variants_with_marker_gate_active(ng, origin)
        test_auto_vary_encoding_same_class_shares(ng, origin)
        test_auto_vary_device(ng, origin)
        test_auto_vary_language(ng, origin)
        test_swr_preserves_auto_vary_language(ng, origin)
        test_auto_vary_language_primary_subtag_shares(ng, origin)
        test_auto_vary_language_different_primary_splits(ng, origin)
        test_auto_vary_language_first_tag(ng, origin)  # C1
        test_auto_vary_language_leading_bytes(ng, origin)  # C1
        test_auto_vary_language_leading_bytes_h2(ng, origin)  # C1
        test_auto_vary_language_absent_splits_from_class(ng, origin)
        test_l1_vary_language_region_purge(ng, origin)  # C1
        test_auto_vary_origin(ng, origin)
        test_auto_vary_origin_not_class_folded(ng, origin)
        test_auto_vary_star_uncacheable(ng, origin)
        test_auto_vary_cookie_uncacheable(ng, origin)
        test_auto_vary_mixed_refused_wins(ng, origin)
        test_auto_vary_off_ignores_vary(ng, origin)
        test_auto_vary_l1_only_warm_marker_stays_hit(ng, origin)
        test_auto_vary_shipped_default_splits_encoding(ng, origin)
        test_auto_vary_shipped_default_cookie_refused(ng, origin)
        test_preset_window_differs(ng, origin)
        test_stale_mult_directive_beats_preset(ng, origin)
        test_stale_mult_rejects_out_of_range(ng)
        test_conf_setting_checks(ng)
        test_conf_off_and_repeats(ng)
        test_nested_off_require_header(ng)
        test_nested_off_key_cookie(ng)
        test_nested_off_normalize_strip(ng)
        test_nested_off_vary_ignore(ng)
        test_nested_redis_off_keeps_memcached(ng, origin)
        test_preset_micro_default_ttl(ng, origin)
        test_invalid_preset_name(ng)
        test_autotune_force_requires_post_action(ng, origin)
        test_autotune_raises_beta_within_band(ng, origin)
        test_autotune_load_factor_under_load(ng, origin)
        test_autotune_load_widens_stale_window(ng, origin)
        test_autotune_off_by_default(ng)
        test_autotune_insufficient_data(ng, origin)
        test_autotune_churn_disqualifies(ng, origin)
        if redis is not None:
            test_refresh_refused_gives_redis_lock_back(ng, redis)
            test_l2_write_through(ng, origin, redis)
            test_nested_off_redis(ng, redis)
            test_l2_abort_fixture_parks(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_get_http1_rst_before(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_get_http1_rst_after(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_get_http1_rst_boundary(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_get_http1_fin_before(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_get_http1_fin_after(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_get_http1_fin_boundary(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_get_h2_rst_stream_before(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_get_h2_rst_stream_after(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_get_h2_rst_stream_boundary(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_get_h2_close_before(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_get_h2_close_after(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_get_h2_close_boundary(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_get_clean_http1(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_get_clean_http2(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_lock_parks(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_lock_http1_rst_before(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_lock_http1_rst_after(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_lock_http1_rst_boundary(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_lock_http1_fin_before(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_lock_http1_fin_after(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_lock_http1_fin_boundary(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_lock_h2_rst_stream_before(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_lock_h2_rst_stream_after(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_lock_h2_rst_stream_boundary(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_lock_h2_close_before(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_lock_h2_close_after(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_lock_h2_close_boundary(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_lock_clean_http1(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_redis_lock_clean_http2(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_sscan_walk_http1_rst_before(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_sscan_walk_http1_rst_after(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_sscan_walk_http1_rst_boundary(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_sscan_walk_http1_fin_before(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_sscan_walk_http1_fin_after(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_sscan_walk_http1_fin_boundary(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_sscan_walk_h2_rst_stream_before(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_sscan_walk_h2_rst_stream_after(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_sscan_walk_h2_rst_stream_boundary(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_sscan_walk_h2_close_before(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_sscan_walk_h2_close_after(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_sscan_walk_h2_close_boundary(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_sscan_walk_clean_http1(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_sscan_walk_clean_http2(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_scan_walk_http1_rst_before(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_scan_walk_http1_rst_after(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_scan_walk_http1_rst_boundary(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_scan_walk_http1_fin_before(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_scan_walk_http1_fin_after(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_scan_walk_http1_fin_boundary(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_scan_walk_h2_rst_stream_before(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_scan_walk_h2_rst_stream_after(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_scan_walk_h2_rst_stream_boundary(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_scan_walk_h2_close_before(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_scan_walk_h2_close_after(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_scan_walk_h2_close_boundary(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_scan_walk_clean_http1(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_scan_walk_clean_http2(ng, origin, redis)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_admin_purge_key_http1_rst_before(ng, origin, redis)  # CT1222W-PURGE-KEY-L2-FAIL
            test_l2_abort_admin_purge_key_h2_close_boundary(ng, origin, redis)  # CT1222W-PURGE-KEY-L2-FAIL
            test_l2_abort_admin_purge_key_clean_http1(ng, origin, redis)  # CT1222W-PURGE-KEY-L2-FAIL
            test_l2_abort_admin_purge_key_http1_fin_before(ng, origin, redis)  # CT1222W-PURGE-KEY-L2-FAIL
            test_l2_abort_admin_purge_key_h2_rst_stream_before(ng, origin, redis)  # CT1222W-PURGE-KEY-L2-FAIL
            test_l2_reentry_admin_purge_key_poke(ng, origin, redis)  # CT1222W-PURGE-KEY-L2-FAIL
            if ng.fault_injection:  # TEST_FAULTS park tripwire
                test_l2_stale_park_resume_redis_get(ng, origin, redis)  # BP-B2
            test_l2_reentry_redis_get_poke(ng, origin, redis)  # CT-PARKED-REENTRY
            test_l2_reentry_redis_get_rst(ng, origin, redis)  # CT-PARKED-REENTRY
            test_l2_reentry_redis_get_clean(ng, origin, redis)  # CT-PARKED-REENTRY
            test_l2_reentry_redis_get_control(ng, origin, redis)  # CT-PARKED-REENTRY
            test_l2_reentry_redis_lock_poke(ng, origin, redis)  # CT-PARKED-REENTRY
            test_l2_reentry_redis_lock_rst(ng, origin, redis)  # CT-PARKED-REENTRY
            test_l2_reentry_redis_lock_clean(ng, origin, redis)  # CT-PARKED-REENTRY
            test_l2_reentry_redis_lock_control(ng, origin, redis)  # CT-PARKED-REENTRY
            test_l2_reentry_scan_walk_poke(ng, origin, redis)  # BP-D1
            test_l2_reentry_purge_walk_poke(ng, origin, redis)  # CT-PARKED-REENTRY
            test_l2_reentry_purge_walk_rst(ng, origin, redis)  # CT-PARKED-REENTRY
            test_l2_reentry_purge_walk_clean(ng, origin, redis)  # CT-PARKED-REENTRY
            test_l2_reentry_purge_walk_control(ng, origin, redis)  # CT-PARKED-REENTRY
            test_l2_shutdown_redis_get_http1(ng, origin, redis)  # CT-PARKED-SHUTDOWN
            test_l2_shutdown_redis_get_http2(ng, origin, redis)  # CT-PARKED-SHUTDOWN
            test_l2_shutdown_redis_get_graceful(ng, origin, redis)  # CT-PARKED-SHUTDOWN
            test_l2_shutdown_redis_lock_http1(ng, origin, redis)  # CT-PARKED-SHUTDOWN
            test_l2_shutdown_redis_lock_early_teardown(ng, origin, redis)  # CT-SHUTDOWN-OWN-TIMEOUT-ARM
            test_l2_shutdown_redis_purge_walk_own_timeout(ng, origin, redis)  # CT-SHUTDOWN-OWN-TIMEOUT-ARM
            test_l2_shutdown_redis_purge_all_own_timeout(ng, origin, redis)
            test_l2_shutdown_redis_get_hit_http1(ng, origin, redis)  # CT-PARKED-SHUTDOWN
            test_l2_negative_ttl_skips_repeat_get(ng, origin, redis)   # L13
            test_l2_negative_ttl_expires(ng, origin, redis)            # L13
            test_l2_negative_ttl_with_min_uses(ng, origin, redis)      # L13
            test_l2_negative_ttl_not_armed_by_outage(ng, origin, redis)  # L13-fix #5
            test_min_uses_counter_survives_uncacheable(ng, origin, redis)  # L13-fix CR-B
            # config-reject arm: no redis fixture needed, but its config anchor only
            # exists when the redis locations are emitted, so it lives in here too
            test_l2_negative_ttl_rejects_out_of_range(ng)              # L13
            test_l2_keepalive_reuse(ng, origin, redis)
            test_l2_keepalive_db_isolation(ng, origin, redis)
            test_redis_dirty_reply_not_pooled(ng)                 # exact RESP gate
            test_l2_cross_instance_fill(ng, origin, redis)
            test_l2_purge_key_drops_l2(ng, origin, redis)
            test_l2_expired_consults_l2(ng, origin, redis)
            test_l2_promote_vetoes_credentialed_requests(ng, origin, redis)  # HG-EQUIV-L2-PROMOTE-AUTH
            test_request_cc_serve_verdict_l2(ng, origin, redis)  # C-S5-a L2 verdict arm
            test_l2_promote_race_never_overwrites_newer_l1_entry(
                ng, origin, redis)                          # AUD-L2-PROMOTE-RACE
            test_l2_preserves_original_freshness(ng, origin, redis)
            test_l2_malformed_blob_rejected(ng, origin, redis)  # STAB-4 validate
            test_l2_get_serialized_size_cap(ng, origin, redis)  # CT-AUD31 GET cap
            test_l2_writer_serialized_size_cap(ng, origin, redis)  # CT-AUD31 writer
            test_ctb5_date_replayed_from_blob(ng, origin, redis)   # PERF-AUD2-02
            test_ctb5_role_tag_restores_typed_headers(ng, origin, redis)  # AUD2-03
            # P4-3 positive control: the store path really does stamp the bit,
            # so the fast path is not silently a no-op.
            test_l2_store_stamps_hdrs_vetted_bit(ng, origin, redis)        # P4-3
            test_l2_forged_blob_cannot_inject_headers(ng, origin, redis)   # AUD-BLOBE2E1
            # P4-3: same primitives, but with BLOBF_HDRS_VETTED forged on -- the
            # bit must be stripped at L2 ingress, not honoured off the wire.
            test_l2_forged_vetted_bit_does_not_bypass_header_gate(
                ng, origin, redis)                                         # P4-3
            test_l2_restore_href_array_alignment_ubsan(ng, origin, redis)  # S231-HDRWALK-VALIDATE-STRICTER
            test_sie_forged_blob_cannot_inject_headers(ng, origin, redis)  # AUD-SIEBLOB1
            test_sie_ttl_stored_in_blob(ng, origin, redis)      # RFC-2 CTB4 sie_ttl
            test_l2_retain_ttl_covers_sie(ng, origin, redis)    # S1.2 retain_ttl
            test_l2_sie_serve_survives_l1_purge(ng, origin, redis)  # S1.2 e2e serve
            test_security_nav_headers_replay_byte_identical_l2(ng, origin, redis)  # HG-HDR-REPLAY-L2
            test_l2_stale_refetch_does_not_stall_on_lock(ng, origin, redis)  # V-HANG-2
            test_l2_unserveable_giveup_still_single_flights(ng, origin, redis)
            test_l2_tag_add_on_store(ng, origin, redis)
            test_l2_tag_truncation_warns(ng, origin, redis)
            test_l2_tag_overlong_warns(ng, origin, redis)  # CR297-TAGLEN
            test_l2_tag_purge(ng, origin, redis)
            test_l2_tag_purge_large(ng, origin, redis)  # STAB-3 + PERF-1/2 pipeline
            # TODO-REDIS-PAGINATION: the SSCAN cursor walk that replaced SMEMBERS.
            # Ordered cheapest-first; the multi-page and over-legacy-cap fixtures
            # are the expensive pair (3000 / 2200 members).
            test_l2_tag_purge_sscan_empty_set(ng, redis)
            test_l2_tag_purge_sscan_unlink_reply_failure_keeps_tag(ng, redis)
            test_l2_tag_purge_sscan_first_page_unlink_failure_is_incomplete(ng, redis)
            test_l2_tag_purge_sscan_unlink_failure_on_a_later_page(ng, redis)
            test_l2_tag_purge_sscan_suspension_disarms_the_read_timer(ng, redis)
            # HG-FOR-CONTROL-AUDIT-L2: one audit line per parked L2 walk
            test_l2_audit_tag_walk_completes_one_line(ng, origin, redis)
            test_l2_audit_purge_all_walk_completes_one_line(ng, origin, redis)
            test_l2_audit_tag_walk_http1_disconnect_one_line(ng, origin, redis)
            test_l2_audit_tag_walk_http2_disconnect_one_line(ng, origin, redis)
            test_l2_audit_tag_walk_aborted_on_page_two_counts_page_one(ng, origin, redis)
            test_l2_tag_purge_sscan_malformed_member_is_skipped(ng, redis)
            test_l2_tag_purge_sscan_duplicate_member_is_idempotent(ng, redis)
            test_l2_tag_purge_sscan_multipage_purges_every_member(ng, redis)
            test_l2_tag_purge_sscan_reports_incomplete_when_backend_is_down(ng, redis)
            test_l2_tag_purge_over_legacy_reply_cap_now_succeeds(ng, redis)
            test_l2_tag_purge_sscan_page_cap_keeps_tag_key(ng, redis)
            test_l2_tag_purge_sscan_deadline_keeps_tag_key(ng, redis)
            test_l2_tag_purge_arg_validation(ng, origin, redis)  # AUD-TAG1
            test_l2_tag_cap_and_dedup(ng, origin, redis)  # PERF-2 tag cap/dedup
            test_l2_tag_cap_purge_reports_degraded(ng, origin, redis)  # TAG-CAP-SILENT-DROP
            test_l2_tag_add_batched_one_op(ng, origin, redis)  # L9 one op for N tags
            test_l2_tag_index_renewed_by_304(ng, redis)
            test_l2_tag_untagged_page_renewed_by_304(ng, redis)
            test_l2_tag_unknown_tags_fetch_full_page(ng, redis)
            test_l2_tag_purge_during_304_wins(ng, redis)
            test_cor5_redis_variant_purge(ng, origin, redis)  # COR-5 variant index
            test_range_multipart_l2_fill(ng, redis)
            test_conditional_fields_l2_fill(ng, redis)
            test_l2_vary_language_region_purge(ng, origin, redis)  # C1
            test_l2_vary_language_upgrade_keys(ng, origin, redis)  # C1
            # COR-5(b): a variant-index write dropped before the wire self-heals
            # on a later hit. Runs AFTER the plain COR-5 test, which is the
            # symptom detector for the same defect and must keep its own fixture.
            test_cor5_varidx_selfheal_after_dropped_index_write(ng, origin, redis)
            # c-1: the PURGE reply must distinguish a complete enumeration from a
            # degraded one when a drop is still outstanding at purge time.
            test_cor5_purge_reports_degraded_enumeration(ng, origin, redis)
            # COR5-PURGE-VARIDX-RACE: a purge racing an UNACKNOWLEDGED index write
            # (handed to the transport, never acked -- not a drop) must likewise
            # report complete:false instead of a silent short count.
            #
            # ⚠ ORDER IS LOAD-BEARING: runs AFTER the degraded test above. Its hold
            # fault models a write that is never acknowledged, so the zone-scoped
            # varidx_inflight gap it opens is permanent -- any later test in this
            # zone asserting an unqualified "complete" would fail against it.
            test_cor5_purge_reports_inflight_index_write(ng, origin, redis)
            # SILENT-INDEX-DROP option (c): a purge-by-tag must REPORT a degraded
            # enumeration once a tag-index drop is outstanding, rather than
            # claiming success while an unindexed object keeps serving stale.
            #
            # ⚠ ORDER IS LOAD-BEARING: this runs BEFORE the option (a) test below.
            # tag_index_drops is zone-scoped and only ever increases (tags have no
            # re-issue, by design -- see the test docstring), so its clean
            # "complete absent" leg is only satisfiable while the zone has taken
            # no drop yet. Moving it after option (a) makes it a permanent red,
            # not a flake.
            test_tagidx_purge_reports_degraded_after_dropped_index_write(
                ng, origin, redis)
            # SILENT-INDEX-DROP option (a): the L9 tag-index write's own drop
            # must be observable via the admin tag_index_drops counter.
            test_l9_tag_index_drop_is_observable(ng, origin, redis)
            test_l2_vary_marker_cold_node_finds_peer_variant(ng, origin, redis)  # P3-5
            # c-2: a peer's PURGE must stop a warm-marker node from serving the
            # old variant within cache_turbo_vary_marker_revalidate's window; the
            # negative control (knob at 0) must reproduce today's unbounded
            # staleness, proving the positive test actually discriminates.
            test_c2_vary_marker_revalidate_closes_cross_node_staleness(
                ng, origin, redis)
            test_c2_vary_marker_revalidate_negative_control_knob_zero(
                ng, origin, redis)
            test_l2_redis_restart_burst_never_serves_marker(ng, origin, redis)
            test_l2_marker_under_object_key_is_a_miss(ng, origin, redis)
            test_L3_marker_retry_coalesced(ng, origin, redis)
            test_multinode_lock(ng, origin, redis)
            test_cross_node_won_stale_body(ng, origin, redis)  # S231-PERF-BGSNAP
            test_lock_self_heal(ng, origin, redis)
            test_cold_single_flight_cross_node(ng, origin, redis)
            if ng.fault_injection:
                test_l2_set_fail_releases_cross_node_lock(ng, origin, redis)
                test_l2_unlock_refused_is_logged(ng, origin, redis)
            test_l2_redis_acl_least_privilege(ng, origin, redis)  # HG-L2-REDIS-ACL
            test_cross_node_winner_owner_token_preserved(ng, origin, redis)  # AUD-NXLOCK-OWNER
            test_l2_miss_counted_once_on_cold_park(ng, origin)  # double-count guard
            test_l2_db_select(ng, origin, redis)         # SELECT-only preamble
            # AUD-SCAN1: multi-page SCAN walks. Own ctscan: prefix, and they clean up
            # after themselves, so they must stay AHEAD of the two all-purge tests
            # below (the last of which deliberately empties L2).
            test_scan_walk_pool_is_o1_in_pages(ng, redis)
            test_scan_walk_page_cap_reports_incomplete(ng, redis)
            test_scan_walk_del_many_failure_reports_incomplete(ng, redis)  # GRIND-C6-READSCAN
            test_scan_walk_deadline_reports_incomplete(ng, redis)  # S231-L2-SCANTIME
            # AUD-PURGE-HONESTY1: shares the ctscan: prefix for its control leg, so
            # it belongs in this group and ahead of the all-purge tests below.
            test_all_purge_reports_l2_unavailable_when_backend_is_down(ng, redis)
            test_purge_all_escapes_redis_prefix_glob(ng, redis)
            test_admin_purge_key_l2_failure_redis(ng, origin, redis)
            test_admin_reply_table(ng, origin, redis)
            test_purge_l2_refused_redis(ng, origin, redis)
            test_purge_l2_down(ng, origin)
            test_purge_l2_late_answer(ng, origin, redis)
            test_purge_l2_client_gone(ng, origin, redis)
            test_purge_l2_wait_origin_fetches(ng, origin, redis)
            test_purge_l2_all_refused_redis(ng, origin, redis)
            test_purge_l2_all_pages_redis(ng, origin, redis)
            test_purge_l2_all_lost_redis(ng, redis)
            test_purge_l2_all_client_gone(ng, redis)
            test_purge_all_clears_l2(ng, origin, redis)  # last L2: empties L2
            test_lock_redis_outage_fallback(ng, origin, redis)  # NGX_ERROR lock fallback (stops/restarts redis)
        if redis_auth is not None:
            test_l2_dsn_auth_db(ng, origin, redis_auth)  # AUTH+SELECT preamble
            test_l2_keepalive_no_auth_replay(ng, origin, redis_auth)  # no replay on reuse
        if redis_tls is not None:
            test_l2_tls(ng, origin, redis_tls)           # rediss:// + verify
            test_l2_tls_keepalive_reuse(ng, origin, redis_tls)  # v15-2 TLS pool
            if redis is not None:
                # v16: plain + TLS profiles each keep their own keepalive bucket
                test_l2_keepalive_per_profile_no_starvation(
                    ng, origin, redis, redis_tls)
        if redis_tls_untrusted is not None:
            test_redis_tls_untrusted_ca_rejected(ng, origin, redis_tls_untrusted)
            test_redis_tls_handshake_failure_arms_backoff(
                ng, origin, redis_tls_untrusted)  # S231-L2-BACKOFF TLS follow-up
        if redis_tls_expired is not None:
            test_redis_tls_expired_cert_rejected(ng, origin, redis_tls_expired)
        if mc is not None:
            test_l2_memcached_write_through(ng, origin, mc)        # v13
            test_admin_purge_key_l2_failure_memcached(ng, origin, mc)
            test_admin_reply_table_memcached(ng, origin, mc)
            test_purge_l2_refused_memcached(ng, origin)
            test_l2_abort_memcached_get_parks(ng, origin, mc)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_memcached_get_http1_rst_before(ng, origin, mc)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_memcached_get_http1_rst_after(ng, origin, mc)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_memcached_get_http1_rst_boundary(ng, origin, mc)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_memcached_get_http1_fin_before(ng, origin, mc)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_memcached_get_http1_fin_after(ng, origin, mc)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_memcached_get_http1_fin_boundary(ng, origin, mc)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_memcached_get_h2_rst_stream_before(ng, origin, mc)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_memcached_get_h2_rst_stream_after(ng, origin, mc)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_memcached_get_h2_rst_stream_boundary(ng, origin, mc)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_memcached_get_h2_close_before(ng, origin, mc)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_memcached_get_h2_close_after(ng, origin, mc)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_memcached_get_h2_close_boundary(ng, origin, mc)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_memcached_get_clean_http1(ng, origin, mc)  # CT-RESUME-FINALIZE-UAF
            test_l2_abort_memcached_get_clean_http2(ng, origin, mc)  # CT-RESUME-FINALIZE-UAF
            test_l2_reentry_memcached_get_poke(ng, origin, mc)  # CT-PARKED-REENTRY
            test_l2_reentry_memcached_get_rst(ng, origin, mc)  # CT-PARKED-REENTRY
            test_l2_reentry_memcached_get_clean(ng, origin, mc)  # CT-PARKED-REENTRY
            test_l2_reentry_memcached_get_control(ng, origin, mc)  # CT-PARKED-REENTRY
            test_l2_shutdown_memcached_get_http1(ng, origin, mc)  # CT-PARKED-SHUTDOWN
            test_l2_shutdown_memcached_get_hit_http1(ng, origin, mc)  # CT-PARKED-SHUTDOWN
            test_l2_memcached_cross_instance_fill(ng, origin, mc)  # v13
            test_l2_memcached_cold_purge_reports_incomplete(ng, origin, mc)
            test_l2_memcached_variant_purge_refills(ng, origin, mc)
            test_l2_memcached_restart_burst_never_serves_marker(ng, origin, mc)
            test_L3_throttled_miss_does_not_revive_purged_object(ng, origin, mc)
            test_L3_throttled_miss_does_not_undo_peer_purge(ng, origin, mc)
            test_L3_stale_hit_does_not_undo_peer_purge(ng, origin, mc)
            test_L3_refused_fresh_object_checks_its_own_marker(ng, origin, mc)
            test_L3_future_dated_marker_is_checked_after_one_interval(
                ng, origin, mc)
            test_L3_small_clock_step_is_checked_after_one_interval(
                ng, origin, mc)
            test_L3_overlapping_hits_share_one_marker_check(ng, origin, mc)
            test_L3_future_dated_marker_is_no_excuse_for_a_miss(ng, origin, mc)
            test_L3_unsent_marker_check_does_not_throttle(ng, origin, mc)
            test_gen_refresh_keeps_shared_purge_generation(ng, origin, mc)
            test_gen_purge_during_refresh_wins(ng, origin, mc)
            test_gen_purge_keeps_waiting_crowd_off_origin(ng, origin, mc)
            test_gen_second_purge_keeps_waiting_crowd_off_origin(ng, origin, mc)
            test_gen_repeated_purge_wait_has_a_limit(ng, origin, mc)
            test_gen_no_cache_request_keeps_purge_generation(ng, origin, mc)
            test_gen_bypass_request_keeps_purge_generation(ng, origin, mc)
            test_gen_bypass_stale_store_keeps_purge_generation(ng, origin, mc)
            test_gen_refresh_without_purge_renews_marker(ng, origin, mc)
            test_gen_older_shared_marker_does_not_revive_purged(ng, origin, mc)
            # P4-3: the memcached ingress point is a SEPARATE call site from
            # redis.c; without this the redis test alone would stay green while
            # memcached deployments kept the bypass.
            test_l2_memcached_forged_vetted_bit_does_not_bypass_header_gate(
                ng, origin, mc)                                    # P4-3
            test_l2_memcached_purge_key_drops_l2(ng, origin, mc)   # v13
            if redis is not None:
                # child redis over parent memcached — precedence regression lock
                test_l2_backend_inheritance_child_redis_over_parent_memcached(
                    ng, origin, redis, mc)
                test_l2_outcome_counters(ng, origin, redis, mc)  # CT-STATS-OUTCOMES-L2
            test_mc_keepalive_reuse(ng, origin, mc)            # D-O1 reuse+re-pool
            test_mc_keepalive_zero_does_not_drain_pool(ng, origin, mc)  # MC-A2
            test_mc_keepalive_idle_timeout_drops(ng, origin, mc)  # D-O1 timedout br
            test_mc_dirty_reply_not_pooled(ng, origin)         # D-O2 clean-gate
            test_mc_set_ack_is_recognized_and_pools(ng, origin)  # R4-3 ack match
            # D-O1 idle-pool close: MUST be last mc test — it stops the mc server.
            test_mc_keepalive_server_close_survives(ng, origin, mc)
        # PERF-7 zero-copy serve stress: run LAST among L1 tests — its 48-thread /
        # 4000-request eviction churn keeps the workers busy, so placing it before a
        # timing-sensitive test (e.g. stale-if-error's ~0.8s bg-refresh window) can
        # starve that window under the slow ASan build. Here it can't perturb others.
        test_perf7_zero_copy_serve_under_eviction(ng, origin)
        test_shm_refresh_under_pressure(ng)
        test_admin_all_zero_does_not_purge(ng)
        test_admin_purge_all(ng)   # last: it empties the zone


def _condition_flag(test: ast.expr, fixtures: set[str]) -> str:
    """Name the config key one supported run_all condition depends on."""
    if isinstance(test, ast.Name) and test.id == "full_roster":
        return "full_roster"
    if (isinstance(test, ast.Attribute) and isinstance(test.value, ast.Name)
            and test.value.id == "ng" and test.attr == "fault_injection"):
        return "fault_injection"
    if (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name)
            and test.left.id in fixtures - {"fault_injection"}
            and len(test.ops) == 1 and isinstance(test.ops[0], ast.IsNot)
            and len(test.comparators) == 1
            and isinstance(test.comparators[0], ast.Constant)
            and test.comparators[0].value is None):
        return test.left.id
    raise ValueError("unsupported fixture condition")


def _expected_roots(source: bytes, config: dict[str, bool]) -> list[str]:
    """Interpret only the supported, declarative run_all call sequence."""
    fixtures = {"fault_injection", "redis", "redis_auth", "redis_tls",
                "redis_tls_untrusted", "redis_tls_expired", "mc"}
    keys = fixtures | {"full_roster"}
    if set(config) != keys or any(type(v) is not bool for v in config.values()):
        raise ValueError("invalid fixture configuration")
    funcs = [n for n in ast.parse(source).body
             if isinstance(n, ast.FunctionDef) and n.name == "run_all"]
    if len(funcs) != 1:
        raise ValueError("missing or ambiguous run_all")
    roots = []
    tiers: list[ast.If] = []

    def walk(statements, enabled, top):
        for stmt in statements:
            if isinstance(stmt, ast.If) and not stmt.orelse:
                flag = _condition_flag(stmt.test, fixtures)
                if flag == "full_roster":
                    # One top-level tier block: PR ASan runs the prefix only.
                    if not top or tiers:
                        raise ValueError("nested or repeated roster tier block")
                    tiers.append(stmt)
                walk(stmt.body, enabled and config[flag], False)
            elif (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
                  and isinstance(stmt.value.func, ast.Name)
                  and stmt.value.func.id.startswith("test_")
                  and all(isinstance(a, ast.Name) for a in stmt.value.args)
                  and not stmt.value.keywords):
                if enabled:
                    roots.append(stmt.value.func.id)
            else:
                raise ValueError("unsupported run_all statement")
    walk(funcs[0].body, True, True)
    return roots


def _requested_roots(args) -> list[str]:
    """The roster of the fixtures this command line asks for, before any of them starts."""
    redis = bool(args.redis_server)
    return _expected_roots(pathlib.Path(__file__).read_bytes(), {
        "fault_injection": args.fault_injection, "mc": bool(args.memcached_server),
        "redis": redis, "redis_auth": redis, "redis_tls": redis,
        "redis_tls_untrusted": redis, "redis_tls_expired": redis,
        "full_roster": args.roster == "full",
    })


def _shard_roots(args) -> tuple[list[str], list[str]]:
    """Return this group's roots and the whole roster they were cut from."""
    index, count = args.shard
    profile = ("debug" if args.module else "single" if args.single_process
               else "multi" if args.sanitizer else "debug")
    roster = _requested_roots(args)
    return split(roster, read_times(profile), count)[index - 1], roster


def _in_another_group(*_args) -> None:
    """Stand in for a root that another --shard group runs."""


def _run_with_outcome(directory, ng, origin, refs, timings, report=None, *, observation=None,
                      full_roster=True, shard=None):
    """Record and consume one optional process-local outcome without masking errors."""
    journal = None
    path = status = None
    roots = None
    run_id = os.environ.get("CT_OUTCOME_RUN_ID") or secrets.token_hex(16)
    source_id = ""
    try:
        source = pathlib.Path(__file__).read_bytes()
        source_id = hashlib.sha256(source).hexdigest()
        if observation is not None:
            if source_id != observation.identity["caller"] or run_id != observation.run_id:
                raise ValueError("ASan source or guard identity changed")
            roots = observation.roots
        else:
            config = dict(zip(("redis", "redis_auth", "redis_tls", "mc",
                               "redis_tls_untrusted", "redis_tls_expired"),
                              [ref is not None for ref in refs], strict=True))
            config["fault_injection"] = ng.fault_injection
            config["full_roster"] = full_roster
            roots = _expected_roots(source, config)
            if shard is not None:
                group = set(shard[0])
                roots = [name for name in roots if name in group]
        pathlib.Path(directory).mkdir(parents=True, exist_ok=True)
        run_dir = pathlib.Path(tempfile.mkdtemp(prefix="outcome-", dir=directory))
        path, status = run_dir / "journal", run_dir / "status"
        journal = _OutcomeJournal(str(path), run_id, source_id)
    except (OSError, ValueError, SyntaxError):
        roots = None  # Missing evidence is consumed as UNKNOWN.
    completed = False
    try:
        _instrument(origin, timings, globals(), journal)
        if shard is not None:
            # run_all keeps its calls, order and fixture conditions. A root that
            # no group owns would run in every group, and the join refuses that.
            for name in set(shard[1]) - set(shard[0]):
                globals()[name] = _in_another_group
        run_all(ng, origin, *refs, full_roster=full_roster)
        completed = True
    finally:
        decision = "UNKNOWN"
        if journal is not None:
            journal.close()
            receipt = journal.publish(str(status))
            try:
                data = path.read_bytes()
            except OSError:
                data = None
            decision = _consume_outcome(data, receipt, expected_run=run_id,
                                        expected_source=source_id, expected_roots=roots)
            missing = _not_run_roots(data, roots or []) if data is not None else []
            if missing:
                print(f"OUTCOME NOT RUN ({len(missing)}): {' '.join(missing)}", flush=True)
        if not completed and decision == "SUCCESS":
            decision = "UNKNOWN"
        if not completed:
            if report is None:
                _print_outcome(decision, path, status)
            else:
                report(decision, path, status)
    if observation is not None and decision == "SUCCESS":
        observation.journal = hashlib.sha256(data).hexdigest()
    return decision, path, status


def _print_timings(timings: list[tuple[str, float]]) -> None:
    print("TIMING TOP 20", flush=True)
    for name, elapsed in sorted(timings, key=lambda item: item[1], reverse=True)[:20]:
        print(f"TIMING TOP {name} {elapsed:.6f}s", flush=True)


def _print_outcome(decision, path, status):
    print(f"OUTCOME {decision} journal={path} status={status}", flush=True)


def main() -> int:
    args = parse_args()
    reported = False

    def report(decision, path, status):
        nonlocal reported
        if not reported:
            reported = True
            _print_outcome(decision, path, status)

    try:
        if os.environ.get(SESSION):
            if args.shard:
                roots = _shard_roots(args)[0]
            else:
                roots = _expected_roots(pathlib.Path(__file__).read_bytes(),
                                        {**REQUESTED, "full_roster": args.roster == "full"})
            observation = RuntimeObservation(args, roots)
            code = _main(args, report, observation=observation)
            if code == 0:
                observation.finished()
            return code
        return _main(args, report)
    except BaseException:
        if args.outcome_dir:
            report("UNKNOWN", None, None)
        raise


def _observe_fixtures(fixtures):
    observed = {}
    for name, fixture in fixtures.items():
        if fixture is None:
            raise RuntimeError(f"requested fixture {name} is absent")
        observed[name] = fixture.observe_ready()
    # Startup is config-tested; Nginx.observe_ready checks the fault directive
    # in the config used by the proven live nginx process.
    observed["fault_injection"] = observed["nginx"]
    return observed


def _main(args, report, *, observation=None) -> int:
    binary = pathlib.Path(args.nginx_binary).resolve()
    module = pathlib.Path(args.module).resolve() if args.module else None
    if not binary.exists():
        raise FileNotFoundError(binary)
    if module is not None and not module.exists():
        raise FileNotFoundError(module)

    _check_port_registry(PORT_OFFSETS)
    shard = _shard_roots(args) if args.shard else None
    if shard:
        print(f"SHARD {args.shard[0]}/{args.shard[1]}: {len(shard[0])} of {len(shard[1])} tests, "
              f"{shard[0][0]} .. {shard[0][-1]}, ports from {args.port}", flush=True)

    origin_port = args.port + PORT_OFFSETS["origin"]
    redis_port = args.port + PORT_OFFSETS["redis"] if args.redis_server else None
    redis_auth_port = (
        args.port + PORT_OFFSETS["redis_auth"] if args.redis_server else None)
    redis_tls_port = (
        args.port + PORT_OFFSETS["redis_tls"] if args.redis_server else None)
    memcached_port = (
        args.port + PORT_OFFSETS["memcached"] if args.memcached_server else None)
    # mc_dirty_reply (+25) is claimed here too: test_mc_dirty_reply_not_pooled()
    # stands up its DirtyMemcached on `ng.port + PORT_OFFSETS["mc_dirty_reply"]`,
    # a call site nowhere near this block. See PORT_OFFSETS above -- that is
    # the registry a new fixture must check before picking an offset.
    redis_tls_untrusted_port = (
        args.port + PORT_OFFSETS["redis_tls_untrusted"] if args.redis_server else None)
    redis_tls_expired_port = (
        args.port + PORT_OFFSETS["redis_tls_expired"] if args.redis_server else None)
    redis_password = "ctsecret"
    # AUD-TESTFIX1: a fixture whose CLI flag was passed (--redis-server,
    # --memcached-server) must fail the run if it cannot start -- redis.start()
    # and mc.start() already raise uncaught, which is correct, leave them
    # alone. TLS is the one sub-fixture allowed to stay best-effort (needs a
    # TLS-capable redis-server build + working openssl), but "best-effort"
    # must never mean *silent*: every skip prints a loud, grep-able line and
    # is counted here so CI can assert the fixture set it asked for actually
    # came up instead of quietly losing ~80 L2/TLS tests off the running total.
    fixture_skips: list[str] = []

    def _skip(name: str, reason: str) -> None:
        line = f"FIXTURE SKIPPED: {name} ({reason})"
        print(line, flush=True)
        fixture_skips.append(name)

    with tempfile.TemporaryDirectory(prefix="cache-turbo-ci-") as tmp:
        root = pathlib.Path(tmp)
        origin = Origin(origin_port, delay=0.05)
        redis = redis_auth = redis_tls = mc = None
        redis_tls_untrusted = redis_tls_expired = None
        tls_certs = None
        if args.memcached_server:
            mc = MemcachedServer(pathlib.Path(args.memcached_server),
                                 memcached_port)
        if args.redis_server:
            rbin = pathlib.Path(args.redis_server)
            redis = RedisServer(rbin, root / "redis", redis_port)
            redis_auth = RedisServer(rbin, root / "redis-auth", redis_auth_port,
                                     password=redis_password)
            # TLS is best-effort: needs a TLS-capable redis + openssl. If either
            # is missing, skip the rediss:// tests rather than failing the
            # suite -- but loudly (see fixture_skips above).
            try:
                tls_certs = gen_tls_certs(root / "redis-tls-certs")
                redis_tls = RedisServer(rbin, root / "redis-tls", redis_tls_port,
                                        tls_certs=tls_certs)
                # AUD-TLS1 negative fixtures: a second, untrusted CA + an
                # expired-but-chain-trusted cert. Best-effort alongside the
                # base TLS fixture -- same openssl/redis-server dependency.
                untrusted_certs = gen_tls_certs(root / "redis-tls-untrusted-certs")
                redis_tls_untrusted = RedisServer(
                    rbin, root / "redis-tls-untrusted", redis_tls_untrusted_port,
                    tls_certs=untrusted_certs)
                expired_certs = gen_tls_expired_cert(
                    root / "redis-tls-expired-certs",
                    tls_certs["ca_key"], tls_certs["ca"])
                redis_tls_expired = RedisServer(
                    rbin, root / "redis-tls-expired", redis_tls_expired_port,
                    tls_certs=expired_certs)
            except (OSError, subprocess.SubprocessError) as e:
                _skip("redis_tls", f"cert/build generation failed: {e}")
                redis_tls = redis_tls_untrusted = redis_tls_expired = None
                tls_certs = None

        ng = Nginx(binary, module, root / "server", args.port, origin_port,
                   args.runner, args.single_process, redis_port,
                   redis_auth_port=redis_auth_port if redis_auth else None,
                   redis_password=redis_password,
                   redis_tls_port=redis_tls_port if redis_tls else None,
                   redis_tls_ca=(tls_certs or {}).get("ca"),
                   memcached_port=memcached_port if mc else None,
                   fault_injection=args.fault_injection,
                   redis_tls_untrusted_port=(
                       redis_tls_untrusted_port if redis_tls_untrusted else None),
                   redis_tls_expired_port=(
                       redis_tls_expired_port if redis_tls_expired else None))
        ng.sanitizer = args.sanitizer

        body_failed = False
        try:
            origin.start()
            if redis is not None:
                redis.start()
            if redis_auth is not None:
                redis_auth.start()
            if redis_tls is not None:
                redis_tls, redis_tls_untrusted, redis_tls_expired = (
                    _start_tls_fixtures(
                        redis_tls, redis_tls_untrusted, redis_tls_expired,
                        _skip))
            if mc is not None:
                mc.start(observe_startup=observation is not None)
            ng.write_config()
            ng.config_test()
            ng.start()
            if observation is not None:
                try:
                    observation.fixtures = _observe_fixtures({
                        "origin": origin, "redis": redis, "redis_auth": redis_auth,
                        "redis_tls": redis_tls, "redis_tls_untrusted": redis_tls_untrusted,
                        "redis_tls_expired": redis_tls_expired, "mc": mc, "nginx": ng,
                    })
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
                    print(f"ASAN FIXTURES unobserved: {error}", flush=True)
            timings: list[tuple[str, float]] | None = [] if args.timings else None
            try:
                if args.outcome_dir:
                    decision, outcome_path, outcome_status = _run_with_outcome(
                        args.outcome_dir, ng, origin,
                        (redis, redis_auth, redis_tls, mc,
                         redis_tls_untrusted, redis_tls_expired), timings, report,
                        observation=observation, full_roster=args.roster == "full",
                        shard=shard)
                else:
                    _instrument(origin, timings, globals() if args.timings else None)
                    run_all(ng, origin, redis, redis_auth, redis_tls, mc,
                            redis_tls_untrusted, redis_tls_expired,
                            full_roster=args.roster == "full")
                    decision = "SUCCESS"
            finally:
                if timings is not None:
                    _print_timings(timings)
            time.sleep(0.2)
            ng.stop()
            ng.assert_clean_logs()
        except BaseException:
            body_failed = True
            raise
        finally:
            cleanup_error = None
            for fixture in (ng, redis, redis_auth, redis_tls,
                            redis_tls_untrusted, redis_tls_expired, mc, origin):
                if fixture is None:
                    continue
                try:
                    fixture.stop()
                # Attempt every cleanup; retain the first error unless the body already failed.
                except BaseException as error:  # pylint: disable=broad-exception-caught
                    if cleanup_error is None:
                        cleanup_error = error
                    traceback.print_exception(type(error), error, error.__traceback__)
            if cleanup_error is not None and not body_failed:
                raise cleanup_error

        if args.outcome_dir:
            report(decision, outcome_path, outcome_status)
            if decision != "SUCCESS":
                raise RuntimeError(f"runtime outcome: {decision}")

        if fixture_skips:
            print(f"FIXTURE SUMMARY: {len(fixture_skips)} skipped: "
                  f"{', '.join(fixture_skips)}", flush=True)

    if shard:
        print(f"OK: group {args.shard[0]}/{args.shard[1]}, {len(shard[0])} tests")
        return 0
    print("OK: miss/hit, POST passthrough uncached (origin do_POST harness), "
          "header fidelity, max_size, "
          "cacheability floor (Set-Cookie/CC-private/CC-no-store/Authorization "
          "not cached), default-key Host split, "
          "per-status caching (301/404 cached, HEAD not stored), "
          "honor upstream Cache-Control, "
          "Expires-only absolute TTL (upstream_ttl step 4), "
          "RFC 9213 targeted cache-control (CDN-CC/Surrogate-Control TTL "
          "precedence + no-store veto + stripped from serve), "
          "valid 0 = forever (fresh HIT, not instant-stale), "
          "TTL clamp to TTL_MAX (huge upstream max-age stays fresh, no overflow), "
          "Accept-Encoding q-value (gzip;q=0 != gzip bucket), "
          "auto-Vary unknown-axis uncacheable, "
          "auto-Vary stale-marker still reachable, 206 never cached, "
          "raw-key distinct sessionids (explicit request_uri key), "
          "conditional 304 (v11: If-None-Match/*/mismatch, "
          "If-Modified-Since fresh/stale, INM-beats-IMS precedence), "
          "PURGE method, COR-5 auto-Vary variant purge (L1-only gen-bump), "
          "bypass + no_store, DIY bypass_uri (v15: segment-boundary + subdir + "
          "non-boundary caches), backend_prefix malformed value rejected "
          "(item 18), DIY key_cookie (v15: value-keyed entries + anon "
          "bucket + exact-name + split-header + oversize values collapse to one "
          "bucket distinct from anon and from in-range, 256 still verbatim), "
          "$cache_turbo_status (MISS/HIT/BYPASS + bypasses counter, "
          "STALE serve, EXPIRED refetch), "
          "RFC-1 request Cache-Control serve verdict (fresh: max-age=0/min-fresh "
          "refuse fresh HIT + revalidate, bare max-stale still serves fresh; "
          "stale: default and bare serve STALE, max-stale=N applies its bound, "
          "invalid valued max-stale refuses; same-line repeated bounds merge "
          "restrictively and quoted extension fragments stay inert), "
          "cc_mode inheritance (child preset honor "
          "overrides parent ignore), "
          "native-cache headers stripped, "
          "admin purge w/ body, "
          "concurrency (R1), prometheus metrics (incl L2 hit/miss), "
          "raw default-key session/tracking isolation + purge reconstruction, "
          "LRU eviction (R6), S8 scan-resistant segmented LRU (protected hot key survives a scan; default-off and explicit-off both still evict it; churn stores+evicts without wedging; config rejects; on->off across a REAL reload drains inherited PROTECTED nodes), refresh-under-pressure (R6b), "
          "stale serve (R3), single-flight (R4), "
          "cold-miss single-flight (v10: per-box collapse + lock-off stampede), "
          "min_uses (v15: cache after N misses + off-by-default; "
          "H3c: aggressive band=2, balanced band stays 1, directive beats band, "
          "range-checked), "
          "stale-if-error (v8), "
          "keep_stale (S2.2: serves a dead origin with no response "
          "stale-if-error, off surfaces the error; response stale-if-error "
          "wins over keep_stale, not max(); S2.3: no time-based reaper, "
          "LRU/max_size is the only reclaim), "
          "background_update off (v8 inline regen), "
          "admin stats/purge/gating, warm (v3-3: populates/multi/no-url), "
          "key normalize (v3-1: order/tracking/"
          "custom-strip/strip-all/distinct), "
          "vary suffix (v3-4: encoding/device/both/off-by-default, "
          "zstd>br bucket (V6), invalid-token rejected), "
          "auto-Vary (v11: encoding/same-class/device/language/origin split, "
          "Vary:*/Cookie/mixed-refused uncacheable, on-by-default splits+"
          "refuses with no directive, explicit off still ignores Vary, "
          "P1-1: encoding axis collapses when the body is unencoded, still "
          "splits when genuinely pre-encoded), "
          "presets (v3-2: conservative/aggressive stale-window differ, "
          "explicit cache_turbo_stale_mult beats the band + range-rejects, "
          "invalid-name rejected), "
          "cookie predicate multi-match (guest cookie must not mask a member "
          "in the same header, both orders, two-guests still cacheable), "
          "2026 preset expansion (textpattern/bludit/spip/bugzilla/mantisbt/"
          "plone/umbraco/dotclear/wikijs: public HIT + state-cookie/URI/arg "
          "BYPASS, custom "
          "cookie-prefix predicates, backend_prefix rebasing; mantis/"
          "classicpress/backdrop aliases), "
          "header-auth REST surfaces (magento /rest+/soap, drupal /jsonapi+"
          "/oauth, wp ?rest_route=, /restaurant-supplies still cached), "
          "config maxima/warns (STAB-5 keepalive cap rejected, COR-9 dup-status "
          "warn, COR-0 tag-without-L2 warn), "
          "config-time rejects (cache_control bad-mode/duplicate, valid "
          "out-of-range code/bad time, require_header non-token/duplicate, "
          "redis DSN bad db, redis db out-of-range cap both arms), "
          "autotune (v4-3: raises beta within band/off-by-default/"
          "insufficient-data/churn-disqualify)"
          + (", L2 write-through (P4), "
             "L2 negative memo (L13: skips the repeat GET, expires, "
             "coexists with min_uses, range-checked incl. 0=off, "
             "survives its full window, NOT armed by an L2 outage, "
             "min_uses counter survives uncacheable teardown), "
             "keepalive pool reuse (v15), "
             "malformed L2 blob rejected pre-L1 (STAB-4), "
             "L2 cross-instance fill (P2), "
             "L2-aware key purge (P6), expired-L1 consults L2 (P6), "
             "tag index add (v2c), tag purge both tiers (P4), "
             "COR-5 Redis variant-index purge (both tiers), "
             "multi-node dogpile lock (v4-2 SET NX PX), lock self-heal (v4-2), "
             "cold-miss cross-node single-flight (v10), "
             "?all=1 clears L2 (v4-2 SCAN+DEL), "
             "DSN SELECT-db preamble (v5)"
             if redis_port else "")
          + (", DSN AUTH+SELECT preamble (v5)" if redis_auth else "")
          + (", rediss:// TLS + verify (v5), TLS keepalive reuse (v15-2)"
             + (", per-profile keepalive no-starvation (v16)" if redis_port else "")
             if redis_tls else "")
          + (", memcached L2 (v13: write-through, cross-instance fill, "
             "key purge)" if memcached_port else "")
          + (", backend-inheritance (child redis over parent memcached)"
             if (memcached_port and redis_port) else "")
          + (", alloc-fault fails-closed, file-backed sendfile delegate "
             "never stores" if ng.fault_injection else ""))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise
