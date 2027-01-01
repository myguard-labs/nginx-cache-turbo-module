/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * http-cache-turbo — v1 vertical slice.
 *
 *   - ACCESS phase: hash the cache key, look it up in the L1 shm zone.
 *       * fresh hit          -> serve from shm, skip upstream
 *       * stale hit + dice   -> THIS request regenerates synchronously (goes to
 *                               origin, serves the fresh copy); concurrent
 *                               readers serve stale meanwhile
 *       * stale hit, no dice -> serve stale now; someone else regenerates
 *       * miss               -> let the request run, capture + store
 *   - header/body filters: capture the upstream response and store it.
 *
 * Single-flight is probabilistic (the SWR dice in swr.c), so the read path is
 * lock-free. See memory/nginx+angie/cache-turbo-module-design.md.
 */

#include "ngx_http_cache_turbo_module.h"
#include "ngx_http_cache_turbo_internal.h"
#include "ngx_http_cache_turbo_fetch.h"
#include "ngx_http_cache_turbo_crawl.h"

/* R5-1 (perf-microtier-hitpath): default-hide every symbol this TU defines
 * so a module-internal call becomes a direct call instead of a PLT-indirect
 * one (see ngx_http_cache_turbo_module.h for why this is a per-file pragma
 * rather than a global -fvisibility=hidden CFLAGS addition, and why a
 * header-only pragma does not work). Anything in this file that nginx's
 * dynamic-module loader must resolve by name gets an explicit
 * __attribute__((visibility("default"))) at its definition, overriding this
 * pragma (GCC: an explicit attribute always wins over the pragma). */
#pragma GCC visibility push(hidden)

#if (NGX_SSL)
#include <ngx_event_openssl.h>
#endif


/* The access/precontent handlers, the cold-miss single-flight machinery and
 * the blob-reference cleanups moved to ngx_http_cache_turbo_access.c
 * (MAINT-SPLIT step F). ngx_http_cache_turbo_init() below still pushes the two
 * handlers onto the PRECONTENT phase array; they and blob_cleanup are declared
 * in ngx_http_cache_turbo_internal.h. */

/* ngx_http_cache_turbo_serve, _add_header and _breaker_action are called from
 * access.c across the TU boundary and so are declared, non-static, in
 * ngx_http_cache_turbo_internal.h rather than here.
 *
 * P6/O4.3: the breaker's 503 path needs the shared small-body sender, which is
 * defined with the other response helpers far below. Declared non-static in
 * ngx_http_cache_turbo_module.h (shared with admin.c). */
ngx_uint_t ngx_http_cache_turbo_breaker_should_consult(
    ngx_http_cache_turbo_loc_conf_t *clcf);
static ngx_int_t ngx_http_cache_turbo_restore_response(ngx_http_request_t *r,
    u_char *copy, size_t len, ngx_uint_t stale, ngx_uint_t xcache,
    u_char **bodyp, size_t *body_lenp);
static ngx_int_t ngx_http_cache_turbo_restore_response_prologue(
    ngx_http_request_t *r, u_char *copy, size_t len, ngx_uint_t stale,
    ngx_http_cache_turbo_blob_hdr_t *bhp,
    ngx_http_cache_turbo_blob_href_t **refsp,
    ngx_http_cache_turbo_blob_href_t *refs_buf, ngx_uint_t refs_buf_cap,
    u_char **bodyp, size_t *body_lenp);
static ngx_int_t ngx_http_cache_turbo_restore_response_headers(
    ngx_http_request_t *r, ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_http_cache_turbo_blob_hdr_t *bh,
    ngx_http_cache_turbo_blob_href_t *refs,
    u_char **etagp, size_t *etag_lenp,
    u_char **lastmodp, size_t *lastmod_lenp);
static ngx_int_t ngx_http_cache_turbo_restore_response_finalize(
    ngx_http_request_t *r, ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_http_cache_turbo_blob_hdr_t *bh, ngx_uint_t stale,
    ngx_uint_t xcache, u_char *etag, size_t etag_len,
    u_char *lastmod, size_t lastmod_len, size_t *body_lenp);
/* Defined near serve_reason_str() at the tail of this file, beside the other
 * serve-reason vocabulary, but consumed by restore_response_finalize() above
 * it. */
static const char *ngx_http_cache_turbo_xcache_str(ngx_uint_t sr, size_t *len);
static ngx_uint_t ngx_http_cache_turbo_restore_alloc_fails(
    ngx_http_request_t *r);
/* ngx_http_cache_turbo_send_json declared non-static in
 * ngx_http_cache_turbo_module.h (shared with admin.c). */

static void *ngx_http_cache_turbo_create_srv_conf(ngx_conf_t *cf);
static void *ngx_http_cache_turbo_create_loc_conf(ngx_conf_t *cf);
/* ngx_http_cache_turbo_zone/_backend/_cache_control/_key/_valid_conf/_tag/
 * _require_header/_stale_mult/_min_uses/_breaker_open_conf/_scan_resistant/
 * _l2_negative_ttl/_keep_stale/_use_stale/_preset/_admin/_redis_build_ssl and
 * the ngx_http_cache_turbo(...) top-level directive, plus
 * _normalize_strip/_normalize_vary/_backend_prefix/_bypass_uri/
 * _bypass_stale_uri/_key_cookie_conf, moved to ngx_http_cache_turbo_conf.c
 * (MAINT-SPLIT step H). All are non-static now: ngx_http_cache_turbo_commands[]
 * below still references them as function pointers, so they are declared in
 * ngx_http_cache_turbo_internal.h. The response-policy boundary was moved
 * with the group and remains shared with filters.c. */
/* ngx_http_cache_turbo_admin_handler now lives in admin.c; declared in
 * ngx_http_cache_turbo_module.h (non-static, core->handler assigns it below). */
/* ngx_http_cache_turbo_warm_one declared non-static in
 * ngx_http_cache_turbo_module.h (shared with admin.c's warm dispatch). */
/* ngx_http_cache_turbo_tagpurge_t now lives in ngx_http_cache_turbo_module.h
 * (shared with admin.c); reused for the COR-5 variant-index purge and for the
 * admin tag-purge path. ngx_http_cache_turbo_purge_request and
 * ngx_http_cache_turbo_tag_purge_complete moved to
 * ngx_http_cache_turbo_purge.c (MAINT-SPLIT step G); both declared non-static
 * in ngx_http_cache_turbo_internal.h / ngx_http_cache_turbo_module.h
 * respectively (shared with access.c / admin.c). */
static ngx_int_t ngx_http_cache_turbo_add_variables(ngx_conf_t *cf);
static ngx_int_t ngx_http_cache_turbo_normalized_args_variable(
    ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data);
/* ngx_http_cache_turbo_vary_prepare/_vary_apply/_variant_hash/_marker_hash/
 * _marker_store/_variant_index_name/_classify_vary/_response_encoded now live
 * in ngx_http_cache_turbo_vary.c; declared non-static in
 * ngx_http_cache_turbo_internal.h (called from the access/header/body paths
 * above their old position in this file). */
/* AUD-HDR1: the single store/restore header gate. Declared here because
 * restore_response() (above its definition) is one of the two callers — the
 * point of the helper is that there is exactly ONE. */
static ngx_int_t ngx_http_cache_turbo_init(ngx_conf_t *cf);




/*
 * Preset bands (v3-2). Indexed by NGX_HTTP_CACHE_TURBO_PRESET_* (1-based; slot 0
 * is a never-used placeholder so an UNSET/zero preset can't silently index a
 * real band). BALANCED equals the historical hardcoded merge fallbacks. Tune by
 * feel; the chosen values are documented in
 * memory/labs/nginx-cache-turbo-module/history.md.
 */
/* Fields: valid, beta, lock_ttl, stale_mult, beta_min, beta_max, min_uses.
 * beta_min/beta_max are the v4-3 autotune clamp window for the preset (×1000);
 * the autotune verdict is re-clamped to them so a conservative location never
 * tunes as hot as aggressive (see history.md v4-3). Centres match the static
 * beta; bands subset global [500,3000] with overlapping edges.
 *
 * min_uses (H3c): cold misses required before a key is stored. 1 = store on the
 * first miss. ONLY AGGRESSIVE raises it to 2, deliberately: the gate trades one
 * extra origin fetch per genuine repeat key for never spending a response blob
 * on a one-hit-wonder URL, which is the bargain an operator asking for max
 * hit-rate on a long-tail site wants. Every other band — including BALANCED,
 * the default — stays 1, so the default preset's caching behaviour is unchanged
 * (a key is stored on its first request, as it always has been). Note a counter
 * node still costs a full node_t: min_uses 2 saves the BLOB on one-hit keys, not
 * the node, so raising it on a normal-cardinality site is a pure origin-load
 * increase with no offsetting saving. See history.md H3c. */
const ngx_http_cache_turbo_band_t  ngx_http_cache_turbo_bands[] = {
    /* [0] unused placeholder        */ {   0,    0,  0, 0,    0,    0, 0 },
    /* [1] CONSERVATIVE: correctness */ {  30,  500, 10, 2,  500, 1000, 1 },
    /* [2] BALANCED: current defaults*/ {  60, 1000,  5, 4,  500, 2000, 1 },
    /* [3] AGGRESSIVE: max hit-rate  */ { 300, 3000,  3, 8, 1000, 3000, 2 },
    /* [4] MICRO: 1s microcaching    */ {   1, 1000,  1, 2,  500, 2000, 1 },
};


static ngx_conf_enum_t  ngx_http_cache_turbo_vary_language_enum[] = {
    { ngx_string("tag"), NGX_HTTP_CACHE_TURBO_LANG_TAG },
    { ngx_string("primary"), NGX_HTTP_CACHE_TURBO_LANG_PRIMARY },
    { ngx_null_string, 0 }
};


static ngx_command_t  ngx_http_cache_turbo_commands[] = {

    { ngx_string("cache_turbo_zone"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_2MORE,
      ngx_http_cache_turbo_zone,
      0,
      0,
      NULL },

    { ngx_string("cache_turbo_vhost"),
      NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_vhost,
      NGX_HTTP_SRV_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_backend_log_interval"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_backend_log_interval,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, backend_log_interval),
      NULL },

    { ngx_string("cache_turbo"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE12,
      ngx_http_cache_turbo,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_backend"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_1MORE,
      ngx_http_cache_turbo_backend,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_key"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_key,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_valid"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_1MORE,
      ngx_http_cache_turbo_valid_conf,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_beta"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_beta,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, beta_raw),
      NULL },

    { ngx_string("cache_turbo_max_size"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_max_size_conf,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, max_size),
      NULL },

    { ngx_string("cache_turbo_suppress_native"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, suppress_native),
      NULL },

    { ngx_string("cache_turbo_lock_ttl"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_lock_ttl_conf,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_stale_mult"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_stale_mult,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_preset"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_preset,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_autotune"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, autotune),
      NULL },

    { ngx_string("cache_turbo_cache_control"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_cache_control,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_auto_vary"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, auto_vary),
      NULL },

    { ngx_string("cache_turbo_vary_language"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_enum_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, vary_language),
      &ngx_http_cache_turbo_vary_language_enum },

    { ngx_string("cache_turbo_vary_ignore"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_1MORE,
      ngx_http_cache_turbo_vary_ignore,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_key_encoded_origin"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, key_encoded_origin),
      NULL },

    { ngx_string("cache_turbo_serve_authorized"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, serve_authorized),
      NULL },

    { ngx_string("cache_turbo_store_head"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, store_head),
      NULL },

    { ngx_string("cache_turbo_purge"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, purge),
      NULL },

    { ngx_string("cache_turbo_background_update"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, background_update),
      NULL },

    /* P3-7: zone-wide cap on concurrent background-refresh subrequests.
     * 0 = unlimited (default; see conf->background_update_max init and the
     * merge below for why 0 rather than a nonzero default was chosen). */
    { ngx_string("cache_turbo_background_update_max"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, background_update_max),
      NULL },

    /* P5-2-p0: ceiling on URLs warmed per admin warm request (?url=... or
     * ?url_file=...). Default 32 (unchanged behaviour); range-checked by
     * hand in ngx_http_cache_turbo_warm_max() -- a bare ngx_conf_set_num_slot
     * would accept 0 or a negative value and silently disable warming rather
     * than erroring, the same H5/scan_resistant_pct lesson. */
    { ngx_string("cache_turbo_warm_max"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_warm_max,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    /* HG-URLFILE-CONFINE: the directory ?url_file= is confined to. Unset
     * (default) refuses ?url_file= with 403; see
     * ngx_http_cache_turbo_warm_dir(). */
    { ngx_string("cache_turbo_warm_dir"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_warm_dir,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    /* WS-DIRECTIVES: sitemap warm-crawl settings. Parsed and validated
     * here; a URL host must be a literal server_name of the same server
     * block (SSRF guard, checked at merge time), a path is confined under
     * cache_turbo_warm_dir. See ngx_http_cache_turbo_warm_sitemap(). */
    { ngx_string("cache_turbo_warm_sitemap"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_warm_sitemap,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_warm_interval"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_warm_interval,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_warm_rate"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_warm_rate,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_lock"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, lock),
      NULL },

    { ngx_string("cache_turbo_lock_timeout"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_lock_timeout,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, lock_timeout),
      NULL },

    { ngx_string("cache_turbo_min_uses"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_min_uses,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_min_uses_window"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_min_uses_window,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_scan_resistant"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE12,
      ngx_http_cache_turbo_scan_resistant,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_l2_negative_ttl"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_l2_negative_ttl,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_vary_marker_revalidate"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_vary_marker_revalidate,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_keep_stale"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_keep_stale,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_use_stale"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_1MORE,
      ngx_http_cache_turbo_use_stale,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    /* O4.4: the circuit-breaker directives. Three independent ways to turn
     * the breaker off: this flag, `cache_turbo_breaker_threshold 0`, or
     * `cache_turbo_breaker_window 0` -- see
     * ngx_http_cache_turbo_breaker_should_consult(). Deliberately no
     * cache_turbo_breaker_probe directive: the probe lease is the internal
     * constant NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_LEASE, not operator-tunable
     * (see its header comment for why). */
    { ngx_string("cache_turbo_breaker"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, breaker_enable),
      NULL },

    { ngx_string("cache_turbo_breaker_threshold"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, breaker_threshold),
      NULL },

    { ngx_string("cache_turbo_breaker_window"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_sec_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, breaker_window),
      NULL },

    /* P5-5r: OPT-IN, default off -- see the field comment on
     * breaker_count_retries in the .h for why this remains opt-in. When
     * on, every proxy_next_upstream peer attempt that failed before the
     * final one also counts toward the breaker's failure run. */
    { ngx_string("cache_turbo_breaker_count_retries"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, breaker_count_retries),
      NULL },

    /* ⚠ NOT ngx_conf_set_sec_slot: 0 must be a hard config error here, not a
     * silent disable. See ngx_http_cache_turbo_breaker_open_conf() and the
     * O4.3-a note on the breaker_open field in the .h. */
    { ngx_string("cache_turbo_breaker_open"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_breaker_open_conf,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_breaker_retry_after"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_sec_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, breaker_retry_after),
      NULL },

    { ngx_string("cache_turbo_admin"),
      NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_admin,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_redis"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_cache_turbo_redis_conf,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_memcached"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_cache_turbo_memcached_conf,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_tag"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_tag,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_require_header"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_require_header,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_surrogate_key"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, surrogate_key),
      NULL },

    { ngx_string("cache_turbo_bypass"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_1MORE,
      ngx_http_set_predicate_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, bypass),
      NULL },

    { ngx_string("cache_turbo_no_store"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_1MORE,
      ngx_http_set_predicate_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, no_store),
      NULL },

    { ngx_string("cache_turbo_normalize_strip"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_1MORE,
      ngx_http_cache_turbo_normalize_strip,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_normalize_vary"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_1MORE,
      ngx_http_cache_turbo_normalize_vary,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    /* R3-1: cap on how many kept (post-strip) query params
     * $cache_turbo_normalized_args will sort. Above the cap normalization is
     * skipped and the raw arg string is keyed instead -- bounding the O(n^2)
     * insertion sort an unauthenticated request can trigger on the key path.
     * 0 = unlimited. ngx_conf_set_num_slot rejects non-numeric and negative
     * values ("invalid number") at config time. */
    { ngx_string("cache_turbo_normalize_max_args"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, normalize_max_args),
      NULL },

    { ngx_string("cache_turbo_bypass_uri"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_1MORE,
      ngx_http_cache_turbo_bypass_uri,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_bypass_stale_uri"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_1MORE,
      ngx_http_cache_turbo_bypass_stale_uri,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_backend_prefix"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_backend_prefix,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_key_cookie"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_1MORE,
      ngx_http_cache_turbo_key_cookie_conf,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("cache_turbo_ignore_set_cookie"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_1MORE,
      ngx_http_cache_turbo_ignore_set_cookie_conf,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    { ngx_string("cache_turbo_test_restore_alloc_fail"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, test_restore_alloc_fail),
      NULL },

    { ngx_string("cache_turbo_test_force_file_buf"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, test_force_file_buf),
      NULL },

    /* COR-5(b): arm the per-request variant-index drop. See the
     * test_varidx_fail field comment for why the trigger is a request header
     * and not "take Redis down". */
    { ngx_string("cache_turbo_test_varidx_fail"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, test_varidx_fail),
      NULL },

    { ngx_string("cache_turbo_test_store_fail"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, test_store_fail),
      NULL },

    /* P3-7: force warm_one()'s post-rebuild setup to fail (posted
     * subrequest, ctx already seeded, early NGX_ERROR return) so the
     * bg_inflight leak scenario is testable on demand. */
    { ngx_string("cache_turbo_test_warm_ctx_fail"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, test_warm_ctx_fail),
      NULL },

    /* GRIND-C6-READSCAN: force the ?all=1 SCAN-del walk's per-page UNLINK
     * to report NGX_ERROR, so the "UNLINK never launched" abandon-and-report-
     * INCOMPLETE branch is reachable without a real OOM/backoff. */
    { ngx_string("cache_turbo_test_scan_del_fail"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, test_scan_del_fail),
      NULL },

    /* STATS-SCRAPE-ORDER: land one key node creation between the stats
     * scrape's vhost and zone samples (see the loc_conf field comment). */
    { ngx_string("cache_turbo_test_stats_mid_create"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, test_stats_mid_create),
      NULL },

    /* AUD-SCAN1: lower the SCAN-del page cap so the "abandon the walk and
     * report INCOMPLETE" branch is reachable without a 268M-key keyspace. */
    { ngx_string("cache_turbo_test_scan_max_pages"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, test_scan_max_pages),
      NULL },

    /* S231-L2-SCANTIME: hold the worker at every SCAN page boundary so the
     * walk's wall-clock deadline check is reachable without depending on how
     * fast the runner is. The completion check returns before the deadline
     * check, so a walk that finishes never evaluates the deadline; this makes
     * a non-final page boundary outlive any deadline under test. Blocking
     * ngx_msleep for the same reason as the promote hold below. 0/unset =
     * no hold. */
    { ngx_string("cache_turbo_test_scan_page_hold_ms"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, test_scan_page_hold_ms),
      NULL },

    /* TODO-UNLINK-REPLY-WINDOW: hold the awaited per-page UNLINK before launch
     * so the SSCAN connection's read timeout elapses while the walk is
     * suspended. Set above the location's redis_timeout to prove the
     * suspension disarms that timer; without the disarm the timer fires into
     * read_sscan and tears the walk down under the in-flight UNLINK. */
    { ngx_string("cache_turbo_test_unlink_launch_hold_ms"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, test_unlink_launch_hold_ms),
      NULL },

    /* TODO-UNLINK-REPLY-WINDOW: send the tag purge's per-page UNLINK as an
     * unknown command so Redis answers `-ERR`. A launched-and-answered-but-
     * FAILED delete has no black-box trigger otherwise, and it is the exact
     * state the pre-fix code treated as success before SREMing away the only
     * pointer to the still-live objects. Awaited deletes only.
     *
     * The value is the 1-based ordinal of the first awaited delete to fail, so
     * N > 1 lets earlier pages complete and drives the walk through its
     * resume -> next-page transition before the failure. 0/unset = off. */
    { ngx_string("cache_turbo_test_unlink_reply_fail"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, test_unlink_reply_fail),
      NULL },

    /* AUD-L2-PROMOTE-RACE: the gap between the resumed L2-hit handler's own
     * (already-unlocked) L1 re-check and its store_if() call is pure CPU with
     * no I/O or yield point in between -- unreachable from a black-box HTTP
     * timing race. This blocks the CURRENT WORKER for up to N ms, right
     * before the promote call, so a test can land a concurrent write from a
     * DIFFERENT worker into that exact window. ngx_msleep is a plain
     * usleep(): it stalls only this worker's event loop, not the others, so
     * with >1 worker configured the concurrent write is unaffected. 0/unset
     * = no hold (production default; the directive does not exist outside
     * TEST_FAULTS builds at all). */
    { ngx_string("cache_turbo_test_l2_promote_hold_ms"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, test_l2_promote_hold_ms),
      NULL },
    NGX_HTTP_CACHE_TURBO_TEST_ALLOC_COMMANDS
    /* S231-SIE-MIDBODY: deterministically simulate an upstream that dies
     * AFTER headers were sent but BEFORE last_buf, so the pre-flush SIE
     * body rescue can be exercised without racing real connection teardown.
     * See the loc_conf field comment and the body filter rescue site. */
    { ngx_string("cache_turbo_test_midbody_abort"),
      NGX_HTTP_LOC_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_cache_turbo_loc_conf_t, test_midbody_abort),
      NULL },

    /* WS-FETCH: one loopback warm fetch from worker 0 at start; see
     * ngx_http_cache_turbo_fetch.c. */
    { ngx_string("cache_turbo_test_warm_fetch"),
      NGX_HTTP_SRV_CONF|NGX_CONF_1MORE,
      ngx_http_cache_turbo_test_warm_fetch,
      NGX_HTTP_SRV_CONF_OFFSET,
      0,
      NULL },
#endif

/* testkit probe. Guarded by the same macro as its implementation file: in a
 * shipping build ngx_http_cache_turbo_probe.c compiles to nothing, the symbol
 * does not exist, and neither does this entry -- so the directive is not merely
 * inert but unknown, and a conf naming it fails nginx's config test rather than
 * silently doing nothing. The macro is set only by nginx-module-testkit's
 * t/module/config (which appends -DNGX_TEST_HARNESS to the tree's global
 * CFLAGS), and ci/tools/testkit-stage.sh is that config's only caller here. */
#ifdef NGX_TEST_HARNESS

    { ngx_string("cache_turbo_probe"),
      NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_cache_turbo_probe,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

#endif

      ngx_null_command
};


/* The init module / init process / exit process slots live in
 * ngx_http_cache_turbo_crawl.c (WS-SCHEDULER): each runs the warm crawl
 * scheduler's step and chains to the existing per-file step
 * (shm_init_module, the TEST_FAULTS test fetch, blob.c's
 * ngx_http_cache_turbo_exit_process). */


static ngx_http_module_t  ngx_http_cache_turbo_module_ctx = {
    ngx_http_cache_turbo_add_variables,    /* preconfiguration */
    ngx_http_cache_turbo_init,             /* postconfiguration */

    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */

    ngx_http_cache_turbo_create_srv_conf, /* create server configuration */
    NULL,                                  /* merge server configuration */

    ngx_http_cache_turbo_create_loc_conf,  /* create location configuration */
    ngx_http_cache_turbo_merge_loc_conf    /* merge location configuration */
};


ngx_module_t  ngx_http_cache_turbo_module __attribute__((visibility("default"))) = {
    NGX_MODULE_V1,
    &ngx_http_cache_turbo_module_ctx,      /* module context */
    ngx_http_cache_turbo_commands,         /* module directives */
    NGX_HTTP_MODULE,                       /* module type */
    NULL,                                  /* init master */
    ngx_http_cache_turbo_init_module,      /* init module */
    ngx_http_cache_turbo_init_process,     /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
    ngx_http_cache_turbo_process_exit,     /* exit process */
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};



/*
 * Longest key-cookie VALUE folded verbatim. Every legitimate segment
 * fingerprint is far shorter: X-Magento-Vary is a base64'd hash, xf_style_id /
 * xf_language_id are small integers, ips4_theme and mybbtheme are theme ids.
 * A value past this length is not a fingerprint any application issued.
 */
#define NGX_HTTP_CACHE_TURBO_KEY_COOKIE_MAX       256

/*
 * Value-length field written for an over-long value. A real value can never
 * reach this, since it is capped at _MAX above, so the marker is unforgeable
 * from the request — the same property the length-prefixed framing relies on.
 */
#define NGX_HTTP_CACHE_TURBO_KEY_COOKIE_OVERSIZE  0xffffffffu


/*
 * One matched key cookie, queued for folding. Only the name/value POINTERS are
 * kept (name is either a preset's static C string or a config ngx_str_t, value
 * points into r->headers_in.cookie); nothing is copied here.
 */
typedef struct {
    ngx_str_t   name;
    ngx_str_t   val;
    uint32_t    vlen;
    uint32_t    vfield;
} ngx_http_cache_turbo_key_cookie_slot_t;


/*
 * Queue ONE matched key cookie for folding — no allocation, no copy, just an
 * array_push. Splitting "collect" from "append" (below) lets the caller size
 * ONE buffer for every fold up front instead of reallocating and re-copying
 * the whole growing key once per cookie (which was O(n^2) in the number of
 * folded cookies): every real deployment folds a handful, but a config or
 * preset list is not bounded, so the old per-cookie realloc was the thing that
 * scaled badly, not a byte count.
 */
static ngx_int_t
ngx_http_cache_turbo_key_cookie_queue(ngx_array_t *slots, ngx_str_t *name,
    ngx_str_t *val)
{
    ngx_http_cache_turbo_key_cookie_slot_t  *slot;

    /* The key framing stores the name length in four bytes. */
    if (name->len > UINT32_MAX) {
        return NGX_ERROR;
    }

    slot = ngx_array_push(slots);
    if (slot == NULL) {
        return NGX_ERROR;
    }

    slot->name = *name;
    slot->val = *val;
    return NGX_OK;
}


/*
 * Queue every cookie of the request that belongs to one of NAMES, in the order
 * of NAMES. All of them, not just the first: a cookie the key ignores is one
 * two different users can differ in while sharing an entry. NGX_ERROR when the
 * cookies could not be read: no key may be built then.
 */
static ngx_int_t
ngx_http_cache_turbo_key_cookies_queue(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx, ngx_array_t *names, ngx_array_t *slots)
{
    ngx_int_t                              rc;
    ngx_str_t                             *nm, name, val;
    ngx_uint_t                             i;
    ngx_http_cache_turbo_cookie_cursor_t   cur;

    if (names == NULL) {
        return NGX_OK;
    }

    nm = names->elts;

    for (i = 0; i < names->nelts; i++) {
        ngx_memzero(&cur, sizeof(cur));

        while ((rc = ngx_http_cache_turbo_cookie_lookup(r, ctx, &nm[i], &cur,
                                                        &name, &val))
               != 0)
        {
            if (rc == NGX_ERROR
                || ngx_http_cache_turbo_key_cookie_queue(slots, &name, &val)
                   != NGX_OK)
            {
                return NGX_ERROR;
            }
        }
    }

    return NGX_OK;
}


/*
 * Append ONE queued key cookie into the key buffer under construction, with
 * the unforgeable length-prefixed framing both the preset and the DIY path
 * use: 0x1f tag, then the name length and the value length as fixed 4-byte
 * fields, then the name and value bytes. See the call sites for why a length
 * prefix and not a delimiter (a delimiter would be forgeable from a request
 * header). Returns the buffer position after the appended entry.
 *
 * Folding is append-only, so one call per queued cookie yields a key that
 * depends on every one of them. Order is the caller's iteration order, which
 * is fixed by the preset table / the config, so the key is deterministic.
 *
 * A value longer than _KEY_COOKIE_MAX is NOT folded verbatim. All such values
 * collapse to ONE bucket, marked by the reserved _OVERSIZE length field and no
 * value bytes. That bucket is distinct from the absent-cookie (anonymous) key
 * and from every in-range value, so an over-long value can neither poison the
 * anonymous entry nor land on a legitimate segment's entry — the only requests
 * that share it are other over-long ones.
 *
 * WHAT THIS DOES AND DOES NOT FIX. It bounds the key size a single request can
 * force, and it collapses the over-long case to one entry. It does NOT bound
 * cardinality in general, and no length cap can: 256 bytes still spans 2^2048
 * values, so an attacker sending short random values mints an entry per request
 * exactly as before. That is a real exposure — it is finding 3's class (the
 * vbulletin bb_lastvisit timestamp) — and the controls for it are
 * cache_turbo_min_uses, which refuses to store a once-seen key at all, plus
 * max_size and LRU. The remaining shipped key cookies are all low-cardinality
 * by design, which is the property that makes them keyable in the first place;
 * a high-cardinality one gets DROPPED from the list rather than capped, which
 * is what happened to bb_lastvisit.
 *
 * The value is deliberately NOT hashed here and NOT charset-filtered. The whole
 * key is SHA-256'd into ctx->key_hash before it reaches L1 or the L2 wire
 * (SEC-2), so hashing a component adds nothing, and no raw byte of it is ever
 * transmitted or used as a memcached/Redis key — which is what a charset filter
 * would be protecting against. The framing above already makes arbitrary bytes
 * unambiguous.
 */
static size_t
ngx_http_cache_turbo_key_fold_size(ngx_http_request_t *r, ngx_str_t *name,
    ngx_str_t *val, ngx_http_cache_turbo_key_cookie_slot_t *slot)
{
    if (val->len > NGX_HTTP_CACHE_TURBO_KEY_COOKIE_MAX) {
        slot->vlen = 0;
        slot->vfield = NGX_HTTP_CACHE_TURBO_KEY_COOKIE_OVERSIZE;

        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "cache_turbo: key cookie \"%V\" value of %uz bytes "
                      "exceeds %d, folded as oversize",
                      name, val->len,
                      NGX_HTTP_CACHE_TURBO_KEY_COOKIE_MAX);

    } else {
        slot->vlen = (uint32_t) val->len;
        slot->vfield = (uint32_t) val->len;
    }

    return 1 + 4 + 4 + name->len + slot->vlen;
}


static u_char *
ngx_http_cache_turbo_key_fold_append(u_char *p, ngx_str_t *name,
    size_t vlen, uint32_t vfield, ngx_str_t *val)
{
    *p++ = '\x1f';
    ngx_http_cache_turbo_put_u32(p, (uint32_t) name->len);
    p += 4;
    ngx_http_cache_turbo_put_u32(p, vfield);
    p += 4;
    p = ngx_cpymem(p, name->data, name->len);
    if (vlen) {
        p = ngx_cpymem(p, val->data, vlen);
    }

    return p;
}


/*
 * Fold every QUEUED key cookie into ctx->cache_key in ONE pass: size every
 * entry first (this also resolves the oversize/vfield decision once per
 * cookie, before any byte is written), allocate a single buffer sized for the
 * base key plus all of them, then append the base key and every entry in
 * order. Replaces the previous per-cookie realloc-and-copy-the-whole-prefix,
 * which re-copied the growing key on every fold call (O(n^2) in the number of
 * folded cookies) — this is the SAME bytes in the SAME order, just written
 * once instead of n times.
 */
static ngx_int_t
ngx_http_cache_turbo_key_fold_all(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx, ngx_array_t *slots)
{
    ngx_http_cache_turbo_key_cookie_slot_t  *s = slots->elts;
    size_t                                   klen = ctx->cache_key.len;
    u_char                                  *k, *p;
    ngx_uint_t                               i;

    if (slots->nelts == 0) {
        return NGX_OK;
    }

    for (i = 0; i < slots->nelts; i++) {
        klen += ngx_http_cache_turbo_key_fold_size(r, &s[i].name, &s[i].val,
                                                    &s[i]);
    }

    k = ngx_pnalloc(r->pool, klen);
    if (k == NULL) {
        return NGX_ERROR;
    }

    p = ngx_cpymem(k, ctx->cache_key.data, ctx->cache_key.len);

    for (i = 0; i < slots->nelts; i++) {
        p = ngx_http_cache_turbo_key_fold_append(p, &s[i].name, s[i].vlen,
                                                  s[i].vfield, &s[i].val);
    }

    ctx->cache_key.data = k;
    ctx->cache_key.len = klen;

    return NGX_OK;
}


/*
 * 0x1f is the module's own framing byte. It opens a folded key cookie (tag plus
 * a 4-byte name length, below) and every suffix vary.c hashes after the base
 * key: "gen=" (variants), "varymark" (the vary marker) and "varidx" (the
 * variant index); "err=" (below) opens the key of a page shown after a refusal.
 * A key built from a decoded variable can hold that byte too: a client writes
 * %1F in the path and $uri carries it raw. Left alone, such a base key could
 * spell out the variant, marker or cookie-folded key of another page.
 *
 * So a 0x1f in the key text is written as 0x1f followed by four more. Read as a
 * fold, that is a cookie name of 0x1f1f1f1f bytes in either byte order; nginx
 * caps a configuration token at 4096, so no fold produces it, and it is not the
 * start of a suffix either. Doubling the byte would be shorter but not enough:
 * the tag of a fold with a 31-byte cookie name is followed by 0x1f as well.
 *
 * One form stays as it is: 0x1f before "ae=" or "dev=", which is how
 * $cache_turbo_normalized_args appends its cache_turbo_normalize_vary buckets.
 * No fold or base-key suffix starts that way, so it is not ambiguous, and
 * escaping it would drop every stored entry of those sites on upgrade.
 *
 * An escaped key also gets a mark in front: NUL "esc=". Releases without the
 * escape hashed the key text as it was, and a path with five %1F is, unescaped,
 * the same bytes as the escaped form of a path with one. The entries they left
 * in a shared L2 must not answer for another path. No client can put a NUL into
 * a path, an argument or a header, so no such text starts with the mark.
 *
 * The result can be read back in only one way, so different key texts stay
 * different, and a key without the byte is returned untouched (same digest, no
 * allocation). key->data may be shared configuration memory: never written.
 */
#define NGX_HTTP_CACHE_TURBO_KEY_ESC      0x1f
#define NGX_HTTP_CACHE_TURBO_KEY_ESC_LEN  5
#define NGX_HTTP_CACHE_TURBO_KEY_ESC_MARK      "\0" "esc="
#define NGX_HTTP_CACHE_TURBO_KEY_ESC_MARK_LEN  5


/* p is the byte after a 0x1f in the key text. */
static ngx_inline ngx_uint_t
ngx_http_cache_turbo_key_esc_needed(u_char *p, u_char *last)
{
    if (last - p >= 3 && ngx_memcmp(p, "ae=", 3) == 0) {
        return 0;
    }

    return !(last - p >= 4 && ngx_memcmp(p, "dev=", 4) == 0);
}


ngx_int_t
ngx_http_cache_turbo_key_escape(ngx_pool_t *pool, ngx_str_t *key)
{
    size_t   n;
    u_char  *k, *last, *p, *w;

    if (key->len == 0) {
        return NGX_OK;
    }

    last = key->data + key->len;
    n = 0;

    for (p = key->data;
         (p = memchr(p, NGX_HTTP_CACHE_TURBO_KEY_ESC,
                     (size_t) (last - p))) != NULL;
         /* void */ )
    {
        p++;
        n += ngx_http_cache_turbo_key_esc_needed(p, last);
    }

    if (n == 0) {
        return NGX_OK;
    }

    k = ngx_pnalloc(pool, NGX_HTTP_CACHE_TURBO_KEY_ESC_MARK_LEN + key->len
                          + n * (NGX_HTTP_CACHE_TURBO_KEY_ESC_LEN - 1));
    if (k == NULL) {
        return NGX_ERROR;
    }

    w = ngx_cpymem(k, NGX_HTTP_CACHE_TURBO_KEY_ESC_MARK,
                   NGX_HTTP_CACHE_TURBO_KEY_ESC_MARK_LEN);

    for (p = key->data; p < last; /* void */ ) {
        *w++ = *p;

        if (*p++ == NGX_HTTP_CACHE_TURBO_KEY_ESC
            && ngx_http_cache_turbo_key_esc_needed(p, last))
        {
            ngx_memset(w, NGX_HTTP_CACHE_TURBO_KEY_ESC,
                       NGX_HTTP_CACHE_TURBO_KEY_ESC_LEN - 1);
            w += NGX_HTTP_CACHE_TURBO_KEY_ESC_LEN - 1;
        }
    }

    key->data = k;
    key->len = (size_t) (w - k);

    return NGX_OK;
}


/*
 * Give the page shown after a refusal a key of its own: the key of the URL, then
 * 0x1f "err=" and the location, URI and arguments the page comes from, each ended
 * by NUL (which none of them can hold) and escaped like the key text. No fold and
 * no other suffix starts that way, so no request can spell this key out.
 */
#define NGX_HTTP_CACHE_TURBO_KEY_ERR      "\x1f" "err="
#define NGX_HTTP_CACHE_TURBO_KEY_ERR_LEN                                      \
    (sizeof(NGX_HTTP_CACHE_TURBO_KEY_ERR) - 1)


static ngx_int_t
ngx_http_cache_turbo_key_refused(ngx_http_request_t *r, ngx_str_t *key)
{
    u_char                    *p;
    ngx_str_t                  page, text, *part[3];
    ngx_uint_t                 i;
    ngx_http_core_loc_conf_t  *clcf;

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_core_module);

    part[0] = &clcf->name;
    part[1] = &r->uri;
    part[2] = &r->args;

    page.len = clcf->name.len + r->uri.len + r->args.len + 3;
    page.data = ngx_pnalloc(r->pool, page.len);
    if (page.data == NULL) {
        return NGX_ERROR;
    }

    p = page.data;

    for (i = 0; i < 3; i++) {
        if (part[i]->len) {         /* else data may be NULL */
            p = ngx_cpymem(p, part[i]->data, part[i]->len);
        }

        *p++ = '\0';
    }

    if (ngx_http_cache_turbo_key_escape(r->pool, &page) != NGX_OK) {
        return NGX_ERROR;
    }

    text.len = key->len + NGX_HTTP_CACHE_TURBO_KEY_ERR_LEN + page.len;
    text.data = ngx_pnalloc(r->pool, text.len);
    if (text.data == NULL) {
        return NGX_ERROR;
    }

    p = text.data;

    if (key->len) {
        p = ngx_cpymem(p, key->data, key->len);
    }

    p = ngx_cpymem(p, NGX_HTTP_CACHE_TURBO_KEY_ERR,
                   NGX_HTTP_CACHE_TURBO_KEY_ERR_LEN);
    ngx_memcpy(p, page.data, page.len);

    *key = text;

    return NGX_OK;
}


/* Build the cache key string and its hash into the request ctx. */
ngx_int_t
ngx_http_cache_turbo_build_key(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_ctx_t *ctx)
{
    if (clcf->key) {
        if (ngx_http_complex_value(r, clcf->key, &ctx->cache_key) != NGX_OK) {
            return NGX_ERROR;
        }
    } else {
        /*
         * Default key: Host + request URI. The Host MUST be in the key — without
         * it, two server blocks that share one zone collide (cross-vhost cache
         * poisoning). r->headers_in.server is the validated Host (or matched
         * server_name); r->unparsed_uri carries the path + raw query string.
         */
        u_char     *k, *p;
        ngx_str_t   host = r->headers_in.server;
        size_t      klen = host.len + r->unparsed_uri.len;

        k = ngx_pnalloc(r->pool, klen ? klen : 1);
        if (k == NULL) {
            return NGX_ERROR;
        }
        /* host.data is NULL for HTTP/1.0 without Host: memcpy(NULL, 0) is UB */
        p = k;
        if (host.len) {
            p = ngx_cpymem(p, host.data, host.len);
        }
        if (r->unparsed_uri.len) {
            ngx_memcpy(p, r->unparsed_uri.data, r->unparsed_uri.len);
        }
        ctx->cache_key.data = k;
        ctx->cache_key.len = klen;
    }

    /* Both arms: current cores refuse control bytes in the request line and in
     * Host, but nothing here should depend on that. */
    if (ngx_http_cache_turbo_key_escape(r->pool, &ctx->cache_key) != NGX_OK) {
        return NGX_ERROR;
    }

    if (ngx_http_cache_turbo_refused(r)
        && ngx_http_cache_turbo_key_refused(r, &ctx->cache_key) != NGX_OK)
    {
        return NGX_ERROR;
    }

    /*
     * Preset key cookies (tier 3): fold the VALUE of a preset's key cookie into
     * the key, so segment variants (Magento's customer group / currency / store
     * view) get their own entries instead of bypassing. Absent cookie => key
     * unchanged, i.e. the plain anonymous entry, which is what the application
     * itself assumes (Magento emits no cookie for an all-default context).
     *
     * The framing is LENGTH-PREFIXED, not delimited: a 0x1f tag byte, then the
     * name length and value length as fixed 4-byte fields, then the name and
     * value bytes. Length-prefixing makes the fold UNAMBIGUOUS regardless of the
     * bytes involved — no separator exists that a cookie value or the base key
     * could contain to splice into a neighbouring field, so no (base, name,
     * value) triple can serialize to another triple's bytes. This matters
     * because the base key can be an operator-configured complex value
     * (cache_turbo_key) that folds in a raw request header, and nginx permits
     * 0x1f inside header field values (only SP/CR/LF/NUL are special in
     * ngx_http_parse_header_line) — so a plain delimiter WOULD be forgeable from
     * the request. The 4-byte lengths are memcpy'd, not text, so they are not
     * confusable with content either. Where the base key ends is settled by
     * the escape above. Including the name keeps two presets'
     * key cookies from ever producing the same fold from different cookies.
     */
    {
    ngx_array_t  slots;

    /* Guard the unconditional pool allocation: slots is only needed if either
     * a backend preset has key_cookies OR DIY cache_turbo_key_cookie is
     * configured. The common case (no presets, no key_cookies) skips the 4-slot
     * allocation per request by zero-initializing the struct instead — the fold
     * loop below (ngx_http_cache_turbo_key_fold_all) checks nelts == 0 and
     * returns early. */
    ngx_memzero(&slots, sizeof(slots));

    if (clcf->backend_key_cookies != 0 ||
        (clcf->key_cookies != NULL && clcf->key_cookies != NGX_CONF_UNSET_PTR))
    {
        /* Small typical case (0-2 folded cookies): a 4-element inline pool
         * allocation covers it without a second array_push growth. */
        if (ngx_array_init(&slots, r->pool, 4,
                            sizeof(ngx_http_cache_turbo_key_cookie_slot_t))
            != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

    if (clcf->backend_key_cookies != 0
        && ngx_http_cache_turbo_key_cookies_queue(r, ctx,
                                                  clcf->auto_key_cookies,
                                                  &slots)
           != NGX_OK)
    {
        return NGX_ERROR;
    }

    /*
     * DIY key cookies (cache_turbo_key_cookie): the same tier-3 value-keying as
     * a preset key cookie, for an app we ship no preset for. Each configured
     * cookie's VALUE is folded into the key with the IDENTICAL unforgeable
     * length-prefixed framing (0x1f tag + 4B namelen + 4B vallen + name +
     * value) — see the preset block above for why length-prefixing (not a
     * delimiter) is required. Cookies are folded in config order, which is
     * stable, so the key is deterministic. ALL Cookie headers are scanned (an
     * attacker must not be able to hide the real cookie in a second header and
     * pick the bucket). A cookie PHP reads under the configured name although
     * it is spelled in another way is folded under its own spelling, so it can
     * never select or fill the entry of the exact name. An absent cookie leaves the key unchanged
     * (the anonymous entry), matching the preset semantics.
     *
     * SAFETY: like the presets, this DEPENDS on the Set-Cookie store floor in
     * ngx_http_cache_turbo_response_policy() to refuse the transition race
     * (request without the cookie keys to the anon entry, the response then
     * SETS the cookie -> storing under the anon key would poison it). The floor
     * is unconditional for THIS location by construction: P5-8's
     * cache_turbo_ignore_set_cookie relax is hard-vetoed whenever key_cookies
     * is non-empty, precisely so this dependency cannot be configured away.
     * Do not weaken that veto.
     */
    if (clcf->key_cookies != NGX_CONF_UNSET_PTR
        && ngx_http_cache_turbo_key_cookies_queue(r, ctx, clcf->key_cookies,
                                                  &slots)
           != NGX_OK)
    {
        return NGX_ERROR;
    }

    /* Fold every queued cookie in ONE pass: size all of them, allocate a
     * single buffer sized for the base key plus every entry, then append —
     * instead of the previous realloc-and-copy-the-whole-prefix per cookie. */
    if (ngx_http_cache_turbo_key_fold_all(r, ctx, &slots) != NGX_OK) {
        return NGX_ERROR;
    }
    ctx->keyed_cookie = slots.nelts != 0;
    }

    /*
     * key_hash is a 32-byte slot filled with a 256-bit digest (SEC-2): the
     * redis hex key/lockkey encode the full slot, so the on-wire layout is
     * stable and the whole 256 bits are the collision guard (was MD5 in the low
     * 16 with the high 16 zeroed = effectively 128-bit). ctx is pcalloc'd, but
     * the digest fills all 32 bytes regardless.
     */
    if (ngx_http_cache_turbo_digest(ctx->cache_key.data, ctx->cache_key.len,
                                    ctx->key_hash) != NGX_OK)
    {
        return NGX_ERROR;
    }

    ctx->key_ready = 1;
    return NGX_OK;
}


/*
 * Resolve the beta the SWR dice should use for this request. With autotune off
 * (default) it is the static preset/explicit effective beta. With autotune on and
 * a live verdict published (z->sh->autotuned_beta > 0), it is that verdict
 * re-clamped to THIS location's preset band — so a conservative location can't be
 * autotuned as hot as an aggressive one even though they may share a zone and
 * thus a single global verdict. No verdict yet → fall back to the static beta.
 */
ngx_int_t
ngx_http_cache_turbo_effective_beta(ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_http_cache_turbo_zone_t *z)
{
    ngx_int_t                           ab, p;
    const ngx_http_cache_turbo_band_t  *band;

    if (!clcf->autotune) {
        return clcf->beta;
    }

    ab = (ngx_int_t) ngx_http_cache_turbo_zone_sh(z)->autotuned_beta;
    if (ab <= 0) {
        return clcf->beta;
    }

    p = ngx_http_cache_turbo_selected_preset(clcf);
    band = &ngx_http_cache_turbo_bands[p];

    if (ab < band->beta_min) {
        ab = band->beta_min;

    } else if (ab > band->beta_max) {
        ab = band->beta_max;
    }

    return ab;
}


/*
 * v4-4: resolve the load factor (×1000) the request path uses to widen the
 * serveable stale window and the single-flight lock_ttl under sustained backend
 * load. Baseline AT_LOAD_BASE (1000 = no widening) when autotune is off, no
 * verdict is published yet, or the last window was not under load. Unlike beta
 * this is NOT re-clamped to the location's preset band — it is a zone-global
 * load signal, not a per-location eagerness dial — but it is hard-capped at
 * AT_LOAD_MAX so a pathological cost can never extend stale/lock past ≤4×.
 */
ngx_int_t
ngx_http_cache_turbo_effective_load(ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_http_cache_turbo_zone_t *z)
{
    ngx_int_t  ld;

    if (!clcf->autotune) {
        return NGX_HTTP_CACHE_TURBO_AT_LOAD_BASE;
    }

    ld = (ngx_int_t) ngx_http_cache_turbo_zone_sh(z)->autotuned_load;
    if (ld <= NGX_HTTP_CACHE_TURBO_AT_LOAD_BASE) {
        return NGX_HTTP_CACHE_TURBO_AT_LOAD_BASE;
    }
    if (ld > NGX_HTTP_CACHE_TURBO_AT_LOAD_MAX) {
        ld = NGX_HTTP_CACHE_TURBO_AT_LOAD_MAX;
    }
    return ld;
}


/*
 * Fresh TTL (seconds) to cache a response with this status, or -1 if the status
 * is not cacheable here (v6). 200 always caches at clcf->valid; any other status
 * caches only if a `cache_turbo_valid <code> <time>` rule named it. A configured
 * "forever" (`cache_turbo_valid 0`) is already resolved to FOREVER_TTL at parse
 * time, so this never returns 0; the not-cacheable sentinel is -1. An origin's
 * zero lifetime is refused by response_policy(), and by body_filter_windows()
 * when Expires passes while the body arrives.
 */
time_t
ngx_http_cache_turbo_status_ttl(ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_uint_t status)
{
    ngx_http_cache_turbo_valid_t  *v;
    ngx_uint_t                     lo, hi, mid;

    /* Never cache 206 Partial Content: the cache key does not include the Range,
     * so a stored partial would be served for a different (or full) range. Refuse
     * even if an operator listed 206 in cache_turbo_valid. */
    if (status == NGX_HTTP_PARTIAL_CONTENT) {
        return -1;
    }

    if (status == NGX_HTTP_OK) {
        return clcf->valid;
    }

    if (clcf->valid_status != NULL) {
        v = clcf->valid_status->elts;
        lo = 0;
        hi = clcf->valid_status->nelts;

        while (lo < hi) {
            mid = lo + (hi - lo) / 2;

            if (v[mid].status == status) {
                return v[mid].valid;
            }

            if (v[mid].status < status) {
                lo = mid + 1;

            } else {
                hi = mid;
            }
        }
    }

    return -1;
}


/*
 * Locate the next Cache-Control directive matching `name` in [*cursor,last),
 * advancing *cursor past the inspected token. A comma or a semicolon (a common
 * origin mistake) separates tokens only outside a quoted-string; quoted-pairs escape the following byte. An
 * unbalanced quote therefore consumes the rest of the field instead of
 * activating directive-looking fragments inside malformed quoted text.
 *
 * Each token is "<name>" or "<name>=<value>" with optional surrounding LWS.
 * Returns a pointer to the value (after '=') with *vlen set when the directive
 * is present with a value, the token start with *vlen == 0 when present bare,
 * or NULL when absent. When `valued` is non-NULL, it distinguishes a bare
 * directive from an empty valued one. A full-token match (not a substring) is
 * what keeps `s-maxage` from matching inside `max-age` parsing.
 */
static u_char *
ngx_http_cache_turbo_cc_token(u_char **cursor, u_char *last, const char *name,
    size_t nlen, size_t *vlen, ngx_int_t *valued)
{
    u_char     *s = *cursor, *tok, *e, *eq;
    size_t      tn;
    ngx_uint_t  quoted, escaped;

    while (s < last) {
        while (s < last
               && (*s == ' ' || *s == '\t' || *s == ',' || *s == ';'))
        {
            s++;
        }
        tok = s;
        quoted = 0;
        escaped = 0;
        while (s < last) {
            if (quoted) {
                if (escaped) {
                    escaped = 0;
                } else if (*s == '\\') {
                    escaped = 1;
                } else if (*s == '"') {
                    quoted = 0;
                }
            } else if (*s == '"') {
                quoted = 1;
            } else if (*s == ',' || *s == ';') {
                break;
            }
            s++;
        }
        e = s;                                  /* [tok, e) is one token */
        *cursor = s < last ? s + 1 : last;
        while (e > tok && (e[-1] == ' ' || e[-1] == '\t')) {
            e--;                                /* right-trim LWS */
        }

        eq = ngx_strlchr(tok, e, '=');
        tn = eq ? (size_t) (eq - tok) : (size_t) (e - tok);

        if (tn == nlen && ngx_strncasecmp(tok, (u_char *) name, nlen) == 0) {
            if (eq) {
                if (valued != NULL) {
                    *valued = 1;
                }
                *vlen = (size_t) (e - (eq + 1));
                return eq + 1;
            }
            if (valued != NULL) {
                *valued = 0;
            }
            *vlen = 0;
            return tok;
        }
    }

    return NULL;
}


/* True if the named Cache-Control directive is present (bare or with a value),
 * full-token match. */
static ngx_int_t
ngx_http_cache_turbo_cc_has(u_char *v, u_char *last, const char *name,
    size_t nlen)
{
    u_char  *cursor = v;
    size_t  vlen;

    return ngx_http_cache_turbo_cc_token(&cursor, last, name, nlen, &vlen,
                                         NULL) != NULL;
}


/* Parse one delta-seconds value. RFC 9111 permits recipients to accept the
 * historical quoted form as well as the preferred bare form. The value must be
 * fully consumed: signs, whitespace, escapes and digit-prefixed junk are not a
 * delta. The time_t cutoff follows ngx_atotm(); overflow saturates instead of
 * returning NGX_ERROR (which is also our "absent" sentinel). */
static time_t
ngx_http_cache_turbo_cc_parse_delta(u_char *p, size_t len)
{
    time_t      n = 0, cutoff, cutlim;
    ngx_uint_t  d;
    u_char     *last;

    if (len >= 2 && p[0] == '"' && p[len - 1] == '"') {
        p++;
        len -= 2;
    }
    if (len == 0) {
        return -1;
    }

    cutoff = NGX_MAX_TIME_T_VALUE / 10;
    cutlim = NGX_MAX_TIME_T_VALUE % 10;

    last = p + len;
    for (/* void */; p < last; p++) {
        if (*p < '0' || *p > '9') {
            return -1;
        }
        d = (ngx_uint_t) (*p - '0');
        if (n >= cutoff && (n > cutoff || (time_t) d > cutlim))
        {
            n = NGX_MAX_TIME_T_VALUE;
            continue;
        }
        n = n * 10 + (time_t) d;
    }

    return n;
}


/* Parse the integer delta-seconds of a Cache-Control "<name>=N" directive in
 * [p,last). Returns -1 if the directive is absent or carries no valid value.
 * `name` is the bare directive (e.g. "max-age"), NOT including the '='. */
static time_t
ngx_http_cache_turbo_cc_delta(u_char *p, u_char *last, const char *name,
    size_t nlen)
{
    u_char  *q, *cursor = p;
    size_t   vlen;

    q = ngx_http_cache_turbo_cc_token(&cursor, last, name, nlen, &vlen, NULL);
    if (q == NULL || vlen == 0) {
        return -1;
    }
    return ngx_http_cache_turbo_cc_parse_delta(q, vlen);
}


/*
 * P4: resolve the request Cache-Control and Pragma header values ONCE with a
 * single walk of the request header list, caching them in the ctx. nginx does
 * NOT pre-parse request Cache-Control into a discrete headers_in field (it does
 * for cookies, not for CC), so the four RFC-1 predicates below used to each call
 * header_find and re-walk the whole list — five full scans per hit. This folds
 * them to one. Cache-Control is a combinable field (RFC 9110 §5.3), so every
 * field-line contributes its restrictive boolean and numeric directives;
 * req_cc retains the first line for compatibility/debugging. ctx->req_cc /
 * ctx->req_pragma carry data == NULL when absent. Idempotent via
 * req_cc_resolved.
 */
static void
ngx_http_cache_turbo_resolve_req_cc(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx)
{
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;
    ngx_uint_t        i;

    if (ctx->req_cc_resolved) {
        return;
    }
    ngx_str_null(&ctx->req_cc);
    ngx_str_null(&ctx->req_pragma);
    ctx->req_max_age = -1;
    ctx->req_min_fresh = -1;
    ctx->req_max_stale = -1;
    ctx->req_cc_resolved = 1;

    /* One traversal of the request header list. Cache-Control field-lines are
     * combinable, so merge restrictive directives from every line while
     * retaining the first raw value for compatibility/debugging. */
    part = &r->headers_in.headers.part;
    h = part->elts;

    for (i = 0; /* void */ ; i++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }
        if (h[i].hash == 0) {
            continue;
        }
        if (h[i].key.len == sizeof("Cache-Control") - 1
            && ngx_strncasecmp(h[i].key.data, (u_char *) "Cache-Control",
                               sizeof("Cache-Control") - 1) == 0)
        {
            u_char  *v = h[i].value.data;
            u_char  *e = v + h[i].value.len;
            u_char  *q, *cursor;
            size_t   vlen;
            ngx_int_t valued;
            time_t   d;

            if (ctx->req_cc.data == NULL) {
                ctx->req_cc = h[i].value;
            }
            if (ngx_http_cache_turbo_cc_has(v, e, "no-cache",
                    sizeof("no-cache") - 1))
            {
                ctx->req_no_cache = 1;
            }
            if (ngx_http_cache_turbo_cc_has(v, e, "no-store",
                    sizeof("no-store") - 1))
            {
                ctx->req_no_store = 1;
            }
            if (ngx_http_cache_turbo_cc_has(v, e, "only-if-cached",
                    sizeof("only-if-cached") - 1))
            {
                ctx->req_only_if_cached = 1;
            }

            cursor = v;
            while ((q = ngx_http_cache_turbo_cc_token(&cursor, e, "max-age",
                        sizeof("max-age") - 1, &vlen, &valued)) != NULL)
            {
                d = valued
                    ? ngx_http_cache_turbo_cc_parse_delta(q, vlen) : -1;
                if (d >= 0
                    && (ctx->req_max_age < 0 || d < ctx->req_max_age))
                {
                    ctx->req_max_age = d;
                    ctx->has_req_bounds = 1;
                }
            }

            cursor = v;
            while ((q = ngx_http_cache_turbo_cc_token(&cursor, e, "min-fresh",
                        sizeof("min-fresh") - 1, &vlen, &valued)) != NULL)
            {
                d = valued
                    ? ngx_http_cache_turbo_cc_parse_delta(q, vlen) : -1;
                if (d >= 0 && d > ctx->req_min_fresh) {
                    ctx->req_min_fresh = d;
                    ctx->has_req_bounds = 1;
                }
            }

            cursor = v;
            while ((q = ngx_http_cache_turbo_cc_token(&cursor, e, "max-stale",
                        sizeof("max-stale") - 1, &vlen, &valued)) != NULL)
            {
                ctx->req_max_stale_set = 1;
                ctx->has_req_bounds = 1;
                if (!valued) {
                    if (ctx->req_max_stale < 0) {
                        ctx->req_max_stale_any = 1;
                    }
                    continue;
                }
                d = ngx_http_cache_turbo_cc_parse_delta(q, vlen);
                if (d >= 0) {
                    if (ctx->req_max_stale < 0 || d < ctx->req_max_stale) {
                        ctx->req_max_stale = d;
                    }
                    ctx->req_max_stale_any = 0;
                }
                /* A malformed valued directive grants no stale tolerance.
                 * Keep any valid bare or numeric directive elsewhere in the
                 * combined field; otherwise max_stale_set + the -1 sentinel
                 * makes req_serve_verdict() fail closed for stale content. */
            }
        } else if (ctx->req_pragma.data == NULL
            && h[i].key.len == sizeof("Pragma") - 1
            && ngx_strncasecmp(h[i].key.data, (u_char *) "Pragma",
                               sizeof("Pragma") - 1) == 0)
        {
            ctx->req_pragma = h[i].value;
        }
    }
}


/*
 * RFC 9111 §5.2.1.4 / §5.2.1.1: a request Cache-Control: no-cache (or the
 * legacy Pragma: no-cache), or a request max-age=0, means "do not reuse a
 * stored response without successful validation". max-age=0 is what browsers
 * send on a force-refresh (Ctrl-Shift-R), so honouring it is the dominant case.
 * We have no upstream validation channel for a cache hit, so the conservative-
 * correct behaviour is to skip the cache lookup and go to the origin (the fresh
 * response is still stored, refreshing the entry). max-age=N>0 / min-fresh /
 * max-stale are NOT honoured here — they need an entry-serve restructure that
 * collides with the cold-miss claim race (see audit RFC-1). Reads the CC/Pragma
 * values resolved once by resolve_req_cc(); the headers are rare so first-match
 * is fine.
 */
ngx_int_t
ngx_http_cache_turbo_request_revalidate(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx)
{
    ngx_http_cache_turbo_resolve_req_cc(r, ctx);

    if (ctx->req_no_cache || ctx->req_max_age == 0) {
        return 1;
    }

    if (ctx->req_pragma.data != NULL
        && ngx_http_cache_turbo_cc_has(ctx->req_pragma.data,
               ctx->req_pragma.data + ctx->req_pragma.len,
               "no-cache", sizeof("no-cache") - 1))
    {
        return 1;
    }

    return 0;
}


/* RFC 9111 §5.2.1.7: request Cache-Control: only-if-cached — the client refuses
 * any origin contact. We may answer from L1/L2 (both are caches), but if neither
 * holds a serveable response the request gets 504 Gateway Timeout instead of
 * reaching the origin. */
ngx_int_t
ngx_http_cache_turbo_request_only_if_cached(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx)
{
    ngx_http_cache_turbo_resolve_req_cc(r, ctx);
    return ctx->req_only_if_cached ? 1 : 0;
}


/* RFC 9111 §5.2.1.5: request Cache-Control: no-store — do not store this
 * request's response (the header-filter capture gate checks the flag). */
ngx_int_t
ngx_http_cache_turbo_request_no_store(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx)
{
    ngx_http_cache_turbo_resolve_req_cc(r, ctx);
    return ctx->req_no_store ? 1 : 0;
}


/*
 * RFC 9111 §5.2.1: parse the request freshness bounds once into the ctx.
 *   max-age=N   (§5.2.1.1) the client won't accept a response older than N.
 *   min-fresh=N (§5.2.1.3) it must stay fresh for at least N more seconds.
 *   max-stale[=N] (§5.2.1.2) it WILL accept a stale response, up to N seconds
 *                 past expiry (bare = any staleness).
 * Sentinels: -1 = absent. max-stale presence/bare tracked by the two bits.
 */
void
ngx_http_cache_turbo_request_freshness_bounds(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx)
{
    ngx_http_cache_turbo_resolve_req_cc(r, ctx);
}


/*
 * RFC-1 serve verdict for an EXISTING entry vs the request freshness bounds.
 * fresh_ok: a fresh entry (now < fresh_until) is acceptable to this client.
 * stale_ok: a stale entry (within the serveable window) may be served.
 * `created` is read from the blob header so age is exact. The default (client
 * sent none of these directives) preserves the pre-RFC-1 behaviour: fresh hits
 * serve, stale hits serve (a cache MAY serve stale by its own policy). A client
 * that sends max-age/min-fresh (wants fresh) but NO max-stale gets no stale
 * tolerance; max-stale explicitly re-permits (and loosens) stale serving.
 */
void
ngx_http_cache_turbo_req_serve_verdict(ngx_http_cache_turbo_ctx_t *ctx,
    time_t created, time_t now, time_t fresh_until,
    ngx_int_t *fresh_ok, ngx_int_t *stale_ok)
{
    time_t  age = now - created;

    if (age < 0) {
        age = 0;
    }

    *fresh_ok = 1;
    if (ctx->req_max_age >= 0 && age > ctx->req_max_age) {
        *fresh_ok = 0;
    }
    if (ctx->req_min_fresh >= 0 && (fresh_until - now) < ctx->req_min_fresh) {
        *fresh_ok = 0;
    }

    if (ctx->req_max_stale_set) {
        time_t  staleness = now - fresh_until;
        if (staleness < 0) {
            staleness = 0;
        }
        *stale_ok = (ctx->req_max_stale_any || staleness <= ctx->req_max_stale)
                    ? 1 : 0;
    } else if (ctx->req_max_age >= 0 || ctx->req_min_fresh >= 0) {
        *stale_ok = 0;          /* client asked for fresh, no stale tolerance */
    } else {
        *stale_ok = 1;          /* default: serve stale per cache policy */
    }
}




/* Add a response header (name/value already in a stable buffer) and return its
 * list entry, or NULL when out of memory. */
static ngx_table_elt_t *
ngx_http_cache_turbo_push_header(ngx_http_request_t *r,
    u_char *name, size_t nlen, u_char *val, size_t vlen)
{
    ngx_table_elt_t  *h;

    h = ngx_http_cache_turbo_restore_alloc_fails(r)
            ? NULL : ngx_list_push(&r->headers_out.headers);
    if (h == NULL) {
        return NULL;
    }

    h->hash = 1;
    h->key.len = nlen;
    h->key.data = name;
    h->value.len = vlen;
    h->value.data = val;
#if (nginx_version >= 1023000)
    h->next = NULL;
#endif

    return h;
}


/* Add a simple response header (name/value already in a stable buffer). */
ngx_int_t
ngx_http_cache_turbo_add_header(ngx_http_request_t *r,
    u_char *name, size_t nlen, u_char *val, size_t vlen)
{
    return ngx_http_cache_turbo_push_header(r, name, nlen, val, vlen) == NULL
           ? NGX_ERROR : NGX_OK;
}


/* AUD30-ENCODED-ORIGIN-CONTENT-ENCODING-LOSS: Content-Encoding is never
 * stored as a free-form header because ordinary cache entries hold identity
 * bytes and downstream compression filters must choose their coding per
 * client. An origin-encoded entry is the deliberate exception: its body is
 * already coding-specific, and the validated ae-class stamp is the canonical
 * coding. Rebuild both the list entry and nginx's typed pointer so downstream
 * compressors see the response as already encoded and do not encode twice. */
static ngx_int_t
ngx_http_cache_turbo_restore_content_encoding(ngx_http_request_t *r,
    ngx_http_cache_turbo_blob_hdr_t *bh)
{
    ngx_table_elt_t  *h;
    ngx_uint_t        ae_class;
    u_char           *value;
    size_t            value_len;

    static u_char  name[] = "Content-Encoding";
    static u_char  gzip[] = "gzip";
    static u_char  br[] = "br";
    static u_char  zstd[] = "zstd";

    if (!(bh->flags & NGX_HTTP_CACHE_TURBO_BLOBF_ORIGIN_ENCODED)) {
        return NGX_OK;
    }

    ae_class = (bh->flags & NGX_HTTP_CACHE_TURBO_BLOBF_AE_CLASS_MASK)
               >> NGX_HTTP_CACHE_TURBO_BLOBF_AE_CLASS_SHIFT;

    switch (ae_class) {
    case NGX_HTTP_CACHE_TURBO_AE_CLASS_GZIP:
        value = gzip;
        value_len = sizeof("gzip") - 1;
        break;
    case NGX_HTTP_CACHE_TURBO_AE_CLASS_BR:
        value = br;
        value_len = sizeof("br") - 1;
        break;
    case NGX_HTTP_CACHE_TURBO_AE_CLASS_ZSTD:
        value = zstd;
        value_len = sizeof("zstd") - 1;
        break;
    default:
        return NGX_ERROR;               /* validator should have rejected it */
    }

    h = ngx_http_cache_turbo_restore_alloc_fails(r)
            ? NULL : ngx_list_push(&r->headers_out.headers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    h->hash = 1;
    h->key.len = sizeof("Content-Encoding") - 1;
    h->key.data = name;
    h->value.len = value_len;
    h->value.data = value;
#if (nginx_version >= 1023000)
    h->next = NULL;
#endif
    r->headers_out.content_encoding = h;

    return NGX_OK;
}


#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
/*
 * O4.4-i: emit the zone's lifetime breaker-arming count as
 * X-Cache-Turbo-Test-Armings so a runtime test can assert that a `breaker off`
 * location armed NOTHING, which is the negative control the black-box shape
 * cannot provide (the pre-origin gate masks the two arming sites).
 *
 * TEST_FAULTS-only: production and package builds define neither the counter
 * nor this function, so no public surface is added to serve a test.
 *
 * ⚠ Uses ngx_list_push() directly rather than the add_header() helper, because
 * that helper is deliberately suppressed by cache_turbo_test_restore_alloc_fail.
 * An oracle that vanishes under an unrelated fault flag would read as "armed 0"
 * -- the exact vacuous pass this control exists to prevent.
 *
 * ⚠ ADDING ANOTHER TEST/DIAGNOSTIC HEADER? It must be re-stamped on the
 * STALE-IF-ERROR path too (OBS-1). sie_rewrite() calls ngx_list_init() on
 * headers_out.headers (see :7079) to make the stored snapshot authoritative,
 * which wipes everything the header filter has already stamped. A header added
 * only in the filter therefore reports the SNAPSHOT's stored value -- normally
 * 0 -- on every serve-on-error response, while the live counter has moved. It
 * does not error; it silently reports a stale number, which is strictly worse
 * for an oracle. This is a known constraint of the SIE path, not a bug to
 * rediscover: re-stamp after restore_response() the way :7117 does, or teach
 * the wipe to preserve module-added headers.
 */
ngx_int_t
ngx_http_cache_turbo_test_armings_header(ngx_http_request_t *r)
{
    ngx_http_cache_turbo_loc_conf_t  *clcf;
    ngx_http_cache_turbo_zone_t      *z;
    ngx_table_elt_t                  *h;
    u_char                           *v;
    size_t                            vlen;

    static u_char  name[] = "X-Cache-Turbo-Test-Armings";

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_cache_turbo_module);

    if (clcf->shm_zone == NULL) {
        return NGX_DECLINED;
    }

    z = clcf->shm_zone->data;
    if (z == NULL || ngx_http_cache_turbo_zone_sh(z) == NULL) {
        return NGX_DECLINED;
    }

    /* "l1=<n>,l2=<n>,refused=<n>" -- the last is what serve() refused, see
     * test_serve_refused. The two arming sites are reported separately so a
     * test can attribute a delta to ONE of them. A single total cannot: the L1
     * site runs first on every request, so an L2 assertion against a shared
     * counter passes on L1's bump and the L2 mutation stays green (measured).
     * Room for the values plus the literals. */
    v = ngx_pnalloc(r->pool, sizeof("l1=,l2=,refused=") - 1
                             + 3 * NGX_ATOMIC_T_LEN);
    if (v == NULL) {
        return NGX_ERROR;
    }

    vlen = ngx_sprintf(v, "l1=%uA,l2=%uA,refused=%uA",
                       ngx_atomic_fetch_add(&ngx_http_cache_turbo_zone_sh(z)->test_brk_armings_l1, 0),
                       ngx_atomic_fetch_add(&ngx_http_cache_turbo_zone_sh(z)->test_brk_armings_l2, 0),
                       ngx_atomic_fetch_add(&ngx_http_cache_turbo_zone_sh(z)->test_serve_refused, 0)) - v;

    h = ngx_list_push(&r->headers_out.headers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    h->hash = 1;
    h->key.len = sizeof("X-Cache-Turbo-Test-Armings") - 1;
    h->key.data = name;
    h->value.len = vlen;
    h->value.data = v;
#if (nginx_version >= 1023000)
    h->next = NULL;
#endif

    return NGX_OK;
}


/* S231: per-worker counters bumped exactly once per request that hit the L2
 * connect backoff fail-fast path -- one counter per driver, defined in
 * ngx_http_cache_turbo_redis.c / ngx_http_cache_turbo_memcached.c next to the
 * backoff table each guards. Unlike X-Cache-Turbo-Test-Armings these are
 * process-global (not zone/shm), matching the backoff state itself being
 * per-worker, not per-zone -- so no shm_zone guard is needed here.
 *
 * Same re-stamp-on-SIE requirement as the armings header above: call this
 * everywhere ngx_http_cache_turbo_test_armings_header is called. */
extern ngx_atomic_uint_t  ngx_http_cache_turbo_redis_test_backoff_skips;
extern ngx_atomic_uint_t  ngx_http_cache_turbo_mc_test_backoff_skips;

ngx_int_t
ngx_http_cache_turbo_test_backoff_header(ngx_http_request_t *r)
{
    ngx_table_elt_t  *h;
    u_char           *v;
    size_t            vlen;

    static u_char  name[] = "X-Cache-Turbo-Test-L2-Backoff";

    /* "redis=<n>,memcached=<n>" -- split the same way the armings header
     * splits l1/l2, so a test asserting on ONE driver cannot be satisfied by
     * the other driver's counter moving. */
    v = ngx_pnalloc(r->pool,
                    sizeof("redis=,memcached=") - 1 + 2 * NGX_ATOMIC_T_LEN);
    if (v == NULL) {
        return NGX_ERROR;
    }

    vlen = ngx_sprintf(v, "redis=%uA,memcached=%uA",
                ngx_atomic_fetch_add(&ngx_http_cache_turbo_redis_test_backoff_skips, 0),
                ngx_atomic_fetch_add(&ngx_http_cache_turbo_mc_test_backoff_skips, 0))
           - v;

    h = ngx_list_push(&r->headers_out.headers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    h->hash = 1;
    h->key.len = sizeof("X-Cache-Turbo-Test-L2-Backoff") - 1;
    h->key.data = name;
    h->value.len = vlen;
    h->value.data = v;
#if (nginx_version >= 1023000)
    h->next = NULL;
#endif

    return NGX_OK;
}


/* COR-5(b): report the zone's auto-Vary variant-index self-heal counters as
 * "drops=<n>,reissues=<n>". See the sh->varidx_drops field comment for why
 * these are two ZONE-scoped counters rather than one process-global one.
 * Compiles to a no-op returning NGX_OK outside a TEST_FAULTS build. */
ngx_int_t
ngx_http_cache_turbo_test_varidx_header(ngx_http_request_t *r)
{
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    ngx_http_cache_turbo_loc_conf_t  *clcf;
    ngx_http_cache_turbo_zone_t      *z;
    ngx_table_elt_t                  *h;
    u_char                           *v;
    size_t                            vlen;

    static u_char  name[] = "X-Cache-Turbo-Test-Varidx";

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_cache_turbo_module);

    if (clcf->shm_zone == NULL) {
        return NGX_DECLINED;
    }

    z = clcf->shm_zone->data;
    if (z == NULL || ngx_http_cache_turbo_zone_sh(z) == NULL) {
        return NGX_DECLINED;
    }

    v = ngx_pnalloc(r->pool,
                    sizeof("drops=,reissues=,inflight=") - 1
                        + 3 * NGX_ATOMIC_T_LEN);
    if (v == NULL) {
        return NGX_ERROR;
    }

    /* COR5-PURGE-VARIDX-RACE: `inflight` is the third observable -- index
     * writes handed to the transport but not yet acknowledged by L2. A test
     * cannot otherwise distinguish "the SADD landed" from "the SADD is still
     * on its way", which is exactly the state that makes a racing PURGE
     * under-enumerate. */
    vlen = ngx_sprintf(v, "drops=%uA,reissues=%uA,inflight=%uA",
                       ngx_atomic_fetch_add(&ngx_http_cache_turbo_zone_sh(z)->varidx_drops, 0),
                       ngx_atomic_fetch_add(&ngx_http_cache_turbo_zone_sh(z)->varidx_reissues, 0),
                       ngx_atomic_fetch_add(&ngx_http_cache_turbo_zone_sh(z)->varidx_inflight, 0)) - v;

    h = ngx_list_push(&r->headers_out.headers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    h->hash = 1;
    h->key.len = sizeof("X-Cache-Turbo-Test-Varidx") - 1;
    h->key.data = name;
    h->value.len = vlen;
    h->value.data = v;
#if (nginx_version >= 1023000)
    h->next = NULL;
#endif

    return NGX_OK;
#else
    (void) r;
    return NGX_OK;
#endif
}


/* S231-PERF-AUTOCLASSIFY: report the process-global qs_eq() NAME-comparison
 * count from arg_match()'s pre-parsed-span/first-byte prefilter, so a runtime
 * test can assert the prefilter is actually cutting scans (a COUNTER oracle,
 * never a wall-clock timing band) instead of just trusting that it compiles.
 * Same TEST_FAULTS-only / re-stamp-on-SIE discipline as the two headers
 * above. */
extern ngx_atomic_uint_t  ngx_http_cache_turbo_test_arg_scans;

ngx_int_t
ngx_http_cache_turbo_test_arg_scan_header(ngx_http_request_t *r)
{
    ngx_table_elt_t  *h;
    u_char           *v;
    size_t            vlen;

    static u_char  name[] = "X-Cache-Turbo-Test-Arg-Scans";

    v = ngx_pnalloc(r->pool, NGX_ATOMIC_T_LEN);
    if (v == NULL) {
        return NGX_ERROR;
    }

    vlen = ngx_sprintf(v, "%uA",
                ngx_atomic_fetch_add(&ngx_http_cache_turbo_test_arg_scans, 0))
           - v;

    h = ngx_list_push(&r->headers_out.headers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    h->hash = 1;
    h->key.len = sizeof("X-Cache-Turbo-Test-Arg-Scans") - 1;
    h->key.data = name;
    h->value.len = vlen;
    h->value.data = v;
#if (nginx_version >= 1023000)
    h->next = NULL;
#endif

    return NGX_OK;
}


/* S231-PERF-AUTOCLASSIFY: report the process-global substring-scan call count
 * from cookie_has()'s first-byte prefilter, so a runtime test can assert the
 * prefilter is actually cutting scans (a COUNTER oracle, never a wall-clock
 * timing band) instead of just trusting that it compiles. Same
 * TEST_FAULTS-only / re-stamp-on-SIE discipline as the two headers above. */
extern ngx_atomic_uint_t  ngx_http_cache_turbo_test_cookie_scans;

ngx_int_t
ngx_http_cache_turbo_test_cookie_scan_header(ngx_http_request_t *r)
{
    ngx_table_elt_t  *h;
    u_char           *v;
    size_t            vlen;

    static u_char  name[] = "X-Cache-Turbo-Test-Cookie-Scans";

    v = ngx_pnalloc(r->pool, NGX_ATOMIC_T_LEN);
    if (v == NULL) {
        return NGX_ERROR;
    }

    vlen = ngx_sprintf(v, "%uA",
                ngx_atomic_fetch_add(&ngx_http_cache_turbo_test_cookie_scans, 0))
           - v;

    h = ngx_list_push(&r->headers_out.headers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    h->hash = 1;
    h->key.len = sizeof("X-Cache-Turbo-Test-Cookie-Scans") - 1;
    h->key.data = name;
    h->value.len = vlen;
    h->value.data = v;
#if (nginx_version >= 1023000)
    h->next = NULL;
#endif

    return NGX_OK;
}
#endif


/*
 * cache_turbo_surrogate_key emit. Evaluate the cache_turbo_tag expression,
 * tokenise it with the SAME whitespace/comma split, per-tag length cap
 * (MAX_TAG_LEN) and count cap + dedup (MAX_TAGS) the L2 tag-index store uses,
 * then join the surviving tags into ONE space-separated Surrogate-Key response
 * header (Fastly / RFC edge-arch surrogate spec) so a CDN fronting this cache
 * keys the edge object on the same tags. Space is the surrogate-key separator;
 * the tokeniser splits on it, so a single tag never itself contains a space.
 *
 * Called from the HEADER filter on the capture (MISS/store) path BEFORE headers
 * are sent (the body-filter store runs after the header filter, far too late to
 * add a response header), AND from restore_response() on every HIT/STALE serve
 * (SK-A1): a CDN POP that lost its own copy refills from one of our hits, so a
 * hit without the key produces an untagged, unpurgeable edge object. Independent
 * of cache_turbo_redis -- emitting the CDN header needs no turbo L2 tag index.
 *
 * Best-effort: empty tag value, zero surviving tags, or any allocation failure
 * simply skips the header. A missing CDN purge-key is a degraded-but-correct
 * edge (still cached, just not CDN-tag-purgeable), never a response failure. */

/* MAINT-H4f phase helper for ngx_http_cache_turbo_emit_surrogate_key().
 * PHASE 2 -- parse tag directive value, tokenize on space/tab/comma/CRLF,
 * deduplicate within value, and count unique tags. Stays WHOLE rather than
 * being split: the tokenizer walk operates on cached pointers within
 * tagval.data and cannot be fragmented across function boundaries. void:
 * this phase only populates an array and counter the caller inspects before
 * proceeding; there is nothing to branch on. */
static void
ngx_http_cache_turbo_emit_surrogate_key_parse(ngx_str_t *tagval,
    ngx_str_t *seen, ngx_uint_t *out_ntags)
{
    u_char      *s, *e, *tok;
    size_t       toklen;
    ngx_uint_t   ntags = 0, k;

    s = tagval->data;
    e = tagval->data + tagval->len;

    while (s < e && ntags < NGX_HTTP_CACHE_TURBO_MAX_TAGS) {
        while (s < e && (*s == ' ' || *s == '\t' || *s == ','
                         || *s == '\r' || *s == '\n'))
        {
            s++;
        }
        tok = s;
        while (s < e && *s != ' ' && *s != '\t' && *s != ','
               && *s != '\r' && *s != '\n')
        {
            s++;
        }
        toklen = (size_t) (s - tok);
        if (toklen == 0 || toklen > NGX_HTTP_CACHE_TURBO_MAX_TAG_LEN) {
            continue;
        }

        for (k = 0; k < ntags; k++) {          /* dedup within value */
            if (seen[k].len == toklen
                && ngx_memcmp(seen[k].data, tok, toklen) == 0)
            {
                break;
            }
        }
        if (k < ntags) {
            continue;
        }

        seen[ntags].data = tok;
        seen[ntags].len = toklen;
        ntags++;
    }

    *out_ntags = ntags;
}


/* MAINT-H4f phase helper for ngx_http_cache_turbo_emit_surrogate_key().
 * PHASE 3 -- calculate buffer size, allocate, format space-separated tags,
 * and emit Surrogate-Key header. void: best-effort like the MISS-path emit.
 * Allocation failure is benign: response stays cached, just not CDN-tag-
 * purgeable. */
static void
ngx_http_cache_turbo_emit_surrogate_key_format(ngx_http_request_t *r,
    ngx_str_t *seen, ngx_uint_t ntags)
{
    u_char      *buf, *p;
    size_t       len = 0;
    ngx_uint_t   i;

    for (i = 0; i < ntags; i++) {
        len += seen[i].len + 1;                /* +1 for a separating space */
    }

    buf = ngx_pnalloc(r->pool, len);
    if (buf == NULL) {
        return;                                /* degrade: no CDN key, still cached */
    }

    p = buf;
    for (i = 0; i < ntags; i++) {
        if (i != 0) {
            *p++ = ' ';
        }
        p = ngx_cpymem(p, seen[i].data, seen[i].len);
    }

    (void) ngx_http_cache_turbo_add_header(r,
               (u_char *) "Surrogate-Key", sizeof("Surrogate-Key") - 1,
               buf, (size_t) (p - buf));
}


void
ngx_http_cache_turbo_emit_surrogate_key(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf)
{
    ngx_str_t    tagval, seen[NGX_HTTP_CACHE_TURBO_MAX_TAGS];
    ngx_uint_t   ntags = 0;

    if (clcf->tag == NULL) {
        return;
    }
    if (ngx_http_complex_value(r, clcf->tag, &tagval) != NGX_OK
        || tagval.len == 0)
    {
        return;
    }

    ngx_http_cache_turbo_emit_surrogate_key_parse(&tagval, seen, &ntags);

    if (ntags == 0) {
        return;
    }

    ngx_http_cache_turbo_emit_surrogate_key_format(r, seen, ntags);
}


/* CI builds can fail every allocation in cached-response reconstruction. The
 * directive and field do not exist in production/package builds; keeping the
 * hook at the allocation sink lets runtime tests exercise both live HIT and
 * stale-if-error fail-closed behaviour without weakening ngx_alloc globally. */
static ngx_uint_t
ngx_http_cache_turbo_restore_alloc_fails(ngx_http_request_t *r)
{
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    ngx_http_cache_turbo_loc_conf_t  *clcf;

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_cache_turbo_module);
    return clcf->test_restore_alloc_fail ? 1 : 0;
#else
    (void) r;
    return 0;
#endif
}


/*
 * RFC 7232 conditional evaluation for a cache HIT (v11). Returns 1 when the
 * client's validators match the stored representation and we should reply 304
 * instead of the body. If-None-Match takes precedence; If-Modified-Since is
 * only consulted when If-None-Match is absent (RFC 7232 §6). etag/lm are the
 * raw stored validator values (including ETag's surrounding quotes), captured
 * out of the blob; either may be empty when the response carried no such
 * header. The If-None-Match walk mirrors core's ngx_http_test_if_match with the
 * weak comparator (correct for GET/HEAD): strip an optional "W/" from both the
 * stored tag and each list entry, then octet-compare the quoted opaque tag.
 */

/* Phase 1 of ngx_http_cache_turbo_not_modified(): check If-None-Match header
 * (etag matching). Returns non-zero if a match is found (resource not modified).
 */
static ngx_uint_t
ngx_http_cache_turbo_not_modified_etag(ngx_http_request_t *r,
    u_char *etag, size_t etag_len)
{
    ngx_table_elt_t  *inm = r->headers_in.if_none_match;
    u_char           *start, *end, ch;

    if (inm == NULL) {
        return 0;
    }

    start = inm->value.data;
    end = start + inm->value.len;

    /* "*" matches any current representation (we have one cached). */
    if (inm->value.len == 1 && start[0] == '*') {
        return 1;
    }

    if (etag_len == 0) {
        return 0;
    }

    if (etag_len > 2 && etag[0] == 'W' && etag[1] == '/') {
        etag += 2;
        etag_len -= 2;
    }

    while (start < end) {

        if (end - start > 2 && start[0] == 'W' && start[1] == '/') {
            start += 2;
        }

        if (etag_len > (size_t) (end - start)) {
            return 0;
        }

        if (ngx_strncmp(start, etag, etag_len) != 0) {
            goto skip;
        }

        start += etag_len;

        while (start < end) {
            ch = *start;
            if (ch == ' ' || ch == '\t') { start++; continue; }
            break;
        }

        if (start == end || *start == ',') {
            return 1;
        }

    skip:
        while (start < end && *start != ',') { start++; }
        while (start < end) {
            ch = *start;
            if (ch == ' ' || ch == '\t' || ch == ',') { start++; continue; }
            break;
        }
    }

    return 0;
}


/* Phase 2 of ngx_http_cache_turbo_not_modified(): check If-Modified-Since
 * header (time comparison) the way the location's if_modified_since says:
 * "off" never matches, "exact" (nginx's default) wants the same date, "before"
 * also takes a later one. Returns non-zero if the page was not modified.
 */
static ngx_uint_t
ngx_http_cache_turbo_not_modified_time(ngx_http_request_t *r,
    u_char *lm, size_t lm_len)
{
    ngx_table_elt_t           *ims = r->headers_in.if_modified_since;
    ngx_http_core_loc_conf_t  *clcf;
    time_t                     ims_t, lm_t;

    if (ims == NULL || lm_len == 0) {
        return 0;
    }

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_core_module);
    if (clcf->if_modified_since == NGX_HTTP_IMS_OFF) {
        return 0;
    }

    ims_t = ngx_parse_http_time(ims->value.data, ims->value.len);
    lm_t  = ngx_parse_http_time(lm, lm_len);

    if (ims_t == NGX_ERROR || lm_t == NGX_ERROR) {
        return 0;
    }

    return lm_t == ims_t
           || (clcf->if_modified_since == NGX_HTTP_IMS_BEFORE && lm_t < ims_t);
}


static ngx_uint_t
ngx_http_cache_turbo_not_modified(ngx_http_request_t *r,
    u_char *etag, size_t etag_len, u_char *lm, size_t lm_len)
{
    if (r->headers_in.if_none_match != NULL) {
        return ngx_http_cache_turbo_not_modified_etag(r, etag, etag_len);
    }

    return ngx_http_cache_turbo_not_modified_time(r, lm, lm_len);
}


/* Phase 1 of ngx_http_cache_turbo_restore_response(): validate the pool-owned
 * blob and set the two headers_out fields that only depend on the blob
 * envelope (status, Content-Length) before any per-header work starts.
 * Out-params: *bhp receives the decoded header (copied into the caller's own
 * ngx_http_cache_turbo_blob_hdr_t, so it stays valid once this stack frame
 * returns), *refsp the per-header ref array from the single validated walk
 * (the caller's refs_buf when it fits, else r->pool-owned -- see
 * blob_validate()'s refs_buf comment), *bodyp / *body_lenp the body slice.
 * Returns NGX_ERROR on a
 * NULL blob/loc-conf or a failed blob_validate(); the caller must not use any
 * out-param when this happens. */
static ngx_int_t
ngx_http_cache_turbo_restore_response_prologue(ngx_http_request_t *r,
    u_char *copy, size_t len, ngx_uint_t stale,
    ngx_http_cache_turbo_blob_hdr_t *bhp,
    ngx_http_cache_turbo_blob_href_t **refsp,
    ngx_http_cache_turbo_blob_href_t *refs_buf, ngx_uint_t refs_buf_cap,
    u_char **bodyp, size_t *body_lenp)
{
    const u_char                      *body_start;
    ngx_http_cache_turbo_loc_conf_t   *clcf;

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_cache_turbo_module);

    /* A NULL blob is never produced by a live caller (every HIT/L2 path holds a
     * real buffer), but guard at the deref site so the static analyzer can prove
     * the header walk below never reads through a null `p`. */
    if (copy == NULL || clcf == NULL) {
        return NGX_ERROR;
    }

    /* S231-PERF-HDRWALK: ONE validated parse AND ONE header walk. blob_validate
     * checks magic+version, that the header block and body fit, walks every TLV
     * header entry to prove the restore loop below cannot run off the end, AND
     * (r->pool + &refs passed) records each entry's decoded name/value pointers
     * into `refs` in that same pass -- the loop below consumes `refs` directly
     * instead of re-deriving the same offsets with a second bounds-checked walk
     * (ngx_http_cache_turbo_blob_next_header). The blob is byte-aligned
     * (ngx_pnalloc); the validator reads the wire header with fixed-endian
     * getters, no misaligned struct cast. */
    if (ngx_http_cache_turbo_blob_validate(copy, len, bhp, NULL, &body_start,
                                           r->pool, refsp,
                                           refs_buf, refs_buf_cap)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    *bodyp = (u_char *) body_start;
    *body_lenp = bhp->body_len;

    ngx_log_debug3(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "cache_turbo: serve status=%ui body=%uz stale=%ui",
                   (ngx_uint_t) bhp->status, *body_lenp, stale);

    r->headers_out.status = bhp->status;
    r->headers_out.content_length_n = *body_lenp;

    return NGX_OK;
}


/* Restore nginx's typed Content-Type fields from the wire representation in a
 * cache blob. This is the bounded equivalent of upstream.c's
 * ngx_http_upstream_copy_content_type(): content_type_len names the media type
 * and charset names an explicit charset parameter. Downstream charset filters
 * need both fields to make the same conversion decision on MISS and HIT. */
static void
ngx_http_cache_turbo_restore_content_type(ngx_http_request_t *r,
    u_char *value, size_t len)
{
    u_char  *last, *p, *type_last;

    r->headers_out.content_type.len = len;
    r->headers_out.content_type.data = value;
    r->headers_out.content_type_len = len;
    r->headers_out.content_type_lowcase = NULL;
    r->headers_out.charset.len = 0;
    r->headers_out.charset.data = NULL;

    last = value + len;

    for (p = value; p < last; p++) {
        if (*p != ';') {
            continue;
        }

        type_last = p;
        p++;
        while (p < last && *p == ' ') {
            p++;
        }

        if ((size_t) (last - p) < sizeof("charset=") - 1
            || ngx_strncasecmp(p, (u_char *) "charset=",
                               sizeof("charset=") - 1) != 0)
        {
            if (p == last) {
                return;
            }
            p--;
            continue;
        }

        p += sizeof("charset=") - 1;
        r->headers_out.content_type_len = type_last - value;

        if (p < last && *p == '"') {
            p++;
        }
        if (last > p && *(last - 1) == '"') {
            last--;
        }

        r->headers_out.charset.len = last - p;
        r->headers_out.charset.data = p;
        return;
    }
}


/* Add one Cache-Control entry to the end of nginx's typed chain, as the
 * upstream module does for a response with several of them. */
static ngx_int_t
ngx_http_cache_turbo_link_cache_control(ngx_http_request_t *r,
    ngx_table_elt_t *h)
{
#if (nginx_version >= 1023000)
    ngx_table_elt_t  **ph;

    for (ph = &r->headers_out.cache_control; *ph; ph = &(*ph)->next) {
        /* find the end */
    }
    *ph = h;
#else
    ngx_table_elt_t  **ph;

    if (r->headers_out.cache_control.elts == NULL
        && ngx_array_init(&r->headers_out.cache_control, r->pool, 2,
                          sizeof(ngx_table_elt_t *)) != NGX_OK)
    {
        return NGX_ERROR;
    }

    ph = ngx_array_push(&r->headers_out.cache_control);
    if (ph == NULL) {
        return NGX_ERROR;
    }
    *ph = h;
#endif

    return NGX_OK;
}


/* Point nginx's typed response fields at a replayed header, so that the core
 * filters (conditions, ranges, "expires", sub_filter, gzip) treat a stored
 * page as they treat the origin's own answer. */
static ngx_int_t
ngx_http_cache_turbo_link_header(ngx_http_request_t *r, ngx_table_elt_t *h,
    ngx_uint_t role)
{
    switch (role) {

    case NGX_HTTP_CACHE_TURBO_HROLE_ETAG:
        r->headers_out.etag = h;
        return NGX_OK;

    case NGX_HTTP_CACHE_TURBO_HROLE_LAST_MODIFIED:
        r->headers_out.last_modified = h;
        /* NGX_ERROR for a broken date is nginx's own "no date" value, -1. */
        r->headers_out.last_modified_time =
            ngx_parse_http_time(h->value.data, h->value.len);
        return NGX_OK;

    default:
        break;
    }

    if (h->key.len == sizeof("Expires") - 1
        && ngx_strncasecmp(h->key.data, (u_char *) "Expires",
                           sizeof("Expires") - 1) == 0)
    {
        r->headers_out.expires = h;
        return NGX_OK;
    }

    if (h->key.len == sizeof("Cache-Control") - 1
        && ngx_strncasecmp(h->key.data, (u_char *) "Cache-Control",
                           sizeof("Cache-Control") - 1) == 0)
    {
        return ngx_http_cache_turbo_link_cache_control(r, h);
    }

    return NGX_OK;
}


/* Phase 2 of ngx_http_cache_turbo_restore_response(): replay every stored
 * header off the ref array the prologue's single validated walk already
 * built. Content-Type is mapped onto the typed field; ETag / Last-Modified
 * are also captured (via *etagp / *etag_lenp / *lastmodp / *lastmod_lenp) for the
 * conditional-request phase that follows; everything else goes onto the
 * headers list, and link_header() sets the typed fields nginx has for it.
 * Returns NGX_ERROR the moment an allocation fails — the caller must return
 * NGX_ERROR immediately. */
static ngx_int_t
ngx_http_cache_turbo_restore_response_headers(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_http_cache_turbo_blob_hdr_t *bh,
    ngx_http_cache_turbo_blob_href_t *refs,
    u_char **etagp, size_t *etag_lenp,
    u_char **lastmodp, size_t *lastmod_lenp)
{
    uint32_t          i;
    ngx_uint_t        dropped = 0;
    ngx_uint_t        vetted;
    ngx_table_elt_t  *h;

    /*
     * P4-3: skip the per-header re-validation when the blob carries
     * BLOBF_HDRS_VETTED. That bit is set at store time (filters.c
     * body_filter_blob_write) only after this very gate has already accepted
     * every pair in the block, so on a fresh L1 hit the loop below would be
     * re-deriving an answer this worker computed when it serialised the
     * bytes: a tchar scan of the name, a CR/LF/NUL scan of the value, and a
     * linear walk of the 18-entry header_skip table, per header, per hit.
     *
     * ⚠ The bit is NOT trusted off the wire. Anything arriving from L2 has it
     * stripped at ingress (blob.c clear_vetted, called from redis.c and
     * memcached.c on the private r->pool copy), so `vetted` can only be true
     * for a blob this process serialised. A blob with the bit clear -- an L2
     * restore, a pre-P4-3 warm entry, or anything malformed -- takes the full
     * gate below, unchanged. Fail-safe direction: the bit only ever removes
     * work from a path whose input we produced.
     */
    vetted = (bh->flags & NGX_HTTP_CACHE_TURBO_BLOBF_HDRS_VETTED) ? 1 : 0;

    /* Restore each stored header. Content-Type is mapped to the typed field;
     * the rest go onto the headers list. */
    for (i = 0; i < bh->nheaders; i++) {
        uint32_t       nl, vl;
        u_char        *nm, *vv;

        nl = refs[i].nlen;
        vl = refs[i].vlen;
        nm = (u_char *) refs[i].name;
        vv = (u_char *) refs[i].val;

        /* AUD-HDR1: the restore-side mirror of the store-side filter. This runs
         * BEFORE the Content-Type / validator branches below, because those
         * also put the bytes into the response (content_type is serialised by
         * core just like a list header) — a gate placed after them would leave
         * exactly the typed fields unguarded. Drop, don't fail: one poisoned
         * header must not cost the client the whole cached response. */
        if (!vetted
            && !ngx_http_cache_turbo_header_admissible(clcf, nm, nl, vv, vl))
        {
            dropped++;
            continue;
        }

        /*
         * CTB5 / PERF-AUD2-03: switch on the role tag the STORE path recorded
         * instead of re-deriving each header's identity here. This loop runs
         * once per stored header on EVERY hit, and the header count is bounded
         * only by the blob size; the three name tests it replaces each cost a
         * length compare plus a case-folded first-byte compare, and a real
         * ngx_strncasecmp on a match. The tag is already range-checked to
         * 0..HROLE_MAX by blob_validate()'s walk, so no default arm can fire.
         *
         * ⚠ The tag never gates SAFETY. header_admissible() above has already
         * run over these exact name/value bytes (or the blob is one this
         * process vetted at store time), and every branch below still emits the
         * stored NAME verbatim. A hostile L2 writer choosing a wrong-but-in-
         * range tag can therefore only mis-file a header the blob already
         * carries -- e.g. offer some other pair's value to the conditional-
         * request comparison below -- which is a cache-correctness nuisance on
         * a copy the attacker already controls end to end, not a new primitive.
         */
        switch (refs[i].role) {

        case NGX_HTTP_CACHE_TURBO_HROLE_CONTENT_TYPE:
            ngx_http_cache_turbo_restore_content_type(r, vv, vl);
            continue;

        /* v11: remember the stored validators so we can answer a conditional
         * request with 304 below. They are still emitted as normal headers. */
        case NGX_HTTP_CACHE_TURBO_HROLE_ETAG:
            *etagp = vv;
            *etag_lenp = vl;
            break;

        case NGX_HTTP_CACHE_TURBO_HROLE_LAST_MODIFIED:
            *lastmodp = vv;
            *lastmod_lenp = vl;
            break;

        default:                       /* NGX_HTTP_CACHE_TURBO_HROLE_OTHER */
            break;
        }

        h = ngx_http_cache_turbo_push_header(r, nm, nl, vv, vl);
        if (h == NULL
            || ngx_http_cache_turbo_link_header(r, h, refs[i].role) != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

    /* AUD-HDR1: report ONCE per restore, not once per header. A poisoned entry is
     * served repeatedly, and an attacker who controls the header count would
     * otherwise pick the log-amplification factor. WARN (not INFO) because a
     * cached copy written by this module never trips the gate: reaching here at
     * all means the L2 copy did not come from us. */
    if (dropped) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "cache_turbo: dropped %ui inadmissible stored header(s) "
                      "while restoring \"%V\" — the cached copy may be forged",
                      dropped, &r->uri);
    }

    return NGX_OK;
}


/* Phase 3 of ngx_http_cache_turbo_restore_response(): everything after the
 * header-restore loop — surrogate-key re-emit, the conditional 200->304
 * rewrite, the range-filter permit, and the Date / Age / X-Cache trailer
 * headers (the last of which also records $cache_turbo_status /
 * $cache_turbo_serve_reason). *body_lenp is read (for the range permit,
 * folded into the 200 check by way of r->headers_out.content_length_n) and
 * conditionally zeroed by the 304 rewrite, matching the inline block this
 * replaces exactly. Returns NGX_ERROR on the first allocation failure in the
 * Date/Age/X-Cache trailer; the caller must return NGX_ERROR immediately. */
static ngx_int_t
ngx_http_cache_turbo_restore_response_finalize(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_http_cache_turbo_blob_hdr_t *bh,
    ngx_uint_t stale, ngx_uint_t xcache,
    u_char *etag, size_t etag_len,
    u_char *lastmod, size_t lastmod_len,
    size_t *body_lenp)
{
    /* SK-A1: re-emit the CDN purge key on every HIT/STALE serve, not only on the
     * MISS that stored the entry. A fronting surrogate-key CDN refills a POP from
     * one of OUR hits whenever its own copy expired or was evicted; without the
     * key that edge object is untagged and survives a later tag purge, leaving
     * stale content publicly served. Generated live from the same cache_turbo_tag
     * expression (the header is skipped at store while the directive is on, so
     * there is no duplicate), and best-effort like the MISS-path emit. */
    if (clcf->surrogate_key) {
        ngx_http_cache_turbo_emit_surrogate_key(r, clcf);
    }

    /* Conditional request (v11): a 200 HIT whose stored ETag / Last-Modified
     * satisfy the client's If-None-Match / If-Modified-Since is answered 304
     * with no body. Only 200 is validated this way (redirects and other cached
     * statuses serve normally); GET/HEAD only. Pre-converting the status keeps
     * core's not-modified header filter a no-op (it bails unless status == 200),
     * and send_stored_header() keeps it off a 200. (ngx_http_test_if_match /
     * ngx_http_test_if_modified are static in the not-modified filter module and
     * cannot be linked; ngx_http_cache_turbo_not_modified mirrors them with the
     * weak comparator.)
     *
     * RFC-6: gate the 304 behind freshness — a 304 means "your cached copy is
     * still good", which we may only assert for a response we know is fresh.
     * A STALE entry has not been revalidated against the origin, so answering
     * 304 from it would tell the client its copy is current when it is not;
     * serve the full (stale) body instead and let the next request revalidate. */
    if (!stale
        && bh->status == NGX_HTTP_OK
        && (r->method & (NGX_HTTP_GET | NGX_HTTP_HEAD))
        && ngx_http_cache_turbo_not_modified(r, etag, etag_len,
                                             lastmod, lastmod_len))
    {
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "cache_turbo: conditional HIT -> 304");

        ngx_http_cache_turbo_ctx_t *ctx =
            ngx_http_get_module_ctx(r, ngx_http_cache_turbo_module);
        if (ctx != NULL && (bh->flags & NGX_HTTP_CACHE_TURBO_BLOBF_COMPRESSIBLE)) {
            ctx->conditional_content_type = r->headers_out.content_type;
            ctx->conditional_content_type.len = r->headers_out.content_type_len;
            ctx->conditional_content_length = r->headers_out.content_length_n;
        }

        r->headers_out.status = NGX_HTTP_NOT_MODIFIED;
        r->headers_out.status_line.len = 0;
        r->headers_out.content_length_n = -1;
        r->headers_out.content_type.len = 0;
        r->headers_out.content_type.data = NULL;
        r->header_only = 1;        /* serve() short-circuits the body below */
        *body_lenp = 0;
    }

    /* AUD-RANGE1: tell core's range filter this response may be range-served.
     * Upstream sets r->allow_ranges on every MISS (ngx_http_upstream.c), so a
     * client asking for the same URL twice got 206 on MISS and 200 on HIT/STALE
     * — a correctness regression, not just a missed optimisation (a client that
     * requested a partial fetch by Range and got the whole body back can
     * misinterpret it as the slice it asked for). Restrict to the plain 200
     * serve with a known length: not the 304 branch just above (no body to
     * range over), and not other cached statuses (redirects etc. never carry
     * Range semantics). ngx_http_range_header_filter re-checks the request's
     * own Range header and r->headers_out.status itself, so this only *permits*
     * ranged replies; it does not force one. */
    if (r->headers_out.status == NGX_HTTP_OK
        && r->headers_out.content_length_n >= 0)
    {
        r->allow_ranges = 1;
    }

    /* Date header (RFC 9111 §5.6.7, §4.2.3 — RFC-3): emit a STABLE Date for the
     * cached representation instead of letting core stamp the current time on
     * every hit. Core's header filter generates its own Date line only when
     * r->headers_out.date == NULL, so pushing a Date into the list AND pointing
     * headers_out.date at it makes ours authoritative (exactly one Date line).
     * Without this a cached response looks freshly generated each hit and its
     * Date drifts ahead of the Age we report. We replay the blob's creation
     * timestamp; Age = now - created below is then exactly consistent with it.
     * NOTE: created is our store time, not the upstream's original Date (which
     * is stripped at store and has no blob field yet); true origin-Date
     * preservation rides the deferred RFC-2 blob-format bump.
     *
     * CTB5 / PERF-AUD2-02: the 29 rendered bytes come STRAIGHT OFF THE BLOB.
     * `created` is fixed for the entry's life, so ngx_http_time() produced the
     * same 29 bytes on every hit; the store path now renders them once
     * (blob.c blob_hdr_write) and this path memcpy's them. What is removed per
     * hit is the ngx_http_time() call itself (an ngx_gmtime() plus an
     * ngx_sprintf()/ngx_vslprintf() format run), not just an allocation.
     *
     * The r->pool copy is still made rather than pointing at the blob: the
     * response header list outlives the point at which the blob reference can
     * be released, and 29 bytes of ngx_pnalloc is the same allocation the old
     * code already paid.
     *
     * ⚠ The bytes are NOT trusted because they are in the blob. They were
     * proven to be exactly 29 printable, CR/LF/NUL-free ASCII characters by
     * ngx_http_cache_turbo_blob_validate(), which every path reaching here has
     * already passed -- see the validator's own comment for why an L2 writer
     * makes that check mandatory rather than defensive. */
    {
        u_char           *db;
        ngx_table_elt_t  *dh;

        db = ngx_http_cache_turbo_restore_alloc_fails(r) ? NULL
             : ngx_pnalloc(r->pool, NGX_HTTP_CACHE_TURBO_BLOB_DATE_LEN);
        if (db == NULL) {
            return NGX_ERROR;
        }
        dh = ngx_http_cache_turbo_restore_alloc_fails(r)
                 ? NULL : ngx_list_push(&r->headers_out.headers);
        if (dh == NULL) {
            return NGX_ERROR;
        }

        ngx_memcpy(db, bh->date, NGX_HTTP_CACHE_TURBO_BLOB_DATE_LEN);

        {
            static u_char  date_name[] = "Date";
            dh->hash = 1;
            dh->key.len = sizeof("Date") - 1;
            dh->key.data = date_name;
            dh->value.len = NGX_HTTP_CACHE_TURBO_BLOB_DATE_LEN;
            dh->value.data = db;
#if (nginx_version >= 1023000)
            dh->next = NULL;
#endif
            r->headers_out.date = dh;
        }
    }

    /* Age header (RFC 9111 §5.1): seconds since this representation was stored
     * at the origin. created is the blob's own timestamp (survives the L2
     * round-trip), so Age is correct whether served from L1 or after an L2
     * fill. Clamp negative (writer/reader clock skew) to 0. */
    {
        time_t   age = ngx_time() - (time_t) bh->created;
        u_char  *ab;

        if (age < 0) {
            age = 0;
        }
        ab = ngx_http_cache_turbo_restore_alloc_fails(r)
                 ? NULL : ngx_pnalloc(r->pool, NGX_TIME_T_LEN);
        if (ab == NULL) {
            return NGX_ERROR;
        }
        {
            static u_char  age_name[] = "Age";
            size_t         al = (size_t) (ngx_sprintf(ab, "%T", age) - ab);

            if (ngx_http_cache_turbo_add_header(r, age_name,
                    sizeof("Age") - 1, ab, al) != NGX_OK)
            {
                return NGX_ERROR;
            }
        }
    }

    /* X-Cache debug header. The caller chooses the value (HIT / STALE for a live
     * serve, STALE-IF-ERROR for the RFC-2 serve-on-error replacement). Always
     * emitted; the Age above is too (RFC 9111). To suppress it on the wire,
     * clear it downstream with the standard nginx header tooling. */
    {
        ngx_http_cache_turbo_ctx_t  *sctx;
        const char                  *xcv;
        size_t                       xcvlen;
        static u_char  xc_name[] = "X-Cache";

        xcv = ngx_http_cache_turbo_xcache_str(xcache, &xcvlen);

        if (ngx_http_cache_turbo_add_header(r, xc_name,
                sizeof("X-Cache") - 1, (u_char *) xcv, xcvlen) != NGX_OK)
        {
            return NGX_ERROR;
        }

        /* Record the served outcome for $cache_turbo_status. The reason
         * arrives as its SR_* code, so this is a plain integer test -- no
         * string comparison, and no way for a future reason to be misread the
         * way a first-byte test on the old `const char *` could have been.
         * Any non-FRESH reason -- STALE, STALE_IF_ERROR, STALE_BREAKER --
         * folds to ST_STALE, which is what $upstream_cache_status
         * compatibility wants. */
        sctx = ngx_http_get_module_ctx(r, ngx_http_cache_turbo_module);
        if (sctx != NULL) {
            sctx->compression_eligible =
                (bh->flags & NGX_HTTP_CACHE_TURBO_BLOBF_COMPRESSIBLE) != 0;
            sctx->status = (xcache == NGX_HTTP_CACHE_TURBO_SR_FRESH)
                ? NGX_HTTP_CACHE_TURBO_ST_HIT
                : NGX_HTTP_CACHE_TURBO_ST_STALE;

            /* S7.2: unfolded reason for $cache_turbo_serve_reason. The caller
             * already supplies exactly this enum, so it is stored as-is.
             * FRESH is the S7.2 spec's name for what `status` calls HIT. */
            sctx->serve_reason = xcache;
        }
    }

    return NGX_OK;
}


/* Rebuild r->headers_out from a validated, pool-owned cache blob (caller already
 * copied it out of shm and released the zone lock): set status / Content-Type /
 * Content-Length, replay stored headers, restore a stamped origin coding,
 * answer a conditional 200 with 304 (live serves only), and stamp Date / Age /
 * X-Cache. Returns the body slice via
 * *bodyp / *body_lenp. Does NOT send the header or body — ngx_http_cache_turbo_
 * serve() does that for a live HIT, while the RFC-2 serve-on-error path calls
 * this from the header filter and lets the filter chain carry the response.
 *
 * Decomposed (MAINT-H4a) into prologue / headers / finalize phases above;
 * this orchestrator only owns the local state that crosses phase boundaries
 * (hdr/refs/etag/lastmod/body) and the downstream hand-off, unchanged from
 * before the split. */
static ngx_int_t
ngx_http_cache_turbo_restore_response(ngx_http_request_t *r, u_char *copy,
    size_t len, ngx_uint_t stale, ngx_uint_t xcache,
    u_char **bodyp, size_t *body_lenp)
{
    u_char                            *body;
    size_t                             body_len;
    ngx_http_cache_turbo_blob_hdr_t    hdr;
    u_char                            *etag = NULL, *lastmod = NULL;
    size_t                             etag_len = 0, lastmod_len = 0;
    ngx_http_cache_turbo_loc_conf_t   *clcf;
    ngx_http_cache_turbo_blob_href_t  *refs;
    /* PERF-AUD2-06: stack storage for the common case, so blob_validate()
     * skips its per-hit ngx_palloc() for essentially every real response.
     * `refs` is a local here, handed only to restore_response_headers()
     * below and never stored into ctx, the blob, or a cleanup handler, so
     * it cannot outlive this frame -- see blob_validate()'s refs_buf
     * comment for the alignment argument (an ngx_http_cache_turbo_blob_
     * href_t array is naturally aligned, same as any other typed local).
     * 24 covers the response-header count of essentially any real HTTP
     * response (a handful of standard headers plus a modest number of
     * custom ones); blob_validate() falls back to r->pool for the rare
     * blob with more, so correctness never depends on the cap. */
    ngx_http_cache_turbo_blob_href_t   stack_refs[24];

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_cache_turbo_module);

    if (ngx_http_cache_turbo_restore_response_prologue(r, copy, len, stale,
                                                        &hdr, &refs,
                                                        stack_refs,
                                                        (sizeof(stack_refs)
                                                         / sizeof(stack_refs[0])),
                                                        &body, &body_len)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (ngx_http_cache_turbo_restore_response_headers(r, clcf, &hdr, refs,
                                                       &etag, &etag_len,
                                                       &lastmod, &lastmod_len)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (ngx_http_cache_turbo_restore_content_encoding(r, &hdr) != NGX_OK) {
        return NGX_ERROR;
    }

    if (ngx_http_cache_turbo_restore_response_finalize(r, clcf, &hdr, stale,
                                                        xcache, etag, etag_len,
                                                        lastmod, lastmod_len,
                                                        &body_len)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    *bodyp = body;
    *body_lenp = body_len;
    return NGX_OK;
}


/* Send the header of a stored page. restore_response() has already decided
 * between 200 and 304, and a stale page must stay a 200, so nginx's own filter
 * must not judge If-None-Match and If-Modified-Since again. It still judges
 * If-Match and If-Unmodified-Since. */
static ngx_int_t
ngx_http_cache_turbo_send_stored_header(ngx_http_request_t *r)
{
    ngx_int_t         rc;
    ngx_table_elt_t  *inm, *ims;

    inm = r->headers_in.if_none_match;
    ims = r->headers_in.if_modified_since;
    r->headers_in.if_none_match = NULL;
    r->headers_in.if_modified_since = NULL;

    rc = ngx_http_send_header(r);

    r->headers_in.if_none_match = inm;
    r->headers_in.if_modified_since = ims;

    return rc;
}


/*
 * Send a fully validated cache blob as the response: rebuild r->headers_out
 * from it (ngx_http_cache_turbo_restore_response), then send the header and the
 * body and finalize. Used for every live HIT / STALE serve from the access
 * handler. The RFC-2 serve-on-error path does NOT use this — it reuses only the
 * restore step from the header filter (a send_header + finalize here would
 * double-finalize the in-flight upstream-error request); see the header filter.
 *
 * PERF-7: when ref_data is non-NULL, `copy` is the blob still living in the shm
 * slab (zero-copy serve); the caller has already taken a reference under the zone
 * mutex (ngx_http_cache_turbo_blob_acquire) and we register a pool cleanup to
 * drop it after the response drains. When ref_data is NULL, `copy` is a private
 * r->pool buffer (an L2 blob or a copied snapshot) and no reference is held.
 */
ngx_int_t
ngx_http_cache_turbo_serve(ngx_http_request_t *r, u_char *copy, size_t len,
    ngx_uint_t stale, ngx_http_cache_turbo_zone_t *z, u_char *ref_data,
    ngx_uint_t xcache)
{
    u_char                           *body;
    size_t                            body_len;
    ngx_int_t                         rc;
    ngx_buf_t                        *b = NULL;
    ngx_chain_t                       out;
    ngx_http_cache_turbo_ctx_t       *ctx;
    ngx_pool_cleanup_t               *cln;
    /* S232-BYPASS-STALE: initialised because the breaker-only guard below
     * disarms this cleanup, and it reads `cc` under the same `ref_data != NULL`
     * condition that assigns it. gcc at -O1 cannot prove the two conditions
     * coincide and rejects the read under -Werror=maybe-uninitialized (-O0
     * builds do not warn, so this surfaces only in the sanitizer job). */
    ngx_http_cache_turbo_blob_cln_t  *cc = NULL;

    /* PERF-7: arm the reference drop FIRST, before any early return below, so the
     * acquired ref is released exactly once on every exit path (the cleanup fires
     * at request-pool destroy, after the output chain has drained). If the
     * cleanup cannot be registered we must drop the ref now or the detached blob
     * would leak forever. */
    if (ref_data != NULL) {
        cln = ngx_pool_cleanup_add(r->pool,
                  sizeof(ngx_http_cache_turbo_blob_cln_t));
        if (cln == NULL) {
            ngx_http_cache_turbo_blob_release(z, ref_data);
            return NGX_ERROR;
        }
        cln->handler = ngx_http_cache_turbo_blob_cleanup;
        cc = cln->data;
        cc->z = z;
        cc->data = ref_data;
    }

    /*
     * S232-BYPASS-STALE: enforce BLOBF_BREAKER_ONLY at the ONE chokepoint every
     * serve passes through, rather than at each call site. A blob stamped
     * breaker-only may leave this function only as the breaker's fallback; on
     * any other path it is not a response, and we return NGX_DECLINED so the
     * caller proceeds to the origin exactly as if nothing were cached.
     *
     * ⚠ Placed here and keyed on the BLOB'S OWN BIT deliberately. The call
     * sites are numerous (L1 hit, L2 fill, stale-while-revalidate, SIE, cold
     * wait) and more get added; a per-site check would silently fail open the
     * day someone adds the tenth one, and the failure mode is a cross-user
     * disclosure on precisely the URLs an operator had excluded from the cache.
     * Fail CLOSED: the allowance is the narrow, explicit "STALE-BREAKER"
     * reason, so a new call site is refused until it opts in on purpose.
     *
     * The read is bounded by the same fixed-header-size check blob_validate()
     * applies; a buffer too short to hold the header cannot be served at all,
     * so treat it as not-permitted rather than reading past it. The NULL check
     * is load-bearing, not defensive noise: this runs BEFORE restore_response()
     * (which is where a NULL copy used to be caught first), so without it a
     * caller passing copy == NULL faults here instead -- clang-analyzer
     * core.NullDereference flagged exactly that path.
     */
    if (copy != NULL && len >= NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE) {
        uint16_t                       bflags;
        ngx_uint_t                     refused;
        ngx_http_cache_turbo_reader_t  reader;

        bflags = ngx_http_cache_turbo_get_u16(copy + 6);

        /* A page made at another place never leaves from here. The lookup
         * passes over such a page itself; this catches one that was stored
         * after the lookup. */
        ctx = ngx_http_get_module_ctx(r, ngx_http_cache_turbo_module);
        if (ctx != NULL
            && ngx_http_cache_turbo_blob_elsewhere(copy, len, ctx->place,
                                                   ctx->place_flags))
        {
            if (ref_data != NULL && cc != NULL) {
                cc->data = NULL;
                ngx_http_cache_turbo_blob_release(z, ref_data);
            }
            /* final_handler asks for the claim if this pass is the last. */
            ctx->place_other = 1;
            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "cache_turbo: entry \"%V\" was made at another "
                           "place -> not served here", &r->uri);
            return NGX_DECLINED;
        }

        /* An earlier pass that asked for the claim does not fetch any more.
         * Do not hold it while the client reads this answer. */
        if (r->internal && r == r->main) {
            (void) ngx_http_cache_turbo_claims_drop(r,
                       NGX_HTTP_CACHE_TURBO_CLAIMS_FINAL);
        }

        /* Every page that leaves from the cache passes here, so this is where
         * entry_refused() is enforced for all of them: a breaker-only page on
         * the normal path, a page without RFC 9111 3.5 reuse permission for a
         * request with Authorization, a page made by a HEAD for anything but a
         * HEAD, and a coding the client does not take. The lookups and the
         * claims ask the same question first and treat such a page as absent;
         * what is refused here came in after they looked. Asked of the request
         * itself, not of ctx->reader, so that a call site which did not come
         * through the access prologue is covered too. */
        ngx_http_cache_turbo_reader_set(r, &reader);
        if (bflags & NGX_HTTP_CACHE_TURBO_BLOBF_ORIGIN_ENCODED) {
            ngx_http_cache_turbo_reader_classes(r, &reader);
        }

        refused = ngx_http_cache_turbo_entry_refused(bflags, &reader,
                      xcache == NGX_HTTP_CACHE_TURBO_SR_STALE_BREAKER);

        if (refused) {
            if (ref_data != NULL && cc != NULL) {
                /* The cleanup registered above owns the ref; disarm it and drop
                 * the reference now, the same way the breaker gate releases a
                 * fallback nothing will consume (a pool cleanup cannot be
                 * unregistered, so clearing its payload is how one is voided).
                 * `cc != NULL` is implied by ref_data != NULL (the block above
                 * assigns both or returns), and is tested anyway so the
                 * initialiser cannot silently turn a future divergence into a
                 * NULL deref here. */
                cc->data = NULL;
                ngx_http_cache_turbo_blob_release(z, ref_data);
            }
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
            if (z != NULL) {
                (void) ngx_atomic_fetch_add(
                    &ngx_http_cache_turbo_zone_sh(z)->test_serve_refused, 1);
            }
#endif
            ngx_log_debug3(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "cache_turbo: entry \"%V\" flags=%04xi refused by "
                           "bit %04xi -> origin", &r->uri,
                           (ngx_int_t) bflags, (ngx_int_t) refused);
            return NGX_DECLINED;
        }
    }

    ctx = ngx_http_get_module_ctx(r, ngx_http_cache_turbo_module);
    if (ctx) {
        ctx->served = 1;           /* stop our filters re-capturing */
    }

    /* P6/O4.3: `xcache` lets a caller name the serve reason (the breaker's
     * SR_STALE_BREAKER). SR_NONE keeps the original FRESH/STALE choice derived
     * from `stale`, which is what every pre-O4.3 call site passes -- the same
     * contract the NULL `const char *` used to express, now in the enum's own
     * "not specified" value.
     *
     * The $cache_turbo_status mapping in restore_response() dispatches on the
     * SR_* code, so any override is safe by construction; no spelling of a
     * reason can be confused for another. */
    if (ngx_http_cache_turbo_restore_response(r, copy, len, stale,
            xcache != NGX_HTTP_CACHE_TURBO_SR_NONE
                ? xcache
                : (stale ? NGX_HTTP_CACHE_TURBO_SR_STALE
                         : NGX_HTTP_CACHE_TURBO_SR_FRESH),
            &body, &body_len) != NGX_OK)
    {
        return NGX_ERROR;
    }

    /* A header filter may return a STATUS CODE rather than NGX_OK/NGX_ERROR,
     * and that is not an error: ngx_http_range_header_filter answers an
     * unsatisfiable Range with NGX_HTTP_RANGE_NOT_SATISFIABLE (416), which it
     * expects the caller to finalize into a real 416 response. Collapsing every
     * non-NGX_OK into NGX_ERROR turned that into ngx_http_finalize_request(-1)
     * -- the connection was closed with NO response at all, while the SAME
     * request against a MISS got a well-formed answer from upstream. Mirrors
     * the core contract at ngx_http_upstream.c: `rc == NGX_ERROR || rc >
     * NGX_OK` finalizes with rc. `rc > NGX_OK` is the status-code case (NGX_OK
     * is 0 and every HTTP status is positive); NGX_AGAIN/NGX_DONE are negative
     * and fall through to the body send, as they do for a normal serve. */
    rc = ngx_http_cache_turbo_send_stored_header(r);

    if (rc == NGX_ERROR || rc > NGX_OK) {
        ngx_http_finalize_request(r, rc);
        return NGX_DONE;
    }

    /* HEAD / conditional-304: header already sent, no body expected — done. */
    if (r->header_only) {
        ngx_http_finalize_request(r, NGX_OK);
        return NGX_DONE;
    }

    /* For a GET we must still push a terminating last_buf through the output
     * filter, even when the body is empty (a cached 301/302/308/204, v6): just
     * finalizing without a last buffer leaves the response chain unterminated
     * and the client hangs. An empty memory buffer with last_buf set is the
     * standard end-of-response signal.
     *
     * P4-5: a large body is emitted as a CHAIN of bufs rather than one buf
     * spanning the whole thing. All of them point INTO THE SAME buffer
     * (`body`) -- there is no copy and the serve stays zero-copy -- they just
     * slice it so the writer has natural yield points instead of one
     * monolithic writev of the entire body.
     *
     * Why this matters at 4 MB: a single buf makes ngx_http_write_filter hand
     * the kernel the whole body in one shot and, more importantly, gives the
     * downstream filters and the event loop exactly one unit of work with no
     * intermediate progress. Slicing it lets a partial write retire whole
     * bufs, so a slow consumer no longer forces the whole body to be
     * re-offered as one indivisible piece on every write event.
     *
     * ⚠ REFCOUNT LIFETIME. On the PERF-7 zero-copy path `body` lives inside
     * the shm slab and is kept alive by exactly ONE reference, taken by the
     * caller under the zone mutex and dropped by the single
     * ngx_http_cache_turbo_blob_cleanup registered on r->pool at the top of
     * this function. Chaining does NOT change that: the cleanup is
     * POOL-lifetime, not buf-lifetime, and nginx destroys the request pool in
     * ngx_http_free_request() only after the writer has drained every buffer
     * of the response. So one acquire and one release still cover the whole
     * chain, no matter how many bufs slice it, and no buf can outlive the
     * cleanup. Taking a reference per buf (or dropping one per buf) would be
     * a refcount bug -- do not "balance" this per buf.
     *
     * Chunk size: nginx has no per-location `output_buffers` directive
     * (`output_buffers` is a field of ngx_http_upstream_conf_t, not of
     * ngx_http_core_loc_conf_t, so it is not reachable from a plain content
     * serve like this one), and inventing a new directive for a purely
     * internal slicing decision is not worth the config surface. We therefore
     * use a fixed 32 KB, which is nginx's own conventional output buffer size
     * (the `proxy_buffers`/`output_buffers` default is 32 KB pages) and keeps
     * the buf count bounded: even a 64 MB entry stays at 2048 bufs, and
     * ngx_writev_chain caps each writev at IOV_MAX and loops, so a long chain
     * is correct as well as cheap. */
    if (body_len == 0) {
        b = ngx_calloc_buf(r->pool);
        if (b == NULL) {
            return NGX_ERROR;
        }

        b->memory = 0;
        b->last_buf = (r == r->main) ? 1 : 0;
        b->last_in_chain = 1;
        b->sync = 1;                 /* zero-size control buffer */

        out.buf = b;
        out.next = NULL;
        rc = ngx_http_output_filter(r, &out);

    } else {
        ngx_chain_t  *links, *cl, **ll;
        ngx_buf_t    *bufs;
        size_t        off, nbufs, idx, chunk;

        /* nginx's range filter builds a multipart answer only from a body held
         * in one buffer. A comma in Range is what can ask for several. */
        chunk = NGX_HTTP_CACHE_TURBO_SERVE_CHUNK;

        if (r->allow_ranges
            && r->headers_in.range != NULL
            && ngx_strlchr(r->headers_in.range->value.data,
                           r->headers_in.range->value.data
                           + r->headers_in.range->value.len, ',')
               != NULL)
        {
            chunk = body_len;
        }

        nbufs = (body_len - 1) / chunk + 1;

        if (nbufs > NGX_MAX_SIZE_T_VALUE / sizeof(ngx_buf_t)
            || nbufs - 1 > NGX_MAX_SIZE_T_VALUE / sizeof(ngx_chain_t))
        {
            return NGX_ERROR;
        }

        bufs = ngx_pcalloc(r->pool, nbufs * sizeof(ngx_buf_t));
        if (bufs == NULL) {
            return NGX_ERROR;
        }

        links = NULL;
        if (nbufs > 1) {
            links = ngx_palloc(r->pool, (nbufs - 1) * sizeof(ngx_chain_t));
            if (links == NULL) {
                return NGX_ERROR;
            }
        }

        ll = &out.next;
        out.buf = NULL;
        off = 0;
        idx = 0;

        while (idx < nbufs) {
            size_t  n = body_len - off;

            if (n > chunk) {
                n = chunk;
            }

            b = &bufs[idx];

            b->pos = body + off;
            b->last = body + off + n;
            b->memory = 1;

            if (out.buf == NULL) {
                out.buf = b;

            } else {
                cl = &links[idx - 1];
                cl->buf = b;
                *ll = cl;
                ll = &cl->next;
            }

            off += chunk;
            idx++;

        }

        *ll = NULL;

        /* Only the FINAL buf terminates the response: `b` is the last buf the
         * loop allocated. */
        b->last_buf = (r == r->main) ? 1 : 0;
        b->last_in_chain = 1;

        rc = ngx_http_output_filter(r, &out);
    }

    /* Finalize and return NGX_DONE so the ACCESS phase engine stops here and
     * does NOT fall through to the location's content handler (proxy_pass).
     * Returning the output-filter's NGX_OK would let nginx continue to the
     * upstream, hitting the origin on every cache HIT. */
    ngx_http_finalize_request(r, rc);
    return NGX_DONE;
}


/*
 * P5-8: extract the cookie NAME from one Set-Cookie field value, strictly.
 *
 * RFC 6265 SS4.1.1: set-cookie-string = cookie-pair *( ";" SP cookie-av ), and
 * cookie-pair = cookie-name "=" cookie-value. The NAME is therefore everything
 * before the FIRST '=', and only that -- the attributes after the first ';'
 * (Path, Domain, Secure, HttpOnly, Max-Age, an Expires date containing commas
 * and spaces) are NOT part of it and must never be matched against.
 *
 * This is deliberately NOT ngx_http_cache_turbo_cookie_value(): that parses the
 * REQUEST Cookie header, whose grammar is a ';'-separated list of pairs. Reusing
 * it here would read "Path=/" out of a Set-Cookie's ATTRIBUTES as though it were
 * a second cookie -- a name-confusion bug that turns an attribute an attacker
 * influences into a list match.
 *
 * FAIL-CLOSED. Returns 0 (and the caller refuses the store) for every value this
 * cannot resolve to exactly one unambiguous token name:
 *   - empty value, or no '=' at all (an attribute-only / malformed field);
 *   - an EMPTY name ("=v"), which RFC 6265 does not define and clients disagree
 *     on;
 *   - a name containing a byte outside the RFC 6265 token set -- CTLs, SP, '=',
 *     ';', ',', '"' and the RFC 9110 separators. A quoted name ("a"=v), a name
 *     with an embedded space, or one carrying a stray ',' (which some stacks use
 *     to fold two Set-Cookies into ONE field value -- a fold this parser
 *     explicitly refuses to guess at) all land here.
 * Leading OWS before the name is skipped (nginx keeps the value verbatim after
 * the ':' OWS, but a folded/re-emitted value can carry more); nothing else is
 * normalised.
 */
static ngx_int_t
ngx_http_cache_turbo_set_cookie_name(u_char *data, size_t len,
    ngx_str_t *name_out)
{
    u_char  *p, *end, *eq;
    size_t   i;

    if (data == NULL || len == 0) {
        return 0;
    }

    p = data;
    end = data + len;

    while (p < end && (*p == ' ' || *p == '\t')) {
        p++;
    }

    eq = ngx_strlchr(p, end, '=');
    if (eq == NULL || eq == p) {
        /* No cookie-pair at all, or an empty name. Fail closed. */
        return 0;
    }

    name_out->data = p;
    name_out->len = (size_t) (eq - p);

    for (i = 0; i < name_out->len; i++) {
        if (!ngx_http_cache_turbo_is_cookie_name_byte(name_out->data[i])) {
            return 0;
        }
    }

    return 1;
}


/*
 * P5-8: may THIS Set-Cookie field value be ignored for store purposes?
 *
 * 1 only when the operator configured cache_turbo_ignore_set_cookie AND the
 * value parses to exactly one token cookie name AND that name matches a
 * configured entry EXACTLY and CASE-SENSITIVELY. RFC 6265 cookie names are
 * case-sensitive on the wire, and a case-insensitive match here would only ever
 * ACCEPT MORE responses than the operator named -- the wrong direction for a
 * fail-closed gate. `_GA` therefore never satisfies a list entry of `_ga`.
 *
 * Every other outcome is 0 and the caller refuses the store exactly as it did
 * before this directive existed.
 */
static ngx_int_t
ngx_http_cache_turbo_set_cookie_ignorable(
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_table_elt_t *h)
{
    ngx_str_t   name;
    ngx_str_t  *nm;
    ngx_uint_t  i;

    if (clcf->ignore_set_cookie == NULL
        || clcf->ignore_set_cookie == NGX_CONF_UNSET_PTR
        || clcf->ignore_set_cookie->nelts == 0)
    {
        return 0;
    }

    if (!ngx_http_cache_turbo_set_cookie_name(h->value.data, h->value.len,
                                              &name))
    {
        return 0;
    }

    nm = clcf->ignore_set_cookie->elts;

    for (i = 0; i < clcf->ignore_set_cookie->nelts; i++) {
        if (name.len == nm[i].len
            && ngx_strncmp(name.data, nm[i].data, name.len) == 0)
        {
            return 1;
        }
    }

    return 0;
}


/*
 * P5-8: is the named-ignore relax permitted AT ALL for this location?
 *
 * HARD VETO on the key-cookie machinery, which is the precondition the Set-Cookie
 * floor's own comment names. A key cookie (a backend preset's, or a DIY
 * cache_turbo_key_cookie) folds a cookie VALUE into the cache key, so a request
 * arriving WITHOUT that cookie hashes to the ANONYMOUS entry. The response that
 * first establishes the segment is distinguishable by exactly one thing: it
 * carries a Set-Cookie. Storing it under the anonymous key poisons that entry
 * for every anonymous visitor -- upstream Magento's VCL refuses the identical
 * case (vcl_backend_response: beresp.uncacheable).
 *
 * The veto is on the CONFIGURATION, not on which cookies this particular
 * response happens to set, because the relax would otherwise depend on the
 * operator having listed every key cookie -- and a list that omits one silently
 * reopens the race. With any key cookie configured the location keeps the
 * original unconditional floor, whatever the ignore list says.
 */
static ngx_int_t
ngx_http_cache_turbo_set_cookie_relax_allowed(
    ngx_http_cache_turbo_loc_conf_t *clcf)
{
    if (clcf->ignore_set_cookie == NULL
        || clcf->ignore_set_cookie == NGX_CONF_UNSET_PTR
        || clcf->ignore_set_cookie->nelts == 0)
    {
        return 0;
    }

    /* DIY value-keying configured => transition race is live. */
    if (clcf->key_cookies != NULL
        && clcf->key_cookies != NGX_CONF_UNSET_PTR
        && clcf->key_cookies->nelts > 0)
    {
        return 0;
    }

    /* A backend preset is enabled. Vetoed whether or not the preset declares
     * key_cookies: presets gain key cookies over time, and a relax that silently
     * turns itself back on when a preset is extended is exactly the failure this
     * veto exists to prevent. */
    if (NGX_HTTP_CACHE_TURBO_HAS_BACKEND(clcf->backend_presets)) {
        return 0;
    }

    return 1;
}


typedef struct {
    time_t      sc_max;
    time_t      cdn_smax;
    time_t      cdn_max;
    time_t      cc_smax;
    time_t      cc_max;
    ngx_str_t  *expires;
    ngx_uint_t  require_found;
} ngx_http_cache_turbo_response_policy_ctx_t;


static ngx_inline ngx_int_t
ngx_http_cache_turbo_response_header_is(ngx_table_elt_t *h,
    const char *name, size_t len)
{
    return h->key.len == len
           && ngx_strncasecmp(h->key.data, (u_char *) name, len) == 0;
}


static ngx_inline void
ngx_http_cache_turbo_response_policy_init(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_http_cache_turbo_response_policy_t *out,
    ngx_http_cache_turbo_response_policy_ctx_t *ctx)
{
    out->upstream_ttl = -1;
    out->swr = -1;
    out->sie = -1;
    out->must_revalidate = 0;
    out->targeted_ttl = 0;
    out->auth_shareable = 0;
    out->require_hdr_ok = (clcf->require_header.len == 0) ? 1 : 0;
    out->cacheable = 1;
    out->compression_eligible = !clcf->ignore_cc;
    out->cacheable_reason = NGX_HTTP_CACHE_TURBO_REFUSE_NONE;

    ctx->sc_max = -1;
    ctx->cdn_smax = -1;
    ctx->cdn_max = -1;
    ctx->cc_smax = -1;
    ctx->cc_max = -1;
    ctx->expires = NULL;
    ctx->require_found = 0;

    if (r->headers_in.authorization != NULL) {
        out->cacheable = 0;
        out->cacheable_reason = NGX_HTTP_CACHE_TURBO_REFUSE_AUTHORIZATION;
    }
}


/* A configured require_header owns the complete matching field-line.  Keep
 * this decision ahead of Set-Cookie and freshness parsing: configurations are
 * allowed to require a header whose name is otherwise policy-significant. */
static ngx_inline ngx_int_t
ngx_http_cache_turbo_response_require_header(
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_table_elt_t *h,
    ngx_http_cache_turbo_response_policy_t *out,
    ngx_http_cache_turbo_response_policy_ctx_t *ctx)
{
    if (clcf->require_header.len == 0
        || h->key.len != clcf->require_header.len
        || ngx_strncasecmp(h->key.data, clcf->require_header.data,
                           clcf->require_header.len) != 0)
    {
        return 0;
    }

    if (!((h->value.len == 3
           && ngx_strncasecmp(h->value.data, (u_char *) "yes", 3) == 0)
          || (h->value.len == 2
              && ngx_strncasecmp(h->value.data, (u_char *) "on", 2) == 0)
          || (h->value.len == 1 && h->value.data[0] == '1')))
    {
        out->require_hdr_ok = 0;
    } else if (!ctx->require_found) {
        out->require_hdr_ok = 1;
    }
    ctx->require_found = 1;

    return 1;
}


/* True if a quoted-string in [v,e) is never closed. */
static ngx_int_t
ngx_http_cache_turbo_cc_open_quote(u_char *v, u_char *e)
{
    ngx_uint_t  quoted = 0;

    for (/* void */; v < e; v++) {
        if (quoted && *v == '\\') {
            v++;

        } else if (*v == '"') {
            quoted = !quoted;
        }
    }

    return quoted;
}


static ngx_inline void
ngx_http_cache_turbo_response_cc_refuse(u_char *v, u_char *e,
    ngx_http_cache_turbo_response_policy_t *out)
{
    /* An open quote swallows every later directive, so do not store. */
    if (out->cacheable
        && (ngx_http_cache_turbo_cc_open_quote(v, e)
            || ngx_http_cache_turbo_cc_has(v, e, "no-store",
                sizeof("no-store") - 1)
            || ngx_http_cache_turbo_cc_has(v, e, "no-cache",
                sizeof("no-cache") - 1)
            || ngx_http_cache_turbo_cc_has(v, e, "private",
                sizeof("private") - 1)
            || ngx_http_cache_turbo_cc_delta(v, e, "max-age",
                sizeof("max-age") - 1) == 0
            || ngx_http_cache_turbo_cc_delta(v, e, "s-maxage",
                sizeof("s-maxage") - 1) == 0))
    {
        out->cacheable = 0;
        out->cacheable_reason = NGX_HTTP_CACHE_TURBO_REFUSE_CACHE_CONTROL;
    }
}


static ngx_inline void
ngx_http_cache_turbo_response_surrogate_control(ngx_table_elt_t *h,
    ngx_http_cache_turbo_response_policy_t *out,
    ngx_http_cache_turbo_response_policy_ctx_t *ctx)
{
    u_char  *v = h->value.data;
    u_char  *e = v + h->value.len;

    ngx_http_cache_turbo_response_cc_refuse(v, e, out);
    if (ctx->sc_max < 0) {
        ctx->sc_max = ngx_http_cache_turbo_cc_delta(v, e, "max-age",
                                                    sizeof("max-age") - 1);
    }
}


static ngx_inline void
ngx_http_cache_turbo_response_cdn_control(ngx_table_elt_t *h,
    ngx_http_cache_turbo_response_policy_t *out,
    ngx_http_cache_turbo_response_policy_ctx_t *ctx)
{
    u_char  *v = h->value.data;
    u_char  *e = v + h->value.len;

    ngx_http_cache_turbo_response_cc_refuse(v, e, out);
    if (ctx->cdn_smax < 0) {
        ctx->cdn_smax = ngx_http_cache_turbo_cc_delta(v, e, "s-maxage",
                                                      sizeof("s-maxage") - 1);
    }
    if (ctx->cdn_max < 0) {
        ctx->cdn_max = ngx_http_cache_turbo_cc_delta(v, e, "max-age",
                                                     sizeof("max-age") - 1);
    }
}


static ngx_inline void
ngx_http_cache_turbo_response_cache_control(ngx_table_elt_t *h,
    ngx_http_cache_turbo_response_policy_t *out,
    ngx_http_cache_turbo_response_policy_ctx_t *ctx)
{
    u_char  *v = h->value.data;
    u_char  *e = v + h->value.len;

    ngx_http_cache_turbo_response_cc_refuse(v, e, out);
    if (ctx->cc_smax < 0) {
        ctx->cc_smax = ngx_http_cache_turbo_cc_delta(v, e, "s-maxage",
                                                     sizeof("s-maxage") - 1);
    }
    if (ctx->cc_max < 0) {
        ctx->cc_max = ngx_http_cache_turbo_cc_delta(v, e, "max-age",
                                                    sizeof("max-age") - 1);
    }
    if (out->swr < 0) {
        out->swr = ngx_http_cache_turbo_cc_delta(v, e,
            "stale-while-revalidate", sizeof("stale-while-revalidate") - 1);
    }
    if (out->sie < 0) {
        out->sie = ngx_http_cache_turbo_cc_delta(v, e, "stale-if-error",
                                                 sizeof("stale-if-error") - 1);
    }

    if (ngx_http_cache_turbo_cc_has(v, e, "must-revalidate",
            sizeof("must-revalidate") - 1)
        || ngx_http_cache_turbo_cc_has(v, e, "proxy-revalidate",
            sizeof("proxy-revalidate") - 1))
    {
        out->must_revalidate = 1;
        out->auth_shareable = 1;
    }

    if (ngx_http_cache_turbo_cc_has(v, e, "public", sizeof("public") - 1)
        || ctx->cc_smax >= 0)
    {
        out->auth_shareable = 1;
    }
}


static ngx_inline void
ngx_http_cache_turbo_response_policy_finish(
    ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_http_cache_turbo_response_policy_t *out,
    ngx_http_cache_turbo_response_policy_ctx_t *ctx)
{
    if (clcf->require_header.len != 0 && !ctx->require_found) {
        out->require_hdr_ok = 0;
    }

    out->targeted_ttl = ctx->sc_max >= 0 || ctx->cdn_smax >= 0
                        || ctx->cdn_max >= 0;

    /* A governing s-maxage includes proxy-revalidate for shared caches. */
    if (ctx->sc_max >= 0) {
        out->upstream_ttl = ctx->sc_max;
    } else if (ctx->cdn_smax >= 0) {
        out->upstream_ttl = ctx->cdn_smax;
        if (clcf->honor_cc) {
            out->must_revalidate = 1;
        }
    } else if (ctx->cdn_max >= 0) {
        out->upstream_ttl = ctx->cdn_max;
    } else if (ctx->cc_smax >= 0) {
        out->upstream_ttl = ctx->cc_smax;
        if (clcf->honor_cc) {
            out->must_revalidate = 1;
        }
    } else if (ctx->cc_max >= 0) {
        out->upstream_ttl = ctx->cc_max;
    } else if (clcf->honor_cc && ctx->expires != NULL) {
        time_t  exp = ngx_parse_http_time(ctx->expires->data,
                                          ctx->expires->len);
        time_t  now = ngx_time();

        if (exp != NGX_ERROR && exp > now) {
            out->upstream_ttl = exp - now;
            return;
        }

        /* A past date, or no date at all (RFC 9111 5.3), is max-age=0. */
        out->upstream_ttl = 0;
        if (out->cacheable) {
            out->cacheable = 0;
            out->cacheable_reason = NGX_HTTP_CACHE_TURBO_REFUSE_CACHE_CONTROL;
        }
    }
}


/*
 * RFC 9111 shared-cache safety floor: decide whether THIS response may be stored
 * and replayed to other clients. Refuses when
 *   - the request carried Authorization (the response is per-user), or
 *   - the response sets a cookie (Set-Cookie => per-client state), or
 *   - Cache-Control forbids shared/any caching
 *     (private / no-store / no-cache / max-age=0 / s-maxage=0), or
 *   - in honor mode, Expires is the only lifetime and is past or not a date.
 * Without this the module would store an authenticated 200 under its URL key and
 * serve it to everyone — a cache-poisoning / data-leak hole. Cheap: one walk of
 * the (small) response header list, only on the store path.
 *
 * P0-1: reason_out (may be NULL) receives which arm vetoed, one of the
 * NGX_HTTP_CACHE_TURBO_REFUSE_* constants, so the header-filter capture gate
 * can attribute a refusal to a Prometheus counter without a second header
 * walk. Purely observational -- does not change which responses are refused.
 */
void
ngx_http_cache_turbo_response_policy(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_list_t *headers,
    ngx_http_cache_turbo_response_policy_t *out)
{
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;
    ngx_uint_t        i;
    ngx_http_cache_turbo_response_policy_ctx_t  ctx;

    ngx_http_cache_turbo_response_policy_init(r, clcf, out, &ctx);

    part = &headers->part;
    h = part->elts;

    for (i = 0; /* void */ ; i++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }
        if (h[i].hash == 0 || h[i].key.len == 0) {
            continue;
        }

        if (ngx_http_cache_turbo_response_require_header(clcf, &h[i], out,
                                                         &ctx)) {
            continue;
        }

        if (ctx.expires == NULL
            && ngx_http_cache_turbo_response_header_is(&h[i], "Expires",
                                                       sizeof("Expires") - 1))
        {
            ctx.expires = &h[i].value;
            continue;
        }

        if (ngx_http_cache_turbo_response_header_is(&h[i], "Set-Cookie",
                                                    sizeof("Set-Cookie") - 1))
        {
            out->compression_eligible = 0;
            if (out->cacheable
                && !(ngx_http_cache_turbo_set_cookie_relax_allowed(clcf)
                     && ngx_http_cache_turbo_set_cookie_ignorable(clcf, &h[i])))
            {
                out->cacheable = 0;
                out->cacheable_reason = NGX_HTTP_CACHE_TURBO_REFUSE_SET_COOKIE;
            }
            continue;
        }

        if (clcf->ignore_cc) {
            continue;
        }

        if (ngx_http_cache_turbo_response_header_is(&h[i],
                "Surrogate-Control", sizeof("Surrogate-Control") - 1))
        {
            ngx_http_cache_turbo_response_surrogate_control(&h[i], out, &ctx);
            continue;
        }

        if (ngx_http_cache_turbo_response_header_is(&h[i],
                "CDN-Cache-Control", sizeof("CDN-Cache-Control") - 1))
        {
            ngx_http_cache_turbo_response_cdn_control(&h[i], out, &ctx);
            continue;
        }

        if (ngx_http_cache_turbo_response_header_is(&h[i], "Cache-Control",
                                                    sizeof("Cache-Control") - 1))
        {
            ngx_http_cache_turbo_response_cache_control(&h[i], out, &ctx);
        }
    }

    ngx_http_cache_turbo_response_policy_finish(clcf, out, &ctx);
}


/*
 * Headers that must NOT be captured into the cache blob. Hop-by-hop (RFC 9110
 * §7.6.1) plus headers serve() / nginx's own header filter regenerate:
 * Content-Length is re-derived from the stored body, Date/Server are re-emitted
 * by the header filter, so replaying any of these would duplicate or conflict
 * (e.g. two Content-Length lines, or chunked framing against a fixed length).
 * Set-Cookie is dropped defensively too, though response_policy already
 * refuses to store a Set-Cookie response at all. Age and the X-Cache* status
 * headers are dropped so that when a NATIVE nginx cache (proxy_cache / fastcgi_
 * cache) sits behind us, we don't freeze and replay its per-response age/status
 * on every L1 hit (see "Mixing with nginx's native cache" in the README).
 *
 * Content-Encoding is dropped because ordinary entries hold the IDENTITY body:
 * our body filter captures before gzip/zstd/brotli compress it, while a local
 * compression filter may already have stamped Content-Encoding by the time we
 * serialise. Replaying that header with the identity body would be a browser
 * "Content Encoding Error"; downstream compression filters instead choose the
 * coding per client on every MISS and HIT. The explicit encoded-origin opt-in
 * is different: it stamps the validated coding class in BLOBF_* and restore
 * reconstructs the exact gzip/br/zstd Content-Encoding from that stamp. The
 * free-form origin header remains skipped so unsupported codings cannot enter.
 */
static ngx_int_t
ngx_http_cache_turbo_header_skip(ngx_http_cache_turbo_loc_conf_t *clcf,
    u_char *name, size_t nlen)
{
    static const ngx_str_t  skip[] = {
        ngx_string("Connection"), ngx_string("Keep-Alive"),
        ngx_string("Proxy-Authenticate"), ngx_string("Proxy-Authorization"),
        ngx_string("TE"), ngx_string("Trailer"),
        ngx_string("Transfer-Encoding"), ngx_string("Upgrade"),
        ngx_string("Content-Length"), ngx_string("Content-Encoding"),
        ngx_string("Set-Cookie"), ngx_string("Date"), ngx_string("Server"),
        ngx_string("Age"), ngx_string("X-Cache"), ngx_string("X-Cache-Status"),
        /* RFC 9213 targeted cache directives: we (the shared cache / edge) are
         * their intended consumer, so strip them before store — replaying them
         * downstream would wrongly steer the browser or a next cache tier with a
         * TTL meant for us. Same rationale as the Age strip above. */
        ngx_string("CDN-Cache-Control"), ngx_string("Surrogate-Control"),
        ngx_null_string
    };
    ngx_uint_t  i;

    /* SK-A1: Surrogate-Key describes the representation, so it must travel WITH
     * it. A CDN POP whose copy expired refills from OUR hit; if that hit carries
     * no key the edge object is untagged and a later tag purge misses it.
     *
     * When cache_turbo_surrogate_key is ON we generate the header live on both
     * MISS and HIT from the same cache_turbo_tag expression, so storing the
     * miss-time copy would only duplicate it -> skip at store.
     * When the directive is OFF the header is purely origin-supplied metadata
     * about this response: store and replay it like any other header. */
    if (clcf->surrogate_key
        && nlen == sizeof("Surrogate-Key") - 1
        && ngx_strncasecmp(name, (u_char *) "Surrogate-Key", nlen) == 0)
    {
        return 1;
    }

    for (i = 0; skip[i].len != 0; i++) {
        if (nlen == skip[i].len
            && ngx_strncasecmp(name, skip[i].data, skip[i].len) == 0)
        {
            return 1;
        }
    }

    /* The configured store opt-in header (cache_turbo_require_header) is for
     * this cache to read, exactly like the RFC 9213 targeted directives above:
     * strip it so a HIT never replays the origin's internal store signal. */
    if (clcf->require_header.len == nlen
        && nlen != 0
        && ngx_strncasecmp(name, clcf->require_header.data, nlen) == 0)
    {
        return 1;
    }

    return 0;
}


/* MAINT-H4f phase helper for ngx_http_cache_turbo_header_admissible().
 * PHASE 1 -- validate header name token characters per RFC 9110 §5.6.2 tchar.
 * Returns NGX_OK if name is a valid token (or empty), NGX_DECLINED otherwise.
 * The tokenizer walk stays WHOLE rather than being split: it operates on the
 * character stream sequentially and cannot be fragmented across function
 * boundaries. */
static ngx_int_t
ngx_http_cache_turbo_header_admissible_name(u_char *name, size_t nlen)
{
    size_t   i;
    u_char   c;

    if (nlen == 0) {
        return NGX_DECLINED;
    }

    for (i = 0; i < nlen; i++) {
        c = name[i];

        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
            || (c >= '0' && c <= '9'))
        {
            continue;
        }
        switch (c) {
        case '!': case '#': case '$': case '%': case '&': case '\'':
        case '*': case '+': case '-': case '.': case '^': case '_':
        case '`': case '|': case '~':
            continue;
        default:
            return NGX_DECLINED;               /* not a token: unserialisable */
        }
    }

    return NGX_OK;
}


/* MAINT-H4f phase helper for ngx_http_cache_turbo_header_admissible().
 * PHASE 2 -- validate header value for response-splitting primitives (CR/LF/NUL).
 * Returns NGX_OK if value is safe, NGX_DECLINED if any byte is CR/LF/NUL.
 * The bounds check stays WHOLE: it validates a flat byte span and cannot be
 * split across function boundaries. */
static ngx_int_t
ngx_http_cache_turbo_header_admissible_value(u_char *val, size_t vlen)
{
    size_t   i;

    for (i = 0; i < vlen; i++) {
        if (val[i] == CR || val[i] == LF || val[i] == '\0') {
            return NGX_DECLINED;               /* header injection primitive */
        }
    }

    return NGX_OK;
}


/*
 * AUD-HDR1: the ONE gate both cache directions ask "may this header cross?".
 * Returns 1 to let the pair through, 0 to drop it.
 *
 * Why one helper rather than a check on each side: header_skip() above used to
 * be called only on the STORE path. The RESTORE path re-materialised whatever
 * bytes were in the blob and handed them straight to add_header() ->
 * ngx_list_push(), which validates nothing, after which nginx serialises
 * "name: value\r\n" verbatim. That asymmetry is only invisible while the L2 is
 * trusted: a writer who reaches Redis directly (compromised, or MITM'd — see
 * AUD-TLS1) never runs the store path, so every store-side check was optional
 * from the attacker's point of view. Concretely that bought
 *
 *   - CR/LF in a value            -> response splitting
 *   - Transfer-Encoding, or a 2nd Content-Length beside the one restore sets
 *                                 -> request smuggling vs a downstream proxy/CDN
 *   - Set-Cookie                  -> session fixation (it is on the skip list
 *                                    precisely because it is dangerous)
 *
 * Routing BOTH directions through this function is what stops them drifting
 * again; ci/fuzz/fuzz_blob.c asserts they have not (it fails the build's
 * fixture suite if a restored header would bypass header_skip()).
 *
 * The name test is RFC 9110 §5.6.2 tchar, i.e. what can legally be serialised
 * as a field name at all. The value test is CR/LF/NUL only: HTAB and the rest
 * of the printable range are legal field-content, and rejecting more would drop
 * legitimate origin headers on a HIT that were served fine on the MISS.
 */
ngx_int_t
ngx_http_cache_turbo_header_admissible(ngx_http_cache_turbo_loc_conf_t *clcf,
    u_char *name, size_t nlen, u_char *val, size_t vlen)
{
    if (ngx_http_cache_turbo_header_admissible_name(name, nlen) != NGX_OK) {
        return 0;
    }

    if (ngx_http_cache_turbo_header_admissible_value(val, vlen) != NGX_OK) {
        return 0;
    }

    if (ngx_http_cache_turbo_header_skip(clcf, name, nlen)) {
        return 0;
    }

    return 1;
}


/*
 * S231-SIE-MIDBODY: read the snapshot's body length WITHOUT touching
 * r->headers_out or the header list. ngx_http_cache_turbo_sie_rewrite() below
 * is destructive (ngx_list_init() wipes r->headers_out.headers, clears the
 * typed Content-Type/Length fields) — calling it just to inspect the length
 * and then backing out would leave the response half-rewritten with no way
 * to undo it. ngx_http_cache_turbo_blob_validate() is already the read-only,
 * fully-bounds-checked parse every other snapshot consumer trusts (see
 * STAB-4 above restore_response()); reuse it here instead of open-coding a
 * second TLV reader. Returns NGX_OK and sets *body_lenp on a structurally
 * valid blob, NGX_ERROR otherwise (caller must treat that as "cannot prove
 * the rescue is framing-safe" and decline).
 */
ngx_int_t
ngx_http_cache_turbo_sie_snap_body_len(ngx_http_cache_turbo_ctx_t *ctx,
    size_t *body_lenp)
{
    ngx_http_cache_turbo_blob_hdr_t  hdr;

    if (ctx->sie_snap == NULL
        || ngx_http_cache_turbo_blob_validate(ctx->sie_snap, ctx->sie_snap_len,
                                              &hdr, NULL, NULL, NULL, NULL,
                                              NULL, 0)
           != NGX_OK)
    {
        return NGX_ERROR;
    }

    *body_lenp = hdr.body_len;
    return NGX_OK;
}


/*
 * RFC-2 stale-if-error serve-on-error, header half. The origin revalidation of an
 * EXPIRED entry returned a 5xx (or nginx synthesised a 502/504 for a transport
 * failure) and a within-SIE snapshot is armed: REPLACE the error response with
 * the stale snapshot. We cannot call ngx_http_cache_turbo_serve() here — it runs
 * ngx_http_send_header + ngx_http_finalize_request, and on the upstream-error
 * path we are already inside ngx_http_special_response_handler; a second
 * finalize is a double-finalize / use-after-free. Instead we rewrite
 * r->headers_out in place and let the filter chain carry the response: drop the
 * error's header list + typed Content-Type/Length/Encoding, then replay the
 * snapshot via the shared restore step (X-Cache: STALE-IF-ERROR), stashing the
 * body slice for the body filter. Returns NGX_OK on a successful rewrite and
 * NGX_ERROR on any allocation failure: once list reconstruction starts,
 * falling through would emit a partially rebuilt response.
 */
ngx_int_t
ngx_http_cache_turbo_sie_rewrite(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx)
{
    u_char  *body;
    size_t   body_len;
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    ngx_uint_t  error_had_content_encoding;
#endif

    /*
     * P3-2: this is the SECOND (and only other) call site of
     * ngx_http_cache_turbo_restore_response() -- see the identical guard in
     * ngx_http_cache_turbo_serve() for the full rationale (belt-and-braces
     * on top of the ae-class variant key, vary.c:196-201). Checked BEFORE
     * the destructive ngx_list_init() below (which wipes r->headers_out) so
     * a refusal can return cleanly without leaving the response half
     * rewritten; the caller (header_filter_try_sie()) treats NGX_DECLINED
     * as "no SIE serve happened, continue as before", i.e. the original
     * upstream error response is left to flow through the filter chain
     * untouched -- the same safe fallback the breaker-only style guard in
     * serve() gets via NGX_DECLINED.
     *
     * ctx->sie_snap is a private r->pool snapshot (never a live shm blob,
     * see its own comments), so there is no reference to release on
     * refusal, unlike the serve() call site.
     */
    if (ctx->sie_snap != NULL
        && ctx->sie_snap_len >= NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE)
    {
        uint16_t                       snap_flags;
        ngx_uint_t                     refused;
        ngx_http_cache_turbo_reader_t  reader;

        /* The same question serve() asks: this is the other path a stored body
         * can reach a client on. Not the breaker's fallback, so a breaker-only
         * snapshot is refused as well. */
        snap_flags = ngx_http_cache_turbo_get_u16(ctx->sie_snap + 6);

        ngx_http_cache_turbo_reader_set(r, &reader);
        if (snap_flags & NGX_HTTP_CACHE_TURBO_BLOBF_ORIGIN_ENCODED) {
            ngx_http_cache_turbo_reader_classes(r, &reader);
        }

        refused = ngx_http_cache_turbo_entry_refused(snap_flags, &reader, 0);

        if (refused) {
            ngx_log_debug3(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "cache_turbo: SIE snapshot \"%V\" flags=%04xi "
                           "refused by bit %04xi -> origin error stands",
                           &r->uri, (ngx_int_t) snap_flags,
                           (ngx_int_t) refused);
            return NGX_DECLINED;
        }
    }

    /* Drop the error response's headers and the typed fields it set (Content-Type
     * / Content-Length / Content-Encoding) so the snapshot's own headers are
     * authoritative. An encoded snapshot restores content_encoding from its
     * validated stamp; an identity snapshot must not inherit the error's coding.
     * An error the origin sent itself also has its own ETag, Last-Modified,
     * Cache-Control and Expires: their typed fields must not keep pointing at
     * entries of the dropped list. restore_response sets status / Content-Type /
     * Content-Length / status_line and those typed fields from the blob. */
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    error_had_content_encoding = r->headers_out.content_encoding != NULL
                                 && r->headers_out.content_encoding->value.len;
#endif

    if (ngx_list_init(&r->headers_out.headers, r->pool, 8,
                      sizeof(ngx_table_elt_t)) != NGX_OK)
    {
        return NGX_ERROR;
    }
    r->headers_out.content_type.len = 0;
    r->headers_out.content_type.data = NULL;
    r->headers_out.content_type_len = 0;
    r->headers_out.content_length_n = -1;
    r->headers_out.content_length = NULL;
    r->headers_out.content_encoding = NULL;
    r->headers_out.etag = NULL;
    r->headers_out.last_modified = NULL;
    r->headers_out.last_modified_time = -1;
    r->headers_out.expires = NULL;
#if (nginx_version >= 1023000)
    r->headers_out.cache_control = NULL;
#else
    ngx_memzero(&r->headers_out.cache_control, sizeof(ngx_array_t));
#endif
    r->headers_out.status_line.len = 0;

#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    /* Direct oracle for the typed-field half of the replacement. Resetting the
     * list alone makes the stale pointer invisible to a plain HTTP client, so
     * stamp that an encoded upstream error really reached this path and the
     * pointer was cleared before an identity snapshot is restored. */
    if (error_had_content_encoding
        && r->headers_out.content_encoding == NULL)
    {
        static u_char  name[] =
            "X-Cache-Turbo-Test-SIE-Encoding-Reset";
        static u_char  value[] = "1";

        if (ngx_http_cache_turbo_add_header(r, name, sizeof(name) - 1,
                                             value, sizeof(value) - 1)
            != NGX_OK)
        {
            return NGX_ERROR;
        }
    }
#endif

    /* stale = 1: never answer 304 from a serve-on-error copy (it has not been
     * revalidated), and the X-Cache value flags the replacement. */
    if (ngx_http_cache_turbo_restore_response(r, ctx->sie_snap,
            ctx->sie_snap_len, 1, NGX_HTTP_CACHE_TURBO_SR_STALE_IF_ERROR,
            &body, &body_len) != NGX_OK)
    {
        return NGX_ERROR;
    }

    /* The range filter would cut a multipart answer from the error body, not
     * from the snapshot: more than one range gets the whole page. */
    r->single_range = 1;

#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    /* O4.4-i: RE-STAMP the arming counter header.
     *
     * The ngx_list_init() above wipes headers_out.headers, and the header
     * filter has ALREADY stamped X-Cache-Turbo-Test-Armings by the time this
     * runs -- so without this the client sees the snapshot's stored value
     * (whatever the counter read at store time, normally 0) on every
     * STALE-IF-ERROR response, while the live zone counter has moved. That is
     * not a cosmetic loss: it silently disarms the O4.4-i L2 control, whose
     * `breaker off` fixture is served exactly this way. Measured: the header
     * filter logged l2=3/l2=4 for the two /brkil2off/ requests while the
     * client received l1=0,l2=0.
     *
     * Failure is deliberately ignored -- a test-only header must never turn a
     * successful serve-on-error into a 500. A MISSING header is a hard failure
     * in the test's own oracle (_armings), so a silent drop cannot read as
     * "armed 0". */
    (void) ngx_http_cache_turbo_test_armings_header(r);
    (void) ngx_http_cache_turbo_test_backoff_header(r);
    (void) ngx_http_cache_turbo_test_arg_scan_header(r);
    (void) ngx_http_cache_turbo_test_cookie_scan_header(r);
    (void) ngx_http_cache_turbo_test_varidx_header(r);
#endif

    ctx->sie_body = body;
    ctx->sie_body_len = body_len;
    return NGX_OK;
}


/* P5-5: does r->upstream carry a genuine TRANSPORT failure -- connect
 * refused, DNS failure, upstream timeout -- as opposed to a real response the
 * origin sent (even an origin-generated 502/504)?
 *
 * Discriminator: r->upstream->state->header_time. nginx sets it to
 * (ngx_msec_t) -1 the moment it opens a peer attempt and overwrites it with a
 * real elapsed-time value ONLY on the success path of
 * ngx_http_upstream_process_header(), immediately after a response header was
 * actually parsed (rc == NGX_OK) -- see ngx_http_upstream.c. Every failure
 * path that synthesizes a status (connect error, DNS failure,
 * next_upstream_timeout, proxy_next_upstream exhaustion) reaches
 * ngx_http_upstream_finalize_request() without ever executing that line, so
 * -1 survives unchanged to the point this module's header filter runs. A -1
 * therefore means "the last peer attempt never produced a parseable header",
 * true regardless of whether nginx folds that into a synthesized 502 or 504.
 *
 * r->upstream->state is nginx's own pointer to the CURRENT (last) attempt's
 * slot in r->upstream_states -- no walk needed, and it is populated before
 * ngx_http_send_header() ever reaches this module's filter chain, so this is
 * reliable at header-filter time. It is a DIFFERENT, earlier point than the
 * mid-body SIE rescue in ngx_http_cache_turbo_body_filter_midbody_rescue()
 * (filters.c), whose own comment rules out u->peer.connection and
 * r->upstream->length as unreliable there -- that timing is post-body-start,
 * with headers already serialised and the connection potentially closing
 * concurrently; this check runs before any byte of THIS response's headers
 * has left the filter chain, on the state nginx itself finished writing for
 * the attempt already selected as final. Do not reuse this helper from the
 * mid-body rescue: nothing there proves this same reliability. */
ngx_uint_t
ngx_http_cache_turbo_transport_failure(ngx_http_request_t *r)
{
    ngx_http_upstream_t  *u = r->upstream;

    if (u == NULL || u->state == NULL) {
        return 0;
    }

    return u->state->header_time == (ngx_msec_t) -1;
}


/* S4.2: does `status` trigger a stale serve under the configured use_stale
 * mask, given whether this response arrived via a transport failure (P5-5,
 * ngx_http_cache_turbo_transport_failure() above)?
 *
 * The mask is the operator's `cache_turbo_use_stale` set (S4.1); the default
 * (USE_STALE_DEFAULT) reproduces the pre-S4.2 hardcoded "every 5xx" condition
 * byte-for-byte via the four named 5xx bits plus ANY_5XX -- transport_failure
 * changes nothing about DEFAULT, because DEFAULT never sets the ERROR/TIMEOUT
 * bits in the first place.
 *
 * ERROR/TIMEOUT are folded onto 502/504 ONLY when transport_failure is true:
 * an operator running `cache_turbo_use_stale error timeout;` alone (no
 * http_502/http_504) now serves stale strictly for "nginx never heard back",
 * leaving a real origin-emitted 502/504 to surface as-is unless http_502 /
 * http_504 is also configured. HTTP_502/HTTP_504 are unaffected either way --
 * they still match the status alone, transport failure or not, so an
 * operator who wants "stale on any 502" keeps that from http_502 regardless.
 */
ngx_uint_t
ngx_http_cache_turbo_use_stale_triggers(ngx_uint_t mask, ngx_uint_t status,
    ngx_uint_t transport_failure)
{
    ngx_uint_t  bit;

    switch (status) {
    case NGX_HTTP_FORBIDDEN:
        bit = NGX_HTTP_CACHE_TURBO_USE_STALE_HTTP_403;
        break;
    case NGX_HTTP_NOT_FOUND:
        bit = NGX_HTTP_CACHE_TURBO_USE_STALE_HTTP_404;
        break;
    case 429:
        bit = NGX_HTTP_CACHE_TURBO_USE_STALE_HTTP_429;
        break;
    case NGX_HTTP_INTERNAL_SERVER_ERROR:
        bit = NGX_HTTP_CACHE_TURBO_USE_STALE_HTTP_500;
        break;
    case NGX_HTTP_BAD_GATEWAY:
        bit = NGX_HTTP_CACHE_TURBO_USE_STALE_HTTP_502;
        if (transport_failure) {
            bit |= NGX_HTTP_CACHE_TURBO_USE_STALE_ERROR;
        }
        break;
    case NGX_HTTP_SERVICE_UNAVAILABLE:
        bit = NGX_HTTP_CACHE_TURBO_USE_STALE_HTTP_503;
        break;
    case NGX_HTTP_GATEWAY_TIME_OUT:
        bit = NGX_HTTP_CACHE_TURBO_USE_STALE_HTTP_504;
        if (transport_failure) {
            bit |= NGX_HTTP_CACHE_TURBO_USE_STALE_TIMEOUT;
        }
        break;
    default:
        /* Every other 5xx (506, 507, 508, 510, 511, ...) is covered only by
         * ANY_5XX, which the default sets and no config token can set alone. */
        bit = (status >= NGX_HTTP_INTERNAL_SERVER_ERROR && status <= 599)
              ? NGX_HTTP_CACHE_TURBO_USE_STALE_ANY_5XX
              : 0;
        break;
    }

    return (mask & bit) != 0;
}


/* P6/O4.2: does `status` mean "the origin is down" for circuit-breaker
 * purposes?
 *
 * ⚠ Deliberately NOT ngx_http_cache_turbo_use_stale_triggers(). The two
 * questions look alike and are not: use_stale answers "may I serve a stale
 * copy instead of this response?", and its mask may legitimately name 403,
 * 404 and 429 -- every one of which is a perfectly HEALTHY origin answering
 * correctly. Feeding those into the breaker would let a 404-heavy site trip
 * its own breaker and start 503-ing everything while the origin was fine: an
 * outage caused by enabling an unrelated stale-serving option. So the breaker
 * has its own, narrower test.
 *
 * 5xx-only, all of them, matching what "origin is down" means at this site.
 * As at the use_stale trigger, a refused connection and a genuine upstream 502
 * are indistinguishable here -- the header filter sees r->headers_out.status
 * and nothing else -- so transport failures arrive as 502/504 and are counted
 * by the same test. */
/* UNIT-EXTRACT breaker-failure BEGIN */
ngx_uint_t
ngx_http_cache_turbo_breaker_is_origin_failure(ngx_uint_t status)
{
    return status >= NGX_HTTP_INTERNAL_SERVER_ERROR && status <= 599;
}


/* P6/O4.2: may this response feed the breaker at all?
 *
 * Factored out of the header filter so the unit suite can drive the REAL
 * admission rule instead of restating it -- a test that re-implements its
 * subject passes whatever the subject does (that is how O4.1's herd bug got
 * certified by its own test). The header filter passes the four facts it has;
 * every argument here is a genuine reason to refuse.
 *
 *   served       -- OUR cache serve. Replaying our own body says nothing about
 *                   the origin, and feeding it back would read a dead origin
 *                   as healthy for as long as the cache kept serving.
 *   from_origin  -- the response really came off the wire. TWO conditions, and
 *                   both are needed:
 *
 *                   r->upstream != NULL, because !served does NOT mean the
 *                   origin was contacted -- an only-if-cached miss is answered
 *                   504 locally (module.c:4422, :5002) with no upstream at
 *                   all, and counting those lets a client trip a healthy
 *                   breaker with a request header.
 *
 *                   !r->cached, because r->upstream being non-NULL only means
 *                   the upstream subsystem was initialised, NOT that it spoke
 *                   to anyone. When cache-turbo is stacked in front of
 *                   proxy_cache / fastcgi_cache (a documented setup, see the
 *                   README), ngx_http_upstream_cache_send() sets r->cached = 1
 *                   and serves from nginx's OWN disk cache with r->upstream
 *                   already allocated. Those responses are somebody else's
 *                   cache hits: counting them lets nginx's disk cache clear a
 *                   real failure run, or close a HALF_OPEN breaker without any
 *                   probe ever reaching the origin -- the breaker would go
 *                   blind for exactly as long as the disk cache kept serving.
 *   is_main      -- subrequests other than our own warm fetch have their own
 *                   lifecycle and are not the origin conversation we track.
 *   threshold    -- the breaker's off-switch. _breaker_record()'s success path
 *                   returns before the threshold check and writes
 *                   breaker_fails = 0 regardless, so "off" is only free if the
 *                   call is skipped here.
 */
ngx_uint_t
ngx_http_cache_turbo_breaker_should_record(ngx_uint_t served,
    ngx_uint_t from_origin, ngx_uint_t is_main, ngx_uint_t threshold)
{
    return !served && from_origin && is_main && threshold > 0;
}


/* Did this response actually come off the wire? Split out so the two
 * conditions are testable together rather than assembled inline at the call
 * site: an inline expression is invisible to the unit slice, so reversing or
 * dropping half of it would leave every test green.
 *
 * `upstream` is r->upstream != NULL, `native_cached` is r->cached (always 0
 * where NGX_HTTP_CACHE is off, hence no #if here -- the caller resolves that).
 * See the argument notes on _breaker_should_record() for why both are needed.
 */
ngx_uint_t
ngx_http_cache_turbo_breaker_from_origin(ngx_uint_t upstream,
    ngx_uint_t native_cached)
{
    return upstream && !native_cached;
}
/* P6/O4.3-O4.4: may the pre-origin gate (or the outcome-recording site)
 * consult/feed the breaker for this request?
 *
 * Factored out for the same reason _breaker_should_record() was: the unit suite
 * must drive the REAL admission rule rather than restate it. Restated rules
 * pass whatever the subject does, which is precisely how O4.1's herd bug got
 * certified green by its own test.
 *
 * Full predicate, O4.4: clcf->enable && clcf->breaker_enable &&
 * breaker_threshold > 0 && breaker_window > 0. Three independent off-switches
 * on top of the module's own enable flag -- cache_turbo_breaker off,
 * cache_turbo_breaker_threshold 0, or cache_turbo_breaker_window 0 -- any one
 * of which must make this false. breaker_window matters here even though the
 * pre-origin gate itself never reads it: a threshold with no window is a
 * meaningless "trip after N failures ever", and admitting that config to the
 * state machine would let a handful of failures over the server's entire
 * uptime eventually trip a breaker nobody configured a trip window for.
 *
 * ⚠ None of these fields are tuning knobs once false is reached here --
 * together they are the off-switch, and skipping the call matters beyond
 * saving an shm read: _breaker_state() is NOT a pure getter -- it performs
 * the due OPEN -> HALF_OPEN promotion. Consulting it while the breaker is
 * disabled would drive a state machine that nothing is feeding outcomes into
 * (the O4.2 recording site is gated on this same predicate), so a zone could
 * be promoted to probe with no probe ever reporting back.
 *
 * Takes clcf directly rather than individual fields: every call site already
 * has clcf in scope, and a struct pointer can't drift out of sync with a
 * field the way four positional scalar arguments could. */
ngx_uint_t
ngx_http_cache_turbo_breaker_should_consult(
    ngx_http_cache_turbo_loc_conf_t *clcf)
{
    return clcf->enable && clcf->breaker_enable
           && clcf->breaker_threshold > 0
           && clcf->breaker_window > 0;
}


/* P6/O4.3: turn a breaker state into the serve-path verdict.
 *
 * Returns one of the BRK_ACT_* actions below. Split from the handler so the
 * three-way mapping is testable without an nginx request: the handler keeps
 * only the mechanics (which body to send, which counter to bump).
 *
 * ⚠ HALF_OPEN maps to PASS, and that is load-bearing rather than a fallback for
 * "not OPEN". A HALF_OPEN verdict is only ever returned to the single request
 * that WON the promotion CAS, and that promotion is a lease which only
 * _breaker_record() releases. Mapping it to SERVE (or to a 503) would answer
 * that request from cache, so nothing would ever reach the origin, no outcome
 * would ever be recorded, and the breaker would sit OPEN until the lease
 * expired -- re-promoting one doomed probe per window, forever. The probe MUST
 * go to the origin.
 *
 * ⚠ has_body is the ONLY input that separates SERVE from FAIL, deliberately
 * without any age test. Past the stale window, past stale-if-error, past
 * keep_stale -- the breaker's whole premise is that once the origin is known
 * down, a body of any age beats a 503, and the operator opted into that by
 * enabling the breaker. Adding a freshness condition here would silently turn
 * the feature back into stale-if-error.
 */
ngx_uint_t
ngx_http_cache_turbo_breaker_action(ngx_uint_t state, ngx_uint_t has_body)
{
    /* ⚠ O4.3-c: HALF_OPEN is returned ONLY to the request that won the
     * promotion, and it is terminal -- that request owes the breaker an origin
     * outcome, so it must reach the origin directly rather than falling through
     * into the single-flight machinery, which can park it and answer it from
     * cache on resume. See BRK_ACT_PROBE. */
    if (state == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN) {
        return NGX_HTTP_CACHE_TURBO_BRK_ACT_PROBE;
    }

    if (state != NGX_HTTP_CACHE_TURBO_BREAKER_OPEN) {
        return NGX_HTTP_CACHE_TURBO_BRK_ACT_PASS;
    }

    return has_body ? NGX_HTTP_CACHE_TURBO_BRK_ACT_SERVE
                    : NGX_HTTP_CACHE_TURBO_BRK_ACT_FAIL;
}
/* UNIT-EXTRACT breaker-failure END */


/* P5-5r: count peer attempts that FAILED before the one whose status this
 * response reports, i.e. every ngx_http_upstream_state_t entry in
 * r->upstream_states except the last (r->upstream->state, already handled
 * by the caller via ngx_http_cache_turbo_breaker_is_origin_failure() /
 * ngx_http_cache_turbo_transport_failure()).
 *
 * Not part of the UNIT-EXTRACT breaker-failure block above: this one walks
 * upstream_states. ci/tests/unit/test_breaker_retry.c drives it with its own
 * stubs, t/breaker-retry-count.t with real requests.
 *
 * WHY a prior attempt counts as a failure without re-deriving is_origin_failure
 * on its recorded `status`: a retried attempt's status field is only ever
 * meaningful when nginx itself decided to retry past it, and nginx retries
 * past 5xx (via proxy_next_upstream's default) or a transport failure (no
 * status at all, header_time == -1) -- see the same -1 sentinel
 * ngx_http_cache_turbo_transport_failure() reads on the CURRENT attempt.
 * Reusing breaker_is_origin_failure() on a retried entry's `status` handles
 * both: a transport failure leaves `status` at 0 (ngx_memzero at push time,
 * ngx_http_upstream_connect() above), which is outside the 500..599 range
 * and would go uncounted by is_origin_failure() alone -- so this function
 * treats header_time == -1 as an additional failure signal, exactly
 * mirroring ngx_http_cache_turbo_transport_failure()'s own test, rather than
 * inventing a second one.
 *
 * Only counts entries STRICTLY BEFORE the last: the last entry is the
 * response this filter is already handling via the existing single-status
 * path in the caller, and counting it again here would double-count that
 * exact outcome. A request with only one attempt (the common case, no
 * retry occurred) returns 0 -- this function changes nothing when
 * proxy_next_upstream never fired.
 *
 * Only the last upstream's entries count. An internal redirect (error_page,
 * X-Accel-Redirect) keeps upstream_states, and nginx pushes an empty entry
 * before the next upstream: no peer, zero header_time. An earlier upstream's
 * attempts belong to another backend, and may be another zone. A connect that
 * failed before it had a peer has header_time -1 and is not such an entry. */
ngx_uint_t
ngx_http_cache_turbo_breaker_retry_failures(ngx_http_request_t *r)
{
    ngx_http_upstream_state_t  *state;
    ngx_uint_t                  i, n, fails;

    if (r->upstream_states == NULL || r->upstream_states->nelts < 2) {
        return 0;
    }

    state = r->upstream_states->elts;
    n     = r->upstream_states->nelts - 1; /* exclude the final/current attempt */
    fails = 0;

    for (i = 0; i < r->upstream_states->nelts; i++) {
        if (state[i].peer == NULL
            && state[i].header_time != (ngx_msec_t) -1)
        {
            fails = 0;                        /* the next upstream starts */
            continue;
        }

        if (i < n
            && (state[i].header_time == (ngx_msec_t) -1
                || ngx_http_cache_turbo_breaker_is_origin_failure(
                       state[i].status)))
        {
            fails++;
        }
    }

    return fails;
}




/* Send a small body with the given status and content-type. Returns the rc to
 * propagate/finalize with. Non-static: called from admin.c too. */
ngx_int_t
ngx_http_cache_turbo_send_body(ngx_http_request_t *r, ngx_uint_t status,
    ngx_str_t *body, const char *ctype, size_t ctype_len)
{
    ngx_int_t     rc;
    ngx_buf_t    *b;
    ngx_chain_t  *out;

    r->headers_out.status = status;
    r->headers_out.content_type.data = (u_char *) ctype;
    r->headers_out.content_type.len = ctype_len;
    r->headers_out.content_type_len = ctype_len;
    r->headers_out.content_length_n = body->len;

    b = ngx_create_temp_buf(r->pool, body->len);
    if (b == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    ngx_memcpy(b->pos, body->data, body->len);
    b->last = b->pos + body->len;
    b->last_buf = 1;
    b->last_in_chain = 1;

    out = ngx_alloc_chain_link(r->pool);
    if (out == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    out->buf = b;
    out->next = NULL;

    rc = ngx_http_send_header(r);
    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
        return rc;
    }

    return ngx_http_output_filter(r, out);
}


/* Send a small JSON body. Shared by the admin handler and the async tag-purge
 * completion. Non-static: called from admin.c too. */
ngx_int_t
ngx_http_cache_turbo_send_json(ngx_http_request_t *r, ngx_uint_t status,
    ngx_str_t *body)
{
    return ngx_http_cache_turbo_send_body(r, status, body,
               "application/json", sizeof("application/json") - 1);
}


/* ----- warm (v3-3) --------------------------------------------------------- */

/* NGX_HTTP_CACHE_TURBO_WARM_MAX (cap on URLs warmed per request) moved to
 * admin.c with the only caller, ngx_http_cache_turbo_warm. */


/*
 * Fire one background subrequest for `uri` (+ optional `args`) so the origin is
 * hit and the response stored. BACKGROUND (not IN_MEMORY): IN_MEMORY would make
 * the upstream accumulate into u->buffer via its input filter and bypass the
 * output body-filter chain, so our body filter would never see the bytes and
 * nothing would be cached. BACKGROUND alone lets the proxied response traverse
 * the output filters (our filter captures + stores) while the postpone/write
 * filter discards the client-facing output. See history.md (v3-3).
 *
 * The subrequest is pre-seeded with a ctx whose ->warm bit tells the access /
 * header / body filters to force a miss and capture-store despite r != r->main.
 */

/*
 * Rebuild a warm subrequest's inherited headers into private storage.
 * ngx_http_subrequest() shallow-copies the parent's headers_in, which means an
 * admin warm would otherwise forward the control request's credentials to the
 * origin: Authorization, Proxy-Authorization, Cookie, and private deployment
 * headers are all in the inherited generic list. Dropping only known credential
 * names is not safe because applications invent new ones.
 *
 * Admin warms preserve only Host and User-Agent. Host (including
 * headers_in.server) keeps the selected virtual host and the default
 * $host$request_uri cache key stable; User-Agent preserves the existing warm
 * request identity. Everything else is absent both from the generic list and
 * from the parsed pointer/scalar fields, so a credential cannot survive through
 * a second representation.
 *
 * SWR and HEAD warms are ordinary representation refreshes, not admin control
 * requests. They retain their inherited representation/key headers (for
 * example Accept-Language, Accept-Encoding, and Origin), while continuing to
 * drop every Cookie header as the old warm_anonymize() contract required.
 * The client's If-None-Match and If-Modified-Since describe its own copy, not
 * the stored entry, and a 304 to them leaves nothing to store. They are dropped
 * too; validators from the stored entry are added explicitly afterward.
 * The parent request and its header elements are never mutated.
 */
#define NGX_HTTP_CACHE_TURBO_WARM_HEADER_CAP  4

static void
ngx_http_cache_turbo_warm_rebuild_headers(ngx_http_request_t *sr,
    ngx_table_elt_t *storage, ngx_uint_t capacity, ngx_flag_t admin)
{
    ngx_http_headers_in_t  inherited;
    ngx_list_part_t       *part;
    ngx_table_elt_t       *allowed[2], *nh;
    ngx_table_elt_t       *h;
    ngx_uint_t             i;

    inherited = sr->headers_in;

    /* storage was reserved BEFORE ngx_http_subrequest() posted sr. Building
     * this private list therefore cannot fail after the subrequest becomes
     * live, and no failure path ever restores an inherited list. */
    if (admin) {
        /* Zero the WHOLE parsed-header representation. Clearing only the list
         * would leave e.g. authorization, proxy_authorization (new nginx),
         * user/pass (Basic auth), or Cookie's version-specific parsed field
         * pointing into the admin request. */
        ngx_memzero(&sr->headers_in, sizeof(ngx_http_headers_in_t));
    }

    sr->headers_in.headers.part.elts = storage;
    sr->headers_in.headers.part.nelts = 0;
    sr->headers_in.headers.part.next = NULL;
    sr->headers_in.headers.last = &sr->headers_in.headers.part;
    sr->headers_in.headers.size = sizeof(ngx_table_elt_t);
    sr->headers_in.headers.nalloc = capacity;
    sr->headers_in.headers.pool = sr->pool;

    if (!admin) {
        part = &inherited.headers.part;
        h = part->elts;

        for (i = 0; /* void */; i++) {
            if (i >= part->nelts) {
                if (part->next == NULL) {
                    break;
                }
                part = part->next;
                h = part->elts;
                i = 0;
            }

            if (h[i].key.len == sizeof("Cookie") - 1
                && ngx_strncasecmp(h[i].key.data, (u_char *) "Cookie",
                                   sizeof("Cookie") - 1) == 0)
            {
                continue;
            }

            if ((h[i].key.len == sizeof("If-None-Match") - 1
                 && ngx_strncasecmp(h[i].key.data, (u_char *) "If-None-Match",
                                    sizeof("If-None-Match") - 1) == 0)
                || (h[i].key.len == sizeof("If-Modified-Since") - 1
                    && ngx_strncasecmp(h[i].key.data,
                                       (u_char *) "If-Modified-Since",
                                       sizeof("If-Modified-Since") - 1) == 0))
            {
                continue;
            }

            nh = &storage[sr->headers_in.headers.part.nelts++];
            *nh = h[i];
        }

#if (nginx_version >= 1023000)
        sr->headers_in.cookie = NULL;
#else
        sr->headers_in.cookies.nelts = 0;
#endif
        sr->headers_in.if_none_match = NULL;
        sr->headers_in.if_modified_since = NULL;

        return;
    }

    allowed[0] = inherited.host;
    allowed[1] = inherited.user_agent;

    sr->headers_in.server = inherited.server;
    sr->headers_in.content_length_n = -1;
    sr->headers_in.keep_alive_n = -1;
    sr->headers_in.msie = inherited.msie;
    sr->headers_in.msie6 = inherited.msie6;
    sr->headers_in.opera = inherited.opera;
    sr->headers_in.gecko = inherited.gecko;
    sr->headers_in.chrome = inherited.chrome;
    sr->headers_in.safari = inherited.safari;
    sr->headers_in.konqueror = inherited.konqueror;

    for (i = 0; i < 2; i++) {
        if (allowed[i] == NULL) {
            continue;
        }

        nh = &storage[sr->headers_in.headers.part.nelts++];
        *nh = *allowed[i];

        /* The core counts request headers since nginx 1.29.8 and Angie 1.8.0
         * (which reports nginx 1.27.3). Older cores have no such field and
         * no limit that needs it. */
#if (nginx_version >= 1029008                                                 \
     || (defined(angie_version) && angie_version >= 1008000))
        sr->headers_in.count++;
#endif

        if (i == 0) {
            sr->headers_in.host = nh;
        } else {
            sr->headers_in.user_agent = nh;
        }
    }
}

/* What a warm subrequest gives back when it ends: its refresh slot (P3-7) and
 * its refresh outcome (CT-STATS-OUTCOMES-STORE-REFRESH). One record per
 * subrequest, reachable two ways:
 *   - warm_done(), when the subrequest is finalized for the last time;
 *   - the pool cleanup, for a subrequest that never gets that far.
 * The pool belongs to the client request (nginx gives a subrequest its
 * parent's pool), so the cleanup alone would hold the slot until the client has
 * read its whole answer. warm_settle() clears what it gave back, so the second
 * caller finds nothing. */
typedef struct {
    ngx_http_post_subrequest_t    ps;
    ngx_http_cache_turbo_zone_t  *z;
    ngx_http_cache_turbo_ctx_t   *wctx;    /* set when the outcome is tracked */
    unsigned                      slot:1;  /* holds a refresh slot            */
} ngx_http_cache_turbo_warm_rec_t;

/* Success means the subrequest stored or freshened its entry (refresh_outcome
 * set in the filters); anything else -- a 5xx (even one negative caching
 * stored), transport failure, refused or failed store, a 304 with nothing to
 * freshen, an unfinished body -- is a failure. */
static void
ngx_http_cache_turbo_warm_settle(void *data)
{
    ngx_http_cache_turbo_warm_rec_t  *rec = data;
    ngx_http_cache_turbo_ctx_t       *wctx;

    if (rec->slot) {
        rec->slot = 0;
        ngx_http_cache_turbo_shm_bg_release(rec->z);
    }

    wctx = rec->wctx;
    if (wctx == NULL) {
        return;
    }
    rec->wctx = NULL;

    if (wctx->refresh_outcome == 1) {
        (void) ngx_atomic_fetch_add(
                   &ngx_http_cache_turbo_zone_sh(rec->z)->refresh_successes, 1);
    } else {
        (void) ngx_atomic_fetch_add(
                   &ngx_http_cache_turbo_zone_sh(rec->z)->refresh_failures, 1);
    }
}

/*
 * P1-4: push one validator header (If-None-Match from a stored ETag, or
 * If-Modified-Since from a stored Last-Modified) onto a warm/refresh
 * subrequest's private headers_in list, the same list warm_rebuild_headers()
 * already builds in place. name/value are copied by VALUE (ngx_list_push +
 * struct assignment), matching warm_rebuild_headers()'s existing elements --
 * no new copy semantics introduced here.
 */
static ngx_int_t
ngx_http_cache_turbo_warm_add_validator(ngx_http_request_t *sr,
    const char *name, size_t name_len, u_char *value, size_t value_len)
{
    ngx_table_elt_t  *h;

    h = ngx_list_push(&sr->headers_in.headers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    h->hash = 1;
    h->key.data = (u_char *) name;
    h->key.len = name_len;
    h->value.data = value;
    h->value.len = value_len;
    h->lowcase_key = (u_char *) name;   /* markers below are already lower */
#if (nginx_version >= 1023000)
    h->next = NULL;
#endif

    return NGX_OK;
}

/*
 * P1-4: inject If-None-Match / If-Modified-Since onto a background-refresh
 * subrequest from the entry's CURRENTLY STORED blob, so stale-while-revalidate
 * refreshes can be answered 304 by the origin instead of always paying a full
 * body -- see PLAN-optimize.md row P1-4. `snap`/`snap_len` is the pinned blob
 * copy the caller already holds (SWR callers only; the admin warm path passes
 * NULL/0 and gets today's unconditional GET). Only a validator the entry
 * ACTUALLY has is injected: an entry stored without an ETag and without a
 * Last-Modified still produces an unconditional GET, and so does an entry
 * whose matching 304 the renewal would decline, or already declined once: that
 * answer has no body to store, so the entry would stay stale. The 304 handler
 * separately checks the origin's validator and the pinned generation before
 * renewing the entry. wctx->refresh_conditional records an injected validator.
 */
static void
ngx_http_cache_turbo_warm_inject_validators(ngx_http_request_t *sr,
    ngx_http_cache_turbo_ctx_t *wctx,
    const ngx_http_cache_turbo_loc_conf_t *clcf, u_char *snap, size_t snap_len)
{
    ngx_int_t                          rc;
    ngx_http_cache_turbo_blob_hdr_t    bh;
    ngx_http_cache_turbo_blob_href_t  *refs;
    const u_char                      *body_start;
    uint32_t                           i;
    u_char                             *etag = NULL, *lastmod = NULL;
    size_t                              etag_len = 0, lastmod_len = 0;

    if (snap == NULL || snap_len == 0
        || ngx_http_cache_turbo_blob_renew_declined(snap))
    {
        return;
    }

    if (ngx_http_cache_turbo_blob_validate(snap, snap_len, &bh, NULL,
                                           &body_start, sr->pool, &refs,
                                           NULL, 0)
        != NGX_OK)
    {
        return;
    }

    if (!ngx_http_cache_turbo_304_renewable(clcf, bh.flags,
                                    ngx_http_cache_turbo_blob_tags(snap, NULL)))
    {
        return;
    }

    for (i = 0; i < bh.nheaders; i++) {
        uint32_t  nl = refs[i].nlen;

        if (nl == sizeof("ETag") - 1
            && ngx_strncasecmp((u_char *) refs[i].name, (u_char *) "ETag", nl)
               == 0)
        {
            etag = (u_char *) refs[i].val;
            etag_len = refs[i].vlen;

        } else if (nl == sizeof("Last-Modified") - 1
                   && ngx_strncasecmp((u_char *) refs[i].name,
                                     (u_char *) "Last-Modified", nl) == 0)
        {
            lastmod = (u_char *) refs[i].val;
            lastmod_len = refs[i].vlen;
        }
    }

    /* If-None-Match takes precedence over If-Modified-Since on the response
     * side (RFC 7232 SS6); mirror that here by preferring ETag when both are
     * present, matching ngx_http_cache_turbo_not_modified()'s own order. */
    rc = NGX_DECLINED;
    if (etag != NULL && etag_len > 0) {
        rc = ngx_http_cache_turbo_warm_add_validator(sr,
                 "If-None-Match", sizeof("If-None-Match") - 1,
                 etag, etag_len);

    } else if (lastmod != NULL && lastmod_len > 0) {
        rc = ngx_http_cache_turbo_warm_add_validator(sr,
                 "If-Modified-Since", sizeof("If-Modified-Since") - 1,
                 lastmod, lastmod_len);
    }

    wctx->refresh_conditional = (rc == NGX_OK);
}

/* Runs on every finalize of a warm subrequest and also marks it as ours: an
 * internal redirect (error_page, X-Accel-Redirect, a named location) clears
 * r->ctx but keeps r->post_subrequest.
 *
 * nginx finalizes a request again after a status it answers with an error page,
 * and that page may come from the origin, so the slot is kept until a finalize
 * that nothing follows. An error ends the client request as well; its pool
 * cleanup then settles, after nginx has closed the upstream connection. */
static ngx_int_t
ngx_http_cache_turbo_warm_done(ngx_http_request_t *r, void *data, ngx_int_t rc)
{
    if (rc == NGX_ERROR
        || rc >= NGX_HTTP_SPECIAL_RESPONSE
        || rc == NGX_HTTP_CREATED
        || rc == NGX_HTTP_NO_CONTENT
        || r->connection->error)
    {
        return rc;
    }

    ngx_http_cache_turbo_warm_settle(data);

    return rc;
}

ngx_uint_t
ngx_http_cache_turbo_is_warm(ngx_http_request_t *r)
{
    return r->post_subrequest != NULL
           && r->post_subrequest->handler == ngx_http_cache_turbo_warm_done;
}


/* The retirement operation now records the outcome independently of the
 * subrequest. Its execution slot still belongs to the subrequest cleanup. */
ngx_http_cache_turbo_zone_t *
ngx_http_cache_turbo_warm_defer_outcome(ngx_http_request_t *r)
{
    ngx_http_cache_turbo_warm_rec_t  *rec;

    if (!ngx_http_cache_turbo_is_warm(r)) {
        return NULL;
    }

    rec = r->post_subrequest->data;
    if (rec->wctx == NULL) {
        return NULL;
    }

    rec->wctx = NULL;
    return rec->z;
}


/* Non-static: called from admin.c's warm dispatch too. */
ngx_int_t
ngx_http_cache_turbo_warm_one(ngx_http_request_t *r, ngx_str_t *uri,
    ngx_str_t *args, u_char *snap, size_t snap_len,
    ngx_http_cache_turbo_ctx_t **ctx_out, ngx_str_t *unparsed_uri_src)
{
    ngx_uint_t                              flags;
    ngx_http_request_t                     *sr;
    ngx_http_core_loc_conf_t               *ccf;
    ngx_http_cache_turbo_ctx_t             *wctx, *pctx;
    ngx_http_cache_turbo_loc_conf_t        *clcf;
    ngx_http_cache_turbo_zone_t            *z;
    ngx_pool_cleanup_t                     *cln;
    ngx_http_cache_turbo_warm_rec_t        *rec;
    ngx_list_part_t                        *part;
    ngx_table_elt_t                        *warm_headers;
    ngx_uint_t                              warm_header_cap;

    /* P3-7: `r` here is whichever request CALLED warm_one() -- the SWR
     * dice-winner itself (access.c, r is the caching location) OR the admin
     * warm endpoint (admin.c, r is the `cache_turbo_admin` location, which
     * sets admin_zone, never shm_zone). Both name the SAME shared-memory
     * zone in every real deployment (the admin endpoint manages the zone it
     * warms into), so fall back to admin_zone when shm_zone is unset rather
     * than silently treating an admin-triggered warm as capless. */
    clcf = ngx_http_get_module_loc_conf(r, ngx_http_cache_turbo_module);
    if (clcf->shm_zone != NULL) {
        z = clcf->shm_zone->data;
    } else if (clcf->admin_zone != NULL) {
        z = clcf->admin_zone->data;
    } else {
        z = NULL;
    }

    /* Reserve the complete private warm-header list BEFORE posting the
     * subrequest. Once ngx_http_subrequest() succeeds it cannot be cancelled;
     * an allocation failure after that point must never leave the live sr with
     * the admin request's inherited credentials. */
    warm_header_cap = clcf->admin ? NGX_HTTP_CACHE_TURBO_WARM_HEADER_CAP : 1;

    if (!clcf->admin) {
        for (part = &r->headers_in.headers.part; part != NULL;
             part = part->next)
        {
            if (warm_header_cap
                > NGX_MAX_SIZE_T_VALUE / sizeof(ngx_table_elt_t)
                  - part->nelts)
            {
                return NGX_ERROR;
            }

            warm_header_cap += part->nelts;
        }
    }

    warm_headers = ngx_palloc(r->pool,
                       warm_header_cap * sizeof(ngx_table_elt_t));
    if (warm_headers == NULL) {
        return NGX_ERROR;
    }

    /* The record exists before the slot is taken and before the subrequest is
     * posted, so no failure below can lose a slot. */
    cln = ngx_pool_cleanup_add(r->pool,
                               sizeof(ngx_http_cache_turbo_warm_rec_t));
    if (cln == NULL) {
        return NGX_ERROR;
    }
    rec = cln->data;
    ngx_memzero(rec, sizeof(ngx_http_cache_turbo_warm_rec_t));
    rec->ps.handler = ngx_http_cache_turbo_warm_done;
    rec->ps.data = rec;
    rec->z = z;
    cln->handler = ngx_http_cache_turbo_warm_settle;

    /* P3-7: zone-wide cap on concurrent background-refresh subrequests.
     * 0 (the default) is the "unlimited" sentinel. At the cap nothing is
     * posted: the caller's stale copy is served without a regen. */
    if (z != NULL && clcf->background_update_max != 0) {
        if (ngx_http_cache_turbo_shm_bg_acquire(z,
                (ngx_uint_t) clcf->background_update_max) != NGX_OK)
        {
            return NGX_DECLINED;
        }
        rec->slot = 1;
    }

    /* A named location, and a location that rewrote the URI with "break",
     * cannot be found again by the URI. Start the refresh in the location of
     * this request, or it would fetch the page of another one. */
    pctx = ngx_http_get_module_ctx(r, ngx_http_cache_turbo_module);
    ccf = ngx_http_get_module_loc_conf(r, ngx_http_core_module);
    flags = NGX_HTTP_SUBREQUEST_BACKGROUND;
    if (!clcf->admin && pctx != NULL
        && (pctx->place_by_name
            || (ccf->name.len > 0 && ccf->name.data[0] == '@')))
    {
        flags |= NGX_HTTP_SUBREQUEST_CLONE;
    }

    if (ngx_http_subrequest(r, uri, args->len ? args : NULL, &sr, &rec->ps,
                            flags)
        != NGX_OK)
    {
        ngx_http_cache_turbo_warm_settle(rec);
        return NGX_ERROR;
    }

    /* A clone takes the method of a HEAD request too. */
    sr->method = NGX_HTTP_GET;
    sr->method_name = ngx_http_core_get_method;

    /* Sanitise immediately: every operation below can fail while the posted
     * subrequest remains live, so none may run while sr still owns the admin
     * request's shallow-copied credential headers. This rebuild cannot fail;
     * its storage was reserved before ngx_http_subrequest(). */
    ngx_http_cache_turbo_warm_rebuild_headers(sr, warm_headers,
                                               warm_header_cap, clcf->admin);

    /* Seed the ctx FIRST, before anything below that can fail. A background
     * subrequest cannot be unwound once ngx_http_subrequest() has posted it, so
     * an early return here leaves `sr` live but ctx-less -- its body is still
     * dropped (ngx_http_cache_turbo_is_warm()), but nothing captures it.
     * Allocating the ctx up front means every failure arm below leaves a
     * subrequest that still stores its response.
     *
     * P3-7: the slot survives this and the injected failure below: the record
     * above gives it back when the subrequest ends. */
    wctx = ngx_pcalloc(sr->pool, sizeof(ngx_http_cache_turbo_ctx_t));
    if (wctx == NULL) {
        return NGX_HTTP_CACHE_TURBO_WARM_POSTED_ERROR;
    }
    wctx->warm = 1;
    wctx->place_uri = sr->uri.data;

    /* A refresh starts where the pass is that serves the page, so its page
     * belongs to the place of that pass. It makes no cache lookup, so it also
     * stores under the auto-Vary purge generation that pass resolved. */
    if (pctx != NULL && !clcf->admin) {
        wctx->vary_gen = pctx->vary_gen;
        wctx->place_flags = pctx->place_flags;
        wctx->place_by_name = pctx->place_by_name;
        wctx->place_status = r->err_status;

        /* A clone can start behind the access handler, which would set it. */
        if (flags & NGX_HTTP_SUBREQUEST_CLONE) {
            ngx_memcpy(wctx->place, pctx->place,
                       NGX_HTTP_CACHE_TURBO_PLACE_LEN);
            wctx->place_known = pctx->place_known;
        }
    }

    /* An admin warm has no such pass: its access handler reads the generation. */
    if (clcf->admin) {
        wctx->vary_gen_lookup = 1;
    }

    ngx_http_set_ctx(sr, wctx, ngx_http_cache_turbo_module);
    ngx_http_cache_turbo_breaker_watch(sr, wctx,
        ngx_http_get_module_loc_conf(sr, ngx_http_cache_turbo_module));

    /* CT-STATS-OUTCOMES-STORE-REFRESH: from here a live refresh is counted
     * exactly once. Admin warms are operator work, not traffic health, and are
     * never tracked (A7). */
    if (z != NULL && !clcf->admin) {
        rec->wctx = wctx;
    }

    /* P5-6: hand the caller the subrequest's ctx so a specialised warm (the
     * HEAD-triggered store) can stamp its own capture flags on it. Published
     * HERE -- immediately after the ctx exists and BEFORE the failure arms
     * below -- because a subrequest that has been posted cannot be unwound:
     * an arm returning NGX_ERROR below still leaves `sr` live and still
     * running through our body filter, so a caller that only learns the ctx
     * on NGX_OK would miss exactly those cases and the blob would be stored
     * WITHOUT its flag. Publishing early makes the stamp unconditional on
     * the subrequest's existence rather than on warm_one()'s return value. */
    if (ctx_out != NULL) {
        *ctx_out = wctx;
    }

    /* Admin warms are already anonymous by strict rebuild; ordinary refreshes
     * retain representation headers but have had Cookie removed.
     *
     * P3-7: this is the fault-injectable arm for the bg_inflight leak test,
     * deliberately NOT the ctx-alloc arm just above. ctx is already seeded by
     * this point, so a forced failure here still leaves a subrequest that
     * captures and stores -- unlike forcing wctx == NULL (see the comment on
     * the ctx alloc above). */
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    if (clcf->test_warm_ctx_fail) {
        return NGX_HTTP_CACHE_TURBO_WARM_POSTED_ERROR;
    }
#endif

    /* P1-4: inject a conditional validator from the currently stored blob (if
     * any) AFTER the private headers list has been rebuilt. An injection before
     * it would land in the OLD (still shared-with-parent) list and be discarded
     * when the rebuild replaces it. */
    /* The SWR caller pinned snap on the pool shared with this subrequest. */
    wctx->refresh_blob = snap;
    ngx_http_cache_turbo_warm_inject_validators(sr, wctx, clcf, snap, snap_len);

    /* Force a clean GET to the origin regardless of the admin request's method
     * (the admin POST is what triggered the warm). header_only stays 0: unlike
     * core SWR (which relies on the native file cache and can set header_only=1),
     * cache-turbo captures the body in its OWN body filter, so the full origin
     * body must stream through the filter chain to be stored. header_only=1
     * suppresses that streaming and the warm entry is never populated
     * (test_warm_populates). */
    sr->header_only = 0;

    /*
     * ⚠ UB-PROXYNULLURI. A subrequest is `internal` and, unlike the client
     * request it was spawned from, ngx_http_subrequest() leaves
     * sr->valid_unparsed_uri at 0 (it is only copied under
     * NGX_HTTP_SUBREQUEST_CLONE). That single bit decides which branch
     * ngx_http_proxy_create_request() takes for a `proxy_pass` whose URL has
     * NO URI component (`proxy_pass http://host;` -- no trailing slash, no
     * path), where ctx->vars.uri is the zeroed {0, NULL}:
     *
     *   valid_unparsed_uri=1 -> the unparsed_uri branch; 1383 never runs.
     *   valid_unparsed_uri=0 -> the else branch, whose copy is guarded ONLY by
     *                           r->valid_location (1 for every subrequest)
     *                           and NOT by ctx->vars.uri.len -- unlike the
     *                           length pass a hundred lines above, which does
     *                           test both. So it reaches
     *                           ngx_copy(dst, NULL, 0) == memcpy(dst, NULL, 0),
     *                           which is undefined behaviour: passing NULL for
     *                           a parameter declared __attribute__((nonnull))
     *                           even with n == 0.
     *
     * Under -fsanitize=undefined with halt_on_error=1 that ABORTS THE WORKER
     * mid-request, so the client sees a connection closed with no response.
     * Reproduced deterministically (nginx 1.31.3, gcc 14.2.0):
     *
     *   src/http/modules/ngx_http_proxy_module.c:1383:23: runtime error:
     *   null pointer passed as argument 2, which is declared to never be null
     *       #0 ngx_http_proxy_create_request  ngx_http_proxy_module.c:1383
     *       #1 ngx_http_upstream_init_request ngx_http_upstream.c:669
     *       ...
     *       #8 ngx_http_run_posted_requests   ngx_http_request.c:2648
     *
     * frame #8 being this very subrequest running off the posted-request
     * queue. It is latent nginx-core UB -- an ordinary internal redirect into
     * the same location shape reaches it too -- but a warm subrequest is one
     * of the ways to get there, so fix it where we control the code.
     *
     * THE FIX, and why it is safe rather than a workaround: this subrequest's
     * URI is `uri`/`args` as handed to us. When those are byte-identical to
     * the parent's own r->uri/r->args -- which is the case for EVERY internal
     * warm (SWR background refresh, the cache_turbo_store_head HEAD warm):
     * they pass &r->uri and &r->args verbatim -- then r->unparsed_uri is by
     * construction the raw form of this exact request target, and the
     * unparsed_uri branch emits precisely what the parent's own proxy_pass
     * would emit for the same location. Inheriting the bit is therefore not a
     * behaviour change; it restores the branch the client request already
     * takes.
     *
     * The admin warm endpoint (admin.c) passes an OPERATOR-SUPPLIED uri that
     * has nothing to do with r->unparsed_uri, so the bit stays 0 there -- the
     * upstream request line must be built from OUR uri, never from the admin
     * POST's. Fail safe: the comparison below is the whole gate.
     *
     * When the inherit gate does not apply, the admin path still needs SOME
     * valid_unparsed_uri=1 text to avoid the same UB, so it hands us
     * `unparsed_uri_src` -- the still-percent-escaped request-target text as
     * it appeared in the operator's warm list, taken BEFORE admin.c's own
     * ngx_unescape_uri() decoded `uri` into r->pool. That text is exactly
     * what belongs on the wire (unparsed_uri is copied verbatim into the
     * upstream request line, so it must already be escaped -- passing the
     * decoded `uri` here would send an unescaped path upstream). Synthesise
     * a private copy in the SUBREQUEST's own pool (never the parent's, and
     * never reused across warms) so its lifetime matches sr and it cannot be
     * mutated out from under a concurrent warm sharing the same admin
     * request. */
    if (r->valid_unparsed_uri
        && uri->len == r->uri.len
        && (uri->len == 0
            || ngx_memcmp(uri->data, r->uri.data, uri->len) == 0)
        && args->len == r->args.len
        && (args->len == 0
            || ngx_memcmp(args->data, r->args.data, args->len) == 0))
    {
        sr->valid_unparsed_uri = 1;

    } else if (unparsed_uri_src != NULL) {
        u_char  *up;

        up = ngx_pnalloc(sr->pool, unparsed_uri_src->len);
        if (up == NULL) {
            return NGX_HTTP_CACHE_TURBO_WARM_POSTED_ERROR;
        }
        ngx_memcpy(up, unparsed_uri_src->data, unparsed_uri_src->len);

        sr->unparsed_uri.data = up;
        sr->unparsed_uri.len = unparsed_uri_src->len;
        sr->valid_unparsed_uri = 1;
    }

    return NGX_OK;
}



/*
 * $cache_turbo_normalized_args: rebuild r->args dropping denylisted params and
 * sorting what remains by name, prefixed with '?', then append the Vary-aware suffix
 * (v3-4) if enabled. Empty string when there is nothing to keep AND no suffix, so
 * the variable can be concatenated straight into a cache key. The suffix is
 * appended on every path — including the argless ones — so two requests that
 * differ only by encoding/device still split into separate slots. Computed in
 * r->pool; r->args is left untouched so application logic still sees the original
 * query string.
 *
 * Not cacheable, like nginx's own $args: a value read before an internal
 * redirect (try_files) must not stand for the arguments after it.
 */
static ngx_int_t
ngx_http_cache_turbo_normalized_args_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_cache_turbo_loc_conf_t  *clcf;
    ngx_http_cache_turbo_tok_t       *toks;
    u_char                           *p, *last, *amp, *eq, *out, *w;
    u_char                            vbuf[NGX_HTTP_CACHE_TURBO_VARY_SUFFIX_MAX];
    size_t                            total, vlen;
    ngx_uint_t                        n, i, kept;

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_cache_turbo_module);

    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;

    vlen = ngx_http_cache_turbo_vary_suffix(r, clcf->normalize_vary, vbuf);

    /* No args at all (or all stripped below): output is the Vary suffix alone
     * (no '?'). To drop every arg explicitly, use `cache_turbo_normalize_strip *`
     * — a bare '*' is a zero-length prefix that matches every name. */
    if (r->args.len == 0) {
        return ngx_http_cache_turbo_var_set(r, v, vbuf, vlen);
    }

    /* Upper bound on token count = number of '&' + 1. */
    n = 1;
    for (p = r->args.data, last = p + r->args.len; p < last; p++) {
        if (*p == '&') {
            n++;
        }
    }

    if (n > NGX_MAX_SIZE_T_VALUE / sizeof(ngx_http_cache_turbo_tok_t)) {
        return NGX_ERROR;
    }

    /* the token array needs pointer alignment -> ngx_palloc, NEVER ngx_pnalloc
     * (byte-aligned -> UBSan misalign trap; same class as issues C3 / v2c). */
    toks = ngx_palloc(r->pool, n * sizeof(ngx_http_cache_turbo_tok_t));
    if (toks == NULL) {
        return NGX_ERROR;
    }

    /* Split on '&', keep the full "name=value" of each non-denied param. */
    kept = 0;
    total = 0;
    p = r->args.data;
    last = p + r->args.len;
    while (p < last) {
        amp = ngx_strlchr(p, last, '&');
        if (amp == NULL) {
            amp = last;
        }

        if (amp > p) {                       /* skip empty tokens ("&&", "&") */
            eq = ngx_strlchr(p, amp, '=');

            /* toks has room for every token, so fill the slot first */
            toks[kept].data = p;
            toks[kept].len = (size_t) (amp - p);
            toks[kept].nlen = (size_t) ((eq ? eq : amp) - p);

            if (!ngx_http_cache_turbo_tok_denied(clcf, &toks[kept])) {
                total += toks[kept].len;
                kept++;
            }
        }

        /* amp == last is the ordinary final-token case.  `last` is already
         * the permitted one-past pointer; forming last + 1 is undefined C
         * even though the next loop condition would reject it before a
         * dereference.  Advance only when ngx_strlchr() found a real '&'. */
        p = (amp < last) ? amp + 1 : amp;
    }

    if (kept == 0) {
        /* every arg denied: output is the Vary suffix alone (no '?'). */
        return ngx_http_cache_turbo_var_set(r, v, vbuf, vlen);
    }

    /* R3-1 DoS bound. The sort below is an insertion sort -- O(n^2) -- and this variable is the DEFAULT
     * cache key's args component, evaluated BEFORE the cache lookup, so a hit
     * cannot absorb the cost. `kept` is bounded only by r->args.len (~8k), i.e.
     * thousands of params from one unauthenticated request: 4000 params cost
     * ~23 ms of worker CPU. Above the cap, skip normalization entirely and key
     * on the RAW arg string: the request is still served correctly and two
     * identical over-cap requests still produce the same key -- the query is
     * just not order-/junk-normalized. 0 = unlimited (pre-R3-1 behaviour). */
    if (clcf->normalize_max_args > 0
        && kept > (ngx_uint_t) clcf->normalize_max_args)
    {
        total = 1 + r->args.len + vlen;

        out = ngx_pnalloc(r->pool, total);
        if (out == NULL) {
            return NGX_ERROR;
        }

        w = out;
        *w++ = '?';
        w = ngx_cpymem(w, r->args.data, r->args.len);
        if (vlen) {
            w = ngx_cpymem(w, vbuf, vlen);
        }

        v->len = w - out;
        v->data = out;

        return NGX_OK;
    }

    /* Sort by name so ?b=2&a=1 and ?a=1&b=2 normalize identically, while
     * ?a=1&a=2 and ?a=2&a=1 stay different. */
    ngx_http_cache_turbo_tok_sort(toks, kept);

    total += 1 + (kept - 1);                  /* leading '?' + '&' separators  */
    total += vlen;                            /* Vary suffix (v3-4)            */

    out = ngx_pnalloc(r->pool, total);        /* raw bytes -> pnalloc is fine  */
    if (out == NULL) {
        return NGX_ERROR;
    }

    w = out;
    *w++ = '?';
    for (i = 0; i < kept; i++) {
        if (i) {
            *w++ = '&';
        }
        w = ngx_cpymem(w, toks[i].data, toks[i].len);
    }
    if (vlen) {
        w = ngx_cpymem(w, vbuf, vlen);
    }

    v->len = w - out;
    v->data = out;

    return NGX_OK;
}


static ngx_str_t  ngx_http_cache_turbo_normalized_args_name =
    ngx_string("cache_turbo_normalized_args");


/*
 * $cache_turbo_beta — the beta the SWR dice would use for a request in this
 * location right now (×1000), i.e. the static preset/explicit beta, or, when
 * cache_turbo_autotune is on and a live verdict is published, that verdict
 * re-clamped to this location's preset band. Read-only introspection (v4-3): lets
 * an operator log the live tuning, and lets the test suite observe the per-location
 * band clamp (the zone-level verdict in the admin stats is pre-clamp). Not
 * cacheable — it tracks live autotune state. */
static ngx_str_t  ngx_http_cache_turbo_beta_name =
    ngx_string("cache_turbo_beta");


/*
 * $cache_turbo_active (Q1) — "1" when cache-turbo is engaged for this request
 * (enabled, cacheable method, main request) AND cache_turbo_suppress_native is
 * on for the location; "0" otherwise. Wire it into a stacked native cache as
 * `proxy_no_cache $cache_turbo_active; proxy_cache_bypass $cache_turbo_active;`
 * so proxy_cache/fastcgi_cache defers to cache-turbo instead of double-caching.
 * With suppress_native off (default) it is always "0", so the wiring is a safe
 * no-op until the operator opts in. Not cacheable — it is per-request state. */
static ngx_str_t  ngx_http_cache_turbo_active_name =
    ngx_string("cache_turbo_active");


/*
 * $cache_turbo_status — the per-request serve outcome, for access logging.
 * Tokens mirror nginx's $upstream_cache_status so the two can be graphed
 * together:
 *   HIT     served fresh from L1/L2
 *   STALE   served stale while a refresh runs (incl. stale-if-error)
 *   EXPIRED a cached entry was found past its serveable window and refetched
 *           from origin (distinct from a true cold miss)
 *   MISS    no serveable entry anywhere -> origin (cold miss / store path), or
 *           an only-if-cached request the cache could not satisfy (504)
 *   BYPASS  skipped to origin by cache_turbo_bypass or a CMS backend preset
 * A request cache-turbo never engaged (cache off / not a main GET) resolves to
 * "-" (not_found). Drop it in a log_format, e.g.
 *   log_format ct '$request "$cache_turbo_status" $upstream_response_time';
 */
static ngx_str_t  ngx_http_cache_turbo_status_name =
    ngx_string("cache_turbo_status");

static ngx_str_t  ngx_http_cache_turbo_compression_name =
    ngx_string("cache_turbo_compression");

static ngx_str_t  ngx_http_cache_turbo_compression_page_name =
    ngx_string("cache_turbo_compression_page");

/* Original length and media type of a locally generated cache-hit 304. */
static ngx_int_t
ngx_http_cache_turbo_compression_page_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_cache_turbo_ctx_t  *ctx;
    u_char                     *p, *end;

    *v = ngx_http_variable_null_value;
    v->no_cacheable = 1;
    ctx = ngx_http_get_module_ctx(r, ngx_http_cache_turbo_module);
    if (r->headers_out.status != NGX_HTTP_NOT_MODIFIED || ctx == NULL
        || ctx->conditional_content_type.len == 0
        || ctx->conditional_content_length < 0)
    {
        return NGX_OK;
    }

    p = ngx_pnalloc(r->pool, NGX_OFF_T_LEN + 1 + ctx->conditional_content_type.len);
    if (p == NULL) {
        return NGX_ERROR;
    }

    end = ngx_sprintf(p, "%O %V", ctx->conditional_content_length,
                      &ctx->conditional_content_type);
    v->data = p;
    v->len = end - p;
    return NGX_OK;
}

/* Empty when this location has no Cache Turbo policy. "1" grants permission
 * to negotiate, "0" vetoes it. The MISS decision is ready only after the
 * capture header filter, so earlier reads must never be cached. */
static ngx_int_t
ngx_http_cache_turbo_compression_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_cache_turbo_loc_conf_t  *clcf;
    ngx_http_cache_turbo_ctx_t       *ctx;

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_cache_turbo_module);
    ctx = ngx_http_get_module_ctx(r, ngx_http_cache_turbo_module);

    *v = ngx_http_variable_null_value;
    v->no_cacheable = 1;
    if (!clcf->enable && !clcf->explicit_off) {
        return NGX_OK;
    }

    v->len = 1;
    v->data = (u_char *) (clcf->enable && !clcf->ignore_cc && ctx != NULL
                         && ctx->compression_eligible && !ctx->keyed_cookie
                         && !ctx->req_no_store && !ctx->auto_skip && !ctx->brk_only
                         && ctx->status != NGX_HTTP_CACHE_TURBO_ST_BYPASS
                         && r->main->headers_in.authorization == NULL
                         ? "1" : "0");
    return NGX_OK;
}


/*
 * $cache_turbo_serve_reason (S7.2) -- the UNFOLDED per-request serve outcome,
 * for access logging. Unlike $cache_turbo_status (which folds every non-HIT
 * reason to STALE for $upstream_cache_status compatibility and MUST keep
 * doing so -- do not change that fold), this variable keeps the reason
 * distinct:
 *   FRESH            served fresh from L1/L2 ($cache_turbo_status: HIT)
 *   STALE            served stale while a refresh runs
 *   STALE-IF-ERROR   RFC 5861 serve-on-error replacement
 *   STALE-BREAKER    served stale because the breaker is OPEN/HALF_OPEN
 *   BREAKER-503      breaker OPEN, no serveable copy -> local 503, no origin
 *   LOCK-503         purges held a waiter until 4 * lock_timeout and another
 *                    request still fetches the page -> local 503, no origin
 * A request cache-turbo never engaged, or one that has not yet reached a
 * serve/503 decision, resolves to "-" (not_found) -- same convention as
 * $cache_turbo_status.
 */
static ngx_str_t  ngx_http_cache_turbo_serve_reason_name =
    ngx_string("cache_turbo_serve_reason");


static ngx_int_t
ngx_http_cache_turbo_beta_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_cache_turbo_loc_conf_t  *clcf;
    ngx_http_cache_turbo_zone_t      *z;
    ngx_int_t                         beta;
    u_char                           *p;

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_cache_turbo_module);

    if (clcf->shm_zone == NULL) {
        beta = clcf->beta;            /* not a caching location: static beta */

    } else {
        z = clcf->shm_zone->data;
        beta = ngx_http_cache_turbo_effective_beta(clcf, z);
    }

    p = ngx_pnalloc(r->pool, NGX_INT_T_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    v->len = ngx_sprintf(p, "%i", beta) - p;
    v->data = p;
    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;

    return NGX_OK;
}


/* Header presence is available before access, without a cache location/ctx. */
static ngx_str_t  ngx_http_cache_turbo_origin_preconditions_name =
    ngx_string("cache_turbo_origin_preconditions");

static ngx_int_t
ngx_http_cache_turbo_origin_preconditions_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_uint_t  present;

    present = r->headers_in.if_match != NULL
              || r->headers_in.if_unmodified_since != NULL;
    v->len = 1;
    v->data = (u_char *) (present ? "1" : "0");
    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;

    return NGX_OK;
}


static ngx_int_t
ngx_http_cache_turbo_active_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_cache_turbo_loc_conf_t  *clcf;
    ngx_http_cache_turbo_ctx_t       *ctx;
    ngx_uint_t                        active = 0;

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_cache_turbo_module);
    ctx = ngx_http_get_module_ctx(r, ngx_http_cache_turbo_module);

    if (clcf->enable && clcf->suppress_native && ctx && ctx->ct_active) {
        active = 1;
    }

    v->len = 1;
    v->data = (u_char *) (active ? "1" : "0");
    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;

    return NGX_OK;
}


/* Keep in sync with the NGX_HTTP_CACHE_TURBO_ST_* macros in the .h. */
static ngx_str_t
ngx_http_cache_turbo_status_str(ngx_uint_t st)
{
    static ngx_str_t  hit = ngx_string("HIT");
    static ngx_str_t  stale = ngx_string("STALE");
    static ngx_str_t  bypass = ngx_string("BYPASS");
    static ngx_str_t  expired = ngx_string("EXPIRED");
    static ngx_str_t  miss = ngx_string("MISS");

    switch (st) {
    case NGX_HTTP_CACHE_TURBO_ST_HIT:     return hit;
    case NGX_HTTP_CACHE_TURBO_ST_STALE:   return stale;
    case NGX_HTTP_CACHE_TURBO_ST_BYPASS:  return bypass;
    case NGX_HTTP_CACHE_TURBO_ST_EXPIRED: return expired;
    default:                              return miss;
    }
}


static ngx_int_t
ngx_http_cache_turbo_status_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_cache_turbo_ctx_t  *ctx;
    ngx_str_t                    s;

    ctx = ngx_http_get_module_ctx(r, ngx_http_cache_turbo_module);
    if (ctx == NULL) {
        /* cache-turbo never engaged for this request -> "-" in the access log. */
        v->not_found = 1;
        return NGX_OK;
    }

    s = ngx_http_cache_turbo_status_str(ctx->status);
    v->data = s.data;
    v->len = s.len;
    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;

    return NGX_OK;
}


/* Keep in sync with the NGX_HTTP_CACHE_TURBO_SR_* macros in the .h. */
static ngx_str_t
ngx_http_cache_turbo_serve_reason_str(ngx_uint_t sr)
{
    static ngx_str_t  none = ngx_null_string;
    static ngx_str_t  fresh = ngx_string("FRESH");
    static ngx_str_t  stale = ngx_string("STALE");
    static ngx_str_t  sie = ngx_string("STALE-IF-ERROR");
    static ngx_str_t  breaker = ngx_string("STALE-BREAKER");
    static ngx_str_t  b503 = ngx_string("BREAKER-503");
    static ngx_str_t  l503 = ngx_string("LOCK-503");

    switch (sr) {
    case NGX_HTTP_CACHE_TURBO_SR_FRESH:           return fresh;
    case NGX_HTTP_CACHE_TURBO_SR_STALE:           return stale;
    case NGX_HTTP_CACHE_TURBO_SR_STALE_IF_ERROR:  return sie;
    case NGX_HTTP_CACHE_TURBO_SR_STALE_BREAKER:   return breaker;
    case NGX_HTTP_CACHE_TURBO_SR_BREAKER_503:     return b503;
    case NGX_HTTP_CACHE_TURBO_SR_LOCK_503:        return l503;
    default:                                      return none;
    }
}


/*
 * The X-Cache WIRE vocabulary for a serve reason, with its length -- the value
 * emitted on the response header, which is NOT the same vocabulary as
 * $cache_turbo_serve_reason above: SR_FRESH is "HIT" on the wire and "FRESH" in
 * the variable, and that difference is deliberate (S7.2 names the reason;
 * X-Cache keeps the conventional HIT spelling). Both mappings live next to each
 * other so a new reason cannot be added to one and forgotten in the other.
 *
 * PERF: the serve path used to carry the reason as a `const char *` and recover
 * its meaning with up to five ngx_strcmp() calls plus an ngx_strlen() per
 * served response. The reason is now carried as the SR_* code it always was
 * semantically, so those become integer compares and the wire length is a
 * compile-time constant.
 *
 * This also removes a documented fail-open: the old code could not switch on
 * xcache[0] because a future reason beginning with 'H' would silently log as a
 * fresh HIT. Dispatching on the enum makes that class of mistake impossible
 * rather than merely commented against.
 *
 * SR_NONE and the two 503 reasons never reach a serve (the 503 path does not
 * call serve()), so they map to the HIT spelling only as an unreachable default;
 * every real caller passes one of the four serve reasons.
 */
static const char *
ngx_http_cache_turbo_xcache_str(ngx_uint_t sr, size_t *len)
{
    switch (sr) {
    case NGX_HTTP_CACHE_TURBO_SR_STALE:
        *len = sizeof("STALE") - 1;
        return "STALE";
    case NGX_HTTP_CACHE_TURBO_SR_STALE_IF_ERROR:
        *len = sizeof("STALE-IF-ERROR") - 1;
        return "STALE-IF-ERROR";
    case NGX_HTTP_CACHE_TURBO_SR_STALE_BREAKER:
        *len = sizeof("STALE-BREAKER") - 1;
        return "STALE-BREAKER";
    case NGX_HTTP_CACHE_TURBO_SR_FRESH:
    default:
        *len = sizeof("HIT") - 1;
        return "HIT";
    }
}


static ngx_int_t
ngx_http_cache_turbo_serve_reason_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_cache_turbo_ctx_t  *ctx;
    ngx_str_t                    s;

    ctx = ngx_http_get_module_ctx(r, ngx_http_cache_turbo_module);
    if (ctx == NULL) {
        /* cache-turbo never engaged for this request -> "-" in the access log. */
        v->not_found = 1;
        return NGX_OK;
    }

    s = ngx_http_cache_turbo_serve_reason_str(ctx->serve_reason);
    if (s.len == 0) {
        /* SR_NONE: engaged but no serve/503 decision recorded yet (e.g. a
         * MISS/BYPASS/EXPIRED path that $cache_turbo_status covers but S7.2
         * has no unfolded reason for) -> "-", same convention as above. */
        v->not_found = 1;
        return NGX_OK;
    }

    v->data = s.data;
    v->len = s.len;
    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;

    return NGX_OK;
}


static ngx_int_t
ngx_http_cache_turbo_add_variables(ngx_conf_t *cf)
{
    ngx_http_variable_t  *var;

#ifdef NGX_TEST_HARNESS
    /* Clear the probe's zone static before this parse's directives run, so
     * the `cache_turbo_probe` duplicate guard tests THIS parse rather than
     * a prior one (e.g. the config generation before a SIGHUP reload) --
     * see ngx_http_cache_turbo_probe_zone_reset()'s comment in
     * ngx_http_cache_turbo_probe.c for why preconfiguration is the correct
     * reset point and why this is safe across a failed reload. Placed here,
     * in the module's existing preconfiguration hook, rather than adding a
     * dedicated one: nginx runs exactly one preconfiguration callback per
     * NGX_HTTP_MODULE, and this slot already runs unconditionally, once per
     * parse, before ngx_conf_parse(). */
    ngx_http_cache_turbo_probe_zone_reset();
#endif

    var = ngx_http_add_variable(cf, &ngx_http_cache_turbo_normalized_args_name,
                                NGX_HTTP_VAR_NOCACHEABLE);
    if (var == NULL) {
        return NGX_ERROR;
    }

    var->get_handler = ngx_http_cache_turbo_normalized_args_variable;

    var = ngx_http_add_variable(cf, &ngx_http_cache_turbo_beta_name, 0);
    if (var == NULL) {
        return NGX_ERROR;
    }

    var->get_handler = ngx_http_cache_turbo_beta_variable;

    var = ngx_http_add_variable(cf,
                                &ngx_http_cache_turbo_origin_preconditions_name,
                                NGX_HTTP_VAR_NOCACHEABLE);
    if (var == NULL) {
        return NGX_ERROR;
    }

    var->get_handler = ngx_http_cache_turbo_origin_preconditions_variable;

    var = ngx_http_add_variable(cf, &ngx_http_cache_turbo_active_name, 0);
    if (var == NULL) {
        return NGX_ERROR;
    }

    var->get_handler = ngx_http_cache_turbo_active_variable;

    var = ngx_http_add_variable(cf, &ngx_http_cache_turbo_compression_name,
                                NGX_HTTP_VAR_NOCACHEABLE);
    if (var == NULL) {
        return NGX_ERROR;
    }

    var->get_handler = ngx_http_cache_turbo_compression_variable;

    var = ngx_http_add_variable(cf, &ngx_http_cache_turbo_compression_page_name,
                                NGX_HTTP_VAR_NOCACHEABLE);
    if (var == NULL) {
        return NGX_ERROR;
    }

    var->get_handler = ngx_http_cache_turbo_compression_page_variable;

    var = ngx_http_add_variable(cf, &ngx_http_cache_turbo_status_name, 0);
    if (var == NULL) {
        return NGX_ERROR;
    }

    var->get_handler = ngx_http_cache_turbo_status_variable;

    var = ngx_http_add_variable(cf, &ngx_http_cache_turbo_serve_reason_name, 0);
    if (var == NULL) {
        return NGX_ERROR;
    }

    var->get_handler = ngx_http_cache_turbo_serve_reason_variable;

    return NGX_OK;
}




static void *
ngx_http_cache_turbo_create_srv_conf(ngx_conf_t *cf)
{
    return ngx_pcalloc(cf->pool, sizeof(ngx_http_cache_turbo_srv_conf_t));
}


static void *
ngx_http_cache_turbo_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_cache_turbo_loc_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_cache_turbo_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->enable = NGX_CONF_UNSET;
    conf->preset = NGX_CONF_UNSET;
    conf->beta_raw = NGX_CONF_UNSET;
    conf->valid_raw = NGX_CONF_UNSET;
    conf->lock_ttl_raw = NGX_CONF_UNSET;
    conf->stale_mult_raw = NGX_CONF_UNSET;
    conf->autotune = NGX_CONF_UNSET;
    conf->cc_mode = NGX_CONF_UNSET_UINT;
    conf->auto_vary = NGX_CONF_UNSET;
    conf->vary_language = NGX_CONF_UNSET_UINT;
    conf->key_encoded_origin = NGX_CONF_UNSET;
    conf->serve_authorized = NGX_CONF_UNSET;
    conf->store_head = NGX_CONF_UNSET;
    conf->purge = NGX_CONF_UNSET;
    conf->background_update = NGX_CONF_UNSET;
    conf->background_update_max = NGX_CONF_UNSET;  /* P3-7; merges to 0 = unlimited */
    conf->warm_max = NGX_CONF_UNSET;  /* P5-2-p0; merges to WARM_MAX_DEFAULT (32) */
    conf->warm_sitemap = NGX_CONF_UNSET_PTR;  /* WS-DIRECTIVES; merges to NULL */
    conf->warm_interval = NGX_CONF_UNSET;
    conf->warm_rate = NGX_CONF_UNSET;
    conf->surrogate_key = NGX_CONF_UNSET;
    conf->lock = NGX_CONF_UNSET;
    conf->lock_timeout = NGX_CONF_UNSET_MSEC;
    conf->backend_log_interval = NGX_CONF_UNSET_MSEC;
    conf->min_uses_window = NGX_CONF_UNSET;  /* P3-6; merges to 0 = off */
    conf->min_uses_raw = NGX_CONF_UNSET;
    /* S8: NGX_CONF_UNSET (not 0) so merge can tell "never set here" from an
     * explicit `off`, and an explicit off in a location still beats an
     * inherited `on`. Resolved to 0 (off) or 1..99 in merge_loc_conf. */
    conf->scan_resistant_pct = (ngx_uint_t) NGX_CONF_UNSET;
    conf->min_uses = NGX_CONF_UNSET;
    conf->l2_negative_ttl = NGX_CONF_UNSET;   /* L13; merges to 0 = off */
    conf->vary_marker_revalidate = NGX_CONF_UNSET;  /* c-2; merges to 2s */
    conf->keep_stale = NGX_CONF_UNSET;   /* S2.1; merges to 86400s (24h) */
    conf->use_stale = NGX_CONF_UNSET_UINT;   /* S4.1; merges to USE_STALE_DEFAULT */
    conf->breaker_enable = NGX_CONF_UNSET;         /* O4.4; merges to 1 = on */
    conf->breaker_threshold = NGX_CONF_UNSET_UINT; /* O4.2; merges to 5 */
    conf->breaker_window = NGX_CONF_UNSET;         /* O4.2; merges to 10s */
    conf->breaker_count_retries = NGX_CONF_UNSET;  /* P5-5r; merges to 0=off */
    conf->breaker_open = NGX_CONF_UNSET;           /* O4.3; see the merge note */
    conf->breaker_retry_after = NGX_CONF_UNSET;    /* BRK-RA1; stays UNSET if
                                                     * never set anywhere,
                                                     * resolved lazily at
                                                     * request time */
    conf->max_size = NGX_CONF_UNSET_SIZE;
    conf->suppress_native = NGX_CONF_UNSET;
    conf->redis_enable = NGX_CONF_UNSET;
    conf->memcached = NGX_CONF_UNSET;
    conf->redis_timeout = NGX_CONF_UNSET_MSEC;
    conf->redis_scan_deadline = NGX_CONF_UNSET_MSEC;
    conf->redis_connect_backoff = NGX_CONF_UNSET_MSEC;
    conf->redis_keepalive = NGX_CONF_UNSET;
    conf->redis_keepalive_timeout = NGX_CONF_UNSET_MSEC;
    conf->memcached_keepalive = NGX_CONF_UNSET;
    conf->memcached_keepalive_timeout = NGX_CONF_UNSET_MSEC;
    conf->redis_db = NGX_CONF_UNSET;
    conf->redis_tls = NGX_CONF_UNSET;
    conf->redis_tls_verify = NGX_CONF_UNSET;
    conf->normalize_strip = NGX_CONF_UNSET_PTR;
    conf->normalize_vary = NGX_CONF_UNSET;
    conf->normalize_max_args = NGX_CONF_UNSET;  /* R3-1; merges to 64 */
    conf->bypass = NGX_CONF_UNSET_PTR;
    conf->no_store = NGX_CONF_UNSET_PTR;
    conf->bypass_uri = NGX_CONF_UNSET_PTR;
    conf->bypass_stale_uri = NGX_CONF_UNSET_PTR;
    conf->key_cookies = NGX_CONF_UNSET_PTR;
    conf->ignore_set_cookie = NGX_CONF_UNSET_PTR;
    conf->backend_prefix = NGX_CONF_UNSET_PTR;
    conf->vary_ignore = NGX_CONF_UNSET_PTR;
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    conf->test_restore_alloc_fail = NGX_CONF_UNSET;
    conf->test_force_file_buf = NGX_CONF_UNSET;
    conf->test_store_fail = NGX_CONF_UNSET;
    conf->test_varidx_fail = NGX_CONF_UNSET;
    conf->test_scan_max_pages = NGX_CONF_UNSET;
    conf->test_scan_page_hold_ms = NGX_CONF_UNSET;
    conf->test_unlink_reply_fail = NGX_CONF_UNSET;
    conf->test_unlink_launch_hold_ms = NGX_CONF_UNSET;
    conf->test_l2_promote_hold_ms = NGX_CONF_UNSET;
    conf->test_midbody_abort = NGX_CONF_UNSET;
    conf->test_warm_ctx_fail = NGX_CONF_UNSET;
    conf->test_scan_del_fail = NGX_CONF_UNSET;
    conf->test_stats_mid_create = NGX_CONF_UNSET;
#endif
    /* shm_zone, key, redis_addr, redis_prefix default NULL via pcalloc */

    return conf;
}


static ngx_int_t
ngx_http_cache_turbo_init(ngx_conf_t *cf)
{
    ngx_uint_t                  i, n;
    ngx_http_handler_pt        *h;
    ngx_http_core_main_conf_t  *cmcf;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_POST_READ_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }
    *h = ngx_http_cache_turbo_method_handler;

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_POST_READ_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }
    *h = ngx_http_cache_turbo_crawl_mark_handler;

    /* The handlers of a phase run from the last one registered to the first.
     * final_handler belongs after try_files, which may still send the request
     * somewhere else, and before mirror, which must not copy a request that
     * gets a cached page. nginx registers mirror first, then try_files. */
    h = ngx_array_push(&cmcf->phases[NGX_HTTP_PRECONTENT_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    n = 0;
    for (i = 0; cf->cycle->modules[i]; i++) {
        if (ngx_strcmp(cf->cycle->modules[i]->name, "ngx_http_mirror_module")
            == 0)
        {
            n = 1;
            break;
        }
    }

    h = cmcf->phases[NGX_HTTP_PRECONTENT_PHASE].handlers.elts;
    for (i = cmcf->phases[NGX_HTTP_PRECONTENT_PHASE].handlers.nelts - 1;
         i > n;
         i--)
    {
        h[i] = h[i - 1];
    }
    h[i] = ngx_http_cache_turbo_final_handler;

    /* Cache lookup/serve runs after ACCESS. Serving a HIT from ACCESS and
     * returning NGX_DONE would short-circuit allow/deny and auth handlers. */
    h = ngx_array_push(&cmcf->phases[NGX_HTTP_PRECONTENT_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }
    *h = ngx_http_cache_turbo_access_handler;

    /* PURGE runs here, after the ACCESS phase, so allow/deny gates it. */
    h = ngx_array_push(&cmcf->phases[NGX_HTTP_PRECONTENT_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }
    *h = ngx_http_cache_turbo_precontent_handler;

    /* HG-FOR-CONTROL-AUDIT: arm the admin/PURGE audit record before ACCESS,
     * so an allow/deny or auth_basic denial is audited too. */
    h = ngx_array_push(&cmcf->phases[NGX_HTTP_PREACCESS_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }
    *h = ngx_http_cache_turbo_audit_preaccess_handler;

    if (ngx_http_cache_turbo_filter_chain_init() != NGX_OK) {
        return NGX_ERROR;
    }

    /* HG-AUTHORITY-ZONE-WARN: listeners are final here (cmcf->ports). */
    ngx_http_cache_turbo_authority_warn(cf);

    /* WS-FETCH: same final listener set, resolved per warm server. */
    if (ngx_http_cache_turbo_fetch_listen_init(cf) != NGX_OK) {
        return NGX_ERROR;
    }

    /* WS-SCHEDULER: the crawler lease zone, only when a warm unit exists. */
    if (ngx_http_cache_turbo_crawl_conf_init(cf) != NGX_OK) {
        return NGX_ERROR;
    }

#ifdef NGX_TEST_HARNESS
    /* Register the zone_render hook with the testkit probe. Done here rather
     * than from the directive handler so the hook is present even in a harness
     * build whose conf declares no cache_turbo_probe location: registration is
     * what the probe dispatches on, the directive only decides which zone the
     * probe is pointed at. Idempotent -- the probe keeps one hooks pointer and
     * the last registration wins, so a reload simply re-registers the same
     * struct. */
    ngx_http_cache_turbo_probe_hooks_register();
#endif

    return NGX_OK;
}


#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS

/*
 * BP-B1: the TEST_FAULTS allocation funnel's gate and its trap directive (see
 * ngx_http_cache_turbo_testalloc.h). Defined after every other function in
 * this file so a release build, which compiles none of it, keeps every line
 * number above unchanged.
 *
 * A NULL pool is a use of request or connection state that is already gone.
 * Letting the allocation run would fault inside nginx core with no module
 * frame in the message; trapping here names the module call site instead.
 * ngx_debug_point() reads the core conf through ngx_cycle->conf_ctx, which is
 * still NULL while the first configuration is parsed (nginx -t, startup), so
 * it is only consulted once a cycle exists. The abort follows either way:
 * nothing after this point could use the result.
 *
 * Past the NULL check the fault_alloc countdown (BP-C1, below) decides: it
 * returns NGX_DECLINED for the one selected call, which makes the wrapper
 * return NULL.
 */
static ngx_int_t ngx_http_cache_turbo_test_alloc_countdown(const char *file,
    ngx_uint_t line);


ngx_int_t
ngx_http_cache_turbo_test_alloc_gate(ngx_pool_t *pool, const char *file,
    ngx_uint_t line)
{
    if (pool != NULL) {
        return ngx_http_cache_turbo_test_alloc_countdown(file, line);
    }

    ngx_log_error(NGX_LOG_ALERT, ngx_cycle->log, 0,
                  "cache_turbo: alloc on dead pool at %s:%ui", file, line);

    if (ngx_cycle->conf_ctx != NULL) {
        ngx_debug_point();
    }

    ngx_abort();

    return NGX_ERROR;
}


/*
 * `cache_turbo_test_dead_pool_alloc;` -- the deliberate dead-pool allocation
 * that proves the trap fires and names this file and line. Never returns when
 * the gate works: a NULL result or a return means the funnel is not wired.
 */
char *
ngx_http_cache_turbo_test_dead_pool_alloc(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf)
{
    ngx_pool_t  *dead;

    dead = NULL;

    (void) ngx_palloc(dead, 1);

    return "allocated on a dead pool without trapping";
}


/*
 * BP-C1: the fault_alloc=N countdown. Fails exactly the Nth funnel call after
 * arming, once, then disarms, so a test can walk an injected allocation
 * failure across every module allocation a request makes and check that each
 * one fails closed.
 *
 * ARMING. A location with `cache_turbo_test_fault_alloc;` serves a one-line
 * report of the countdown state. `?n=N` (N > 0) arms it; `?n=0` disarms it
 * and clears the report. The arm does not start counting while the arming
 * request is still running: it is applied by a cleanup on that request's
 * pool, so the first counted call belongs to whatever runs after the arming
 * request is freed (in a quiet worker, the next request). The handler's own
 * allocations call the real functions with the macro suppressed, and the
 * report is rendered before anything else, so the snapshot is exact. The
 * response still passes the module's filters, whose allocations do count:
 * read a live countdown with `?n=0`, which disarms before they run.
 *
 * WHY PROCESS-LOCAL STATE IS THE SAFE SHAPE. The countdown lives in static
 * variables, never in shared memory. Each worker is its own address space, so
 * an arm affects only the worker that served the arming request, and the
 * test pins that by running one worker. The master never serves a request,
 * so its copy is never armed, and every worker forked by a reload or a
 * respawn starts disarmed. A failed reload does not touch running workers.
 * Within a worker all of this runs on the one event-loop thread (the module
 * does not allocate from nginx thread-pool tasks), so no update can race.
 *
 * ONCE ONLY. The countdown reaches zero on the failing call and zero is the
 * disarmed state, so the next call is allocated normally without any second
 * check. The report's `fired` count is the test's oracle for that.
 */
static ngx_uint_t   ngx_http_cache_turbo_test_fa_left;
static ngx_uint_t   ngx_http_cache_turbo_test_fa_calls;
static ngx_uint_t   ngx_http_cache_turbo_test_fa_fired;
static ngx_uint_t   ngx_http_cache_turbo_test_fa_fired_at;
static const char  *ngx_http_cache_turbo_test_fa_file;
static ngx_uint_t   ngx_http_cache_turbo_test_fa_line;


static ngx_int_t
ngx_http_cache_turbo_test_alloc_countdown(const char *file, ngx_uint_t line)
{
    if (ngx_http_cache_turbo_test_fa_left == 0) {
        return NGX_OK;
    }

    ngx_http_cache_turbo_test_fa_calls++;

    if (--ngx_http_cache_turbo_test_fa_left != 0) {
        return NGX_OK;
    }

    ngx_http_cache_turbo_test_fa_fired++;
    ngx_http_cache_turbo_test_fa_fired_at = ngx_http_cache_turbo_test_fa_calls;
    ngx_http_cache_turbo_test_fa_file = file;
    ngx_http_cache_turbo_test_fa_line = line;

    ngx_log_error(NGX_LOG_NOTICE, ngx_cycle->log, 0,
                  "cache_turbo: injected allocation failure at call %ui, "
                  "%s:%ui", ngx_http_cache_turbo_test_fa_calls, file, line);

    return NGX_DECLINED;
}


static void
ngx_http_cache_turbo_test_fault_alloc_reset(ngx_uint_t n)
{
    ngx_http_cache_turbo_test_fa_left = n;
    ngx_http_cache_turbo_test_fa_calls = 0;
    ngx_http_cache_turbo_test_fa_fired = 0;
    ngx_http_cache_turbo_test_fa_fired_at = 0;
    ngx_http_cache_turbo_test_fa_file = NULL;
    ngx_http_cache_turbo_test_fa_line = 0;
}


/* Pool cleanup of the arming request: the countdown goes live here. */
static void
ngx_http_cache_turbo_test_fault_alloc_arm(void *data)
{
    ngx_http_cache_turbo_test_fault_alloc_reset(*(ngx_uint_t *) data);
}


/*
 * Content handler: report, then arm or disarm. The report reflects the state
 * BEFORE this request's argument is applied:
 *
 *     left=<n> calls=<n> fired=<n> fired_at=<n> site=<file>:<line>|-
 *
 * The parenthesised calls below are the real nginx functions; the funnel's
 * function-like macros do not expand there.
 */
static ngx_int_t
ngx_http_cache_turbo_test_fault_alloc_handler(ngx_http_request_t *r)
{
    size_t               len;
    ngx_int_t            rc, n;
    ngx_buf_t           *b;
    ngx_str_t            arg;
    ngx_chain_t          out;
    ngx_pool_cleanup_t  *cln;

    if (!(r->method & (NGX_HTTP_GET|NGX_HTTP_HEAD))) {
        return NGX_HTTP_NOT_ALLOWED;
    }

    rc = ngx_http_discard_request_body(r);
    if (rc != NGX_OK) {
        return rc;
    }

    n = -1;

    if (ngx_http_arg(r, (u_char *) "n", 1, &arg) == NGX_OK) {
        n = ngx_atoi(arg.data, arg.len);
        if (n == NGX_ERROR) {
            return NGX_HTTP_BAD_REQUEST;
        }
    }

    len = sizeof("left= calls= fired= fired_at= site=:\n") - 1
          + 5 * NGX_INT_T_LEN
          + (ngx_http_cache_turbo_test_fa_file != NULL
             ? ngx_strlen(ngx_http_cache_turbo_test_fa_file) : 1);

    b = (ngx_create_temp_buf)(r->pool, len);
    if (b == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    b->last = ngx_sprintf(b->last, "left=%ui calls=%ui fired=%ui fired_at=%ui",
                          ngx_http_cache_turbo_test_fa_left,
                          ngx_http_cache_turbo_test_fa_calls,
                          ngx_http_cache_turbo_test_fa_fired,
                          ngx_http_cache_turbo_test_fa_fired_at);

    if (ngx_http_cache_turbo_test_fa_file != NULL) {
        b->last = ngx_sprintf(b->last, " site=%s:%ui\n",
                              ngx_http_cache_turbo_test_fa_file,
                              ngx_http_cache_turbo_test_fa_line);

    } else {
        b->last = ngx_sprintf(b->last, " site=-\n");
    }

    if (n == 0) {
        ngx_http_cache_turbo_test_fault_alloc_reset(0);

    } else if (n > 0) {
        cln = (ngx_pool_cleanup_add)(r->pool, sizeof(ngx_uint_t));
        if (cln == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        *(ngx_uint_t *) cln->data = (ngx_uint_t) n;
        cln->handler = ngx_http_cache_turbo_test_fault_alloc_arm;
    }

    b->last_buf = (r == r->main) ? 1 : 0;
    b->last_in_chain = 1;

    r->headers_out.status = NGX_HTTP_OK;
    r->headers_out.content_length_n = b->last - b->pos;
    ngx_str_set(&r->headers_out.content_type, "text/plain");
    r->headers_out.content_type_len = r->headers_out.content_type.len;

    rc = ngx_http_send_header(r);
    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
        return rc;
    }

    out.buf = b;
    out.next = NULL;

    return ngx_http_output_filter(r, &out);
}


/* `cache_turbo_test_fault_alloc;` -- location level: serve the countdown
 * report and arm path above. */
char *
ngx_http_cache_turbo_test_fault_alloc(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf)
{
    ngx_http_core_loc_conf_t  *core_lcf;

    core_lcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
    core_lcf->handler = ngx_http_cache_turbo_test_fault_alloc_handler;

    return NGX_CONF_OK;
}


/*
 * BP-C1-PROBE-ROUTE: the same countdown, armed through testkit's probe
 * (`GET /__probe?fault_palloc=N`, NGX_TEST_PROBE_FAULT_PALLOC) instead of the
 * module-local location. The probe's fault_set hook (probe.c) calls
 * probe_set(); the probe content handler then calls probe_commit() with its
 * request, and renders probe_render()'s snapshot, taken before the arm.
 *
 * WHY THE ARM IS SPLIT IN TWO. fault_set receives only (zone, fault, nth): no
 * request and no pool. Resetting the countdown right there would start
 * counting inside the /__probe request itself, whose own allocations (its
 * document buffer, the module's output filters) would then consume part of N,
 * so N would no longer mean "the Nth allocation of the next request". The
 * value is therefore parked in a pending slot, and probe_commit() moves it
 * into a cleanup on the probe request's pool: the countdown goes live when
 * that request is freed, exactly like a `?n=N` arm above. The pending slot
 * never outlives one probe request, because the probe handler calls
 * probe_commit() right after ngx_test_probe_arm() on the same event-loop turn
 * and nothing else calls the hook.
 *
 * N <= 0 DISARMS, AT ONCE. A negative nth is the probe's documented disarm,
 * and 0 is a disarm too, matching `?n=0` above rather than refusing it: the
 * countdown is 1-based (N = 1 fails the first call), so 0 names no call, and
 * one meaning per value across both arming paths keeps the report readable.
 * A disarm applies immediately rather than at cleanup: it cannot count
 * anything, and applying it before the probe request allocates means a
 * `fault_palloc=-1` read cannot fire inside that read. It also drops a
 * pending arm. Like `?n=0`, it clears the report.
 *
 * SCOPE IS ONE WORKER. The countdown is process-local (see above), so a probe
 * arm affects only the worker that served the probe request; the prober test
 * runs one worker for that reason.
 */
static ngx_uint_t  ngx_http_cache_turbo_test_fa_pending;


ngx_int_t
ngx_http_cache_turbo_test_fault_alloc_probe_set(ngx_int_t nth)
{
    if (nth <= 0) {
        ngx_http_cache_turbo_test_fa_pending = 0;
        ngx_http_cache_turbo_test_fault_alloc_reset(0);
        return NGX_OK;
    }

    ngx_http_cache_turbo_test_fa_pending = (ngx_uint_t) nth;

    return NGX_OK;
}


/* Move a pending probe arm onto the probe request's pool (the real
 * ngx_pool_cleanup_add, outside the funnel). NGX_ERROR drops the arm. */
ngx_int_t
ngx_http_cache_turbo_test_fault_alloc_probe_commit(ngx_http_request_t *r)
{
    ngx_uint_t           n;
    ngx_pool_cleanup_t  *cln;

    n = ngx_http_cache_turbo_test_fa_pending;
    if (n == 0) {
        return NGX_OK;
    }

    ngx_http_cache_turbo_test_fa_pending = 0;

    cln = (ngx_pool_cleanup_add)(r->pool, sizeof(ngx_uint_t));
    if (cln == NULL) {
        return NGX_ERROR;
    }

    *(ngx_uint_t *) cln->data = n;
    cln->handler = ngx_http_cache_turbo_test_fault_alloc_arm;

    return NGX_OK;
}


/* The countdown report as probe-document members, same values as the
 * location's report line (without the site). */
u_char *
ngx_http_cache_turbo_test_fault_alloc_probe_render(u_char *buf, u_char *last)
{
    return ngx_slprintf(buf, last,
                        ",\"fa_left\":%ui,\"fa_calls\":%ui"
                        ",\"fa_fired\":%ui,\"fa_fired_at\":%ui",
                        ngx_http_cache_turbo_test_fa_left,
                        ngx_http_cache_turbo_test_fa_calls,
                        ngx_http_cache_turbo_test_fa_fired,
                        ngx_http_cache_turbo_test_fa_fired_at);
}

#endif

#pragma GCC visibility pop
