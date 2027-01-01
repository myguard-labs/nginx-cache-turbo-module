/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Response header/body filter group (MAINT-SPLIT step E). Split out of
 * ngx_http_cache_turbo_module.c verbatim: the header filter and its four
 * helpers (TEST_FAULTS observability headers, breaker recording, the
 * stale-if-error rewrite trigger, snapshot capture), the downstream body
 * forwarder, and the body filter with its twelve helpers (mid-body SIE
 * rescue, SIE consume/emit, forced file buf, capture, window accounting,
 * header measurement, blob write, store, tag split/index, store tail).
 *
 * This is the request HOT PATH: both filters run on every response.
 *
 * Filter-chain state. The two static next-filter pointers,
 * ngx_http_next_header_filter and ngx_http_next_body_filter, move HERE
 * with the code that calls them -- every call site is in this file, and
 * the alternative (leaving them in module.c and exporting two mutable
 * function pointers) would put the chain hand-off behind an extra
 * cross-TU indirection on the hot path for no benefit.
 * module.c's filter_init calls
 * ngx_http_cache_turbo_filter_chain_init() below, which performs the same
 * two save-and-install pairs in the same order as before the split, so the
 * registration order at the top of the output chain is unchanged.
 *
 * Export surface: three functions lose `static` --
 * ngx_http_cache_turbo_header_filter and ngx_http_cache_turbo_body_filter
 * (installed by the chain init here, and named in module.c only through
 * that call), plus the new ngx_http_cache_turbo_filter_chain_init. They are
 * declared in ngx_http_cache_turbo_internal.h. Every other helper in the
 * group stays file-local static. No function in the moved range carried
 * `ngx_inline`, so no qualifier had to be dropped and there is no
 * inlining change on the hot path.
 *
 * The UNIT-EXTRACT breaker-failure block stays wholly in module.c: this
 * split's range begins below its END marker, so
 * ci/tests/unit/extract_shm.sh keeps slicing module.c unchanged.
 */

#include "ngx_http_cache_turbo_module.h"
#include "ngx_http_cache_turbo_internal.h"

/* R5-1 (perf-microtier-hitpath): default-hide every symbol this TU defines
 * so a module-internal call becomes a direct call instead of a PLT-indirect
 * one (see ngx_http_cache_turbo_module.h for why this is a per-file pragma
 * rather than a global -fvisibility=hidden CFLAGS addition, and why a
 * header-only pragma does not work). Anything in this file that nginx's
 * dynamic-module loader must resolve by name gets an explicit
 * __attribute__((visibility("default"))) at its definition, overriding this
 * pragma (GCC: an explicit attribute always wins over the pragma). */
#pragma GCC visibility push(hidden)


static ngx_http_output_header_filter_pt  ngx_http_next_header_filter;
static ngx_http_output_body_filter_pt    ngx_http_next_body_filter;


static ngx_uint_t ngx_http_cache_turbo_header_role(const u_char *nm,
    size_t nl);


/* The tags of one response, deduped and capped. `truncated` is set when tags
 * past the cap were left out. */
typedef struct {
    ngx_str_t   tag[NGX_HTTP_CACHE_TURBO_MAX_TAGS];
    ngx_uint_t  n;
    ngx_uint_t  truncated;
} ngx_http_cache_turbo_tags_t;


static ngx_uint_t ngx_http_cache_turbo_tags_indexable(
    const ngx_http_cache_turbo_loc_conf_t *clcf);
static ngx_uint_t ngx_http_cache_turbo_tags_vary(
    const ngx_http_cache_turbo_loc_conf_t *clcf);
static ngx_int_t ngx_http_cache_turbo_tags_collect(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, const ngx_str_t *kept,
    ngx_http_cache_turbo_tags_t *tags);
static ngx_int_t ngx_http_cache_turbo_tags_join(ngx_http_request_t *r,
    const ngx_http_cache_turbo_tags_t *tags, ngx_str_t *out);
static void ngx_http_cache_turbo_tags_index(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_zone_t *z,
    u_char *key, time_t retain_ttl, ngx_http_cache_turbo_tags_t *tags);
static void ngx_http_cache_turbo_tags_index_at(ngx_log_t *log, ngx_str_t *uri,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_zone_t *z,
    u_char *key, time_t retain_ttl, ngx_http_cache_turbo_tags_t *tags,
    ngx_uint_t tag_fault);


#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
/* Does this request carry `<name>: 1`? Shared by the COR-5 fault-injection
 * triggers below; only consulted when cache_turbo_test_varidx_fail is on, so
 * an unarmed location ignores the headers entirely. */
static ngx_uint_t
ngx_http_cache_turbo_test_hdr_set(ngx_http_request_t *r, const char *name,
    size_t nlen)
{
    ngx_list_part_t  *part = &r->headers_in.headers.part;
    ngx_table_elt_t  *h = part->elts;
    ngx_uint_t        i;

    for (i = 0; /* void */; i++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }

        if (h[i].key.len == nlen
            && ngx_strncasecmp(h[i].key.data, (u_char *) name, nlen) == 0
            && h[i].value.len == 1 && h[i].value.data[0] == '1')
        {
            return 1;
        }
    }

    return 0;
}


/* COR-5(b): does this request ask for its variant-index write to be dropped? */
static ngx_uint_t
ngx_http_cache_turbo_test_varidx_drop_requested(ngx_http_request_t *r)
{
    return ngx_http_cache_turbo_test_hdr_set(r,
               "X-Cache-Turbo-Test-Varidx-Drop",
               sizeof("X-Cache-Turbo-Test-Varidx-Drop") - 1);
}


/* COR5-PURGE-VARIDX-RACE: does this request ask for its variant-index write to
 * be left IN FLIGHT -- handed to the transport, never acknowledged?
 *
 * This is a different fault from the drop above, and the distinction is the
 * whole point of the defect: a drop is detected (tag_add returns NGX_ERROR,
 * varidx_drops moves, the pending bit arms), whereas an unacknowledged write
 * reports success at every layer while the index set is still short a variant.
 * Reproducing it deterministically is what turns a rare timing race into a
 * test. */
static ngx_uint_t
ngx_http_cache_turbo_test_varidx_hold_requested(ngx_http_request_t *r)
{
    return ngx_http_cache_turbo_test_hdr_set(r,
               "X-Cache-Turbo-Test-Varidx-Hold",
               sizeof("X-Cache-Turbo-Test-Varidx-Hold") - 1);
}


#endif


/* Stamp the TEST_FAULTS-only observability headers onto this response.
 *
 * `has_ctx` distinguishes the two call sites: the ctx==NULL/served early-return
 * path may run with no module ctx at all, and the armings header is stamped
 * only when a ctx exists (O4.4-i: a request that armed from L1 is frequently
 * the one that then serves the snapshot, and the test must be able to read the
 * counter off any response it makes). The remaining three read no ctx and are
 * stamped unconditionally. In a production build the whole body compiles away
 * and this is an empty function the compiler inlines to nothing. */
static void
ngx_http_cache_turbo_header_filter_test_headers(ngx_http_request_t *r,
    ngx_uint_t has_ctx)
{
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    if (has_ctx) {
        (void) ngx_http_cache_turbo_test_armings_header(r);
    }
    (void) ngx_http_cache_turbo_test_backoff_header(r);
    (void) ngx_http_cache_turbo_test_arg_scan_header(r);
    (void) ngx_http_cache_turbo_test_cookie_scan_header(r);
    (void) ngx_http_cache_turbo_test_varidx_header(r);
#else
    (void) r;
    (void) has_ctx;
#endif
}


/* P5-5r: OPT-IN (cache_turbo_breaker_count_retries, default off --
 * see the field comment on breaker_count_retries in the .h). Off,
 * only the caller's single shm_breaker_record() call runs. On, every
 * proxy_next_upstream peer attempt that failed before this final
 * one ALSO counts as a failure, one shm_breaker_record() call each,
 * so call this BEFORE the response's own final outcome is recorded.
 *
 * ⚠ ORDER IS LOAD-BEARING, and the reach of this feature is bounded
 * by it: shm_breaker_record()'s success branch (shm.c) zeroes
 * breaker_fails UNCONDITIONALLY on any success, not only while
 * CLOSED -- "a success clears the failure run" is the breaker's
 * own, pre-existing, protected invariant, not something this item
 * may change. That means retry failures recorded here can only
 * ever survive to reach threshold WITHIN this same request's own
 * calls, before this response's own final-outcome record() call
 * of the caller runs and, if the final attempt succeeded, wipes them.
 * They do NOT accumulate across separate requests that each
 * individually succeed: request N's own trailing success always
 * clears whatever request N-1's retries added. Recording retries
 * FIRST is what lets THIS SINGLE request's own retry chain --
 * enough failed peer attempts before its own final success -- push
 * the counter to threshold and trip CLOSED -> OPEN mid-call; once
 * OPEN, the trailing final-outcome call's success branch no longer
 * has a CLOSED-state or matching-probe HALF_OPEN edge to act on, so
 * it only re-zeroes breaker_fails (state stays OPEN, harmless).
 * Recording them AFTER the final call instead would have that
 * SAME final call's own success wipe every retry failure before it
 * could ever be counted, defeating the feature outright -- see
 * ci/t/core/breaker-retry-count.t for the empirical trace that
 * found this. A half-dead group that spreads its failures across
 * many separately-successful requests rather than one request's
 * own retry chain is a known, accepted limit of this scope: fixing
 * it would require loosening shm_breaker_record()'s reset
 * semantics, which this item is explicitly scoped not to touch. */
void
ngx_http_cache_turbo_breaker_record_retries(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_zone_t *zone)
{
    ngx_uint_t  retry_fails, j;

    if (!clcf->breaker_count_retries) {
        return;
    }

    retry_fails = ngx_http_cache_turbo_breaker_retry_failures(r);

    for (j = 0; j < retry_fails; j++) {
        (void) ngx_atomic_fetch_add(
            &ngx_http_cache_turbo_zone_sh(zone)->origin_failures, 1);
        ngx_http_cache_turbo_shm_breaker_record(
            zone,
            0,                      /* prior attempt: always a failure */
            clcf->breaker_threshold,
            clcf->breaker_window,
            NGX_HTTP_CACHE_TURBO_BREAKER_NO_PROBE);
    }
}


/*
 * Report the outcome of the backend this pass asked, once, in the zone of the
 * pass's own location. The status is the one the backend gave: error_page may
 * have changed the one the client gets. `status` is used when nginx kept none:
 * a name that did not resolve, a connect that failed at once. 0 = not known.
 *
 * A pass that has no outcome gives its probe slot back.
 */
static void
ngx_http_cache_turbo_breaker_settle(ngx_http_cache_turbo_ctx_t *ctx,
    ngx_uint_t status)
{
    ngx_uint_t                        asked, cached, failed, from_origin, probe;
    ngx_http_request_t               *r;
    ngx_http_upstream_state_t        *state;
    ngx_http_cache_turbo_zone_t      *z;
    ngx_http_cache_turbo_loc_conf_t  *clcf;

    clcf = ctx->brk_clcf;
    if (clcf == NULL) {
        return;
    }

    r = ctx->brk_request;
    z = clcf->shm_zone->data;
    probe = ctx->brk_probe;

    ctx->brk_clcf = NULL;
    ctx->brk_probe = NGX_HTTP_CACHE_TURBO_BREAKER_NO_PROBE;

#if (NGX_HTTP_CACHE)
    cached = r->cached;
#else
    cached = 0;
#endif

    /* Did this pass ask a backend? nginx adds an entry for every attempt, and
     * an empty one (see breaker_retry_failures()) before a second backend. */
    asked = 0;

    if (r->upstream_states != NULL
        && r->upstream_states->nelts > ctx->brk_states)
    {
        state = r->upstream_states->elts;
        state += r->upstream_states->nelts - 1;

        if (state->peer != NULL || state->header_time == (ngx_msec_t) -1) {
            asked = 1;

            if (state->status != 0) {
                status = state->status;
            }
        }
    }

    /* Without an attempt only an error of this pass's own upstream counts, not
     * a page that nginx or this module made. A proxy_cache page says nothing
     * about the backend, unless the probe asked it and it failed or answered
     * 304. */
    if (asked) {
        from_origin = !cached || probe != NGX_HTTP_CACHE_TURBO_BREAKER_NO_PROBE;

    } else {
        from_origin = ngx_http_cache_turbo_breaker_from_origin(
                          r->upstream != NULL
                          && r->upstream != ctx->brk_upstream, cached)
                      && ngx_http_cache_turbo_breaker_is_origin_failure(status);
    }

    if (status == 0
        || !ngx_http_cache_turbo_breaker_should_record(0, from_origin,
               r == r->main || ctx->warm, clcf->breaker_threshold))
    {
        ngx_http_cache_turbo_shm_breaker_release(z, probe, asked);
        return;
    }

    /* S7.1: origin_failures counts exactly what the breaker is told. */
    failed = ngx_http_cache_turbo_breaker_is_origin_failure(status);

    if (failed) {
        (void) ngx_atomic_fetch_add(
            &ngx_http_cache_turbo_zone_sh(z)->origin_failures, 1);
    }

    if (asked) {
        ngx_http_cache_turbo_breaker_record_retries(r, clcf, z);
    }

    /* The probe token lets only the probe's own outcome end HALF_OPEN. */
    ngx_http_cache_turbo_shm_breaker_record(z, !failed,
                                            clcf->breaker_threshold,
                                            clcf->breaker_window, probe);
}


/* P6/O4.2: feed this origin outcome into the per-zone circuit breaker.
 *
 * Placement matters in three ways:
 *
 * 1. AFTER the ctx->served early-return above, so only responses that
 *    really came from the origin are recorded. A cache serve never reaches
 *    here, and must not -- a breaker fed by its own cache hits would read a
 *    dead origin as healthy for as long as the cache kept serving.
 * 2. BEFORE the stale-if-error rewrite below, which overwrites
 *    r->headers_out.status with the snapshot's 200. Recorded after it, the
 *    origin's 502 would be counted as a success and the breaker could never
 *    trip on exactly the outage it exists to handle.
 * 3. OUTSIDE the `ctx->sie_armed` guard the SIE trigger sits behind. A cold
 *    URL with no armed snapshot is precisely the case where the breaker
 *    matters most, and those failures must count even though nothing
 *    stale-serves them.
 *
 * O4.4: gated on breaker_should_consult() rather than the bare
 * clcf->enable this used before the breaker had its own directives.
 * threshold/window at their 0 defaults (or breaker_enable off, or the
 * module itself disabled) make _breaker_record() inert (it returns before
 * touching any window state), so this predicate simply makes that "no
 * config can trip it" state explicit and skips the shm read entirely
 * rather than paying it every response. Successes are recorded just as
 * broadly as failures -- a breaker that only ever hears about failures
 * can never close again.
 *
 * ⚠ NOT recorded at the autotune_record_cost() site the plan first named.
 * That call lives inside the store block, behind ~10 cacheability gates
 * (enable, not-HEAD, status_ttl >= 0, response_policy, require_hdr_ok,
 * not-encoded, no_store predicates, ...). A healthy origin serving an
 * uncacheable 200 would never record a success there, so a breaker tripped
 * by a transient outage could never close. Success recording has to be at
 * least as broad as failure recording, which is why both live here.
 *
 * ⚠ r->upstream is the load-bearing part of the condition in
 * breaker_settle(), not decoration.
 * !ctx->served proves we are not replaying a cached body; it does NOT prove
 * the origin was ever contacted. This module generates 5xx locally: a
 * request carrying `Cache-Control: only-if-cached` that finds nothing
 * serveable is answered NGX_HTTP_GATEWAY_TIME_OUT straight from the access
 * handler (module.c:4422 and :5002), with ctx allocated and ctx->served
 * unset, having spoken to no upstream at all. Counting those would let a
 * client trip a HEALTHY zone's breaker on demand simply by repeating a
 * request header -- a remote denial of service against the origin's own
 * traffic. Only a response with an upstream behind it carries information
 * about whether the origin is up.
 *
 * ⚠ The threshold/window off-switch is now enforced entirely by
 * should_consult(clcf) above -- should_record()'s own `threshold` argument
 * is a legacy positional parameter kept for the unit slice, not a second
 * independent gate. The reason this call must still be SKIPPED outright
 * (rather than trusting _breaker_record() to be inert when off) is that
 * _breaker_record() only checks the off-switch on its FAILURE path
 * (shm.c:1297); the success path returns earlier at :1266 having already
 * written breaker_fails = 0. Calling it unconditionally would therefore
 * put a shared-memory write on every successful response even with the
 * breaker disabled -- not the no-op this step is supposed to be.
 * Skipping the call outright keeps "breaker off" genuinely free.
 *
 * Extracted verbatim from the header filter; the caller must still invoke
 * it at exactly that point in the sequence -- after the ctx->served
 * early-return and before the stale-if-error rewrite -- for reasons 1-3
 * above. It takes no lock of its own; _breaker_record() owns the zone
 * mutex internally and nothing here holds it across the call. */
static void
ngx_http_cache_turbo_header_filter_record_breaker(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx)
{
    ngx_http_cache_turbo_breaker_settle(ctx, r->headers_out.status);
}


/* The request ends, r->pool with it. Report what no filter and no later pass
 * has seen, or give the probe slot back. */
static void
ngx_http_cache_turbo_breaker_cleanup(void *data)
{
    ngx_http_cache_turbo_breaker_settle(data, 0);
}


/*
 * From here on this pass owes the breaker of its location one outcome.
 *
 * An internal redirect clears r->ctx, so the pass is also kept in r->pool's
 * cleanup list. The entry is part of ctx: there is no allocation that could
 * fail. A warm subrequest calls this again when its own location is known.
 */
void
ngx_http_cache_turbo_breaker_watch(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx, ngx_http_cache_turbo_loc_conf_t *clcf)
{
    ctx->brk_clcf = NULL;

    if (!ngx_http_cache_turbo_breaker_should_consult(clcf)
        || clcf->shm_zone == NULL)
    {
        return;
    }

    ctx->brk_clcf = clcf;
    ctx->brk_request = r;
    ctx->brk_upstream = r->upstream;
    ctx->brk_states = r->upstream_states ? r->upstream_states->nelts : 0;

    if (ctx->brk_watch.handler == NULL) {
        ctx->brk_watch.handler = ngx_http_cache_turbo_breaker_cleanup;
        ctx->brk_watch.data = ctx;
        ctx->brk_watch.next = r->pool->cleanup;
        r->pool->cleanup = &ctx->brk_watch;
    }
}


/*
 * Settle the earlier passes of this request: error_page or X-Accel-Redirect
 * took the answer of their backend, or try_files went on without asking it.
 * Called before the present pass can ask a backend of its own. Returns the zone
 * of the present location if any earlier pass of this request has opened its
 * breaker, or NULL.
 */
ngx_http_cache_turbo_zone_t *
ngx_http_cache_turbo_breaker_settle_earlier(ngx_http_request_t *r)
{
    ngx_uint_t                        closed;
    ngx_pool_cleanup_t               *c;
    ngx_http_cache_turbo_ctx_t       *ctx, *prev;
    ngx_http_cache_turbo_zone_t      *z, *own, *opened;
    ngx_http_cache_turbo_loc_conf_t  *clcf;

    ctx = ngx_http_get_module_ctx(r, ngx_http_cache_turbo_module);
    clcf = ngx_http_get_module_loc_conf(r, ngx_http_cache_turbo_module);
    own = clcf->shm_zone != NULL ? clcf->shm_zone->data : NULL;
    opened = NULL;

    for (c = r->pool->cleanup; c; c = c->next) {
        if (c->handler != ngx_http_cache_turbo_breaker_cleanup) {
            continue;
        }

        prev = c->data;

        /* A subrequest shares the pool of its main request. */
        if (prev == ctx || prev->brk_request != r) {
            continue;
        }

        if (prev->brk_clcf != NULL) {
            z = prev->brk_clcf->shm_zone->data;
            closed = ngx_http_cache_turbo_brk_state(
                         ngx_http_cache_turbo_zone_sh(z)->breaker_state)
                     == NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED;

            /* error_page can set any other code here; only an error counts. */
            ngx_http_cache_turbo_breaker_settle(prev,
                ngx_http_cache_turbo_breaker_is_origin_failure(r->err_status)
                ? r->err_status : 0);

            if (closed
                && ngx_http_cache_turbo_brk_state(
                       ngx_http_cache_turbo_zone_sh(z)->breaker_state)
                   != NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED)
            {
                prev->brk_opened = z;
            }
        }

        if (prev->brk_opened != NULL && prev->brk_opened == own) {
            opened = own;
        }
    }

    return opened;
}


/* RFC-2 stale-if-error: an armed serve-on-error snapshot + a status the
 * configured `cache_turbo_use_stale` set names means replace the error with
 * the stale copy. Do this BEFORE the capture gate so the (replaced) error is
 * never captured, and clear any cold-miss stub we own so waiters do not
 * block on a key we will not store.
 *
 * Returns, exactly mirroring the three outcomes of the inline block it
 * replaces:
 *   NGX_ERROR -- sie_rewrite() failed; the caller must return NGX_ERROR.
 *   NGX_OK    -- the error WAS replaced by the snapshot; the caller must hand
 *                off to the next header filter immediately and run none of the
 *                remaining phases.
 *   NGX_DECLINED -- no SIE serve happened (gate not met, or sie_rewrite()
 *                returned neither OK nor ERROR); the caller continues into the
 *                auto-Vary / capture phases as before. */
/* nginx's own symbol: it must not inherit this file's hidden visibility. */
extern __attribute__((visibility("default")))
ngx_module_t  ngx_http_range_body_filter_module;


static ngx_int_t
ngx_http_cache_turbo_header_filter_try_sie(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx, ngx_http_cache_turbo_loc_conf_t *clcf)
{
    ngx_int_t  rc;

    if (ctx->sie_armed && !ctx->sie_serving
        && ngx_http_cache_turbo_use_stale_triggers(clcf->use_stale,
                                     r->headers_out.status,
                                     ngx_http_cache_turbo_transport_failure(r)))
    {
        rc = ngx_http_cache_turbo_sie_rewrite(r, ctx);
        if (rc == NGX_ERROR) {
            return NGX_ERROR;
        }
        if (rc == NGX_OK) {
            ctx->served = 1;      /* block capture of the replaced error */
            ctx->sie_serving = 1; /* body filter emits the snapshot body */

            /* S7.1: this IS the SIE serve -- sie_rewrite() returning NGX_OK
             * means the error response was actually replaced with the stale
             * snapshot and will be delivered. Bumped here rather than inside
             * sie_rewrite() itself so the counter lives beside sie_serving,
             * the other "this response is now the SIE snapshot" flag. */
            if (clcf->shm_zone != NULL) {
                ngx_http_cache_turbo_zone_t  *sz = clcf->shm_zone->data;
                (void) ngx_atomic_fetch_add(&ngx_http_cache_turbo_zone_sh(sz)->sie_serves, 1);
            }

            if (ctx->cold_winner && !ctx->cold_stored
                && ctx->cold_zone != NULL)
            {
                uint32_t  h = ngx_crc32_short(ctx->key_hash, 32);
                ngx_http_cache_turbo_shm_unstub(ctx->cold_zone,
                                                ctx->key_hash, h,
                                                ctx->cold_owner);
                ctx->cold_stored = 1;
            }

            ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "cache_turbo: STALE-IF-ERROR serve \"%V\" len=%uz",
                           &r->uri, ctx->sie_body_len);
            return NGX_OK;
        }
    }

    return NGX_DECLINED;
}


/* Decide whether this response is captured for storage, and do the work that
 * hangs off that decision: the auto-Vary classification that can veto capture,
 * the cacheability gate itself, the warm-subrequest key build, the
 * Surrogate-Key emission, and the cold-miss stub clear for the not-captured
 * case.
 *
 * Returns void: the one early exit inside (a warm subrequest whose key could
 * not be built) short-circuited straight to the next header filter in the
 * original, and the caller forwards downstream unconditionally either way, so
 * there is no outcome for the caller to branch on. */

/* P0-1 phase helper: HEAD and 206 are cheap, request/status-only facts
 * already available before the capture gate runs, so they are counted here
 * rather than duplicating the gate's own tests inside it. */
static void
ngx_http_cache_turbo_capture_count_head_partial(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf)
{
    ngx_http_cache_turbo_zone_t  *rz;

    if (clcf->shm_zone == NULL) {
        return;
    }
    rz = clcf->shm_zone->data;

    if (r->method & NGX_HTTP_HEAD) {
        (void) ngx_atomic_fetch_add(&ngx_http_cache_turbo_zone_sh(rz)->refuse_head, 1);
    }
    if (r->headers_out.status == NGX_HTTP_PARTIAL_CONTENT) {
        (void) ngx_atomic_fetch_add(&ngx_http_cache_turbo_zone_sh(rz)->refuse_partial, 1);
    }
}


/* P0-1 phase helper: attribute a NOT-captured response to whichever of
 * response_policy()/require_hdr_ok()/response_encoded() actually vetoed
 * it. Called only when the capture gate's shared legs (enable, method,
 * vary_nocache, min_uses_skip, auto_skip, req_no_store, status_ttl) already
 * passed and the response still was not captured, so cacheable_reason is
 * meaningful exactly when it is non-NONE (the short-circuit chain stops AT
 * the first false leg, so a later leg failing means every earlier one,
 * including response_policy(), passed).
 *
 * PERF-AUD-01: require-header and response-encoding policy are not re-evaluated
 * here. The caller's decision record already holds the verdicts from the one
 * gate evaluation. The counter precedence (require_header before encoded) is
 * unchanged. */
static void
ngx_http_cache_turbo_capture_count_refusal(
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_uint_t cacheable_reason,
    ngx_int_t require_hdr_ok, ngx_int_t response_encoded)
{
    ngx_http_cache_turbo_zone_t  *rz;

    if (clcf->shm_zone == NULL) {
        return;
    }
    rz = clcf->shm_zone->data;

    switch (cacheable_reason) {
    case NGX_HTTP_CACHE_TURBO_REFUSE_SET_COOKIE:
        (void) ngx_atomic_fetch_add(&ngx_http_cache_turbo_zone_sh(rz)->refuse_set_cookie, 1);
        return;
    case NGX_HTTP_CACHE_TURBO_REFUSE_AUTHORIZATION:
        (void) ngx_atomic_fetch_add(&ngx_http_cache_turbo_zone_sh(rz)->refuse_authorization, 1);
        return;
    case NGX_HTTP_CACHE_TURBO_REFUSE_CACHE_CONTROL:
        (void) ngx_atomic_fetch_add(&ngx_http_cache_turbo_zone_sh(rz)->refuse_cache_control, 1);
        return;
    default:
        break;
    }

    if (!require_hdr_ok) {
        (void) ngx_atomic_fetch_add(&ngx_http_cache_turbo_zone_sh(rz)->refuse_require_header, 1);
        return;
    }

    if (response_encoded) {
        (void) ngx_atomic_fetch_add(&ngx_http_cache_turbo_zone_sh(rz)->refuse_encoded, 1);
    }
}


/* P3-2: may an ENCODED response (response_encoded() == 1) still be captured?
 * Off by default (cache_turbo_key_encoded_origin unset) this is always 0,
 * unchanged from the original all-or-nothing refusal.
 *
 * When the directive is on, only the three classes the variant-key/serve-
 * guard machinery actually understands (gzip/br/zstd, via
 * response_ae_class()) are captured -- `compress`, `deflate` or any other
 * Content-Encoding this module has no ae-class bucket for is still refused,
 * because there would be nothing for the serve-side guard to check the
 * request's Accept-Encoding against (see response_ae_class()'s own
 * docstring: it folds an unrecognised coding to IDENTITY, which would
 * wrongly mark the object as always-acceptable). On a match, force
 * VARY_ENCODING into *vary_bits (the origin never sent a Vary:
 * Accept-Encoding header for classify_vary() to have picked this up from --
 * that IS the all-or-nothing case this item targets) and report the class
 * via *class_out so the caller can stamp ctx->origin_encoded_capture. */
static ngx_uint_t
ngx_http_cache_turbo_capture_encoded_ok(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_int_t *vary_bits,
    ngx_uint_t *class_out)
{
    ngx_uint_t  class;

    if (!clcf->key_encoded_origin) {
        return 0;
    }

    class = ngx_http_cache_turbo_response_ae_class(r);
    if (class == NGX_HTTP_CACHE_TURBO_AE_CLASS_IDENTITY) {
        return 0;                              /* unrecognised coding */
    }

    *vary_bits |= NGX_HTTP_CACHE_TURBO_VARY_ENCODING;
    *class_out = class;
    return 1;
}


/* Shared prefix of every capture-adjacent gate: cache_turbo enabled, either
 * the main request or an explicit warm subrequest, never a HEAD (its empty
 * body must not overwrite the GET entry), and the request itself did not opt
 * out of storage. req_no_store sits next to these three rather than at its
 * original position later in the storable chain -- all four legs here are
 * side-effect-free field reads with no ordering dependency between them, so
 * moving it does not change which requests pass. */
static ngx_uint_t
ngx_http_cache_turbo_capture_gate_common(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx, ngx_http_cache_turbo_loc_conf_t *clcf)
{
    return clcf->enable && (r == r->main || ctx->warm)
           && !(r->method & NGX_HTTP_HEAD) && !ctx->req_no_store;
}


/* The legs PAST capture_gate_common() that decide whether THIS status is
 * storable at all: no Vary-vetoed axis, not below min_uses, not
 * auto-skipped, and status_ttl() names a non-negative TTL for
 * r->headers_out.status. Leg order is unchanged from the original
 * chain-1/chain-2 order (vary_nocache, min_uses_skip, auto_skip, status_ttl).
 *
 * PERF-AUD-01: this is the TAIL only -- the caller evaluates the shared
 * capture_gate_common() prefix once and combines the two, so neither the
 * prefix nor the status_ttl() search below runs more than once per capture.
 * The full storable predicate is exactly `gate_common && gate_storable_tail`,
 * with the same short-circuit as the previous single function. */
static ngx_uint_t
ngx_http_cache_turbo_capture_gate_storable_tail(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx, ngx_http_cache_turbo_loc_conf_t *clcf)
{
    return !ctx->vary_nocache && !ctx->min_uses_skip && !ctx->auto_skip
           && ngx_http_cache_turbo_status_ttl(clcf, r->headers_out.status) >= 0;
}


/* The last two legs of the chain-1 capture gate, past capture_gate_storable()
 * and response_policy(): the response is either not encoded or an
 * encoded-origin capture was allowed for it (P3-2), and cache_turbo_no_store
 * (if configured) does not veto this specific response. Same leg order and
 * short-circuit as the original inline `&& (A || B) && (C || D)` tail --
 * this only names it, it does not reorder or add a leg.
 *
 * PERF-AUD-01: response_encoded() is no longer called here. The caller
 * evaluates it once (it needs the verdict for the refusal counters too) and
 * passes it in as resp_encoded, so an encoded response is classified by a
 * single header read per capture rather than one here and one in
 * capture_count_refusal(). */
static ngx_uint_t
ngx_http_cache_turbo_capture_gate_response_ok(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_uint_t encoded_ok,
    ngx_uint_t resp_encoded)
{
    return (!resp_encoded || encoded_ok)
           && (clcf->no_store == NULL
               || ngx_http_test_predicates(r, clcf->no_store) == NGX_OK);
}


static ngx_uint_t
ngx_http_cache_turbo_response_declares_trailers(ngx_http_request_t *r)
{
    ngx_uint_t        i;
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;

    part = &r->headers_out.headers.part;
    h = part->elts;

    for ( ;; ) {
        for (i = 0; i < part->nelts; i++) {
            if (h[i].hash
                && h[i].key.len == sizeof("Trailer") - 1
                && ngx_strncasecmp(h[i].key.data, (u_char *) "Trailer",
                                   sizeof("Trailer") - 1) == 0)
            {
                return 1;
            }
        }

        if (part->next == NULL) {
            return 0;
        }

        part = part->next;
        h = part->elts;
    }
}


/* nginx before 1.23 accepts duplicate Content-Length, duplicate
 * Transfer-Encoding, and simultaneous Content-Length/Transfer-Encoding
 * response headers. Inspect the raw upstream list so those ambiguous responses
 * cannot become cache entries. */
static ngx_uint_t
ngx_http_cache_turbo_response_has_ambiguous_framing(ngx_http_request_t *r)
{
    ngx_uint_t            content_length, i, transfer_encoding;
    ngx_list_part_t      *part;
    ngx_table_elt_t      *h;
    ngx_http_upstream_t  *u;

    u = r->upstream;

    if (u == NULL) {
        return 0;
    }

    content_length = 0;
    transfer_encoding = 0;
    part = &u->headers_in.headers.part;
    h = part->elts;

    for ( ;; ) {
        for (i = 0; i < part->nelts; i++) {
            if (h[i].key.len == sizeof("Content-Length") - 1
                && ngx_strncasecmp(h[i].key.data,
                                   (u_char *) "Content-Length",
                                   sizeof("Content-Length") - 1) == 0)
            {
                if (++content_length > 1) {
                    return 1;
                }
            } else if (h[i].key.len == sizeof("Transfer-Encoding") - 1
                       && ngx_strncasecmp(h[i].key.data,
                                          (u_char *) "Transfer-Encoding",
                                          sizeof("Transfer-Encoding") - 1)
                          == 0)
            {
                if (++transfer_encoding > 1) {
                    return 1;
                }
            }
        }

        if (part->next == NULL) {
            return content_length != 0 && transfer_encoding != 0;
        }

        part = part->next;
        h = part->elts;
    }
}


/* Deep-copy the active upstream response headers while this module's top-most
 * header filter still owns the unmodified list. The body filter runs only
 * after ngx_http_next_header_filter() has synchronously appended downstream
 * generated fields, so retaining the live list would cache configuration-local
 * values such as `add_header X-Cache-Turbo $cache_turbo_status` as origin
 * metadata. Copies rather than table-element aliases also keep a downstream
 * typed-header update from changing the captured key/value descriptors. */
static ngx_int_t
ngx_http_cache_turbo_header_filter_snapshot(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx)
{
    ngx_list_part_t  *part;
    ngx_table_elt_t  *dst, *h;
    u_char           *block, *empty, *p;
    size_t            bytes, ct_extra;
    ngx_uint_t        i, nheaders;

    ct_extra = 0;
    if (r->headers_out.content_type.len != 0
        && r->headers_out.content_type_len
           == r->headers_out.content_type.len
        && r->headers_out.charset.len != 0)
    {
        if (r->headers_out.charset.len
            > NGX_MAX_SIZE_T_VALUE - (sizeof("; charset=") - 1))
        {
            return NGX_ERROR;
        }
        ct_extra = sizeof("; charset=") - 1 + r->headers_out.charset.len;
    }

    if (r->headers_out.content_type.len > NGX_MAX_SIZE_T_VALUE - ct_extra) {
        return NGX_ERROR;
    }
    bytes = r->headers_out.content_type.len + ct_extra;
    nheaders = 0;

    for (part = &r->headers_out.headers.part; part; part = part->next) {
        h = part->elts;
        for (i = 0; i < part->nelts; i++) {
            if (h[i].hash == 0) {
                continue;
            }
            if (h[i].key.len > NGX_MAX_SIZE_T_VALUE - bytes) {
                return NGX_ERROR;
            }
            bytes += h[i].key.len;
            if (h[i].value.len > NGX_MAX_SIZE_T_VALUE - bytes) {
                return NGX_ERROR;
            }
            bytes += h[i].value.len;
            nheaders++;
        }
    }

    if (ngx_list_init(&ctx->capture_headers, r->pool,
                      nheaders != 0 ? nheaders : 1,
                      sizeof(ngx_table_elt_t)) != NGX_OK)
    {
        return NGX_ERROR;
    }

    /* Keep one real byte outside the copied payload as the data pointer for
     * legal zero-length fields. C still requires both memcpy operands and
     * pointer arithmetic bases to be valid when the requested length is 0. */
    if (bytes == NGX_MAX_SIZE_T_VALUE) {
        return NGX_ERROR;
    }
    block = ngx_pnalloc(r->pool, bytes + 1);
    if (block == NULL) {
        return NGX_ERROR;
    }
    p = block;
    empty = block + bytes;
    *empty = '\0';

    part = &r->headers_out.headers.part;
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

        dst = ngx_list_push(&ctx->capture_headers);
        if (dst == NULL) {
            return NGX_ERROR;
        }

        ngx_memzero(dst, sizeof(*dst));
        dst->hash = h[i].hash;
        dst->key.len = h[i].key.len;
        dst->value.len = h[i].value.len;

        dst->key.data = dst->key.len != 0 ? p : empty;
        if (dst->key.len != 0) {
            ngx_memcpy(dst->key.data, h[i].key.data, dst->key.len);
            p += dst->key.len;
        }

        dst->value.data = dst->value.len != 0 ? p : empty;
        if (dst->value.len != 0) {
            ngx_memcpy(dst->value.data, h[i].value.data, dst->value.len);
            p += dst->value.len;
        }
    }

    ctx->capture_content_type.len = r->headers_out.content_type.len + ct_extra;
    ctx->capture_content_type.data = ctx->capture_content_type.len != 0
                                     ? p : empty;
    if (r->headers_out.content_type.len != 0) {
        ngx_memcpy(ctx->capture_content_type.data,
                   r->headers_out.content_type.data,
                   r->headers_out.content_type.len);
        p += r->headers_out.content_type.len;
    }
    if (ct_extra != 0) {
        p = ngx_cpymem(p, "; charset=", sizeof("; charset=") - 1);
        ngx_memcpy(p, r->headers_out.charset.data,
                   r->headers_out.charset.len);
    }

    ctx->capture_status = r->headers_out.status;

    return NGX_OK;
}


/* CT-ALLOC-FAIL-LOCK-HELD: an error has ended this response's store, so a
 * cross-node lock this request won (SET NX answered +OK) guards a fill that
 * will never reach L2. Release it by owner, at most once per ctx, so the next
 * cold miss on any node goes to the origin instead of waiting lock_timeout.
 * Only error paths, a background 304 that renewed nothing and a request sent on
 * by X-Accel-Redirect call this: a winner that stores, or that declines to
 * store by policy, keeps the PX-expiry-only release. */
void
ngx_http_cache_turbo_l2_unlock_failed(ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_http_cache_turbo_ctx_t *ctx)
{
    if (!ctx->lock_done || ctx->lock_result != NGX_OK
        || ctx->lock_released)
    {
        return;
    }

    ctx->lock_released = 1;

    if (clcf->backend != NULL && clcf->backend->unlock != NULL) {
        clcf->backend->unlock(clcf, ctx);
    }
}


/* Body of the capture branch: flag an encoded-origin capture, resolve the
 * RFC 9111 SS3.5 reuse authorisation, build the key for a warm subrequest,
 * snapshot the upstream response, flag the capture, and emit Surrogate-Key.
 * Returns NGX_ERROR when a required allocation or a warm subrequest's
 * build_key() fails -- the caller must `return;` from
 * ngx_http_cache_turbo_header_filter_capture(), skipping the cold-winner
 * cleanup below it exactly like the pre-snapshot build_key failure. */
static ngx_int_t
ngx_http_cache_turbo_header_filter_do_capture(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx, ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_uint_t encoded_ok, ngx_uint_t encoded_class,
    ngx_http_cache_turbo_response_policy_t *policy)
{
    if (encoded_ok) {
        ctx->origin_encoded_capture = 1;
        ctx->origin_encoded_class = encoded_class;
    }

    /* P3-4: resolve the RFC 9111 SS3.5 reuse authorisation NOW, while the
     * response headers still exist. The body filter stamps it onto the
     * blob; it cannot re-derive it after headers are sent. Recorded on
     * every capture regardless of clcf->serve_authorized, so enabling the
     * directive later does not require flushing entries stored before. */
    ctx->auth_shareable = policy->auth_shareable ? 1 : 0;

    /* A warm subrequest is deliberately excluded from lookup, so its key
     * was never built. Build it here from the subrequest URI before flagging
     * capture, so the body filter stores under the same key a later real
     * request will look up. */
    if (ctx->warm
        && ngx_http_cache_turbo_build_key(r, clcf, ctx) != NGX_OK)
    {
        return NGX_ERROR;
    }
    /* Snapshot before this module emits Surrogate-Key and before the caller
     * hands r->headers_out to downstream output filters. nginx's add_header
     * filter appends evaluated values synchronously in that hand-off; reading
     * the live list later from the body filter would cache the MISS value and
     * replay it beside the freshly evaluated HIT value on the next response. */
    if (ngx_http_cache_turbo_header_filter_snapshot(r, ctx) != NGX_OK) {
        return NGX_ERROR;
    }

    ctx->captured = 1;
    ctx->compression_eligible = policy->compression_eligible
                                && !ctx->keyed_cookie && !encoded_ok;

    /* cache_turbo_surrogate_key: this response is a MISS being stored, so
     * emit the tag list downstream as a Surrogate-Key header for a fronting
     * CDN NOW, while headers are still mutable (the body-filter store runs
     * after headers are sent). Capture-path only -- a HIT returns earlier via
     * ctx->served and never re-emits. */
    if (clcf->surrogate_key) {
        ngx_http_cache_turbo_emit_surrogate_key(r, clcf);
    }

    return NGX_OK;
}


/* Require an exact ETag (strong or weak), or an exact Last-Modified for a
 * representation without an ETag. Client conditions can cover several
 * representations, so only a validator carried by the origin's 304 counts. */
static ngx_uint_t
ngx_http_cache_turbo_304_matches(const ngx_str_t *value, ngx_uint_t role,
    const ngx_http_cache_turbo_blob_href_t *refs, uint32_t nheaders)
{
    uint32_t    i;
    size_t      start, j;
    ngx_uint_t  found, stored_role;

    if (role == NGX_HTTP_CACHE_TURBO_HROLE_ETAG) {
        start = value->len >= 2 && value->data[0] == 'W'
                && value->data[1] == '/' ? 2 : 0;
        if (value->len < start + 2 || value->data[start] != '"'
            || value->data[value->len - 1] != '"')
        {
            return 0;
        }

        for (j = start + 1; j < value->len - 1; j++) {
            if (value->data[j] < 0x21 || value->data[j] == '"'
                || value->data[j] == 0x7f)
            {
                return 0;
            }
        }
    }

    found = 0;
    for (i = 0; i < nheaders; i++) {
        stored_role = ngx_http_cache_turbo_header_role(refs[i].name,
                                                       refs[i].nlen);
        if (role == NGX_HTTP_CACHE_TURBO_HROLE_LAST_MODIFIED
            && stored_role == NGX_HTTP_CACHE_TURBO_HROLE_ETAG)
        {
            return 0;
        }

        if (stored_role == role) {
            if (found || refs[i].vlen != value->len
                || ngx_memcmp(refs[i].val, value->data, value->len) != 0)
            {
                return 0;
            }
            found = 1;
        }
    }

    return found;
}


static const ngx_str_t *
ngx_http_cache_turbo_304_validator(ngx_http_request_t *r,
    ngx_uint_t *out_role)
{
    ngx_http_upstream_t  *u;
    ngx_table_elt_t      *validator, *h;
    ngx_list_part_t      *part;
    ngx_uint_t            i, role;

    u = r->upstream;
    if (u == NULL || u->headers_in.status_n != NGX_HTTP_NOT_MODIFIED) {
        return NULL;
    }

    validator = u->headers_in.etag;
    role = NGX_HTTP_CACHE_TURBO_HROLE_ETAG;
    if (validator == NULL) {
        validator = u->headers_in.last_modified;
        if (validator == NULL || u->headers_in.last_modified_time == -1) {
            return NULL;
        }
        role = NGX_HTTP_CACHE_TURBO_HROLE_LAST_MODIFIED;
    }

    /* nginx keeps duplicate upstream fields in the list even when the
     * structured header points to just one. An ambiguous validator declines. */
    for (part = &u->headers_in.headers.part; part != NULL; part = part->next) {
        h = part->elts;
        for (i = 0; i < part->nelts; i++) {
            if (&h[i] != validator
                && ngx_http_cache_turbo_header_role(h[i].key.data,
                                                    h[i].key.len) == role)
            {
                return NULL;
            }
        }
    }

    *out_role = role;
    return &validator->value;
}


static ngx_uint_t
ngx_http_cache_turbo_304_name_is(const u_char *name, size_t nlen,
    const u_char *other, size_t len)
{
    return nlen == len && ngx_http_cache_turbo_ascii_caseeq(name, other, len);
}


/* nginx consumes Connection before projection. Collect its upstream names
 * as views, or search for one name when allocation prevented collection. */
static ngx_int_t
ngx_http_cache_turbo_304_connection_scan(ngx_http_request_t *r,
    ngx_array_t *names, const ngx_str_t *find)
{
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;
    ngx_str_t        *name;
    ngx_uint_t        i;
    u_char           *p, *end, *next, *last;

    if ((names == NULL) == (find == NULL)) {
        return NGX_ERROR;
    }

    for (part = &r->upstream->headers_in.headers.part;
         part != NULL;
         part = part->next)
    {
        h = part->elts;
        for (i = 0; i < part->nelts; i++) {
            if (!ngx_http_cache_turbo_304_name_is(h[i].key.data, h[i].key.len,
                    (const u_char *) "Connection", sizeof("Connection") - 1))
            {
                continue;
            }

            p = h[i].value.data;
            end = p + h[i].value.len;
            while (p < end) {
                next = ngx_strlchr(p, end, ',');
                last = next != NULL ? next : end;
                while (p < last && (*p == ' ' || *p == '\t')) {
                    p++;
                }
                while (last > p && (last[-1] == ' ' || last[-1] == '\t')) {
                    last--;
                }
                if (p < last) {
                    if (names != NULL) {
                        name = ngx_array_push(names);
                        if (name == NULL) {
                            return NGX_ERROR;
                        }
                        name->data = p;
                        name->len = (size_t) (last - p);

                    } else if (ngx_http_cache_turbo_304_name_is(find->data,
                                   find->len, p, (size_t) (last - p)))
                    {
                        return NGX_OK;
                    }
                }
                p = next != NULL ? next + 1 : end;
            }
        }
    }

    return names != NULL ? NGX_OK : NGX_DECLINED;
}


static ngx_uint_t
ngx_http_cache_turbo_304_connection_field(ngx_http_request_t *r,
    const ngx_array_t *names, const ngx_str_t *name)
{
    const ngx_str_t  *token;
    ngx_uint_t        i;

    if (names == NULL) {
        return ngx_http_cache_turbo_304_connection_scan(r, NULL, name)
               == NGX_OK;
    }

    token = names->elts;
    for (i = 0; i < names->nelts; i++) {
        if (ngx_http_cache_turbo_304_name_is(name->data, name->len,
                                            token[i].data, token[i].len))
        {
            return 1;
        }
    }

    return 0;
}


/* An explicit Vary update must describe the existing key. Conservatively
 * require the same field values in the same order while auto-Vary is active. */
static ngx_int_t
ngx_http_cache_turbo_304_check_vary(ngx_http_cache_turbo_blob_href_t *refs,
    uint32_t nheaders, uint32_t *pos, const ngx_str_t *value)
{
    ngx_str_t  vary = ngx_string("Vary");

    while (*pos < nheaders) {
        const ngx_http_cache_turbo_blob_href_t  *ref = &refs[(*pos)++];

        if (ngx_http_cache_turbo_304_name_is(vary.data, vary.len, ref->name,
                                             ref->nlen)) {
            if (value != NULL && value->len == ref->vlen
                && ngx_memcmp(value->data, ref->val, ref->vlen) == 0)
            {
                return NGX_OK;
            }
            return NGX_DECLINED;
        }
    }

    return value == NULL ? NGX_OK : NGX_DECLINED;
}


static ngx_int_t
ngx_http_cache_turbo_304_reserve(size_t nlen, size_t vlen, size_t *left)
{
    if (*left < 9 || nlen > *left - 9 || vlen > *left - 9 - nlen) {
        return NGX_DECLINED;
    }
    *left -= 9 + nlen + vlen;
    return NGX_OK;
}


static u_char *
ngx_http_cache_turbo_write_header_pair(u_char *w, const u_char *name,
    uint32_t nlen, const u_char *value, uint32_t vlen, ngx_uint_t role)
{
    *w++ = (u_char) role;
    ngx_http_cache_turbo_put_u32(w, nlen);
    w = ngx_cpymem(w + 4, name, nlen);
    ngx_http_cache_turbo_put_u32(w, vlen);
    return ngx_cpymem(w + 4, value, vlen);
}


static ngx_int_t ngx_http_cache_turbo_response_windows(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_uint_t status,
    const ngx_http_cache_turbo_response_policy_t *policy, time_t *out_ttl,
    time_t *out_stale_window, time_t *out_sie_window, uint32_t *out_flags);


/* Borrow incoming 304 fields and retained fields from request-owned wire. */
static ngx_int_t
ngx_http_cache_turbo_304_policy_field(ngx_array_t *fields, u_char *name,
    size_t nlen, u_char *value, size_t vlen)
{
    ngx_table_elt_t  *h;

    h = ngx_array_push(fields);
    if (h == NULL) {
        return NGX_DECLINED;
    }

    h->hash = 1;
    h->key.data = name;
    h->key.len = nlen;
    h->value.data = value;
    h->value.len = vlen;

    return NGX_OK;
}


/* RFC 9111 section 3.2. Reuse field admission from body capture. Renewal
 * has its own cacheability and authorization gate. Retained TLVs keep their
 * prior vetted status, including unvetted fields from L2. */
static ngx_int_t
ngx_http_cache_turbo_304_headers(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_blob_hdr_t *bh,
    ngx_http_cache_turbo_blob_href_t *refs, ngx_str_t *wire,
    ngx_http_cache_turbo_response_policy_t *policy)
{
    ngx_http_cache_turbo_blob_href_t       update_buf[8];
    ngx_array_t                           updates = {
        .elts = update_buf,
        .size = sizeof(update_buf[0]),
        .nalloc = sizeof(update_buf) / sizeof(update_buf[0]),
        .pool = r->pool,
    };
    ngx_str_t                             connection_buf[8];
    ngx_array_t                           connection = {
        .elts = connection_buf,
        .size = sizeof(connection_buf[0]),
        .nalloc = sizeof(connection_buf) / sizeof(connection_buf[0]),
        .pool = r->pool,
    };
    ngx_array_t                          *connection_names = &connection;
    ngx_list_part_t                       *part, typed;
    ngx_table_elt_t                       *h, content_type;
    ngx_http_cache_turbo_blob_href_t      *ref, *new;
    ngx_table_elt_t                       policy_buf[16];
    ngx_array_t                           fields = {
        .elts = policy_buf,
        .size = sizeof(policy_buf[0]),
        .nalloc = sizeof(policy_buf) / sizeof(policy_buf[0]),
        .pool = r->pool,
    };
    ngx_list_t                            merged;
    ngx_str_t                             vary = ngx_string("Vary");
    size_t                                budget, left;
    uint32_t                              i, nheaders, vary_pos = 0;
    ngx_uint_t                            j;
    u_char                               *w;

    /* The configured serialized-object cap is at most 64 MiB. The decoded
     * body already fits in its pinned blob, including the fixed wire header. */
    budget = NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + (size_t) bh->body_len;
    if (budget > clcf->max_size) {
        return NGX_DECLINED;
    }
    budget = clcf->max_size - budget;
    left = budget;

    ngx_memzero(&content_type, sizeof(content_type));
    ngx_str_set(&content_type.key, "Content-Type");
    content_type.value = r->headers_out.content_type;
    content_type.hash = content_type.value.len != 0;
    typed.elts = &content_type;
    typed.nelts = 1;
    typed.next = &r->headers_out.headers.part;

    if (ngx_http_cache_turbo_304_connection_scan(r, &connection, NULL)
        != NGX_OK)
    {
        connection_names = NULL;
    }

    for (part = &typed; part != NULL; part = part->next) {
        h = part->elts;
        for (j = 0; j < part->nelts; j++) {
            if (h[j].hash == 0
                || ngx_http_cache_turbo_304_connection_field(r, connection_names,
                                                           &h[j].key))
            {
                continue;
            }

            if (clcf->auto_vary
                && ngx_http_cache_turbo_304_name_is(vary.data, vary.len,
                                             h[j].key.data, h[j].key.len)
                && ngx_http_cache_turbo_304_check_vary(refs, bh->nheaders,
                                          &vary_pos, &h[j].value) != NGX_OK)
            {
                return NGX_DECLINED;
            }

            /* Policy consumes end-to-end fields such as Set-Cookie and
             * Surrogate-Control even though replay strips them. */
            if (part != &typed
                && ngx_http_cache_turbo_304_policy_field(&fields,
                     h[j].key.data, h[j].key.len, h[j].value.data,
                     h[j].value.len) != NGX_OK)
            {
                return NGX_DECLINED;
            }

            if (!ngx_http_cache_turbo_header_admissible(clcf,
                     h[j].key.data, h[j].key.len, h[j].value.data,
                     h[j].value.len)
                || ngx_http_cache_turbo_304_name_is(h[j].key.data, h[j].key.len,
                       (const u_char *) "Content-Range",
                       sizeof("Content-Range") - 1)
                || ngx_http_cache_turbo_304_name_is(h[j].key.data, h[j].key.len,
                       (const u_char *) "Proxy-Authentication-Info",
                       sizeof("Proxy-Authentication-Info") - 1))
            {
                continue;
            }

            if (ngx_http_cache_turbo_304_reserve(h[j].key.len, h[j].value.len,
                                                  &left) != NGX_OK)
            {
                return NGX_DECLINED;
            }

            ref = ngx_array_push(&updates);
            if (ref == NULL) {
                return NGX_DECLINED;
            }
            ref->name = h[j].key.data;
            ref->nlen = (uint32_t) h[j].key.len;
            ref->val = h[j].value.data;
            ref->vlen = (uint32_t) h[j].value.len;
            ref->role = (uint32_t) ngx_http_cache_turbo_header_role(ref->name,
                                                                  ref->nlen);
        }
    }

    if (vary_pos != 0
        && ngx_http_cache_turbo_304_check_vary(refs, bh->nheaders, &vary_pos,
                                             NULL) != NGX_OK)
    {
        return NGX_DECLINED;
    }

    new = updates.elts;
    nheaders = (uint32_t) updates.nelts;
    for (i = 0; i < bh->nheaders; i++) {
        ref = &refs[i];
        for (j = 0; j < updates.nelts; j++) {
            if (ngx_http_cache_turbo_304_name_is(ref->name, ref->nlen,
                                                new[j].name, new[j].nlen))
            {
                break;
            }
        }
        if (j != updates.nelts) {
            ref->name = NULL;
            continue;
        }
        if (ngx_http_cache_turbo_304_reserve(ref->nlen, ref->vlen, &left)
            != NGX_OK)
        {
            return NGX_DECLINED;
        }
        nheaders++;
    }

    bh->headers_len = (uint32_t) (budget - left);
    wire->len = NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + bh->headers_len;
    wire->data = ngx_pnalloc(r->pool, wire->len);
    if (wire->data == NULL) {
        return NGX_DECLINED;
    }

    w = wire->data + NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE;
    for (i = 0; i < bh->nheaders; i++) {
        u_char  *name, *value;

        ref = &refs[i];
        if (ref->name == NULL) {
            continue;
        }

        /* Reuse the request-owned wire bytes for the parser's header view. */
        name = w + 1 + sizeof(uint32_t);
        value = name + ref->nlen + sizeof(uint32_t);
        w = ngx_http_cache_turbo_write_header_pair(w, ref->name,
                         ref->nlen, ref->val, ref->vlen, ref->role);
        if (((bh->flags & NGX_HTTP_CACHE_TURBO_BLOBF_HDRS_VETTED)
             || ngx_http_cache_turbo_header_admissible(clcf,
                        name, ref->nlen, value, ref->vlen))
            && ngx_http_cache_turbo_304_policy_field(&fields,
                        name, ref->nlen, value, ref->vlen) != NGX_OK)
        {
            return NGX_DECLINED;
        }
    }

    for (j = 0; j < updates.nelts; j++) {
        ref = &new[j];
        w = ngx_http_cache_turbo_write_header_pair(w, ref->name, ref->nlen,
                                           ref->val, ref->vlen, ref->role);
    }
    bh->nheaders = nheaders;

    merged.part.elts = fields.elts;
    merged.part.nelts = fields.nelts;
    merged.part.next = NULL;

    if (clcf->auto_vary) {
        ngx_int_t   bits;
        ngx_uint_t  nocache;

        ngx_http_cache_turbo_classify_vary(r, clcf, &merged,
                       (bh->flags & NGX_HTTP_CACHE_TURBO_BLOBF_ORIGIN_ENCODED),
                       &bits, &nocache, NULL);
        if (nocache) {
            return NGX_DECLINED;
        }
    }

    ngx_http_cache_turbo_response_policy(r, clcf, &merged, policy);
    if (!policy->cacheable || !policy->require_hdr_ok) {
        return NGX_DECLINED;
    }

    /* A renewal can keep or revoke the resident authorization grant. */
    if (!policy->auth_shareable) {
        bh->flags &= ~(uint32_t) NGX_HTTP_CACHE_TURBO_BLOBF_AUTH_SHAREABLE;
    }

    if (!policy->compression_eligible) {
        bh->flags &= ~(uint32_t) NGX_HTTP_CACHE_TURBO_BLOBF_COMPRESSIBLE;
    }

    if (policy->targeted_ttl || clcf->ignore_cc) {
        bh->flags &= ~(uint32_t) NGX_HTTP_CACHE_TURBO_BLOBF_POLICY_KNOWN;
    }

    return NGX_OK;
}


/* Whether a stored blob proves the freshness policy a matching 304 renews.
 * Targeted TTL fields are stripped at capture, so an old or imported blob
 * cannot show that they never governed freshness. Background refresh asks the
 * same question first: a validator whose 304 is declined brings no body.
 *
 * A page whose tags are not known here is not renewed either: the 304 need not
 * repeat them, and a purge of a tag the index lost would miss the page. */
ngx_uint_t
ngx_http_cache_turbo_304_renewable(const ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_uint_t flags, ngx_uint_t tags_known)
{
    return (!clcf->honor_cc
            || ((flags & NGX_HTTP_CACHE_TURBO_BLOBF_POLICY_KNOWN)
                && (flags & NGX_HTTP_CACHE_TURBO_BLOBF_HDRS_VETTED)))
           && (!ngx_http_cache_turbo_tags_vary(clcf) || tags_known);
}


/* An operation receipt outlives the originating request and its body. */
ngx_int_t
ngx_http_cache_turbo_l2_track_store(ngx_pool_t *pool,
    ngx_http_cache_turbo_l2_store_ack_t **copy,
    const ngx_http_cache_turbo_l2_store_ack_t *ack)
{
    *copy = ngx_palloc(pool, sizeof(**copy) + ack->version.len);
    if (*copy == NULL) {
        return NGX_ERROR;
    }

    **copy = *ack;
    (*copy)->version.data = (u_char *) (*copy + 1);
    ngx_memcpy((*copy)->version.data, ack->version.data, ack->version.len);
    return NGX_OK;
}


void
ngx_http_cache_turbo_l2_store_done(void *data, ngx_int_t rc)
{
    ngx_http_cache_turbo_l2_store_ack_t  *ack = data;

    ngx_http_cache_turbo_blob_publication_done(ack->clcf->shm_zone->data,
                                               ack->key, &ack->version, rc);
}


typedef struct {
    ngx_pool_t                      *pool;
    ngx_http_cache_turbo_zone_t     *zone, *outcomes;
    ngx_http_cache_turbo_loc_conf_t *clcf, *parent_clcf;
    ngx_http_cache_turbo_tags_t      tags;
    ngx_str_t                       headers, keep, uri;
    time_t                          now, fresh_ttl, stale_ttl, retain_ttl;
    uint64_t                        revision, lease;
    uint32_t                        hash, lock_owner;
    size_t                          body_offset, body_len;
    u_char                          key[32], parent_key[32];
    unsigned                        keep_tags:1;
    unsigned                        release_lock:1;
    unsigned                        tag_fault:1;
} ngx_http_cache_turbo_304_pending_t;


static void
ngx_http_cache_turbo_304_result(ngx_http_cache_turbo_zone_t *z,
    ngx_log_t *log, ngx_str_t *uri)
{
    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
                   "cache_turbo: 304 freshened \"%V\"", uri);
    (void) ngx_atomic_fetch_add(&ngx_http_cache_turbo_zone_sh(z)->refreshes, 1);
}


static void
ngx_http_cache_turbo_304_complete(void *data, ngx_int_t rc)
{
    ngx_http_cache_turbo_304_pending_t  *pending = data;
    ngx_http_cache_turbo_zone_t         *z = pending->zone;
    ngx_http_cache_turbo_node_t         *ctn;
    u_char                             *blob = NULL;
    ngx_http_cache_turbo_ctx_t           lock;

    /* The backend operation owns no request pointer or shared reference.
     * Re-pin only the original local revision, even if a slab address has
     * been reused while waiting for the reply. */
    ngx_shmtx_lock(ngx_http_cache_turbo_zone_mutex(z));
    ctn = pending->clcf->l1->lookup(z, pending->key, pending->hash);
    if (ctn != NULL && ctn->kind == NGX_HTTP_CACHE_TURBO_NODE_ENTRY
        && ctn->len != 0 && CT_BLOBREF(ctn->data)->revision == pending->revision)
    {
        blob = ctn->data;
        ngx_http_cache_turbo_blob_acquire(blob);
    }
    ngx_shmtx_unlock(ngx_http_cache_turbo_zone_mutex(z));

    if (rc == NGX_OK && blob != NULL) {
        rc = pending->clcf->l1->freshen(z, pending->key, pending->hash, blob,
                 &pending->headers, blob + pending->body_offset,
                 pending->body_len, pending->now, pending->fresh_ttl,
                 pending->stale_ttl, pending->keep_tags ? &pending->keep : NULL);
    } else {
        if (rc == NGX_ERROR) {
            ngx_log_error(NGX_LOG_WARN, ngx_cycle->log, 0,
                          "cache_turbo: 304 L2 retirement unconfirmed");
        }
        rc = NGX_DECLINED;
    }

    if (rc == NGX_OK) {
        ngx_http_cache_turbo_304_result(z, ngx_cycle->log, &pending->uri);
        ngx_http_cache_turbo_tags_index_at(ngx_cycle->log, &pending->uri,
            pending->clcf, z, pending->key, pending->retain_ttl, &pending->tags,
            pending->tag_fault);

    } else if (pending->parent_clcf != NULL) {
        if (pending->release_lock) {
            ngx_memzero(&lock, sizeof(lock));
            ngx_memcpy(lock.key_hash, pending->parent_key, sizeof(lock.key_hash));
            lock.lock_done = 1;
            lock.lock_result = NGX_OK;
            lock.lock_owner_rand = pending->lock_owner;
            ngx_http_cache_turbo_l2_unlock_failed(pending->parent_clcf, &lock);
        }
        if (blob != NULL) {
            ngx_http_cache_turbo_shm_decline_renewal(
                pending->parent_clcf->shm_zone->data, pending->parent_key,
                ngx_crc32_short(pending->parent_key, 32), blob, pending->lease);
        }
    }

    if (pending->outcomes != NULL) {
        ngx_http_cache_turbo_shctx_t  *sh =
            ngx_http_cache_turbo_zone_sh(pending->outcomes);
        (void) ngx_atomic_fetch_add(rc == NGX_OK ? &sh->refresh_successes
                                               : &sh->refresh_failures, 1);
    }
    if (blob != NULL) {
        ngx_http_cache_turbo_blob_release(z, blob);
    }

    ngx_destroy_pool(pending->pool);
}


static ngx_int_t
ngx_http_cache_turbo_304_copy(ngx_pool_t *pool, ngx_str_t *out,
    const ngx_str_t *in)
{
    out->len = in->len;
    if (in->len != 0) {
        out->data = ngx_pnalloc(pool, in->len);
        if (out->data == NULL) {
            return NGX_ERROR;
        }
        ngx_memcpy(out->data, in->data, in->len);
    }
    return NGX_OK;
}


/* Publish a strict renewal after the backend confirms retirement or absence
 * of the exact old publication. Forward the origin 304 normally. */
static ngx_int_t
ngx_http_cache_turbo_304_retire(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx, ngx_http_cache_turbo_304_pending_t *plan,
    u_char *blob, size_t len, uint32_t l2_state)
{
    ngx_pool_t                         *pool;
    ngx_http_cache_turbo_304_pending_t  *pending;
    ngx_http_cache_turbo_ctx_t          *parent;
    ngx_str_t                           version, legacy;
    ngx_uint_t                          i;

    /* Absence seen before a pending SET settles is not evidence that the
     * old value cannot appear later. A lost ACK leaves the same uncertainty.
     * The existing declined-304 path requests an unconditional refill. */
    if (l2_state != 0) {
        return NGX_DECLINED;
    }

    pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, ngx_cycle->log);
    if (pool == NULL) {
        return NGX_DECLINED;
    }
    pending = ngx_palloc(pool, sizeof(*pending));
    if (pending == NULL) {
        goto failed;
    }
    *pending = *plan;
    pending->pool = pool;
    if (ngx_http_cache_turbo_304_copy(pool, &pending->headers, &plan->headers)
            != NGX_OK
        || ngx_http_cache_turbo_304_copy(pool, &pending->keep, &plan->keep)
            != NGX_OK
        || ngx_http_cache_turbo_304_copy(pool, &pending->uri, &r->uri) != NGX_OK)
    {
        goto failed;
    }
    for (i = 0; i < plan->tags.n; i++) {
        if (ngx_http_cache_turbo_304_copy(pool, &pending->tags.tag[i],
                                        &plan->tags.tag[i]) != NGX_OK)
        {
            goto failed;
        }
    }

    if (ctx->warm && ctx->refresh_blob != NULL
        && (ctx->refresh_conditional
            || !ngx_http_cache_turbo_blob_renew_declined(ctx->refresh_blob)))
    {
        parent = ngx_http_get_module_ctx(r->parent, ngx_http_cache_turbo_module);
        if (parent != NULL) {
            pending->parent_clcf = ngx_http_get_module_loc_conf(
                                      r->parent, ngx_http_cache_turbo_module);
            ngx_memcpy(pending->parent_key, parent->key_hash,
                       sizeof(pending->parent_key));
            pending->lease = parent->swr_owner;
            pending->release_lock = parent->lock_done
                && parent->lock_result == NGX_OK && !parent->lock_released;
            pending->lock_owner = parent->lock_owner_rand;
        }
    }

    ngx_str_null(&version);
    if (ngx_http_cache_turbo_publication(blob, len) != NULL) {
        version.len = NGX_HTTP_CACHE_TURBO_PUBLICATION_LEN;
        version.data = blob + len - version.len;
    }
    legacy.data = blob;
    legacy.len = len;
    if (pending->clcf->backend->retire(pending->clcf, pending->key, &version,
                         &legacy, ngx_http_cache_turbo_304_complete, pending)
        != NGX_OK)
    {
        goto failed;
    }
    pending->outcomes = ngx_http_cache_turbo_warm_defer_outcome(r);
    return NGX_AGAIN;

failed:
    ngx_destroy_pool(pool);
    return NGX_DECLINED;
}


static ngx_int_t
ngx_http_cache_turbo_304_renew(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx, ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_http_cache_turbo_zone_t *z, uint32_t hash)
{
    const ngx_str_t                   *validator;
    ngx_http_cache_turbo_node_t       *ctn;
    ngx_http_cache_turbo_blob_hdr_t    bh;
    ngx_http_cache_turbo_blob_href_t  *refs, refs_buf[16];
    const u_char                      *body_start;
    u_char                            *blob;
    size_t                             len;
    ngx_int_t                          rc;
    uint32_t                           flags, l2_state;
    ngx_uint_t                         role, tags_known, indexable;
    ngx_str_t                          headers, kept, joined, *keep;
    time_t                             now, fresh_ttl, stale_ttl, sie_ttl;
    ngx_http_cache_turbo_tags_t        tags;
    ngx_http_cache_turbo_response_policy_t policy;
    ngx_http_cache_turbo_304_pending_t plan;

    validator = ngx_http_cache_turbo_304_validator(r, &role);
    if (validator == NULL) {
        return NGX_DECLINED;
    }

    /* Snapshot the immutable blob. A warm 304 must still be about the
     * generation the background request started with. */
    ngx_shmtx_lock(ngx_http_cache_turbo_zone_mutex(z));
    ctn = clcf->l1->lookup(z, ctx->key_hash, hash);
    if (ctn == NULL || ctn->kind != NGX_HTTP_CACHE_TURBO_NODE_ENTRY
        || ctn->len == 0 || (ctx->warm && ctn->data != ctx->refresh_blob))
    {
        ngx_shmtx_unlock(ngx_http_cache_turbo_zone_mutex(z));
        return NGX_DECLINED;
    }
    blob = ctn->data;
    len = ctn->len;
    ngx_http_cache_turbo_blob_acquire(blob);
    tags_known = ngx_http_cache_turbo_blob_tags(blob, &kept);
    l2_state = CT_BLOBREF(blob)->l2_store_state;
    ngx_shmtx_unlock(ngx_http_cache_turbo_zone_mutex(z));

    rc = NGX_DECLINED;
    if (ngx_http_cache_turbo_blob_validate(blob, len, &bh, NULL, &body_start,
                                 r->pool, &refs, refs_buf,
                                 sizeof(refs_buf) / sizeof(refs_buf[0]))
        == NGX_OK
        && ngx_http_cache_turbo_304_matches(validator, role, refs, bh.nheaders))
    {
        if (!ngx_http_cache_turbo_304_renewable(clcf, bh.flags, tags_known)) {
            goto release;
        }

        if (ngx_http_cache_turbo_304_headers(r, clcf, &bh, refs, &headers,
                                             &policy) != NGX_OK
            || ngx_http_cache_turbo_response_windows(r, clcf, bh.status,
                       &policy, &fresh_ttl, &stale_ttl, &sie_ttl, &flags) != NGX_OK)
        {
            goto release;
        }

        /* The renewed page keeps its tags and gains those of the 304. They
         * have to be complete before the page is renewed. */
        keep = NULL;
        indexable = ngx_http_cache_turbo_tags_indexable(clcf);
        if (indexable) {
            ngx_uint_t  vary = ngx_http_cache_turbo_tags_vary(clcf);

            if (ngx_http_cache_turbo_tags_collect(r, clcf,
                                       vary ? &kept : NULL, &tags) != NGX_OK
                || (vary && ngx_http_cache_turbo_tags_join(r, &tags, &joined)
                            != NGX_OK))
            {
                goto release;
            }

            if (vary) {
                keep = &joined;
            }
        }

        now = ngx_time();
        bh.created = now;
        bh.flags = (bh.flags & ~(uint32_t) NGX_HTTP_CACHE_TURBO_BLOBF_FRESH_ONLY)
                   | flags;
        bh.fresh_ttl = (uint32_t) fresh_ttl;
        bh.stale_ttl = (uint32_t) stale_ttl;
        bh.sie_ttl = (uint32_t) sie_ttl;
        ngx_http_cache_turbo_blob_hdr_write(headers.data, &bh);
        if ((flags & NGX_HTTP_CACHE_TURBO_BLOBF_FRESH_ONLY)
            && clcf->backend != NULL && clcf->redis_enable)
        {
            ngx_memzero(&plan, sizeof(plan));
            plan.zone = z;
            plan.clcf = clcf;
            ngx_memcpy(plan.key, ctx->key_hash, sizeof(plan.key));
            plan.hash = hash;
            plan.revision = CT_BLOBREF(blob)->revision;
            plan.body_offset = (size_t) (body_start - blob);
            plan.body_len = bh.body_len;
            plan.headers = headers;
            plan.now = now;
            plan.fresh_ttl = fresh_ttl;
            plan.stale_ttl = stale_ttl;
            plan.retain_ttl = ngx_max(stale_ttl, sie_ttl);
            if (indexable) {
                plan.tags = tags;
            }
            if (keep != NULL) {
                plan.keep = *keep;
                plan.keep_tags = 1;
            }
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
            plan.tag_fault = clcf->test_varidx_fail
                             && ngx_http_cache_turbo_test_varidx_drop_requested(r);
#endif
            rc = ngx_http_cache_turbo_304_retire(r, ctx, &plan, blob, len,
                                                 l2_state);
            goto release;
        }

        rc = clcf->l1->freshen(z, ctx->key_hash, hash, blob, &headers,
                               body_start, bh.body_len, now, fresh_ttl,
                               stale_ttl, keep);

        /* The index entry expires with the object it was written for, so it is
         * renewed with it. Not after a lost race: a purged page stays out. */
        if (rc == NGX_OK && indexable) {
            ngx_http_cache_turbo_tags_index(r, clcf, z, ctx->key_hash,
                                      ngx_max(stale_ttl, sie_ttl), &tags);
        }
    }

release:
    ngx_http_cache_turbo_blob_release(z, blob);

    return rc;
}


/* A background 304 that renewed nothing leaves the entry stale and its refresh
 * leases held. Release them so a full fetch can start inside the stale window.
 * The request that served stale took both leases, so its ctx has the key the
 * entry was found under (the variant key with auto-Vary) and the L2 lock owner.
 *
 * On an already marked generation a conditional refresh still releases its own
 * leases: it overlapped the one that set the mark, and they would block the
 * unconditional refresh. After an unconditional one both leases stay and
 * throttle the origin.
 *
 * The L2 release is sent before the L1 lease is cleared, so that the next L1
 * winner is less likely to lose the NX to it. Redis does not order the two
 * requests; a winner that still loses the NX waits one lease. */
static void
ngx_http_cache_turbo_304_declined(ngx_http_request_t *r,
    const ngx_http_cache_turbo_ctx_t *ctx)
{
    ngx_http_cache_turbo_ctx_t       *pctx;
    ngx_http_cache_turbo_loc_conf_t  *pclcf;

    if (!ctx->warm || ctx->refresh_blob == NULL
        || (!ctx->refresh_conditional
            && ngx_http_cache_turbo_blob_renew_declined(ctx->refresh_blob)))
    {
        return;
    }

    pctx = ngx_http_get_module_ctx(r->parent, ngx_http_cache_turbo_module);
    if (pctx == NULL) {
        return;
    }

    pclcf = ngx_http_get_module_loc_conf(r->parent,
                                         ngx_http_cache_turbo_module);

    ngx_http_cache_turbo_l2_unlock_failed(pclcf, pctx);
    ngx_http_cache_turbo_shm_decline_renewal(pclcf->shm_zone->data,
        pctx->key_hash, ngx_crc32_short(pctx->key_hash, 32),
        ctx->refresh_blob, pctx->swr_owner);
}


/* Body of the 304-freshening branch (P5-4): derive fresh_ttl from
 * the merged headers and stored status, after building the key for a warm
 * subrequest. Returns NGX_ERROR when the warm build_key() fails -- same
 * contract as ngx_http_cache_turbo_header_filter_do_capture() above: the
 * caller must `return;` immediately, skipping the cold-winner cleanup. */
static ngx_int_t
ngx_http_cache_turbo_header_filter_freshen_304(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx, ngx_http_cache_turbo_loc_conf_t *clcf)
{
    if (ctx->warm && ngx_http_cache_turbo_build_key(r, clcf, ctx) != NGX_OK) {
        return NGX_ERROR;
    }

    {
        ngx_http_cache_turbo_zone_t  *z = clcf->shm_zone->data;
        uint32_t                      hash =
            ngx_crc32_short(ctx->key_hash, 32);
        ngx_int_t                     rc;

        rc = ngx_http_cache_turbo_304_renew(r, ctx, clcf, z, hash);

        if (rc == NGX_OK) {
            ngx_http_cache_turbo_304_result(z, r->connection->log, &r->uri);

            /* CT-STATS-OUTCOMES-STORE-REFRESH: a warm subrequest that
             * freshened the resident entry is a successful background
             * refresh; warm_settle() counts it once. */
            if (ctx->warm) {
                ctx->refresh_outcome = 1;
            }
        } else if (rc != NGX_AGAIN) {
            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "cache_turbo: 304 did not renew \"%V\"", &r->uri);
            ngx_http_cache_turbo_304_declined(r, ctx);
        }
    }

    return NGX_OK;
}


static void
ngx_http_cache_turbo_header_filter_capture(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx, ngx_http_cache_turbo_loc_conf_t *clcf)
{
    ngx_uint_t  cacheable_reason = NGX_HTTP_CACHE_TURBO_REFUSE_NONE;
    ngx_uint_t  encoded_ok = 0;
    ngx_uint_t  encoded_class = NGX_HTTP_CACHE_TURBO_AE_CLASS_IDENTITY;
    ngx_uint_t  gate_common, gate_storable, captured;
    ngx_http_cache_turbo_response_policy_t policy;
    /* PERF-AUD-01 leg verdicts: -1 = the short-circuit never reached this
     * leg. The preceding recorded refusal then owns attribution. */
    ngx_int_t   req_hdr_ok = -1;
    ngx_int_t   resp_encoded = -1;

    /* auto-Vary (v11 other half): classify the response Vary header once. bits =
     * the safe-axis bitmask the body filter folds into the variant key + marker;
     * vary_nocache vetoes caching when the response varies on something the
     * whitelist refuses (*, Cookie, Authorization). Done before the capture gate
     * so vary_nocache can suppress capture (and the cold-stub clear below fires).
     *
     * P0-1: classify_vary() also reports (via unsafe_axis_out, out-param -- no
     * extra header walk) whether the veto was itself an unrecognised/non-
     * whitelisted axis, as opposed to the two axes ("*", request-adjacent
     * Cookie/Authorization tokens named IN THE VARY HEADER) that are already
     * covered by dedicated Vary-unrelated counters elsewhere. Only the
     * "genuinely unknown axis" case is unique to this path, so that is what
     * refuse_vary_unsafe measures -- it does not double-count every
     * vary_nocache trip. */
    if (clcf->auto_vary) {
        ngx_uint_t  nocache = 0;
        ngx_uint_t  unsafe_axis = 0;

        ngx_http_cache_turbo_classify_vary(r, clcf, &r->headers_out.headers,
            ngx_http_cache_turbo_response_encoded(r), &ctx->vary_bits,
            &nocache, &unsafe_axis);
        ctx->vary_nocache = nocache ? 1 : 0;

        if (unsafe_axis && clcf->shm_zone != NULL) {
            ngx_http_cache_turbo_zone_t  *rz = clcf->shm_zone->data;

            (void) ngx_atomic_fetch_add(&ngx_http_cache_turbo_zone_sh(rz)->refuse_vary_unsafe, 1);
        }
    }

    ngx_http_cache_turbo_capture_count_head_partial(r, clcf);

    /* P3-2: decide, BEFORE the capture gate below, whether an encoded
     * response gets a pass. Deliberately computed unconditionally (not only
     * when response_encoded() is already known true) so ctx->vary_bits picks
     * up VARY_ENCODING in the same pass classify_vary() already ran in,
     * exactly like every other axis bit -- doing this INSIDE the gate's
     * boolean chain would make it conditional on evaluation order instead of
     * a single well-defined point. capture_encoded_ok() itself re-derives
     * the class from response_ae_class() (cheap: one typed-field read, same
     * cost class as response_encoded()) rather than trusting a response that
     * is not actually encoded, so it is always safe to call. */
    encoded_ok = ngx_http_cache_turbo_capture_encoded_ok(r, clcf,
                                                          &ctx->vary_bits,
                                                          &encoded_class);

    /* Only capture cacheable responses. 200 always, plus any status named by a
     * cache_turbo_valid <code> rule (redirects / negative caching, v6). Never a
     * HEAD — its empty body must not overwrite the GET entry. Normally the main
     * request only; a warm subrequest (ctx->warm) is the deliberate exception.
     *
     * P0-1: response_policy() reports its own refusal reason via an
     * out-param (no extra header-list walk; see its definition). The boolean
     * short-circuit chain and evaluation order below are otherwise
     * byte-for-byte unchanged from before P0-1.
     *
     * P3-2: an encoded response is no longer an unconditional refusal --
     * !response_encoded(r) || encoded_ok. encoded_ok is 0 whenever
     * cache_turbo_key_encoded_origin is off (the directive's default), so
     * this collapses back to the original `!response_encoded(r)` test in
     * every existing deployment; nothing changes unless an operator opts
     * in.
     *
     * MAINT-SPLIT: the gate is capture_gate_common() plus
     * capture_gate_storable_tail() (below) -- together the shared prefix with
     * the refusal-attribution `else if`. The trailing encoded/no_store pair is
     * capture_gate_response_ok().
     *
     * PERF-AUD-01: each gate leg is evaluated EXACTLY ONCE and its verdict
     * recorded, instead of re-running the whole storable gate (and through it
     * capture_gate_common() and the status_ttl() search) in the refusal
     * `else if`, and capture_gate_common() a third time in the 304 arm.
     * `gate_common`/`gate_storable` are those single evaluations;
     * `req_hdr_ok`/`resp_encoded` are the recorded leg verdicts, left at -1
     * when the short-circuit never reached that leg. Leg order, short-circuiting and
     * refusal-counter precedence are byte-for-byte the previous behavior:
     * each leg is still only evaluated if every earlier leg passed, which is
     * why the chain is written as nested ifs rather than one `&&` run --
     * recording a verdict mid-`&&` needs an assignment the short-circuit can
     * skip, and that reads as a bug even when it is not. */
    gate_common = ngx_http_cache_turbo_capture_gate_common(r, ctx, clcf);
    gate_storable = gate_common
                    && ngx_http_cache_turbo_capture_gate_storable_tail(r, ctx,
                                                                      clcf);
    if (gate_storable) {
        ngx_http_cache_turbo_response_policy(r, clcf,
                                             &r->headers_out.headers, &policy);
        cacheable_reason = policy.cacheable_reason;
    }

    captured = 0;

    if (gate_storable && policy.cacheable)
    {
        req_hdr_ok = policy.require_hdr_ok ? 1 : 0;

        if (req_hdr_ok) {
            resp_encoded = ngx_http_cache_turbo_response_encoded(r) ? 1 : 0;

            captured = ngx_http_cache_turbo_capture_gate_response_ok(r, clcf,
                                                encoded_ok,
                                                (ngx_uint_t) resp_encoded);
        }
    }

    if (captured && ngx_http_cache_turbo_response_declares_trailers(r)) {
        captured = 0;
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "cache_turbo: \"%V\" not cached: upstream response "
                       "declares trailers", &r->uri);
    }

    if (captured && ngx_http_cache_turbo_response_has_ambiguous_framing(r)) {
        captured = 0;
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "cache_turbo: \"%V\" not cached: upstream response "
                       "has ambiguous framing headers", &r->uri);
    }

    if (captured)
    {
        if (ngx_http_cache_turbo_header_filter_do_capture(r, ctx, clcf,
                encoded_ok, encoded_class, &policy) != NGX_OK)
        {
            ngx_http_cache_turbo_l2_unlock_failed(clcf, ctx);
            return;
        }
    } else if (gate_storable) {
        /* Every shared leg up to response_policy() passed and the
         * response still was not captured -- attribute the refusal. */
        ngx_http_cache_turbo_capture_count_refusal(clcf, cacheable_reason,
                                                   req_hdr_ok, resp_encoded);
    } else if (gate_common
               && (ctx->key_ready || ctx->warm)
               && clcf->shm_zone != NULL
               && r->headers_out.status == NGX_HTTP_NOT_MODIFIED)
    {
        /* P5-4: 304 freshening. This is an ORIGIN-sent 304 answering a
         * revalidation (the client-facing 304 replay module.c synthesizes
         * from a HIT sets ctx->served, which returns at the top of
         * ngx_http_cache_turbo_header_filter() long before this function
         * runs -- so a served-from-cache 304 can never reach here; only a
         * real round trip to the origin can). status_ttl() refuses 304
         * unconditionally (it is not `cache_turbo_valid`-able at all, see
         * conf.c), so the normal capture branch above never fires for it --
         * this is the distinct path that exists BECAUSE that refusal is
         * correct and permanent, not a bug to route around.
         *
         * Deliberately its own `else if`, gated on neither vary_nocache,
         * min_uses_skip, auto_skip nor status_ttl: those gate whether a BODY
         * may be captured, and this never captures a body. key_ready is the
         * distinct safety precondition: a veto-only request-gate context has
         * no built key and therefore cannot freshen. A warm subrequest remains
         * eligible because freshen_304() builds its key before the L1 call.
         * req_no_store is still honoured by gate_common for its no-side-effect
         * semantics. */
        if (ngx_http_cache_turbo_header_filter_freshen_304(r, ctx, clcf)
            != NGX_OK)
        {
            return;
        }
    }

    /* Cold-miss single-flight (v10): if we are the winner but this response is
     * NOT cacheable, the body filter will never store, so clear our in-flight
     * stub now rather than make waiters block on it until lock_ttl. The pool
     * cleanup is the backstop for the remaining non-store paths. */
    if (ctx->cold_winner && !ctx->cold_stored && !ctx->captured
        && ctx->cold_zone != NULL)
    {
        uint32_t  hash = ngx_crc32_short(ctx->key_hash, 32);
        ngx_http_cache_turbo_shm_unstub(ctx->cold_zone, ctx->key_hash, hash,
                                        ctx->cold_owner);
        ctx->cold_stored = 1;
    }
}


/* Called only on a headerless transport outcome. nginx marks local setup
 * errors before assigning a peer or a peer-failure status. Its no-live-peer
 * path also yields 502, but records the group name instead of an endpoint.
 * A named endpoint plus nginx's 502/504 attempt status is log evidence even
 * when a refused connect never set connect_time. This is not a stats gate. */
static ngx_uint_t
ngx_http_cache_turbo_origin_failed_endpoint(ngx_http_upstream_state_t *state,
    ngx_str_t *group)
{
    ngx_str_t  *peer = state->peer;

    /* A zone-backed nginx upstream can copy the name, so compare bytes. */
    return peer != NULL && peer->len != 0
           && state->header_time == (ngx_msec_t) -1
           && (state->status == NGX_HTTP_BAD_GATEWAY
               || state->status == NGX_HTTP_GATEWAY_TIME_OUT)
           && (peer->len != group->len
               || ngx_memcmp(peer->data, group->data, peer->len) != 0);
}


static ngx_uint_t
ngx_http_cache_turbo_origin_attempt_failed(ngx_http_request_t *r)
{
    ngx_http_upstream_t        *u = r->upstream;
    ngx_http_upstream_state_t  *states;
    ngx_array_t                *history;
    ngx_str_t                  *peer, *group;
    ngx_uint_t                  last;

    if (u->upstream != NULL) {
        group = &u->upstream->host;
    } else if (u->resolved != NULL) {
        group = &u->resolved->host;
    } else {
        return 0;
    }

    if (ngx_http_cache_turbo_origin_failed_endpoint(u->state, group)) {
        return 1;
    }

    /* nginx stops on no-live-peer selection. Its immediate predecessor can
     * be a failed endpoint in this group or the null-peer group separator.
     * Look at exactly that entry, never across redirects or local errors. */
    peer = u->state->peer;
    history = r->upstream_states;
    if (u->state->status != NGX_HTTP_BAD_GATEWAY
        || peer == NULL || peer->len == 0 || peer->len != group->len
        || ngx_memcmp(peer->data, group->data, peer->len) != 0
        || history == NULL || history->nelts < 2)
    {
        return 0;
    }

    states = history->elts;
    last = history->nelts - 1;
    return u->state == &states[last]
           && ngx_http_cache_turbo_origin_failed_endpoint(&states[last - 1],
                                                            group);
}


/* CT-STATS-VHOST-BACKEND: classify this origin response into the vhost
 * slot's origin_transport / origin_http_5xx counters, at most once per ctx.
 *
 * The origin predicate is the breaker's (record_breaker above): a response
 * from r->upstream that nginx's native cache did not answer, on the main
 * request or this module's warm subrequest. It is NOT gated on the breaker
 * being configured. An L1 hit never gets here (the caller returns on
 * ctx->served first), so the hit path carries no new atomic. A response the
 * module generated itself (its own 504s) has no r->upstream and is excluded.
 *
 * Transport vs status uses ngx_http_cache_turbo_transport_failure(): no
 * response header from the final attempt is a transport failure, whatever
 * status nginx then synthesised; otherwise a 5xx status from the origin is
 * origin_http_5xx. Counted BEFORE try_sie, which replaces the 5xx with a
 * stale copy.
 *
 * Exactly once: origin_outcome_counted latches as soon as the response is
 * classified, whatever the verdict. An error_page internal redirect starts a
 * fresh ctx, so a redirected 5xx is not counted. */
static void
ngx_http_cache_turbo_header_filter_account_origin(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx, ngx_http_cache_turbo_loc_conf_t *clcf)
{
    ngx_http_cache_turbo_vhost_slot_t  *slot;

    if (ctx->origin_outcome_counted
        || clcf->vhost_binding == NULL
        || clcf->vhost_binding->slot == NULL
        || !ngx_http_cache_turbo_breaker_from_origin(
               r->upstream != NULL,
#if (NGX_HTTP_CACHE)
               r->cached)
#else
               0)
#endif
        || (r != r->main && !ctx->warm))
    {
        return;
    }

    ctx->origin_outcome_counted = 1;
    slot = clcf->vhost_binding->slot;

    if (ngx_http_cache_turbo_transport_failure(r)) {
        (void) ngx_atomic_fetch_add(&slot->origin_transport, 1);
        if (ngx_http_cache_turbo_origin_attempt_failed(r)) {
            ngx_http_cache_turbo_vhost_reach(clcf, slot,
                                             NGX_HTTP_CACHE_TURBO_REACH_ORIGIN,
                                             NGX_HTTP_CACHE_TURBO_REACH_TRANSPORT,
                                             0);
        }
        return;
    }

    if (r->headers_out.status >= NGX_HTTP_INTERNAL_SERVER_ERROR
        && r->headers_out.status < 600)
    {
        (void) ngx_atomic_fetch_add(&slot->origin_http_5xx, 1);
    }

    /* A usable origin response, including a 5xx, proves reachability. A
     * zeroed pre-resolution state is not a response. A failed attempt can
     * have a synthetic status, but the transport check above handles it. */
    if (r->upstream->state != NULL && r->upstream->state->status != 0) {
        ngx_http_cache_turbo_vhost_reach(clcf, slot,
                                         NGX_HTTP_CACHE_TURBO_REACH_ORIGIN,
                                         NGX_HTTP_CACHE_TURBO_L2_REASON_NONE, 1);
    }
}


/* MAINT-H1: this filter is a fixed SEQUENCE of independent phases, each
 * extracted above into a named helper. The ordering between them is
 * load-bearing (see each helper's own comment) but no phase reads state a
 * later phase has not yet written, so the parent is a straight-line driver.
 * Every phase takes (r, ctx, clcf) and returns to this one function for the
 * hand-off to ngx_http_next_header_filter(), which stays here so there is
 * exactly one downstream-forward site on the non-error path. */
ngx_int_t
ngx_http_cache_turbo_header_filter(ngx_http_request_t *r)
{
    ngx_http_cache_turbo_ctx_t       *ctx;
    ngx_http_cache_turbo_loc_conf_t  *clcf;

    ctx = ngx_http_get_module_ctx(r, ngx_http_cache_turbo_module);

    /* "return" in the location of an error page answers before the access
     * handler of this module could do it. */
    if (r->internal) {
        (void) ngx_http_cache_turbo_breaker_settle_earlier(r);
    }

    if (ctx == NULL || ctx->served) {
        ngx_http_cache_turbo_header_filter_test_headers(r, ctx != NULL);
        return ngx_http_next_header_filter(r);
    }

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_cache_turbo_module);

    ngx_http_cache_turbo_header_filter_record_breaker(r, ctx);
    ngx_http_cache_turbo_header_filter_account_origin(r, ctx, clcf);

    switch (ngx_http_cache_turbo_header_filter_try_sie(r, ctx, clcf)) {
    case NGX_ERROR:
        return NGX_ERROR;
    case NGX_OK: {
        ngx_int_t  rc = ngx_http_next_header_filter(r);

        if (rc > NGX_OK) {
            /* The range filter refused the Range (416) and sent nothing. A
             * caller writing its own error page (dropped origin connection)
             * ignores rc, so send the refusal here, with an empty body. */
            r->headers_out.status = (ngx_uint_t) rc;
            r->headers_out.status_line.len = 0;
            ngx_http_clear_content_length(r);
            r->headers_out.content_length_n = 0;
            ngx_http_clear_last_modified(r);
            ngx_http_clear_etag(r);
            ctx->sie_body_len = 0;
            rc = ngx_http_next_header_filter(r);
        }

        /* The range filter's body half runs above this module and would cut
         * the origin's error body; the SIE emit slices the snapshot. */
        ngx_http_set_ctx(r, NULL, ngx_http_range_body_filter_module);
        return rc;
    }
    default:
        break;
    }

    /* An error page goes out with the code of the error, and is stored with
     * it. Its refresh starts at the error page itself, so nginx does not set
     * that code here. Only a plain 200 takes it: a 304 or a failure of the
     * backend has to stay what it is. */
    if (ctx->warm && ctx->place_status != 0
        && r->headers_out.status == NGX_HTTP_OK)
    {
        r->headers_out.status = ctx->place_status;
        r->headers_out.status_line.len = 0;
    }

    ngx_http_cache_turbo_header_filter_capture(r, ctx, clcf);

    /* TEST_FAULTS diagnostics are local generated headers, so stamp them only
     * after the upstream snapshot above. They remain live on this response but
     * cannot be frozen into the cache and duplicated on the next HIT. */
    ngx_http_cache_turbo_header_filter_test_headers(r, 1);

    return ngx_http_next_header_filter(r);
}


/* Downstream forward for the body filter. For a normal (main or SIE) request
 * this is the real next body filter. For a background WARM subrequest it
 * SWALLOWS the chain instead: a warm sr has no client, and forwarding its body
 * into the postpone/write chain accrues r->buffered on the shared main
 * connection. ngx_http_finalize_request then parks the subrequest on
 * ngx_http_writer (the `r != r->main && r->buffered` branch) instead of taking
 * the r->background count-drop, so the warm sr's r->main->count++ is never
 * balanced. If the worker enters graceful exit while parked, the parent
 * stale-serve client connection can never close -> "open socket left in
 * connection" at shutdown (proven via gdb core dump, s84). The body is already
 * captured into ctx->body above; nothing downstream needs it. Consuming the
 * buffers (pos=last, mark consumed) lets the upstream see the output as fully
 * written so the sr finalizes with r->buffered == 0.
 *
 * The test is is_warm(), not ctx->warm: an error_page or X-Accel-Redirect
 * answer to the refresh clears the ctx, and the redirected body has no client
 * either. Queued on r->postponed it would block the client's next request on
 * the same connection. */
static ngx_int_t
ngx_http_cache_turbo_forward_body(ngx_http_request_t *r, ngx_chain_t *in)
{
    ngx_chain_t                 *cl;
    ngx_http_cache_turbo_ctx_t  *ctx;

    ctx = ngx_http_get_module_ctx(r, ngx_http_cache_turbo_module);

    if (!ngx_http_cache_turbo_is_warm(r)) {
        /* S231-SIE-MIDBODY: this IS the pre-flush oracle -- the moment any
         * non-empty buffer is handed to the real next body filter, those
         * bytes may already be on the wire to the client and the mid-body
         * rescue below can no longer replace them. A warm subrequest (the
         * branch above) never reaches a client, so it does not count.
         *
         * Deliberately NOT TEST_FAULTS-gated, even though the only current
         * READER of the bit is the test-only rescue block. The cost is
         * already nil in a production build -- the `!sie_flushed` guard makes
         * this run at most once per request and the loop breaks on the first
         * non-empty buffer -- and gating it would give the field different
         * semantics per build flavor, so the day a real production trigger
         * for mid-body death is found it would read a bit that was never set
         * in the very build that needs it. Keep the oracle unconditional. */
        if (ctx != NULL && !ctx->sie_flushed) {
            ngx_chain_t  *fcl;

            for (fcl = in; fcl; fcl = fcl->next) {
                if (ngx_buf_in_memory(fcl->buf)
                    && fcl->buf->last > fcl->buf->pos)
                {
                    ctx->sie_flushed = 1;
                    break;
                }
                if (fcl->buf->in_file && fcl->buf->file_last > fcl->buf->file_pos)
                {
                    ctx->sie_flushed = 1;
                    break;
                }
            }
        }
        return ngx_http_next_body_filter(r, in);
    }

    for (cl = in; cl; cl = cl->next) {
        cl->buf->pos = cl->buf->last;
        cl->buf->file_pos = cl->buf->file_last;
        cl->buf->sync = 1;
    }

    return NGX_OK;
}


/* S231-SIE-MIDBODY: rescue a mid-body origin death.
 *
 * The header-filter SIE trigger (~:7948) only fires when the ORIGIN'S
 * STATUS line is an error -- but a mid-body death arrives with headers
 * already sent as a normal 200 (the origin was fine when it opened the
 * response and died partway through the body), so that trigger can never
 * see it. This is the only place left that can still act: BEFORE any
 * byte of this response has reached the client (ctx->sie_flushed is the
 * pre-flush oracle, set the first time a non-empty buffer is forwarded
 * downstream). ngx_http_cache_turbo_forward_body() is the SINGLE set
 * site, and that is sufficient: every downstream exit on the capture
 * path routes through it -- the not-cacheable and oversize aborts, the
 * file-backed delegate, the served/uncaptured early return and the store
 * tail. The only ngx_http_next_body_filter() call this filter makes
 * directly is the sie_serving emit below, which is this rescue's own
 * output and is guarded by sie_body_sent instead. If a future change adds
 * another direct downstream call on the capture path, it MUST set this
 * bit or the rescue will splice into an already-flushed response.
 *
 * Once flushed, this is provably too late: the client already holds an
 * unknown-length prefix of the truncated body, and splicing the snapshot
 * in now would produce a corrupt concatenation (truncated-prefix +
 * full-snapshot), which is strictly worse than the truncated response
 * alone. There is no recovery from that without a protocol the client
 * understands (range replay, chunked trailer, etc) that this module does
 * not have. Ship pre-flush only; do not claim broader coverage.
 *
 * ⚠ Headers are NOT rewritten here, unlike the header-filter SIE path.
 * By the time the body filter runs, ngx_http_next_header_filter() has
 * already returned for THIS response's 200 -- the header chain has
 * already serialised r->headers_out into the wire buffer with no
 * postponement contract (same fact the AUD-SIE-BODY test counter comment
 * below relies on). Rewriting r->headers_out here would change nothing
 * the client observes: the status line stays whatever the origin sent
 * (200), only the BODY is replaced with the complete snapshot instead of
 * the truncated one. That is still strictly better than a truncated 200
 * with no recovery at all, but it is a body-only rescue -- say so plainly
 * rather than claiming header coverage this cannot deliver.
 *
 * ⚠ FRAMING, not just status: the Content-Length this response is framed
 * with was ALSO already serialised on the wire by the time this filter
 * runs (same fact as above). Splicing in a snapshot body of a DIFFERENT
 * length than what the client was told to expect corrupts the framing --
 * the client waits for bytes that never arrive (Content-Length longer
 * than the snapshot), or rejects/desyncs a pipelined connection
 * (Content-Length shorter). That is worse than the truncated body this
 * rescue exists to fix. So the rescue is only framing-safe when either
 * (a) the origin sent no Content-Length at all (content_length_n == -1,
 * i.e. chunked/EOF-framed -- the client places no length expectation on
 * the body, so any snapshot length is safe), or (b) the snapshot body is
 * EXACTLY the length the origin advertised. Checked BEFORE calling
 * sie_rewrite(): sie_rewrite() is destructive (wipes r->headers_out.headers
 * via ngx_list_init(), clears the typed Content-Length field) so there is
 * no way to call it, discover a mismatch, and back out --
 * sie_snap_body_len() reads the snapshot's length straight from the
 * blob's validated header, with no side effect on r->headers_out.
 *
 * Detecting the failure: no in-process production signal proved reliable
 * (r->upstream->peer.connection == NULL races the connection close
 * timing; unmet r->upstream->length can be legitimate chunked/EOF
 * framing; c->error is set too late relative to this filter running).
 * Ship the deterministic TEST_FAULTS trigger
 * (cache_turbo_test_midbody_abort, module.h ~:1656) instead: it treats
 * the FIRST arriving buffer as the failure, which is how this module
 * tests every other origin-failure path it cannot otherwise force.
 *
 * Returns NGX_ERROR if sie_rewrite() failed (the caller must propagate it);
 * NGX_OK otherwise. On a successful rescue ctx->sie_serving is set, so the
 * caller falls into the sie_serving emit phase below -- exactly as when the
 * block was inline.
 */
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
static ngx_int_t
ngx_http_cache_turbo_body_filter_midbody_rescue(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_ctx_t *ctx)
{
    off_t      origin_cl;
    size_t     snap_body_len;
    ngx_uint_t framing_ok;
    ngx_int_t  rc;

    /* use_stale_triggers() switches on the STATUS r->headers_out carries --
     * always 200 here, since a mid-body death by definition happened after a
     * successful header phase, so calling it with the real status can never
     * match. What we need instead is "does this location's use_stale policy
     * treat a representative connection failure as stale-eligible at all" --
     * the same question the breaker's ERROR/TIMEOUT fold (P5-5 comment above
     * ngx_http_cache_turbo_transport_failure(), module.c) answers for a real
     * request by reading r->upstream->state->header_time. There is no real
     * r->upstream attempt to read here -- this whole path is the TEST_FAULTS
     * fault injector standing in for a connection-level death mid-body -- so
     * transport_failure is passed hardcoded 1: NGX_HTTP_BAD_GATEWAY is the
     * representative status nginx itself synthesises for a transport
     * failure, and passing transport_failure=1 alongside it sets the SAME
     * ERROR bit a real transport failure would set, matching the
     * USE_STALE_DEFAULT every other SIE fixture in this suite relies on
     * (HTTP_502 always matches the status alone; ERROR now needs this 1). */
    if (ctx == NULL || !clcf->test_midbody_abort
        || !ctx->sie_armed || ctx->sie_serving || ctx->sie_flushed
        || !ngx_http_cache_turbo_use_stale_triggers(clcf->use_stale,
                                                    NGX_HTTP_BAD_GATEWAY, 1))
    {
        return NGX_OK;
    }

    origin_cl = r->headers_out.content_length_n;

    framing_ok = (ngx_http_cache_turbo_sie_snap_body_len(ctx,
                                                &snap_body_len) == NGX_OK)
                 && (origin_cl == -1
                     || (off_t) snap_body_len == origin_cl);

    if (!framing_ok) {
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "cache_turbo: STALE-IF-ERROR mid-body rescue "
                       "declined \"%V\" -- snapshot length would not "
                       "match the already-serialised Content-Length: %O",
                       &r->uri, origin_cl);
        return NGX_OK;
    }

    rc = ngx_http_cache_turbo_sie_rewrite(r, ctx);
    if (rc == NGX_ERROR) {
        return NGX_ERROR;
    }
    if (rc == NGX_OK) {
        ctx->served = 1;
        ctx->sie_serving = 1;

        if (clcf->shm_zone != NULL) {
            ngx_http_cache_turbo_zone_t  *sz = clcf->shm_zone->data;
            (void) ngx_atomic_fetch_add(&ngx_http_cache_turbo_zone_sh(sz)->sie_serves, 1);
        }

        /* S231-SIE-MIDBODY / lease: mirror the header-filter SIE
         * path (~:7981) exactly. This request is now served from the
         * snapshot and will never reach the store tail, so a cold-miss
         * lease it won would otherwise sit owned until cleanup/expiry,
         * parking every waiter behind it for no reason. */
        if (ctx->cold_winner && !ctx->cold_stored
            && ctx->cold_zone != NULL)
        {
            uint32_t  h = ngx_crc32_short(ctx->key_hash, 32);
            ngx_http_cache_turbo_shm_unstub(ctx->cold_zone,
                                            ctx->key_hash, h,
                                            ctx->cold_owner);
            ctx->cold_stored = 1;
        }

        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "cache_turbo: STALE-IF-ERROR mid-body rescue \"%V\" "
                       "len=%uz (pre-flush, body-only)",
                       &r->uri, ctx->sie_body_len);
        /* Discard the truncated prefix the fault delivered in THIS
         * call (nothing was forwarded yet -- sie_flushed is still 0)
         * and fall into the existing sie_serving emit block below,
         * which already knows how to consume `in` and emit
         * ctx->sie_body as a single last_buf chain. */
    }

    return NGX_OK;
}
#endif


/* Mark every buffer in `in` fully consumed (pos=last, buffers released back
 * to the upstream). With proxy_buffering off, nothing else ever advances
 * those buffers, so skipping this leaves them stuck on the upstream's
 * busy_bufs forever and the request hangs.
 *
 * AUD-SIE-BODY: the TEST_FAULTS counter observes the chain AFTER the consume
 * loop -- this is the postcondition the fix is supposed to establish (every
 * buffer in `in` fully consumed), not a pre-count of how much data arrived.
 * With the fix present the loop always leaves pos == last, so this is always
 * 0; reverting ONLY the consume loop (this counter/log stays) leaves the
 * buffers exactly as the upstream delivered them, so this counts them > 0.
 * Logged (not a response header): by the time this runs,
 * ngx_http_next_header_filter() has already returned for this request --
 * nginx's header filter chain serializes r->headers_out.headers into the wire
 * buffer synchronously and has no postponement contract, so a header added
 * here would be invisible to the client and would always read 0 (verified).
 * The greppable "cache_turbo: test_sie_unconsumed=" token is the oracle the
 * runtime test reads out of logs/error.log instead. */
static void
ngx_http_cache_turbo_body_filter_sie_consume(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx, ngx_chain_t *in)
{
    ngx_chain_t  *cl;

    for (cl = in; cl; cl = cl->next) {
        cl->buf->pos = cl->buf->last;
        cl->buf->file_pos = cl->buf->file_last;
        cl->buf->sync = 1;
    }

#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    for (cl = in; cl; cl = cl->next) {
        if (cl->buf->pos != cl->buf->last) {
            ctx->test_sie_unconsumed++;
        }
    }
    ngx_log_error(NGX_LOG_NOTICE, r->connection->log, 0,
                  "cache_turbo: test_sie_unconsumed=%ui",
                  ctx->test_sie_unconsumed);
#else
    (void) r;
    (void) ctx;
#endif
}


/* RFC-2 stale-if-error, body half. The header filter replaced an origin error
 * with the stale snapshot; discard the upstream error body and emit the
 * snapshot body ONCE with last_buf. sie_body_sent swallows any trailing error
 * buffers the upstream still streams after the last_buf.
 *
 * Returns NGX_DECLINED when the snapshot body was already sent and the caller
 * must simply return NGX_OK (the upstream chain has been consumed here);
 * NGX_ERROR on allocation failure; NGX_OK with *out set to the single-link
 * chain the caller hands to ngx_http_next_body_filter(). The downstream
 * hand-off deliberately stays in the parent. */
static ngx_int_t
ngx_http_cache_turbo_body_filter_sie_emit(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx, ngx_chain_t *in, ngx_chain_t *out)
{
    ngx_buf_t  *eb;

    if (ctx->sie_body_sent) {
        ngx_http_cache_turbo_body_filter_sie_consume(r, ctx, in);
        return NGX_DECLINED;
    }
    ctx->sie_body_sent = 1;

    eb = ngx_calloc_buf(r->pool);
    if (eb == NULL) {
        return NGX_ERROR;
    }
    eb->pos = ctx->sie_body;
    eb->last = ctx->sie_body + ctx->sie_body_len;

    /* One range: the header filter set the offset and length to send. */
    if (r == r->main && r->headers_out.status == NGX_HTTP_PARTIAL_CONTENT) {
        eb->pos += r->headers_out.content_offset;
        eb->last = eb->pos + r->headers_out.content_length_n;
    }

    eb->memory = (ctx->sie_body_len > 0) ? 1 : 0;
    eb->last_buf = (r == r->main) ? 1 : 0;
    eb->last_in_chain = 1;
    if (ctx->sie_body_len == 0) {
        eb->sync = 1;
    }

    ngx_http_cache_turbo_body_filter_sie_consume(r, ctx, in);

    out->buf = eb;
    out->next = NULL;
    return NGX_OK;
}


/* CI-only: deterministically drive the file-backed delegate path. The real
 * trigger (an in_file && !in_memory buffer) is fs/directio dependent and
 * cannot be produced reliably in the harness. Take the SAME abort-capture +
 * delegate-unmodified-chain action here, without forging b->in_file (which
 * would make downstream sendfile garbage).
 *
 * Returns NGX_DECLINED when the fault fired and the caller must delegate the
 * chain downstream; NGX_OK otherwise. */
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
static ngx_int_t
ngx_http_cache_turbo_body_filter_force_file_buf(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_ctx_t *ctx)
{
    if (!clcf->test_force_file_buf) {
        return NGX_OK;
    }

    ctx->captured = 0;
    ctx->body = NULL;
    ctx->body_last = NULL;
    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "cache_turbo: test_force_file_buf \"%V\" -> delegate to "
                   "native (capture abandoned)", &r->uri);
    return NGX_DECLINED;
}
#endif


/* Append one range per nonempty call to the captured chain. Copy the bytes
 * into the request pool so they survive past this filter call. Seed the append
 * cursor from the cached tail so a multi-call streamed body does not re-walk
 * the whole chain every filter invocation (was O(n²)).
 *
 * ⚠ The cursor that survives re-entry is ctx->body_last, a chain LINK we
 * allocated in r->pool and own -- not a pointer into any upstream buffer.
 * r->pool blocks are never realloc'd or moved, and nothing frees an
 * individual link before the pool dies at request end, so it stays valid
 * across filter invocations. Every path that abandons capture
 * (file-backed, oversize, test_force_file_buf) resets body/body_last to NULL
 * together with captured=0, so no stale cursor survives an abort.
 *
 * Returns NGX_DECLINED when capture was abandoned and the caller must
 * delegate the chain downstream; NGX_ERROR on allocation failure; NGX_OK
 * otherwise, with *last set when the response is complete. */
static ngx_int_t
ngx_http_cache_turbo_body_filter_capture(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_ctx_t *ctx,
    ngx_chain_t *in, ngx_uint_t *last)
{
    u_char        *payload, *p;
    size_t         n, total;
    ngx_buf_t     *b;
    ngx_chain_t   *cl, **ll;
    struct {
        ngx_buf_t    buf;
        ngx_chain_t  link;
    } *owned;

    ll = ctx->body_last ? &ctx->body_last->next : &ctx->body;

    total = 0;

    for (cl = in; cl; cl = cl->next) {
        b = cl->buf;

        /* Only in-memory bytes are capturable. A file-backed buffer (sendfile
         * path) carries no valid b->pos for its declared ngx_buf_size(), so
         * copying from b->pos would read out of bounds. Abort capture and
         * delegate the whole response downstream rather than store garbage. */
        if (b->in_file && !ngx_buf_in_memory(b)
            && b->file_last > b->file_pos)
        {
            ctx->captured = 0;
            ctx->body = NULL;
            ctx->body_last = NULL;
            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "cache_turbo: file-backed body \"%V\" -> delegate to "
                           "native (cannot capture from memory)", &r->uri);
            return NGX_DECLINED;
        }

        n = ngx_buf_in_memory(b) ? (size_t) (b->last - b->pos) : 0;

        if (n > 0) {
            if (clcf->max_size > 0
                && (total > (size_t) clcf->max_size
                    || n > (size_t) clcf->max_size - total
                    || ctx->body_len > (size_t) clcf->max_size - total - n))
            {
                ctx->captured = 0;
                ctx->body = NULL;
                ctx->body_last = NULL;
                ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                               "cache_turbo: oversize capture aborted \"%V\" "
                               "body>%uz -> delegate to native",
                               &r->uri, clcf->max_size);
                return NGX_DECLINED;
            }

            if (n > SIZE_MAX - total) {
                return NGX_ERROR;
            }

            total += n;
        }

        if (b->last_buf || b->last_in_chain) {
            *last = 1;
        }
    }

    if (total == 0) {
        return NGX_OK;
    }

    if (total > NGX_MAX_SIZE_T_VALUE - sizeof(*owned)
        || total > SIZE_MAX - ctx->body_len)
    {
        return NGX_ERROR;
    }

    owned = ngx_palloc(r->pool, sizeof(*owned) + total);
    if (owned == NULL) {
        return NGX_ERROR;
    }

    payload = (u_char *) (owned + 1);
    p = payload;

    for (cl = in; cl; cl = cl->next) {
        b = cl->buf;
        n = ngx_buf_in_memory(b) ? (size_t) (b->last - b->pos) : 0;

        if (n == 0) {
            continue;
        }

        ngx_memcpy(p, b->pos, n);
        p += n;
    }

    ngx_memzero(&owned->buf, sizeof(ngx_buf_t));
    owned->buf.pos = payload;
    owned->buf.last = p;
    owned->buf.memory = 1;
    owned->link.buf = &owned->buf;
    owned->link.next = NULL;

    *ll = &owned->link;
    ctx->body_last = &owned->link;
    ctx->body_len += total;

    return NGX_OK;
}


/* Compute this response's freshness windows: the fresh TTL, the absolute
 * serveable window (fresh + stale) and the RFC-2 stale-if-error deadline.
 * Ordinary captures and 304 renewals use the same policy and status rules.
 * All inputs belong to the response snapshot, outside the zone mutex.
 *
 * Returns NGX_DECLINED when the status is not cacheable at all (the caller
 * must delegate downstream); NGX_OK with the windows and policy flags set. */
static ngx_int_t
ngx_http_cache_turbo_response_windows(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_uint_t status,
    const ngx_http_cache_turbo_response_policy_t *policy, time_t *out_ttl,
    time_t *out_stale_window, time_t *out_sie_window, uint32_t *out_flags)
{
    time_t  ttl, stale_window, sie_window = 0;

    ttl = ngx_http_cache_turbo_status_ttl(clcf, status);
    if (ttl < 0) {
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "cache_turbo: not cacheable \"%V\" status=%ui",
                       &r->uri, status);
        return NGX_DECLINED;                            /* not cacheable */
    }

    /* Explicit ignore mode keeps the configured per-status TTL. */
    if (clcf->honor_cc && !clcf->ignore_cc) {
        if (policy->upstream_ttl >= 0) {
            ttl = policy->upstream_ttl;
        }
    }

    /* STAB-5: clamp the fresh TTL to the uint32 ceiling before it feeds the
     * blob fresh_ttl cast, the stale-window multiply, and the L2 PX. An
     * unbounded upstream max-age (honor_cc) is the realistic source. */
    if (ttl > NGX_HTTP_CACHE_TURBO_TTL_MAX) {
        ttl = NGX_HTTP_CACHE_TURBO_TTL_MAX;
    }

    /* Absolute serveable window (fresh + stale) from now, reused by the blob
     * metadata, the L1 store, and the L2 EXPIRE so all three agree. */
    stale_window = ngx_http_cache_turbo_stale_ttl(ttl, clcf->stale_mult);

    /* RFC 5861 / RFC-2: a response stale-while-revalidate=N sets the stale
     * window explicitly (fresh + N), overriding the cache_turbo_stale_mult
     * default. The existing SWR machinery (background_update) then serves
     * stale + refreshes within it. must-revalidate below still wins (it
     * collapses the window). Only meaningful for a finite TTL.
     *
     * ignore_cc skips ALL three response-Cache-Control window adjustments
     * (swr here, must-revalidate + stale-if-error below): the operator told
     * us to ignore the upstream Cache-Control, so an upstream max-age=0 /
     * must-revalidate / stale-while|if-* must NOT reshape the window built
     * from cache_turbo_valid + cache_turbo_stale_mult. Matches the
     * proxy_ignore_headers Cache-Control contract (the whole header is
     * inert), not just the cacheability floor. */
    if (ttl > 0 && !clcf->ignore_cc) {
        time_t  swr = policy->swr;
        if (swr >= 0) {
            /* AUD-CC-DELTA-OVF: swr is parsed straight off the wire and can
             * be up to NGX_MAX_INT_T_VALUE (e.g. stale-while-revalidate=
             * 9223372036854775807) -- clamp the delta BEFORE the add, not
             * the sum after, or ttl + swr overflows signed time_t (UB). */
            stale_window = ngx_http_cache_turbo_add_ttl_clamped(ttl, swr);
            ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "cache_turbo: stale-while-revalidate=%T \"%V\"",
                           swr, &r->uri);
        }
    }

    /* RFC 9111 must-revalidate / proxy-revalidate: once stale, the response
     * must NOT be served without revalidation. We have no validation channel
     * for a hit, so collapse the stale window to the fresh TTL — the object
     * is served fresh until its deadline, then re-fetched (no stale serve,
     * no stale-if-error). Only meaningful for a finite TTL. Skipped under
     * ignore_cc (see the swr block above — the whole upstream Cache-Control
     * is inert, so an upstream must-revalidate must not collapse the
     * operator-configured stale window). */
    *out_flags = 0;
    if (!clcf->ignore_cc && policy->must_revalidate) {
        stale_window = ttl;
        *out_flags = NGX_HTTP_CACHE_TURBO_BLOBF_FRESH_ONLY;
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "cache_turbo: must-revalidate \"%V\" -> no stale window",
                       &r->uri);

    } else if (ttl > 0 && !clcf->ignore_cc) {
        /* RFC 5861 §4 / RFC-2: a response stale-if-error=N records an absolute
         * serve-on-error window (fresh + N) in the blob's sie_ttl (CTB4), so a
         * later origin failure may serve this copy PAST the normal stale
         * window. 0 = absent => no serve-on-error beyond the stale window.
         * Gated behind !must-revalidate above (must-revalidate forbids any
         * stale serve, stale-if-error included). The serve-on-error path that
         * consumes sie_ttl lands in a follow-up; the field is carried now so
         * the wire format turns over once (single cold-cache event). */
        time_t  sie = policy->sie;
        if (sie >= 0) {
            /* AUD-CC-DELTA-OVF: same wire-controlled overflow as the swr
             * clamp above -- clamp the delta before the add. */
            sie_window = ngx_http_cache_turbo_add_ttl_clamped(ttl, sie);
            ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "cache_turbo: stale-if-error=%T \"%V\"",
                           sie, &r->uri);

        } else if (ttl > 0 && clcf->keep_stale > 0) {
            /* S2.2 / D-1: no response stale-if-error to honor here, so fall
             * back to the operator's cache_turbo_keep_stale baseline (fresh +
             * keep_stale). This branch only runs when a response SIE was
             * absent -- a HONORED response stale-if-error above already took
             * this window and we must NOT also apply keep_stale on top of it
             * (that would be max(), which the plan explicitly rejects: an
             * origin that states its own error window is making a statement,
             * not setting a floor). Still gated behind the outer
             * !must-revalidate branch above, so a honored must-revalidate
             * still collapses the window to `ttl` and suppresses keep_stale
             * too -- must-revalidate forbids ANY stale serve. */
            sie_window = ttl + clcf->keep_stale;
            if (sie_window > NGX_HTTP_CACHE_TURBO_TTL_MAX) {
                sie_window = NGX_HTTP_CACHE_TURBO_TTL_MAX;
            }
            ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "cache_turbo: keep_stale=%T \"%V\"",
                           clcf->keep_stale, &r->uri);
        }

    } else if (ttl > 0 && clcf->ignore_cc && clcf->keep_stale > 0) {
        /* D-1: under ignore_cc the response-derived swr/must-revalidate/sie
         * branches above never run (the whole upstream Cache-Control is
         * inert), so this location's stale window is untouched by the
         * response and sie_window is still 0 here. keep_stale is OPERATOR
         * config, not upstream config -- ignore_cc only makes the upstream
         * header inert, it does not disable operator-configured retention.
         * Apply the keep_stale baseline unconditionally in this case (no
         * response SIE to compare against, and no honored must-revalidate
         * to suppress it -- must-revalidate is itself response-derived and
         * therefore inert under ignore_cc). */
        sie_window = ttl + clcf->keep_stale;
        if (sie_window > NGX_HTTP_CACHE_TURBO_TTL_MAX) {
            sie_window = NGX_HTTP_CACHE_TURBO_TTL_MAX;
        }
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "cache_turbo: keep_stale=%T (ignore_cc) \"%V\"",
                       clcf->keep_stale, &r->uri);
    }

    *out_ttl = ttl;
    *out_stale_window = stale_window;
    *out_sie_window = sie_window;
    return NGX_OK;
}


static ngx_int_t
ngx_http_cache_turbo_body_filter_windows(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_ctx_t *ctx,
    time_t *out_ttl, time_t *out_stale_window, time_t *out_sie_window,
    uint32_t *out_flags)
{
    ngx_int_t                               rc;
    ngx_http_cache_turbo_response_policy_t  policy = { 0 };

    if (!clcf->ignore_cc) {
        ngx_http_cache_turbo_response_policy(r, clcf,
                                             &ctx->capture_headers, &policy);
    }

    /* Expires can pass while the body arrives. A zero window stored now would
     * be read as "no deadline". */
    if (clcf->honor_cc && policy.upstream_ttl == 0) {
        ngx_http_cache_turbo_capture_count_refusal(clcf,
            NGX_HTTP_CACHE_TURBO_REFUSE_CACHE_CONTROL, 1, 0);
        return NGX_DECLINED;
    }

    rc = ngx_http_cache_turbo_response_windows(r, clcf, ctx->capture_status,
             &policy, out_ttl, out_stale_window, out_sie_window, out_flags);
    if (rc == NGX_OK && !clcf->ignore_cc && !policy.targeted_ttl) {
        *out_flags |= NGX_HTTP_CACHE_TURBO_BLOBF_POLICY_KNOWN;
    }

    return rc;
}


/* R4-1 header admissibility verdict cache.
 *
 * ngx_http_cache_turbo_header_admissible() is not cheap: per header it walks
 * the whole NAME validating tchar, walks the whole VALUE scanning for CR/LF/
 * NUL (the expensive half -- values are the long ones), then runs up to 18
 * length+strncasecmp tests in header_skip(). Running it twice per header per
 * store -- once to size the block, once to emit it -- doubles that for no new
 * information: the second pass asks a question the first already answered.
 *
 * So the measure pass records one bit per header here and the emit pass reads
 * the bit instead of re-scanning the bytes.
 *
 * ⚠ AUD-HDR1 is STRENGTHENED, not weakened, by this. The invariant that gate
 * requires is that the two passes make identical decisions, or headers_len
 * lies about the block that follows. Two independent calls to one predicate
 * satisfy that only as long as nothing about the header changes between them;
 * a recorded verdict makes the emit pass literally unable to disagree, because
 * it no longer has its own opinion to drift.
 *
 * ⚠ The bit index is POSITIONAL over the ngx_list_t walk, so it is only sound
 * while both passes visit the same headers in the same order. That is true
 * today -- the two calls are adjacent inside store_tail() with only an
 * ngx_pnalloc() on r->pool between them, and that allocation cannot touch
 * r->headers_out.headers -- but "true today" is exactly the assumption whose
 * silent breakage would be a cache-poisoning bug: a desynchronised bit would
 * let the emit pass write a header the measure pass rejected (or vice versa),
 * either corrupting the blob framing or smuggling a header past the gate.
 *
 * It is therefore made safe BY CONSTRUCTION rather than by comment: the
 * measure pass records how many headers it visited, and the emit pass falls
 * back to recomputing ngx_http_cache_turbo_header_admissible() for any header
 * beyond that count. A list that grew between the passes loses the optimization
 * for the new tail and stays CORRECT; it cannot read a bit that describes a
 * different header. (A list that shrank simply leaves trailing bits unread.)
 *
 * Content-Type is not in the header list -- it is synthesised from the typed
 * field -- so it gets its OWN slot (ct_admissible) rather than a position in
 * the bitmap, and cannot shift the loop's indexing.
 *
 * Allocation failure is not an error path: verdicts.bits == NULL simply means
 * every lookup recomputes, i.e. exactly the old two-pass behaviour. */
typedef struct {
    u_char      *bits;      /* NULL => recompute everything (still correct) */
    ngx_uint_t   nvisited;  /* headers the measure pass actually walked */
    /* verdict for the synthesised Content-Type (not in the header list) */
    unsigned     ct_admissible:1;
} ngx_http_cache_turbo_hdr_verdicts_t;


static ngx_inline void
ngx_http_cache_turbo_verdict_set(ngx_http_cache_turbo_hdr_verdicts_t *v,
    ngx_uint_t idx)
{
    if (v->bits != NULL) {
        v->bits[idx >> 3] |= (u_char) (1u << (idx & 7));
    }
}


/* Read back the verdict for header `idx`. Falls back to recomputing when the
 * bitmap is absent (alloc failure) or when idx is beyond what the measure pass
 * recorded (the list grew between the passes) -- see the desync note above. */
static ngx_inline ngx_int_t
ngx_http_cache_turbo_verdict_get(ngx_http_cache_turbo_hdr_verdicts_t *v,
    ngx_uint_t idx, ngx_http_cache_turbo_loc_conf_t *clcf, ngx_table_elt_t *h)
{
    if (v->bits == NULL || idx >= v->nvisited) {
        return h->hash != 0
               && ngx_http_cache_turbo_header_admissible(clcf,
                      h->key.data, h->key.len,
                      h->value.data, h->value.len);
    }

    return (v->bits[idx >> 3] >> (idx & 7)) & 1u;
}


/*
 * CTB5 / PERF-AUD2-03: classify one stored header name into its
 * NGX_HTTP_CACHE_TURBO_HROLE_* tag, at STORE time. This is the ONLY place the
 * three name compares restore_response_headers() used to run on every hit are
 * still performed -- once per header per STORE instead of once per header per
 * HIT.
 *
 * ⚠ The measure pass and the emit pass must agree on the tag as strictly as
 * they agree on admissibility (AUD-HDR1): the role byte is part of the block
 * they size and write. They agree by construction because both call THIS
 * helper -- one implementation, called twice, exactly like
 * ngx_http_cache_turbo_header_admissible(). The tag never changes the number
 * of bytes an entry costs (it is a fixed one byte on every entry), so a
 * hypothetical disagreement could not desynchronise headers_len; it is still
 * routed through one helper so the two blocks cannot describe different
 * headers.
 *
 * The same length + case-folded-first-byte guard the restore path used to
 * carry is kept here, for the same reason it existed there: it turns an
 * ordinary header into two integer compares instead of a string comparison.
 */
static ngx_uint_t
ngx_http_cache_turbo_header_role(const u_char *nm, size_t nl)
{
    if (nl == sizeof("Content-Type") - 1
        && (nm[0] | 0x20) == 'c'
        && ngx_strncasecmp((u_char *) nm, (u_char *) "Content-Type", nl) == 0)
    {
        return NGX_HTTP_CACHE_TURBO_HROLE_CONTENT_TYPE;
    }

    if (nl == sizeof("ETag") - 1
        && (nm[0] | 0x20) == 'e'
        && ngx_strncasecmp((u_char *) nm, (u_char *) "ETag", nl) == 0)
    {
        return NGX_HTTP_CACHE_TURBO_HROLE_ETAG;
    }

    if (nl == sizeof("Last-Modified") - 1
        && (nm[0] | 0x20) == 'l'
        && ngx_strncasecmp((u_char *) nm, (u_char *) "Last-Modified", nl) == 0)
    {
        return NGX_HTTP_CACHE_TURBO_HROLE_LAST_MODIFIED;
    }

    return NGX_HTTP_CACHE_TURBO_HROLE_OTHER;
}


/* First pass: measure the header block that _blob_write() will emit.
 *
 * ⚠ AUD-HDR1: this walk and the emit walk in _blob_write() MUST make
 * identical decisions or headers_len would lie about the block that follows.
 * They are deliberately NOT merged into one walk: the measure pass has to
 * complete before the blob can be sized and allocated, so a single fused
 * walk is not expressible without buffering the whole block twice. The
 * shared ngx_http_cache_turbo_header_admissible() gate is what guarantees
 * the two passes agree -- one helper, called twice. */
static void
ngx_http_cache_turbo_body_filter_measure_headers(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_list_t *headers, ngx_str_t *ct,
    size_t *out_hdr_bytes,
    uint32_t *out_nheaders, ngx_http_cache_turbo_hdr_verdicts_t *verdicts)
{
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;
    size_t            hdr_bytes = 0;
    uint32_t          nheaders = 0;
    ngx_uint_t        i, idx, total;

    /* Size the bitmap from the WHOLE list (all parts), not part->nelts of the
     * first part -- an ngx_list_t spills into further parts once the first is
     * full, and sizing off one part would under-allocate and let the walk
     * below write past the end. */
    total = 0;
    for (part = &headers->part; part; part = part->next) {
        total += part->nelts;
    }

    verdicts->bits = NULL;
    verdicts->nvisited = 0;
    verdicts->ct_admissible = 0;

    if (total > 0) {
        /* ngx_pcalloc: unset bits must read as "not admissible" so a partially
         * filled map can never promote a header the walk never judged. */
        verdicts->bits = ngx_pcalloc(r->pool, (total + 7) / 8);
    }

    /* P4-3: Content-Type goes through the SAME admissibility gate as every
     * other pair. It used to be emitted unconditionally, so a CR/LF in an
     * origin's Content-Type was caught only on the way OUT, by
     * restore_response_headers(). That was survivable while restore always
     * re-validated; it is not survivable once BLOBF_HDRS_VETTED lets restore
     * skip that pass, because the bit would then assert a check that never
     * ran on this one field. Gating it here is what makes the bit's claim
     * true for the whole blob.
     *
     * ⚠ Must stay byte-identical to the emit pass in _blob_write(), or
     * headers_len lies about the block that follows (AUD-HDR1). */
    if (ct->len
        && ngx_http_cache_turbo_header_admissible(clcf,
               (u_char *) "Content-Type", sizeof("Content-Type") - 1,
               ct->data, ct->len))
    {
        verdicts->ct_admissible = 1;
        /* CTB5: +1 for the leading role byte on every TLV entry. */
        hdr_bytes += 1 + sizeof(uint32_t) + sizeof("Content-Type") - 1
                     + sizeof(uint32_t) + ct->len;
        nheaders++;
    }

    part = &headers->part;
    h = part->elts;
    for (i = 0, idx = 0; /* void */ ; i++, idx++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }

        /* idx counts every header VISITED, admissible or not, so it stays in
         * lockstep with the emit pass's identical walk. `continue` below must
         * therefore not skip the increment -- it is in the for-header. */
        if (idx >= total) {
            /* Cannot happen while the list is stable across the two passes
             * (total was just summed from it). Bail rather than write past the
             * bitmap if it ever does. */
            break;
        }

        if (h[i].hash == 0
            || !ngx_http_cache_turbo_header_admissible(clcf,
                    h[i].key.data, h[i].key.len,
                    h[i].value.data, h[i].value.len))
        {
            continue;
        }

        ngx_http_cache_turbo_verdict_set(verdicts, idx);
        /* CTB5: +1 for the leading role byte on every TLV entry. */
        hdr_bytes += 1 + sizeof(uint32_t) + h[i].key.len
                     + sizeof(uint32_t) + h[i].value.len;
        nheaders++;
    }

    verdicts->nvisited = idx;

    *out_hdr_bytes = hdr_bytes;
    *out_nheaders = nheaders;
}


/* Serialise the blob: the fixed 92-byte LE wire header (STAB-4/CTB6), then the
 * header block, then the captured body. `blob` must be at least
 * NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + hdr_bytes + ctx->body_len bytes, as
 * measured by _measure_headers(). The header emit walk here is the second
 * half of the AUD-HDR1 pair -- see that helper's comment. */
static void
ngx_http_cache_turbo_body_filter_blob_write(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_ctx_t *ctx,
    ngx_list_t *headers, u_char *blob, ngx_str_t *ct, size_t hdr_bytes,
    uint32_t nheaders, uint32_t flags,
    time_t ttl, time_t stale_window, time_t sie_window,
    ngx_http_cache_turbo_hdr_verdicts_t *verdicts)
{
    ngx_http_cache_turbo_blob_hdr_t   bhw;
    ngx_list_part_t                  *part;
    ngx_table_elt_t                  *h;
    ngx_chain_t                      *cl;
    u_char                           *w;
    ngx_uint_t                        i, idx;

    ngx_memzero(&bhw, sizeof(bhw));
    bhw.nheaders = nheaders;
    bhw.headers_len = (uint32_t) hdr_bytes;
    bhw.body_len = (uint32_t) ctx->body_len;
    bhw.status = (uint32_t) ctx->capture_status;
    /* Freshness metadata so an L2 hit restores the remaining lifetime
     * (not the location default). stale_ttl is the absolute serveable
     * window from creation (fresh + stale), matching shm_store. */
    bhw.created = (int64_t) ngx_time();
    bhw.fresh_ttl = (uint32_t) (ttl > 0 ? ttl : 0);
    bhw.stale_ttl = (uint32_t) stale_window;
    bhw.sie_ttl = (uint32_t) sie_window;   /* CTB4 (RFC-2 SIE) */
    /* S232-BYPASS-STALE: stamp breaker-only on an opted-in URI's blob.
     * ⚠ Assigned unconditionally (bhw is an uninitialised stack struct
     * populated field-by-field) -- an unset flags here would stamp
     * stack garbage, and a stray BLOBF_BREAKER_ONLY would make an
     * ordinary entry unserveable while a MISSING one would publish a
     * breaker-only body to the normal hit path.
     *
     * P3-2: same "assign unconditionally" reasoning applies to
     * BLOBF_ORIGIN_ENCODED + the packed ae-class -- a missing bit on a body
     * that IS origin-pre-compressed would let the serve chokepoint hand it
     * to a client whose Accept-Encoding cannot decode it (the exact failure
     * mode the class exists to prevent, vary.c:196-201). */
    bhw.flags = flags;
    if (ctx->brk_only) {
        bhw.flags |= NGX_HTTP_CACHE_TURBO_BLOBF_BREAKER_ONLY;
    }
    if (ctx->origin_encoded_capture) {
        bhw.flags |= NGX_HTTP_CACHE_TURBO_BLOBF_ORIGIN_ENCODED;
        bhw.flags |= ((uint32_t) ctx->origin_encoded_class
                          << NGX_HTTP_CACHE_TURBO_BLOBF_AE_CLASS_SHIFT)
                      & NGX_HTTP_CACHE_TURBO_BLOBF_AE_CLASS_MASK;
    }
    bhw.flags |= ctx->place_flags;
    bhw.place = ctx->place;
    if (ctx->auth_shareable) {
        bhw.flags |= NGX_HTTP_CACHE_TURBO_BLOBF_AUTH_SHAREABLE;
    }
    if (ctx->compression_eligible) {
        bhw.flags |= NGX_HTTP_CACHE_TURBO_BLOBF_COMPRESSIBLE;
    }

    /* P5-6: stamp head-derived on a blob written by a HEAD-triggered warm
     * subrequest (cache_turbo_store_head). Same "the store path is the only
     * place this can be known" reasoning as the flags above: the serve
     * chokepoint has only the stored bytes and cannot re-derive that the
     * fetch was caused by a HEAD.
     *
     * ⚠ A MISSING bit here publishes the entry to ordinary GET traffic --
     * the exact invariant BLOBF_HEAD_DERIVED exists to hold. ctx->head_derived
     * is set on the subrequest's own ctx by warm_head_one() before the
     * subrequest runs, and this function runs on that same ctx, so the two
     * cannot drift apart the way a request-side re-derivation could. */
    if (ctx->head_derived) {
        bhw.flags |= NGX_HTTP_CACHE_TURBO_BLOBF_HEAD_DERIVED;
    }

    /* P4-3: every pair this function emits below passed
     * ngx_http_cache_turbo_header_admissible() first -- the Content-Type
     * branch and the headers-list loop both gate on it, and the measure pass
     * gated identically. So the claim the bit makes ("the AUD-HDR1 gate has
     * already run over this header block") is true for the blob we are about
     * to write, and restore_response_headers() may skip re-running it on an
     * L1 hit.
     *
     * ⚠ Set unconditionally for the same reason bhw.flags is assigned
     * unconditionally above: this is the ONE place the bit is ever set. If a
     * future edit makes any pair reach CT_PUT without the gate, this line
     * becomes a lie and the restore-side skip becomes a header-injection
     * bypass -- keep the gate and this stamp in the same function.
     *
     * The bit is stripped again the moment such a blob comes back from L2
     * (blob.c ngx_http_cache_turbo_blob_clear_vetted, called at both L2
     * ingress points), which is what keeps an untrusted L2 writer from
     * setting it themselves. */
    bhw.flags |= NGX_HTTP_CACHE_TURBO_BLOBF_HDRS_VETTED;

    ngx_http_cache_turbo_blob_hdr_write(blob, &bhw);

    w = blob + NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE;

    /* write a single name/value pair (lengths fixed-endian, STAB-4).
     * CTB5: prefixed by the one-byte role tag, derived from the name by the
     * SAME helper the measure pass used -- see its comment. */
    #define CT_PUT(np, nl, vp, vl)                                    \
        w = ngx_http_cache_turbo_write_header_pair(w,                 \
                (const u_char *) (np), (uint32_t) (nl),               \
                (const u_char *) (vp), (uint32_t) (vl),               \
                ngx_http_cache_turbo_header_role((const u_char *) (np), (nl)))

    /* P4-3: mirror of the measure pass's gate -- see the comment there.
     * R4-1: the verdict is READ back from the measure pass rather than
     * recomputed. Content-Type has its own slot, so it cannot perturb the
     * header loop's positional indexing below. */
    if (ct->len && verdicts->ct_admissible) {
        CT_PUT("Content-Type", sizeof("Content-Type") - 1,
               ct->data, ct->len);
    }

    /* R4-1: same walk as the measure pass, same order, same idx numbering --
     * the verdict is read from the bitmap instead of re-running both byte
     * scans. _verdict_get() recomputes for any idx the measure pass did not
     * record, so a list that grew between the passes stays correct. */
    part = &headers->part;
    h = part->elts;
    for (i = 0, idx = 0; /* void */ ; i++, idx++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }
        if (!ngx_http_cache_turbo_verdict_get(verdicts, idx, clcf, &h[i])) {
            continue;
        }
        CT_PUT(h[i].key.data, h[i].key.len,
               h[i].value.data, h[i].value.len);
    }
    #undef CT_PUT

    /* append body */
    for (cl = ctx->body; cl; cl = cl->next) {
        size_t bn = ngx_buf_size(cl->buf);
        ngx_memcpy(w, cl->buf->pos, bn);
        w += bn;
    }
}


/* The L1 store, kept whole as ONE helper because it is one decision: the
 * 5xx-protecting store_if() and the plain store() are two arms of the same
 * choice, and the AUD-5XX-CTA fold that made the predicate and the write
 * share a single lock hold lives inside shm_store_if(). Splitting the arms
 * apart, or hoisting the store_rc dispatch into the parent, would put a
 * caller boundary between the predicate and the write it guards.
 *
 * O6/S3.1: a negative-cached error (e.g. "cache_turbo_valid 503 1m")
 * must never overwrite a body that is still worth serving -- that is
 * the exact inverse of outage resilience.
 *
 * AUD-5XX-CTA: this used to be a separate check-then-act -- lock,
 * lookup, decide `protect`, unlock, THEN store re-locked later.
 * Reachable under cache_turbo_bypass (skips lookup AND
 * single-flight, still permits storing), another worker could
 * change the node in the gap between the two critical sections.
 * Folded into a single store_if() call below: the predicate
 * (search "refusing to overwrite cached body") and the write now
 * share ONE lock hold, via
 * NGX_HTTP_CACHE_TURBO_STORE_IF_ABSENT_OR_DEAD, which is exactly
 * the old `protect` predicate --
 *   kind == ENTRY && ctn->len > 0 && (stale_until == 0
 *                                     || now < stale_until)
 * -- moved inside shm_store_if(). stale_until == 0 means FOREVER,
 * not expired.
 *
 * ⚠ D-4 ("does this also cover a body alive ONLY via
 * cache_turbo_keep_stale, i.e. past stale_until?") is YES, and it is
 * ALREADY SATISFIED UPSTREAM -- deliberately NOT by a second branch
 * on the blob's sie_ttl here. A keep-stale-only body arms an SIE
 * snapshot at access time (see the `sie_ttl > 0 && now < created +
 * sie_ttl` arming test in the access handler), and the header filter
 * then rewrites the origin's 5xx into that snapshot and sets
 * ctx->served = 1 BEFORE the capture gate -- so the 5xx never
 * reaches this body filter at all and there is nothing here to
 * guard. An earlier revision of this guard did test
 * `now < created + sie_ttl` as a fallback arm; it was UNREACHABLE
 * (identical predicate to the arming test, evaluated on the same
 * fields) and was removed rather than shipped as dead weight. The
 * only way past the arming test is its ngx_pnalloc() for the
 * snapshot failing under memory pressure -- not worth a branch.
 * Do not "restore" the sie_ttl arm without first writing a test
 * that reaches it.
 *
 * ⚠ store_if() MUST probe the key this store will actually write,
 * and `store_key` only diverges from ctx->key_hash at the auto-Vary
 * variant relocation in the caller. Probing ctx->key_hash instead
 * would check the BASE key while the store overwrites the VARIANT --
 * protecting on an unrelated body and still clobbering the variant
 * this guard exists to save. store_key is what is passed in here,
 * preserving that property.
 *
 * Returns NGX_DECLINED when store_if() refused the write because a still-
 * servable good body is resident under store_key (the caller must delegate
 * downstream and must NOT touch ctx->cold_stored -- nothing was written, so
 * the cold-miss stub cleanup must still run); NGX_OK otherwise. NGX_OK also
 * covers a failed store, so *stored reports whether the object was actually
 * written (1) or not (0). */
static ngx_int_t
ngx_http_cache_turbo_body_filter_store(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_ctx_t *ctx,
    ngx_http_cache_turbo_zone_t *z, u_char *store_key, uint32_t hash,
    u_char *blob, size_t blob_len, time_t ttl, time_t stale_window,
    u_char **stored_data, ngx_uint_t *stored)
{
    ngx_int_t  store_rc;
    ngx_uint_t is_5xx = (ctx->capture_status
                          >= NGX_HTTP_INTERNAL_SERVER_ERROR);

    *stored = 0;

    if (stored_data != NULL) {
        *stored_data = NULL;
    }

#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    /* AUD-STORE-ERR-STUB: deterministically simulate a failed store
     * without depending on real slab exhaustion timing.
     *
     * The store is SKIPPED, not called-then-overridden. Masking the
     * return value of a store that actually succeeded is not the same
     * fault: the entry lands in L1 anyway, the next request is a plain
     * L1 HIT, and no cold-miss stub is ever orphaned -- so the test
     * built on it passed identically with and without the fix. The
     * defect under test is "no entry was written, so the stub must be
     * cleaned up", which requires no entry to be written. */
    if (clcf->test_store_fail) {
        store_rc = NGX_ERROR;
    }
    else
#endif
    if (is_5xx) {
        store_rc = clcf->l1->store_if(z,
                   ngx_http_cache_turbo_clcf_vhost_slot(clcf), store_key, hash,
                   blob, blob_len, ttl, stale_window,
                   NGX_HTTP_CACHE_TURBO_STORE_IF_ABSENT_OR_DEAD,
                   stored_data);

    } else {
        store_rc = clcf->l1->store(z,
                   ngx_http_cache_turbo_clcf_vhost_slot(clcf), store_key, hash,
                   blob, blob_len, ttl,
                   stale_window, stored_data);
    }

    /* AUD-5XX-CTA: NGX_DECLINED means store_if() refused the write
     * because a still-servable good body is resident under
     * store_key -- equivalent to the old `protect` branch. Return
     * BEFORE touching ctx->cold_stored, same as before: nothing was
     * written, so the cold-miss stub cleanup (AUD-STORE-ERR-STUB,
     * just below) must still run. */
    if (store_rc == NGX_DECLINED) {
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "cache_turbo: refusing to overwrite cached "
                       "body \"%V\" with error status=%ui",
                       &r->uri, ctx->capture_status);
        return NGX_DECLINED;
    }

    if (store_rc == NGX_OK) {
        ngx_log_debug3(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "cache_turbo: stored \"%V\" len=%uz ttl=%T",
                       &r->uri, blob_len, ttl);

        /* v10: store overwrote any cold-miss stub into a real entry (or
         * we cleared the relocated base stub above), so the cleanup
         * must not remove it. */
        ctx->cold_stored = 1;
        *stored = 1;

    } else {
        /* AUD-STORE-ERR-STUB: a failed store leaves whatever was under
         * store_key untouched -- no real entry was written, so the
         * cold-miss stub (if any) still needs the pool cleanup to run
         * and unstub it. Leaving ctx->cold_stored at 0 here is what
         * arms that cleanup; setting it unconditionally (the bug) told
         * the cleanup a real entry existed and left the stub to block
         * every waiter until lock_ttl. */
        ngx_log_debug3(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "cache_turbo: store failed \"%V\" len=%uz "
                       "ttl=%T", &r->uri, blob_len, ttl);
    }

    return NGX_OK;
}


/* MARKER-ROLLBACK-RACE: a mandatory marker failure must not leave request A's
 * newly stored variant reachable, but an unconditional purge can delete a
 * replacement request B installed under the same key while A was storing the
 * marker.  stored_data is a pinned identity token returned atomically with A's
 * store; purge_if_blob removes the node only if it still owns that exact blob.
 * The pin is released after the compare-and-delete lock hold, preventing slab
 * address reuse from turning pointer identity into an ABA. */
static void
ngx_http_cache_turbo_body_filter_rollback_store(
    ngx_http_request_t *r, ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_http_cache_turbo_zone_t *z, u_char *store_key, uint32_t hash,
    u_char *stored_data)
{
    if (stored_data == NULL) {
        return;
    }

    if (clcf->l1->purge_if_blob(z, store_key, hash, stored_data) > 0) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "cache_turbo: removed unsafe auto-vary variant \"%V\" "
                      "after mandatory marker store failed",
                      &r->uri);
    }
    ngx_http_cache_turbo_blob_release(z, stored_data);
}


/* CR297-TAGLEN: an over-long tag cannot be indexed, so say which page a purge
 * by that tag will miss. */
static void
ngx_http_cache_turbo_tag_too_long(ngx_http_request_t *r, size_t toklen)
{
    ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
        "cache_turbo: tag of length %uz for \"%V\" exceeds "
        "NGX_HTTP_CACHE_TURBO_MAX_TAG_LEN=%ui -- this tag is NOT "
        "indexed and a purge of it will NOT invalidate this entry",
        toklen, &r->uri, (ngx_uint_t) NGX_HTTP_CACHE_TURBO_MAX_TAG_LEN);
}


/* Tokenise the cache_turbo_tag value into `seen`, deduped within the value and
 * capped at NGX_HTTP_CACHE_TURBO_MAX_TAGS entries of at most MAX_TAG_LEN bytes
 * each. Returns the tag count.
 *
 * ⚠ `*sp` is an IN/OUT cursor into the caller's tagval, advanced to where the
 * tokeniser stopped. The caller needs that resume point to tell "the value ran
 * out" from "the cap was reached" for the truncation warning, so it is returned
 * rather than recomputed. It stays valid because tagval lives in r->pool for
 * the whole call and nothing here reallocates or reorders it; seen[] points
 * INTO that same buffer, so the entries are only valid for this call's
 * lifetime, which is exactly how the caller uses them (SADD, then done).
 *
 * PERF-2: the tag value is upstream-controlled (e.g. an X-Cache-Tags header),
 * so without bounds a hostile/buggy origin could name thousands of tags and
 * make ONE response fire thousands of SADD connections. Cap the count, cap each
 * tag's length, and dedup so the same tag in one value is SADD'd once.
 *
 * CR297-TAGLEN: an over-long single tag is silently dropped here -- unlike the
 * MAX_TAGS count cap (which the caller detects via the returned `*sp` cursor
 * and warns on), a length drop still advances `s` past the whole token, so
 * the caller's `s < e` check cannot see it: the entry becomes unpurgeable on
 * that tag with no signal anywhere. Warn here, at the point the drop actually
 * happens, naming the tag length and the limit. */
static ngx_uint_t
ngx_http_cache_turbo_body_filter_tag_split(ngx_http_request_t *r, u_char **sp,
    u_char *e, ngx_str_t *seen)
{
    u_char     *s = *sp, *tok;
    size_t      toklen;
    ngx_uint_t  ntags = 0, k;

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
        if (toklen == 0) {
            continue;          /* empty: skip, nothing to warn about */
        }
        if (toklen > NGX_HTTP_CACHE_TURBO_MAX_TAG_LEN) {
            ngx_http_cache_turbo_tag_too_long(r, toklen);
            continue;          /* over-long: skip */
        }

        for (k = 0; k < ntags; k++) {   /* dedup within value */
            if (seen[k].len == toklen
                && ngx_memcmp(seen[k].data, tok, toklen) == 0)
            {
                break;
            }
        }
        if (k < ntags) {
            continue;          /* already added this tag */
        }

        seen[ntags].data = tok;
        seen[ntags].len = toklen;
        ntags++;
    }

    *sp = s;
    return ntags;
}


/* Whether this location writes a tag index. Tags live only in L2; there is none
 * when Redis is off, and the memcached backend has no tag support
 * (tag_add == NULL, v13). */
static ngx_uint_t
ngx_http_cache_turbo_tags_indexable(const ngx_http_cache_turbo_loc_conf_t *clcf)
{
    return clcf->backend && clcf->backend->tag_add && clcf->tag;
}


/* Whether the indexed tags can differ per response. A constant expression gives
 * the full list on every 304, so nothing has to be remembered for it. */
static ngx_uint_t
ngx_http_cache_turbo_tags_vary(const ngx_http_cache_turbo_loc_conf_t *clcf)
{
    return ngx_http_cache_turbo_tags_indexable(clcf)
           && clcf->tag != NULL && clcf->tag->lengths != NULL;
}


/* Evaluate cache_turbo_tag for this response and add the tags of `kept`, a
 * space-separated list from _tags_join(), or NULL. The tags point into the
 * evaluated value and into `kept`.
 *
 * The kept tags are merged after the split rather than appended to its input:
 * the tokeniser stops at the cap even when only duplicates follow, which would
 * count a drop where nothing was dropped. */
static ngx_int_t
ngx_http_cache_turbo_tags_collect(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, const ngx_str_t *kept,
    ngx_http_cache_turbo_tags_t *tags)
{
    ngx_str_t   tagval;
    u_char     *s, *e, *tok;
    size_t      toklen;
    ngx_uint_t  k, left;

    if (ngx_http_complex_value(r, clcf->tag, &tagval) != NGX_OK) {
        return NGX_ERROR;
    }

    s = tagval.data;
    e = tagval.data + tagval.len;

    /* Bounded and deduped by _tag_split(); see that helper for the PERF-2
     * rationale behind the count and length caps. */
    tags->n = ngx_http_cache_turbo_body_filter_tag_split(r, &s, e, tags->tag);

    /* s < e means the tokeniser stopped at the cap. Only a valid tag that is
     * not in the list is a drop. The origin controls the value, so the walk
     * is bounded; what lies past the bound counts as a drop. */
    tags->truncated = 0;
    left = 4 * NGX_HTTP_CACHE_TURBO_MAX_TAGS;

    while (s < e) {
        if (*s == ' ' || *s == '\t' || *s == ',' || *s == '\r' || *s == '\n') {
            s++;
            continue;
        }

        tok = s;
        while (s < e && *s != ' ' && *s != '\t' && *s != ','
               && *s != '\r' && *s != '\n')
        {
            s++;
        }
        toklen = (size_t) (s - tok);

        if (left-- == 0) {
            tags->truncated = 1;
            break;
        }
        if (toklen > NGX_HTTP_CACHE_TURBO_MAX_TAG_LEN) {
            ngx_http_cache_turbo_tag_too_long(r, toklen);
            continue;
        }

        for (k = 0; k < tags->n; k++) {
            if (tags->tag[k].len == toklen
                && ngx_memcmp(tags->tag[k].data, tok, toklen) == 0)
            {
                break;
            }
        }
        if (k == tags->n) {
            tags->truncated = 1;
            break;
        }
    }

    if (kept == NULL || kept->len == 0) {
        return NGX_OK;
    }

    s = kept->data;
    e = kept->data + kept->len;

    while (s < e) {
        tok = s;
        while (s < e && *s != ' ') {
            s++;
        }
        toklen = (size_t) (s - tok);
        if (s < e) {
            s++;
        }

        for (k = 0; k < tags->n; k++) {
            if (tags->tag[k].len == toklen
                && ngx_memcmp(tags->tag[k].data, tok, toklen) == 0)
            {
                break;
            }
        }
        if (k < tags->n) {
            continue;
        }

        if (tags->n == NGX_HTTP_CACHE_TURBO_MAX_TAGS) {
            tags->truncated = 1;
            break;
        }

        tags->tag[tags->n].data = tok;
        tags->tag[tags->n].len = toklen;
        tags->n++;
    }

    return NGX_OK;
}


/* The tags as one space-separated string in r->pool, empty without tags. */
static ngx_int_t
ngx_http_cache_turbo_tags_join(ngx_http_request_t *r,
    const ngx_http_cache_turbo_tags_t *tags, ngx_str_t *out)
{
    u_char      *p;
    ngx_uint_t   k;

    ngx_str_null(out);

    if (tags->n == 0) {
        return NGX_OK;
    }

    for (k = 0; k < tags->n; k++) {
        out->len += tags->tag[k].len + 1;
    }
    out->len--;                          /* no separator after the last */

    out->data = ngx_pnalloc(r->pool, out->len);
    if (out->data == NULL) {
        return NGX_ERROR;
    }

    p = out->data;
    for (k = 0; k < tags->n; k++) {
        if (k > 0) {
            *p++ = ' ';
        }
        p = ngx_cpymem(p, tags->tag[k].data, tags->tag[k].len);
    }

    return NGX_OK;
}


/* Tag index (v2c): SADD this object's L2 key to the set of each of its tags so
 * it can be purged by tag later. Caller checked _tags_indexable(). */
static void
ngx_http_cache_turbo_tags_index(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_zone_t *z,
    u_char *key, time_t retain_ttl, ngx_http_cache_turbo_tags_t *tags)
{
    ngx_uint_t tag_fault = 0;

#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    tag_fault = clcf->test_varidx_fail
                && ngx_http_cache_turbo_test_varidx_drop_requested(r);
#endif
    ngx_http_cache_turbo_tags_index_at(r->connection->log, &r->uri, clcf, z,
                                      key, retain_ttl, tags, tag_fault);
}


static void
ngx_http_cache_turbo_tags_index_at(ngx_log_t *log, ngx_str_t *uri,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_zone_t *z,
    u_char *key, time_t retain_ttl, ngx_http_cache_turbo_tags_t *tags,
    ngx_uint_t tag_fault)
{
    ngx_int_t   tagidx_rc;
    ngx_uint_t  k;

    /* L9: index the whole deduped set in ONE pipelined op
     * (one pool, one connection, one round trip) rather than
     * one op per tag -- a MAX_TAGS response fired up to 16.
     * tag[] is already deduped and cap-bound by _tags_collect(),
     * which is exactly tag_add_many's contract. Fall
     * back to per-tag calls on a backend that predates the
     * batched slot.
     *
     * SILENT-INDEX-DROP option (a): this write is fire-and-forget the same
     * way the COR-5 variant-index SADD is (see _body_filter_varidx_store
     * above) -- "handed to the transport" and "dropped before the wire"
     * (armed S231 connect-backoff, failed connect, alloc failure) used to
     * be indistinguishable here: the return value was discarded outright.
     * A drop leaves the object in L1/L2 while the tag set does not list
     * it, so a later purge-by-tag enumerates the set with SMEMBERS and
     * reports success while this object survives, stale, until its own
     * TTL. Unlike varidx_drops there is no self-heal for this write (no
     * per-node pending bit to arm and no natural re-issue point --
     * purge-by-tag has no per-object hit path to piggyback on), so this
     * is deliberately observability only: count it and log it. */
    if (tags->n > 0) {
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
        /* COR-5(b) fault-injection hook reused verbatim for the L9 tag
         * index: same store-tail phase, same "drop before the wire"
         * failure mode, same per-request header arming
         * (X-Cache-Turbo-Test-Varidx-Drop: 1) so the 4-worker runner
         * cannot smear the fault across requests. A second directive and
         * header for an identical fault class would be pure duplication. */
        if (tag_fault) {
            tagidx_rc = NGX_ERROR;
        } else
#endif
        {
            if (clcf->backend->tag_add_many) {
                tagidx_rc = clcf->backend->tag_add_many(clcf, key,
                                                        tags->tag, tags->n,
                                                        retain_ttl);
            } else {
                tagidx_rc = NGX_OK;
                for (k = 0; k < tags->n; k++) {
                    if (clcf->backend->tag_add(clcf, key,
                                               tags->tag[k].data,
                                               tags->tag[k].len,
                                               retain_ttl) != NGX_OK)
                    {
                        tagidx_rc = NGX_ERROR;
                    }
                }
            }
        }

        if (tagidx_rc != NGX_OK) {
            (void) ngx_atomic_fetch_add(&ngx_http_cache_turbo_zone_sh(z)->tag_index_drops, 1);
            ngx_log_error(NGX_LOG_WARN, log, 0,
                "cache_turbo: tag index write dropped for \"%V\" "
                "(L2 unreachable) -- a purge of its tag(s) will NOT "
                "invalidate this entry", uri);
        }
    }

    /* The MAX_TAGS cap is a DoS bound (above), not a hint -- but
     * hitting it SILENTLY is a correctness trap: the tags past the
     * cap are never indexed, so a later purge of one of them does
     * NOT invalidate this page and the operator sees stale content
     * with no signal anywhere. Real origins hit this: a Magento
     * category page emits one cat_p_<id> tag PER PRODUCT, so a
     * 40-product page overflows a 16-tag cap and quietly stops
     * being purgeable on the dropped tags.
     *
     * Warn, once per affected response, only when tags were
     * actually dropped. */
    if (tags->truncated) {
        /* TAG-CAP-SILENT-DROP: this WARN alone left the drop invisible to
         * every counter the degraded purge report (SILENT-INDEX-DROP(c),
         * purge.c) reads -- a purge of a tag past the cap reported clean
         * success while a stale representation kept serving. Count it into
         * its own counter (tag_cap_drops, distinct from tag_index_drops:
         * this is a cap truncation, not a transport failure) so the by-tag
         * purge reply can report "complete":false for this fault class too. */
        (void) ngx_atomic_fetch_add(
            &ngx_http_cache_turbo_zone_sh(z)->tag_cap_drops, 1);
        ngx_log_error(NGX_LOG_WARN, log, 0,
            "cache_turbo: tag list truncated at %ui tags for "
            "\"%V\" -- the remaining tags are NOT indexed and a "
            "purge of them will NOT invalidate this entry "
            "(raise NGX_HTTP_CACHE_TURBO_MAX_TAGS or emit fewer "
            "tags)", (ngx_uint_t) NGX_HTTP_CACHE_TURBO_MAX_TAGS,
            uri);
    }
}


/* The tag index write of a store. `stored_data` is the caller's pinned L1 copy,
 * or NULL when there is none; its tags are remembered beside it for a later
 * 304, also when there are none. Caller checked _tags_indexable().
 *
 * cache_turbo_surrogate_key (emit the same tags downstream for a fronting CDN)
 * is handled separately in the HEADER filter -- headers are already sent by
 * the time this body-filter store runs, so the emit MUST happen before
 * next_header_filter, not here. */
static void
ngx_http_cache_turbo_body_filter_tag_index(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_zone_t *z,
    u_char *store_key, time_t retain_ttl, u_char *stored_data)
{
    ngx_str_t                    joined;
    ngx_http_cache_turbo_tags_t  tags;

    if (ngx_http_cache_turbo_tags_collect(r, clcf, NULL, &tags) != NGX_OK) {
        return;
    }

    ngx_http_cache_turbo_tags_index(r, clcf, z, store_key, retain_ttl, &tags);

    if (stored_data != NULL && ngx_http_cache_turbo_tags_vary(clcf)
        && ngx_http_cache_turbo_tags_join(r, &tags, &joined) == NGX_OK)
    {
        ngx_http_cache_turbo_blob_set_tags(z, stored_data, &joined);
    }
}


/* auto-Vary tail: persist the active-axis bitmask as an L1 marker under the
 * base key (self-heals if evicted) and, for a Redis backend, SADD this
 * variant's L2 key into the per-base variant index so a later PURGE of the
 * base URI can enumerate + drop every variant from L1+L2. Split out of
 * _store_tail so that function's CCN stays readable; mirrors how the L9 tag
 * path already sits in _body_filter_tag_split above.
 *
 * Returns NGX_ERROR when the marker key digest or the L1 marker write fails;
 * the caller then removes the just-stored variant rather than leave a cache
 * entry reachable through an invalid or stale marker. Variant-index
 * digest/transport failures use the existing pending/reissue accounting and
 * remain fire-and-forget. NGX_ABORT, which also asks for that removal, means a
 * PURGE on this node outdated the response while it was being fetched. */
static ngx_int_t
ngx_http_cache_turbo_body_filter_varidx_store(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_ctx_t *ctx,
    ngx_http_cache_turbo_zone_t *z, u_char *store_key, uint32_t hash,
    time_t ttl, time_t retain_ttl)
{
    ngx_int_t  rc;

    rc = ngx_http_cache_turbo_marker_store(r, clcf, z, &ctx->cache_key,
                                           ctx->vary_bits, ctx->vary_gen,
                                           ttl, retain_ttl);
    if (rc != NGX_OK) {
        return rc;
    }

    /* COR-5 variant index: SADD this variant's L2 key into the
     * per-base index set so a later PURGE of the base URI can
     * enumerate + drop every variant from L1+L2. Redis only
     * (memcached has no sets => tag_add NULL; its variants are
     * invalidated by the L1-only generation bump + TTL instead). */
    if (clcf->backend && clcf->backend->tag_add) {
        u_char     vname[1 + 64];
        size_t     vlen;
        ngx_int_t  varidx_rc;

        varidx_rc = ngx_http_cache_turbo_variant_index_name(
                        &ctx->cache_key, vname, &vlen);

        /* COR-5(b): the SADD is fire-and-forget, but "handed to the
         * transport" and "dropped before the wire" are NOT the same
         * outcome and used to be indistinguishable here. A drop (armed
         * S231 connect-backoff, failed connect, alloc failure) leaves the
         * object in L1 while the per-base index set does not list it, so
         * a later PURGE of the base -- which enumerates that set with
         * SMEMBERS -- reports success and keeps serving this variant
         * stale until its own TTL.
         *
         * Arm the node's self-heal bit instead: the next L1 hit on this
         * variant re-issues the SADD (access_l1). Still no blocking
         * round trip on the store path -- tag_add returns the moment the
         * op reaches, or fails to reach, the transport. */

#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
        /* COR-5(b) fault injection: stand in for redis_launch() refusing
         * this write. The call is SKIPPED, not called-then-overridden --
         * issuing the SADD and merely reporting failure would leave the
         * index already correct and make the self-heal assertion vacuous
         * (the purge would enumerate both variants with the re-issue
         * compiled out). This is the arm the mutation test flips.
         * Armed per REQUEST via X-Cache-Turbo-Test-Varidx-Drop: 1 so the
         * 4-worker runner cannot smear the fault across variants. */
        if (varidx_rc == NGX_OK && clcf->test_varidx_fail
            && ngx_http_cache_turbo_test_varidx_drop_requested(r))
        {
            varidx_rc = NGX_ERROR;
        } else if (varidx_rc == NGX_OK && clcf->test_varidx_fail
                   && ngx_http_cache_turbo_test_varidx_hold_requested(r))
        {
            /* COR5-PURGE-VARIDX-RACE: stand in for a SADD that reached the
             * transport and has not been acknowledged yet. Account it as
             * in-flight and SKIP the call, so the index set genuinely does
             * not list this variant while every layer reports success --
             * the exact state a PURGE racing a fresh store observes.
             *
             * Skipped rather than called-then-held for the same reason the
             * drop arm above skips: issuing the SADD would leave the index
             * already correct and make the assertion vacuous.
             *
             * This increment is deliberately never decremented -- the fault
             * models a write that is never acknowledged. Zone-scoped, so the
             * test that arms it must be the last purge assertion against its
             * zone, or heal the gap the way the drop test does. */
            (void) ngx_atomic_fetch_add(
                       &ngx_http_cache_turbo_zone_sh(z)->varidx_inflight, 1);
            varidx_rc = NGX_OK;
        } else
#endif
        if (varidx_rc == NGX_OK) {
            varidx_rc = clcf->backend->tag_add(clcf, store_key, vname,
                                               vlen, retain_ttl);
        }

        if (varidx_rc != NGX_OK) {
            ngx_http_cache_turbo_shm_varidx_pending_set(z, store_key,
                                                        hash, 1);
            /* c-1: this counter is READ by the PURGE reply's
             * "complete":false decision (purge.c), which is a
             * production wire-contract feature, not a test-only one --
             * it must move on a real dropped write, not only under
             * NGX_HTTP_CACHE_TURBO_TEST_FAULTS. Only the FAULT that
             * produces varidx_rc != NGX_OK stays test-gated above; the
             * accounting for a genuine drop is unconditional. */
            (void) ngx_atomic_fetch_add(&ngx_http_cache_turbo_zone_sh(z)->varidx_drops, 1);
            ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                "cache_turbo: auto-vary variant index write dropped "
                "for \"%V\" (L2 unreachable); queued for re-issue on "
                "the next hit", &r->uri);
        }
    }

    return NGX_OK;
}


/* The store tail: everything that happens once the response is complete and
 * within max_size -- blob serialisation, the L1 store, the auto-Vary marker
 * and variant index, the autotune cost sample, the L2 write-through and the
 * tag index.
 *
 * Returns NGX_DECLINED when the response must simply be delegated downstream
 * without being stored (not cacheable, or store_if() refused the overwrite);
 * NGX_OK otherwise. */
static ngx_int_t
ngx_http_cache_turbo_body_filter_store_tail(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_ctx_t *ctx)
{
    uint32_t                      hash, nheaders = 0, flags;
    u_char                       *blob;
    u_char                        store_key[32];
    u_char                       *stored_data;
    u_char                        version[NGX_HTTP_CACHE_TURBO_PUBLICATION_LEN];
    size_t                        hdr_bytes = 0, blob_len = 0;
    size_t                        version_len = 0;
    ngx_str_t                     ct;
    time_t                        ttl, stale_window, sie_window;
    time_t                        retain_ttl;
    ngx_int_t                     rc;
    ngx_uint_t                    stored;
    ngx_http_cache_turbo_zone_t  *z;
    ngx_http_cache_turbo_hdr_verdicts_t  verdicts;
    ngx_http_cache_turbo_l2_store_ack_t  ack;

    if (ngx_http_cache_turbo_body_filter_windows(r, clcf, ctx, &ttl,
                                &stale_window, &sie_window, &flags)
        == NGX_DECLINED)
    {
        return NGX_DECLINED;
    }

    /* Synthesise a Content-Type entry from the captured typed field (it is not
     * in the header list). Everything else comes from the upstream snapshot;
     * r->headers_out now also contains downstream generated response headers. */
    ct = ctx->capture_content_type;

    ngx_http_cache_turbo_body_filter_measure_headers(r, clcf,
                                                     &ctx->capture_headers,
                                                     &ct, &hdr_bytes,
                                                     &nheaders, &verdicts);

    if (clcf->backend != NULL && clcf->redis_enable) {
        ngx_memcpy(version, NGX_HTTP_CACHE_TURBO_PUBLICATION_MAGIC, 4);
        if (getentropy(version + 4, sizeof(version) - 4) == 0) {
            version_len = sizeof(version);
        } else {
            ngx_log_error(NGX_LOG_WARN, r->connection->log, ngx_errno,
                          "cache_turbo: cannot allocate L2 publication identity");
            ngx_http_cache_turbo_l2_unlock_failed(clcf, ctx);
        }
    }

    /* STAB-5: headers_len and body_len are uint32 in the blob header. Refuse
     * to store (rather than write a header that lies about the layout) if a
     * pathological response would truncate either. body_len is already
     * bounded by max_size on the capture path; this also covers a max_size
     * configured above 4 GiB and an unbounded header block. Reuse the
     * blob==NULL skip below (same as an alloc failure: silently don't cache). */
    if (hdr_bytes > 0xFFFFFFFFUL || ctx->body_len > 0xFFFFFFFFUL) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "cache_turbo: \"%V\" not cached: header/body block "
                      "exceeds the 4 GiB blob field limit", &r->uri);
        blob = NULL;
    } else {
        blob_len = NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE
                   + hdr_bytes + ctx->body_len;
        /* max_size is the serialized-object contract used by both L1/L2
         * writers and by the Redis GET reply cap. Enforcing it only against
         * body bytes lets headers push the stored blob beyond the receive
         * ceiling and makes a legitimate write unreadable on the next miss. */
        if (clcf->max_size > 0 && blob_len > clcf->max_size) {
            blob = NULL;
        } else {
            /* Leave a page that fits without the L2 identity in L1. */
            if (clcf->max_size > 0 && version_len > clcf->max_size - blob_len) {
                version_len = 0;
                ngx_http_cache_turbo_l2_unlock_failed(clcf, ctx);
            }
            blob = ngx_pnalloc(r->pool, blob_len + version_len);
            if (blob == NULL) {
                ngx_http_cache_turbo_l2_unlock_failed(clcf, ctx);
            }
        }
    }

    if (blob == NULL) {
        return NGX_OK;
    }

    ngx_http_cache_turbo_body_filter_blob_write(r, clcf, ctx,
                                                &ctx->capture_headers, blob,
                                                &ct, hdr_bytes, nheaders, flags,
                                                ttl, stale_window, sie_window,
                                                &verdicts);
    if (version_len != 0) {
        ngx_memcpy(blob + blob_len, version, version_len);
        blob_len += version_len;
    }

    /* The L2 retention window, used for the object key AND for every L2
     * index that points at it (variant index, tag index). stale_window
     * already carries any stale-while-revalidate widening; sie_window is
     * the RFC-2 stale-if-error deadline and can extend past it entirely.
     * Both are absolute windows off the same base ttl and are already
     * clamped to TTL_MAX, so max() needs no further bounding.
     *
     * The indexes MUST NOT outlive-mismatch the object: if an index
     * expired at the stale window while the object survived into the
     * SIE-only interval, a tag or base purge in that interval could no
     * longer find the object and would leave it undeletable in L2. */
    retain_ttl = stale_window;
    if (sie_window > retain_ttl) {
        retain_ttl = sie_window;
    }

    z = clcf->shm_zone->data;

    /* auto-Vary (v11 other half): when the response varies on a safe
     * axis, store the object under the SECONDARY variant key (folding the
     * named request headers) instead of the base key, so distinct
     * representations never collide. store_key == key_hash otherwise (no
     * auto_vary, no/whitelist-only Vary, or key_hash was already the
     * variant via the request-time marker). */
    ngx_memcpy(store_key, ctx->key_hash, 32);
    if (clcf->auto_vary && ctx->vary_bits > 0) {
        if (ngx_http_cache_turbo_variant_hash(r, &ctx->cache_key,
                                              ctx->vary_bits, ctx->vary_gen,
                                              store_key) != NGX_OK)
        {
            return NGX_DECLINED;
        }
    }
    hash = ngx_crc32_short(store_key, 32);
    stored_data = NULL;

    /* If we relocated the key away from the base (cold-miss winner that
     * only learned the Vary now), the cold-miss stub the access handler
     * left under the base key would never be overwritten by this store →
     * clear it so waiters on the base key stop blocking. unstub only drops
     * a still-stub node, so a real base entry (if any) is untouched. */
    if (ctx->cold_winner && !ctx->cold_stored
        && ngx_memcmp(store_key, ctx->key_hash, 32) != 0)
    {
        ngx_http_cache_turbo_shm_unstub(z, ctx->key_hash,
                           ngx_crc32_short(ctx->key_hash, 32),
                           ctx->cold_owner);
    }

    if (ngx_http_cache_turbo_body_filter_store(r, clcf, ctx, z, store_key,
                                               hash, blob, blob_len, ttl,
                                               stale_window,
                                               (clcf->auto_vary
                                                && ctx->vary_bits > 0)
                                               || ngx_http_cache_turbo_tags_vary(
                                                      clcf)
                                               ? &stored_data : NULL,
                                               &stored)
        == NGX_DECLINED)
    {
        return NGX_DECLINED;
    }

    /* auto-Vary: persist the active-axis bitmask as an L1 marker under
     * the base key so the next request resolves straight to this variant
     * (node-local; self-heals if evicted), and index the variant for
     * base-URI PURGE enumeration. See _body_filter_varidx_store above. */
    if (clcf->auto_vary && ctx->vary_bits > 0) {
        rc = ngx_http_cache_turbo_body_filter_varidx_store(r, clcf, ctx, z,
                 store_key, hash, ttl, retain_ttl);

        if (rc != NGX_OK) {
            if (rc != NGX_ABORT) {
                ngx_http_cache_turbo_body_filter_rollback_store(r, clcf, z,
                    store_key, hash, stored_data);

            } else if (stored_data != NULL) {
                /* Lost to a PURGE: the same removal, but a normal race is no
                 * reason for the warning. */
                (void) clcf->l1->purge_if_blob(z, store_key, hash,
                                               stored_data);
                ngx_http_cache_turbo_blob_release(z, stored_data);

                ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                               "cache_turbo: \"%V\" was purged during its "
                               "fetch, not stored", &r->uri);
            }

            return NGX_DECLINED;
        }
    }

    ngx_log_debug4(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "cache_turbo: STORE \"%V\" key=%ui len=%uz ttl=%T",
                   &r->uri, (ngx_uint_t) hash, blob_len, ttl);

    /* CT-STATS-OUTCOMES-STORE-REFRESH: the object is final here -- the store
     * succeeded and any auto-Vary varidx rollback has already returned above.
     * store_counted keeps a repeated last-buffer pass on the same ctx from
     * counting the object twice. A warm subrequest that stored its object
     * marks the background refresh successful for warm_settle(),
     * unless the origin answered 5xx: a negatively cached 5xx still counts
     * as a store, but the refresh itself failed. */
    if (stored) {
        if (!ctx->store_counted) {
            ctx->store_counted = 1;
            (void) ngx_atomic_fetch_add(
                       &ngx_http_cache_turbo_zone_sh(z)->stores, 1);
        }

        if (ctx->warm
            && ctx->capture_status < NGX_HTTP_INTERNAL_SERVER_ERROR)
        {
            ctx->refresh_outcome = 1;
        }
    }

    /* Record this origin regeneration's cost for the autotune (v4-3).
     * This store site is the origin→cache path only (the L2→L1 fill in
     * the access handler is a separate store call), so request_time here
     * is real origin latency — exactly the miss-cost the autotune feeds
     * on. Recorded unconditionally so the admin cost_ms is meaningful and
     * autotune has history the moment it is enabled; just two atomics. */
    {
        ngx_time_t      *tp = ngx_timeofday();
        ngx_msec_int_t   ms;

        ms = (ngx_msec_int_t)
             ((tp->sec - r->start_sec) * 1000
              + (tp->msec - r->start_msec));
        ngx_http_cache_turbo_autotune_record_cost(z, ms);
    }

    /* L2 write-through (async, fire-and-forget). Copies the blob into
     * its own pool, so it is safe even though `blob` lives in r->pool.
     * The caller owns the L2 key's retention window: retain_ttl (computed
     * above, shared with the L2 index writes) is max(stale_window,
     * sie_window). Passing stale_window alone here would silently
     * truncate the L2 key's PX/EXPIRE to the stale deadline, so an
     * SIE-armed object's L2 copy is already gone by the time an origin
     * failure needs it — the access handler's SIE-from-L2 path would
     * then always miss.
     *
     * CT-L2-SET-FAIL-LOCK-HELD: a SET dropped before the wire (NGX_ERROR)
     * means this winner will never write L2, so a cross-node lock it holds
     * guards nothing: release it by owner, or every other node's cold miss
     * waits lock_timeout for a fill that is not coming. */
    if (version_len != 0) {
        ack.clcf = clcf;
        ngx_memcpy(ack.key, store_key, sizeof(ack.key));
        ack.version.data = version;
        ack.version.len = version_len;

        rc = clcf->backend->set(r, clcf, store_key, blob, blob_len, ttl,
                                retain_ttl, &ack);
        if (rc != NGX_OK) {
            ngx_http_cache_turbo_l2_store_done(&ack, NGX_DECLINED);
        }
        if (rc == NGX_ERROR) {
            ngx_http_cache_turbo_l2_unlock_failed(clcf, ctx);
        }
    }

    if (ngx_http_cache_turbo_tags_indexable(clcf)) {
        ngx_http_cache_turbo_body_filter_tag_index(r, clcf, z, store_key,
                                                   retain_ttl, stored_data);
    }

    if (stored_data != NULL) {
        ngx_http_cache_turbo_blob_release(z, stored_data);
    }

    return NGX_OK;
}


ngx_int_t
ngx_http_cache_turbo_body_filter(ngx_http_request_t *r, ngx_chain_t *in)
{
    ngx_int_t                         rc;
    ngx_chain_t                       eout;
    ngx_http_cache_turbo_ctx_t       *ctx;
    ngx_http_cache_turbo_loc_conf_t  *clcf;
    ngx_uint_t                        last = 0;

    ctx = ngx_http_get_module_ctx(r, ngx_http_cache_turbo_module);

#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    clcf = ngx_http_get_module_loc_conf(r, ngx_http_cache_turbo_module);

    if (ngx_http_cache_turbo_body_filter_midbody_rescue(r, clcf, ctx)
        == NGX_ERROR)
    {
        return NGX_ERROR;
    }
#endif

    if (ctx != NULL && ctx->sie_serving) {
        rc = ngx_http_cache_turbo_body_filter_sie_emit(r, ctx, in, &eout);
        if (rc == NGX_DECLINED) {
            return NGX_OK;
        }
        if (rc == NGX_ERROR) {
            return NGX_ERROR;
        }
        return ngx_http_next_body_filter(r, &eout);
    }

    if (ctx == NULL || !ctx->captured || ctx->served) {
        return ngx_http_cache_turbo_forward_body(r, in);
    }

    /* Fetched HERE, below the bail above -- which is the common path for every
     * response this filter sees but does not capture (no ctx, not captured, or
     * already served from cache) -- rather than at the top of the function. The
     * header filter's own bail already had this shape; the body filter did not.
     * Neither the SIE-emit arm nor forward_body() takes clcf, so nothing above
     * needs it. Under TEST_FAULTS it is already assigned at the top for the
     * mid-body rescue hook, so this re-fetch is skipped in that build. */
#if !defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    || !NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    clcf = ngx_http_get_module_loc_conf(r, ngx_http_cache_turbo_module);
#endif

#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    if (ngx_http_cache_turbo_body_filter_force_file_buf(r, clcf, ctx)
        == NGX_DECLINED)
    {
        return ngx_http_cache_turbo_forward_body(r, in);
    }
#endif

    rc = ngx_http_cache_turbo_body_filter_capture(r, clcf, ctx, in, &last);
    if (rc == NGX_ERROR) {
        ngx_http_cache_turbo_l2_unlock_failed(clcf, ctx);
        return NGX_ERROR;
    }
    if (rc == NGX_DECLINED) {
        return ngx_http_cache_turbo_forward_body(r, in);
    }

    /* Store once the response is complete and within max_size. A zero-length
     * body is allowed (v6): a 301/302/308 redirect or a 204 has no body but is
     * worth caching for its headers. (HEAD is already excluded at capture.) */
    if (last
        && (clcf->max_size == 0 || ctx->body_len <= clcf->max_size))
    {
        (void) ngx_http_cache_turbo_body_filter_store_tail(r, clcf, ctx);
    }

    return ngx_http_cache_turbo_forward_body(r, in);
}


/* Install this module's header and body filters at the top of the output
 * chain, saving the previous top as this file's next-filter pointers. Called
 * once from ngx_http_cache_turbo_filter_init() in module.c, at exactly the
 * point the two inline pairs used to sit, so ordering is unchanged. */
ngx_int_t
ngx_http_cache_turbo_filter_chain_init(void)
{
    ngx_http_next_header_filter = ngx_http_top_header_filter;
    ngx_http_top_header_filter = ngx_http_cache_turbo_header_filter;

    ngx_http_next_body_filter = ngx_http_top_body_filter;
    ngx_http_top_body_filter = ngx_http_cache_turbo_body_filter;

    return NGX_OK;
}

#pragma GCC visibility pop
