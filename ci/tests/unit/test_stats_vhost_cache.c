/* Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * Production update blocks plus complete hot-hit/min-uses/NX-resume/handler
 * bodies. Other phase bodies are controlled seams, not native cache proof. */
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <limits.h>

typedef unsigned char u_char;
typedef unsigned long ngx_uint_t;
typedef long ngx_int_t;
typedef volatile unsigned long ngx_atomic_t;
typedef struct { size_t len; u_char *data; } ngx_str_t;
#define ngx_atomic_fetch_add(value, add) __sync_fetch_and_add(value, add)
typedef unsigned long ngx_msec_t;
#define NGX_HTTP_CACHE 1
#define NGX_HTTP_INTERNAL_SERVER_ERROR 500
#define NGX_HTTP_BAD_GATEWAY 502
#define NGX_HTTP_GATEWAY_TIME_OUT 504
#define ngx_memcmp memcmp
#define NGX_OK 0
#define NGX_ERROR -1
#define NGX_AGAIN -2
#define NGX_DONE -4
#define NGX_DECLINED -5
#define NGX_HTTP_CACHE_TURBO_SR_NONE 0
#define ngx_log_debug1(level, log, err, fmt, a) ((void) (a))
#define ngx_log_debug2(level, log, err, fmt, a, b) ((void) (a), (void) (b))
#define ngx_log_debug3(level, log, err, fmt, a, b, c) \
    ((void) (a), (void) (b), (void) (c))
#include "cache_types.h"

typedef struct {
    ngx_atomic_t hits, misses, min_uses_skips, l2_lookup_errors, breaker_state;
} ngx_http_cache_turbo_zone_t;
typedef struct {
    ngx_uint_t min_uses_passed, min_uses_skip, lock_done;
    ngx_int_t lock_result, l2_result;
    uint64_t pending_l1_owner;
    u_char key_hash[32];
    unsigned origin_outcome_counted:1, warm:1, l2_done:1, l2_lookup_error_counted:1;
    ngx_uint_t brk_state, brk_action;
    unsigned waiting:1, brk_consulted:1, brk_arm_done:1;
    unsigned vary_marker_revalidate:1, vary_marker_revalidate_inflight:1;
    unsigned place_other:1, place_final:1, place_renew:1, entry_refused:1;
} ngx_http_cache_turbo_ctx_t;
typedef struct { u_char *data; size_t len; } ngx_http_cache_turbo_node_t;
typedef struct {
    ngx_int_t (*count_miss)(ngx_http_cache_turbo_zone_t *,
                           ngx_http_cache_turbo_vhost_slot_t *, u_char *, uint32_t,
                           ngx_uint_t, time_t);
} test_l1_t;
typedef struct {
    ngx_http_cache_turbo_vhost_binding_t *vhost_binding;
    ngx_uint_t scan_resistant_pct, min_uses, lock;
    time_t min_uses_window;
    test_l1_t *l1;
    ngx_uint_t enable;
    void *shm_zone;
} ngx_http_cache_turbo_loc_conf_t;
/* Origin classifier surface: only what the sliced transport_failure /
 * breaker_from_origin / account_origin bodies read. The positional
 * initialisers below stop at `uri`; the rest zero-initialises. */
typedef struct {
    ngx_msec_t header_time;
    ngx_uint_t status;
    ngx_str_t *peer;
} ngx_http_upstream_state_t;
typedef struct { void *elts; ngx_uint_t nelts; } ngx_array_t;
typedef struct { ngx_str_t host; } test_upstream_conf_t;
typedef struct {
    ngx_http_upstream_state_t *state;
    test_upstream_conf_t *upstream, *resolved;
} ngx_http_upstream_t;
typedef struct ngx_http_request_s ngx_http_request_t;
struct ngx_http_request_s {
    ngx_http_cache_turbo_loc_conf_t *conf;
    ngx_str_t uri;
    ngx_http_request_t *main;
    ngx_http_upstream_t *upstream;
    ngx_array_t *upstream_states;
    unsigned cached:1, internal:1;
    struct { ngx_uint_t status; } headers_out;
};
#define ngx_inline inline
#define ngx_http_cache_turbo_zone_sh(z) (z)
#define ngx_http_get_module_loc_conf(r, module) ((r)->conf)
#define ngx_http_get_module_ctx(r, module) ((void) (r), &context)
#define ngx_http_cache_turbo_zone_mutex(z) (z)
/* module.h's helper, reproduced for the sliced access.c callers. */
static ngx_inline ngx_http_cache_turbo_vhost_slot_t *
ngx_http_cache_turbo_clcf_vhost_slot(ngx_http_cache_turbo_loc_conf_t *clcf)
{
    return clcf->vhost_binding != NULL ? clcf->vhost_binding->slot : NULL;
}

static ngx_http_cache_turbo_vhost_slot_t *wrong_slot;
/* CT-STATS-REACHABILITY-LOG: the origin classifier's hand-off to the shm
 * reachability state (unit-tested by test_backend_outage_log), recorded. */
static ngx_uint_t reach_calls, reach_backend, reach_reason, reach_proven;
static ngx_http_cache_turbo_vhost_slot_t *reach_slot;
static ngx_http_cache_turbo_loc_conf_t *reach_clcf;
static void ngx_http_cache_turbo_vhost_reach(ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_http_cache_turbo_vhost_slot_t *slot, ngx_uint_t backend, ngx_uint_t reason,
    ngx_uint_t proven)
{
    reach_calls++; reach_clcf = clcf; reach_slot = slot;
    reach_backend = backend; reach_reason = reason; reach_proven = proven;
}
static ngx_uint_t acquires, touches, unlocks, reissues, serves, warms, winners, waits;
static ngx_int_t count_result, phase_result, phase_rc, phase_id, phase_calls, miss_accounts;
static ngx_http_cache_turbo_ctx_t context;
static ngx_http_cache_turbo_zone_t zone;
static ngx_http_cache_turbo_node_t node;
static ngx_uint_t prologue_calls, count_miss_calls;
/* HG-FOR-HOST-ANOMALY: the creation-attribution slot count_miss received. */
static ngx_http_cache_turbo_vhost_slot_t *count_miss_slot;
static int prologue_no_ctx;
static ngx_int_t serve_result = NGX_OK;
static void ngx_http_cache_turbo_vhost_account_serve(ngx_http_cache_turbo_loc_conf_t *,
    ngx_int_t);
static ngx_int_t ngx_http_cache_turbo_access_l1_serve_fresh(ngx_http_request_t *,
    ngx_http_cache_turbo_loc_conf_t *, ngx_http_cache_turbo_ctx_t *,
    ngx_http_cache_turbo_zone_t *, ngx_http_cache_turbo_node_t *, time_t,
    uint32_t, ngx_int_t *);

#include "cache_blocks.h"

static void ngx_http_cache_turbo_blob_acquire(u_char *body) { (void) body; acquires++; }
static void ngx_http_cache_turbo_shm_touch_lru(ngx_http_cache_turbo_zone_t *z,
    ngx_http_cache_turbo_node_t *n, time_t now, ngx_uint_t pct, uint32_t hash)
{ (void) z; (void) n; (void) now; (void) pct; (void) hash; touches++; }
static void ngx_shmtx_unlock(ngx_http_cache_turbo_zone_t *z) { (void) z; unlocks++; }
static void ngx_http_cache_turbo_varidx_reissue(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *c, ngx_http_cache_turbo_ctx_t *x,
    ngx_http_cache_turbo_zone_t *z, uint32_t h)
{ (void) r; (void) c; (void) x; (void) z; (void) h; reissues++; }
static ngx_int_t ngx_http_cache_turbo_serve(ngx_http_request_t *r, u_char *body,
    size_t len, ngx_uint_t stale, ngx_http_cache_turbo_zone_t *z, u_char *ref,
    ngx_uint_t reason)
{ (void) r; (void) body; (void) len; (void) stale; (void) z; (void) ref;
  (void) reason; serves++; return serve_result; }
static void ngx_http_cache_turbo_cold_mark_winner(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *x, ngx_http_cache_turbo_zone_t *z, uint64_t owner)
{ (void) r; (void) x; (void) z; (void) owner; winners++; }
static ngx_int_t ngx_http_cache_turbo_cold_wait(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *c, ngx_http_cache_turbo_zone_t *z,
    ngx_http_cache_turbo_ctx_t *x)
{ (void) r; (void) c; (void) z; (void) x; waits++; return NGX_AGAIN; }
static ngx_int_t count_miss(ngx_http_cache_turbo_zone_t *z,
    ngx_http_cache_turbo_vhost_slot_t *slot, u_char *key,
    uint32_t hash, ngx_uint_t min, time_t window)
{ (void) z; (void) key; (void) hash; (void) min; (void) window;
  count_miss_slot = slot; count_miss_calls++; return count_result; }
static ngx_int_t ngx_http_cache_turbo_access_prologue(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *c, ngx_http_cache_turbo_ctx_t **x,
    ngx_http_cache_turbo_zone_t **z, uint32_t *h)
{ (void) r; (void) c; prologue_calls++;
  if (prologue_no_ctx) { return NGX_ERROR; }
  *x = &context; *z = &zone; *h = 42;
  return phase_id == -1 ? phase_rc : NGX_OK; }
/* X-Accel-Redirect: the answer after_xaccel gives and the vetoes asked for. */
static ngx_int_t xaccel_result = NGX_DECLINED, veto_result = NGX_OK;
static ngx_uint_t vetoes;
static ngx_int_t ngx_http_cache_turbo_after_xaccel(ngx_http_request_t *r)
{ (void) r; return xaccel_result; }
/* The page after a refusal: the answer after_refusal gives. */
static ngx_int_t refusal_result = NGX_OK;
static ngx_int_t ngx_http_cache_turbo_after_refusal(ngx_http_request_t *r)
{ (void) r; return refusal_result; }
/* No request here is the crawler's. */
static ngx_uint_t ngx_http_cache_turbo_crawled(ngx_http_request_t *r)
{ (void) r; return 0; }
static ngx_int_t ngx_http_cache_turbo_veto_request(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *c)
{ (void) r; (void) c; vetoes++; return veto_result; }
static void ngx_http_cache_turbo_head_store_warm(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *c, ngx_http_cache_turbo_ctx_t *x)
{ (void) r; (void) c; (void) x; warms++; }
static void ngx_http_cache_turbo_brk_expire(ngx_http_cache_turbo_ctx_t *x,
    ngx_http_cache_turbo_zone_t *z)
{ (void) x; (void) z; }
static ngx_int_t phase(ngx_http_request_t *r, ngx_http_cache_turbo_loc_conf_t *c,
    ngx_http_cache_turbo_ctx_t *x, ngx_http_cache_turbo_zone_t *z, uint32_t h,
    ngx_int_t *rc, int id)
{
    (void) r; (void) x; (void) h; phase_calls++;
    if (id != phase_id) { return NGX_DECLINED; }
    if (phase_result >= 0) { sites[phase_result](c, z); }
    *rc = phase_rc;
    return NGX_DONE;
}
static ngx_int_t ngx_http_cache_turbo_access_l1(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *c, ngx_http_cache_turbo_ctx_t *x,
    ngx_http_cache_turbo_zone_t *z, uint32_t *h, ngx_int_t *rc)
{
    if (phase_id == 0 && phase_result == 7) {
        phase_calls++;
        return ngx_http_cache_turbo_access_l1_serve_fresh(r, c, x, z, &node, 0, *h, rc);
    }
    return phase(r, c, x, z, *h, rc, 0);
}
#define DEFINE_PHASE(name, id) \
static ngx_int_t ngx_http_cache_turbo_##name(ngx_http_request_t *r, \
    ngx_http_cache_turbo_loc_conf_t *c, ngx_http_cache_turbo_ctx_t *x, \
    ngx_http_cache_turbo_zone_t *z, uint32_t h, ngx_int_t *rc) \
{ return phase(r, c, x, z, h, rc, id); }
DEFINE_PHASE(access_l2, 1)
DEFINE_PHASE(access_only_if_cached, 2)
DEFINE_PHASE(access_breaker_gate, 3)
/* The complete min-uses body is exercised below; handler routing uses it too. */
static ngx_int_t ngx_http_cache_turbo_access_min_uses(ngx_http_request_t *,
    ngx_http_cache_turbo_loc_conf_t *, ngx_http_cache_turbo_ctx_t *,
    ngx_http_cache_turbo_zone_t *, uint32_t, ngx_int_t *);
DEFINE_PHASE(access_cold, 5)
static void ngx_http_cache_turbo_access_l2_miss_account(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *c, ngx_http_cache_turbo_ctx_t *x,
    ngx_http_cache_turbo_zone_t *z, uint32_t h)
{ (void) r; (void) c; (void) x; (void) z; (void) h; miss_accounts++; }

/* The page of another place: what the handler asks for, and the answers. */
static ngx_uint_t claims_dropped, drop_calls, place_sets, jumps, consult;
static ngx_int_t jump_result = NGX_DECLINED;
static ngx_uint_t ngx_http_cache_turbo_claims_drop(ngx_http_request_t *r, ngx_uint_t which)
{ (void) r; drop_calls += which == NGX_HTTP_CACHE_TURBO_CLAIMS_ASK; return claims_dropped; }
static void ngx_http_cache_turbo_place_set(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *x)
{ (void) r; (void) x; place_sets++; }
static ngx_int_t ngx_http_cache_turbo_place_jump(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *c, ngx_http_cache_turbo_ctx_t *x,
    ngx_http_cache_turbo_zone_t *z, uint32_t h, ngx_int_t *rc)
{ (void) r; (void) c; (void) x; (void) z; (void) h; jumps++;
  if (jump_result == NGX_DONE) { *rc = NGX_DONE; }
  return jump_result; }
static ngx_uint_t ngx_http_cache_turbo_breaker_should_consult(
    ngx_http_cache_turbo_loc_conf_t *c)
{ (void) c; return consult; }
#define ngx_http_cache_turbo_brk_state(word) (word)
/* The outcome of an earlier pass: who is asked for it, and the zone it opened. */
static ngx_uint_t settles, watches;
static ngx_http_cache_turbo_zone_t *opened_zone;
static ngx_http_cache_turbo_zone_t *
ngx_http_cache_turbo_breaker_settle_earlier(ngx_http_request_t *r)
{ (void) r; settles++; return opened_zone; }
static void ngx_http_cache_turbo_breaker_watch(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *x, ngx_http_cache_turbo_loc_conf_t *c)
{ (void) r; (void) x; (void) c; watches++; }

#include "cache_bodies.h"

static unsigned checks;
#define CHECK(test, name) do { checks++; if (!(test)) { \
    (void) fprintf(stderr, "FAIL %s (site=%d): %s\n", __func__, site, name); exit(1); \
} } while (0)

/* Snapshot observable slot state without copying or comparing writer mutexes
 * or relying on padding. The fixture never mutates the immutable label bytes. */
typedef struct {
    ngx_str_t identity;
    ngx_uint_t hits, misses, origin_transport, origin_http_5xx;
    ngx_http_cache_turbo_vhost_backend_t redis, memcached;
    struct {
        ngx_uint_t outage, logged;
        ngx_msec_t started;
    } reach[NGX_HTTP_CACHE_TURBO_REACH_BACKENDS];
} slot_fields_t;

static void save_slots(slot_fields_t *fields,
    const ngx_http_cache_turbo_vhost_slot_t *slots, size_t count)
{
    size_t i, b;

    for (i = 0; i < count; i++) {
        fields[i].identity = slots[i].identity;
        fields[i].hits = slots[i].hits;
        fields[i].misses = slots[i].misses;
        fields[i].origin_transport = slots[i].origin_transport;
        fields[i].origin_http_5xx = slots[i].origin_http_5xx;
        fields[i].redis = slots[i].redis;
        fields[i].memcached = slots[i].memcached;
        for (b = 0; b < NGX_HTTP_CACHE_TURBO_REACH_BACKENDS; b++) {
            fields[i].reach[b].outage = slots[i].reach[b].outage;
            fields[i].reach[b].logged = slots[i].reach[b].logged;
            fields[i].reach[b].started = slots[i].reach[b].started;
        }
    }
}

static int backend_counts_match(const ngx_http_cache_turbo_vhost_backend_t *a,
    const ngx_http_cache_turbo_vhost_backend_t *b)
{
    return a->connect == b->connect && a->timeout == b->timeout
           && a->protocol == b->protocol && a->auth_tls == b->auth_tls
           && a->backoff == b->backoff && a->other == b->other;
}

static int slots_match(const ngx_http_cache_turbo_vhost_slot_t *slots,
    const slot_fields_t *expected, size_t count)
{
    size_t i, b;

    for (i = 0; i < count; i++) {
        if (slots[i].identity.data != expected[i].identity.data
            || slots[i].identity.len != expected[i].identity.len
            || slots[i].hits != expected[i].hits || slots[i].misses != expected[i].misses
            || slots[i].origin_transport != expected[i].origin_transport
            || slots[i].origin_http_5xx != expected[i].origin_http_5xx
            || !backend_counts_match(&slots[i].redis, &expected[i].redis)
            || !backend_counts_match(&slots[i].memcached, &expected[i].memcached))
        {
            return 0;
        }
        for (b = 0; b < NGX_HTTP_CACHE_TURBO_REACH_BACKENDS; b++) {
            if (slots[i].reach[b].outage != expected[i].reach[b].outage
                || slots[i].reach[b].logged != expected[i].reach[b].logged
                || slots[i].reach[b].started != expected[i].reach[b].started)
            {
                return 0;
            }
        }
    }

    return 1;
}

static void blocks(void)
{
    ngx_http_cache_turbo_vhost_slot_t slots[3];
    slot_fields_t before[3];
    ngx_http_cache_turbo_vhost_binding_t bindings[2] = {0};
    ngx_http_cache_turbo_loc_conf_t conf = {0};
    ngx_http_cache_turbo_zone_t z;
    int site, mode, vhost_hit;
    for (site = 0; site < (int) (sizeof(sites) / sizeof(sites[0])); site++) {
        /* Hit sites run once per serve result: accepted, error, declined. */
        for (mode = 0; mode < 15; mode++) {
            if (mode >= 5 && !hit_sites[site]) { break; }
            serve_result = mode < 5 ? NGX_OK : mode < 10 ? NGX_ERROR : NGX_DECLINED;
            vhost_hit = hit_sites[site] && serve_result != NGX_DECLINED;
            memset(slots, 0, sizeof(slots)); memset(&z, 0, sizeof(z));
            slots[0].hits = 11; slots[0].misses = 13;
            slots[1].hits = 17; slots[1].misses = 19;
            bindings[0].slot = &slots[0]; bindings[1].slot = &slots[1];
            conf.vhost_binding = mode % 5 < 2 ? &bindings[mode % 5] : &bindings[0];
            if (mode % 5 == 2) { conf.vhost_binding = NULL; }
            if (mode % 5 >= 3) { bindings[0].slot = NULL; } /* disabled / overflow */
            save_slots(before, slots, sizeof(slots) / sizeof(slots[0]));
            wrong_slot = &slots[2];
            sites[site](&conf, &z);
            CHECK(z.hits == (unsigned long) hit_sites[site]
                  && z.misses == (unsigned long) !hit_sites[site], "legacy-zone-delta");
            if (mode % 5 < 2) {
                if (vhost_hit) { before[mode % 5].hits++; }
                else { before[mode % 5].misses++; }
            }
            CHECK(slots_match(slots, before, sizeof(slots) / sizeof(slots[0])),
                  "bound-slot-exact-hit-miss-delta-and-other-slot-unchanged");
        }
        for (mode = 0; mode < (hit_sites[site] ? 2 : 1); mode++) {
            serve_result = mode ? NGX_DECLINED : NGX_OK;
            vhost_hit = hit_sites[site] && !mode;
            memset(slots, 0, sizeof(slots)); memset(&z, 0, sizeof(z));
            bindings[0].slot = &slots[0]; conf.vhost_binding = &bindings[0];
            slots[0].hits = slots[0].misses = ULONG_MAX;
            z.hits = z.misses = ULONG_MAX;
            sites[site](&conf, &z);
            CHECK(slots[0].hits == (vhost_hit ? 0 : ULONG_MAX)
                  && slots[0].misses == (vhost_hit ? ULONG_MAX : 0), "atomic-width-wrap");
        }
    }
    serve_result = NGX_OK;
}

/* Stale serves and origin exits touch only the vhost slot, never the zone
 * hits/misses: hit sites follow the serve() result (declined = miss), exit
 * sites always record one miss, every path exactly one increment. */
static void vhost_only(void)
{
    ngx_http_cache_turbo_vhost_slot_t slots[3];
    slot_fields_t before[3];
    ngx_http_cache_turbo_vhost_binding_t bindings[2] = {0};
    ngx_http_cache_turbo_loc_conf_t conf = {0};
    int site, mode, hit;
    for (site = 0; site < (int) (sizeof(vsites) / sizeof(vsites[0])); site++) {
        for (mode = 0; mode < 15; mode++) {
            if (mode >= 5 && !vhit_sites[site]) { break; }
            serve_result = mode < 5 ? NGX_OK : mode < 10 ? NGX_ERROR : NGX_DECLINED;
            hit = vhit_sites[site] && serve_result != NGX_DECLINED;
            memset(slots, 0, sizeof(slots));
            slots[0].hits = 11; slots[0].misses = 13;
            slots[1].hits = 17; slots[1].misses = 19;
            bindings[0].slot = &slots[0]; bindings[1].slot = &slots[1];
            conf.vhost_binding = mode % 5 < 2 ? &bindings[mode % 5] : &bindings[0];
            if (mode % 5 == 2) { conf.vhost_binding = NULL; }
            if (mode % 5 >= 3) { bindings[0].slot = NULL; }
            save_slots(before, slots, sizeof(slots) / sizeof(slots[0]));
            wrong_slot = &slots[2];
            vsites[site](&conf);
            if (mode % 5 < 2) {
                if (hit) { before[mode % 5].hits++; }
                else { before[mode % 5].misses++; }
            }
            CHECK(slots_match(slots, before, sizeof(slots) / sizeof(slots[0])),
                  "vhost-only-exactly-one-increment-on-bound-slot");
        }
    }
    serve_result = NGX_OK;
}

static void routing(void)
{
    ngx_http_cache_turbo_vhost_slot_t slots[2];
    ngx_http_cache_turbo_vhost_binding_t binding = {0};
    test_l1_t l1 = {count_miss};
    ngx_http_cache_turbo_loc_conf_t conf = {0};
    ngx_http_request_t r = {.conf = &conf};
    ngx_int_t rc;
    int site, which;
    conf.vhost_binding = &binding; conf.l1 = &l1;
    /* Exercise real handler early returns with the actual hot-hit body and
     * each other terminal phase. Park/error/stale seams must not fall into
     * the true-miss tail, including on repeated park/resume handler entry. */
    for (site = -1; site < 6; site++) {
        if (site == 4) { continue; } /* complete min-uses tested separately */
        for (which = 0; which < 2; which++) {
            memset(slots, 0, sizeof(slots)); memset(&zone, 0, sizeof(zone));
            memset(&context, 0, sizeof(context));
            binding.slot = &slots[which]; phase_id = site;
            phase_result = site == 0 ? 7 : site == 1 ? 8 : site == 3 ? 9 : -1;
            phase_rc = site == -1 || site == 5 ? NGX_AGAIN : NGX_OK;
            prologue_calls = acquires = touches = unlocks = reissues = serves = warms = 0;
            phase_calls = miss_accounts = 0;
            rc = ngx_http_cache_turbo_access_handler(&r);
            CHECK(rc == phase_rc, "terminal-return-preserved");
            CHECK(slots[which].hits == (unsigned long) (site == 0 || site == 1)
                  && slots[which].misses == (unsigned long) (site == 3),
                  "terminal-phase-no-double-count");
            CHECK(slots[1 - which].hits == 0 && slots[1 - which].misses == 0,
                  "handler-other-vhost-unchanged");
            CHECK(prologue_calls == 1, "one-prologue-per-entry");
            if (site == 0) {
                CHECK(acquires == 1 && touches == 1 && unlocks == 1
                      && reissues == 1 && serves == 1, "hot-hit-existing-operations-preserved");
                CHECK(phase_calls == 1 && miss_accounts == 0 && warms == 0,
                      "hot-hit-stops-before-miss-phases");
            }
            if (phase_rc == NGX_AGAIN) {
                (void) ngx_http_cache_turbo_access_handler(&r);
                CHECK(slots[which].hits == 0 && slots[which].misses == 0,
                      "park-reentry-is-not-terminal-miss");
            }
        }
    }
    for (site = 0; site < 2; site++) {
        memset(slots, 0, sizeof(slots)); memset(&zone, 0, sizeof(zone));
        memset(&context, 0, sizeof(context)); binding.slot = &slots[site];
        phase_id = 99; warms = 0;
        CHECK(ngx_http_cache_turbo_access_handler(&r) == NGX_DECLINED,
              "true-miss-return-preserved");
        CHECK(zone.misses == 1 && slots[site].misses == 1
              && slots[1 - site].misses == 0 && warms == 1, "true-miss-counted-once");
        conf.min_uses = 2; count_result = NGX_DECLINED;
        memset(&zone, 0, sizeof(zone)); slots[site].misses = 0;
        CHECK(ngx_http_cache_turbo_access_handler(&r) == NGX_DECLINED,
              "min-uses-terminal-return");
        CHECK(zone.misses == 1 && zone.min_uses_skips == 1
              && slots[site].misses == 1, "min-uses-no-true-miss-double-count");
        count_result = NGX_OK; memset(&context, 0, sizeof(context));
        (void) ngx_http_cache_turbo_access_handler(&r);
        CHECK(slots[site].misses == 2 && context.min_uses_passed == 1,
              "min-uses-threshold-falls-through-once");
        conf.min_uses = 0;
        context.lock_result = NGX_OK; winners = waits = 0;
        CHECK(ngx_http_cache_turbo_cold_resume_locked(&r, &conf, &zone, &context, 0)
              == NGX_DECLINED, "NX-winner-terminal-miss");
        context.lock_result = NGX_ERROR;
        (void) ngx_http_cache_turbo_cold_resume_locked(&r, &conf, &zone, &context, 0);
        CHECK(slots[site].misses == 4 && winners == 2, "NX-error-degrades-to-one-miss");
        context.lock_result = NGX_DECLINED;
        CHECK(ngx_http_cache_turbo_cold_resume_locked(&r, &conf, &zone, &context, 0)
              == NGX_AGAIN && slots[site].misses == 4 && waits == 1,
              "NX-loser-park-not-counted");
    }
}



/* A page made at another place: the first pass steps aside without a count or
 * an L2 lookup, the last pass goes to the error page or is one plain miss. */
static void places(void)
{
    ngx_http_cache_turbo_vhost_slot_t slot;
    ngx_http_cache_turbo_vhost_binding_t binding = {0};
    test_l1_t l1 = {count_miss};
    ngx_http_cache_turbo_loc_conf_t conf = {0};
    ngx_http_request_t r = {.conf = &conf}, sr = {.conf = &conf, .main = &r};
    int site;

    r.main = &r; conf.vhost_binding = &binding; conf.l1 = &l1;
    binding.slot = &slot; phase_id = 99;

    for (site = 0; site < 5; site++) {
        memset(&slot, 0, sizeof(slot)); memset(&zone, 0, sizeof(zone));
        memset(&context, 0, sizeof(context));
        phase_calls = miss_accounts = 0; jumps = count_miss_calls = 0;
        context.place_other = 1;
        context.place_final = site >= 3;
        context.vary_marker_revalidate = site == 1;
        context.vary_marker_revalidate_inflight = site == 2;
        context.waiting = site < 3;
        jump_result = site == 3 ? NGX_DONE : NGX_DECLINED;
        conf.min_uses = 2; count_result = NGX_DECLINED;

        CHECK(ngx_http_cache_turbo_access_handler(&r)
              == (site == 3 ? NGX_DONE : NGX_DECLINED), "other-place-return");
        CHECK(phase_calls == (site == 0 || site == 3 ? 1 : site < 3 ? 2 : 5),
              "other-place-phases");
        CHECK(zone.misses == (unsigned long) (site == 4)
              && slot.misses == (unsigned long) (site == 4)
              && zone.hits == 0 && slot.hits == 0 && miss_accounts == (site == 4),
              "other-place-only-the-last-pass-counts");
        CHECK(jumps == (ngx_uint_t) (site < 3 ? 0 : site == 3 ? 1 : 2),
              "other-place-error-page-asked-by-the-last-pass-only");
        CHECK(!context.waiting && count_miss_calls == 0 && zone.min_uses_skips == 0,
              "other-place-no-min-uses");
    }
    jump_result = NGX_DECLINED; conf.min_uses = 0;

    /* The error page after a failed fetch renews itself, if a claim was held. */
    for (site = 0; site < 4; site++) {
        memset(&context, 0, sizeof(context));
        r.internal = site & 1; claims_dropped = site >> 1; drop_calls = 0;
        (void) ngx_http_cache_turbo_access_handler(&r);
        CHECK(drop_calls == r.internal && context.place_renew == (site == 3),
              "renewal-after-the-claim-of-the-first-pass");
    }
    r.internal = 0; claims_dropped = 0;

    /* Only a warm subrequest takes its place here. */
    for (site = 0; site < 3; site++) {
        memset(&context, 0, sizeof(context));
        context.warm = site > 0; place_sets = 0; sr.internal = 1; drop_calls = 0;
        watches = 0;
        (void) ngx_http_cache_turbo_access_handler(site < 2 ? &sr : &r);
        CHECK(place_sets == (site == 1) && drop_calls == 0, "place-of-a-warm-subrequest");
        CHECK(watches == place_sets, "breaker-of-a-warm-subrequest");
    }

    /* The request that opened this zone's breaker passes; one that opened
     * another zone, or none, asks. Bits: internal, opened one, it is this. */
    for (site = 0; site < 8; site++) {
        static ngx_http_cache_turbo_zone_t  other;

        memset(&context, 0, sizeof(context)); settles = 0;
        context.brk_state = 99; r.internal = site & 1;
        opened_zone = !(site & 2) ? NULL : site & 4 ? &zone : &other;
        (void) ngx_http_cache_turbo_access_handler(&r);
        CHECK(settles == r.internal, "outcome-of-the-earlier-pass");
        CHECK(context.brk_consulted == (site == 7)
              && context.brk_state == (site == 7
                     ? NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED : 99),
              "request-that-opened-the-breaker");
    }
    r.internal = 0; opened_zone = NULL;

    /* Bits: waiting, consulted, was open, has the lock, breaker used, now open,
     * opened by this request, which then never asks. */
    for (site = 0; site < 128; site++) {
        r.internal = site >> 6 & 1; opened_zone = r.internal ? &zone : NULL;
        memset(&context, 0, sizeof(context)); memset(&zone, 0, sizeof(zone));
        context.waiting = site & 1; context.brk_consulted = context.brk_arm_done = site >> 1;
        context.brk_state = site >> 2 & 1 ? 1 : NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED;
        context.lock_done = site >> 3 & 1; context.lock_result = NGX_OK;
        consult = site >> 4 & 1; zone.breaker_state = site >> 5 & 1;
        (void) ngx_http_cache_turbo_access_handler(&r);
        CHECK(context.brk_consulted == (r.internal || ((site & 2) && site != 51))
              && context.brk_arm_done == ((site & 2) && site != 51),
              "woken-waiter-asks-the-breaker-again");
    }
    consult = 0; r.internal = 0; opened_zone = NULL;
}


static void gates(void)
{
    ngx_http_cache_turbo_vhost_slot_t slots[2];
    ngx_http_cache_turbo_vhost_binding_t binding = {0};
    test_l1_t l1 = {count_miss};
    ngx_http_cache_turbo_loc_conf_t conf = {0};
    ngx_http_request_t r = {.conf = &conf};
    ngx_int_t rc;
    int site, mode;
    conf.l1 = &l1;
    for (site = 0; site < 4; site++) {
        for (mode = 0; mode < 4; mode++) {
            memset(slots, 0, sizeof(slots)); memset(&zone, 0, sizeof(zone));
            memset(&context, 0, sizeof(context));
            binding.slot = mode < 2 ? &slots[mode] : NULL;
            conf.vhost_binding = mode == 2 ? NULL : &binding;
            conf.min_uses = 1; conf.lock = 0;
            if (site == 0) {
                CHECK(ngx_http_cache_turbo_access_l1_serve_fresh(
                      &r, &conf, &context, &zone, &node, 0, 0, &rc) == NGX_DONE,
                      "complete-hot-hit-terminal");
            } else if (site == 1) {
                conf.min_uses = 2; count_result = NGX_DECLINED;
                CHECK(ngx_http_cache_turbo_access_min_uses(
                      &r, &conf, &context, &zone, 0, &rc) == NGX_DONE
                      && rc == NGX_DECLINED && context.min_uses_skip == 1,
                      "min-uses-terminal-miss");
            } else if (site == 2) {
                context.lock_result = NGX_OK;
                CHECK(ngx_http_cache_turbo_cold_resume_locked(
                      &r, &conf, &zone, &context, 0) == NGX_DECLINED,
                      "NX-winner-terminal-miss");
            } else {
                phase_id = 99;
                CHECK(ngx_http_cache_turbo_access_handler(&r) == NGX_DECLINED,
                      "complete-handler-true-miss");
            }
            CHECK(zone.hits == (unsigned long) (site == 0)
                  && zone.misses == (unsigned long) (site != 0), "complete-body-zone-delta");
            if (mode < 2) {
                CHECK(slots[mode].hits == (unsigned long) (site == 0)
                      && slots[mode].misses == (unsigned long) (site != 0),
                      "complete-body-bound-slot-delta");
                CHECK(slots[1 - mode].hits == 0 && slots[1 - mode].misses == 0,
                      "complete-body-independent-slot");
            } else {
                CHECK(slots[0].hits == 0 && slots[0].misses == 0
                      && slots[1].hits == 0 && slots[1].misses == 0,
                      "complete-body-disabled-overflow-no-update");
            }
        }
    }
    /* A fresh hit whose serve() declines (the page was stored after the
     * lookup) goes to origin: legacy zone hit, vhost miss. */
    for (mode = 0; mode < 3; mode++) {
        memset(slots, 0, sizeof(slots)); memset(&zone, 0, sizeof(zone));
        binding.slot = mode < 2 ? &slots[mode] : NULL;
        conf.vhost_binding = &binding;
        serve_result = NGX_DECLINED; serves = 0; rc = NGX_OK;
        CHECK(ngx_http_cache_turbo_access_l1_serve_fresh(
              &r, &conf, &context, &zone, &node, 0, 0, &rc) == NGX_DONE
              && rc == NGX_DECLINED && serves == 1, "declined-serve-terminal");
        CHECK(zone.hits == 1 && zone.misses == 0, "declined-serve-legacy-zone-hit");
        if (mode < 2) {
            CHECK(slots[mode].hits == 0 && slots[mode].misses == 1
                  && slots[1 - mode].hits == 0 && slots[1 - mode].misses == 0,
                  "declined-serve-vhost-miss");
        } else {
            CHECK(slots[0].hits == 0 && slots[0].misses == 0
                  && slots[1].hits == 0 && slots[1].misses == 0,
                  "declined-serve-disabled-no-update");
        }
    }
    serve_result = NGX_OK;
    /* Real min-uses nonterminal gates and NX park/error: no speculative miss
     * at threshold, already passed, lock-on or parked; outage degrades once. */
    for (site = 0; site < 6; site++) {
        memset(slots, 0, sizeof(slots)); memset(&zone, 0, sizeof(zone));
        memset(&context, 0, sizeof(context));
        binding.slot = &slots[0]; conf.vhost_binding = &binding;
        conf.min_uses = site == 0 ? 1 : site == 5 ? 0 : 2; conf.lock = site == 4;
        context.min_uses_passed = site == 1; context.lock_done = site == 2;
        count_result = NGX_OK; count_miss_calls = 0;
        CHECK(ngx_http_cache_turbo_access_min_uses(
              &r, &conf, &context, &zone, 0, &rc) == NGX_DECLINED,
              "min-uses-nonterminal-return");
        CHECK(zone.misses == 0 && slots[0].misses == 0,
              "min-uses-nonterminal-no-double-count");
        CHECK(count_miss_calls == (unsigned long) (site == 3),
              "min-uses-bypass-skips-count-miss");
        CHECK(site != 3 || count_miss_slot == &slots[0],
              "min-uses-count-miss-gets-bound-slot");
    }
    /* No binding: the counter still runs and attributes no vhost. */
    conf.min_uses = 2; conf.lock = 0; memset(&context, 0, sizeof(context));
    conf.vhost_binding = NULL; count_miss_slot = &slots[1];
    count_result = NGX_DECLINED;
    (void) ngx_http_cache_turbo_access_min_uses(&r, &conf, &context, &zone, 0, &rc);
    CHECK(count_miss_slot == NULL, "min-uses-unbound-count-miss-gets-null-slot");
    conf.vhost_binding = &binding;
    /* An error result still calls the counter once and falls through. */
    conf.min_uses = 2; conf.lock = 0; memset(&context, 0, sizeof(context));
    count_result = NGX_ERROR; count_miss_calls = 0;
    CHECK(ngx_http_cache_turbo_access_min_uses(
          &r, &conf, &context, &zone, 0, &rc) == NGX_DECLINED
          && count_miss_calls == 1 && context.min_uses_passed == 1,
          "min-uses-counter-error-falls-through");
    for (site = 0; site < 2; site++) {
        memset(&zone, 0, sizeof(zone)); slots[0].misses = 0; waits = winners = 0;
        context.lock_result = site == 0 ? NGX_DECLINED : NGX_ERROR;
        rc = ngx_http_cache_turbo_cold_resume_locked(&r, &conf, &zone, &context, 0);
        CHECK(rc == (site == 0 ? NGX_AGAIN : NGX_DECLINED), "NX-resume-result");
        CHECK(zone.misses == (unsigned long) site && slots[0].misses == (unsigned long) site
              && winners == (unsigned long) site && waits == (unsigned long) !site,
              "NX-park-no-count-outage-once");
    }
}

/* CT-STATS-VHOST-BACKEND: the real origin classifier (filters.c) with the real
 * transport_failure / breaker_from_origin predicates (module.c). Exactly one
 * of origin_transport / origin_http_5xx moves, on the request's own slot, once
 * per ctx; everything that is not an origin response moves nothing. */
typedef struct {
    const char *name;
    int         status;
    enum {
        HEADER_SEEN, HEADER_ZERO, EMPTY_STATE, NO_ATTEMPT,
        HEADER_MISSING, RESOLVED_PEER, LOCAL_NO_PEER, LOCAL_AFTER_SELECT,
        NO_LIVE_GROUP, NO_LIVE_RESOLVED, EMPTY_PEER, NO_GROUP
    } header;
    int         has_upstream, native_cached, is_subrequest, warm, has_slot;
    int         pre_counted;
    int         want_transport, want_5xx, want_latch;
} origin_case_t;

static void origin_state(const origin_case_t *c, ngx_http_upstream_t *u,
    ngx_http_upstream_state_t *state)
{
    static u_char group_name[] = "backend-origin";
    static u_char copied_group_name[] = "backend-origin";
    static u_char resolved_name[] = "backend";
    static u_char peer_name[] = "127.0.0.1:8080";
    static test_upstream_conf_t group = {{sizeof(group_name) - 1, group_name}};
    static test_upstream_conf_t resolved = {{sizeof(resolved_name) - 1, resolved_name}};
    static ngx_str_t endpoint = {sizeof(peer_name) - 1, peer_name};
    static ngx_str_t group_copy = {sizeof(copied_group_name) - 1, copied_group_name};
    static ngx_str_t empty_peer;

    state->header_time = c->header == HEADER_SEEN ? 5 : 0;
    state->status = c->header == EMPTY_STATE ? 0 : (ngx_uint_t) c->status;
    state->peer = &endpoint;
    u->state = c->header == NO_ATTEMPT ? NULL : state;
    u->upstream = &group;
    if (c->header >= HEADER_MISSING) {
        state->header_time = (ngx_msec_t) -1;
    }
    switch (c->header) {
    case LOCAL_NO_PEER: state->peer = NULL; state->status = 0; break;
    case LOCAL_AFTER_SELECT: state->status = 0; break;
    case EMPTY_PEER: state->peer = &empty_peer; break;
    case NO_GROUP: u->upstream = NULL; break;
    case NO_LIVE_GROUP: state->peer = &group_copy; break;
    case NO_LIVE_RESOLVED: state->peer = &resolved.host;
        /* fall through */
    case RESOLVED_PEER: u->upstream = NULL; u->resolved = &resolved; break;
    default: break;
    }
}

static void origin(void)
{
    static const origin_case_t cases[] = {
        /* name, status, header, upstream, cached, sub, warm, slot, pre, T, 5, latch */
        {"transport failure (502 synthesised)", 502, HEADER_MISSING, 1, 0, 0, 0, 1, 0, 1, 0, 1},
        {"transport failure keeps transport even for a 5xx", 504, HEADER_MISSING, 1, 0, 0, 0, 1, 0, 1, 0, 1},
        {"resolved peer transport failure", 502, RESOLVED_PEER, 1, 0, 0, 0, 1, 0, 1, 0, 1},
        {"local setup failure must not log an origin outage", 500, LOCAL_NO_PEER, 1, 0, 0, 0, 1, 0, 1, 0, 1},
        {"local failure after peer selection must not log an origin outage", 500, LOCAL_AFTER_SELECT, 1, 0, 0, 0, 1, 0, 1, 0, 1},
        {"configured group without a live peer must not vote", 502, NO_LIVE_GROUP, 1, 0, 0, 0, 1, 0, 1, 0, 1},
        {"resolved group without a live peer must not vote", 502, NO_LIVE_RESOLVED, 1, 0, 0, 0, 1, 0, 1, 0, 1},
        {"empty peer name must not vote", 502, EMPTY_PEER, 1, 0, 0, 0, 1, 0, 1, 0, 1},
        {"unknown selection context must not vote", 502, NO_GROUP, 1, 0, 0, 0, 1, 0, 1, 0, 1},
        {"local 502 with upstream but no attempt", 502, NO_ATTEMPT, 1, 0, 0, 0, 1, 0, 0, 1, 1},
        {"local 502 with allocated pre-resolution state", 502, EMPTY_STATE, 1, 0, 0, 0, 1, 0, 0, 1, 1},
        {"origin 500 is http_5xx", 500, HEADER_SEEN, 1, 0, 0, 0, 1, 0, 0, 1, 1},
        {"origin 503 at zero ms is http_5xx and reachable", 503, HEADER_ZERO, 1, 0, 0, 0, 1, 0, 0, 1, 1},
        {"origin 599 is http_5xx", 599, HEADER_SEEN, 1, 0, 0, 0, 1, 0, 0, 1, 1},
        {"origin 499 is neither (latched)", 499, HEADER_SEEN, 1, 0, 0, 0, 1, 0, 0, 0, 1},
        {"origin 600 is neither (latched)", 600, HEADER_SEEN, 1, 0, 0, 0, 1, 0, 0, 0, 1},
        {"origin 200 at zero ms is reachable", 200, HEADER_ZERO, 1, 0, 0, 0, 1, 0, 0, 0, 1},
        {"already counted: second pass moves nothing", 503, HEADER_SEEN, 1, 0, 0, 0, 1, 1, 0, 0, 1},
        {"module-generated 504 has no upstream", 504, NO_ATTEMPT, 0, 0, 0, 0, 1, 0, 0, 0, 0},
        {"native cache answer is not origin", 503, HEADER_SEEN, 1, 1, 0, 0, 1, 0, 0, 0, 0},
        {"plain subrequest is not counted", 503, HEADER_SEEN, 1, 0, 1, 0, 1, 0, 0, 0, 0},
        {"warm subrequest is counted", 503, HEADER_SEEN, 1, 0, 1, 1, 1, 0, 0, 1, 1},
        {"warm subrequest transport is counted", 502, HEADER_MISSING, 1, 0, 1, 1, 1, 0, 1, 0, 1},
        {"no vhost slot counts nothing", 503, HEADER_SEEN, 1, 0, 0, 0, 0, 0, 0, 0, 0},
    };
    size_t i;
    int pass;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        const origin_case_t *c = &cases[i];
        ngx_http_cache_turbo_vhost_slot_t slots[3];
        slot_fields_t before[3];
        ngx_http_cache_turbo_vhost_binding_t binding = {0};
        ngx_http_cache_turbo_loc_conf_t conf = {0};
        ngx_http_cache_turbo_ctx_t ctx;
        ngx_http_upstream_state_t state;
        ngx_http_upstream_t upstream = {0};
        ngx_http_request_t main_r = {0}, sub = {0}, *r;
        int site = (int) i;
        unsigned want_reach = c->want_latch && !c->pre_counted
                              && c->header != NO_ATTEMPT && c->header != EMPTY_STATE
                              && c->header < LOCAL_NO_PEER;
        memset(slots, 0, sizeof(slots)); memset(&ctx, 0, sizeof(ctx));
        slots[0].origin_transport = 5; slots[0].origin_http_5xx = 7;
        slots[1].origin_transport = 11; slots[1].origin_http_5xx = 13;
        binding.slot = c->has_slot ? &slots[0] : NULL;
        conf.vhost_binding = &binding;
        origin_state(c, &upstream, &state);
        main_r.main = &main_r;
        r = c->is_subrequest ? &sub : &main_r;
        r->main = &main_r;
        r->upstream = c->has_upstream ? &upstream : NULL;
        r->cached = (unsigned) c->native_cached;
        r->headers_out.status = (ngx_uint_t) c->status;
        ctx.warm = (unsigned) c->warm;
        ctx.origin_outcome_counted = (unsigned) c->pre_counted;
        save_slots(before, slots, sizeof(slots) / sizeof(slots[0]));
        wrong_slot = &slots[2];
        reach_calls = 0; reach_slot = NULL; reach_clcf = NULL;
        reach_backend = reach_reason = reach_proven = 99;
        ngx_http_cache_turbo_header_filter_account_origin(r, &ctx, &conf);
        /* Only an attributed transport failure or an origin header votes.
         * Local finalizations and non-dial 502s retain the counter and latch. */
        if (want_reach) {
            CHECK(reach_calls == 1 && reach_slot == &slots[0] && reach_clcf == &conf
                      && reach_backend == NGX_HTTP_CACHE_TURBO_REACH_ORIGIN,
                  "origin-reach-once-on-own-slot");
            CHECK(c->want_transport
                      ? reach_reason == NGX_HTTP_CACHE_TURBO_REACH_TRANSPORT
                            && reach_proven == 0
                      : reach_reason == NGX_HTTP_CACHE_TURBO_L2_REASON_NONE
                            && reach_proven == 1,
                  "origin-reach-outcome");
        } else {
            CHECK(reach_calls == 0, c->name);
        }
        before[0].origin_transport += (unsigned long) c->want_transport;
        before[0].origin_http_5xx += (unsigned long) c->want_5xx;
        if (!slots_match(slots, before, sizeof(slots) / sizeof(slots[0]))) {
            (void) fprintf(stderr, "    case: %s\n", c->name);
        }
        CHECK(slots_match(slots, before, sizeof(slots) / sizeof(slots[0])),
              "origin-exact-delta-on-own-slot-only");
        CHECK(ctx.origin_outcome_counted == (unsigned) (c->want_latch),
              "origin-latch-state");
        /* Exactly once per request: any further header-filter pass on the same
         * ctx (an error_page re-entry, a second send_header) moves nothing. */
        for (pass = 0; pass < 3; pass++) {
            ngx_http_cache_turbo_header_filter_account_origin(r, &ctx, &conf);
            r->headers_out.status = (ngx_uint_t) (c->status == 503 ? 502 : 503);
            if (c->want_latch) {
                CHECK(reach_calls == want_reach,
                      "origin-reach-once-per-request");
                if (!slots_match(slots, before, sizeof(slots) / sizeof(slots[0]))) {
                    (void) fprintf(stderr, "    case: %s\n", c->name);
                }
                CHECK(slots_match(slots, before, sizeof(slots) / sizeof(slots[0])),
                      "origin-counted-once-per-request");
            }
        }
    }
}

static void origin_retry(void)
{
    static u_char group_name[] = "backend";
    static u_char peer_name[] = "127.0.0.1:8080";
    static test_upstream_conf_t group = {{sizeof(group_name) - 1, group_name}};
    static ngx_str_t endpoint = {sizeof(peer_name) - 1, peer_name};
#define NO_HEADER ((ngx_msec_t) -1)
#define FAILED_PEER {NO_HEADER, 502, &endpoint}
#define NO_LIVE {NO_HEADER, 502, &group.host}
    static const struct {
        const char *name;
        ngx_http_upstream_state_t states[3];
        ngx_uint_t last, nelts, vote;
    } cases[] = {
        {"failed endpoint before no-live selection", {FAILED_PEER, NO_LIVE}, 1, 2, 1},
        {"selection-only history", {NO_LIVE, NO_LIVE}, 1, 2, 0},
        {"local setup error after previous failure", {FAILED_PEER, {NO_HEADER, 0, NULL}}, 1, 2, 0},
        {"previous header is not a transport failure", {{0, 502, &endpoint}, NO_LIVE}, 1, 2, 0},
        {"do not cross a group separator", {FAILED_PEER, {0, 0, NULL}, NO_LIVE}, 2, 3, 0},
        {"final origin 5xx still proves reachability", {FAILED_PEER, {0, 500, &endpoint}}, 1, 2, 2},
        {"unbound current state cannot use history", {FAILED_PEER, NO_LIVE, FAILED_PEER}, 1, 3, 0},
        {"single no-live state cannot look behind", {NO_LIVE}, 0, 1, 0},
    };
#undef NO_LIVE
#undef FAILED_PEER
#undef NO_HEADER

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        ngx_http_upstream_state_t histories[3];
        ngx_http_cache_turbo_vhost_slot_t slots[3] = {0};
        ngx_http_cache_turbo_vhost_binding_t binding = {.slot = &slots[0]};
        ngx_http_cache_turbo_loc_conf_t conf = {.vhost_binding = &binding};
        ngx_http_cache_turbo_ctx_t ctx = {0};
        ngx_array_t array = {histories, cases[i].nelts};
        ngx_http_upstream_t u = {.state = &histories[cases[i].last], .upstream = &group};
        ngx_http_request_t r = {.upstream = &u, .upstream_states = &array, .main = &r};
        int site = (int) i;

        memcpy(histories, cases[i].states, sizeof(histories));
        r.headers_out.status = u.state->status == 0 ? 500 : u.state->status;
        wrong_slot = &slots[2];
        reach_calls = 0;
        ngx_http_cache_turbo_header_filter_account_origin(&r, &ctx, &conf);
        CHECK(reach_calls == (cases[i].vote != 0), cases[i].name);
        if (cases[i].vote) {
            CHECK(reach_slot == binding.slot && reach_backend == NGX_HTTP_CACHE_TURBO_REACH_ORIGIN
                  && reach_proven == (cases[i].vote == 2), "origin-retry-vote");
        }
        CHECK(slots[0].origin_transport == (cases[i].vote != 2)
              && slots[0].origin_http_5xx == (cases[i].vote == 2), "origin-retry-counters-unchanged");
    }
}

/* CT-STATS-OUTCOMES-L2 (CR8-F1): the real handler counts a completed failed
 * L2 GET before ANY return of the pass, the prologue's own included. The
 * seam prologue hands back ctx/zone and then returns each verdict a resumed
 * pass can take (a no-cache request declining once the breaker left OPEN,
 * a key build error, a park) or proceeds to the miss tail. */
static void l2_failed(void)
{
    static const ngx_int_t verdicts[] = {
        NGX_DECLINED, NGX_ERROR, NGX_AGAIN, 504, NGX_OK
    };
    ngx_http_cache_turbo_vhost_binding_t binding = {0};
    test_l1_t l1 = {count_miss};
    ngx_http_cache_turbo_loc_conf_t conf = {0};
    ngx_http_request_t r = {.conf = &conf};
    int site, result;
    conf.vhost_binding = &binding; conf.l1 = &l1;
    for (site = 0; site < (int) (sizeof(verdicts) / sizeof(verdicts[0])); site++) {
        for (result = 0; result < 4; result++) {
            memset(&zone, 0, sizeof(zone)); memset(&context, 0, sizeof(context));
            phase_id = verdicts[site] == NGX_OK ? 99 : -1; phase_rc = verdicts[site];
            phase_result = -1;
            context.l2_done = result != 3;
            context.l2_result = result == 1 ? NGX_OK
                              : result == 2 ? NGX_DECLINED : NGX_ERROR;
            /* NGX_OK proceeds to the true-miss tail, which declines. */
            CHECK(ngx_http_cache_turbo_access_handler(&r)
                  == (verdicts[site] == NGX_OK ? NGX_DECLINED : verdicts[site]),
                  "l2-failed-verdict-preserved");
            CHECK(zone.l2_lookup_errors == (unsigned long) (result == 0)
                  && context.l2_lookup_error_counted == (result == 0),
                  "l2-failed-counted-before-any-return");
            /* Later passes of the same request (resumes, re-entries) see the
             * same failed result and must not count it again. */
            (void) ngx_http_cache_turbo_access_handler(&r);
            (void) ngx_http_cache_turbo_access_handler(&r);
            CHECK(zone.l2_lookup_errors == (unsigned long) (result == 0),
                  "l2-failed-latched-once-per-request");
        }
    }
    /* A request already counted at launch (access_l2_declined) does not count
     * its later failed GET again. */
    memset(&zone, 0, sizeof(zone)); memset(&context, 0, sizeof(context));
    phase_id = -1; phase_rc = NGX_DECLINED;
    context.l2_done = 1; context.l2_result = NGX_ERROR;
    context.l2_lookup_error_counted = 1;
    (void) ngx_http_cache_turbo_access_handler(&r);
    CHECK(zone.l2_lookup_errors == 0, "l2-failed-shares-launch-latch");
    /* A prologue that returns before it has a ctx hands nothing back. */
    memset(&zone, 0, sizeof(zone)); prologue_no_ctx = 1;
    CHECK(ngx_http_cache_turbo_access_handler(&r) == NGX_ERROR
          && zone.l2_lookup_errors == 0, "l2-failed-no-ctx-no-count");
    prologue_no_ctx = 0;
}

/* After X-Accel-Redirect the handler returns before the prologue: one veto
 * where the cache is on, none where it is off, 500 on either failure. */
static void after_xaccel_checks(void)
{
    static const struct {
        ngx_int_t xaccel, veto; ngx_uint_t on, zone; ngx_int_t rc;
        ngx_uint_t vetoes; const char *name;
    } cases[] = {
        { NGX_OK, NGX_OK, 1, 1, NGX_DECLINED, 1, "xaccel-vetoes-once" },
        { NGX_OK, NGX_OK, 0, 1, NGX_DECLINED, 0, "xaccel-cache-off" },
        { NGX_OK, NGX_OK, 1, 0, NGX_DECLINED, 0, "xaccel-no-zone" },
        { NGX_OK, NGX_ERROR, 1, 1, NGX_HTTP_INTERNAL_SERVER_ERROR, 1,
          "xaccel-veto-failed" },
        { NGX_ERROR, NGX_OK, 1, 1, NGX_HTTP_INTERNAL_SERVER_ERROR, 0,
          "xaccel-mark-failed" },
    };
    size_t i;
    int site = -1;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        ngx_http_cache_turbo_loc_conf_t conf = {0};
        ngx_http_request_t r = {0};

        r.conf = &conf;
        conf.enable = cases[i].on;
        conf.shm_zone = cases[i].zone ? &zone : NULL;
        xaccel_result = cases[i].xaccel; veto_result = cases[i].veto;
        vetoes = 0; prologue_calls = 0;
        CHECK(ngx_http_cache_turbo_access_handler(&r) == cases[i].rc,
              cases[i].name);
        CHECK(vetoes == cases[i].vetoes && prologue_calls == 0, cases[i].name);
    }
    xaccel_result = NGX_DECLINED; veto_result = NGX_OK;

    /* A refusal that cannot be noted ends the request before the prologue. */
    {
        ngx_http_cache_turbo_loc_conf_t conf = {0};
        ngx_http_request_t r = {0};

        r.conf = &conf;
        conf.enable = 1;
        conf.shm_zone = &zone;
        refusal_result = NGX_ERROR;
        vetoes = 0; prologue_calls = 0;
        CHECK(ngx_http_cache_turbo_access_handler(&r)
              == NGX_HTTP_INTERNAL_SERVER_ERROR, "refusal-note-failed");
        CHECK(vetoes == 0 && prologue_calls == 0, "refusal-note-failed");
        refusal_result = NGX_OK;
    }
}


int main(void)
{
    blocks(); vhost_only(); routing(); places(); gates(); origin(); origin_retry(); l2_failed();
    after_xaccel_checks();
    (void) printf("vhost cache accounting: %u checks passed; %d sites, %d vhost-only sites, "
                  "5 complete bodies, origin classifier\n", checks,
                  (int) (sizeof(sites) / sizeof(sites[0])),
                  (int) (sizeof(vsites) / sizeof(vsites[0])));
    return 0;
}
