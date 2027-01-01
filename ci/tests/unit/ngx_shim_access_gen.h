/* Minimal nginx/module surface for the extracted purge-generation callers.
 * Every predicate is a test-controlled stub; the digest stub can be failed. */
#ifndef NGX_CACHE_TURBO_UNIT_SHIM_ACCESS_GEN_H
#define NGX_CACHE_TURBO_UNIT_SHIM_ACCESS_GEN_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef intptr_t       ngx_int_t;
typedef uintptr_t      ngx_uint_t;
typedef uintptr_t      ngx_atomic_t;
typedef unsigned char  u_char;

#define NGX_OK                                  0
#define NGX_ERROR                              -1
#define NGX_DECLINED                           -5
#define NGX_HTTP_GATEWAY_TIME_OUT               504
#define NGX_LOG_WARN                            5
#define NGX_LOG_DEBUG_HTTP                      0
#define NGX_HTTP_CACHE_TURBO_ST_BYPASS          3
#define NGX_HTTP_CACHE_TURBO_BREAKER_OPEN       2
#define NGX_HTTP_CACHE_TURBO_AT_INTERVAL        5
#define NGX_HTTP_CACHE_TURBO_HAS_BACKEND(mask)  ((mask) != 0)

typedef struct {
    size_t   len;
    u_char  *data;
} ngx_str_t;

typedef struct {
    void  *log;
} ngx_connection_t;

typedef struct {
    ngx_connection_t  *connection;
    void              *pool;
    ngx_str_t          uri;
    void              *module_ctx;
    struct {
        void  *if_match;
        void  *if_unmodified_since;
    } headers_in;
} ngx_http_request_t;

typedef struct {
    void  *data;
} ngx_event_t;

typedef struct {
    u_char  asked_key[32];
} ngx_http_cache_turbo_cold_wait_t;

typedef struct {
    ngx_str_t    cache_key;
    u_char       key_hash[32];
    u_char       vary_marker_key[32];
    ngx_uint_t   vary_gen;
    ngx_int_t    status;
    ngx_event_t  cold_wait_ev;
    ngx_str_t    place_key_uri;
    ngx_uint_t   reader;
    unsigned     place_final:1;
    unsigned     entry_refused:1;
    unsigned     vary_gen_lookup:1;
    unsigned     vary_marker_key_ready:1;
    unsigned     waiting:1;
    unsigned     ct_active:1;
    unsigned     brk_only:1;
    unsigned     auto_skip:1;
    unsigned     req_only_if_cached:1;
    unsigned     req_no_store:1;
    unsigned     l2_done:1;
    unsigned     lock_done:1;
} ngx_http_cache_turbo_ctx_t;

typedef struct {
    ngx_atomic_t  markers;
    ngx_atomic_t  misses;
    ngx_atomic_t  bypasses;
    ngx_uint_t    breaker_state;
} ngx_http_cache_turbo_shctx_t;

typedef struct {
    ngx_http_cache_turbo_shctx_t  *sh;
    int                            mutex;
} ngx_http_cache_turbo_zone_t;

typedef struct {
    int  unused;
} ngx_http_cache_turbo_node_t;

typedef struct {
    ngx_http_cache_turbo_node_t *(*lookup)(ngx_http_cache_turbo_zone_t *z,
        u_char *key, uint32_t hash);
} ngx_http_cache_turbo_l1_t;

typedef struct {
    ngx_atomic_t  misses;
} ngx_http_cache_turbo_slot_t;

typedef struct {
    ngx_http_cache_turbo_slot_t  *slot;
} ngx_http_cache_turbo_binding_t;

typedef struct {
    void  *data;
} ngx_shm_zone_t;

typedef struct {
    ngx_shm_zone_t                  *shm_zone;
    ngx_http_cache_turbo_l1_t       *l1;
    ngx_http_cache_turbo_binding_t  *vhost_binding;
    void                            *bypass;
    ngx_uint_t                       backend_presets;
    unsigned                         key_encoded_origin:1;
    unsigned                         auto_vary:1;
    unsigned                         autotune:1;
} ngx_http_cache_turbo_loc_conf_t;

static struct {
    ngx_int_t   eligible, build_key, marker_hash, predicates;
    ngx_int_t   bypass_stale, revalidate, only_if_cached;
    ngx_uint_t  marker_live, hash_calls, warnings, locks, unlocks;
    ngx_uint_t  warning_level;
    const char *warning_fmt;
} t;

#define ngx_http_cache_turbo_zone_sh(z)     ((z)->sh)
#define ngx_http_cache_turbo_zone_mutex(z)  (&(z)->mutex)
#define ngx_http_get_module_ctx(r, m)       ((r)->module_ctx)
#define ngx_http_set_ctx(r, c, m)           ((r)->module_ctx = (c))
#define ngx_pcalloc(pool, size)             calloc(1, size)
#define ngx_memcpy                          memcpy
#define ngx_time()                          ((time_t) 1000)
#define ngx_shmtx_lock(m)                   ((void) (m), t.locks++)
#define ngx_shmtx_unlock(m)                 ((void) (m), t.unlocks++)
#define ngx_atomic_fetch_add(p, n)          (*(p) += (n), *(p) - (n))
#define ngx_log_error(level, log, err, fmt, ...)                             \
    (t.warnings++, t.warning_level = (level), t.warning_fmt = (fmt))
#define ngx_log_debug1(...)                 ((void) 0)
#define ngx_log_debug2(level, log, err, fmt, a, b)  ((void) (b))

static uint32_t
ngx_crc32_short(const u_char *p, size_t len)
{
    return len ? p[0] : 0;
}

static ngx_int_t
ngx_http_cache_turbo_marker_hash(ngx_str_t *base, u_char out[32])
{
    t.hash_calls++;
    if (t.marker_hash == NGX_OK) {
        memset(out, base->data[0], 32);
    }
    return t.marker_hash;
}

static ngx_uint_t
ngx_http_cache_turbo_marker_live_gen(ngx_http_cache_turbo_node_t *m,
    time_t now, ngx_uint_t *gen)
{
    (void) m;
    (void) now;
    if (!t.marker_live) {
        return 0;
    }
    *gen = 9;
    return 1;
}

static ngx_int_t
ngx_http_cache_turbo_build_key(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_ctx_t *ctx)
{
    static u_char  key[] = "k";

    (void) r;
    (void) clcf;
    ctx->cache_key.data = key;
    ctx->cache_key.len = 1;
    return t.build_key;
}

#define ngx_http_cache_turbo_access_eligible(r, clcf)  (t.eligible)
#define ngx_http_cache_turbo_bypass_stale_uri_match(r, clcf)                 \
    (t.bypass_stale)
#define ngx_http_cache_turbo_breaker_should_consult(clcf)  0
#define ngx_http_cache_turbo_brk_state(s)                  (s)
#define ngx_http_cache_turbo_auto_skip(r, clcf)            0
#define ngx_http_cache_turbo_bypass_uri_match(r, clcf)     0
#define ngx_http_cache_turbo_request_only_if_cached(r, c)  (t.only_if_cached)
#define ngx_http_cache_turbo_request_no_store(r, c)        0
#define ngx_http_cache_turbo_request_freshness_bounds(r, c)  ((void) 0)
#define ngx_http_cache_turbo_request_revalidate(r, c)      (t.revalidate)
#define ngx_http_test_predicates(r, p)                     (t.predicates)
#define ngx_http_cache_turbo_autotune_maybe(z, i)          ((void) 0)
#define ngx_http_cache_turbo_place_set(r, c)               ((void) 0)
#define ngx_http_cache_turbo_reader_set(r, p)              ((void) 0)
#define ngx_http_cache_turbo_reader_classes(r, p)          ((void) 0)
#define ngx_http_cache_turbo_breaker_watch(r, c, l)        ((void) 0)

#endif
