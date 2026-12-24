/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * ngx_http_cache_turbo_testalloc.h -- TEST_FAULTS-only allocation funnel.
 *
 * WHAT THIS IS FOR
 *   Every pool allocation the module makes goes through one gate in a test
 *   build. The gate traps an allocation on a dead (NULL) pool at the call
 *   site that made it: it logs
 *
 *       [alert] cache_turbo: alloc on dead pool at <file>:<line>
 *
 *   then calls ngx_debug_point() and aborts. Without the gate the same call
 *   faults inside nginx core (pool->d.last) with no module frame in the
 *   message, and the runtime harness fails every test on any [alert], so a
 *   trap that fires anywhere in the suite names its site.
 *
 * WHY IT IS NOT IN THE SHIPPING MODULE
 *   ngx_http_cache_turbo_module.h includes this file only when
 *   NGX_HTTP_CACHE_TURBO_TEST_FAULTS is non-zero, at its very end, so a
 *   release translation unit sees neither the macros nor a line shift. The
 *   gate and the trap directive are defined at the end of module.c under the
 *   same guard, after every other definition, for the same reason. A release
 *   .so therefore has no funnel symbol and its objects are byte-identical to
 *   a build without this header.
 *
 * HOW THE MACROS WORK
 *   nginx's own headers are already included when this file is read, so the
 *   real ngx_palloc() and friends are declared. Each wrapper below is defined
 *   BEFORE its macro and so calls the real function; every use in module
 *   source AFTER this point, including nginx macros that expand to one of
 *   these names at the use site (ngx_calloc_buf, ngx_alloc_buf), expands to
 *   the wrapper with the caller's __FILE__/__LINE__. Each argument is
 *   evaluated exactly once. ngx_array_init and ngx_list_init are funneled the
 *   same way (their wrappers call the real inline helpers, defined earlier);
 *   an injected failure returns NGX_ERROR like a real one.
 *
 * INJECTED FAILURES (BP-C1)
 *   ngx_http_cache_turbo_test_alloc_gate() is the single decision point.
 *   NGX_OK lets the allocation proceed; any other value makes the wrapper
 *   return NULL without allocating. The fault_alloc=N countdown plugs in
 *   there without touching a macro: a location with
 *   `cache_turbo_test_fault_alloc;` arms it from a request (?n=N), and the
 *   gate then fails exactly the Nth funnel call after that request finishes,
 *   once, and disarms. See the countdown comment at the end of module.c.
 */

#ifndef NGX_HTTP_CACHE_TURBO_TESTALLOC_H_INCLUDED_
#define NGX_HTTP_CACHE_TURBO_TESTALLOC_H_INCLUDED_

/* Empty outside TEST_FAULTS: a stray include from a release TU (or a lint
 * that parses this header on its own) sees nothing. */
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>


/* The gate, defined at the end of module.c. Traps a NULL pool (does not
 * return); otherwise NGX_OK to allocate, NGX_DECLINED to fail the call (the
 * armed fault_alloc countdown reaching its Nth call). */
ngx_int_t ngx_http_cache_turbo_test_alloc_gate(ngx_pool_t *pool,
    const char *file, ngx_uint_t line);

/* `cache_turbo_test_dead_pool_alloc;` (http{} level, no arguments): the
 * deliberate dead-pool allocation the runtime suite uses to prove the trap
 * fires. Its handler calls ngx_palloc() on a NULL pool at parse time. */
char *ngx_http_cache_turbo_test_dead_pool_alloc(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);

/* `cache_turbo_test_fault_alloc;` (location level, no arguments): installs
 * the content handler that reports and arms the fault_alloc=N countdown. */
char *ngx_http_cache_turbo_test_fault_alloc(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);

/* The probe route into the same countdown (testkit fault_palloc=N), used by
 * ngx_http_cache_turbo_probe.c in a harness build. probe_set() is the
 * fault_set half: N > 0 parks a pending arm, N <= 0 disarms at once.
 * probe_commit() puts a pending arm on the probe request's pool, so it goes
 * live when that request is freed. probe_render() appends the report as
 * probe-document members. See the countdown comment at the end of module.c. */
ngx_int_t ngx_http_cache_turbo_test_fault_alloc_probe_set(ngx_int_t nth);
ngx_int_t ngx_http_cache_turbo_test_fault_alloc_probe_commit(
    ngx_http_request_t *r);
u_char *ngx_http_cache_turbo_test_fault_alloc_probe_render(u_char *buf,
    u_char *last);

/* Spliced into ngx_http_cache_turbo_commands[] (module.c) in place of a
 * blank line, so module.c gains no line in any build. */
#define NGX_HTTP_CACHE_TURBO_TEST_ALLOC_COMMANDS                              \
    { ngx_string("cache_turbo_test_dead_pool_alloc"),                         \
      NGX_HTTP_MAIN_CONF|NGX_CONF_NOARGS,                                     \
      ngx_http_cache_turbo_test_dead_pool_alloc,                              \
      0,                                                                      \
      0,                                                                      \
      NULL },                                                                 \
    { ngx_string("cache_turbo_test_fault_alloc"),                             \
      NGX_HTTP_LOC_CONF|NGX_CONF_NOARGS,                                      \
      ngx_http_cache_turbo_test_fault_alloc,                                  \
      NGX_HTTP_LOC_CONF_OFFSET,                                               \
      0,                                                                      \
      NULL },


static ngx_inline void *
ngx_http_cache_turbo_ta_palloc(ngx_pool_t *pool, size_t size,
    const char *file, ngx_uint_t line)
{
    if (ngx_http_cache_turbo_test_alloc_gate(pool, file, line) != NGX_OK) {
        return NULL;
    }

    return ngx_palloc(pool, size);
}


static ngx_inline void *
ngx_http_cache_turbo_ta_pnalloc(ngx_pool_t *pool, size_t size,
    const char *file, ngx_uint_t line)
{
    if (ngx_http_cache_turbo_test_alloc_gate(pool, file, line) != NGX_OK) {
        return NULL;
    }

    return ngx_pnalloc(pool, size);
}


static ngx_inline void *
ngx_http_cache_turbo_ta_pcalloc(ngx_pool_t *pool, size_t size,
    const char *file, ngx_uint_t line)
{
    if (ngx_http_cache_turbo_test_alloc_gate(pool, file, line) != NGX_OK) {
        return NULL;
    }

    return ngx_pcalloc(pool, size);
}


static ngx_inline void *
ngx_http_cache_turbo_ta_array_push(ngx_array_t *a, const char *file,
    ngx_uint_t line)
{
    if (ngx_http_cache_turbo_test_alloc_gate(a->pool, file, line) != NGX_OK) {
        return NULL;
    }

    return ngx_array_push(a);
}


static ngx_inline void *
ngx_http_cache_turbo_ta_array_push_n(ngx_array_t *a, ngx_uint_t n,
    const char *file, ngx_uint_t line)
{
    if (ngx_http_cache_turbo_test_alloc_gate(a->pool, file, line) != NGX_OK) {
        return NULL;
    }

    return ngx_array_push_n(a, n);
}


static ngx_inline void *
ngx_http_cache_turbo_ta_list_push(ngx_list_t *l, const char *file,
    ngx_uint_t line)
{
    if (ngx_http_cache_turbo_test_alloc_gate(l->pool, file, line) != NGX_OK) {
        return NULL;
    }

    return ngx_list_push(l);
}


static ngx_inline ngx_buf_t *
ngx_http_cache_turbo_ta_create_temp_buf(ngx_pool_t *pool, size_t size,
    const char *file, ngx_uint_t line)
{
    if (ngx_http_cache_turbo_test_alloc_gate(pool, file, line) != NGX_OK) {
        return NULL;
    }

    return ngx_create_temp_buf(pool, size);
}


static ngx_inline ngx_chain_t *
ngx_http_cache_turbo_ta_alloc_chain_link(ngx_pool_t *pool, const char *file,
    ngx_uint_t line)
{
    if (ngx_http_cache_turbo_test_alloc_gate(pool, file, line) != NGX_OK) {
        return NULL;
    }

    return ngx_alloc_chain_link(pool);
}


static ngx_inline ngx_pool_cleanup_t *
ngx_http_cache_turbo_ta_pool_cleanup_add(ngx_pool_t *p, size_t size,
    const char *file, ngx_uint_t line)
{
    if (ngx_http_cache_turbo_test_alloc_gate(p, file, line) != NGX_OK) {
        return NULL;
    }

    return ngx_pool_cleanup_add(p, size);
}


static ngx_inline ngx_int_t
ngx_http_cache_turbo_ta_list_init(ngx_list_t *list, ngx_pool_t *pool,
    ngx_uint_t n, size_t size, const char *file, ngx_uint_t line)
{
    if (ngx_http_cache_turbo_test_alloc_gate(pool, file, line) != NGX_OK) {
        return NGX_ERROR;
    }

    return ngx_list_init(list, pool, n, size);
}


static ngx_inline ngx_int_t
ngx_http_cache_turbo_ta_array_init(ngx_array_t *array, ngx_pool_t *pool,
    ngx_uint_t n, size_t size, const char *file, ngx_uint_t line)
{
    if (ngx_http_cache_turbo_test_alloc_gate(pool, file, line) != NGX_OK) {
        return NGX_ERROR;
    }

    return ngx_array_init(array, pool, n, size);
}


#define ngx_palloc(pool, size)                                                \
    ngx_http_cache_turbo_ta_palloc(pool, size, __FILE__, __LINE__)
#define ngx_pnalloc(pool, size)                                               \
    ngx_http_cache_turbo_ta_pnalloc(pool, size, __FILE__, __LINE__)
#define ngx_pcalloc(pool, size)                                               \
    ngx_http_cache_turbo_ta_pcalloc(pool, size, __FILE__, __LINE__)
#define ngx_array_push(a)                                                     \
    ngx_http_cache_turbo_ta_array_push(a, __FILE__, __LINE__)
#define ngx_array_push_n(a, n)                                                \
    ngx_http_cache_turbo_ta_array_push_n(a, n, __FILE__, __LINE__)
#define ngx_list_push(l)                                                      \
    ngx_http_cache_turbo_ta_list_push(l, __FILE__, __LINE__)
#define ngx_list_init(list, pool, n, size)                                    \
    ngx_http_cache_turbo_ta_list_init(list, pool, n, size, __FILE__, __LINE__)
#define ngx_array_init(array, pool, n, size)                                  \
    ngx_http_cache_turbo_ta_array_init(array, pool, n, size, __FILE__,        \
                                       __LINE__)
#define ngx_create_temp_buf(pool, size)                                       \
    ngx_http_cache_turbo_ta_create_temp_buf(pool, size, __FILE__, __LINE__)
#define ngx_alloc_chain_link(pool)                                            \
    ngx_http_cache_turbo_ta_alloc_chain_link(pool, __FILE__, __LINE__)
#define ngx_pool_cleanup_add(p, size)                                         \
    ngx_http_cache_turbo_ta_pool_cleanup_add(p, size, __FILE__, __LINE__)


/*
 * BP-B2: PARK-GENERATION TRIPWIRE
 *
 *   A parked request (r->main->count++ while an L2 op is in flight) must only
 *   be resumed by the op that parked it, while it is still alive. Each park
 *   stamps the op with a generation taken from a per-request record; each
 *   completion callback checks, before it acts on the request, that
 *
 *     - the request still exists (r, r->pool non-NULL, r->main->count > 0),
 *     - it is not finalized yet (r->done == 0),
 *     - the op's generation is still the request's current one.
 *
 *   On failure it logs
 *
 *       [alert] cache_turbo: stale park resume <site> ...
 *
 *   drops the reply through the site's drop function and returns. The
 *   runtime harness fails any test that logs an [alert].
 *
 *   The record is a TEST_FAULTS-only r->pool cleanup (tagged by its handler,
 *   keyed by r because subrequests share their parent's pool), so no shipping
 *   struct gains a field and walks without a request ctx are covered too. In
 *   the op structs NGX_HTTP_CACHE_TURBO_PARK_GEN_FIELD replaces a blank line;
 *   the macros sit on blank lines; module.h maps all of them to nothing
 *   outside TEST_FAULTS, so a release object is byte-identical. Each macro
 *   is a complete statement and its call sites carry no semicolon: a stray
 *   `;` left behind in a release build is a null statement that still gets
 *   a DWARF line-table row, which breaks the byte identity.
 *
 *   Accepted deviation: get_finish, lock_finish and mc_get_finish read
 *   `c = r->connection` in a declaration initialiser, and walk_finish copies
 *   `r = op->request`, before the check runs. Moving those lines would break
 *   the release byte identity. A NULL op->request cannot reach those three
 *   sites on a live op: only the request cleanups (redis walk_detach,
 *   mc_get_detach) clear it, and they free a GET/lock/mc op in the same call.
 *   A resume after that is a use-after-free of the op, which ASan reports at
 *   the op->request read before r is dereferenced. The NULL guard in the check
 *   therefore serves the walk sites, whose op can outlive its request. The
 *   check does not protect against a dangling r: it reads r->pool and
 *   r->main itself.
 *
 *   Drop kinds: redis (GET/lock op), walk (SCAN/SSCAN walk: disarm the
 *   connection first), mc (memcached GET). Each clears the op's request
 *   cleanup when the request is gone (NGX_ABORT), then tears the op down.
 */
#define NGX_HTTP_CACHE_TURBO_PARK_GEN_FIELD  ngx_uint_t  park_gen;

#define CT_PARK_ENTER(r, op)                                                  \
    ngx_http_cache_turbo_test_park_enter((r), &(op)->park_gen);

#define CT_PARK_CHECK(r, op, site, drop)                                      \
    do {                                                                      \
        ngx_int_t  ct_park_rc_;                                               \
                                                                              \
        ct_park_rc_ = ngx_http_cache_turbo_test_park_check((r),               \
                                                 (op)->park_gen, (site));     \
        if (ct_park_rc_ != NGX_OK) {                                          \
            ngx_http_cache_turbo_test_park_drop_##drop((op), ct_park_rc_);    \
            return;                                                           \
        }                                                                     \
    } while (0);

#define CT_PARK_TEST_STALE(r, op)                                             \
    ngx_http_cache_turbo_test_park_stale_redis_get((r), (op));

/* Defined at the end of redis.c (record, enter, check, redis drops and the
 * redis_get stale-resume injection) and memcached.c (mc drop). */
void ngx_http_cache_turbo_test_park_rec_cleanup(void *data);
void ngx_http_cache_turbo_test_park_enter(ngx_http_request_t *r,
    ngx_uint_t *gen);
ngx_int_t ngx_http_cache_turbo_test_park_check(ngx_http_request_t *r,
    ngx_uint_t gen, const char *site);
void ngx_http_cache_turbo_test_park_drop_redis(void *op, ngx_int_t rc);
void ngx_http_cache_turbo_test_park_drop_walk(void *op, ngx_int_t rc);
void ngx_http_cache_turbo_test_park_drop_mc(void *op, ngx_int_t rc);

/* Header X-CT-Test-Stale-Park on a request parking in redis_get: complete a
 * decoy op stamped one generation behind, which the check must drop. */
void ngx_http_cache_turbo_test_park_stale_redis_get(ngx_http_request_t *r,
    void *op);

/*
 * Slot form, for parks whose op has no line left for the field: the cold-wait
 * poll timer (its op is the request ctx, declared in module.h before this
 * header is included) and the warm url_file thread task (its ctx struct has
 * no blank line). The generation lives in a TEST_FAULTS-only r->pool slot
 * keyed by (r, key) instead, key being the op's address. A missing slot
 * checks as generation 0. A failed check logs the same alert and returns
 * without touching the request: these sites own no op to tear down. A
 * completion path that returns a value passes it after `site`.
 */
#define CT_PARK_ENTER_SLOT(r, key)                                            \
    ngx_http_cache_turbo_test_park_enter_slot((r), (key));

#define CT_PARK_CHECK_SLOT(r, key, site, ...)                                 \
    do {                                                                      \
        if (ngx_http_cache_turbo_test_park_check_slot((r), (key), (site))     \
            != NGX_OK)                                                        \
        {                                                                     \
            return __VA_ARGS__;                                               \
        }                                                                     \
    } while (0);

#define CT_PARK_TEST_STALE_COLD_WAIT(r, ev)                                   \
    ngx_http_cache_turbo_test_park_stale_cold_wait((r), (ev));

/* Defined at the end of access.c. */
void ngx_http_cache_turbo_test_park_slot_cleanup(void *data);
void ngx_http_cache_turbo_test_park_enter_slot(ngx_http_request_t *r,
    void *key);
ngx_int_t ngx_http_cache_turbo_test_park_check_slot(ngx_http_request_t *r,
    void *key, const char *site);

/* Header X-CT-Test-Stale-Park on a request parking in cold_wait: on its first
 * park, fire a decoy poll timer stamped one generation behind, which the
 * check must drop. */
void ngx_http_cache_turbo_test_park_stale_cold_wait(ngx_http_request_t *r,
    ngx_event_t *ev);

/* The admin warm ?url_file= fault window: a list whose name holds
 * ".delay-<stage>" sleeps this long in the thread task before that stage
 * (ngx_http_cache_turbo_warm_file_test_delay, admin.c). The abort fixture
 * predicts the reply from it, so ci/tools/abort_fixture.py
 * WARM_FILE_TEST_DELAY must hold the same value in seconds;
 * ci/tests/test_warm_window.py fails when they differ. Defined here, not in
 * admin.c, so a release translation unit sees no line shift. */
#define NGX_HTTP_CACHE_TURBO_WARM_FILE_TEST_DELAY_MS  1000


#endif /* NGX_HTTP_CACHE_TURBO_TEST_FAULTS */

#endif /* NGX_HTTP_CACHE_TURBO_TESTALLOC_H_INCLUDED_ */
