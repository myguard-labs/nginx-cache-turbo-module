/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Unit tests for the warm crawl lease against an in-flight fetch
 * (WS-CRAWL-REELECT-INFLIGHT-REARM). src/ngx_http_cache_turbo_crawl.c is
 * included whole, so its static beat, lease, stop, end and re-arm code is
 * the production code; it compiles against the real headers of a configured
 * nginx tree and links that tree's ngx_rbtree.c (timers), ngx_palloc.c,
 * ngx_alloc.c and ngx_array.c (the crawl pool). Only the module's outward
 * calls are stubbed: fetch_start records the handler and keeps the fetch in
 * flight until the test completes it, so lease loss and regain happen
 * strictly between a fetch's start and its handler.
 *
 * Groups: positive (a normal end re-arms the interval; a lease lost and
 * regained during the fetch re-arms as a takeover and the next crawl runs),
 * boundary (interval 0 never re-arms), negative (lost and not regained, lost
 * again after the regain, a newer generation, a worker that is exiting, a
 * stale owner flag while another worker holds the lease, a record whose
 * generation or owner_gen alone no longer matches while owner is still ours:
 * never re-armed, and a stopped crawl never fetches again).
 *
 *   make -C ci/tests/unit check-crawl-lease   (needs a configured nginx tree)
 */

#include "../../../src/ngx_http_cache_turbo_crawl.c"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>


/* ---- the nginx process globals crawl.c reads -------------------------- */

static ngx_time_t          test_time;
volatile ngx_time_t       *ngx_cached_time = &test_time;
volatile ngx_msec_t        ngx_current_msec;
volatile ngx_cycle_t      *ngx_cycle;
ngx_pid_t                  ngx_pid;
ngx_uint_t                 ngx_process;
ngx_uint_t                 ngx_exiting;
sig_atomic_t               ngx_quit;
sig_atomic_t               ngx_terminate;
ngx_queue_t                ngx_posted_events;
ngx_rbtree_t               ngx_event_timer_rbtree;
static ngx_rbtree_node_t   test_timer_sentinel;
ngx_module_t               ngx_http_module;
ngx_module_t               ngx_http_core_module;
ngx_module_t               ngx_http_cache_turbo_module;


void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
}


void
ngx_shmtx_lock(ngx_shmtx_t *mtx)
{
}


void
ngx_shmtx_unlock(ngx_shmtx_t *mtx)
{
}


/* Not reached by these tests: abort loudly if a path ever does. */
#define TEST_UNREACHED(what)                                                 \
    do {                                                                     \
        (void) fprintf(stderr, "FAIL unexpected call: %s\n", what);          \
        abort();                                                             \
    } while (0)

ngx_int_t
ngx_atoi(u_char *line, size_t n)
{
    TEST_UNREACHED("ngx_atoi");
}


u_char * ngx_cdecl
ngx_sprintf(u_char *buf, const char *fmt, ...)
{
    TEST_UNREACHED("ngx_sprintf");
}


ngx_int_t
ngx_strncasecmp(u_char *s1, u_char *s2, size_t n)
{
    TEST_UNREACHED("ngx_strncasecmp");
}


ngx_shm_zone_t *
ngx_shared_memory_add(ngx_conf_t *cf, ngx_str_t *name, size_t size,
    void *tag)
{
    TEST_UNREACHED("ngx_shared_memory_add");
}


void *
ngx_slab_calloc(ngx_slab_pool_t *pool, size_t size)
{
    TEST_UNREACHED("ngx_slab_calloc");
}


ngx_int_t
ngx_http_cache_turbo_shm_init_module(ngx_cycle_t *cycle)
{
    TEST_UNREACHED("shm_init_module");
}


void
ngx_http_cache_turbo_exit_process(ngx_cycle_t *cycle)
{
    TEST_UNREACHED("exit_process");
}


ngx_int_t
ngx_http_cache_turbo_sitemap_parse_hosts(const u_char *buf, size_t len,
    const ngx_str_t *hosts, ngx_uint_t nhosts,
    ngx_http_cache_turbo_sitemap_loc_pt handler, void *ctx,
    ngx_http_cache_turbo_sitemap_res_t *res)
{
    TEST_UNREACHED("sitemap_parse_hosts");
}


#if (NGX_HTTP_CACHE_TURBO_GUNZIP)
ngx_int_t
ngx_http_cache_turbo_sitemap_gunzip(const u_char *in, size_t len,
    u_char *out, size_t cap, size_t *out_len, const char **why)
{
    TEST_UNREACHED("sitemap_gunzip");
}
#endif


ngx_fd_t
ngx_http_cache_turbo_warm_open_beneath(const u_char *dir, u_char *rel,
    ngx_err_t *err, ngx_uint_t *symlink)
{
    TEST_UNREACHED("warm_open_beneath");
}


#if (NGX_THREADS)
/* The path-form read task (test_crawl_read.c covers it): URL form here. */
ngx_thread_task_t *
ngx_thread_task_alloc(ngx_pool_t *pool, size_t size)
{
    TEST_UNREACHED("ngx_thread_task_alloc");
}


ngx_int_t
ngx_thread_task_post(ngx_thread_pool_t *tp, ngx_thread_task_t *task)
{
    TEST_UNREACHED("ngx_thread_task_post");
}
#endif


/* ---- fetch_start: one fetch in flight until the test completes it ----- */

static ngx_uint_t                     fetch_calls;
static ngx_http_cache_turbo_fetch_pt  fetch_handler;
static void                          *fetch_data;


ngx_int_t
ngx_http_cache_turbo_fetch_start(ngx_http_core_srv_conf_t *cscf,
    ngx_http_cache_turbo_fetch_req_t *req,
    ngx_http_cache_turbo_fetch_pt handler, void *data)
{
    if (fetch_handler != NULL) {
        TEST_UNREACHED("a second fetch while one is in flight");
    }

    fetch_calls++;
    fetch_handler = handler;
    fetch_data = data;

    return NGX_OK;
}


/* ---- harness ---------------------------------------------------------- */

static int failures = 0;
static int checks = 0;

#define CHECK(cond, msg)                                                     \
    do {                                                                     \
        checks++;                                                            \
        if (!(cond)) {                                                       \
            failures++;                                                      \
            (void) fprintf(stderr, "FAIL %s:%d: %s: %s\n", __FILE__,         \
                           __LINE__, test_name, (msg));                      \
        }                                                                    \
    } while (0)

#define TEST_GEN     7
#define TEST_PID     100
#define OTHER_PID    200

static const char                         *test_name;
static ngx_log_t                           test_log;
static ngx_cycle_t                         test_cycle;
static ngx_slab_pool_t                     test_slab;
static ngx_http_cache_turbo_crawl_sh_t     test_rec;
static ngx_http_cache_turbo_crawl_zone_t   test_zone;
static ngx_http_cache_turbo_crawler_t      test_crawler;
static ngx_http_cache_turbo_crawl_unit_t   test_unit;
static ngx_http_core_srv_conf_t            test_cscf;
static ngx_http_cache_turbo_loc_conf_t     test_lcf;
static ngx_http_cache_turbo_warm_sitemap_t test_sm;


static void
run_posted(void)
{
    ngx_queue_t  *q;
    ngx_event_t  *ev;

    while (!ngx_queue_empty(&ngx_posted_events)) {
        q = ngx_queue_head(&ngx_posted_events);
        ev = ngx_queue_data(q, ngx_event_t, queue);
        ngx_delete_posted_event(ev);
        ev->handler(ev);
    }
}


/* One heartbeat, as the timer would deliver it. */
static void
beat(void)
{
    if (test_crawler.beat.timer_set) {
        ngx_del_timer(&test_crawler.beat);
    }
    test_crawler.beat.handler(&test_crawler.beat);
    run_posted();
}


/* The fetch in flight ends with outcome; its handler runs exactly once. */
static void
complete_fetch(ngx_uint_t outcome)
{
    ngx_http_cache_turbo_fetch_pt         handler;
    ngx_http_cache_turbo_fetch_result_t   result;

    handler = fetch_handler;
    if (handler == NULL) {
        TEST_UNREACHED("complete_fetch with no fetch in flight");
    }
    fetch_handler = NULL;

    ngx_memzero(&result, sizeof(ngx_http_cache_turbo_fetch_result_t));
    result.outcome = outcome;
    handler(&result, fetch_data);
    run_posted();
}


/* Another worker holds a live lease of this generation. */
static void
lease_to_other(void)
{
    test_rec.owner = OTHER_PID;
    test_rec.owner_gen = TEST_GEN;
    test_rec.expires = ngx_time() + NGX_HTTP_CACHE_TURBO_WARM_CRAWL_LEASE_TTL;
}


/* Time passes until the other worker's lease has expired. */
static void
other_lease_expires(void)
{
    test_time.sec = test_rec.expires + 1;
    ngx_current_msec += (NGX_HTTP_CACHE_TURBO_WARM_CRAWL_LEASE_TTL + 1) * 1000;
}


static void
unit_timer_drop(void)
{
    if (test_unit.timer.timer_set) {
        ngx_del_timer(&test_unit.timer);
    }
}


/* Fresh worker state: owner of TEST_GEN with the start crawl's sitemap
 * fetch in flight. */
static void
setup(const char *name, time_t interval)
{
    test_name = name;

    ngx_rbtree_init(&ngx_event_timer_rbtree, &test_timer_sentinel,
                    ngx_rbtree_insert_timer_value);
    ngx_queue_init(&ngx_posted_events);

    test_time.sec = 1000000;
    ngx_current_msec = 5000;
    ngx_pid = TEST_PID;
    ngx_process = NGX_PROCESS_WORKER;
    ngx_exiting = 0;
    ngx_quit = 0;
    ngx_terminate = 0;

    fetch_calls = 0;
    fetch_handler = NULL;
    fetch_data = NULL;

    ngx_memzero(&test_rec, sizeof(test_rec));
    test_rec.generation = TEST_GEN;

    ngx_memzero(&test_zone, sizeof(test_zone));
    test_zone.rec = &test_rec;
    test_zone.slab = &test_slab;
    test_zone.generation = TEST_GEN;

    ngx_memzero(&test_lcf, sizeof(test_lcf));
    test_lcf.warm_interval = interval;
    test_lcf.warm_rate = 1000;
    test_lcf.warm_max = 10;

    ngx_memzero(&test_sm, sizeof(test_sm));
    ngx_str_set(&test_sm.value, "http://warm.test/sitemap.xml");
    ngx_str_set(&test_sm.host, "warm.test");
    ngx_str_set(&test_sm.uri, "/sitemap.xml");
    test_sm.url = 1;

    ngx_memzero(&test_cscf, sizeof(test_cscf));
    ngx_str_set(&test_cscf.server_name, "warm.test");

    ngx_memzero(&test_unit, sizeof(test_unit));
    test_unit.cscf = &test_cscf;
    test_unit.lcf = &test_lcf;
    test_unit.sm = &test_sm;
    test_unit.hosts = &test_sm.host;
    test_unit.nhosts = 1;
    test_unit.host_max = test_sm.host.len;
    test_unit.sitemap_host = test_sm.host;
    test_unit.timer.handler = ngx_http_cache_turbo_crawl_unit_fire;
    test_unit.timer.data = &test_unit;
    test_unit.timer.log = &test_log;
    test_unit.timer.cancelable = 1;

    ngx_memzero(&test_crawler, sizeof(test_crawler));
    test_crawler.zone = &test_zone;
    test_crawler.units = &test_unit;
    test_crawler.nunits = 1;
    test_crawler.beat.handler = ngx_http_cache_turbo_crawl_beat;
    test_crawler.beat.data = &test_crawler;
    test_crawler.beat.log = &test_log;
    test_crawler.beat.cancelable = 1;
    ngx_http_cache_turbo_crawler = &test_crawler;

    /* First beat: elected, the start crawl runs and its fetch goes out. */
    beat();

    CHECK(test_crawler.owner == 1, "setup: not elected");
    CHECK(test_rec.owner == TEST_PID, "setup: lease not taken");
    CHECK(test_unit.crawl != NULL, "setup: no start crawl");
    CHECK(fetch_calls == 1 && fetch_handler != NULL,
          "setup: the sitemap fetch is not in flight");
}


static void
teardown(void)
{
    if (test_unit.crawl != NULL) {
        /* every test ends its crawl: a leak here is a stuck crawl */
        CHECK(0, "teardown: a crawl is still live");
    }
    unit_timer_drop();
    if (test_crawler.beat.timer_set) {
        ngx_del_timer(&test_crawler.beat);
    }
    ngx_http_cache_turbo_crawler = NULL;
}


/* ---- positive --------------------------------------------------------- */

/* Control: a crawl that ends without a stop re-arms the interval. */
static void
test_normal_end_rearms_interval(void)
{
    setup("normal_end_rearms_interval", 60);

    complete_fetch(NGX_HTTP_CACHE_TURBO_FETCH_STATUS);

    CHECK(test_unit.crawl == NULL, "crawl did not end");
    CHECK(test_unit.timer.timer_set, "interval not re-armed");
    CHECK(test_unit.reason != NULL
          && ngx_strcmp(test_unit.reason, "interval") == 0,
          "re-arm reason is not interval");
    teardown();
}


/* The row: the lease is lost and taken back while the sitemap fetch is in
 * flight. The stopped crawl ends when its fetch does and must leave the
 * unit armed (as a takeover), not idle until reload; the next crawl then
 * runs from this worker, which owns the lease. */
static void
test_regained_during_fetch_rearms(void)
{
    setup("regained_during_fetch_rearms", 60);

    lease_to_other();
    beat();
    CHECK(test_crawler.owner == 0, "lost lease not noticed");
    CHECK(test_unit.crawl != NULL && test_unit.crawl->stop,
          "the crawl in flight is not marked stopped");

    other_lease_expires();
    beat();
    CHECK(test_crawler.owner == 1, "lease not regained");
    CHECK(test_rec.owner == TEST_PID, "lease record not ours");
    CHECK(!test_unit.timer.timer_set,
          "busy unit armed while its stopped crawl is still in flight");

    complete_fetch(NGX_HTTP_CACHE_TURBO_FETCH_OK);

    CHECK(test_unit.crawl == NULL, "stopped crawl did not end");
    CHECK(fetch_calls == 1, "a stopped crawl fetched again");
    CHECK(test_unit.timer.timer_set,
          "unit left idle after the lease was regained");
    CHECK(test_unit.reason != NULL
          && ngx_strcmp(test_unit.reason, "takeover") == 0,
          "re-arm reason is not takeover");

    if (test_unit.timer.timer_set) {
        ngx_del_timer(&test_unit.timer);
        test_unit.timer.handler(&test_unit.timer);
        run_posted();
        CHECK(test_unit.crawl != NULL && fetch_calls == 2,
              "the re-armed crawl did not start its fetch");
        if (fetch_handler != NULL) {
            complete_fetch(NGX_HTTP_CACHE_TURBO_FETCH_STATUS);
        }
        CHECK(test_unit.crawl == NULL && test_unit.timer.timer_set,
              "the next crawl did not end and re-arm");
    }
    teardown();
}


/* ---- boundary --------------------------------------------------------- */

/* interval 0 crawls only at start/reload: a regained lease (like an idle
 * takeover) arms nothing. */
static void
test_regained_interval_zero(void)
{
    setup("regained_interval_zero", 0);

    lease_to_other();
    beat();
    other_lease_expires();
    beat();
    complete_fetch(NGX_HTTP_CACHE_TURBO_FETCH_OK);

    CHECK(test_unit.crawl == NULL, "stopped crawl did not end");
    CHECK(!test_unit.timer.timer_set, "interval 0 armed a crawl");
    teardown();
}


/* ---- negative --------------------------------------------------------- */

/* Lost and not regained: the other worker crawls, this one never re-arms. */
static void
test_lost_not_regained(void)
{
    setup("lost_not_regained", 60);

    lease_to_other();
    beat();
    complete_fetch(NGX_HTTP_CACHE_TURBO_FETCH_OK);

    CHECK(test_unit.crawl == NULL, "stopped crawl did not end");
    CHECK(fetch_calls == 1, "a stopped crawl fetched again");
    CHECK(!test_unit.timer.timer_set, "a follower re-armed a crawl");

    beat();
    CHECK(test_crawler.owner == 0 && !test_unit.timer.timer_set,
          "a follower beat armed a crawl");
    teardown();
}


/* Regained, then lost again before the fetch ends. */
static void
test_lost_again_after_regain(void)
{
    setup("lost_again_after_regain", 60);

    lease_to_other();
    beat();
    other_lease_expires();
    beat();
    lease_to_other();
    beat();
    CHECK(test_crawler.owner == 0, "second loss not noticed");

    complete_fetch(NGX_HTTP_CACHE_TURBO_FETCH_OK);

    CHECK(test_unit.crawl == NULL, "stopped crawl did not end");
    CHECK(!test_unit.timer.timer_set, "a follower re-armed a crawl");
    teardown();
}


/* A newer cycle committed: superseded, never re-armed. */
static void
test_superseded_generation(void)
{
    setup("superseded_generation", 60);

    test_rec.generation = TEST_GEN + 1;
    beat();
    CHECK(test_crawler.owner == 0, "superseded not noticed");

    complete_fetch(NGX_HTTP_CACHE_TURBO_FETCH_OK);

    CHECK(test_unit.crawl == NULL, "stopped crawl did not end");
    CHECK(!test_unit.timer.timer_set, "a superseded worker re-armed");
    teardown();
}


/* Regained, but the worker is shutting down when the fetch ends. */
static void
test_regained_but_exiting(void)
{
    setup("regained_but_exiting", 60);

    lease_to_other();
    beat();
    other_lease_expires();
    beat();
    ngx_quit = 1;

    complete_fetch(NGX_HTTP_CACHE_TURBO_FETCH_ABORTED);

    CHECK(test_unit.crawl == NULL, "stopped crawl did not end");
    CHECK(!test_unit.timer.timer_set, "an exiting worker re-armed");
    teardown();
}


/* A stop while another worker holds the shm lease, before this worker's
 * beat has cleared its owner flag: the lease record, not the cached flag,
 * decides, so nothing is re-armed. */
static void
test_stale_owner_flag(void)
{
    setup("stale_owner_flag", 60);

    lease_to_other();
    ngx_http_cache_turbo_crawl_unit_stop(&test_unit, "superseded");
    CHECK(test_crawler.owner == 1, "precondition: owner flag still set");

    complete_fetch(NGX_HTTP_CACHE_TURBO_FETCH_OK);

    CHECK(test_unit.crawl == NULL, "stopped crawl did not end");
    CHECK(!test_unit.timer.timer_set,
          "re-armed while another worker holds the lease");
    teardown();
}


/* The lease record still names this worker, but one of its generation
 * fields no longer matches: lease_check requires all three of owner,
 * owner_gen and generation, so each field alone must disarm the re-arm. The
 * owner flag stays set and the record's owner stays ours, so only the
 * generation checks can refuse. */
static void
test_stale_record_generation(void)
{
    setup("stale_record_generation", 60);

    ngx_http_cache_turbo_crawl_unit_stop(&test_unit, "superseded");
    test_rec.generation = TEST_GEN + 1;
    CHECK(test_crawler.owner == 1, "precondition: owner flag still set");
    CHECK(test_rec.owner == TEST_PID, "precondition: record owner is ours");
    CHECK(test_rec.owner_gen == TEST_GEN, "precondition: owner_gen intact");

    complete_fetch(NGX_HTTP_CACHE_TURBO_FETCH_OK);

    CHECK(test_unit.crawl == NULL, "stopped crawl did not end");
    CHECK(!test_unit.timer.timer_set,
          "re-armed against a record of another generation");
    teardown();
}


static void
test_stale_owner_gen(void)
{
    setup("stale_owner_gen", 60);

    ngx_http_cache_turbo_crawl_unit_stop(&test_unit, "superseded");
    test_rec.owner_gen = TEST_GEN - 1;
    CHECK(test_crawler.owner == 1, "precondition: owner flag still set");
    CHECK(test_rec.owner == TEST_PID, "precondition: record owner is ours");
    CHECK(test_rec.generation == TEST_GEN, "precondition: generation intact");

    complete_fetch(NGX_HTTP_CACHE_TURBO_FETCH_OK);

    CHECK(test_unit.crawl == NULL, "stopped crawl did not end");
    CHECK(!test_unit.timer.timer_set,
          "re-armed against a lease taken in another generation");
    teardown();
}


int
main(void)
{
    test_log.log_level = NGX_LOG_NOTICE;
    test_cycle.log = &test_log;
    ngx_cycle = &test_cycle;
    ngx_pagesize = (ngx_uint_t) getpagesize();

    test_normal_end_rearms_interval();
    test_regained_during_fetch_rearms();
    test_regained_interval_zero();
    test_lost_not_regained();
    test_lost_again_after_regain();
    test_superseded_generation();
    test_regained_but_exiting();
    test_stale_owner_flag();
    test_stale_record_generation();
    test_stale_owner_gen();

    if (failures != 0) {
        (void) fprintf(stderr, "test_crawl_lease: %d of %d checks FAILED\n",
                       failures, checks);
        return 1;
    }

    (void) printf("test_crawl_lease: %d checks passed\n", checks);
    return 0;
}
