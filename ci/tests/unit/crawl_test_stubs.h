/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Shared scaffolding for test_crawl_lease.c, test_crawl_read.c and
 * test_crawl_pace.c: the nginx
 * process globals the crawl code reads, the unexpected-call stubs, the check
 * macro, the crawler state the tests link, and the event helpers. The
 * tests include it right after src/ngx_http_cache_turbo_crawl.c. Everything
 * here is the same text the two tests carried before; only the shared copy
 * moved. The event helpers are ngx_inline so a file that does not use
 * one (the no-thread build of test_crawl_read.c) does not warn.
 */

#ifndef CRAWL_TEST_STUBS_H
#define CRAWL_TEST_STUBS_H

#include <stdio.h>
#include <stdlib.h>

#ifndef ngx_inline
#define ngx_inline  inline
#endif

#define TEST_GEN       7
#define OTHER_PID      200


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


#define TEST_UNREACHED(what)                                                 \
    do {                                                                     \
        (void) fprintf(stderr, "FAIL unexpected call: %s\n", what);          \
        abort();                                                             \
    } while (0)


/* The tests set ngx_current_msec themselves. */
void
ngx_time_update(void)
{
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
ngx_http_cache_turbo_shm_bg_init_process(ngx_cycle_t *cycle)
{
    (void) cycle;
}

void
ngx_http_cache_turbo_exit_process(ngx_cycle_t *cycle)
{
    TEST_UNREACHED("exit_process");
}


#define CHECK(cond, msg)                                                     \
    do {                                                                     \
        checks++;                                                            \
        if (!(cond)) {                                                       \
            failures++;                                                      \
            (void) fprintf(stderr, "FAIL %s:%d: %s: %s\n", __FILE__,         \
                           __LINE__, test_name, (msg));                      \
        }                                                                    \
    } while (0)


/* ---- harness state ---------------------------------------------------- */

static int failures = 0;
static int checks = 0;
static const char *test_name;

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


static ngx_inline void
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
static ngx_inline void
beat(void)
{
    if (test_crawler.beat.timer_set) {
        ngx_del_timer(&test_crawler.beat);
    }
    test_crawler.beat.handler(&test_crawler.beat);
    run_posted();
}


/* Another worker holds a live lease of this generation. */
static ngx_inline void
lease_to_other(void)
{
    test_rec.owner = OTHER_PID;
    test_rec.owner_gen = TEST_GEN;
    test_rec.expires = ngx_time() + NGX_HTTP_CACHE_TURBO_WARM_CRAWL_LEASE_TTL;
}


/* Time passes until the other worker's lease has expired. */
static ngx_inline void
other_lease_expires(void)
{
    test_time.sec = test_rec.expires + 1;
    ngx_current_msec += (NGX_HTTP_CACHE_TURBO_WARM_CRAWL_LEASE_TTL + 1) * 1000;
}

/* Zeroed record, zone and loc conf links; the caller sets the interval. */
static ngx_inline void
crawl_test_link_zone(void)
{
    ngx_memzero(&test_rec, sizeof(test_rec));
    test_rec.generation = TEST_GEN;

    ngx_memzero(&test_zone, sizeof(test_zone));
    test_zone.rec = &test_rec;
    test_zone.slab = &test_slab;
    test_zone.generation = TEST_GEN;

    ngx_memzero(&test_lcf, sizeof(test_lcf));
}

/* Zeroed crawler linked to the zone and unit, registered as the global. */
static ngx_inline void
crawl_test_link_crawler(void)
{
    ngx_memzero(&test_crawler, sizeof(test_crawler));
    test_crawler.zone = &test_zone;
    test_crawler.units = &test_unit;
    test_crawler.nunits = 1;
    test_crawler.beat.handler = ngx_http_cache_turbo_crawl_beat;
    test_crawler.beat.data = &test_crawler;
    test_crawler.beat.log = &test_log;
    test_crawler.beat.cancelable = 1;
    ngx_queue_init(&test_crawler.turns);
    test_crawler.pace.handler = ngx_http_cache_turbo_crawl_pace;
    test_crawler.pace.data = &test_crawler;
    test_crawler.pace.log = &test_log;
    test_crawler.pace.cancelable = 1;
    ngx_http_cache_turbo_crawler = &test_crawler;
}

#endif /* CRAWL_TEST_STUBS_H */
