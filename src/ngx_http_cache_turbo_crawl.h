/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Warm crawl scheduler (WARM-SITEMAP, row WS-SCHEDULER). Include it after
 * ngx_http_cache_turbo_module.h.
 *
 * Contract:
 *   - Every server block (or location) that sets cache_turbo_warm_sitemap
 *     itself is one warm unit (registered at merge time into its server's
 *     srv-conf warm_units array). With no unit there is no lease zone and no
 *     crawler at all.
 *   - Exactly one worker per cycle holds the crawler lease (a small private
 *     shm zone, no directive) and crawls every unit. The cycle generation is
 *     bumped at init_module, the reload commit point, so a reload that aborts
 *     never supersedes the running workers.
 *   - Each unit gets one start crawl per generation (after start/reload) and
 *     then one crawl per cache_turbo_warm_interval, counted from the END of
 *     the previous crawl, so the crawls of one unit never overlap.
 *   - A crawl reads the unit's sitemap (a loopback fetch, or a confined
 *     read beneath cache_turbo_warm_dir for the path form: in the thread
 *     pool of the declaring block's aio threads when it has one, else in
 *     the event loop), then fetches its pages one at a time. A sitemap
 *     index is followed one level deep (a nested index is logged and not
 *     followed). cache_turbo_warm_max bounds the pages plus child sitemaps of one
 *     crawl; the rest is counted as dropped_cap in the end line. A page
 *     answered from the cache (X-Cache: HIT) is counted as fresh: it costs
 *     one loopback request, never an origin request.
 *   - All crawls together share one rate: a loopback request, a sitemap fetch
 *     included, starts at least 1000 / cache_turbo_warm_rate ms after the
 *     previous one of any crawl, with the lowest rate among the running
 *     crawls. The shared lease record keeps the time, so the rate also holds
 *     across a reload and a change of owner. Waiting crawls take turns. A
 *     crawl waits for its own request only: as many requests as there are
 *     running crawls can be in flight.
 *   - A page request carries a mark: a random value made when the lease zone
 *     is created, known to this nginx's processes only. The worker that gets
 *     the request removes it before any other phase and remembers the match;
 *     cache_turbo_min_uses does not hold such a request back. The user agent
 *     and the client address prove nothing and are never asked.
 *   - No crawl starts once the worker is exiting; every scheduler timer is
 *     cancelable, so a crawler never delays a graceful quit or reload.
 *   - master_process off: no crawler (one [notice] at process start).
 */

#ifndef NGX_HTTP_CACHE_TURBO_CRAWL_H
#define NGX_HTTP_CACHE_TURBO_CRAWL_H

#include "ngx_http_cache_turbo_crawl_stats.h"

/* One element of ngx_http_cache_turbo_srv_conf_t.warm_units. */
typedef struct {
    ngx_http_core_srv_conf_t             *cscf;
    ngx_http_cache_turbo_loc_conf_t      *lcf;   /* the declaring block */
    ngx_http_cache_turbo_warm_sitemap_t  *sm;
    ngx_http_core_loc_conf_t             *clcf;  /* the declaring block's
                                                  * core conf: its aio
                                                  * threads pool reads a
                                                  * path form */
} ngx_http_cache_turbo_crawl_decl_t;

ngx_int_t ngx_http_cache_turbo_crawl_conf_init(ngx_conf_t *cf);

/* Sample the current cycle's mapping without taking the crawler lease. */
void ngx_http_cache_turbo_crawl_stats(const volatile ngx_cycle_t *cycle,
    ngx_http_cache_turbo_crawl_stats_t *stats);

/* POST_READ phase: takes the crawler's mark off a request. */
ngx_int_t ngx_http_cache_turbo_crawl_mark_handler(ngx_http_request_t *r);

/* 1 when r is a page request of this nginx's own crawler, also after an
 * internal redirect. */
ngx_uint_t ngx_http_cache_turbo_crawled(ngx_http_request_t *r);

/* ngx_module_t slots of ngx_http_cache_turbo_module. */
ngx_int_t ngx_http_cache_turbo_init_module(ngx_cycle_t *cycle);
ngx_int_t ngx_http_cache_turbo_init_process(ngx_cycle_t *cycle);
void ngx_http_cache_turbo_process_exit(ngx_cycle_t *cycle);

#endif /* NGX_HTTP_CACHE_TURBO_CRAWL_H */
