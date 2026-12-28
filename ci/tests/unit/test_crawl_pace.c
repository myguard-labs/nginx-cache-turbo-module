/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Unit tests for the request rate all sitemap crawls share
 * (CT-CRAWL-RATE-MINUSES). src/ngx_http_cache_turbo_crawl.c is included
 * whole, as in test_crawl_lease.c. The test runs the event loop itself on a
 * simulated clock: fetch_start records when each request starts, and the
 * request completes a set time later.
 *
 * Groups: positive (many sitemaps share one rate and take turns, one sitemap
 * keeps its rate, the lowest rate of the running crawls counts, a slow page
 * holds up only its own sitemap), boundary (rounding, a clock that moved, a
 * counter that wraps), negative (a new cycle starts inside the gap of the
 * old one, a superseded or exiting worker sends nothing more). The mark of a
 * page request: sent with pages only; the handler takes it off the header
 * list and accepts the exact value alone.
 *
 *   make -C ci/tests/unit check-crawl-pace   (needs a configured nginx tree)
 */

#include <ngx_config.h>
#include <ngx_core.h>

#define ngx_http_cache_turbo_sitemap_parse_hosts  test_sitemap_parse_hosts
#include "../../../src/ngx_http_cache_turbo_sitemap.h"

#if (NGX_HTTP_CACHE_TURBO_GUNZIP)
#include <zlib.h>
#endif

static size_t test_fail_alloc_size;
static ngx_uint_t test_fail_parse_context;
static void *test_inflated_buffer;
static ngx_uint_t test_inflated_frees;

static void *
test_pnalloc(ngx_pool_t *pool, size_t size)
{
    void *p;

    if (test_fail_alloc_size != 0 && size == test_fail_alloc_size) {
        test_fail_alloc_size = 0;
        return NULL;
    }
    p = ngx_pnalloc(pool, size);
    if (size == NGX_HTTP_CACHE_TURBO_SITEMAP_MAX_INPUT + 1) {
        test_inflated_buffer = p;
    }
    return p;
}

static ngx_int_t
test_pfree(ngx_pool_t *pool, void *p)
{
    ngx_int_t   rc;
    ngx_uint_t  tracked;

    tracked = p != NULL && p == test_inflated_buffer;
    if (tracked) {
        test_inflated_buffer = NULL;
    }
    rc = ngx_pfree(pool, p);
    if (tracked && rc == NGX_OK) {
        test_inflated_frees++;
    }
    return rc;
}

static void *test_pcalloc(ngx_pool_t *pool, size_t size);

#define ngx_pcalloc test_pcalloc
#define ngx_pnalloc test_pnalloc
#define ngx_pfree test_pfree
#include "../../../src/ngx_http_cache_turbo_crawl.c"
#undef ngx_pnalloc
#undef ngx_pcalloc
#undef ngx_pfree
#undef ngx_http_cache_turbo_sitemap_parse_hosts

static void *
test_pcalloc(ngx_pool_t *pool, size_t size)
{
    if (test_fail_parse_context
        && size == sizeof(ngx_http_cache_turbo_crawl_parse_t))
    {
        test_fail_parse_context = 0;
        return NULL;
    }
    return ngx_pcalloc(pool, size);
}

#include "crawl_test_stubs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>


#define TEST_PID     100
#define MAX_UNITS    20
#define MAX_STARTS   512
#define HANG         ((ngx_msec_t) 60000)  /* the deadline of a fetch */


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


ngx_fd_t
ngx_http_cache_turbo_warm_open_beneath(const u_char *dir, u_char *rel,
    ngx_err_t *err, ngx_uint_t *symlink)
{
    TEST_UNREACHED("warm_open_beneath");
}


#if (NGX_THREADS)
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


/* ---- the simulated sites ---------------------------------------------- */

typedef struct {
    ngx_http_cache_turbo_loc_conf_t      lcf;
    ngx_uint_t                           pages;    /* in its sitemap */
    ngx_msec_t                           latency;  /* of every request */

    ngx_http_cache_turbo_fetch_pt        handler;  /* the one in flight */
    void                                *data;
    ngx_msec_t                           done_at;
    ngx_uint_t                           starts;
    ngx_msec_t                           ended_at;  /* 0 = still running */
} site_t;

static site_t                             sites[MAX_UNITS];
static ngx_http_cache_turbo_crawl_unit_t  units[MAX_UNITS];
static ngx_uint_t                         nsites;

static struct {
    ngx_msec_t   at;
    ngx_uint_t   site;
    ngx_uint_t   collect;
    size_t       mark_len;
} starts[MAX_STARTS];
static ngx_uint_t                         nstarts;


ngx_int_t
ngx_http_cache_turbo_fetch_start(ngx_http_core_srv_conf_t *cscf,
    ngx_http_cache_turbo_fetch_req_t *req,
    ngx_http_cache_turbo_fetch_pt handler, void *data)
{
    ngx_http_cache_turbo_crawl_t  *crawl = data;

    site_t  *s;

    s = &sites[crawl->unit - units];
    if (s->handler != NULL) {
        TEST_UNREACHED("a second fetch of one crawl while one is in flight");
    }
    if (nstarts == MAX_STARTS) {
        TEST_UNREACHED("more fetches than any case expects");
    }

    starts[nstarts].at = ngx_current_msec;
    starts[nstarts].collect = req->collect;
    starts[nstarts].mark_len = req->mark.len;
    starts[nstarts++].site = (ngx_uint_t) (s - sites);
    s->starts++;
    s->handler = handler;
    s->data = data;
    s->done_at = ngx_current_msec + s->latency;

    return NGX_OK;
}


/* The document of the crawl being parsed: its site's pages. */
ngx_int_t
test_sitemap_parse_hosts(const u_char *buf, size_t len,
    const ngx_str_t *hosts, ngx_uint_t nhosts,
    ngx_http_cache_turbo_sitemap_loc_pt handler, void *ctx,
    ngx_http_cache_turbo_sitemap_res_t *res)
{
    static const u_char  loc[] = "http://warm.test/p";

    ngx_uint_t                     i;
    ngx_http_cache_turbo_crawl_t  *crawl = ctx;

    if (buf != NULL) {
        return ngx_http_cache_turbo_sitemap_parse(buf, len, hosts, handler,
                                                   ctx, res);
    }

    ngx_memzero(res, sizeof(*res));
    res->kind = NGX_HTTP_CACHE_TURBO_SITEMAP_URLSET;

    for (i = 0; i < sites[crawl->unit - units].pages; i++) {
        if (handler(ctx, loc, sizeof(loc) - 1) != NGX_OK) {
            return NGX_HTTP_CACHE_TURBO_SITEMAP_ABORTED;
        }
    }

    return NGX_HTTP_CACHE_TURBO_SITEMAP_OK;
}


/* Move the clock to `to`, running every timer and completion on the way. */
static void
run_until(ngx_msec_t to)
{
    site_t                               *s;
    ngx_uint_t                            i, due;
    ngx_msec_t                            next;
    ngx_event_t                          *ev;
    ngx_rbtree_node_t                    *node;
    ngx_http_cache_turbo_fetch_pt         handler;
    ngx_http_cache_turbo_fetch_result_t   result;

    for ( ;; ) {
        run_posted();

        for (i = 0; i < nsites; i++) {
            if (units[i].crawl == NULL && sites[i].ended_at == 0) {
                sites[i].ended_at = ngx_current_msec;
            }
        }

        next = to;
        ev = NULL;
        due = nsites;

        if (ngx_event_timer_rbtree.root != &test_timer_sentinel) {
            node = ngx_rbtree_min(ngx_event_timer_rbtree.root,
                                  &test_timer_sentinel);
            if ((ngx_msec_int_t) (node->key - next) <= 0) {
                next = node->key;
                ev = ngx_rbtree_data(node, ngx_event_t, timer);
            }
        }

        for (i = 0; i < nsites; i++) {
            if (sites[i].handler != NULL
                && (ngx_msec_int_t) (sites[i].done_at - next) <= 0)
            {
                next = sites[i].done_at;
                due = i;
            }
        }

        if ((ngx_msec_int_t) (next - ngx_current_msec) > 0) {
            ngx_current_msec = next;
        }

        if (due < nsites) {
            s = &sites[due];
            handler = s->handler;
            if (handler == NULL) {
                abort();    /* the loop above picks sites with a fetch only */
            }
            s->handler = NULL;
            ngx_memzero(&result, sizeof(ngx_http_cache_turbo_fetch_result_t));
            result.outcome = NGX_HTTP_CACHE_TURBO_FETCH_OK;
            handler(&result, s->data);
            continue;
        }

        if (ev == NULL) {
            return;
        }

        ngx_del_timer(ev);
        ev->handler(ev);
    }
}


static void
setup(const char *name, ngx_uint_t n, ngx_int_t rate, ngx_uint_t pages)
{
    ngx_uint_t                          i;
    ngx_http_cache_turbo_crawl_unit_t  *unit;

    test_name = name;

    ngx_rbtree_init(&ngx_event_timer_rbtree, &test_timer_sentinel,
                    ngx_rbtree_insert_timer_value);
    ngx_queue_init(&ngx_posted_events);
    ngx_queue_init(&ngx_posted_next_events);

    test_time.sec = 1000000;
    ngx_current_msec = 5000;
    ngx_pid = TEST_PID;
    ngx_process = NGX_PROCESS_WORKER;
    ngx_exiting = 0;
    ngx_quit = 0;
    ngx_terminate = 0;

    nstarts = 0;
    nsites = n;
    ngx_memzero(sites, sizeof(sites));
    ngx_memzero(units, sizeof(units));
    ngx_memzero(&test_cscf, sizeof(test_cscf));
    ngx_str_set(&test_cscf.server_name, "warm.test");

    ngx_memzero(&test_sm, sizeof(test_sm));
    ngx_str_set(&test_sm.value, "http://warm.test/sitemap.xml");
    ngx_str_set(&test_sm.host, "warm.test");
    ngx_str_set(&test_sm.uri, "/sitemap.xml");
    test_sm.url = 1;

    crawl_test_link_zone();

    for (i = 0; i < n; i++) {
        sites[i].pages = pages;
        sites[i].lcf.warm_rate = rate;
        sites[i].lcf.warm_max = 100;

        unit = &units[i];
        unit->cscf = &test_cscf;
        unit->lcf = &sites[i].lcf;
        unit->sm = &test_sm;
        unit->hosts = &test_sm.host;
        unit->nhosts = 1;
        unit->host_max = unit->hosts->len;
        unit->sitemap_host = test_sm.host;
        unit->timer.handler = ngx_http_cache_turbo_crawl_unit_fire;
        unit->timer.data = unit;
        unit->timer.log = &test_log;
        unit->timer.cancelable = 1;
    }

    crawl_test_link_crawler();
    test_crawler.units = units;
    test_crawler.nunits = n;
}


static void
teardown(void)
{
    ngx_uint_t  i;

    for (i = 0; i < nsites; i++) {
        CHECK(units[i].crawl == NULL, "a crawl is still live");
    }

    ngx_http_cache_turbo_crawl_exit_process();
    CHECK(ngx_event_timer_rbtree.root == &test_timer_sentinel,
          "a timer is still armed after process exit");
    CHECK(ngx_queue_empty(&ngx_posted_events),
          "an event is still posted after process exit");
    CHECK(ngx_queue_empty(&ngx_posted_next_events),
          "a next-loop event is still posted after process exit");
    ngx_http_cache_turbo_crawler = NULL;
}


/* The smallest time between two starts in [from, to). */
static ngx_msec_t
min_gap(ngx_uint_t from, ngx_uint_t to)
{
    ngx_uint_t  i;
    ngx_msec_t  gap;

    gap = NGX_MAX_INT32_VALUE;
    for (i = from + 1; i < to; i++) {
        gap = ngx_min(gap, starts[i].at - starts[i - 1].at);
    }

    return gap;
}


/* ---- positive --------------------------------------------------------- */

typedef enum {
    TEST_SITEMAP_COMPLETE,
    TEST_SITEMAP_SUPERSEDE,
    TEST_SITEMAP_ALLOC_FAIL,
    TEST_SITEMAP_PARSE_CONTEXT_FAIL,
    TEST_SITEMAP_EXITING,
    TEST_SITEMAP_GZIP_INDEX
} test_sitemap_delivery_e;


typedef struct {
    ngx_uint_t  called;
    ngx_uint_t  queued;
} test_parse_probe_t;


static void
probe_posted(ngx_event_t *ev)
{
    test_parse_probe_t  *probe = ev->data;

    probe->called++;
    if (units[0].crawl != NULL) {
        probe->queued = units[0].crawl->pages.nelts
                        + units[0].crawl->children.nelts;
    }
}


#if (NGX_HTTP_CACHE_TURBO_GUNZIP)
static ngx_str_t
gzip_document(u_char *doc, size_t len)
{
    ngx_str_t  body;
    z_stream   z;

    ngx_memzero(&z, sizeof(z));
    if (deflateInit2(&z, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 31, 8,
                     Z_DEFAULT_STRATEGY)
        != Z_OK)
    {
        TEST_UNREACHED("gzip fixture init failed");
    }

    z.avail_out = deflateBound(&z, len);
    body.data = malloc(z.avail_out);
    if (body.data == NULL) {
        TEST_UNREACHED("gzip fixture allocation failed");
    }

    z.next_in = doc;
    z.avail_in = len;
    z.next_out = body.data;
    if (deflate(&z, Z_FINISH) != Z_STREAM_END) {
        TEST_UNREACHED("gzip fixture compression failed");
    }
    body.len = z.total_out;
    if (deflateEnd(&z) != Z_OK) {
        TEST_UNREACHED("gzip fixture cleanup failed");
    }

    return body;
}
#endif


#if (NGX_HTTP_CACHE_TURBO_GUNZIP)
static void
test_real_gzip_sitemap(ngx_uint_t fail_alloc)
{
    static u_char doc[] = "\r\n<urlset><url><loc>http://warm.test/p</loc>"
                          "<lastmod><![CDATA[2026-12-28]]></lastmod>"
                          "</url></urlset>\r\n";
    ngx_str_t                            body;
    ngx_http_cache_turbo_fetch_pt        handler;
    ngx_http_cache_turbo_fetch_result_t  result;
    ngx_http_cache_turbo_crawl_t        *crawl;
    ngx_http_cache_turbo_crawl_url_t    *urls;

    body = gzip_document(doc, sizeof(doc) - 1);
    test_inflated_buffer = NULL;
    test_inflated_frees = 0;
    setup("real_gzip_sitemap", 1, 10, 0);
    beat();
    handler = sites[0].handler;
    CHECK(handler != NULL, "sitemap fetch started");
    if (handler == NULL) {
        free(body.data);
        teardown();
        return;
    }
    sites[0].handler = NULL;
    ngx_memzero(&result, sizeof(result));
    result.outcome = NGX_HTTP_CACHE_TURBO_FETCH_OK;
    result.body = body;
    if (fail_alloc) {
        test_fail_alloc_size = NGX_HTTP_CACHE_TURBO_SITEMAP_MAX_INPUT + 1;
    }
    handler(&result, sites[0].data);
    if (fail_alloc) {
        CHECK(test_fail_alloc_size == 0, "gzip output allocation attempted");
        CHECK(units[0].crawl == NULL, "gzip allocation failure ended crawl");
        CHECK(nstarts == 1, "gzip allocation failure started no page fetch");
        free(body.data);
        teardown();
        return;
    }
    CHECK(test_inflated_frees == 1 && test_inflated_buffer == NULL,
          "inline gzip successfully released its inflated buffer");
    free(body.data);
    run_posted();
    crawl = units[0].crawl;
    CHECK(crawl != NULL, "crawl remains for page");
    if (crawl != NULL) {
        CHECK(crawl->pages.nelts == 1, "real gzip sitemap delivered one URL");
        if (crawl->pages.nelts == 1) {
            urls = crawl->pages.elts;
            CHECK(urls[0].uri.len == 2
                  && ngx_memcmp(urls[0].uri.data, "/p", 2) == 0,
                  "real sitemap URL bytes");
        }
    }
    run_until(7000);
    CHECK(nstarts == 2, "real sitemap starts one page fetch");
    teardown();
}
#endif


/* A normal posted event is already waiting when the fetch completes. Its
 * observation must precede URL delivery for the large document. Free the
 * fetched bytes immediately, as fetch.c does after invoking the callback. */
static void
test_sitemap_delivery(const char *name, ngx_uint_t entries, ngx_uint_t large,
    test_sitemap_delivery_e mode)
{
    u_char                              *doc, *p, *last;
    size_t                               cap;
    ngx_uint_t                           i, index;
    ngx_event_t                          ev;
    ngx_array_t                         *queued;
    test_parse_probe_t                   probe;
    ngx_http_cache_turbo_fetch_pt        handler;
    ngx_http_cache_turbo_crawl_t        *crawl;
    ngx_http_cache_turbo_crawl_url_t    *urls;
    ngx_http_cache_turbo_fetch_result_t  result;

    index = (mode == TEST_SITEMAP_GZIP_INDEX);
    setup(name, 1, 10, 0);
    sites[0].lcf.warm_max = 3;
    beat();
    handler = sites[0].handler;
    if (handler == NULL) {
        TEST_UNREACHED("sitemap never fetched");
    }
    sites[0].handler = NULL;

    cap = large ? entries * 64 + 64 : NGX_HTTP_CACHE_TURBO_CRAWL_PARSE_BATCH;
    doc = malloc(cap);
    if (doc == NULL) {
        TEST_UNREACHED("sitemap fixture allocation failed");
    }
    last = doc + cap;
    p = ngx_slprintf(doc, last, index
                     ? "\xEF\xBB\xBF<sitemapindex>"
                     : "<urlset>");
    for (i = 0; i < entries; i++) {
        p = ngx_slprintf(p, last, index
                         ? "<sitemap><loc>http://warm.test/p/%ui</loc>"
                           "</sitemap>\n"
                         : "<url><loc>http://warm.test/p/%ui</loc></url>\n", i);
    }
    p = ngx_slprintf(p, last, index ? "</sitemapindex>" : "</urlset>");
    if (!large) {
        ngx_memset(p, ' ', last - p);
        p = last;
    }

    ngx_memzero(&probe, sizeof(probe));
    ngx_memzero(&ev, sizeof(ev));
    ev.handler = probe_posted;
    ev.data = &probe;
    ev.log = &test_log;
    ngx_post_event(&ev, &ngx_posted_events);

    ngx_memzero(&result, sizeof(result));
    result.outcome = NGX_HTTP_CACHE_TURBO_FETCH_OK;
    result.body.data = doc;
    result.body.len = p - doc;
#if (NGX_HTTP_CACHE_TURBO_GUNZIP)
    if (index) {
        CHECK(result.body.len > NGX_HTTP_CACHE_TURBO_CRAWL_PARSE_BATCH,
              "gzip fixture did not inflate past a parse batch");
        result.body = gzip_document(doc, result.body.len);
        free(doc);
        doc = result.body.data;
        CHECK(result.body.len < NGX_HTTP_CACHE_TURBO_CRAWL_PARSE_BATCH,
              "gzip fixture was not smaller than a parse batch");
    }
#endif
    if (mode == TEST_SITEMAP_ALLOC_FAIL) {
        test_fail_alloc_size = result.body.len;
    } else if (mode == TEST_SITEMAP_PARSE_CONTEXT_FAIL) {
        test_fail_parse_context = 1;
    }
    handler(&result, sites[0].data);
    free(doc);
    if (mode == TEST_SITEMAP_ALLOC_FAIL || mode == TEST_SITEMAP_PARSE_CONTEXT_FAIL) {
        if (mode == TEST_SITEMAP_ALLOC_FAIL) {
            CHECK(test_fail_alloc_size == 0, "large fetched body copy allocation attempted");
            test_fail_alloc_size = 0;
        } else {
            CHECK(test_fail_parse_context == 0, "parse context allocation attempted");
            test_fail_parse_context = 0;
        }
        CHECK(units[0].crawl == NULL, "allocation failure ended crawl");
        CHECK(ngx_queue_empty(&ngx_posted_next_events),
              "allocation failure left no continuation");
        run_posted();
        CHECK(nstarts == 1, "allocation failure started no page fetch");
        teardown();
        return;
    }
    run_posted();

    if (mode == TEST_SITEMAP_EXITING) {
        CHECK(!ngx_queue_empty(&ngx_posted_next_events),
              "exit starts with a posted parse continuation");
        ngx_exiting = 1;
        run_posted_next();
        CHECK(units[0].crawl == NULL, "exiting worker ended its posted crawl");
        CHECK(ngx_queue_empty(&ngx_posted_next_events),
              "exiting worker left no posted parse continuation");
        CHECK(nstarts == 1, "exiting worker started no page fetch");
        teardown();
        return;
    }

    CHECK(probe.called == 1, "ordinary posted event did not run");
    if (large) {
        CHECK(probe.queued == 0,
              "ordinary posted event ran after large sitemap parsing completed");
        CHECK(!ngx_queue_empty(&ngx_posted_next_events),
              "large sitemap did not leave a continuation for the next turn");
        if (!ngx_queue_empty(&ngx_posted_next_events)) {
            ngx_event_move_posted_next(&test_cycle);
            ngx_post_event(&ev, &ngx_posted_events);
            run_posted();
            CHECK(probe.called == 2 && probe.queued == 0,
                  "large sitemap finished in its first continuation");
        }
    } else {
        CHECK(probe.queued == 3, "small sitemap did not deliver inline");
        CHECK(ngx_queue_empty(&ngx_posted_next_events),
              "small sitemap posted a continuation");
    }

    if (mode == TEST_SITEMAP_SUPERSEDE) {
        test_rec.generation++;
        beat();
        CHECK(nstarts == 1, "superseded sitemap started a page request");
        CHECK(ngx_queue_empty(&ngx_posted_next_events),
              "superseded crawl left a posted parse continuation");
        teardown();
        return;
    }

    run_posted_next();
    crawl = units[0].crawl;
    CHECK(crawl != NULL, "crawl ended before fetching the queued URLs");
    if (crawl != NULL) {
        queued = index ? &crawl->children : &crawl->pages;
        CHECK(queued->nelts == 3,
              "sitemap did not deliver exactly three URLs to the right queue");
        if (queued->nelts == 3) {
            urls = queued->elts;
            for (i = 0; i < 3; i++) {
                u_char  uri[] = "/p/0";

                uri[3] += (u_char) i;
                CHECK(urls[i].uri.len == sizeof(uri) - 1
                      && ngx_memcmp(urls[i].uri.data, uri, sizeof(uri) - 1) == 0,
                      "sitemap did not preserve URL order and URI bytes");
            }
        }
        CHECK(crawl->dropped_cap == entries - 3 && crawl->dropped_doc == 0,
              "sitemap changed cap or document-drop accounting");
    }

    run_until(7000);
    CHECK(nstarts == 4, "sitemap did not fetch its three queued URLs");
    if (nstarts == 4) {
        for (i = 1; i < nstarts; i++) {
            CHECK(starts[i].collect == index,
                  "request did not match the page or child sitemap queue");
        }
    }
    CHECK(min_gap(0, nstarts) >= 100, "sitemap escaped the 10 r/s pacing gap");
    teardown();
}


/* 20 sitemaps at rate 2: one request per 500 ms in all, sitemap fetches
 * included, in turns, and every page of every sitemap is fetched. */
static void
test_many_share_one_rate(void)
{
    ngx_uint_t  i;

    setup("many_share_one_rate", 20, 2, 3);
    beat();
    run_until(5000 + 80 * 500 + 1000);

    CHECK(nstarts == 80, "not every sitemap and page was fetched once");
    CHECK(min_gap(0, nstarts) == 500, "the sitemaps do not share the rate");
    for (i = 0; i < nstarts; i++) {
        CHECK(starts[i].site == i % 20, "the sitemaps do not take turns");
    }
    for (i = 0; i < 20; i++) {
        CHECK(sites[i].starts == 4, "a sitemap is short of requests");
        CHECK(sites[i].ended_at != 0, "a crawl did not end");
    }
    teardown();
}


/* One sitemap alone: exactly its own rate, the first request at once. */
static void
test_one_keeps_its_rate(void)
{
    setup("one_keeps_its_rate", 1, 2, 5);
    beat();
    run_until(5000 + 6 * 500 + 1000);

    CHECK(nstarts == 6, "not every page was fetched once");
    CHECK(starts[0].at == 5000, "the first request had to wait");
    CHECK(min_gap(0, nstarts) == 500
          && starts[5].at - starts[0].at == 5 * 500,
          "the gap is not 1000 / rate");
    teardown();
}


/* The lowest rate counts while its sitemap is crawled, and no longer. */
static void
test_lowest_rate_counts(void)
{
    ngx_uint_t  i, slow_last;

    setup("lowest_rate_counts", 3, 100, 20);
    sites[1].lcf.warm_rate = 4;
    sites[1].pages = 2;
    beat();
    run_until(5000 + 60000);

    CHECK(nstarts == 21 + 3 + 21, "not every page was fetched once");
    slow_last = 0;
    for (i = 0; i < nstarts; i++) {
        if (starts[i].site == 1) {
            slow_last = i;
        }
    }
    CHECK(slow_last > 0 && min_gap(0, slow_last + 1) >= 250,
          "faster than the lowest rate among the running crawls");
    CHECK(starts[slow_last + 1].at - starts[slow_last].at >= 250,
          "the last slow request's gap was cut short");
    CHECK(min_gap(slow_last + 1, nstarts) == 10,
          "the lowest rate still counts after its crawl ended");
    teardown();
}


/* A sitemap whose requests hang until their deadline holds up only itself. */
static void
test_slow_page_holds_only_its_sitemap(void)
{
    ngx_uint_t  i;

    setup("slow_page_holds_only_its_sitemap", 4, 10, 3);
    sites[0].latency = HANG;
    beat();
    run_until(5000 + 2000);

    for (i = 1; i < 4; i++) {
        CHECK(units[i].crawl == NULL && sites[i].starts == 4,
              "a hanging request stopped another sitemap");
    }
    CHECK(sites[0].starts == 1, "a crawl has two requests in flight");
    CHECK(min_gap(0, nstarts) >= 100, "faster than the rate");

    run_until(5000 + 5 * HANG);
    CHECK(sites[0].starts == 4, "the slow sitemap did not finish");
    teardown();
}


/* ---- boundary --------------------------------------------------------- */

static ngx_uint_t
claim(ngx_msec_t gap, ngx_msec_t *wait)
{
    return ngx_http_cache_turbo_crawl_claim(&test_zone, gap, wait);
}


/* 1000 / rate is rounded up: rate 3 never sends 3.003 per second. */
static void
test_gap_rounds_up(void)
{
    setup("gap_rounds_up", 1, 3, 2);
    beat();
    run_until(5000 + 3000);
    CHECK(nstarts == 3 && min_gap(0, nstarts) == 334, "rate 3 is exceeded");
    teardown();

    setup("gap_of_the_highest_rate", 1, 1000, 2);
    beat();
    run_until(5000 + 1000);
    CHECK(nstarts == 3 && min_gap(0, nstarts) == 1, "rate 1000 is not 1 ms");
    teardown();
}


static void
test_claim_clock(void)
{
    ngx_msec_t  wait;

    setup("claim_clock", 1, 1, 0);
    test_rec.owner = TEST_PID;
    test_rec.owner_gen = TEST_GEN;

    CHECK(claim(1000, &wait) == NGX_HTTP_CACHE_TURBO_CRAWL_GO,
          "the first request ever had to wait");
    CHECK(claim(1000, &wait) == NGX_HTTP_CACHE_TURBO_CRAWL_WAIT
          && wait == 1000, "a second request at the same moment");

    ngx_current_msec += 999;
    CHECK(claim(1000, &wait) == NGX_HTTP_CACHE_TURBO_CRAWL_WAIT && wait == 1,
          "1 ms early was not refused");
    ngx_current_msec += 1;
    CHECK(claim(10, &wait) == NGX_HTTP_CACHE_TURBO_CRAWL_GO,
          "refused after the full gap");

    /* a faster crawl may not cut the gap of the previous request short */
    test_rec.pace_gap = 1000;
    ngx_current_msec += 10;
    CHECK(claim(10, &wait) == NGX_HTTP_CACHE_TURBO_CRAWL_WAIT && wait == 990,
          "the previous request's gap was cut short");

    /* the clock went back by a day: one gap, not a day */
    test_rec.pace_last = ngx_current_msec + 86400000;
    CHECK(claim(1000, &wait) == NGX_HTTP_CACHE_TURBO_CRAWL_WAIT
          && wait == 1000, "a clock that went back stops the crawl");

    /* the next try, one gap later, goes: the unusable time was replaced */
    ngx_current_msec += 1000;
    CHECK(claim(1000, &wait) == NGX_HTTP_CACHE_TURBO_CRAWL_GO,
          "a time in the far future stops every retry");

    /* the millisecond counter wraps between two requests */
    test_rec.pace_last = (ngx_msec_t) -100;
    ngx_current_msec = 100;
    CHECK(claim(1000, &wait) == NGX_HTTP_CACHE_TURBO_CRAWL_WAIT && wait == 800,
          "wrong gap across a counter wrap");
    ngx_current_msec = 900;
    CHECK(claim(1000, &wait) == NGX_HTTP_CACHE_TURBO_CRAWL_GO,
          "refused after the full gap across a counter wrap");
    teardown();
}


/* ---- negative --------------------------------------------------------- */

/* Reload during a crawl: the old worker sends nothing once the new cycle has
 * committed, and the new worker's first request still waits for the gap of
 * the old worker's last one. */
static void
test_reload_keeps_the_rate(void)
{
    ngx_uint_t  i, old;

    setup("reload_keeps_the_rate", 5, 2, 3);
    beat();
    run_until(5000 + 1200);
    CHECK(nstarts == 3, "setup: three requests before the reload");
    old = nstarts;

    /* init_module of the new cycle */
    test_rec.generation++;
    run_until(ngx_current_msec + 1000);
    CHECK(nstarts == old, "a superseded worker sent a request");
    for (i = 0; i < 5; i++) {
        CHECK(units[i].crawl == NULL, "a superseded crawl goes on");
    }
    CHECK(test_rec.pace_last == 6000, "the shared time was changed");
    teardown();

    /* the new worker, on the same record, 200 ms after the last request */
    setup("reload_new_worker", 5, 1000, 1);
    test_rec.pace_last = 4800;
    test_rec.pace_gap = 500;
    beat();
    run_until(5000 + 2000);
    CHECK(nstarts == 10, "the new worker did not crawl everything");
    CHECK(starts[0].at == 5300, "the first request came inside the old gap");
    teardown();
}


static void
test_exiting_sends_nothing(void)
{
    ngx_uint_t  i;

    setup("exiting_sends_nothing", 5, 2, 3);
    beat();
    run_until(5000 + 700);
    CHECK(nstarts == 2, "setup: two requests before the exit");

    ngx_exiting = 1;
    run_until(5000 + 1100);
    CHECK(nstarts == 2, "an exiting worker sent a request");
    for (i = 0; i < 5; i++) {
        CHECK(units[i].crawl == NULL, "a crawl outlived the exit");
    }
    teardown();
}


/* ---- the mark of a page request --------------------------------------- */

static u_char  test_mark[] = "0123456789abcdef0123456789abcdef";


static void
test_mark_sent_with_pages_only(void)
{
    ngx_uint_t  i;

    setup("mark_sent_with_pages_only", 1, 100, 3);
    ngx_memcpy(ngx_http_cache_turbo_crawl_mark.data, test_mark,
               sizeof(test_mark) - 1);
    ngx_http_cache_turbo_crawl_mark.len = sizeof(test_mark) - 1;
    beat();
    run_until(5000 + 5000);
    CHECK(nstarts == 4, "setup: one sitemap and three pages");
    for (i = 0; i < nstarts; i++) {
        CHECK(starts[i].mark_len
              == (starts[i].collect ? 0 : sizeof(test_mark) - 1),
              "a sitemap request with a mark, or a page request without");
    }
    teardown();
}


/* A request with `before` other headers and then name: value. Returns
 * whether it counts as crawled; *left is the header count afterwards. */
static ngx_uint_t
mark_request(ngx_uint_t before, const char *name, const char *value,
    ngx_uint_t *left)
{
    ngx_uint_t           i, crawled;
    ngx_pool_t          *pool;
    ngx_table_elt_t     *h;
    ngx_http_request_t   r;

    pool = ngx_create_pool(4096, &test_log);
    ngx_memzero(&r, sizeof(r));
    r.pool = pool;
    if (pool == NULL
        || ngx_list_init(&r.headers_in.headers, pool, 4,
                         sizeof(ngx_table_elt_t)) != NGX_OK)
    {
        abort();
    }

    for (i = 0; i <= before; i++) {
        h = ngx_list_push(&r.headers_in.headers);
        if (h == NULL) {
            abort();
        }
        ngx_str_set(&h->key, "Host");
        ngx_str_set(&h->value, "warm.test");
    }
    h->key.data = (u_char *) name;
    h->key.len = ngx_strlen(name);
    h->value.data = (u_char *) value;
    h->value.len = ngx_strlen(value);

    CHECK(ngx_http_cache_turbo_crawled(&r) == 0, "crawled before the handler");
    CHECK(ngx_http_cache_turbo_crawl_mark_handler(&r) == NGX_DECLINED,
          "the handler ends the request");
    crawled = ngx_http_cache_turbo_crawled(&r);
    *left = r.headers_in.headers.part.nelts;

    ngx_destroy_pool(pool);

    return crawled;
}


static void
test_mark_handler(void)
{
    char         value[sizeof(test_mark)];
    ngx_uint_t   i, left;
    const char  *name = NGX_HTTP_CACHE_TURBO_WARM_MARK_HEADER;
    const char  *good = (const char *) test_mark;

    test_name = "mark_handler";
    ngx_memcpy(ngx_http_cache_turbo_crawl_mark.data, test_mark,
               sizeof(test_mark) - 1);
    ngx_http_cache_turbo_crawl_mark.len = sizeof(test_mark) - 1;

    CHECK(mark_request(2, name, good, &left) == 1, "own mark refused");
    CHECK(left == 2, "own mark still in the header list");
    CHECK(mark_request(0, "x-cache-turbo-warm-mark", good, &left) == 1,
          "the header name is case-sensitive");
    CHECK(left == 0, "the only header was not removed");

    for (i = 0; i < sizeof(test_mark) - 1; i++) {
        ngx_memcpy(value, test_mark, sizeof(test_mark));
        value[i] ^= 1;
        CHECK(mark_request(2, name, value, &left) == 0,
              "a mark with one wrong byte is accepted");
        CHECK(left == 2, "a wrong mark goes to the origin");
    }

    CHECK(mark_request(2, name, "", &left) == 0, "an empty mark is accepted");
    CHECK(mark_request(2, name, "0123456789abcdef0123456789abcde", &left) == 0,
          "a short mark is accepted");
    CHECK(mark_request(2, name, "0123456789abcdef0123456789abcdef0", &left)
          == 0, "a long mark is accepted");
    CHECK(mark_request(2, "X-Cache-Turbo-Warm-Marx", good, &left) == 0,
          "another header is taken for the mark");
    CHECK(left == 3, "another header was removed");
    CHECK(mark_request(4, name, good, &left) == 0 && left == 4,
          "a mark in a second list part: the crawler never sends that many");

    /* no crawler in this cycle: nothing matches, the header still goes */
    ngx_http_cache_turbo_crawl_mark.len = 0;
    CHECK(mark_request(2, name, good, &left) == 0 && left == 2,
          "an old mark is accepted or goes to the origin");
    CHECK(mark_request(2, name, "", &left) == 0, "empty equals no mark");
}


static void
test_short_non_gzip_body(void)
{
    u_char body[] = { 0x1f, ' ' };
    ngx_http_cache_turbo_fetch_pt handler;
    ngx_http_cache_turbo_fetch_result_t result;

    setup("short_non_gzip_body", 1, 10, 0);
    beat();
    handler = sites[0].handler;
    if (handler == NULL) {
        TEST_UNREACHED("sitemap fetch not started");
    }
    sites[0].handler = NULL;
    ngx_memzero(&result, sizeof(result));
    result.outcome = NGX_HTTP_CACHE_TURBO_FETCH_OK;
    result.body.data = body;
    result.body.len = sizeof(body);
    handler(&result, sites[0].data);
    CHECK(units[0].crawl == NULL, "short non-gzip body refused");
    CHECK(nstarts == 1, "short non-gzip body started no page fetch");
    teardown();
}


static void
test_nested_index_reuses_context(void)
{
    static const char index[] = "<sitemapindex><sitemap>"
        "<loc>http://warm.test/child.xml</loc></sitemap></sitemapindex>";
    size_t len = NGX_HTTP_CACHE_TURBO_CRAWL_PARSE_BATCH + 1;
    u_char *doc = malloc(len);
    ngx_http_cache_turbo_fetch_pt handler;
    ngx_http_cache_turbo_fetch_result_t result;
    ngx_http_cache_turbo_crawl_parse_t *parse;

    if (doc == NULL) {
        TEST_UNREACHED("index fixture allocation failed");
    }
    ngx_memcpy(doc, index, sizeof(index) - 1);
    ngx_memset(doc + sizeof(index) - 1, ' ', len - sizeof(index) + 1);
    setup("nested_index_reuses_context", 1, 10, 0);
    sites[0].latency = 1000;
    beat();
    handler = sites[0].handler;
    if (handler == NULL) {
        TEST_UNREACHED("root index fetch not started");
    }
    sites[0].handler = NULL;
    ngx_memzero(&result, sizeof(result));
    result.outcome = NGX_HTTP_CACHE_TURBO_FETCH_OK;
    result.body.data = doc;
    result.body.len = len;
    handler(&result, sites[0].data);
    CHECK(units[0].crawl != NULL, "root index crawl remains live");
    if (units[0].crawl == NULL) {
        free(doc);
        teardown();
        return;
    }
    parse = units[0].crawl->parse;
    CHECK(parse != NULL, "root index uses incremental context");
    run_posted_next();
    run_until(5100);
    handler = sites[0].handler;
    CHECK(handler != NULL && nstarts == 2, "child sitemap fetched");
    if (handler != NULL) {
        sites[0].handler = NULL;
        handler(&result, sites[0].data);
        CHECK(units[0].crawl != NULL && units[0].crawl->parse == parse,
              "child index reuses incremental context");
        run_posted_next();
    }
    free(doc);
    run_until(7000);
    CHECK(nstarts == 2, "nested index did not fetch its child");
    teardown();
}


static ngx_int_t
ordinary_sink(void *ctx, const u_char *url, size_t len)
{
    ngx_uint_t *count = ctx;

    (*count)++;
    return NGX_OK;
}


static void
test_ordinary_xml(void)
{
    static const struct {
        const char *doc;
        ngx_int_t rc;
        ngx_uint_t count;
    } cases[] = {
        { "<urlset/>", NGX_HTTP_CACHE_TURBO_SITEMAP_OK, 0 },
        { "<sitemapindex></sitemapindex>", NGX_HTTP_CACHE_TURBO_SITEMAP_OK, 0 },
        { "<urlset><extension>ignored</extension><url><metadata><nested/></metadata>"
          "<loc>http://warm.test/p</loc></url></urlset>",
          NGX_HTTP_CACHE_TURBO_SITEMAP_OK, 1 },
        { "<urlset><url><loc/></url></urlset>",
          NGX_HTTP_CACHE_TURBO_SITEMAP_OK, 0 },
        { "<urlset></urlset><urlset/>", NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED, 0 },
        { "<urlset><url></urlset>", NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED, 0 },
        { "<other/>", NGX_HTTP_CACHE_TURBO_SITEMAP_ROOT, 0 },
        { "<![CDATA[text]]><urlset/>", NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED, 0 },
        { "</urlset>", NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED, 0 },
        { "<urlset><foo><bar><baz>text</baz></bar></foo></urlset>",
          NGX_HTTP_CACHE_TURBO_SITEMAP_OK, 0 },
        { "<urlset><url><foo>text</foo></url></urlset>",
          NGX_HTTP_CACHE_TURBO_SITEMAP_OK, 0 },
        { "<urlset>", NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED, 0 },
        { "\n<urlset/>", NGX_HTTP_CACHE_TURBO_SITEMAP_OK, 0 },
        { "\n<urlset>", NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED, 0 }
    };
    ngx_uint_t i, count;
    ngx_str_t host = ngx_string("warm.test");
    ngx_int_t rc;
    ngx_http_cache_turbo_sitemap_res_t res;

    test_name = "ordinary_xml";
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        count = 0;
        rc = ngx_http_cache_turbo_sitemap_parse((const u_char *) cases[i].doc,
                                               strlen(cases[i].doc), &host,
                                               ordinary_sink, &count, &res);
        CHECK(rc == cases[i].rc, "ordinary XML result");
        CHECK(count == cases[i].count, "ordinary XML URL count");
    }
}


int
main(void)
{
    test_log.log_level = NGX_LOG_NOTICE;
    test_cycle.log = &test_log;
    ngx_cycle = &test_cycle;
    ngx_pagesize = (ngx_uint_t) getpagesize();

    test_many_share_one_rate();
    test_one_keeps_its_rate();
    test_lowest_rate_counts();
    test_slow_page_holds_only_its_sitemap();
    test_gap_rounds_up();
    test_claim_clock();
    test_reload_keeps_the_rate();
    test_exiting_sends_nothing();
    test_mark_sent_with_pages_only();
    test_mark_handler();
    test_ordinary_xml();
    test_short_non_gzip_body();
    test_nested_index_reuses_context();
    test_sitemap_delivery("sitemap_small_inline", 4, 0, TEST_SITEMAP_COMPLETE);
    test_sitemap_delivery("sitemap_large_yields", 4096, 1, TEST_SITEMAP_COMPLETE);
    test_sitemap_delivery("sitemap_large_alloc_fail", 4096, 1,
                          TEST_SITEMAP_ALLOC_FAIL);
    test_sitemap_delivery("sitemap_parse_context_alloc_fail", 4096, 1,
                          TEST_SITEMAP_PARSE_CONTEXT_FAIL);
    test_sitemap_delivery("sitemap_large_exiting", 4096, 1, TEST_SITEMAP_EXITING);
    test_sitemap_delivery("sitemap_large_superseded", 4096, 1,
                          TEST_SITEMAP_SUPERSEDE);
#if (NGX_HTTP_CACHE_TURBO_GUNZIP)
    test_real_gzip_sitemap(0);
    test_real_gzip_sitemap(1);
    test_sitemap_delivery("sitemap_gzip_index_yields", 4096, 1,
                          TEST_SITEMAP_GZIP_INDEX);
#endif

    if (failures != 0) {
        (void) fprintf(stderr, "test_crawl_pace: %d of %d checks FAILED\n",
                       failures, checks);
        return 1;
    }

    (void) printf("test_crawl_pace: %d checks passed\n", checks);
    return 0;
}
