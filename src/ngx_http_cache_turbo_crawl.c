/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Warm crawl scheduler (WARM-SITEMAP, row WS-SCHEDULER); the contract is in
 * ngx_http_cache_turbo_crawl.h.
 *
 * Election: one lease record in a private 8-page shm zone. Its mutex is the
 * slab pool's own, held only for plain field updates (never I/O, logging or
 * allocation). A worker that dies holding it is covered by the master's
 * ngx_unlock_mutexes(), so a crash cannot wedge the lock; the dead owner's
 * lease then expires after LEASE_TTL and a follower takes it over.
 *
 * Lifetime: the crawler, its units and their events live on cycle->pool
 * (process lifetime); each crawl has its own pool, freed only by
 * ngx_http_cache_turbo_crawl_end(), which never runs while a fetch or a
 * path-form read of that crawl is in flight (the fetch handler or the read
 * completion runs exactly once and ends it or goes on).
 */

#include "ngx_http_cache_turbo_module.h"
#include "ngx_http_cache_turbo_internal.h"
#include "ngx_http_cache_turbo_sitemap.h"
#ifndef NGX_HTTP_CACHE_TURBO_GUNZIP
#error "ngx_http_cache_turbo_sitemap.h not included"
#endif
#include "ngx_http_cache_turbo_fetch.h"
#include "ngx_http_cache_turbo_crawl.h"

/* Same per-file default-hidden visibility as ngx_http_cache_turbo_swr.c. */
#pragma GCC visibility push(hidden)


/* ngx_http_cache_turbo_crawl_lease_step() results */
#define NGX_HTTP_CACHE_TURBO_CRAWL_SUPERSEDED  0  /* an older cycle: stop */
#define NGX_HTTP_CACHE_TURBO_CRAWL_FOLLOWER    1  /* another worker owns it */
#define NGX_HTTP_CACHE_TURBO_CRAWL_OWNER       2  /* renewed */
#define NGX_HTTP_CACHE_TURBO_CRAWL_OWNER_NEW   3  /* taken just now */

/* ngx_http_cache_turbo_crawl_claim() results */
#define NGX_HTTP_CACHE_TURBO_CRAWL_GO          0  /* start one request now */
#define NGX_HTTP_CACHE_TURBO_CRAWL_WAIT        1  /* too soon: ask again */
#define NGX_HTTP_CACHE_TURBO_CRAWL_LOST        2  /* no longer the owner */

/* Timers compare as a signed ngx_msec_int_t: keep an interval timer within
 * 32 bits on every platform (an interval longer than ~24.8 days re-crawls
 * every ~24.8 days). */
#define NGX_HTTP_CACHE_TURBO_CRAWL_INTERVAL_MAX                                \
    ((time_t) (NGX_MAX_INT32_VALUE / 1000))


/* The crawler's mark: 128 random bits, sent as hex. */
#define NGX_HTTP_CACHE_TURBO_CRAWL_MARK_BYTES  16
#define NGX_HTTP_CACHE_TURBO_CRAWL_MARK_LEN                                    \
    (2 * NGX_HTTP_CACHE_TURBO_CRAWL_MARK_BYTES)

/* Ordinary sitemaps above one scan batch yield between batches. */
#define NGX_HTTP_CACHE_TURBO_CRAWL_PARSE_BATCH  (128 * 1024)


/* The shared lease record, slab-allocated once per fresh mapping. */
typedef struct {
    ngx_uint_t                generation;  /* committed cycle; bumped in
                                            * init_module */
    ngx_pid_t                 owner;       /* 0 = free */
    ngx_uint_t                owner_gen;   /* generation of the owner */
    time_t                    expires;     /* renewed by every beat */
    ngx_uint_t                start_gen;   /* generation whose start crawl
                                            * has begun */
    ngx_msec_t                pace_last;   /* when the last request of any
                                            * crawl was allowed to start */
    ngx_msec_t                pace_gap;    /* gap it was allowed with; 0 =
                                            * no request yet */
    u_char                    mark[NGX_HTTP_CACHE_TURBO_CRAWL_MARK_LEN];
                                           /* hex; written once, before the
                                            * mapping is live */
    ngx_http_cache_turbo_crawl_stats_t  stats;
} ngx_http_cache_turbo_crawl_sh_t;


/* Cycle-local zone ctx (cf->pool, shm_zone->data). Workers fork after
 * init_module, so they inherit this cycle's generation. */
typedef struct {
    ngx_http_cache_turbo_crawl_sh_t  *rec;    /* the shared record */
    ngx_slab_pool_t                  *slab;
    ngx_uint_t                        generation;
} ngx_http_cache_turbo_crawl_zone_t;


typedef struct ngx_http_cache_turbo_crawl_s  ngx_http_cache_turbo_crawl_t;
typedef struct ngx_http_cache_turbo_crawl_parse_s
    ngx_http_cache_turbo_crawl_parse_t;

typedef struct {
    ngx_http_core_srv_conf_t             *cscf;
    ngx_http_cache_turbo_loc_conf_t      *lcf;   /* rate, interval, max, dir */
    ngx_http_cache_turbo_warm_sitemap_t  *sm;
    ngx_str_t                            *hosts;  /* allowed <loc> hosts:
                                                   * &sm->host (URL form)
                                                   * or every literal
                                                   * server_name of the
                                                   * block (path form,
                                                   * scf->warm_names; never
                                                   * one an earlier server
                                                   * on its listener owns) */
    ngx_uint_t                            nhosts;
    size_t                                host_max;  /* longest of hosts */
    ngx_str_t                             sitemap_host;  /* Host value of the
                                                          * sitemap fetch */
    ngx_event_t                           timer; /* start/interval crawl */
    const char                           *reason;  /* of the armed timer */
    ngx_http_cache_turbo_crawl_t         *crawl;   /* NULL = idle */
#if (NGX_THREADS)
    ngx_thread_pool_t                    *tp;  /* path form: the declaring
                                                * block's aio threads pool;
                                                * NULL = read in the event
                                                * loop */
#endif
} ngx_http_cache_turbo_crawl_unit_t;


/* One queued <loc>: a page (urlset) or a child sitemap (index). uri is a
 * crawl-pool copy that starts with '/'; port 0 = none in the URL; host is
 * the configured allowed host the <loc> matched (its Host value). */
typedef struct {
    ngx_str_t                             uri;
    const ngx_str_t                      *host;
    in_port_t                             port;
    unsigned                              https:1;
} ngx_http_cache_turbo_crawl_url_t;


/* One crawl of one unit, on its own pool. */
struct ngx_http_cache_turbo_crawl_s {
    ngx_pool_t                           *pool;
    ngx_http_cache_turbo_crawl_unit_t    *unit;
    ngx_event_t                           read;   /* posted: the first step
                                                   * of a path form */
    ngx_http_cache_turbo_crawl_parse_t   *parse;  /* reused for large docs */
    ngx_queue_t                           turn;   /* in crawler->turns while
                                                   * waiting is set */
    ngx_msec_t                            started;
    ngx_int_t                             budget;  /* warm_max left */
    ngx_array_t                           children;  /* of crawl_url_t */
    ngx_array_t                           pages;     /* of crawl_url_t */
    ngx_uint_t                            next_child;
    ngx_uint_t                            next_page;
    ngx_str_t                             doc;   /* sitemap being fetched,
                                                  * for logs */
    u_char                               *host;  /* Host buffer: longest
                                                  * unit host plus
                                                  * ":65535" */
    const ngx_http_cache_turbo_sitemap_res_t  *res;  /* during a parse */
    ngx_uint_t                            sitemaps;
    ngx_uint_t                            fetched;
    ngx_uint_t                            fresh;
    ngx_uint_t                            failed;
    ngx_uint_t                            dropped_cap;
    ngx_uint_t                            dropped_doc;
    const char                           *result;   /* set with stop */
    unsigned                              fetching:1;
    unsigned                              reading:1;  /* a path-form read
                                                       * task in flight */
    unsigned                              waiting:1;  /* for its turn to send
                                                       * a request */
    unsigned                              stop:1;
    unsigned                              source_done:1;
    unsigned                              in_child:1;  /* parsing a child */
};


/* One path-form read, filled on the loop and then by crawl_read_io() in a
 * pool thread (or inline). The thread touches only this struct, rel and
 * buf: never the crawl, a pool or a log (the completion logs and acts).
 * Posted, the thread mallocs buf at the file's size + 1 and a crawl-pool
 * cleanup registered before the post frees it: the loop never touches buf
 * while the crawl is reading, and the pool is never destroyed then. */
typedef struct {
    ngx_http_cache_turbo_crawl_t         *crawl;  /* loop side only */
    const u_char                         *dir;    /* warm_dir (conf) */
    u_char                               *rel;    /* private copy: the open
                                                   * walk writes into it */
    ngx_pool_t                           *pool;   /* inline only: buf is
                                                   * allocated after fstat;
                                                   * NULL while posted */
    u_char                               *buf;    /* size + 1; posted: a
                                                   * malloc the cleanup
                                                   * frees, else the pool's */
    size_t                                len;    /* bytes read */
    ngx_msec_t                            started; /* posted at (loop only) */
    const char                           *why;    /* NULL = read; static */
    ngx_err_t                             err;
    unsigned                              nomem:1;
} ngx_http_cache_turbo_crawl_read_t;


struct ngx_http_cache_turbo_crawl_parse_s {
    ngx_event_t                          event;
    ngx_http_cache_turbo_sitemap_ctx_t   scan;
    ngx_http_cache_turbo_sitemap_res_t   res;
    u_char                              *buf;   /* owned by crawl pool */
    ngx_http_cache_turbo_crawl_read_t    *read;  /* file buffer stays here */
};


typedef struct {
    ngx_http_cache_turbo_crawl_zone_t    *zone;
    ngx_event_t                           beat;
    ngx_event_t                           pace;   /* the next request */
    ngx_queue_t                           turns;  /* crawls with a request to
                                                   * send, first come first
                                                   * served */
    ngx_uint_t                            nunits;
    ngx_http_cache_turbo_crawl_unit_t    *units;
    unsigned                              owner:1;
} ngx_http_cache_turbo_crawler_t;


static ngx_int_t ngx_http_cache_turbo_crawl_init_zone(ngx_shm_zone_t *shm_zone,
    void *data);
static void ngx_http_cache_turbo_crawl_end(ngx_http_cache_turbo_crawl_t *crawl,
    const char *result);
static void ngx_http_cache_turbo_crawl_stop_all(
    ngx_http_cache_turbo_crawler_t *crawler, const char *result);
static void ngx_http_cache_turbo_crawl_parsed(
    ngx_http_cache_turbo_crawl_t *crawl, ngx_int_t rc);


/* The private zone tag: its address, never a value. */
static ngx_uint_t                       ngx_http_cache_turbo_crawl_tag;

/* This worker's crawler (NULL in the master, helpers and a worker without
 * units). Also keeps the cycle->pool objects reachable for LSan. */
static ngx_http_cache_turbo_crawler_t  *ngx_http_cache_turbo_crawler;

/* The mark of this cycle: copied from the zone by the master at init_module,
 * inherited by its workers. len 0 = no crawler, so no request matches. */
static u_char     ngx_http_cache_turbo_crawl_mark_buf[
                      NGX_HTTP_CACHE_TURBO_CRAWL_MARK_LEN];
static ngx_str_t  ngx_http_cache_turbo_crawl_mark = {
    0, ngx_http_cache_turbo_crawl_mark_buf
};


static ngx_uint_t
ngx_http_cache_turbo_crawl_exiting(void)
{
    /* ngx_quit is cleared once ngx_exiting is set: check all three. */
    return ngx_exiting || ngx_quit || ngx_terminate;
}


static ngx_uint_t
ngx_http_cache_turbo_crawl_units_count(ngx_http_core_main_conf_t *cmcf)
{
    ngx_uint_t                        i, n;
    ngx_http_core_srv_conf_t        **cscfp;
    ngx_http_cache_turbo_srv_conf_t  *scf;

    n = 0;
    cscfp = cmcf->servers.elts;
    for (i = 0; i < cmcf->servers.nelts; i++) {
        scf = cscfp[i]->ctx->srv_conf[ngx_http_cache_turbo_module.ctx_index];
        if (scf != NULL && scf->warm_units != NULL) {
            n += scf->warm_units->nelts;
        }
    }

    return n;
}


static ngx_shm_zone_t *
ngx_http_cache_turbo_crawl_zone_find(const volatile ngx_cycle_t *cycle)
{
    ngx_uint_t                       i;
    const volatile ngx_list_part_t  *part;
    ngx_shm_zone_t                  *shm_zone;

    part = &cycle->shared_memory.part;
    shm_zone = part->elts;
    for (i = 0; /* void */ ; i++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            shm_zone = part->elts;
            i = 0;
        }
        if (shm_zone[i].tag == &ngx_http_cache_turbo_crawl_tag
            && shm_zone[i].data != NULL)
        {
            return &shm_zone[i];
        }
    }

    return NULL;
}


void
ngx_http_cache_turbo_crawl_stats(const volatile ngx_cycle_t *cycle,
    ngx_http_cache_turbo_crawl_stats_t *stats)
{
    ngx_shm_zone_t                     *shm_zone;
    ngx_http_cache_turbo_crawl_zone_t  *ctx;

    shm_zone = ngx_http_cache_turbo_crawl_zone_find(cycle);
    if (shm_zone == NULL) {
        ngx_memzero(stats, sizeof(*stats));
        return;
    }

    ctx = shm_zone->data;
    ngx_shmtx_lock(&ctx->slab->mutex);
    *stats = ctx->rec->stats;
    ngx_shmtx_unlock(&ctx->slab->mutex);
}


/* Postconfiguration: add the lease zone only when a warm unit exists. The
 * core itself rejects a user zone of the same name ("already declared for
 * a different use"). */
ngx_int_t
ngx_http_cache_turbo_crawl_conf_init(ngx_conf_t *cf)
{
    static ngx_str_t  name =
        ngx_string(NGX_HTTP_CACHE_TURBO_WARM_CRAWL_ZONE_NAME);

    ngx_shm_zone_t                     *shm_zone;
    ngx_http_core_main_conf_t          *cmcf;
    ngx_http_cache_turbo_crawl_zone_t  *ctx;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    if (ngx_http_cache_turbo_crawl_units_count(cmcf) == 0) {
        return NGX_OK;
    }

    ctx = ngx_pcalloc(cf->pool, sizeof(ngx_http_cache_turbo_crawl_zone_t));
    if (ctx == NULL) {
        return NGX_ERROR;
    }

    shm_zone = ngx_shared_memory_add(cf, &name,
                   NGX_HTTP_CACHE_TURBO_WARM_CRAWL_ZONE_PAGES * ngx_pagesize,
                   &ngx_http_cache_turbo_crawl_tag);
    if (shm_zone == NULL) {
        return NGX_ERROR;
    }

    shm_zone->init = ngx_http_cache_turbo_crawl_init_zone;
    shm_zone->data = ctx;

    return NGX_OK;
}


/* A reused mapping is live (the running workers use it): copy the pointers
 * and publish nothing; the generation moves only at init_module. A fresh
 * mapping is not live yet, so zeroing the record is safe. */
static ngx_int_t
ngx_http_cache_turbo_crawl_init_zone(ngx_shm_zone_t *shm_zone, void *data)
{
    ngx_http_cache_turbo_crawl_zone_t  *octx = data;
    ngx_http_cache_turbo_crawl_zone_t  *ctx;
    ngx_slab_pool_t                    *shpool;
    u_char                              bytes[
                                     NGX_HTTP_CACHE_TURBO_CRAWL_MARK_BYTES];

    ctx = shm_zone->data;

    if (octx != NULL) {
        ctx->rec = octx->rec;
        ctx->slab = octx->slab;
        return NGX_OK;
    }

    /* A mapping that outlives its cycle always comes with the old zone
     * data (octx above); shm.exists is only set by non-mmap allocators. */
    shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;
    ctx->slab = shpool;

    ctx->rec = ngx_slab_calloc(shpool, sizeof(ngx_http_cache_turbo_crawl_sh_t));
    if (ctx->rec == NULL) {
        return NGX_ERROR;
    }

    if (getentropy(bytes, sizeof(bytes)) != 0) {
        ngx_log_error(NGX_LOG_EMERG, shm_zone->shm.log, ngx_errno,
                      "cache_turbo: getentropy() failed");
        return NGX_ERROR;
    }
    (void) ngx_hex_dump(ctx->rec->mark, bytes, sizeof(bytes));

    shpool->data = ctx->rec;

    return NGX_OK;
}


/* init_module runs after the last step that can abort a new cycle (listen
 * bind included), so it is the reload commit point: bumping here makes the
 * old workers SUPERSEDED only when the new cycle really replaces them. An
 * aborted reload leaves the generation, and the running crawler, alone. */
static ngx_int_t
ngx_http_cache_turbo_crawl_init_module(ngx_cycle_t *cycle)
{
    ngx_shm_zone_t                     *shm_zone;
    ngx_http_cache_turbo_crawl_zone_t  *ctx;

    ngx_http_cache_turbo_crawl_mark.len = 0;

    shm_zone = ngx_http_cache_turbo_crawl_zone_find(cycle);
    if (shm_zone == NULL) {
        return NGX_OK;
    }

    ctx = shm_zone->data;

    ngx_memcpy(ngx_http_cache_turbo_crawl_mark.data, ctx->rec->mark,
               NGX_HTTP_CACHE_TURBO_CRAWL_MARK_LEN);
    ngx_http_cache_turbo_crawl_mark.len = NGX_HTTP_CACHE_TURBO_CRAWL_MARK_LEN;

    ngx_shmtx_lock(&ctx->slab->mutex);
    ctx->generation = ++ctx->rec->generation;
    ngx_shmtx_unlock(&ctx->slab->mutex);

    return NGX_OK;
}


ngx_int_t
ngx_http_cache_turbo_init_module(ngx_cycle_t *cycle)
{
    if (ngx_http_cache_turbo_shm_init_module(cycle) != NGX_OK) {
        return NGX_ERROR;
    }

    return ngx_http_cache_turbo_crawl_init_module(cycle);
}


/* A pool cleanup with this handler marks a crawled request. The pool, unlike
 * the module ctx, survives an internal redirect. */
static void
ngx_http_cache_turbo_crawled_note(void *data)
{
    (void) data;
}


/* Only the last header is looked at: the crawler sends its mark there, and
 * taking the last element off the list moves no other header. The name alone
 * is enough to remove it, so that a request sent by a worker of an earlier
 * cycle does not carry that cycle's mark to the origin. */
ngx_int_t
ngx_http_cache_turbo_crawl_mark_handler(ngx_http_request_t *r)
{
    static const u_char  name[] = NGX_HTTP_CACHE_TURBO_WARM_MARK_HEADER;

    u_char               diff;
    ngx_uint_t           i;
    ngx_list_t          *headers;
    ngx_table_elt_t     *h;
    ngx_pool_cleanup_t  *c;

    headers = &r->headers_in.headers;

    if (headers->last != &headers->part || headers->part.nelts == 0) {
        return NGX_DECLINED;
    }

    h = (ngx_table_elt_t *) headers->part.elts + headers->part.nelts - 1;

    if (h->key.len != sizeof(name) - 1
        || ngx_strncasecmp(h->key.data, (u_char *) name, sizeof(name) - 1)
           != 0)
    {
        return NGX_DECLINED;
    }

    headers->part.nelts--;

    if (ngx_http_cache_turbo_crawl_mark.len == 0
        || h->value.len != ngx_http_cache_turbo_crawl_mark.len)
    {
        return NGX_DECLINED;
    }

    /* no early exit: the time taken tells nothing about the value */
    diff = 0;
    for (i = 0; i < h->value.len; i++) {
        diff |= h->value.data[i] ^ ngx_http_cache_turbo_crawl_mark.data[i];
    }

    if (diff != 0) {
        return NGX_DECLINED;
    }

    c = ngx_pool_cleanup_add(r->pool, 0);
    if (c == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    c->handler = ngx_http_cache_turbo_crawled_note;

    return NGX_DECLINED;
}


ngx_uint_t
ngx_http_cache_turbo_crawled(ngx_http_request_t *r)
{
    ngx_pool_cleanup_t  *c;

    for (c = r->pool->cleanup; c != NULL; c = c->next) {
        if (c->handler == ngx_http_cache_turbo_crawled_note) {
            return 1;
        }
    }

    return 0;
}


/* One heartbeat's lease decision. *start is set when this owner must run
 * the generation's start crawl; the start is marked when it BEGINS, so a
 * generation gets at most one. *prev is the live-expired owner taken over
 * from (0 = none). */
static ngx_uint_t
ngx_http_cache_turbo_crawl_lease_step(ngx_http_cache_turbo_crawl_zone_t *zone,
    ngx_uint_t *start, ngx_pid_t *prev)
{
    time_t                            now;
    ngx_uint_t                        gen, rc;
    ngx_http_cache_turbo_crawl_sh_t  *sh;

    sh = zone->rec;
    gen = zone->generation;
    now = ngx_time();
    *start = 0;
    *prev = 0;

    ngx_shmtx_lock(&zone->slab->mutex);

    if (gen != sh->generation) {
        rc = NGX_HTTP_CACHE_TURBO_CRAWL_SUPERSEDED;

    } else if (sh->owner == ngx_pid && sh->owner_gen == gen) {
        sh->expires = now + NGX_HTTP_CACHE_TURBO_WARM_CRAWL_LEASE_TTL;
        rc = NGX_HTTP_CACHE_TURBO_CRAWL_OWNER;

    } else if (sh->owner == 0 || sh->owner_gen != gen || sh->expires < now) {
        if (sh->owner != 0 && sh->owner_gen == gen) {
            *prev = sh->owner;
        }
        sh->owner = ngx_pid;
        sh->owner_gen = gen;
        sh->expires = now + NGX_HTTP_CACHE_TURBO_WARM_CRAWL_LEASE_TTL;
        rc = NGX_HTTP_CACHE_TURBO_CRAWL_OWNER_NEW;

    } else {
        rc = NGX_HTTP_CACHE_TURBO_CRAWL_FOLLOWER;
    }

    if (rc >= NGX_HTTP_CACHE_TURBO_CRAWL_OWNER && sh->start_gen != gen) {
        sh->start_gen = gen;
        *start = 1;
    }

    ngx_shmtx_unlock(&zone->slab->mutex);

    return rc;
}


/* Before every request of any crawl: may it start now? One record for all
 * sitemaps, so they share one rate, also with the workers of the cycle
 * before a reload. Ownership is judged under the same lock: once a new cycle
 * has committed, no old worker gets a request in. gap is the longest gap
 * among the running crawls; the gap of the previous request still counts, so
 * a faster crawl cannot cut it short. *wait is set for WAIT. */
static ngx_uint_t
ngx_http_cache_turbo_crawl_claim(ngx_http_cache_turbo_crawl_zone_t *zone,
    ngx_msec_t gap, ngx_msec_t *wait)
{
    ngx_uint_t                        rc;
    ngx_msec_t                        need;
    ngx_msec_int_t                    left;
    ngx_http_cache_turbo_crawl_sh_t  *sh;

    sh = zone->rec;
    *wait = 0;

    /* the cached time can be older than this loop iteration's work */
    ngx_time_update();

    ngx_shmtx_lock(&zone->slab->mutex);

    if (sh->owner != ngx_pid
        || sh->owner_gen != zone->generation
        || sh->generation != zone->generation)
    {
        rc = NGX_HTTP_CACHE_TURBO_CRAWL_LOST;
        goto done;
    }

    if (sh->pace_gap != 0) {
        need = ngx_max(gap, sh->pace_gap);
        left = (ngx_msec_int_t) (sh->pace_last + need - ngx_current_msec);

        if (left > (ngx_msec_int_t) need) {
            /* the stored time is unusable (the clock went back): wait one
             * gap from now */
            sh->pace_last = ngx_current_msec;
            left = (ngx_msec_int_t) need;
        }

        if (left > 0) {
            *wait = (ngx_msec_t) left;
            rc = NGX_HTTP_CACHE_TURBO_CRAWL_WAIT;
            goto done;
        }
    }

    sh->pace_last = ngx_current_msec;
    sh->pace_gap = gap;
    rc = NGX_HTTP_CACHE_TURBO_CRAWL_GO;

done:

    ngx_shmtx_unlock(&zone->slab->mutex);

    return rc;
}


/* Locked read: still this generation's owner? */
static ngx_uint_t
ngx_http_cache_turbo_crawl_lease_check(ngx_http_cache_turbo_crawl_zone_t *zone)
{
    ngx_uint_t                        ok;
    ngx_http_cache_turbo_crawl_sh_t  *sh;

    sh = zone->rec;

    ngx_shmtx_lock(&zone->slab->mutex);
    ok = sh->owner == ngx_pid
         && sh->owner_gen == zone->generation
         && sh->generation == zone->generation;
    ngx_shmtx_unlock(&zone->slab->mutex);

    return ok;
}


/* An exiting owner frees the lease, so a successor needs no TTL wait. */
static void
ngx_http_cache_turbo_crawl_lease_release(ngx_http_cache_turbo_crawl_zone_t *zone)
{
    ngx_shmtx_lock(&zone->slab->mutex);
    if (zone->rec->owner == ngx_pid) {
        zone->rec->owner = 0;
    }
    ngx_shmtx_unlock(&zone->slab->mutex);
}


static ngx_msec_t
ngx_http_cache_turbo_crawl_interval_msec(ngx_http_cache_turbo_crawl_unit_t *unit)
{
    time_t  t;

    t = unit->lcf->warm_interval;
    if (t > NGX_HTTP_CACHE_TURBO_CRAWL_INTERVAL_MAX) {
        t = NGX_HTTP_CACHE_TURBO_CRAWL_INTERVAL_MAX;
    }

    return (ngx_msec_t) t * 1000;
}


/* Arm the unit's next interval crawl (none for interval 0, an exiting
 * worker or a worker that no longer owns the lease). */
static void
ngx_http_cache_turbo_crawl_rearm(ngx_http_cache_turbo_crawl_unit_t *unit,
    const char *reason)
{
    if (unit->lcf->warm_interval <= 0
        || ngx_http_cache_turbo_crawl_exiting()
        || ngx_http_cache_turbo_crawler == NULL
        || !ngx_http_cache_turbo_crawler->owner
        || unit->timer.timer_set || unit->timer.posted)
    {
        return;
    }

    unit->reason = reason;
    ngx_add_timer(&unit->timer, ngx_http_cache_turbo_crawl_interval_msec(unit));
}


static const char *
ngx_http_cache_turbo_crawl_refusal(ngx_int_t rc)
{
    switch (rc) {
    case NGX_HTTP_CACHE_TURBO_SITEMAP_TOO_LARGE:
        return "TOO_LARGE";
    case NGX_HTTP_CACHE_TURBO_SITEMAP_DTD:
        return "DTD";
    case NGX_HTTP_CACHE_TURBO_SITEMAP_ROOT:
        return "ROOT";
    case NGX_HTTP_CACHE_TURBO_SITEMAP_GZ_TOO_LARGE:
        return "GZIP_TOO_LARGE";
    case NGX_HTTP_CACHE_TURBO_SITEMAP_GZ_BAD:
        return "GZIP_CORRUPT";
    case NGX_HTTP_CACHE_TURBO_SITEMAP_GZ_NO_ZLIB:
        return "GZIP_NO_ZLIB";
    default:
        return "MALFORMED";
    }
}


/* The scheme prefix of an extractor-kept <loc>: its length (and *https),
 * or 0 for any other scheme. */
static size_t
ngx_http_cache_turbo_crawl_url_scheme(const u_char *url, size_t len,
    ngx_uint_t *https)
{
    if (len >= sizeof("https://") - 1
        && ngx_strncasecmp((u_char *) url, (u_char *) "https://",
                           sizeof("https://") - 1) == 0)
    {
        *https = 1;
        return sizeof("https://") - 1;
    }

    if (len >= sizeof("http://") - 1
        && ngx_strncasecmp((u_char *) url, (u_char *) "http://",
                           sizeof("http://") - 1) == 0)
    {
        *https = 0;
        return sizeof("http://") - 1;
    }

    return 0;
}


/* The authority [a, p) as host[:port], host possibly a bracketed IPv6
 * literal. *host points into [a, p): the host, brackets included. *port is
 * 0 without an explicit port. NGX_DECLINED for an empty host, a stray byte
 * after ']' or a port outside 1..65535. */
static ngx_int_t
ngx_http_cache_turbo_crawl_url_authority(u_char *a, u_char *p, ngx_str_t *host,
    in_port_t *port)
{
    u_char      *colon, *rb;
    size_t       n;
    ngx_int_t    v;

    if (a < p && *a == '[') {
        rb = ngx_strlchr(a, p, ']');
        if (rb == NULL) {
            return NGX_DECLINED;
        }
        colon = rb + 1;
        if (colon == p) {
            colon = NULL;

        } else if (*colon != ':') {
            return NGX_DECLINED;
        }

    } else {
        colon = ngx_strlchr(a, p, ':');
    }

    if ((colon != NULL ? colon : p) == a) {
        return NGX_DECLINED;   /* empty host */
    }

    host->data = a;
    host->len = (size_t) ((colon != NULL ? colon : p) - a);

    *port = 0;

    if (colon != NULL) {
        n = (size_t) (p - colon - 1);
        if (n < 1 || n > 5) {
            return NGX_DECLINED;
        }
        v = ngx_atoi(colon + 1, n);
        if (v < 1 || v > 65535) {
            return NGX_DECLINED;
        }
        *port = (in_port_t) v;
    }

    return NGX_OK;
}


/* Pure split of an extractor-kept <loc> (scheme http/https, authority
 * host[:port] ending at '/', '?' or '#'). *uri points into url: the path
 * and query up to a '#' (the fragment is dropped), possibly empty or
 * starting with '?'; the caller adds the leading '/'. The host must equal
 * one of the allowed ones (*matched on OK), ASCII case-insensitive, a
 * bracketed IPv6 literal as a whole and the port ignored, exactly as the
 * extractor's host rule: a regressed extractor then cannot turn a foreign
 * <loc> into a fetch of its path on this vhost. NGX_DECLINED for anything
 * else. */
static ngx_int_t
ngx_http_cache_turbo_crawl_url_split(const u_char *url, size_t len,
    const ngx_str_t *allowed, ngx_uint_t nallowed, const ngx_str_t **matched,
    ngx_str_t *uri, in_port_t *port, ngx_uint_t *https)
{
    u_char      *p, *a, *last, *hash;
    size_t       skip;
    ngx_str_t    host;
    ngx_uint_t   i;

    skip = ngx_http_cache_turbo_crawl_url_scheme(url, len, https);
    if (skip == 0) {
        return NGX_DECLINED;
    }

    p = (u_char *) url + skip;
    last = (u_char *) url + len;

    a = p;
    while (p < last && *p != '/' && *p != '?' && *p != '#') {
        p++;
    }

    if (ngx_http_cache_turbo_crawl_url_authority(a, p, &host, port)
        != NGX_OK)
    {
        return NGX_DECLINED;
    }

    for (i = 0; i < nallowed; i++) {
        if (allowed[i].len != 0 && host.len == allowed[i].len
            && ngx_strncasecmp(host.data, allowed[i].data, host.len) == 0)
        {
            break;
        }
    }

    if (i == nallowed) {
        return NGX_DECLINED;
    }

    *matched = &allowed[i];

    hash = ngx_strlchr(p, last, '#');
    uri->data = p;
    uri->len = (size_t) (((hash != NULL) ? hash : last) - p);

    return NGX_OK;
}


/* The extractor's handler: queue a kept <loc> as a page (urlset root) or a
 * child sitemap (index root of the top sitemap). A page costs one warm_max
 * unit when queued, a child when fetched; at most budget children are
 * queued, so the crawl holds at most 2 * warm_max URIs. Over the budget the
 * <loc> is counted (dropped_cap) and the parse goes on, so the counts stay
 * complete. NGX_ERROR (out of memory) aborts the parse. */
static ngx_int_t
ngx_http_cache_turbo_crawl_loc(void *ctx, const u_char *url, size_t len)
{
    ngx_http_cache_turbo_crawl_t  *crawl = ctx;

    u_char                            *d;
    size_t                             slash;
    in_port_t                          port;
    ngx_str_t                          uri;
    ngx_uint_t                         https, child;
    const ngx_str_t                   *host;
    ngx_array_t                       *queue;
    ngx_http_cache_turbo_crawl_url_t  *u;

    child = (crawl->res->kind == NGX_HTTP_CACHE_TURBO_SITEMAP_INDEX);

    if (child && crawl->in_child) {
        /* A nested index: not followed (logged once after the parse). */
        return NGX_OK;
    }

    if (ngx_http_cache_turbo_crawl_url_split(url, len, crawl->unit->hosts,
                                             crawl->unit->nhosts, &host,
                                             &uri, &port, &https)
        != NGX_OK)
    {
        crawl->dropped_doc++;
        return NGX_OK;
    }

    if (child) {
        if (crawl->budget <= 0
            || crawl->children.nelts >= (ngx_uint_t) crawl->budget)
        {
            crawl->dropped_cap++;
            return NGX_OK;
        }
        queue = &crawl->children;

    } else {
        if (crawl->budget <= 0) {
            crawl->dropped_cap++;
            return NGX_OK;
        }
        queue = &crawl->pages;
    }

    slash = (uri.len == 0 || uri.data[0] != '/');

    d = ngx_pnalloc(crawl->pool, uri.len + slash);
    if (d == NULL) {
        return NGX_ERROR;
    }

    u = ngx_array_push(queue);
    if (u == NULL) {
        return NGX_ERROR;
    }

    if (slash) {
        d[0] = '/';
    }
    ngx_memcpy(d + slash, uri.data, uri.len);

    u->uri.data = d;
    u->uri.len = uri.len + slash;
    u->host = host;
    u->port = port;
    u->https = https;

    if (!child) {
        crawl->budget--;
    }

    return NGX_OK;
}


/* Inflate a gzip sitemap body (WS-GZIP) into a crawl-pool buffer of
 * SITEMAP_MAX_INPUT + 1 bytes: the inflated document gets the extractor's
 * own 10 MiB cap, and a bomb stops at the first byte over it. On OK, *buf
 * and *len are the inflated document (a large pool allocation the caller
 * frees with ngx_pfree()); on any refusal the reason is logged here. */
static ngx_int_t
ngx_http_cache_turbo_crawl_gunzip(ngx_http_cache_turbo_crawl_t *crawl,
    ngx_str_t *name, u_char **buf, size_t *len)
{
    ngx_http_cache_turbo_crawl_unit_t  *unit;

#if (NGX_HTTP_CACHE_TURBO_GUNZIP)
    u_char      *out;
    size_t       out_len;
    ngx_int_t    rc;
    const char  *why;
#endif

    unit = crawl->unit;

#if (NGX_HTTP_CACHE_TURBO_GUNZIP)

    out = ngx_pnalloc(crawl->pool, NGX_HTTP_CACHE_TURBO_SITEMAP_MAX_INPUT + 1);
    if (out == NULL) {
        ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                      "cache_turbo: warm crawl of \"%V\" for server \"%V\": "
                      "out of memory", &unit->sm->value,
                      &unit->cscf->server_name);
        return NGX_HTTP_CACHE_TURBO_SITEMAP_ABORTED;
    }

    rc = ngx_http_cache_turbo_sitemap_gunzip(
             *buf, *len, out, NGX_HTTP_CACHE_TURBO_SITEMAP_MAX_INPUT,
             &out_len, &why);

    if (rc != NGX_HTTP_CACHE_TURBO_SITEMAP_OK) {
        (void) ngx_pfree(crawl->pool, out);

        if (rc == NGX_HTTP_CACHE_TURBO_SITEMAP_ABORTED) {
            ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                          "cache_turbo: warm crawl of \"%V\" for server "
                          "\"%V\": gunzip failed: %s", &unit->sm->value,
                          &unit->cscf->server_name, why);
            return rc;
        }

        ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                      "cache_turbo: warm sitemap \"%V\" of server \"%V\" "
                      "refused: %s (%s)", name, &unit->cscf->server_name,
                      ngx_http_cache_turbo_crawl_refusal(rc), why);
        return rc;
    }

    *buf = out;
    *len = out_len;

    return NGX_HTTP_CACHE_TURBO_SITEMAP_OK;

#else

    (void) buf;
    (void) len;

    ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                  "cache_turbo: warm sitemap \"%V\" of server \"%V\" "
                  "refused: %s (built without zlib inflate support: no "
                  "zlib, or --with-zlib=<source> without http_gunzip_module, "
                  "for a dynamic module)", name,
                  &unit->cscf->server_name,
                  ngx_http_cache_turbo_crawl_refusal(
                      NGX_HTTP_CACHE_TURBO_SITEMAP_GZ_NO_ZLIB));

    return NGX_HTTP_CACHE_TURBO_SITEMAP_GZ_NO_ZLIB;

#endif
}


static void
ngx_http_cache_turbo_crawl_parse_read_free(
    ngx_http_cache_turbo_crawl_read_t *rd)
{
    if (rd == NULL) {
        return;
    }

    if (rd->pool != NULL) {
        (void) ngx_pfree(rd->pool, rd->buf);

    } else {
        ngx_free(rd->buf);
    }

    rd->buf = NULL;
}


static ngx_int_t
ngx_http_cache_turbo_crawl_parse_result(ngx_http_cache_turbo_crawl_t *crawl,
    ngx_int_t rc, const ngx_http_cache_turbo_sitemap_res_t *res)
{
    ngx_http_cache_turbo_crawl_unit_t  *unit;

    unit = crawl->unit;

    if (rc == NGX_HTTP_CACHE_TURBO_SITEMAP_ABORTED) {
        ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                      "cache_turbo: warm crawl of \"%V\" for server \"%V\": "
                      "out of memory", &unit->sm->value,
                      &unit->cscf->server_name);
        return rc;
    }

    if (rc != NGX_HTTP_CACHE_TURBO_SITEMAP_OK) {
        ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                      "cache_turbo: warm sitemap \"%V\" of server \"%V\" "
                      "refused: %s", &crawl->doc, &unit->cscf->server_name,
                      ngx_http_cache_turbo_crawl_refusal(rc));
        return rc;
    }

    crawl->dropped_doc += res->drop_host + res->drop_entity + res->drop_bytes
                          + res->drop_long + res->drop_cap;

    if (crawl->in_child && res->kind == NGX_HTTP_CACHE_TURBO_SITEMAP_INDEX) {
        ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                      "cache_turbo: warm sitemap \"%V\" of server \"%V\": "
                      "nested sitemap index not followed (%ui <loc>s "
                      "ignored)", &crawl->doc, &unit->cscf->server_name,
                      res->kept);
    }

    return NGX_OK;
}


static void
ngx_http_cache_turbo_crawl_parse_event(ngx_event_t *ev)
{
    ngx_http_cache_turbo_crawl_t  *crawl = ev->data;

    ngx_int_t                           rc;
    ngx_http_cache_turbo_crawl_parse_t  *parse;

    if (ngx_http_cache_turbo_crawl_exiting()) {
        ngx_http_cache_turbo_crawl_end(crawl, "aborted");
        return;
    }

    parse = crawl->parse;
    rc = ngx_http_cache_turbo_sitemap_step(
             &parse->scan, NGX_HTTP_CACHE_TURBO_CRAWL_PARSE_BATCH);

    if (rc == NGX_HTTP_CACHE_TURBO_SITEMAP_MORE) {
        /* Let I/O and timers run before the next batch. */
        ngx_post_event(ev, &ngx_posted_next_events);
        return;
    }

    crawl->res = NULL;
    ngx_http_cache_turbo_crawl_parse_read_free(parse->read);
    if (parse->buf != NULL) {
        (void) ngx_pfree(crawl->pool, parse->buf);
    }
    parse->read = NULL;
    parse->buf = NULL;

    rc = ngx_http_cache_turbo_crawl_parse_result(crawl, rc, &parse->res);
    ngx_http_cache_turbo_crawl_parsed(crawl, rc);
}


/* Small bodies stay synchronous. For a large one keep the read or inflated
 * buffer, or copy a fetched body before the fetch handler returns. */
static void
ngx_http_cache_turbo_crawl_parse(ngx_http_cache_turbo_crawl_t *crawl,
    u_char *buf, size_t len, ngx_http_cache_turbo_crawl_read_t *rd)
{
    u_char                              *owned;
    ngx_int_t                            rc;
    ngx_http_cache_turbo_crawl_unit_t   *unit;
    ngx_http_cache_turbo_crawl_parse_t  *parse;
    ngx_http_cache_turbo_sitemap_res_t   res;

    unit = crawl->unit;
    owned = NULL;

    if (ngx_http_cache_turbo_sitemap_is_gzip(buf, len)) {
        rc = ngx_http_cache_turbo_crawl_gunzip(crawl, &crawl->doc, &buf, &len);
        ngx_http_cache_turbo_crawl_parse_read_free(rd);
        if (rc != NGX_HTTP_CACHE_TURBO_SITEMAP_OK) {
            ngx_http_cache_turbo_crawl_parsed(crawl, rc);
            return;
        }
        rd = NULL;
        owned = buf;
    }

    if (len <= NGX_HTTP_CACHE_TURBO_CRAWL_PARSE_BATCH
        || len > NGX_HTTP_CACHE_TURBO_SITEMAP_MAX_INPUT)
    {
        crawl->res = &res;
        rc = ngx_http_cache_turbo_sitemap_parse_hosts(buf, len, unit->hosts,
                                             unit->nhosts,
                                             ngx_http_cache_turbo_crawl_loc,
                                             crawl, &res);
        crawl->res = NULL;
        ngx_http_cache_turbo_crawl_parse_read_free(rd);
        if (owned != NULL) {
            (void) ngx_pfree(crawl->pool, owned);
        }

        rc = ngx_http_cache_turbo_crawl_parse_result(crawl, rc, &res);
        ngx_http_cache_turbo_crawl_parsed(crawl, rc);
        return;
    }

    if (crawl->parse == NULL) {
        parse = ngx_pcalloc(crawl->pool,
                            sizeof(ngx_http_cache_turbo_crawl_parse_t));
        if (parse == NULL) {
            goto nomem;
        }

        parse->event.handler = ngx_http_cache_turbo_crawl_parse_event;
        parse->event.data = crawl;
        parse->event.log = ngx_cycle->log;
        crawl->parse = parse;
    }

    if (rd == NULL && owned == NULL) {
        owned = ngx_pnalloc(crawl->pool, len);
        if (owned == NULL) {
            goto nomem;
        }

        ngx_memcpy(owned, buf, len);
        buf = owned;
    }

    parse = crawl->parse;
    parse->read = rd;
    parse->buf = owned;
    crawl->res = &parse->res;
    (void) ngx_http_cache_turbo_sitemap_start(&parse->scan, buf, len,
                              unit->hosts, unit->nhosts,
                              ngx_http_cache_turbo_crawl_loc, crawl,
                              &parse->res);

    ngx_http_cache_turbo_crawl_parse_event(&parse->event);
    return;

nomem:

    rc = ngx_http_cache_turbo_crawl_parse_result(
             crawl, NGX_HTTP_CACHE_TURBO_SITEMAP_ABORTED, NULL);
    ngx_http_cache_turbo_crawl_parsed(crawl, rc);
}


/* Every loopback fetch of a crawl goes through here, and only from the
 * crawl's turn (crawl_pace has claimed the request): one in flight per
 * crawl. */
static void
ngx_http_cache_turbo_crawl_fetch(ngx_http_cache_turbo_crawl_t *crawl,
    ngx_http_cache_turbo_fetch_req_t *req,
    ngx_http_cache_turbo_fetch_pt handler)
{
    ngx_http_cache_turbo_crawl_unit_t  *unit;

    unit = crawl->unit;

    if (ngx_http_cache_turbo_fetch_start(unit->cscf, req, handler, crawl)
        != NGX_OK)
    {
        if (ngx_http_cache_turbo_crawl_exiting()) {
            ngx_http_cache_turbo_crawl_end(crawl, "aborted");
            return;
        }
        ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                      "cache_turbo: warm crawl of \"%V\" for server \"%V\": "
                      "out of memory", &unit->sm->value,
                      &unit->cscf->server_name);
        ngx_http_cache_turbo_crawl_end(crawl, "nomem");
        return;
    }

    crawl->fetching = 1;
}


/* Queue the crawl for its next request (posted, never recursive). A crawl
 * goes to the tail and has one request at a time, so the crawls take turns
 * and none starves. */
static void
ngx_http_cache_turbo_crawl_wait_turn(ngx_http_cache_turbo_crawl_t *crawl)
{
    ngx_http_cache_turbo_crawler_t  *crawler;

    crawler = ngx_http_cache_turbo_crawler;

    crawl->waiting = 1;
    ngx_queue_insert_tail(&crawler->turns, &crawl->turn);

    if (!crawler->pace.timer_set && !crawler->pace.posted) {
        ngx_post_event(&crawler->pace, &ngx_posted_events);
    }
}


/* After every step: end the crawl when nothing is left, else queue it for
 * its next fetch. Pending pages go before the next
 * child; children left once the budget is spent are counted as dropped. */
static void
ngx_http_cache_turbo_crawl_next(ngx_http_cache_turbo_crawl_t *crawl)
{
    if (ngx_http_cache_turbo_crawl_exiting()) {
        ngx_http_cache_turbo_crawl_end(crawl, "aborted");
        return;
    }

    if (crawl->next_page >= crawl->pages.nelts
        && crawl->next_child < crawl->children.nelts
        && crawl->budget <= 0)
    {
        crawl->dropped_cap += crawl->children.nelts - crawl->next_child;
        crawl->next_child = crawl->children.nelts;
    }

    if (crawl->next_page >= crawl->pages.nelts
        && crawl->next_child >= crawl->children.nelts)
    {
        ngx_http_cache_turbo_crawl_end(crawl,
                                       crawl->dropped_cap ? "cap" : "done");
        return;
    }

    ngx_http_cache_turbo_crawl_wait_turn(crawl);
}


/* After a sitemap parse. The top sitemap failing ends the crawl; a failed
 * child is counted and the crawl goes on. */
static void
ngx_http_cache_turbo_crawl_parsed(ngx_http_cache_turbo_crawl_t *crawl,
    ngx_int_t rc)
{
    if (rc == NGX_HTTP_CACHE_TURBO_SITEMAP_ABORTED) {
        ngx_http_cache_turbo_crawl_end(crawl, "nomem");
        return;
    }

    if (rc != NGX_HTTP_CACHE_TURBO_SITEMAP_OK) {
        if (!crawl->in_child) {
            ngx_http_cache_turbo_crawl_end(crawl, "sitemap_failed");
            return;
        }
        crawl->failed++;
    }

    ngx_http_cache_turbo_crawl_next(crawl);
}


/* The fetch handler of the top sitemap and of every child sitemap. */
static void
ngx_http_cache_turbo_crawl_sitemap_done(
    ngx_http_cache_turbo_fetch_result_t *result, void *data)
{
    ngx_http_cache_turbo_crawl_t  *crawl = data;

    crawl->fetching = 0;

    if (crawl->stop) {
        ngx_http_cache_turbo_crawl_end(crawl,
            (crawl->result != NULL) ? crawl->result : "aborted");
        return;
    }

    if (result->outcome == NGX_HTTP_CACHE_TURBO_FETCH_ABORTED) {
        ngx_http_cache_turbo_crawl_end(crawl, "aborted");
        return;
    }

    if (result->outcome != NGX_HTTP_CACHE_TURBO_FETCH_OK) {
        /* fetch.c has logged it at [error] (a collected fetch). */
        if (!crawl->in_child) {
            ngx_http_cache_turbo_crawl_end(crawl, "sitemap_failed");
            return;
        }
        crawl->failed++;
        ngx_http_cache_turbo_crawl_next(crawl);
        return;
    }

    crawl->sitemaps++;

    ngx_http_cache_turbo_crawl_parse(crawl, result->body.data,
                                     result->body.len, NULL);
}


static void
ngx_http_cache_turbo_crawl_page_done(
    ngx_http_cache_turbo_fetch_result_t *result, void *data)
{
    ngx_http_cache_turbo_crawl_t  *crawl = data;

    crawl->fetching = 0;

    if (crawl->stop) {
        ngx_http_cache_turbo_crawl_end(crawl,
            (crawl->result != NULL) ? crawl->result : "aborted");
        return;
    }

    switch (result->outcome) {

    case NGX_HTTP_CACHE_TURBO_FETCH_ABORTED:
        ngx_http_cache_turbo_crawl_end(crawl, "aborted");
        return;

    case NGX_HTTP_CACHE_TURBO_FETCH_OK:
        crawl->fetched++;
        if (result->hit) {
            crawl->fresh++;
        }
        break;

    default:
        /* fetch.c has logged it at [warn]. */
        crawl->failed++;
        break;
    }

    ngx_http_cache_turbo_crawl_next(crawl);
}


/* Path form, the filesystem half: the same confined open walk,
 * regular-file and single-link checks as ?url_file=, then one read of at
 * most SITEMAP_MAX_INPUT into an exact size + 1 buffer. Thread-safe when
 * rd->pool is NULL (posted): the buffer is then a plain libc malloc, never
 * ngx_alloc() (it logs) nor the pool (not thread-safe), and nothing logs
 * (the open walk neither). */
static const char *
ngx_http_cache_turbo_crawl_read_fd(ngx_http_cache_turbo_crawl_read_t *rd,
    ngx_fd_t fd)
{
    off_t            size;
    ssize_t          n;
    ngx_file_info_t  fi;

    if (ngx_fd_info(fd, &fi) == NGX_FILE_ERROR) {
        rd->err = ngx_errno;
        return "fstat failed";
    }

    if (!ngx_is_file(&fi)) {
        return "not a regular file";
    }

    if (fi.st_nlink != 1) {
        /* HG-URLFILE-HARDLINK-OWNER, as for ?url_file= */
        return "file link count is not 1 (hard link)";
    }

    size = ngx_file_size(&fi);
    if (size < 0 || size > NGX_HTTP_CACHE_TURBO_SITEMAP_MAX_INPUT) {
        return "over the size limit";
    }

    if (rd->pool != NULL) {
        /* inline, in the event loop */
        rd->buf = ngx_pnalloc(rd->pool, (size_t) size + 1);

    } else {
        /* a pool thread, where no pool or log may be touched: the read's
         * cleanup frees it in the loop */
        rd->buf = malloc((size_t) size + 1);  /* NOLINT-nginx */
    }

    if (rd->buf == NULL) {
        rd->nomem = 1;
        return "out of memory";
    }

    n = ngx_read_fd(fd, rd->buf, (size_t) size);
    if (n == -1) {
        rd->err = ngx_errno;
        return "read failed";
    }

    if ((off_t) n != size) {
        return "short read";
    }

    rd->len = (size_t) size;

    return NULL;
}


#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
/* Test only: a sitemap path that is a bare file name (no "/") carrying
 * ".delay-read" holds its read, in the thread or inline alike, for as long
 * as the sibling file "<rel>.hold" exists in the warm dir, so a runtime
 * test can tell the two apart without a timing window. A bare name keeps
 * every parent component out of the hook's reach. The hook reports by
 * writing into the test-created "<rel>.held" (opened with O_NOFOLLOW and
 * without O_CREAT, so it never creates a file and a symlink cannot redirect
 * it): one byte when the hold starts, a second when it ends. The poll count
 * caps the hold (2000 x 10 ms, about 20 s) so a failed test never wedges a
 * worker. */
#define NGX_HTTP_CACHE_TURBO_CRAWL_READ_TEST_HOLD_POLLS  2000
#define NGX_HTTP_CACHE_TURBO_CRAWL_READ_TEST_HOLD_MS     10
#define NGX_HTTP_CACHE_TURBO_CRAWL_READ_TEST_HOLD_PATH   1024

static void
ngx_http_cache_turbo_crawl_read_test_hold(
    ngx_http_cache_turbo_crawl_read_t *rd)
{
    u_char            path[NGX_HTTP_CACHE_TURBO_CRAWL_READ_TEST_HOLD_PATH];
    u_char            ack[NGX_HTTP_CACHE_TURBO_CRAWL_READ_TEST_HOLD_PATH];
    u_char           *last;
    int               afd;
    ssize_t           n;
    ngx_uint_t        polls;
    ngx_file_info_t   fi;

    if (ngx_strstr(rd->rel, ".delay-read") == NULL
        || ngx_strchr(rd->rel, '/') != NULL)
    {
        return;
    }

    last = ngx_snprintf(path, sizeof(path) - 1, "%s/%s.hold", rd->dir,
                        rd->rel);
    if (last >= path + sizeof(path) - 1) {
        return;
    }
    *last = '\0';

    if (ngx_file_info(path, &fi) == NGX_FILE_ERROR) {
        return;
    }

    /* Acknowledge the hold: one byte into the existing "<rel>.held" tells
     * the test the read is in flight. A failed open or write is ignored,
     * the test then fails closed. O_NONBLOCK keeps a FIFO from blocking.
     * A hard link, a non-regular file or a non-empty file is never written.
     * The fd stays open across the poll loop for the end-of-hold byte. */
    afd = -1;
    last = ngx_snprintf(ack, sizeof(ack) - 1, "%s/%s.held", rd->dir,
                        rd->rel);
    if (last < ack + sizeof(ack) - 1) {
        *last = '\0';
        afd = open((const char *) ack, O_WRONLY | O_NOFOLLOW | O_NONBLOCK);
        if (afd >= 0
            && (ngx_fd_info(afd, &fi) == NGX_FILE_ERROR
                || !S_ISREG(fi.st_mode) || fi.st_nlink != 1
                || fi.st_size != 0))
        {
            (void) close(afd);
            afd = -1;
        }

        if (afd >= 0) {
            n = write(afd, "1", 1);
            /* a short or failed write leaves no ack: the test fails closed */
            (void) n;
        }
    }

    for (polls = 0;
         polls < NGX_HTTP_CACHE_TURBO_CRAWL_READ_TEST_HOLD_POLLS
         && ngx_file_info(path, &fi) != NGX_FILE_ERROR;
         polls++)
    {
        ngx_msleep(NGX_HTTP_CACHE_TURBO_CRAWL_READ_TEST_HOLD_MS);
    }

    /* The hold ended (released or capped): report it with a second byte. */
    if (afd >= 0) {
        n = write(afd, "0", 1);
        (void) n;
        (void) close(afd);
    }
}
#endif


/* Runs in a pool thread (or inline): fills rd only. */
static void
ngx_http_cache_turbo_crawl_read_io(ngx_http_cache_turbo_crawl_read_t *rd)
{
    ngx_fd_t    fd;
    ngx_err_t   err;
    ngx_uint_t  symlink;

#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    ngx_http_cache_turbo_crawl_read_test_hold(rd);
#endif

    fd = ngx_http_cache_turbo_warm_open_beneath(rd->dir, rd->rel, &err,
                                                &symlink);
    if (fd == NGX_INVALID_FILE) {
        rd->err = symlink ? 0 : err;
        rd->why = symlink ? "symlink in path" : "open failed";
        return;
    }

    rd->why = ngx_http_cache_turbo_crawl_read_fd(rd, fd);

    (void) ngx_close_file(fd);
}


static void
ngx_http_cache_turbo_crawl_read_nomem(ngx_http_cache_turbo_crawl_t *crawl)
{
    ngx_http_cache_turbo_crawl_unit_t  *unit;

    unit = crawl->unit;

    ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                  "cache_turbo: warm crawl of \"%V\" for server \"%V\": "
                  "out of memory", &unit->sm->value,
                  &unit->cscf->server_name);
    ngx_http_cache_turbo_crawl_end(crawl, "nomem");
}


/* In the event loop, exactly once per read: a stop or an exit that came in
 * while the read was in flight ends the crawl unread; else the refusal is
 * logged or the document parsed. */
static void
ngx_http_cache_turbo_crawl_read_done(ngx_http_cache_turbo_crawl_read_t *rd)
{
    ngx_http_cache_turbo_crawl_t       *crawl;
    ngx_http_cache_turbo_crawl_unit_t  *unit;

    crawl = rd->crawl;
    unit = crawl->unit;
    crawl->reading = 0;

    if (crawl->stop) {
        ngx_http_cache_turbo_crawl_end(crawl,
            (crawl->result != NULL) ? crawl->result : "aborted");
        return;
    }

    if (ngx_http_cache_turbo_crawl_exiting()) {
        ngx_http_cache_turbo_crawl_end(crawl, "aborted");
        return;
    }

    if (rd->nomem) {
        ngx_http_cache_turbo_crawl_read_nomem(crawl);
        return;
    }

    if (rd->why != NULL) {
        ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, rd->err,
                      "cache_turbo: warm sitemap \"%s/%V\" of server \"%V\" "
                      "refused: %s", rd->dir, &unit->sm->value,
                      &unit->cscf->server_name, rd->why);
        ngx_http_cache_turbo_crawl_end(crawl, "sitemap_failed");
        return;
    }

    crawl->sitemaps++;

    ngx_http_cache_turbo_crawl_parse(crawl, rd->buf, rd->len, rd);
}


#if (NGX_THREADS)

/* A threaded read still in flight after this long is reported once; the
 * report never cancels or releases anything. The fault build shortens it so
 * a runtime test can observe it. */
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
#define NGX_HTTP_CACHE_TURBO_CRAWL_READ_ALERT_MS  5000
#else
#define NGX_HTTP_CACHE_TURBO_CRAWL_READ_ALERT_MS  60000
#endif


/* Frees the thread's buffer with the crawl pool. Armed only while the read
 * is posted or done: the pool is never destroyed while it is in flight. */
static void
ngx_http_cache_turbo_crawl_read_cleanup(void *data)
{
    ngx_http_cache_turbo_crawl_read_t  *rd = data;

    ngx_free(rd->buf);
    rd->buf = NULL;
}


static void
ngx_http_cache_turbo_crawl_read_thread(void *data, ngx_log_t *log)
{
    ngx_http_cache_turbo_crawl_read_io(data);
}


static void
ngx_http_cache_turbo_crawl_read_event(ngx_event_t *ev)
{
    ngx_http_cache_turbo_crawl_read_t   *rd;
    ngx_http_cache_turbo_crawl_unit_t   *unit;

    rd = ev->data;

    if (ev->timedout) {
        unit = rd->crawl->unit;

        ngx_log_error(NGX_LOG_ALERT, ngx_cycle->log, 0,
                      "cache_turbo: warm sitemap \"%s/%V\" of server \"%V\": "
                      "threaded read still running after %Mms",
                      rd->dir, &unit->sm->value, &unit->cscf->server_name,
                      (ngx_msec_t) (ngx_current_msec - rd->started));

        /* Alert-only watchdog: the thread still owns the buffer and the
         * crawl still owns reading; the completion is the only release. */
        ev->timedout = 0;
        return;
    }

    if (ev->timer_set) {
        ngx_del_timer(ev);
    }

    ngx_http_cache_turbo_crawl_read_done(rd);
}

#endif


/* NGX_OK: posted to the declaring block's aio threads pool; NGX_DECLINED:
 * read inline (no pool, or the post failed: nginx has logged why);
 * NGX_ERROR: out of memory. */
static ngx_int_t
ngx_http_cache_turbo_crawl_read_post(ngx_http_cache_turbo_crawl_read_t *rd)
{
#if (NGX_THREADS)
    ngx_pool_cleanup_t            *cln;
    ngx_thread_task_t             *task;
    ngx_http_cache_turbo_crawl_t  *crawl;

    crawl = rd->crawl;

    if (crawl->unit->tp == NULL) {
        return NGX_DECLINED;
    }

    task = ngx_thread_task_alloc(crawl->pool, 0);
    if (task == NULL) {
        return NGX_ERROR;
    }

    /* the thread mallocs an exact-size buffer; the pool owns it from here */
    cln = ngx_pool_cleanup_add(crawl->pool, 0);
    if (cln == NULL) {
        return NGX_ERROR;
    }

    cln->handler = ngx_http_cache_turbo_crawl_read_cleanup;
    cln->data = rd;

    task->ctx = rd;
    task->handler = ngx_http_cache_turbo_crawl_read_thread;
    task->event.data = rd;
    task->event.handler = ngx_http_cache_turbo_crawl_read_event;
    task->event.log = ngx_cycle->log;

    if (ngx_thread_task_post(crawl->unit->tp, task) != NGX_OK) {
        /* disarmed: the inline read's buffer is the pool's */
        cln->handler = NULL;
        return NGX_DECLINED;
    }

    crawl->reading = 1;

    /* Watchdog only (alert-only, never cancels the task). Cancelable: a
     * graceful exit is held by the in-flight read through the thread pool,
     * never by this timer. The event lives in the crawl pool, which is never
     * freed while reading is set: exit_process leaves a reading crawl alone
     * and the completion deletes the timer before read_done ends it. */
    rd->started = ngx_current_msec;
    task->event.cancelable = 1;
    ngx_add_timer(&task->event, NGX_HTTP_CACHE_TURBO_CRAWL_READ_ALERT_MS);

    return NGX_OK;
#else
    return NGX_DECLINED;
#endif
}


/* Path form: warm_dir/<path> is read in the declaring block's aio threads
 * pool when it has one, else in the event loop; either way the completion
 * runs in the loop. Like every fetch, only while this worker still owns the
 * current lease. */
static void
ngx_http_cache_turbo_crawl_read(ngx_http_cache_turbo_crawl_t *crawl)
{
    u_char                              *rel;
    ngx_int_t                            rc;
    ngx_http_cache_turbo_crawl_read_t   *rd;
    ngx_http_cache_turbo_warm_sitemap_t *sm;

    if (!ngx_http_cache_turbo_crawl_lease_check(
             ngx_http_cache_turbo_crawler->zone))
    {
        crawl->stop = 1;
        ngx_http_cache_turbo_crawl_end(crawl, "superseded");
        return;
    }

    sm = crawl->unit->sm;

    /* the walk writes into rel: a private copy, never the conf string */
    rd = ngx_pcalloc(crawl->pool, sizeof(ngx_http_cache_turbo_crawl_read_t));
    rel = ngx_pnalloc(crawl->pool, sm->value.len + 1);
    if (rd == NULL || rel == NULL) {
        ngx_http_cache_turbo_crawl_read_nomem(crawl);
        return;
    }
    ngx_memcpy(rel, sm->value.data, sm->value.len);
    rel[sm->value.len] = '\0';

    rd->crawl = crawl;
    rd->dir = crawl->unit->lcf->warm_dir.data;
    rd->rel = rel;

    rc = ngx_http_cache_turbo_crawl_read_post(rd);

    if (rc == NGX_OK) {
        return;
    }

    if (rc == NGX_ERROR) {
        ngx_http_cache_turbo_crawl_read_nomem(crawl);
        return;
    }

    rd->pool = crawl->pool;
    ngx_http_cache_turbo_crawl_read_io(rd);
    ngx_http_cache_turbo_crawl_read_done(rd);
}


/* The first step: the top sitemap, fetched (URL form) or read (path form). */
static void
ngx_http_cache_turbo_crawl_source(ngx_http_cache_turbo_crawl_t *crawl)
{
    ngx_http_cache_turbo_crawl_unit_t    *unit;
    ngx_http_cache_turbo_fetch_req_t      req;
    ngx_http_cache_turbo_warm_sitemap_t  *sm;

    unit = crawl->unit;
    sm = unit->sm;

    if (!sm->url) {
        ngx_http_cache_turbo_crawl_read(crawl);
        return;
    }

    ngx_memzero(&req, sizeof(ngx_http_cache_turbo_fetch_req_t));
    req.host = unit->sitemap_host;
    req.uri = sm->uri;
    req.port = sm->port;
    req.https = sm->https;
    req.collect = 1;

    crawl->doc = sm->value;

    ngx_http_cache_turbo_crawl_fetch(crawl, &req,
                                     ngx_http_cache_turbo_crawl_sitemap_done);
}


/* One queued fetch: the next page, else the next child sitemap. The Host
 * value is the configured host the <loc> matched (never the document's
 * spelling), with the <loc>'s port when it had one (fetch.h contract). */
static void
ngx_http_cache_turbo_crawl_work(ngx_http_cache_turbo_crawl_t *crawl)
{
    ngx_http_cache_turbo_crawl_url_t  *u;
    ngx_http_cache_turbo_fetch_req_t   req;
    ngx_http_cache_turbo_fetch_pt      handler;

    if (crawl->next_page < crawl->pages.nelts) {
        u = (ngx_http_cache_turbo_crawl_url_t *) crawl->pages.elts
            + crawl->next_page++;
        handler = ngx_http_cache_turbo_crawl_page_done;

    } else if (crawl->next_child < crawl->children.nelts
               && crawl->budget > 0)
    {
        u = (ngx_http_cache_turbo_crawl_url_t *) crawl->children.elts
            + crawl->next_child++;
        crawl->budget--;
        crawl->in_child = 1;
        crawl->doc = u->uri;
        handler = ngx_http_cache_turbo_crawl_sitemap_done;

    } else {
        /* crawl_next() schedules a step only when work is left */
        ngx_http_cache_turbo_crawl_next(crawl);
        return;
    }

    ngx_memzero(&req, sizeof(ngx_http_cache_turbo_fetch_req_t));
    req.host.data = crawl->host;
    if (u->port != 0) {
        req.host.len = (size_t) (ngx_sprintf(crawl->host, "%V:%ui",
                                             u->host, (ngx_uint_t) u->port)
                                 - crawl->host);
    } else {
        req.host = *u->host;
    }
    req.uri = u->uri;
    req.port = u->port;
    req.https = u->https;
    req.collect = (handler == ngx_http_cache_turbo_crawl_sitemap_done);
    if (!req.collect) {
        req.mark = ngx_http_cache_turbo_crawl_mark;
    }

    ngx_http_cache_turbo_crawl_fetch(crawl, &req, handler);
}


/* One step: the source, then one queued fetch at a time. */
static void
ngx_http_cache_turbo_crawl_step(ngx_http_cache_turbo_crawl_t *crawl)
{
    if (ngx_http_cache_turbo_crawl_exiting()) {
        ngx_http_cache_turbo_crawl_end(crawl, "aborted");
        return;
    }

    if (crawl->stop) {
        ngx_http_cache_turbo_crawl_end(crawl,
            (crawl->result != NULL) ? crawl->result : "aborted");
        return;
    }

    if (!crawl->source_done) {
        crawl->source_done = 1;
        ngx_http_cache_turbo_crawl_source(crawl);
        return;
    }

    ngx_http_cache_turbo_crawl_work(crawl);
}


/* crawl->read: a path form reads its sitemap from disk, which is no request
 * and waits for no turn. */
static void
ngx_http_cache_turbo_crawl_read_first(ngx_event_t *ev)
{
    ngx_http_cache_turbo_crawl_step(ev->data);
}


/* The gap between two requests: that of the lowest cache_turbo_warm_rate
 * among the crawls running now, rounded up so the rate is never exceeded. */
static ngx_msec_t
ngx_http_cache_turbo_crawl_gap(ngx_http_cache_turbo_crawler_t *crawler)
{
    ngx_int_t   rate;
    ngx_uint_t  i;

    rate = NGX_HTTP_CACHE_TURBO_WARM_RATE_CEILING;

    for (i = 0; i < crawler->nunits; i++) {
        if (crawler->units[i].crawl != NULL) {
            rate = ngx_min(rate, crawler->units[i].lcf->warm_rate);
        }
    }

    return (ngx_msec_t) ((1000 + rate - 1) / rate);
}


/* crawler->pace: give the first waiting crawl its turn, or come back when
 * the next request may start. */
static void
ngx_http_cache_turbo_crawl_pace(ngx_event_t *ev)
{
    ngx_http_cache_turbo_crawler_t  *crawler = ev->data;

    ngx_uint_t                     rc;
    ngx_msec_t                     wait;
    ngx_queue_t                   *q;
    ngx_http_cache_turbo_crawl_t  *crawl;

    if (ngx_http_cache_turbo_crawl_exiting()) {
        ngx_http_cache_turbo_crawl_stop_all(crawler, "aborted");
        return;
    }

    if (ngx_queue_empty(&crawler->turns)) {
        return;
    }

    rc = ngx_http_cache_turbo_crawl_claim(crawler->zone,
                                          ngx_http_cache_turbo_crawl_gap(
                                              crawler),
                                          &wait);

    if (rc == NGX_HTTP_CACHE_TURBO_CRAWL_WAIT) {
        ngx_add_timer(ev, wait);
        return;
    }

    q = ngx_queue_head(&crawler->turns);
    crawl = ngx_queue_data(q, ngx_http_cache_turbo_crawl_t, turn);
    ngx_queue_remove(q);
    crawl->waiting = 0;

    if (rc == NGX_HTTP_CACHE_TURBO_CRAWL_LOST) {
        crawl->stop = 1;
        ngx_http_cache_turbo_crawl_end(crawl, "superseded");

    } else {
        ngx_http_cache_turbo_crawl_step(crawl);
    }

    if (!ngx_queue_empty(&crawler->turns) && !ev->posted) {
        ngx_post_event(ev, &ngx_posted_events);
    }
}


static void
ngx_http_cache_turbo_crawl_start(ngx_http_cache_turbo_crawl_unit_t *unit,
    const char *reason)
{
    ngx_pool_t                    *pool;
    ngx_http_cache_turbo_crawl_t  *crawl;

    if (unit->crawl != NULL) {
        return;
    }

    pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, ngx_cycle->log);
    if (pool == NULL) {
        goto nomem;
    }

    crawl = ngx_pcalloc(pool, sizeof(ngx_http_cache_turbo_crawl_t));
    if (crawl == NULL
        || ngx_array_init(&crawl->pages, pool, 8,
                          sizeof(ngx_http_cache_turbo_crawl_url_t)) != NGX_OK
        || ngx_array_init(&crawl->children, pool, 4,
                          sizeof(ngx_http_cache_turbo_crawl_url_t)) != NGX_OK
        || (crawl->host = ngx_pnalloc(pool, unit->host_max
                                            + sizeof(":65535") - 1))
           == NULL)
    {
        ngx_destroy_pool(pool);
        goto nomem;
    }

    crawl->pool = pool;
    crawl->unit = unit;
    crawl->started = ngx_current_msec;
    crawl->budget = unit->lcf->warm_max;
    crawl->doc = unit->sm->value;

    crawl->read.handler = ngx_http_cache_turbo_crawl_read_first;
    crawl->read.data = crawl;
    crawl->read.log = ngx_cycle->log;

    unit->crawl = crawl;

    ngx_log_error(NGX_LOG_NOTICE, ngx_cycle->log, 0,
                  "cache_turbo: warm crawl of \"%V\" for server \"%V\" "
                  "started (reason=%s gen=%ui)", &unit->sm->value,
                  &unit->cscf->server_name, reason,
                  ngx_http_cache_turbo_crawler->zone->generation);

    /* posted: the source step never runs inside the timer that started it */
    if (unit->sm->url) {
        ngx_http_cache_turbo_crawl_wait_turn(crawl);
    } else {
        ngx_post_event(&crawl->read, &ngx_posted_events);
    }

    return;

nomem:

    ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                  "cache_turbo: warm crawl of \"%V\" for server \"%V\": "
                  "out of memory", &unit->sm->value,
                  &unit->cscf->server_name);
    ngx_http_cache_turbo_crawl_rearm(unit, "interval");
}


/* Publish before logging, with no logging, allocation or I/O under the lock.
 * The worker's mapping stays live through the last crawl cleanup. */
static void
ngx_http_cache_turbo_crawl_record(ngx_http_cache_turbo_crawl_zone_t *zone,
    const ngx_http_cache_turbo_crawl_t *crawl, const char *result,
    ngx_msec_t duration, time_t completed)
{
    ngx_uint_t                          i;
    ngx_str_t                           name;
    ngx_http_cache_turbo_crawl_stats_t  *stats;

    for (i = 0; i < CT_CRAWL_RESULTS; i++) {
        name = ngx_http_cache_turbo_crawl_result_name(i);
        if (ngx_strcmp(name.data, result) == 0) {
            break;
        }
    }
    if (i == CT_CRAWL_RESULTS) {
        return;
    }

    stats = &zone->rec->stats;
    ngx_shmtx_lock(&zone->slab->mutex);
    stats->runs[i]++;
    stats->pages_fetched += crawl->fetched;
    stats->pages_fresh += crawl->fresh;
    stats->fetch_failures += crawl->failed;
    stats->items_dropped_cap += crawl->dropped_cap;
    stats->items_dropped_doc += crawl->dropped_doc;
    stats->last_completed_timestamp_seconds = (uint64_t) completed;
    stats->last_duration_ms = duration;
    ngx_shmtx_unlock(&zone->slab->mutex);
}


/* The ONLY place a crawl is freed. Never called while a fetch or a read of
 * it is in flight: a stop then only marks it and the fetch handler or the
 * read completion ends it. */
static void
ngx_http_cache_turbo_crawl_end(ngx_http_cache_turbo_crawl_t *crawl,
    const char *result)
{
    unsigned                            stop;
    ngx_msec_t                          duration;
    ngx_http_cache_turbo_crawl_unit_t  *unit;

    unit = crawl->unit;
    unit->crawl = NULL;

    if (crawl->waiting) {
        ngx_queue_remove(&crawl->turn);
    }
    if (crawl->read.posted) {
        ngx_delete_posted_event(&crawl->read);
    }
    if (crawl->parse != NULL && crawl->parse->event.posted) {
        ngx_delete_posted_event(&crawl->parse->event);
    }

    duration = ngx_current_msec - crawl->started;
    if (ngx_http_cache_turbo_crawler != NULL) {
        ngx_http_cache_turbo_crawl_record(ngx_http_cache_turbo_crawler->zone,
            crawl, result, duration, ngx_time());
    }

    ngx_log_error(NGX_LOG_NOTICE, ngx_cycle->log, 0,
                  "cache_turbo: warm crawl of \"%V\" for server \"%V\" "
                  "ended: result=%s sitemaps=%ui fetched=%ui fresh=%ui "
                  "failed=%ui dropped_cap=%ui dropped_doc=%ui time=%Mms",
                  &unit->sm->value, &unit->cscf->server_name, result,
                  crawl->sitemaps, crawl->fetched, crawl->fresh,
                  crawl->failed, crawl->dropped_cap, crawl->dropped_doc,
                  duration);

    stop = crawl->stop;
    ngx_destroy_pool(crawl->pool);

    /* The interval runs from the END of a crawl: crawls never overlap. A
     * crawl stopped by a lost lease that this worker has taken back while
     * the fetch was in flight (arm_all skips a busy unit) re-arms like an
     * idle takeover; the shm record, not the owner flag, decides. */
    if (!stop) {
        ngx_http_cache_turbo_crawl_rearm(unit, "interval");

    } else if (ngx_http_cache_turbo_crawler != NULL
               && ngx_http_cache_turbo_crawler->owner
               && ngx_http_cache_turbo_crawl_lease_check(
                      ngx_http_cache_turbo_crawler->zone))
    {
        ngx_http_cache_turbo_crawl_rearm(unit, "takeover");
    }
}


static void
ngx_http_cache_turbo_crawl_unit_stop(ngx_http_cache_turbo_crawl_unit_t *unit,
    const char *result)
{
    ngx_http_cache_turbo_crawl_t  *crawl;

    if (unit->timer.timer_set) {
        ngx_del_timer(&unit->timer);
    }
    if (unit->timer.posted) {
        ngx_delete_posted_event(&unit->timer);
    }

    crawl = unit->crawl;
    if (crawl == NULL) {
        return;
    }

    crawl->stop = 1;
    if (crawl->result == NULL) {
        crawl->result = result;
    }
    if (!crawl->fetching && !crawl->reading) {
        ngx_http_cache_turbo_crawl_end(crawl, crawl->result);
    }
}


static void
ngx_http_cache_turbo_crawl_stop_all(ngx_http_cache_turbo_crawler_t *crawler,
    const char *result)
{
    ngx_uint_t  i;

    for (i = 0; i < crawler->nunits; i++) {
        ngx_http_cache_turbo_crawl_unit_stop(&crawler->units[i], result);
    }
}


static void
ngx_http_cache_turbo_crawl_unit_fire(ngx_event_t *ev)
{
    ngx_http_cache_turbo_crawl_unit_t  *unit = ev->data;

    if (ngx_http_cache_turbo_crawl_exiting()
        || !ngx_http_cache_turbo_crawler->owner)
    {
        return;
    }

    ngx_http_cache_turbo_crawl_start(unit, unit->reason);
}


/* A new owner's unit timers: the start crawl now (posted, no recursion),
 * else (a takeover) the first crawl one interval from now. */
static void
ngx_http_cache_turbo_crawl_arm_all(ngx_http_cache_turbo_crawler_t *crawler,
    ngx_uint_t start)
{
    ngx_uint_t                          i;
    ngx_http_cache_turbo_crawl_unit_t  *unit;

    for (i = 0; i < crawler->nunits; i++) {
        unit = &crawler->units[i];

        if (unit->crawl != NULL) {
            continue;
        }

        if (!start) {
            ngx_http_cache_turbo_crawl_rearm(unit, "takeover");
            continue;
        }

        if (unit->timer.timer_set) {
            ngx_del_timer(&unit->timer);
        }
        unit->reason = "start";
        ngx_post_event(&unit->timer, &ngx_posted_events);
    }
}


static void
ngx_http_cache_turbo_crawl_beat(ngx_event_t *ev)
{
    ngx_http_cache_turbo_crawler_t  *crawler = ev->data;

    ngx_pid_t   prev;
    ngx_uint_t  rc, start;

    if (ngx_http_cache_turbo_crawl_exiting()) {
        ngx_http_cache_turbo_crawl_stop_all(crawler, "aborted");
        return;
    }

    rc = ngx_http_cache_turbo_crawl_lease_step(crawler->zone, &start, &prev);

    switch (rc) {

    case NGX_HTTP_CACHE_TURBO_CRAWL_OWNER_NEW:
        crawler->owner = 1;
        if (prev != 0) {
            ngx_log_error(NGX_LOG_NOTICE, ev->log, 0,
                          "cache_turbo: warm crawler elected (gen=%ui) "
                          "(took over from pid %P)",
                          crawler->zone->generation, prev);
        } else {
            ngx_log_error(NGX_LOG_NOTICE, ev->log, 0,
                          "cache_turbo: warm crawler elected (gen=%ui)",
                          crawler->zone->generation);
        }
        ngx_http_cache_turbo_crawl_arm_all(crawler, start);
        break;

    case NGX_HTTP_CACHE_TURBO_CRAWL_OWNER:
        crawler->owner = 1;
        if (start) {
            ngx_http_cache_turbo_crawl_arm_all(crawler, 1);
        }
        break;

    default:
        /* FOLLOWER: another worker took it (this loop stalled past the
         * TTL); SUPERSEDED: a newer cycle committed. Stop after the fetch
         * in flight. */
        if (crawler->owner) {
            crawler->owner = 0;
            ngx_http_cache_turbo_crawl_stop_all(crawler, "superseded");
        }
        if (rc == NGX_HTTP_CACHE_TURBO_CRAWL_SUPERSEDED) {
            return;
        }
        break;
    }

    ngx_add_timer(ev, NGX_HTTP_CACHE_TURBO_WARM_CRAWL_HEARTBEAT);
}


/* Fill the unit table from the per-server declarations, in the order
 * crawl_units_count counted them. Every string a unit keeps comes from
 * configuration only (fetch.h contract). */
static ngx_int_t
ngx_http_cache_turbo_crawl_units_fill(ngx_cycle_t *cycle,
    ngx_http_core_main_conf_t *cmcf, ngx_http_cache_turbo_crawl_unit_t *unit)
{
    u_char                              *p;
    ngx_uint_t                           i, j, k;
    ngx_http_core_srv_conf_t           **cscfp;
    ngx_http_cache_turbo_srv_conf_t     *scf;
    ngx_http_cache_turbo_crawl_decl_t   *decl;

    cscfp = cmcf->servers.elts;
    for (i = 0; i < cmcf->servers.nelts; i++) {
        scf = cscfp[i]->ctx->srv_conf[ngx_http_cache_turbo_module.ctx_index];
        if (scf == NULL || scf->warm_units == NULL) {
            continue;
        }

        decl = scf->warm_units->elts;
        for (j = 0; j < scf->warm_units->nelts; j++, unit++) {
            unit->cscf = decl[j].cscf;
            unit->lcf = decl[j].lcf;
            unit->sm = decl[j].sm;

            /* The allowed hosts and every Host value come from
             * configuration only: a URL's own host, or every literal
             * server_name of the block for a path form (WS-PATH-HOST-
             * LITERAL; nginx -t refused a block without one, and none
             * left keeps nothing). */
            if (unit->sm->url) {
                unit->hosts = &unit->sm->host;
                unit->nhosts = 1;

            } else if (scf->warm_names != NULL) {
                unit->hosts = scf->warm_names->elts;
                unit->nhosts = scf->warm_names->nelts;
            }

            for (k = 0; k < unit->nhosts; k++) {
                unit->host_max = ngx_max(unit->host_max, unit->hosts[k].len);
            }

            unit->sitemap_host = unit->sm->host;

#if (NGX_THREADS)
            /* nginx's aio directive sets thread_pool only for "threads"
             * with a literal pool name (a variable one stays NULL) */
            if (!unit->sm->url) {
                unit->tp = decl[j].clcf->thread_pool;
            }
#endif

            if (unit->sm->url && unit->sm->port) {
                p = ngx_pnalloc(cycle->pool, unit->sm->host.len + 1
                                             + NGX_INT_T_LEN);
                if (p == NULL) {
                    return NGX_ERROR;
                }
                unit->sitemap_host.data = p;
                unit->sitemap_host.len = ngx_sprintf(p, "%V:%ui",
                                             &unit->sm->host,
                                             (ngx_uint_t) unit->sm->port)
                                         - p;
            }

            unit->timer.handler = ngx_http_cache_turbo_crawl_unit_fire;
            unit->timer.data = unit;
            unit->timer.log = cycle->log;
            unit->timer.cancelable = 1;
        }
    }

    return NGX_OK;
}


static void
ngx_http_cache_turbo_crawl_init_process(ngx_cycle_t *cycle)
{
    size_t                               size;
    ngx_uint_t                           n;
    ngx_shm_zone_t                      *shm_zone;
    ngx_http_core_main_conf_t           *cmcf;
    ngx_http_cache_turbo_crawler_t      *crawler;
    ngx_http_cache_turbo_crawl_unit_t   *unit;

    shm_zone = ngx_http_cache_turbo_crawl_zone_find(cycle);
    if (shm_zone == NULL) {
        return;
    }

    /* A single-process reconfigure never re-runs init_process and frees the
     * old cycle (conf, cscf) under live timers: no scheduler there. */
    if (ngx_process == NGX_PROCESS_SINGLE) {
        ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                      "cache_turbo: warm crawl needs master_process on");
        return;
    }

    if (ngx_process != NGX_PROCESS_WORKER) {
        return;
    }

    cmcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_core_module);
    if (cmcf == NULL) {
        return;
    }

    n = ngx_http_cache_turbo_crawl_units_count(cmcf);
    if (n == 0) {
        return;
    }

    crawler = ngx_pcalloc(cycle->pool, sizeof(ngx_http_cache_turbo_crawler_t));
    if (crawler == NULL
        || n > NGX_MAX_SIZE_T_VALUE
                / sizeof(ngx_http_cache_turbo_crawl_unit_t))
    {
        goto nomem;
    }

    /* n is bounded above, so the product cannot wrap */
    size = n * sizeof(ngx_http_cache_turbo_crawl_unit_t);
    unit = ngx_pcalloc(cycle->pool, size);
    if (unit == NULL
        || ngx_http_cache_turbo_crawl_units_fill(cycle, cmcf, unit) != NGX_OK)
    {
        goto nomem;
    }

    crawler->zone = shm_zone->data;
    crawler->units = unit;
    crawler->nunits = n;

    crawler->beat.handler = ngx_http_cache_turbo_crawl_beat;
    crawler->beat.data = crawler;
    crawler->beat.log = cycle->log;
    crawler->beat.cancelable = 1;

    ngx_queue_init(&crawler->turns);
    crawler->pace.handler = ngx_http_cache_turbo_crawl_pace;
    crawler->pace.data = crawler;
    crawler->pace.log = cycle->log;
    crawler->pace.cancelable = 1;

    ngx_http_cache_turbo_crawler = crawler;
    ngx_add_timer(&crawler->beat, NGX_HTTP_CACHE_TURBO_WARM_CRAWL_FIRST_DELAY);

    return;

nomem:

    /* The worker serves on, without a crawler. */
    ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                  "cache_turbo: warm crawler setup failed: out of memory");
}


ngx_int_t
ngx_http_cache_turbo_init_process(ngx_cycle_t *cycle)
{
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    if (ngx_http_cache_turbo_test_fetch_init_process(cycle) != NGX_OK) {
        return NGX_ERROR;
    }
#endif

    ngx_http_cache_turbo_shm_bg_init_process(cycle);
    ngx_http_cache_turbo_crawl_init_process(cycle);

    return NGX_OK;
}


/* Release the lease, drop the timers and end every crawl that is not
 * fetching or reading. A crawl still fetching (SIGTERM: idle connections are
 * never closed) is left to process exit, like the WS-FETCH test fetch; one
 * still reading is left to the thread pool, which finishes the task before
 * the worker exits (its completion is never dispatched then). */
static void
ngx_http_cache_turbo_crawl_exit_process(void)
{
    ngx_http_cache_turbo_crawler_t  *crawler;

    crawler = ngx_http_cache_turbo_crawler;
    if (crawler == NULL) {
        return;
    }

    ngx_http_cache_turbo_crawl_lease_release(crawler->zone);
    crawler->owner = 0;

    if (crawler->beat.timer_set) {
        ngx_del_timer(&crawler->beat);
    }
    if (crawler->pace.timer_set) {
        ngx_del_timer(&crawler->pace);
    }
    if (crawler->pace.posted) {
        ngx_delete_posted_event(&crawler->pace);
    }

    ngx_http_cache_turbo_crawl_stop_all(crawler, "aborted");
}


void
ngx_http_cache_turbo_process_exit(ngx_cycle_t *cycle)
{
    ngx_http_cache_turbo_crawl_exit_process();
    ngx_http_cache_turbo_exit_process(cycle);
}
