/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * http-cache-turbo — L2 memcached driver (v13).
 *
 * A second, deliberately minimal L2 backend behind the same
 * ngx_cache_turbo_backend_t vtable as the Redis driver. It speaks the memcached
 * TEXT protocol over a plain TCP connection on the worker's epoll loop (same
 * native, no-malloc-per-reply, no-extra-dependency model as _redis.c — copy of
 * its connect / write / park-resume structure, minus everything memcached lacks):
 *
 *   - get/set/del/del_raw only. tagkey/tag_add/purge_tag/scan_del/lock/unlock
 *     stay NULL in the vtable: memcached has no SADD/SCAN/atomic SET-NX, so
 *     tag-purge, whole-keyspace purge (?all) and cross-node single-flight are
 *     simply unavailable on this backend (the call sites guard on NULL).
 *   - no AUTH/SELECT preamble, no TLS. An optional per-worker keepalive pool
 *     (keepalive=/keepalive_timeout=, off by default) reuses idle connections
 *     keyed by peer address, re-pooling only a boundary-clean reply; with
 *     keepalive=0 each op opens and closes its own connection. L2
 *     is advisory, so a failed op just degrades to an L2 miss / lost
 *     write-through — never a request error.
 *   - SET (write-through, fire-and-forget): op->request == NULL.
 *   - GET (sync-on-L1-miss): parks the request (count++, NGX_AGAIN) and resumes
 *     the phase engine when the reply lands. op->request == r. A terminate
 *     frees the request regardless of the park; the op's r->pool cleanup
 *     (mc_get_detach) then tears the op down first (CT-PARKED-SHUTDOWN).
 *
 * Wire forms used:
 *   set <key> 0 <exptime> <bytes>\r\n<data>\r\n   ->  STORED\r\n
 *   get <key>\r\n   ->  VALUE <key> <flags> <bytes>\r\n<data>\r\nEND\r\n | END\r\n
 *   delete <key>\r\n   ->  DELETED\r\n | NOT_FOUND\r\n
 *   gets <key> and cas/add <key> for conditional vary-marker writes.
 *
 * The L2 key is the same prefix+hex as Redis (ngx_http_cache_turbo_redis_key):
 * printable, no spaces/control chars, <=250 bytes — valid as a memcached key.
 *
 * See memory/eilandert/nginx-cache-turbo-module/history.md "v13 memcached".
 */

#include "ngx_http_cache_turbo_module.h"
#include "ngx_http_cache_turbo_internal.h"
#include "ngx_http_cache_turbo_l2_backoff.h"

/* R5-1 (perf-microtier-hitpath): default-hide every symbol this TU defines
 * so a module-internal call becomes a direct call instead of a PLT-indirect
 * one (see ngx_http_cache_turbo_module.h for why this is a per-file pragma
 * rather than a global -fvisibility=hidden CFLAGS addition, and why a
 * header-only pragma does not work). Anything in this file that nginx's
 * dynamic-module loader must resolve by name gets an explicit
 * __attribute__((visibility("default"))) at its definition, overriding this
 * pragma (GCC: an explicit attribute always wins over the pragma). */
#pragma GCC visibility push(hidden)


/* memcached's default single-item ceiling is 1 MiB (-I default). A value at or
 * above this would be rejected by the server, so skip an oversized SET locally
 * and cap a GET reply so a bogus huge "VALUE" header can't grow the recv buffer
 * without bound. */
#define NGX_HTTP_CACHE_TURBO_MC_MAX_VALUE  (1024 * 1024)
/* recv-buffer ceiling: value + the "VALUE <key> <flags> <bytes>\r\n" header and
 * trailing "\r\nEND\r\n" — a comfortable slab over MAX_VALUE. */
#define NGX_HTTP_CACHE_TURBO_MC_MAX_REPLY  (NGX_HTTP_CACHE_TURBO_MC_MAX_VALUE \
                                            + 4096)
#define NGX_HTTP_CACHE_TURBO_MC_RETIRED    "CTV0"


/*
 * One in-flight async memcached operation. Owns its own pool so a fire-and-
 * forget SET/DELETE can outlive the request that spawned it. A GET pins the
 * request with count++ and uses op->request to resume it, and registers
 * req_cln so a terminated request takes the op down with it.
 */
typedef struct {
    ngx_peer_connection_t             peer;
    ngx_pool_t                       *pool;
    ngx_buf_t                        *send;     /* buffer being written        */
    ngx_msec_t                        timeout;
    ngx_http_cache_turbo_loc_conf_t  *clcf;     /* for keepalive pool config   */
    NGX_HTTP_CACHE_TURBO_PARK_GEN_FIELD
    ngx_http_request_t               *request;  /* GET: parked request         */
    ngx_http_cache_turbo_ctx_t       *ctx;      /* GET: request ctx to fill    */
    /* CT-PARKED-SHUTDOWN: GET only, the r->pool cleanup running mc_get_detach.
     * A terminate (worker_shutdown_timeout on a reload, for one) forces the
     * parked request's count to 1 and frees it; without this the late reply
     * resumed freed memory in mc_get_finish. mc_op_done cancels it. */
    ngx_pool_cleanup_t               *req_cln;
    void                            (*read_handler)(ngx_event_t *);

    /* mc_op_done calls drain_cb once with drain_data (from
     * op->pool, may be NULL) and the outcome. */
    void                            (*drain_cb)(void *data, ngx_int_t rc);
    void                             *drain_data;
    unsigned                          drain_failed:1;

    u_char                           *rbuf;     /* GET: growable reply buffer  */
    ngx_str_t                         key;      /* GET: requested key; the
                                                 * VALUE line must name it    */
    /* GET-WRONG-KEY: the digest the value must be bound to, copied at issue
     * (the vary-marker GET restores ctx->key_hash before the reply lands). */
    u_char                            key_hash[32];
    size_t                            rcap;
    size_t                            rlen;

    u_char                            recv[128];/* SET/DELETE reply scratch    */
    size_t                            recv_len; /* bytes accumulated in recv[] */
    unsigned                          clean:1;  /* reply fully framed at a
                                                 * boundary: conn is poolable  */

    /* S231: mirrors ngx_http_cache_turbo_redis_op_t.unconnected in the redis
     * driver -- see that field's comment for the full rationale. 1 from a
     * fresh (non-reused) connect() until the first reply byte proves the peer
     * or a terminal no-reply path consumes the classification. */
    unsigned                          unconnected:1;

    /* CT-STATS-VHOST-BACKEND: first-wins failure reason (NGX_HTTP_CACHE_TURBO_
     * L2_REASON_*, 0 = none), its count-once latch and the issuing location's
     * vhost slot copied at op_create -- see the redis op's twin fields. A
     * fire-and-forget op outlives its request, so no reply path reads clcf/r
     * for the slot. */
    unsigned                          reason:3;
    unsigned                          incomplete_reply:1; /* log-only transport */
    unsigned                          accounted:1;
    /* CT-STATS-OUTCOMES-L2: set when a store is issued. */
    unsigned                          is_store:1;
    unsigned                          is_add:1; /* conditional marker store */
    unsigned                          is_cas:1; /* conditional marker store */
    ngx_http_cache_turbo_vhost_slot_t *vhost;

    /* A conditional write owns this payload across both commands. */
    ngx_str_t                         marker;
    ngx_str_t                         expected;
    unsigned                          retire:1;
    unsigned                          versioned:1;
    time_t                            exptime;
} ngx_http_cache_turbo_mc_op_t;


static void ngx_http_cache_turbo_mc_write(ngx_event_t *wev);
static void ngx_http_cache_turbo_mc_read_drain(ngx_event_t *rev);
static void ngx_http_cache_turbo_mc_read_get(ngx_event_t *rev);
static void ngx_http_cache_turbo_mc_read_marker(ngx_event_t *rev);
static void ngx_http_cache_turbo_mc_op_done(ngx_http_cache_turbo_mc_op_t *op);
static void ngx_http_cache_turbo_mc_l2_account(
    ngx_http_cache_turbo_mc_op_t *op);
static void ngx_http_cache_turbo_mc_get_finish(
    ngx_http_cache_turbo_mc_op_t *op, ngx_int_t result,
    u_char *blob, size_t blob_len);
static void ngx_http_cache_turbo_mc_op_fail(ngx_http_cache_turbo_mc_op_t *op);
static void ngx_http_cache_turbo_mc_get_detach(void *data);
static ngx_http_cache_turbo_memcached_ka_bucket_t *
    ngx_http_cache_turbo_mc_ka_bucket(ngx_http_cache_turbo_loc_conf_t *clcf,
        ngx_addr_t *addr, ngx_uint_t create);
static ngx_connection_t *
    ngx_http_cache_turbo_mc_ka_get(ngx_http_cache_turbo_loc_conf_t *clcf,
        ngx_addr_t *addr);
static ngx_uint_t
    ngx_http_cache_turbo_mc_ka_save(ngx_http_cache_turbo_mc_op_t *op);
static void ngx_http_cache_turbo_mc_ka_drop(
    ngx_http_cache_turbo_memcached_ka_item_t *item);
static void ngx_http_cache_turbo_mc_ka_close_handler(ngx_event_t *ev);
static void ngx_http_cache_turbo_mc_ka_dummy_handler(ngx_event_t *ev);


/* Global memcached keepalive pool. */
ngx_http_cache_turbo_memcached_ka_t ngx_http_cache_turbo_memcached_ka;


/* Locate or create the keepalive bucket for addr. Unlike redis, memcached has
 * no auth/TLS/db, so identity is just peer addr. create=0 for lookup only.
 *
 * MC-A1/MC-A2: keepalive is a per-location setting, so this takes clcf and
 * (a) returns NULL when THIS location disabled keepalive -- a keepalive=0
 * location must never borrow from or drain a peer pool another location
 * filled -- and (b) sizes the item array from the configured
 * memcached_keepalive, not from the parse-time ceiling
 * NGX_HTTP_CACHE_TURBO_KEEPALIVE_MAX (65535 items = 2 MiB per peer per worker
 * even for keepalive=1). Mirrors the redis driver. Locations sharing one peer
 * with different N latch the first creator's capacity; the per-op
 * `count >= ka` gate in ka_save still enforces each location's own cap. */
static ngx_http_cache_turbo_memcached_ka_bucket_t *
ngx_http_cache_turbo_mc_ka_bucket(ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_addr_t *addr, ngx_uint_t create)
{
    ngx_uint_t                                 i, max;
    ngx_http_cache_turbo_memcached_ka_t       *ka = &ngx_http_cache_turbo_memcached_ka;
    ngx_http_cache_turbo_memcached_ka_bucket_t *b;

    if (clcf == NULL || clcf->memcached_keepalive <= 0) {
        return NULL;
    }

    for (i = 0; i < ka->nbuckets; i++) {
        b = &ka->buckets[i];
        if (b->socklen == addr->socklen
            && ngx_memcmp(&b->sockaddr, addr->sockaddr, addr->socklen) == 0) {
            return b;
        }
    }

    if (!create) {
        return NULL;
    }

    if (ka->nbuckets >= NGX_HTTP_CACHE_TURBO_MEMCACHED_KA_MAX_BUCKETS) {
        return NULL;
    }

    b = &ka->buckets[ka->nbuckets];
    max = (ngx_uint_t) clcf->memcached_keepalive;

    b->items = ngx_palloc(ngx_cycle->pool,
                          max * sizeof(ngx_http_cache_turbo_memcached_ka_item_t));
    if (b->items == NULL) {
        return NULL;
    }

    ngx_queue_init(&b->cache);
    ngx_queue_init(&b->free);
    for (i = 0; i < max; i++) {
        b->items[i].bucket = b;
        ngx_queue_insert_head(&b->free, &b->items[i].queue);
    }

    b->max = max;
    b->count = 0;
    b->timeout = 60000; /* default, overridden at save time from loc_conf */
    b->socklen = addr->socklen;
    ngx_memcpy(&b->sockaddr, addr->sockaddr, addr->socklen);
    b->inited = 1;
    ka->nbuckets++;

    return b;
}


static ngx_connection_t *
ngx_http_cache_turbo_mc_ka_get(ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_addr_t *addr)
{
    ngx_queue_t                                 *q;
    ngx_connection_t                           *c;
    ngx_http_cache_turbo_memcached_ka_item_t   *item;
    ngx_http_cache_turbo_memcached_ka_bucket_t *b;

    b = ngx_http_cache_turbo_mc_ka_bucket(clcf, addr, 0);
    if (b == NULL || ngx_queue_empty(&b->cache)) {
        return NULL;
    }

    q = ngx_queue_head(&b->cache);
    item = ngx_queue_data(q, ngx_http_cache_turbo_memcached_ka_item_t, queue);
    c = item->connection;

    ngx_queue_remove(q);
    ngx_queue_insert_head(&b->free, q);
    b->count--;
    item->connection = NULL;

    if (c->read->timer_set) {
        ngx_del_timer(c->read);
    }
    c->idle = 0;
    c->read->handler = NULL;
    c->write->handler = NULL;

    return c;
}


static ngx_uint_t
ngx_http_cache_turbo_mc_ka_save(ngx_http_cache_turbo_mc_op_t *op)
{
    ngx_addr_t                                  addr;
    ngx_queue_t                                *q;
    ngx_connection_t                           *c = op->peer.connection;
    ngx_http_cache_turbo_memcached_ka_item_t   *item;
    ngx_http_cache_turbo_memcached_ka_bucket_t *b;
    ngx_http_cache_turbo_loc_conf_t            *clcf;
    ngx_int_t                                   ka;

    /* Only a connection left at a verified reply boundary may be pooled. A
     * partial/fragmented reply, a timeout, an EOF, a write failure or a server
     * error all leave clean=0 -> the stream offset is UNKNOWN, so re-pooling it
     * would desync the next reuse (it would read the leftover bytes as its own
     * reply). Mirrors the Redis driver's clean gate (STAB-1 / v15). */
    if (!op->clean || c == NULL || op->clcf == NULL) {
        return 0;
    }

    clcf = op->clcf;
    ka = clcf->memcached_keepalive;
    if (ka <= 0) {
        return 0;  /* keepalive disabled */
    }

    addr.sockaddr = op->peer.sockaddr;
    addr.socklen = op->peer.socklen;
    addr.name = *op->peer.name;

    b = ngx_http_cache_turbo_mc_ka_bucket(clcf, &addr, 1);
    if (b == NULL || b->count >= (ngx_uint_t) ka) {
        return 0; /* pool full or no pool: close normally */
    }

    if (ngx_queue_empty(&b->free)) {
        return 0;
    }

    /* Second line of defence, mirroring the Redis driver's ka_save peek: the
     * stream must be exactly at a reply boundary, so nothing may be readable
     * here. The parsers' consumed==rlen / line==recv_len gates already ensure
     * that for every reply shape accepted today, making this belt-and-braces
     * rather than a live fix -- but the clean flag is an allowlist-by-omission,
     * and a future pipelined or multi-reply command would silently lose the
     * only check. A readable byte (or a close) means leftover data: don't pool. */
    {
        u_char   scratch[1];
        ssize_t  peek = c->recv(c, scratch, sizeof(scratch));

        if (peek != NGX_AGAIN) {
            return 0;
        }
    }

    q = ngx_queue_head(&b->free);
    item = ngx_queue_data(q, ngx_http_cache_turbo_memcached_ka_item_t, queue);

    ngx_queue_remove(q);
    ngx_queue_insert_head(&b->cache, q);
    b->count++;
    item->connection = c;

    if (c->write->timer_set) {
        ngx_del_timer(c->write);
    }
    if (c->read->timer_set) {
        ngx_del_timer(c->read);
    }

    b->timeout = clcf->memcached_keepalive_timeout
                     ? clcf->memcached_keepalive_timeout : 60000;

    /* An idle pooled connection must carry a close-on-readable handler: when the
     * memcached server drops the idle conn (FIN/RST) or sends unsolicited data,
     * epoll wakes c->read and the handler drops the pooled slot. Leaving the
     * handlers NULL (as this driver used to) meant that wakeup dereferenced a
     * NULL c->read->handler -> worker SIGSEGV. Mirrors the Redis driver. */
    c->data = item;
    c->idle = 1;                           /* core closes on worker shutdown */
    c->read->handler = ngx_http_cache_turbo_mc_ka_close_handler;
    c->write->handler = ngx_http_cache_turbo_mc_ka_dummy_handler;

    if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
        ngx_http_cache_turbo_mc_ka_drop(item);
        return 1;                          /* drop closed it; do not double-close */
    }

    ngx_add_timer(c->read, b->timeout);

    return 1;
}


/* Remove a pooled connection from its bucket, close it, and return the item to
 * the free list. Safe to call from the close handler or the read-event guard. */
static void
ngx_http_cache_turbo_mc_ka_drop(ngx_http_cache_turbo_memcached_ka_item_t *item)
{
    ngx_connection_t                           *c = item->connection;
    ngx_http_cache_turbo_memcached_ka_bucket_t *b = item->bucket;

    ngx_queue_remove(&item->queue);
    ngx_queue_insert_head(&b->free, &item->queue);
    b->count--;
    item->connection = NULL;

    if (c) {
        ngx_close_connection(c);
    }
}


/* Idle pooled connection became readable (peer closed or sent unsolicited data)
 * or the idle timer fired: drop it. */
static void
ngx_http_cache_turbo_mc_ka_close_handler(ngx_event_t *ev)
{
    ngx_connection_t                           *c = ev->data;
    ngx_http_cache_turbo_memcached_ka_item_t   *item = c->data;

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, c->log, 0,
                   "cache_turbo: memcached pooled conn fd:%d dropped (%s)",
                   c->fd, ev->timedout ? "idle timeout" : "peer event");
    ngx_http_cache_turbo_mc_ka_drop(item);
}


static void
ngx_http_cache_turbo_mc_ka_dummy_handler(ngx_event_t *ev)
{
    /* An idle pooled connection should never get a write event; ignore it. */
}


/* S231: this driver's per-worker L2 connect backoff table. */
static ngx_http_cache_turbo_l2_backoff_t  ngx_http_cache_turbo_mc_backoff;

#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
/* Test-only observable, mirrors ngx_http_cache_turbo_redis_test_backoff_skips
 * in the redis driver: bumped exactly once per request that hit the
 * fail-fast backoff path on the memcached peer. */
ngx_atomic_uint_t  ngx_http_cache_turbo_mc_test_backoff_skips = 0;
#endif


static ngx_inline ngx_uint_t
ngx_http_cache_turbo_mc_backoff_active(ngx_addr_t *addr,
    ngx_msec_t backoff_ms)
{
    return ngx_http_cache_turbo_l2_backoff_active(
        &ngx_http_cache_turbo_mc_backoff, addr, backoff_ms);
}


static ngx_inline void
ngx_http_cache_turbo_mc_backoff_arm(ngx_addr_t *addr, ngx_msec_t backoff_ms)
{
    ngx_http_cache_turbo_l2_backoff_arm(&ngx_http_cache_turbo_mc_backoff, addr,
        backoff_ms);
}


static ngx_inline void
ngx_http_cache_turbo_mc_backoff_clear(ngx_addr_t *addr)
{
    ngx_http_cache_turbo_l2_backoff_clear(&ngx_http_cache_turbo_mc_backoff, addr);
}


/* Consume a fresh connection's terminal no-reply classification exactly once.
 * Several write paths dispatch through mc_op_fail() into an op-specific finish
 * helper; clearing the flag here makes that composition idempotent while direct
 * read-side finishes still own their own classification. */
static void
ngx_http_cache_turbo_mc_backoff_fail(ngx_http_cache_turbo_mc_op_t *op)
{
    if (!op->unconnected) {
        return;
    }

    op->unconnected = 0;
    ngx_http_cache_turbo_l2_reason(op,
        NGX_HTTP_CACHE_TURBO_L2_REASON_CONNECT);
    if (op->clcf != NULL) {
        ngx_http_cache_turbo_mc_backoff_arm(&op->clcf->redis_addr,
            op->clcf->redis_connect_backoff);
    }
}


/* Check and account backoff before payload construction or connection reuse. */
static ngx_int_t
ngx_http_cache_turbo_mc_check_backoff(ngx_http_cache_turbo_mc_op_t *op,
    ngx_addr_t *addr)
{
    if (op->clcf != NULL
        && ngx_http_cache_turbo_mc_backoff_active(addr,
               op->clcf->redis_connect_backoff))
    {
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
        ngx_atomic_fetch_add(&ngx_http_cache_turbo_mc_test_backoff_skips, 1);
#endif
        /* A failed start never reaches mc_op_done (the issuer destroys
         * op->pool), so it is accounted here, once. */
        ngx_http_cache_turbo_l2_reason(op,
            NGX_HTTP_CACHE_TURBO_L2_REASON_BACKOFF);
        ngx_http_cache_turbo_mc_l2_account(op);
        return NGX_ERROR;
    }

    return NGX_OK;
}


static ngx_int_t ngx_http_cache_turbo_mc_connect_impl(
    ngx_http_cache_turbo_mc_op_t *op,
    ngx_addr_t *addr, void (*read_handler)(ngx_event_t *),
    ngx_uint_t backoff_checked);

static ngx_int_t
ngx_http_cache_turbo_mc_connect(ngx_http_cache_turbo_mc_op_t *op,
    ngx_addr_t *addr, void (*read_handler)(ngx_event_t *))
{
    return ngx_http_cache_turbo_mc_connect_impl(op, addr, read_handler, 0);
}


/* Open a connection for op and arm the shared write handler. Returns NGX_OK on
 * success (op now owns the connection), NGX_ERROR if it could not start (caller
 * still owns op->pool and must destroy it). */
static ngx_int_t
ngx_http_cache_turbo_mc_connect_impl(ngx_http_cache_turbo_mc_op_t *op,
    ngx_addr_t *addr, void (*read_handler)(ngx_event_t *),
    ngx_uint_t backoff_checked)
{
    ngx_int_t          rc;
    ngx_connection_t  *c;

    /* SET has already checked before constructing its payload. */
    if (!backoff_checked
        && ngx_http_cache_turbo_mc_check_backoff(op, addr) != NGX_OK)
    {
        return NGX_ERROR;
    }

    /* Try keepalive pool first. Gated on THIS location's keepalive setting
     * (MC-A2): with keepalive=0 the documented contract is a fresh connection
     * per op, so it must not borrow -- and thereby drain -- a pool another
     * location filled for the same peer. */
    c = ngx_http_cache_turbo_mc_ka_get(op->clcf, addr);
    if (c != NULL) {
        op->peer.connection = c;
        /* Populate the peer address on the reuse path too: op_done -> ka_save
         * reads op->peer.name/sockaddr to re-pool this connection. On a pooled
         * reuse these were never set (only the fresh-connect branch below did),
         * so ka_save dereferenced a NULL op->peer.name -> worker SIGSEGV. */
        op->peer.sockaddr = addr->sockaddr;
        op->peer.socklen = addr->socklen;
        op->peer.name = &addr->name;
        c->data = op;
        op->read_handler = read_handler;
        c->write->handler = ngx_http_cache_turbo_mc_write;
        c->read->handler = read_handler;

        if (op->timeout) {
            ngx_add_timer(c->write, op->timeout);
        }

        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, c->log, 0,
                       "cache_turbo: memcached reuse pooled fd:%d -> %V",
                       c->fd, addr->name);

        ngx_post_event(c->write, &ngx_posted_events);
        return NGX_OK;
    }

    op->peer.sockaddr = addr->sockaddr;
    op->peer.socklen = addr->socklen;
    op->peer.name = &addr->name;
    op->peer.get = ngx_event_get_peer;
    op->peer.log = ngx_cycle->log;
    op->peer.log_error = NGX_ERROR_ERR;

    rc = ngx_event_connect_peer(&op->peer);
    if (rc == NGX_ERROR || rc == NGX_BUSY || rc == NGX_DECLINED) {
        if (op->peer.connection) {
            ngx_close_connection(op->peer.connection);
            op->peer.connection = NULL;
        }
        if (op->clcf != NULL) {
            ngx_http_cache_turbo_mc_backoff_arm(addr,
                op->clcf->redis_connect_backoff);
        }
        ngx_http_cache_turbo_l2_reason(op,
            NGX_HTTP_CACHE_TURBO_L2_REASON_CONNECT);
        ngx_http_cache_turbo_mc_l2_account(op);
        return NGX_ERROR;
    }

    /* Same "not actually connected yet" reasoning as the redis driver: rc
     * OK/AGAIN only means connect() started without a SYNCHRONOUS error.
     * Backoff is cleared only once a genuine reply byte proves the peer. */
    c = op->peer.connection;
    c->data = op;
    op->unconnected = 1;

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, c->log, 0,
                   "cache_turbo: memcached connect fd:%d -> %V",
                   c->fd, op->peer.name);

    op->read_handler = read_handler;
    c->write->handler = ngx_http_cache_turbo_mc_write;
    c->read->handler = read_handler;

    if (op->timeout) {
        ngx_add_timer(c->write, op->timeout);
    }

    if (rc == NGX_OK) {
        /* Connected immediately. Do NOT run the write handler inline: for a GET
         * an inline failure would resume the request before mc_get parked it
         * (count++), a use-after-free. Post it so I/O runs after mc_get returns. */
        ngx_post_event(c->write, &ngx_posted_events);
    }
    /* rc == NGX_AGAIN: connect in progress, write handler fires when writable */

    return NGX_OK;
}


/* Allocate an op with its own pool (so it can outlive the spawning request)
 * preloaded with the configured timeout. NULL on failure (pool destroyed). */
static ngx_http_cache_turbo_mc_op_t *
ngx_http_cache_turbo_mc_op_create(ngx_http_cache_turbo_loc_conf_t *clcf)
{
    ngx_pool_t                    *pool;
    ngx_http_cache_turbo_mc_op_t  *op;

    pool = ngx_create_pool(ngx_pagesize, ngx_cycle->log);
    if (pool == NULL) {
        return NULL;
    }

    op = ngx_pcalloc(pool, sizeof(ngx_http_cache_turbo_mc_op_t));
    if (op == NULL) {
        ngx_destroy_pool(pool);
        return NULL;
    }

    op->pool = pool;
    op->clcf = clcf;
    op->timeout = clcf->redis_timeout;
    op->vhost = clcf->vhost_binding != NULL ? clcf->vhost_binding->slot : NULL;

    return op;
}


static ngx_int_t
ngx_http_cache_turbo_memcached_set(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, u_char *key_hash,
    u_char *blob, size_t blob_len, time_t fresh_ttl, time_t retain_ttl,
    const ngx_http_cache_turbo_l2_store_ack_t *ack)
{
    ngx_pool_t                    *pool;
    ngx_buf_t                     *b;
    ngx_http_cache_turbo_mc_op_t  *op;
    u_char                        *keybuf, *p;
    size_t                         keylen, hdr;
    ngx_http_cache_turbo_l2_store_ack_t *receipt;

    if (!clcf->redis_enable) {
        return NGX_DECLINED;
    }

    /* memcached rejects an item at/above its 1 MiB ceiling; skip oversize so it
     * delegates to L1-only (or native cache, when stacked) without a wire error.
     * The stored item is the GET-WRONG-KEY envelope + the blob. */
    if (blob_len + NGX_HTTP_CACHE_TURBO_L2ENV_LEN
        >= NGX_HTTP_CACHE_TURBO_MC_MAX_VALUE)
    {
        return NGX_DECLINED;
    }

    /* L2 entry lives as long as the caller says it should (retain_ttl) --
     * the backend no longer derives its own window from fresh_ttl. */
    if (retain_ttl <= 0) {
        return NGX_DECLINED;
    }
    /* memcached interprets an exptime > 30 days as an ABSOLUTE Unix timestamp,
     * not a relative duration. A large relative window would otherwise be read
     * as a timestamp near the epoch and expire instantly — convert it to a real
     * absolute deadline so long-lived objects persist as intended. */
    if (retain_ttl > 60 * 60 * 24 * 30) {
        retain_ttl = ngx_time() + retain_ttl;
    }

    op = ngx_http_cache_turbo_mc_op_create(clcf);
    if (op == NULL) {
        return NGX_ERROR;
    }
    pool = op->pool;
    op->is_store = 1;

    /* Account an armed backoff before allocating the SET payload or receipt. */
    if (ngx_http_cache_turbo_mc_check_backoff(op, &clcf->redis_addr) != NGX_OK) {
        ngx_destroy_pool(pool);
        return NGX_ERROR;
    }

    if (ack != NULL) {
        if (ngx_http_cache_turbo_l2_track_store(pool, &receipt, ack) != NGX_OK) {
            ngx_destroy_pool(pool);
            return NGX_ERROR;
        }
        op->drain_data = receipt;
        op->drain_cb = ngx_http_cache_turbo_l2_store_done;
    }

    keybuf = ngx_pnalloc(pool, clcf->redis_prefix.len + 64);
    if (keybuf == NULL) {
        ngx_destroy_pool(pool);
        return NGX_ERROR;
    }
    keylen = ngx_http_cache_turbo_redis_key(&clcf->redis_prefix, key_hash,
                                            keybuf);

    /* "set <key> 0 <exptime> <bytes>\r\n" + <envelope> + <blob> + "\r\n" */
    hdr = sizeof("set ") - 1 + keylen + sizeof(" 0 ") - 1 + NGX_TIME_T_LEN
          + 1 + NGX_SIZE_T_LEN + 2;
    b = ngx_create_temp_buf(pool, hdr + NGX_HTTP_CACHE_TURBO_L2ENV_LEN
                                  + blob_len + 2);
    if (b == NULL) {
        ngx_destroy_pool(pool);
        return NGX_ERROR;
    }

    p = ngx_sprintf(b->last, "set %*s 0 %T %uz\r\n", keylen, keybuf,
                    retain_ttl, NGX_HTTP_CACHE_TURBO_L2ENV_LEN + blob_len);
    p = ngx_http_cache_turbo_l2env_write(p, key_hash);
    p = ngx_cpymem(p, blob, blob_len);
    *p++ = CR; *p++ = LF;
    b->last = p;
    op->send = b;

    if (ngx_http_cache_turbo_mc_connect_impl(op, &clcf->redis_addr,
            ngx_http_cache_turbo_mc_read_drain, 1) != NGX_OK)
    {
        ngx_destroy_pool(pool);
        return NGX_ERROR;
    }

    return NGX_OK;
}


/*
 * Write the vary marker of a stored variant without lowering the purge
 * generation in L2: a plain SET would put this node's generation over that of
 * a PURGE it has not seen. `gets` reads the resident marker and its cas token,
 * mc_read_marker() compares, and the marker then goes out as `cas`, or as `add`
 * when there is none. A failed `gets`, a resident of a newer generation and a
 * lost race all write nothing. Fire-and-forget with the launch contract of
 * set(). blob is a marker blob: header plus [bits][generation].
 */
ngx_int_t
ngx_http_cache_turbo_memcached_set_marker(
    ngx_http_cache_turbo_loc_conf_t *clcf, u_char *key_hash, u_char *blob,
    time_t retain_ttl)
{
    ngx_pool_t                    *pool;
    ngx_buf_t                     *b;
    ngx_http_cache_turbo_mc_op_t  *op;
    u_char                        *p;
    size_t                         blob_len = NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE
                                              + 2;

    if (!clcf->redis_enable || retain_ttl <= 0) {
        return NGX_DECLINED;
    }

    op = ngx_http_cache_turbo_mc_op_create(clcf);
    if (op == NULL) {
        return NGX_ERROR;
    }
    pool = op->pool;

    /* is_store stays 0 until the store itself is sent: a failed `gets` counts
     * as a failed memcached command, not as a failed store. */
    if (ngx_http_cache_turbo_mc_check_backoff(op, &clcf->redis_addr) != NGX_OK) {
        ngx_destroy_pool(pool);
        return NGX_ERROR;
    }

    ngx_memcpy(op->key_hash, key_hash, sizeof(op->key_hash));
    /* An exptime above 30 days is an absolute time: see memcached_set(). */
    op->exptime = retain_ttl > 60 * 60 * 24 * 30 ? ngx_time() + retain_ttl
                                                 : retain_ttl;

    op->rcap = 1024;                      /* a marker reply is far smaller */
    op->rbuf = ngx_pnalloc(pool, op->rcap);
    op->key.data = ngx_pnalloc(pool, clcf->redis_prefix.len + 64);
    op->marker.len = NGX_HTTP_CACHE_TURBO_L2ENV_LEN + blob_len + 2;
    op->marker.data = ngx_pnalloc(pool, op->marker.len);
    if (op->rbuf == NULL || op->key.data == NULL || op->marker.data == NULL) {
        ngx_destroy_pool(pool);
        return NGX_ERROR;
    }

    op->key.len = ngx_http_cache_turbo_redis_key(&clcf->redis_prefix, key_hash,
                                                 op->key.data);
    p = ngx_http_cache_turbo_l2env_write(op->marker.data, key_hash);
    p = ngx_cpymem(p, blob, blob_len);
    *p++ = CR; *p = LF;

    b = ngx_create_temp_buf(pool, sizeof("gets ") - 1 + op->key.len + 2);
    if (b == NULL) {
        ngx_destroy_pool(pool);
        return NGX_ERROR;
    }
    b->last = ngx_sprintf(b->last, "gets %V\r\n", &op->key);
    op->send = b;

    if (ngx_http_cache_turbo_mc_connect_impl(op, &clcf->redis_addr,
            ngx_http_cache_turbo_mc_read_marker, 1) != NGX_OK)
    {
        ngx_destroy_pool(pool);
        return NGX_ERROR;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_cache_turbo_memcached_retire(ngx_http_cache_turbo_loc_conf_t *clcf,
    u_char *key_hash, const ngx_str_t *version, const ngx_str_t *legacy,
    void (*done)(void *data, ngx_int_t rc), void *data)
{
    ngx_http_cache_turbo_mc_op_t  *op;
    const ngx_str_t               *expected;
    ngx_buf_t                     *b;
    u_char                        *p;

    op = ngx_http_cache_turbo_mc_op_create(clcf);
    if (op == NULL) {
        return NGX_ERROR;
    }
    if (ngx_http_cache_turbo_mc_check_backoff(op, &clcf->redis_addr) != NGX_OK) {
        goto failed;
    }

    op->retire = 1;
    op->versioned = version->len != 0;
    op->drain_cb = done;
    op->drain_data = data;
    expected = op->versioned ? version : legacy;
    op->expected.len = expected->len;
    op->expected.data = ngx_pnalloc(op->pool, expected->len);
    op->key.data = ngx_pnalloc(op->pool, clcf->redis_prefix.len + 64);
    op->rcap = ngx_pagesize * 4;
    op->rbuf = ngx_pnalloc(op->pool, op->rcap);
    op->marker.len = NGX_HTTP_CACHE_TURBO_L2ENV_LEN
                     + sizeof(NGX_HTTP_CACHE_TURBO_MC_RETIRED "\r\n") - 1;
    op->marker.data = ngx_pnalloc(op->pool, op->marker.len);
    if (op->expected.data == NULL || op->key.data == NULL
        || op->rbuf == NULL || op->marker.data == NULL)
    {
        goto failed;
    }

    /* CAS replaces the exact item with a short-lived non-object. An
     * ordinary refill may replace it immediately. */
    op->exptime = 1;
    ngx_memcpy(op->key_hash, key_hash, sizeof(op->key_hash));
    ngx_memcpy(op->expected.data, expected->data, expected->len);
    p = ngx_http_cache_turbo_l2env_write(op->marker.data, key_hash);
    ngx_memcpy(p, NGX_HTTP_CACHE_TURBO_MC_RETIRED "\r\n",
               sizeof(NGX_HTTP_CACHE_TURBO_MC_RETIRED "\r\n") - 1);
    op->key.len = ngx_http_cache_turbo_redis_key(&clcf->redis_prefix, key_hash,
                                                 op->key.data);
    b = ngx_create_temp_buf(op->pool, sizeof("gets ") - 1 + op->key.len + 2);
    if (b == NULL) {
        goto failed;
    }

    b->last = ngx_sprintf(b->last, "gets %V\r\n", &op->key);
    op->send = b;
    if (ngx_http_cache_turbo_mc_connect_impl(op, &clcf->redis_addr,
            ngx_http_cache_turbo_mc_read_marker, 1) != NGX_OK)
    {
        goto failed;
    }
    return NGX_OK;

failed:
    ngx_destroy_pool(op->pool);
    return NGX_ERROR;
}


/* Fire-and-forget a "delete <key>\r\n" for an already-built raw key. The key
 * bytes are copied into the op pool, so they need only be valid for this call. */
static ngx_int_t
ngx_http_cache_turbo_memcached_del_raw_rc(
    ngx_http_cache_turbo_loc_conf_t *clcf, u_char *key, size_t key_len)
{
    ngx_buf_t                     *b;
    ngx_http_cache_turbo_mc_op_t  *op;
    u_char                        *p;

    if (!clcf->redis_enable) {
        return NGX_OK;
    }

    op = ngx_http_cache_turbo_mc_op_create(clcf);
    if (op == NULL) {
        return NGX_ERROR;
    }

    b = ngx_create_temp_buf(op->pool,
                            sizeof("delete ") - 1 + key_len + 2);
    if (b == NULL) {
        ngx_destroy_pool(op->pool);
        return NGX_ERROR;
    }
    p = ngx_cpymem(b->last, "delete ", sizeof("delete ") - 1);
    p = ngx_cpymem(p, key, key_len);
    *p++ = CR; *p++ = LF;
    b->last = p;
    op->send = b;

    if (ngx_http_cache_turbo_mc_connect(op, &clcf->redis_addr,
            ngx_http_cache_turbo_mc_read_drain) != NGX_OK)
    {
        ngx_destroy_pool(op->pool);
        return NGX_ERROR;
    }

    return NGX_OK;
}


static void
ngx_http_cache_turbo_memcached_del_raw(ngx_http_cache_turbo_loc_conf_t *clcf,
    u_char *key, size_t key_len)
{
    (void) ngx_http_cache_turbo_memcached_del_raw_rc(clcf, key, key_len);
}


static ngx_int_t
ngx_http_cache_turbo_memcached_del(ngx_http_cache_turbo_loc_conf_t *clcf,
    u_char *key_hash)
{
    ngx_pool_t  *tmp;
    u_char      *keybuf;
    size_t       keylen;
    ngx_int_t    rc;

    if (!clcf->redis_enable) {
        return NGX_OK;
    }

    /* Build the hex L2 key in a short-lived pool; del_raw copies it before this
     * returns, so the pool can be torn down immediately afterwards. */
    tmp = ngx_create_pool(ngx_pagesize, ngx_cycle->log);
    if (tmp == NULL) {
        return NGX_ERROR;
    }

    keybuf = ngx_pnalloc(tmp, clcf->redis_prefix.len + 64);
    if (keybuf != NULL) {
        keylen = ngx_http_cache_turbo_redis_key(&clcf->redis_prefix, key_hash,
                                                keybuf);
        rc = ngx_http_cache_turbo_memcached_del_raw_rc(clcf, keybuf, keylen);
    } else {
        rc = NGX_ERROR;
    }

    ngx_destroy_pool(tmp);
    return rc;
}


/* The backend's del_cb (contract in ngx_cache_turbo_backend_s): memcached_del,
 * reporting the reply. */
static ngx_int_t
ngx_http_cache_turbo_memcached_del_cb(ngx_http_cache_turbo_loc_conf_t *clcf,
    u_char *key_hash, void (*done)(void *data, ngx_int_t rc),
    size_t done_data_size, void **done_data)
{
    ngx_buf_t                     *b;
    ngx_http_cache_turbo_mc_op_t  *op;

    *done_data = NULL;                    /* only a launch produces one */

    if (!clcf->redis_enable) {
        return NGX_OK;
    }

    op = ngx_http_cache_turbo_mc_op_create(clcf);
    if (op == NULL) {
        return NGX_ERROR;
    }

    b = ngx_create_temp_buf(op->pool, sizeof("delete ") - 1
                                      + clcf->redis_prefix.len + 64 + 2);
    if (b == NULL) {
        goto failed;
    }

    b->last = ngx_cpymem(b->last, "delete ", sizeof("delete ") - 1);
    b->last += ngx_http_cache_turbo_redis_key(&clcf->redis_prefix, key_hash,
                                              b->last);
    *b->last++ = CR;
    *b->last++ = LF;
    op->send = b;

    op->drain_cb = done;

    if (done_data_size > 0) {
        op->drain_data = ngx_pcalloc(op->pool, done_data_size);
        if (op->drain_data == NULL) {
            goto failed;
        }
    }

    if (ngx_http_cache_turbo_mc_connect(op, &clcf->redis_addr,
            ngx_http_cache_turbo_mc_read_drain) != NGX_OK)
    {
        goto failed;
    }

    *done_data = op->drain_data;
    return NGX_DONE;

failed:

    ngx_destroy_pool(op->pool);
    return NGX_ERROR;
}


static ngx_int_t
ngx_http_cache_turbo_memcached_get(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_ctx_t *ctx)
{
    ngx_pool_t                    *pool;
    ngx_buf_t                     *b;
    ngx_pool_cleanup_t            *cln;
    ngx_http_cache_turbo_mc_op_t  *op;
    u_char                        *keybuf, *p;
    size_t                         keylen;

    if (!clcf->redis_enable) {
        return NGX_DECLINED;
    }

    /* CT-STATS-OUTCOMES-L2: as in redis_get, every NGX_DECLINED from here on
     * is a due GET that could not be launched and sets l2_launch_failed (or
     * l2_backoff_skipped); only the not-enabled decline above sets neither. */
    op = ngx_http_cache_turbo_mc_op_create(clcf);
    if (op == NULL) {
        ctx->l2_launch_failed = 1;
        return NGX_DECLINED;
    }
    pool = op->pool;
    op->request = r;
    op->ctx = ctx;
    /* GET-WRONG-KEY: bind the reply to the digest asked for NOW. */
    ngx_memcpy(op->key_hash, ctx->key_hash, sizeof(op->key_hash));

    op->rcap = ngx_pagesize * 4;          /* grows on demand up to MAX_REPLY */
    op->rbuf = ngx_pnalloc(pool, op->rcap);
    keybuf = ngx_pnalloc(pool, clcf->redis_prefix.len + 64);
    if (op->rbuf == NULL || keybuf == NULL) {
        ctx->l2_launch_failed = 1;
        ngx_destroy_pool(pool);
        return NGX_DECLINED;
    }
    keylen = ngx_http_cache_turbo_redis_key(&clcf->redis_prefix, ctx->key_hash,
                                            keybuf);
    op->key.data = keybuf;
    op->key.len = keylen;

    b = ngx_create_temp_buf(pool, sizeof("get ") - 1 + keylen + 2);
    if (b == NULL) {
        ctx->l2_launch_failed = 1;
        ngx_destroy_pool(pool);
        return NGX_DECLINED;
    }
    p = ngx_cpymem(b->last, "get ", sizeof("get ") - 1);
    p = ngx_cpymem(p, keybuf, keylen);
    *p++ = CR; *p++ = LF;
    b->last = p;
    op->send = b;

    /* CT-PARKED-SHUTDOWN: before the connect, so no teardown can run without
     * it; a failed connect destroys the op without mc_op_done, so it cancels
     * the cleanup by hand. No cleanup slot fails the GET: parking without it
     * is the use-after-free this closes. */
    cln = ngx_pool_cleanup_add(r->pool, 0);
    if (cln == NULL) {
        ctx->l2_launch_failed = 1;
        ngx_destroy_pool(pool);
        return NGX_DECLINED;
    }
    cln->handler = ngx_http_cache_turbo_mc_get_detach;
    cln->data = op;
    op->req_cln = cln;

    if (ngx_http_cache_turbo_mc_connect(op, &clcf->redis_addr,
            ngx_http_cache_turbo_mc_read_get) != NGX_OK)
    {
        /* CT-STATS-OUTCOMES-L2: see redis_get -- counted once per request
         * by the access phase from these ctx bits. */
        if (op->reason == NGX_HTTP_CACHE_TURBO_L2_REASON_BACKOFF) {
            ctx->l2_backoff_skipped = 1;
        } else {
            ctx->l2_launch_failed = 1;
        }
        cln->handler = NULL;
        op->req_cln = NULL;
        ngx_destroy_pool(pool);
        return NGX_DECLINED;
    }
    CT_PARK_ENTER(r, op)
    /* Parked: hold a reference so the request survives until the reply resumes
     * it (released by ngx_http_finalize_request(NGX_DONE) in get_finish). A
     * terminate frees the request regardless of it; req_cln then tears the op
     * down (mc_get_detach), so the reply never reaches get_finish. */
    r->main->count++;
    r->write_event_handler = ngx_http_cache_turbo_parked_handler;

    return NGX_AGAIN;
}


/* Shared write handler: drain op->send to the socket, then install the read
 * handler and wait for the reply. */
static void
ngx_http_cache_turbo_mc_write(ngx_event_t *wev)
{
    ssize_t                        n;
    ngx_buf_t                     *b;
    ngx_connection_t              *c;
    ngx_http_cache_turbo_mc_op_t  *op;

    c = wev->data;
    op = c->data;

    /* S231: see the identical contract in the Redis write handler. A fresh
     * connection stays unproven until a reply byte arrives, so every terminal
     * write failure consumes its no-reply classification exactly once. */
    if (wev->timedout) {
        ngx_log_error(NGX_LOG_INFO, c->log, NGX_ETIMEDOUT,
                      "cache_turbo: memcached write timed out");
        ngx_http_cache_turbo_l2_reason(op,
            NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT);
        ngx_http_cache_turbo_mc_op_fail(op);
        return;
    }

    b = op->send;

    /* HARD-L3d: a readiness event after the command went out (EPOLLET
     * reports EPOLLOUT with every EPOLLIN of the reply). The read deadline
     * was armed once, by the send that emptied the buffer; re-running that
     * tail would push it out on every dripped chunk. See redis_write. */
    if (b->pos == b->last) {
        if (ngx_handle_write_event(wev, 0) != NGX_OK) {
            ngx_http_cache_turbo_l2_reason(op,
                NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER);
            ngx_http_cache_turbo_mc_op_fail(op);
        }
        return;
    }

    while (b->pos < b->last) {
        /* loop condition: pos < last, so the span is positive */
        n = c->send(c, b->pos, (size_t) (b->last - b->pos));

        if (n == NGX_AGAIN) {
            if (ngx_handle_write_event(wev, 0) != NGX_OK) {
                ngx_http_cache_turbo_l2_reason(op,
                    NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER);
                ngx_http_cache_turbo_mc_op_fail(op);
            }
            return;
        }
        if (n == NGX_ERROR || n == 0) {
            ngx_http_cache_turbo_mc_op_fail(op);
            return;
        }
        /* A successful send only proves that the local socket accepted bytes;
         * a peer can accept the command and close before replying. Keep this
         * connection unproven until the first successful recv(), where both
         * memcached read paths clear the flag and any armed backoff. */
        b->pos += n;
    }

    /* fully sent; switch the timer onto the read side and wait for the reply.
     * Reached once per op: the early return above stops later readiness
     * events from re-arming it. */
    if (wev->timer_set) {
        ngx_del_timer(wev);
    }
    if (ngx_handle_write_event(wev, 0) != NGX_OK) {
        ngx_http_cache_turbo_l2_reason(op,
            NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER);
        ngx_http_cache_turbo_mc_op_fail(op);
        return;
    }
    if (op->timeout) {
        ngx_add_timer(c->read, op->timeout);
    }

    c->read->handler = op->read_handler;
    c->read->handler(c->read);
}


/* Failure reason of a reply a reader refused (a GET mc_parse() rejected, or
 * a SET/DELETE reply that is not its acknowledgement). Exactly one complete
 * line filling the whole buffer that is a memcached error line ("ERROR",
 * "CLIENT_ERROR ...", "SERVER_ERROR ...") or a failure status ("NOT_STORED",
 * "EXISTS", "NOT_FOUND") is a framed error reply (OTHER). Anything else (an
 * unknown or garbled line, a bare LF inside the line, malformed VALUE
 * framing, bytes past the line) is PROTOCOL. */
static ngx_uint_t
ngx_http_cache_turbo_mc_error_reason(u_char *p, size_t len)
{
    u_char  *cr;
    size_t   n;

    cr = ngx_strlchr(p, p + len, CR);
    if (cr == NULL || (size_t) (cr - p) + 2 != len || cr[1] != LF
        || ngx_strlchr(p, cr, LF) != NULL)
    {
        return NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL;
    }

    n = (size_t) (cr - p);

    if ((n == sizeof("ERROR") - 1 && ngx_strncmp(p, "ERROR", n) == 0)
        || (n == sizeof("NOT_STORED") - 1
            && ngx_strncmp(p, "NOT_STORED", n) == 0)
        || (n == sizeof("EXISTS") - 1 && ngx_strncmp(p, "EXISTS", n) == 0)
        || (n == sizeof("NOT_FOUND") - 1
            && ngx_strncmp(p, "NOT_FOUND", n) == 0))
    {
        return NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER;
    }

    if (n >= sizeof("SERVER_ERROR") - 1
        && (ngx_strncmp(p, "SERVER_ERROR", sizeof("SERVER_ERROR") - 1) == 0
            || ngx_strncmp(p, "CLIENT_ERROR", sizeof("CLIENT_ERROR") - 1) == 0)
        && (n == sizeof("SERVER_ERROR") - 1
            || p[sizeof("SERVER_ERROR") - 1] == ' '))
    {
        return NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER;
    }

    return NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL;
}


/* SET/DELETE reply drain. The command is durable the moment memcached ACKs, and
 * only a del_cb asks for the RESULT (mc_op_done reports it) — but the connection may only be POOLED once a COMPLETE
 * single-line ack is framed with nothing trailing it. A TCP fragment ("STOR"
 * now, "ED\r\n" later), a timeout, an EOF/error, an unrecognized/error reply, or
 * extra bytes past the ack's CRLF all leave clean=0 so the connection is closed
 * rather than re-pooled into a desynced reuse (mirrors redis_read_drain STAB-1). */
static void
ngx_http_cache_turbo_mc_read_drain(ngx_event_t *rev)
{
    ssize_t                        n;
    size_t                         line;
    ngx_uint_t                     ack, word, reason;
    u_char                        *lf;
    ngx_connection_t              *c;
    ngx_http_cache_turbo_mc_op_t  *op;

    c = rev->data;
    op = c->data;

    if (rev->timedout) {
        ngx_log_error(NGX_LOG_INFO, c->log, NGX_ETIMEDOUT,
                      "cache_turbo: memcached read timed out");
        /* Fire-and-forget SET/DELETE bypasses mc_op_fail(); consume the
         * no-reply classification here before teardown. */
        ngx_http_cache_turbo_l2_reason(op,
            NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT);
        ngx_http_cache_turbo_mc_backoff_fail(op);
        ngx_http_cache_turbo_mc_op_done(op);   /* clean stays 0: not pooled */
        return;
    }

    for ( ;; ) {
        if (op->recv_len >= sizeof(op->recv)) {
            /* A SET/DELETE ack ("STORED\r\n" etc.) never fills 128 bytes; if one
             * somehow does, don't pool rather than grow unbounded. */
            ngx_http_cache_turbo_l2_reason(op,
                NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL);
            ngx_http_cache_turbo_mc_op_done(op);
            return;
        }

        n = c->recv(c, op->recv + op->recv_len,
                    sizeof(op->recv) - op->recv_len);

        if (n == NGX_AGAIN) {
            if (ngx_handle_read_event(rev, 0) != NGX_OK) {
                ngx_http_cache_turbo_l2_reason(op,
                    NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER);
                ngx_http_cache_turbo_mc_backoff_fail(op);
                ngx_http_cache_turbo_mc_op_done(op);
            }
            return;
        }
        if (n == NGX_ERROR || n == 0) {
            /* Peer closed/errored before the ack framed: don't pool. */
            op->incomplete_reply = op->recv_len != 0;
            ngx_http_cache_turbo_mc_backoff_fail(op);   /* CONNECT, or: */
            ngx_http_cache_turbo_l2_reason(op,
                NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER);
            ngx_http_cache_turbo_mc_op_done(op);
            return;
        }

        /* S231: a genuine reply byte proves the peer accepted the
         * connection. */
        if (op->unconnected) {
            op->unconnected = 0;
            if (op->clcf != NULL) {
                ngx_http_cache_turbo_mc_backoff_clear(&op->clcf->redis_addr);
            }
        }

        op->recv_len += (size_t) n;

        /* Need a complete CRLF-terminated reply line before deciding. */
        lf = ngx_strlchr(op->recv, op->recv + op->recv_len, LF);
        if (lf == NULL) {
            continue;                          /* line not complete yet */
        }
        if (lf == op->recv || lf[-1] != CR) {
            ngx_http_cache_turbo_l2_reason(op,
                NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL);
            ngx_http_cache_turbo_mc_op_done(op);   /* malformed framing */
            return;
        }

        line = (size_t) (lf + 1 - op->recv);   /* bytes through the CRLF */

        /* Poolable only when the reply is a recognized single-line ack AND the
         * server sent nothing past its CRLF (extra bytes => stream desync on the
         * next reuse). Any error/unknown reply keeps clean=0 -> conn closed. */
        /* R4-3: choose the status comparison by first byte and length. */
        ack = 0;
        word = 0;

        /* The ack must be the exact whole line ("STORED\r\n"), never a
         * prefix of a longer word: "STOREDX\r\n" reaches the classifier.
         * `word` marks an exact status word; `ack` additionally requires
         * that the word answers THIS op: STORED acknowledges a store only,
         * DELETED a DELETE only, NOT_FOUND a DELETE or a cas. The drain has
         * exactly three senders (mc_set, mc_delete and mc_store_marker), so
         * op->is_store with is_add and is_cas names the op. EXISTS and
         * NOT_FOUND for a cas and NOT_STORED for an add mean that another
         * writer was first: nothing was written, which is the answer the
         * marker write asked for. */
        if (line == op->recv_len) {
            switch (op->recv[0]) {
            case 'S':
                word = (line == sizeof("STORED\r\n") - 1
                        && ngx_strncmp(op->recv, "STORED\r\n", line) == 0);
                ack = (word && op->is_store);
                break;
            case 'D':
                word = (line == sizeof("DELETED\r\n") - 1
                        && ngx_strncmp(op->recv, "DELETED\r\n", line) == 0);
                ack = (word && !op->is_store);
                break;
            case 'N':
                if (line == sizeof("NOT_STORED\r\n") - 1) {
                    word = (ngx_strncmp(op->recv, "NOT_STORED\r\n", line)
                            == 0);
                    ack = (word && op->is_add);
                    break;
                }
                word = (line == sizeof("NOT_FOUND\r\n") - 1
                        && ngx_strncmp(op->recv, "NOT_FOUND\r\n", line) == 0);
                ack = (word && (!op->is_store || op->is_cas));
                break;
            default:
                word = (line == sizeof("EXISTS\r\n") - 1
                        && ngx_strncmp(op->recv, "EXISTS\r\n", line) == 0);
                ack = (word && op->is_cas);
            }
        }

        if (ack) {
            op->clean = 1;
            if (op->retire && op->recv[0] == 'E') {
                op->drain_failed = 1;      /* lost CAS: revalidation unproven */
            }
        } else {
            /* Bytes past the line are a framing violation (PROTOCOL). A
             * single framed error line or failure status (SERVER_ERROR,
             * CLIENT_ERROR, NOT_STORED, ...) is an error reply (OTHER), and
             * so is a status word that answers the other op (a SET answered
             * DELETED or NOT_FOUND, a DELETE answered STORED); an unknown
             * line is PROTOCOL, the same rule as a GET. */
            if (line != op->recv_len) {
                reason = NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL;

            } else if (word) {
                reason = NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER;

            } else {
                reason = ngx_http_cache_turbo_mc_error_reason(op->recv,
                                                              op->recv_len);
            }

            ngx_http_cache_turbo_l2_reason(op, reason);
            ngx_log_error(NGX_LOG_INFO, c->log, 0,
                          "cache_turbo: memcached reply not poolable: %*s",
                          (size_t) (op->recv_len > 64 ? 64 : op->recv_len),
                          op->recv);
        }

        ngx_http_cache_turbo_mc_op_done(op);
        return;
    }
}


/*
 * Append one recv() of reply bytes into op->rbuf, growing it (bounded by
 * MAX_REPLY) when full. Returns:
 *   NGX_OK    - op->rlen advanced; caller should re-parse
 *   NGX_AGAIN - nothing readable yet, read event re-armed; caller must return
 *   NGX_ERROR - cap exceeded, alloc failed, or the peer closed/errored
 */
static ngx_int_t
ngx_http_cache_turbo_mc_fill(ngx_http_cache_turbo_mc_op_t *op, ngx_event_t *rev)
{
    ssize_t            n;
    u_char            *nbuf;
    size_t             ncap;
    ngx_connection_t  *c = rev->data;

    if (op->rlen == op->rcap) {
        if (op->rcap >= NGX_HTTP_CACHE_TURBO_MC_MAX_REPLY) {
            ngx_http_cache_turbo_l2_reason(op,
                NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL);
            return NGX_ERROR;
        }
        ncap = op->rcap * 2;
        if (ncap > NGX_HTTP_CACHE_TURBO_MC_MAX_REPLY) {
            ncap = NGX_HTTP_CACHE_TURBO_MC_MAX_REPLY;
        }
        nbuf = ngx_pnalloc(op->pool, ncap);
        if (nbuf == NULL) {
            ngx_http_cache_turbo_l2_reason(op,
                NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER);
            return NGX_ERROR;
        }
        ngx_memcpy(nbuf, op->rbuf, op->rlen);
        (void) ngx_pfree(op->pool, op->rbuf);
        op->rbuf = nbuf;
        op->rcap = ncap;
    }

    n = c->recv(c, op->rbuf + op->rlen, op->rcap - op->rlen);

    if (n == NGX_AGAIN) {
        if (ngx_handle_read_event(rev, 0) != NGX_OK) {
            ngx_http_cache_turbo_l2_reason(op,
                NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER);
            return NGX_ERROR;
        }
        return NGX_AGAIN;
    }
    if (n == NGX_ERROR || n == 0) {
        /* Before any reply byte the caller's terminal backoff_fail() tags
         * CONNECT; after one, the peer dropped a live exchange. */
        op->incomplete_reply = op->rlen != 0;
        if (!op->unconnected) {
            ngx_http_cache_turbo_l2_reason(op,
                NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER);
        }
        return NGX_ERROR;
    }

    /* S231: a genuine reply byte proves the peer accepted the connection --
     * see mc_op_fail()'s comment. */
    if (op->unconnected) {
        op->unconnected = 0;
        if (op->clcf != NULL) {
            ngx_http_cache_turbo_mc_backoff_clear(&op->clcf->redis_addr);
        }
    }

    op->rlen += (size_t) n;
    return NGX_OK;
}


/*
 * Parse an accumulated GET reply in op->rbuf[0..op->rlen]. memcached text:
 *   VALUE <key> <flags> <bytes>[ <cas>]\r\n<data>\r\nEND\r\n   (hit)
 *   END\r\n                                                    (definitive miss)
 *   ERROR / CLIENT_ERROR / SERVER_ERROR ...\r\n                (server failure)
 * Returns:
 *   NGX_OK       - data complete; blob/blob_len point into rbuf
 *   NGX_AGAIN    - need more bytes
 *   NGX_DECLINED - DEFINITIVE miss: exactly one "END" line. The key is absent.
 *   NGX_ERROR    - not a usable answer: an ERROR/CLIENT_ERROR/SERVER_ERROR reply,
 *                  a malformed header line (a bare LF included), an unparsable
 *                  field, a VALUE line naming another key than op->key, flags
 *                  outside a decimal u32, or bytes behind a complete hit or
 *                  miss. The request still proceeds as a miss, but L2's answer
 *                  is UNKNOWN.
 *
 * ⚠ The NGX_DECLINED / NGX_ERROR split is load-bearing: only NGX_DECLINED may arm
 * the L13 negative memo. Collapsing them (as this function did before) lets a
 * server error assert "this key is absent" -- see node_t.l2_neg_until. Mirrors
 * ngx_http_cache_turbo_redis_parse().
 */
static ngx_int_t
ngx_http_cache_turbo_mc_parse(ngx_http_cache_turbo_mc_op_t *op,
    u_char **blob, size_t *blob_len, size_t *consumed)
{
    u_char    *p, *end, *cr, *q, *sp, *data, *tail;
    uint32_t   flags, d;
    ngx_int_t  len;

    p = op->rbuf;
    end = op->rbuf + op->rlen;

    if (p == end) {
        return NGX_AGAIN;
    }

    /* locate the end of the first line (CRLF). A bare LF before it is
     * malformed framing: refuse it now instead of waiting (until the read
     * timeout) for a CR a peer that ends its lines with LF never sends. A
     * line that so far ends on its CR still waits for the LF. */
    cr = ngx_strlchr(p, end, CR);
    if (ngx_strlchr(p, cr != NULL ? cr : end, LF) != NULL) {
        return NGX_ERROR;                  /* bare LF: malformed */
    }
    if (cr == NULL || cr + 1 >= end) {
        return NGX_AGAIN;                  /* header line not complete yet */
    }
    if (cr[1] != LF) {
        return NGX_ERROR;                  /* malformed */
    }

    /* THE definitive miss: exactly one bare "END" line. The only parse
     * outcome that may arm the L13 negative memo. Bytes behind it are a
     * desynced stream, not a miss: NGX_ERROR, as for a hit below and the
     * Redis nil. */
    if (cr - p == 3 && ngx_strncmp(p, "END", 3) == 0) {
        if (cr + 2 != end) {
            return NGX_ERROR;
        }
        *consumed = (size_t) (cr + 2 - op->rbuf);   /* through "END\r\n" */
        return NGX_DECLINED;
    }

    /* hit: must start with "VALUE " */
    if (cr - p < (ssize_t) (sizeof("VALUE ") - 1)
        || ngx_strncmp(p, "VALUE ", sizeof("VALUE ") - 1) != 0)
    {
        return NGX_ERROR;                  /* ERROR / CLIENT_ERROR / unexpected */
    }

    /* fields after "VALUE ": <key> <flags> <bytes>[ <cas>], up to cr */
    q = p + sizeof("VALUE ") - 1;

    /* Every field failure below is a malformed VALUE header, not a miss: the
     * server said it HAS the key and we failed to read its framing. */
    sp = ngx_strlchr(q, cr, ' ');          /* end of key */
    if (sp == NULL) {
        return NGX_ERROR;
    }

    /* The reply must be for the key we asked for: a VALUE line naming another
     * key is a desynchronised or misrouted stream, not a hit. */
    if ((size_t) (sp - q) != op->key.len
        || ngx_memcmp(q, op->key.data, op->key.len) != 0)
    {
        return NGX_ERROR;
    }
    q = sp + 1;

    sp = ngx_strlchr(q, cr, ' ');          /* end of flags */
    if (sp == NULL || sp == q) {
        return NGX_ERROR;
    }

    /* <flags> is memcached's 32-bit client flags word: non-empty decimal
     * digits, at most 4294967295. The value is unused; anything else is not a
     * reply a memcached server sends. */
    for (flags = 0; q < sp; q++) {
        if (*q < '0' || *q > '9') {
            return NGX_ERROR;
        }
        d = (uint32_t) (*q - '0');
        if (flags > (NGX_MAX_UINT32_VALUE - d) / 10) {
            return NGX_ERROR;              /* over u32 */
        }
        flags = flags * 10 + d;
    }
    q = sp + 1;                            /* start of <bytes> */

    sp = ngx_strlchr(q, cr, ' ');          /* optional <cas> separator */
    /* <bytes> ends at sp or cr, both >= q: sp was searched for from q, and q
     * (one past the flags separator) is <= cr. */
    len = ngx_atoi(q, (size_t) ((sp ? sp : cr) - q));
    if (len == NGX_ERROR || len < 0) {
        return NGX_ERROR;
    }
    if (len > NGX_HTTP_CACHE_TURBO_MC_MAX_VALUE) {
        return NGX_ERROR;                  /* refuse absurd payloads */
    }

    data = cr + 2;                         /* payload starts after header CRLF */

    /* need: <data> + "\r\n" + "END\r\n" */
    if (end - data < len + (ssize_t) (sizeof("\r\nEND\r\n") - 1)) {
        return NGX_AGAIN;
    }

    /* Validate the EXACT trailer. A corrupt/short value whose declared <bytes>
     * doesn't line up with a real "\r\nEND\r\n" is malformed, not a hit: treat
     * it as NGX_ERROR so the stream offset is deemed unknown and the connection
     * is not pooled (a later reuse would resync mid-reply). */
    if (ngx_strncmp(data + len, "\r\nEND\r\n", sizeof("\r\nEND\r\n") - 1) != 0) {
        return NGX_ERROR;
    }

    /* A hit is exactly one frame. Bytes behind it (a second END, a pipelined
     * reply) mean the stream is not where we think it is: refuse the hit too,
     * not only the pooling, as the Redis GET parser does. */
    tail = data + len + (sizeof("\r\nEND\r\n") - 1);
    if (tail != end) {
        return NGX_ERROR;
    }

    *blob = data;
    *blob_len = (size_t) len;
    *consumed = (size_t) (tail - op->rbuf);
    return NGX_OK;
}


/* GET reply: accumulate, parse, then resume the parked request with the value
 * (hit) or a miss. */
static void
ngx_http_cache_turbo_mc_read_get(ngx_event_t *rev)
{
    u_char                        *blob;
    size_t                         blob_len, consumed;
    ngx_int_t                      rc;
    ngx_connection_t              *c;
    ngx_http_cache_turbo_mc_op_t  *op;

    c = rev->data;
    op = c->data;

    if (rev->timedout) {
        ngx_log_error(NGX_LOG_INFO, c->log, NGX_ETIMEDOUT,
                      "cache_turbo: memcached GET timed out");
        /* L13: transport failure, NOT a definitive miss -- must not arm the memo.
         * clean stays 0: a half-read reply is on the wire, don't pool. */
        ngx_http_cache_turbo_l2_reason(op,
            NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT);
        ngx_http_cache_turbo_mc_get_finish(op, NGX_ERROR, NULL, 0);
        return;
    }

    for ( ;; ) {
        rc = ngx_http_cache_turbo_mc_fill(op, rev);
        if (rc == NGX_AGAIN) {
            return;                        /* wait for more, or re-arm failed */
        }
        if (rc == NGX_ERROR) {
            /* cap/alloc/closed connection: L2's answer is UNKNOWN; not poolable */
            ngx_http_cache_turbo_mc_get_finish(op, NGX_ERROR, NULL, 0);
            return;
        }

        consumed = 0;
        rc = ngx_http_cache_turbo_mc_parse(op, &blob, &blob_len, &consumed);
        if (rc == NGX_AGAIN) {
            continue;                      /* read more */
        }
        if (rc == NGX_ERROR) {
            /* server error / malformed: stream offset UNKNOWN, must not pool
             * (clean stays 0) and must NOT arm the L13 memo. A framed
             * server error reply is OTHER, anything unframeable PROTOCOL. */
            ngx_http_cache_turbo_l2_reason(op,
                ngx_http_cache_turbo_mc_error_reason(op->rbuf, op->rlen));
            ngx_http_cache_turbo_mc_get_finish(op, NGX_ERROR, NULL, 0);
            return;
        }

        /* rc is NGX_OK (hit) or NGX_DECLINED (bare END, definitive miss): a
         * complete, well-framed reply was consumed. The connection is poolable
         * ONLY if the server sent nothing past it -- trailing bytes mean an
         * unexpected pipelined/garbage tail and a later reuse would desync. */
        if (consumed == op->rlen) {
            op->clean = 1;
        }

        if (rc == NGX_OK) {
            ngx_http_cache_turbo_mc_get_finish(op, NGX_OK, blob, blob_len);
        } else {
            /* NGX_DECLINED = definitive miss, may arm the L13 memo. */
            ngx_http_cache_turbo_mc_get_finish(op, NGX_DECLINED, NULL, 0);
        }
        return;
    }
}


/* Does the value of a `gets` reply hold a vary marker of a newer purge
 * generation than the one to be written? Anything that is no marker of this
 * key is not newer: the marker replaces it. */
static ngx_uint_t
ngx_http_cache_turbo_mc_marker_newer(ngx_http_cache_turbo_mc_op_t *op,
    u_char *blob, size_t blob_len)
{
    ngx_http_cache_turbo_blob_hdr_t  bh;

    if (ngx_http_cache_turbo_l2env_strip(op->key_hash, &blob, &blob_len)
            != NGX_OK
        || blob_len != NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + 2
        || ngx_http_cache_turbo_blob_validate(blob, blob_len, &bh, NULL, NULL,
                                              NULL, NULL, NULL, 0) != NGX_OK
        || bh.headers_len != 0 || bh.body_len != 2)
    {
        return 0;
    }

    /* The generation is the last byte before the CRLF of op->marker. */
    return ngx_http_cache_turbo_marker_gen_newer(
               blob[NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + 1],
               op->marker.data[op->marker.len - 3]);
}


static ngx_int_t
ngx_http_cache_turbo_mc_retire_matches(ngx_http_cache_turbo_mc_op_t *op,
    u_char *blob, size_t len)
{
    const u_char  *version, *old = op->expected.data;
    uint16_t       difference;

    if (ngx_http_cache_turbo_l2env_strip(op->key_hash, &blob, &len) != NGX_OK) {
        return NGX_DECLINED;
    }

    if (len == sizeof(NGX_HTTP_CACHE_TURBO_MC_RETIRED) - 1
        && ngx_memcmp(blob, NGX_HTTP_CACHE_TURBO_MC_RETIRED, len) == 0)
    {
        return NGX_DECLINED;
    }

    if (op->versioned) {
        version = ngx_http_cache_turbo_publication(blob, len);
        if (version == NULL) {
            return len >= NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE
                   ? NGX_ERROR : NGX_DECLINED;
        }
        return ngx_memcmp(version, old, NGX_HTTP_CACHE_TURBO_PUBLICATION_LEN)
               == 0 ? NGX_OK : NGX_DECLINED;
    }

    if (len != op->expected.len) {
        return NGX_ERROR;
    }

    difference = ngx_http_cache_turbo_get_u16(blob + 6)
                 ^ ngx_http_cache_turbo_get_u16(old + 6);
    return (difference & ~(NGX_HTTP_CACHE_TURBO_BLOBF_HDRS_VETTED
                            | NGX_HTTP_CACHE_TURBO_BLOBF_COMPRESSIBLE)) == 0
        && ngx_memcmp(blob, old, 6) == 0
        && ngx_memcmp(blob + 8, old + 8, len - 8) == 0 ? NGX_OK : NGX_ERROR;
}


/* The <cas> field of a VALUE line that mc_parse() accepted; `data` is the value
 * behind it. NGX_ERROR: no such field, or not a decimal of 1 to 20 digits. */
static ngx_int_t
ngx_http_cache_turbo_mc_cas_token(ngx_http_cache_turbo_mc_op_t *op,
    u_char *data, ngx_str_t *token)
{
    u_char      *p, *q, *end;
    ngx_uint_t   i;

    /* "VALUE <key> " is op->key by mc_parse(); skip <flags> and <bytes>. */
    p = op->rbuf + sizeof("VALUE ") - 1 + op->key.len + 1;
    end = data - 2;

    for (i = 0; i < 2; i++) {
        p = ngx_strlchr(p, end, ' ');
        if (p == NULL) {
            return NGX_ERROR;
        }
        p++;
    }

    if (p == end || end - p > 20) {
        return NGX_ERROR;
    }

    for (q = p; q < end; q++) {
        if (*q < '0' || *q > '9') {
            return NGX_ERROR;
        }
    }

    token->data = p;
    token->len = (size_t) (end - p);
    return NGX_OK;
}


/* Second half of a marker write: send the `cas` (or, with no token, the `add`)
 * on the connection whose `gets` reply was read completely. */
static void
ngx_http_cache_turbo_mc_store_marker(ngx_http_cache_turbo_mc_op_t *op,
    ngx_str_t *token)
{
    ngx_buf_t         *b;
    ngx_connection_t  *c = op->peer.connection;

    b = ngx_create_temp_buf(op->pool, sizeof("cas  0   \r\n") - 1 + op->key.len
                                      + NGX_TIME_T_LEN + NGX_SIZE_T_LEN
                                      + token->len + op->marker.len);
    if (b == NULL) {
        ngx_http_cache_turbo_mc_op_fail(op);
        return;
    }

    if (token->len != 0) {
        op->is_cas = 1;
        b->last = ngx_sprintf(b->last, "cas %V 0 %T %uz %V\r\n", &op->key,
                              op->exptime, op->marker.len - 2, token);
    } else {
        op->is_add = 1;
        b->last = ngx_sprintf(b->last, "add %V 0 %T %uz\r\n", &op->key,
                              op->exptime, op->marker.len - 2);
    }
    b->last = ngx_cpymem(b->last, op->marker.data, op->marker.len);

    op->is_store = 1;
    op->send = b;
    op->read_handler = ngx_http_cache_turbo_mc_read_drain;
    c->read->handler = ngx_http_cache_turbo_mc_read_drain;

    /* The new command gets its own write deadline and then read deadline. */
    if (c->read->timer_set) {
        ngx_del_timer(c->read);
    }
    if (op->timeout) {
        ngx_add_timer(c->write, op->timeout);
    }

    ngx_http_cache_turbo_mc_write(c->write);
}


/* `gets` reply of a marker write: compare, then store or stop. A reply that is
 * not complete and well-formed ends the op with clean == 0, so its connection
 * is closed and nothing is written. */
static void
ngx_http_cache_turbo_mc_read_marker(ngx_event_t *rev)
{
    u_char                        *blob;
    size_t                         blob_len, consumed;
    ngx_int_t                      rc;
    ngx_str_t                      token;
    ngx_connection_t              *c;
    ngx_http_cache_turbo_mc_op_t  *op;

    c = rev->data;
    op = c->data;

    if (rev->timedout) {
        ngx_log_error(NGX_LOG_INFO, c->log, NGX_ETIMEDOUT,
                      "cache_turbo: memcached marker read timed out");
        ngx_http_cache_turbo_l2_reason(op,
            NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT);
        ngx_http_cache_turbo_mc_op_fail(op);
        return;
    }

    do {
        rc = ngx_http_cache_turbo_mc_fill(op, rev);
        if (rc == NGX_AGAIN) {
            return;
        }
        if (rc == NGX_ERROR) {
            ngx_http_cache_turbo_mc_op_fail(op);
            return;
        }

        rc = ngx_http_cache_turbo_mc_parse(op, &blob, &blob_len, &consumed);
    } while (rc == NGX_AGAIN);

    ngx_str_null(&token);

    if (rc == NGX_OK) {
        rc = ngx_http_cache_turbo_mc_cas_token(op, blob, &token);
        if (rc == NGX_OK) {
            if (op->retire) {
                rc = ngx_http_cache_turbo_mc_retire_matches(op, blob, blob_len);
            } else if (ngx_http_cache_turbo_mc_marker_newer(op, blob, blob_len)) {
                rc = NGX_DECLINED;
            }
        }
        if (rc == NGX_DECLINED || (op->retire && rc == NGX_ERROR
                                  && token.len != 0)) {
            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0,
                           "cache_turbo: memcached conditional write declined");
            /* mc_parse() refuses bytes behind the reply: a reply boundary. */
            op->clean = 1;
            op->drain_failed = (rc == NGX_ERROR);
            ngx_http_cache_turbo_mc_op_done(op);
            return;
        }
    }

    if (rc == NGX_ERROR) {
        ngx_http_cache_turbo_l2_reason(op,
            ngx_http_cache_turbo_mc_error_reason(op->rbuf, op->rlen));
        ngx_http_cache_turbo_mc_op_fail(op);
        return;
    }

    if (op->retire && rc == NGX_DECLINED) {
        op->clean = 1;
        ngx_http_cache_turbo_mc_op_done(op);
        return;
    }

    /* NGX_OK: replace that value. NGX_DECLINED: the key is absent, no token. */
    ngx_http_cache_turbo_mc_store_marker(op, &token);
}


/* CT-STATS-VHOST-BACKEND: turn op->reason into exactly one increment of the
 * issuing vhost slot's memcached counters. Called from mc_op_done() and from
 * mc_connect()'s failure branches (a failed start never reaches mc_op_done);
 * the accounted latch makes a second call a no-op whichever ran first. reason
 * 0 (the op succeeded) and an op without a slot count nothing. memcached has
 * no AUTH or TLS, so its auth_tls counter stays 0 by construction. */
static void
ngx_http_cache_turbo_mc_l2_account(ngx_http_cache_turbo_mc_op_t *op)
{
    ngx_atomic_t                          *n;
    ngx_http_cache_turbo_vhost_backend_t  *b;

    if (op->accounted) {
        return;
    }

    op->accounted = 1;

    /* CT-STATS-OUTCOMES-L2: a failed object SET also moves the zone, under
     * the same latch -- see the redis twin. */
    if (op->is_store && op->reason != NGX_HTTP_CACHE_TURBO_L2_REASON_NONE) {
        ngx_http_cache_turbo_shm_l2_store_failed(op->clcf, op->reason);
    }

    if (op->vhost == NULL) {
        return;
    }

    /* CT-STATS-REACHABILITY-LOG: see the redis twin. */
    ngx_http_cache_turbo_vhost_reach(op->clcf, op->vhost,
                                     NGX_HTTP_CACHE_TURBO_REACH_MEMCACHED,
                                     op->incomplete_reply
                                         ? NGX_HTTP_CACHE_TURBO_REACH_TRANSPORT
                                         : op->reason, op->clean);

    b = &op->vhost->memcached;

    switch (op->reason) {
    case NGX_HTTP_CACHE_TURBO_L2_REASON_CONNECT:
        n = &b->connect;
        break;
    case NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT:
        n = &b->timeout;
        break;
    case NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL:
        n = &b->protocol;
        break;
    case NGX_HTTP_CACHE_TURBO_L2_REASON_AUTH_TLS:
        n = &b->auth_tls;
        break;
    case NGX_HTTP_CACHE_TURBO_L2_REASON_BACKOFF:
        n = &b->backoff;
        break;
    case NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER:
        n = &b->other;
        break;
    default:
        return;
    }

    (void) ngx_atomic_fetch_add(n, 1);
}


/* Op teardown: close the connection and free the op pool. */
static void
ngx_http_cache_turbo_mc_op_done(ngx_http_cache_turbo_mc_op_t *op)
{
    ngx_pool_t        *pool = op->pool;
    ngx_connection_t  *c = op->peer.connection;

    /* CT-STATS-VHOST-BACKEND: every live op reaches this teardown exactly
     * once (it destroys op->pool), so its failure reason is counted here. */
    ngx_http_cache_turbo_mc_l2_account(op);

    /* CT-PARKED-SHUTDOWN: the op dies here, so its r->pool cleanup must not
     * outlive it (same as the Redis driver's op_done). */
    if (op->req_cln != NULL) {
        op->req_cln->handler = NULL;
        op->req_cln = NULL;
    }

    /* Every end of a launched DELETE comes through here once, and only
     * DELETED or NOT_FOUND sets op->clean. Before the pool goes: drain_data
     * lives in it. */
    if (op->drain_cb != NULL) {
        op->drain_cb(op->drain_data,
                     op->clean && !op->drain_failed ? NGX_OK : NGX_ERROR);
    }

    if (c) {
        if (ngx_http_cache_turbo_mc_ka_save(op)) {
            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0,
                           "cache_turbo: memcached conn park fd:%d", c->fd);
            /* conn is now in the pool, don't close */
            op->peer.connection = NULL;
        } else {
            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0,
                           "cache_turbo: memcached conn close fd:%d", c->fd);
            ngx_close_connection(c);
        }
    }
    ngx_destroy_pool(pool);
}


/*
 * GET path teardown + resume. On a hit the blob (which lives in the op pool) is
 * copied into the request pool first, then recorded in ctx; the op pool is torn
 * down, and finally the parked request is resumed through the phase engine, its
 * parked reference released, and only then the connection's posted requests
 * run — the same park/resume dance, in the same order, as the Redis driver's
 * get_finish, which explains why that order matters (CT-RESUME-FINALIZE-UAF).
 * A request terminated while parked never gets here: mc_get_detach already
 * tore the op down (CT-PARKED-SHUTDOWN).
 */
static void
ngx_http_cache_turbo_mc_get_finish(ngx_http_cache_turbo_mc_op_t *op,
    ngx_int_t result, u_char *blob, size_t blob_len)
{
    ngx_http_request_t          *r = op->request;
    ngx_http_cache_turbo_ctx_t  *ctx = op->ctx;
    ngx_connection_t            *c = r->connection;
    u_char                      *copy;
    CT_PARK_CHECK(r, op, "memcached_get", mc)
    /* Read handlers call this directly; write failures arrive through
     * mc_op_fail(), whose consume makes this second call a no-op. */
    if (result == NGX_ERROR) {
        ngx_http_cache_turbo_mc_backoff_fail(op);
        ngx_http_cache_turbo_l2_reason(op,
            NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER);
    }

    /* GET-WRONG-KEY: the VALUE line naming our key proves nothing about the
     * body. A value not bound to the digest of this GET takes the invalid-blob
     * path (see the redis.c twin); only the stripped object is copied. */
    if (result == NGX_OK
        && ngx_http_cache_turbo_l2env_strip(op->key_hash, &blob, &blob_len)
           != NGX_OK)
    {
        blob_len = 0;
    }

    if (result == NGX_OK && blob_len > 0) {
        copy = ngx_pnalloc(r->pool, blob_len);
        if (copy == NULL) {
            /* L13: L2 HAD the key -- we merely failed to copy it locally. A miss
             * here would arm a memo asserting the key is ABSENT. NGX_ERROR. */
            result = NGX_ERROR;
            ngx_http_cache_turbo_l2_reason(op,
                NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER);
        } else {
            ngx_memcpy(copy, blob, blob_len);
            /* P4-3: these bytes came from L2 -- a writer this worker does not
             * control (a compromised or shared memcached, another tenant, a
             * MITM: AUD-TLS1).
             * Strip BLOBF_HDRS_VETTED on our private copy BEFORE anything
             * reads it, so restore_response_headers() runs the full AUD-HDR1
             * gate over them exactly as it did before P4-3. This assignment
             * and its redis.c twin are the ONLY producers of ctx->l2_blob,
             * so clearing here covers every downstream L2 consumer (the L1
             * promotion, the breaker/SIE snapshots, the vary-marker consume
             * and serve() itself) by construction. */
            ngx_http_cache_turbo_blob_clear_vetted(copy, blob_len);
            ctx->l2_blob = copy;
            ctx->l2_blob_len = blob_len;
        }
    }

    ctx->l2_result = result;
    ctx->l2_done = 1;

    /* tear down our own connection + pool (blob is now copied into r->pool) */
    ngx_http_cache_turbo_mc_op_done(op);

    /* resume the parked request, release the reference taken at park, then run
     * what the resume posted, which may free r: r is not touched after it */
    ngx_http_cache_turbo_unpark(r);
    ngx_http_core_run_phases(r);
    ngx_http_finalize_request(r, NGX_DONE);
    ngx_http_run_posted_requests(c);
}


/*
 * CT-PARKED-SHUTDOWN: r->pool cleanup of a parked GET. It runs from the
 * request's own teardown, including the terminate that ignores the park's
 * count++, before the request memory is released. Nothing but this op's own
 * connection holds the op, and the reply is still owed (clean == 0), so
 * mc_op_done closes that connection instead of pooling it and frees the op:
 * no event is left that could reach mc_get_finish. No backoff verdict either:
 * a terminated request says nothing about the peer.
 */
static void
ngx_http_cache_turbo_mc_get_detach(void *data)
{
    ngx_http_cache_turbo_mc_op_t  *op = data;

    /* The cleanup is running: nginx is done with the record. */
    op->req_cln = NULL;
    op->request = NULL;
    op->ctx = NULL;

    ngx_http_cache_turbo_mc_op_done(op);
}


/* Terminal failure on the write path: a parked GET resumes as a miss; a fire-
 * and-forget SET/DELETE just tears down.
 *
 * S231: single choke point for both dispatch arms, mirroring the redis
 * driver's op_fail(). op->unconnected survives to here only when no reply
 * byte was ever read on this fresh connection -- see the field comment. */
static void
ngx_http_cache_turbo_mc_op_fail(ngx_http_cache_turbo_mc_op_t *op)
{
    ngx_http_cache_turbo_mc_backoff_fail(op);
    ngx_http_cache_turbo_l2_reason(op,
        NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER);

    if (op->request) {
        /* Terminal transport failure: not an answer about the key, so NGX_ERROR
         * keeps it from arming the L13 negative memo. */
        ngx_http_cache_turbo_mc_get_finish(op, NGX_ERROR, NULL, 0);
    } else {
        ngx_http_cache_turbo_mc_op_done(op);
    }
}


/* L2 memcached backend instance. Only get/set/del/del_raw/del_cb exist;
 * tagkey/tag_add/purge_tag/scan_del/lock/unlock stay NULL — memcached has no
 * SADD/SCAN/atomic SET-NX, so tag-purge, ?all whole-keyspace purge and cross-
 * node single-flight are unavailable on this backend (call sites guard NULL). */
ngx_cache_turbo_backend_t  ngx_http_cache_turbo_memcached_backend = {
    ngx_string("memcached"),
    ngx_http_cache_turbo_memcached_get,
    ngx_http_cache_turbo_memcached_set,
    ngx_http_cache_turbo_memcached_del,
    ngx_http_cache_turbo_memcached_del_raw,
    NULL,   /* tagkey    — no tag sets   */
    NULL,   /* tag_add   — no tag sets   */
    NULL,   /* tag_add_many — no tag sets */
    NULL,   /* purge_tag — no SMEMBERS   */
    NULL,   /* scan_del  — no SCAN       */
    NULL,   /* lock      — no atomic NX  */
    NULL,   /* unlock                    */
    ngx_http_cache_turbo_memcached_del_cb,
    ngx_http_cache_turbo_memcached_retire,
};

#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS

/* BP-B2: the memcached GET drop of the park-generation tripwire (contract in
 * testalloc.h; record, enter and check live at the end of redis.c). When the
 * request is gone its pool, and the req_cln record in it, is no longer ours
 * to write. */
void
ngx_http_cache_turbo_test_park_drop_mc(void *data, ngx_int_t rc)
{
    ngx_http_cache_turbo_mc_op_t  *op = data;

    if (rc == NGX_ABORT) {
        op->req_cln = NULL;
    }

    ngx_http_cache_turbo_mc_op_done(op);
}

#endif

#pragma GCC visibility pop
