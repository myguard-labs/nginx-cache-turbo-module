/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * MAINT-C2: the admin request handler (stats/purge/warm HTTP endpoint), split
 * out of ngx_http_cache_turbo_module.c. Behaviour-preserving move + local
 * decomposition into one static helper per admin endpoint; no response body,
 * status code, header or log message changed. See history.md (MAINT-C2).
 */

#include "ngx_http_cache_turbo_module.h"
#include "ngx_http_cache_turbo_internal.h"
#include "ngx_http_cache_turbo_stats_schema.h"
#include "ngx_http_cache_turbo_negotiate.h"
#include "ngx_http_cache_turbo_crawl.h"

/* R5-1 (perf-microtier-hitpath): default-hide every symbol this TU defines
 * so a module-internal call becomes a direct call instead of a PLT-indirect
 * one (see ngx_http_cache_turbo_module.h for why this is a per-file pragma
 * rather than a global -fvisibility=hidden CFLAGS addition, and why a
 * header-only pragma does not work). Anything in this file that nginx's
 * dynamic-module loader must resolve by name gets an explicit
 * __attribute__((visibility("default"))) at its definition, overriding this
 * pragma (GCC: an explicit attribute always wins over the pragma). */
#pragma GCC visibility push(hidden)


/* P5-2-p0: bounds on the ?url_file= list-driven warm source. The file itself
 * is read in one pnalloc'd buffer at admin-request time (no startup hook, no
 * on-disk cache format -- explicitly out of scope), so every dimension of
 * that read must be bounded or an operator-supplied path becomes an
 * unbounded allocation / unbounded origin fan-out:
 *   - FILE_MAX_SIZE   caps the read (and thus the allocation) regardless of
 *     the real file size on disk.
 *   - LINE_MAX_LEN    caps how much of one unterminated line is scanned
 *     before it is rejected, so a file with no newline at all cannot make
 *     the parser treat the whole capped buffer as a single giant entry
 *     silently -- it errors instead.
 *   - warm_max (cache_turbo_warm_max, config directive, default 32 below)
 *     caps how many of the parsed entries are actually fired as warm
 *     subrequests, same as the inline ?url= list.
 */
#define NGX_HTTP_CACHE_TURBO_WARM_FILE_MAX_SIZE  (64 * 1024)
#define NGX_HTTP_CACHE_TURBO_WARM_LINE_MAX_LEN   2048
#define NGX_HTTP_CACHE_TURBO_WARM_FILE_ALERT_MS  60000

/* Forward decls: admin_handler dispatches to the ?url=/?url_file= warm
 * endpoints, defined below it (kept next to warm_uri_is_safe, its own
 * helper). */
static ngx_int_t ngx_http_cache_turbo_warm(ngx_http_request_t *r,
    ngx_str_t *urls, ngx_int_t warm_max, ngx_uint_t split_commas);
static ngx_int_t ngx_http_cache_turbo_warm_file(ngx_http_request_t *r,
    ngx_str_t *path, ngx_int_t warm_max);

typedef struct {
    ngx_http_request_t  *r;
    ngx_str_t           path;
    ngx_str_t           list;
    ngx_uint_t          warm_max;
    const char         *file_error;
    ngx_err_t           file_errno;
    ssize_t             nread;
    /* nul: "<warm_dir>/<rel>" for logs and the TEST_FAULTS gates only; the
     * file is opened as rel beneath the dir fd, never through nul. */
    u_char             *nul;
    u_char             *dir;
    u_char             *rel;
    unsigned            symlink:1;
    unsigned            hardlink:1;
} ngx_http_cache_turbo_warm_file_ctx_t;

static ngx_int_t ngx_http_cache_turbo_warm_file_start(ngx_http_request_t *r,
    ngx_str_t *path, ngx_int_t warm_max);
#if (NGX_THREADS)
static ngx_int_t ngx_http_cache_turbo_warm_file_finish(ngx_http_request_t *r,
    ngx_str_t *list, ngx_int_t warm_max);
#endif
#if (NGX_THREADS)
static void ngx_http_cache_turbo_warm_file_thread_handler(void *data,
    ngx_log_t *log);
static void ngx_http_cache_turbo_warm_file_thread_event(ngx_event_t *ev);
#endif

/* State carried through an async all-purge (?all=1) from the admin handler to
 * the SCAN-del completion callback. Holds the synchronous L1 count and its
 * finite-snapshot outcome so the reply can combine them with the parked L2
 * result. */
typedef struct {
    ngx_uint_t  purged;          /* L1 entries dropped (reported as purged) */
    ngx_flag_t  l1_incomplete;   /* finite snapshot left concurrent residue */
} ngx_http_cache_turbo_allpurge_t;


/* HG-FOR-CONTROL-AUDIT: one NOTICE line per admin mutation request and per
 * location PURGE, written when the request is freed, so the final reply
 * status is known on every path (synchronous reply, parked L2 completion,
 * url_file thread-pool completion, error_page, client abort). The record rides
 * on the request's cleanup chain; the dispatch paths refine its action and
 * count as they learn them. */
typedef struct {
    ngx_http_request_t  *request;
    const char          *method;   /* fixed label captured when armed */
    ngx_uint_t           action;
    ngx_uint_t           count;
    ngx_log_t            log;      /* sanitized destination captured when
                                    * armed: an error_page or internal
                                    * redirect later swaps the connection
                                    * log for the target location's */
} ngx_http_cache_turbo_audit_t;


static const char  *ngx_http_cache_turbo_audit_actions[] = {
    "unknown", "purge_all", "purge_key", "purge_tag", "warm", "warm_file",
    "autotune", "purge"
};


/* Fixed method vocabulary: r->method_name is client bytes and never printed. */
static const char *
ngx_http_cache_turbo_audit_method(ngx_http_request_t *r)
{
    static const struct {
        ngx_uint_t   bit;
        const char  *name;
    } methods[] = {
        { NGX_HTTP_GET, "GET" }, { NGX_HTTP_HEAD, "HEAD" },
        { NGX_HTTP_POST, "POST" }, { NGX_HTTP_PUT, "PUT" },
        { NGX_HTTP_DELETE, "DELETE" }
    };
    ngx_uint_t  i;

    for (i = 0; i < sizeof(methods) / sizeof(methods[0]); i++) {
        if (r->method & methods[i].bit) {
            return methods[i].name;
        }
    }

    if (r->method_name.len == sizeof("PURGE") - 1
        && ngx_strncmp(r->method_name.data, "PURGE", sizeof("PURGE") - 1) == 0)
    {
        return "PURGE";
    }

    return "OTHER";
}


/* The request log's handler (ngx_http_log_error) appends client, server,
 * the raw request line (query string included), upstream and Host to every
 * line. The audit line goes through a copy of that log with handler and data
 * cleared: same file, level and next-chain, but no request context, so no
 * key, tag, url, url_file path, query, cookie or header byte can reach it. */
static void
ngx_http_cache_turbo_audit_log_copy(ngx_http_request_t *r, ngx_log_t *log)
{
    *log = *r->connection->log;
    log->handler = NULL;
    log->data = NULL;
}


static void
ngx_http_cache_turbo_audit_write(ngx_http_request_t *r, ngx_log_t *log,
    const char *method, ngx_uint_t action, ngx_uint_t count,
    ngx_uint_t status)
{
    if (action >= sizeof(ngx_http_cache_turbo_audit_actions)
                  / sizeof(ngx_http_cache_turbo_audit_actions[0]))
    {
        action = NGX_HTTP_CACHE_TURBO_AUDIT_UNKNOWN;
    }

    ngx_log_error(NGX_LOG_NOTICE, log, 0,
                  "cache_turbo audit: action=%s method=%s client=%V "
                  "count=%ui status=%ui",
                  ngx_http_cache_turbo_audit_actions[action], method,
                  &r->connection->addr_text, count, status);
}


static void
ngx_http_cache_turbo_audit_cleanup(void *data)
{
    ngx_http_cache_turbo_audit_t  *a = data;
    ngx_http_request_t            *r;

    r = a->request;
    ngx_http_cache_turbo_audit_write(r, &a->log, a->method, a->action,
        a->count,
        r->err_status ? (ngx_uint_t) r->err_status : r->headers_out.status);
}


static ngx_http_cache_turbo_audit_t *
ngx_http_cache_turbo_audit_find(ngx_http_request_t *r)
{
    ngx_http_cleanup_t  *cln;

    for (cln = r->main->cleanup; cln != NULL; cln = cln->next) {
        if (cln->handler == ngx_http_cache_turbo_audit_cleanup) {
            return cln->data;
        }
    }

    return NULL;
}


/* Arm the audit record for this request. Idempotent (an error_page redirect
 * or internal redirect keeps the one record, and an UNKNOWN re-arm keeps an
 * action already set). The method label is fixed here: error_page rewrites
 * r->method to GET before the cleanup runs, and so is the log destination:
 * the redirect target's error_log replaces the connection log. If the record cannot be
 * allocated the line is written at once with status 500, which is the status
 * every caller then returns. */
ngx_int_t
ngx_http_cache_turbo_audit_begin(ngx_http_request_t *r, ngx_uint_t action)
{
    ngx_log_t                      log;
    ngx_http_cleanup_t            *cln;
    ngx_http_cache_turbo_audit_t  *a;

    a = ngx_http_cache_turbo_audit_find(r);
    if (a != NULL) {
        if (action != NGX_HTTP_CACHE_TURBO_AUDIT_UNKNOWN) {
            a->action = action;
        }
        return NGX_OK;
    }

    cln = ngx_http_cleanup_add(r, sizeof(ngx_http_cache_turbo_audit_t));
    if (cln == NULL) {
        ngx_http_cache_turbo_audit_log_copy(r, &log);
        ngx_http_cache_turbo_audit_write(r, &log,
                                         ngx_http_cache_turbo_audit_method(r),
                                         action, 0,
                                         NGX_HTTP_INTERNAL_SERVER_ERROR);
        return NGX_ERROR;
    }

    a = cln->data;
    a->request = r->main;
    a->method = ngx_http_cache_turbo_audit_method(r);
    a->action = action;
    a->count = 0;
    ngx_http_cache_turbo_audit_log_copy(r, &a->log);
    cln->handler = ngx_http_cache_turbo_audit_cleanup;

    return NGX_OK;
}


void
ngx_http_cache_turbo_audit_action(ngx_http_request_t *r, ngx_uint_t action)
{
    ngx_http_cache_turbo_audit_t  *a;

    a = ngx_http_cache_turbo_audit_find(r);
    if (a != NULL) {
        a->action = action;
    }
}


void
ngx_http_cache_turbo_audit_count(ngx_http_request_t *r, ngx_uint_t count)
{
    ngx_http_cache_turbo_audit_t  *a;

    a = ngx_http_cache_turbo_audit_find(r);
    if (a != NULL) {
        a->count = count;
    }
}


/* Every reply of an admin location, and of a PURGE, is private to the caller:
 * a cache in front must not keep it. Added before the access checks, so the
 * 401/403 of a denied request has it too. Added once, also after an internal
 * redirect back into an admin location. */
static ngx_int_t
ngx_http_cache_turbo_admin_no_store(ngx_http_request_t *r)
{
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;
    ngx_uint_t        i;

    for (part = &r->headers_out.headers.part; part != NULL; part = part->next)
    {
        h = part->elts;
        for (i = 0; i < part->nelts; i++) {
            if (h[i].hash != 0
                && h[i].key.len == sizeof("Cache-Control") - 1
                && ngx_strncasecmp(h[i].key.data, (u_char *) "Cache-Control",
                                   sizeof("Cache-Control") - 1) == 0
                && h[i].value.len == sizeof("no-store") - 1
                && ngx_strncmp(h[i].value.data, "no-store",
                               sizeof("no-store") - 1) == 0)
            {
                return NGX_OK;
            }
        }
    }

    h = ngx_list_push(&r->headers_out.headers);
    if (h == NULL) {
        return NGX_ERROR;
    }
    h->hash = 1;
#if (nginx_version >= 1023000)
    h->next = NULL;
#endif
    ngx_str_set(&h->key, "Cache-Control");
    ngx_str_set(&h->value, "no-store");

    return NGX_OK;
}


/* The length of host[:port] without a trailing default port. */
static size_t
ngx_http_cache_turbo_authority_len(const u_char *p, size_t len,
    const char *port)
{
    size_t  n = ngx_strlen(port);

    if (len > n && ngx_strncmp(p + len - n, port, n) == 0) {
        return len - n;
    }

    return len;
}


/* 1 when the Origin value names another host or port than the request's Host.
 * "null" and anything that is not scheme://host[:port] is foreign. Only Host
 * (or the :authority of HTTP/2 and HTTP/3) counts, never X-Forwarded-Host. */
static ngx_uint_t
ngx_http_cache_turbo_origin_foreign(ngx_http_request_t *r, ngx_str_t *origin)
{
    u_char      *p, *last;
    size_t       olen, hlen;
    ngx_str_t    host;
    const char  *port;

    /* HTTP/3 makes no Host header from :authority, and headers_in.server
     * has no port, so take the authority itself. */
    if (r->headers_in.host != NULL) {
        host = r->headers_in.host->value;
    } else if (r->host_start != NULL && r->host_end > r->host_start) {
        host.data = r->host_start;
        host.len = (size_t) (r->host_end - r->host_start);
    } else {
        host = r->headers_in.server;
    }

    p = origin->data;
    last = p + origin->len;

    if (origin->len > sizeof("http://") - 1
        && ngx_strncasecmp(p, (u_char *) "http://", sizeof("http://") - 1) == 0)
    {
        p += sizeof("http://") - 1;
        port = ":80";

    } else if (origin->len > sizeof("https://") - 1
               && ngx_strncasecmp(p, (u_char *) "https://",
                                  sizeof("https://") - 1) == 0)
    {
        p += sizeof("https://") - 1;
        port = ":443";

    } else {
        return 1;
    }

    olen = ngx_http_cache_turbo_authority_len(p, (size_t) (last - p),
                                              port);
    hlen = ngx_http_cache_turbo_authority_len(host.data, host.len, port);

    return olen != hlen || ngx_strncasecmp(p, host.data, olen) != 0;
}


/* 1 when a browser says another website sent this request: Sec-Fetch-Site
 * cross-site or same-site, or an Origin of another host. curl, scripts and
 * server-side plugins send neither. */
ngx_uint_t
ngx_http_cache_turbo_cross_site(ngx_http_request_t *r)
{
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;
    ngx_uint_t        i;

    for (part = &r->headers_in.headers.part; part != NULL; part = part->next) {
        h = part->elts;
        for (i = 0; i < part->nelts; i++) {
            if (h[i].key.len == sizeof("Origin") - 1
                && ngx_strncasecmp(h[i].key.data, (u_char *) "Origin",
                                   sizeof("Origin") - 1) == 0)
            {
                if (ngx_http_cache_turbo_origin_foreign(r, &h[i].value)) {
                    return 1;
                }

            } else if (h[i].key.len == sizeof("Sec-Fetch-Site") - 1
                       && ngx_strncasecmp(h[i].key.data,
                              (u_char *) "Sec-Fetch-Site",
                              sizeof("Sec-Fetch-Site") - 1) == 0
                       && ((h[i].value.len == sizeof("cross-site") - 1
                            && ngx_strncasecmp(h[i].value.data,
                                   (u_char *) "cross-site",
                                   sizeof("cross-site") - 1) == 0)
                           || (h[i].value.len == sizeof("same-site") - 1
                               && ngx_strncasecmp(h[i].value.data,
                                      (u_char *) "same-site",
                                      sizeof("same-site") - 1) == 0)))
            {
                return 1;
            }
        }
    }

    return 0;
}


/* The 403 of a state-changing request sent by another website. */
ngx_int_t
ngx_http_cache_turbo_cross_site_refused(ngx_http_request_t *r)
{
    ngx_str_t  body;

    ngx_str_set(&body,
        "{\"error\":\"cross-site request refused\",\"complete\":false}\n");
    return ngx_http_cache_turbo_send_json(r, NGX_HTTP_FORBIDDEN, &body);
}


/* PREACCESS arm. An ACCESS-phase denial (allow/deny, auth_basic,
 * auth_request) finalizes the request before the admin content handler or
 * the PURGE precontent handler runs, so the record is armed here, after
 * location selection and before any access check: a denied attempt logs
 * action=unknown with its final 401/403. Runs for every request, so an
 * ordinary location declines on the two loc-conf flags with no allocation
 * and no argument parse. */
ngx_int_t
ngx_http_cache_turbo_audit_preaccess_handler(ngx_http_request_t *r)
{
    ngx_http_cache_turbo_loc_conf_t  *clcf;

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_cache_turbo_module);

    if (!clcf->admin && !clcf->purge) {
        return NGX_DECLINED;
    }

    if (r != r->main) {
        return NGX_DECLINED;
    }

    if (clcf->admin) {
        if (clcf->admin_zone == NULL) {
            return NGX_DECLINED;
        }

    } else if (!clcf->enable || clcf->shm_zone == NULL
               || r->method_name.len != sizeof("PURGE") - 1
               || ngx_strncmp(r->method_name.data, "PURGE",
                              sizeof("PURGE") - 1) != 0)
    {
        return NGX_DECLINED;
    }

    if (ngx_http_cache_turbo_admin_no_store(r) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    if (clcf->admin && (r->method & (NGX_HTTP_GET|NGX_HTTP_HEAD))) {
        return NGX_DECLINED;
    }

    if (ngx_http_cache_turbo_audit_begin(r, NGX_HTTP_CACHE_TURBO_AUDIT_UNKNOWN)
        != NGX_OK)
    {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    return NGX_DECLINED;
}


/* Admin entry: GET/HEAD stats reads are not audited; every other method is.
 * The PREACCESS arm normally created the record already; this keeps it. */
static ngx_int_t
ngx_http_cache_turbo_admin_audit_begin(ngx_http_request_t *r)
{
    if (r->method & (NGX_HTTP_GET|NGX_HTTP_HEAD)) {
        return NGX_OK;
    }

    return ngx_http_cache_turbo_audit_begin(r,
                                            NGX_HTTP_CACHE_TURBO_AUDIT_UNKNOWN);
}


/* Emit the combined L1/L2 outcome for ?all=1.  L1 incompleteness and an L2
 * failure are independent: both fields are retained when both tiers were
 * incomplete, so a caller never mistakes a partial purge for success. */
static ngx_int_t
ngx_http_cache_turbo_all_purge_reply(ngx_http_request_t *r,
    ngx_http_cache_turbo_allpurge_t *ap, const char *l2_state,
    const char *reason, const ngx_http_cache_turbo_redis_walk_t *walk)
{
    u_char      *p;
    ngx_str_t    body;
    ngx_uint_t   status;

    /* L2 down is 503 as on every verb. "unsupported" is not a failure of
     * this request: the reply stays 200 and says "complete":false. */
    if (l2_state != NULL && ngx_strcmp(l2_state, "unavailable") == 0) {
        status = NGX_HTTP_SERVICE_UNAVAILABLE;
    } else if (ap->l1_incomplete
               || (l2_state != NULL
                   && ngx_strcmp(l2_state, "unsupported") != 0))
    {
        status = NGX_HTTP_INTERNAL_SERVER_ERROR;
    } else {
        status = NGX_HTTP_OK;
    }

    p = ngx_pnalloc(r->pool,
                    sizeof("{\"purged\":4294967295,"
                           "\"l1\":\"incomplete\","
                           "\"l2\":\"unavailable\",\"reason\":\"page-cap\","
                           "\"scan_pages\":4294967295,"
                           "\"scan_pool_blocks\":4294967295,"
                           "\"error\":\"purge incomplete\","
                           "\"complete\":false}\n"));
    if (p == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    body.data = p;
    p = ngx_sprintf(p, "{\"purged\":%ui", ap->purged);
    if (ap->l1_incomplete) {
        p = ngx_sprintf(p, ",\"l1\":\"incomplete\"");
    }
    if (l2_state != NULL) {
        if (reason != NULL) {
            p = ngx_sprintf(p, ",\"l2\":\"%s\",\"reason\":\"%s\"",
                            l2_state, reason);
        } else {
            p = ngx_sprintf(p, ",\"l2\":\"%s\"", l2_state);
        }
    }
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    /* Walk diagnostics, CI builds only: scan_pool_blocks is the oracle for the
     * per-page-pool release (constant in scan_pages when the walk is O(1) in
     * page count, linear in it when the whole walk shares one pool). Not a
     * permanent operator-facing field — same convention as the TEST_FAULTS
     * breaker counters. */
    if (walk != NULL) {
        p = ngx_sprintf(p, ",\"scan_pages\":%ui,\"scan_pool_blocks\":%ui",
                        walk->pages, walk->blocks);
    }
#else
    (void) walk;
#endif
    if (status == NGX_HTTP_SERVICE_UNAVAILABLE) {
        p = ngx_sprintf(p, ",\"error\":\"l2 unavailable\"");
    } else if (status != NGX_HTTP_OK) {
        p = ngx_sprintf(p, ",\"error\":\"purge incomplete\"");
    }
    if (status != NGX_HTTP_OK || l2_state != NULL) {
        p = ngx_sprintf(p, ",\"complete\":false");
    }
    p = ngx_sprintf(p, "}\n");
    body.len = p - body.data;

    return ngx_http_cache_turbo_send_json(r, status, &body);
}


/* SCAN-del completion (?all=1): the L2 keyspace walk has ended. `purged`
 * remains the exact L1 count; L2 deletions are fire-and-forget and not
 * separately counted. members/nmembers are unused (always 0 here).
 *
 * AUD-SCAN1: the walk does NOT always finish. It ends early on a read timeout,
 * a malformed reply, an allocation failure, or the SCAN page cap — and in every
 * one of those cases part of the L2 keyspace still holds entries the caller was
 * told were gone. That is worse than an outright error: an operator who purged
 * before a config rollout believes L2 is empty when it is not. So a walk that
 * did not reach cursor 0 is reported as a FAILURE (500) carrying
 * "l2":"incomplete" plus the reason, never as a 200. AUD-PURGE-HONESTY1
 * refines that: a walk that consumed ZERO pages never ran at all (L2 refused
 * the connection), so it reports "l2":"unavailable" — L2 is intact, not partly
 * purged. `walk == NULL` cannot
 * happen on this path (the SCAN backend always supplies it); it is treated as
 * complete only so the callback stays total. */
static ngx_int_t
ngx_http_cache_turbo_all_purge_complete(ngx_http_request_t *r, void *data,
    ngx_str_t *members, ngx_uint_t nmembers,
    const ngx_http_cache_turbo_redis_walk_t *walk)
{
    ngx_http_cache_turbo_allpurge_t  *ap = data;
    const char                       *reason;
    const char                       *state;

    (void) members;
    (void) nmembers;

    if (walk == NULL || walk->status == NGX_OK) {
        state = NULL;
        reason = NULL;
    } else {
        reason = (walk->status != NGX_ABORT) ? "error"
                 : walk->deadline ? "deadline" : "page-cap";

        /* AUD-PURGE-HONESTY1: separate "the walk ran and stopped early" from
         * "the walk never happened". Zero pages consumed means no SCAN reply
         * was ever parsed -- L2 refused the connection, or died before the
         * first page -- so the whole keyspace is intact rather than partly
         * purged. "unavailable" is answered with 503, "incomplete" with 500;
         * "incomplete" would overstate what was done here. */
        state = (walk->pages == 0) ? "unavailable" : "incomplete";
    }

    return ngx_http_cache_turbo_all_purge_reply(r, ap, state, reason, walk);
}


/* ?all=1 whole-zone purge (POST/PUT/DELETE). Mirrors the admin_handler dispatch
 * exactly: on success sets *purged and returns NGX_OK so the caller emits the
 * common {"purged":N} reply; on a synchronous path that sends its own response
 * sets *responded so admin_handler does not mistake send_json()'s NGX_OK for
 * purge success and emit a second 200. Parked SCAN and send failures propagate
 * their rc directly. */
static ngx_int_t
ngx_http_cache_turbo_admin_purge_all(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_zone_t *z,
    ngx_uint_t *purged, ngx_flag_t *responded)
{
    ngx_int_t   l1_rc;
    ngx_flag_t  l1_incomplete;

    *responded = 0;

    l1_rc = clcf->l1->purge_all(z, purged);
    l1_incomplete = (l1_rc != NGX_OK);

    /* L2-aware all-purge (v4-2): also clear the whole L2 keyspace for
     * this prefix via a parked SCAN MATCH <prefix>* + DEL loop, so an
     * object cleared from L1 cannot be silently refilled from Redis on
     * the next miss. Needs cache_turbo_redis on this admin location.
     * The completion callback emits {"purged":<L1 count>}. */
    if (clcf->backend && clcf->backend->scan_del) {
        ngx_http_cache_turbo_allpurge_t  *ap;
        ngx_int_t                         rc;

        ap = ngx_palloc(r->pool,
                        sizeof(ngx_http_cache_turbo_allpurge_t));
        if (ap == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
        ap->purged = *purged;
        ap->l1_incomplete = l1_incomplete;

        rc = clcf->backend->scan_del(r, clcf,
                 ngx_http_cache_turbo_all_purge_complete, ap);
        if (rc == NGX_DONE) {
            return NGX_DONE;        /* parked; completion sends reply */
        }

        /* AUD-PURGE-HONESTY1: the walk did not even START — L2 is down,
         * or the connection was never established — so the entire L2
         * keyspace still holds entries the caller asked to be gone.
         * This used to fall through to the synchronous
         * 200 {"purged":<L1 count>} below, which reads as a complete
         * purge. Same dishonesty class as AUD-SCAN1 (a walk that starts
         * and ends early), so it gets the same answer shape: non-2xx
         * plus an explicit L2 state. "unavailable" rather than
         * "incomplete" — nothing was walked at all. L1 really was
         * purged and "purged" still reports that count. */
        *responded = 1;
        return ngx_http_cache_turbo_all_purge_reply(r, ap, "unavailable",
                                                     NULL, NULL);
    }

    /* An L2 without a keyspace walk (memcached) keeps its objects. */
    if (l1_incomplete || clcf->backend) {
        ngx_http_cache_turbo_allpurge_t  ap;

        ap.purged = *purged;
        ap.l1_incomplete = l1_incomplete;
        *responded = 1;
        return ngx_http_cache_turbo_all_purge_reply(r, &ap,
                   clcf->backend ? "unsupported" : NULL, NULL, NULL);
    }

    return NGX_OK;
}


/* The common {"purged":N} reply. */
static ngx_int_t
ngx_http_cache_turbo_admin_purged_reply(ngx_http_request_t *r,
    ngx_uint_t purged)
{
    u_char     *p;
    ngx_str_t   body;

    p = ngx_pnalloc(r->pool, sizeof("{\"purged\":4294967295}\n"));
    if (p == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    body.data = p;
    body.len = ngx_sprintf(p, "{\"purged\":%ui}\n", purged) - p;

    return ngx_http_cache_turbo_send_json(r, NGX_HTTP_OK, &body);
}


/* Reply of ?key= once the L2 delete is settled (rc as in
 * ngx_http_cache_turbo_l2_del_wait); same replies as PURGE. */
static ngx_int_t
ngx_http_cache_turbo_admin_purge_key_reply(ngx_http_request_t *r, void *data,
    ngx_int_t rc)
{
    ngx_uint_t  *purged = data;

    /* NGX_DONE: a stale resume leaves the request alone */
    CT_PARK_CHECK_SLOT(r, data, "admin_purge_key", NGX_DONE)

    if (rc != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      rc == NGX_DECLINED
                      ? "cache_turbo: ?key= purge could not send the L2 delete"
                      : "cache_turbo: ?key= purge got no confirmation of the "
                        "L2 delete");
        return ngx_http_cache_turbo_l2_del_error(r, rc);
    }

    return ngx_http_cache_turbo_admin_purged_reply(r, *purged);
}


/* ?key=<string> single-key purge (POST/PUT/DELETE). Sends its own reply:
 * at once without L2, else after the server has answered the delete (NGX_DONE,
 * parked). 500 before touching either tier when key derivation or an
 * allocation fails. */
static ngx_int_t
ngx_http_cache_turbo_admin_purge_key(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_zone_t *z,
    ngx_str_t *arg)
{
    u_char       key_hash[32];
    uint32_t     hash;
    ngx_int_t    rc = NGX_OK;
    ngx_uint_t  *purged;

    if (arg->len == 0) {
        ngx_str_t  body;

        ngx_str_set(&body,
            "{\"error\":\"invalid key: empty\",\"complete\":false}\n");
        return ngx_http_cache_turbo_send_json(r, NGX_HTTP_BAD_REQUEST, &body);
    }

    /* SEC-2: must match build_key's digest so ?key=<rendered key>
     * resolves to the same slot, so the key text is escaped as it is there. */
    if (ngx_http_cache_turbo_key_escape(r->pool, arg) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    if (ngx_http_cache_turbo_digest(arg->data, arg->len, key_hash) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    hash = ngx_crc32_short(key_hash, 32);

    /* read by the reply, which can run after this frame is gone */
    purged = ngx_palloc(r->pool, sizeof(ngx_uint_t));
    if (purged == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    *purged = clcf->l1->purge_key(z, key_hash, hash);
    ngx_http_cache_turbo_audit_count(r, *purged);

    /* L2-aware purge (issue P6): also drop the entry from Redis, so a
     * purge that cleared L1 cannot be silently refilled from L2 on the
     * next miss. Needs cache_turbo_redis or cache_turbo_memcached on this
     * admin location (inherit it from server/http level). The reply waits for
     * the server's answer. Reported "purged" still reflects the L1 removal
     * only. */
    if (clcf->backend) {
        rc = ngx_http_cache_turbo_l2_del_wait(r, clcf, key_hash,
                 ngx_http_cache_turbo_admin_purge_key_reply, purged);
        if (rc == NGX_DONE) {
            CT_PARK_ENTER_SLOT(r, purged)
            /* content phase: the caller's finalize drops this reference */
            r->main->count++;
            return NGX_DONE;
        }
    }

    return ngx_http_cache_turbo_admin_purge_key_reply(r, purged, rc);
}


/* ?tag=<name> purge (POST/PUT/DELETE). Every path sends its own response
 * (validation error, missing backend, parked SMEMBERS, or backend-unavailable
 * gateway error) and returns that rc directly — admin_handler propagates it
 * unchanged and never reaches the common {"purged":N} reply for this arm,
 * matching the original inline behaviour exactly. */
static ngx_int_t
ngx_http_cache_turbo_admin_purge_tag(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_zone_t *z,
    ngx_str_t *arg)
{
    /* Purge by tag. The tag index lives only in L2, so this needs
     * cache_turbo_redis. SMEMBERS parks the request; the completion
     * callback drops each object from L1 + L2, deletes the tag set, and
     * sends {"purged":N}. */
    ngx_http_cache_turbo_tagpurge_t  *tp;
    ngx_int_t                         rc;
    u_char                            ch;
    ngx_uint_t                        ti;
    ngx_str_t                         body;

    if (clcf->backend == NULL || clcf->backend->purge_tag == NULL) {
        ngx_str_set(&body,
            "{\"error\":\"tag purge requires cache_turbo_redis\","
            "\"complete\":false}\n");
        return ngx_http_cache_turbo_send_json(r,
                   NGX_HTTP_BAD_REQUEST, &body);
    }

    /* AUD-TAG1: mirror the surrogate-key tokeniser's own rules
     * (ngx_http_cache_turbo_emit_surrogate_key above) so a tag never
     * exceeds NGX_HTTP_CACHE_TURBO_MAX_TAG_LEN or contains one of the
     * tokeniser's separator bytes. Nothing downstream URL-decodes
     * ?tag=, so today this is belt-and-braces around a distant
     * parser (nginx rejects a raw space in the request line) rather
     * than a live bypass -- but the check should live locally, not
     * depend on that. */
    if (arg->len == 0 || arg->len > NGX_HTTP_CACHE_TURBO_MAX_TAG_LEN) {
        ngx_str_set(&body,
            "{\"error\":\"invalid tag: empty or too long "
            "(max 128 bytes)\",\"complete\":false}\n");
        return ngx_http_cache_turbo_send_json(r,
                   NGX_HTTP_BAD_REQUEST, &body);
    }

    for (ti = 0; ti < arg->len; ti++) {
        ch = arg->data[ti];
        if (ch == ' ' || ch == '\t' || ch == ',' || ch == '\r'
            || ch == '\n')
        {
            ngx_str_set(&body,
                "{\"error\":\"invalid tag: contains a "
                "space/tab/comma/CR/LF\",\"complete\":false}\n");
            return ngx_http_cache_turbo_send_json(r,
                       NGX_HTTP_BAD_REQUEST, &body);
        }
    }

    /* pcalloc, not palloc: pending_at_launch is read by the completion and
     * was never assigned on this path (it only mattered while the read was
     * gated on is_auto_vary, which this path leaves clear -- SILENT-INDEX-
     * DROP(c) removes that gate, so the field is now load-bearing here and
     * an indeterminate value would make the reply report at random). Both
     * fields are still assigned explicitly below; the pcalloc is the belt to
     * that braces for any field added to the struct later. */
    tp = ngx_pcalloc(r->pool, sizeof(ngx_http_cache_turbo_tagpurge_t));
    if (tp == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    tp->request = r;
    tp->clcf = clcf;
    tp->zone = z;
    tp->is_auto_vary = 0;

    /* SILENT-INDEX-DROP(c): snapshot the zone's outstanding tag-index drops
     * BEFORE launching SMEMBERS below, so the reply can report a degraded
     * enumeration instead of silently under-counting. A dropped tag-index
     * write leaves an object resident in L1 and serving but ABSENT from the
     * tag set this purge is about to read, so the purge would otherwise
     * report success while that object keeps serving stale until its TTL.
     *
     * Unlike the auto-Vary path there is no reissues counter to subtract:
     * tags cannot self-heal (the tag set is a response-derived complex
     * value), so the raw drop count IS the outstanding gap. Consequence,
     * intended: once this zone has dropped a tag-index write, every later
     * purge-by-tag in it reports "complete":false until reload. That is
     * honest -- nothing has repaired the index -- and it is the signal an
     * operator needs to know a re-purge or an origin-side purge is required.
     *
     * TAG-CAP-SILENT-DROP: sum in tag_cap_drops too. It is a distinct fault
     * class (a tag that never got selected because the cap truncated the
     * value, versus a selected tag whose SADD never reached L2) but it is
     * the SAME user-visible defect -- an object the enumeration below
     * cannot see stays resident and stale -- so it must gate the same
     * "complete":false reply. Neither counter self-heals, so the sum is
     * exactly as outstanding as either half. */
    tp->pending_at_launch = (ngx_uint_t)
        ngx_atomic_fetch_add(
            &ngx_http_cache_turbo_zone_sh(z)->tag_index_drops, 0)
        + (ngx_uint_t)
          ngx_atomic_fetch_add(
              &ngx_http_cache_turbo_zone_sh(z)->tag_cap_drops, 0);

    tp->tag.len = arg->len;
    tp->tag.data = ngx_pnalloc(r->pool, arg->len);
    if (tp->tag.data == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    ngx_memcpy(tp->tag.data, arg->data, arg->len);

    /* TODO-REDIS-PAGINATION: build the tag set key once here, reuse it
     * across every page instead of rebuilding on each one. Allocated from
     * r->pool which survives the walk. */
    tp->sscan_key.data = ngx_pnalloc(r->pool,
                            clcf->redis_prefix.len + sizeof("tag:") - 1
                            + tp->tag.len);
    if (tp->sscan_key.data == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    tp->sscan_key.len = clcf->backend->tagkey(&clcf->redis_prefix,
                           tp->tag.data, tp->tag.len, tp->sscan_key.data);

    rc = clcf->backend->purge_tag(r, clcf,
             tp->tag.data, tp->tag.len,
             ngx_http_cache_turbo_tag_purge_complete, tp);
    if (rc == NGX_DONE) {
        return NGX_DONE;            /* parked; completion sends reply */
    }

    ngx_str_set(&body,
        "{\"purged\":0,\"l2\":\"unavailable\","
        "\"error\":\"tag purge backend unavailable\",\"complete\":false}\n");
    return ngx_http_cache_turbo_send_json(r, NGX_HTTP_SERVICE_UNAVAILABLE,
               &body);
}


/* POST/PUT/DELETE dispatch: ?all=1 / ?key=<string> / ?tag=<name> / ?url=<...>,
 * else the "specify ..." error. Sends its own reply on every path (either
 * directly from a per-endpoint helper's rc, the common {"purged":N} wrapper,
 * or the "specify" error), so admin_handler returns this rc unchanged. */
static ngx_int_t
ngx_http_cache_turbo_admin_purge_dispatch(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_zone_t *z)
{
    ngx_str_t   arg;
    ngx_uint_t  purged = 0;
    ngx_str_t   body;

    /* Require all=1 explicitly (COR-10): mere presence of the arg used to
     * purge, so a typo like ?all=0 destroyed the whole zone. Only the exact
     * value "1" triggers the all-purge now. */
    if (r->args.len
        && ngx_http_arg(r, (u_char *) "all", 3, &arg) == NGX_OK
        && arg.len == 1 && arg.data[0] == '1')
    {
        ngx_flag_t  responded;
        ngx_int_t   rc;

        ngx_http_cache_turbo_audit_action(r,
                                          NGX_HTTP_CACHE_TURBO_AUDIT_PURGE_ALL);
        rc = ngx_http_cache_turbo_admin_purge_all(r, clcf, z, &purged,
                                                   &responded);
        /* L1 entries dropped, also on the parked/500 paths (the reply's
         * "purged" reports the same count). */
        ngx_http_cache_turbo_audit_count(r, purged);
        if (responded || rc != NGX_OK) {
            return rc;
        }

    } else if (r->args.len
               && ngx_http_arg(r, (u_char *) "key", 3, &arg) == NGX_OK)
    {
        ngx_http_cache_turbo_audit_action(r,
                                          NGX_HTTP_CACHE_TURBO_AUDIT_PURGE_KEY);
        return ngx_http_cache_turbo_admin_purge_key(r, clcf, z, &arg);

    } else if (r->args.len
               && ngx_http_arg(r, (u_char *) "tag", 3, &arg) == NGX_OK)
    {
        ngx_http_cache_turbo_audit_action(r,
                                          NGX_HTTP_CACHE_TURBO_AUDIT_PURGE_TAG);
        return ngx_http_cache_turbo_admin_purge_tag(r, clcf, z, &arg);

    } else if (r->args.len
               && ngx_http_arg(r, (u_char *) "url", 3, &arg) == NGX_OK)
    {
        /* Warm (v3-3): pre-populate the cache for one or more comma-
         * separated site URLs by firing background subrequests that hit the
         * origin and store the result. Best-effort/async — the reply reports
         * how many warm subrequests were fired, not how many actually
         * stored. Sends its own JSON, so return its rc directly. */
        ngx_http_cache_turbo_audit_action(r, NGX_HTTP_CACHE_TURBO_AUDIT_WARM);
        if (arg.len == 0) {
            ngx_str_set(&body,
                "{\"error\":\"invalid url: empty\",\"complete\":false}\n");
            return ngx_http_cache_turbo_send_json(r, NGX_HTTP_BAD_REQUEST,
                       &body);
        }
        return ngx_http_cache_turbo_warm(r, &arg, clcf->warm_max, 1);

    } else if (r->args.len
               && ngx_http_arg(r, (u_char *) "url_file", 8, &arg) == NGX_OK)
    {
        /* P5-2-p0: same warm path, but the URL list comes from a file on
         * disk (one path per line) instead of the query string -- lets an
         * operator drive cold-start warming from an external list without a
         * query string long enough to hit URL-length limits. Bounded read;
         * see the FILE_MAX_SIZE/LINE_MAX_LEN comment above. */
        ngx_http_cache_turbo_audit_action(r,
                                          NGX_HTTP_CACHE_TURBO_AUDIT_WARM_FILE);
        if (arg.len == 0) {
            ngx_str_set(&body,
                "{\"error\":\"invalid url_file: empty\","
                "\"complete\":false}\n");
            return ngx_http_cache_turbo_send_json(r, NGX_HTTP_BAD_REQUEST,
                       &body);
        }
        return ngx_http_cache_turbo_warm_file(r, &arg, clcf->warm_max);

    } else {
        ngx_str_set(&body,
            "{\"error\":\"specify ?all=1, ?key=<string>, ?tag=<name>, "
            "?url=<path[,path...]>, ?url_file=<path> or "
            "?action=autotune&value=1\",\"complete\":false}\n");
        return ngx_http_cache_turbo_send_json(r, NGX_HTTP_BAD_REQUEST,
                   &body);
    }

    return ngx_http_cache_turbo_admin_purged_reply(r, purged);
}


/* The query is terminal. Otherwise report every list part and header to the
 * shared parser budgets, stopping when a traversal budget is exceeded. */
static ct_stats_format_t
ngx_http_cache_turbo_admin_stats_select(ngx_http_request_t *r,
    unsigned *escaping)
{
    ct_stats_negotiate_t  selection;
    ct_stats_format_t     format;
    ngx_list_part_t      *part;
    ngx_table_elt_t      *headers;
    ngx_uint_t           i;

    ct_stats_negotiate_init(&selection, r->args.data, r->args.len);
    if (ct_negotiate_active(&selection)) {
        for (part = &r->headers_in.headers.part; part != NULL;
             part = part->next)
        {
            if (!ct_stats_negotiate_part(&selection)) {
                break;
            }
            headers = part->elts;
            for (i = 0; i < part->nelts; i++) {
                if (!ct_stats_negotiate_header(&selection,
                        headers[i].key.data, headers[i].key.len,
                        headers[i].value.data, headers[i].value.len))
                {
                    goto done;
                }
            }
        }
    }

done:
    format = ct_stats_negotiate_final(&selection);
    if (escaping != NULL) {
        *escaping = ct_stats_negotiate_escaping(&selection, format);
    }
    return format;
}


/* Configured capacity is immutable on reload. Allocate before locking;
 * capture count, drops and stable label/slot references together. Slots live
 * until mapping teardown, including for old workers after reload. Sample each
 * independent atomic once after unlock; rendering uses only saved values. */
static ngx_int_t
ngx_http_cache_turbo_admin_stats_registry(ngx_http_request_t *r,
    ngx_http_cache_turbo_zone_t *z, ngx_http_cache_turbo_stats_snapshot_t *snapshot)
{
    ngx_http_cache_turbo_shctx_t *sh;
    ngx_http_cache_turbo_stats_vhost_t *slots;
    const ngx_http_cache_turbo_vhost_slot_t *source;
    const ngx_atomic_t *counter;
    ngx_uint_t i, j, capacity;
    ngx_int_t rc;

    snapshot->vhost_count = 0;
    snapshot->vhost_registry_drops = 0;
    snapshot->vhosts = NULL;
    capacity = z->vhost_capacity;
    if (capacity > (size_t) -1 / sizeof(*slots)
        || capacity > CT_STATS_VHOST_MAX)
    {
        return NGX_ERROR;
    }
    if (capacity == 0) {
        return NGX_OK;
    }
    slots = ngx_palloc(r->pool, capacity * sizeof(*slots));
    if (slots == NULL) {
        return NGX_ERROR;
    }
    sh = ngx_http_cache_turbo_zone_sh(z);
    rc = NGX_ERROR;
    ngx_shmtx_lock(ngx_http_cache_turbo_zone_mutex(z));
    if (sh->vhost_count <= capacity
        && (sh->vhost_count == 0 || sh->vhost_slots != NULL))
    {
        snapshot->vhost_count = sh->vhost_count;
        snapshot->vhost_registry_drops = sh->vhost_registry_drops;
        for (i = 0; i < sh->vhost_count; i++) {
            source = sh->vhost_slots[i];
            if (source == NULL || source->identity.len > CT_STATS_VHOST_LABEL_MAX
                || (source->identity.len != 0 && source->identity.data == NULL))
            {
                goto unlock;
            }
            slots[i].source = source;
            slots[i].identity = source->identity;
        }
        rc = NGX_OK;
    }
unlock:
    ngx_shmtx_unlock(ngx_http_cache_turbo_zone_mutex(z));
    if (rc != NGX_OK) {
        return rc;
    }
    snapshot->vhosts = slots;
    for (i = 0; i < snapshot->vhost_count; i++) {
        for (j = 0; j < CT_STATS_VHOST_COUNTERS; j++) {
            counter = (const ngx_atomic_t *) ((const u_char *) slots[i].source
                + ngx_http_cache_turbo_stats_vhost_counters[j].offset);
            slots[i].values[j] = *counter;
        }
    }
    return NGX_OK;
}


/* Retain the legacy renderer's exact bytes. The same bounded writer measures
 * and appends the OpenMetrics terminator, including its overflow/short check. */
static ngx_int_t
ngx_http_cache_turbo_admin_stats_frame(
    const ngx_http_cache_turbo_stats_snapshot_t *snapshot, ngx_str_t zone,
    ct_stats_format_t format, ngx_flag_t measure, u_char *data, size_t capacity,
    size_t *length)
{
    ngx_http_cache_turbo_stats_writer_t  w;
    ngx_int_t                          rc;

    rc = ngx_http_cache_turbo_stats_render(snapshot, zone,
             format == CT_STATS_OPENMETRICS ? CT_STATS_TEXT_OPENMETRICS
                                           : format != CT_STATS_JSON,
             measure, data, capacity, length);
    if (rc != NGX_OK) {
        return rc;
    }
    if (format == CT_STATS_OPENMETRICS) {
        w.data = data;
        w.len = *length;
        w.capacity = capacity;
        w.error = NGX_OK;
        CT_STATS_LITERAL(&w, "# EOF\n");
        *length = w.len;
        return w.error;
    }
    return NGX_OK;
}


/* Measure full type widths before allocation; never send a truncated body. */
static ngx_int_t
ngx_http_cache_turbo_admin_stats_reply(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf,
    const ngx_http_cache_turbo_stats_snapshot_t *snapshot, ct_stats_format_t format,
    unsigned escaping)
{
    ngx_str_t         body, zone;
    size_t            capacity;
    ngx_table_elt_t   *vary;

    zone = clcf->admin_zone->shm.name;
    if (ngx_http_cache_turbo_admin_stats_frame(snapshot, zone, format, 1,
                                         NULL, (size_t) -1, &capacity) != NGX_OK)
    {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    body.data = ngx_pnalloc(r->pool, capacity);
    if (body.data == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    if (ngx_http_cache_turbo_admin_stats_frame(snapshot, zone, format, 0,
                                         body.data, capacity, &body.len) != NGX_OK)
    {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /* Separate Vary fields combine as a comma list, retaining existing tokens. */
    vary = ngx_list_push(&r->headers_out.headers);
    if (vary == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    vary->hash = 1;
#if (nginx_version >= 1023000)
    vary->next = NULL;
#endif
    ngx_str_set(&vary->key, "Vary");
    ngx_str_set(&vary->value, "Accept");

    if (format == CT_STATS_OPENMETRICS) {
        /* Echo the negotiated name-escaping scheme (the body is unchanged by
         * it: every exposed name is already a legacy name). */
        switch (escaping) {
        case CT_ESCAPING_ALLOW_UTF_8:
            return ngx_http_cache_turbo_send_body(r, NGX_HTTP_OK, &body,
                "application/openmetrics-text; version=1.0.0; "
                "escaping=allow-utf-8; charset=utf-8",
                sizeof("application/openmetrics-text; version=1.0.0; "
                       "escaping=allow-utf-8; charset=utf-8") - 1);
        case CT_ESCAPING_UNDERSCORES:
            return ngx_http_cache_turbo_send_body(r, NGX_HTTP_OK, &body,
                "application/openmetrics-text; version=1.0.0; "
                "escaping=underscores; charset=utf-8",
                sizeof("application/openmetrics-text; version=1.0.0; "
                       "escaping=underscores; charset=utf-8") - 1);
        case CT_ESCAPING_VALUES:
            return ngx_http_cache_turbo_send_body(r, NGX_HTTP_OK, &body,
                "application/openmetrics-text; version=1.0.0; "
                "escaping=values; charset=utf-8",
                sizeof("application/openmetrics-text; version=1.0.0; "
                       "escaping=values; charset=utf-8") - 1);
        default:
            break;
        }
        return ngx_http_cache_turbo_send_body(r, NGX_HTTP_OK, &body,
            "application/openmetrics-text; version=1.0.0; charset=utf-8",
            sizeof("application/openmetrics-text; version=1.0.0; charset=utf-8") - 1);
    }
    if (format == CT_STATS_PROMETHEUS) {
        return ngx_http_cache_turbo_send_body(r, NGX_HTTP_OK, &body,
            "text/plain; version=0.0.4; charset=utf-8",
            sizeof("text/plain; version=0.0.4; charset=utf-8") - 1);
    }
    return ngx_http_cache_turbo_send_json(r, NGX_HTTP_OK, &body);
}


#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
/* STATS-SCRAPE-ORDER: one key node creation landing between the vhost and
 * the zone samples, in lru_insert_new()'s order and under its mutex: zone
 * key_nodes_created first, then the first registry slot. No node is linked;
 * only the two counters move, as a creation in flight would move them. */
static void
ngx_http_cache_turbo_admin_stats_test_mid_create(
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_zone_t *z)
{
    ngx_http_cache_turbo_shctx_t *sh;

    if (!clcf->test_stats_mid_create) {
        return;
    }
    sh = ngx_http_cache_turbo_zone_sh(z);
    ngx_shmtx_lock(ngx_http_cache_turbo_zone_mutex(z));
    if (sh->vhost_count > 0 && sh->vhost_slots != NULL
        && sh->vhost_slots[0] != NULL)
    {
        (void) ngx_atomic_fetch_add(&sh->key_nodes_created, 1);
        (void) ngx_atomic_fetch_add(&sh->vhost_slots[0]->key_nodes_created, 1);
    }
    ngx_shmtx_unlock(ngx_http_cache_turbo_zone_mutex(z));
}
#endif


/* Stats dispatch. Validate the complete query before snapshot/autotune work.
 * Only admin_handler's existing unsafe-method action can force autotune;
 * GET/HEAD remain read-only, including the legacy ?autotune=1 query. */
static ngx_int_t
ngx_http_cache_turbo_admin_stats_dispatch(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_zone_t *z,
    ngx_uint_t force_autotune)
{
    ngx_http_cache_turbo_stats_snapshot_t  snapshot;
    ct_stats_format_t                      format;
    unsigned                               escaping;

    format = ngx_http_cache_turbo_admin_stats_select(r, &escaping);
    if (format == CT_STATS_INVALID_QUERY) {
        ngx_str_t  body;

        ngx_str_set(&body,
            "{\"error\":\"invalid stats query (format=json or prometheus)\","
            "\"complete\":false}\n");
        return ngx_http_cache_turbo_send_json(r, NGX_HTTP_BAD_REQUEST, &body);
    }
    if (force_autotune) {
        ngx_http_cache_turbo_autotune_force(z);
    }

    /* STATS-SCRAPE-ORDER: sample the vhost slots before the zone counters.
     * lru_insert_new() bumps the zone key_nodes_created, then the slot's,
     * inside one zone-mutex section. The slot values are read lock-free
     * after the registry unlocks; stats() then takes the zone mutex before
     * it reads key_nodes_created. A creation whose slot bump the vhost
     * sample saw released the mutex before stats() acquired it, so its zone
     * bump is visible and the per-scrape vhost sum stays <= the zone value.
     * The mutex acquire in stats() is the only ordering used: no
     * hand-rolled barrier (the CI-ARM64-NO-LIVE-LANE tripwire). */
    if (ngx_http_cache_turbo_admin_stats_registry(r, z, &snapshot) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    ngx_http_cache_turbo_admin_stats_test_mid_create(clcf, z);
#endif
    clcf->l1->stats(z, &snapshot.stats);
    ngx_http_cache_turbo_crawl_stats(ngx_cycle, &snapshot.crawler);
    snapshot.lock_ttl = clcf->lock_ttl;
    return ngx_http_cache_turbo_admin_stats_reply(r, clcf, &snapshot, format, escaping);
}


/* GET  -> JSON stats for the zone.
 * POST -> purge: ?all=1 purges the whole zone; ?key=<string> purges one key
 *         (hashed the same way the cache hashes its key); ?tag=<name> purges
 *         every object tagged <name> across L1 + L2 (needs cache_turbo_redis).
 * Gating is the caller's responsibility (allow/deny in the location).
 * Non-static: assigned as core->handler from module.c's admin() directive. */
ngx_int_t
ngx_http_cache_turbo_admin_handler(ngx_http_request_t *r)
{
    ngx_http_cache_turbo_loc_conf_t  *clcf;
    ngx_http_cache_turbo_zone_t      *z;
    ngx_int_t                         drc;
    ngx_str_t                         arg;
    ngx_table_elt_t                  *h;

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_cache_turbo_module);
    if (!clcf->admin || clcf->admin_zone == NULL) {
        return NGX_HTTP_NOT_FOUND;
    }

    if (ngx_http_cache_turbo_admin_audit_begin(r) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /* Content handler must consume any request body (a purge/warm POST may carry
     * one) or the bytes desync a keepalive connection. */
    drc = ngx_http_discard_request_body(r);
    if (drc != NGX_OK) {
        return drc;
    }

    z = clcf->admin_zone->data;

    if (r->method & (NGX_HTTP_GET|NGX_HTTP_HEAD)) {
        return ngx_http_cache_turbo_admin_stats_dispatch(r, clcf, z, 0);
    }

    if ((r->method & (NGX_HTTP_POST|NGX_HTTP_PUT|NGX_HTTP_DELETE))
        && ngx_http_cache_turbo_cross_site(r))
    {
        return ngx_http_cache_turbo_cross_site_refused(r);
    }

    if ((r->method & NGX_HTTP_POST)
        && r->args.len
        && ngx_http_arg(r, (u_char *) "action", 6, &arg) == NGX_OK
        && arg.len == sizeof("autotune") - 1
        && ngx_strncmp(arg.data, "autotune", arg.len) == 0
        && ngx_http_arg(r, (u_char *) "value", 5, &arg) == NGX_OK
        && arg.len == 1 && arg.data[0] == '1')
    {
        ngx_http_cache_turbo_audit_action(r,
                                          NGX_HTTP_CACHE_TURBO_AUDIT_AUTOTUNE);
        drc = ngx_http_cache_turbo_admin_stats_dispatch(r, clcf, z, 1);
        /* stats_dispatch answers 400 only for an invalid stats query, before
         * it forces the autotune; every other outcome applied it. */
        ngx_http_cache_turbo_audit_count(r,
            (ngx_uint_t) (r->headers_out.status != NGX_HTTP_BAD_REQUEST));
        return drc;
    }

    if (r->method & (NGX_HTTP_POST|NGX_HTTP_PUT|NGX_HTTP_DELETE)) {
        return ngx_http_cache_turbo_admin_purge_dispatch(r, clcf, z);
    }

    h = ngx_list_push(&r->headers_out.headers);
    if (h == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    h->hash = 1;
#if (nginx_version >= 1023000)
    h->next = NULL;
#endif
    ngx_str_set(&h->key, "Allow");
    ngx_str_set(&h->value, "GET, HEAD, POST, PUT, DELETE");

    return NGX_HTTP_NOT_ALLOWED;
}


static ngx_uint_t
ngx_http_cache_turbo_warm_uri_is_safe(ngx_str_t *uri)
{
    u_char  *p, *last, *seg;

    last = uri->data + uri->len;

    for (p = uri->data; p < last; p++) {
        if (*p == '\0') {
            return 0;
        }
    }

    /* uri->data[0] == '/' is guaranteed by the caller, so every segment
     * starts right after a '/'. Walk segments delimited by '/' and reject
     * one that is exactly "..". */
    seg = uri->data + 1;
    for (p = seg; p < last; p++) {
        if (*p == '/') {
            if (p - seg == 2 && seg[0] == '.' && seg[1] == '.') {
                return 0;
            }
            seg = p + 1;
        }
    }

    if (last - seg == 2 && seg[0] == '.' && seg[1] == '.') {
        return 0;
    }

    return 1;
}


/* The RAW (still-escaped) span is what warm_one() puts on the wire verbatim as
 * sr->unparsed_uri, so it needs its own gate: warm_uri_is_safe() above runs on
 * the DECODED path and therefore says nothing about the bytes actually sent.
 * Any control byte here would be spliced straight into the upstream request
 * line -- reject the whole entry rather than sanitising it, because a warm
 * list entry that needs sanitising is an operator error worth surfacing. */
static ngx_uint_t
ngx_http_cache_turbo_warm_raw_is_safe(ngx_str_t *raw)
{
    u_char  *p, *last;

    for (p = raw->data, last = p + raw->len; p < last; p++) {
        if (*p < 0x21 || *p == 0x7f) {
            return 0;
        }
    }

    return 1;
}


/*
 * POST /_cache?url=<path[,path,...]> — warm each comma- or newline-separated
 * path. The same parser drives ?url_file= with split_commas = 0: there only a
 * newline separates, and a comma is part of the path. Each path is percent-
 * decoded (so an encoded URL still resolves) and an optional "?query" suffix
 * is passed through as the subrequest args. Only absolute paths ('/'...) are
 * accepted; anything else is skipped. Fires at most warm_max subrequests
 * (cache_turbo_warm_max, config directive, default 32; a subrequest posted
 * but failed in later setup still runs, so it consumes the budget too;
 * entries that fail before posting do not) regardless of how
 * many entries the list contains -- P5-2-p0: this is the bound on the
 * operator-supplied origin fan-out one admin call can trigger, so it is
 * enforced here whether the list came from the query string or a file.
 * Replies {"warmed":N} with N = number of warm subrequests actually fired.
 * The bg subrequests outlive this reply: each bumped r->main->count, so the
 * connection survives admin finalize until they complete.
 */
static ngx_int_t
ngx_http_cache_turbo_warm(ngx_http_request_t *r, ngx_str_t *urls,
    ngx_int_t warm_max, ngx_uint_t split_commas)
{
    u_char     *p, *last, *sep, *raw_end, *q, *dst, *s;
    ngx_int_t   rc;
    ngx_uint_t  warmed = 0, posted = 0, skipped = 0, truncated = 0, before;

    ngx_str_t   uri, args, body;
    u_char     *out;

    p = urls->data;
    last = p + urls->len;

    while (p < last && posted < (ngx_uint_t) warm_max) {
        sep = split_commas ? ngx_strlchr(p, last, ',') : NULL;
        q = ngx_strlchr(p, last, '\n');
        if (q != NULL && (sep == NULL || q < sep)) {
            sep = q;
        }
        if (sep == NULL) {
            sep = last;
        }

        if (sep > p && !(sep == p + 1 && *p == '\r')) {
            before = warmed;
            uri.data = p;
            uri.len = sep - p;

            /* Tolerate a CRLF line ending from a file-driven list (Windows-
             * edited operator lists are common) by trimming a trailing '\r'
             * before it can be mistaken for part of the path. */
            raw_end = sep;

            if (uri.len > 0 && uri.data[uri.len - 1] == '\r') {
                uri.len--;
                /* Trim the raw end too. `sep` itself must NOT move: it is the
                 * loop's advance cursor (`p = sep + 1` below), so backing it
                 * up would restart the next entry on the '\r'. The raw span is
                 * measured from raw_end instead, because it lands on the wire
                 * verbatim as sr->unparsed_uri and a bare CR there would go
                 * into the upstream request line. */
                raw_end--;
            }

            ngx_str_null(&args);

            /* split off a "?query" suffix; keep it as the subrequest args */
            q = ngx_strlchr(uri.data, uri.data + uri.len, '?');
            if (q != NULL) {
                args.data = q + 1;
                args.len = uri.data + uri.len - (q + 1);
                uri.len = q - uri.data;
            }

            /* Snapshot the RAW (still percent-escaped) "uri?args" span exactly
             * as it appeared in the operator's warm list, BEFORE decoding --
             * this is what warm_one() needs as unparsed_uri_src (see
             * UB-PROXYNULLURI in module.c): sr->unparsed_uri is copied
             * verbatim onto the wire, so it must stay escaped, unlike `uri`
             * below which the subrequest wants decoded. [uri.data, raw_end)
             * covers uri+'?'+args contiguously in the source buffer whether or
             * not a '?' was present, without a trailing '\r'. */
            {
                ngx_str_t  raw;

                raw.data = uri.data;
                raw.len = (size_t) (raw_end - uri.data);

                /* percent-decode the path into a fresh buffer (subrequest expects
                 * an unescaped uri); decoding never grows the string. */
                if (uri.len > 0 && uri.data[0] == '/') {
                    dst = ngx_pnalloc(r->pool, uri.len);
                    if (dst == NULL) {
                        return NGX_HTTP_INTERNAL_SERVER_ERROR;
                    }
                    s = uri.data;
                    {
                        u_char  *d = dst;
                        ngx_unescape_uri(&d, &s, uri.len, 0);
                        uri.data = dst;
                        uri.len = d - dst;
                    }

                    if (uri.len > 0 && uri.data[0] == '/'
                        && ngx_http_cache_turbo_warm_uri_is_safe(&uri)
                        && ngx_http_cache_turbo_warm_raw_is_safe(&raw))
                    {
                        rc = ngx_http_cache_turbo_warm_one(r, &uri, &args,
                                                           NULL, 0, NULL,
                                                           &raw);
                        if (rc == NGX_OK) {
                            warmed++;
                        }

                        /* The audit counts subrequests POSTED, including one
                         * whose setup failed after posting (it still runs),
                         * and is refreshed per launch so an early 500 below
                         * keeps the work already fired. The reply's
                         * "warmed" stays the NGX_OK count. */
                        if (rc == NGX_OK
                            || rc == NGX_HTTP_CACHE_TURBO_WARM_POSTED_ERROR)
                        {
                            posted++;
                            ngx_http_cache_turbo_audit_count(r, posted);
                        }
                    }
                }
            }

            if (warmed == before) {
                skipped++;
            }
        }

        /* `sep == last` means this was the final unterminated entry. Do not
         * form `last + 1`: the scan is complete and that pointer is outside
         * the buffer's one-past boundary. */
        if (sep == last) {
            p = last;
            break;
        }
        p = sep + 1;
    }

    /* cut at warm_max: anything but separators left unread */
    for ( /* void */ ; p < last; p++) {
        if (*p != '\n' && *p != '\r' && !(split_commas && *p == ',')) {
            truncated = 1;
            break;
        }
    }

    out = ngx_pnalloc(r->pool,
              sizeof("{\"warmed\":4294967295,\"skipped\":4294967295,"
                     "\"truncated\":false,\"complete\":false}\n"));
    if (out == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    body.data = out;
    if (skipped == 0 && !truncated) {
        body.len = (size_t) (ngx_sprintf(out, "{\"warmed\":%ui}\n", warmed)
                             - out);
    } else {
        body.len = (size_t) (ngx_sprintf(out,
                                 "{\"warmed\":%ui,\"skipped\":%ui,"
                                 "\"truncated\":%s,\"complete\":false}\n",
                                 warmed, skipped, truncated ? "true" : "false")
                             - out);
    }
    return ngx_http_cache_turbo_send_json(r, NGX_HTTP_OK, &body);
}


#if (NGX_THREADS)
static ngx_int_t
ngx_http_cache_turbo_warm_file_finish(ngx_http_request_t *r, ngx_str_t *list,
    ngx_int_t warm_max)
{
    ngx_str_t   body;
    u_char     *p, *last, *line_start;

    /* Reject any single line (delimited by '\n', or the buffer end for the
     * last/only line) longer than WARM_LINE_MAX_LEN before it ever reaches
     * the warm parser -- a file with no newline at all must not be treated
     * as one giant entry silently; it errors instead of being scanned. */
    p = list->data;
    last = list->data + list->len;
    line_start = p;
    while (p < last) {
        if (*p == '\n') {
            if ((ngx_uint_t) (p - line_start)
                > NGX_HTTP_CACHE_TURBO_WARM_LINE_MAX_LEN)
            {
                ngx_str_set(&body,
                    "{\"error\":\"warm url_file: a line exceeds the "
                    "length limit\",\"complete\":false}\n");
                return ngx_http_cache_turbo_send_json(r,
                           NGX_HTTP_INTERNAL_SERVER_ERROR, &body);
            }
            line_start = p + 1;
        }
        p++;
    }

    if ((ngx_uint_t) (last - line_start)
        > NGX_HTTP_CACHE_TURBO_WARM_LINE_MAX_LEN)
    {
        ngx_str_set(&body,
            "{\"error\":\"warm url_file: a line exceeds the "
            "length limit\",\"complete\":false}\n");
        return ngx_http_cache_turbo_send_json(r,
                   NGX_HTTP_INTERNAL_SERVER_ERROR, &body);
    }

    return ngx_http_cache_turbo_warm(r, list, warm_max, 0);
}
#endif


static ngx_int_t
ngx_http_cache_turbo_warm_file_prereq_error(ngx_http_request_t *r)
{
    ngx_str_t  body;

    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
        "cache_turbo: warm url_file requires nginx built with --with-threads "
        "and an available/default thread pool");
    ngx_str_set(&body,
        "{\"error\":\"warm url_file: nginx must be built with --with-threads "
        "and have an available/default thread pool\",\"complete\":false}\n");
    return ngx_http_cache_turbo_send_json(r, NGX_HTTP_INTERNAL_SERVER_ERROR,
               &body);
}


#if (NGX_THREADS)
static ngx_int_t
ngx_http_cache_turbo_warm_file_read_error(ngx_http_request_t *r)
{
    ngx_str_t  body;

    ngx_str_set(&body,
        "{\"error\":\"warm url_file: unreadable, not a regular file, "
        "or over the size limit\",\"complete\":false}\n");
    return ngx_http_cache_turbo_send_json(r, NGX_HTTP_INTERNAL_SERVER_ERROR,
               &body);
}
#endif


static ngx_int_t
ngx_http_cache_turbo_warm_file_disabled_error(ngx_http_request_t *r)
{
    ngx_str_t  body;

    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
        "cache_turbo: warm url_file refused: cache_turbo_warm_dir is not set");
    ngx_str_set(&body,
        "{\"error\":\"warm url_file: disabled (cache_turbo_warm_dir not "
        "set)\",\"complete\":false}\n");
    return ngx_http_cache_turbo_send_json(r, NGX_HTTP_FORBIDDEN, &body);
}


static ngx_int_t
ngx_http_cache_turbo_warm_file_confine_error(ngx_http_request_t *r,
    const char *why)
{
    ngx_str_t  body;

    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
        "cache_turbo: warm url_file refused: %s", why);
    ngx_str_set(&body,
        "{\"error\":\"warm url_file: path must be relative to "
        "cache_turbo_warm_dir, without .. components, control bytes, "
        "malformed %-escapes, symlinks or hard links\",\"complete\":false}\n");
    return ngx_http_cache_turbo_send_json(r, NGX_HTTP_FORBIDDEN, &body);
}


/* HG-URLFILE-FOLLOWUP: ngx_unescape_uri() silently drops a '%' that is not
 * followed by two hex digits ("a.txt%" and "a.txt%4" decode to "a.txt",
 * "%zz" to "zz"), so such an argument would select a file it does not name.
 * Checked on the raw argument, before decoding. Returns NULL when every '%'
 * starts a complete escape, else the reason for the error log. */
static const char *
ngx_http_cache_turbo_warm_file_pct_check(const u_char *p, size_t len)
{
    u_char      c;
    size_t      i;
    ngx_uint_t  k;

    for (i = 0; i < len; i++) {
        if (p[i] != '%') {
            continue;
        }

        if (len - i < 3) {
            return "malformed percent escape";
        }

        for (k = 1; k <= 2; k++) {
            if (p[i + k] >= '0' && p[i + k] <= '9') {
                continue;
            }

            c = (u_char) (p[i + k] | 0x20);
            if (c < 'a' || c > 'f') {
                return "malformed percent escape";
            }
        }

        i += 2;
    }

    return NULL;
}


/* HG-URLFILE-CONFINE: purely lexical check of the decoded ?url_file= path,
 * done on the event loop before any filesystem access. Returns NULL when
 * the path may be opened beneath cache_turbo_warm_dir, else the reason for
 * the error log. Symlinks are refused later by the O_NOFOLLOW walk.
 * WS-DIRECTIVES: also judges the cache_turbo_warm_sitemap path form at
 * config time (conf.c), so both entry points share one rule set. */
const char *
ngx_http_cache_turbo_warm_file_rel_check(const u_char *p, size_t len)
{
    const u_char  *q, *last, *start;

    if (len == 0) {
        return "empty path";
    }

    if (p[0] == '/') {
        return "absolute path";
    }

    last = p + len;

    for (q = p; q < last; q++) {
        if (*q < 0x20 || *q == 0x7f) {
            return "control byte in path";
        }
    }

    start = p;

    for (q = p; q <= last; q++) {
        if (q < last && *q != '/') {
            continue;
        }

        if (q == start) {
            return "empty path component";
        }

        if (q - start == 2 && start[0] == '.' && start[1] == '.') {
            return "\"..\" path component";
        }

        start = q + 1;
    }

    return NULL;
}


/* Refuse a malformed '%' on the raw argument, percent-decode it once into
 * rel (path->len + 1 bytes), then check the decoded bytes: %2e%2e, %2f and
 * %00 are judged as the "..", "/" and NUL they become. Returns NULL with
 * *rel_len set when rel may be opened, else the reason for the error log. */
static const char *
ngx_http_cache_turbo_warm_file_decode(ngx_str_t *path, u_char *rel,
    size_t *rel_len)
{
    u_char      *dst, *src;
    const char  *why;

    why = ngx_http_cache_turbo_warm_file_pct_check(path->data, path->len);
    if (why != NULL) {
        return why;
    }

    dst = rel;
    src = path->data;
    ngx_unescape_uri(&dst, &src, path->len, 0);
    *rel_len = (size_t) (dst - rel);

    return ngx_http_cache_turbo_warm_file_rel_check(rel, *rel_len);
}


#if (NGX_THREADS)
static ngx_int_t
ngx_http_cache_turbo_warm_file_schedule_error(ngx_http_request_t *r)
{
    ngx_str_t  body;

    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
        "cache_turbo: warm url_file thread-pool task could not be scheduled");
    ngx_str_set(&body,
        "{\"error\":\"warm url_file: thread-pool task could not be "
        "scheduled\",\"complete\":false}\n");
    return ngx_http_cache_turbo_send_json(r, NGX_HTTP_INTERNAL_SERVER_ERROR,
               &body);
}
#endif


static ngx_int_t
ngx_http_cache_turbo_warm_file_start(ngx_http_request_t *r, ngx_str_t *path,
    ngx_int_t warm_max)
{
    u_char                                *nul, *rel, *dst;
    size_t                                 rel_len;
    const char                            *why;
    ngx_http_cache_turbo_loc_conf_t       *ctcf;
    ngx_http_cache_turbo_warm_file_ctx_t  *ctx;
#if (NGX_THREADS)
    u_char                    *buf;
    ngx_str_t                  name;
    ngx_thread_pool_t         *tp;
    ngx_thread_task_t         *task;
    ngx_http_core_loc_conf_t  *clcf;
#endif

    /* HG-URLFILE-CONFINE: no directory, no file read. Refused before any
     * filesystem access or thread-pool prerequisite check. */
    ctcf = ngx_http_get_module_loc_conf(r, ngx_http_cache_turbo_module);
    if (ctcf->warm_dir.len == 0) {
        return ngx_http_cache_turbo_warm_file_disabled_error(r);
    }

    rel = ngx_pnalloc(r->pool, path->len + 1);
    if (rel == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    why = ngx_http_cache_turbo_warm_file_decode(path, rel, &rel_len);
    if (why != NULL) {
        return ngx_http_cache_turbo_warm_file_confine_error(r, why);
    }
    rel[rel_len] = '\0';

    nul = ngx_pnalloc(r->pool, ctcf->warm_dir.len + 1 + rel_len + 1);
    if (nul == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    dst = ngx_cpymem(nul, ctcf->warm_dir.data, ctcf->warm_dir.len);
    *dst++ = '/';
    dst = ngx_cpymem(dst, rel, rel_len);
    *dst = '\0';

    ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_cache_turbo_warm_file_ctx_t));
    if (ctx == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    ctx->r = r;
    ctx->warm_max = warm_max;
    ctx->nul = nul;
    ctx->dir = ctcf->warm_dir.data;
    ctx->rel = rel;
    ctx->path = *path;
#if (NGX_THREADS)
    clcf = ngx_http_get_module_loc_conf(r, ngx_http_core_module);
    tp = clcf->thread_pool;

    if (tp == NULL) {
        if (clcf->thread_pool_value == NULL) {
            return ngx_http_cache_turbo_warm_file_prereq_error(r);
        }

        if (ngx_http_complex_value(r, clcf->thread_pool_value, &name)
            != NGX_OK)
        {
            return ngx_http_cache_turbo_warm_file_schedule_error(r);
        }

        tp = ngx_thread_pool_get((ngx_cycle_t *) ngx_cycle, &name);
        if (tp == NULL) {
            return ngx_http_cache_turbo_warm_file_prereq_error(r);
        }
    }

    buf = ngx_pnalloc(r->pool, NGX_HTTP_CACHE_TURBO_WARM_FILE_MAX_SIZE);
    if (buf == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    ctx->list.data = buf;

    task = ngx_thread_task_alloc(r->pool, 0);
    if (task == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    task->ctx = ctx;
    task->handler = ngx_http_cache_turbo_warm_file_thread_handler;
    task->event.data = ctx;
    task->event.handler = ngx_http_cache_turbo_warm_file_thread_event;
    task->event.log = r->connection->log;

    r->main->blocked++;
    r->aio = 1;
    if (ngx_thread_task_post(tp, task) != NGX_OK) {
        r->main->blocked--;
        r->aio = 0;
        return ngx_http_cache_turbo_warm_file_schedule_error(r);
    }
    CT_PARK_ENTER_SLOT(r, ctx)
    /* Watchdog only: nginx thread-pool tasks cannot be cancelled safely once
     * posted.  The timer reports a slow task but deliberately leaves blocked,
     * aio and the request reference intact until the sole completion event
     * observes the worker's result and finalizes the request. */
    ngx_add_timer(&task->event, NGX_HTTP_CACHE_TURBO_WARM_FILE_ALERT_MS);
    r->main->count++;
    return NGX_DONE;
#else
    return ngx_http_cache_turbo_warm_file_prereq_error(r);
#endif
}


static ngx_int_t
ngx_http_cache_turbo_warm_file(ngx_http_request_t *r, ngx_str_t *path,
    ngx_int_t warm_max)
{
    return ngx_http_cache_turbo_warm_file_start(r, path, warm_max);
}


/* HG-URLFILE-CONFINE: open rel beneath dir one component at a time with
 * O_NOFOLLOW, so a symlink anywhere in rel (intermediate or final) fails
 * (reported as ELOOP, *symlink = 1) instead of being followed out of the
 * directory. rel must already be refused if absolute or holding a ".." or
 * empty component (ngx_http_cache_turbo_warm_file_rel_check), so the walk
 * cannot climb above the directory fd. The configured directory itself is
 * operator-trusted and opened normally. rel is NUL-terminated and is
 * modified during the walk (each '/' is NUL'd and restored), so it must be
 * a private copy. Shared by ?url_file= (a thread-pool thread) and the warm
 * crawler's path-form sitemap (the event loop). */
ngx_fd_t
ngx_http_cache_turbo_warm_open_beneath(const u_char *dir, u_char *rel,
    ngx_err_t *err, ngx_uint_t *symlink)
{
    int          dfd, fd;
    u_char      *p, *slash;
    struct stat  st;

    *err = 0;
    *symlink = 0;

    dfd = open((const char *) dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd == -1) {
        *err = ngx_errno;
        return NGX_INVALID_FILE;
    }

    p = rel;

    for ( ;; ) {
        for (slash = p; *slash != '\0' && *slash != '/'; slash++) {
            /* void */
        }

        if (*slash == '\0') {
            break;
        }

        *slash = '\0';
        fd = openat(dfd, (const char *) p,
                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK
                    | O_CLOEXEC);
        *err = ngx_errno;

        /* Linux reports a symlinked intermediate directory opened with
         * O_DIRECTORY|O_NOFOLLOW as ENOTDIR, not ELOOP: tell it apart from
         * a regular file in the path with an lstat-style fstatat. */
        if (fd == -1 && *err == NGX_ENOTDIR
            && fstatat(dfd, (const char *) p, &st, AT_SYMLINK_NOFOLLOW) == 0
            && S_ISLNK(st.st_mode))
        {
            *err = NGX_ELOOP;
        }

        *slash = '/';
        (void) close(dfd);

        if (fd == -1) {
            goto failed;
        }

        dfd = fd;
        p = slash + 1;
    }

    fd = openat(dfd, (const char *) p,
                O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    *err = ngx_errno;
    (void) close(dfd);

    if (fd != -1) {
        *err = 0;
        return fd;
    }

failed:

    *symlink = (*err == NGX_ELOOP);
    return NGX_INVALID_FILE;
}


#if (NGX_THREADS)

#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
static void
ngx_http_cache_turbo_warm_file_test_delay(
    ngx_http_cache_turbo_warm_file_ctx_t *ctx, const char *stage)
{
    u_char           marker[32], entered[NGX_MAX_PATH], wait[NGX_MAX_PATH];
    size_t           len, suffix;
    ngx_fd_t         fd;
    ngx_uint_t       i;
    ngx_file_info_t  fi;

    ngx_snprintf(marker, sizeof(marker), ".delay-%s%Z", stage);
    if (ngx_strstr(ctx->nul, marker) != NULL) {
        ngx_msleep(NGX_HTTP_CACHE_TURBO_WARM_FILE_TEST_DELAY_MS);
        return;
    }

    /* Opt-in handshake, separate from the abort fixtures' fixed delays.
     * The controller owns .wait: create before POST, unlink to release.
     * Only an exact .gate-<stage> suffix participates. The worker publishes
     * .entered exclusively immediately before that syscall, then waits at
     * most 500 sleeps. Only a normal release writes "1" to that same fd;
     * escape/error leaves it empty so the controller must fail closed. The
     * test checks that byte after completion and owns final sidecar cleanup.
     * Never reuse a path while its request is outstanding. O_EXCL rejects
     * stale entry files/symlinks without modifying them. A failed controller
     * can delay a TEST_FAULTS worker for about five seconds, never forever. */
    ngx_snprintf(marker, sizeof(marker), ".gate-%s%Z", stage);
    len = ngx_strlen(ctx->nul);
    suffix = ngx_strlen(marker);
    if (len < suffix || len > sizeof(entered) - sizeof(".entered")
        || ngx_strcmp(ctx->nul + len - suffix, marker) != 0)
    {
        return;
    }

    ngx_snprintf(wait, sizeof(wait), "%s.wait%Z", ctx->nul);
    if (ngx_file_info(wait, &fi) == NGX_FILE_ERROR || !ngx_is_file(&fi)) {
        return;
    }

    ngx_snprintf(entered, sizeof(entered), "%s.entered%Z", ctx->nul);
    fd = ngx_open_file(entered, NGX_FILE_WRONLY,
                       NGX_FILE_CREATE_OR_OPEN | O_EXCL, 0600);
    if (fd == NGX_INVALID_FILE) {
        return;
    }
    for (i = 0; i < 500; i++) {
        if (ngx_file_info(wait, &fi) == NGX_FILE_ERROR) {
            if (ngx_errno == NGX_ENOENT) {
                (void) ngx_write_fd(fd, "1", 1);
            }
            break;
        }
        ngx_msleep(10);
    }
    (void) ngx_close_file(fd);
}
#else
#define ngx_http_cache_turbo_warm_file_test_delay(ctx, stage)
#endif

static ngx_fd_t
ngx_http_cache_turbo_warm_file_open_beneath(
    ngx_http_cache_turbo_warm_file_ctx_t *ctx)
{
    ngx_fd_t    fd;
    ngx_err_t   err;
    ngx_uint_t  symlink;

    fd = ngx_http_cache_turbo_warm_open_beneath(ctx->dir, ctx->rel, &err,
                                                &symlink);
    if (fd == NGX_INVALID_FILE) {
        ctx->file_errno = err;
        ctx->file_error = "open";
        ctx->symlink = (symlink != 0);
    }

    return fd;
}


static void
ngx_http_cache_turbo_warm_file_thread_handler(void *data, ngx_log_t *log)
{
    ngx_fd_t                                fd;
    ngx_file_info_t                        fi;
    ngx_http_cache_turbo_warm_file_ctx_t  *ctx;

    ctx = data;
    ngx_http_cache_turbo_warm_file_test_delay(ctx, "open");
    fd = ngx_http_cache_turbo_warm_file_open_beneath(ctx);
    if (fd == NGX_INVALID_FILE) {
        return;
    }

    ngx_http_cache_turbo_warm_file_test_delay(ctx, "fstat");
    if (ngx_fd_info(fd, &fi) == NGX_FILE_ERROR) {
        ctx->file_errno = ngx_errno;
        ctx->file_error = "fstat";
        ngx_close_file(fd);
        return;
    }

    if (!ngx_is_file(&fi)) {
        ctx->file_error = "not a regular file";
        ngx_close_file(fd);
        return;
    }

    /* HG-URLFILE-HARDLINK-OWNER: the walk confines the name to the
     * directory, but a hard link inside it can name an inode that also lives
     * outside it. Only a single-link file is read; keeping the directory
     * writable only by trusted users stays an operator duty (README). */
    if (fi.st_nlink != 1) {
        ctx->hardlink = 1;
        ctx->file_error = "hard link";
        ngx_close_file(fd);
        return;
    }

    if (ngx_file_size(&fi) < 0
        || ngx_file_size(&fi) > NGX_HTTP_CACHE_TURBO_WARM_FILE_MAX_SIZE)
    {
        ctx->file_error = "over the size limit";
        ngx_close_file(fd);
        return;
    }

    ctx->list.len = (size_t) ngx_file_size(&fi);
    ngx_http_cache_turbo_warm_file_test_delay(ctx, "read");
    ctx->nread = ngx_read_fd(fd, ctx->list.data, ctx->list.len);
    if (ctx->nread == NGX_ERROR) {
        ctx->file_errno = ngx_errno;
        ctx->file_error = "read";
    } else if ((size_t) ctx->nread != ctx->list.len) {
        ctx->file_error = "short read";
    }
    ngx_close_file(fd);
    (void) log;
}


static void
ngx_http_cache_turbo_warm_file_thread_event(ngx_event_t *ev)
{
    ngx_int_t                                rc;
    ngx_connection_t                       *c;
    ngx_http_request_t                     *r;
    ngx_http_cache_turbo_warm_file_ctx_t   *ctx;

    ctx = ev->data;
    r = ctx->r;
    c = r->connection;

    ngx_http_set_log_request(c->log, r);

    if (ev->timedout) {
        ngx_log_error(NGX_LOG_ALERT, c->log, 0,
            "cache_turbo: warm url_file thread operation still running after "
            "%Mms", (ngx_msec_t) NGX_HTTP_CACHE_TURBO_WARM_FILE_ALERT_MS);
        /* Alert-only watchdog: do not decrement blocked/count, clear aio or
         * finalize here.  The worker still owns ctx and may still own its fd;
         * its eventual completion event is the only safe release point. */
        ev->timedout = 0;
        return;
    }

    if (ev->timer_set) {
        ngx_del_timer(ev);
    }

    r->main->blocked--;
    r->aio = 0;

    if (r->done
#if (nginx_version >= 1025004)
        || r->main->terminated
#endif
       )
    {
        c->write->handler(c->write);
        return;
    }
    CT_PARK_CHECK_SLOT(r, ctx, "warm_file_start")
    if (ctx->symlink) {
        rc = ngx_http_cache_turbo_warm_file_confine_error(r,
                 "symlink in path");
    } else if (ctx->hardlink) {
        rc = ngx_http_cache_turbo_warm_file_confine_error(r,
                 "file link count is not 1 (hard link)");
    } else if (ctx->file_error) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, ctx->file_errno,
            "cache_turbo: warm url_file \"%s\" failed at %s",
            ctx->nul, ctx->file_error);
        rc = ngx_http_cache_turbo_warm_file_read_error(r);
    } else {
        rc = ngx_http_cache_turbo_warm_file_finish(r, &ctx->list,
                 ctx->warm_max);
    }

    ngx_http_finalize_request(r, rc);
    ngx_http_run_posted_requests(c);
}

#endif

#pragma GCC visibility pop
