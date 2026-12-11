/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Loopback warm fetch (WARM-SITEMAP, row WS-FETCH); the contract is in
 * ngx_http_cache_turbo_fetch.h.
 *
 * The response bytes are untrusted: the status line, the header lines and a
 * chunked body are parsed by nginx's own parsers (the ones the proxy module
 * uses) over one fixed buffer of WARM_FETCH_HEADER_MAX bytes, so no response
 * can make this file allocate more than that buffer plus, for a collected
 * body, at most the body cap.
 */

#include "ngx_http_cache_turbo_module.h"
#include "ngx_http_cache_turbo_internal.h"
#include "ngx_http_cache_turbo_sitemap.h"
#include "ngx_http_cache_turbo_fetch.h"

/* Same per-file default-hidden visibility as ngx_http_cache_turbo_swr.c. */
#pragma GCC visibility push(hidden)


/* One usable listener of a server block, resolved at postconfiguration. */
typedef struct {
    ngx_sockaddr_t           sockaddr;
    socklen_t                socklen;
    in_port_t                port;
    ngx_str_t                text;       /* for log lines */
} ngx_http_cache_turbo_warm_addr_t;

struct ngx_http_cache_turbo_warm_listen_s {
    ngx_array_t              addrs;      /* ngx_http_cache_turbo_warm_addr_t */
    unsigned                 tls:1;      /* a TLS/QUIC listener was skipped */
};

typedef struct ngx_http_cache_turbo_warm_listen_s
    ngx_http_cache_turbo_warm_listen_t;


#define NGX_HTTP_CACHE_TURBO_FETCH_PHASE_STATUS   0
#define NGX_HTTP_CACHE_TURBO_FETCH_PHASE_HEADERS  1
#define NGX_HTTP_CACHE_TURBO_FETCH_PHASE_BODY     2

#define NGX_HTTP_CACHE_TURBO_FETCH_BODY_EOF       0
#define NGX_HTTP_CACHE_TURBO_FETCH_BODY_LENGTH    1
#define NGX_HTTP_CACHE_TURBO_FETCH_BODY_CHUNKED   2

/* First allocation of a collected body; doubled as it grows, never past the
 * cap. */
#define NGX_HTTP_CACHE_TURBO_FETCH_BODY_START     65536

/* recv() calls per read-event run: a peer that keeps the socket full must
 * not keep the worker (and the deadline timer) from running. */
#define NGX_HTTP_CACHE_TURBO_FETCH_READ_BURST     64


typedef struct {
    ngx_pool_t                          *pool;
    ngx_log_t                           *log;
    ngx_http_core_srv_conf_t            *cscf;
    ngx_http_cache_turbo_fetch_pt        handler;
    void                                *data;

    ngx_peer_connection_t                peer;
    ngx_connection_t                    *c;

    u_char                              *out_pos;   /* request bytes */
    u_char                              *out_last;
    ngx_str_t                            uri;       /* logged; set once
                                                     * validated */

    ngx_buf_t                            in;        /* response bytes */
    ngx_http_request_t                  *r;         /* parser state only */
    ngx_http_status_t                    st;
    ngx_http_chunked_t                   chunked;

    off_t                                cap;
    off_t                                length;    /* Content-Length, -1 */
    off_t                                rest;      /* of Content-Length */
    size_t                               body_size; /* collect allocation */

    ngx_event_t                          deadline;
    ngx_event_t                          post;      /* early failure */

    ngx_http_cache_turbo_fetch_result_t  res;
    ngx_uint_t                           outcome;
    const char                          *reason;

    ngx_uint_t                           phase;
    ngx_uint_t                           mode;
    unsigned                             collect:1;
    unsigned                             received:1;
    unsigned                             te_chunked:1;
} ngx_http_cache_turbo_fetch_t;


static const char *ngx_http_cache_turbo_fetch_outcomes[] = {
    "ok", "no_listener", "tls", "invalid", "connect", "malformed", "status",
    "too_large", "timeout", "aborted", "nomem"
};


const char *
ngx_http_cache_turbo_fetch_outcome_name(ngx_uint_t outcome)
{
    if (outcome >= sizeof(ngx_http_cache_turbo_fetch_outcomes)
                   / sizeof(ngx_http_cache_turbo_fetch_outcomes[0]))
    {
        return "unknown";
    }

    return ngx_http_cache_turbo_fetch_outcomes[outcome];
}


/* ---- listener resolution (postconfiguration) ---- */

static ngx_uint_t
ngx_http_cache_turbo_fetch_listen_tls(ngx_http_listen_opt_t *opt)
{
#if (NGX_HTTP_SSL)
    if (opt->ssl) {
        return 1;
    }
#endif
#if (NGX_HTTP_V3)
    if (opt->quic) {
        return 1;
    }
#endif
    return 0;
}


/* A listener a plain HTTP/1.1 client can talk to. PROXY protocol expects a
 * header this client does not send. Before nginx 1.25.1 "listen ... http2"
 * on a plain port meant HTTP/2 prior knowledge only; from 1.25.1 such a port
 * sniffs the HTTP/2 preface and serves HTTP/1.1 otherwise. */
static ngx_uint_t
ngx_http_cache_turbo_fetch_listen_plain(ngx_http_listen_opt_t *opt)
{
    if (opt->proxy_protocol) {
        return 0;
    }
#if (nginx_version >= 1025000)
    if (opt->type != SOCK_STREAM) {         /* listen ... quic (datagram) */
        return 0;
    }
#endif
#if (NGX_HTTP_V2 && nginx_version < 1025001)
    if (opt->http2) {
        return 0;
    }
#endif
    return 1;
}


/* A wildcard listener is reached on the loopback address of its family.
 * Not when the same port also has an explicit listener on that loopback
 * address: nginx would pick that address's servers for the connection. */
static ngx_uint_t
ngx_http_cache_turbo_fetch_listen_loopback(ngx_http_conf_port_t *port,
    ngx_http_cache_turbo_warm_addr_t *e)
{
    ngx_uint_t             i;
    ngx_http_conf_addr_t  *addr;

#if (NGX_HAVE_INET6)
    if (e->sockaddr.sockaddr.sa_family == AF_INET6) {
        e->sockaddr.sockaddr_in6.sin6_addr = in6addr_loopback;

    } else
#endif
    {
        e->sockaddr.sockaddr_in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }

    addr = port->addrs.elts;
    for (i = 0; i < port->addrs.nelts; i++) {
        if (!addr[i].opt.wildcard
            && ngx_cmp_sockaddr(addr[i].opt.sockaddr, addr[i].opt.socklen,
                                &e->sockaddr.sockaddr, e->socklen, 1)
               == NGX_OK)
        {
            return 0;
        }
    }

    return 1;
}


static ngx_int_t
ngx_http_cache_turbo_fetch_listen_add(ngx_conf_t *cf,
    ngx_http_cache_turbo_srv_conf_t *scf, ngx_http_conf_port_t *port,
    ngx_http_conf_addr_t *addr)
{
    u_char                              *text;
    ngx_http_listen_opt_t               *opt = &addr->opt;
    ngx_http_cache_turbo_warm_addr_t    *e;
    ngx_http_cache_turbo_warm_listen_t  *wl = scf->warm_listen;

    if (wl == NULL) {
        wl = ngx_pcalloc(cf->pool, sizeof(ngx_http_cache_turbo_warm_listen_t));
        if (wl == NULL
            || ngx_array_init(&wl->addrs, cf->pool, 2,
                              sizeof(ngx_http_cache_turbo_warm_addr_t))
               != NGX_OK)
        {
            return NGX_ERROR;
        }
        scf->warm_listen = wl;
    }

    if (ngx_http_cache_turbo_fetch_listen_tls(opt)) {
        wl->tls = 1;
        return NGX_OK;
    }

    if (!ngx_http_cache_turbo_fetch_listen_plain(opt)
        || opt->socklen > (socklen_t) sizeof(ngx_sockaddr_t))
    {
        return NGX_OK;
    }

    e = ngx_array_push(&wl->addrs);
    text = ngx_pnalloc(cf->pool, NGX_SOCKADDR_STRLEN);
    if (e == NULL || text == NULL) {
        return NGX_ERROR;
    }

    ngx_memcpy(&e->sockaddr, opt->sockaddr, opt->socklen);
    e->socklen = opt->socklen;

    if (opt->wildcard
        && !ngx_http_cache_turbo_fetch_listen_loopback(port, e))
    {
        wl->addrs.nelts--;
        return NGX_OK;
    }

    e->port = ngx_inet_get_port(&e->sockaddr.sockaddr);
    e->text.data = text;
    e->text.len = ngx_sock_ntop(&e->sockaddr.sockaddr, e->socklen, text,
                                NGX_SOCKADDR_STRLEN, 1);

    return NGX_OK;
}


static ngx_uint_t
ngx_http_cache_turbo_fetch_wanted(ngx_http_core_srv_conf_t *cscf)
{
    ngx_http_cache_turbo_srv_conf_t  *scf;

    scf = cscf->ctx->srv_conf[ngx_http_cache_turbo_module.ctx_index];

#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    if (scf->test_fetch != NULL) {
        return 1;
    }
#endif

    return scf->warm_fetch;
}


/* cmcf->ports lives on cf->temp_pool and is gone after the configuration
 * is parsed; everything kept is copied into cf->pool. */
ngx_int_t
ngx_http_cache_turbo_fetch_listen_init(ngx_conf_t *cf)
{
    ngx_uint_t                  p, a, s;
    ngx_http_conf_port_t       *port;
    ngx_http_conf_addr_t       *addr;
    ngx_http_core_srv_conf_t  **server;
    ngx_http_core_main_conf_t  *cmcf;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    if (cmcf->ports == NULL) {
        return NGX_OK;
    }

    port = cmcf->ports->elts;
    for (p = 0; p < cmcf->ports->nelts; p++) {
        addr = port[p].addrs.elts;
        for (a = 0; a < port[p].addrs.nelts; a++) {
            server = addr[a].servers.elts;
            for (s = 0; s < addr[a].servers.nelts; s++) {
                if (ngx_http_cache_turbo_fetch_wanted(server[s])
                    && ngx_http_cache_turbo_fetch_listen_add(cf,
                           server[s]->ctx->srv_conf[
                               ngx_http_cache_turbo_module.ctx_index],
                           &port[p], &addr[a])
                       != NGX_OK)
                {
                    return NGX_ERROR;
                }
            }
        }
    }

    return NGX_OK;
}


/* ---- request preparation ---- */

static ngx_uint_t
ngx_http_cache_turbo_fetch_host_ok(ngx_str_t *host)
{
    u_char      ch;
    ngx_uint_t  i;

    if (host->len == 0) {
        return 0;
    }

    for (i = 0; i < host->len; i++) {
        ch = host->data[i];
        if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
            || (ch >= '0' && ch <= '9') || ch == '.' || ch == '-'
            || ch == ':' || ch == '[' || ch == ']')
        {
            continue;
        }
        return 0;
    }

    return 1;
}


static ngx_uint_t
ngx_http_cache_turbo_fetch_uri_ok(ngx_str_t *uri)
{
    ngx_uint_t  i;

    if (uri->len == 0 || uri->data[0] != '/'
        || uri->len > NGX_HTTP_CACHE_TURBO_SITEMAP_MAX_URL)
    {
        return 0;
    }

    for (i = 0; i < uri->len; i++) {
        if (uri->data[i] < 0x21 || uri->data[i] > 0x7e) {
            return 0;
        }
    }

    return 1;
}


static ngx_http_cache_turbo_warm_addr_t *
ngx_http_cache_turbo_fetch_pick(ngx_http_cache_turbo_fetch_t *f,
    in_port_t wanted)
{
    ngx_uint_t                           i;
    ngx_http_cache_turbo_srv_conf_t     *scf;
    ngx_http_cache_turbo_warm_addr_t    *e;
    ngx_http_cache_turbo_warm_listen_t  *wl;

    scf = f->cscf->ctx->srv_conf[ngx_http_cache_turbo_module.ctx_index];
    wl = scf->warm_listen;

    if (wl == NULL || wl->addrs.nelts == 0) {
        if (wl != NULL && wl->tls) {
            f->outcome = NGX_HTTP_CACHE_TURBO_FETCH_TLS;
            f->reason = "the server has only TLS listeners";

        } else {
            f->outcome = NGX_HTTP_CACHE_TURBO_FETCH_NO_LISTENER;
            f->reason = "the server has no plain HTTP listener without "
                        "proxy_protocol";
        }
        return NULL;
    }

    e = wl->addrs.elts;
    for (i = 0; i < wl->addrs.nelts; i++) {
        if (e[i].port == wanted) {
            return &e[i];
        }
    }

    return &e[0];
}


#define NGX_HTTP_CACHE_TURBO_FETCH_TAIL                                       \
    "\r\nUser-Agent: " NGX_HTTP_CACHE_TURBO_WARM_USER_AGENT                   \
    "\r\nConnection: close\r\n\r\n"

#define NGX_HTTP_CACHE_TURBO_FETCH_TAIL_LEN                                   \
    (sizeof(NGX_HTTP_CACHE_TURBO_FETCH_TAIL) - 1)

static ngx_int_t
ngx_http_cache_turbo_fetch_build(ngx_http_cache_turbo_fetch_t *f,
    ngx_http_cache_turbo_fetch_req_t *req)
{
    u_char  *p;
    size_t   len;

    len = sizeof("GET ") - 1 + req->uri.len + sizeof(" HTTP/1.1\r\nHost: ") - 1
          + req->host.len + sizeof(NGX_HTTP_CACHE_TURBO_FETCH_TAIL) - 1;

    p = ngx_pnalloc(f->pool, len);
    if (p == NULL) {
        return NGX_ERROR;
    }

    f->out_pos = p;
    p = ngx_cpymem(p, "GET ", sizeof("GET ") - 1);
    f->uri.data = p;
    f->uri.len = req->uri.len;
    p = ngx_cpymem(p, req->uri.data, req->uri.len);
    p = ngx_cpymem(p, " HTTP/1.1\r\nHost: ",
                   sizeof(" HTTP/1.1\r\nHost: ") - 1);
    p = ngx_cpymem(p, req->host.data, req->host.len);
    f->out_last = ngx_cpymem(p, NGX_HTTP_CACHE_TURBO_FETCH_TAIL,
                             NGX_HTTP_CACHE_TURBO_FETCH_TAIL_LEN);

    return NGX_OK;
}


/* Everything that can fail before connect(): outcome and reason in f. */
static ngx_http_cache_turbo_warm_addr_t *
ngx_http_cache_turbo_fetch_prepare(ngx_http_cache_turbo_fetch_t *f,
    ngx_http_cache_turbo_fetch_req_t *req)
{
    ngx_http_cache_turbo_warm_addr_t  *e;

    if (!ngx_http_cache_turbo_fetch_host_ok(&req->host)) {
        f->outcome = NGX_HTTP_CACHE_TURBO_FETCH_INVALID;
        f->reason = "the Host is empty or has a byte outside "
                    "[A-Za-z0-9.:[]-]";
        return NULL;
    }

    if (!ngx_http_cache_turbo_fetch_uri_ok(&req->uri)) {
        f->outcome = NGX_HTTP_CACHE_TURBO_FETCH_INVALID;
        f->reason = "the uri does not start with \"/\", is too long or "
                    "has a byte outside 0x21..0x7e";
        return NULL;
    }

    if (req->https) {
        f->outcome = NGX_HTTP_CACHE_TURBO_FETCH_TLS;
        f->reason = "an https URL is not fetched (no TLS warm client)";
        return NULL;
    }

    e = ngx_http_cache_turbo_fetch_pick(f, req->port ? req->port : 80);
    if (e == NULL) {
        return NULL;
    }

    f->in.start = ngx_palloc(f->pool,
                             NGX_HTTP_CACHE_TURBO_WARM_FETCH_HEADER_MAX);
    f->r = ngx_pcalloc(f->pool, sizeof(ngx_http_request_t));
    if (f->in.start == NULL || f->r == NULL
        || ngx_http_cache_turbo_fetch_build(f, req) != NGX_OK)
    {
        f->outcome = NGX_HTTP_CACHE_TURBO_FETCH_NOMEM;
        return NULL;
    }

    f->in.pos = f->in.start;
    f->in.last = f->in.start;
    f->in.end = f->in.start + NGX_HTTP_CACHE_TURBO_WARM_FETCH_HEADER_MAX;
    f->in.temporary = 1;

    return e;
}


/* ---- completion ---- */

static void
ngx_http_cache_turbo_fetch_log(ngx_http_cache_turbo_fetch_t *f)
{
    ngx_uint_t  level;
    ngx_str_t   none = ngx_string("-");

    level = (f->collect
             || f->outcome == NGX_HTTP_CACHE_TURBO_FETCH_NO_LISTENER
             || f->outcome == NGX_HTTP_CACHE_TURBO_FETCH_TLS)
            ? NGX_LOG_ERR : NGX_LOG_WARN;

    ngx_log_error(level, f->log, 0,
                  "cache_turbo: warm fetch of \"%V\" for server \"%V\" via "
                  "%V failed: %s (%s; status %ui, %O body bytes)",
                  &f->uri, &f->cscf->server_name,
                  f->peer.name ? f->peer.name : &none,
                  ngx_http_cache_turbo_fetch_outcome_name(f->outcome),
                  f->reason ? f->reason : "-", f->res.status, f->res.bytes);
}


/* The single exit of a started fetch: releases every resource, then calls
 * the handler, then frees the pool (the handler's result included). Every
 * caller returns right after it. */
static void
ngx_http_cache_turbo_fetch_finish(ngx_http_cache_turbo_fetch_t *f)
{
    if (f->deadline.timer_set) {
        ngx_del_timer(&f->deadline);
    }

    if (f->post.posted) {
        ngx_delete_posted_event(&f->post);
    }

    if (f->c != NULL) {
        ngx_close_connection(f->c);
        f->c = NULL;
    }

    f->res.outcome = f->outcome;

    if (f->outcome != NGX_HTTP_CACHE_TURBO_FETCH_OK) {
        ngx_str_null(&f->res.body);
        ngx_http_cache_turbo_fetch_log(f);

    } else {
        ngx_log_debug3(NGX_LOG_DEBUG_HTTP, f->log, 0,
                       "cache_turbo: warm fetch of \"%V\" for server \"%V\" "
                       "ok, %O body bytes", &f->uri, &f->cscf->server_name,
                       f->res.bytes);
    }

    f->handler(&f->res, f->data);

    ngx_destroy_pool(f->pool);
}


static ngx_int_t
ngx_http_cache_turbo_fetch_fail(ngx_http_cache_turbo_fetch_t *f,
    ngx_uint_t outcome, const char *reason)
{
    f->outcome = outcome;
    f->reason = reason;
    return NGX_ERROR;
}


static void
ngx_http_cache_turbo_fetch_end(ngx_http_cache_turbo_fetch_t *f,
    ngx_uint_t outcome, const char *reason)
{
    (void) ngx_http_cache_turbo_fetch_fail(f, outcome, reason);
    ngx_http_cache_turbo_fetch_finish(f);
}


static void
ngx_http_cache_turbo_fetch_posted(ngx_event_t *ev)
{
    ngx_http_cache_turbo_fetch_finish(ev->data);
}


static void
ngx_http_cache_turbo_fetch_timeout(ngx_event_t *ev)
{
    ngx_http_cache_turbo_fetch_end(ev->data,
                                   NGX_HTTP_CACHE_TURBO_FETCH_TIMEOUT,
                                   "the deadline passed");
}


/* ---- response body ---- */

static ngx_int_t
ngx_http_cache_turbo_fetch_grow(ngx_http_cache_turbo_fetch_t *f, size_t need)
{
    u_char  *p;
    size_t   size;

    size = f->body_size ? f->body_size : NGX_HTTP_CACHE_TURBO_FETCH_BODY_START;
    while (size < need) {
        size *= 2;
    }
    if (size > (size_t) f->cap) {
        size = (size_t) f->cap;
    }

    p = ngx_palloc(f->pool, size);
    if (p == NULL) {
        return ngx_http_cache_turbo_fetch_fail(f,
                   NGX_HTTP_CACHE_TURBO_FETCH_NOMEM, "body allocation failed");
    }

    if (f->res.body.len) {
        ngx_memcpy(p, f->res.body.data, f->res.body.len);
    }
    if (f->res.body.data != NULL) {
        ngx_pfree(f->pool, f->res.body.data);
    }

    f->res.body.data = p;
    f->body_size = size;

    return NGX_OK;
}


/* Count (and, collecting, keep) n body bytes. The cap itself is allowed;
 * one byte past it is TOO_LARGE. */
static ngx_int_t
ngx_http_cache_turbo_fetch_consume(ngx_http_cache_turbo_fetch_t *f,
    u_char *p, size_t n)
{
    if (n == 0) {
        return NGX_OK;
    }

    if ((off_t) n > f->cap - f->res.bytes) {
        return ngx_http_cache_turbo_fetch_fail(f,
                   NGX_HTTP_CACHE_TURBO_FETCH_TOO_LARGE,
                   "the body is larger than the cap");
    }

    f->res.bytes += n;

    if (!f->collect) {
        return NGX_OK;
    }

    if (f->res.body.len + n > f->body_size
        && ngx_http_cache_turbo_fetch_grow(f, f->res.body.len + n) != NGX_OK)
    {
        return NGX_ERROR;
    }

    ngx_memcpy(f->res.body.data + f->res.body.len, p, n);
    f->res.body.len += n;

    return NGX_OK;
}


static void
ngx_http_cache_turbo_fetch_reset(ngx_http_cache_turbo_fetch_t *f)
{
    f->in.pos = f->in.start;
    f->in.last = f->in.start;
}


static ngx_int_t
ngx_http_cache_turbo_fetch_chunked(ngx_http_cache_turbo_fetch_t *f)
{
    size_t     n;
    ngx_int_t  rc;

    for ( ;; ) {
#if (nginx_version >= 1023000)
        rc = ngx_http_parse_chunked(f->r, &f->in, &f->chunked, 0);
#else
        rc = ngx_http_parse_chunked(f->r, &f->in, &f->chunked);
#endif

        if (rc == NGX_OK) {
            n = (size_t) ngx_min(f->chunked.size,
                                 (off_t) (f->in.last - f->in.pos));
            if (ngx_http_cache_turbo_fetch_consume(f, f->in.pos, n)
                != NGX_OK)
            {
                return NGX_ERROR;
            }
            f->in.pos += n;
            f->chunked.size -= n;
            continue;
        }

        if (rc == NGX_DONE) {
            return NGX_OK;
        }

        if (rc == NGX_AGAIN) {
            ngx_http_cache_turbo_fetch_reset(f);
            return NGX_AGAIN;
        }

        return ngx_http_cache_turbo_fetch_fail(f,
                   NGX_HTTP_CACHE_TURBO_FETCH_MALFORMED,
                   "invalid chunked body");
    }
}


/* NGX_OK: the body is complete. Bytes past a Content-Length are ignored
 * (the connection is closed right after). */
static ngx_int_t
ngx_http_cache_turbo_fetch_body(ngx_http_cache_turbo_fetch_t *f)
{
    size_t  n;

    if (f->mode == NGX_HTTP_CACHE_TURBO_FETCH_BODY_CHUNKED) {
        return ngx_http_cache_turbo_fetch_chunked(f);
    }

    n = f->in.last - f->in.pos;
    if (f->mode == NGX_HTTP_CACHE_TURBO_FETCH_BODY_LENGTH) {
        n = (size_t) ngx_min((off_t) n, f->rest);
    }

    if (ngx_http_cache_turbo_fetch_consume(f, f->in.pos, n) != NGX_OK) {
        return NGX_ERROR;
    }

    ngx_http_cache_turbo_fetch_reset(f);

    if (f->mode == NGX_HTTP_CACHE_TURBO_FETCH_BODY_LENGTH) {
        f->rest -= n;
        return f->rest == 0 ? NGX_OK : NGX_AGAIN;
    }

    return NGX_AGAIN;
}


/* ---- response head ---- */

static ngx_int_t
ngx_http_cache_turbo_fetch_head_again(ngx_http_cache_turbo_fetch_t *f)
{
    if (f->in.last == f->in.end) {
        return ngx_http_cache_turbo_fetch_fail(f,
                   NGX_HTTP_CACHE_TURBO_FETCH_MALFORMED,
                   "the response header is larger than the header buffer");
    }

    return NGX_AGAIN;
}


static ngx_int_t
ngx_http_cache_turbo_fetch_header(ngx_http_cache_turbo_fetch_t *f)
{
    size_t               nlen, vlen;
    u_char              *name, *value;
    ngx_http_request_t  *r = f->r;

    name = r->header_name_start;
    nlen = r->header_name_end - r->header_name_start;
    value = r->header_start;
    vlen = r->header_end - r->header_start;

    if (nlen == sizeof("Content-Length") - 1
        && ngx_strncasecmp(name, (u_char *) "Content-Length", nlen) == 0)
    {
        if (f->length != -1) {
            return ngx_http_cache_turbo_fetch_fail(f,
                       NGX_HTTP_CACHE_TURBO_FETCH_MALFORMED,
                       "duplicate Content-Length");
        }

        f->length = ngx_atoof(value, vlen);
        if (f->length == NGX_ERROR) {
            return ngx_http_cache_turbo_fetch_fail(f,
                       NGX_HTTP_CACHE_TURBO_FETCH_MALFORMED,
                       "invalid Content-Length");
        }

    } else if (nlen == sizeof("Transfer-Encoding") - 1
               && ngx_strncasecmp(name, (u_char *) "Transfer-Encoding",
                                  nlen) == 0)
    {
        if (f->te_chunked || vlen != sizeof("chunked") - 1
            || ngx_strncasecmp(value, (u_char *) "chunked", vlen) != 0)
        {
            return ngx_http_cache_turbo_fetch_fail(f,
                       NGX_HTTP_CACHE_TURBO_FETCH_MALFORMED,
                       "Transfer-Encoding is not exactly one \"chunked\"");
        }

        f->te_chunked = 1;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_cache_turbo_fetch_body_start(ngx_http_cache_turbo_fetch_t *f)
{
    if (f->te_chunked) {
        if (f->length != -1) {
            return ngx_http_cache_turbo_fetch_fail(f,
                       NGX_HTTP_CACHE_TURBO_FETCH_MALFORMED,
                       "both Content-Length and Transfer-Encoding");
        }
        f->mode = NGX_HTTP_CACHE_TURBO_FETCH_BODY_CHUNKED;

    } else if (f->length != -1) {
        if (f->length > f->cap) {
            return ngx_http_cache_turbo_fetch_fail(f,
                       NGX_HTTP_CACHE_TURBO_FETCH_TOO_LARGE,
                       "Content-Length is larger than the cap");
        }
        f->mode = NGX_HTTP_CACHE_TURBO_FETCH_BODY_LENGTH;
        f->rest = f->length;

    } else {
        f->mode = NGX_HTTP_CACHE_TURBO_FETCH_BODY_EOF;
    }

    f->phase = NGX_HTTP_CACHE_TURBO_FETCH_PHASE_BODY;

    return NGX_OK;
}


static ngx_int_t
ngx_http_cache_turbo_fetch_status(ngx_http_cache_turbo_fetch_t *f)
{
    ngx_int_t  rc;

    rc = ngx_http_parse_status_line(f->r, &f->in, &f->st);

    if (rc == NGX_AGAIN) {
        return ngx_http_cache_turbo_fetch_head_again(f);
    }

    if (rc != NGX_OK) {
        return ngx_http_cache_turbo_fetch_fail(f,
                   NGX_HTTP_CACHE_TURBO_FETCH_MALFORMED,
                   "invalid status line");
    }

    f->res.status = f->st.code;

    /* Never follow: a 3xx Location is not even read. */
    if (f->st.code != NGX_HTTP_OK) {
        return ngx_http_cache_turbo_fetch_fail(f,
                   NGX_HTTP_CACHE_TURBO_FETCH_STATUS, "the status is not 200");
    }

    f->phase = NGX_HTTP_CACHE_TURBO_FETCH_PHASE_HEADERS;

    return NGX_OK;
}


static ngx_int_t
ngx_http_cache_turbo_fetch_headers(ngx_http_cache_turbo_fetch_t *f)
{
    ngx_int_t  rc;

    for ( ;; ) {
        rc = ngx_http_parse_header_line(f->r, &f->in, 1);

        if (rc == NGX_OK && !f->r->invalid_header) {
            if (ngx_http_cache_turbo_fetch_header(f) != NGX_OK) {
                return NGX_ERROR;
            }
            continue;
        }

        if (rc == NGX_HTTP_PARSE_HEADER_DONE) {
            return ngx_http_cache_turbo_fetch_body_start(f);
        }

        if (rc == NGX_AGAIN) {
            return ngx_http_cache_turbo_fetch_head_again(f);
        }

        return ngx_http_cache_turbo_fetch_fail(f,
                   NGX_HTTP_CACHE_TURBO_FETCH_MALFORMED,
                   "invalid header line");
    }
}


/* NGX_AGAIN: read more. NGX_OK: complete response. NGX_ERROR: outcome and
 * reason are in f. */
static ngx_int_t
ngx_http_cache_turbo_fetch_process(ngx_http_cache_turbo_fetch_t *f)
{
    ngx_int_t  rc;

    if (f->phase == NGX_HTTP_CACHE_TURBO_FETCH_PHASE_STATUS) {
        rc = ngx_http_cache_turbo_fetch_status(f);
        if (rc != NGX_OK) {
            return rc;
        }
    }

    if (f->phase == NGX_HTTP_CACHE_TURBO_FETCH_PHASE_HEADERS) {
        rc = ngx_http_cache_turbo_fetch_headers(f);
        if (rc != NGX_OK) {
            return rc;
        }
    }

    return ngx_http_cache_turbo_fetch_body(f);
}


/* ---- connection ---- */

static void
ngx_http_cache_turbo_fetch_eof(ngx_http_cache_turbo_fetch_t *f)
{
    if (f->phase != NGX_HTTP_CACHE_TURBO_FETCH_PHASE_BODY) {
        ngx_http_cache_turbo_fetch_end(f,
            NGX_HTTP_CACHE_TURBO_FETCH_MALFORMED,
            "the connection closed before the end of the response header");
        return;
    }

    if (f->mode != NGX_HTTP_CACHE_TURBO_FETCH_BODY_EOF) {
        ngx_http_cache_turbo_fetch_end(f,
            NGX_HTTP_CACHE_TURBO_FETCH_MALFORMED,
            "the connection closed before the end of the body");
        return;
    }

    ngx_http_cache_turbo_fetch_end(f, NGX_HTTP_CACHE_TURBO_FETCH_OK, NULL);
}


static void
ngx_http_cache_turbo_fetch_read(ngx_event_t *rev)
{
    ssize_t                        n;
    ngx_int_t                      rc;
    ngx_uint_t                     burst;
    ngx_connection_t              *c = rev->data;
    ngx_http_cache_turbo_fetch_t  *f = c->data;

    /* ngx_close_idle_connections() at graceful worker exit. */
    if (c->close) {
        ngx_http_cache_turbo_fetch_end(f, NGX_HTTP_CACHE_TURBO_FETCH_ABORTED,
                                       "the worker is shutting down");
        return;
    }

    for (burst = 0; burst < NGX_HTTP_CACHE_TURBO_FETCH_READ_BURST; burst++) {
        n = c->recv(c, f->in.last, f->in.end - f->in.last);

        if (n == NGX_AGAIN) {
            if (ngx_handle_read_event(rev, 0) != NGX_OK) {
                ngx_http_cache_turbo_fetch_end(f,
                    NGX_HTTP_CACHE_TURBO_FETCH_CONNECT,
                    "the read event could not be armed");
            }
            return;
        }

        if (n == NGX_ERROR) {
            ngx_http_cache_turbo_fetch_end(f, f->received
                ? NGX_HTTP_CACHE_TURBO_FETCH_MALFORMED
                : NGX_HTTP_CACHE_TURBO_FETCH_CONNECT,
                "recv() failed");
            return;
        }

        if (n == 0) {
            ngx_http_cache_turbo_fetch_eof(f);
            return;
        }

        f->received = 1;
        f->in.last += n;

        rc = ngx_http_cache_turbo_fetch_process(f);
        if (rc != NGX_AGAIN) {
            ngx_http_cache_turbo_fetch_finish(f);
            return;
        }
    }

    ngx_post_event(rev, &ngx_posted_events);
}


static void
ngx_http_cache_turbo_fetch_write(ngx_event_t *wev)
{
    ssize_t                        n;
    ngx_connection_t              *c = wev->data;
    ngx_http_cache_turbo_fetch_t  *f = c->data;

    while (f->out_pos < f->out_last) {
        n = c->send(c, f->out_pos, f->out_last - f->out_pos);

        if (n == NGX_AGAIN) {
            if (ngx_handle_write_event(wev, 0) != NGX_OK) {
                ngx_http_cache_turbo_fetch_end(f,
                    NGX_HTTP_CACHE_TURBO_FETCH_CONNECT,
                    "the write event could not be armed");
            }
            return;
        }

        if (n <= 0) {
            ngx_http_cache_turbo_fetch_end(f,
                NGX_HTTP_CACHE_TURBO_FETCH_CONNECT, "send() failed");
            return;
        }

        f->out_pos += n;
    }

    wev->handler = ngx_http_empty_handler;

    if (ngx_handle_write_event(wev, 0) != NGX_OK) {
        ngx_http_cache_turbo_fetch_end(f, NGX_HTTP_CACHE_TURBO_FETCH_CONNECT,
                                       "the write event could not be armed");
    }
}


static void
ngx_http_cache_turbo_fetch_connect(ngx_http_cache_turbo_fetch_t *f,
    ngx_http_cache_turbo_warm_addr_t *e)
{
    ngx_int_t          rc;
    ngx_connection_t  *c;

    f->peer.sockaddr = &e->sockaddr.sockaddr;
    f->peer.socklen = e->socklen;
    f->peer.name = &e->text;
    f->peer.get = ngx_event_get_peer;
    f->peer.log = f->log;
    f->peer.log_error = NGX_ERROR_ERR;

    rc = ngx_event_connect_peer(&f->peer);

    if (rc == NGX_ERROR || rc == NGX_BUSY || rc == NGX_DECLINED) {
        if (f->peer.connection != NULL) {
            ngx_close_connection(f->peer.connection);
            f->peer.connection = NULL;
        }
        f->outcome = NGX_HTTP_CACHE_TURBO_FETCH_CONNECT;
        f->reason = "connect() failed";
        ngx_post_event(&f->post, &ngx_posted_events);
        return;
    }

    c = f->peer.connection;
    f->c = c;
    c->data = f;
    c->pool = f->pool;
    /* Closed (read handler with c->close) by a graceful worker exit. */
    c->idle = 1;
    c->read->handler = ngx_http_cache_turbo_fetch_read;
    c->write->handler = ngx_http_cache_turbo_fetch_write;
    f->r->connection = c;

    if (rc == NGX_OK) {
        ngx_post_event(c->write, &ngx_posted_events);
    }
}


ngx_int_t
ngx_http_cache_turbo_fetch_start(ngx_http_core_srv_conf_t *cscf,
    ngx_http_cache_turbo_fetch_req_t *req,
    ngx_http_cache_turbo_fetch_pt handler, void *data)
{
    ngx_log_t                         *log;
    ngx_pool_t                        *pool;
    ngx_http_cache_turbo_fetch_t      *f;
    ngx_http_cache_turbo_warm_addr_t  *e;

    if (ngx_exiting || ngx_quit || ngx_terminate) {
        return NGX_ERROR;
    }

    pool = ngx_create_pool(4096, ngx_cycle->log);
    if (pool == NULL) {
        return NGX_ERROR;
    }

    f = ngx_pcalloc(pool, sizeof(ngx_http_cache_turbo_fetch_t));
    log = ngx_palloc(pool, sizeof(ngx_log_t));
    if (f == NULL || log == NULL) {
        ngx_destroy_pool(pool);
        return NGX_ERROR;
    }

    *log = *ngx_cycle->log;
    pool->log = log;

    f->pool = pool;
    f->log = log;
    f->cscf = cscf;
    f->handler = handler;
    f->data = data;
    f->collect = req->collect;
    f->cap = req->collect ? NGX_HTTP_CACHE_TURBO_SITEMAP_MAX_INPUT
                          : NGX_HTTP_CACHE_TURBO_WARM_PAGE_MAX;
    f->length = -1;

    f->post.handler = ngx_http_cache_turbo_fetch_posted;
    f->post.data = f;
    f->post.log = log;

    f->deadline.handler = ngx_http_cache_turbo_fetch_timeout;
    f->deadline.data = f;
    f->deadline.log = log;

    e = ngx_http_cache_turbo_fetch_prepare(f, req);
    if (e == NULL) {
        ngx_post_event(&f->post, &ngx_posted_events);
        return NGX_OK;
    }

    ngx_add_timer(&f->deadline, req->timeout
                                ? req->timeout
                                : NGX_HTTP_CACHE_TURBO_WARM_FETCH_TIMEOUT);

    ngx_http_cache_turbo_fetch_connect(f, e);

    return NGX_OK;
}


#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS

/* ---- cache_turbo_test_warm_fetch (TEST_FAULTS builds only) ----
 *
 *   cache_turbo_test_warm_fetch sitemap [timeout=<ms>];
 *   cache_turbo_test_warm_fetch page <uri> [timeout=<ms>];
 *
 * Worker 0 (or the single process) fetches once, 1 ms after start, and logs
 * one notice line with the outcome. "sitemap" fetches this server block's
 * cache_turbo_warm_sitemap URL and collects the body; "page" fetches <uri>
 * with Host = the first server_name and drops the body. */

struct ngx_http_cache_turbo_test_fetch_s {
    ngx_http_core_srv_conf_t  *cscf;
    ngx_str_t                  uri;
    ngx_msec_t                 timeout;
    unsigned                   page:1;
};

typedef struct ngx_http_cache_turbo_test_fetch_s
    ngx_http_cache_turbo_test_fetch_t;


char *
ngx_http_cache_turbo_test_warm_fetch(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf)
{
    ngx_http_cache_turbo_srv_conf_t    *scf = conf;
    ngx_str_t                          *value, s;
    ngx_uint_t                          i;
    ngx_msec_t                          ms;
    ngx_http_cache_turbo_test_fetch_t  *tf;

    if (scf->test_fetch != NULL) {
        return "is duplicate";
    }

    tf = ngx_pcalloc(cf->pool, sizeof(ngx_http_cache_turbo_test_fetch_t));
    if (tf == NULL) {
        return NGX_CONF_ERROR;
    }

    value = cf->args->elts;
    i = 2;

    if (ngx_strcmp(value[1].data, "page") == 0 && cf->args->nelts > 2) {
        tf->page = 1;
        tf->uri = value[2];
        i = 3;

    } else if (ngx_strcmp(value[1].data, "sitemap") != 0) {
        return "has an invalid mode";
    }

    for ( /* void */ ; i < cf->args->nelts; i++) {
        if (ngx_strncmp(value[i].data, "timeout=", 8) != 0) {
            return "has an invalid parameter";
        }
        s.data = value[i].data + 8;
        s.len = value[i].len - 8;
        ms = ngx_parse_time(&s, 0);
        if (ms == (ngx_msec_t) NGX_ERROR) {
            return "has an invalid timeout";
        }
        tf->timeout = ms;
    }

    tf->cscf = ngx_http_conf_get_module_srv_conf(cf, ngx_http_core_module);
    scf->test_fetch = tf;

    return NGX_CONF_OK;
}


static void
ngx_http_cache_turbo_test_fetch_done(
    ngx_http_cache_turbo_fetch_result_t *res, void *data)
{
    ngx_http_cache_turbo_test_fetch_t  *tf = data;
    u_char                              buf[NGX_INT32_LEN + 1];
    ngx_str_t                           crc = ngx_string("-");
    const char                         *crawl = "-";

    if (!tf->page) {
        crc.data = buf;
        crc.len = ngx_sprintf(buf, "%08xD",
                              ngx_crc32_long(res->body.data, res->body.len))
                  - buf;
        crawl = res->outcome == NGX_HTTP_CACHE_TURBO_FETCH_OK
                ? "ok" : "skipped";
    }

    ngx_log_error(NGX_LOG_NOTICE, ngx_cycle->log, 0,
                  "cache_turbo test warm fetch: server=%V mode=%s outcome=%s "
                  "status=%ui bytes=%O crc32=%V crawl=%s",
                  &tf->cscf->server_name, tf->page ? "page" : "sitemap",
                  ngx_http_cache_turbo_fetch_outcome_name(res->outcome),
                  res->status, res->bytes, &crc, crawl);
}


static ngx_int_t
ngx_http_cache_turbo_test_fetch_sitemap(ngx_http_cache_turbo_test_fetch_t *tf,
    ngx_http_cache_turbo_fetch_req_t *req)
{
    u_char                               *p;
    ngx_http_cache_turbo_loc_conf_t      *lcf;
    ngx_http_cache_turbo_warm_sitemap_t  *sm;

    lcf = tf->cscf->ctx->loc_conf[ngx_http_cache_turbo_module.ctx_index];
    sm = lcf->warm_sitemap;
    req->collect = 1;

    if (sm == NULL || !sm->url) {
        return NGX_OK;                  /* empty host: INVALID */
    }

    req->uri = sm->uri;
    req->port = sm->port;
    req->https = sm->https;
    req->host = sm->host;

    if (sm->port) {
        p = ngx_pnalloc(ngx_cycle->pool, sm->host.len + 1 + NGX_INT_T_LEN);
        if (p == NULL) {
            return NGX_ERROR;
        }
        req->host.data = p;
        req->host.len = ngx_sprintf(p, "%V:%ui", &sm->host,
                                    (ngx_uint_t) sm->port) - p;
    }

    return NGX_OK;
}


static void
ngx_http_cache_turbo_test_fetch_fire(ngx_event_t *ev)
{
    ngx_http_cache_turbo_test_fetch_t  *tf = ev->data;
    ngx_http_cache_turbo_fetch_req_t    req;

    ngx_memzero(&req, sizeof(ngx_http_cache_turbo_fetch_req_t));
    req.timeout = tf->timeout;

    if (tf->page) {
        req.host = tf->cscf->server_name;
        req.uri = tf->uri;
    }

    if ((!tf->page
         && ngx_http_cache_turbo_test_fetch_sitemap(tf, &req) != NGX_OK)
        || ngx_http_cache_turbo_fetch_start(tf->cscf, &req,
                                            ngx_http_cache_turbo_test_fetch_done,
                                            tf)
           != NGX_OK)
    {
        ngx_log_error(NGX_LOG_NOTICE, ev->log, 0,
                      "cache_turbo test warm fetch: server=%V not started",
                      &tf->cscf->server_name);
    }
}


ngx_int_t
ngx_http_cache_turbo_test_fetch_init_process(ngx_cycle_t *cycle)
{
    ngx_uint_t                         i;
    ngx_event_t                       *ev;
    ngx_http_core_srv_conf_t         **cscfp;
    ngx_http_core_main_conf_t         *cmcf;
    ngx_http_cache_turbo_srv_conf_t   *scf;

    if (ngx_process != NGX_PROCESS_SINGLE
        && !(ngx_process == NGX_PROCESS_WORKER && ngx_worker == 0))
    {
        return NGX_OK;
    }

    cmcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_core_module);
    if (cmcf == NULL) {
        return NGX_OK;
    }

    cscfp = cmcf->servers.elts;
    for (i = 0; i < cmcf->servers.nelts; i++) {
        scf = cscfp[i]->ctx->srv_conf[ngx_http_cache_turbo_module.ctx_index];
        if (scf->test_fetch == NULL) {
            continue;
        }

        ev = ngx_pcalloc(cycle->pool, sizeof(ngx_event_t));
        if (ev == NULL) {
            return NGX_ERROR;
        }
        ev->handler = ngx_http_cache_turbo_test_fetch_fire;
        ev->data = scf->test_fetch;
        ev->log = cycle->log;
        ev->cancelable = 1;
        ngx_add_timer(ev, 1);
    }

    return NGX_OK;
}

#endif /* NGX_HTTP_CACHE_TURBO_TEST_FAULTS */
