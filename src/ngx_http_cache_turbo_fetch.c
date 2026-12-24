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
    ngx_array_t              addrs;      /* plain listeners:
                                          * ngx_http_cache_turbo_warm_addr_t */
#if (NGX_HTTP_SSL)
    ngx_array_t              tls_addrs;  /* "ssl" listeners, same type */
    ngx_ssl_t               *ssl;        /* the http{} warm client context */
#endif
    ngx_array_t              shadowed;   /* ngx_str_t: literal names of the
                                          * block nginx routes to another
                                          * block on one of addrs/tls_addrs,
                                          * removed from scf->warm_names */
};

typedef struct ngx_http_cache_turbo_warm_listen_s
    ngx_http_cache_turbo_warm_listen_t;

#if (NGX_HTTP_SSL)
typedef ngx_ssl_t  ngx_http_cache_turbo_fetch_ssl_t;

/* The warm client's protocols; the peer is this nginx itself. */
#define NGX_HTTP_CACHE_TURBO_FETCH_PROTOCOLS                                  \
    (NGX_SSL_TLSv1_2|NGX_SSL_TLSv1_3)
#else
typedef void       ngx_http_cache_turbo_fetch_ssl_t;
#endif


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
#if (NGX_HTTP_SSL)
    ngx_ssl_t                           *ssl;       /* https only */
    ngx_str_t                            sni;       /* NUL-terminated; empty
                                                     * = none (IP literal) */
#endif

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
    unsigned                             interim:1; /* in a 1xx head */
#if (NGX_HTTP_SSL)
    unsigned                             tls:1;
#endif
} ngx_http_cache_turbo_fetch_t;


static const char *ngx_http_cache_turbo_fetch_outcomes[] = {
    "ok", "no_listener", "tls", "invalid", "connect", "malformed", "status",
    "too_large", "timeout", "aborted", "nomem", "handshake"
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

/* A listener this HTTP/1.1 client can talk to: plain for an http URL, an
 * "ssl" one for an https URL. PROXY protocol expects a header this client
 * does not send; QUIC is UDP. Before nginx 1.25.1 "listen ... http2" on a
 * plain port meant HTTP/2 prior knowledge only; from 1.25.1 such a port
 * sniffs the HTTP/2 preface and serves HTTP/1.1 otherwise. An "ssl http2"
 * port is usable on every version: without ALPN "h2" it serves HTTP/1.1. */
static ngx_uint_t
ngx_http_cache_turbo_fetch_listen_usable(ngx_http_listen_opt_t *opt)
{
    if (opt->proxy_protocol) {
        return 0;
    }
#if (nginx_version >= 1025000)
    if (opt->type != SOCK_STREAM) {         /* listen ... quic (datagram) */
        return 0;
    }
#endif
#if (NGX_HTTP_V3)
    if (opt->quic) {
        return 0;
    }
#endif
#if (NGX_HTTP_V2 && nginx_version < 1025001)
    if (opt->http2
#if (NGX_HTTP_SSL)
        && !opt->ssl
#endif
       )
    {
        return 0;
    }
#endif
    return 1;
}


#if (NGX_HTTP_SSL)

/* One client context per http{} (per configuration cycle): it holds no
 * per-server state (SNI is per connection, no certificate, no verify). It
 * lives on cf->pool; OpenSSL's default ciphers, as proxy_ssl_ciphers. */
static ngx_ssl_t *
ngx_http_cache_turbo_fetch_ssl_ctx(ngx_conf_t *cf)
{
    ngx_ssl_t           *ssl;
    ngx_pool_cleanup_t  *cln;

    ssl = ngx_pcalloc(cf->pool, sizeof(ngx_ssl_t));
    if (ssl == NULL) {
        return NULL;
    }

    ssl->log = cf->log;

    if (ngx_ssl_create(ssl, NGX_HTTP_CACHE_TURBO_FETCH_PROTOCOLS, NULL)
        != NGX_OK)
    {
        return NULL;
    }

    cln = ngx_pool_cleanup_add(cf->pool, 0);
    if (cln == NULL) {
        ngx_ssl_cleanup_ctx(ssl);
        return NULL;
    }

    cln->handler = ngx_ssl_cleanup_ctx;
    cln->data = ssl;

    return ssl;
}

#endif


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


static ngx_http_cache_turbo_warm_listen_t *
ngx_http_cache_turbo_fetch_listen_get(ngx_conf_t *cf,
    ngx_http_cache_turbo_srv_conf_t *scf)
{
    ngx_http_cache_turbo_warm_listen_t  *wl = scf->warm_listen;

    if (wl != NULL) {
        return wl;
    }

    wl = ngx_pcalloc(cf->pool, sizeof(ngx_http_cache_turbo_warm_listen_t));
    if (wl == NULL
        || ngx_array_init(&wl->addrs, cf->pool, 2,
                          sizeof(ngx_http_cache_turbo_warm_addr_t))
           != NGX_OK
        || ngx_array_init(&wl->shadowed, cf->pool, 1, sizeof(ngx_str_t))
           != NGX_OK)
    {
        return NULL;
    }

#if (NGX_HTTP_SSL)
    if (ngx_array_init(&wl->tls_addrs, cf->pool, 1,
                       sizeof(ngx_http_cache_turbo_warm_addr_t))
        != NGX_OK)
    {
        return NULL;
    }
#endif

    scf->warm_listen = wl;

    return wl;
}


/* *ssl is the http{} context, created by the first "ssl" address.
 * NGX_DECLINED: the address is not one the warm client can use. */
static ngx_int_t
ngx_http_cache_turbo_fetch_listen_add(ngx_conf_t *cf,
    ngx_http_cache_turbo_srv_conf_t *scf, ngx_http_conf_port_t *port,
    ngx_http_conf_addr_t *addr, ngx_http_cache_turbo_fetch_ssl_t **ssl)
{
    u_char                              *text;
    ngx_array_t                         *target;
    ngx_http_listen_opt_t               *opt = &addr->opt;
    ngx_http_cache_turbo_warm_addr_t    *e;
    ngx_http_cache_turbo_warm_listen_t  *wl;

    wl = ngx_http_cache_turbo_fetch_listen_get(cf, scf);
    if (wl == NULL) {
        return NGX_ERROR;
    }

    if (!ngx_http_cache_turbo_fetch_listen_usable(opt)
        || opt->socklen > (socklen_t) sizeof(ngx_sockaddr_t))
    {
        return NGX_DECLINED;
    }

#if (NGX_HTTP_SSL)
    target = opt->ssl ? &wl->tls_addrs : &wl->addrs;
#else
    (void) ssl;
    target = &wl->addrs;
#endif

    e = ngx_array_push(target);
    text = ngx_pnalloc(cf->pool, NGX_SOCKADDR_STRLEN);
    if (e == NULL || text == NULL) {
        return NGX_ERROR;
    }

    ngx_memcpy(&e->sockaddr, opt->sockaddr, opt->socklen);
    e->socklen = opt->socklen;

    if (opt->wildcard
        && !ngx_http_cache_turbo_fetch_listen_loopback(port, e))
    {
        target->nelts--;
        return NGX_DECLINED;
    }

    e->port = ngx_inet_get_port(&e->sockaddr.sockaddr);
    e->text.data = text;
    e->text.len = ngx_sock_ntop(&e->sockaddr.sockaddr, e->socklen, text,
                                NGX_SOCKADDR_STRLEN, 1);

#if (NGX_HTTP_SSL)
    if (opt->ssl && wl->ssl == NULL) {
        if (*ssl == NULL) {
            *ssl = ngx_http_cache_turbo_fetch_ssl_ctx(cf);
            if (*ssl == NULL) {
                return NGX_ERROR;
            }
        }
        wl->ssl = *ssl;
    }
#endif

    return NGX_OK;
}


/* The ONE per-name SSRF filter (WS-DIRECTIVES), applied both by the
 * merge-time check and by the postconfiguration snapshot the runtime gate
 * reads: 1 when sn is a literal name. Regex (`~`), wildcard (`*`) and
 * leading-dot names are not; neither is the implicit "" name. */
static ngx_uint_t
ngx_http_cache_turbo_warm_name_literal(ngx_http_server_name_t *sn)
{
    ngx_str_t  *name = &sn->name;

#if (NGX_PCRE)
    if (sn->regex != NULL) {
        return 0;
    }
#endif

    return name->len != 0 && name->data[0] != '.' && name->data[0] != '~'
           && ngx_strlchr(name->data, name->data + name->len, '*') == NULL;
}


/* 1 when name equals host, ASCII case-insensitively. */
static ngx_uint_t
ngx_http_cache_turbo_warm_name_eq(ngx_str_t *name, ngx_str_t *host)
{
    return name->len == host->len && host->len != 0
           && ngx_strncasecmp(name->data, host->data, host->len) == 0;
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


/* Snapshot the literal server_names of every warm-fetch server into
 * scf->warm_names (cf->pool). The ngx_str_t bytes already live on cf->pool
 * (configuration tokens) or the cycle pool ($hostname); only the
 * cscf->server_names array itself is on cf->temp_pool. */
static ngx_int_t
ngx_http_cache_turbo_fetch_names_init(ngx_conf_t *cf,
    ngx_http_core_main_conf_t *cmcf)
{
    ngx_str_t                         *name;
    ngx_uint_t                         s, i;
    ngx_http_server_name_t            *sn;
    ngx_http_core_srv_conf_t         **server;
    ngx_http_cache_turbo_srv_conf_t   *scf;

    server = cmcf->servers.elts;

    for (s = 0; s < cmcf->servers.nelts; s++) {
        if (!ngx_http_cache_turbo_fetch_wanted(server[s])) {
            continue;
        }

        scf = server[s]->ctx->srv_conf[ngx_http_cache_turbo_module.ctx_index];
        scf->warm_names = ngx_array_create(cf->pool,
                              ngx_max(server[s]->server_names.nelts, 1),
                              sizeof(ngx_str_t));
        if (scf->warm_names == NULL) {
            return NGX_ERROR;
        }

        sn = server[s]->server_names.elts;

        for (i = 0; i < server[s]->server_names.nelts; i++) {
            if (!ngx_http_cache_turbo_warm_name_literal(&sn[i])) {
                continue;
            }

            name = ngx_array_push(scf->warm_names);
            if (name == NULL) {
                return NGX_ERROR;
            }

            *name = sn[i].name;
        }
    }

    return NGX_OK;
}


/* 1 when a server before server[self] on addr claims name. nginx hashes
 * the names of a listener's servers in addr->servers order, keeps the first
 * claim of an exact name and only warns "conflicting server name ...
 * ignored" for a later one; ".example.com" also claims "example.com".
 * Exact names win over wildcard and regex names, so no other name of an
 * earlier server takes a literal name away (ngx_http_server_names(),
 * ngx_hash_add_key()). */
static ngx_uint_t
ngx_http_cache_turbo_fetch_name_taken(ngx_http_conf_addr_t *addr,
    ngx_uint_t self, ngx_str_t *name)
{
    ngx_str_t                   exact;
    ngx_uint_t                  s, n;
    ngx_http_server_name_t     *sn;
    ngx_http_core_srv_conf_t  **server;

    server = addr->servers.elts;

    for (s = 0; s < self; s++) {
        sn = server[s]->server_names.elts;

        for (n = 0; n < server[s]->server_names.nelts; n++) {
#if (NGX_PCRE)
            if (sn[n].regex != NULL) {
                continue;
            }
#endif
            exact = sn[n].name;

            if (exact.len > 1 && exact.data[0] == '.') {
                exact.data++;
                exact.len--;
            }

            if (ngx_http_cache_turbo_warm_name_eq(&exact, name)) {
                return 1;
            }
        }
    }

    return 0;
}


/* WS-DUP-SERVERNAME: a literal name of server[self] that an earlier server
 * on a listener the warm client uses claims is routed to that server, so
 * it leaves scf->warm_names (the runtime host gate and the path-form crawl
 * hosts) for wl->shadowed, with one [warn]. Never an nginx -t failure. */
static ngx_int_t
ngx_http_cache_turbo_fetch_names_shadow(ngx_conf_t *cf,
    ngx_http_conf_addr_t *addr, ngx_uint_t self)
{
    ngx_str_t                           *name, *shadow;
    ngx_uint_t                           i;
    ngx_http_core_srv_conf_t           **server;
    ngx_http_cache_turbo_srv_conf_t     *scf;
    ngx_http_cache_turbo_warm_listen_t  *wl;

    server = addr->servers.elts;
    scf = server[self]->ctx->srv_conf[ngx_http_cache_turbo_module.ctx_index];
    wl = scf->warm_listen;

    if (scf->warm_names == NULL || wl == NULL) {
        return NGX_OK;
    }

    name = scf->warm_names->elts;
    i = 0;

    while (i < scf->warm_names->nelts) {
        if (!ngx_http_cache_turbo_fetch_name_taken(addr, self, &name[i])) {
            i++;
            continue;
        }

        ngx_log_error(NGX_LOG_WARN, cf->log, 0,
                      "cache_turbo: server_name \"%V\" of server \"%V\" is "
                      "not warmed: an earlier server on %V owns it",
                      &name[i], &server[self]->server_name,
                      &addr->opt.addr_text);

        shadow = ngx_array_push(&wl->shadowed);
        if (shadow == NULL) {
            return NGX_ERROR;
        }

        *shadow = name[i];

        scf->warm_names->nelts--;
        ngx_memmove(&name[i], &name[i + 1],
                    (scf->warm_names->nelts - i) * sizeof(ngx_str_t));
    }

    return NGX_OK;
}


/* cmcf->ports and every cscf->server_names live on cf->temp_pool and are
 * gone after the configuration is parsed; everything kept is copied into
 * cf->pool. */
ngx_int_t
ngx_http_cache_turbo_fetch_listen_init(ngx_conf_t *cf)
{
    ngx_int_t                          rc;
    ngx_uint_t                         p, a, s;
    ngx_http_conf_port_t              *port;
    ngx_http_conf_addr_t              *addr;
    ngx_http_core_srv_conf_t         **server;
    ngx_http_core_main_conf_t         *cmcf;
    ngx_http_cache_turbo_fetch_ssl_t  *ssl = NULL;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    if (ngx_http_cache_turbo_fetch_names_init(cf, cmcf) != NGX_OK) {
        return NGX_ERROR;
    }

    if (cmcf->ports == NULL) {
        return NGX_OK;
    }

    port = cmcf->ports->elts;
    for (p = 0; p < cmcf->ports->nelts; p++) {
        addr = port[p].addrs.elts;
        for (a = 0; a < port[p].addrs.nelts; a++) {
            server = addr[a].servers.elts;
            for (s = 0; s < addr[a].servers.nelts; s++) {
                if (!ngx_http_cache_turbo_fetch_wanted(server[s])) {
                    continue;
                }

                rc = ngx_http_cache_turbo_fetch_listen_add(cf,
                         server[s]->ctx->srv_conf[
                             ngx_http_cache_turbo_module.ctx_index],
                         &port[p], &addr[a], &ssl);

                if (rc == NGX_ERROR
                    || (rc == NGX_OK
                        && ngx_http_cache_turbo_fetch_names_shadow(cf,
                               &addr[a], s)
                           != NGX_OK))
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


/* 1 when uri can be sent: "/" first, at most SITEMAP_MAX_URL bytes, every
 * byte in 0x21..0x7e. Also the config-time check of a sitemap URL's path
 * (ngx_http_cache_turbo_conf.c), so nginx -t refuses exactly the sitemap
 * paths every crawl would refuse. */
ngx_uint_t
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


/* Merge time only: 1 when one literal server_name of cscf equals host
 * (WS-DIRECTIVES SSRF guard, the check in ngx_http_cache_turbo_conf.c).
 * cscf->server_names lives on cf->temp_pool, so nothing may call this once
 * the configuration is parsed; the runtime gate uses the snapshot
 * (ngx_http_cache_turbo_fetch_host_allowed()). */
ngx_uint_t
ngx_http_cache_turbo_warm_host_literal(ngx_http_core_srv_conf_t *cscf,
    ngx_str_t *host)
{
    ngx_uint_t               i;
    ngx_http_server_name_t  *sn;

    sn = cscf->server_names.elts;

    for (i = 0; i < cscf->server_names.nelts; i++) {
        if (ngx_http_cache_turbo_warm_name_literal(&sn[i])
            && ngx_http_cache_turbo_warm_name_eq(&sn[i].name, host))
        {
            return 1;
        }
    }

    return 0;
}


/* Merge time only, like ngx_http_cache_turbo_warm_host_literal(): 1 when
 * cscf has at least one literal server_name, the <loc> hosts of a path-form
 * cache_turbo_warm_sitemap (WS-PATH-HOST-LITERAL). */
ngx_uint_t
ngx_http_cache_turbo_warm_has_literal(ngx_http_core_srv_conf_t *cscf)
{
    ngx_uint_t               i;
    ngx_http_server_name_t  *sn;

    sn = cscf->server_names.elts;

    for (i = 0; i < cscf->server_names.nelts; i++) {
        if (ngx_http_cache_turbo_warm_name_literal(&sn[i])) {
            return 1;
        }
    }

    return 0;
}


/* Runtime SSRF gate: 1 when host equals one entry of the server's
 * postconfiguration snapshot (scf->warm_names, already filtered by
 * ngx_http_cache_turbo_warm_name_literal() and, for a name an earlier
 * server on one of its listeners owns, by
 * ngx_http_cache_turbo_fetch_names_shadow()). Fail-closed: no snapshot or
 * an empty one rejects every host. */
static ngx_uint_t
ngx_http_cache_turbo_fetch_host_allowed(ngx_http_cache_turbo_srv_conf_t *scf,
    ngx_str_t *host)
{
    ngx_str_t   *name;
    ngx_uint_t   i;

    if (scf->warm_names == NULL) {
        return 0;
    }

    name = scf->warm_names->elts;

    for (i = 0; i < scf->warm_names->nelts; i++) {
        if (ngx_http_cache_turbo_warm_name_eq(&name[i], host)) {
            return 1;
        }
    }

    return 0;
}


/* NULL when the runtime gate allows host, else the refusal reason: a
 * literal name of the server that the postconfiguration snapshot dropped
 * as owned by an earlier server on one of its listeners
 * (ngx_http_cache_turbo_fetch_names_shadow()) gets its own. */
static const char *
ngx_http_cache_turbo_fetch_host_refused(ngx_http_cache_turbo_srv_conf_t *scf,
    ngx_str_t *host)
{
    ngx_str_t   *name;
    ngx_uint_t   i;

    if (ngx_http_cache_turbo_fetch_host_allowed(scf, host)) {
        return NULL;
    }

    if (scf->warm_listen != NULL) {
        name = scf->warm_listen->shadowed.elts;

        for (i = 0; i < scf->warm_listen->shadowed.nelts; i++) {
            if (ngx_http_cache_turbo_warm_name_eq(&name[i], host)) {
                return "the Host is a server_name an earlier server on "
                       "this server's listener owns";
            }
        }
    }

    return "the Host is not a literal server_name of this server";
}


/* The Host value without its port, bracket-aware for an IPv6 literal (the
 * ngx_http_upstream_ssl_name() algorithm). name points into host. */
static void
ngx_http_cache_turbo_fetch_host_name(ngx_str_t *host, ngx_str_t *name)
{
    u_char  *p, *last;

    *name = *host;

    if (name->len == 0) {
        return;
    }

    p = name->data;
    last = name->data + name->len;

    if (*p == '[') {
        p = ngx_strlchr(p, last, ']');
        if (p == NULL) {
            p = name->data;
        }
    }

    p = ngx_strlchr(p, last, ':');
    if (p != NULL) {
        name->len = p - name->data;
    }
}


/* The scheme decides the listener: an http URL uses the block's plain
 * listeners only, an https URL its "ssl" listeners only (no downgrade, no
 * upgrade). The URL's port is preferred, else the first such listener. */
static ngx_http_cache_turbo_warm_addr_t *
ngx_http_cache_turbo_fetch_pick(ngx_http_cache_turbo_fetch_t *f,
    in_port_t wanted, ngx_uint_t https)
{
    ngx_uint_t                           i;
    ngx_array_t                         *a;
    ngx_http_cache_turbo_srv_conf_t     *scf;
    ngx_http_cache_turbo_warm_addr_t    *e;
    ngx_http_cache_turbo_warm_listen_t  *wl;

    scf = f->cscf->ctx->srv_conf[ngx_http_cache_turbo_module.ctx_index];
    wl = scf->warm_listen;
    a = NULL;

    if (wl != NULL) {
#if (NGX_HTTP_SSL)
        a = https ? &wl->tls_addrs : &wl->addrs;
        f->tls = https ? 1 : 0;
        f->ssl = wl->ssl;
#else
        a = &wl->addrs;
#endif
    }

    if (a == NULL || a->nelts == 0) {
        f->outcome = NGX_HTTP_CACHE_TURBO_FETCH_NO_LISTENER;
        f->reason = https ? "the server has no TLS listener without "
                            "proxy_protocol"
                          : "the server has no plain HTTP listener without "
                            "proxy_protocol";
        return NULL;
    }

    e = a->elts;
    for (i = 0; i < a->nelts; i++) {
        if (e[i].port == wanted) {
            return &e[i];
        }
    }

    return &e[0];
}


#define NGX_HTTP_CACHE_TURBO_FETCH_TAIL                                       \
    "\r\nUser-Agent: " NGX_HTTP_CACHE_TURBO_WARM_USER_AGENT                   \
    "\r\nConnection: close\r\n"

#define NGX_HTTP_CACHE_TURBO_FETCH_TAIL_LEN                                   \
    (sizeof(NGX_HTTP_CACHE_TURBO_FETCH_TAIL) - 1)

#define NGX_HTTP_CACHE_TURBO_FETCH_MARK                                       \
    NGX_HTTP_CACHE_TURBO_WARM_MARK_HEADER ": "

#define NGX_HTTP_CACHE_TURBO_FETCH_MARK_LEN                                   \
    (sizeof(NGX_HTTP_CACHE_TURBO_FETCH_MARK) - 1)

/* The mark header goes last: the receiver looks for it there only. */
static ngx_int_t
ngx_http_cache_turbo_fetch_build(ngx_http_cache_turbo_fetch_t *f,
    ngx_http_cache_turbo_fetch_req_t *req)
{
    u_char  *p;
    size_t   len;

    len = sizeof("GET ") - 1 + req->uri.len + sizeof(" HTTP/1.1\r\nHost: ") - 1
          + req->host.len + sizeof(NGX_HTTP_CACHE_TURBO_FETCH_TAIL) - 1
          + 2;                                  /* the closing CRLF */

    if (req->mark.len != 0) {
        len += NGX_HTTP_CACHE_TURBO_FETCH_MARK_LEN + req->mark.len + 2;
    }

    p = ngx_pnalloc(f->pool, len);
    if (p == NULL) {
        return NGX_ERROR;
    }

    f->out_pos = p;
    p = ngx_cpymem(p, "GET ", sizeof("GET ") - 1);
    p = ngx_cpymem(p, req->uri.data, req->uri.len);
    p = ngx_cpymem(p, " HTTP/1.1\r\nHost: ",
                   sizeof(" HTTP/1.1\r\nHost: ") - 1);
    p = ngx_cpymem(p, req->host.data, req->host.len);
    p = ngx_cpymem(p, NGX_HTTP_CACHE_TURBO_FETCH_TAIL,
                   NGX_HTTP_CACHE_TURBO_FETCH_TAIL_LEN);
    if (req->mark.len != 0) {
        p = ngx_cpymem(p, NGX_HTTP_CACHE_TURBO_FETCH_MARK,
                       NGX_HTTP_CACHE_TURBO_FETCH_MARK_LEN);
        p = ngx_cpymem(p, req->mark.data, req->mark.len);
        *p++ = CR;
        *p++ = LF;
    }
    *p++ = CR;
    *p++ = LF;
    f->out_last = p;

    return NGX_OK;
}


#if (NGX_HTTP_SSL)

/* The TLS server name: name NUL-terminated on the fetch pool, or empty for
 * an IP literal (RFC 6066 permits no literal IPv4/IPv6 address). */
static ngx_int_t
ngx_http_cache_turbo_fetch_sni(ngx_http_cache_turbo_fetch_t *f,
    ngx_str_t *name)
{
    ngx_str_null(&f->sni);

    if (name->len == 0 || name->data[0] == '['
        || ngx_inet_addr(name->data, name->len) != INADDR_NONE)
    {
        return NGX_OK;
    }

    f->sni.data = ngx_pnalloc(f->pool, name->len + 1);
    if (f->sni.data == NULL) {
        return NGX_ERROR;
    }

    (void) ngx_cpystrn(f->sni.data, name->data, name->len + 1);
    f->sni.len = name->len;

    return NGX_OK;
}

#endif


/* Checks uri and copies it to f->uri, so every later failure names it; a
 * uri that fails the check leaves f->uri empty. A copy, not an alias: an
 * early failure logs from f->post after fetch_start() returns, and req->uri
 * lives no longer than that call. */
static ngx_int_t
ngx_http_cache_turbo_fetch_set_uri(ngx_http_cache_turbo_fetch_t *f,
    ngx_str_t *uri)
{
    if (!ngx_http_cache_turbo_fetch_uri_ok(uri)) {
        f->outcome = NGX_HTTP_CACHE_TURBO_FETCH_INVALID;
        f->reason = "the uri does not start with \"/\", is too long or "
                    "has a byte outside 0x21..0x7e";
        return NGX_DECLINED;
    }

    f->uri.data = ngx_pnalloc(f->pool, uri->len);
    if (f->uri.data == NULL) {
        f->outcome = NGX_HTTP_CACHE_TURBO_FETCH_NOMEM;
        return NGX_ERROR;
    }

    ngx_memcpy(f->uri.data, uri->data, uri->len);
    f->uri.len = uri->len;

    return NGX_OK;
}


/* Everything that can fail before connect(): outcome and reason in f. */
static ngx_http_cache_turbo_warm_addr_t *
ngx_http_cache_turbo_fetch_prepare(ngx_http_cache_turbo_fetch_t *f,
    ngx_http_cache_turbo_fetch_req_t *req)
{
    ngx_str_t                          name;
    ngx_http_cache_turbo_warm_addr_t  *e;

    if (!ngx_http_cache_turbo_fetch_host_ok(&req->host)) {
        f->outcome = NGX_HTTP_CACHE_TURBO_FETCH_INVALID;
        f->reason = "the Host is empty or has a byte outside "
                    "[A-Za-z0-9.:[]-]";
        return NULL;
    }

    if (ngx_http_cache_turbo_fetch_set_uri(f, &req->uri) != NGX_OK) {
        return NULL;
    }

    /* Runtime SSRF gate: no Host (or TLS server name) byte for a name that
     * is not a literal server_name of this block is ever sent. */
    ngx_http_cache_turbo_fetch_host_name(&req->host, &name);

    f->reason = ngx_http_cache_turbo_fetch_host_refused(
                    f->cscf->ctx->srv_conf[
                        ngx_http_cache_turbo_module.ctx_index], &name);

    if (f->reason != NULL) {
        f->outcome = NGX_HTTP_CACHE_TURBO_FETCH_INVALID;
        return NULL;
    }

#if !(NGX_HTTP_SSL)
    if (req->https) {
        f->outcome = NGX_HTTP_CACHE_TURBO_FETCH_TLS;
        f->reason = "this nginx is built without the http_ssl_module";
        return NULL;
    }
#endif

    e = ngx_http_cache_turbo_fetch_pick(f, req->port ? req->port
                                                     : (req->https ? 443 : 80),
                                        req->https);
    if (e == NULL) {
        return NULL;
    }

    f->in.start = ngx_palloc(f->pool,
                             NGX_HTTP_CACHE_TURBO_WARM_FETCH_HEADER_MAX);
    f->r = ngx_pcalloc(f->pool, sizeof(ngx_http_request_t));
    if (f->in.start == NULL || f->r == NULL
#if (NGX_HTTP_SSL)
        || (req->https && ngx_http_cache_turbo_fetch_sni(f, &name) != NGX_OK)
#endif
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


#if (NGX_HTTP_SSL)

/* Frees the SSL object exactly once, right before the socket closes, on
 * every path (success, error, deadline, worker exit, mid-handshake).
 * ngx_ssl_shutdown() skips SSL_shutdown() during a handshake and calls
 * SSL_free() unless it returns NGX_AGAIN (close_notify could not be sent
 * yet); the second call is a quiet shutdown and always frees. Its timer
 * and handlers on c->read go with ngx_close_connection(). */
static void
ngx_http_cache_turbo_fetch_tls_close(ngx_connection_t *c, ngx_uint_t ok)
{
    if (c->ssl == NULL) {
        return;
    }

    c->ssl->no_wait_shutdown = 1;

    if (!ok) {
        c->ssl->no_send_shutdown = 1;
    }

    if (ngx_ssl_shutdown(c) == NGX_AGAIN) {
        c->ssl->no_send_shutdown = 1;
        (void) ngx_ssl_shutdown(c);
    }
}

#endif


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
#if (NGX_HTTP_SSL)
        ngx_http_cache_turbo_fetch_tls_close(f->c,
            f->outcome == NGX_HTTP_CACHE_TURBO_FETCH_OK);
#endif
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

    } else if (nlen == sizeof("X-Cache") - 1
               && ngx_strncasecmp(name, (u_char *) "X-Cache", nlen) == 0)
    {
        /* The warm crawler counts a cache-served page as fresh. Only the
         * exact value "HIT" counts; the body is still read to the end. */
        if (vlen == sizeof("HIT") - 1
            && ngx_strncmp(value, "HIT", sizeof("HIT") - 1) == 0)
        {
            f->res.hit = 1;
        }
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

    /* An interim head (100 Continue, 103 Early Hints, ...) precedes the
     * final one; its fields are skipped. 101 is never one: no upgrade was
     * asked for. */
    if (f->st.code >= 100 && f->st.code < 200
        && f->st.code != NGX_HTTP_SWITCHING_PROTOCOLS)
    {
        f->interim = 1;
        f->phase = NGX_HTTP_CACHE_TURBO_FETCH_PHASE_HEADERS;
        return NGX_OK;
    }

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

        if (rc == NGX_OK) {
            if (f->interim || f->r->invalid_header) {
                /* A name nginx calls invalid (e.g. holding '.') is passed
                 * through by its proxy; framing never depends on one, so
                 * skip it as ignore_invalid_headers does. */
                continue;
            }

            if (ngx_http_cache_turbo_fetch_header(f) != NGX_OK) {
                return NGX_ERROR;
            }
            continue;
        }

        if (rc == NGX_HTTP_PARSE_HEADER_DONE) {
            if (f->interim) {
                /* Parse the next status line after this head, in the same
                 * buffer: never compacted, so every head byte, interim ones
                 * included, counts against WARM_FETCH_HEADER_MAX. */
                f->interim = 0;
                ngx_memzero(&f->st, sizeof(ngx_http_status_t));
                f->phase = NGX_HTTP_CACHE_TURBO_FETCH_PHASE_STATUS;
                return NGX_OK;
            }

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

    /* Each pass past an interim head consumed that whole head from the
     * fixed head buffer, so the loop ends. */
    while (f->phase != NGX_HTTP_CACHE_TURBO_FETCH_PHASE_BODY) {

        if (f->phase == NGX_HTTP_CACHE_TURBO_FETCH_PHASE_STATUS) {
            rc = ngx_http_cache_turbo_fetch_status(f);
            if (rc != NGX_OK) {
                return rc;
            }
        }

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

    /* next loop pass: epoll and timers run before the next burst */
    ngx_post_event(rev, &ngx_posted_next_events);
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


#if (NGX_HTTP_SSL)

/* First run of the handshake handler: the TCP connect completed or failed.
 * Creates the SSL object and sets the server name. */
static ngx_int_t
ngx_http_cache_turbo_fetch_tls_start(ngx_http_cache_turbo_fetch_t *f,
    ngx_connection_t *c)
{
    int        err;
    socklen_t  len;

    err = 0;
    len = sizeof(int);

    if (getsockopt(c->fd, SOL_SOCKET, SO_ERROR, (void *) &err, &len) == -1) {
        err = ngx_socket_errno;
    }

    if (err) {
        (void) ngx_connection_error(c, err, "connect() failed");
        return ngx_http_cache_turbo_fetch_fail(f,
                   NGX_HTTP_CACHE_TURBO_FETCH_CONNECT, "connect() failed");
    }

    if (ngx_ssl_create_connection(f->ssl, c, NGX_SSL_CLIENT) != NGX_OK) {
        return ngx_http_cache_turbo_fetch_fail(f,
                   NGX_HTTP_CACHE_TURBO_FETCH_NOMEM,
                   "the TLS connection could not be created");
    }

#ifdef SSL_CTRL_SET_TLSEXT_HOSTNAME
    if (f->sni.len
        && SSL_set_tlsext_host_name(c->ssl->connection, (char *) f->sni.data)
           == 0)
    {
        ngx_ssl_error(NGX_LOG_ERR, c->log, 0,
                      "SSL_set_tlsext_host_name(\"%s\") failed", f->sni.data);
        return ngx_http_cache_turbo_fetch_fail(f,
                   NGX_HTTP_CACHE_TURBO_FETCH_NOMEM,
                   "the TLS server name could not be set");
    }
#endif

    f->log->action = "SSL handshaking to the warm listener";

    return NGX_OK;
}


/* Read and write handler until the handshake is done. Ours, not nginx's
 * ngx_ssl_handshake_handler (which ngx_ssl_handshake() installs on
 * NGX_AGAIN): a graceful worker exit calls the read handler with c->close
 * set, and only this handler ends the fetch then. */
static void
ngx_http_cache_turbo_fetch_handshake(ngx_event_t *ev)
{
    ngx_int_t                      rc;
    ngx_connection_t              *c = ev->data;
    ngx_http_cache_turbo_fetch_t  *f = c->data;

    if (c->close) {
        ngx_http_cache_turbo_fetch_end(f, NGX_HTTP_CACHE_TURBO_FETCH_ABORTED,
                                       "the worker is shutting down");
        return;
    }

    if (c->ssl == NULL && ngx_http_cache_turbo_fetch_tls_start(f, c) != NGX_OK)
    {
        ngx_http_cache_turbo_fetch_finish(f);
        return;
    }

    rc = ngx_ssl_handshake(c);

    if (rc == NGX_AGAIN) {
        c->read->handler = ngx_http_cache_turbo_fetch_handshake;
        c->write->handler = ngx_http_cache_turbo_fetch_handshake;
        return;
    }

    if (rc != NGX_OK) {
        ngx_http_cache_turbo_fetch_end(f,
                                       NGX_HTTP_CACHE_TURBO_FETCH_HANDSHAKE,
                                       "the TLS handshake failed");
        return;
    }

    /* c->recv and c->send are ngx_ssl_recv and ngx_ssl_write now. A posted
     * event is removed by ngx_close_connection() if the fetch ends first. */
    f->log->action = NULL;
    c->read->handler = ngx_http_cache_turbo_fetch_read;
    c->write->handler = ngx_http_cache_turbo_fetch_write;

    ngx_post_event(c->write, &ngx_posted_events);

    if (c->read->ready) {
        ngx_post_event(c->read, &ngx_posted_events);
    }
}

#endif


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
#if (NGX_HTTP_SSL)
    if (f->tls) {
        c->read->handler = ngx_http_cache_turbo_fetch_handshake;
        c->write->handler = ngx_http_cache_turbo_fetch_handshake;
    }
#endif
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
 *   cache_turbo_test_warm_fetch page <uri> [https] [host=<name>]
 *                                   [timeout=<ms>];
 *
 * Worker 0 (or the single process) fetches once, 1 ms after start, and logs
 * one notice line with the outcome. "sitemap" fetches this server block's
 * cache_turbo_warm_sitemap URL and collects the body; "page" fetches <uri>
 * with Host = the first server_name (or host=, which exists only to drive
 * the runtime server_name gate) over the block's plain listener, or its
 * "ssl" listener with "https", and drops the body. */

struct ngx_http_cache_turbo_test_fetch_s {
    ngx_http_core_srv_conf_t  *cscf;
    ngx_str_t                  uri;
    ngx_str_t                  host;
    ngx_msec_t                 timeout;
    unsigned                   page:1;
    unsigned                   https:1;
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
        if (tf->page && ngx_strcmp(value[i].data, "https") == 0) {
            tf->https = 1;
            continue;
        }

        if (tf->page && ngx_strncmp(value[i].data, "host=", 5) == 0) {
            tf->host.data = value[i].data + 5;
            tf->host.len = value[i].len - 5;
            continue;
        }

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
        req.host = tf->host.len ? tf->host : tf->cscf->server_name;
        req.uri = tf->uri;
        req.https = tf->https;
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
