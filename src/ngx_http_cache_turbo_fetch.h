/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Loopback warm fetch (WARM-SITEMAP, row WS-FETCH).
 *
 * Fetches one URL of a server block from that server's own listener, as an
 * anonymous client: "GET <uri> HTTP/1.1" with only Host, a fixed User-Agent,
 * "Connection: close" and, when req->mark is set, the crawler's mark header,
 * which the receiving worker removes. No cookie, authorization, Accept-Encoding or
 * forwarded header is ever sent, and no redirect is followed. An http URL
 * uses the block's plain listeners only, an https URL its own "ssl"
 * listeners only (row WS-FETCH-TLS). Include it after
 * ngx_http_cache_turbo_module.h.
 *
 * Contract:
 *   - ngx_http_cache_turbo_fetch_start() returns NGX_OK when the handler
 *     WILL run, exactly once and never from inside the call itself (an
 *     early failure is posted). NGX_ERROR means the handler never runs:
 *     the fetch pool could not be created or the worker is exiting.
 *   - Only status 200 is a success. Any other status ends the fetch as
 *     STATUS right after the status line (a Location is never read).
 *   - The body is bounded: SITEMAP_MAX_INPUT bytes when collected (a
 *     sitemap), WARM_PAGE_MAX bytes otherwise (a page, read and dropped).
 *     A body of exactly the cap is accepted; one byte more is TOO_LARGE.
 *   - One deadline (req->timeout, 0 = WARM_FETCH_TIMEOUT) covers connect,
 *     the TLS handshake, send and the whole response.
 *   - A collected body (result->body) lives in the fetch pool and is freed
 *     when the handler returns: copy it to keep it.
 *   - result->hit is set when a response header "X-Cache" (name matched
 *     case-insensitively) has the exact value "HIT". It never shortens the
 *     read: the body is still read to the end.
 *   - A failure is logged once, naming the server: at [error] for a
 *     collected fetch and for NO_LISTENER / TLS, at [warn] for a page.
 *   - req->host must come from configuration (a validated
 *     cache_turbo_warm_sitemap host or a literal server_name of the
 *     block), never from a fetched document. Its name without the port
 *     must also be a literal server_name of cscf, else the fetch ends
 *     INVALID before any socket exists, so no Host or TLS server name for
 *     a foreign name is ever sent.
 *   - https: TLS 1.2/1.3 client, SNI = the Host name without the port (none
 *     for an IP literal), no ALPN, no session reuse and no peer
 *     verification: the peer is always this nginx's own listener, resolved
 *     at postconfiguration, never an address taken from a URL.
 */

#ifndef NGX_HTTP_CACHE_TURBO_FETCH_H
#define NGX_HTTP_CACHE_TURBO_FETCH_H

/* result->outcome */
#define NGX_HTTP_CACHE_TURBO_FETCH_OK            0
#define NGX_HTTP_CACHE_TURBO_FETCH_NO_LISTENER   1  /* no usable listener */
#define NGX_HTTP_CACHE_TURBO_FETCH_TLS           2  /* https URL but no
                                                     * http_ssl_module */
#define NGX_HTTP_CACHE_TURBO_FETCH_INVALID       3  /* bad host or uri */
#define NGX_HTTP_CACHE_TURBO_FETCH_CONNECT       4  /* connect/send failed or
                                                     * reset before a byte */
#define NGX_HTTP_CACHE_TURBO_FETCH_MALFORMED     5  /* bad or truncated
                                                     * response */
#define NGX_HTTP_CACHE_TURBO_FETCH_STATUS        6  /* status other than 200 */
#define NGX_HTTP_CACHE_TURBO_FETCH_TOO_LARGE     7  /* body over the cap */
#define NGX_HTTP_CACHE_TURBO_FETCH_TIMEOUT       8  /* deadline passed */
#define NGX_HTTP_CACHE_TURBO_FETCH_ABORTED       9  /* worker shutting down */
#define NGX_HTTP_CACHE_TURBO_FETCH_NOMEM        10
#define NGX_HTTP_CACHE_TURBO_FETCH_HANDSHAKE    11  /* TLS handshake failed */

typedef struct {
    ngx_str_t                host;       /* literal Host value: host or
                                          * host:port */
    ngx_str_t                uri;        /* path[?query], starts with '/' */
    ngx_str_t                mark;       /* value of the mark header; empty =
                                          * send none */
    in_port_t                port;       /* preferred listener port; 0 =
                                          * scheme default */
    ngx_msec_t               timeout;    /* 0 = WARM_FETCH_TIMEOUT */
    unsigned                 https:1;    /* own ssl listener, TLS */
    unsigned                 collect:1;  /* keep the body (sitemap) */
} ngx_http_cache_turbo_fetch_req_t;

typedef struct {
    ngx_uint_t               outcome;
    ngx_uint_t               status;     /* 0 = no status line parsed */
    off_t                    bytes;      /* body bytes received */
    ngx_str_t                body;       /* collect only */
    unsigned                 hit:1;      /* "X-Cache: HIT" was received
                                          * (advisory: an upstream may set
                                          * it too) */
} ngx_http_cache_turbo_fetch_result_t;

typedef void (*ngx_http_cache_turbo_fetch_pt)(
    ngx_http_cache_turbo_fetch_result_t *result, void *data);

ngx_int_t ngx_http_cache_turbo_fetch_listen_init(ngx_conf_t *cf);
ngx_int_t ngx_http_cache_turbo_fetch_start(ngx_http_core_srv_conf_t *cscf,
    ngx_http_cache_turbo_fetch_req_t *req,
    ngx_http_cache_turbo_fetch_pt handler, void *data);
const char *ngx_http_cache_turbo_fetch_outcome_name(ngx_uint_t outcome);
ngx_uint_t ngx_http_cache_turbo_warm_host_literal(
    ngx_http_core_srv_conf_t *cscf, ngx_str_t *host);
ngx_uint_t ngx_http_cache_turbo_warm_has_literal(
    ngx_http_core_srv_conf_t *cscf);
ngx_uint_t ngx_http_cache_turbo_fetch_uri_ok(ngx_str_t *uri);

#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
char *ngx_http_cache_turbo_test_warm_fetch(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
ngx_int_t ngx_http_cache_turbo_test_fetch_init_process(ngx_cycle_t *cycle);
#endif

#endif /* NGX_HTTP_CACHE_TURBO_FETCH_H */
