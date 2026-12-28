/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Sitemap <loc> extractor (WS-EXTRACTOR). The contract lives in
 * ngx_http_cache_turbo_sitemap.h.
 *
 * Self-contained by design: no allocation, no recursion, no libc or ngx_*
 * helper calls, only the core types. ci/fuzz/extract_sitemap.sh slices this
 * whole file (minus its three #include lines) into the unit test and the fuzz
 * harness, so keep it that way.
 *
 * Every pointer step is bounded by `last`. The document is scanned twice by
 * the same code: pass 1 validates the structure and calls nothing, pass 2
 * decodes each extracted <loc> and calls the handler. A document refused by
 * pass 1 therefore never yields a partial URL list.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include "ngx_http_cache_turbo_sitemap.h"


#define NGX_HTTP_CACHE_TURBO_SM_WS(c)                                        \
    ((c) == ' ' || (c) == '\t' || (c) == '\r' || (c) == '\n')

#define NGX_HTTP_CACHE_TURBO_SM_LC(c)                                        \
    (((c) >= 'A' && (c) <= 'Z') ? (u_char) ((c) | 0x20) : (c))

/* a byte that ends an element or attribute name (see sitemap_name_len) */
#define NGX_HTTP_CACHE_TURBO_SM_ATTR_END(c)                                  \
    (NGX_HTTP_CACHE_TURBO_SM_WS(c) || (c) == '=' || (c) == '>'              \
     || (c) == '/' || (c) == '<' || (c) == '"' || (c) == '\'')


enum {
    NGX_HTTP_CACHE_TURBO_SM_DTD,
    NGX_HTTP_CACHE_TURBO_SM_VALIDATE,
    NGX_HTTP_CACHE_TURBO_SM_EMIT
};

static ngx_int_t ngx_http_cache_turbo_sitemap_scan(
    ngx_http_cache_turbo_sitemap_ctx_t *ctx, const u_char *stop);
static const u_char *ngx_http_cache_turbo_sitemap_loc(
    ngx_http_cache_turbo_sitemap_ctx_t *ctx, const u_char *p,
    const u_char *last);
static ngx_int_t ngx_http_cache_turbo_sitemap_finish(
    ngx_http_cache_turbo_sitemap_ctx_t *ctx);
static void ngx_http_cache_turbo_sitemap_put(
    ngx_http_cache_turbo_sitemap_ctx_t *ctx, u_char c);
static const u_char *ngx_http_cache_turbo_sitemap_entity(const u_char *p,
    const u_char *last, u_char *c);
static ngx_uint_t ngx_http_cache_turbo_sitemap_host_ok(const u_char *url,
    size_t len, const ngx_str_t *hosts, ngx_uint_t nhosts);
static ngx_uint_t ngx_http_cache_turbo_sitemap_host_in(const u_char *h,
    size_t len, const ngx_str_t *hosts, ngx_uint_t nhosts);
static ngx_uint_t ngx_http_cache_turbo_sitemap_dtd(const u_char *p,
    const u_char *stop, const u_char *last);
static const u_char *ngx_http_cache_turbo_sitemap_find(const u_char *p,
    const u_char *last, const char *s, size_t n);
static ngx_uint_t ngx_http_cache_turbo_sitemap_starts(const u_char *p,
    const u_char *last, const char *s, size_t n, ngx_uint_t ci);
static const u_char *ngx_http_cache_turbo_sitemap_tag_end(const u_char *p,
    const u_char *last);
static size_t ngx_http_cache_turbo_sitemap_name_len(const u_char *p,
    const u_char *last);


ngx_int_t
ngx_http_cache_turbo_sitemap_parse(const u_char *buf, size_t len,
    const ngx_str_t *host, ngx_http_cache_turbo_sitemap_loc_pt handler,
    void *ctx, ngx_http_cache_turbo_sitemap_res_t *res)
{
    return ngx_http_cache_turbo_sitemap_parse_hosts(buf, len, host,
                                                    host != NULL, handler,
                                                    ctx, res);
}


ngx_int_t
ngx_http_cache_turbo_sitemap_parse_hosts(const u_char *buf, size_t len,
    const ngx_str_t *hosts, ngx_uint_t nhosts,
    ngx_http_cache_turbo_sitemap_loc_pt handler, void *ctx,
    ngx_http_cache_turbo_sitemap_res_t *res)
{
    ngx_int_t                           rc;
    ngx_http_cache_turbo_sitemap_ctx_t  sc;

    rc = ngx_http_cache_turbo_sitemap_start(&sc, buf, len, hosts, nhosts,
                                            handler, ctx, res);
    while (rc == NGX_HTTP_CACHE_TURBO_SITEMAP_MORE) {
        rc = ngx_http_cache_turbo_sitemap_step(&sc, len);
    }

    return rc;
}


ngx_int_t
ngx_http_cache_turbo_sitemap_start(ngx_http_cache_turbo_sitemap_ctx_t *sc,
    const u_char *buf, size_t len, const ngx_str_t *hosts, ngx_uint_t nhosts,
    ngx_http_cache_turbo_sitemap_loc_pt handler, void *ctx,
    ngx_http_cache_turbo_sitemap_res_t *res)
{
    res->kind = NGX_HTTP_CACHE_TURBO_SITEMAP_UNKNOWN;
    res->kept = 0;
    res->drop_host = 0;
    res->drop_entity = 0;
    res->drop_bytes = 0;
    res->drop_long = 0;
    res->drop_cap = 0;

    if (len > NGX_HTTP_CACHE_TURBO_SITEMAP_MAX_INPUT) {
        return NGX_HTTP_CACHE_TURBO_SITEMAP_TOO_LARGE;
    }

    /* before any pointer arithmetic: buf may be NULL when len is 0 */
    if (len == 0) {
        return NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED;
    }

    sc->buf = buf;
    sc->p = buf;
    sc->last = buf + len;
    sc->hosts = hosts;
    sc->nhosts = nhosts;
    sc->handler = handler;
    sc->data = ctx;
    sc->res = res;
    sc->phase = NGX_HTTP_CACHE_TURBO_SM_DTD;

    return NGX_HTTP_CACHE_TURBO_SITEMAP_MORE;
}


ngx_int_t
ngx_http_cache_turbo_sitemap_step(ngx_http_cache_turbo_sitemap_ctx_t *sc,
    size_t budget)
{
    ngx_int_t      rc;
    const u_char  *stop;

    stop = sc->last;
    if ((size_t) (stop - sc->p) > budget) {
        stop = sc->p + budget;
    }

    if (sc->phase == NGX_HTTP_CACHE_TURBO_SM_DTD) {
        if (ngx_http_cache_turbo_sitemap_dtd(sc->p, stop, sc->last)) {
            return NGX_HTTP_CACHE_TURBO_SITEMAP_DTD;
        }

        if (stop < sc->last) {
            sc->p = stop;
            return NGX_HTTP_CACHE_TURBO_SITEMAP_MORE;
        }

    } else {
        rc = ngx_http_cache_turbo_sitemap_scan(sc, stop);
        if (rc != NGX_HTTP_CACHE_TURBO_SITEMAP_OK
            || sc->phase == NGX_HTTP_CACHE_TURBO_SM_EMIT)
        {
            return rc;
        }
    }

    /* Start the next pass at the first byte after the optional BOM. */
    sc->phase++;
    sc->p = sc->buf;
    if (ngx_http_cache_turbo_sitemap_starts(sc->p, sc->last,
                                           "\xEF\xBB\xBF", 3, 0))
    {
        sc->p += 3;
    }
    sc->depth = 0;
    sc->after = 0;
    sc->in_entry = 0;

    return NGX_HTTP_CACHE_TURBO_SITEMAP_MORE;
}


/*
 * Resume a pass over the document. The names of the root, entry and
 * entry-child levels are kept for matching their closing tags. Deeper
 * levels are only counted.
 */
static ngx_int_t
ngx_http_cache_turbo_sitemap_scan(ngx_http_cache_turbo_sitemap_ctx_t *ctx,
    const u_char *stop)
{
    size_t         nl;
    ngx_int_t      rc;
    ngx_uint_t     i, self;
    const u_char  *e, *nm, *p, *last;

    p = ctx->p;
    last = ctx->last;

    while (p < stop) {

        /* character data: only whitespace outside the root */
        while (p < stop && *p != '<') {
            if (ctx->depth == 0 && !NGX_HTTP_CACHE_TURBO_SM_WS(*p)) {
                return NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED;
            }
            p++;
        }

        if (p == stop) {
            break;
        }

        if (ngx_http_cache_turbo_sitemap_starts(p, last, "<!--", 4, 0)) {
            e = ngx_http_cache_turbo_sitemap_find(p + 4, last, "-->", 3);
            if (e == NULL) {
                return NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED;
            }
            p = e + 3;
            continue;
        }

        if (ngx_http_cache_turbo_sitemap_starts(p, last, "<![CDATA[", 9, 0)) {
            if (ctx->depth == 0) {
                return NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED;
            }
            e = ngx_http_cache_turbo_sitemap_find(p + 9, last, "]]>", 3);
            if (e == NULL) {
                return NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED;
            }
            p = e + 3;
            continue;
        }

        if (ngx_http_cache_turbo_sitemap_starts(p, last, "<!", 2, 0)) {
            return NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED;
        }

        if (ngx_http_cache_turbo_sitemap_starts(p, last, "<?", 2, 0)) {
            e = ngx_http_cache_turbo_sitemap_find(p + 2, last, "?>", 2);
            if (e == NULL) {
                return NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED;
            }
            p = e + 2;
            continue;
        }

        if (ngx_http_cache_turbo_sitemap_starts(p, last, "</", 2, 0)) {
            if (ctx->depth == 0) {
                return NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED;
            }

            p += 2;
            nl = ngx_http_cache_turbo_sitemap_name_len(p, last);
            if (nl == 0) {
                return NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED;
            }

            if (ctx->depth <= 3) {
                i = ctx->depth - 1;
                if (nl != ctx->name_len[i]
                    || !ngx_http_cache_turbo_sitemap_starts(p, last,
                                         (const char *) ctx->name[i], nl, 0))
                {
                    return NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED;
                }
            }

            for (p += nl; p < last && NGX_HTTP_CACHE_TURBO_SM_WS(*p); p++) {
                /* void */
            }

            if (p == last || *p != '>') {
                return NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED;
            }

            p++;

            if (--ctx->depth == 0) {
                ctx->after = 1;
            }

            continue;
        }

        /* start tag */

        if (ctx->after) {
            /* a second element outside the root */
            return NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED;
        }

        nm = p + 1;
        nl = ngx_http_cache_turbo_sitemap_name_len(nm, last);
        if (nl == 0) {
            return NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED;
        }

        e = ngx_http_cache_turbo_sitemap_tag_end(nm + nl, last);
        if (e == NULL) {
            return NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED;
        }

        /* e > nm: the name is not empty and never ends in '/' */
        self = (e[-1] == '/');
        p = e + 1;

        if (ctx->depth == 0) {
            if (nl == 6
                && ngx_http_cache_turbo_sitemap_starts(nm, last, "urlset", 6,
                                                       0))
            {
                ctx->res->kind = NGX_HTTP_CACHE_TURBO_SITEMAP_URLSET;
                ctx->entry = "url";
                ctx->entry_len = 3;

            } else if (nl == 12
                       && ngx_http_cache_turbo_sitemap_starts(nm, last,
                                                       "sitemapindex", 12, 0))
            {
                ctx->res->kind = NGX_HTTP_CACHE_TURBO_SITEMAP_INDEX;
                ctx->entry = "sitemap";
                ctx->entry_len = 7;

            } else {
                return NGX_HTTP_CACHE_TURBO_SITEMAP_ROOT;
            }

            if (self) {
                ctx->after = 1;
                continue;
            }

            ctx->name[0] = nm;
            ctx->name_len[0] = nl;
            ctx->depth = 1;
            continue;
        }

        if (ctx->depth == 2 && ctx->in_entry && nl == 3
            && ngx_http_cache_turbo_sitemap_starts(nm, last, "loc", 3, 0))
        {
            ctx->n = 0;
            ctx->end = 0;
            ctx->ws = 0;
            ctx->bad_entity = 0;
            ctx->bad_bytes = 0;

            if (!self) {
                p = ngx_http_cache_turbo_sitemap_loc(ctx, p, last);
                if (p == NULL) {
                    return NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED;
                }
            }

            rc = ngx_http_cache_turbo_sitemap_finish(ctx);

            if (rc == NGX_DONE) {
                return NGX_HTTP_CACHE_TURBO_SITEMAP_OK;
            }

            if (rc != NGX_OK) {
                return NGX_HTTP_CACHE_TURBO_SITEMAP_ABORTED;
            }

            continue;
        }

        if (self) {
            continue;
        }

        if (ctx->depth == 1) {
            ctx->in_entry =
                (nl == ctx->entry_len
                 && ngx_http_cache_turbo_sitemap_starts(nm, last, ctx->entry,
                                                        ctx->entry_len, 0));
        }

        if (ctx->depth < 3) {
            ctx->name[ctx->depth] = nm;
            ctx->name_len[ctx->depth] = nl;
        }

        ctx->depth++;
    }

    if (p == last) {
        return (ctx->depth == 0 && ctx->after)
               ? NGX_HTTP_CACHE_TURBO_SITEMAP_OK
               : NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED;
    }

    ctx->p = p;
    return NGX_HTTP_CACHE_TURBO_SITEMAP_MORE;
}


/*
 * The content of an extracted <loc>: character data, references, CDATA
 * (literal) and comments (skipped) up to its "</loc>". Any other markup
 * refuses the document (NULL). Returns the byte after "</loc>".
 */
static const u_char *
ngx_http_cache_turbo_sitemap_loc(ngx_http_cache_turbo_sitemap_ctx_t *ctx,
    const u_char *p, const u_char *last)
{
    u_char         c;
    size_t         nl;
    const u_char  *e;

    for ( ;; ) {

        if (p == last) {
            return NULL;
        }

        if (*p == '&') {
            e = ngx_http_cache_turbo_sitemap_entity(p, last, &c);
            if (e == NULL) {
                ctx->bad_entity = 1;
                p++;
                continue;
            }

            ngx_http_cache_turbo_sitemap_put(ctx, c);
            p = e;
            continue;
        }

        if (*p != '<') {
            ngx_http_cache_turbo_sitemap_put(ctx, *p++);
            continue;
        }

        if (ngx_http_cache_turbo_sitemap_starts(p, last, "<!--", 4, 0)) {
            e = ngx_http_cache_turbo_sitemap_find(p + 4, last, "-->", 3);
            if (e == NULL) {
                return NULL;
            }
            p = e + 3;
            continue;
        }

        if (ngx_http_cache_turbo_sitemap_starts(p, last, "<![CDATA[", 9, 0)) {
            e = ngx_http_cache_turbo_sitemap_find(p + 9, last, "]]>", 3);
            if (e == NULL) {
                return NULL;
            }

            for (p += 9; p < e; p++) {
                ngx_http_cache_turbo_sitemap_put(ctx, *p);
            }

            p = e + 3;
            continue;
        }

        if (!ngx_http_cache_turbo_sitemap_starts(p, last, "</", 2, 0)) {
            /* an element, a PI or a declaration inside <loc> */
            return NULL;
        }

        p += 2;
        nl = ngx_http_cache_turbo_sitemap_name_len(p, last);
        if (nl != 3 || !ngx_http_cache_turbo_sitemap_starts(p, last, "loc", 3, 0))
        {
            return NULL;
        }

        for (p += 3; p < last && NGX_HTTP_CACHE_TURBO_SM_WS(*p); p++) {
            /* void */
        }

        if (p == last || *p != '>') {
            return NULL;
        }

        return p + 1;
    }
}


/*
 * Classify the decoded <loc> (drop priority: entity, bytes, length, host,
 * entry cap) and pass a kept one to the handler. Pass 1 only validates.
 */
static ngx_int_t
ngx_http_cache_turbo_sitemap_finish(ngx_http_cache_turbo_sitemap_ctx_t *ctx)
{
    ngx_int_t                            rc;
    ngx_http_cache_turbo_sitemap_res_t  *res;

    if (ctx->phase != NGX_HTTP_CACHE_TURBO_SM_EMIT) {
        return NGX_OK;
    }

    res = ctx->res;

    if (ctx->bad_entity) {
        res->drop_entity++;
        return NGX_OK;
    }

    if (ctx->end == 0 || ctx->bad_bytes) {
        res->drop_bytes++;
        return NGX_OK;
    }

    if (ctx->end > NGX_HTTP_CACHE_TURBO_SITEMAP_MAX_URL) {
        res->drop_long++;
        return NGX_OK;
    }

    if (!ngx_http_cache_turbo_sitemap_host_ok(ctx->url, ctx->end, ctx->hosts,
                                              ctx->nhosts))
    {
        res->drop_host++;
        return NGX_OK;
    }

    if (res->kept >= NGX_HTTP_CACHE_TURBO_SITEMAP_MAX_ENTRIES) {
        res->drop_cap++;
        return NGX_OK;
    }

    res->kept++;

    if (ctx->handler == NULL) {
        return NGX_OK;
    }

    rc = ctx->handler(ctx->data, ctx->url, ctx->end);

    if (rc == NGX_OK || rc == NGX_DONE) {
        return rc;
    }

    return NGX_ERROR;
}


/*
 * Append one decoded byte. Leading whitespace is skipped; whitespace followed
 * by more content, or a control byte, marks the URL bad. Only the first
 * MAX_URL bytes are stored; `end` keeps counting so an over-long URL is
 * recognised without storing it.
 */
static void
ngx_http_cache_turbo_sitemap_put(ngx_http_cache_turbo_sitemap_ctx_t *ctx,
    u_char c)
{
    if (NGX_HTTP_CACHE_TURBO_SM_WS(c)) {
        if (ctx->n == 0) {
            return;
        }

        ctx->ws = 1;

    } else {
        if (ctx->ws || c < 0x20 || c == 0x7f) {
            ctx->bad_bytes = 1;
        }
    }

    if (ctx->n < NGX_HTTP_CACHE_TURBO_SITEMAP_MAX_URL) {
        ctx->url[ctx->n] = c;
    }

    ctx->n++;

    if (!NGX_HTTP_CACHE_TURBO_SM_WS(c)) {
        ctx->end = ctx->n;
    }
}


/*
 * Decode the reference at p ('&'): the five predefined entities or &#N; /
 * &#xH; with 1..8 digits and a value of 1..0x7F. Returns the byte after its
 * ';', or NULL for anything else.
 */
static const u_char *
ngx_http_cache_turbo_sitemap_entity(const u_char *p, const u_char *last,
    u_char *c)
{
    u_char      ch;
    ngx_uint_t  v, nd, hex, dv;

    p++;

    if (p < last && *p == '#') {
        p++;
        hex = 0;

        if (p < last && *p == 'x') {
            hex = 1;
            p++;
        }

        v = 0;

        for (nd = 0; p < last; p++, nd++) {
            ch = *p;

            if (ch >= '0' && ch <= '9') {
                dv = ch - '0';

            } else if (hex && ch >= 'a' && ch <= 'f') {
                dv = ch - 'a' + 10;

            } else if (hex && ch >= 'A' && ch <= 'F') {
                dv = ch - 'A' + 10;

            } else {
                break;
            }

            if (nd == 8) {
                return NULL;
            }

            v = v * (hex ? 16 : 10) + dv;
        }

        if (nd == 0 || p == last || *p != ';' || v == 0 || v > 0x7f) {
            return NULL;
        }

        *c = (u_char) v;
        return p + 1;
    }

    if (ngx_http_cache_turbo_sitemap_starts(p, last, "amp;", 4, 0)) {
        *c = '&';
        return p + 4;
    }

    if (ngx_http_cache_turbo_sitemap_starts(p, last, "lt;", 3, 0)) {
        *c = '<';
        return p + 3;
    }

    if (ngx_http_cache_turbo_sitemap_starts(p, last, "gt;", 3, 0)) {
        *c = '>';
        return p + 3;
    }

    if (ngx_http_cache_turbo_sitemap_starts(p, last, "quot;", 5, 0)) {
        *c = '"';
        return p + 5;
    }

    if (ngx_http_cache_turbo_sitemap_starts(p, last, "apos;", 5, 0)) {
        *c = '\'';
        return p + 5;
    }

    return NULL;
}


/*
 * The host rule of the contract: http:// or https:// (case-insensitive), no
 * '@' or '\' before the first '/' after "//", the authority ends at the first
 * '/', '?' or '#' and is the host (a bracketed IPv6 literal as a whole) with
 * an optional ':' and 1..5 digits <= 65535; the host equals one of the
 * allowed ones, ASCII case-insensitive. No allowed host keeps nothing.
 */
static ngx_uint_t
ngx_http_cache_turbo_sitemap_host_ok(const u_char *url, size_t len,
    const ngx_str_t *hosts, ngx_uint_t nhosts)
{
    size_t         nd;
    ngx_uint_t     port;
    const u_char  *p, *last, *a, *h, *he;

    if (hosts == NULL || nhosts == 0) {
        return 0;
    }

    last = url + len;

    if (ngx_http_cache_turbo_sitemap_starts(url, last, "http://", 7, 1)) {
        h = url + 7;

    } else if (ngx_http_cache_turbo_sitemap_starts(url, last, "https://", 8,
                                                   1))
    {
        h = url + 8;

    } else {
        return 0;
    }

    for (p = h; p < last && *p != '/'; p++) {
        if (*p == '@' || *p == '\\') {
            return 0;
        }
    }

    for (a = h; a < last && *a != '/' && *a != '?' && *a != '#'; a++) {
        /* void */
    }

    if (h < a && *h == '[') {
        for (he = h; he < a && *he != ']'; he++) {
            /* void */
        }

        if (he == a) {
            return 0;
        }

        he++;

    } else {
        for (he = h; he < a && *he != ':'; he++) {
            /* void */
        }
    }

    if (he < a) {
        if (*he != ':') {
            return 0;
        }

        port = 0;
        nd = 0;

        for (p = he + 1; p < a; p++) {
            if (*p < '0' || *p > '9' || nd == 5) {
                return 0;
            }

            port = port * 10 + (*p - '0');
            nd++;
        }

        if (nd == 0 || port > 65535) {
            return 0;
        }
    }

    return ngx_http_cache_turbo_sitemap_host_in(h, (size_t) (he - h), hosts,
                                                nhosts);
}


/* 1 when the URL host [h, h + len) equals one of the allowed hosts as a
 * whole, ASCII case-insensitive (length first, so never a prefix). An empty
 * allowed host never matches, not even an empty URL host. */
static ngx_uint_t
ngx_http_cache_turbo_sitemap_host_in(const u_char *h, size_t len,
    const ngx_str_t *hosts, ngx_uint_t nhosts)
{
    size_t      i;
    ngx_uint_t  n;

    for (n = 0; n < nhosts; n++) {
        if (hosts[n].len == 0 || hosts[n].len != len) {
            continue;
        }

        for (i = 0; i < len; i++) {
            if (NGX_HTTP_CACHE_TURBO_SM_LC(h[i])
                != NGX_HTTP_CACHE_TURBO_SM_LC(hosts[n].data[i]))
            {
                break;
            }
        }

        if (i == len) {
            return 1;
        }
    }

    return 0;
}


/* "<!DOCTYPE" or "<!ENTITY", ASCII case-insensitive, anywhere. */
static ngx_uint_t
ngx_http_cache_turbo_sitemap_dtd(const u_char *p, const u_char *stop,
    const u_char *last)
{
    for ( /* void */ ; p < stop; p++) {
        if (*p == '<'
            && (ngx_http_cache_turbo_sitemap_starts(p, last, "<!doctype", 9, 1)
                || ngx_http_cache_turbo_sitemap_starts(p, last, "<!entity", 8,
                                                       1)))
        {
            return 1;
        }
    }

    return 0;
}


/* First occurrence of s (n > 0 bytes) in [p, last), or NULL. */
static const u_char *
ngx_http_cache_turbo_sitemap_find(const u_char *p, const u_char *last,
    const char *s, size_t n)
{
    for ( /* void */ ; (size_t) (last - p) >= n; p++) {
        if (ngx_http_cache_turbo_sitemap_starts(p, last, s, n, 0)) {
            return p;
        }
    }

    return NULL;
}


/*
 * Whether [p, last) begins with the n bytes of s. With ci the input is
 * ASCII-lowercased first, so s must then be given in lowercase.
 */
static ngx_uint_t
ngx_http_cache_turbo_sitemap_starts(const u_char *p, const u_char *last,
    const char *s, size_t n, ngx_uint_t ci)
{
    u_char  c;
    size_t  i;

    if ((size_t) (last - p) < n) {
        return 0;
    }

    for (i = 0; i < n; i++) {
        c = p[i];

        if (ci) {
            c = NGX_HTTP_CACHE_TURBO_SM_LC(c);
        }

        if (c != (u_char) s[i]) {
            return 0;
        }
    }

    return 1;
}


/*
 * The '>' that ends a start tag whose attributes begin at p (just past the
 * element name), or NULL. After the name a start tag must have the XML 1.0
 * shape
 *
 *     (S Attribute)* S? ('>' | '/>')
 *     Attribute = Name S? '=' S? AttValue
 *     AttValue  = '"' [^<"]* '"' | "'" [^<']* "'"
 *
 * so "<loc junk>", "<loc a=1>", "<loc a=>", "<loc ='1'>", "<loc a='1'b='2'>"
 * and "<loc/junk>" are refused, not read as "<loc>"; a quoted value keeps
 * any '/', '>' and whitespace. Not checked, on purpose: the attribute name
 * is only required to be non-empty (it ends at XML whitespace, '=', '>',
 * '/', '<' or a quote; no NameStartChar/NameChar tables), duplicate names
 * are not detected, and a '&' in a value is neither decoded nor checked.
 * Single pass, no allocation, every read bounded by last.
 */
static const u_char *
ngx_http_cache_turbo_sitemap_tag_end(const u_char *p, const u_char *last)
{
    u_char         q;
    const u_char  *s;

    for ( ;; ) {
        s = p;

        while (p < last && NGX_HTTP_CACHE_TURBO_SM_WS(*p)) {
            p++;
        }

        if (p == last) {
            return NULL;
        }

        if (*p == '>') {
            return p;
        }

        if (*p == '/') {
            p++;
            return (p < last && *p == '>') ? p : NULL;
        }

        /* S Name S? '=' S? AttValue: the S before the name is required */

        if (p == s) {
            return NULL;
        }

        for (s = p; p < last && !NGX_HTTP_CACHE_TURBO_SM_ATTR_END(*p); p++) {
            /* void */
        }

        if (p == s) {
            return NULL;
        }

        while (p < last && NGX_HTTP_CACHE_TURBO_SM_WS(*p)) {
            p++;
        }

        if (p == last || *p != '=') {
            return NULL;
        }

        for (p++; p < last && NGX_HTTP_CACHE_TURBO_SM_WS(*p); p++) {
            /* void */
        }

        if (p == last || (*p != '"' && *p != '\'')) {
            return NULL;
        }

        for (q = *p++; p < last && *p != q; p++) {
            if (*p == '<') {
                return NULL;
            }
        }

        if (p == last) {
            return NULL;
        }

        p++;
    }
}


/*
 * Element name length: up to XML whitespace, '>', '/', '<', '=', a quote or
 * the end. A name directly followed by '=' or a quote therefore does not
 * swallow it: in a start tag sitemap_tag_end then refuses "<loc=\"x\">",
 * "<loc\"x\">" or "<url=1>" (no whitespace before an attribute), and an end
 * tag "</loc=\"x\">" fails its "S? '>'" check, instead of either being read
 * as an unknown element named "loc=\"x\"" and skipped. The character class
 * is otherwise not validated (no NameStartChar/NameChar tables): ':' and
 * bytes >= 0x80 are part of the name. Single pass, bounded by last.
 */
static size_t
ngx_http_cache_turbo_sitemap_name_len(const u_char *p, const u_char *last)
{
    const u_char  *q;

    for (q = p; q < last && !NGX_HTTP_CACHE_TURBO_SM_ATTR_END(*q); q++) {
        /* void */
    }

    return (size_t) (q - p);
}
