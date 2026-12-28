/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Sitemap <loc> extractor (WARM-SITEMAP, row WS-EXTRACTOR).
 *
 * A pure function over an untrusted byte buffer: no allocation, no I/O, no
 * nginx runtime state, no recursion. It is NOT a general XML parser; it reads
 * just enough structure to pull the <loc> URLs out of a sitemaps.org
 * <urlset> or <sitemapindex> document and refuses everything it does not
 * understand. Include it after <ngx_config.h> and <ngx_core.h> (it uses only
 * u_char, size_t, ngx_int_t, ngx_uint_t and ngx_str_t).
 *
 * Contract:
 *   - Input: buf/len (not NUL-terminated) and the allowed host (the vhost the
 *     sitemap belongs to, compared as it appears in a URL authority: an IPv6
 *     literal must be given with its brackets). An empty host keeps nothing.
 *     sitemap_parse_hosts() takes several allowed hosts instead (a path-form
 *     sitemap: every literal server_name of its block); a <loc> is kept when
 *     its host equals one of them, an empty entry never matches, and no
 *     entry at all keeps nothing.
 *   - Output: each kept URL is passed to the handler; res->kind says whether
 *     the root was <urlset> or <sitemapindex>. The extractor never fetches or
 *     recurses: the caller applies the one-level sitemap-index rule.
 *   - Only a <loc> that is a direct child of a <url> (urlset) or <sitemap>
 *     (sitemapindex) that is itself a direct child of the root is extracted.
 *     Element names are matched exactly and case-sensitively, without a
 *     namespace prefix (<image:loc>, <LOC> and <sm:urlset> are not <loc>,
 *     <loc> or <urlset>). Attributes are skipped. Everything else is skipped.
 *   - Whole-document refusal (rc != OK, handler never called, res->kind may
 *     still say what the root was):
 *       TOO_LARGE  len > SITEMAP_MAX_INPUT;
 *       DTD        "<!DOCTYPE" or "<!ENTITY" (ASCII case-insensitive)
 *                  anywhere in the buffer, comments and CDATA included. No
 *                  entity is ever expanded;
 *       ROOT       the root element is neither <urlset> nor <sitemapindex>;
 *       MALFORMED  any structural error: 0 bytes, no root, an unterminated
 *                  tag / comment / CDATA / processing instruction / <loc>, a
 *                  truncated buffer, a markup declaration other than a
 *                  comment or CDATA, a closing tag that does not match its
 *                  opening tag (checked for the root, entry and entry-child
 *                  levels), an element nested inside <loc> (a nested <loc>
 *                  included), non-whitespace text or a second element
 *                  outside the root. The document is validated in full
 *                  before the first handler call, so a refused document
 *                  never yields a partial URL list.
 *   - Per-<loc> drop (the document stays valid; counted in res):
 *       * entities: only &amp; &lt; &gt; &quot; &apos; and numeric
 *         references (&#N; / &#xH;, at most 8 digits) whose value is
 *         1..0x7F are decoded; any other reference, an '&' without its ';'
 *         and a numeric value of 0 or above 0x7F drop the <loc>;
 *       * CDATA inside <loc> is taken literally (no entity decoding);
 *         a comment inside <loc> is skipped;
 *       * ASCII whitespace around the decoded URL is trimmed; whitespace
 *         inside it, a control byte (< 0x20 or 0x7F) or an empty result
 *         drops it;
 *       * a decoded URL longer than SITEMAP_MAX_URL bytes is dropped;
 *       * host rule: scheme http:// or https:// (case-insensitive); no '@'
 *         or '\' before the first '/' after "//"; the authority ends at the
 *         first '/', '?' or '#'; it is the host, optionally followed by
 *         ':' and 1..5 digits <= 65535; the host (a bracketed IPv6 literal
 *         as a whole) must equal an allowed host exactly, ASCII
 *         case-insensitive;
 *       * once SITEMAP_MAX_ENTRIES URLs were kept, every later <loc> is
 *         dropped.
 *   - The handler gets the decoded URL in a buffer owned by the extractor,
 *     valid only for the duration of the call; copy it to keep it. It
 *     returns NGX_OK to continue, NGX_DONE to stop early (rc OK) or anything
 *     else to abort (rc ABORTED).
 *
 * Caps (operator-reviewable): 10 MiB input and 50000 entries are the
 * sitemaps.org protocol limits for one uncompressed sitemap; 2048 bytes per
 * URL follows the common practical URL length limit.
 */

#ifndef NGX_HTTP_CACHE_TURBO_SITEMAP_H
#define NGX_HTTP_CACHE_TURBO_SITEMAP_H

#define NGX_HTTP_CACHE_TURBO_SITEMAP_MAX_INPUT    (10 * 1024 * 1024)
#define NGX_HTTP_CACHE_TURBO_SITEMAP_MAX_URL      2048
#define NGX_HTTP_CACHE_TURBO_SITEMAP_MAX_ENTRIES  50000

/* res->kind */
#define NGX_HTTP_CACHE_TURBO_SITEMAP_UNKNOWN      0
#define NGX_HTTP_CACHE_TURBO_SITEMAP_URLSET       1
#define NGX_HTTP_CACHE_TURBO_SITEMAP_INDEX        2

/* return codes */
#define NGX_HTTP_CACHE_TURBO_SITEMAP_OK           0
#define NGX_HTTP_CACHE_TURBO_SITEMAP_TOO_LARGE    1
#define NGX_HTTP_CACHE_TURBO_SITEMAP_DTD          2
#define NGX_HTTP_CACHE_TURBO_SITEMAP_ROOT         3
#define NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED    4
#define NGX_HTTP_CACHE_TURBO_SITEMAP_ABORTED      5

/*
 * gzip sitemaps (WS-GZIP). The extractor above never sees compressed bytes:
 * the crawler checks the first two bytes of every sitemap body (top level and
 * index child, whatever its name) and inflates a gzip body before parsing it.
 *
 * ngx_http_cache_turbo_sitemap_gunzip() (ngx_http_cache_turbo_sitemap_gz.c,
 * compiled only when NGX_HTTP_CACHE_TURBO_GUNZIP below holds) inflates
 * exactly one gzip member from in/len into out, which must hold cap + 1 bytes
 * (cap <= 0xfffffffe). It never allocates the output; zlib allocates its own
 * state with malloc and inflateEnd() releases it on every path. Results:
 *   OK           one complete member, CRC and length checked, *out_len <= cap;
 *   TOO_LARGE    len > SITEMAP_MAX_INPUT or cap too large (input refused);
 *   GZ_TOO_LARGE the inflated size is over cap: inflation stops at the first
 *                byte over it (*out_len == cap + 1), a gzip bomb never
 *                inflates further;
 *   GZ_BAD       not a valid gzip stream: a bad header, a corrupt deflate
 *                stream, a CRC or length mismatch, a truncated stream, or any
 *                byte after the first member (trailing data, padding or a
 *                second member);
 *   ABORTED      zlib could not allocate its state.
 * *why is a static reason for the log (never NULL on a refusal).
 * GZ_NO_ZLIB is the crawler's refusal of a gzip body when the module was
 * built without zlib inflate support; the helper itself never returns it.
 */
#define NGX_HTTP_CACHE_TURBO_SITEMAP_GZ_TOO_LARGE 6
#define NGX_HTTP_CACHE_TURBO_SITEMAP_GZ_BAD       7
#define NGX_HTTP_CACHE_TURBO_SITEMAP_GZ_NO_ZLIB   8
#define NGX_HTTP_CACHE_TURBO_SITEMAP_MORE         9  /* scan step pending */

/*
 * NGX_HTTP_CACHE_TURBO_GUNZIP (for #if only): gzip sitemap support is
 * compiled in. It needs zlib (NGX_ZLIB) and is off when config defined
 * NGX_HTTP_CACHE_TURBO_NO_GUNZIP: a dynamic module for an nginx built with
 * --with-zlib=<source> and without http_gunzip_module. That binary links
 * only the zlib objects it calls, so it has no inflate* for the module to
 * bind to, and load_module would fail with an undefined symbol. The
 * expression is expanded where #if tests it, not here, so a consumer that
 * defines NGX_ZLIB after including this header (the unit and fuzz harnesses
 * do) still compiles gzip in.
 */
#define NGX_HTTP_CACHE_TURBO_GUNZIP                                          \
    ((NGX_ZLIB) && !(NGX_HTTP_CACHE_TURBO_NO_GUNZIP))

#define ngx_http_cache_turbo_sitemap_is_gzip(buf, len)                       \
    ((len) >= 2 && (buf)[0] == 0x1f && (buf)[1] == 0x8b)

ngx_int_t ngx_http_cache_turbo_sitemap_gunzip(const u_char *in, size_t len,
    u_char *out, size_t cap, size_t *out_len, const char **why);

typedef ngx_int_t (*ngx_http_cache_turbo_sitemap_loc_pt)(void *ctx,
    const u_char *url, size_t len);

typedef struct {
    ngx_uint_t  kind;
    ngx_uint_t  kept;          /* URLs passed to the handler */
    ngx_uint_t  drop_host;     /* scheme, userinfo, port or host mismatch */
    ngx_uint_t  drop_entity;   /* unsupported or unterminated reference */
    ngx_uint_t  drop_bytes;    /* empty, inner whitespace or control byte */
    ngx_uint_t  drop_long;     /* over SITEMAP_MAX_URL */
    ngx_uint_t  drop_cap;      /* over SITEMAP_MAX_ENTRIES */
} ngx_http_cache_turbo_sitemap_res_t;

/* Call start once. Call step only when start or the preceding step
 * returned MORE. The input and handler arguments must live until start or
 * step returns a terminal result. Each step scans up to budget (> 0) bytes
 * and may finish the XML construct at that boundary. No handler runs until
 * the whole document has been validated. */
typedef struct {
    const u_char                           *buf;
    const u_char                           *p;
    const u_char                           *last;
    const ngx_str_t                        *hosts;
    ngx_uint_t                              nhosts;
    ngx_http_cache_turbo_sitemap_loc_pt     handler;
    void                                   *data;
    ngx_http_cache_turbo_sitemap_res_t     *res;
    ngx_uint_t                              phase;

    /* Open elements. Preserve names for the three levels we match. */
    ngx_uint_t                              depth;
    ngx_uint_t                              after;
    ngx_uint_t                              in_entry;
    const char                             *entry;
    size_t                                  entry_len;
    const u_char                           *name[3];
    size_t                                  name_len[3];

    /* Decode state of the current <loc>. */
    size_t                                  n;
    size_t                                  end;
    ngx_uint_t                              ws;
    ngx_uint_t                              bad_entity;
    ngx_uint_t                              bad_bytes;
    u_char                                  url[
                                       NGX_HTTP_CACHE_TURBO_SITEMAP_MAX_URL];
} ngx_http_cache_turbo_sitemap_ctx_t;

ngx_int_t ngx_http_cache_turbo_sitemap_start(
    ngx_http_cache_turbo_sitemap_ctx_t *sc, const u_char *buf, size_t len,
    const ngx_str_t *hosts, ngx_uint_t nhosts,
    ngx_http_cache_turbo_sitemap_loc_pt handler, void *ctx,
    ngx_http_cache_turbo_sitemap_res_t *res);
ngx_int_t ngx_http_cache_turbo_sitemap_step(
    ngx_http_cache_turbo_sitemap_ctx_t *sc, size_t budget);
ngx_int_t ngx_http_cache_turbo_sitemap_parse(const u_char *buf, size_t len,
    const ngx_str_t *host, ngx_http_cache_turbo_sitemap_loc_pt handler,
    void *ctx, ngx_http_cache_turbo_sitemap_res_t *res);
ngx_int_t ngx_http_cache_turbo_sitemap_parse_hosts(const u_char *buf,
    size_t len, const ngx_str_t *hosts, ngx_uint_t nhosts,
    ngx_http_cache_turbo_sitemap_loc_pt handler, void *ctx,
    ngx_http_cache_turbo_sitemap_res_t *res);

#endif /* NGX_HTTP_CACHE_TURBO_SITEMAP_H */
