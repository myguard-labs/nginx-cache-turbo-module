/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Unit tests for the shipped sitemap <loc> extractor (WS-EXTRACTOR). The body
 * is sliced verbatim from src/ngx_http_cache_turbo_sitemap.c into
 * ci/fuzz/generated_sitemap.inc and the caps come from the shipped header, so
 * this exercises production code. Every document sits in an exact-size heap
 * block (no NUL) so ASan (make check-sitemap) flags any read past its end.
 *
 * Groups: positive (urlset, index, entities, CDATA, ports, IPv6), boundary
 * (URL 2048/2049, 50000/50001 entries, input at the cap and cap+1), error
 * (DOCTYPE/ENTITY, unsupported references, every truncation, unterminated
 * markup, nesting) and negative (each foreign-host trick).
 */

#include "../../fuzz/ngx_shim_sitemap.h"
#include "../../fuzz/generated_sitemap.inc"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_URL      NGX_HTTP_CACHE_TURBO_SITEMAP_MAX_URL
#define MAX_INPUT    NGX_HTTP_CACHE_TURBO_SITEMAP_MAX_INPUT
#define MAX_ENTRIES  NGX_HTTP_CACHE_TURBO_SITEMAP_MAX_ENTRIES
#define KEEP         8

#define SM_OK         NGX_HTTP_CACHE_TURBO_SITEMAP_OK
#define SM_TOO_LARGE  NGX_HTTP_CACHE_TURBO_SITEMAP_TOO_LARGE
#define SM_DTD        NGX_HTTP_CACHE_TURBO_SITEMAP_DTD
#define SM_ROOT       NGX_HTTP_CACHE_TURBO_SITEMAP_ROOT
#define SM_MALFORMED  NGX_HTTP_CACHE_TURBO_SITEMAP_MALFORMED
#define SM_ABORTED    NGX_HTTP_CACHE_TURBO_SITEMAP_ABORTED
#define K_URLSET      NGX_HTTP_CACHE_TURBO_SITEMAP_URLSET
#define K_INDEX       NGX_HTTP_CACHE_TURBO_SITEMAP_INDEX
#define K_UNKNOWN     NGX_HTTP_CACHE_TURBO_SITEMAP_UNKNOWN

static int failures = 0;
static int checks = 0;

#define CHECK(cond, line, msg)                                               \
    do {                                                                     \
        checks++;                                                            \
        if (!(cond)) {                                                       \
            failures++;                                                      \
            (void) fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, (line),     \
                           (msg));                                           \
        }                                                                    \
    } while (0)

typedef struct {
    ngx_uint_t  n;
    ngx_uint_t  stop_at;      /* 0: never; else return ret_at on call n */
    ngx_int_t   ret_at;
    size_t      len[KEEP];
    char        url[KEEP][MAX_URL + 1];
    size_t      last_len;
    char        last[MAX_URL + 1];
} sink_t;

static ngx_int_t
sink(void *ctx, const u_char *url, size_t len)
{
    sink_t  *s = ctx;
    int      too_long = 0;

    if (len > MAX_URL) {
        /* Never copy past our buffers: the length itself is the failure. */
        len = MAX_URL;
        too_long = 1;
    }
    if (s->n < KEEP) {
        memcpy(s->url[s->n], url, len);
        s->url[s->n][len] = '\0';
        s->len[s->n] = len;
    }
    if (too_long) {
        /* after the store, so it is not overwritten when n == 0 */
        s->len[s->n < KEEP ? s->n : 0] = (size_t) -1;
    }
    memcpy(s->last, url, len);
    s->last[len] = '\0';
    s->last_len = len;
    s->n++;
    if (s->stop_at && s->n == s->stop_at) {
        return s->ret_at;
    }
    return NGX_OK;
}

/* Parse len bytes of doc from an exact-size heap copy. */
static ngx_int_t
run(const char *doc, size_t len, const char *host, sink_t *s,
    ngx_http_cache_turbo_sitemap_res_t *res)
{
    u_char     *buf = malloc(len ? len : 1);
    ngx_str_t   h;
    ngx_int_t   rc;

    if (buf == NULL) {
        abort();
    }
    if (len) {
        memcpy(buf, doc, len);
    }
    h.data = (u_char *) host;
    h.len = strlen(host);
    rc = ngx_http_cache_turbo_sitemap_parse(buf, len, &h, sink, s, res);
    free(buf);
    return rc;
}

/* run() over several allowed hosts (sitemap_parse_hosts). */
static ngx_int_t
run_hosts(const char *doc, size_t len, const ngx_str_t *hosts,
    ngx_uint_t nhosts, sink_t *s, ngx_http_cache_turbo_sitemap_res_t *res)
{
    u_char     *buf = malloc(len ? len : 1);
    ngx_int_t   rc;

    if (buf == NULL) {
        abort();
    }
    if (len) {
        memcpy(buf, doc, len);
    }
    rc = ngx_http_cache_turbo_sitemap_parse_hosts(buf, len, hosts, nhosts,
                                                  sink, s, res);
    free(buf);
    return rc;
}

/* want: NULL-terminated list of the exact URLs, in order. */
static void
expect(int line, const char *doc, size_t len, const char *host,
    ngx_int_t rc_want, ngx_uint_t kind_want, const char *const *want)
{
    static sink_t                       s;
    ngx_http_cache_turbo_sitemap_res_t  res;
    ngx_int_t                           rc;
    ngx_uint_t                          i, n = 0;
    char                                msg[256];

    while (want[n] != NULL) {
        n++;
    }
    memset(&s, 0, sizeof(s));
    rc = run(doc, len, host, &s, &res);
    (void) snprintf(msg, sizeof(msg), "rc %ld want %ld", (long) rc,
                    (long) rc_want);
    CHECK(rc == rc_want, line, msg);
    (void) snprintf(msg, sizeof(msg), "kind %lu want %lu",
                    (unsigned long) res.kind, (unsigned long) kind_want);
    CHECK(res.kind == kind_want, line, msg);
    (void) snprintf(msg, sizeof(msg), "urls %lu want %lu",
                    (unsigned long) s.n, (unsigned long) n);
    CHECK(s.n == n, line, msg);
    CHECK(res.kept == s.n, line, "res.kept != handler calls");
    for (i = 0; i < n && i < s.n && i < KEEP; i++) {
        (void) snprintf(msg, sizeof(msg), "url[%lu] '%.80s' want '%.80s'",
                        (unsigned long) i, s.url[i], want[i]);
        CHECK(s.len[i] == strlen(want[i])
              && memcmp(s.url[i], want[i], s.len[i]) == 0, line, msg);
    }
}

#define LIT(d)  (d), (sizeof(d) - 1)
#define URLS(...)  ((const char *const[]) { __VA_ARGS__, NULL })
#define NONE       ((const char *const[]) { NULL })
#define EXPECT(doc, host, rc, kind, want)                                    \
    expect(__LINE__, LIT(doc), (host), (rc), (kind), (want))

#define US(body)  "<urlset>" body "</urlset>"
#define U(loc)    "<url><loc>" loc "</loc></url>"
#define OK1       U("http://good/ok")

/* ---- positive ---------------------------------------------------------- */

static void
test_positive(void)
{
    EXPECT("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
           "<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n"
           "  <url>\n    <loc>https://good/</loc>\n"
           "    <lastmod>2026-12-01</lastmod>\n  </url>\n"
           "  <url><loc>https://good/a/b?c=d</loc><priority>0.5</priority>"
           "</url>\n</urlset>\n",
           "good", SM_OK, K_URLSET, URLS("https://good/", "https://good/a/b?c=d"));

    /* Rank Math style index: stylesheet PI, comments, lastmod. */
    EXPECT("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
           "<?xml-stylesheet type=\"text/xsl\" href=\"//good/main-sitemap.xsl\"?>\n"
           "<sitemapindex xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n"
           "\t<sitemap>\n\t\t<loc>https://good/post-sitemap.xml</loc>\n"
           "\t\t<lastmod>2026-11-30T10:00:00+00:00</lastmod>\n\t</sitemap>\n"
           "\t<sitemap>\n\t\t<loc>https://good/page-sitemap.xml</loc>\n\t</sitemap>\n"
           "</sitemapindex>\n<!-- XML Sitemap generated by Rank Math -->\n",
           "good", SM_OK, K_INDEX,
           URLS("https://good/post-sitemap.xml", "https://good/page-sitemap.xml"));

    /* Predefined entities and bounded numeric references are decoded. */
    EXPECT(US(U("http://good/?a=1&amp;b=&lt;&gt;&quot;&apos;&#65;&#x42;&#126;")),
           "good", SM_OK, K_URLSET, URLS("http://good/?a=1&b=<>\"'AB~"));

    /* Case-insensitive scheme and host; ports kept. */
    EXPECT(US(U("HTTP://GOOD/X") U("https://GoOd:8443/x") U("http://good:65535")
              U("http://good:80?q") U("https://good#f")),
           "gOOd", SM_OK, K_URLSET,
           URLS("HTTP://GOOD/X", "https://GoOd:8443/x", "http://good:65535",
                "http://good:80?q", "https://good#f"));

    /* Whitespace around the URL is trimmed, also when it came from a
     * reference; '@' after the first '/' is path, not userinfo. */
    EXPECT(US("<url><loc>\n\t  http://good/a \r\n</loc></url>"
              "<url><loc>&#32;http://good/b&#9;</loc></url>"
              U("http://good/@x")),
           "good", SM_OK, K_URLSET,
           URLS("http://good/a", "http://good/b", "http://good/@x"));

    /* CDATA inside <loc> is literal (no decoding); a comment is skipped. */
    EXPECT(US(U("<![CDATA[http://good/?a=1&amp;b]]>")
              U("http://good/<![CDATA[x&y]]>&amp;z")
              U("http://good/<!-- c -->a")),
           "good", SM_OK, K_URLSET,
           URLS("http://good/?a=1&amp;b", "http://good/x&y&z", "http://good/a"));

    /* Attributes, BOM, self-closing elements, comments and PIs around. */
    EXPECT("\xEF\xBB\xBF<?xml version='1.0'?><!-- a > b -->"
           "<urlset a=\"x>y\" b='/'><url/><url><loc c=\"1\">http://good/q</loc>"
           "<x/></url></urlset><?pi?> \n",
           "good", SM_OK, K_URLSET, URLS("http://good/q"));

    /* IPv6 literal host, compared with its brackets. */
    EXPECT(US(U("http://[::1]:8080/x") U("http://[::1]/") U("http://[::2]/")
              U("http://[::1/") U("http://[::1]x/")),
           "[::1]", SM_OK, K_URLSET, URLS("http://[::1]:8080/x", "http://[::1]/"));

    /* Only a <loc> directly under the entry, the entry directly under the
     * root, and the entry name that matches the root kind. */
    EXPECT(US("<loc>http://good/root</loc>"
              "<url><image:image><image:loc>http://good/img</image:loc>"
              "<loc>http://good/deep</loc></image:image>"
              "<LOC>http://good/upper</LOC><loc>http://good/p</loc></url>"
              "<sitemap><loc>http://good/wrongkind</loc></sitemap>"
              "<x><url><loc>http://good/nested</loc></url></x>"),
           "good", SM_OK, K_URLSET, URLS("http://good/p"));
    EXPECT("<sitemapindex>" U("http://good/u")
           "<sitemap><loc>http://good/s</loc></sitemap></sitemapindex>",
           "good", SM_OK, K_INDEX, URLS("http://good/s"));

    /* Empty documents of either kind. */
    EXPECT("<urlset/>", "good", SM_OK, K_URLSET, NONE);
    EXPECT("<sitemapindex></sitemapindex>", "good", SM_OK, K_INDEX, NONE);
}

static void
test_handler_control(void)
{
    static sink_t                       s;
    ngx_http_cache_turbo_sitemap_res_t  res;
    ngx_int_t                           rc;
    static const char                   doc[] =
        US(U("http://good/1") U("http://good/2") U("http://good/3"));

    memset(&s, 0, sizeof(s));
    s.stop_at = 2;
    s.ret_at = NGX_DONE;
    rc = run(LIT(doc), "good", &s, &res);
    CHECK(rc == SM_OK && s.n == 2 && res.kept == 2, __LINE__,
          "NGX_DONE stops early with rc OK");

    memset(&s, 0, sizeof(s));
    s.stop_at = 1;
    s.ret_at = NGX_ERROR;
    rc = run(LIT(doc), "good", &s, &res);
    CHECK(rc == SM_ABORTED && s.n == 1, __LINE__, "NGX_ERROR aborts");

    /* No handler: validate and count only. */
    {
        u_char     *buf = malloc(sizeof(doc) - 1);
        ngx_str_t   h = { 4, (u_char *) "good" };

        if (buf == NULL) {
            abort();
        }
        memcpy(buf, doc, sizeof(doc) - 1);
        rc = ngx_http_cache_turbo_sitemap_parse(buf, sizeof(doc) - 1, &h,
                                                NULL, NULL, &res);
        free(buf);
        CHECK(rc == SM_OK && res.kept == 3, __LINE__, "NULL handler counts");
    }
}

/* ---- boundary ---------------------------------------------------------- */

static char *
url_of(size_t total, char fill)
{
    char  *u = malloc(total + 1);

    if (u == NULL) {
        abort();
    }
    memcpy(u, "http://good/", 12);
    memset(u + 12, fill, total - 12);
    u[total] = '\0';
    return u;
}

static void
expect_one_long(int line, size_t url_len, const char *pre, const char *post,
    int kept)
{
    char                                *u = url_of(url_len, 'a');
    char                                *doc = malloc(url_len + 256);
    size_t                               n;
    static sink_t                        s;
    ngx_http_cache_turbo_sitemap_res_t   res;
    ngx_int_t                            rc;

    if (doc == NULL) {
        abort();
    }
    n = (size_t) snprintf(doc, url_len + 256,
                          "<urlset><url><loc>%s%s%s</loc></url>" OK1
                          "</urlset>", pre, u, post);
    memset(&s, 0, sizeof(s));
    rc = run(doc, n, "good", &s, &res);
    CHECK(rc == SM_OK, line, "long URL: rc");
    if (kept) {
        CHECK(s.n == 2 && s.len[0] == url_len
              && memcmp(s.url[0], u, url_len) == 0, line, "long URL kept");
    } else {
        CHECK(s.n == 1 && res.drop_long == 1
              && strcmp(s.url[0], "http://good/ok") == 0, line,
              "long URL dropped");
    }
    free(u);
    free(doc);
}

static void
test_url_cap(void)
{
    char                                *doc;
    size_t                               n, i;
    static sink_t                        s;
    ngx_http_cache_turbo_sitemap_res_t   res;
    ngx_int_t                            rc;

    expect_one_long(__LINE__, MAX_URL, "", "", 1);
    expect_one_long(__LINE__, MAX_URL + 1, "", "", 0);
    expect_one_long(__LINE__, MAX_URL + 4096, "", "", 0);
    /* The cap is on the trimmed, decoded URL. */
    expect_one_long(__LINE__, MAX_URL, "\n   ", "  \t\n", 1);

    /* 12 + 2036 decoded bytes from 5-byte references: kept; one more: not. */
    for (i = 0; i < 2; i++) {
        size_t  refs = MAX_URL - 12 + i, k;

        doc = malloc(refs * 5 + 256);
        if (doc == NULL) {
            abort();
        }
        n = (size_t) snprintf(doc, 64, "<urlset><url><loc>http://good/");
        for (k = 0; k < refs; k++) {
            memcpy(doc + n, "&amp;", 5);
            n += 5;
        }
        n += (size_t) snprintf(doc + n, 64, "</loc></url></urlset>");
        memset(&s, 0, sizeof(s));
        rc = run(doc, n, "good", &s, &res);
        CHECK(rc == SM_OK && s.n == (i == 0 ? 1u : 0u)
              && (i == 0 ? s.len[0] == MAX_URL : res.drop_long == 1),
              __LINE__, "decoded-length cap");
        free(doc);
    }
}

static void
test_entry_cap(void)
{
    size_t                               cap = (size_t) MAX_ENTRIES + 1;
    char                                *doc = malloc(cap * 48 + 64);
    size_t                               n, i;
    static sink_t                        s;
    ngx_http_cache_turbo_sitemap_res_t   res;
    ngx_int_t                            rc;
    char                                 want[64];

    if (doc == NULL) {
        abort();
    }
    n = (size_t) snprintf(doc, 64, "<urlset>");
    for (i = 0; i < cap; i++) {
        n += (size_t) snprintf(doc + n, 64, "<url><loc>http://good/%lu</loc></url>",
                              (unsigned long) i);
    }
    n += (size_t) snprintf(doc + n, 64, "</urlset>");
    memset(&s, 0, sizeof(s));
    rc = run(doc, n, "good", &s, &res);
    (void) snprintf(want, sizeof(want), "http://good/%lu", (unsigned long) (MAX_ENTRIES - 1));
    CHECK(rc == SM_OK && s.n == MAX_ENTRIES && res.kept == MAX_ENTRIES
          && res.drop_cap == 1 && strcmp(s.last, want) == 0, __LINE__,
          "50000 kept, 50001st dropped");

    /* A foreign <loc> does not use up a slot. */
    n = (size_t) snprintf(doc, 64, "<urlset><url><loc>http://evil/</loc></url>");
    for (i = 0; i < MAX_ENTRIES; i++) {
        n += (size_t) snprintf(doc + n, 64, "<url><loc>http://good/%lu</loc></url>",
                              (unsigned long) i);
    }
    n += (size_t) snprintf(doc + n, 64, "</urlset>");
    memset(&s, 0, sizeof(s));
    rc = run(doc, n, "good", &s, &res);
    CHECK(rc == SM_OK && s.n == MAX_ENTRIES && res.drop_cap == 0
          && res.drop_host == 1, __LINE__, "exactly 50000 same-host kept");
    free(doc);
}

static void
test_input_cap(void)
{
    static const char                    body[] = US(OK1);
    char                                *doc = malloc((size_t) MAX_INPUT + 1);
    static sink_t                        s;
    ngx_http_cache_turbo_sitemap_res_t   res;
    ngx_int_t                            rc;

    if (doc == NULL) {
        abort();
    }
    memcpy(doc, body, sizeof(body) - 1);
    memset(doc + sizeof(body) - 1, ' ',
           (size_t) MAX_INPUT + 1 - (sizeof(body) - 1));

    memset(&s, 0, sizeof(s));
    rc = run(doc, (size_t) MAX_INPUT, "good", &s, &res);
    CHECK(rc == SM_OK && s.n == 1, __LINE__, "input exactly at the cap");

    memset(&s, 0, sizeof(s));
    rc = run(doc, (size_t) MAX_INPUT + 1, "good", &s, &res);
    CHECK(rc == SM_TOO_LARGE && s.n == 0 && res.kept == 0, __LINE__,
          "input cap + 1 refused whole");
    free(doc);
}

/* ---- error ------------------------------------------------------------- */

static void
test_dtd(void)
{
    /* Billion laughs. */
    EXPECT("<?xml version=\"1.0\"?>\n<!DOCTYPE lolz [\n"
           " <!ENTITY lol \"lol\">\n"
           " <!ENTITY lol2 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\">\n]>\n"
           US(U("http://good/&lol2;") OK1),
           "good", SM_DTD, K_UNKNOWN, NONE);
    /* External entity. */
    EXPECT("<!DOCTYPE u [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>"
           US(U("http://good/&x;") OK1),
           "good", SM_DTD, K_UNKNOWN, NONE);
    /* Anywhere, any case: inside a comment, after the root, inside CDATA. */
    EXPECT(US(OK1 "<!-- <!ENTITY x \"y\"> -->"), "good", SM_DTD, K_UNKNOWN, NONE);
    EXPECT(US(OK1) "<!doctype html>", "good", SM_DTD, K_UNKNOWN, NONE);
    EXPECT(US(U("<![CDATA[<!DocType x>]]>") OK1), "good", SM_DTD, K_UNKNOWN,
           NONE);
    EXPECT(US(OK1 "<x><!eNtItY</x>"), "good", SM_DTD, K_UNKNOWN, NONE);
}

static void
test_references(void)
{
    /* Each unsupported reference drops only its own <loc>. */
    static const char *const bad[] = {
        "http://good/&foo;", "http://good/&amp", "http://good/&AMP;",
        "http://good/& x", "http://good/&;", "http://good/&#;",
        "http://good/&#x;", "http://good/&#0;", "http://good/&#128;",
        "http://good/&#x80;", "http://good/&#X41;", "http://good/&#123456789;",
        "http://good/&#x000000041;", "http://good/&#6a;", "http://good/&#65",
        "http://good/&lt",
    };
    size_t                              i;
    char                                doc[256];
    int                                 n;
    static sink_t                       s;
    ngx_http_cache_turbo_sitemap_res_t  res;
    ngx_int_t                           rc;

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        n = snprintf(doc, sizeof(doc), US(U("%s") OK1), bad[i]);
        memset(&s, 0, sizeof(s));
        rc = run(doc, (size_t) n, "good", &s, &res);
        CHECK(rc == SM_OK && s.n == 1 && res.drop_entity == 1
              && strcmp(s.url[0], "http://good/ok") == 0, __LINE__, bad[i]);
    }
    /* 8 digits is the bound, the value still has to be 1..0x7F. */
    EXPECT(US(U("http://good/&#00000065;&#x0000007e;")), "good", SM_OK,
           K_URLSET, URLS("http://good/A~"));
    /* References outside <loc> are never interpreted. */
    EXPECT(US("<url><x>&bogus;</x>" "<loc>http://good/a</loc></url>"),
           "good", SM_OK, K_URLSET, URLS("http://good/a"));
}

static void
test_truncation(void)
{
    static const char                   doc[] =
        "<?xml version=\"1.0\"?><!-- c --><urlset a=\"1\"><url>"
        "<loc>http://good/a&amp;<![CDATA[b]]><!-- x --></loc>"
        "</url><url/></urlset>";
    size_t                              k;
    static sink_t                       s;
    ngx_http_cache_turbo_sitemap_res_t  res;
    ngx_int_t                           rc;
    int                                 bad = 0;

    for (k = 0; k < sizeof(doc) - 1; k++) {
        memset(&s, 0, sizeof(s));
        rc = run(doc, k, "good", &s, &res);
        if (rc != SM_MALFORMED || s.n != 0) {
            bad++;
            (void) fprintf(stderr, "  prefix %lu: rc %ld urls %lu\n",
                           (unsigned long) k, (long) rc, (unsigned long) s.n);
        }
    }
    CHECK(bad == 0, __LINE__, "every proper prefix is refused whole");
    memset(&s, 0, sizeof(s));
    rc = run(LIT(doc), "good", &s, &res);
    CHECK(rc == SM_OK && s.n == 1 && strcmp(s.url[0], "http://good/a&b") == 0,
          __LINE__, "the whole document parses");
}

static void
test_malformed(void)
{
    /* A structural error refuses the whole document, even after good URLs. */
    EXPECT("", "good", SM_MALFORMED, K_UNKNOWN, NONE);
    EXPECT("   \n", "good", SM_MALFORMED, K_UNKNOWN, NONE);
    EXPECT("<?xml version=\"1.0\"?>", "good", SM_MALFORMED, K_UNKNOWN, NONE);
    EXPECT("<urlset>" OK1 "<url", "good", SM_MALFORMED, K_URLSET, NONE);
    EXPECT("<urlset>" OK1 "<!-- x </urlset>", "good", SM_MALFORMED, K_URLSET,
           NONE);
    EXPECT("<urlset>" OK1 "<?pi </urlset>", "good", SM_MALFORMED, K_URLSET,
           NONE);
    EXPECT("<urlset>" OK1 "<url><loc><![CDATA[http://good/x</loc></url>"
           "</urlset>", "good", SM_MALFORMED, K_URLSET, NONE);
    EXPECT("<urlset>" OK1 "<url><loc>http://good/x</url></urlset>", "good",
           SM_MALFORMED, K_URLSET, NONE);
    EXPECT("<urlset>" OK1 "<url><loc>http://good/x</loc", "good",
           SM_MALFORMED, K_URLSET, NONE);
    EXPECT("<urlset a=\"x>" OK1 "</urlset>", "good", SM_MALFORMED, K_UNKNOWN,
           NONE);
    EXPECT(US(OK1 "<url><loc>http://good/<loc>http://good/n</loc></loc></url>"),
           "good", SM_MALFORMED, K_URLSET, NONE);
    EXPECT(US(OK1 "<url><loc>http://good/<b>x</b></loc></url>"), "good",
           SM_MALFORMED, K_URLSET, NONE);
    EXPECT(US(OK1 "<url><loc>http://good/<?pi?></loc></url>"), "good",
           SM_MALFORMED, K_URLSET, NONE);
    EXPECT("<urlset>" OK1 "</url></urlset>", "good", SM_MALFORMED, K_URLSET,
           NONE);
    EXPECT("<urlset><url>" "<loc>http://good/a</loc></urlset></url>", "good",
           SM_MALFORMED, K_URLSET, NONE);
    EXPECT("<urlset><url><x>" "<loc>http://good/a</loc></y></url></urlset>",
           "good", SM_MALFORMED, K_URLSET, NONE);
    EXPECT(US(OK1) "</urlset>", "good", SM_MALFORMED, K_URLSET, NONE);
    EXPECT(US(OK1) US(OK1), "good", SM_MALFORMED, K_URLSET, NONE);
    EXPECT("x" US(OK1), "good", SM_MALFORMED, K_UNKNOWN, NONE);
    EXPECT(US(OK1) "x", "good", SM_MALFORMED, K_URLSET, NONE);
    EXPECT("<![CDATA[x]]>" US(OK1), "good", SM_MALFORMED, K_UNKNOWN, NONE);
    EXPECT(US(OK1 "<!ELEMENT x ANY>"), "good", SM_MALFORMED, K_URLSET, NONE);
    EXPECT(US(OK1 "< url/>"), "good", SM_MALFORMED, K_URLSET, NONE);
    EXPECT(US(OK1 "<>"), "good", SM_MALFORMED, K_URLSET, NONE);
    EXPECT(US(OK1 "</ >"), "good", SM_MALFORMED, K_URLSET, NONE);
    EXPECT(US(OK1 "<a<b>"), "good", SM_MALFORMED, K_URLSET, NONE);
    EXPECT("<urlset>" OK1 "</urlsetx>", "good", SM_MALFORMED, K_URLSET, NONE);

    /* Unknown root. */
    EXPECT("<rss><url><loc>http://good/a</loc></url></rss>", "good", SM_ROOT,
           K_UNKNOWN, NONE);
    EXPECT("<sm:urlset>" OK1 "</sm:urlset>", "good", SM_ROOT, K_UNKNOWN, NONE);
    EXPECT("<URLSET>" OK1 "</URLSET>", "good", SM_ROOT, K_UNKNOWN, NONE);
}

/*
 * WS-EXTRACTOR-STARTTAG-STRICT: after the element name a start tag holds only
 * XML whitespace, attributes, '>' or "/>"; an unquoted '/' that is not the
 * '/' of "/>" refuses the document. Quoted values keep any '/' and '>'.
 * WS-EXTRACTOR-ATTR-GRAMMAR: the attributes follow (S Name S? '=' S? AttValue)*
 * with a quoted AttValue; anything else refuses the document (MALFORMED).
 */

/* One bad attribute region on both roots, on <url> and on <loc>. */
#define BAD_ATTR(a)                                                          \
    do {                                                                     \
        EXPECT("<urlset" a ">" OK1 "</urlset>", "good", SM_MALFORMED,        \
               K_UNKNOWN, NONE);                                             \
        EXPECT("<sitemapindex" a "><sitemap><loc>http://good/s</loc>"        \
               "</sitemap></sitemapindex>", "good", SM_MALFORMED, K_UNKNOWN, \
               NONE);                                                        \
        EXPECT(US(OK1 "<url" a "><loc>http://good/y</loc></url>"), "good",   \
               SM_MALFORMED, K_URLSET, NONE);                                \
        EXPECT(US(OK1 "<url><loc" a ">http://good/y</loc></url>"), "good",   \
               SM_MALFORMED, K_URLSET, NONE);                                \
    } while (0)

/*
 * WS-EXTRACTOR-NAME-GRAMMAR: the element name also ends at '=' and quotes, so
 * a name directly followed by one of them reaches the attribute grammar with
 * no whitespace before the "attribute" and refuses the document. Before, the
 * name swallowed them: "<loc=\"x\">" was an unknown element named
 * "loc=\"x\"", skipped when its end tag repeated that name (and a root of
 * that shape gave ROOT). BAD_NAME adds those matching-end-tag and
 * self-closing shapes to BAD_ATTR.
 */
#define BAD_NAME(a)                                                          \
    do {                                                                     \
        BAD_ATTR(a);                                                         \
        EXPECT("<urlset" a ">" OK1 "</urlset" a ">", "good", SM_MALFORMED,   \
               K_UNKNOWN, NONE);                                             \
        EXPECT("<sitemapindex" a "><sitemap><loc>http://good/s</loc>"        \
               "</sitemap></sitemapindex" a ">", "good", SM_MALFORMED,       \
               K_UNKNOWN, NONE);                                             \
        EXPECT(US(OK1 "<url" a "><loc>http://good/y</loc></url" a ">"),      \
               "good", SM_MALFORMED, K_URLSET, NONE);                        \
        EXPECT(US(OK1 "<url><loc" a ">http://good/y</loc" a "></url>"),      \
               "good", SM_MALFORMED, K_URLSET, NONE);                        \
        EXPECT(US(OK1 "<url><loc" a "/></url>"), "good", SM_MALFORMED,       \
               K_URLSET, NONE);                                              \
        EXPECT(US(OK1 "<url><x" a "/><loc>http://good/y</loc></url>"),       \
               "good", SM_MALFORMED, K_URLSET, NONE);                        \
    } while (0)

static void
test_start_tag(void)
{
    /* positive: real namespaced sitemap, quoted '/' and '>' everywhere */
    EXPECT("<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\" "
           "xmlns:xhtml=\"http://www.w3.org/1999/xhtml\">"
           "<url><loc>http://good/a</loc>"
           "<xhtml:link rel=\"alternate\" hreflang=\"de\" "
           "href=\"http://good/de/\"/>"
           "<xhtml:link rel='alternate' href='http://good/fr/' /></url>"
           "</urlset>",
           "good", SM_OK, K_URLSET, URLS("http://good/a"));
    EXPECT(US("<url a=\"/\" b='>'><loc c=\"x/y>z\" d='/>'>http://good/q</loc>"
              "</url>"),
           "good", SM_OK, K_URLSET, URLS("http://good/q"));

    /* positive: self-closing with and without whitespace, attributes after
     * any XML whitespace */
    EXPECT(US("<url/><url /><url\t/><url\r\n/>"
              "<url><loc/></url><url><loc /></url><url><loc a=\"1\"/></url>"
              "<url><loc a='1' /></url>" OK1),
           "good", SM_OK, K_URLSET, URLS("http://good/ok"));
    EXPECT("<urlset />", "good", SM_OK, K_URLSET, NONE);
    EXPECT("<sitemapindex\n/>", "good", SM_OK, K_INDEX, NONE);
    EXPECT("<urlset\n\txmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\""
           "\r\n>" "<url\tid=\"1\"><loc\n>http://good/w</loc\n></url >"
           "</urlset\t>",
           "good", SM_OK, K_URLSET, URLS("http://good/w"));

    /* boundary: name at the end of input, '/' as the last byte */
    EXPECT("<urlset", "good", SM_MALFORMED, K_UNKNOWN, NONE);
    EXPECT("<urlset/", "good", SM_MALFORMED, K_UNKNOWN, NONE);
    EXPECT("<urlset>" OK1 "<url/", "good", SM_MALFORMED, K_URLSET, NONE);
    EXPECT("<urlset>" OK1 "<url a=\"1\" /", "good", SM_MALFORMED, K_URLSET,
           NONE);

    /* error/negative: junk after the name, or a stray unquoted '/' */
    EXPECT(US(OK1 "<url><loc/junk>http://good/x</loc></url>"), "good",
           SM_MALFORMED, K_URLSET, NONE);
    EXPECT(US(OK1 "<url/x><loc>http://good/y</loc></url>"), "good",
           SM_MALFORMED, K_URLSET, NONE);
    EXPECT("<urlset/junk>" OK1 "</urlset>", "good", SM_MALFORMED, K_UNKNOWN,
           NONE);
    EXPECT("<sitemapindex/x><sitemap><loc>http://good/s</loc></sitemap>"
           "</sitemapindex>", "good", SM_MALFORMED, K_UNKNOWN, NONE);
    EXPECT(US(OK1 "<url><loc a=\"1\"/x>http://good/y</loc></url>"), "good",
           SM_MALFORMED, K_URLSET, NONE);
    /* "/ >" is not "/>": XML has no whitespace inside the empty-tag close */
    EXPECT(US(OK1 "<url><loc a=\"1\" / >http://good/y</loc></url>"), "good",
           SM_MALFORMED, K_URLSET, NONE);
    EXPECT(US(OK1 "<url><loc//></url>"), "good",
           SM_MALFORMED, K_URLSET, NONE);
    EXPECT(US(OK1 "<url><x a=b/c/></url>"), "good", SM_MALFORMED, K_URLSET,
           NONE);
    EXPECT(US(OK1 "<url><lastmod / x>1</lastmod></url>"), "good",
           SM_MALFORMED, K_URLSET, NONE);

    /* positive (attribute grammar): a real namespaced urlset whose
     * xsi:schemaLocation spans a newline, whitespace around '=', single
     * quotes, empty and multi-line values, whitespace before '>' and "/>",
     * an attribute right before "/>", a non-ASCII attribute name */
    EXPECT("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
           "<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\"\n"
           "        xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"\n"
           "        xsi:schemaLocation=\"http://www.sitemaps.org/schemas/"
           "sitemap/0.9\n"
           "            http://www.sitemaps.org/schemas/sitemap/0.9/"
           "sitemap.xsd\">\n"
           "<url><loc>http://good/a</loc></url>\n</urlset>\n",
           "good", SM_OK, K_URLSET, URLS("http://good/a"));
    EXPECT("<sitemapindex xmlns = \"http://www.sitemaps.org/schemas/"
           "sitemap/0.9\"\t>"
           "<sitemap><loc a\t=\n'1' b=''>http://good/s</loc></sitemap>"
           "</sitemapindex>",
           "good", SM_OK, K_INDEX, URLS("http://good/s"));
    EXPECT(US("<url a = \"1\"/><url a='1'/><url a=\"1\" b='2' />"
              "<url a=\"x\ty\nz w\" \r\n><loc \xC3\xA9t\xC3\xA9=\"1\""
              " \xE6\x97\xA5:x='2'>http://good/u</loc></url>"),
           "good", SM_OK, K_URLSET, URLS("http://good/u"));

    /* boundary (attribute grammar): input ends after "<url ", after an
     * attribute name, after '=', after "= ", inside an opening quote, inside
     * a value and right after the closing quote; never a read past the end
     * of the exact-size buffer (ASan) */
    EXPECT("<urlset ", "good", SM_MALFORMED, K_UNKNOWN, NONE);
    EXPECT("<urlset a", "good", SM_MALFORMED, K_UNKNOWN, NONE);
    EXPECT("<urlset a=", "good", SM_MALFORMED, K_UNKNOWN, NONE);
    EXPECT("<urlset>" OK1 "<url ", "good", SM_MALFORMED, K_URLSET, NONE);
    EXPECT("<urlset>" OK1 "<url a", "good", SM_MALFORMED, K_URLSET, NONE);
    EXPECT("<urlset>" OK1 "<url a ", "good", SM_MALFORMED, K_URLSET, NONE);
    EXPECT("<urlset>" OK1 "<url a=", "good", SM_MALFORMED, K_URLSET, NONE);
    EXPECT("<urlset>" OK1 "<url a= ", "good", SM_MALFORMED, K_URLSET, NONE);
    EXPECT("<urlset>" OK1 "<url a=\"", "good", SM_MALFORMED, K_URLSET,
           NONE);
    EXPECT("<urlset>" OK1 "<url a='x", "good", SM_MALFORMED, K_URLSET, NONE);
    EXPECT("<urlset>" OK1 "<url a=\"1\"", "good", SM_MALFORMED, K_URLSET,
           NONE);

    /* error/negative (attribute grammar): no '=', an unquoted value, a
     * missing value, an empty name, no whitespace between attributes, a
     * stray quote or '=' where a name is expected, '<' in a value */
    BAD_ATTR(" junk");
    BAD_ATTR(" a=1");
    BAD_ATTR(" a=");
    BAD_ATTR(" a= ");
    BAD_ATTR(" =\"1\"");
    BAD_ATTR(" a=\"1\"b=\"2\"");
    BAD_ATTR(" a='1'b='2'");
    BAD_ATTR(" a b=\"1\"");
    BAD_ATTR(" a==\"1\"");
    BAD_ATTR(" a=\"1\" \"b\"");
    BAD_ATTR(" 'x'");
    BAD_ATTR(" a=\"1\" =\"2\"");
    BAD_ATTR(" a=\"1\"=");
    BAD_ATTR(" a=\"1\" b");
    BAD_ATTR(" a=1/");
    BAD_ATTR(" a=\"x<y\"");

    /* end tags were already strict: WS* then '>' after the name */
    EXPECT(US(OK1 "<url><loc>http://good/y</loc junk></url>"), "good",
           SM_MALFORMED, K_URLSET, NONE);
    EXPECT(US(OK1 "<url><loc>http://good/y</loc/></url>"), "good",
           SM_MALFORMED, K_URLSET, NONE);
    EXPECT(US(OK1 "<url><lastmod>1</lastmod junk></url>"), "good",
           SM_MALFORMED, K_URLSET, NONE);
    EXPECT(US(OK1 "<url></url/>"), "good", SM_MALFORMED, K_URLSET, NONE);
    EXPECT("<urlset>" OK1 "</urlset x>", "good", SM_MALFORMED, K_URLSET, NONE);

    /* positive (name grammar): namespaced and non-ASCII element names,
     * "<loc >", "<url/>", attributes after whitespace, end tags with
     * trailing whitespace below the tracked depth */
    EXPECT(US("<url><loc >http://good/n</loc >"
              "<image:image><image:loc>http://good/i.png</image:loc>"
              "</image:image>"
              "<xhtml:link rel=\"alternate\" href=\"http://good/de/\"/>"
              "<\xC3\xA9t\xC3\xA9 a=\"1\">x</\xC3\xA9t\xC3\xA9>"
              "<\xE6\x97\xA5:x/><a><b><c d='1'>x</c ></b></a></url><url/>"),
           "good", SM_OK, K_URLSET, URLS("http://good/n"));

    /* boundary (name grammar): input ends right after "<name=" or
     * "<name\"" (start tag) and "</loc=" (end tag); no read past the end
     * of the exact-size buffer (ASan) */
    EXPECT("<urlset=", "good", SM_MALFORMED, K_UNKNOWN, NONE);
    EXPECT("<urlset\"", "good", SM_MALFORMED, K_UNKNOWN, NONE);
    EXPECT("<urlset>" OK1 "<url><loc=", "good", SM_MALFORMED, K_URLSET,
           NONE);
    EXPECT("<urlset>" OK1 "<url><loc\"", "good", SM_MALFORMED, K_URLSET,
           NONE);
    EXPECT("<urlset>" OK1 "<url><loc>http://good/x</loc=", "good",
           SM_MALFORMED, K_URLSET, NONE);

    /* error/negative (name grammar): '=' or a quote right after the name
     * of the root, of <url>, of <loc> and of an unknown element */
    BAD_NAME("=\"x\"");
    BAD_NAME("\"x\"");
    BAD_NAME("'x'");
    BAD_NAME("=1");
    BAD_NAME("'a'");
    BAD_NAME("='a' b=\"c\"");

    /* end tag "</name=\"x\">": the name now ends at '=' and "S? '>'" fails
     * on it. Inside <loc> and up to the tracked depth 3 this was refused
     * before too (the longer name did not match the open element); below
     * depth 3, where end-tag names are not compared, it used to be
     * accepted and is now refused. */
    EXPECT(US(OK1 "<url><loc>http://good/y</loc=\"x\"></url>"), "good",
           SM_MALFORMED, K_URLSET, NONE);
    EXPECT(US(OK1 "<url><loc>http://good/y</loc'x'></url>"), "good",
           SM_MALFORMED, K_URLSET, NONE);
    EXPECT(US(OK1 "<url><lastmod>1</lastmod=\"x\"></url>"), "good",
           SM_MALFORMED, K_URLSET, NONE);
    EXPECT(US(OK1 "<url></url=\"x\">"), "good", SM_MALFORMED, K_URLSET,
           NONE);
    EXPECT("<urlset>" OK1 "</urlset=\"x\">", "good", SM_MALFORMED, K_URLSET,
           NONE);
    EXPECT(US(OK1 "<url><a><b><c>x</c=\"x\"></b></a></url>"), "good",
           SM_MALFORMED, K_URLSET, NONE);
    EXPECT(US(OK1 "<url><a><b><c>x</c\"x\"></b></a></url>"), "good",
           SM_MALFORMED, K_URLSET, NONE);
}

/* ---- negative: foreign-host and byte tricks ---------------------------- */

static void
test_foreign(void)
{
    static const char *const bad[] = {
        "http://good@evil/", "http://evil@good/", "http://user:pw@good/",
        "http://good?@evil", "http://good#@evil/", "http://evil#good",
        "http://evil?good", "http://good.evil/", "http://evilgood/",
        "http://goodevil/", "http://goo/", "http://good\\@evil/",
        "http://good\\evil/", "http://[good]/", "http://[::1]/",
        "http:///x", "http://", "https://:80/", "http://good:/",
        "http://good:65536/", "http://good:123456/", "http://good:8a/",
        "http://good:-1/", "http://good:80:80/", "http://good./",
        "http://%67ood/", "ftp://good/", "//good/", "/x", "good/",
        "javascript:alert(1)", "http:/good/", "http:\\\\good/",
        "httpx://good/", "http://go od/", "http://good/a b",
        "http://good/\x01", "http://good/\x7f", "http://\tgood/",
        "http://good/&#9;x", "http://good/&#127;",
    };
    size_t                              i;
    char                                doc[256];
    int                                 n;
    static sink_t                       s;
    ngx_http_cache_turbo_sitemap_res_t  res;
    ngx_int_t                           rc;

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        n = snprintf(doc, sizeof(doc), US(U("%s") OK1), bad[i]);
        memset(&s, 0, sizeof(s));
        rc = run(doc, (size_t) n, "good", &s, &res);
        CHECK(rc == SM_OK && s.n == 1
              && strcmp(s.url[0], "http://good/ok") == 0
              && res.drop_host + res.drop_bytes + res.drop_entity == 1,
              __LINE__, bad[i]);
    }
    /* An empty allowed host keeps nothing. */
    EXPECT(US(OK1 U("http:///x")), "", SM_OK, K_URLSET, NONE);
    /* An empty <loc> is dropped. */
    EXPECT(US("<url><loc/></url><url><loc> </loc></url>" OK1), "good", SM_OK,
           K_URLSET, URLS("http://good/ok"));
}

/* ---- several allowed hosts (WS-PATH-HOST-LITERAL) ---------------------- */

#define HOST(i, lit)                                                         \
    do {                                                                     \
        hosts[i].data = (u_char *) (lit);                                    \
        hosts[i].len = sizeof(lit) - 1;                                      \
    } while (0)

static void
test_hosts(void)
{
    static const char  doc[] = US(U("http://warm/a") U("http://ALIAS:8080/b")
                                  U("https://alias/c") U("http://evil/d")
                                  U("http://alia/e") U("http://aliasx/f")
                                  U("http://xalias/g") U("http:///h"));
    static const char  only2[] = US(U("http://alias/x"));
    ngx_str_t                           hosts[3];
    static sink_t                       s;
    ngx_http_cache_turbo_sitemap_res_t  res;
    ngx_int_t                           rc;

    /* Any entry matches, case-insensitive and port ignored; an empty entry
     * never matches, not even the empty host of "http:///h"; a prefix or
     * an extension of an entry is not that entry. */
    HOST(0, "warm");
    HOST(1, "");
    HOST(2, "alias");
    memset(&s, 0, sizeof(s));
    rc = run_hosts(LIT(doc), hosts, 3, &s, &res);
    CHECK(rc == SM_OK && s.n == 3 && res.kept == 3 && res.drop_host == 5,
          __LINE__, "three hosts: kept/dropped");
    CHECK(strcmp(s.url[0], "http://warm/a") == 0
          && strcmp(s.url[1], "http://ALIAS:8080/b") == 0
          && strcmp(s.url[2], "https://alias/c") == 0, __LINE__,
          "three hosts: kept URLs");

    /* A <loc> on the second entry alone is kept. */
    HOST(1, "alias");
    memset(&s, 0, sizeof(s));
    rc = run_hosts(LIT(only2), hosts, 2, &s, &res);
    CHECK(rc == SM_OK && s.n == 1 && res.drop_host == 0, __LINE__,
          "second host kept");

    /* The first entry alone does not reach the second. */
    memset(&s, 0, sizeof(s));
    rc = run_hosts(LIT(only2), hosts, 1, &s, &res);
    CHECK(rc == SM_OK && s.n == 0 && res.drop_host == 1, __LINE__,
          "nhosts bounds the entries read");

    /* No entry, only empty entries, or a NULL single host keep nothing. */
    memset(&s, 0, sizeof(s));
    rc = run_hosts(LIT(doc), hosts, 0, &s, &res);
    CHECK(rc == SM_OK && s.n == 0 && res.drop_host == 8, __LINE__,
          "nhosts 0 keeps nothing");
    HOST(0, "");
    HOST(1, "");
    memset(&s, 0, sizeof(s));
    rc = run_hosts(LIT(doc), hosts, 2, &s, &res);
    CHECK(rc == SM_OK && s.n == 0 && res.drop_host == 8, __LINE__,
          "empty entries keep nothing");
    memset(&s, 0, sizeof(s));
    rc = run_hosts(LIT(doc), NULL, 3, &s, &res);
    CHECK(rc == SM_OK && s.n == 0, __LINE__, "NULL hosts keep nothing");
    memset(&s, 0, sizeof(s));
    rc = ngx_http_cache_turbo_sitemap_parse((const u_char *) doc,
                                            sizeof(doc) - 1, NULL, sink, &s,
                                            &res);
    CHECK(rc == SM_OK && s.n == 0 && res.drop_host == 8, __LINE__,
          "NULL single host keeps nothing");
}

int
main(void)
{
    test_positive();
    test_handler_control();
    test_url_cap();
    test_entry_cap();
    test_input_cap();
    test_dtd();
    test_references();
    test_truncation();
    test_malformed();
    test_start_tag();
    test_foreign();
    test_hosts();
    if (failures) {
        (void) fprintf(stderr, "test_sitemap: %d of %d checks FAILED\n",
                       failures, checks);
        return 1;
    }
    (void) printf("test_sitemap: %d checks passed\n", checks);
    return 0;
}
