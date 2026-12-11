/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Unit tests for the shipped gzip sitemap helper
 * ngx_http_cache_turbo_sitemap_gunzip (WS-GZIP). The helper is sliced
 * verbatim from src/ngx_http_cache_turbo_sitemap_gz.c into
 * ci/fuzz/generated_sitemap_gz.inc by extract_sitemap.sh, the extractor
 * likewise into generated_sitemap.inc, and the codes and caps come from the
 * shipped header, so this exercises production code. Inputs are built at run
 * time with zlib. Every input and every output buffer is an exact-size heap
 * block (output = cap + 1 bytes), so ASan (make check-sitemap) flags any
 * overrun, and leak detection proves inflateEnd() ran on every path.
 *
 * Groups: positive (plain member, every header flag), boundary (exact cap,
 * cap + 1, the real 10 MiB cap, the input cap), bombs (the output stops one
 * byte over the cap), error (every truncation, bad CRC, bad ISIZE, trailing
 * bytes, a second member, a bad method, zlib-format and plain bodies) and
 * the is_gzip magic check.
 */

#include "../../fuzz/ngx_shim_sitemap.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define NGX_ZLIB 1

#include "../../fuzz/generated_sitemap_gz.inc"
#include "../../fuzz/generated_sitemap.inc"

#define MAX_INPUT    NGX_HTTP_CACHE_TURBO_SITEMAP_MAX_INPUT

#define SM_OK         NGX_HTTP_CACHE_TURBO_SITEMAP_OK
#define SM_TOO_LARGE  NGX_HTTP_CACHE_TURBO_SITEMAP_TOO_LARGE
#define SM_GZ_LARGE   NGX_HTTP_CACHE_TURBO_SITEMAP_GZ_TOO_LARGE
#define SM_GZ_BAD     NGX_HTTP_CACHE_TURBO_SITEMAP_GZ_BAD

static int failures = 0;
static int checks = 0;

#define CHECK(cond, msg)                                                     \
    do {                                                                     \
        checks++;                                                            \
        if (!(cond)) {                                                       \
            failures++;                                                      \
            (void) fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__,   \
                           (msg));                                           \
        }                                                                    \
    } while (0)

typedef struct {
    u_char  *p;
    size_t   n;
} buf_t;

static void *
xmalloc(size_t n)
{
    void  *p = malloc(n ? n : 1);

    if (p == NULL) {
        abort();
    }
    return p;
}

/* A complete gzip member (zlib, windowBits 31) of src, in an exact block. */
static buf_t
gz_make(const u_char *src, size_t len)
{
    z_stream  z;
    buf_t     b;
    size_t    bound;

    memset(&z, 0, sizeof(z));
    if (deflateInit2(&z, 6, Z_DEFLATED, 31, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        abort();
    }
    bound = deflateBound(&z, (uLong) len) + 64;
    b.p = xmalloc(bound);
    z.next_in = (Bytef *) src;
    z.avail_in = (uInt) len;
    z.next_out = b.p;
    z.avail_out = (uInt) bound;
    if (deflate(&z, Z_FINISH) != Z_STREAM_END) {
        abort();
    }
    b.n = z.total_out;
    (void) deflateEnd(&z);
    /* exact-size block */
    b.p = realloc(b.p, b.n ? b.n : 1);
    if (b.p == NULL) {
        abort();
    }
    return b;
}

/* A member with a hand-built header: flags is the FLG byte; the optional
 * fields are added in RFC 1952 order. */
static buf_t
gz_make_flags(const u_char *src, size_t len, unsigned flags)
{
    static const u_char  hdr[10] = {
        0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3
    };
    z_stream  z;
    u_char   *raw, *out;
    size_t    bound, rawn, n = 0;
    uLong     crc;
    buf_t     b;

    memset(&z, 0, sizeof(z));
    if (deflateInit2(&z, 6, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        abort();
    }
    bound = deflateBound(&z, (uLong) len) + 64;
    raw = xmalloc(bound);
    z.next_in = (Bytef *) src;
    z.avail_in = (uInt) len;
    z.next_out = raw;
    z.avail_out = (uInt) bound;
    if (deflate(&z, Z_FINISH) != Z_STREAM_END) {
        abort();
    }
    rawn = z.total_out;
    (void) deflateEnd(&z);

    out = xmalloc(10 + 2 + 5 + 6 + 8 + 2 + rawn + 8);
    memcpy(out, hdr, 10);
    out[3] = (u_char) flags;
    n = 10;
    if (flags & 4) {                          /* FEXTRA: 5 bytes */
        out[n++] = 5;
        out[n++] = 0;
        memcpy(out + n, "ab\001\000x", 5);
        n += 5;
    }
    if (flags & 8) {                          /* FNAME */
        memcpy(out + n, "map.xml", 8);
        n += 8;
    }
    if (flags & 16) {                         /* FCOMMENT */
        memcpy(out + n, "note", 5);
        n += 5;
    }
    if (flags & 2) {                          /* FHCRC: low 16 bits */
        crc = crc32(crc32(0L, Z_NULL, 0), out, (uInt) n);
        out[n++] = (u_char) (crc & 0xff);
        out[n++] = (u_char) ((crc >> 8) & 0xff);
    }
    memcpy(out + n, raw, rawn);
    n += rawn;
    free(raw);
    crc = crc32(crc32(0L, Z_NULL, 0), src, (uInt) len);
    out[n++] = (u_char) (crc & 0xff);
    out[n++] = (u_char) ((crc >> 8) & 0xff);
    out[n++] = (u_char) ((crc >> 16) & 0xff);
    out[n++] = (u_char) ((crc >> 24) & 0xff);
    out[n++] = (u_char) (len & 0xff);
    out[n++] = (u_char) ((len >> 8) & 0xff);
    out[n++] = (u_char) ((len >> 16) & 0xff);
    out[n++] = (u_char) ((len >> 24) & 0xff);

    b.p = realloc(out, n);
    if (b.p == NULL) {
        abort();
    }
    b.n = n;
    return b;
}

/* Run the helper on an exact-size copy of in[0..len), output cap + 1 bytes. */
static ngx_int_t
run(const u_char *in, size_t len, size_t cap, size_t *out_len,
    const char **why, u_char **outp)
{
    u_char     *src = xmalloc(len);
    u_char     *out = xmalloc(cap + 1);
    ngx_int_t   rc;

    if (len) {
        memcpy(src, in, len);
    }
    rc = ngx_http_cache_turbo_sitemap_gunzip(src, len, out, cap, out_len, why);
    free(src);
    if (outp != NULL) {
        *outp = out;
    } else {
        free(out);
    }
    return rc;
}

/* Expect rc and (when want_why != NULL) the exact reason. */
static void
expect(const char *name, const u_char *in, size_t len, size_t cap,
    ngx_int_t rc_want, const char *want_why)
{
    size_t       out_len = 77;
    const char  *why = "unset";
    ngx_int_t    rc;
    char         msg[160];

    rc = run(in, len, cap, &out_len, &why, NULL);
    (void) snprintf(msg, sizeof(msg), "%s: rc %ld want %ld", name, (long) rc,
                    (long) rc_want);
    CHECK(rc == rc_want, msg);
    if (want_why != NULL) {
        (void) snprintf(msg, sizeof(msg), "%s: why '%s' want '%s'", name,
                        why ? why : "(null)", want_why);
        CHECK(why != NULL && strcmp(why, want_why) == 0, msg);
    }
    if (rc != SM_OK) {
        (void) snprintf(msg, sizeof(msg), "%s: refusal has no reason", name);
        CHECK(why != NULL, msg);
    }
}

static const char urlset[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<urlset><url><loc>http://example.com/p/1</loc></url>"
    "<url><loc>http://example.com/p/2</loc></url></urlset>\n";

typedef struct {
    size_t  n;
    char    last[64];
} sink_t;

static ngx_int_t
sink(void *ctx, const u_char *url, size_t len)
{
    sink_t  *s = ctx;

    s->n++;
    if (len < sizeof(s->last)) {
        memcpy(s->last, url, len);
        s->last[len] = '\0';
    }
    return NGX_OK;
}

static void
test_positive(void)
{
    buf_t                               g;
    u_char                             *out;
    size_t                              out_len = 0, n = sizeof(urlset) - 1;
    const char                         *why = NULL;
    ngx_int_t                           rc;
    sink_t                              s;
    ngx_str_t                           host;
    ngx_http_cache_turbo_sitemap_res_t  res;
    unsigned                            f;
    static const unsigned               flagsets[] = {
        2, 4, 8, 16, 2 | 4, 4 | 8 | 16, 2 | 4 | 8 | 16
    };
    size_t                              i;
    char                                msg[64];

    g = gz_make((const u_char *) urlset, n);
    rc = run(g.p, g.n, MAX_INPUT, &out_len, &why, &out);
    CHECK(rc == SM_OK, "valid urlset: rc OK");
    CHECK(out_len == n && memcmp(out, urlset, n) == 0,
          "valid urlset: bytes equal the source");

    memset(&s, 0, sizeof(s));
    host.data = (u_char *) "example.com";
    host.len = sizeof("example.com") - 1;
    rc = ngx_http_cache_turbo_sitemap_parse(out, out_len, &host, sink, &s,
                                            &res);
    CHECK(rc == SM_OK && s.n == 2 && res.kept == 2
          && strcmp(s.last, "http://example.com/p/2") == 0,
          "valid urlset: the inflated body parses to its two URLs");
    free(out);
    free(g.p);

    for (i = 0; i < sizeof(flagsets) / sizeof(flagsets[0]); i++) {
        f = flagsets[i];
        g = gz_make_flags((const u_char *) urlset, n, f);
        out_len = 0;
        rc = run(g.p, g.n, MAX_INPUT, &out_len, &why, &out);
        (void) snprintf(msg, sizeof(msg), "header flags 0x%02x", f);
        CHECK(rc == SM_OK && out_len == n && memcmp(out, urlset, n) == 0,
              msg);
        free(out);
        free(g.p);
    }
}

static void
test_cap(void)
{
    u_char    *src, *out;
    buf_t      g;
    size_t     out_len;
    const char *why;
    ngx_int_t  rc;
    size_t     i;

    /* exact cap: OK, out_len == cap; cap + 1: GZ_TOO_LARGE */
    src = xmalloc(1001);
    memset(src, ' ', 1001);
    g = gz_make(src, 1000);
    rc = run(g.p, g.n, 1000, &out_len, &why, &out);
    CHECK(rc == SM_OK && out_len == 1000, "exact cap: OK, out_len == cap");
    free(out);
    free(g.p);

    g = gz_make(src, 1001);
    rc = run(g.p, g.n, 1000, &out_len, &why, &out);
    CHECK(rc == SM_GZ_LARGE && out_len == 1001
          && strcmp(why, "decompressed size over the cap") == 0,
          "cap + 1: GZ_TOO_LARGE through the stream-end branch");
    free(out);
    free(g.p);
    free(src);

    /* bomb: 100 * cap with cap 4096 stops at the first byte over the cap */
    src = xmalloc(409600);
    memset(src, ' ', 409600);
    g = gz_make(src, 409600);
    rc = run(g.p, g.n, 4096, &out_len, &why, &out);
    CHECK(rc == SM_GZ_LARGE && out_len == 4097
          && strcmp(why, "decompressed size over the cap") == 0,
          "bomb 100 x cap: GZ_TOO_LARGE, out_len == cap + 1");
    for (i = 0; i < 4097; i++) {
        if (out[i] != ' ') {
            break;
        }
    }
    CHECK(i == 4097, "bomb 100 x cap: the first cap + 1 bytes were written");
    free(out);
    free(g.p);
    free(src);

    /* real cap: 12 MiB of spaces against SITEMAP_MAX_INPUT */
    src = xmalloc(12u * 1024 * 1024);
    memset(src, ' ', 12u * 1024 * 1024);
    g = gz_make(src, 12u * 1024 * 1024);
    CHECK(g.n < 64 * 1024, "real-cap bomb: the gzip body is small");
    rc = run(g.p, g.n, MAX_INPUT, &out_len, &why, &out);
    CHECK(rc == SM_GZ_LARGE && out_len == MAX_INPUT + 1,
          "real-cap bomb: GZ_TOO_LARGE, out_len == MAX_INPUT + 1");
    free(out);
    free(g.p);

    /* exactly MAX_INPUT inflated is OK, one more byte is refused */
    g = gz_make(src, MAX_INPUT);
    rc = run(g.p, g.n, MAX_INPUT, &out_len, &why, &out);
    CHECK(rc == SM_OK && out_len == MAX_INPUT, "exactly MAX_INPUT: OK");
    free(out);
    free(g.p);
    g = gz_make(src, MAX_INPUT + 1);
    rc = run(g.p, g.n, MAX_INPUT, &out_len, &why, &out);
    CHECK(rc == SM_GZ_LARGE && out_len == MAX_INPUT + 1,
          "MAX_INPUT + 1: GZ_TOO_LARGE");
    free(out);
    free(g.p);
    free(src);

    /* an input over the compressed cap is refused before zlib runs */
    src = xmalloc(MAX_INPUT + 1);
    memset(src, 0, MAX_INPUT + 1);
    src[0] = 0x1f;
    src[1] = 0x8b;
    expect("input over the cap", src, MAX_INPUT + 1, 16, SM_TOO_LARGE,
           "input over the size cap");
    free(src);
}

static void
test_truncated(void)
{
    buf_t   g;
    size_t  i;
    char    name[96];

    g = gz_make((const u_char *) urlset, sizeof(urlset) - 1);
    for (i = 0; i < g.n; i++) {
        (void) snprintf(name, sizeof(name), "prefix %lu of %lu",
                        (unsigned long) i, (unsigned long) g.n);
        expect(name, g.p, i, 4096, SM_GZ_BAD, "truncated gzip stream");
    }
    free(g.p);

    g = gz_make_flags((const u_char *) urlset, sizeof(urlset) - 1,
                      2 | 4 | 8 | 16);
    for (i = 0; i < g.n; i++) {
        (void) snprintf(name, sizeof(name), "flags prefix %lu of %lu",
                        (unsigned long) i, (unsigned long) g.n);
        expect(name, g.p, i, 4096, SM_GZ_BAD, "truncated gzip stream");
    }
    free(g.p);
}

static void
test_corrupt(void)
{
    buf_t       g, g2, both;
    u_char     *p;
    size_t      n = sizeof(urlset) - 1;
    static const u_char  zlibfmt[] = { 0x78, 0x9c, 0x03, 0x00, 0x00, 0x00,
                                       0x00, 0x01 };
    static const u_char  plain[] = "<urlset></urlset>";

    /* bad CRC (len - 8) and bad ISIZE (len - 4) */
    g = gz_make((const u_char *) urlset, n);
    g.p[g.n - 8] ^= 0xff;
    expect("bad CRC", g.p, g.n, 4096, SM_GZ_BAD, "incorrect data check");
    g.p[g.n - 8] ^= 0xff;
    g.p[g.n - 4] ^= 0xff;
    expect("bad ISIZE", g.p, g.n, 4096, SM_GZ_BAD, "incorrect length check");
    g.p[g.n - 4] ^= 0xff;
    expect("restored member", g.p, g.n, 4096, SM_OK, NULL);

    /* unknown compression method (CM byte) */
    g.p[2] = 7;
    expect("CM 7", g.p, g.n, 4096, SM_GZ_BAD, "unknown compression method");
    g.p[2] = 8;
    free(g.p);

    /* bytes after the member: 'x', eight zero bytes, a second member */
    g = gz_make((const u_char *) urlset, n);
    p = xmalloc(g.n + 8);
    memcpy(p, g.p, g.n);
    p[g.n] = 'x';
    expect("trailing x", p, g.n + 1, 4096, SM_GZ_BAD,
           "trailing data after the gzip member");
    memset(p + g.n, 0, 8);
    expect("trailing zero padding", p, g.n + 8, 4096, SM_GZ_BAD,
           "trailing data after the gzip member");
    free(p);

    g2 = gz_make((const u_char *) urlset, n);
    both.n = g.n + g2.n;
    both.p = xmalloc(both.n);
    memcpy(both.p, g.p, g.n);
    memcpy(both.p + g.n, g2.p, g2.n);
    expect("second member", both.p, both.n, 4096, SM_GZ_BAD,
           "trailing data after the gzip member");
    free(both.p);
    free(g2.p);
    free(g.p);

    /* not gzip: a zlib-format body and a plain XML body */
    expect("zlib format", zlibfmt, sizeof(zlibfmt), 4096, SM_GZ_BAD,
           "incorrect header check");
    expect("plain xml", plain, sizeof(plain) - 1, 4096, SM_GZ_BAD,
           "incorrect header check");
    expect("empty input", plain, 0, 4096, SM_GZ_BAD, "truncated gzip stream");
}

static int
gzip_magic(const char *s, size_t n)
{
    u_char  *b = xmalloc(n);
    int      r;

    if (n) {
        memcpy(b, s, n);
    }
    r = ngx_http_cache_turbo_sitemap_is_gzip(b, n) ? 1 : 0;
    free(b);
    return r;
}

static void
test_is_gzip(void)
{
    CHECK(!gzip_magic("", 0), "is_gzip: empty");
    CHECK(!gzip_magic("\x1f", 1), "is_gzip: one byte");
    CHECK(gzip_magic("\x1f\x8b", 2), "is_gzip: the magic alone");
    CHECK(gzip_magic("\x1f\x8b\x08", 3), "is_gzip: magic and more");
    CHECK(!gzip_magic("\x1f\x8c", 2), "is_gzip: 1f 8c");
    CHECK(!gzip_magic("\x8b\x1f", 2), "is_gzip: swapped");
    CHECK(!gzip_magic("<u", 2), "is_gzip: xml");
}

int
main(void)
{
    test_positive();
    test_cap();
    test_truncated();
    test_corrupt();
    test_is_gzip();
    if (failures) {
        (void) fprintf(stderr, "test_sitemap_gz: %d of %d checks FAILED\n",
                       failures, checks);
        return 1;
    }
    (void) printf("test_sitemap_gz: %d checks passed\n", checks);
    return 0;
}
