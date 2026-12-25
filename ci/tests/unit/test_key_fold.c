/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * S231-PERF-KEYFOLD: the old ngx_http_cache_turbo_key_fold_cookie() reallocated
 * and copied the WHOLE growing key on every folded cookie (ngx_pnalloc sized
 * ctx->cache_key.len + entry, then ngx_cpymem the entire existing prefix back
 * in) -- O(n^2) in the number of folded key cookies. It was replaced by a
 * two-pass fold: queue every matched cookie (ngx_http_cache_turbo_key_cookie_
 * queue, no copy), size all of them (ngx_http_cache_turbo_key_fold_size),
 * allocate ONE buffer for the base key plus every entry, then append
 * (ngx_http_cache_turbo_key_fold_append) in order
 * (ngx_http_cache_turbo_key_fold_all).
 *
 * Because ctx->cache_key is the input to the cache-key digest (SEC-2), a
 * behaviour change here is not just a perf regression -- it silently
 * invalidates every stored entry (same request, different key, guaranteed
 * miss) or worse, collides two different requests onto the same key. This
 * test asserts BYTE-IDENTITY against the pre-change byte-framing contract
 * (0x1f tag + 4B name-len + 4B val-len + name + value, little-endian, using
 * NGX_HTTP_CACHE_TURBO_KEY_COOKIE_OVERSIZE=0xffffffffu for an over-256-byte
 * value), computed independently in this test and fed through the REAL
 * EVP/SHA-256 digest -- so a fold_all that reorders, mis-sizes, or drops a
 * byte relative to the OLD per-cookie fold produces a different digest and
 * this test goes red.
 *
 * Functions under test are sliced VERBATIM out of src/ by
 * extract_key_fold.sh, not mirrored, so drift between this test and shipped
 * code cannot pass unnoticed.
 */

#include "ngx_shim_key_fold.h"

#include "generated_key_fold.inc"

#include <stdio.h>
#include <string.h>

static int failures = 0;
static int checks   = 0;

#define CHECK(cond, msg)                                                     \
    do {                                                                     \
        checks++;                                                            \
        if (!(cond)) {                                                       \
            failures++;                                                      \
            (void) fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                    \
    } while (0)

/* Independently compute the expected key bytes for a base key plus a list of
 * (name, value) pairs, using the SAME byte-framing contract the production
 * fold uses (0x1f tag, 4B little-endian name-len, 4B little-endian val-len,
 * name, value; over-256-byte values collapse to vfield ==
 * NGX_HTTP_CACHE_TURBO_KEY_COOKIE_OVERSIZE with zero value bytes). Written
 * independently of ngx_http_cache_turbo_key_fold_append so it is not just
 * calling the function under test on itself. */
static size_t
expected_key(const ngx_str_t *base, const ngx_str_t *names,
    const ngx_str_t *vals, size_t n, u_char *out)
{
    size_t    i, vlen;
    uint32_t  vfield;
    u_char   *p = out;

    memcpy(p, base->data, base->len);
    p += base->len;

    for (i = 0; i < n; i++) {
        if (vals[i].len > NGX_HTTP_CACHE_TURBO_KEY_COOKIE_MAX) {
            vlen = 0;
            vfield = NGX_HTTP_CACHE_TURBO_KEY_COOKIE_OVERSIZE;
        } else {
            vlen = vals[i].len;
            vfield = (uint32_t) vals[i].len;
        }

        *p++ = 0x1f;
        p[0] = (u_char) (names[i].len & 0xff);
        p[1] = (u_char) ((names[i].len >> 8) & 0xff);
        p[2] = (u_char) ((names[i].len >> 16) & 0xff);
        p[3] = (u_char) ((names[i].len >> 24) & 0xff);
        p += 4;
        p[0] = (u_char) (vfield & 0xff);
        p[1] = (u_char) ((vfield >> 8) & 0xff);
        p[2] = (u_char) ((vfield >> 16) & 0xff);
        p[3] = (u_char) ((vfield >> 24) & 0xff);
        p += 4;
        memcpy(p, names[i].data, names[i].len);
        p += names[i].len;
        if (vlen) {
            memcpy(p, vals[i].data, vlen);
            p += vlen;
        }
    }

    return (size_t) (p - out);
}

static ngx_str_t
S(const char *s)
{
    ngx_str_t  r;
    r.data = (u_char *) s;
    r.len = strlen(s);
    return r;
}

/* Drive ctx->cache_key through the REAL queue + fold_all path for `n` (name,
 * value) pairs on top of `base`, and return the resulting digest. */
static void
run_fold_ex(ngx_str_t *base, ngx_str_t *names, ngx_str_t *vals, size_t n,
    u_char digest_out[32], ngx_str_t *key_out)
{
    ngx_http_cache_turbo_ctx_t  ctx;
    ngx_array_t                 slots;
    size_t                      i;

    memset(&ctx, 0, sizeof(ctx));
    ctx.cache_key = *base;

    CHECK(ngx_array_init(&slots, ngx_shim_request.pool, 4,
                          sizeof(ngx_http_cache_turbo_key_cookie_slot_t))
              == NGX_OK,
          "array_init should succeed");

    for (i = 0; i < n; i++) {
        CHECK(ngx_http_cache_turbo_key_cookie_queue(&slots, &names[i],
                                                     &vals[i]) == NGX_OK,
              "queue should succeed");
    }

    CHECK(ngx_http_cache_turbo_key_fold_all(&ngx_shim_request, &ctx, &slots)
              == NGX_OK,
          "fold_all should succeed");

    CHECK(ngx_http_cache_turbo_digest(ctx.cache_key.data, ctx.cache_key.len,
                                       digest_out) == NGX_OK,
          "digest should succeed");

    if (key_out) {
        *key_out = ctx.cache_key;
    }
}

static void
run_fold(ngx_str_t *base, ngx_str_t *names, ngx_str_t *vals, size_t n,
    u_char digest_out[32])
{
    run_fold_ex(base, names, vals, n, digest_out, NULL);
}

/* --- case 1: multi-part key, all in-range values ------------------------- */
static void
test_multi_part_key(void)
{
    ngx_str_t  base = S("example.test/path?q=1");
    ngx_str_t  names[3] = { S("X-Magento-Vary"), S("theme"), S("lang") };
    ngx_str_t  vals[3]  = { S("abc123"), S("dark"), S("en") };
    u_char     got[32], want[32];
    u_char     expect_buf[1024];
    size_t     expect_len;

    run_fold(&base, names, vals, 3, got);

    expect_len = expected_key(&base, names, vals, 3, expect_buf);
    CHECK(ngx_http_cache_turbo_digest(expect_buf, expect_len, want) == NGX_OK,
          "expected digest should succeed");

    CHECK(memcmp(got, want, 32) == 0,
          "multi-part key digest must match the pinned byte-framing");
}

/* --- case 2: an EMPTY-value part (present cookie, zero-length value) ----- */
static void
test_empty_part(void)
{
    ngx_str_t  base = S("example.test/path");
    ngx_str_t  names[2] = { S("sw-cache-hash"), S("empty-cookie") };
    ngx_str_t  vals[2]  = { S("deadbeef"), S("") };
    u_char     got[32], want[32];
    u_char     expect_buf[1024];
    size_t     expect_len;

    run_fold(&base, names, vals, 2, got);

    expect_len = expected_key(&base, names, vals, 2, expect_buf);
    CHECK(ngx_http_cache_turbo_digest(expect_buf, expect_len, want) == NGX_OK,
          "expected digest should succeed");

    CHECK(memcmp(got, want, 32) == 0,
          "empty-part key digest must match the pinned byte-framing");

    /* And an empty value must be distinguishable from an absent cookie
     * (no fold at all) -- the whole point of the length-prefixed framing. */
    {
        u_char  no_fold[32];
        CHECK(ngx_http_cache_turbo_digest(base.data, base.len, no_fold)
                  == NGX_OK,
              "no-fold digest should succeed");
        CHECK(memcmp(got, no_fold, 32) != 0,
              "an empty-value cookie must NOT collide with no cookie at all");
    }
}

/* --- case 3: oversize value collapses to the OVERSIZE bucket, dropping the
 * value bytes but keeping the name -- pin this too, since it is a distinct
 * length field (0xffffffff) from every real length. */
static void
test_oversize_part(void)
{
    ngx_str_t   base = S("example.test/");
    ngx_str_t   name = S("bb_lastvisit");
    static char big[NGX_HTTP_CACHE_TURBO_KEY_COOKIE_MAX + 1 + 1];
    ngx_str_t   val;
    u_char      got[32], want[32];
    u_char      expect_buf[1024];
    size_t      expect_len;
    size_t      i;

    for (i = 0; i < sizeof(big) - 1; i++) {
        big[i] = 'a';
    }
    big[sizeof(big) - 1] = '\0';
    val = S(big);
    CHECK(val.len == NGX_HTTP_CACHE_TURBO_KEY_COOKIE_MAX + 1,
          "fixture value must exceed the oversize threshold by exactly one byte");

    run_fold(&base, &name, &val, 1, got);

    expect_len = expected_key(&base, &name, &val, 1, expect_buf);
    CHECK(ngx_http_cache_turbo_digest(expect_buf, expect_len, want) == NGX_OK,
          "expected digest should succeed");

    CHECK(memcmp(got, want, 32) == 0,
          "oversize-part key digest must match the pinned OVERSIZE framing");

    CHECK(ngx_shim_last_log[0] != '\0',
          "an oversize value must be logged");
}

/* --- case 4: fold order matters -- two cookies folded in reverse order must
 * NOT collide (the framing is order-dependent, matching config/iteration
 * order, which the old per-cookie append preserved and fold_all must too). */
static void
test_order_matters(void)
{
    ngx_str_t  base = S("example.test/");
    ngx_str_t  names[2]   = { S("a"), S("b") };
    ngx_str_t  vals[2]    = { S("1"), S("2") };
    ngx_str_t  rev_names[2] = { S("b"), S("a") };
    ngx_str_t  rev_vals[2]  = { S("2"), S("1") };
    u_char     fwd[32], rev[32];

    run_fold(&base, names, vals, 2, fwd);
    run_fold(&base, rev_names, rev_vals, 2, rev);

    CHECK(memcmp(fwd, rev, 32) != 0,
          "folding cookies in a different order must produce a different key");
}

/* --- case 5: zero queued cookies leaves the key untouched (base key alone),
 * matching the "absent cookie -> anonymous entry" contract. */
static void
test_zero_cookies_unchanged(void)
{
    ngx_http_cache_turbo_ctx_t  ctx;
    ngx_array_t                 slots;
    ngx_str_t                   base = S("example.test/anon");
    u_char                       before_digest[32], after_digest[32];

    memset(&ctx, 0, sizeof(ctx));
    ctx.cache_key = base;

    CHECK(ngx_http_cache_turbo_digest(base.data, base.len, before_digest)
              == NGX_OK, "base digest should succeed");

    CHECK(ngx_array_init(&slots, ngx_shim_request.pool, 4,
                          sizeof(ngx_http_cache_turbo_key_cookie_slot_t))
              == NGX_OK,
          "array_init should succeed");

    CHECK(ngx_http_cache_turbo_key_fold_all(&ngx_shim_request, &ctx, &slots)
              == NGX_OK,
          "fold_all with zero slots should succeed");

    CHECK(ctx.cache_key.len == base.len && ctx.cache_key.data == base.data,
          "fold_all with zero slots must leave cache_key untouched");

    CHECK(ngx_http_cache_turbo_digest(ctx.cache_key.data, ctx.cache_key.len,
                                       after_digest) == NGX_OK,
          "post-fold digest should succeed");

    CHECK(memcmp(before_digest, after_digest, 32) == 0,
          "zero folded cookies must not change the digest");
}

static void
test_name_length_width(void)
{
    ngx_array_t  slots;
    ngx_str_t    name = S("x"), value = S("v");

    CHECK(ngx_array_init(&slots, ngx_shim_request.pool, 4,
                         sizeof(ngx_http_cache_turbo_key_cookie_slot_t)) == NGX_OK,
          "width test array init");
    name.len = UINT32_MAX;
    CHECK(ngx_http_cache_turbo_key_cookie_queue(&slots, &name, &value) == NGX_OK,
          "largest representable name length is accepted");
#if SIZE_MAX > UINT32_MAX
    name.len = (size_t) UINT32_MAX + 1;
    CHECK(ngx_http_cache_turbo_key_cookie_queue(&slots, &name, &value) == NGX_ERROR,
          "unrepresentable name length is rejected");
    CHECK(slots.nelts == 1, "rejected name does not alter the queue");
#endif
}

/* --- key escape ---------------------------------------------------------- */

/* A key without the framing byte, and the two $cache_turbo_normalized_args
 * buckets, must come back as the same bytes at the same address: a changed
 * digest would drop stored entries. */
static void
test_escape_unchanged(void)
{
    /* Arrays, not pointers to literals: clang-tidy cannot follow the two-pass
     * escape into a literal and reports a read past its end. */
    static const char  plain[][48] = {
        "",
        "example.test/path?q=1",
        "example.test/p\x1f" "ae=gzip",
        "example.test/p\x1f" "dev=mobile",
        "example.test/p\x1f" "ae=br\x1f" "dev=desktop",
    };
    ngx_str_t  key;
    size_t     i, used;

    for (i = 0; i < sizeof(plain) / sizeof(plain[0]); i++) {
        key = S(plain[i]);
        used = ngx_shim_request_pool.used;

        CHECK(ngx_http_cache_turbo_key_escape(&ngx_shim_request_pool, &key)
                  == NGX_OK,
              "escape should succeed");
        CHECK(key.data == (u_char *) plain[i] && key.len == strlen(plain[i]),
              "a key needing no escape must keep its pointer and length");
        CHECK(ngx_shim_request_pool.used == used,
              "a key needing no escape must not allocate");
    }
}

/* A failed allocation is an error and the key stays as it was. */
static void
test_escape_alloc_failure(void)
{
    static const char  text[] = "example.test/p\x1f" "gen=0";
    ngx_str_t          key = S(text);
    ngx_int_t          rc;

    ngx_shim_pnalloc_fail = 1;
    rc = ngx_http_cache_turbo_key_escape(&ngx_shim_request_pool, &key);
    ngx_shim_pnalloc_fail = 0;

    CHECK(rc == NGX_ERROR, "a failed allocation must be an error");
    CHECK(key.data == (u_char *) text && key.len == sizeof(text) - 1,
          "a failed escape must leave the key as it was");
}

/* An escaped key gets the NUL "esc=" mark, so it is not the raw text an older
 * build stored: literal old text in, literal new text out. */
static void
test_escape_literal(void)
{
    static const char  old[] = "h/a\x1f" "b\x1f" "gen=0";
    static const char  want[] = "\0esc=h/a\x1f\x1f\x1f\x1f\x1f" "b"
                                "\x1f\x1f\x1f\x1f\x1f" "gen=0";
    ngx_str_t          key = S(old);

    ngx_shim_request_pool.used = 0;
    CHECK(ngx_http_cache_turbo_key_escape(&ngx_shim_request_pool, &key)
              == NGX_OK,
          "escape should succeed");
    CHECK(key.len == sizeof(want) - 1 && memcmp(key.data, want, key.len) == 0,
          "an escaped key is the mark and each 0x1f five times");
}

/* --- key of the page shown after a refusal ------------------------------ */
static ngx_int_t
refused_rc(ngx_str_t *key, const char *location, ngx_str_t uri, ngx_str_t args)
{
    ngx_http_core_loc_conf_t  clcf;
    ngx_int_t                 rc;

    clcf.name = S(location);
    ngx_shim_request.core_conf = &clcf;
    ngx_shim_request.uri = uri;
    ngx_shim_request.args = args;

    rc = ngx_http_cache_turbo_key_refused(&ngx_shim_request, key);

    ngx_shim_request.core_conf = NULL;
    return rc;
}

static void
run_refused(ngx_str_t *key, const char *location, ngx_str_t uri,
    ngx_str_t args)
{
    CHECK(refused_rc(key, location, uri, args) == NGX_OK,
          "key_refused should succeed");
}

/* The exact bytes, and the three parts cannot run into each other. */
static void
test_refused_key(void)
{
    static const char  want[] = "host/page\x1f" "err=/login\0/l\0q=1\0";
    static const struct { const char *location, *uri, *args; }  part[] = {
        { "/l", "/a", "" },
        { "/l/a", "", "" },
        { "/l", "", "/a" },
        { "", "/l/a", "" },
    };
    ngx_str_t  key[4], one = S("host/page"), empty = { 0, NULL };
    size_t     i, j;

    ngx_shim_request_pool.used = 0;
    run_refused(&one, "/login", S("/l"), S("q=1"));
    CHECK(one.len == sizeof(want) - 1 && memcmp(one.data, want, one.len) == 0,
          "refused key is key, tag, location, URI and arguments");

    one = empty;
    run_refused(&one, "", empty, empty);
    CHECK(one.len == 8 && memcmp(one.data, "\x1f" "err=\0\0\0", 8) == 0,
          "empty parts and an empty key are accepted");

    for (i = 0; i < 4; i++) {
        key[i] = S("k");
        run_refused(&key[i], part[i].location, S(part[i].uri), S(part[i].args));
        for (j = 0; j < i; j++) {
            CHECK(key[i].len != key[j].len
                  || memcmp(key[i].data, key[j].data, key[i].len) != 0,
                  "bytes moved between the parts must give another key");
        }
    }
}

/* Each allocation in turn: an error, and the key stays as it was. The 0x1f in
 * the URI makes the escape allocate too. */
static void
test_refused_alloc_failure(void)
{
    ngx_str_t  key;
    ngx_int_t  rc;
    int        n;

    for (n = 0; n < 3; n++) {
        ngx_shim_request_pool.used = 0;
        key = S("host/page");

        ngx_shim_pnalloc_skip = n;
        ngx_shim_pnalloc_fail = 1;
        rc = refused_rc(&key, "/l", S("/a\x1f" "b"), S(""));
        ngx_shim_pnalloc_fail = 0;

        CHECK(rc == NGX_ERROR, "a failed allocation must be an error");
        CHECK(key.len == 9 && memcmp(key.data, "host/page", 9) == 0,
              "a failed refused key must leave the key as it was");
    }

    ngx_shim_pnalloc_skip = 0;
}

/* Enumerate key texts built from the bytes that could be read as framing, and
 * every form each one is hashed in. No two may be the same byte string. */
#define ENUM_DEPTH      4
#define ENUM_TOKENS     9
#define ENUM_FORMS      9
#define ENUM_TEXTS      (1 + 9 + 81 + 729 + 6561)
#define ENUM_TEXT_MAX   (ENUM_DEPTH * 39)

/* 31 bytes: the fold's name length is then itself the framing byte. */
#define ENUM_NAME       "abcdefghijklmnopqrstuvwxyzABCDE"

/* A fold of ENUM_NAME with an empty value, minus its leading 0x1f tag. */
static const char  enum_fold_body[] = "\x1f\0\0\0" "\0\0\0\0" ENUM_NAME;

typedef struct {
    size_t   len;
    u_char  *data;
    size_t   text;
    int      form;
} enum_out_t;

static const char  *enum_form_name[ENUM_FORMS] =
    { "bare", "marker", "index", "gen", "fold", "fold+gen",
      "refused", "refused uri", "refused+fold" };

static u_char  enum_text[ENUM_TEXTS][ENUM_TEXT_MAX];
static size_t  enum_text_len[ENUM_TEXTS];

static int
enum_cmp(const void *a, const void *b)
{
    const enum_out_t  *x = a, *y = b;

    if (x->len != y->len) {
        return x->len < y->len ? -1 : 1;
    }

    return x->len ? memcmp(x->data, y->data, x->len) : 0;
}

static void
enum_print(const char *label, const u_char *p, size_t len)
{
    size_t  i;

    (void) fprintf(stderr, "  %s (%zu):", label, len);
    for (i = 0; i < len; i++) {
        (void) fprintf(stderr, " %02x", p[i]);
    }
    (void) fprintf(stderr, "\n");
}

static void
enum_add(enum_out_t *out, const ngx_str_t *base, const char *suffix,
    size_t text, int form)
{
    size_t  slen = strlen(suffix);

    out->len = base->len + slen;
    out->data = malloc(out->len ? out->len : 1);
    if (out->data == NULL) {
        abort();
    }
    if (base->len) {
        memcpy(out->data, base->data, base->len);
    }
    memcpy(out->data + base->len, suffix, slen);
    out->text = text;
    out->form = form;
}

static void
test_escape_enumeration(void)
{
    static const struct { const char *p; size_t len; }  tok[ENUM_TOKENS] = {
        { "\x1f", 1 },
        { "gen=0", 5 },
        { "varymark", 8 },
        { "varidx", 6 },
        { "ae=", 3 },
        { "dev=", 4 },
        { "a", 1 },
        { "err=", 4 },
        { enum_fold_body, sizeof(enum_fold_body) - 1 },
    };
    ngx_str_t    name = S(ENUM_NAME), val = S("");
    ngx_str_t    key, folded;
    u_char       digest[32];
    enum_out_t  *out;
    size_t       n, i, t, count, len, collisions;
    size_t       idx[ENUM_DEPTH];
    size_t       depth, d, combos;

    n = 0;
    combos = 1;

    for (depth = 0; depth <= ENUM_DEPTH; depth++) {
        for (i = 0; i < combos; i++) {
            size_t  v = i;

            len = 0;
            for (d = 0; d < depth; d++) {
                idx[d] = v % ENUM_TOKENS;
                v /= ENUM_TOKENS;
                memcpy(enum_text[n] + len, tok[idx[d]].p, tok[idx[d]].len);
                len += tok[idx[d]].len;
            }
            enum_text_len[n++] = len;
        }
        combos *= ENUM_TOKENS;
    }

    CHECK(n == ENUM_TEXTS, "every token string up to the depth is generated");

    out = malloc(sizeof(*out) * ENUM_TEXTS * ENUM_FORMS);
    if (out == NULL) {
        abort();
    }

    /* The texts themselves must differ, or a repeat would read as a collision. */
    for (t = 0; t < n; t++) {
        out[t].data = enum_text[t];
        out[t].len = enum_text_len[t];
    }
    qsort(out, n, sizeof(*out), enum_cmp);
    for (i = 1, collisions = 0; i < n; i++) {
        collisions += enum_cmp(&out[i - 1], &out[i]) == 0;
    }
    CHECK(collisions == 0, "enumerated key texts must be distinct");

    count = 0;

    for (t = 0; t < n; t++) {
        ngx_shim_request_pool.used = 0;

        key.data = enum_text[t];
        key.len = enum_text_len[t];
        CHECK(ngx_http_cache_turbo_key_escape(&ngx_shim_request_pool, &key)
                  == NGX_OK,
              "escape should succeed");

        enum_add(&out[count++], &key, "", t, 0);
        enum_add(&out[count++], &key, "\x1f" "varymark", t, 1);
        enum_add(&out[count++], &key, "\x1f" "varidx", t, 2);
        enum_add(&out[count++], &key, "\x1f" "gen=0", t, 3);

        run_fold_ex(&key, &name, &val, 1, digest, &folded);
        enum_add(&out[count++], &folded, "", t, 4);
        enum_add(&out[count++], &folded, "\x1f" "gen=0", t, 5);

        /* The page after a refusal in location /l, on this key text. */
        folded = key;
        run_refused(&folded, "/l", S(""), S(""));
        enum_add(&out[count++], &folded, "", t, 6);

        run_fold_ex(&folded, &name, &val, 1, digest, &folded);
        enum_add(&out[count++], &folded, "", t, 8);

        /* The same text as the URI of the page shown instead. */
        key.data = enum_text[t];
        key.len = enum_text_len[t];
        folded = S("");
        run_refused(&folded, "", key, S(""));
        enum_add(&out[count++], &folded, "", t, 7);
    }

    qsort(out, count, sizeof(*out), enum_cmp);

    for (i = 1, collisions = 0; i < count; i++) {
        if (enum_cmp(&out[i - 1], &out[i]) != 0) {
            continue;
        }
        if (collisions++ == 0) {
            (void) fprintf(stderr, "first collision: %s and %s\n",
                           enum_form_name[out[i - 1].form],
                           enum_form_name[out[i].form]);
            enum_print("text 1", enum_text[out[i - 1].text],
                       enum_text_len[out[i - 1].text]);
            enum_print("text 2", enum_text[out[i].text],
                       enum_text_len[out[i].text]);
            enum_print("hashed", out[i].data, out[i].len);
        }
    }

    CHECK(collisions == 0,
          "no two key texts or hashed forms may give the same bytes");
    (void) fprintf(stderr, "key escape: %zu texts, %zu forms, %zu collisions\n",
                   n, count, collisions);

    for (i = 0; i < count; i++) {
        free(out[i].data);
    }
    free(out);
}

int
main(void)
{
    test_multi_part_key();
    test_empty_part();
    test_oversize_part();
    test_order_matters();
    test_zero_cookies_unchanged();
    test_name_length_width();
    test_escape_unchanged();
    test_escape_alloc_failure();
    test_escape_literal();
    test_refused_key();
    test_refused_alloc_failure();
    test_escape_enumeration();

    (void) fprintf(stderr, "%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
