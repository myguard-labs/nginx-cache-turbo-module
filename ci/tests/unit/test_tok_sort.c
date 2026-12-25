/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The order in which $cache_turbo_normalized_args writes the kept query
 * arguments IS the cache key. The rule under test:
 *
 *   - no name occurs twice: the plain byte order of the whole tokens, which is
 *     what ngx_sort() with the whole-token comparator gave (stored entries
 *     keep their keys);
 *   - arguments with the same name keep the order of the request;
 *   - between different names, byte order of the name, followed by '=' when
 *     the name has a value; if one name is both bare and valued, every bare
 *     name compares as if '=' followed it.
 *
 * The token type and the sort are SLICED VERBATIM out of src/ by
 * extract_tok_sort.sh. The references are written here: ngx_sort() copied from
 * the nginx tree with the whole-token comparator, and a qsort() on the key
 * (name with or without '=', position in the request).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef intptr_t   ngx_int_t;
typedef uintptr_t  ngx_uint_t;
typedef unsigned char u_char;

typedef struct {
    size_t   len;
    u_char  *data;
} ngx_str_t;

#define ngx_min(a, b)        ((a) < (b) ? (a) : (b))
#define ngx_memcmp(s1, s2, n) memcmp((const char *) s1, (const char *) s2, n)
#define ngx_memcpy(d, s, n)  memcpy(d, s, n)

/* The production token type and sort, sliced from src/. */
#include "generated_tok_sort.inc"

/* Whole-token order: bytes, then length. */
static ngx_int_t
ref_token_cmp(const void *one, const void *two)
{
    const ngx_str_t  *a = one;
    const ngx_str_t  *b = two;
    size_t            n = ngx_min(a->len, b->len);
    ngx_int_t         rc = ngx_memcmp(a->data, b->data, n);

    if (rc != 0) {
        return rc;
    }
    return (ngx_int_t) a->len - (ngx_int_t) b->len;
}

/*
 * REFERENCE: nginx's own ngx_sort(), src/core/ngx_string.c, verbatim except
 * for ngx_alloc()->malloc()/ngx_free()->free() (no ngx_cycle->log here). This
 * is the behaviour R3-2 must reproduce exactly.
 */
static void
ref_ngx_sort(void *base, size_t n, size_t size,
    ngx_int_t (*cmp)(const void *, const void *))
{
    u_char  *p1, *p2, *p;

    p = malloc(size);
    if (p == NULL) {
        return;
    }

    for (p1 = (u_char *) base + size;
         p1 < (u_char *) base + n * size;
         p1 += size)
    {
        ngx_memcpy(p, p1, size);

        for (p2 = p1;
             p2 > (u_char *) base && cmp(p2 - size, p) > 0;
             p2 -= size)
        {
            ngx_memcpy(p2, p2 - size, size);
        }

        ngx_memcpy(p2, p, size);
    }

    free(p);
}

static int checks;
static int failures;
static int alloc_fail_after = -1;
static int outstanding_allocs;
static int expected_alloc_failure;
static int allocation_attempts;
static int injected_alloc_failures;

static void *
test_malloc(size_t size)
{
    void *p;

    allocation_attempts++;
    if (alloc_fail_after == 0) {
        injected_alloc_failures++;
        return NULL;
    }
    if (alloc_fail_after > 0) {
        alloc_fail_after--;
    }
    p = malloc(size);
    if (p != NULL) {
        outstanding_allocs++;
    }
    return p;
}

static void
check_fault_injection(const char *what, int expected_attempts)
{
    checks++;
    if (allocation_attempts != expected_attempts
        || injected_alloc_failures != 1)
    {
        failures++;
        (void) fprintf(stderr,
                       "✗ %s: expected %d allocation attempts and one injected "
                       "failure, got %d attempts/%d failures\n",
                       what, expected_attempts, allocation_attempts,
                       injected_alloc_failures);
    }
}

static void
test_free(void *p)
{
    if (p != NULL) {
        outstanding_allocs--;
        free(p);
    }
}

typedef struct {
    u_char      text[64];
    size_t      len;
    size_t      pos;
    size_t      index;
} ref_key_t;

static int
ref_key_cmp(const void *one, const void *two)
{
    const ref_key_t  *a = one;
    const ref_key_t  *b = two;
    int               rc = memcmp(a->text, b->text, ngx_min(a->len, b->len));

    if (rc == 0 && a->len != b->len) {
        rc = a->len < b->len ? -1 : 1;
    }
    if (rc == 0) {
        rc = a->pos < b->pos ? -1 : 1;
    }
    return rc;
}

static int
same_name(const ngx_http_cache_turbo_tok_t *a,
    const ngx_http_cache_turbo_tok_t *b)
{
    return a->nlen == b->nlen && memcmp(a->data, b->data, a->nlen) == 0;
}

static void
fail(const char *what, const char *why, const u_char *args)
{
    failures++;
    (void) fprintf(stderr, "✗ %s: %s for \"%s\"\n", what, why,
                   (const char *) args);
}

/* in[] is one request: its tokens are laid out in one string, as in
 * production, so their addresses give the request order. */
static void
both(const char *what, ngx_str_t *in, ngx_uint_t n)
{
    static u_char               args[2048];
    static ref_key_t            key[64];
    ngx_http_cache_turbo_tok_t  *toks, orig[64];
    ngx_str_t                   *old;
    ngx_uint_t                  i, j, mixed, repeated, bare;
    u_char                      *w = args, *eq;

    toks = test_malloc(n * sizeof(*toks) + 1);
    old = toks == NULL ? NULL : test_malloc(n * sizeof(*old) + 1);
    if (old == NULL) {
        if (expected_alloc_failure) {
            (void) fprintf(stderr, "✓ %s: comparison allocation handled\n",
                           what);
        } else {
            failures++;
            (void) fprintf(stderr, "✗ %s: unexpected allocation failure\n",
                           what);
        }
        test_free(toks);
        return;
    }

    for (i = 0; i < n; i++) {
        memcpy(w, in[i].data, in[i].len);
        eq = memchr(w, '=', in[i].len);
        toks[i].data = w;
        toks[i].len = in[i].len;
        toks[i].nlen = eq ? (size_t) (eq - w) : in[i].len;
        orig[i] = toks[i];
        old[i].data = w;
        old[i].len = in[i].len;
        w += in[i].len;
        *w++ = '&';
    }
    *w = '\0';

    mixed = 0;
    repeated = 0;
    for (i = 0; i < n; i++) {
        for (j = 0; j < n; j++) {
            if (i != j && same_name(&orig[i], &orig[j])) {
                repeated = 1;
                mixed |= (orig[i].len == orig[i].nlen)
                         != (orig[j].len == orig[j].nlen);
            }
        }
    }

    for (i = 0; i < n; i++) {
        bare = !mixed;
        for (j = 0; j < n; j++) {
            if (same_name(&orig[i], &orig[j])
                && orig[j].len != orig[j].nlen)
            {
                bare = 0;
            }
        }
        memcpy(key[i].text, orig[i].data, orig[i].nlen);
        key[i].len = orig[i].nlen;
        if (!bare) {
            key[i].text[key[i].len++] = '=';
        }
        key[i].pos = i;
        key[i].index = i;
    }
    qsort(key, n, sizeof(key[0]), ref_key_cmp);

    ngx_http_cache_turbo_tok_sort(toks, n);

    checks++;
    for (i = 0; i < n; i++) {
        if (toks[i].data != orig[key[i].index].data
            || toks[i].len != orig[key[i].index].len
            || toks[i].nlen != orig[key[i].index].nlen)
        {
            fail(what, "order differs from the stated rule", args);
            break;
        }
    }

    if (!repeated) {
        ref_ngx_sort(old, n, sizeof(*old), ref_token_cmp);
        checks++;
        for (i = 0; i < n; i++) {
            if (toks[i].data != old[i].data) {
                fail(what, "differs from the whole-token order", args);
                break;
            }
        }
    }

    test_free(toks);
    test_free(old);
}

static void
allocation_fault_checks(ngx_str_t *in)
{
    allocation_attempts = 0;
    injected_alloc_failures = 0;
    alloc_fail_after = 0;
    expected_alloc_failure = 1;
    both("first allocation fault", in, 1);
    check_fault_injection("first allocation fault", 1);
    if (outstanding_allocs != 0) {
        failures++;
        (void) fprintf(stderr,
                       "✗ first allocation fault leaked comparison storage\n");
    }

    allocation_attempts = 0;
    injected_alloc_failures = 0;
    alloc_fail_after = 1;
    both("second allocation fault", in, 1);
    check_fault_injection("second allocation fault", 2);
    if (outstanding_allocs != 0) {
        failures++;
        (void) fprintf(stderr,
                       "✗ second allocation fault leaked comparison storage\n");
    }
    alloc_fail_after = -1;
    expected_alloc_failure = 0;
}

/* Deterministic PRNG so a failure is reproducible from the printed seed. */
static uint32_t rng_state;

static uint32_t
rnd(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 17;
    rng_state ^= rng_state << 5;
    return rng_state;
}


int
main(void)
{
    ngx_uint_t  i, n, round;
    ngx_str_t   in[48];

    /* n = 0 and n = 1: the sort must not touch anything. */
    {
        ngx_str_t  one[1] = { { 3, (u_char *) "a=1" } };

        allocation_fault_checks(one);
        both("n=0", one, 0);
        both("n=1", one, 1);
    }

    /* Hand-picked shapes, each also reversed. */
    {
        static const char  *shapes[][8] = {
            { "a=1", "a=2" },
            { "a=2", "a=1", "a=10" },
            { "b=1", "a=1", "c" },
            { "a", "aa", "a1=2", "a=1" },
            { "a", "a1=2", "a=", "ab" },
            { "a", "a=1", "b", "b1", "b0=" },
            { "b", "b1", "a" },
            { "a=1", "a1=2", "a[]=3", "a=0" },
            { "=x", "=a", "z" },
            { "same=1", "same=1", "same=1" },
        };
        ngx_uint_t  k, pass;

        for (k = 0; k < sizeof(shapes) / sizeof(shapes[0]); k++) {
            for (n = 0; n < 8 && shapes[k][n] != NULL; n++) { /* count */ }

            for (pass = 0; pass < 2; pass++) {
                for (i = 0; i < n; i++) {
                    const char  *t = shapes[k][pass ? n - 1 - i : i];

                    in[i].data = (u_char *) t;
                    in[i].len = strlen(t);
                }
                both("hand-picked", in, n);
            }
        }
    }

    /* Randomized: a small alphabet repeats names often, a larger one seldom. */
    {
        enum { POOL = 96, MAXTOK = 40 };
        static char  pool[POOL][8];

        rng_state = 0x5eed1234u;

        for (i = 0; i < POOL; i++) {
            static const char  *tail[] = { "", "=", "=0", "=1", "1=2", "a=1" };

            (void) snprintf(pool[i], sizeof(pool[i]), "%c%s",
                            'a' + (int) (i / 6), tail[i % 6]);
        }

        for (round = 0; round < 40000; round++) {
            ngx_uint_t  span = (round & 1) ? POOL : 24;

            n = 1 + (rnd() % ((round & 2) ? 4 : MAXTOK));

            for (i = 0; i < n; i++) {
                ngx_uint_t  k = rnd() % span;

                in[i].data = (u_char *) pool[k];
                in[i].len = strlen(pool[k]);
            }

            both("randomized", in, n);

            if (failures) {
                (void) fprintf(stderr, "  (seed 0x5eed1234, round %lu, n=%lu)\n",
                               (unsigned long) round, (unsigned long) n);
                break;
            }
        }
    }

    printf("test_tok_sort: %d checks, %d failures\n", checks, failures);

    if (failures) {
        (void) fprintf(stderr, "✗ the token sort changes the cache key\n");
        return 1;
    }

    printf("OK: names in byte order, the same name in request order, "
           "no allocation\n");
    return 0;
}
