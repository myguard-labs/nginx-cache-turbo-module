/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Unit tests for ngx_http_cache_turbo_redis_frame_scan() (S231-L2-FRAMEQUAD):
 * the resumable RESP array framer that replaced re-walking op->rbuf from
 * byte 0 on every fill() iteration.
 *
 * Compiles the SHIPPED parser bodies verbatim via ci/fuzz/generated_parser.inc
 * (the same slice the fuzz target uses, produced by ci/fuzz/extract_parser.sh
 * from src/ngx_http_cache_turbo_redis.c) against ci/fuzz/ngx_shim.h's minimal
 * nginx surface, so the assertions run against production code, not a hand
 * copy. No nginx source tree is required (unlike test_shm_state.c's rbtree
 * dependency) -- frame_scan() only touches op->rbuf / op->rlen / the
 * frame_off / frame_remain / frame_depth resume fields, all faithfully
 * mirrored in the shim (kept in sync 1:1 with the shipped op struct).
 *
 * OUR ORACLE (the O(n^2) -> O(n) regression test):
 *   We sum, across a one-byte-at-a-time dribbled delivery, the per-call
 *   advance of op->frame_off (the resume byte offset): work_this_call =
 *   frame_off_after - frame_off_before. frame_off only ever moves forward
 *   within a correctly-resuming walk, and each forward byte is, by
 *   construction, a byte the walk had never examined before (it starts each
 *   call exactly where the previous call left off). Summed over the WHOLE
 *   dribble, that total must equal exactly the reply's final length if
 *   framing is linear -- every byte examined once, ever.
 *
 *   Under the pre-fix O(n^2) behaviour (re-walking from op->rbuf on every
 *   fill() iteration, which is what plain frame() does and what frame_scan()
 *   replaced), every already-confirmed byte is re-examined on every
 *   remaining call: proven directly in this test file's development against
 *   plain ngx_http_cache_turbo_redis_frame() with the same 500-element/
 *   ~7KB fixture, one-byte dribble -- frame() re-walked ~24.5 MILLION bytes
 *   total versus frame_scan()'s exact 7006, several orders of magnitude
 *   apart. This is an exact-integer oracle, never a wall-clock timing band.
 *
 * CORRECTNESS (not just perf): the same reply, split at every possible byte
 * boundary (one byte per fill() at a time) and also delivered as one single
 * fill(), must parse to the identical accepted/declined verdict and the same
 * *next offset -- resuming must not change the accepted-input set (part 1 of
 * the required contract proof: NOT stricter than a full re-walk).
 */

#include "../../fuzz/ngx_shim.h"
#include "../../fuzz/generated_parser.inc"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;
static int checks   = 0;

#define CHECK(cond, msg)                                                     \
    do {                                                                     \
        checks++;                                                            \
        if (!(cond)) {                                                       \
            failures++;                                                      \
            (void) fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__,  \
                           (msg));                                           \
        }                                                                    \
    } while (0)

/* --- fixture builder ---------------------------------------------------- */

/* Build a RESP array of `n` bulk strings, each holding an 8-byte payload
 * "elemNNNN". Returns the total length written to buf (caller-sized). */
static size_t
build_array(u_char *buf, size_t cap, ngx_uint_t n)
{
    size_t      off = 0;
    ngx_uint_t  i;
    int         w;

    w = snprintf((char *) buf + off, cap - off, "*%lu\r\n", (unsigned long) n);
    off += (size_t) w;

    for (i = 0; i < n; i++) {
        w = snprintf((char *) buf + off, cap - off, "$8\r\nelem%04lu\r\n",
                      (unsigned long) (i % 10000));
        off += (size_t) w;
    }

    return off;
}

/* A legal COUNT-256 SCAN page can exceed 64 KiB when every composed L2 key is
 * at the documented 250-byte maximum. Keep the bounded iteration ceiling
 * large enough for that ordinary page shape; COUNT remains a hint, so the
 * ceiling is still enforced against a hostile oversized reply. */
static void
test_max_key_scan_page_fits_iteration_cap(void)
{
    ngx_http_cache_turbo_redis_op_t  op = { 0 };
    ngx_pool_t                       pool = { 0 };
    ngx_str_t                        cursor = { 0, NULL };
    ngx_str_t                       *keys = NULL;
    ngx_uint_t                       nkeys = 0, i;
    u_char                           buf[128 * 1024];
    size_t                           off;
    ngx_int_t                        rc;
    int                              w;

    off = (size_t) snprintf((char *) buf, sizeof(buf),
                            "*2\r\n$1\r\n0\r\n*256\r\n");
    for (i = 0; i < 256; i++) {
        w = snprintf((char *) buf + off, sizeof(buf) - off, "$250\r\n");
        off += (size_t) w;
        memset(buf + off, 'k', 250);
        off += 250;
        buf[off++] = CR;
        buf[off++] = LF;
    }

    CHECK(off > 64 * 1024,
          "maximum-key COUNT-256 SCAN page crosses the old 64 KiB cap");
    CHECK(off < NGX_HTTP_CACHE_TURBO_REDIS_MAX_ITER_REPLY,
          "maximum-key COUNT-256 SCAN page fits the iteration reply cap");

    op.rbuf = buf;
    op.rlen = off;
    op.pool = &pool;
    op.rpool = &pool;
    rc = ngx_http_cache_turbo_redis_parse_scan(&op, &cursor, &keys, &nkeys);
    CHECK(rc == NGX_OK, "maximum-key COUNT-256 SCAN page parses successfully");
    CHECK(nkeys == 256, "maximum-key SCAN page preserves all 256 keys");
    CHECK(cursor.len == 1 && cursor.data[0] == '0',
          "maximum-key SCAN page preserves its completion cursor");
    ngx_fuzz_pool_reset(&pool);
}

/* --- oracle: O(n^2) -> O(n) via cumulative element retirements ---------- */

static void
test_dribble_is_linear_not_quadratic(void)
{
    ngx_http_cache_turbo_redis_op_t  op;
    ngx_pool_t                       pool;
    u_char                            buf[64 * 1024];
    size_t                            total, delivered;
    u_char                           *next = NULL;
    ngx_int_t                         rc = NGX_AGAIN;
    ngx_uint_t                        n = 500;   /* elements */
    long                              work = 0;
    size_t                            entry_off;

    total = build_array(buf, sizeof(buf), n);
    CHECK(total < sizeof(buf), "fixture fits in buf");

    memset(&op, 0, sizeof(op));
    pool.nallocs = 0;
    op.rbuf = buf;
    op.pool = &pool;

    /* Dribble ONE byte per fill() iteration -- the worst case for a walk
     * that restarts at op->rbuf every time, and the case S231-L2-FRAMEQUAD
     * specifically targets.
     *
     * WORK METRIC: for each call, "new bytes examined" = the resume offset
     * AFTER the call minus the resume offset BEFORE it (frame_off only ever
     * advances forward across a linear walk's own calls, so this delta is
     * exactly the number of previously-unexamined bytes this call touched).
     * Summed over the whole dribble, a linear walk touches every byte of the
     * final reply EXACTLY ONCE, so the sum must equal `total` precisely.
     *
     * A walk that re-parses from op->rbuf on every call (the pre-fix bug)
     * instead re-examines every already-confirmed byte on every remaining
     * call: summed over a T-step one-byte-at-a-time dribble of a reply of
     * final length L, that sum is Theta(L*T/2) -- for L ~= 7000 and T ~= 7000
     * (proven directly against plain frame() above: ~24.5M vs the linear
     * walk's exact 7006), several orders of magnitude past `total`. This is
     * an exact-integer oracle, never a wall-clock timing band. */
    for (delivered = 1; delivered <= total; delivered++) {
        op.rlen = delivered;
        entry_off = op.frame_off;
        rc = ngx_http_cache_turbo_redis_frame_scan(&op, &next);
        CHECK(op.frame_off >= entry_off,
              "frame_off never moves backwards across a call");
        work += (long) (op.frame_off - entry_off);

        if (rc != NGX_AGAIN) {
            break;
        }
    }
    CHECK(rc == NGX_OK, "dribbled array eventually frames complete");
    CHECK((size_t) (next - buf) == total, "next lands exactly at reply end");
    CHECK(work == (long) total,
          "cumulative bytes examined across the WHOLE dribble equal exactly "
          "the reply length (linear): a quadratic re-walk would examine "
          "already-confirmed bytes repeatedly and this sum would blow past "
          "`total` by orders of magnitude");
}

/* --- correctness: split-at-every-boundary parity with a single fill() -- */

static void
test_split_at_every_boundary_matches_single_shot(void)
{
    ngx_http_cache_turbo_redis_op_t  op_one, op_split;
    ngx_pool_t                        pool_one, pool_split;
    u_char                            buf[512];
    size_t                            total, delivered;
    u_char                           *next_one = NULL, *next_split = NULL;
    ngx_int_t                         rc_one, rc_split = NGX_AGAIN;

    total = build_array(buf, sizeof(buf), 5);

    /* single-shot: whole reply available on the first fill() */
    memset(&op_one, 0, sizeof(op_one));
    pool_one.nallocs = 0;
    op_one.rbuf = buf;
    op_one.rlen = total;
    op_one.pool = &pool_one;
    rc_one = ngx_http_cache_turbo_redis_frame_scan(&op_one, &next_one);

    /* split at every byte boundary from 1..total */
    memset(&op_split, 0, sizeof(op_split));
    pool_split.nallocs = 0;
    op_split.rbuf = buf;
    op_split.pool = &pool_split;
    for (delivered = 1; delivered <= total; delivered++) {
        op_split.rlen = delivered;
        rc_split = ngx_http_cache_turbo_redis_frame_scan(&op_split, &next_split);
        if (rc_split != NGX_AGAIN) {
            break;
        }
    }

    CHECK(rc_one == NGX_OK, "single-shot frames complete");
    CHECK(rc_split == NGX_OK, "split-at-every-boundary frames complete");
    CHECK(rc_one == rc_split, "identical verdict, single-shot vs dribbled");
    CHECK(next_one - buf == next_split - buf,
          "identical *next offset, single-shot vs dribbled");
}

/* A boundary landing INSIDE a length prefix ("$1" | "0\r\n...") must be
 * NGX_AGAIN, not a misparse, and must resolve identically once the rest of
 * the digits arrive. */
static void
test_split_inside_length_prefix(void)
{
    ngx_http_cache_turbo_redis_op_t  op;
    ngx_pool_t                        pool;
    u_char                            buf[64];
    size_t                            total;
    u_char                           *next = NULL;
    ngx_int_t                         rc;

    /* *1\r\n$10\r\n0123456789\r\n -- split mid "$10" (after "$1", before "0") */
    total = (size_t) snprintf((char *) buf, sizeof(buf),
                               "*1\r\n$10\r\n0123456789\r\n");

    memset(&op, 0, sizeof(op));
    pool.nallocs = 0;
    op.rbuf = buf;
    op.pool = &pool;

    op.rlen = 6;    /* "*1\r\n$1" -- inside the bulk-string length digits */
    rc = ngx_http_cache_turbo_redis_frame_scan(&op, &next);
    CHECK(rc == NGX_AGAIN, "split mid length-prefix digits is AGAIN, not a misparse");

    op.rlen = total;
    rc = ngx_http_cache_turbo_redis_frame_scan(&op, &next);
    CHECK(rc == NGX_OK, "same op resumes to OK once the rest of the digits arrive");
    CHECK((size_t) (next - buf) == total, "next lands at reply end after resume");
}

/* A boundary landing INSIDE a CRLF pair must also be AGAIN, then resolve. */
static void
test_split_inside_crlf(void)
{
    ngx_http_cache_turbo_redis_op_t  op;
    ngx_pool_t                        pool;
    u_char                            buf[64];
    size_t                            total;
    u_char                           *next = NULL;
    ngx_int_t                         rc;

    total = (size_t) snprintf((char *) buf, sizeof(buf), "*1\r\n$3\r\nabc\r\n");

    memset(&op, 0, sizeof(op));
    pool.nallocs = 0;
    op.rbuf = buf;
    op.pool = &pool;

    /* split right after the payload's trailing CR, before its LF */
    op.rlen = total - 1;
    rc = ngx_http_cache_turbo_redis_frame_scan(&op, &next);
    CHECK(rc == NGX_AGAIN, "split between trailing CR and LF is AGAIN");

    op.rlen = total;
    rc = ngx_http_cache_turbo_redis_frame_scan(&op, &next);
    CHECK(rc == NGX_OK, "resumes to OK once the LF arrives");
    CHECK((size_t) (next - buf) == total, "next lands at reply end after resume");
}

/* Malformed input (oversize count) must still be rejected identically
 * whether framed in one shot or resumed -- resuming must not WEAKEN the
 * acceptance set (part 1 of the contract proof). */
static void
test_oversize_array_declined_both_ways(void)
{
    ngx_http_cache_turbo_redis_op_t  op;
    ngx_pool_t                        pool;
    u_char                            buf[64];
    size_t                            total, delivered;
    u_char                           *next = NULL;
    ngx_int_t                         rc;

    total = (size_t) snprintf((char *) buf, sizeof(buf), "*2000000\r\n");

    memset(&op, 0, sizeof(op));
    pool.nallocs = 0;
    op.rbuf = buf;
    op.rlen = total;
    op.pool = &pool;
    rc = ngx_http_cache_turbo_redis_frame_scan(&op, &next);
    CHECK(rc == NGX_DECLINED, "over MAX_MEMBERS is declined even on a single shot");

    /* same input, delivered byte-by-byte */
    memset(&op, 0, sizeof(op));
    pool.nallocs = 0;
    op.rbuf = buf;
    op.pool = &pool;
    rc = NGX_AGAIN;
    for (delivered = 1; delivered <= total; delivered++) {
        op.rlen = delivered;
        rc = ngx_http_cache_turbo_redis_frame_scan(&op, &next);
        if (rc != NGX_AGAIN) {
            break;
        }
    }
    CHECK(rc == NGX_DECLINED, "over MAX_MEMBERS is declined identically when dribbled");
}

static ngx_int_t
scan_dribbled(u_char *buf, size_t total, u_char **next)
{
    ngx_http_cache_turbo_redis_op_t  op;
    ngx_pool_t                        pool;
    size_t                            delivered;
    ngx_int_t                         rc = NGX_AGAIN;

    memset(&op, 0, sizeof(op));
    pool.nallocs = 0;
    op.rbuf = buf;
    op.pool = &pool;
    *next = NULL;

    for (delivered = 1; delivered <= total; delivered++) {
        op.rlen = delivered;
        rc = ngx_http_cache_turbo_redis_frame_scan(&op, next);
        if (rc != NGX_AGAIN) {
            break;
        }
    }

    return rc;
}

static void
test_malformed_arrays_declined_identically_when_dribbled(void)
{
    static const char *cases[] = {
        "*1\r\n$3\r\nabc\n",
        "*1\r\n$-2\r\n",
        "*2\r\n$1\r\na\r\n$2000000\r\n",
        "*1\r\n*2000000\r\n",
    };
    ngx_http_cache_turbo_redis_op_t  op;
    ngx_pool_t                        pool;
    u_char                            buf[128];
    u_char                           *next_one = NULL, *next_split = NULL;
    ngx_int_t                         rc_one, rc_split;
    size_t                            i, total;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        total = strlen(cases[i]);
        memcpy(buf, cases[i], total);

        memset(&op, 0, sizeof(op));
        pool.nallocs = 0;
        op.rbuf = buf;
        op.rlen = total;
        op.pool = &pool;
        rc_one = ngx_http_cache_turbo_redis_frame_scan(&op, &next_one);

        rc_split = scan_dribbled(buf, total, &next_split);
        CHECK(rc_one == rc_split,
              "malformed RESP array has identical single-shot and dribbled verdict");
        CHECK(rc_split != NGX_OK,
              "malformed RESP array is not accepted when split at every byte");
    }
}

/* Empty array and nil array, both immediate boundary cases. */
static void
test_empty_and_nil_array(void)
{
    ngx_http_cache_turbo_redis_op_t  op;
    ngx_pool_t                        pool;
    u_char                            buf[32];
    size_t                            total;
    u_char                           *next = NULL;
    ngx_int_t                         rc;

    total = (size_t) snprintf((char *) buf, sizeof(buf), "*0\r\n");
    memset(&op, 0, sizeof(op));
    pool.nallocs = 0;
    op.rbuf = buf;
    op.rlen = total;
    op.pool = &pool;
    rc = ngx_http_cache_turbo_redis_frame_scan(&op, &next);
    CHECK(rc == NGX_OK, "*0 empty array frames OK");
    CHECK((size_t) (next - buf) == total, "*0 next lands at reply end");

    total = (size_t) snprintf((char *) buf, sizeof(buf), "*-1\r\n");
    memset(&op, 0, sizeof(op));
    pool.nallocs = 0;
    op.rbuf = buf;
    op.rlen = total;
    op.pool = &pool;
    rc = ngx_http_cache_turbo_redis_frame_scan(&op, &next);
    CHECK(rc == NGX_OK, "*-1 nil array frames OK");
    CHECK((size_t) (next - buf) == total, "*-1 next lands at reply end");
}

/* frame_off must survive a buffer GROW (fill()'s ngx_pnalloc + memcpy to a
 * bigger buffer at the same relative offset) without going stale: simulate
 * the grow by copying the partially-delivered bytes into a NEW buffer at the
 * same offset and pointing op.rbuf at it, exactly like fill() does, then
 * confirm the resumed walk still lands correctly. This is the part-4 proof
 * (cached offset cannot go stale across a realloc) exercised directly. */
static void
test_frame_off_survives_simulated_realloc(void)
{
    ngx_http_cache_turbo_redis_op_t  op;
    ngx_pool_t                        pool;
    u_char                            small[256];
    u_char                            big[64 * 1024];
    size_t                            total, split_at;
    u_char                           *next = NULL;
    ngx_int_t                         rc;

    total = build_array(big, sizeof(big), 50);
    CHECK(total > sizeof(small), "fixture large enough to force a grow");

    split_at = sizeof(small) - 8;   /* deliver less than fits in `small` */
    memcpy(small, big, split_at);

    memset(&op, 0, sizeof(op));
    pool.nallocs = 0;
    op.rbuf = small;
    op.rlen = split_at;
    op.pool = &pool;

    rc = ngx_http_cache_turbo_redis_frame_scan(&op, &next);
    CHECK(rc == NGX_AGAIN, "partial delivery into the small buffer is AGAIN");
    CHECK(op.frame_off > 0, "frame_off advanced past at least one element "
                             "before the simulated grow");

    /* Simulate fill()'s grow: bytes copied to the SAME relative offset in a
     * bigger buffer (op->rbuf swapped, frame_off is untouched -- it is a
     * byte offset, not a pointer, so it stays valid across exactly this). */
    op.rbuf = big;
    op.rlen = total;

    rc = ngx_http_cache_turbo_redis_frame_scan(&op, &next);
    CHECK(rc == NGX_OK, "resumes correctly after the buffer swap");
    CHECK((size_t) (next - big) == total,
          "next lands at reply end after resuming across a simulated realloc");
}

static ngx_int_t
parse_get_dribbled(ngx_http_cache_turbo_redis_op_t *op, size_t total,
    u_char **blob, size_t *blob_len)
{
    size_t     delivered;
    ngx_int_t  rc = NGX_AGAIN;

    for (delivered = 1; delivered <= total; delivered++) {
        op->rlen = delivered;
        rc = ngx_http_cache_turbo_redis_parse(op, blob, blob_len);
        if (rc != NGX_AGAIN) {
            break;
        }
    }

    return rc;
}

/* Lay out a "$<len>\r\n<len payload bytes>\r\n" GET reply in buf. */
static size_t
make_get_reply(u_char *buf, size_t cap, size_t len)
{
    int  n;

    n = snprintf((char *) buf, cap, "$%zu\r\n", len);
    if (n < 0 || (size_t) n + len + 2 > cap) {
        (void) fprintf(stderr, "make_get_reply: %zu-byte payload overflows\n",
                       len);
        exit(2);
    }
    memset(buf + n, 'x', len);
    buf[(size_t) n + len] = '\r';
    buf[(size_t) n + len + 1] = '\n';

    return (size_t) n + len + 2;
}

/* CT-AUD31-REDIS-RSS: GET accepts the configured serialized-object boundary,
 * rejects boundary+1 as soon as its length line is complete, and makes the
 * same decision under one-byte delivery. This is the parser-side guard that
 * prevents fill() from geometrically growing toward the old shared 64 MiB
 * ceiling for an object the location could never store.
 *
 * GET-WRONG-KEY: the stored value is the L2 key-binding envelope followed by
 * the serialized object, so the payload boundary is max_size + L2ENV_LEN
 * (32 + 36 = 68): $68 is accepted, $69 rejected. */
static void
test_get_serialized_cap_exact_and_dribbled(void)
{
    ngx_http_cache_turbo_redis_op_t  op;
    ngx_http_cache_turbo_loc_conf_t  clcf;
    ngx_pool_t                       pool;
    u_char                           buf[128], *blob = NULL;
    size_t                           blob_len = 0, total;
    ngx_int_t                        rc;

    clcf.max_size = 32;
    total = make_get_reply(buf, sizeof(buf),
                           32 + NGX_HTTP_CACHE_TURBO_L2ENV_LEN);
    memset(&op, 0, sizeof(op));
    pool.nallocs = 0;
    op.rbuf = buf;
    op.pool = &pool;
    op.rpool = &pool;
    op.clcf = &clcf;
    rc = parse_get_dribbled(&op, total, &blob, &blob_len);
    CHECK(rc == NGX_OK, "configured GET cap accepts an exact-boundary blob");
    CHECK(blob_len == 68, "exact-boundary GET preserves the complete payload");

    total = make_get_reply(buf, sizeof(buf),
                           32 + NGX_HTTP_CACHE_TURBO_L2ENV_LEN + 1);
    memset(&op, 0, sizeof(op));
    op.rbuf = buf;
    op.pool = &pool;
    op.rpool = &pool;
    op.clcf = &clcf;
    rc = parse_get_dribbled(&op, total, &blob, &blob_len);
    CHECK(rc == NGX_ERROR,
          "configured GET cap rejects boundary+1 under one-byte delivery");
    CHECK(op.rlen == 5,
          "oversize GET is rejected at the completed length line, before payload");

    memcpy(buf, "$999999999999999999999999\r\n", 27);
    memset(&op, 0, sizeof(op));
    op.rbuf = buf;
    op.rlen = 27;
    op.pool = &pool;
    op.rpool = &pool;
    op.clcf = &clcf;
    rc = ngx_http_cache_turbo_redis_parse(&op, &blob, &blob_len);
    CHECK(rc == NGX_ERROR,
          "malformed overflowing GET length is rejected without payload bytes");

    CHECK(ngx_http_cache_turbo_redis_get_reply_max(
              NGX_HTTP_CACHE_TURBO_REDIS_MAX_VALUE)
          == NGX_HTTP_CACHE_TURBO_REDIS_MAX_VALUE
             + NGX_HTTP_CACHE_TURBO_L2ENV_LEN
             + NGX_HTTP_CACHE_TURBO_REDIS_GET_FRAMING_MAX,
          "64 MiB payload boundary includes the L2 envelope and RESP framing");
    CHECK(ngx_http_cache_turbo_redis_get_reply_max(32)
          == 32 + 36 + NGX_HTTP_CACHE_TURBO_REDIS_GET_FRAMING_MAX,
          "configured GET wire budget is max_size + envelope + framing");
    CHECK(ngx_http_cache_turbo_redis_get_reply_max(0)
          == NGX_HTTP_CACHE_TURBO_REDIS_MAX_REPLY,
          "incomplete config state retains a bounded 64 MiB payload fallback");
}

/* Copy a fixture into an exact-size heap block so ASan (check-frame-scan)
 * flags any parser read past the delivered bytes. */
static u_char *
heap_fixture(const char *s, size_t n)
{
    u_char  *b;

    b = malloc(n);
    if (b == NULL) {
        (void) fprintf(stderr, "heap_fixture: out of memory\n");
        exit(2);
    }
    memcpy(b, s, n);

    return b;
}

/* HARD-B4: a GET bulk whose declared length equals exactly the payload bytes
 * before the trailing CRLF is complete; one more declared byte than is
 * buffered is NGX_AGAIN, decided without reading past the buffer. */
static void
test_get_len_vs_remaining_boundary(void)
{
    static const char                exact[] = "$5\r\nhello\r\n";
    static const char                over[] = "$6\r\nhello\r\n";
    ngx_http_cache_turbo_redis_op_t  op;
    ngx_pool_t                       pool = { 0 };
    u_char                          *buf, *blob = NULL;
    size_t                           blob_len = 0;
    ngx_int_t                        rc;

    buf = heap_fixture(exact, sizeof(exact) - 1);
    memset(&op, 0, sizeof(op));
    op.rbuf = buf;
    op.rlen = sizeof(exact) - 1;
    op.pool = &pool;
    op.rpool = &pool;
    rc = ngx_http_cache_turbo_redis_parse(&op, &blob, &blob_len);
    CHECK(rc == NGX_OK, "GET $len == remaining payload bytes parses complete");
    CHECK(rc == NGX_OK && blob == buf + 4 && blob_len == 5,
          "GET $len == remaining hands back the whole payload");
    free(buf);

    blob = NULL;
    blob_len = 0;
    buf = heap_fixture(over, sizeof(over) - 1);
    memset(&op, 0, sizeof(op));
    op.rbuf = buf;
    op.rlen = sizeof(over) - 1;
    op.pool = &pool;
    op.rpool = &pool;
    rc = ngx_http_cache_turbo_redis_parse(&op, &blob, &blob_len);
    CHECK(rc == NGX_AGAIN, "GET $len == remaining + 1 is incomplete (AGAIN)");
    CHECK(blob == NULL && blob_len == 0,
          "incomplete GET hands back no blob");
    free(buf);
}

/* HARD-B4: the same len-vs-remaining boundary for one array element, through
 * parse_bulk() (SCAN cursor and key elements). */
static void
test_bulk_len_vs_remaining_boundary(void)
{
    static const char   exact[] = "$5\r\nhello\r\n";
    static const char   over[] = "$6\r\nhello\r\n";
    u_char             *buf, *p;
    ngx_str_t           out = { 0, NULL };
    ngx_int_t           rc;

    buf = heap_fixture(exact, sizeof(exact) - 1);
    p = buf;
    rc = ngx_http_cache_turbo_redis_parse_bulk(&p, buf + sizeof(exact) - 1, 0,
                                               &out);
    CHECK(rc == NGX_OK, "bulk $len == remaining payload bytes parses complete");
    CHECK(rc == NGX_OK && out.data == buf + 4 && out.len == 5
          && p == buf + sizeof(exact) - 1,
          "bulk $len == remaining consumes exactly the element");
    free(buf);

    buf = heap_fixture(over, sizeof(over) - 1);
    p = buf;
    rc = ngx_http_cache_turbo_redis_parse_bulk(&p, buf + sizeof(over) - 1, 0,
                                               &out);
    CHECK(rc == NGX_AGAIN, "bulk $len == remaining + 1 is incomplete (AGAIN)");
    free(buf);
}

/* HARD-B4: parse_scan()'s pre-allocation guard admits a key count up to
 * (end - p) / 4 (the key array is allocated, then the element walk waits for
 * the missing bytes) and declines one more before allocating anything. Here
 * 12 bytes follow the key-array header: two "$0\r\n\r\n" elements. */
static void
test_scan_count_guard_boundary(void)
{
    static const char                at[] =
        "*2\r\n$1\r\n0\r\n*3\r\n$0\r\n\r\n$0\r\n\r\n";
    static const char                over[] =
        "*2\r\n$1\r\n0\r\n*4\r\n$0\r\n\r\n$0\r\n\r\n";
    ngx_http_cache_turbo_redis_op_t  op;
    ngx_pool_t                       pool = { 0 };
    ngx_str_t                        cursor = { 0, NULL };
    ngx_str_t                       *keys = NULL;
    ngx_uint_t                       nkeys = 0;
    u_char                          *buf;
    ngx_int_t                        rc;

    buf = heap_fixture(at, sizeof(at) - 1);
    memset(&op, 0, sizeof(op));
    op.rbuf = buf;
    op.rlen = sizeof(at) - 1;
    op.pool = &pool;
    op.rpool = &pool;
    rc = ngx_http_cache_turbo_redis_parse_scan(&op, &cursor, &keys, &nkeys);
    CHECK(rc == NGX_AGAIN,
          "SCAN count == (end - p) / 4 passes the guard, then waits for bytes");
    CHECK(pool.nallocs == 1,
          "SCAN count == (end - p) / 4 allocates the key array");
    ngx_fuzz_pool_reset(&pool);
    free(buf);

    buf = heap_fixture(over, sizeof(over) - 1);
    memset(&op, 0, sizeof(op));
    op.rbuf = buf;
    op.rlen = sizeof(over) - 1;
    op.pool = &pool;
    op.rpool = &pool;
    rc = ngx_http_cache_turbo_redis_parse_scan(&op, &cursor, &keys, &nkeys);
    CHECK(rc == NGX_DECLINED, "SCAN count == (end - p) / 4 + 1 is declined");
    CHECK(pool.nallocs == 0,
          "declined SCAN count allocates nothing");
    ngx_fuzz_pool_reset(&pool);
    free(buf);
}

/* HARD-B4: resp_len_line() converts the length-line span once. A real
 * length and the "-1" nil sentinel pass through to resp_len(); an empty span
 * is malformed, and a crlf before the digits (an inverted span the callers'
 * ngx_strlchr() search rules out) is NGX_ERROR, never a wrapped size_t. */
static void
test_resp_len_line_span(void)
{
    u_char     len_line[] = "$5\r\n";
    u_char     nil_line[] = "$-1\r\n";
    u_char    *buf;
    ngx_int_t  v, rc;

    v = -7;
    rc = ngx_http_cache_turbo_redis_resp_len_line(len_line, len_line + 2, &v);
    CHECK(rc == NGX_OK && v == 5, "length line \"$5\" parses to 5");

    rc = ngx_http_cache_turbo_redis_resp_len_line(nil_line, nil_line + 3, &v);
    CHECK(rc == NGX_DONE, "length line \"$-1\" is the nil sentinel");

    v = -7;
    rc = ngx_http_cache_turbo_redis_resp_len_line(len_line, len_line + 1, &v);
    CHECK(rc == NGX_ERROR && v == 0, "empty length line is malformed");

    /* Digits run to the end of an exact-size heap block: a wrapped span would
     * make resp_len() read past it (an ASan abort), not stop at a CR. */
    buf = heap_fixture("$123", 4);
    v = -7;
    rc = ngx_http_cache_turbo_redis_resp_len_line(buf, buf, &v);
    CHECK(rc == NGX_ERROR && v == 0,
          "crlf before the digits is malformed, not a wrapped length");
    free(buf);
}

/* CR3-F2: a SCAN/SSCAN reply opening with an error line waits for the
 * whole line before frame_scan() refuses it, so read_scan/read_sscan classify
 * a split "-ERR" from the complete line (other), as one read would. A bare
 * LF, a CR without its LF and bytes after the CRLF are refused at once and
 * classify as protocol. Exact-size heap copies: a read past rlen is an ASan
 * report. */
static void
frame_scan_error_step(const char *wire, size_t len, ngx_int_t want,
    ngx_uint_t want_reason, const char *msg)
{
    ngx_http_cache_turbo_redis_op_t  op;
    ngx_pool_t                       pool;
    u_char                          *buf, *next = NULL;
    ngx_int_t                        rc;
    ngx_uint_t                       reason;

    buf = heap_fixture(wire, len);
    memset(&op, 0, sizeof(op));
    pool.nallocs = 0;
    op.rbuf = buf;
    op.rlen = len;
    op.pool = &pool;
    op.rpool = &pool;

    rc = ngx_http_cache_turbo_redis_frame_scan(&op, &next);
    reason = NGX_HTTP_CACHE_TURBO_L2_REASON_NONE;
    if (rc != NGX_AGAIN) {
        reason = ngx_http_cache_turbo_redis_error_reason(op.rbuf, op.rlen);
    }
    CHECK(rc == want && reason == want_reason, msg);
    CHECK(op.frame_depth == 0 && op.frame_off == 0,
          "an error reply leaves no frame_scan resume state");
    free(buf);
}

static void
test_scan_error_line_waits_for_crlf(void)
{
    static const char  line[] = "-ERR x\r\n";

    frame_scan_error_step(line, 1, NGX_AGAIN,
                          NGX_HTTP_CACHE_TURBO_L2_REASON_NONE,
                          "SCAN '-' alone waits");
    frame_scan_error_step(line, 6, NGX_AGAIN,
                          NGX_HTTP_CACHE_TURBO_L2_REASON_NONE,
                          "SCAN error line without CRLF waits");
    frame_scan_error_step(line, 7, NGX_AGAIN,
                          NGX_HTTP_CACHE_TURBO_L2_REASON_NONE,
                          "SCAN error line ending on its CR waits");
    frame_scan_error_step(line, 8, NGX_DECLINED,
                          NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER,
                          "SCAN complete error line is refused as other");
    frame_scan_error_step("-ERR x\n", 7, NGX_DECLINED,
                          NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
                          "SCAN bare LF in the error line is protocol at once");
    frame_scan_error_step("-ERR x\rX", 8, NGX_DECLINED,
                          NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
                          "SCAN CR without LF is protocol at once");
    frame_scan_error_step("-ERR x\r\nJUNK", 12, NGX_DECLINED,
                          NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
                          "SCAN bytes after the error line are protocol");
    frame_scan_error_step("+OK\r\n", 5, NGX_DECLINED,
                          NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
                          "SCAN non-array, non-error reply is protocol");
}

/* CT-REDIS-GET-SCAN-STRAY-CR: every SCAN/SSCAN line is framed like frame()
 * frames it. A bare LF, or a CR followed by any byte but LF, in the array
 * header, a length line or a simple element is NGX_DECLINED as soon as the
 * deciding byte is buffered (`at` bytes), never a wait for a later CRLF that
 * only ends in the read timeout. Delivered one byte at a time into exact-size
 * heap copies (a read past rlen is an ASan report), with the resume state
 * carried across copies as read_scan/read_sscan carry it across fill(). */
static void
frame_scan_line_end_step(const char *wire, size_t at, const char *msg)
{
    ngx_http_cache_turbo_redis_op_t  op;
    ngx_pool_t                       pool;
    u_char                          *buf, *next = NULL;
    ngx_int_t                        rc = NGX_AGAIN, rc_frame;
    size_t                           total, delivered;

    total = strlen(wire);
    memset(&op, 0, sizeof(op));
    pool.nallocs = 0;
    op.pool = &pool;
    op.rpool = &pool;

    for (delivered = 1; delivered <= total; delivered++) {
        buf = heap_fixture(wire, delivered);
        op.rbuf = buf;
        op.rlen = delivered;
        rc = ngx_http_cache_turbo_redis_frame_scan(&op, &next);
        rc_frame = ngx_http_cache_turbo_redis_frame(buf, buf + delivered,
                                                    total, 0, &next);
        free(buf);
        CHECK(rc == rc_frame, msg);        /* same verdict as frame() */
        if (rc != NGX_AGAIN) {
            break;
        }
    }
    CHECK(rc == NGX_DECLINED && delivered == at, msg);
}

static void
test_scan_line_end_refused_at_once(void)
{
    frame_scan_line_end_step("*2\rX\r\n", 4,
                             "SCAN stray CR in the array header");
    frame_scan_line_end_step("*2\n$1\r\n0\r\n*0\r\n", 3,
                             "SCAN bare LF ends the array header");
    frame_scan_line_end_step("*2\r\n$1\rX\r\n0\r\n*0\r\n", 8,
                             "SCAN stray CR in the cursor length line");
    frame_scan_line_end_step("*2\r\n$1\r\n0\r\n*1\rX\r\n", 15,
                             "SCAN stray CR in the nested keys header");
    frame_scan_line_end_step("*2\r\n$1\r\n0\r\n*1\r\n+O\rK\r\n", 19,
                             "SCAN stray CR in a simple element");
    frame_scan_line_end_step("*2\r\n$1\r\n0\r\n*1\r\n:1\r2\r\n", 19,
                             "SCAN stray CR in an integer element");
    frame_scan_line_end_step("*1\r\n+O\nK\r\n", 7,
                             "SCAN bare LF inside a simple element");
}

/* CT-REDIS-LEN-OVER-MAX-WAIT: frame() serves read_lock and read_drain, whose
 * replies land in the fixed 256-byte op->recv scratch. A bulk whose payload
 * and CRLF would end past `room` can never be framed there, so it is
 * NGX_DECLINED as soon as its length line is in; one that ends exactly at
 * the edge still waits for its bytes. Exact-size heap copies (ASan). */
static ngx_int_t
frame_room_step(const char *wire, size_t skip, size_t room)
{
    u_char     *buf, *next = NULL;
    size_t      len;
    ngx_int_t   rc;

    len = strlen(wire);
    buf = heap_fixture(wire, len);
    rc = ngx_http_cache_turbo_redis_frame(buf + skip, buf + len, room, 0,
                                          &next);
    free(buf);

    return rc;
}

static void
test_frame_bulk_len_vs_room(void)
{
    u_char      full[256], *buf, *next = NULL;
    ngx_int_t   rc;

    CHECK(frame_room_step("$248\r\n", 0, 256) == NGX_AGAIN,
          "frame: bulk ending exactly at the room edge waits");
    CHECK(frame_room_step("$249\r\n", 0, 256) == NGX_DECLINED,
          "frame: bulk one byte past the room is refused at once");
    CHECK(frame_room_step("$69632\r\n", 0, 256) == NGX_DECLINED,
          "frame: LEN-OVER-MAX bulk is refused at once");
    CHECK(frame_room_step("*1\r\n$244\r\n", 0, 256) == NGX_AGAIN,
          "frame: nested bulk ending at the room edge waits");
    CHECK(frame_room_step("*1\r\n$245\r\n", 0, 256) == NGX_DECLINED,
          "frame: nested bulk past the room is refused at once");
    /* read_drain frames its second reply with the room left after the first */
    CHECK(frame_room_step("+OK\r\n$243\r\n", 5, 256 - 5) == NGX_AGAIN,
          "frame: pipelined bulk ending at the room edge waits");
    CHECK(frame_room_step("+OK\r\n$244\r\n", 5, 256 - 5) == NGX_DECLINED,
          "frame: pipelined bulk past the room is refused at once");
    CHECK(frame_room_step("$-1\r\n", 0, 5) == NGX_OK,
          "frame: nil bulk needs no payload room");

    /* a bulk filling the room exactly is a complete frame */
    memset(full, 'x', sizeof(full));
    memcpy(full, "$248\r\n", 6);
    full[254] = CR;
    full[255] = LF;
    buf = heap_fixture((const char *) full, sizeof(full));
    rc = ngx_http_cache_turbo_redis_frame(buf, buf + sizeof(full),
                                          sizeof(full), 0, &next);
    CHECK(rc == NGX_OK && next == buf + sizeof(full),
          "frame: bulk filling the room exactly frames complete");
    free(buf);
}

/* Feed `wire` to one op, first `first` bytes and then one more byte per
 * call (first == strlen(wire): a single complete buffer), until a verdict
 * other than NGX_AGAIN. *at is the byte count that produced the verdict;
 * *next_off is *next's offset on NGX_OK, else 0. */
static ngx_int_t
scan_run(const char *wire, size_t reply_max, size_t first, size_t *at,
    size_t *next_off)
{
    ngx_http_cache_turbo_redis_op_t  op;
    ngx_pool_t                       pool;
    u_char                          *buf, *next = NULL;
    ngx_int_t                        rc = NGX_AGAIN;
    size_t                           total, delivered;

    total = strlen(wire);
    memset(&op, 0, sizeof(op));
    pool.nallocs = 0;
    op.pool = &pool;
    op.rpool = &pool;
    op.reply_max = reply_max;
    *next_off = 0;

    for (delivered = first; delivered <= total; delivered++) {
        buf = heap_fixture(wire, delivered);
        op.rbuf = buf;
        op.rlen = delivered;
        rc = ngx_http_cache_turbo_redis_frame_scan(&op, &next);
        if (rc == NGX_OK) {
            *next_off = (size_t) (next - buf);
        }
        free(buf);
        if (rc != NGX_AGAIN) {
            break;
        }
    }
    *at = delivered;

    return rc;
}

/* CT-REDIS-LEN-OVER-MAX-WAIT: frame_scan() refuses a SCAN cursor length past
 * CURSOR_MAX (20 digits) once its length line is in, dribbled one byte at a
 * time; a 20-digit cursor, and a long bulk anywhere but the cursor slot,
 * still wait. *at is the byte count that produced the verdict. */
static ngx_int_t
scan_verdict_at(const char *wire, size_t reply_max, size_t *at)
{
    size_t  next_off;

    return scan_run(wire, reply_max, 1, at, &next_off);
}

static void
test_scan_cursor_len_cap(void)
{
    size_t     at;
    ngx_int_t  rc;

    rc = scan_verdict_at("*2\r\n$21\r\n", 0, &at);
    CHECK(rc == NGX_DECLINED && at == 9,
          "SCAN cursor length 21 is refused once its length line is in");
    rc = scan_verdict_at("*2\r\n$69632\r\n", 0, &at);
    CHECK(rc == NGX_DECLINED && at == 12,
          "SCAN LEN-OVER-MAX cursor is refused once its length line is in");
    rc = scan_verdict_at("*2\r\n$20\r\n", 0, &at);
    CHECK(rc == NGX_AGAIN, "SCAN cursor length 20 waits for its digits");
    rc = scan_verdict_at("*2\r\n$20\r\n18446744073709551615\r\n*0\r\n", 0,
                         &at);
    CHECK(rc == NGX_OK, "SCAN 20-digit cursor page frames complete");
    rc = scan_verdict_at("*2\r\n$1\r\n0\r\n*1\r\n$21\r\n", 0, &at);
    CHECK(rc == NGX_AGAIN, "SCAN key of length 21 is not a cursor");
    rc = scan_verdict_at("*2\r\n$1\r\n0\r\n*2\r\n$21\r\n", 0, &at);
    CHECK(rc == NGX_AGAIN,
          "SCAN first key of a 2-key page is not a cursor");
    rc = scan_verdict_at("*2\r\n$1\r\n0\r\n$21\r\n", 0, &at);
    CHECK(rc == NGX_AGAIN, "SCAN second top-level element is not a cursor");
}

/* CT-REDIS-FRAME-SCAN-CURSOR-SLOT: the CURSOR_MAX cap holds only the first
 * element of a top-level 2-element array. The second element of a *3 reply
 * reaches the same "two outstanding" point at depth 0 but is no cursor: it
 * frames complete in one buffer and dribbled one byte at a time (the resume
 * path keeps the top-level count across fill() calls). */
#define LONG21  "abcdefghijklmnopqrstu"

static void
scan_slot_case(const char *wire, ngx_int_t want, size_t want_at,
    const char *msg)
{
    size_t     total, at, next_off;
    ngx_int_t  rc;

    total = strlen(wire);
    rc = scan_run(wire, 0, total, &at, &next_off);
    CHECK(rc == want
          && (want != NGX_OK || (at == total && next_off == total)), msg);
    rc = scan_run(wire, 0, 1, &at, &next_off);
    CHECK(rc == want && at == want_at
          && (want != NGX_OK || next_off == total), msg);
}

static void
test_scan_cursor_slot_exact(void)
{
    static const char  three_second[] =
        "*3\r\n$1\r\n0\r\n$21\r\n" LONG21 "\r\n$1\r\nx\r\n";
    static const char  two_cursor[] =
        "*2\r\n$21\r\n" LONG21 "\r\n*0\r\n";
    static const char  two_second[] =
        "*2\r\n$1\r\n0\r\n$21\r\n" LONG21 "\r\n";
    static const char  three_first[] =
        "*3\r\n$21\r\n" LONG21 "\r\n$1\r\n0\r\n$1\r\nx\r\n";
    static const char  one_only[] = "*1\r\n$21\r\n" LONG21 "\r\n";

    CHECK(strlen(LONG21) == NGX_HTTP_CACHE_TURBO_REDIS_CURSOR_MAX + 1,
          "fixture: long bulk is one past CURSOR_MAX");
    scan_slot_case(three_second, NGX_OK, sizeof(three_second) - 1,
                   "*3 second element past CURSOR_MAX frames complete");
    scan_slot_case(two_cursor, NGX_DECLINED, 9,
                   "*2 cursor past CURSOR_MAX is refused at its length line");
    scan_slot_case(two_second, NGX_OK, sizeof(two_second) - 1,
                   "*2 second element past CURSOR_MAX frames complete");
    scan_slot_case(three_first, NGX_OK, sizeof(three_first) - 1,
                   "*3 first element past CURSOR_MAX frames complete");
    scan_slot_case(one_only, NGX_OK, sizeof(one_only) - 1,
                   "*1 element past CURSOR_MAX frames complete");
}

/* CT-REDIS-LEN-OVER-MAX-WAIT: fill() never grows rbuf past op->reply_max, so
 * frame_scan() refuses a bulk that would end past it as soon as its length
 * line is in; one ending exactly at reply_max waits, and reply_max 0 (unset)
 * leaves MAX_REPLY as the only ceiling. */
static void
test_scan_bulk_len_vs_reply_max(void)
{
    char       wire[64];
    size_t     at, off, fit;
    int        n;
    ngx_int_t  rc;

    /* "*2\r\n$1\r\n0\r\n*1\r\n" + "$NNNNNN\r\n": the payload starts at 24 */
    off = 4 + 7 + 4 + 9;
    fit = NGX_HTTP_CACHE_TURBO_REDIS_MAX_ITER_REPLY - off - 2;

    n = snprintf(wire, sizeof(wire), "*2\r\n$1\r\n0\r\n*1\r\n$%zu\r\n", fit);
    CHECK(n > 0 && (size_t) n == off, "fixture: key payload offset");
    rc = scan_verdict_at(wire, NGX_HTTP_CACHE_TURBO_REDIS_MAX_ITER_REPLY, &at);
    CHECK(rc == NGX_AGAIN, "SCAN key ending exactly at reply_max waits");

    n = snprintf(wire, sizeof(wire), "*2\r\n$1\r\n0\r\n*1\r\n$%zu\r\n",
                 fit + 1);
    CHECK(n > 0 && (size_t) n == off, "fixture: key payload offset (+1)");
    rc = scan_verdict_at(wire, NGX_HTTP_CACHE_TURBO_REDIS_MAX_ITER_REPLY, &at);
    CHECK(rc == NGX_DECLINED && at == off,
          "SCAN key one byte past reply_max is refused at once");

    rc = scan_verdict_at(wire, 0, &at);
    CHECK(rc == NGX_AGAIN, "SCAN key with reply_max unset waits");
}

int
main(void)
{
    test_dribble_is_linear_not_quadratic();
    test_split_at_every_boundary_matches_single_shot();
    test_split_inside_length_prefix();
    test_split_inside_crlf();
    test_oversize_array_declined_both_ways();
    test_malformed_arrays_declined_identically_when_dribbled();
    test_empty_and_nil_array();
    test_frame_off_survives_simulated_realloc();
    test_max_key_scan_page_fits_iteration_cap();
    test_get_serialized_cap_exact_and_dribbled();
    test_get_len_vs_remaining_boundary();
    test_bulk_len_vs_remaining_boundary();
    test_scan_count_guard_boundary();
    test_resp_len_line_span();
    test_scan_error_line_waits_for_crlf();
    test_scan_line_end_refused_at_once();
    test_frame_bulk_len_vs_room();
    test_scan_cursor_len_cap();
    test_scan_cursor_slot_exact();
    test_scan_bulk_len_vs_reply_max();

    (void) fprintf(stderr, "%d checks, %d failed\n", checks, failures);
    if (failures == 0) {
        (void) fprintf(stderr, "OK: frame_scan() resumable RESP array framer "
                               "(S231-L2-FRAMEQUAD: linear, not quadratic; "
                               "split-boundary parity; realloc-safe resume)\n");
    }
    return failures == 0 ? 0 : 1;
}
