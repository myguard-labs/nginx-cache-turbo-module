/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Unit tests for the shipped memcached GET reply parser. The parser body is
 * extracted from src/ngx_http_cache_turbo_memcached.c via
 * ci/fuzz/generated_mc_parser.inc, so this exercises production code.
 */

#include "../../fuzz/ngx_shim_mc.h"
#include "../../fuzz/generated_mc_parser.inc"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static ngx_int_t
parse_once(u_char *buf, size_t len, u_char **blob, size_t *blob_len,
    size_t *consumed)
{
    ngx_http_cache_turbo_mc_op_t  op;

    op.rbuf = buf;
    op.rlen = len;
    op.key.data = (u_char *) "ct:k";
    op.key.len = sizeof("ct:k") - 1;
    *blob = NULL;
    *blob_len = 0;
    *consumed = 0;

    return ngx_http_cache_turbo_mc_parse(&op, blob, blob_len, consumed);
}

static ngx_int_t
parse_dribbled(u_char *buf, size_t total, u_char **blob, size_t *blob_len,
    size_t *consumed)
{
    size_t     delivered;
    ngx_int_t  rc = NGX_AGAIN;

    *blob = NULL;
    *blob_len = 0;
    *consumed = 0;

    for (delivered = 1; delivered <= total; delivered++) {
        rc = parse_once(buf, delivered, blob, blob_len, consumed);
        if (rc != NGX_AGAIN) {
            break;
        }
    }

    return rc;
}

static void
check_split_parity(const char *fixture, ngx_int_t expected,
    const char *label)
{
    u_char     buf[256];
    u_char    *blob_one, *blob_split;
    size_t     blob_len_one, blob_len_split, consumed_one, consumed_split;
    size_t     total;
    ngx_int_t  rc_one, rc_split;

    total = strlen(fixture);
    memcpy(buf, fixture, total);

    rc_one = parse_once(buf, total, &blob_one, &blob_len_one, &consumed_one);
    rc_split = parse_dribbled(buf, total, &blob_split, &blob_len_split,
                              &consumed_split);

    CHECK(rc_one == expected, label);
    CHECK(rc_split == expected,
          "memcached parser preserves verdict under every-byte delivery");
    CHECK(consumed_one == consumed_split,
          "memcached parser preserves consumed offset under every-byte delivery");
    CHECK(blob_len_one == blob_len_split,
          "memcached parser preserves blob length under every-byte delivery");
    if (expected == NGX_OK && rc_one == NGX_OK && rc_split == NGX_OK
        && blob_one != NULL && blob_split != NULL)
    {
        CHECK(blob_one - buf == blob_split - buf,
              "memcached parser preserves blob offset under every-byte delivery");
        CHECK(memcmp(blob_one, blob_split, blob_len_one) == 0,
              "memcached parser preserves blob bytes under every-byte delivery");
    } else {
        CHECK(blob_split == NULL && blob_len_split == 0,
              "non-hit memcached parser result hands back no blob");
    }
}

/* HARD-L3c: a complete hit followed by more bytes is refused one-shot, while
 * a delivery that stops right after the frame sees an exact hit (the parser
 * cannot know about bytes that have not arrived). */
static void
check_hit_then_trail(void)
{
    static const char  hit[] = "VALUE ct:k 0 5\r\nhello\r\nEND\r\n";
    static const char  all[] = "VALUE ct:k 0 5\r\nhello\r\nEND\r\nEND\r\n";
    u_char             buf[64];
    u_char            *blob;
    size_t             blob_len, consumed;
    ngx_int_t          rc;

    memcpy(buf, all, sizeof(all));

    rc = parse_once(buf, sizeof(all) - 1, &blob, &blob_len, &consumed);
    CHECK(rc == NGX_ERROR, "hit followed by an unsolicited END is refused");
    CHECK(blob == NULL && blob_len == 0, "refused hit hands back no blob");

    rc = parse_once(buf, sizeof(all) - 2, &blob, &blob_len, &consumed);
    CHECK(rc == NGX_ERROR, "hit followed by a partial line is refused");

    rc = parse_once(buf, sizeof(hit) - 1, &blob, &blob_len, &consumed);
    CHECK(rc == NGX_OK && consumed == sizeof(hit) - 1 && blob_len == 5,
          "the exact hit frame alone is a hit");
}

/* CT-STATS-OUTCOMES: the definitive miss is exactly one "END" line. Bytes
 * behind it are refused one-shot (they must not arm the L13 memo or pass as
 * an uncounted miss), while a delivery that stops right after the line sees
 * the exact miss. */
static void
check_miss_then_trail(void)
{
    static const char  all[] = "END\r\nEND\r\n";
    u_char             buf[16];
    u_char            *blob;
    size_t             blob_len, consumed;
    ngx_int_t          rc;

    memcpy(buf, all, sizeof(all));

    rc = parse_once(buf, sizeof(all) - 1, &blob, &blob_len, &consumed);
    CHECK(rc == NGX_ERROR, "miss followed by a second END is refused");

    rc = parse_once(buf, sizeof("END\r\nE") - 1, &blob, &blob_len, &consumed);
    CHECK(rc == NGX_ERROR, "miss followed by one trailing byte is refused");
    CHECK(blob == NULL && blob_len == 0, "refused miss hands back no blob");

    rc = parse_once(buf, sizeof("END\r\n") - 1, &blob, &blob_len, &consumed);
    CHECK(rc == NGX_DECLINED && consumed == sizeof("END\r\n") - 1,
          "the exact END line alone is a miss");
}

/* HARD-B4: <bytes> equal to the data bytes before the "\r\nEND\r\n" trailer
 * is a complete hit; <bytes> one larger is incomplete (NGX_AGAIN). Each
 * fixture sits in an exact-size heap block so ASan (check-mc-parse) flags any
 * read past the delivered bytes. */
static void
check_bytes_vs_remaining_boundary(void)
{
    static const char   exact[] = "VALUE ct:k 0 5\r\nhello\r\nEND\r\n";
    static const char   over[] = "VALUE ct:k 0 6\r\nhello\r\nEND\r\n";
    u_char             *buf;
    u_char             *blob;
    size_t              blob_len, consumed;
    ngx_int_t           rc;

    buf = malloc(sizeof(exact) - 1);
    if (buf == NULL) {
        (void) fprintf(stderr, "bytes boundary: out of memory\n");
        exit(2);
    }
    memcpy(buf, exact, sizeof(exact) - 1);
    rc = parse_once(buf, sizeof(exact) - 1, &blob, &blob_len, &consumed);
    CHECK(rc == NGX_OK, "<bytes> == remaining data bytes parses complete");
    CHECK(rc == NGX_OK && blob == buf + 16 && blob_len == 5
          && consumed == sizeof(exact) - 1,
          "<bytes> == remaining hands back the whole value");
    free(buf);

    buf = malloc(sizeof(over) - 1);
    if (buf == NULL) {
        (void) fprintf(stderr, "bytes boundary: out of memory\n");
        exit(2);
    }
    memcpy(buf, over, sizeof(over) - 1);
    rc = parse_once(buf, sizeof(over) - 1, &blob, &blob_len, &consumed);
    CHECK(rc == NGX_AGAIN, "<bytes> == remaining + 1 is incomplete (AGAIN)");
    CHECK(blob == NULL && blob_len == 0, "incomplete VALUE hands back no blob");
    free(buf);
}

int
main(void)
{
    check_split_parity("VALUE ct:k 0 5\r\nhello\r\nEND\r\n", NGX_OK,
                       "complete VALUE reply parses as a hit");
    check_split_parity("VALUE ct:k 0 0\r\n\r\nEND\r\n", NGX_OK,
                       "empty VALUE reply parses as a hit");
    check_split_parity("VALUE ct:k 0 5 99\r\nhello\r\nEND\r\n", NGX_OK,
                       "VALUE reply with CAS parses as a hit");
    check_split_parity("END\r\n", NGX_DECLINED,
                       "complete END reply parses as a miss");
    check_split_parity("VALUE ct:k 0 5\r\nhello\r\nJUNK\r\n", NGX_ERROR,
                       "hostile VALUE trailer is rejected");
    check_split_parity("VALUE ct:k 0 -1\r\n\r\nEND\r\n", NGX_ERROR,
                       "negative VALUE length is rejected");
    check_split_parity("CLIENT_ERROR bad\r\n", NGX_ERROR,
                       "memcached error line is not mistaken for a miss");
    check_split_parity("SERVER_ERROR busy\r\n", NGX_ERROR,
                       "memcached server error is not mistaken for a miss");
    check_split_parity("STORED\r\n", NGX_ERROR,
                       "SET ack is not accepted as a GET reply");

    /* CT-STATS-OUTCOMES: a bare LF before the first line's CR is refused at
     * once, not waited on until the read timeout; a line that so far ends
     * on its CR still waits for the LF. */
    check_split_parity("ERROR\n", NGX_ERROR,
                       "error line ended by a bare LF is refused");
    check_split_parity("SERVER_ERROR a\nb\r\n", NGX_ERROR,
                       "bare LF inside an error line is refused");
    check_split_parity("END\n", NGX_ERROR,
                       "END ended by a bare LF is not a miss");
    check_split_parity("VALUE ct:k 0 5\nhello\r\nEND\r\n", NGX_ERROR,
                       "VALUE header ended by a bare LF is refused");
    check_split_parity("ERROR\r", NGX_AGAIN,
                       "error line ending on its CR waits for the LF");
    check_split_parity("END\r", NGX_AGAIN,
                       "END ending on its CR waits for the LF");

    /* HARD-L3c: <flags> is a decimal u32. */
    check_split_parity("VALUE ct:k 4294967295 5\r\nhello\r\nEND\r\n", NGX_OK,
                       "flags at u32 max parses as a hit");
    check_split_parity("VALUE ct:k 0004294967295 5\r\nhello\r\nEND\r\n",
                       NGX_OK, "leading zeros in flags stay within u32");
    check_split_parity("VALUE ct:k 4294967296 5\r\nhello\r\nEND\r\n",
                       NGX_ERROR, "flags one past u32 max is rejected");
    check_split_parity("VALUE ct:k 4294967300 5\r\nhello\r\nEND\r\n",
                       NGX_ERROR, "flags over u32 in the last digit is rejected");
    check_split_parity("VALUE ct:k 99999999999999999999999 5\r\nhello\r\n"
                       "END\r\n", NGX_ERROR, "huge flags are rejected");
    check_split_parity("VALUE ct:k x1 5\r\nhello\r\nEND\r\n", NGX_ERROR,
                       "non-digit flags are rejected");
    check_split_parity("VALUE ct:k -1 5\r\nhello\r\nEND\r\n", NGX_ERROR,
                       "negative flags are rejected");
    check_split_parity("VALUE ct:k  5\r\nhello\r\nEND\r\n", NGX_ERROR,
                       "empty flags are rejected");

    /* HARD-L3c: the VALUE line must name the requested key. */
    check_split_parity("VALUE ct:x 0 5\r\nhello\r\nEND\r\n", NGX_ERROR,
                       "VALUE for another key is rejected");
    check_split_parity("VALUE ct:kk 0 5\r\nhello\r\nEND\r\n", NGX_ERROR,
                       "VALUE key extending the requested key is rejected");
    check_split_parity("VALUE ct: 0 5\r\nhello\r\nEND\r\n", NGX_ERROR,
                       "VALUE key prefix of the requested key is rejected");
    check_split_parity("VALUE  0 5\r\nhello\r\nEND\r\n", NGX_ERROR,
                       "empty VALUE key is rejected");

    check_hit_then_trail();
    check_miss_then_trail();
    check_bytes_vs_remaining_boundary();

    (void) fprintf(stderr, "%d checks, %d failed\n", checks, failures);
    if (failures == 0) {
        (void) fprintf(stderr, "OK: memcached parser split-boundary parity\n");
    }
    return failures == 0 ? 0 : 1;
}
