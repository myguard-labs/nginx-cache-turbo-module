/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Unit tests for the warm fetch response head parser (WS-FETCH-1XX).
 * src/ngx_http_cache_turbo_fetch.c is included whole, so the phase machine
 * under test is the production ngx_http_cache_turbo_fetch_process(); it is
 * linked with the configured nginx tree's real ngx_http_parse.c and
 * ngx_string.c, the parsers the fetch runs over the response bytes.
 *
 * The claim: interim (1xx) response heads before the final one are skipped,
 * any number of them, with their header fields ignored; 101 Switching
 * Protocols still fails (no upgrade was asked for); and every head byte,
 * interim ones included, stays inside the one WARM_FETCH_HEADER_MAX buffer,
 * so an endless 1xx stream ends as MALFORMED instead of looping.
 *
 * Groups: positive (103 / 100 / several heads, byte-by-byte split, interim
 * header fields that would fail or change a final head), boundary (heads
 * filling the buffer exactly, and one byte over) and negative (101, a non-200
 * after a 1xx, a malformed interim head, an endless 1xx stream). Every
 * unrelated outward call is an aborting stub (test_fetch_burst_stubs.c built
 * with TEST_FETCH_LINK_PARSERS).
 *
 *   make -C ci/tests/unit check-fetch-head   (needs a configured nginx tree)
 */

#include "../../../src/ngx_http_cache_turbo_fetch.c"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>


#define HEAD_MAX  NGX_HTTP_CACHE_TURBO_WARM_FETCH_HEADER_MAX


/* ---- the nginx process globals fetch.c and the linked files read ------ */

volatile ngx_msec_t        ngx_current_msec;
volatile ngx_cycle_t      *ngx_cycle;
ngx_uint_t                 ngx_exiting;
sig_atomic_t               ngx_quit;
sig_atomic_t               ngx_terminate;
ngx_rbtree_t               ngx_event_timer_rbtree;
ngx_module_t               ngx_http_core_module;
ngx_module_t               ngx_http_cache_turbo_module;


void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
}


ngx_int_t
ngx_handle_read_event(ngx_event_t *rev, ngx_uint_t flags)
{
    (void) fprintf(stderr, "FAIL unexpected call: ngx_handle_read_event\n");
    abort();
}


/* ---- harness ---------------------------------------------------------- */

static int failures = 0;
static int checks = 0;

#define CHECK(cond, msg)                                                     \
    do {                                                                     \
        checks++;                                                            \
        if (!(cond)) {                                                       \
            failures++;                                                      \
            (void) fprintf(stderr, "FAIL %s:%d: %s: %s\n", __FILE__,         \
                           __LINE__, test_name, (msg));                      \
        }                                                                    \
    } while (0)

#define HEAD_MORE  "the response header is larger than the header buffer"

static const char                    *test_name;
static ngx_log_t                      test_log;
static ngx_http_request_t             test_r;
static ngx_connection_t               test_c;
static ngx_http_cache_turbo_fetch_t   test_f;
static u_char                         test_in[HEAD_MAX];
static u_char                         test_wire[4 * HEAD_MAX];
static size_t                         test_fed;


/* A fresh collecting fetch right after the request was sent: status phase,
 * the head buffer exactly as fetch_prepare() lays it out. */
static void
setup(const char *name)
{
    test_name = name;
    test_fed = 0;

    if (test_f.pool != NULL) {
        ngx_destroy_pool(test_f.pool);
    }

    ngx_memzero(&test_f, sizeof(test_f));
    ngx_memzero(&test_r, sizeof(test_r));
    ngx_memzero(&test_c, sizeof(test_c));

    test_f.pool = ngx_create_pool(4096, &test_log);
    if (test_f.pool == NULL) {
        (void) fprintf(stderr, "FAIL pool\n");
        exit(1);
    }

    test_f.log = &test_log;
    /* --with-debug parsers log through r->connection->log, as fetch.c sets
     * f->r->connection = c. */
    test_c.log = &test_log;
    test_r.connection = &test_c;
    test_f.r = &test_r;
    test_f.in.start = test_in;
    test_f.in.pos = test_in;
    test_f.in.last = test_in;
    test_f.in.end = test_in + sizeof(test_in);
    test_f.in.temporary = 1;
    test_f.phase = NGX_HTTP_CACHE_TURBO_FETCH_PHASE_STATUS;
    test_f.cap = 1024 * 1024;
    test_f.length = -1;
    test_f.collect = 1;
}


/* The read handler's loop: append up to `step` bytes after in.last, then
 * process; stop at the first result other than NGX_AGAIN. NGX_AGAIN at the
 * end means every byte was consumed and more are wanted. */
static ngx_int_t
feed(const u_char *data, size_t len, size_t step)
{
    size_t     n;
    ngx_int_t  rc;

    while (len) {
        n = ngx_min(step, len);
        n = ngx_min(n, (size_t) (test_f.in.end - test_f.in.last));

        if (n == 0) {
            /* the read handler would recv() into zero bytes forever */
            (void) fprintf(stderr, "FAIL %s: no room and no verdict\n",
                           test_name);
            failures++;
            return NGX_DECLINED;
        }

        ngx_memcpy(test_f.in.last, data, n);
        test_f.in.last += n;
        data += n;
        len -= n;
        test_fed += n;

        rc = ngx_http_cache_turbo_fetch_process(&test_f);
        if (rc != NGX_AGAIN) {
            return rc;
        }
    }

    return NGX_AGAIN;
}


static ngx_int_t
feed_str(const char *s, size_t step)
{
    return feed((const u_char *) s, strlen(s), step);
}


static ngx_uint_t
reason_is(const char *want)
{
    return test_f.reason != NULL && strcmp(test_f.reason, want) == 0;
}


static ngx_uint_t
body_is(const char *want)
{
    size_t  len = strlen(want);

    return test_f.res.body.len == len
           && ngx_memcmp(test_f.res.body.data, want, len) == 0;
}


/* Appends `count` interim heads at p, each padded with a Link field to
 * exactly `each` bytes (each >= 40); returns the new end. */
static u_char *
wire_heads(u_char *p, ngx_uint_t count, size_t each)
{
    size_t      pad;
    ngx_uint_t  i;

#define WIRE_PRE   "HTTP/1.1 103 Early Hints\r\nLink: <"
#define WIRE_POST  ">\r\n\r\n"

    pad = each - (sizeof(WIRE_PRE) - 1) - (sizeof(WIRE_POST) - 1);

    for (i = 0; i < count; i++) {
        p = ngx_cpymem(p, WIRE_PRE, sizeof(WIRE_PRE) - 1);
        ngx_memset(p, 'a', pad);
        p += pad;
        p = ngx_cpymem(p, WIRE_POST, sizeof(WIRE_POST) - 1);
    }

    return p;
}


/* ---- positive --------------------------------------------------------- */

#define FINAL_OK  "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

static void
test_early_hints_skipped(void)
{
    ngx_int_t  rc;

    setup("early_hints_skipped");
    rc = feed_str("HTTP/1.1 103 Early Hints\r\n"
                  "Link: </s.css>; rel=preload; as=style\r\n\r\n"
                  "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Cache: HIT\r\n"
                  "\r\nok", 4096);

    CHECK(rc == NGX_OK, "a 103 before the 200 did not complete the fetch");
    CHECK(test_f.outcome == NGX_HTTP_CACHE_TURBO_FETCH_OK, "outcome");
    CHECK(test_f.res.status == 200, "the final status is not recorded");
    CHECK(test_f.res.bytes == 2 && body_is("ok"), "final body");
    CHECK(test_f.res.hit == 1, "final X-Cache: HIT lost");
}


static void
test_continue_skipped(void)
{
    setup("continue_skipped");
    CHECK(feed_str("HTTP/1.1 100 Continue\r\n\r\n" FINAL_OK, 4096) == NGX_OK,
          "a 100 Continue before the 200 did not complete the fetch");
    CHECK(test_f.res.status == 200 && body_is("ok"), "final status/body");
}


/* 100, 102, 103 and 199 in a row, then a chunked 200. */
static void
test_many_interim_skipped(void)
{
    setup("many_interim_skipped");
    CHECK(feed_str("HTTP/1.1 100 Continue\r\n\r\n"
                   "HTTP/1.1 102 Processing\r\n\r\n"
                   "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n"
                   "HTTP/1.1 199 Misc\r\nX-A: b\r\n\r\n"
                   "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                   "3\r\nabc\r\n0\r\n\r\n", 4096) == NGX_OK,
          "four interim heads before a chunked 200");
    CHECK(test_f.res.status == 200 && body_is("abc"), "final status/body");
}


/* Every split point: the status line or a header of an interim head may
 * end in any read. */
static void
test_byte_by_byte(void)
{
    setup("byte_by_byte");
    CHECK(feed_str("HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n"
                   "HTTP/1.1 100 Continue\r\n\r\n" FINAL_OK, 1) == NGX_OK,
          "interim heads fed one byte per read");
    CHECK(test_f.res.status == 200 && body_is("ok"), "final status/body");
}


/* Framing and cache fields of an interim head are not the final response's:
 * each of these would fail or change the final head if it were applied. */
static void
test_interim_fields_ignored(void)
{
    setup("interim_fields_ignored");
    CHECK(feed_str("HTTP/1.1 103 Early Hints\r\nContent-Length: 999\r\n"
                   "Transfer-Encoding: gzip\r\nX-Cache: HIT\r\n\r\n"
                   FINAL_OK, 4096) == NGX_OK,
          "Content-Length/Transfer-Encoding of a 103 were applied");
    CHECK(test_f.res.bytes == 2 && body_is("ok"), "final body");
    CHECK(test_f.res.hit == 0, "X-Cache: HIT of a 103 counted as a hit");
}


/* Control: no interim head, unchanged behaviour. */
static void
test_plain_200(void)
{
    setup("plain_200");
    CHECK(feed_str(FINAL_OK, 4096) == NGX_OK, "plain 200");
    CHECK(test_f.res.status == 200 && body_is("ok"), "final status/body");
}


/* ---- boundary --------------------------------------------------------- */

#define FINAL_EMPTY  "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"

/* Interim heads plus the final head fill the head buffer exactly. */
static void
test_heads_fill_buffer(void)
{
    u_char  *p;
    size_t   final = sizeof(FINAL_EMPTY) - 1, each;

    setup("heads_fill_buffer");
    each = (HEAD_MAX - final) / 16;
    p = wire_heads(test_wire, 15, each);
    p = wire_heads(p, 1, HEAD_MAX - final - 15 * each);
    p = ngx_cpymem(p, FINAL_EMPTY, final);

    CHECK((size_t) (p - test_wire) == HEAD_MAX,
          "fixture is not exactly the buffer size");
    CHECK(feed(test_wire, p - test_wire, 1000) == NGX_OK,
          "heads filling the buffer exactly did not complete the fetch");
    CHECK(test_f.res.status == 200 && test_f.res.bytes == 0,
          "final status/body");
}


/* The same total with one more byte: the final head no longer fits. */
static void
test_heads_one_byte_over(void)
{
    u_char  *p;
    size_t   final = sizeof(FINAL_EMPTY) - 1, each;

    setup("heads_one_byte_over");
    each = (HEAD_MAX - final) / 16;
    p = wire_heads(test_wire, 15, each);
    p = wire_heads(p, 1, HEAD_MAX - final - 15 * each + 1);
    p = ngx_cpymem(p, FINAL_EMPTY, final);

    CHECK((size_t) (p - test_wire) == HEAD_MAX + 1,
          "fixture is not one byte over the buffer size");
    CHECK(feed(test_wire, p - test_wire, 1000) == NGX_ERROR,
          "a head one byte over the buffer was accepted");
    CHECK(test_f.outcome == NGX_HTTP_CACHE_TURBO_FETCH_MALFORMED
          && reason_is(HEAD_MORE), "outcome/reason");
    CHECK(test_fed == HEAD_MAX, "bytes read past the head buffer");
}


/* ---- negative --------------------------------------------------------- */

static void
test_switching_protocols_fails(void)
{
    setup("switching_protocols_fails");
    CHECK(feed_str("HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n"
                   FINAL_OK, 4096) == NGX_ERROR, "a 101 was skipped");
    CHECK(test_f.outcome == NGX_HTTP_CACHE_TURBO_FETCH_STATUS
          && test_f.res.status == 101, "outcome/status");
}


static void
test_interim_then_404_fails(void)
{
    setup("interim_then_404_fails");
    CHECK(feed_str("HTTP/1.1 103 Early Hints\r\n\r\n"
                   "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
                   4096) == NGX_ERROR, "a 404 after a 103 was accepted");
    CHECK(test_f.outcome == NGX_HTTP_CACHE_TURBO_FETCH_STATUS
          && test_f.res.status == 404, "outcome/final status");
}


static void
test_malformed_interim_fails(void)
{
    static const char  wire[] = "HTTP/1.1 103 Early Hints\r\nX-A: b\0c\r\n\r\n"
                                FINAL_OK;

    setup("malformed_interim_fails");
    CHECK(feed((const u_char *) wire, sizeof(wire) - 1, 4096) == NGX_ERROR,
          "a NUL in a 103 header field was accepted");
    CHECK(test_f.outcome == NGX_HTTP_CACHE_TURBO_FETCH_MALFORMED
          && reason_is("invalid header line"), "outcome/reason");
}


/* A peer that sends 103 heads forever: the fetch ends once the head buffer
 * is full, having read no more than it. */
static void
test_endless_interim_bounded(void)
{
    size_t      len;
    ngx_int_t   rc;
    ngx_uint_t  rounds;

    setup("endless_interim_bounded");
    len = wire_heads(test_wire, 64, 64) - test_wire;

    rc = NGX_AGAIN;
    for (rounds = 0; rc == NGX_AGAIN && rounds < 64; rounds++) {
        rc = feed(test_wire, len, 512);
    }

    CHECK(rc == NGX_ERROR, "an endless 1xx stream never ended the fetch");
    CHECK(test_f.outcome == NGX_HTTP_CACHE_TURBO_FETCH_MALFORMED
          && reason_is(HEAD_MORE), "outcome/reason");
    CHECK(test_fed == HEAD_MAX, "head bytes read is not the buffer size");
    CHECK(test_f.res.status == 103, "last status is not the interim one");
}


/* ---- invalid_header skip against framing (PR750-CR10-HDR-BEFORE-CL) ---- */

/* nginx's parser marks a name holding '.' invalid but still returns the line;
 * the fetch skips it. Framing must be the same wherever that line sits. */
static const char *const inv_wires[] = {
    "HTTP/1.1 200 OK\r\nX.Dotted: 1\r\nContent-Length: 2\r\n\r\nok",
    "HTTP/1.1 200 OK\r\nX.A: 1\r\nX.B: 2\r\nContent-Length: 2\r\n\r\nok",
    "HTTP/1.1 200 OK\r\nContent.Length: 999\r\nContent-Length: 2\r\n\r\nok",
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX.Dotted: 1\r\n\r\nok",
    "HTTP/1.1 200 OK\r\nX.Dotted: Content-Length: 99\r\n"
        "Content-Length: 2\r\n\r\nok",
    "HTTP/1.1 103 Early Hints\r\nX.I: 1\r\n\r\n"
        "HTTP/1.1 200 OK\r\nX.Dotted: 1\r\nContent-Length: 2\r\n\r\nok",
    NULL
};


static void
inv_check(const char *label)
{
    CHECK(test_f.outcome == NGX_HTTP_CACHE_TURBO_FETCH_OK, label);
    CHECK(test_f.res.status == 200, label);
    CHECK(test_f.res.bytes == 2 && body_is("ok"), label);
}


static void
test_invalid_header_before_cl(void)
{
    ngx_uint_t  i;

    for (i = 0; inv_wires[i] != NULL; i++) {
        setup("invalid_header_before_cl");
        CHECK(feed_str(inv_wires[i], 4096) == NGX_OK,
              "a dotted header line lost the Content-Length framing");
        inv_check("dotted header line: final body");
    }

    setup("invalid_header_before_cl_chunked");
    CHECK(feed_str("HTTP/1.1 200 OK\r\nX.Dotted: 1\r\n"
                   "Transfer-Encoding: chunked\r\n\r\n"
                   "3\r\nabc\r\n0\r\n\r\n", 4096) == NGX_OK,
          "a dotted header line lost the chunked framing");
    CHECK(test_f.outcome == NGX_HTTP_CACHE_TURBO_FETCH_OK,
          "chunked dotted header line: outcome");
    CHECK(test_f.res.status == 200,
          "chunked dotted header line: final status");
    CHECK(body_is("abc"), "chunked body");
}


/* The invalid flag is per line: a valid field after a dotted one counts. */
static void
test_invalid_header_flag_not_sticky(void)
{
    setup("invalid_header_flag_not_sticky");
    CHECK(feed_str("HTTP/1.1 200 OK\r\nX.A: 1\r\nX-Cache: HIT\r\n"
                   "Content-Length: 2\r\n\r\nok", 4096) == NGX_OK,
          "fetch with a dotted line before X-Cache");
    CHECK(test_f.res.hit == 1, "X-Cache after a dotted line was skipped");
    inv_check("final body");
}


/* A skipped line is not a free pass: a real duplicate still fails. */
static void
test_invalid_header_no_dup_rescue(void)
{
    setup("invalid_header_no_dup_rescue");
    CHECK(feed_str("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX.A: 1\r\n"
                   "Content-Length: 2\r\n\r\nok", 4096) == NGX_ERROR,
          "a duplicate Content-Length around a dotted line was accepted");
    CHECK(test_f.outcome == NGX_HTTP_CACHE_TURBO_FETCH_MALFORMED
          && reason_is("duplicate Content-Length"), "outcome/reason");
}


/* The head split across two reads at every offset (inside the dotted line
 * and inside Content-Length included), plus fixed small steps. */
static void
test_invalid_header_split_heads(void)
{
    static const size_t  steps[] = { 1, 2, 3, 5, 7 };
    size_t               len, k, j;
    ngx_uint_t           i;
    ngx_int_t            rc;
    const u_char        *w;

    for (i = 0; inv_wires[i] != NULL; i++) {
        w = (const u_char *) inv_wires[i];
        len = strlen(inv_wires[i]);

        for (k = 1; k < len; k++) {
            setup("invalid_header_split_heads");
            rc = feed(w, k, k);
            CHECK(rc == NGX_AGAIN || rc == NGX_OK, "first read verdict");
            if (rc == NGX_AGAIN) {
                rc = feed(w + k, len - k, len - k);
            }
            CHECK(rc == NGX_OK, "split head did not complete the fetch");
            inv_check("split head: final body");
        }

        for (j = 0; j < sizeof(steps) / sizeof(steps[0]); j++) {
            setup("invalid_header_split_steps");
            CHECK(feed(w, len, steps[j]) == NGX_OK,
                  "stepped head did not complete the fetch");
            inv_check("stepped head: final body");
        }
    }
}


int
main(void)
{
    ngx_pagesize = (ngx_uint_t) getpagesize();
    test_log.log_level = NGX_LOG_NOTICE;

    test_early_hints_skipped();
    test_continue_skipped();
    test_many_interim_skipped();
    test_byte_by_byte();
    test_interim_fields_ignored();
    test_plain_200();
    test_heads_fill_buffer();
    test_heads_one_byte_over();
    test_switching_protocols_fails();
    test_interim_then_404_fails();
    test_malformed_interim_fails();
    test_endless_interim_bounded();
    test_invalid_header_before_cl();
    test_invalid_header_flag_not_sticky();
    test_invalid_header_no_dup_rescue();
    test_invalid_header_split_heads();

    if (test_f.pool != NULL) {
        ngx_destroy_pool(test_f.pool);
    }

    if (failures != 0) {
        (void) fprintf(stderr, "test_fetch_head: %d of %d checks FAILED\n",
                       failures, checks);
        return 1;
    }

    (void) printf("test_fetch_head: %d checks passed\n", checks);
    return 0;
}
