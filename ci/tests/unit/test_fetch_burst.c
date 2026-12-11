/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Unit tests for the warm fetch read burst cap (WS-FETCH-BURST-YIELD).
 * src/ngx_http_cache_turbo_fetch.c is included whole, so the read handler
 * under test is the production one; it compiles against the real headers of
 * a configured nginx tree and links that tree's ngx_event_posted.c, whose
 * ngx_event_process_posted() and ngx_event_move_posted_next() are exactly
 * what ngx_process_events_and_timers() runs (ngx_event.c: posted_next is
 * moved before epoll_wait and timer expiry, ngx_posted_events is drained
 * after them). The peer is a recv() stub that keeps the socket full.
 *
 * The claim: after NGX_HTTP_CACHE_TURBO_FETCH_READ_BURST reads one posted
 * pass returns to the event loop, with the read event waiting in
 * ngx_posted_next_events; reposting to ngx_posted_events would be drained
 * again in the same pass, so epoll and timers would never run.
 *
 * Groups: positive (capped bursts yield, the next loop iteration resumes the
 * read with ev->ready set), boundary (a burst of exactly the cap, one short of
 * it) and negative (EAGAIN before the cap re-arms the read event and posts
 * nothing). Every unrelated outward call is an aborting stub
 * (test_fetch_burst_stubs.c).
 *
 *   make -C ci/tests/unit check-fetch-burst   (needs a configured nginx tree)
 */

#include "../../../src/ngx_http_cache_turbo_fetch.c"

#include <stdio.h>
#include <stdlib.h>


#define BURST  NGX_HTTP_CACHE_TURBO_FETCH_READ_BURST


/* ---- the nginx process globals fetch.c reads -------------------------- */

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


static ngx_uint_t  handle_read_calls;

ngx_int_t
ngx_handle_read_event(ngx_event_t *rev, ngx_uint_t flags)
{
    handle_read_calls++;
    return NGX_OK;
}


/* ---- the peer: data on every recv() until `full` reads, then EAGAIN ---- */

static ngx_uint_t  recv_calls;
static ngx_uint_t  recv_full;

static ssize_t
test_recv(ngx_connection_t *c, u_char *buf, size_t size)
{
    recv_calls++;

    if (recv_calls > recv_full || size == 0) {
        return NGX_AGAIN;
    }

    buf[0] = 'x';
    return 1;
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

static const char                    *test_name;
static ngx_log_t                      test_log;
static ngx_cycle_t                    test_cycle;
static ngx_connection_t               test_c;
static ngx_event_t                    test_rev;
static ngx_http_cache_turbo_fetch_t   test_f;
static u_char                         test_in[16];


static ngx_uint_t
queued_in(ngx_queue_t *queue, ngx_event_t *ev)
{
    ngx_queue_t  *q;

    for (q = ngx_queue_head(queue);
         q != ngx_queue_sentinel(queue);
         q = ngx_queue_next(q))
    {
        if (q == &ev->queue) {
            return 1;
        }
    }

    return 0;
}


/* A page fetch in its body phase with far more Content-Length left than
 * the peer will send: every read is consumed and processing wants more. */
static void
setup(const char *name, ngx_uint_t full)
{
    test_name = name;

    ngx_queue_init(&ngx_posted_events);
    ngx_queue_init(&ngx_posted_next_events);
    ngx_queue_init(&ngx_posted_accept_events);

    recv_calls = 0;
    recv_full = full;
    handle_read_calls = 0;

    ngx_memzero(&test_f, sizeof(test_f));
    ngx_memzero(&test_c, sizeof(test_c));
    ngx_memzero(&test_rev, sizeof(test_rev));

    test_f.log = &test_log;
    test_f.c = &test_c;
    test_f.in.start = test_in;
    test_f.in.pos = test_in;
    test_f.in.last = test_in;
    test_f.in.end = test_in + sizeof(test_in);
    test_f.phase = NGX_HTTP_CACHE_TURBO_FETCH_PHASE_BODY;
    test_f.mode = NGX_HTTP_CACHE_TURBO_FETCH_BODY_LENGTH;
    test_f.cap = (off_t) 1 << 30;
    test_f.rest = (off_t) 1 << 30;
    test_f.length = test_f.rest;

    test_c.data = &test_f;
    test_c.log = &test_log;
    test_c.read = &test_rev;
    test_c.recv = test_recv;

    test_rev.data = &test_c;
    test_rev.log = &test_log;
    test_rev.handler = ngx_http_cache_turbo_fetch_read;
    test_rev.ready = 1;

    /* the read event fires (as epoll would deliver it, via the queue) */
    ngx_post_event(&test_rev, &ngx_posted_events);
}


/* One ngx_process_events_and_timers() iteration, minus epoll and timers:
 * move posted_next (setting ready), then drain ngx_posted_events. */
static void
loop_iteration(void)
{
    if (!ngx_queue_empty(&ngx_posted_next_events)) {
        ngx_event_move_posted_next(&test_cycle);
    }
    ngx_event_process_posted(&test_cycle, &ngx_posted_events);
}


/* ---- positive --------------------------------------------------------- */

/* The row: a peer that keeps the socket full. Each pass stops at the cap
 * and returns to the loop with the event in posted_next; the next
 * iteration resumes it. */
static void
test_capped_burst_yields(void)
{
    setup("capped_burst_yields", 3 * BURST + 5);

    ngx_event_process_posted(&test_cycle, &ngx_posted_events);

    CHECK(recv_calls == BURST,
          "one posted pass read past the burst cap (no yield)");
    CHECK(test_rev.posted, "capped read not re-posted");
    CHECK(queued_in(&ngx_posted_next_events, &test_rev),
          "capped read not queued for the next loop iteration");
    CHECK(ngx_queue_empty(&ngx_posted_events),
          "capped read left in the queue being drained");
    CHECK(handle_read_calls == 0, "read event re-armed while data is left");
    CHECK(test_f.res.bytes == (off_t) BURST, "bytes of the first burst");

    test_rev.ready = 0;
    ngx_event_move_posted_next(&test_cycle);
    CHECK(test_rev.ready == 1, "posted_next did not mark the event ready");
    ngx_event_process_posted(&test_cycle, &ngx_posted_events);

    CHECK(recv_calls == 2 * BURST, "second iteration did not read one burst");
    CHECK(queued_in(&ngx_posted_next_events, &test_rev),
          "second capped read not queued for the next iteration");

    loop_iteration();
    loop_iteration();

    CHECK(recv_calls == 3 * BURST + 6,
          "the read did not resume until the peer drained");
    CHECK(!test_rev.posted, "drained read still posted");
    CHECK(handle_read_calls == 1, "drained read not re-armed exactly once");
    CHECK(test_f.res.bytes == (off_t) (3 * BURST + 5),
          "bytes consumed across the bursts");
}


/* ---- boundary --------------------------------------------------------- */

/* Exactly BURST reads of data: the cap is hit, so the handler cannot know
 * the socket is drained and yields; the next iteration sees EAGAIN. */
static void
test_burst_exactly_full(void)
{
    setup("burst_exactly_full", BURST);

    ngx_event_process_posted(&test_cycle, &ngx_posted_events);
    CHECK(recv_calls == BURST, "first pass reads");
    CHECK(queued_in(&ngx_posted_next_events, &test_rev),
          "a full burst did not yield");

    loop_iteration();
    CHECK(recv_calls == BURST + 1, "next iteration reads once");
    CHECK(!test_rev.posted && handle_read_calls == 1,
          "EAGAIN after the cap did not re-arm the read event");
}


/* ---- negative --------------------------------------------------------- */

/* EAGAIN one read before the cap: re-armed, nothing posted. */
static void
test_eagain_before_cap(void)
{
    setup("eagain_before_cap", BURST - 2);

    ngx_event_process_posted(&test_cycle, &ngx_posted_events);
    CHECK(recv_calls == BURST - 1, "reads until EAGAIN");
    CHECK(!test_rev.posted, "a drained socket was re-posted");
    CHECK(ngx_queue_empty(&ngx_posted_next_events)
          && ngx_queue_empty(&ngx_posted_events), "a queue is not empty");
    CHECK(handle_read_calls == 1, "read event not re-armed");
}


int
main(void)
{
    test_log.log_level = NGX_LOG_NOTICE;
    test_cycle.log = &test_log;
    ngx_cycle = &test_cycle;

    test_capped_burst_yields();
    test_burst_exactly_full();
    test_eagain_before_cap();

    if (failures != 0) {
        (void) fprintf(stderr, "test_fetch_burst: %d of %d checks FAILED\n",
                       failures, checks);
        return 1;
    }

    (void) printf("test_fetch_burst: %d checks passed\n", checks);
    return 0;
}
