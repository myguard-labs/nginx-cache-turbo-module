/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * CT-STATS-REACHABILITY-LOG: shared reachability state and its records.
 * Included by the translation unit test_backend_outage_log.py builds after the
 * production typedefs and reach_* / vhost_reach bodies.
 */
#include <pthread.h>
#include <semaphore.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#undef pthread_mutex_lock

static int  checks, failures;

#define CHECK(test, name) do { checks++; if (!(test)) { failures++;          \
    fprintf(stderr, "FAIL %s:%d %s\n", __func__, __LINE__, name); } } while (0)

#define REDIS      NGX_HTTP_CACHE_TURBO_REACH_REDIS
#define MEMCACHED  NGX_HTTP_CACHE_TURBO_REACH_MEMCACHED
#define ORIGIN     NGX_HTTP_CACHE_TURBO_REACH_ORIGIN
#define CONNECT    NGX_HTTP_CACHE_TURBO_L2_REASON_CONNECT
#define NONE       NGX_HTTP_CACHE_TURBO_L2_REASON_NONE

static ngx_shm_zone_t                     zone = { { { 4, (u_char *) "main" } } };
static ngx_http_cache_turbo_vhost_slot_t  slots[4];
static ngx_uint_t                        next_slot;

static ngx_atomic_uint_t
reach_count(ngx_http_cache_turbo_vhost_slot_t *s, ngx_uint_t backend)
{
    return s->reach[backend].outage & NGX_HTTP_CACHE_TURBO_REACH_COUNT;
}

static ngx_http_cache_turbo_loc_conf_t
conf(ngx_msec_t interval)
{
    ngx_http_cache_turbo_loc_conf_t  c;

    c.shm_zone = &zone;
    c.backend_log_interval = interval;
    c.redis_host.data = (u_char *) "10.9.8.7:6390";
    c.redis_host.len = 13;
    return c;
}

static ngx_http_cache_turbo_vhost_slot_t *
slot(const char *identity)
{
    ngx_http_cache_turbo_vhost_slot_t  *s = &slots[next_slot % 4];

    if (next_slot++ >= 4) {
        ngx_http_cache_turbo_reach_writers_destroy(s,
                                      NGX_HTTP_CACHE_TURBO_REACH_BACKENDS);
    }
    memset(s, 0, sizeof(*s));
    if (ngx_http_cache_turbo_reach_writers_init(s) != 0) {
        abort();
    }
    s->identity.data = (u_char *) identity;
    s->identity.len = strlen(identity);
    return s;
}

static void
reset(void)
{
    shim_nrecords = 0;
    memset(shim_records, 0, sizeof(shim_records));
}

static void
at(ngx_msec_t now, ngx_http_cache_turbo_loc_conf_t *c,
    ngx_http_cache_turbo_vhost_slot_t *s, ngx_uint_t backend,
    ngx_uint_t reason, ngx_uint_t proven)
{
    ngx_atomic_t  *saved = shim_outage_word;

    ngx_current_msec = now;
    shim_outage_word = &s->reach[backend].outage;
    ngx_http_cache_turbo_vhost_reach(c, s, backend, reason, proven);
    shim_outage_word = saved;
}

static int
record(ngx_uint_t i, ngx_uint_t level, const char *text)
{
    return i < shim_nrecords && shim_records[i].level == level
           && strcmp(shim_records[i].text, text) == 0;
}

static void
dump(void)
{
    ngx_uint_t  i;

    for (i = 0; i < shim_nrecords; i++) {
        fprintf(stderr, "  record %lu [%lu] %s\n", (unsigned long) i,
                (unsigned long) shim_records[i].level, shim_records[i].text);
    }
}

#define T0  ((ngx_msec_t) 1000000)

/* One initial record, summaries exactly at the interval boundary and never
 * before it, exact cumulative suppressed totals and one recovery. */
static void
test_single_worker(void)
{
    ngx_http_cache_turbo_loc_conf_t     c = conf(60000);
    ngx_http_cache_turbo_vhost_slot_t  *s = slot("alpha.test");
    ngx_uint_t                          i;

    reset();
    at(T0, &c, s, REDIS, CONNECT, 0);
    CHECK(record(0, NGX_LOG_ERR, "cache_turbo: backend unreachable: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                 "reason=connect"), "initial record");
    for (i = 1; i <= 9; i++) {
        at(T0 + i * 6666, &c, s, REDIS, NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT, 0);
    }
    at(T0 + 59999, &c, s, REDIS, CONNECT, 0);
    CHECK(shim_nrecords == 1, "no summary before the interval");
    at(T0 + 60000, &c, s, REDIS, CONNECT, 0);
    CHECK(record(1, NGX_LOG_ERR, "cache_turbo: backend still unreachable: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                 "reason=connect outage=60s suppressed=11"),
          "summary at the exact boundary");
    at(T0 + 60001, &c, s, REDIS, CONNECT, 0);
    at(T0 + 119999, &c, s, REDIS, CONNECT, 0);
    CHECK(shim_nrecords == 2, "next summary waits a full interval");
    at(T0 + 120000, &c, s, REDIS, NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL, 0);
    CHECK(record(2, NGX_LOG_ERR, "cache_turbo: backend still unreachable: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                 "reason=protocol outage=120s suppressed=14"),
          "second summary");
    at(T0 + 125000, &c, s, REDIS, NONE, 1);
    CHECK(record(3, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                 "outage=125s suppressed=14"), "one recovery");
    at(T0 + 125001, &c, s, REDIS, NONE, 1);
    CHECK(shim_nrecords == 4 && reach_count(s, REDIS) == 0,
          "a second success logs nothing");

    /* A new outage right after: the previous outage's mark (T0 + 120000)
     * must not let a repeat summarise before a full interval of its own. */
    at(T0 + 125500, &c, s, REDIS, CONNECT, 0);
    at(T0 + 185499, &c, s, REDIS, CONNECT, 0);
    CHECK(shim_nrecords == 5 && shim_records[4].level == NGX_LOG_ERR,
          "new outage: one initial record and no early summary");
    at(T0 + 185500, &c, s, REDIS, CONNECT, 0);
    CHECK(record(5, NGX_LOG_ERR, "cache_turbo: backend still unreachable: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                 "reason=connect outage=60s suppressed=2"),
          "new outage summary counts only its own repeats");
    if (failures) {
        dump();
    }
}

/* Every backend and vhost has its own bucket; unrelated traffic (another
 * backend's or vhost's success, an unproven completion, a backoff skip, a
 * framed error reply) neither recovers nor opens an outage. */
static void
test_buckets_and_unrelated(void)
{
    ngx_http_cache_turbo_loc_conf_t     c = conf(60000);
    ngx_http_cache_turbo_vhost_slot_t  *a = slot("alpha.test");
    ngx_http_cache_turbo_vhost_slot_t  *b = slot("beta.test");

    reset();
    at(T0, &c, a, REDIS, CONNECT, 0);
    at(T0 + 1, &c, a, MEMCACHED, NONE, 1);
    at(T0 + 2, &c, a, ORIGIN, NONE, 1);
    at(T0 + 3, &c, b, REDIS, NONE, 1);
    at(T0 + 4, &c, a, REDIS, NONE, 0);
    at(T0 + 5, &c, a, REDIS, NGX_HTTP_CACHE_TURBO_L2_REASON_BACKOFF, 0);
    at(T0 + 6, &c, a, REDIS, NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER, 0);
    CHECK(shim_nrecords == 1 && reach_count(a, REDIS) != 0,
          "no recovery from unrelated traffic");
    CHECK((a->reach[REDIS].outage & NGX_HTTP_CACHE_TURBO_REACH_COUNT) == 1,
          "backoff and other do not count as repeats");
    at(T0 + 7, &c, b, REDIS, NGX_HTTP_CACHE_TURBO_L2_REASON_BACKOFF, 0);
    at(T0 + 8, &c, b, MEMCACHED, NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER, 0);
    CHECK(shim_nrecords == 1 && reach_count(b, REDIS) == 0
          && reach_count(b, MEMCACHED) == 0,
          "backoff skip and framed error reply open no outage");
    at(T0 + 9, &c, b, ORIGIN, NGX_HTTP_CACHE_TURBO_REACH_TRANSPORT, 0);
    at(T0 + 10, &c, a, MEMCACHED, NGX_HTTP_CACHE_TURBO_L2_REASON_AUTH_TLS, 0);
    CHECK(record(1, NGX_LOG_ERR, "cache_turbo: backend unreachable: "
                 "zone=\"main\" vhost=\"beta.test\" backend=origin "
                 "reason=transport")
          && record(2, NGX_LOG_ERR, "cache_turbo: backend unreachable: "
                    "zone=\"main\" vhost=\"alpha.test\" backend=memcached "
                    "reason=auth_tls"),
          "independent buckets each own their initial record");
    at(T0 + 11, &c, a, REDIS, NONE, 1);
    CHECK(record(3, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                 "outage=0s suppressed=0")
          && reach_count(b, ORIGIN) != 0 && reach_count(a, MEMCACHED) != 0,
          "a proven success recovers only its own bucket");
    if (failures) {
        dump();
    }
}

/* off writes nothing but keeps the state machine moving. */
static void
test_off(void)
{
    ngx_http_cache_turbo_loc_conf_t     off = conf(0), on = conf(60000);
    ngx_http_cache_turbo_vhost_slot_t  *s = slot("alpha.test");
    ngx_uint_t                          i;

    reset();
    for (i = 0; i < 5; i++) {
        at(T0 + i * 100000, &off, s, ORIGIN,
           NGX_HTTP_CACHE_TURBO_REACH_TRANSPORT, 0);
    }
    CHECK(shim_nrecords == 0
          && (s->reach[ORIGIN].outage & NGX_HTTP_CACHE_TURBO_REACH_COUNT) == 5,
          "off: no records, failures still counted");
    at(T0 + 500000, &on, s, ORIGIN, NONE, 1);
    CHECK(record(0, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=origin "
                 "outage=500s suppressed=4"),
          "turning logging back on pairs with the outage off observed");
    at(T0 + 600000, &off, s, ORIGIN, NGX_HTTP_CACHE_TURBO_REACH_TRANSPORT, 0);
    at(T0 + 600001, &off, s, ORIGIN, NONE, 1);
    CHECK(shim_nrecords == 1 && reach_count(s, ORIGIN) == 0,
          "off: recovery closes silently");
}

/* A reload re-binds the same shared slot: an open outage, its mark and its
 * count carry over; the new cycle's interval applies to later summaries. */
static void
test_reload_continuity(void)
{
    ngx_http_cache_turbo_loc_conf_t     prior = conf(60000), renewed = conf(10000);
    ngx_http_cache_turbo_vhost_slot_t  *s = slot("alpha.test");

    reset();
    at(T0, &prior, s, MEMCACHED, NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT, 0);
    at(T0 + 4000, &prior, s, MEMCACHED, NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT, 0);
    /* reload: new workers, new loc conf, same slot */
    at(T0 + 9999, &renewed, s, MEMCACHED, CONNECT, 0);
    CHECK(shim_nrecords == 1, "no second initial record after reload");
    at(T0 + 10000, &renewed, s, MEMCACHED, CONNECT, 0);
    CHECK(record(1, NGX_LOG_ERR, "cache_turbo: backend still unreachable: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=memcached "
                 "reason=connect outage=10s suppressed=3"),
          "summary spaced from the pre-reload record");
    at(T0 + 42000, &renewed, s, MEMCACHED, NONE, 1);
    CHECK(record(2, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=memcached "
                 "outage=42s suppressed=3"),
          "recovery reports the whole outage across the reload");
}

/* Duration counts completed seconds since the first failure, not clock ticks
 * that happen to land on second boundaries. */
static void
test_elapsed_duration(void)
{
    ngx_http_cache_turbo_loc_conf_t     c = conf(1000);
    ngx_http_cache_turbo_vhost_slot_t  *s = slot("alpha.test");

    reset();
    at(1999, &c, s, REDIS, CONNECT, 0);
    at(2000, &c, s, REDIS, NONE, 1);
    CHECK(record(1, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                 "outage=0s suppressed=0"), "1 ms spanning a clock second is 0 s");

    at(1999, &c, s, MEMCACHED, CONNECT, 0);
    at(2998, &c, s, MEMCACHED, CONNECT, 0);
    CHECK(shim_nrecords == 3, "no summary at 999 ms");
    at(2999, &c, s, MEMCACHED, CONNECT, 0);
    CHECK(record(3, NGX_LOG_ERR, "cache_turbo: backend still unreachable: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=memcached "
                 "reason=connect outage=1s suppressed=2"),
          "exactly 1000 ms is 1 s");
    at(4998, &c, s, MEMCACHED, CONNECT, 0);
    CHECK(record(4, NGX_LOG_ERR, "cache_turbo: backend still unreachable: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=memcached "
                 "reason=connect outage=2s suppressed=3"),
          "summary after 2999 ms reports 2 s");
    at(4999, &c, s, MEMCACHED, NONE, 1);
    CHECK(record(5, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=memcached "
                 "outage=3s suppressed=3"), "recovery after 3000 ms reports 3 s");
}

/* A cached worker clock can predate an outage another worker has opened. */
static void
test_stale_success(void)
{
    const ngx_msec_t                     starts[] = {
        T0, T0 + 500, ((ngx_msec_t) UINT32_MAX + 1) * 1000,
        (ngx_msec_t) 1 << 38, 0
    };
    ngx_http_cache_turbo_loc_conf_t     c = conf(60000);
    ngx_http_cache_turbo_vhost_slot_t  *s;
    ngx_atomic_uint_t                  opened;
    ngx_uint_t                         i;

    for (i = 0; i < sizeof(starts) / sizeof(starts[0]); i++) {
        s = slot("alpha.test");
        reset();
        at(starts[i], &c, s, REDIS, CONNECT, 0);
        opened = s->reach[REDIS].outage;
        at(starts[i] - 1, &c, s, REDIS, NONE, 1);
        CHECK(opened != 0 && s->reach[REDIS].outage == opened && shim_nrecords == 1,
              "stale success keeps the outage open without a recovery record");
        at(starts[i] + 1000, &c, s, REDIS, NONE, 1);
        at(starts[i] + 1001, &c, s, REDIS, NONE, 1);
        CHECK(reach_count(s, REDIS) == 0 && shim_nrecords == 2
              && record(1, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                        "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                        "outage=1s suppressed=0"),
              "later observed success reports exactly one recovery");
    }
}

/* A high start needs its full timestamp, even before native rollover. */
static void
test_wrap(void)
{
    ngx_http_cache_turbo_loc_conf_t     c = conf(60000);
    ngx_http_cache_turbo_vhost_slot_t  *s = slot("alpha.test");
    ngx_msec_t                          t;

    reset();
    t = ((ngx_msec_t) 1 << 38) - 500;
    at(t, &c, s, REDIS, CONNECT, 0);
    at(t + 7000, &c, s, REDIS, NONE, 1);
    CHECK(record(1, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                 "outage=7s suppressed=0"),
          "duration past the former packed-clock boundary");

    reset();
    t = (ngx_msec_t) -1 - 499;
    at(t, &c, s, ORIGIN, NGX_HTTP_CACHE_TURBO_REACH_TRANSPORT, 0);
    at(t + 59999, &c, s, ORIGIN, NGX_HTTP_CACHE_TURBO_REACH_TRANSPORT, 0);
    CHECK(shim_nrecords == 1, "no early summary across the msec wrap");
    at(t + 60000, &c, s, ORIGIN, NGX_HTTP_CACHE_TURBO_REACH_TRANSPORT, 0);
    CHECK(shim_nrecords == 2
          && record(1, NGX_LOG_ERR, "cache_turbo: backend still unreachable: "
                    "zone=\"main\" vhost=\"alpha.test\" backend=origin "
                    "reason=transport outage=60s suppressed=2"),
          "summary at the boundary across the msec wrap");
    at(t + 61000, &c, s, ORIGIN, NONE, 1);
    CHECK(record(2, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=origin "
                 "outage=61s suppressed=2"), "recovery across the msec wrap");

    s = slot("alpha.test");
    reset();
    t = ((ngx_msec_t) 1 << 63) + 500;
    at(500, &c, s, REDIS, CONNECT, 0);
    at(t, &c, s, REDIS, CONNECT, 0);
    at(t, &c, s, REDIS, NONE, 1);
    CHECK(shim_nrecords == 1 && reach_count(s, REDIS) != 0,
          "half-range observation cannot unambiguously report or recover");
    at(t - 1, &c, s, REDIS, NONE, 1);
    CHECK(record(1, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                 "outage=9223372036854775s suppressed=1"),
          "duration at the last unambiguous millisecond");
}

static void
test_saturation(void)
{
    ngx_http_cache_turbo_loc_conf_t     c = conf(1000);
    ngx_http_cache_turbo_vhost_slot_t  *s = slot("alpha.test");
    ngx_atomic_uint_t                  saturated;

    reset();
    at(5000, &c, s, MEMCACHED, CONNECT, 0);
    s->reach[MEMCACHED].outage = (s->reach[MEMCACHED].outage
                                 & ~NGX_HTTP_CACHE_TURBO_REACH_COUNT)
                                | (UINT32_MAX - 1);
    at(5001, &c, s, MEMCACHED, CONNECT, 0);
    saturated = s->reach[MEMCACHED].outage;
    at(6000, &c, s, MEMCACHED, CONNECT, 0);
    CHECK((saturated & NGX_HTTP_CACHE_TURBO_REACH_COUNT) == UINT32_MAX
          && s->reach[MEMCACHED].outage == saturated
          && record(1, NGX_LOG_ERR, "cache_turbo: backend still unreachable: "
                    "zone=\"main\" vhost=\"alpha.test\" backend=memcached "
                    "reason=connect outage=1s suppressed=4294967294"),
          "repeat at saturation preserves both the count and the start");
    at(6001, &c, s, MEMCACHED, NONE, 1);
    CHECK(reach_count(s, MEMCACHED) == 0
          && record(2, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                    "zone=\"main\" vhost=\"alpha.test\" backend=memcached "
                    "outage=1s suppressed=4294967294"),
          "saturated outage still recovers");
}

/* Deterministic interleavings through the CAS seam. */
static ngx_http_cache_turbo_loc_conf_t     race_conf;
static ngx_http_cache_turbo_vhost_slot_t  *race_slot;
static ngx_uint_t                          race_reason, race_proven;
static ngx_msec_t                          race_now;

static void
race_worker(void)
{
    ngx_msec_t  saved = ngx_current_msec;

    at(race_now, &race_conf, race_slot, REDIS, race_reason, race_proven);
    ngx_current_msec = saved;
}

static void
race(ngx_msec_t now, ngx_uint_t reason, ngx_uint_t proven)
{
    race_now = now;
    race_reason = reason;
    race_proven = proven;
    shim_race = race_worker;
}

static void
race_reopen(void)
{
    ngx_msec_t  saved = ngx_current_msec;

    /* The other worker's cached clock is behind the parked recovery's. */
    at(saved - 2, &race_conf, race_slot, REDIS, NONE, 1);
    at(saved - 1, &race_conf, race_slot, REDIS, CONNECT, 0);
    ngx_current_msec = saved;
}

static void
race_reopen_same_msec(void)
{
    ngx_msec_t  saved = ngx_current_msec;

    at(saved, &race_conf, race_slot, REDIS, NONE, 1);
    at(saved, &race_conf, race_slot, REDIS, CONNECT, 0);
}

static void
race_open_close(void)
{
    ngx_msec_t  saved = ngx_current_msec;

    at(saved, &race_conf, race_slot, REDIS, CONNECT, 0);
    at(saved, &race_conf, race_slot, REDIS, NONE, 1);
}

static void
race_count_repeat(void)
{
    ngx_http_cache_turbo_vhost_reach_t  *b = &race_slot->reach[REDIS];

    /* Inject only the other worker's lockless count CAS while the outer
     * worker holds the writer. Its optional drain phase is not reentrant. */
    if (!ngx_http_cache_turbo_reach_repeat(b, b->outage)) {
        abort();
    }
}

static void
test_races(void)
{
    ngx_uint_t  opens, i;

    race_conf = conf(60000);
    race_slot = slot("alpha.test");

    /* Two workers both load a closed outage before either claims. */
    reset();
    race(T0, CONNECT, 0);
    shim_before_writer = shim_race;
    shim_race = NULL;
    at(T0, &race_conf, race_slot, REDIS, CONNECT, 0);
    for (opens = 0, i = 0; i < shim_nrecords; i++) {
        opens += strstr(shim_records[i].text, "backend unreachable") != NULL;
    }
    CHECK(opens == 1 && shim_nrecords == 1, "exactly one claim");
    CHECK((race_slot->reach[REDIS].outage & NGX_HTTP_CACHE_TURBO_REACH_COUNT) == 2,
          "the claim loser counts as a repeat");

    /* Two eligible repeats race for the summary. */
    race(T0 + 60000, CONNECT, 0);
    at(T0 + 60000, &race_conf, race_slot, REDIS, CONNECT, 0);
    CHECK(shim_nrecords == 2, "exactly one summary per interval");

    /* A repeat lands between the recovery's load and CAS. */
    shim_race = race_count_repeat;
    at(T0 + 61000, &race_conf, race_slot, REDIS, NONE, 1);
    CHECK(record(2, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                 "outage=61s suppressed=4"),
          "recovery retries a concurrent repeat and counts it");

    /* Two successes race to recover. */
    at(T0 + 62000, &race_conf, race_slot, REDIS, CONNECT, 0);
    race(T0 + 63000, NONE, 1);
    shim_before_writer = shim_race;
    shim_race = NULL;
    at(T0 + 63000, &race_conf, race_slot, REDIS, NONE, 1);
    CHECK(shim_nrecords == 5 && reach_count(race_slot, REDIS) == 0,
          "exactly one recovery");

    /* A recovery and a new failure change the start but not the count or
     * second while the original recovery waits for the writer. */
    reset();
    at(T0 + 500, &race_conf, race_slot, REDIS, CONNECT, 0);
    shim_before_writer = race_reopen;
    at(T0 + 503, &race_conf, race_slot, REDIS, NONE, 1);
    CHECK(shim_nrecords == 3 && reach_count(race_slot, REDIS) != 0,
          "in-flight recovery does not close an outage reopened a tick later");
    at(T0 + 1502, &race_conf, race_slot, REDIS, NONE, 1);
    CHECK(shim_nrecords == 4 && reach_count(race_slot, REDIS) == 0
          && record(3, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                    "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                    "outage=1s suppressed=0"),
          "later success recovers the reopened outage with its own start");

    race_slot = slot("alpha.test");
    reset();
    at(T0 + 3000, &race_conf, race_slot, REDIS, CONNECT, 0);
    shim_before_writer = race_reopen_same_msec;
    at(T0 + 3000, &race_conf, race_slot, REDIS, NONE, 1);
    CHECK(shim_nrecords == 3 && reach_count(race_slot, REDIS) != 0,
          "identical cached-millisecond and count do not close a replacement outage");
    at(T0 + 4000, &race_conf, race_slot, REDIS, NONE, 1);
    CHECK(shim_nrecords == 4 && reach_count(race_slot, REDIS) == 0
          && record(3, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                    "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                    "outage=1s suppressed=0"),
          "replacement outage is recovered only by its own success");

    race_slot = slot("alpha.test");
    reset();
    at(T0, &race_conf, race_slot, REDIS, CONNECT, 0);
    race(T0 + 500, NONE, 1);
    at(T0 + 501, &race_conf, race_slot, REDIS, CONNECT, 0);
    CHECK(shim_nrecords == 3 && shim_records[1].level == NGX_LOG_NOTICE
          && shim_records[2].level == NGX_LOG_ERR && reach_count(race_slot, REDIS) == 1,
          "failure whose count CAS lost to recovery still opens the next outage");

    race_slot = slot("alpha.test");
    reset();
    shim_before_writer = race_open_close;
    at(T0, &race_conf, race_slot, REDIS, CONNECT, 0);
    CHECK(shim_nrecords == 3 && shim_records[1].level == NGX_LOG_NOTICE
          && shim_records[2].level == NGX_LOG_ERR && reach_count(race_slot, REDIS) == 1,
          "uncounted opener still records a failure after another outage came and went");
    if (failures) {
        dump();
    }
}

/* Pause the repeat inside its log call. Recovery reaches the writer while
 * the record is still pending, not merely while it is being prepared. */
static sem_t  summary_paused, recovery_waiting, permit_summary, recovery_done;
static int    recovery_probe, duplicate_used_writer;

#define RENDEZVOUS_TIMEOUT  10
#define SUMMARY_PERMIT_TIMEOUT  30

static void
post(sem_t *sem)
{
    if (sem_post(sem) != 0) {
        abort();
    }
}

static int
arrived(sem_t *sem, time_t timeout)
{
    struct timespec  deadline;

    if (clock_gettime(CLOCK_REALTIME, &deadline) != 0) {
        abort();
    }
    deadline.tv_sec += timeout;

    while (sem_timedwait(sem, &deadline) != 0) {
        if (errno == ETIMEDOUT) {
            return 0;
        }
        if (errno != EINTR) {
            perror("outage writer rendezvous");
            abort();
        }
    }
    return 1;
}

static void
require_arrival(sem_t *sem, time_t timeout)
{
    if (!arrived(sem, timeout)) {
        fputs("outage writer rendezvous timed out\n", stderr);
        abort();
    }
}

static void
wait_for(sem_t *sem)
{
    require_arrival(sem, RENDEZVOUS_TIMEOUT);
}

static void
pause_summary(void)
{
    post(&summary_paused);
    /* Leave time for both the readiness and completion waits in the test. */
    require_arrival(&permit_summary, SUMMARY_PERMIT_TIMEOUT);
}

static int
probe_writer(void)
{
    int  rc = pthread_mutex_trylock(shim_target_writer);

    if (rc == 0) {
        pthread_mutex_unlock(shim_target_writer);
    }
    return rc;
}

static void
probe_recovery_writer(void)
{
    recovery_probe = probe_writer();
    post(&recovery_waiting);
}

static ngx_http_cache_turbo_vhost_slot_t  *other_vhost;
static int                                 vhost_probe, backend_probe;
static void *summary_worker(void *arg);

static void
probe_other_vhost(void)
{
    vhost_probe = probe_writer();
    post(&recovery_waiting);
}

static void
probe_other_backend(void)
{
    backend_probe = probe_writer();
    post(&recovery_waiting);
}

static void *
other_records(void *arg)
{
    (void) arg;
    shim_before_writer = probe_other_vhost;
    at(T0 + 65001, &race_conf, other_vhost, REDIS, CONNECT, 0);
    shim_before_writer = probe_other_backend;
    at(T0 + 65001, &race_conf, race_slot, MEMCACHED, CONNECT, 0);
    return NULL;
}

static void
test_writer_isolation(void)
{
    pthread_t  blocked, other;
    int        first, second = EBUSY;

    if (sem_init(&summary_paused, 0, 0) != 0
        || sem_init(&recovery_waiting, 0, 0) != 0
        || sem_init(&permit_summary, 0, 0) != 0)
    {
        abort();
    }

    race_slot = slot("alpha.test");
    other_vhost = slot("beta.test");
    reset();
    at(T0 + 5000, &race_conf, race_slot, REDIS, CONNECT, 0);
    if (pthread_create(&blocked, NULL, summary_worker, NULL) != 0) {
        abort();
    }
    wait_for(&summary_paused);
    if (pthread_create(&other, NULL, other_records, NULL) != 0) {
        abort();
    }
    wait_for(&recovery_waiting);
    first = vhost_probe;
    if (first == 0) {
        wait_for(&recovery_waiting);
        second = backend_probe;
    }
    if (first == 0 && second == 0) {
        pthread_join(other, NULL);
        CHECK(shim_nrecords == 3
              && record(1, NGX_LOG_ERR, "cache_turbo: backend unreachable: "
                        "zone=\"main\" vhost=\"beta.test\" backend=redis reason=connect")
              && record(2, NGX_LOG_ERR, "cache_turbo: backend unreachable: "
                        "zone=\"main\" vhost=\"alpha.test\" backend=memcached reason=connect"),
              "both distinct buckets emit their own records while the summary is paused");
    }
    post(&permit_summary);
    pthread_join(blocked, NULL);
    if (first != 0 || second != 0) {
        pthread_join(other, NULL);
    }
    CHECK(vhost_probe == 0, "stalled writer does not lock a different vhost");
    CHECK(first == 0 && backend_probe == 0,
          "stalled writer does not lock a different backend of the same vhost");
    sem_destroy(&summary_paused);
    sem_destroy(&recovery_waiting);
    sem_destroy(&permit_summary);
}

static void *
summary_worker(void *arg)
{
    (void) arg;
    shim_before_log = pause_summary;
    at(T0 + 65000, &race_conf, race_slot, REDIS, CONNECT, 0);
    return NULL;
}

static void *
recovery_worker(void *arg)
{
    unsigned  writers;

    (void) arg;
    shim_before_writer = probe_recovery_writer;
    at(T0 + 125001, &race_conf, race_slot, REDIS, NONE, 1);
    writers = shim_writer_locks;
    at(T0 + 125002, &race_conf, race_slot, REDIS, NONE, 1);
    duplicate_used_writer = shim_writer_locks != writers;
    post(&recovery_done);
    return NULL;
}

static void
test_record_order(void)
{
    ngx_http_cache_turbo_vhost_reach_t *b;
    ngx_atomic_uint_t                  old, current, logged;
    ngx_msec_t                         started;
    pthread_t  repeat, recover;

    if (sem_init(&summary_paused, 0, 0) != 0
        || sem_init(&recovery_waiting, 0, 0) != 0
        || sem_init(&permit_summary, 0, 0) != 0)
    {
        abort();
    }
    if (sem_init(&recovery_done, 0, 0) != 0) {
        abort();
    }

    race_slot = slot("alpha.test");
    reset();
    at(T0 + 5000, &race_conf, race_slot, REDIS, CONNECT, 0);
    if (pthread_create(&repeat, NULL, summary_worker, NULL) != 0) {
        abort();
    }
    wait_for(&summary_paused);

    /* A different failure reason alone cannot create a second summary
     * before the current summary has completed and the interval elapses. */
    at(T0 + 125000, &race_conf, race_slot, REDIS,
       NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT, 0);
    if (pthread_create(&recover, NULL, recovery_worker, NULL) != 0) {
        abort();
    }
    wait_for(&recovery_waiting);
    CHECK(recovery_probe == 0, "in-flight summary does not own the transition lock");
    CHECK(arrived(&recovery_done, RENDEZVOUS_TIMEOUT) && !duplicate_used_writer,
          "recovery returns and a duplicate success bypasses the live emitter and transition lock");
    CHECK(shim_nrecords == 1, "queued recovery cannot overtake the in-flight summary");
    post(&permit_summary);
    pthread_join(repeat, NULL);
    pthread_join(recover, NULL);
    sem_destroy(&summary_paused);
    sem_destroy(&recovery_waiting);
    sem_destroy(&permit_summary);
    sem_destroy(&recovery_done);

    CHECK(shim_nrecords == 3
          && record(1, NGX_LOG_ERR, "cache_turbo: backend still unreachable: "
                    "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                    "reason=connect outage=60s suppressed=1")
          && record(2, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                    "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                    "outage=120s suppressed=2")
          && reach_count(race_slot, REDIS) == 0,
          "an eligible summary cannot land after the recovery record");

    race_slot = slot("alpha.test");
    reset();
    at(T0, &race_conf, race_slot, REDIS, CONNECT, 0);
    race_now = T0 + 60001;
    race_reason = NONE;
    race_proven = 1;
    shim_before_writer = race_worker;
    at(T0 + 60000, &race_conf, race_slot, REDIS, CONNECT, 0);
    CHECK(shim_nrecords == 2 && reach_count(race_slot, REDIS) == 0
          && record(1, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                    "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                    "outage=60s suppressed=1"),
          "a counted failure cannot admit a summary after recovery owns the writer");

    race_slot = slot("alpha.test");
    b = &race_slot->reach[REDIS];
    reset();
    at(T0, &race_conf, race_slot, REDIS, CONNECT, 0);
    old = b->outage;
    CHECK(ngx_http_cache_turbo_reach_repeat(b, old), "old repeat already counted");
    at(T0 + 1, &race_conf, race_slot, REDIS, NONE, 1);
    at(T0 + 2, &race_conf, race_slot, REDIS, CONNECT, 0);
    if (ngx_http_cache_turbo_reach_writer_lock(b) != NGX_OK) {
        abort();
    }
    current = b->outage;
    started = b->started;
    logged = b->logged;
    CHECK(ngx_http_cache_turbo_reach_due(b, T0 + 60002, 60000)
          && ngx_http_cache_turbo_reach_fail(b, &old, T0 + 60002, 60000,
                                             CONNECT) == NGX_OK
          && b->head == b->tail && b->outage == current
          && b->started == started && b->logged == logged && shim_nrecords == 3,
          "a stale counted repeat cannot admit a due summary for the next outage");
    ngx_http_cache_turbo_reach_unlock(&b->writer);
}

static struct {
    ngx_http_cache_turbo_vhost_slot_t  slot;
    sem_t  first_write, second_write, permit_first, permit_second;
    sem_t  start_free, start_full, free_done, full_waiting, full_done;
} *queue_test;


static void
pause_second_write(void)
{
    post(&queue_test->second_write);
    wait_for(&queue_test->permit_second);
}


static void
pause_first_write(void)
{
    post(&queue_test->first_write);
    wait_for(&queue_test->permit_first);
    shim_before_log = pause_second_write;
}


static void *
queue_emitter(void *arg)
{
    (void) arg;
    shim_before_log = pause_first_write;
    at(T0, &race_conf, race_slot, REDIS, CONNECT, 0);
    return NULL;
}


static void
queue_producer(void)
{
    size_t  logged = shim_nrecords;

    wait_for(&queue_test->start_free);
    /* Two lookalike opens and two lookalike recoveries are distinct
     * episodes. Repeated failures and successes in each are not. */
    at(T0, &race_conf, race_slot, REDIS, CONNECT, 0);
    at(T0, &race_conf, race_slot, REDIS, NONE, 1);
    at(T0, &race_conf, race_slot, REDIS, NONE, 1);
    at(T0, &race_conf, race_slot, REDIS, CONNECT, 0);
    at(T0, &race_conf, race_slot, REDIS, CONNECT, 0);
    at(T0, &race_conf, race_slot, REDIS, NONE, 1);
    at(T0, &race_conf, race_slot, REDIS, NONE, 1);
    post(&queue_test->free_done);
    if (shim_nrecords != logged) {
        _exit(1);
    }
}


static void
signal_backpressure(void)
{
    post(&queue_test->full_waiting);
}


static void
queue_full_producer(void)
{
    size_t  logged = shim_nrecords;

    wait_for(&queue_test->start_full);
    shim_before_backpressure = signal_backpressure;
    at(T0, &race_conf, race_slot, REDIS,
       NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT, 0);
    post(&queue_test->full_done);
    if (shim_nrecords != logged) {
        _exit(1);
    }
}


static pid_t
start_queue_producer(void (*produce)(void))
{
    pid_t  pid;

    pid = fork();
    if (pid == 0) {
        produce();
        _exit(0);
    }
    if (pid < 0) {
        abort();
    }
    return pid;
}


static void
test_queue_capacity(void)
{
    const char  *opened = "cache_turbo: backend unreachable: "
        "zone=\"main\" vhost=\"alpha.test\" backend=redis reason=connect";
    const char  *recovered = "cache_turbo: backend recovered: "
        "zone=\"main\" vhost=\"alpha.test\" backend=redis outage=0s suppressed=1";
    pthread_t   emitter;
    pid_t       producer, full;
    size_t      i;
    int         free_returned, second_stalled, status;

    queue_test = mmap(NULL, sizeof(*queue_test), PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (queue_test == MAP_FAILED) {
        abort();
    }

    sem_t  *signals[] = { &queue_test->first_write, &queue_test->second_write,
                          &queue_test->permit_first, &queue_test->permit_second,
                          &queue_test->start_free, &queue_test->start_full,
                          &queue_test->free_done, &queue_test->full_waiting,
                          &queue_test->full_done };

    race_slot = &queue_test->slot;
    race_slot->identity = (ngx_str_t) { 10, (u_char *) "alpha.test" };
    if (ngx_http_cache_turbo_reach_writers_init(race_slot) != 0) {
        abort();
    }
    reset();
    for (i = 0; i < sizeof(signals) / sizeof(signals[0]); i++) {
        if (sem_init(signals[i], 1, 0) != 0) {
            abort();
        }
    }

    producer = start_queue_producer(queue_producer);
    full = start_queue_producer(queue_full_producer);
    if (pthread_create(&emitter, NULL, queue_emitter, NULL) != 0) {
        abort();
    }
    wait_for(&queue_test->first_write);
    post(&queue_test->start_free);

    free_returned = arrived(&queue_test->free_done, 2);
    CHECK(free_returned,
          "three distinct transitions return below capacity with the opener stalled");
    post(&queue_test->start_full);
    if (free_returned) {
        CHECK(shim_nrecords == 0 && reach_count(race_slot, REDIS) == 0,
              "in-flight record stays at the head despite competing transitions");
        CHECK(arrived(&queue_test->full_waiting, 2)
              && sem_trywait(&queue_test->full_done) == -1 && errno == EAGAIN
              && reach_count(race_slot, REDIS) == 0,
              "a full FIFO backpressures the distinct opener before publication");
        post(&queue_test->permit_first);

        second_stalled = arrived(&queue_test->second_write, 2);
        CHECK(second_stalled && arrived(&queue_test->full_done, 2)
              && shim_nrecords == 1 && reach_count(race_slot, REDIS) == 1,
              "the waiting opener is admitted with one free slot while the next write is stalled");
    } else {
        post(&queue_test->permit_first);
    }
    post(&queue_test->permit_second);
    CHECK(waitpid(producer, &status, 0) == producer && WIFEXITED(status)
          && WEXITSTATUS(status) == 0, "competing producer process exits cleanly");
    CHECK(waitpid(full, &status, 0) == full && WIFEXITED(status)
          && WEXITSTATUS(status) == 0, "capacity-limited producer process exits cleanly");
    pthread_join(emitter, NULL);

    CHECK(shim_nrecords == 5 && record(0, NGX_LOG_ERR, opened)
          && record(1, NGX_LOG_NOTICE, recovered)
          && record(2, NGX_LOG_ERR, opened)
          && record(3, NGX_LOG_NOTICE, recovered)
          && record(4, NGX_LOG_ERR, "cache_turbo: backend unreachable: "
                    "zone=\"main\" vhost=\"alpha.test\" backend=redis reason=timeout"),
          "all distinct records drain in FIFO order, including byte-identical transitions");

    for (i = 0; i < sizeof(signals) / sizeof(signals[0]); i++) {
        sem_destroy(signals[i]);
    }
    ngx_http_cache_turbo_reach_writers_destroy(race_slot,
                                      NGX_HTTP_CACHE_TURBO_REACH_BACKENDS);
    if (munmap(queue_test, sizeof(*queue_test)) != 0) {
        abort();
    }
}


static void
test_full_recovery_reservation(void)
{
    ngx_http_cache_turbo_loc_conf_t     on = conf(60000), disabled = conf(0);
    ngx_http_cache_turbo_vhost_slot_t  *s;
    ngx_http_cache_turbo_vhost_reach_t *b;
    ngx_atomic_uint_t                  observed, tail;
    ngx_uint_t                         enabled_first;
    size_t                             logged;
    pid_t                              child;
    int                                status;

    for (enabled_first = 0; enabled_first < 2; enabled_first++) {
        s = mmap(NULL, sizeof(*s), PROT_READ | PROT_WRITE,
                 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (s == MAP_FAILED || ngx_http_cache_turbo_reach_writers_init(s) != 0) {
            abort();
        }
        s->identity = (ngx_str_t) { 10, (u_char *) "alpha.test" };
        b = &s->reach[REDIS];
        reset();
        /* Hold the sink to queue two complete outages, then open a third
         * silently while all four slots are still occupied. */
        if (pthread_mutex_lock(&b->drain) != 0) {
            abort();
        }
        at(T0, &on, s, REDIS, CONNECT, 0);
        at(T0 + 1, &on, s, REDIS, NONE, 1);
        at(T0 + 2, &on, s, REDIS, CONNECT, 0);
        at(T0 + 3, &on, s, REDIS, NONE, 1);
        at(T0 + 4, &disabled, s, REDIS, CONNECT, 0);
        observed = b->outage;
        tail = b->tail;
        CHECK(ngx_http_cache_turbo_reach_queue_full(b) && shim_nrecords == 0,
              "full FIFO holds two distinct outages and has not written");

        if (enabled_first) {
            /* The reservation must survive the enabled worker dying with
             * the writer lock before it can retry admission. */
            child = fork();
            if (child == 0) {
                if (ngx_http_cache_turbo_reach_writer_lock(b) != NGX_OK) {
                    _exit(2);
                }
                _exit(ngx_http_cache_turbo_reach_ok(b, observed, T0 + 5,
                                    on.backend_log_interval) == NGX_AGAIN ? 0 : 1);
            }
            CHECK(child > 0 && waitpid(child, &status, 0) == child
                  && WIFEXITED(status) && WEXITSTATUS(status) == 0,
                  "enabled recovery waits at full FIFO admission before owner death");
        }

        at(T0 + 6, &disabled, s, REDIS, NONE, 1);
        CHECK(shim_nrecords == 0 && b->tail == tail
              && reach_count(s, REDIS) == enabled_first,
              "off neither drains nor cancels an already reserved recovery");
        ngx_http_cache_turbo_reach_unlock(&b->drain);
        at(T0 + 6, &disabled, s, REDIS, NONE, 1);
        CHECK(shim_nrecords == 0 && b->tail == tail
              && reach_count(s, REDIS) == enabled_first,
              "off neither takes an available sink nor cancels reservation");

        at(T0 + 7, &on, s, REDIS, NONE, 1);
        at(T0 + 8, &on, s, REDIS, NONE, 1);
        CHECK(reach_count(s, REDIS) == 0 && b->head == b->tail
              && shim_nrecords == 4 + enabled_first
              && record(0, NGX_LOG_ERR, "cache_turbo: backend unreachable: "
                        "zone=\"main\" vhost=\"alpha.test\" backend=redis reason=connect")
              && record(1, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                        "zone=\"main\" vhost=\"alpha.test\" backend=redis outage=0s suppressed=0")
              && shim_records[0].level == shim_records[2].level
              && strcmp(shim_records[0].text, shim_records[2].text) == 0
              && shim_records[1].level == shim_records[3].level
              && strcmp(shim_records[1].text, shim_records[3].text) == 0
              && (!enabled_first || strcmp(shim_records[1].text, shim_records[4].text) == 0),
              "ordered distinct alerts drain before exactly one reserved recovery");

        logged = shim_nrecords;
        at(T0 + 9, &disabled, s, REDIS, CONNECT, 0);
        at(T0 + 10, &disabled, s, REDIS, NONE, 1);
        CHECK(reach_count(s, REDIS) == 0 && shim_nrecords == logged,
              "next generation is not reserved and can close silently");
        ngx_http_cache_turbo_reach_writers_destroy(s,
                                      NGX_HTTP_CACHE_TURBO_REACH_BACKENDS);
        if (munmap(s, sizeof(*s)) != 0) {
            abort();
        }
    }
}


static void
test_writer_fast_paths(void)
{
    ngx_http_cache_turbo_loc_conf_t     c = conf(1000);
    ngx_http_cache_turbo_vhost_slot_t  *s = slot("alpha.test");
    unsigned                          writers;

    reset();
    s->reach[REDIS].outage = (ngx_atomic_uint_t) UINT32_MAX << 32;
    writers = shim_writer_locks;
    at(T0, &c, s, REDIS, NONE, 1);
    CHECK(shim_writer_locks == writers && shim_nrecords == 0,
          "closed success bypasses writer even with a retained generation");

    at(T0, &c, s, REDIS, CONNECT, 0);
    CHECK(s->reach[REDIS].outage == 1 && shim_nrecords == 1,
          "generation rolls over without looking closed");
    writers = shim_writer_locks;
    at(T0 + 1, &c, s, REDIS, CONNECT, 0);
    CHECK(shim_writer_locks == writers && reach_count(s, REDIS) == 2,
          "a repeat before cooldown counts without entering the writer");

    at(T0 + 1000, &c, s, REDIS, NONE, 1);
    CHECK(reach_count(s, REDIS) == 0 && shim_nrecords == 2,
          "rollover generation recovers normally");
}

/* Real concurrency: threads and forked processes hammer one bucket. */
#define THREADS  8
#define PROCS    4
#define ROUNDS   20000

typedef struct {
    ngx_http_cache_turbo_vhost_slot_t  slot;
} shared_t;

static shared_t                         *shared;
static ngx_http_cache_turbo_loc_conf_t    off;

static void
open_shared(void)
{
    shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE,
                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED) {
        perror("mmap");
        exit(2);
    }

    shared->slot.identity = (ngx_str_t) { 10, (u_char *) "alpha.test" };
    off = conf(0);

    if (ngx_http_cache_turbo_reach_writers_init(&shared->slot) != 0) {
        abort();
    }
}


static void
close_shared(void)
{
    ngx_http_cache_turbo_reach_writers_destroy(&shared->slot,
                                      NGX_HTTP_CACHE_TURBO_REACH_BACKENDS);
    if (munmap(shared, sizeof(*shared)) != 0) {
        abort();
    }
}


static void *
hammer(void *arg)
{
    ngx_uint_t  i;

    (void) arg;
    for (i = 0; i < ROUNDS; i++) {
        at(T0, &off, &shared->slot, REDIS, CONNECT, 0);
    }
    return NULL;
}


static void
check_totals(ngx_uint_t workers, const char *what)
{
    ngx_http_cache_turbo_loc_conf_t  on = conf(1000);
    char                            expected[256];

    CHECK(shared->slot.reach[REDIS].outage
          == (NGX_HTTP_CACHE_TURBO_REACH_GEN | (workers * ROUNDS)), what);
    reset();
    at(T0 + 1000, &on, &shared->slot, REDIS, NONE, 1);
    snprintf(expected, sizeof(expected), "cache_turbo: backend recovered: "
             "zone=\"main\" vhost=\"alpha.test\" backend=redis outage=1s "
             "suppressed=%lu", (unsigned long) (workers * ROUNDS - 1));
    CHECK(reach_count(&shared->slot, REDIS) == 0 && shim_nrecords == 1
          && record(0, NGX_LOG_NOTICE, expected), what);
}


static void
test_concurrent(void)
{
    pthread_t   t[THREADS];
    pid_t       pid[PROCS];
    ngx_uint_t  i;
    int         status;

    open_shared();

    for (i = 0; i < THREADS; i++) {
        if (pthread_create(&t[i], NULL, hammer, NULL) != 0) {
            abort();
        }
    }
    for (i = 0; i < THREADS; i++) {
        pthread_join(t[i], NULL);
    }
    check_totals(THREADS, "threads: one generation, exact totals");

    close_shared();
    open_shared();
    for (i = 0; i < PROCS; i++) {
        pid[i] = fork();
        if (pid[i] == 0) {
            hammer(NULL);
            _exit(0);
        }
        if (pid[i] < 0) {
            abort();
        }
    }
    for (i = 0; i < PROCS; i++) {
        CHECK(waitpid(pid[i], &status, 0) == pid[i] && WIFEXITED(status)
              && WEXITSTATUS(status) == 0, "worker process exit");
    }
    check_totals(PROCS, "processes: one generation, exact totals");
    close_shared();
}


static void
die_holding_writer(void)
{
    _exit(42);
}


static void
test_owner_death(void)
{
    ngx_http_cache_turbo_loc_conf_t  on = conf(1000);
    pid_t                           child;
    int                             status;

    open_shared();

    child = fork();
    if (child == 0) {
        /* Die after preparing the two clock fields but before publishing. */
        shim_race = die_holding_writer;
        at(1999, &on, &shared->slot, REDIS, CONNECT, 0);
        _exit(2);
    }
    CHECK(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status)
          && WEXITSTATUS(status) == 42 && reach_count(&shared->slot, REDIS) == 0,
          "writer died before publishing the outage");

    reset();
    at(3000, &on, &shared->slot, REDIS, CONNECT, 0);
    at(4000, &on, &shared->slot, REDIS, NONE, 1);
    CHECK(shim_nrecords == 2 && reach_count(&shared->slot, REDIS) == 0
          && record(1, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                    "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                    "outage=1s suppressed=0"),
          "next writer replaces uncommitted clocks and recovers normally");

    child = fork();
    if (child == 0) {
        /* The shared state was published, but this record never reaches I/O. */
        shim_before_log = die_holding_writer;
        at(4999, &on, &shared->slot, REDIS, CONNECT, 0);
        _exit(2);
    }
    CHECK(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status)
          && WEXITSTATUS(status) == 42 && reach_count(&shared->slot, REDIS) == 1,
          "writer died after publication inside the log call");

    reset();
    at(5000, &off, &shared->slot, REDIS, CONNECT, 0);
    CHECK(shim_nrecords == 0 && reach_count(&shared->slot, REDIS) == 2,
          "an off repeat counts but does not drain an enabled opening record");
    at(5001, &on, &shared->slot, REDIS, CONNECT, 0);
    CHECK(shim_nrecords == 1 && reach_count(&shared->slot, REDIS) == 3,
          "an ordinary repeat retries the unacknowledged opening record");
    at(5002, &on, &shared->slot, REDIS, NONE, 1);
    CHECK(shim_nrecords == 2 && reach_count(&shared->slot, REDIS) == 0
          && record(0, NGX_LOG_ERR, "cache_turbo: backend unreachable: "
                    "zone=\"main\" vhost=\"alpha.test\" backend=redis reason=connect")
          && record(1, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                    "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                    "outage=0s suppressed=2"),
          "next emitter retries the unacknowledged head before emitting recovery");

    child = fork();
    if (child == 0) {
        shim_after_cas = die_holding_writer;
        at(6000, &on, &shared->slot, REDIS, CONNECT, 0);
        _exit(2);
    }
    CHECK(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status)
          && WEXITSTATUS(status) == 42 && reach_count(&shared->slot, REDIS) == 1,
          "opener died between the outage CAS and FIFO publication");
    reset();
    at(6001, &on, &shared->slot, REDIS, CONNECT, 0);
    CHECK(shim_nrecords == 1 && reach_count(&shared->slot, REDIS) == 2,
          "an ordinary repeat repairs and drains the prepared opening record");
    at(7000, &on, &shared->slot, REDIS, NONE, 1);
    CHECK(shim_nrecords == 2 && record(0, NGX_LOG_ERR,
                    "cache_turbo: backend unreachable: "
                    "zone=\"main\" vhost=\"alpha.test\" backend=redis reason=connect")
          && record(1, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                    "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                    "outage=1s suppressed=1"),
          "next writer completes FIFO publication for a committed open");

    reset();
    at(8000, &on, &shared->slot, REDIS, CONNECT, 0);
    at(8500, &on, &shared->slot, REDIS, CONNECT, 0);
    child = fork();
    if (child == 0) {
        shim_after_cas = die_holding_writer;
        at(9000, &on, &shared->slot, REDIS, NONE, 1);
        _exit(2);
    }
    CHECK(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status)
          && WEXITSTATUS(status) == 42 && reach_count(&shared->slot, REDIS) == 0,
          "recoverer died between the outage CAS and FIFO publication");
    at(9001, &on, &shared->slot, REDIS, NONE, 0);
    at(9002, &on, &shared->slot, REDIS, NGX_HTTP_CACHE_TURBO_L2_REASON_BACKOFF, 0);
    at(9003, &on, &shared->slot, REDIS, NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER, 1);
    CHECK(shim_nrecords == 1 && reach_count(&shared->slot, REDIS) == 0,
          "unproven or ignored outcomes cannot publish or drain the prepared recovery");
    at(9004, &on, &shared->slot, REDIS, NONE, 1);
    at(9005, &on, &shared->slot, REDIS, NONE, 1);
    CHECK(shim_nrecords == 2 && reach_count(&shared->slot, REDIS) == 0
          && record(1, NGX_LOG_NOTICE,
                    "cache_turbo: backend recovered: "
                    "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                    "outage=1s suppressed=1"),
          "only proven successes repair and emit one prepared recovery");

    reset();
    at(10000, &on, &shared->slot, REDIS, CONNECT, 0);
    child = fork();
    if (child == 0) {
        shim_before_log = die_holding_writer;
        at(11000, &on, &shared->slot, REDIS, NONE, 1);
        _exit(2);
    }
    CHECK(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status)
          && WEXITSTATUS(status) == 42 && reach_count(&shared->slot, REDIS) == 0,
          "recovery emitter died inside the log call with the bucket closed");
    at(11001, &off, &shared->slot, REDIS, NONE, 1);
    CHECK(shim_nrecords == 1 && reach_count(&shared->slot, REDIS) == 0,
          "an off healthy success does not drain an enabled recovery record");
    at(11002, &on, &shared->slot, REDIS, NONE, 1);
    at(11003, &on, &shared->slot, REDIS, NONE, 1);
    CHECK(shim_nrecords == 2 && reach_count(&shared->slot, REDIS) == 0
          && record(1, NGX_LOG_NOTICE,
                    "cache_turbo: backend recovered: "
                    "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                    "outage=1s suppressed=0"),
          "only proven successes retry one unacknowledged recovery without re-opening");

    reset();
    at(12000, &on, &shared->slot, REDIS, CONNECT, 0);
    child = fork();
    if (child == 0) {
        shim_after_cas = die_holding_writer;
        at(13000, &on, &shared->slot, REDIS, NONE, 1);
        _exit(2);
    }
    CHECK(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status)
          && WEXITSTATUS(status) == 42 && reach_count(&shared->slot, REDIS) == 0,
          "recovery was prepared by an enabled writer before it died");
    at(13001, &off, &shared->slot, REDIS, CONNECT, 0);
    CHECK(shim_nrecords == 1 && reach_count(&shared->slot, REDIS) == 1,
          "an off opening updates state without draining the prepared recovery");
    at(13002, &off, &shared->slot, REDIS, NONE, 1);
    CHECK(shim_nrecords == 1 && reach_count(&shared->slot, REDIS) == 0,
          "an off recovery clears state without draining an enabled record");
    at(13003, &on, &shared->slot, REDIS, NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT, 0);
    at(13004, &on, &shared->slot, REDIS, CONNECT, 0);
    CHECK(shim_nrecords == 3 && reach_count(&shared->slot, REDIS) == 2
          && record(1, NGX_LOG_NOTICE,
                    "cache_turbo: backend recovered: "
                    "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                    "outage=1s suppressed=0")
          && record(2, NGX_LOG_ERR, "cache_turbo: backend unreachable: "
                    "zone=\"main\" vhost=\"alpha.test\" backend=redis reason=timeout"),
          "the next enabled worker drains the preserved recovery before its own opening");
    close_shared();
}


/* Records carry only zone, configured identity, backend, reason and counts. */
static void
fresh_after_writer_wait(void)
{
    shim_has_fresh_msec = 1;
    shim_fresh_msec = T0 + 2000;
}

static void
fresh_after_log_write(void)
{
    shim_has_fresh_msec = 1;
    shim_fresh_msec = T0 + 2500;
}

static void
test_fresh_time(void)
{
    ngx_http_cache_turbo_loc_conf_t     c = conf(1000);
    ngx_http_cache_turbo_vhost_slot_t  *s = slot("alpha.test");

    reset();
    at(T0 + 501, &c, s, REDIS, CONNECT, 0);
    shim_has_fresh_msec = 1;
    shim_fresh_msec = T0 + 502;
    at(T0 + 500, &c, s, REDIS, NONE, 1);
    shim_has_fresh_msec = 0;
    CHECK(reach_count(s, REDIS) == 0
          && record(1, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                    "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                    "outage=0s suppressed=0"),
          "fresh same-generation recovery survives a stale cached clock");

    reset();
    at(T0, &c, s, MEMCACHED, CONNECT, 0);
    shim_before_writer = fresh_after_writer_wait;
    shim_before_log = fresh_after_log_write;
    at(T0 + 1000, &c, s, MEMCACHED, CONNECT, 0);
    shim_has_fresh_msec = 0;
    CHECK(record(1, NGX_LOG_ERR, "cache_turbo: backend still unreachable: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=memcached "
                 "reason=connect outage=2s suppressed=1"),
          "summary age uses a fresh sample after waiting for the writer");
    at(T0 + 3000, &c, s, MEMCACHED, CONNECT, 0);
    CHECK(shim_nrecords == 2, "slow log write does not allow an early next summary");
    at(T0 + 3500, &c, s, MEMCACHED, CONNECT, 0);
    CHECK(record(2, NGX_LOG_ERR, "cache_turbo: backend still unreachable: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=memcached "
                 "reason=connect outage=3s suppressed=3"),
          "next summary is due one full interval after emission");
}

static void
test_configured_names(void)
{
    static const char                  prefix[] = "cache_turbo: backend unreachable: zone=\"";
    static const char                  suffix[] = "\" vhost=\"-\" backend=redis reason=connect";
    ngx_http_cache_turbo_loc_conf_t     c = conf(1000);
    ngx_http_cache_turbo_vhost_slot_t  *s = slot("a\"b\\c\xc3\xa9");
    ngx_shm_zone_t                     named = zone;
    u_char                             long_zone[384];
    char                               expected[NGX_MAX_ERROR_STR], *p;
    ngx_uint_t                         i;

    named.shm.name = (ngx_str_t) { 5, (u_char *) "m\"n\\o" };
    c.shm_zone = &named;
    reset();
    at(T0, &c, s, REDIS, CONNECT, 0);
    CHECK(record(0, NGX_LOG_ERR, "cache_turbo: backend unreachable: "
                 "zone=\"m\\\"n\\\\o\" vhost=\"a\\\"b\\\\c\xc3\xa9\" "
                 "backend=redis reason=connect"),
          "configured quotes and backslashes escape without changing UTF-8 bytes");

    memset(long_zone, '"', sizeof(long_zone) - 1);
    long_zone[sizeof(long_zone) - 1] = 'x';
    named.shm.name = (ngx_str_t) { sizeof(long_zone) - 1, long_zone };
    s = slot("-");
    reset();
    at(T0, &c, s, REDIS, CONNECT, 0);
    memcpy(expected, prefix, sizeof(prefix) - 1);
    p = expected + sizeof(prefix) - 1;
    for (i = 0; i < 383; i++) {
        *p++ = '\\';
        *p++ = '"';
    }
    memcpy(p, suffix, sizeof(suffix));
    CHECK(record(0, NGX_LOG_ERR, expected),
          "exactly 768 encoded bytes retain the complete field and record suffix");

    named.shm.name.len++;
    at(T0 + 1000, &c, s, REDIS, CONNECT, 0);
    CHECK(record(1, NGX_LOG_ERR, "cache_turbo: backend still unreachable: "
                 "zone=- vhost=\"-\" backend=redis reason=connect outage=1s suppressed=1"),
          "first encoded byte over budget omits the whole field, distinct from a quoted dash");
}

static void
test_redaction(void)
{
    ngx_http_cache_turbo_loc_conf_t     c = conf(1000);
    ngx_http_cache_turbo_vhost_slot_t  *s = slot("alpha.test");
    ngx_uint_t                          i;

    reset();
    at(T0, &c, s, REDIS, NGX_HTTP_CACHE_TURBO_L2_REASON_AUTH_TLS, 0);
    at(T0 + 1000, &c, s, REDIS, NGX_HTTP_CACHE_TURBO_L2_REASON_AUTH_TLS, 0);
    at(T0 + 2000, &c, s, REDIS, NONE, 1);
    CHECK(shim_nrecords == 3, "three records");
    for (i = 0; i < shim_nrecords; i++) {
        CHECK(strstr(shim_records[i].text, "10.9.8.7") == NULL
              && strstr(shim_records[i].text, "6390") == NULL,
              "no endpoint in a record");
    }
    CHECK(record(0, NGX_LOG_ERR, "cache_turbo: backend unreachable: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                 "reason=auth_tls"), "exact redacted initial record");
    if (failures) {
        dump();
    }
}

int
main(void)
{
    ngx_uint_t  i;

    test_single_worker();
    test_buckets_and_unrelated();
    test_off();
    test_reload_continuity();
    test_elapsed_duration();
    test_stale_success();
    test_wrap();
    test_saturation();
    test_races();
    test_record_order();
    test_queue_capacity();
    test_full_recovery_reservation();
    test_writer_isolation();
    test_writer_fast_paths();
    test_concurrent();
    test_owner_death();
    test_fresh_time();
    test_configured_names();
    test_redaction();
    for (i = 0; i < next_slot && i < 4; i++) {
        ngx_http_cache_turbo_reach_writers_destroy(&slots[i],
                                      NGX_HTTP_CACHE_TURBO_REACH_BACKENDS);
    }
    printf("backend outage log: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
