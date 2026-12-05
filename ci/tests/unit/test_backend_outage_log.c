/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * CT-STATS-REACHABILITY-LOG: shared reachability state and its records.
 * Included by the translation unit test_backend_outage_log.py builds after the
 * production typedefs and reach_* / vhost_reach bodies.
 */
#include <pthread.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static int  checks, failures;

#define CHECK(test, name) do { checks++; if (!(test)) { failures++;          \
    fprintf(stderr, "FAIL %s:%d %s\n", __func__, __LINE__, name); } } while (0)

#define REDIS      NGX_HTTP_CACHE_TURBO_REACH_REDIS
#define MEMCACHED  NGX_HTTP_CACHE_TURBO_REACH_MEMCACHED
#define ORIGIN     NGX_HTTP_CACHE_TURBO_REACH_ORIGIN
#define CONNECT    NGX_HTTP_CACHE_TURBO_L2_REASON_CONNECT
#define NONE       NGX_HTTP_CACHE_TURBO_L2_REASON_NONE

static ngx_shm_zone_t  zone = { { { 4, (u_char *) "main" } } };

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
    static ngx_http_cache_turbo_vhost_slot_t  slots[4];
    static ngx_uint_t                         n;
    ngx_http_cache_turbo_vhost_slot_t        *s = &slots[n++ % 4];

    memset(s, 0, sizeof(*s));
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
    ngx_current_msec = now;
    ngx_http_cache_turbo_vhost_reach(c, s, backend, reason, proven);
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
    CHECK(shim_nrecords == 4 && s->reach[REDIS].outage == 0,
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
    CHECK(shim_nrecords == 1 && a->reach[REDIS].outage != 0,
          "no recovery from unrelated traffic");
    CHECK((a->reach[REDIS].outage & 0xffffffff) == 1,
          "backoff and other do not count as repeats");
    at(T0 + 7, &c, b, REDIS, NGX_HTTP_CACHE_TURBO_L2_REASON_BACKOFF, 0);
    at(T0 + 8, &c, b, MEMCACHED, NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER, 0);
    CHECK(shim_nrecords == 1 && b->reach[REDIS].outage == 0
          && b->reach[MEMCACHED].outage == 0,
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
          && b->reach[ORIGIN].outage != 0 && a->reach[MEMCACHED].outage != 0,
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
    CHECK(shim_nrecords == 0 && (s->reach[ORIGIN].outage & 0xffffffff) == 5,
          "off: no records, failures still counted");
    at(T0 + 500000, &on, s, ORIGIN, NONE, 1);
    CHECK(record(0, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=origin "
                 "outage=500s suppressed=4"),
          "turning logging back on pairs with the outage off observed");
    at(T0 + 600000, &off, s, ORIGIN, NGX_HTTP_CACHE_TURBO_REACH_TRANSPORT, 0);
    at(T0 + 600001, &off, s, ORIGIN, NONE, 1);
    CHECK(shim_nrecords == 1 && s->reach[ORIGIN].outage == 0,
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

/* The start second wraps u32 and ngx_msec_t wraps its word. */
static void
test_wrap(void)
{
    ngx_http_cache_turbo_loc_conf_t     c = conf(60000);
    ngx_http_cache_turbo_vhost_slot_t  *s = slot("alpha.test");
    ngx_msec_t                          t;

    reset();
    t = (ngx_msec_t) 0xfffffffe * 1000;
    at(t, &c, s, REDIS, CONNECT, 0);
    at(t + 7000, &c, s, REDIS, NONE, 1);
    CHECK(record(1, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                 "outage=7s suppressed=0"),
          "duration across the u32 second wrap");

    reset();
    t = (ngx_msec_t) -1 - 499;
    at(t, &c, s, ORIGIN, NGX_HTTP_CACHE_TURBO_REACH_TRANSPORT, 0);
    at(t + 59999, &c, s, ORIGIN, NGX_HTTP_CACHE_TURBO_REACH_TRANSPORT, 0);
    CHECK(shim_nrecords == 1, "no early summary across the msec wrap");
    at(t + 60000, &c, s, ORIGIN, NGX_HTTP_CACHE_TURBO_REACH_TRANSPORT, 0);
    CHECK(shim_nrecords == 2 && shim_records[1].level == NGX_LOG_ERR
          && strstr(shim_records[1].text, "still unreachable") != NULL
          && strstr(shim_records[1].text, "suppressed=2") != NULL,
          "summary at the boundary across the msec wrap");

    /* A saturated count stays saturated and still recovers. */
    s->reach[MEMCACHED].outage = ((ngx_atomic_uint_t) 5 << 32) | 0xffffffff;
    at(5000, &c, s, MEMCACHED, CONNECT, 0);
    CHECK((s->reach[MEMCACHED].outage & 0xffffffff) == 0xffffffff,
          "saturated count does not wrap into a closed outage");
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

    ngx_current_msec = race_now;
    ngx_http_cache_turbo_vhost_reach(&race_conf, race_slot, REDIS,
                                     race_reason, race_proven);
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
test_races(void)
{
    ngx_uint_t  opens, i;

    race_conf = conf(60000);
    race_slot = slot("alpha.test");

    /* Two workers both load a closed outage before either claims. */
    reset();
    race(T0, CONNECT, 0);
    at(T0, &race_conf, race_slot, REDIS, CONNECT, 0);
    for (opens = 0, i = 0; i < shim_nrecords; i++) {
        opens += strstr(shim_records[i].text, "backend unreachable") != NULL;
    }
    CHECK(opens == 1 && shim_nrecords == 1, "exactly one claim");
    CHECK((race_slot->reach[REDIS].outage & 0xffffffff) == 2,
          "the claim loser counts as a repeat");

    /* Two eligible repeats race for the summary. */
    race(T0 + 60000, CONNECT, 0);
    at(T0 + 60000, &race_conf, race_slot, REDIS, CONNECT, 0);
    CHECK(shim_nrecords == 2, "exactly one summary per interval");

    /* A repeat lands between the recovery's load and CAS. */
    race(T0 + 61000, CONNECT, 0);
    at(T0 + 61000, &race_conf, race_slot, REDIS, NONE, 1);
    CHECK(record(2, NGX_LOG_NOTICE, "cache_turbo: backend recovered: "
                 "zone=\"main\" vhost=\"alpha.test\" backend=redis "
                 "outage=61s suppressed=4"),
          "recovery retries a concurrent repeat and counts it");

    /* Two successes race to recover. */
    at(T0 + 62000, &race_conf, race_slot, REDIS, CONNECT, 0);
    race(T0 + 63000, NONE, 1);
    at(T0 + 63000, &race_conf, race_slot, REDIS, NONE, 1);
    CHECK(shim_nrecords == 5 && race_slot->reach[REDIS].outage == 0,
          "exactly one recovery");
    if (failures) {
        dump();
    }
}

/* Real concurrency: threads and forked processes hammer one bucket. */
#define THREADS  8
#define PROCS    4
#define ROUNDS   20000

typedef struct {
    ngx_http_cache_turbo_vhost_reach_t  bucket;
    ngx_atomic_t                        kinds[4];
} shared_t;

static shared_t  *shared;

static void *
hammer(void *arg)
{
    ngx_uint_t                          i, kind;
    ngx_http_cache_turbo_reach_event_t  ev;

    (void) arg;
    for (i = 0; i < ROUNDS; i++) {
        kind = ngx_http_cache_turbo_reach_fail(&shared->bucket, T0, 60000,
                                               &ev);
        __atomic_fetch_add(&shared->kinds[kind], 1, __ATOMIC_SEQ_CST);
    }
    return NULL;
}

static void
check_totals(ngx_uint_t workers, const char *what)
{
    ngx_http_cache_turbo_reach_event_t  ev;
    ngx_uint_t                          kind;

    CHECK(shared->kinds[NGX_HTTP_CACHE_TURBO_REACH_OPEN] == 1, what);
    CHECK(shared->kinds[NGX_HTTP_CACHE_TURBO_REACH_SUMMARY] == 0, what);
    CHECK((shared->bucket.outage & 0xffffffff) == workers * ROUNDS, what);
    kind = ngx_http_cache_turbo_reach_ok(&shared->bucket, T0 + 1000, &ev);
    CHECK(kind == NGX_HTTP_CACHE_TURBO_REACH_RECOVER
          && ev.suppressed == workers * ROUNDS - 1 && ev.seconds == 1, what);
}

static void
test_concurrent(void)
{
    pthread_t   t[THREADS];
    pid_t       pid[PROCS];
    ngx_uint_t  i;
    int         status;

    shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE,
                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED) {
        perror("mmap");
        exit(2);
    }

    memset(shared, 0, sizeof(*shared));
    for (i = 0; i < THREADS; i++) {
        pthread_create(&t[i], NULL, hammer, NULL);
    }
    for (i = 0; i < THREADS; i++) {
        pthread_join(t[i], NULL);
    }
    check_totals(THREADS, "threads: one claim, exact totals");

    memset(shared, 0, sizeof(*shared));
    for (i = 0; i < PROCS; i++) {
        pid[i] = fork();
        if (pid[i] == 0) {
            hammer(NULL);
            _exit(0);
        }
    }
    for (i = 0; i < PROCS; i++) {
        CHECK(waitpid(pid[i], &status, 0) == pid[i] && WIFEXITED(status)
              && WEXITSTATUS(status) == 0, "worker process exit");
    }
    check_totals(PROCS, "processes: one claim, exact totals");
    munmap(shared, sizeof(*shared));
}

/* Records carry only zone, configured identity, backend, reason and counts. */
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
    test_single_worker();
    test_buckets_and_unrelated();
    test_off();
    test_reload_continuity();
    test_wrap();
    test_races();
    test_concurrent();
    test_redaction();
    printf("backend outage log: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
