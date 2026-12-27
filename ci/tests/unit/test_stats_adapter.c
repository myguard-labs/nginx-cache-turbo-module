/* Copyright (C) 2026 Thijs Eilander. BSD-2-Clause. */
#include <pthread.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>

typedef unsigned char u_char;
typedef uintptr_t ngx_uint_t;
typedef ngx_uint_t ngx_msec_t;
typedef uintptr_t ngx_atomic_uint_t;
typedef volatile uintptr_t ngx_atomic_t;
typedef intptr_t ngx_int_t;
typedef intptr_t ngx_flag_t;
typedef int ngx_pid_t;
typedef struct { size_t len; u_char *data; } ngx_str_t;
#define NGX_OK 0
#define NGX_ERROR -1
#define NGX_HTTP_OK 200
#define NGX_HTTP_BAD_REQUEST 400
#define NGX_HTTP_INTERNAL_SERVER_ERROR 500
#ifndef nginx_version
#define nginx_version 1023000
#endif
#define NGX_ATOMIC_T_LEN 20
#define NGX_TIME_T_LEN 20
#define ngx_string(s) {sizeof(s) - 1, (u_char *) s}
#define ngx_null_string {0, NULL}
#define ngx_str_set(p, s) do { (p)->len = sizeof(s) - 1; (p)->data = (u_char *) s; } while (0)
#define ngx_memcpy memcpy
#define ngx_strlen strlen
#include "stats_adapter_types.h"
#include "ngx_http_cache_turbo_stats_schema.h"
#include "ngx_http_cache_turbo_negotiate.h"

typedef struct ngx_list_part_s ngx_list_part_t;
struct ngx_list_part_s { void *elts; ngx_uint_t nelts; ngx_list_part_t *next; };
typedef struct { ngx_list_part_t part; } ngx_list_t;
typedef struct ngx_table_elt_s ngx_table_elt_t;
struct ngx_table_elt_s {
    ngx_uint_t hash;
    ngx_str_t key, value;
    ngx_table_elt_t *next;
};
typedef struct {
    ngx_str_t args;
    struct { ngx_list_t headers; } headers_in;
    struct { ngx_list_t headers; ngx_uint_t status; ngx_str_t content_type;
             size_t content_type_len, content_length_n; } headers_out;
    ngx_flag_t header_only;
    void *pool;
} ngx_http_request_t;
typedef struct {
    ngx_http_cache_turbo_vhost_slot_t **vhost_slots;
    ngx_uint_t vhost_count;
    ngx_atomic_t vhost_registry_drops;
} ngx_http_cache_turbo_shctx_t;
typedef struct { ngx_uint_t vhost_capacity; ngx_http_cache_turbo_shctx_t *sh; } ngx_http_cache_turbo_zone_t;
#define ngx_http_cache_turbo_zone_sh(z) ((z)->sh)
#define ngx_http_cache_turbo_zone_mutex(z) (z)
typedef struct { void (*stats)(ngx_http_cache_turbo_zone_t *, ngx_http_cache_turbo_stats_t *); } backend_t;
typedef struct {
    struct { struct { ngx_str_t name; } shm; } *admin_zone;
    backend_t *l1;
    time_t lock_ttl;
} ngx_http_cache_turbo_loc_conf_t;

static unsigned assertions, snapshots, forces, sends;
static int alloc_fail, list_fail, alloc_fail_at, alloc_calls, lock_depth;
static int tempbuf_fail, chain_fail, header_rc;
static unsigned locks, unlocks;
static ngx_http_cache_turbo_vhost_slot_t *sample_after_unlock;
static void *allocations[32];
static unsigned allocation_count;
static size_t allocated, sent_length;
static u_char sent[65536];
static char content_type[128];
static const char *only_case;

#define CHECK(name, condition) do { assertions++; if (!(condition)) { \
    (void) fprintf(stderr, "FAIL: %s (line %d)\n", name, __LINE__); exit(1); } } while (0)

static void *ngx_pnalloc(void *pool, size_t n)
{
    (void) pool;
    allocated = n;
    CHECK("allocate-after-unlock", lock_depth == 0);
    alloc_calls++;
    if (alloc_fail || alloc_calls == alloc_fail_at) { return NULL; }
    CHECK("pool-allocation-bound", allocation_count < 32);
    allocations[allocation_count] = malloc(n);
    return allocations[allocation_count++];
}
#define ngx_palloc ngx_pnalloc
static void ngx_shmtx_lock(ngx_http_cache_turbo_zone_t *z)
{
    (void) z; CHECK("registry-lock-not-nested", lock_depth == 0);
    lock_depth++; locks++;
}
static void ngx_shmtx_unlock(ngx_http_cache_turbo_zone_t *z)
{
    (void) z; CHECK("registry-unlock-held", lock_depth == 1);
    lock_depth--; unlocks++;
    if (sample_after_unlock) { sample_after_unlock->hits = 777; }
}
static ngx_table_elt_t *ngx_list_push(ngx_list_t *list)
{
    ngx_table_elt_t *elts = list->part.elts;
    if (list_fail || list->part.nelts == 8) { return NULL; }
    return &elts[list->part.nelts++];
}
typedef struct { u_char *pos, *last; int last_buf, last_in_chain; } ngx_buf_t;
typedef struct ngx_chain_s { ngx_buf_t *buf; struct ngx_chain_s *next; } ngx_chain_t;
static ngx_buf_t *ngx_create_temp_buf(void *pool, size_t n)
{
    static ngx_buf_t b;
    if (tempbuf_fail) { return NULL; }
    memset(&b, 0, sizeof(b)); b.pos = ngx_pnalloc(pool, n);
    return b.pos ? &b : NULL;
}
static ngx_chain_t *ngx_alloc_chain_link(void *pool)
{
    static ngx_chain_t chain;
    (void) pool; return chain_fail ? NULL : &chain;
}
static ngx_int_t ngx_http_send_header(ngx_http_request_t *r)
{
    size_t n = r->headers_out.content_type.len;
    CHECK("send-after-unlock", lock_depth == 0);
    CHECK("send-type-capacity", n < sizeof(content_type));
    memcpy(content_type, r->headers_out.content_type.data, n); content_type[n] = 0;
    sends++;
    return header_rc;
}
static ngx_int_t ngx_http_output_filter(ngx_http_request_t *r, ngx_chain_t *out)
{
    (void) r;
    CHECK("send-last-buffer", out->next == NULL && out->buf->last_buf && out->buf->last_in_chain);
    sent_length = (size_t) (out->buf->last - out->buf->pos);
    CHECK("send-capacity", sent_length <= sizeof(sent));
    memcpy(sent, out->buf->pos, sent_length);
    return NGX_HTTP_OK;
}
#include "stats_adapter_send.h"
static void ngx_http_cache_turbo_autotune_force(ngx_http_cache_turbo_zone_t *z)
{
    (void) z; forces++;
}
/* STATS-SCRAPE-ORDER: the zone sample follows the vhost sample, after the
 * registry's zone-mutex section has been released. */
static void snapshot(ngx_http_cache_turbo_zone_t *z, ngx_http_cache_turbo_stats_t *stats)
{
    CHECK("zone-sample-after-vhost-sample", z->sh == NULL || (locks == 1 && unlocks == 1));
    memset(stats, 0, sizeof(*stats)); snapshots++;
}
typedef struct { int unused; } ngx_cycle_t;
static ngx_cycle_t *ngx_cycle;
static void ngx_http_cache_turbo_crawl_stats(ngx_cycle_t *cycle,
    ngx_http_cache_turbo_crawl_stats_t *stats)
{
    (void) cycle;
    CHECK("crawler-sample-after-zone-sample", snapshots == 1 && lock_depth == 0);
    memset(stats, 0, sizeof(*stats));
}
#include "stats_adapter_impl.h"

static ngx_str_t str(const char *s)
{
    return (ngx_str_t) {strlen(s), (u_char *) s};
}
static ngx_table_elt_t header(const char *key, const char *value)
{
    ngx_table_elt_t h = {0};
    h.key = str(key); h.value = str(value); h.hash = 1;
    return h;
}
static void reset(ngx_http_request_t *r, ngx_table_elt_t *out)
{
    while (allocation_count) { free(allocations[--allocation_count]); }
    memset(r, 0, sizeof(*r)); memset(out, 0xa5, sizeof(*out) * 8);
    r->headers_out.headers.part.elts = out;
    snapshots = forces = sends = 0;
    alloc_fail = list_fail = alloc_fail_at = alloc_calls = 0;
    tempbuf_fail = chain_fail = header_rc = lock_depth = 0;
    locks = unlocks = 0; sample_after_unlock = NULL;
    allocated = sent_length = 0;
}
static void selection_cases(void)
{
    ngx_http_request_t r = {0};
    ngx_table_elt_t entries[129];
    ngx_list_part_t parts[129];
    unsigned i;
    char large[8194], members[1024];
    size_t used;
    struct { const char *query, *accept; ct_stats_format_t format; } cases[] = {
        {"", "", CT_STATS_JSON},
        {"", "application/openmetrics-text", CT_STATS_OPENMETRICS},
        {"", "text/plain", CT_STATS_PROMETHEUS},
        {"", "text/plain;q=0.9,application/openmetrics-text;q=0.8", CT_STATS_PROMETHEUS},
        {"", "text/plain;q=0.8,application/openmetrics-text;q=0.8", CT_STATS_OPENMETRICS},
        {"", "application/openmetrics-text,", CT_STATS_OPENMETRICS},
        {"", "application/openmetrics-text;q=0", CT_STATS_JSON},
        {"", "application/json,*/*", CT_STATS_JSON},
        {"format=json", "application/openmetrics-text", CT_STATS_JSON},
        {"format=prometheus", "application/openmetrics-text", CT_STATS_PROMETHEUS},
        {"format=prometheus", "bad", CT_STATS_PROMETHEUS},
        {"format=", "application/openmetrics-text", CT_STATS_INVALID_QUERY},
        {"format=json&format=prometheus", "text/plain", CT_STATS_INVALID_QUERY},
        {"format=JSON", "text/plain", CT_STATS_INVALID_QUERY},
        {"%66ormat=json", "text/plain", CT_STATS_PROMETHEUS}
    };
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        r.args = str(cases[i].query); entries[0] = header("aCcEpT", cases[i].accept);
        r.headers_in.headers.part = (ngx_list_part_t) {entries, 1, NULL};
        CHECK("adapter-selection", ngx_http_cache_turbo_admin_stats_select(&r, NULL) == cases[i].format);
    }
    r.args = str("");
    entries[0] = header("Accept", "application/openmetrics-text;q=0.5");
    entries[1] = header("Accept", "text/plain;q=0.9");
    parts[0] = (ngx_list_part_t) {entries + 1, 1, NULL};
    r.headers_in.headers.part = (ngx_list_part_t) {entries, 1, parts};
    CHECK("adapter-next-part", ngx_http_cache_turbo_admin_stats_select(&r, NULL) == CT_STATS_PROMETHEUS);
    entries[1] = header("Accept", "bad");
    CHECK("adapter-late-malformed", ngx_http_cache_turbo_admin_stats_select(&r, NULL) == CT_STATS_JSON);
    /* Many unrelated entries must consume the same total header budget. */
    for (i = 1; i < 129; i++) { entries[i] = header("X", "ignored"); }
    r.headers_in.headers.part = (ngx_list_part_t) {entries, 128, NULL};
    CHECK("adapter-header-at-limit", ngx_http_cache_turbo_admin_stats_select(&r, NULL) == CT_STATS_OPENMETRICS);
    r.headers_in.headers.part.nelts = 129;
    CHECK("adapter-header-limit", ngx_http_cache_turbo_admin_stats_select(&r, NULL) == CT_STATS_JSON);
    /* Empty list parts and even a cycle must stop at the shared part budget. */
    for (i = 0; i < 129; i++) {
        parts[i] = (ngx_list_part_t) {NULL, 0, i < 128 ? &parts[i + 1] : NULL};
    }
    r.headers_in.headers.part = (ngx_list_part_t) {entries, 1, parts};
    parts[126].next = NULL;
    CHECK("adapter-part-at-limit", ngx_http_cache_turbo_admin_stats_select(&r, NULL) == CT_STATS_OPENMETRICS);
    parts[126].next = &parts[127];
    CHECK("adapter-part-limit", ngx_http_cache_turbo_admin_stats_select(&r, NULL) == CT_STATS_JSON);
    parts[0].next = parts;
    CHECK("adapter-part-cycle", ngx_http_cache_turbo_admin_stats_select(&r, NULL) == CT_STATS_JSON);
    r.headers_in.headers.part = (ngx_list_part_t) {entries, 32, NULL};
    for (i = 1; i < 33; i++) { entries[i] = header("Accept", ""); }
    CHECK("adapter-field-at-limit", ngx_http_cache_turbo_admin_stats_select(&r, NULL) == CT_STATS_OPENMETRICS);
    r.headers_in.headers.part.nelts = 33;
    CHECK("adapter-field-limit", ngx_http_cache_turbo_admin_stats_select(&r, NULL) == CT_STATS_JSON);
    /* Byte/member totals remain shared across actual nginx list parts. */
    memset(large, ' ', sizeof(large));
    memcpy(large, "text/plain;q=0", 14);
    entries[0] = header("Accept", "application/openmetrics-text");
    entries[1] = header("Accept", "");
    entries[1].value = (ngx_str_t) {8192 - entries[0].value.len, (u_char *) large};
    parts[0] = (ngx_list_part_t) {entries + 1, 1, NULL};
    r.headers_in.headers.part = (ngx_list_part_t) {entries, 1, parts};
    CHECK("adapter-byte-at-limit", ngx_http_cache_turbo_admin_stats_select(&r, NULL) == CT_STATS_OPENMETRICS);
    entries[1].value.len++;
    CHECK("adapter-byte-limit", ngx_http_cache_turbo_admin_stats_select(&r, NULL) == CT_STATS_JSON);
    used = 0;
    for (i = 0; i < 31; i++) {
        if (i) { members[used++] = ','; }
        memcpy(members + used, "text/plain;q=0", 14); used += 14;
    }
    entries[1].value = (ngx_str_t) {used, (u_char *) members};
    CHECK("adapter-member-at-limit", ngx_http_cache_turbo_admin_stats_select(&r, NULL) == CT_STATS_OPENMETRICS);
    memcpy(members + used, ",text/plain;q=0", 15); used += 15;
    entries[1].value.len = used;
    CHECK("adapter-member-limit", ngx_http_cache_turbo_admin_stats_select(&r, NULL) == CT_STATS_JSON);
    r.args = (ngx_str_t) {8192, (u_char *) large};
    CHECK("adapter-query-at-limit", ngx_http_cache_turbo_admin_stats_select(&r, NULL) == CT_STATS_JSON);
    r.args.len++;
    CHECK("adapter-query-byte-limit", ngx_http_cache_turbo_admin_stats_select(&r, NULL) == CT_STATS_INVALID_QUERY);
    /* Terminal queries must not dereference even the first header payload. */
    r.headers_in.headers.part = (ngx_list_part_t) {(void *) (uintptr_t) 1, 999, NULL};
    r.args = str("format=json");
    CHECK("adapter-query-bypass", ngx_http_cache_turbo_admin_stats_select(&r, NULL) == CT_STATS_JSON);
    r.args = str("format=prometheus");
    CHECK("adapter-query-bypass", ngx_http_cache_turbo_admin_stats_select(&r, NULL) == CT_STATS_PROMETHEUS);
    r.args = str("format=oops");
    CHECK("adapter-query-error", ngx_http_cache_turbo_admin_stats_select(&r, NULL) == CT_STATS_INVALID_QUERY);
}
static void framing_cases(void)
{
    ngx_http_cache_turbo_stats_snapshot_t snap = {0};
    ngx_str_t zone = str("a\"b\\c\nd");
    size_t budget, length, legacy_budget, legacy_length, short_length, j, shortage;
    ct_stats_format_t format;
    u_char *buffer, *legacy;
    static ngx_http_cache_turbo_stats_vhost_t slots[1024];
    const unsigned counts[] = {0, 1, 64, 1024};
    unsigned c, i;
    static u_char label[255];
    memset(label, '"', sizeof(label));
    for (i = 0; i < 1024; i++) {
        slots[i].identity = (ngx_str_t) {sizeof(label), label};
        for (j = 0; j < CT_STATS_VHOST_COUNTERS; j++) { slots[i].values[j] = (ngx_atomic_uint_t) -1; }
    }
    CHECK("renderer-negative-mode", ngx_http_cache_turbo_stats_render(&snap, zone,
          -1, 1, NULL, SIZE_MAX, &length) == NGX_ERROR);
    CHECK("renderer-unknown-mode", ngx_http_cache_turbo_stats_render(&snap, zone,
          CT_STATS_TEXT_OPENMETRICS + 1, 1, NULL, SIZE_MAX, &length) == NGX_ERROR);
    snap.vhosts = slots;
    snap.vhost_registry_drops = (ngx_atomic_uint_t) -1;
    snap.lock_ttl = (time_t) INT64_MIN;
    for (c = 0; c < 4; c++) {
      snap.vhost_count = counts[c];
      for (format = CT_STATS_JSON; format <= CT_STATS_OPENMETRICS; format++) {
        CHECK("frame-measure", ngx_http_cache_turbo_admin_stats_frame(&snap, zone, format,
              1, NULL, SIZE_MAX, &budget) == NGX_OK);
        CHECK("frame-legacy-measure", ngx_http_cache_turbo_stats_render(&snap, zone,
              format == CT_STATS_OPENMETRICS ? CT_STATS_TEXT_OPENMETRICS
                                           : format != CT_STATS_JSON,
              1, NULL, SIZE_MAX, &legacy_budget) == NGX_OK);
        CHECK("frame-measured-eof", budget == legacy_budget + (format == CT_STATS_OPENMETRICS ? 6 : 0));
        buffer = malloc(budget + 16); legacy = malloc(budget + 16);
        CHECK("frame-test-allocation", buffer != NULL && legacy != NULL);
        memset(buffer, 0xa5, budget + 16);
        CHECK("frame-render", ngx_http_cache_turbo_admin_stats_frame(&snap, zone, format,
              0, buffer, budget, &length) == NGX_OK && length <= budget);
        CHECK("frame-legacy-render", ngx_http_cache_turbo_stats_render(&snap, zone,
              format == CT_STATS_OPENMETRICS ? CT_STATS_TEXT_OPENMETRICS
                                           : format != CT_STATS_JSON,
              0, legacy, budget, &legacy_length) == NGX_OK);
        if (format == CT_STATS_OPENMETRICS) {
            CHECK("openmetrics-exact-eof", length == legacy_length + 6
                  && memcmp(buffer, legacy, legacy_length) == 0
                  && memcmp(buffer + legacy_length, "# EOF\n", 6) == 0);
        } else {
            CHECK("prometheus-no-eof", length == legacy_length
                  && memcmp(buffer, legacy, length) == 0);
        }
        for (j = length; j < budget + 16; j++) { CHECK("frame-canary", buffer[j] == 0xa5); }
        for (shortage = 1; shortage <= 7; shortage++) {
            memset(buffer, 0xa5, budget + 16);
            CHECK("frame-short-buffer", ngx_http_cache_turbo_admin_stats_frame(&snap, zone,
                  format, 0, buffer, length - shortage, &short_length) == NGX_ERROR);
            for (j = length - shortage; j < budget + 16; j++) {
                CHECK("frame-short-canary", buffer[j] == 0xa5);
            }
        }
        CHECK("frame-exact-capacity", ngx_http_cache_turbo_admin_stats_frame(&snap, zone,
              format, 0, buffer, length, &short_length) == NGX_OK && short_length == length);
        CHECK("frame-measure-short", ngx_http_cache_turbo_admin_stats_frame(&snap, zone,
              format, 1, NULL, budget - 1, &short_length) == NGX_ERROR);
        CHECK("frame-zero-capacity", ngx_http_cache_turbo_admin_stats_frame(&snap, zone,
              format, 1, NULL, 0, &short_length) == NGX_ERROR);
        (void) printf("stats-frame-budget: count=%u format=%u capacity=%zu actual=%zu\n",
               counts[c], (unsigned) format, budget, length);
        free(buffer); free(legacy);
      }
    }
}
static void registry_cases(void)
{
    static ngx_http_cache_turbo_vhost_slot_t source[1024];
    static ngx_http_cache_turbo_vhost_slot_t *table[1024];
    static u_char labels[1024][8];
    const unsigned capacities[] = {0, 1, 64, 1024};
    ngx_http_cache_turbo_shctx_t sh = {table, 0, 0};
    ngx_http_cache_turbo_zone_t z = {0, &sh};
    ngx_http_cache_turbo_stats_snapshot_t snap;
    ngx_http_request_t r;
    ngx_table_elt_t out[8];
    unsigned c, i, j;
    ngx_atomic_uint_t expected[16];
    ngx_str_t saved;

    for (i = 0; i < 1024; i++) {
        table[i] = &source[i];
        CHECK("label-format", snprintf((char *) labels[i], sizeof(labels[i]), "v%04u", i) == 5);
        source[i].identity = (ngx_str_t) {5, labels[i]};
        source[i].hits = i + 1; source[i].misses = i + 2;
        source[i].origin_transport = i + 3; source[i].origin_http_5xx = i + 4;
        source[i].redis.connect = i + 5; source[i].redis.timeout = i + 6;
        source[i].redis.protocol = i + 7; source[i].redis.auth_tls = i + 8;
        source[i].redis.backoff = i + 9; source[i].redis.other = i + 10;
        source[i].memcached.connect = i + 11; source[i].memcached.timeout = i + 12;
        source[i].memcached.protocol = i + 13; source[i].memcached.auth_tls = i + 14;
        source[i].memcached.backoff = i + 15; source[i].memcached.other = i + 16;
    }
    for (c = 0; c < 4; c++) {
        reset(&r, out); z.vhost_capacity = capacities[c];
        sh.vhost_count = capacities[c]; sh.vhost_registry_drops = (ngx_atomic_uint_t) -1;
        CHECK("registry-capture", ngx_http_cache_turbo_admin_stats_registry(&r, &z, &snap) == NGX_OK);
        CHECK("registry-capacity", snap.vhost_count == capacities[c]);
        CHECK("registry-drops", snap.vhost_registry_drops == (c ? (ngx_atomic_uint_t) -1 : 0));
        CHECK("registry-lock-balance", locks == (c != 0) && locks == unlocks && lock_depth == 0);
        CHECK("registry-disabled-no-allocation", alloc_calls == (c != 0));
        for (i = 0; i < capacities[c]; i++) {
            CHECK("registry-stable-order", snap.vhosts[i].identity.len == 5
                  && memcmp(snap.vhosts[i].identity.data, labels[i], 5) == 0);
            for (j = 0; j < 16; j++) { expected[j] = i + j + 1; }
            CHECK("registry-counter-offsets", memcmp(snap.vhosts[i].values, expected, sizeof(expected)) == 0);
        }
    }
    reset(&r, out); z.vhost_capacity = 1; sh.vhost_count = 1;
    sample_after_unlock = source;
    CHECK("registry-sample-after-unlock", ngx_http_cache_turbo_admin_stats_registry(&r, &z, &snap) == NGX_OK
          && snap.vhosts[0].values[0] == 777);
    source[0].hits = 999; sh.vhost_registry_drops = 10; sh.vhost_count = 0;
    CHECK("registry-snapshot-retained", snap.vhost_count == 1 && snap.vhosts[0].values[0] == 777
          && snap.vhost_registry_drops == (ngx_atomic_uint_t) -1);
    reset(&r, out); sh.vhost_count = 1; source[0].hits = (ngx_atomic_uint_t) -1;
    CHECK("registry-atomic-max", ngx_http_cache_turbo_admin_stats_registry(&r, &z, &snap) == NGX_OK
          && snap.vhosts[0].values[0] == (ngx_atomic_uint_t) -1);
    reset(&r, out); sh.vhost_count = 0;
    CHECK("registry-enabled-empty", ngx_http_cache_turbo_admin_stats_registry(&r, &z, &snap) == NGX_OK
          && snap.vhost_count == 0 && locks == 1 && unlocks == 1);
    reset(&r, out); alloc_fail = 1;
    CHECK("registry-allocation-failure", ngx_http_cache_turbo_admin_stats_registry(&r, &z, &snap) == NGX_ERROR
          && locks == 0);
    reset(&r, out); z.vhost_capacity = 1025;
    CHECK("registry-invalid-capacity", ngx_http_cache_turbo_admin_stats_registry(&r, &z, &snap) == NGX_ERROR
          && alloc_calls == 0 && locks == 0);
    z.vhost_capacity = (ngx_uint_t) -1;
    CHECK("registry-overflow-capacity", ngx_http_cache_turbo_admin_stats_registry(&r, &z, &snap) == NGX_ERROR);
    reset(&r, out); z.vhost_capacity = 1; sh.vhost_count = 2;
    CHECK("registry-count-over-capacity", ngx_http_cache_turbo_admin_stats_registry(&r, &z, &snap) == NGX_ERROR
          && locks == 1 && unlocks == 1);
    reset(&r, out); sh.vhost_count = 1; sh.vhost_slots = NULL;
    CHECK("registry-null-table", ngx_http_cache_turbo_admin_stats_registry(&r, &z, &snap) == NGX_ERROR
          && locks == 1 && unlocks == 1);
    reset(&r, out); sh.vhost_slots = table; table[0] = NULL;
    CHECK("registry-null-slot", ngx_http_cache_turbo_admin_stats_registry(&r, &z, &snap) == NGX_ERROR
          && locks == 1 && unlocks == 1);
    reset(&r, out); table[0] = source; saved = source[0].identity; source[0].identity.len = 256;
    CHECK("registry-label-bound", ngx_http_cache_turbo_admin_stats_registry(&r, &z, &snap) == NGX_ERROR
          && locks == 1 && unlocks == 1);
    reset(&r, out); source[0].identity.len = 1; source[0].identity.data = NULL;
    CHECK("registry-null-label", ngx_http_cache_turbo_admin_stats_registry(&r, &z, &snap) == NGX_ERROR
          && locks == 1 && unlocks == 1);
    reset(&r, out);
    { u_char label[255];
      memset(label, '"', sizeof(label)); source[0].identity = (ngx_str_t) {sizeof(label), label};
      CHECK("registry-label-exact-255", ngx_http_cache_turbo_admin_stats_registry(&r, &z, &snap) == NGX_OK
            && snap.vhosts[0].identity.len == 255 && memcmp(snap.vhosts[0].identity.data, label, 255) == 0);
    }
    reset(&r, out); source[0].identity.data = NULL; source[0].identity.len = 0;
    CHECK("registry-empty-identity", ngx_http_cache_turbo_admin_stats_registry(&r, &z, &snap) == NGX_OK
          && snap.vhosts[0].identity.len == 0);
    source[0].identity = saved;
    reset(&r, out);
}
static void dispatch_cases(void)
{
    ngx_http_request_t r;
    ngx_table_elt_t input, out[8];
    ngx_http_cache_turbo_zone_t z = {0};
    backend_t backend = {snapshot};
    ngx_http_cache_turbo_loc_conf_t conf = {0};
    struct { struct { ngx_str_t name; } shm; } zone;
    unsigned force, format;
    const char *queries[] = {"format=json", "format=prometheus", ""};
    const char *types[] = {"application/json", "text/plain; version=0.0.4; charset=utf-8",
                         "application/openmetrics-text; version=1.0.0; charset=utf-8"};
    zone.shm.name = str("test"); conf.admin_zone = (void *) &zone;
    conf.l1 = &backend; conf.lock_ttl = 123;
    for (force = 0; force <= 1; force++) {
        reset(&r, out); r.args = str("action=autotune&value=1&format=bad");
        CHECK("query-before-side-effects", ngx_http_cache_turbo_admin_stats_dispatch(
              &r, &conf, &z, force) == 200 && r.headers_out.status == 400
              && snapshots == 0 && forces == 0 && sends == 1);
        reset(&r, out); r.args = str("format=json&format=json");
        CHECK("query-duplicate-before-side-effects", ngx_http_cache_turbo_admin_stats_dispatch(
              &r, &conf, &z, force) == 200 && r.headers_out.status == 400
              && snapshots == 0 && forces == 0 && sends == 1);
        for (format = 0; format < 3; format++) {
            reset(&r, out); r.args = str(queries[format]);
            input = header("Accept", "application/openmetrics-text");
            r.headers_in.headers.part = (ngx_list_part_t) {&input, 1, NULL};
            out[0] = header("Vary", "Origin, Accept-Encoding");
            r.headers_out.headers.part.nelts = 1;
            CHECK("dispatch-status", ngx_http_cache_turbo_admin_stats_dispatch(&r, &conf, &z, force) == 200);
            CHECK("dispatch-effects", snapshots == 1 && forces == force && sends == 1);
            CHECK("dispatch-content-type", strcmp(content_type, types[format]) == 0);
            CHECK("dispatch-measured-allocation", sent_length <= allocated);
            CHECK("vary-preserves-existing", strcmp((char *) out[0].value.data, "Origin, Accept-Encoding") == 0
                  && r.headers_out.headers.part.nelts == 2 && out[1].hash == 1
                  && out[1].key.len == 4 && memcmp(out[1].key.data, "Vary", 4) == 0
                  && out[1].value.len == 6 && memcmp(out[1].value.data, "Accept", 6) == 0);
#if (nginx_version >= 1023000)
            CHECK("vary-next-initialized", out[1].next == NULL);
#endif
            if (format == 2) {
                CHECK("dispatch-openmetrics-eof", sent_length >= 6
                      && memcmp(sent + sent_length - 6, "# EOF\n", 6) == 0);
            } else {
                CHECK("dispatch-legacy-no-eof", sent_length >= 6
                      && memcmp(sent + sent_length - 6, "# EOF\n", 6) != 0);
            }
        }
    }
    {
        /* CT-OM-ESCAPING: the negotiated escaping= scheme is echoed in the
         * OpenMetrics Content-Type; no escaping keeps the default type. */
        static const struct { const char *accept, *type; } esc[] = {
            {"application/openmetrics-text",
             "application/openmetrics-text; version=1.0.0; charset=utf-8"},
            {"application/openmetrics-text;escaping=allow-utf-8",
             "application/openmetrics-text; version=1.0.0; "
             "escaping=allow-utf-8; charset=utf-8"},
            {"application/openmetrics-text;escaping=underscores",
             "application/openmetrics-text; version=1.0.0; "
             "escaping=underscores; charset=utf-8"},
            {"application/openmetrics-text;escaping=\"values\"",
             "application/openmetrics-text; version=1.0.0; "
             "escaping=values; charset=utf-8"},
        };
        for (format = 0; format < 4; format++) {
            reset(&r, out); r.args = str("");
            input = header("Accept", esc[format].accept);
            r.headers_in.headers.part = (ngx_list_part_t) {&input, 1, NULL};
            CHECK("dispatch-escaping-status",
                  ngx_http_cache_turbo_admin_stats_dispatch(&r, &conf, &z, 0) == 200);
            CHECK("dispatch-escaping-content-type",
                  strcmp(content_type, esc[format].type) == 0);
        }
        /* Explicit ?format= is terminal: Accept escaping is not echoed. */
        reset(&r, out); r.args = str("format=prometheus");
        input = header("Accept", "application/openmetrics-text;escaping=values");
        r.headers_in.headers.part = (ngx_list_part_t) {&input, 1, NULL};
        CHECK("dispatch-escaping-explicit-format",
              ngx_http_cache_turbo_admin_stats_dispatch(&r, &conf, &z, 0) == 200
              && strcmp(content_type, types[1]) == 0);
    }
    reset(&r, out);
    { ngx_http_cache_turbo_stats_snapshot_t invalid = {0}; invalid.vhost_count = 1025;
      CHECK("reply-invalid-snapshot", ngx_http_cache_turbo_admin_stats_reply(&r, &conf,
            &invalid, CT_STATS_JSON, 0) == 500 && alloc_calls == 0 && sends == 0);
    }
    reset(&r, out); alloc_fail = 1;
    CHECK("allocation-failure", ngx_http_cache_turbo_admin_stats_dispatch(&r, &conf, &z, 0) == 500 && sends == 0);
    reset(&r, out); list_fail = 1;
    CHECK("vary-allocation-failure", ngx_http_cache_turbo_admin_stats_dispatch(&r, &conf, &z, 0) == 500 && sends == 0);
    /* Both methods traverse the extracted production send-body function. */
    { ngx_http_cache_turbo_shctx_t sh = {0};
      ngx_http_cache_turbo_vhost_slot_t slot = {0}, *table[] = {&slot};
      u_char get[65536]; size_t get_length;
      sh.vhost_count = 1; sh.vhost_slots = table; sh.vhost_registry_drops = 9;
      slot.identity = str("retained"); slot.hits = 17;
      z.vhost_capacity = 1; z.sh = &sh;
      for (format = 0; format < 3; format++) {
          reset(&r, out); r.args = str(queries[format]);
          input = header("Accept", "application/openmetrics-text");
          r.headers_in.headers.part = (ngx_list_part_t) {&input, 1, NULL};
          CHECK("get-registry-status", ngx_http_cache_turbo_admin_stats_dispatch(&r, &conf, &z, 0) == 200);
          get_length = sent_length; memcpy(get, sent, get_length);
          CHECK("get-registry-length", r.headers_out.content_length_n == get_length && get_length > 0);
          reset(&r, out); r.args = str(queries[format]); r.header_only = 1;
          r.headers_in.headers.part = (ngx_list_part_t) {&input, 1, NULL};
          CHECK("head-registry-status", ngx_http_cache_turbo_admin_stats_dispatch(&r, &conf, &z, 0) == NGX_OK);
          CHECK("get-head-framing-parity", r.headers_out.status == 200 && sent_length == 0
                && r.headers_out.content_length_n == get_length && strcmp(content_type, types[format]) == 0);
          CHECK("get-head-rendered-bytes", memcmp(allocations[1], get, get_length) == 0);
      }
      reset(&r, out); alloc_fail_at = 1;
      CHECK("dispatch-registry-allocation-failure", ngx_http_cache_turbo_admin_stats_dispatch(&r, &conf, &z, 0) == 500 && sends == 0);
      reset(&r, out); alloc_fail_at = 2;
      CHECK("dispatch-reply-allocation-failure", ngx_http_cache_turbo_admin_stats_dispatch(&r, &conf, &z, 0) == 500 && sends == 0);
      reset(&r, out); tempbuf_fail = 1;
      CHECK("dispatch-send-buffer-failure", ngx_http_cache_turbo_admin_stats_dispatch(&r, &conf, &z, 0) == 500 && sends == 0);
      reset(&r, out); chain_fail = 1;
      CHECK("dispatch-chain-failure", ngx_http_cache_turbo_admin_stats_dispatch(&r, &conf, &z, 0) == 500 && sends == 0);
      reset(&r, out); header_rc = NGX_ERROR;
      CHECK("dispatch-send-header-error", ngx_http_cache_turbo_admin_stats_dispatch(&r, &conf, &z, 0) == NGX_ERROR && sent_length == 0);
      reset(&r, out); header_rc = 201;
      CHECK("dispatch-send-header-status", ngx_http_cache_turbo_admin_stats_dispatch(&r, &conf, &z, 0) == 201 && sent_length == 0);
    }
    reset(&r, out);
}
int main(int argc, char **argv)
{
    only_case = argc > 1 ? argv[1] : "all";
    if (strcmp(only_case, "prometheus-body") == 0
        || strcmp(only_case, "openmetrics-body") == 0) {
        ngx_http_cache_turbo_stats_snapshot_t snap = {0};
        ngx_http_cache_turbo_stats_vhost_t slot = {0};
        u_char body[32768]; size_t length;
        slot.identity = str("example.test"); slot.values[0] = 17;
        snap.vhosts = &slot; snap.vhost_count = 1; snap.vhost_registry_drops = 3;
        CHECK("exposition-render", ngx_http_cache_turbo_admin_stats_frame(&snap,
              str("zone"), strcmp(only_case, "openmetrics-body") == 0
              ? CT_STATS_OPENMETRICS : CT_STATS_PROMETHEUS,
              0, body, sizeof(body), &length) == NGX_OK);
        CHECK("exposition-write", fwrite(body, 1, length, stdout) == length);
        return 0;
    }
    if (strcmp(only_case, "all") == 0 || strcmp(only_case, "selection") == 0) { selection_cases(); }
    if (strcmp(only_case, "all") == 0 || strcmp(only_case, "framing") == 0) { framing_cases(); }
    if (strcmp(only_case, "all") == 0 || strcmp(only_case, "dispatch") == 0) { dispatch_cases(); }
    if (strcmp(only_case, "all") == 0 || strcmp(only_case, "registry") == 0) { registry_cases(); }
    CHECK("cases-discovered", assertions > 1);
    (void) printf("stats-adapter: %u assertions, size_t=%zu bits, case=%s\n", assertions, sizeof(size_t) * 8, only_case);
    return 0;
}
