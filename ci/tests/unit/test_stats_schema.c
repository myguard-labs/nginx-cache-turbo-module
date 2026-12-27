/* Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause */
#include "stats_test_types.h"
#include "ngx_http_cache_turbo_stats_schema.h"
/* The test must exercise the renderer and check results under -DNDEBUG. */
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

int
main(int argc, char **argv)
{
    ngx_http_cache_turbo_stats_snapshot_t snapshot = {0};
    ngx_http_cache_turbo_stats_writer_t writer;
    ngx_str_t zone, text;
    size_t budget, length, short_length, i;
    u_char *buffer, escaped[64];
    char (*slot_labels)[256];
    ngx_atomic_uint_t value;
    ngx_flag_t prometheus;
    ngx_int_t rc;
    const u_char controls[] = {0, 1, 9, 10, 13, 31, '"', '\\', 'x'};
    u_char worst[255];
    ngx_uint_t count, j;
    const char expected[] = "\\u0000\\u0001\\u0009\\n\\u000d\\u001f\\\"\\\\x";

    assert(argc == 4);
    count = (ngx_uint_t) strtoul(argv[3], NULL, 10);
    assert(count <= 1024);
    snapshot.vhost_count = count;
    snapshot.vhost_registry_drops = strcmp(argv[1], "max") == 0 && count ? (ngx_atomic_uint_t) -1 : count;
    snapshot.vhosts = calloc(count, sizeof(*snapshot.vhosts));
    assert(count == 0 || snapshot.vhosts != NULL);
    zone.data = (u_char *) argv[2];
    zone.len = strlen(argv[2]);
    slot_labels = calloc(count, sizeof(*slot_labels));
    assert(count == 0 || slot_labels != NULL);
    for (i = 0; i < count; i++) {
        snapshot.vhosts[i].identity = zone;
        if (count > 1 && strcmp(argv[2], "main") == 0) {
            int n = snprintf(slot_labels[i], sizeof(slot_labels[i]), "main-%04zu", i);
            assert(n > 0 && (size_t) n < sizeof(slot_labels[i]));
            snapshot.vhosts[i].identity = (ngx_str_t) {(size_t) n, (u_char *) slot_labels[i]};
        }
        if (strcmp(argv[2], "__controls255") == 0 || strcmp(argv[2], "__escape255") == 0) {
            memset(worst, strcmp(argv[2], "__controls255") == 0 ? 1 : '"', sizeof(worst));
            snapshot.vhosts[i].identity = (ngx_str_t) {sizeof(worst), worst};
        }
        for (j = 0; j < CT_STATS_VHOST_COUNTERS; j++) {
            snapshot.vhosts[i].values[j] = strcmp(argv[1], "zero") == 0 ? 0
                : strcmp(argv[1], "max") == 0 ? (ngx_atomic_uint_t) -1 : i * 100 + j + 1;
        }
    }
    /* Independent fixture assignment uses the real extracted struct members,
     * not descriptor offsets, so an incorrect offset cannot verify itself. */
    seed_stats(&snapshot.stats, strcmp(argv[1], "max") == 0);
    for (i = 0; i < CT_CRAWL_RESULTS; i++) {
        snapshot.crawler.runs[i] = strcmp(argv[1], "max") == 0
                                   ? UINT64_MAX : i + 1;
    }
    snapshot.crawler.pages_fetched = strcmp(argv[1], "max") == 0 ? UINT64_MAX : 7;
    snapshot.crawler.pages_fresh = strcmp(argv[1], "max") == 0 ? UINT64_MAX : 8;
    snapshot.crawler.fetch_failures = strcmp(argv[1], "max") == 0 ? UINT64_MAX : 9;
    snapshot.crawler.items_dropped_cap = strcmp(argv[1], "max") == 0 ? UINT64_MAX : 10;
    snapshot.crawler.items_dropped_doc = strcmp(argv[1], "max") == 0 ? UINT64_MAX : 11;
    snapshot.crawler.last_completed_timestamp_seconds = strcmp(argv[1], "max") == 0
                                                        ? UINT64_MAX : 12;
    snapshot.crawler.last_duration_ms = strcmp(argv[1], "max") == 0 ? UINT64_MAX : 13;
    snapshot.lock_ttl = strcmp(argv[1], "min") == 0
                        ? (time_t) INT64_MIN : (time_t) INT64_MAX;
    if (strncmp(argv[1], "state", 5) == 0) {
        snapshot.stats.breaker_state = 0x100 | (argv[1][5] - '0');
    } else {
        snapshot.stats.breaker_state = 2;
    }
    /* Check the full atomic-width conversion independently of the schema. */
    value = (ngx_atomic_uint_t) -1;
    writer = (ngx_http_cache_turbo_stats_writer_t) {escaped, 0, sizeof(escaped), 0};
    ngx_http_cache_turbo_stats_number(&writer, value);
    assert(writer.error == NGX_OK && writer.len == NGX_ATOMIC_T_LEN);
    assert(memcmp(escaped, "18446744073709551615", writer.len) == 0);
    writer = (ngx_http_cache_turbo_stats_writer_t) {escaped, 0, sizeof(escaped), 0};
    text = (ngx_str_t) {sizeof(controls), (u_char *) controls};
    ngx_http_cache_turbo_stats_escape(&writer, text, 1);
    assert(writer.error == NGX_OK && writer.len == sizeof(expected) - 1);
    assert(memcmp(escaped, expected, sizeof(expected) - 1) == 0);
    writer = (ngx_http_cache_turbo_stats_writer_t) {NULL, SIZE_MAX - 1, SIZE_MAX, 0};
    ngx_http_cache_turbo_stats_write(&writer, "xx", 2);
    assert(writer.error == NGX_ERROR && writer.len == SIZE_MAX - 1);
    writer = (ngx_http_cache_turbo_stats_writer_t) {escaped, 0, 0, 0};
    ngx_http_cache_turbo_stats_write(&writer, "x", 1);
    assert(writer.error == NGX_ERROR && writer.len == 0);

    for (prometheus = 0; prometheus <= 1; prometheus++) {
        rc = ngx_http_cache_turbo_stats_render(&snapshot, zone, prometheus, 1,
                   NULL, SIZE_MAX, &budget);
        assert(rc == NGX_OK);
        buffer = malloc(budget + 16);
        assert(buffer != NULL);
        memset(buffer, 0xa5, budget + 16);
        rc = ngx_http_cache_turbo_stats_render(&snapshot, zone, prometheus, 0,
                   buffer, budget, &length);
        assert(rc == NGX_OK);
        assert(length <= budget);
        if (fprintf(stderr, "STATS_BUDGET %u %zu %zu\n", (unsigned) prometheus, budget, length) < 0) {
            return 1;
        }
        for (i = budget; i < budget + 16; i++) {
            assert(buffer[i] == 0xa5);
        }
        i = fwrite(buffer, 1, length, stdout);
        assert(i == length);
        /* One byte below ACTUAL size, independent of pessimistic budget slack. */
        memset(buffer, 0xa5, budget + 16);
        rc = ngx_http_cache_turbo_stats_render(&snapshot, zone, prometheus, 0,
                   buffer, length - 1, &short_length);
        assert(rc == NGX_ERROR);
        for (i = length - 1; i < budget + 16; i++) {
            assert(buffer[i] == 0xa5);
        }
        rc = ngx_http_cache_turbo_stats_render(&snapshot, zone, prometheus, 1,
                   NULL, 0, &short_length);
        assert(rc == NGX_ERROR);
        free(buffer);
    }
    free(slot_labels);
    free(snapshot.vhosts);
    snapshot.vhosts = NULL; snapshot.vhost_count = 1;
    rc = ngx_http_cache_turbo_stats_render(&snapshot, zone, 0, 1,
               NULL, SIZE_MAX, &budget);
    assert(rc == NGX_ERROR);
    /* Count limit with valid backing storage, so only the limit can fail. */
    snapshot.vhosts = calloc(1025, sizeof(*snapshot.vhosts));
    assert(snapshot.vhosts != NULL);
    for (i = 0; i < 1025; i++) {
        snapshot.vhosts[i].identity = (ngx_str_t) {1, (u_char *) "v"};
    }
    snapshot.vhost_count = 1024;
    rc = ngx_http_cache_turbo_stats_render(&snapshot, zone, 0, 1,
               NULL, SIZE_MAX, &budget);
    assert(rc == NGX_OK);
    snapshot.vhost_count = 1025;
    rc = ngx_http_cache_turbo_stats_render(&snapshot, zone, 0, 1,
               NULL, SIZE_MAX, &budget);
    assert(rc == NGX_ERROR);
    free(snapshot.vhosts);
    snapshot.vhost_count = 1;
    { ngx_http_cache_turbo_stats_vhost_t bad = {0};
      static u_char label[256];
      memset(label, 'v', sizeof(label));
      snapshot.vhosts = &bad;
      /* Label limit with real label bytes, so only the limit can fail. */
      bad.identity = (ngx_str_t) {255, label};
      rc = ngx_http_cache_turbo_stats_render(&snapshot, zone, 0, 1,
                 NULL, SIZE_MAX, &budget);
      assert(rc == NGX_OK);
      bad.identity.len = 256;
      rc = ngx_http_cache_turbo_stats_render(&snapshot, zone, 0, 1,
                 NULL, SIZE_MAX, &budget);
      assert(rc == NGX_ERROR);
      bad.identity = (ngx_str_t) {1, NULL};
      rc = ngx_http_cache_turbo_stats_render(&snapshot, zone, 0, 1,
                 NULL, SIZE_MAX, &budget);
      assert(rc == NGX_ERROR);
    }
    writer = (ngx_http_cache_turbo_stats_writer_t) {escaped, 1, 0, 0};
    ngx_http_cache_turbo_stats_write(&writer, "x", 1);
    assert(writer.error == NGX_ERROR && writer.len == 1);
    writer = (ngx_http_cache_turbo_stats_writer_t) {escaped, 0, sizeof(escaped), 0};
    ngx_http_cache_turbo_stats_write(&writer, NULL, 1);
    assert(writer.error == NGX_ERROR && writer.len == 0);
    /* strip_total drops exactly a trailing "_total" and fails the render
     * for a name without it or one too short to carry it. */
    {
        u_char with[] = "hits_total", without[] = "hits_count", shorty[] = "_tota";
        ngx_str_t nm;

        writer = (ngx_http_cache_turbo_stats_writer_t) {escaped, 0, sizeof(escaped), 0};
        nm = (ngx_str_t) {sizeof(with) - 1, with};
        ngx_http_cache_turbo_stats_strip_total(&writer, &nm);
        assert(writer.error == NGX_OK && nm.len == sizeof(with) - 1 - 6);
        assert(memcmp(nm.data, "hits", nm.len) == 0);
        writer = (ngx_http_cache_turbo_stats_writer_t) {escaped, 0, sizeof(escaped), 0};
        nm = (ngx_str_t) {sizeof(without) - 1, without};
        ngx_http_cache_turbo_stats_strip_total(&writer, &nm);
        assert(writer.error == NGX_ERROR && nm.len == sizeof(without) - 1);
        assert(memcmp(nm.data, "hits_count", nm.len) == 0);
        writer = (ngx_http_cache_turbo_stats_writer_t) {escaped, 0, sizeof(escaped), 0};
        nm = (ngx_str_t) {sizeof(shorty) - 1, shorty};
        ngx_http_cache_turbo_stats_strip_total(&writer, &nm);
        assert(writer.error == NGX_ERROR && nm.len == sizeof(shorty) - 1);
    }
    return 0;
}
