/* Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause */
#include "capacity_test_source.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Always-on check: the runner forwards UNIT_CFLAGS, and -DNDEBUG must not
 * remove the invariants (same pattern as test_stats_vhost_cache.c). */
#define CHECK(test) do { if (!(test)) { \
    (void) fprintf(stderr, "FAIL %s:%d: %s\n", __func__, __LINE__, #test); \
    exit(1); \
} } while (0)

/* Valid allocator snapshots. Acquisition publishes the current generation;
 * release replaces shared scalars so sampling before/after the hold is visible.
 * Live admin tests separately exercise nginx's real allocator transitions. */
static union {
    ngx_slab_pool_t pool;
    u_char mapping[65536];
} memory;
static shctx_t shared;
static ngx_uint_t current_used, current_free, current_entries, current_failures;
static ngx_uint_t current_metadata, current_created;
static unsigned locks, unlocks;

void
ngx_shmtx_lock(ngx_shmtx_t *mutex)
{
    CHECK(mutex->depth == 0);
    mutex->depth++;
    locks++;
    memory.pool.pfree = current_free;
    shared.used_bytes = current_used;
    shared.n_entries = current_entries;
    shared.alloc_failures = current_failures;
    shared.metadata_nodes = current_metadata;
    shared.key_nodes_created = current_created;
}

void
ngx_shmtx_unlock(ngx_shmtx_t *mutex)
{
    CHECK(mutex->depth == 1);
    mutex->depth--;
    unlocks++;
    memory.pool.pfree = 0;
    shared.used_bytes = sizeof(memory.mapping);
    shared.n_entries = (ngx_uint_t) -1;
    shared.alloc_failures = (ngx_uint_t) -1;
    shared.metadata_nodes = (ngx_uint_t) -1;
    shared.key_nodes_created = (ngx_uint_t) -1;
}

static void
sample(ngx_http_cache_turbo_zone_t *zone, const char *name,
    ngx_uint_t used, ngx_uint_t free_pages, ngx_uint_t entries)
{
    ngx_http_cache_turbo_stats_t snapshot;
    unsigned before = locks;

    memset(&snapshot, 0xa5, sizeof(snapshot));
    current_used = used;
    current_entries = entries;
    current_failures = entries + 7;
    /* HG-CARD-TELEMETRY: sampled inside the same lock hold as entries. */
    current_metadata = entries / 2;
    current_created = entries + 11;
    shared.metadata_nodes = (ngx_uint_t) -2;
    shared.key_nodes_created = (ngx_uint_t) -2;
    shared.alloc_failures = (ngx_uint_t) -2;
    current_free = free_pages;
    shared.hits = 17;
    shared.markers = 3;
    ngx_http_cache_turbo_shm_stats(zone, &snapshot);
    CHECK(locks == before + 1 && unlocks == locks);
    CHECK(memory.pool.mutex.depth == 0);
    CHECK(snapshot.zone_size_bytes == sizeof(memory.mapping));
    CHECK(snapshot.zone_reserved_bytes == sizeof(memory.mapping) - free_pages * ngx_pagesize);
    CHECK(snapshot.used_bytes <= snapshot.zone_reserved_bytes);
    CHECK(snapshot.used_bytes == used);
    CHECK(snapshot.entries == entries);
    CHECK(snapshot.alloc_failures == current_failures);
    CHECK(snapshot.metadata_nodes == current_metadata
          && snapshot.metadata_nodes <= snapshot.entries);
    CHECK(snapshot.key_nodes_created == current_created);
    CHECK(snapshot.zone_reserved_bytes <= snapshot.zone_size_bytes);
    CHECK(snapshot.hits == 17 && snapshot.markers == 3);
    printf("capacity: %s used=%lu reserved=%lu size=%lu; locked scalar snapshot\n",
           name, (unsigned long) snapshot.used_bytes,
           (unsigned long) snapshot.zone_reserved_bytes,
           (unsigned long) snapshot.zone_size_bytes);
}

int
main(void)
{
    ngx_http_cache_turbo_zone_t zone = {&shared, &memory.pool}, reloaded;

    memory.pool.end = memory.mapping + sizeof(memory.mapping);
    sample(&zone, "empty (fixed overhead)", 0, 12, 0);
    sample(&zone, "populated (bin slack)", 5000, 10, 4);
    sample(&zone, "evicted", 0, 12, 0);
    sample(&zone, "exhausted", 40000, 0, 20);
    /* A new config context points to the retained shared mapping. */
    reloaded = zone;
    sample(&reloaded, "reload retained mapping", 5000, 10, 4);
    return 0;
}
