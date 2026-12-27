/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 */
#ifndef NGX_HTTP_CACHE_TURBO_STATS_SCHEMA_H
#define NGX_HTTP_CACHE_TURBO_STATS_SCHEMA_H

#include "ngx_http_cache_turbo_crawl_stats.h"

/* Registry snapshot states: empty -> captured -> sampled -> rendered. Only the
 * admin request owns this pool allocation. Under the zone mutex, capture the
 * published count, drops and immutable slot/label references together. Equal-
 * capacity reloads only append; mappings outlive draining workers and requests,
 * so those references remain valid after unlock. Sample each atomic once after
 * unlock, then measurement and writing use only saved values. Independent
 * counters are not a transaction. Failure ends the scrape without a partial
 * body, registration or request accounting. */
#define CT_STATS_VHOST_MAX 1024
#define CT_STATS_VHOST_LABEL_MAX 255
#define CT_STATS_VHOST_COUNTERS 17

typedef struct {
    const ngx_http_cache_turbo_vhost_slot_t *source;
    ngx_str_t                               identity;
    ngx_atomic_uint_t                       values[CT_STATS_VHOST_COUNTERS];
} ngx_http_cache_turbo_stats_vhost_t;

/* Private admin schema. Order is JSON order; prom_order preserves the legacy
 * Prometheus order. No shared-memory layout or request-path state changes.
 * The backend fills stats once; counters sampled separately are not a
 * globally atomic snapshot. lock_ttl belongs to the admin location. */
typedef struct {
    ngx_http_cache_turbo_stats_t  stats;
    ngx_http_cache_turbo_crawl_stats_t crawler;
    time_t                        lock_ttl;
    ngx_uint_t                    vhost_count;
    ngx_atomic_uint_t             vhost_registry_drops;
    ngx_http_cache_turbo_stats_vhost_t *vhosts;
} ngx_http_cache_turbo_stats_snapshot_t;

typedef enum {
    CT_STATS_COUNTER, CT_STATS_GAUGE, CT_STATS_STATE, CT_STATS_TIME
} ngx_http_cache_turbo_stats_kind_t;

typedef struct {
    ngx_str_t                          json_name;
    ngx_str_t                          prom_name;
    ngx_str_t                          help;
    ngx_http_cache_turbo_stats_kind_t  kind;
    size_t                             offset;
    ngx_uint_t                         prom_order;
} ngx_http_cache_turbo_stats_descriptor_t;

static const ngx_http_cache_turbo_stats_descriptor_t
ngx_http_cache_turbo_stats_descriptors[] = {
    { ngx_string("hits"),
      ngx_string("cache_turbo_hits_total"),
      ngx_string("Fresh L1 cache hits served."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, hits), 0 },
    { ngx_string("misses"),
      ngx_string("cache_turbo_misses_total"),
      ngx_string("Misses that went to the origin."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, misses), 1 },
    { ngx_string("stale_serves"),
      ngx_string("cache_turbo_stale_serves_total"),
      ngx_string("Stale copies served while a refresh ran."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, stale_serves), 2 },
    { ngx_string("refreshes"),
      ngx_string("cache_turbo_refreshes_total"),
      ngx_string("Background single-flight refreshes started."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, refreshes), 3 },
    { ngx_string("evictions"),
      ngx_string("cache_turbo_evictions_total"),
      ngx_string("Entries evicted under memory pressure (LRU)."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, evictions), 4 },
    { ngx_string("l2_hits"),
      ngx_string("cache_turbo_l2_hits_total"),
      ngx_string("L1 misses satisfied by the L2 tier (Redis or memcached)."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, l2_hits), 5 },
    { ngx_string("l2_misses"),
      ngx_string("cache_turbo_l2_misses_total"),
      ngx_string("L1 misses not satisfied by L2."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, l2_misses), 6 },
    { ngx_string("lock_waits"),
      ngx_string("cache_turbo_lock_waits_total"),
      ngx_string("Cold-miss requests that waited for a single-flight fill (v10)."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, lock_waits), 7 },
    { ngx_string("min_uses_skips"),
      ngx_string("cache_turbo_min_uses_skips_total"),
      ngx_string("Cold misses sent to origin without storing because the key is below cache_turbo_min_uses (v15)."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, min_uses_skips), 8 },
    { ngx_string("l2_neg_skips"),
      ngx_string("cache_turbo_l2_neg_skips_total"),
      ngx_string("L2 GETs skipped because a negative memo already recorded a miss for the key (L13)."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, l2_neg_skips), 9 },
    { ngx_string("bypasses"),
      ngx_string("cache_turbo_bypasses_total"),
      ngx_string("Requests skipped straight to origin by a cache_turbo_bypass predicate or a CMS backend preset (subset of misses)."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, bypasses), 10 },
    { ngx_string("refuse_set_cookie"),
      ngx_string("cache_turbo_refuse_set_cookie_total"),
      ngx_string("Store refused because the response carried a Set-Cookie header."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, refuse_set_cookie), 11 },
    { ngx_string("refuse_encoded"),
      ngx_string("cache_turbo_refuse_encoded_total"),
      ngx_string("Store refused because the response was already Content-Encoding'd (origin pre-compression or filter mis-order)."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, refuse_encoded), 12 },
    { ngx_string("refuse_vary_unsafe"),
      ngx_string("cache_turbo_refuse_vary_unsafe_total"),
      ngx_string("Store refused: Vary named an axis outside the whitelist or \"*\"."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, refuse_vary_unsafe), 13 },
    { ngx_string("refuse_authorization"),
      ngx_string("cache_turbo_refuse_authorization_total"),
      ngx_string("Store refused because the request carried Authorization."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, refuse_authorization), 14 },
    { ngx_string("refuse_cache_control"),
      ngx_string("cache_turbo_refuse_cache_control_total"),
      ngx_string("Store refused by a Cache-Control (or CDN-/Surrogate-) no-store/no-cache/private/max-age=0 directive."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, refuse_cache_control), 15 },
    { ngx_string("refuse_require_header"),
      ngx_string("cache_turbo_refuse_require_header_total"),
      ngx_string("Store refused because cache_turbo_require_header was unmet (absent or not affirmative)."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, refuse_require_header), 16 },
    { ngx_string("refuse_partial"),
      ngx_string("cache_turbo_refuse_partial_total"),
      ngx_string("Store refused because the response was 206 Partial Content."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, refuse_partial), 17 },
    { ngx_string("refuse_head"),
      ngx_string("cache_turbo_refuse_head_total"),
      ngx_string("Store refused because the request was HEAD."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, refuse_head), 18 },
    { ngx_string("cost_ms"),
      ngx_string("cache_turbo_regen_cost_ms"),
      ngx_string("Average origin regeneration cost in milliseconds."),
      CT_STATS_GAUGE, offsetof(ngx_http_cache_turbo_stats_t, cost_ms), 19 },
    { ngx_string("autotuned_beta"),
      ngx_string("cache_turbo_autotuned_beta"),
      ngx_string("Live autotuned SWR beta (x1000; 0 = none)."),
      CT_STATS_GAUGE, offsetof(ngx_http_cache_turbo_stats_t, autotuned_beta), 20 },
    { ngx_string("autotuned_load"),
      ngx_string("cache_turbo_autotuned_load"),
      ngx_string("Live load factor widening stale window + lock_ttl under load (x1000; 1000 = none)."),
      CT_STATS_GAUGE, offsetof(ngx_http_cache_turbo_stats_t, autotuned_load), 21 },
    { ngx_string("breaker_state"),
      ngx_string("cache_turbo_breaker_state"),
      ngx_string("Circuit breaker state (0=closed, 1=open, 2=half-open)."),
      CT_STATS_STATE, offsetof(ngx_http_cache_turbo_stats_t, breaker_state), 29 },
    { ngx_string("breaker_opens"),
      ngx_string("cache_turbo_breaker_opens_total"),
      ngx_string("Lifetime count of CLOSED->OPEN circuit breaker trips."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, breaker_opens), 28 },
    { ngx_string("sie_serves"),
      ngx_string("cache_turbo_sie_serves_total"),
      ngx_string("Responses served from a stale-if-error snapshot."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, sie_serves), 22 },
    { ngx_string("breaker_serves"),
      ngx_string("cache_turbo_breaker_serves_total"),
      ngx_string("Responses served from the circuit breaker's armed fallback while OPEN."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, breaker_serves), 23 },
    { ngx_string("origin_failures"),
      ngx_string("cache_turbo_origin_failures_total"),
      ngx_string("Origin responses recorded as a failure by the circuit breaker."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, origin_failures), 24 },
    { ngx_string("varidx_drops"),
      ngx_string("cache_turbo_varidx_drops_total"),
      ngx_string("Auto-Vary variant-index writes dropped before reaching the transport at store time (self-heals on the next hit)."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, varidx_drops), 25 },
    { ngx_string("tag_index_drops"),
      ngx_string("cache_turbo_tag_index_drops_total"),
      ngx_string("Purge-by-tag index writes dropped before reaching the transport at store time (no self-heal; a later"
                 " purge of the tag will not invalidate the affected object until its own TTL)."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, tag_index_drops), 26 },
    { ngx_string("tag_cap_drops"),
      ngx_string("cache_turbo_tag_cap_drops_total"),
      ngx_string("Tags silently dropped from the purge-by-tag index because a response named more than "
                 "NGX_HTTP_CACHE_TURBO_MAX_TAGS distinct tags (no self-heal; a later purge of a dropped tag will not "
                 "invalidate the affected object until its own TTL)."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, tag_cap_drops), 27 },
    { ngx_string("bg_inflight"),
      ngx_string("cache_turbo_bg_inflight"),
      ngx_string("Background-refresh subrequests currently in flight for this zone (cache_turbo_background_update_max cap)."),
      CT_STATS_GAUGE, offsetof(ngx_http_cache_turbo_stats_t, bg_inflight), 30 },
    { ngx_string("sketch_gen"),
      ngx_string("cache_turbo_sketch_gen"),
      ngx_string("W-TinyLFU sketch aging generation (full incremental halving laps completed so far; 0 = never aged or no sketch)."),
      CT_STATS_GAUGE, offsetof(ngx_http_cache_turbo_stats_t, sketch_gen), 31 },
    { ngx_string("sketch_bumps"),
      ngx_string("cache_turbo_sketch_bumps_total"),
      ngx_string("Lifetime W-TinyLFU sketch increments (0 on a live zone means the sketch was never allocated)."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, sketch_bumps), 32 },
    { ngx_string("admission_refused"),
      ngx_string("cache_turbo_admission_refused_total"),
      ngx_string("New entries refused by W-TinyLFU admission control (cache_turbo_zone ... admission=on)."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, admission_refused), 33 },
    { ngx_string("used_bytes"),
      ngx_string("cache_turbo_used_bytes"),
      ngx_string("Slab bytes currently charged for cached payload and metadata in this zone (excludes fixed per-zone init overhead)."),
      CT_STATS_GAUGE, offsetof(ngx_http_cache_turbo_stats_t, used_bytes), 34 },
    { ngx_string("markers"),
      ngx_string("cache_turbo_markers"),
      ngx_string("Live count of L1 auto-Vary marker nodes resident in this zone (0 gates the vary-marker probe off, C3)."),
      CT_STATS_GAUGE, offsetof(ngx_http_cache_turbo_stats_t, markers), 35 },
    { ngx_string("zone_size_bytes"),
      ngx_string("cache_turbo_zone_size_bytes"),
      ngx_string("Configured shared-memory zone size in bytes."),
      CT_STATS_GAUGE, offsetof(ngx_http_cache_turbo_stats_t, zone_size_bytes), 36 },
    { ngx_string("zone_reserved_bytes"),
      ngx_string("cache_turbo_zone_reserved_bytes"),
      ngx_string("Zone bytes reserved by slab pages and allocator metadata (includes fixed zone overhead and bin slack)."),
      CT_STATS_GAUGE, offsetof(ngx_http_cache_turbo_stats_t, zone_reserved_bytes), 37 },
    { ngx_string("entries"),
      ngx_string("cache_turbo_entries"),
      ngx_string("Resident L1 nodes in this zone, including entries, counters and Vary markers."),
      CT_STATS_GAUGE, offsetof(ngx_http_cache_turbo_stats_t, entries), 38 },
    { ngx_string("alloc_failures"),
      ngx_string("cache_turbo_zone_alloc_failures_total"),
      ngx_string("Payload and metadata allocations that failed after eviction retries were exhausted."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, alloc_failures), 39 },
    { ngx_string("stores"),
      ngx_string("cache_turbo_stores_total"),
      ngx_string("Cache objects stored in L1 after a complete response was captured (excludes Vary markers, refused and rolled-back stores)."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, stores), 40 },
    { ngx_string("refresh_successes"),
      ngx_string("cache_turbo_refresh_successes_total"),
      ngx_string("Background refresh subrequests (non-5xx) that ended with the entry stored or freshened (admin warm excluded)."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, refresh_successes), 41 },
    { ngx_string("refresh_failures"),
      ngx_string("cache_turbo_refresh_failures_total"),
      ngx_string("Background refresh subrequests that ended with a 5xx or without storing or freshening the entry (admin warm excluded)."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, refresh_failures), 42 },
    { ngx_string("l2_lookup_errors"),
      ngx_string("cache_turbo_l2_lookup_errors_total"),
      ngx_string("Requests where any L2 object or Vary marker GET (lookup or cold-wait re-poll) failed or could"
                 " not be launched (connect, timeout, protocol or other error); counted once per request, whatever"
                 " serves the response."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, l2_lookup_errors), 43 },
    { ngx_string("l2_store_errors"),
      ngx_string("cache_turbo_l2_store_errors_total"),
      ngx_string("L2 object and Vary marker SETs that failed after the write-through was issued."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, l2_store_errors), 44 },
    { ngx_string("l2_backoff_skips"),
      ngx_string("cache_turbo_l2_backoff_skips_total"),
      ngx_string("L2 GETs (object or Vary marker, once per request) and SETs (once per op) skipped while the"
                 " connect backoff window was open; a skipped attempt is never a lookup error, a later failed"
                 " one can be."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, l2_backoff_skips), 45 },
    { ngx_string("metadata_nodes"),
      ngx_string("cache_turbo_metadata_nodes"),
      ngx_string("Resident L1 key-metadata nodes holding no stored body (COUNTER-kind nodes: min_uses"
                 " counters, including keys past the threshold whose store was refused or failed,"
                 " cold-miss lock stubs, L2 negative memos; Vary markers are in markers); a subset of"
                 " entries."),
      CT_STATS_GAUGE, offsetof(ngx_http_cache_turbo_stats_t, metadata_nodes), 46 },
    { ngx_string("key_nodes_created"),
      ngx_string("cache_turbo_key_nodes_created_total"),
      ngx_string("New L1 key nodes inserted into the zone (entries, min_uses counters, lock stubs, Vary"
                 " markers), whether or not a body is later stored; entries is the resident set, stores the"
                 " stored bodies."),
      CT_STATS_COUNTER, offsetof(ngx_http_cache_turbo_stats_t, key_nodes_created), 47 },
    { ngx_string("lock_ttl"), ngx_null_string, ngx_null_string,
      CT_STATS_TIME, 0, 0 }
};

#define CT_STATS_COUNT (sizeof(ngx_http_cache_turbo_stats_descriptors) \
                        / sizeof(ngx_http_cache_turbo_stats_descriptors[0]))

typedef struct {
    ngx_str_t name;
    size_t    offset;
} ngx_http_cache_turbo_stats_vhost_counter_t;

static const ngx_http_cache_turbo_stats_vhost_counter_t
ngx_http_cache_turbo_stats_vhost_counters[CT_STATS_VHOST_COUNTERS] = {
    { ngx_string("hit"), offsetof(ngx_http_cache_turbo_vhost_slot_t, hits) },
    { ngx_string("miss"), offsetof(ngx_http_cache_turbo_vhost_slot_t, misses) },
    { ngx_string("transport"), offsetof(ngx_http_cache_turbo_vhost_slot_t, origin_transport) },
    { ngx_string("http_5xx"), offsetof(ngx_http_cache_turbo_vhost_slot_t, origin_http_5xx) },
    { ngx_string("connect"), offsetof(ngx_http_cache_turbo_vhost_slot_t, redis.connect) },
    { ngx_string("timeout"), offsetof(ngx_http_cache_turbo_vhost_slot_t, redis.timeout) },
    { ngx_string("protocol"), offsetof(ngx_http_cache_turbo_vhost_slot_t, redis.protocol) },
    { ngx_string("auth_tls"), offsetof(ngx_http_cache_turbo_vhost_slot_t, redis.auth_tls) },
    { ngx_string("backoff"), offsetof(ngx_http_cache_turbo_vhost_slot_t, redis.backoff) },
    { ngx_string("other"), offsetof(ngx_http_cache_turbo_vhost_slot_t, redis.other) },
    { ngx_string("connect"), offsetof(ngx_http_cache_turbo_vhost_slot_t, memcached.connect) },
    { ngx_string("timeout"), offsetof(ngx_http_cache_turbo_vhost_slot_t, memcached.timeout) },
    { ngx_string("protocol"), offsetof(ngx_http_cache_turbo_vhost_slot_t, memcached.protocol) },
    { ngx_string("auth_tls"), offsetof(ngx_http_cache_turbo_vhost_slot_t, memcached.auth_tls) },
    { ngx_string("backoff"), offsetof(ngx_http_cache_turbo_vhost_slot_t, memcached.backoff) },
    { ngx_string("other"), offsetof(ngx_http_cache_turbo_vhost_slot_t, memcached.other) },
    { ngx_string("key_nodes_created"),
      offsetof(ngx_http_cache_turbo_vhost_slot_t, key_nodes_created) },
};

static const struct {
    ngx_str_t name;
    ngx_uint_t first, count;
} ngx_http_cache_turbo_stats_backends[] = {
    { ngx_string("origin"), 2, 2 },
    { ngx_string("redis"), 4, 6 },
    { ngx_string("memcached"), 10, 6 }
};

static const struct {
    ngx_str_t name, help;
} ngx_http_cache_turbo_stats_vhost_families[] = {
    { ngx_string("cache_turbo_vhost_registry_drops_total"),
      ngx_string("Canonical vhost identities refused by the bounded registry.") },
    { ngx_string("cache_turbo_vhost_requests_total"),
      ngx_string("Cache requests by canonical vhost and result.") },
    { ngx_string("cache_turbo_vhost_backend_errors_total"),
      ngx_string("Backend errors by canonical vhost, backend and reason.") },
    { ngx_string("cache_turbo_vhost_key_nodes_created_total"),
      ngx_string("New L1 key nodes created by requests bound to the canonical vhost; in every"
                 " scrape the sum over vhosts is at most cache_turbo_key_nodes_created_total"
                 " until a counter wraps (32-bit builds only; 64-bit counters do not wrap in"
                 " practice).") }
};

#define CT_STATS_VHOST_FAMILIES \
    (sizeof(ngx_http_cache_turbo_stats_vhost_families) \
     / sizeof(ngx_http_cache_turbo_stats_vhost_families[0]))
#define CT_STATS_VHOST_KEY_NODES 16

/* Shared count/write primitive: a NULL destination measures the exact bytes.
 * Both paths check size_t arithmetic; short buffers fail without an overrun. */
typedef struct {
    u_char  *data;
    size_t   len;
    size_t   capacity;
    ngx_int_t error;
} ngx_http_cache_turbo_stats_writer_t;

static void
ngx_http_cache_turbo_stats_write(ngx_http_cache_turbo_stats_writer_t *w,
    const void *data, size_t len)
{
    if (w->error || w->len > w->capacity || len > w->capacity - w->len) {
        w->error = NGX_ERROR;
        return;
    }
    if (w->data != NULL && len != 0) {
        if (data == NULL) {
            w->error = NGX_ERROR;
            return;
        }
        ngx_memcpy(w->data + w->len, data, len);
    }
    w->len += len;
}

#define CT_STATS_LITERAL(w, text) \
    ngx_http_cache_turbo_stats_write(w, text, sizeof(text) - 1)

/* OpenMetrics names a counter family without its "_total" suffix. Strip only
 * after proving the suffix is present; otherwise fail the render so a
 * renamed counter cannot silently lose real name bytes. */
static void
ngx_http_cache_turbo_stats_strip_total(ngx_http_cache_turbo_stats_writer_t *w,
    ngx_str_t *name)
{
    static const char  suffix[] = "_total";
    size_t             i, n = sizeof(suffix) - 1;

    if (name->len < n) {
        w->error = NGX_ERROR;
        return;
    }
    for (i = 0; i < n; i++) {
        if (name->data[name->len - n + i] != (u_char) suffix[i]) {
            w->error = NGX_ERROR;
            return;
        }
    }
    name->len -= n;
}

/* JSON requires all control bytes escaped. Prometheus requires exactly
 * backslash, quote and LF escaping; ordinary configuration label bytes stay
 * byte-identical. No request-controlled labels are introduced. */
static void
ngx_http_cache_turbo_stats_escape(ngx_http_cache_turbo_stats_writer_t *w,
    ngx_str_t text, ngx_flag_t json)
{
    size_t        i, start;
    u_char        c, escaped[6];
    static const u_char hex[] = "0123456789abcdef";

    start = 0;
    for (i = 0; i < text.len; i++) {
        c = text.data[i];
        if (c != '\\' && c != '"' && c != '\n' && !(json && c < 0x20)) {
            continue;
        }
        ngx_http_cache_turbo_stats_write(w, text.data + start, i - start);
        escaped[0] = '\\';
        escaped[1] = c == '\n' ? 'n' : c;
        if (json && c < 0x20 && c != '\n') {
            escaped[1] = 'u';
            escaped[2] = '0';
            escaped[3] = '0';
            escaped[4] = hex[c >> 4];
            escaped[5] = hex[c & 15];
            ngx_http_cache_turbo_stats_write(w, escaped, 6);
        } else {
            ngx_http_cache_turbo_stats_write(w, escaped, 2);
        }
        start = i + 1;
    }
    if (text.len != start) {
        ngx_http_cache_turbo_stats_write(w, text.data + start, text.len - start);
    }
}

/* Decimal conversion uses a full uintmax_t-sized local scratch buffer. Signed
 * time_t minima are converted without negating the minimum signed value. */
static void
ngx_http_cache_turbo_stats_number(ngx_http_cache_turbo_stats_writer_t *w,
    uintmax_t value)
{
    u_char  digits[sizeof(uintmax_t) * 3];
    size_t  n;

    n = sizeof(digits);
    do {
        digits[--n] = (u_char) ('0' + value % 10);
        value /= 10;
    } while (value != 0);
    ngx_http_cache_turbo_stats_write(w, digits + n, sizeof(digits) - n);
}

static ngx_atomic_uint_t
ngx_http_cache_turbo_stats_value(
    const ngx_http_cache_turbo_stats_snapshot_t *snapshot,
    const ngx_http_cache_turbo_stats_descriptor_t *descriptor)
{
    ngx_atomic_uint_t value;

    /* All stats members have this exact type; memcpy avoids aliasing or
     * alignment assumptions in the offset-based descriptor access. */
    ngx_memcpy(&value, (const u_char *) &snapshot->stats + descriptor->offset,
               sizeof(value));
    return value;
}

/* The registry uses the same checked writer and full-width measurement. */
static void
ngx_http_cache_turbo_stats_vhost_number(ngx_http_cache_turbo_stats_writer_t *w,
    ngx_atomic_uint_t value, ngx_flag_t measure)
{
    if (measure) {
        ngx_http_cache_turbo_stats_write(w, NULL, NGX_ATOMIC_T_LEN);
    } else {
        ngx_http_cache_turbo_stats_number(w, value);
    }
}

static void
ngx_http_cache_turbo_stats_vhost_json_counter(
    ngx_http_cache_turbo_stats_writer_t *w,
    const ngx_http_cache_turbo_stats_vhost_t *slot, ngx_uint_t counter,
    ngx_flag_t measure)
{
    CT_STATS_LITERAL(w, "\"");
    ngx_http_cache_turbo_stats_escape(w,
        ngx_http_cache_turbo_stats_vhost_counters[counter].name, 1);
    CT_STATS_LITERAL(w, "\":");
    ngx_http_cache_turbo_stats_vhost_number(w, slot->values[counter], measure);
}

static void
ngx_http_cache_turbo_stats_vhosts_json(ngx_http_cache_turbo_stats_writer_t *w,
    const ngx_http_cache_turbo_stats_snapshot_t *snapshot, ngx_flag_t measure)
{
    ngx_uint_t i, b, j, first;
    const ngx_http_cache_turbo_stats_vhost_t *slot;

    CT_STATS_LITERAL(w, ",\"vhost_registry_drops\":");
    ngx_http_cache_turbo_stats_vhost_number(w, snapshot->vhost_registry_drops, measure);
    CT_STATS_LITERAL(w, ",\"vhosts\":[");
    for (i = 0; i < snapshot->vhost_count; i++) {
        slot = &snapshot->vhosts[i];
        if (i != 0) { CT_STATS_LITERAL(w, ","); }
        CT_STATS_LITERAL(w, "{\"vhost\":\"");
        ngx_http_cache_turbo_stats_escape(w, slot->identity, 1);
        CT_STATS_LITERAL(w, "\",\"requests\":{");
        ngx_http_cache_turbo_stats_vhost_json_counter(w, slot, 0, measure);
        CT_STATS_LITERAL(w, ",");
        ngx_http_cache_turbo_stats_vhost_json_counter(w, slot, 1, measure);
        CT_STATS_LITERAL(w, "},\"backend_errors\":{");
        for (b = 0; b < 3; b++) {
            if (b != 0) { CT_STATS_LITERAL(w, ","); }
            CT_STATS_LITERAL(w, "\"");
            ngx_http_cache_turbo_stats_escape(w,
                ngx_http_cache_turbo_stats_backends[b].name, 1);
            CT_STATS_LITERAL(w, "\":{");
            first = ngx_http_cache_turbo_stats_backends[b].first;
            for (j = 0; j < ngx_http_cache_turbo_stats_backends[b].count; j++) {
                if (j != 0) { CT_STATS_LITERAL(w, ","); }
                ngx_http_cache_turbo_stats_vhost_json_counter(w, slot, first + j, measure);
            }
            CT_STATS_LITERAL(w, "}");
        }
        CT_STATS_LITERAL(w, "},");
        ngx_http_cache_turbo_stats_vhost_json_counter(w, slot,
            CT_STATS_VHOST_KEY_NODES, measure);
        CT_STATS_LITERAL(w, "}");
    }
    CT_STATS_LITERAL(w, "]");
}

static void
ngx_http_cache_turbo_stats_vhost_sample(ngx_http_cache_turbo_stats_writer_t *w,
    ngx_str_t zone, const ngx_http_cache_turbo_stats_vhost_t *slot,
    ngx_uint_t family, ngx_uint_t counter, ngx_uint_t backend,
    ngx_atomic_uint_t drops, ngx_flag_t measure)
{
    ngx_str_t name = ngx_http_cache_turbo_stats_vhost_families[family].name;

    ngx_http_cache_turbo_stats_write(w, name.data, name.len);
    CT_STATS_LITERAL(w, "{zone=\"");
    ngx_http_cache_turbo_stats_escape(w, zone, 0);
    if (slot != NULL) {
        CT_STATS_LITERAL(w, "\",vhost=\"");
        ngx_http_cache_turbo_stats_escape(w, slot->identity, 0);
        if (family == 2) {
            CT_STATS_LITERAL(w, "\",backend=\"");
            ngx_http_cache_turbo_stats_escape(w,
                ngx_http_cache_turbo_stats_backends[backend].name, 0);
            CT_STATS_LITERAL(w, "\",reason=\"");
        } else if (family == 1) {
            CT_STATS_LITERAL(w, "\",result=\"");
        }
        if (family == 1 || family == 2) {
            ngx_http_cache_turbo_stats_escape(w,
                ngx_http_cache_turbo_stats_vhost_counters[counter].name, 0);
        }
    }
    CT_STATS_LITERAL(w, "\"} ");
    ngx_http_cache_turbo_stats_vhost_number(w,
        slot == NULL ? drops : slot->values[counter], measure);
    CT_STATS_LITERAL(w, "\n");
}

/* Text modes preserve legacy Prometheus metadata and OpenMetrics family names. */
#define CT_STATS_TEXT_PROMETHEUS 1
#define CT_STATS_TEXT_OPENMETRICS 2

/* The crawler is instance-wide. The only label is the bounded run result. */
static void
ngx_http_cache_turbo_stats_crawler_family(
    ngx_http_cache_turbo_stats_writer_t *w, ngx_str_t name, ngx_str_t help,
    ngx_flag_t counter, ngx_flag_t openmetrics)
{
    if (counter && openmetrics) {
        ngx_http_cache_turbo_stats_strip_total(w, &name);
    }
    CT_STATS_LITERAL(w, "# HELP ");
    ngx_http_cache_turbo_stats_write(w, name.data, name.len);
    CT_STATS_LITERAL(w, " ");
    ngx_http_cache_turbo_stats_write(w, help.data, help.len);
    CT_STATS_LITERAL(w, "\n# TYPE ");
    ngx_http_cache_turbo_stats_write(w, name.data, name.len);
    if (counter) {
        CT_STATS_LITERAL(w, " counter\n");
    } else {
        CT_STATS_LITERAL(w, " gauge\n");
    }
}

static void
ngx_http_cache_turbo_stats_crawler_value(
    ngx_http_cache_turbo_stats_writer_t *w, uint64_t value,
    ngx_flag_t measure)
{
    if (measure) {
        ngx_http_cache_turbo_stats_write(w, NULL,
            sizeof("18446744073709551615") - 1);
    } else {
        ngx_http_cache_turbo_stats_number(w, value);
    }
}

static void
ngx_http_cache_turbo_stats_crawler(ngx_http_cache_turbo_stats_writer_t *w,
    const ngx_http_cache_turbo_crawl_stats_t *stats, ngx_flag_t format,
    ngx_flag_t measure)
{
    static const ngx_str_t runs = ngx_string("cache_turbo_crawler_runs_total");
    static const ngx_str_t runs_help = ngx_string("Completed crawler runs by result.");
    static const struct {
        ngx_str_t  key, name, help;
        size_t     offset;
        ngx_flag_t counter;
    } fields[] = {
        { ngx_string("pages_fetched"),
          ngx_string("cache_turbo_crawler_pages_fetched_total"),
          ngx_string("Successful crawler page fetches."),
          offsetof(ngx_http_cache_turbo_crawl_stats_t, pages_fetched), 1 },
        { ngx_string("pages_fresh"),
          ngx_string("cache_turbo_crawler_pages_fresh_total"),
          ngx_string("Crawler page fetches served as fresh cache hits."),
          offsetof(ngx_http_cache_turbo_crawl_stats_t, pages_fresh), 1 },
        { ngx_string("fetch_failures"),
          ngx_string("cache_turbo_crawler_fetch_failures_total"),
          ngx_string("Crawler page or child sitemap failures."),
          offsetof(ngx_http_cache_turbo_crawl_stats_t, fetch_failures), 1 },
        { ngx_string("items_dropped_cap"),
          ngx_string("cache_turbo_crawler_items_dropped_cap_total"),
          ngx_string("Crawler items skipped by the crawl budget."),
          offsetof(ngx_http_cache_turbo_crawl_stats_t, items_dropped_cap), 1 },
        { ngx_string("items_dropped_doc"),
          ngx_string("cache_turbo_crawler_items_dropped_doc_total"),
          ngx_string("Crawler items dropped by extraction or URL validation."),
          offsetof(ngx_http_cache_turbo_crawl_stats_t, items_dropped_doc), 1 },
        { ngx_string("last_completed_timestamp_seconds"),
          ngx_string("cache_turbo_crawler_last_completed_timestamp_seconds"),
          ngx_string("Unix time of the last recorded crawler completion."),
          offsetof(ngx_http_cache_turbo_crawl_stats_t,
                   last_completed_timestamp_seconds), 0 },
        { ngx_string("last_duration_ms"),
          ngx_string("cache_turbo_crawler_last_duration_ms"),
          ngx_string("Elapsed milliseconds of the last recorded crawler run."),
          offsetof(ngx_http_cache_turbo_crawl_stats_t, last_duration_ms), 0 }
    };
    ngx_uint_t i;
    ngx_str_t name;
    uint64_t value;
    ngx_flag_t openmetrics = (format == CT_STATS_TEXT_OPENMETRICS);

    if (format) {
        ngx_http_cache_turbo_stats_crawler_family(w, runs, runs_help, 1,
                                                  openmetrics);
    } else {
        CT_STATS_LITERAL(w, ",\"crawler\":{\"runs\":{");
    }
    for (i = 0; i < CT_CRAWL_RESULTS; i++) {
        name = ngx_http_cache_turbo_crawl_result_name(i);
        if (format) {
            ngx_http_cache_turbo_stats_write(w, runs.data, runs.len);
            CT_STATS_LITERAL(w, "{result=\"");
        } else {
            if (i != 0) {
                CT_STATS_LITERAL(w, ",");
            }
            CT_STATS_LITERAL(w, "\"");
        }
        ngx_http_cache_turbo_stats_write(w, name.data, name.len);
        if (format) {
            CT_STATS_LITERAL(w, "\"} ");
        } else {
            CT_STATS_LITERAL(w, "\":");
        }
        ngx_http_cache_turbo_stats_crawler_value(w, stats->runs[i], measure);
        if (format) {
            CT_STATS_LITERAL(w, "\n");
        }
    }
    if (!format) {
        CT_STATS_LITERAL(w, "}");
    }
    for (i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        if (format) {
            ngx_http_cache_turbo_stats_crawler_family(w, fields[i].name,
                fields[i].help, fields[i].counter, openmetrics);
            ngx_http_cache_turbo_stats_write(w,
                fields[i].name.data, fields[i].name.len);
            CT_STATS_LITERAL(w, " ");
        } else {
            CT_STATS_LITERAL(w, ",\"");
            ngx_http_cache_turbo_stats_write(w,
                fields[i].key.data, fields[i].key.len);
            CT_STATS_LITERAL(w, "\":");
        }
        ngx_memcpy(&value, (const u_char *) stats + fields[i].offset,
                   sizeof(value));
        ngx_http_cache_turbo_stats_crawler_value(w, value, measure);
        if (format) {
            CT_STATS_LITERAL(w, "\n");
        }
    }
    if (!format) {
        CT_STATS_LITERAL(w, "}");
    }
}

static void
ngx_http_cache_turbo_stats_vhosts_prom(ngx_http_cache_turbo_stats_writer_t *w,
    const ngx_http_cache_turbo_stats_snapshot_t *snapshot, ngx_str_t zone,
    ngx_flag_t measure, ngx_flag_t openmetrics)
{
    ngx_uint_t f, i, b, j;
    ngx_str_t name, help;

    for (f = 0; f < CT_STATS_VHOST_FAMILIES; f++) {
        name = ngx_http_cache_turbo_stats_vhost_families[f].name;
        if (openmetrics) {
            ngx_http_cache_turbo_stats_strip_total(w, &name);
        }
        help = ngx_http_cache_turbo_stats_vhost_families[f].help;
        CT_STATS_LITERAL(w, "# HELP ");
        ngx_http_cache_turbo_stats_write(w, name.data, name.len);
        CT_STATS_LITERAL(w, " ");
        if (openmetrics) {
            /* OpenMetrics HELP is an escaped-string: \\ \" \n. */
            ngx_http_cache_turbo_stats_escape(w, help, 0);
        } else {
            ngx_http_cache_turbo_stats_write(w, help.data, help.len);
        }
        CT_STATS_LITERAL(w, "\n# TYPE ");
        ngx_http_cache_turbo_stats_write(w, name.data, name.len);
        CT_STATS_LITERAL(w, " counter\n");
        if (f == 0) {
            ngx_http_cache_turbo_stats_vhost_sample(w, zone, NULL, f, 0, 0,
                snapshot->vhost_registry_drops, measure);
            continue;
        }
        for (i = 0; i < snapshot->vhost_count; i++) {
            if (f == 3) {
                ngx_http_cache_turbo_stats_vhost_sample(w, zone,
                    &snapshot->vhosts[i], f, CT_STATS_VHOST_KEY_NODES, 0, 0,
                    measure);
            } else if (f == 1) {
                for (j = 0; j < 2; j++) {
                    ngx_http_cache_turbo_stats_vhost_sample(w, zone,
                        &snapshot->vhosts[i], f, j, 0, 0, measure);
                }
            } else {
                for (b = 0; b < 3; b++) {
                    for (j = 0; j < ngx_http_cache_turbo_stats_backends[b].count; j++) {
                        ngx_http_cache_turbo_stats_vhost_sample(w, zone,
                            &snapshot->vhosts[i], f,
                            ngx_http_cache_turbo_stats_backends[b].first + j, b, 0, measure);
                    }
                }
            }
        }
    }
}

/* One walk drives bounds and rendering. Bounds use full atomic/time widths,
 * not current values, and exact escaped label lengths. This avoids a second
 * hand-maintained prose skeleton or metric multiplier. */
static ngx_int_t
ngx_http_cache_turbo_stats_render(
    const ngx_http_cache_turbo_stats_snapshot_t *snapshot, ngx_str_t zone,
    ngx_flag_t prometheus, ngx_flag_t measure, u_char *data, size_t capacity,
    size_t *length)
{
    const ngx_http_cache_turbo_stats_descriptor_t *d, *ordered[CT_STATS_COUNT];
    ngx_http_cache_turbo_stats_writer_t           w;
    ngx_atomic_uint_t                            value;
    ngx_str_t                                    family;
    const char                                  *name;
    size_t                                       i, count;
    uintmax_t                                    seconds;

    if (prometheus < 0 || prometheus > CT_STATS_TEXT_OPENMETRICS) {
        return NGX_ERROR;
    }
    if (snapshot->vhost_count > CT_STATS_VHOST_MAX
        || (snapshot->vhost_count != 0 && snapshot->vhosts == NULL))
    {
        return NGX_ERROR;
    }
    for (i = 0; i < snapshot->vhost_count; i++) {
        if (snapshot->vhosts[i].identity.len > CT_STATS_VHOST_LABEL_MAX
            || (snapshot->vhosts[i].identity.len != 0
                && snapshot->vhosts[i].identity.data == NULL))
        {
            return NGX_ERROR;
        }
    }
    w.data = data;
    w.len = 0;
    w.capacity = capacity;
    w.error = NGX_OK;
    count = 0;
    for (i = 0; i < CT_STATS_COUNT; i++) {
        ordered[i] = NULL;
        if (!prometheus || ngx_http_cache_turbo_stats_descriptors[i].kind
                           != CT_STATS_TIME)
        {
            count++;
        }
    }
    for (i = 0; i < CT_STATS_COUNT; i++) {
        d = &ngx_http_cache_turbo_stats_descriptors[i];
        if (prometheus && d->kind == CT_STATS_TIME) {
            continue;
        }
        if (prometheus && (d->prom_order >= count || ordered[d->prom_order])) {
            return NGX_ERROR;
        }
        ordered[prometheus ? d->prom_order : i] = d;
    }
    if (!prometheus) {
        CT_STATS_LITERAL(&w, "{");
    }
    for (i = 0; i < count; i++) {
        d = ordered[i];
        if (prometheus) {
            family = d->prom_name;
            if (prometheus == CT_STATS_TEXT_OPENMETRICS
                && d->kind == CT_STATS_COUNTER)
            {
                ngx_http_cache_turbo_stats_strip_total(&w, &family);
            }
            CT_STATS_LITERAL(&w, "# HELP ");
            ngx_http_cache_turbo_stats_write(&w, family.data, family.len);
            CT_STATS_LITERAL(&w, " ");
            if (prometheus == CT_STATS_TEXT_OPENMETRICS) {
                /* OpenMetrics HELP is an escaped-string: \\ \" \n. */
                ngx_http_cache_turbo_stats_escape(&w, d->help, 0);
            } else {
                ngx_http_cache_turbo_stats_write(&w, d->help.data, d->help.len);
            }
            CT_STATS_LITERAL(&w, "\n# TYPE ");
            ngx_http_cache_turbo_stats_write(&w, family.data, family.len);
            if (d->kind == CT_STATS_COUNTER) {
                CT_STATS_LITERAL(&w, " counter\n");
            } else {
                CT_STATS_LITERAL(&w, " gauge\n");
            }
            ngx_http_cache_turbo_stats_write(&w, d->prom_name.data, d->prom_name.len);
            CT_STATS_LITERAL(&w, "{zone=\"");
            ngx_http_cache_turbo_stats_escape(&w, zone, 0);
            CT_STATS_LITERAL(&w, "\"} ");
        } else {
            if (i != 0) {
                CT_STATS_LITERAL(&w, ",");
            }
            CT_STATS_LITERAL(&w, "\"");
            ngx_http_cache_turbo_stats_escape(&w, d->json_name, 1);
            CT_STATS_LITERAL(&w, "\":");
        }
        if (d->kind == CT_STATS_TIME) {
            if (measure) {
                ngx_http_cache_turbo_stats_write(&w, NULL, NGX_TIME_T_LEN);
            } else {
                if (snapshot->lock_ttl < 0) {
                    CT_STATS_LITERAL(&w, "-");
                    seconds = (uintmax_t) -(snapshot->lock_ttl + 1) + 1;
                } else {
                    seconds = (uintmax_t) snapshot->lock_ttl;
                }
                ngx_http_cache_turbo_stats_number(&w, seconds);
            }
        } else if (d->kind == CT_STATS_STATE && !prometheus) {
            CT_STATS_LITERAL(&w, "\"");
            if (measure) {
                ngx_http_cache_turbo_stats_write(&w, NULL, sizeof("half-open") - 1);
            } else {
                value = ngx_http_cache_turbo_stats_value(snapshot, d);
                /* Fixed ASCII literals with no byte that needs escaping, so
                 * the bytes are written as-is; "half-open" bounds them. */
                name = ngx_http_cache_turbo_shm_breaker_state_str((ngx_uint_t) value);
                ngx_http_cache_turbo_stats_write(&w, name, ngx_strlen(name));
            }
            CT_STATS_LITERAL(&w, "\"");
        } else if (measure) {
            ngx_http_cache_turbo_stats_write(&w, NULL, NGX_ATOMIC_T_LEN);
        } else {
            value = ngx_http_cache_turbo_stats_value(snapshot, d);
            if (d->kind == CT_STATS_STATE) {
                value = ngx_http_cache_turbo_brk_state((ngx_uint_t) value);
            }
            ngx_http_cache_turbo_stats_number(&w, value);
        }
        if (prometheus) {
            CT_STATS_LITERAL(&w, "\n");
        }
    }
    if (prometheus) {
        ngx_http_cache_turbo_stats_vhosts_prom(&w, snapshot, zone, measure,
            prometheus == CT_STATS_TEXT_OPENMETRICS);
    } else {
        ngx_http_cache_turbo_stats_vhosts_json(&w, snapshot, measure);
    }
    ngx_http_cache_turbo_stats_crawler(&w, &snapshot->crawler, prometheus,
                                       measure);
    if (!prometheus) {
        CT_STATS_LITERAL(&w, "}\n");
    }
    *length = w.len;
    return w.error;
}

#endif /* NGX_HTTP_CACHE_TURBO_STATS_SCHEMA_H */
