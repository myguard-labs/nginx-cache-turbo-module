/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 */
#ifndef NGX_HTTP_CACHE_TURBO_CRAWL_STATS_H
#define NGX_HTTP_CACHE_TURBO_CRAWL_STATS_H

#define CT_CRAWL_RESULTS 6

typedef struct {
    uint64_t  runs[CT_CRAWL_RESULTS];
    uint64_t  pages_fetched;
    uint64_t  pages_fresh;
    uint64_t  fetch_failures;
    uint64_t  items_dropped_cap;
    uint64_t  items_dropped_doc;
    uint64_t  last_completed_timestamp_seconds;
    uint64_t  last_duration_ms;
} ngx_http_cache_turbo_crawl_stats_t;

static inline ngx_str_t
ngx_http_cache_turbo_crawl_result_name(ngx_uint_t i)
{
    static const ngx_str_t names[CT_CRAWL_RESULTS] = {
        ngx_string("done"),
        ngx_string("cap"),
        ngx_string("sitemap_failed"),
        ngx_string("nomem"),
        ngx_string("aborted"),
        ngx_string("superseded")
    };

    return names[i];
}

#endif /* NGX_HTTP_CACHE_TURBO_CRAWL_STATS_H */
