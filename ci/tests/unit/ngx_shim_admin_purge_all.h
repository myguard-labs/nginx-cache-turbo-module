/* Minimal nginx/module surface for the extracted admin purge-all helper. */
#ifndef NGX_CACHE_TURBO_UNIT_SHIM_ADMIN_PURGE_ALL_H
#define NGX_CACHE_TURBO_UNIT_SHIM_ADMIN_PURGE_ALL_H

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef intptr_t       ngx_int_t;
typedef uintptr_t      ngx_uint_t;
typedef ngx_int_t      ngx_flag_t;
typedef unsigned char  u_char;

#define NGX_OK                           0
#define NGX_ERROR                       -1
#define NGX_AGAIN                       -2
#define NGX_DONE                        -4
#define NGX_DECLINED                    -5
#define NGX_ABORT                       -6
#define NGX_HTTP_OK                    200
#define NGX_HTTP_BAD_REQUEST           400
#define NGX_HTTP_INTERNAL_SERVER_ERROR 500
#define NGX_HTTP_SERVICE_UNAVAILABLE   503
#define NGX_LOG_ERR                      4
#define ngx_log_error(level, log, err, fmt)  ((void) (log))

/* Keep exact response fixtures independent of production fault diagnostics,
 * even when a caller supplies a target-wide test-faults compile flag. */
#ifdef NGX_HTTP_CACHE_TURBO_TEST_FAULTS
#undef NGX_HTTP_CACHE_TURBO_TEST_FAULTS
#endif
#define NGX_HTTP_CACHE_TURBO_TEST_FAULTS 0

typedef struct {
    size_t   len;
    u_char  *data;
} ngx_str_t;

typedef struct {
    u_char  storage[256];
    size_t  used;
} ngx_pool_t;

typedef struct ngx_http_request_s ngx_http_request_t;
struct ngx_http_request_s {
    ngx_pool_t  *pool;
    struct { void *log; } *connection;
    ngx_str_t    args;
    ngx_uint_t   send_calls;
    ngx_uint_t   sent_status;
    ngx_str_t    sent_body;
};

#include "ngx_shim_sprintf.h"

typedef struct ngx_http_cache_turbo_zone_s ngx_http_cache_turbo_zone_t;
struct ngx_http_cache_turbo_zone_s { int unused; };

typedef struct ngx_http_cache_turbo_loc_conf_s ngx_http_cache_turbo_loc_conf_t;
typedef struct ngx_http_cache_turbo_redis_walk_s
    ngx_http_cache_turbo_redis_walk_t;

struct ngx_http_cache_turbo_redis_walk_s {
    ngx_int_t   status;
    ngx_uint_t  pages;
    ngx_uint_t  blocks;
    unsigned    deadline:1;
};

typedef ngx_int_t (*ngx_http_cache_turbo_walk_pt)(ngx_http_request_t *r,
    void *data, ngx_str_t *members, ngx_uint_t nmembers,
    const ngx_http_cache_turbo_redis_walk_t *walk);

typedef struct {
    ngx_uint_t  purged;
    ngx_flag_t  l1_incomplete;
} ngx_http_cache_turbo_allpurge_t;

typedef struct {
    ngx_int_t (*purge_all)(ngx_http_cache_turbo_zone_t *z,
        ngx_uint_t *purged);
} ngx_cache_turbo_l1_backend_t;

typedef struct {
    ngx_int_t (*scan_del)(ngx_http_request_t *r,
        ngx_http_cache_turbo_loc_conf_t *clcf,
        ngx_http_cache_turbo_walk_pt callback, void *data);
} ngx_cache_turbo_backend_t;

struct ngx_http_cache_turbo_loc_conf_s {
    ngx_cache_turbo_l1_backend_t  *l1;
    ngx_cache_turbo_backend_t     *backend;
    ngx_int_t                      warm_max;
};

#define ngx_strcmp(a, b)  strcmp((const char *) (a), (const char *) (b))
#define ngx_str_set(str, text)                                               \
    do {                                                                      \
        (str)->len = sizeof(text) - 1;                                         \
        (str)->data = (u_char *) (text);                                       \
    } while (0)

static ngx_int_t
ngx_http_arg(ngx_http_request_t *r, u_char *name, size_t len, ngx_str_t *value)
{
    if (len == 3 && memcmp(name, "all", 3) == 0 && r->args.len == 5
        && memcmp(r->args.data, "all=1", 5) == 0)
    {
        value->data = r->args.data + 4;
        value->len = 1;
        return NGX_OK;
    }

    return NGX_ERROR;
}

static ngx_int_t
ngx_http_cache_turbo_admin_purge_key(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_zone_t *z,
    ngx_str_t *arg)
{
    (void) r;
    (void) clcf;
    (void) z;
    (void) arg;
    abort();
}

static ngx_int_t
ngx_http_cache_turbo_admin_purge_tag(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_zone_t *z,
    ngx_str_t *arg)
{
    (void) r;
    (void) clcf;
    (void) z;
    (void) arg;
    abort();
}

/* HG-FOR-CONTROL-AUDIT: the audit record lives on the real request's cleanup
 * chain, which the shim does not model. */
#define NGX_HTTP_CACHE_TURBO_AUDIT_PURGE_ALL  1
#define NGX_HTTP_CACHE_TURBO_AUDIT_PURGE_KEY  2
#define NGX_HTTP_CACHE_TURBO_AUDIT_PURGE_TAG  3
#define NGX_HTTP_CACHE_TURBO_AUDIT_WARM       4
#define NGX_HTTP_CACHE_TURBO_AUDIT_WARM_FILE  5
#define ngx_http_cache_turbo_audit_action(r, a)  ((void) (r), (void) (a))
#define ngx_http_cache_turbo_audit_count(r, n)   ((void) (r), (void) (n))

static ngx_int_t
ngx_http_cache_turbo_warm(ngx_http_request_t *r, ngx_str_t *urls,
    ngx_int_t warm_max, ngx_uint_t split_commas)
{
    (void) r;
    (void) urls;
    (void) warm_max;
    (void) split_commas;
    abort();
}

static ngx_int_t
ngx_http_cache_turbo_warm_file(ngx_http_request_t *r, ngx_str_t *path,
    ngx_int_t warm_max)
{
    (void) r;
    (void) path;
    (void) warm_max;
    abort();
}

static void *
ngx_pnalloc(ngx_pool_t *pool, size_t size)
{
    void  *p;

    if (pool->used > sizeof(pool->storage)
        || size > sizeof(pool->storage) - pool->used)
    {
        return NULL;
    }
    p = pool->storage + pool->used;
    pool->used += size;
    ngx_test_alloc_start = p;
    ngx_test_alloc_end = (u_char *) p + size;
    return p;
}

static void *
ngx_palloc(ngx_pool_t *pool, size_t size)
{
    return ngx_pnalloc(pool, size);
}

static ngx_int_t
ngx_http_cache_turbo_send_json(ngx_http_request_t *r, ngx_uint_t status,
    ngx_str_t *body)
{
    r->send_calls++;
    r->sent_status = status;
    r->sent_body = *body;
    return NGX_OK;
}

#endif
