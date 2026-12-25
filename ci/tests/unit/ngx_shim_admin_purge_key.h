/* Minimal nginx/module surface for the extracted admin purge-key helper. */
#ifndef NGX_CACHE_TURBO_UNIT_SHIM_ADMIN_PURGE_KEY_H
#define NGX_CACHE_TURBO_UNIT_SHIM_ADMIN_PURGE_KEY_H

#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef intptr_t       ngx_int_t;
typedef uintptr_t      ngx_uint_t;
typedef unsigned char  u_char;

#define ngx_inline                       inline

#define NGX_OK                           0
#define NGX_ERROR                       -1
#define NGX_DONE                        -4
#define NGX_DECLINED                    -5
#define NGX_LOG_ERR                      3
#define CT_PARK_ENTER_SLOT(r, key)
#define CT_PARK_CHECK_SLOT(r, key, site, ...)
#define NGX_HTTP_OK                    200
#define NGX_HTTP_SERVICE_UNAVAILABLE   503
#define NGX_HTTP_BAD_REQUEST           400
#define ngx_str_set(str, text)                                               \
    ((str)->len = sizeof(text) - 1, (str)->data = (u_char *) text)
#define NGX_HTTP_INTERNAL_SERVER_ERROR 500

typedef struct {
    size_t   len;
    u_char  *data;
} ngx_str_t;

typedef struct {
    ngx_uint_t  allocs;
    ngx_uint_t  fail_alloc;    /* 1-based, 0 = none */
    size_t      used;
    union {
        void   *align;
        u_char  bytes[512];
    } storage;
} ngx_pool_t;

typedef struct { void *log; } ngx_connection_t;

typedef struct ngx_http_request_s ngx_http_request_t;
struct ngx_http_request_s {
    ngx_pool_t          *pool;
    ngx_http_request_t  *main;
    ngx_uint_t           count;
    ngx_connection_t    *connection;
    ngx_uint_t           audit;
    ngx_uint_t           sends;
    ngx_uint_t           status;
    u_char               body[64];
    size_t               body_len;
};

typedef struct ngx_http_cache_turbo_zone_s ngx_http_cache_turbo_zone_t;
struct ngx_http_cache_turbo_zone_s { int unused; };

typedef struct ngx_http_cache_turbo_loc_conf_s ngx_http_cache_turbo_loc_conf_t;

typedef struct {
    ngx_int_t (*purge_key)(ngx_http_cache_turbo_zone_t *z, u_char *key_hash,
        uint32_t hash);
} ngx_cache_turbo_l1_backend_t;

typedef struct { int unused; } ngx_cache_turbo_backend_t;

typedef ngx_int_t (*ngx_http_cache_turbo_l2_del_reply_pt)(
    ngx_http_request_t *r, void *data, ngx_int_t rc);

struct ngx_http_cache_turbo_loc_conf_s {
    ngx_cache_turbo_l1_backend_t  *l1;
    ngx_cache_turbo_backend_t     *backend;
};

extern int ngx_test_digest_fail;
extern int ngx_test_escape_fail;
/* When .data is set, the escape stub rewrites the key to this text. */
extern ngx_str_t ngx_test_escaped;
extern ngx_pool_t *ngx_test_escape_pool;

/* Stand-in for the module's key escape; test_key_fold.c runs the real one. */
static ngx_inline ngx_int_t
ngx_http_cache_turbo_key_escape(ngx_pool_t *pool, ngx_str_t *key)
{
    ngx_test_escape_pool = pool;
    if (ngx_test_escape_fail) {
        return NGX_ERROR;
    }
    if (ngx_test_escaped.data != NULL) {
        *key = ngx_test_escaped;
    }
    return NGX_OK;
}

static ngx_int_t
ngx_http_cache_turbo_digest(const void *data, size_t len, u_char out[32])
{
    size_t  i;

    if (ngx_test_digest_fail) {
        return NGX_ERROR;
    }
    for (i = 0; i < 32; i++) {
        out[i] = len == 0 ? 0xA5 : ((const u_char *) data)[i % len];
    }
    return NGX_OK;
}

#include "ngx_shim_sprintf.h"

static void *
ngx_palloc(ngx_pool_t *pool, size_t size)
{
    void  *p;

    size = (size + sizeof(void *) - 1) & ~(sizeof(void *) - 1);
    if (++pool->allocs == pool->fail_alloc
        || size > sizeof(pool->storage.bytes) - pool->used)
    {
        return NULL;
    }
    p = pool->storage.bytes + pool->used;
    pool->used += size;
    ngx_test_alloc_start = p;
    ngx_test_alloc_end = (u_char *) p + size;
    return p;
}

#define ngx_pnalloc  ngx_palloc

extern ngx_uint_t ngx_test_errors;
#define ngx_log_error(level, log, err, ...)                                  \
    ((void) (log), ngx_test_errors += ((level) == NGX_LOG_ERR))

#define ngx_http_cache_turbo_audit_count(r, n)  ((r)->audit = (n))

static ngx_int_t
ngx_http_cache_turbo_send_json(ngx_http_request_t *r, ngx_uint_t status,
    ngx_str_t *body)
{
    r->sends++;
    r->status = status;
    r->body_len = body->len < sizeof(r->body) ? body->len : sizeof(r->body);
    memcpy(r->body, body->data, r->body_len);
    return NGX_OK;
}

/* purge.c; test_purge_digest_order.c runs the real ones. */
ngx_int_t ngx_http_cache_turbo_l2_del_wait(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, u_char *key_hash,
    ngx_http_cache_turbo_l2_del_reply_pt reply, void *data);
ngx_int_t ngx_http_cache_turbo_l2_del_error(ngx_http_request_t *r,
    ngx_int_t rc);

static uint32_t
ngx_crc32_short(u_char *data, size_t len)
{
    uint32_t  hash = 2166136261u;

    while (len--) {
        hash ^= *data++;
        hash *= 16777619u;
    }
    return hash;
}

#endif
