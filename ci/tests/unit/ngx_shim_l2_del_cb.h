/*
 * The nginx types and helpers the sliced del_cb operations use
 * (generated_l2_del_cb.inc). Pools are real heap blocks, one per allocation,
 * so ASan reports any use of an operation after its teardown.
 */

#ifndef NGX_CACHE_TURBO_UNIT_SHIM_L2_DEL_CB_H
#define NGX_CACHE_TURBO_UNIT_SHIM_L2_DEL_CB_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

typedef intptr_t       ngx_int_t;
typedef uintptr_t      ngx_uint_t;
typedef uintptr_t      ngx_msec_t;
typedef unsigned char  u_char;

#define NGX_OK          0
#define NGX_ERROR      -1
#define NGX_AGAIN      -2
#define NGX_DONE       -4
#define NGX_DECLINED   -5
#define NGX_LOG_INFO    7
#define NGX_ETIMEDOUT   110
#define NGX_INT_T_LEN   (sizeof("-9223372036854775808") - 1)
#define NGX_SIZE_T_LEN  (sizeof("-9223372036854775808") - 1)
#define CR              '\r'
#define LF              '\n'
#define NGX_HTTP_CACHE_TURBO_PARK_GEN_FIELD

#define ngx_strncmp(a, b, n)  strncmp((const char *) a, (const char *) b, n)
#define ngx_cpymem(d, s, n)   (((u_char *) memcpy(d, s, n)) + (n))
#define ngx_str_set(str, text)                                                \
    (str)->len = sizeof(text) - 1; (str)->data = (u_char *) text
#define ngx_log_error(level, log, err, ...)     ((void) (log))
#define ngx_log_debug1(level, log, err, fmt, a)  ((void) (log))

typedef struct {
    size_t   len;
    u_char  *data;
} ngx_str_t;

typedef struct {
    int  unused;
} ngx_addr_t;

typedef struct ngx_test_block_s  ngx_test_block_t;
struct ngx_test_block_s {
    ngx_test_block_t  *next;
};

typedef struct {
    ngx_test_block_t  *blocks;
} ngx_pool_t;

typedef struct {
    u_char  *pos;
    u_char  *last;
    u_char  *end;
} ngx_buf_t;

typedef struct ngx_event_s       ngx_event_t;
typedef struct ngx_connection_s  ngx_connection_t;

struct ngx_event_s {
    void       *data;
    void      (*handler)(ngx_event_t *ev);
    unsigned    timedout:1;
    unsigned    timer_set:1;
};

struct ngx_connection_s {
    int           fd;
    void         *log;
    void         *data;
    ngx_event_t  *read;
    ngx_event_t  *write;
    ssize_t     (*send)(ngx_connection_t *c, u_char *buf, size_t size);
    ssize_t     (*recv)(ngx_connection_t *c, u_char *buf, size_t size);
};

typedef struct {
    ngx_connection_t  *connection;
} ngx_peer_connection_t;

typedef struct {
    void  (*handler)(void *data);
    void   *data;
} ngx_pool_cleanup_t;

/* Named by the op structs, never followed here. */
typedef struct ngx_http_request_s                 ngx_http_request_t;
typedef struct ngx_http_cache_turbo_ctx_s         ngx_http_cache_turbo_ctx_t;
typedef struct ngx_http_cache_turbo_vhost_slot_s
    ngx_http_cache_turbo_vhost_slot_t;
typedef ngx_int_t (*ngx_http_cache_turbo_redis_members_pt)(
    ngx_http_request_t *r, void *data, ngx_str_t *members, ngx_uint_t n);

typedef struct {
    ngx_uint_t  redis_enable;
    ngx_str_t   redis_prefix;
    ngx_addr_t  redis_addr;
} ngx_http_cache_turbo_loc_conf_t;


static ngx_uint_t  ngx_test_live_pools;
static ngx_int_t   ngx_test_allocs_left = -1;     /* -1: never fail */


static ngx_uint_t
ngx_test_alloc_refused(void)
{
    if (ngx_test_allocs_left < 0) {
        return 0;
    }
    if (ngx_test_allocs_left == 0) {
        return 1;
    }
    ngx_test_allocs_left--;
    return 0;
}


static ngx_pool_t *
ngx_test_create_pool(void)
{
    ngx_pool_t  *pool;

    if (ngx_test_alloc_refused()) {
        return NULL;
    }
    pool = calloc(1, sizeof(*pool));
    if (pool == NULL) {
        abort();
    }
    ngx_test_live_pools++;
    return pool;
}


static void
ngx_destroy_pool(ngx_pool_t *pool)
{
    ngx_test_block_t  *b, *next;

    for (b = pool->blocks; b != NULL; b = next) {
        next = b->next;
        free(b);
    }
    free(pool);
    ngx_test_live_pools--;
}


/* Garbage unless zeroed, as in nginx. */
static void *
ngx_pnalloc(ngx_pool_t *pool, size_t size)
{
    ngx_test_block_t  *b;

    if (ngx_test_alloc_refused()) {
        return NULL;
    }
    b = malloc(sizeof(*b) + size);
    if (b == NULL) {
        abort();
    }
    memset(b + 1, 0xa5, size);
    b->next = pool->blocks;
    pool->blocks = b;
    return b + 1;
}


#define ngx_palloc  ngx_pnalloc


static void *
ngx_pcalloc(ngx_pool_t *pool, size_t size)
{
    void  *p = ngx_pnalloc(pool, size);

    return p == NULL ? NULL : memset(p, 0, size);
}


static ngx_buf_t *
ngx_create_temp_buf(ngx_pool_t *pool, size_t size)
{
    ngx_buf_t  *b = ngx_pcalloc(pool, sizeof(*b));

    if (b == NULL) {
        return NULL;
    }
    b->pos = b->last = ngx_pnalloc(pool, size);
    if (b->pos == NULL) {
        return NULL;
    }
    b->end = b->pos + size;
    return b;
}


static u_char *
ngx_strlchr(u_char *p, u_char *last, u_char c)
{
    return p < last ? memchr(p, c, (size_t) (last - p)) : NULL;
}


static u_char *
ngx_hex_dump(u_char *dst, u_char *src, size_t len)
{
    while (len--) {
        *dst++ = (u_char) "0123456789abcdef"[*src >> 4];
        *dst++ = (u_char) "0123456789abcdef"[*src++ & 0xf];
    }
    return dst;
}


/* The two formats the RESP encoder uses: one byte, one number, CRLF. */
static u_char *
ngx_sprintf(u_char *buf, const char *fmt, size_t n)
{
    char  tmp[32];
    int   len;

    if (strcmp(fmt, "*%ui\r\n") != 0 && strcmp(fmt, "$%uz\r\n") != 0) {
        abort();
    }
    len = snprintf(tmp, sizeof(tmp), "%c%zu\r\n", fmt[0], n);
    return ngx_cpymem(buf, tmp, (size_t) len);
}


static ngx_int_t
ngx_atoi(u_char *line, size_t n)
{
    ngx_int_t  v = 0;

    if (n == 0) {
        return NGX_ERROR;
    }
    for ( /* void */ ; n--; line++) {
        if (*line < '0' || *line > '9'
            || v > (INTPTR_MAX - (*line - '0')) / 10)
        {
            return NGX_ERROR;
        }
        v = v * 10 + (*line - '0');
    }
    return v;
}


static void
ngx_add_timer(ngx_event_t *ev, ngx_msec_t timer)
{
    (void) timer;
    ev->timer_set = 1;
}


static void
ngx_del_timer(ngx_event_t *ev)
{
    ev->timer_set = 0;
}


static ngx_int_t
ngx_handle_read_event(ngx_event_t *ev, ngx_uint_t flags)
{
    (void) ev;
    (void) flags;
    return NGX_OK;
}


static ngx_int_t
ngx_handle_write_event(ngx_event_t *ev, ngx_uint_t flags)
{
    (void) ev;
    (void) flags;
    return NGX_OK;
}

#endif /* NGX_CACHE_TURBO_UNIT_SHIM_L2_DEL_CB_H */
