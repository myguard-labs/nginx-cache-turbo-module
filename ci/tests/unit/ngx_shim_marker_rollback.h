/* Minimal shared-memory/backend surface for the extracted rollback helpers. */
#ifndef NGX_CACHE_TURBO_UNIT_SHIM_MARKER_ROLLBACK_H
#define NGX_CACHE_TURBO_UNIT_SHIM_MARKER_ROLLBACK_H

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

typedef intptr_t       ngx_int_t;
typedef unsigned char  u_char;

typedef uintptr_t      ngx_uint_t;
typedef intptr_t       ngx_msec_int_t;
typedef unsigned long  ngx_atomic_t;

#define NGX_OK  0
#define NGX_ERROR  -1
#define NGX_ABORT -6
#define ngx_log_debug1(level, log, err, fmt, a1) do { (void) (log); (void) (a1); } while (0)
#define NGX_DECLINED  -5
#define NGX_HTTP_INTERNAL_SERVER_ERROR  500
#define NGX_LOG_WARN  4
#define NGX_LOG_DEBUG_HTTP  0x100
#define NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE  92
#define NGX_HTTP_CACHE_TURBO_PUBLICATION_MAGIC "CTV1"
#define NGX_HTTP_CACHE_TURBO_PUBLICATION_LEN 20
#define ngx_errno errno

typedef struct {
    size_t   len;
    u_char  *data;
} ngx_str_t;

typedef struct {
    void  *log;
} ngx_connection_t;

typedef struct {
    ngx_connection_t  *connection;
    ngx_str_t           uri;
    void               *pool;
    time_t              start_sec;
    ngx_uint_t          start_msec;
} ngx_http_request_t;

typedef struct ngx_http_cache_turbo_node_s {
    u_char  key[32];
    u_char *data;
} ngx_http_cache_turbo_node_t;

typedef struct {
    ngx_atomic_t  stores;
} ngx_http_cache_turbo_shctx_t;

typedef struct ngx_http_cache_turbo_zone_s {
    pthread_mutex_t                 mutex;
    ngx_http_cache_turbo_shctx_t   *sh;
    ngx_http_cache_turbo_node_t     node;
    unsigned                        present;
    unsigned                        drops;
} ngx_http_cache_turbo_zone_t;

typedef struct ngx_cache_turbo_l1_backend_s {
    ngx_int_t (*purge_if_blob)(ngx_http_cache_turbo_zone_t *z,
        u_char *key_hash, uint32_t hash, u_char *stored_data);
} ngx_cache_turbo_l1_backend_t;

struct ngx_http_cache_turbo_loc_conf_s;
typedef struct ngx_http_cache_turbo_loc_conf_s  ngx_http_cache_turbo_loc_conf_t;

typedef struct {
    ngx_http_cache_turbo_loc_conf_t  *clcf;
    u_char                           key[32];
    ngx_str_t                        version;
} ngx_http_cache_turbo_l2_store_ack_t;

typedef struct {
    ngx_int_t (*set)(ngx_http_request_t *r, ngx_http_cache_turbo_loc_conf_t *clcf,
        u_char *key, u_char *blob, size_t len, time_t ttl, time_t retain,
        const ngx_http_cache_turbo_l2_store_ack_t *ack);
    void      (*tag_add)(void);
} ngx_http_cache_turbo_backend_t;

typedef struct {
    void  *data;
} ngx_shm_zone_t;

struct ngx_http_cache_turbo_loc_conf_s {
    ngx_cache_turbo_l1_backend_t    *l1;
    size_t                           max_size;
    ngx_uint_t                       auto_vary;
    ngx_int_t                        redis_enable;
    ngx_http_cache_turbo_backend_t  *backend;
    void                            *tag;
    ngx_shm_zone_t                  *shm_zone;
};

typedef struct { int unused; } ngx_list_t;
typedef struct { int unused; } ngx_http_cache_turbo_hdr_verdicts_t;

typedef struct {
    ngx_list_t   capture_headers;
    ngx_str_t    capture_content_type;
    ngx_str_t    cache_key;
    size_t       body_len;
    u_char       key_hash[32];
    ngx_int_t    vary_bits;
    ngx_uint_t   vary_gen;
    uint64_t     cold_owner;
    ngx_uint_t   capture_status;
    unsigned     cold_winner:1;
    unsigned     cold_stored:1;
    unsigned     warm:1;
    unsigned     store_counted:1;
    unsigned     refresh_outcome:2;
} ngx_http_cache_turbo_ctx_t;

extern unsigned  ngx_test_release_calls;
extern u_char   *ngx_test_released_data;
extern unsigned  ngx_test_warning_calls;
extern ngx_int_t ngx_test_warning_level;
extern const char *ngx_test_warning_format;

#define ngx_log_error(level, log, err, fmt, ...)                            \
    do {                                                                     \
        (void) (log);                                                        \
        (void) (err);                                                        \
        ngx_test_warning_calls++;                                            \
        ngx_test_warning_level = (level);                                    \
        ngx_test_warning_format = (fmt);                                     \
    } while (0)

#define ngx_http_cache_turbo_zone_mutex(z) (&(z)->mutex)

static void
ngx_shmtx_lock(pthread_mutex_t *mutex)
{
    (void) pthread_mutex_lock(mutex);
}

static void
ngx_shmtx_unlock(pthread_mutex_t *mutex)
{
    (void) pthread_mutex_unlock(mutex);
}

static ngx_http_cache_turbo_node_t *
ngx_http_cache_turbo_shm_lookup(ngx_http_cache_turbo_zone_t *z,
    u_char *key_hash, uint32_t hash)
{
    (void) hash;

    if (!z->present || memcmp(z->node.key, key_hash, 32) != 0) {
        return NULL;
    }

    return &z->node;
}

static void
ngx_http_cache_turbo_shm_drop_locked(ngx_http_cache_turbo_zone_t *z,
    ngx_http_cache_turbo_node_t *ctn)
{
    (void) ctn;
    z->present = 0;
    z->drops++;
}

static void
ngx_http_cache_turbo_blob_release(ngx_http_cache_turbo_zone_t *z,
    u_char *data)
{
    (void) z;
    ngx_test_release_calls++;
    ngx_test_released_data = data;
}

/* Controls and observations for the extracted store tail's L1 store,
 * marker/index store, and compare-and-delete rollback. */
extern ngx_int_t  ngx_test_store_rc;
extern ngx_uint_t ngx_test_store_stored;
extern u_char    *ngx_test_store_data;
extern unsigned   ngx_test_store_calls;
extern ngx_int_t  ngx_test_varidx_rc;
/* cache_turbo_tag with a variable expression, and what its index write saw. */
extern ngx_uint_t  ngx_test_tags;
extern unsigned    ngx_test_tag_index_calls, ngx_test_tag_index_releases;
extern u_char     *ngx_test_tag_index_data;
extern unsigned   ngx_test_varidx_calls;
extern u_char     ngx_test_variant_key[32];

typedef struct {
    time_t       sec;
    ngx_uint_t   msec;
} ngx_time_t;

#define ngx_memcpy(d, s, n)  memcpy(d, s, n)
#define ngx_memcmp(a, b, n)  memcmp(a, b, n)
#define ngx_log_debug4(level, log, err, fmt, a1, a2, a3, a4)                 \
    do { (void) (log); (void) (a1); (void) (a2); (void) (a3); (void) (a4); } while (0)
#define ngx_http_cache_turbo_zone_sh(z)  ((z)->sh)
#define ngx_atomic_fetch_add(p, v)  __atomic_fetch_add((p), (v), __ATOMIC_SEQ_CST)

static ngx_time_t *
ngx_timeofday(void)
{
    static ngx_time_t  now;

    return &now;
}

static uint32_t
ngx_crc32_short(u_char *p, size_t len)
{
    (void) p;
    (void) len;
    return 0x12345678;
}

static void *
ngx_pnalloc(void *pool, size_t size)
{
    static u_char  arena[4096];

    (void) pool;
    return size <= sizeof(arena) ? arena : NULL;
}

static ngx_int_t
ngx_http_cache_turbo_body_filter_windows(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_ctx_t *ctx,
    time_t *out_ttl, time_t *out_stale_window, time_t *out_sie_window,
    uint32_t *flags)
{
    (void) r;
    (void) clcf;
    (void) ctx;
    *out_ttl = 60;
    *out_stale_window = 120;
    *out_sie_window = 0;
    *flags = 0;
    return NGX_OK;
}

static void
ngx_http_cache_turbo_body_filter_measure_headers(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_list_t *headers, ngx_str_t *ct,
    size_t *out_hdr_bytes, uint32_t *out_nheaders,
    ngx_http_cache_turbo_hdr_verdicts_t *verdicts)
{
    (void) r;
    (void) clcf;
    (void) headers;
    (void) ct;
    (void) verdicts;
    *out_hdr_bytes = 0;
    *out_nheaders = 0;
}

static void
ngx_http_cache_turbo_body_filter_blob_write(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_ctx_t *ctx,
    ngx_list_t *headers, u_char *blob, ngx_str_t *ct, size_t hdr_bytes,
    uint32_t nheaders, uint32_t flags, time_t ttl, time_t stale_window,
    time_t sie_window,
    ngx_http_cache_turbo_hdr_verdicts_t *verdicts)
{
    (void) r; (void) clcf; (void) ctx; (void) headers; (void) blob;
    (void) ct; (void) hdr_bytes; (void) nheaders; (void) ttl;
    (void) stale_window; (void) sie_window; (void) flags; (void) verdicts;
}

static void
ngx_http_cache_turbo_l2_unlock_failed(ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_http_cache_turbo_ctx_t *ctx)
{
    (void) clcf;
    (void) ctx;
}

static int
ngx_test_getentropy(void *buf, size_t size)
{
    memset(buf, 0x5a, size);
    return 0;
}

#define getentropy ngx_test_getentropy

/* The transport double accepts writes. Completion is exercised by L2Renewal. */
static void
ngx_http_cache_turbo_l2_store_done(void *data, ngx_int_t rc)
{
    (void) data;
    (void) rc;
}

static ngx_int_t
ngx_http_cache_turbo_variant_hash(ngx_http_request_t *r, ngx_str_t *base,
    ngx_int_t bits, ngx_uint_t gen, u_char out[32])
{
    (void) r; (void) base; (void) bits; (void) gen;
    memcpy(out, ngx_test_variant_key, 32);
    return NGX_OK;
}

static void
ngx_http_cache_turbo_shm_unstub(ngx_http_cache_turbo_zone_t *z,
    u_char *key_hash, uint32_t hash, uint64_t owner)
{
    (void) z; (void) key_hash; (void) hash; (void) owner;
}

static ngx_uint_t
ngx_http_cache_turbo_tags_indexable(const ngx_http_cache_turbo_loc_conf_t *clcf)
{
    (void) clcf;
    return ngx_test_tags;
}

static ngx_uint_t
ngx_http_cache_turbo_tags_vary(const ngx_http_cache_turbo_loc_conf_t *clcf)
{
    (void) clcf;
    return ngx_test_tags;
}

static ngx_int_t
ngx_http_cache_turbo_body_filter_store(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_ctx_t *ctx,
    ngx_http_cache_turbo_zone_t *z, u_char *store_key, uint32_t hash,
    u_char *blob, size_t blob_len, time_t ttl, time_t stale_window,
    u_char **stored_data, ngx_uint_t *stored)
{
    (void) r; (void) clcf; (void) ctx; (void) z; (void) store_key;
    (void) hash; (void) blob; (void) blob_len; (void) ttl;
    (void) stale_window;
    ngx_test_store_calls++;
    *stored = ngx_test_store_stored;
    if (stored_data != NULL) {
        *stored_data = ngx_test_store_data;
    }
    return ngx_test_store_rc;
}

static ngx_int_t
ngx_http_cache_turbo_body_filter_varidx_store(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_ctx_t *ctx,
    ngx_http_cache_turbo_zone_t *z, u_char *store_key, uint32_t hash,
    time_t ttl, time_t retain_ttl)
{
    (void) r; (void) clcf; (void) ctx; (void) z; (void) store_key;
    (void) hash; (void) ttl; (void) retain_ttl;
    ngx_test_varidx_calls++;
    return ngx_test_varidx_rc;
}

static void
ngx_http_cache_turbo_autotune_record_cost(ngx_http_cache_turbo_zone_t *z,
    ngx_msec_int_t ms)
{
    (void) z;
    (void) ms;
}

static void
ngx_http_cache_turbo_body_filter_tag_index(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_zone_t *z,
    u_char *store_key, time_t retain_ttl, u_char *stored_data)
{
    (void) r; (void) clcf; (void) z; (void) store_key; (void) retain_ttl;
    ngx_test_tag_index_calls++;
    ngx_test_tag_index_data = stored_data;
    ngx_test_tag_index_releases = ngx_test_release_calls;
}

#endif
