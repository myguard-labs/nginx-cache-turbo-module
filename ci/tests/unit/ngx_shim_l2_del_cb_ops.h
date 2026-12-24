/*
 * Stand-ins for the callees of the sliced del_cb operations that need the op
 * structs, so this is included from the middle of generated_l2_del_cb.inc.
 * Launching installs the shipped handlers on the test's one connection and
 * leaves the write event for the test to run, as the real launch posts it.
 */

#ifndef NGX_CACHE_TURBO_UNIT_SHIM_L2_DEL_CB_OPS_H
#define NGX_CACHE_TURBO_UNIT_SHIM_L2_DEL_CB_OPS_H

static ngx_connection_t  ngx_test_conn;
static ngx_event_t       ngx_test_read, ngx_test_write;
static ngx_uint_t        ngx_test_conn_open;
static ngx_uint_t        ngx_test_pooled;       /* connections kept */
static ngx_uint_t        ngx_test_launches;
static ngx_uint_t        ngx_test_launch_fails;


static void
ngx_close_connection(ngx_connection_t *c)
{
    (void) c;
    ngx_test_conn_open = 0;
}


/* A request, a lock or a tag walk never runs through a del_cb operation. */
static void
ngx_test_wrong_finish(void)
{
    (void) fprintf(stderr, "FAIL: a delete ended as another operation\n");
    exit(1);
}


#define NGX_TEST_OPS(drv, launch, extra_args)                                 \
    static void ngx_http_cache_turbo_##drv##_write(ngx_event_t *wev);         \
    static void ngx_http_cache_turbo_##drv##_read_drain(ngx_event_t *rev);    \
                                                                              \
    static ngx_http_cache_turbo_##drv##_op_t *                                \
    ngx_http_cache_turbo_##drv##_op_create(                                   \
        ngx_http_cache_turbo_loc_conf_t *clcf)                                \
    {                                                                         \
        ngx_pool_t                          *pool;                            \
        ngx_http_cache_turbo_##drv##_op_t  *op;                               \
                                                                              \
        pool = ngx_test_create_pool();                                        \
        if (pool == NULL) {                                                   \
            return NULL;                                                      \
        }                                                                     \
        op = ngx_pcalloc(pool, sizeof(*op));                                  \
        if (op == NULL) {                                                     \
            ngx_destroy_pool(pool);                                           \
            return NULL;                                                      \
        }                                                                     \
        op->pool = pool;                                                      \
        op->clcf = clcf;                                                      \
        op->timeout = 250;                                                    \
        op->unconnected = 1;                                                  \
        NGX_TEST_SET_RPOOL_##drv(op, pool);                                   \
        return op;                                                            \
    }                                                                         \
                                                                              \
    static ngx_int_t                                                          \
    ngx_http_cache_turbo_##drv##_##launch(                                    \
        ngx_http_cache_turbo_##drv##_op_t *op, extra_args,                    \
        void (*read_handler)(ngx_event_t *))                                  \
    {                                                                         \
        (void) arg;                                                           \
        ngx_test_launches++;                                                  \
        if (ngx_test_launch_fails) {                                          \
            return NGX_ERROR;                                                 \
        }                                                                     \
        op->peer.connection = &ngx_test_conn;                                 \
        op->read_handler = read_handler;                                      \
        ngx_test_conn.data = op;                                              \
        ngx_test_conn_open = 1;                                               \
        ngx_test_write.handler = ngx_http_cache_turbo_##drv##_write;          \
        ngx_test_read.handler = read_handler;                                 \
        ngx_add_timer(&ngx_test_write, op->timeout);                          \
        return NGX_OK;                                                        \
    }                                                                         \
                                                                              \
    static ngx_uint_t                                                         \
    ngx_http_cache_turbo_##drv##_ka_save(                                     \
        ngx_http_cache_turbo_##drv##_op_t *op)                                \
    {                                                                         \
        if (!op->clean) {                                                     \
            return 0;                                                         \
        }                                                                     \
        ngx_test_conn_open = 0;                                               \
        ngx_test_pooled++;                                                    \
        return 1;                                                             \
    }                                                                         \
                                                                              \
    static void                                                               \
    ngx_http_cache_turbo_##drv##_backoff_fail(                                \
        ngx_http_cache_turbo_##drv##_op_t *op)                                \
    {                                                                         \
        op->unconnected = 0;                                                  \
    }                                                                         \
                                                                              \
    static void                                                               \
    ngx_http_cache_turbo_##drv##_backoff_clear(ngx_addr_t *addr)              \
    {                                                                         \
        (void) addr;                                                          \
    }                                                                         \
                                                                              \
    static void                                                               \
    ngx_http_cache_turbo_##drv##_l2_account(                                  \
        ngx_http_cache_turbo_##drv##_op_t *op)                                \
    {                                                                         \
        (void) op;                                                            \
    }                                                                         \
                                                                              \
    static void                                                               \
    ngx_http_cache_turbo_##drv##_get_finish(                                  \
        ngx_http_cache_turbo_##drv##_op_t *op, ngx_int_t result,              \
        u_char *blob, size_t blob_len)                                        \
    {                                                                         \
        (void) op;                                                            \
        (void) result;                                                        \
        (void) blob;                                                          \
        (void) blob_len;                                                      \
        ngx_test_wrong_finish();                                              \
    }

#define NGX_TEST_SET_RPOOL_redis(op, p)  (op)->rpool = (p)
#define NGX_TEST_SET_RPOOL_mc(op, p)     ((void) 0)

NGX_TEST_OPS(redis, launch, ngx_http_cache_turbo_loc_conf_t *arg)
NGX_TEST_OPS(mc, connect, ngx_addr_t *arg)


static void
ngx_http_cache_turbo_redis_read_preamble(ngx_event_t *rev)
{
    (void) rev;
    ngx_test_wrong_finish();
}


static void
ngx_http_cache_turbo_redis_lock_finish(ngx_http_cache_turbo_redis_op_t *op,
    ngx_int_t result)
{
    (void) op;
    (void) result;
    ngx_test_wrong_finish();
}


static void
ngx_http_cache_turbo_redis_walk_finish(ngx_http_cache_turbo_redis_op_t *op,
    ngx_str_t *members, ngx_uint_t n)
{
    (void) op;
    (void) members;
    (void) n;
    ngx_test_wrong_finish();
}


static void
ngx_http_cache_turbo_redis_varidx_inflight_add(
    ngx_http_cache_turbo_redis_op_t *op, ngx_int_t n)
{
    (void) op;
    (void) n;
}

#endif /* NGX_CACHE_TURBO_UNIT_SHIM_L2_DEL_CB_OPS_H */
