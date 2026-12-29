/* Test PURGE preflight ordering and the Redis variant walk launch contract. */
#include "ngx_shim_purge_digest_order.h"

#include "generated_purge_digest_order.inc"

/* the body of an auto-Vary PURGE whose variants were not all invalidated */
#define INCOMPLETE(n) \
    "{\"purged\":" n ",\"l2\":\"incomplete\"," \
    "\"error\":\"purge incomplete\",\"complete\":false}\n"

static int        failures;
static int        l1_lookup_calls;
static int        l1_purge_calls;
static int        l2_del_calls;
static int        marker_stores_at_l2_del;
static int        l2_purge_tag_calls;
static ngx_int_t  l2_purge_tag_result;
static int        marker_present;
static u_char     purged_keys[2][32];
static u_char     deleted_keys[2][32];
static u_char     purged_tag[65];
static size_t     purged_tag_len;
static u_char     marker_blob[NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + 2];
static ngx_http_cache_turbo_node_t marker_node = {
    marker_blob, sizeof(marker_blob)
};

#define CHECK(cond, msg)                                                     \
    do {                                                                     \
        if (!(cond)) {                                                       \
            (void) fprintf(stderr, "FAIL %s:%d: %s\n",                       \
                           __FILE__, __LINE__, (msg));                        \
            failures++;                                                      \
        }                                                                    \
    } while (0)

static ngx_http_cache_turbo_node_t *
test_lookup(ngx_http_cache_turbo_zone_t *z, u_char *key_hash, uint32_t hash)
{
    (void) z;
    (void) key_hash;
    (void) hash;
    l1_lookup_calls++;
    return marker_present ? &marker_node : NULL;
}

static ngx_int_t
test_purge_key(ngx_http_cache_turbo_zone_t *z, u_char *key_hash, uint32_t hash)
{
    (void) z;
    (void) hash;
    if (l1_purge_calls < 2) {
        memcpy(purged_keys[l1_purge_calls], key_hash, 32);
    }
    l1_purge_calls++;
    return 1;
}

static ngx_int_t l2_del_result = NGX_OK;

static ngx_int_t
test_del(ngx_http_cache_turbo_loc_conf_t *clcf, u_char *key_hash)
{
    (void) clcf;
    if (l2_del_calls < 2) {
        memcpy(deleted_keys[l2_del_calls], key_hash, 32);
    }
    l2_del_calls++;
    marker_stores_at_l2_del = ngx_test_marker_store_calls;
    return l2_del_result;
}

/* The confirmed delete of the base key. Counts and records like test_del, so
 * a case sees every L2 delete in order whatever call made it. */
static int        l2_del_cb_calls;
static ngx_int_t  l2_launch_result = NGX_DONE;
static ngx_int_t  l2_answer = NGX_OK;
static void     (*l2_done)(void *data, ngx_int_t rc);
static union {
    void       *align;
    u_char      bytes[128];
} l2_done_data;

static ngx_int_t
test_del_cb(ngx_http_cache_turbo_loc_conf_t *clcf, u_char *key_hash,
    void (*done)(void *data, ngx_int_t rc), size_t done_data_size,
    void **done_data)
{
    (void) test_del(clcf, key_hash);
    l2_del_cb_calls++;
    *done_data = NULL;
    if (l2_launch_result != NGX_DONE) {
        return l2_launch_result;
    }
    if (done_data_size > sizeof(l2_done_data)) {
        return NGX_ERROR;
    }
    memset(&l2_done_data, 0, sizeof(l2_done_data));
    l2_done = done;
    *done_data = &l2_done_data;
    return NGX_DONE;
}

/* The server's answer, from the event loop. The operation frees its memory
 * when the callback returns. */
static void
answer_del(ngx_int_t rc)
{
    void  (*done)(void *data, ngx_int_t rc) = l2_done;

    l2_done = NULL;
    done(&l2_done_data, rc);
    memset(&l2_done_data, 0xA5, sizeof(l2_done_data));
}

/* A whole PURGE: the request, then the answer it parked for. */
static ngx_int_t
run_purge(ngx_http_request_t *r, ngx_http_cache_turbo_loc_conf_t *clcf)
{
    ngx_int_t  rc = ngx_http_cache_turbo_purge_request(r, clcf);

    if (l2_done != NULL) {
        CHECK(rc == NGX_DONE && r->send_calls == 0 && r->finalize_calls == 0
                  && r->count == 1
                  && r->write_event_handler
                         == ngx_http_cache_turbo_parked_handler,
              "PURGE must park without a reply until L2 answers");
        answer_del(l2_answer);
    }
    return rc;
}

static void  *l2_walk_data;

static ngx_int_t
test_purge_tag(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, u_char *name, size_t name_len,
    ngx_http_cache_turbo_redis_members_pt cb, void *data)
{
    (void) clcf;
    l2_walk_data = data;
    CHECK(cb == ngx_http_cache_turbo_tag_purge_complete,
          "variant purge must preserve the completion callback");
    l2_purge_tag_calls++;
    purged_tag_len = name_len;
    if (name_len <= sizeof(purged_tag)) {
        memcpy(purged_tag, name, name_len);
    }
    if (l2_purge_tag_result == NGX_DONE) {
        r->main->count++;
    }
    return l2_purge_tag_result;
}

/* Mirrors the production ngx_http_cache_turbo_redis_tagkey encoding
 * ("<prefix>tag:<name>") so the extracted launch-time sscan_key
 * construction has an observable, checkable result. */
static size_t
test_tagkey(ngx_str_t *prefix, u_char *name, size_t name_len, u_char *buf)
{
    u_char *p = buf;

    memcpy(p, prefix->data, prefix->len);
    p += prefix->len;
    memcpy(p, "tag:", sizeof("tag:") - 1);
    p += sizeof("tag:") - 1;
    memcpy(p, name, name_len);
    p += name_len;

    return (size_t) (p - buf);
}

static void
reset_case(ngx_http_request_t *r, ngx_pool_t *pool,
    ngx_connection_t *connection, ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_cache_turbo_l1_backend_t *l1, ngx_cache_turbo_backend_t *backend,
    ngx_shm_zone_t *shm_zone)
{
    memset(pool, 0, sizeof(*pool));
    memset(r, 0, sizeof(*r));
    memset(connection, 0, sizeof(*connection));
    memset(clcf, 0, sizeof(*clcf));
    clcf->l1 = l1;
    clcf->backend = backend;
    clcf->shm_zone = shm_zone;
    clcf->auto_vary = 1;
    clcf->stale_mult = 4;
    ngx_str_set(&clcf->redis_prefix, "unit:");
    memset(purged_keys, 0, sizeof(purged_keys));
    memset(deleted_keys, 0, sizeof(deleted_keys));
    memset(purged_tag, 0, sizeof(purged_tag));
    memset(ngx_test_marker_store_key, 0, sizeof(ngx_test_marker_store_key));
    memset(marker_blob, 0, sizeof(marker_blob));
    marker_blob[NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE] = 3;
    marker_blob[NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + 1] = 7;
    r->pool = pool;
    r->main = r;
    r->count = 1;
    r->connection = connection;
    connection->data = r;
    l2_del_cb_calls = 0;
    l2_launch_result = NGX_DONE;
    l2_answer = NGX_OK;
    l2_done = NULL;
    l2_walk_data = NULL;
    r->uri.data = (u_char *) "/asset.css";
    r->uri.len = sizeof("/asset.css") - 1;
    ngx_test_digest_call = 0;
    ngx_test_digest_fail_call = 0;
    ngx_test_marker_store_calls = 0;
    ngx_test_marker_store_generation = 0;
    ngx_test_marker_store_guard = 99;
    ngx_test_marker_store_result = NGX_OK;
    ngx_test_warning_calls = 0;
    ngx_test_warning_level = 0;
    ngx_test_warning_format = NULL;
    l1_lookup_calls = 0;
    l1_purge_calls = 0;
    l2_del_calls = 0;
    marker_stores_at_l2_del = -1;
    l2_del_result = NGX_OK;
    l2_purge_tag_calls = 0;
    l2_purge_tag_result = NGX_DONE;
    marker_present = 0;
    purged_tag_len = 0;
}

static void
check_no_mutation(ngx_http_request_t *r, const char *lookup_message)
{
    CHECK(l1_lookup_calls == 0, lookup_message);
    CHECK(l1_purge_calls == 0, "digest failure must not purge any L1 key");
    CHECK(l2_del_calls == 0, "digest failure must not delete any L2 key");
    CHECK(l2_purge_tag_calls == 0,
          "digest failure must not launch variant enumeration");
    CHECK(ngx_test_marker_store_calls == 0,
          "digest failure must not store a new marker generation");
    CHECK(r->send_calls == 0 && r->finalize_calls == 0,
          "digest failure must return 500 before sending a success body");
}

static void
expected_marker(u_char out[32])
{
    ngx_uint_t  i;

    for (i = 0; i < 32; i++) {
        out[i] = (u_char) (i + 1);
    }
}

static void
expected_index(u_char out[65])
{
    static const u_char hex[] = "0123456789abcdef";
    ngx_uint_t          i;

    out[0] = ' ';
    for (i = 0; i < 64; i++) {
        out[i + 1] = hex[i & 0x0f];
    }
}

static void
check_redis_walk_failure(size_t fail_alloc_call, const char *name)
{
    static const char                incomplete[] = INCOMPLETE("1");
    ngx_cache_turbo_l1_backend_t    l1 = { test_lookup, test_purge_key };
    ngx_cache_turbo_backend_t       redis = { test_del, test_purge_tag,
                                               test_tagkey, test_del_cb };
    ngx_http_cache_turbo_zone_t     zone = { 0 };
    ngx_shm_zone_t                  shm_zone = { &zone };
    ngx_http_cache_turbo_loc_conf_t clcf;
    ngx_http_request_t              request;
    ngx_connection_t                connection;
    ngx_pool_t                      pool;
    ngx_int_t                       rc;
    int                             prior_failures = failures;

    reset_case(&request, &pool, &connection, &clcf, &l1, &redis, &shm_zone);
    pool.fail_alloc_call = fail_alloc_call;
    if (fail_alloc_call == 0) {
        l2_purge_tag_result = NGX_ERROR;
    }

    rc = run_purge(&request, &clcf);

    CHECK(l1_purge_calls == 2 && l2_del_calls == 2,
          "walk setup failure must follow the base and marker deletes");
    CHECK(l2_purge_tag_calls == (fail_alloc_call == 0),
          "a setup allocation failure must stop before the walk launch");
    CHECK(fail_alloc_call == 0 || pool.alloc_calls >= fail_alloc_call,
          "the targeted allocation must be reached");
    CHECK(rc == NGX_DONE && request.send_calls == 1
              && request.finalize_calls == 1 && request.finalized_rc == NGX_OK,
          "an incomplete purge must send and finalize once in precontent");
    CHECK(request.sent_status == NGX_HTTP_INTERNAL_SERVER_ERROR,
          "failed variant walk setup must answer HTTP 500");
    CHECK(request.sent_body.len == sizeof(incomplete) - 1
              && memcmp(request.sent_body.data, incomplete,
                        sizeof(incomplete) - 1) == 0,
          "failed variant walk setup must report L2 invalidation incomplete");
    CHECK(request.count == 1 && request.write_event_handler == NULL,
          "a walk that never launched must leave the request unparked");
    if (failures != prior_failures) {
        (void) fprintf(stderr, "Redis variant walk failure case: %s\n", name);
    }
}

static void
check_redis_walk_allocations(void)
{
    /* The request context, the purge state and the cleanup record come before
     * the three walk allocations. */
    check_redis_walk_failure(4, "walk context allocation");
    check_redis_walk_failure(5, "tag buffer allocation");
    check_redis_walk_failure(6, "SSCAN key allocation");
}

static void
test_L1_marker_store_outcome(ngx_int_t store_result, ngx_uint_t status,
    const char *body)
{
    ngx_cache_turbo_l1_backend_t    l1 = { test_lookup, test_purge_key };
    ngx_cache_turbo_backend_t       memcached = { test_del, NULL, NULL,
                                                   test_del_cb };
    ngx_http_cache_turbo_zone_t     zone = { 0 };
    ngx_shm_zone_t                  shm_zone = { &zone };
    ngx_http_cache_turbo_loc_conf_t clcf;
    ngx_http_request_t              request;
    ngx_connection_t                connection;
    ngx_pool_t                      pool;
    ngx_int_t                       rc;
    size_t                          body_len = strlen(body);

    reset_case(&request, &pool, &connection, &clcf, &l1, &memcached, &shm_zone);
    marker_present = 1;
    ngx_test_marker_store_result = store_result;

    rc = run_purge(&request, &clcf);

    CHECK(l1_purge_calls == 1 && l2_del_calls == 1 && l1_lookup_calls == 1
              && marker_stores_at_l2_del == 0,
          "warm Memcached PURGE must delete the base before updating the marker");
    CHECK(ngx_test_marker_store_calls == 1
              && ngx_test_marker_store_generation == 8,
          "warm Memcached PURGE must attempt the next generation exactly once");
    CHECK(ngx_test_marker_store_guard == 0,
          "warm Memcached PURGE marker write must be unguarded");
    CHECK(rc == NGX_DONE && request.send_calls == 1
              && request.finalize_calls == 1 && request.finalized_rc == NGX_OK
              && request.count == 1 && request.write_event_handler == NULL,
          "warm Memcached PURGE must send and finalize once without parking");
    CHECK(request.sent_status == status && request.sent_body.len == body_len
              && memcmp(request.sent_body.data, body, body_len) == 0,
          store_result == NGX_DECLINED
              ? "failed generation SET must report HTTP 500 and l2 incomplete"
              : "launched generation SET must preserve the HTTP 200 purge count");
}

typedef struct {
    const char  *name;
    ngx_int_t    launch;        /* what del_cb returns */
    ngx_int_t    answer;        /* what the server says, for NGX_DONE */
    ngx_uint_t   auto_vary;
    ngx_int_t    walk;          /* what purge_tag returns */
    ngx_uint_t   status;        /* 0: parked on the walk, no reply yet */
    const char  *body;
    ngx_uint_t   base_failed;
    int          errors;        /* lines at NGX_LOG_ERR */
} l2_case_t;

#define NOT_SENT  \
    "{\"error\":\"l2 delete not sent\",\"complete\":false}\n"
#define FAILED    \
    "{\"error\":\"l2 delete failed\",\"complete\":false}\n"

/* The reply follows what L2 said about the base delete, and the variants are
 * purged whatever it said. */
static void
check_l2_answers(void)
{
    static const l2_case_t  cases[] = {
        { "confirmed", NGX_DONE, NGX_OK, 0, NGX_DONE, 200,
          "{\"purged\":1}\n", 0, 0 },
        { "L2 off", NGX_OK, NGX_OK, 0, NGX_DONE, 200,
          "{\"purged\":1}\n", 0, 0 },
        { "not sent", NGX_ERROR, NGX_OK, 0, NGX_DONE, 503, NOT_SENT, 0, 1 },
        { "refused", NGX_DONE, NGX_ERROR, 0, NGX_DONE, 503, FAILED, 0, 1 },
        { "confirmed, walk parks", NGX_DONE, NGX_OK, 1, NGX_DONE, 0, NULL,
          0, 0 },
        { "not sent, walk parks", NGX_ERROR, NGX_OK, 1, NGX_DONE, 0, NULL,
          1, 1 },
        { "refused, walk parks", NGX_DONE, NGX_ERROR, 1, NGX_DONE, 0, NULL,
          1, 1 },
        { "not sent, no walk", NGX_ERROR, NGX_OK, 1, NGX_ERROR, 503, NOT_SENT,
          0, 1 },
        { "refused, no walk", NGX_DONE, NGX_ERROR, 1, NGX_ERROR, 500,
          INCOMPLETE("1"), 0, 1 },
    };
    ngx_cache_turbo_l1_backend_t      l1 = { test_lookup, test_purge_key };
    ngx_cache_turbo_backend_t         redis = { test_del, test_purge_tag,
                                                 test_tagkey, test_del_cb };
    ngx_cache_turbo_backend_t         memcached = { test_del, NULL, NULL,
                                                     test_del_cb };
    ngx_http_cache_turbo_zone_t       zone = { 0 };
    ngx_shm_zone_t                    shm_zone = { &zone };
    ngx_http_cache_turbo_loc_conf_t   clcf;
    ngx_http_request_t                request;
    ngx_connection_t                  connection;
    ngx_pool_t                        pool;
    ngx_http_cache_turbo_tagpurge_t  *tp;
    const l2_case_t                  *t;
    ngx_int_t                         rc;
    size_t                            i;
    int                               before;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        t = &cases[i];
        before = failures;
        reset_case(&request, &pool, &connection, &clcf, &l1, &redis,
                   &shm_zone);
        clcf.auto_vary = t->auto_vary;
        l2_launch_result = t->launch;
        l2_answer = t->answer;
        l2_purge_tag_result = t->walk;

        rc = run_purge(&request, &clcf);

        CHECK(rc == NGX_DONE && request.count == 1,
              "PURGE must end the phase and leave one reference");
        CHECK(l2_del_cb_calls == 1 && deleted_keys[0][0] == 0x80
                  && memcmp(deleted_keys[0], purged_keys[0], 32) == 0,
              "the base delete must be the one that waits for its answer");
        CHECK(l2_purge_tag_calls == (int) t->auto_vary,
              "the variant walk must not depend on the base delete");
        CHECK(ngx_test_warning_calls == t->errors
                  && (t->errors == 0
                      || ngx_test_warning_level == NGX_LOG_ERR),
              "a failed L2 delete must be logged once, as an error");
        if (t->status == 0) {
            tp = l2_walk_data;
            CHECK(request.send_calls == 0 && request.finalize_calls == 0
                      && request.write_event_handler
                             == ngx_http_cache_turbo_parked_handler,
                  "a parked walk must own the reply");
            CHECK(tp != NULL && tp->base_failed == t->base_failed,
                  "the walk must know whether the base delete failed");
        } else {
            CHECK(request.send_calls == 1 && request.finalize_calls == 1
                      && request.finalized_rc == NGX_OK
                      && request.sent_status == t->status,
                  "the reply must be sent once with the status of the delete");
            CHECK(request.sent_body.len == strlen(t->body)
                      && memcmp(request.sent_body.data, t->body,
                                request.sent_body.len) == 0,
                  "the body must name what happened to the delete");
            CHECK(request.posted_calls == (t->launch == NGX_DONE),
                  "a late reply must run the posted requests, once");
            CHECK(pool.cleanup == NULL || pool.cleanup->handler == NULL,
                  "an answered delete must leave no cleanup armed");
        }
        if (failures != before) {
            (void) fprintf(stderr, "L2 answer case: %s\n", t->name);
        }
    }

    /* A failed base delete still moves the Memcached generation on. */
    reset_case(&request, &pool, &connection, &clcf, &l1, &memcached,
               &shm_zone);
    marker_present = 1;
    l2_answer = NGX_ERROR;
    (void) run_purge(&request, &clcf);
    CHECK(request.sent_status == NGX_HTTP_SERVICE_UNAVAILABLE
              && ngx_test_marker_store_calls == 1
              && ngx_test_marker_store_generation == 8,
          "a refused Memcached delete must answer 503 and orphan the variants");

    /* The client left while the delete was in flight: its pool ran the
     * cleanup, and the answer must not touch the request. */
    reset_case(&request, &pool, &connection, &clcf, &l1, &redis, &shm_zone);
    rc = ngx_http_cache_turbo_purge_request(&request, &clcf);
    CHECK(rc == NGX_DONE && pool.cleanup != NULL
              && pool.cleanup->handler != NULL,
          "a parked PURGE must arm its cleanup");
    pool.cleanup->handler(pool.cleanup->data);
    memset(&request, 0xA5, sizeof(request));
    memset(&pool, 0xA5, sizeof(pool));
    answer_del(NGX_OK);
    CHECK(request.send_calls == (ngx_uint_t) 0xA5A5A5A5A5A5A5A5
              && l2_purge_tag_calls == 0,
          "an answer after the client left must do nothing");

    /* No memory for the cleanup record: the delete must not be launched. */
    reset_case(&request, &pool, &connection, &clcf, &l1, &redis, &shm_zone);
    clcf.auto_vary = 0;
    pool.fail_alloc_call = 3;
    (void) run_purge(&request, &clcf);
    CHECK(l2_del_calls == 0
              && request.sent_status == NGX_HTTP_SERVICE_UNAVAILABLE
              && request.finalize_calls == 1,
          "a delete that cannot be tracked must not be sent");

    /* No memory for the purge state: neither tier is touched. */
    reset_case(&request, &pool, &connection, &clcf, &l1, &redis, &shm_zone);
    pool.fail_alloc_call = 2;
    rc = ngx_http_cache_turbo_purge_request(&request, &clcf);
    CHECK(rc == NGX_HTTP_INTERNAL_SERVER_ERROR && l1_purge_calls == 0
              && l2_del_calls == 0,
          "PURGE without its state must stop before either tier");
}

/* The reply that ends a variant walk: a failed base delete makes it partial
 * although the walk itself was complete. */
static void
test_walk_terminal_base_failed(void)
{
    ngx_http_cache_turbo_redis_walk_t  walk = { NGX_OK, 1 };
    ngx_http_cache_turbo_tagpurge_t    tp;
    ngx_http_request_t                 request;
    ngx_pool_t                         pool;
    ngx_uint_t                         base_failed;

    for (base_failed = 0; base_failed < 2; base_failed++) {
        const char  *want = base_failed
                            ? "{\"purged\":3,\"l2\":\"incomplete\","
                              "\"error\":\"purge incomplete\","
                              "\"complete\":false}\n"
                            : "{\"purged\":3}\n";

        memset(&request, 0, sizeof(request));
        memset(&pool, 0, sizeof(pool));
        memset(&tp, 0, sizeof(tp));
        request.pool = &pool;
        tp.purged = 3;
        tp.base_failed = base_failed;
        tp.is_auto_vary = 1;

        (void) ngx_http_cache_turbo_tag_purge_terminal(&request, &tp, &walk);
        CHECK(request.send_calls == 1
                  && request.sent_status
                     == (base_failed ? NGX_HTTP_INTERNAL_SERVER_ERROR
                                     : NGX_HTTP_OK)
                  && request.sent_body.len == strlen(want)
                  && memcmp(request.sent_body.data, want, strlen(want)) == 0,
              "a complete walk answers 200, or 500 l2:incomplete when the "
              "base delete failed");
    }
}

/* An initial SSCAN command error has no pages. Exercise the real base-delete
 * acknowledgement and auto-Vary launch before feeding its terminal reply.
 * NULL also covers transport loss, which must keep the same response shape. */
static void
test_walk_initial_failure(void)
{
    ngx_cache_turbo_l1_backend_t      l1 = { test_lookup, test_purge_key };
    ngx_cache_turbo_backend_t         redis = { test_del, test_purge_tag,
                                                 test_tagkey, test_del_cb };
    ngx_http_cache_turbo_zone_t       zone = { 0 };
    ngx_shm_zone_t                    shm_zone = { &zone };
    ngx_http_cache_turbo_loc_conf_t   clcf;
    ngx_http_request_t                request;
    ngx_connection_t                  connection;
    ngx_pool_t                        pool;
    ngx_http_cache_turbo_tagpurge_t   *tp;
    ngx_http_cache_turbo_redis_walk_t  walk = { NGX_ERROR, 0 };
    ngx_uint_t                        base_failed, transport;
    const char                       *want = INCOMPLETE("1");

    for (base_failed = 0; base_failed < 2; base_failed++) {
        for (transport = 0; transport < 2; transport++) {
            reset_case(&request, &pool, &connection, &clcf, &l1, &redis,
                       &shm_zone);
            l2_answer = base_failed ? NGX_ERROR : NGX_OK;
            (void) run_purge(&request, &clcf);
            tp = l2_walk_data;
            CHECK(tp != NULL && tp->base_failed == base_failed
                      && tp->is_auto_vary && l2_del_cb_calls == 1
                      && l2_purge_tag_calls == 1 && request.send_calls == 0,
                  "initial walk failure must follow the base acknowledgement");
            if (tp == NULL) {
                continue;
            }
            (void) ngx_http_cache_turbo_tag_purge_terminal(&request, tp,
                                                        transport ? NULL : &walk);
            CHECK(request.send_calls == 1
                      && request.sent_status == NGX_HTTP_INTERNAL_SERVER_ERROR
                      && request.sent_body.len == strlen(want)
                      && memcmp(request.sent_body.data, want, strlen(want)) == 0,
                  "initial auto-Vary walk failure must answer 500 incomplete "
                  "even when the base delete failed");
        }
    }
}

int
main(void)
{
    ngx_cache_turbo_l1_backend_t    l1 = { test_lookup, test_purge_key };
    ngx_cache_turbo_backend_t       redis = { test_del, test_purge_tag,
                                               test_tagkey, test_del_cb };
    ngx_cache_turbo_backend_t       memcached = { test_del, NULL, NULL,
                                                   test_del_cb };
    ngx_http_cache_turbo_zone_t     zone;
    ngx_shm_zone_t                  shm_zone = { &zone };
    ngx_http_cache_turbo_loc_conf_t clcf;
    ngx_http_request_t              request;
    ngx_connection_t                connection;
    ngx_pool_t                      pool;
    void                           *aligned_ptr;
    ngx_int_t                       rc;
    u_char                          marker[32], index[65];

    memset(&zone, 0, sizeof(zone));
    expected_marker(marker);
    expected_index(index);

    /* Faithfulness guard: ngx_pcalloc() uses nginx's aligned ngx_palloc(),
     * while byte buffers may use unaligned ngx_pnalloc().  Beginning at an
     * odd offset makes a collapsed implementation fail deterministically. */
    memset(&pool, 0, sizeof(pool));
    pool.used = 1;
    aligned_ptr = ngx_pcalloc(&pool, sizeof(ngx_http_cache_turbo_ctx_t));
    CHECK(aligned_ptr != NULL,
          "shim alignment fixture must fit in the test pool");
    CHECK(aligned_ptr != NULL
              && (uintptr_t) aligned_ptr % sizeof(uintptr_t) == 0,
          "shim struct allocations must preserve nginx pool alignment");

    reset_case(&request, &pool, &connection, &clcf, &l1, &redis, &shm_zone);
    ngx_test_digest_fail_call = 1;
    rc = run_purge(&request, &clcf);
    CHECK(rc == NGX_HTTP_INTERNAL_SERVER_ERROR,
          "marker digest failure must return HTTP 500");
    CHECK(ngx_test_digest_call == 1,
          "marker digest failure must stop before index derivation");
    check_no_mutation(&request,
                      "marker digest failure must not enter auto-Vary lookup");

    reset_case(&request, &pool, &connection, &clcf, &l1, &redis, &shm_zone);
    ngx_test_digest_fail_call = 2;
    rc = run_purge(&request, &clcf);
    CHECK(rc == NGX_HTTP_INTERNAL_SERVER_ERROR,
          "variant-index digest failure must return HTTP 500");
    CHECK(ngx_test_digest_call == 2,
          "variant-index fault must occur after marker preflight");
    check_no_mutation(&request,
                      "index digest failure must not enter auto-Vary lookup");

    reset_case(&request, &pool, &connection, &clcf, &l1, &redis, &shm_zone);
    rc = run_purge(&request, &clcf);
    CHECK(rc == NGX_DONE, "successful Redis variant purge must park");
    CHECK(ngx_test_digest_call == 2,
          "Redis purge must derive marker and index exactly once before mutation");
    CHECK(l1_lookup_calls == 1 && l1_purge_calls == 2,
          "Redis purge must delete the base and marker from L1");
    CHECK(l2_del_calls == 2 && l2_purge_tag_calls == 1,
          "Redis purge must delete base/marker and enumerate variants in L2");
    CHECK(memcmp(purged_keys[1], marker, 32) == 0
              && memcmp(deleted_keys[1], marker, 32) == 0,
          "successful marker-key bytes must reach both tiers unchanged");
    CHECK(purged_tag_len == 65 && memcmp(purged_tag, index, 65) == 0,
          "successful variant-index bytes must reach purge_tag unchanged");
    CHECK(request.count == 1,
          "parked precontent purge must preserve request-count balancing");
    CHECK(request.write_event_handler == ngx_http_cache_turbo_parked_handler,
          "parked precontent purge must ignore client events while parked");
    CHECK(request.send_calls == 0 && request.finalize_calls == 0,
          "the parked walk must own the response and finalization");

    check_redis_walk_allocations();
    check_redis_walk_failure(0, "SSCAN launch");

    reset_case(&request, &pool, &connection, &clcf, &l1, &memcached, &shm_zone);
    rc = run_purge(&request, &clcf);
    CHECK(rc == NGX_DONE && request.sent_status == NGX_HTTP_INTERNAL_SERVER_ERROR,
          "Memcached PURGE without a local marker must report incomplete");
    CHECK(request.send_calls == 1 && request.finalize_calls == 1
              && request.count == 1 && request.write_event_handler == NULL,
          "cold Memcached PURGE must finish once without parking");
    CHECK(l1_purge_calls == 1 && l2_del_calls == 1 && l1_lookup_calls == 1
              && ngx_test_marker_store_calls == 0,
          "cold Memcached PURGE must delete the base without guessing a generation");

    reset_case(&request, &pool, &connection, &clcf, &l1, NULL, &shm_zone);
    rc = run_purge(&request, &clcf);
    CHECK(rc == NGX_DONE && request.sent_status == NGX_HTTP_OK,
          "L1-only PURGE without a marker must still succeed");
    CHECK(l1_purge_calls == 1 && l1_lookup_calls == 1
              && ngx_test_marker_store_calls == 0,
          "L1-only PURGE with no marker must delete only the base");

    reset_case(&request, &pool, &connection, &clcf, &l1, NULL, &shm_zone);
    marker_present = 1;
    rc = run_purge(&request, &clcf);
    CHECK(rc == NGX_DONE, "successful L1-only purge must send synchronously");
    CHECK(ngx_test_digest_call == 1,
          "L1-only purge must not re-digest inside marker_store");
    CHECK(l1_purge_calls == 1 && l1_lookup_calls == 1,
          "L1-only purge must delete the base and inspect the marker once");
    CHECK(ngx_test_marker_store_calls == 1,
          "L1-only purge must bump the marker generation once");
    CHECK(ngx_test_marker_store_guard == 0,
          "PURGE must never be refused by the generation guard");
    CHECK(memcmp(ngx_test_marker_store_key, marker, 32) == 0,
          "preflighted marker bytes must reach marker_store unchanged");
    CHECK(request.send_calls == 1 && request.sent_status == NGX_HTTP_OK,
          "successful L1-only purge must retain its HTTP 200 response");

    reset_case(&request, &pool, &connection, &clcf, &l1, NULL, &shm_zone);
    marker_present = 1;
    ngx_test_marker_store_result = NGX_ERROR;
    rc = run_purge(&request, &clcf);
    CHECK(rc == NGX_DONE && request.finalize_calls == 1
              && request.finalized_rc == NGX_HTTP_INTERNAL_SERVER_ERROR,
          "post-delete marker-store failure must end in HTTP 500");
    CHECK(l1_purge_calls == 1 && l1_lookup_calls == 1,
          "marker-store failure occurs only after the base was purged");
    CHECK(ngx_test_marker_store_calls == 1,
          "marker-store failure fixture must exercise the generation bump");
    CHECK(request.send_calls == 0,
          "partial purge failure must not publish a success body");
    CHECK(ngx_test_warning_calls == 1
              && ngx_test_warning_level == NGX_LOG_WARN,
          "partial purge failure must emit exactly one warning");
    CHECK(ngx_test_warning_format != NULL
              && strstr(ngx_test_warning_format, "partially completed") != NULL
              && strstr(ngx_test_warning_format,
                        "variants may remain resolvable") != NULL,
          "partial purge warning must name resolvable variant residue");

    test_L1_marker_store_outcome(NGX_DECLINED, NGX_HTTP_INTERNAL_SERVER_ERROR,
                                 INCOMPLETE("1"));
    test_L1_marker_store_outcome(NGX_OK, NGX_HTTP_OK, "{\"purged\":2}\n");

    check_l2_answers();
    test_walk_terminal_base_failed();
    test_walk_initial_failure();

    /* Appended-case control: reset_case() must restore the configured backend
     * after the L1-only fixture above instead of leaking that case's mode. */
    reset_case(&request, &pool, &connection, &clcf, &l1, &redis, &shm_zone);
    CHECK(clcf.backend == &redis,
          "case reset must reseed the configured L2 backend");

    (void) fprintf(stderr, "PURGE digest ordering: %d failures\n", failures);
    return failures ? 1 : 0;
}
