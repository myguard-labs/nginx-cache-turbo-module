/* Exact contracts for real admin and L2 terminal-error compositions. */
#include "ngx_shim_error_helpers.h"

#include <stdio.h>
#include <string.h>

#include "generated_error_helpers.inc"

ngx_uint_t  ngx_test_log_calls;
ngx_int_t   ngx_test_log_level;
ngx_uint_t  ngx_test_log_errno;
void       *ngx_test_log;
const char *ngx_test_log_format;
ngx_uint_t  ngx_test_send_json_calls;
ngx_http_request_t *ngx_test_send_json_request;
ngx_uint_t  ngx_test_send_json_status;
ngx_str_t   ngx_test_send_json_body;
ngx_int_t   ngx_test_send_json_result;
ngx_uint_t  ngx_test_mc_arm_calls;
ngx_addr_t *ngx_test_mc_arm_addr;
ngx_msec_t  ngx_test_mc_arm_delay;
ngx_uint_t  ngx_test_mc_clear_calls;
ngx_uint_t  ngx_test_mc_done_calls;
ngx_http_cache_turbo_mc_op_t *ngx_test_mc_done_op;
ngx_uint_t  ngx_test_redis_arm_calls;
ngx_addr_t *ngx_test_redis_arm_addr;
ngx_msec_t  ngx_test_redis_arm_delay;
ngx_uint_t  ngx_test_redis_clear_calls;
ngx_uint_t  ngx_test_redis_done_calls;
ngx_http_cache_turbo_redis_op_t *ngx_test_redis_done_op;
ngx_uint_t  ngx_test_phase_calls;
ngx_uint_t  ngx_test_unpark_calls;
char        ngx_test_resume_seq[16];
ngx_uint_t  ngx_test_resume_seq_len;
ngx_uint_t  ngx_test_posted_calls;
ngx_uint_t  ngx_test_finalize_calls;
ngx_http_request_t *ngx_test_finalize_request;
ngx_int_t   ngx_test_finalize_rc;
ngx_int_t   ngx_test_handle_write_result;
ngx_int_t   ngx_test_handle_read_result;
ngx_uint_t  ngx_test_add_timer_calls;
ngx_uint_t  ngx_test_del_timer_calls;
ngx_int_t   ngx_test_redis_frame_result;
ngx_int_t   ngx_test_redis_fill_result;
ngx_int_t   ngx_test_del_event_result;
ngx_uint_t  ngx_test_add_event_calls;
ngx_int_t   ngx_test_add_event_result;
const char *ngx_test_redis_parse_cursor;
ngx_str_t  *ngx_test_redis_parse_members;
ngx_uint_t  ngx_test_redis_parse_nmembers;
ngx_int_t   ngx_test_redis_frame_scan_result;
size_t      ngx_test_redis_frame_scan_next;
ngx_int_t   ngx_test_redis_parse_array_result;
ngx_uint_t  ngx_test_redis_parse_array_calls;
ngx_uint_t  ngx_test_members_calls;
ngx_str_t  *ngx_test_members;
ngx_uint_t  ngx_test_nmembers;
const ngx_http_cache_turbo_redis_walk_t *ngx_test_walk;
static ngx_http_cache_turbo_redis_walk_t ngx_test_walk_copy;
ngx_int_t   ngx_test_members_result;

static const u_char *test_recv_data;
static size_t        test_recv_len;
static ssize_t       test_recv_result;
static int           failures;

#define CHECK(cond, msg)                                                     \
    do {                                                                     \
        if (!(cond)) {                                                       \
            (void) fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__,  \
                           msg);                                             \
            failures++;                                                      \
        }                                                                    \
    } while (0)

static ssize_t
send_error(ngx_connection_t *c, u_char *buf, size_t size)
{
    (void) c;
    (void) buf;
    (void) size;
    return NGX_ERROR;
}

static ssize_t
scripted_recv(ngx_connection_t *c, u_char *buf, size_t size)
{
    (void) c;

    if (test_recv_result > 0) {
        CHECK((size_t) test_recv_result <= size,
              "scripted recv fixture must fit the production buffer");
        CHECK((size_t) test_recv_result <= test_recv_len,
              "scripted recv result must not exceed fixture bytes");
        memcpy(buf, test_recv_data, (size_t) test_recv_result);
    }
    return test_recv_result;
}

/* A peer that sends the fixture once and then keeps the connection open:
 * every later recv() reports NGX_AGAIN. */
static ssize_t
scripted_recv_once(ngx_connection_t *c, u_char *buf, size_t size)
{
    ssize_t  n;

    n = scripted_recv(c, buf, size);
    test_recv_result = NGX_AGAIN;
    return n;
}

static ngx_int_t
members_callback(ngx_http_request_t *r, void *data, ngx_str_t *members,
    ngx_uint_t nmembers, const ngx_http_cache_turbo_redis_walk_t *walk)
{
    (void) r;
    CHECK(data == (void *) (uintptr_t) 0x51,
          "walk completion must preserve callback data");
    ngx_test_members_calls++;
    ngx_test_members = members;
    ngx_test_nmembers = nmembers;
    if (walk != NULL) {
        ngx_test_walk_copy = *walk;
        ngx_test_walk = &ngx_test_walk_copy;
    } else {
        ngx_test_walk = NULL;
    }
    return ngx_test_members_result;
}

static void
reset_observations(void)
{
    ngx_test_log_calls = 0;
    ngx_test_log_level = 0;
    ngx_test_log_errno = 99;
    ngx_test_log = NULL;
    ngx_test_log_format = NULL;
    ngx_test_send_json_calls = 0;
    ngx_test_send_json_request = NULL;
    ngx_test_send_json_status = 0;
    ngx_test_send_json_body.len = 0;
    ngx_test_send_json_body.data = NULL;
    ngx_test_send_json_result = NGX_DONE;
    ngx_test_mc_arm_calls = 0;
    ngx_test_mc_arm_addr = NULL;
    ngx_test_mc_arm_delay = 0;
    ngx_test_mc_clear_calls = 0;
    ngx_test_mc_done_calls = 0;
    ngx_test_mc_done_op = NULL;
    ngx_test_l2_store_failed_calls = 0;
    ngx_test_l2_store_failed_reason = 0;
    ngx_test_reach_calls = 0;
    ngx_test_reach_backend = 99;
    ngx_test_reach_reason = 99;
    ngx_test_reach_proven = 99;
    ngx_test_reach_slot = NULL;
    ngx_test_del_event_result = NGX_OK;
    ngx_test_add_event_calls = 0;
    ngx_test_add_event_result = NGX_OK;
    ngx_test_rotation_ok = 0;
    ngx_test_rotation_calls = 0;
    ngx_test_redis_parse_cursor = NULL;
    ngx_test_redis_parse_members = NULL;
    ngx_test_redis_parse_nmembers = 0;
    ngx_test_redis_arm_calls = 0;
    ngx_test_redis_arm_addr = NULL;
    ngx_test_redis_arm_delay = 0;
    ngx_test_redis_clear_calls = 0;
    ngx_test_redis_done_calls = 0;
    ngx_test_redis_done_timer_set = 0;
    ngx_test_redis_done_active = 0;
    ngx_test_redis_done_op = NULL;
    ngx_test_pnalloc_fails = 0;
    ngx_test_pnalloc_fail_at = 0;
    ngx_test_pnalloc_used = 0;
    ngx_test_temp_buf_calls = 0;
    ngx_test_cleanup_add_fails = 0;
    ngx_test_cleanup_count = 0;
    ngx_test_op_create_fails = 0;
    ngx_test_launch_calls = 0;
    ngx_test_launch_result = NGX_OK;
    ngx_test_launch_reason = 0;
    ngx_test_encode_fails = 0;
    ngx_test_mc_op_create_fails = 0;
    ngx_test_temp_buf_fails = 0;
    ngx_test_mc_connect_result = NGX_OK;
    ngx_test_mc_connect_reason = 0;
    ngx_test_mc_connect_calls = 0;
    ngx_test_destroy_pool_calls = 0;
    ngx_test_last_destroyed_pool = NULL;
    ngx_test_phase_calls = 0;
    ngx_test_unpark_calls = 0;
    ngx_test_resume_seq[0] = '\0';
    ngx_test_resume_seq_len = 0;
    ngx_test_posted_calls = 0;
    ngx_test_finalize_calls = 0;
    ngx_test_finalize_request = NULL;
    ngx_test_finalize_rc = 99;
    ngx_test_handle_write_result = NGX_OK;
    ngx_test_handle_read_result = NGX_OK;
    ngx_test_add_timer_calls = 0;
    ngx_test_del_timer_calls = 0;
    ngx_test_redis_frame_result = NGX_OK;
    ngx_test_redis_fill_result = NGX_ERROR;
    ngx_test_redis_frame_scan_result = NGX_ERROR;
    ngx_test_redis_frame_scan_next = 0;
    ngx_test_redis_parse_array_result = NGX_ERROR;
    ngx_test_redis_parse_array_calls = 0;
    ngx_test_members_calls = 0;
    ngx_test_members = (ngx_str_t *) (uintptr_t) 1;
    ngx_test_nmembers = 99;
    ngx_test_walk = (const ngx_http_cache_turbo_redis_walk_t *) (uintptr_t) 1;
    ngx_test_members_result = 418;
    test_recv_data = NULL;
    test_recv_len = 0;
    test_recv_result = NGX_ERROR;
}

static void
init_request(ngx_http_request_t *r, ngx_connection_t *c, ngx_pool_t *pool,
    ngx_event_t *read, ngx_event_t *write)
{
    memset(r, 0, sizeof(*r));
    memset(c, 0, sizeof(*c));
    memset(pool, 0, sizeof(*pool));
    memset(read, 0, sizeof(*read));
    memset(write, 0, sizeof(*write));
    c->read = read;
    c->write = write;
    read->data = c;
    write->data = c;
    r->connection = c;
    r->pool = pool;
    /* A non-subrequest is its own main, and nginx starts it at one reference
     * (the connection's). A walk that parks takes it to two. */
    r->main = r;
    r->count = 1;
}

static void
test_warm_prerequisite_error(void)
{
    static const char body[] =
        "{\"error\":\"warm url_file: nginx must be built with --with-threads "
        "and have an available/default thread pool\",\"complete\":false}\n";
    static const char log_format[] =
        "cache_turbo: warm url_file requires nginx built with --with-threads "
        "and an available/default thread pool";
    ngx_connection_t   connection;
    ngx_http_request_t request;
    ngx_int_t          rc;
    int                log_token;

    memset(&connection, 0, sizeof(connection));
    memset(&request, 0, sizeof(request));
    connection.log = &log_token;
    request.connection = &connection;
    reset_observations();

    rc = ngx_http_cache_turbo_warm_file_prereq_error(&request);
    CHECK(rc == NGX_DONE,
          "warm prerequisite helper must propagate the JSON callback result");
    CHECK(ngx_test_send_json_calls == 1
              && ngx_test_send_json_request == &request,
          "warm prerequisite error must send exactly one response");
    CHECK(ngx_test_send_json_status == NGX_HTTP_INTERNAL_SERVER_ERROR,
          "warm prerequisite response must use HTTP 500");
    CHECK(ngx_test_send_json_body.len == sizeof(body) - 1
              && memcmp(ngx_test_send_json_body.data, body,
                        sizeof(body) - 1) == 0,
          "warm prerequisite response body must retain its exact JSON contract");
    CHECK(ngx_test_log_calls == 1 && ngx_test_log_level == NGX_LOG_ERR
              && ngx_test_log_errno == 0 && ngx_test_log == &log_token,
          "warm prerequisite failure must emit one request-scoped error log");
    CHECK(ngx_test_log_format != NULL
              && strcmp(ngx_test_log_format, log_format) == 0,
          "warm prerequisite error log must retain its exact operator message");
    reset_observations();
}

static void
test_warm_schedule_error(void)
{
    static const char body[] =
        "{\"error\":\"warm url_file: thread-pool task could not be "
        "scheduled\",\"complete\":false}\n";
    static const char log_format[] =
        "cache_turbo: warm url_file thread-pool task could not be scheduled";
    ngx_connection_t   connection;
    ngx_http_request_t request;
    ngx_int_t          rc;
    int                log_token;

    memset(&connection, 0, sizeof(connection));
    memset(&request, 0, sizeof(request));
    connection.log = &log_token;
    request.connection = &connection;
    reset_observations();

    rc = ngx_http_cache_turbo_warm_file_schedule_error(&request);
    CHECK(rc == NGX_DONE,
          "warm schedule helper must propagate the JSON callback result");
    CHECK(ngx_test_send_json_calls == 1
              && ngx_test_send_json_request == &request
              && ngx_test_send_json_status == NGX_HTTP_INTERNAL_SERVER_ERROR,
          "warm schedule failure must send exactly one HTTP 500 response");
    CHECK(ngx_test_send_json_body.len == sizeof(body) - 1
              && memcmp(ngx_test_send_json_body.data, body,
                        sizeof(body) - 1) == 0,
          "warm schedule failure must not masquerade as a prerequisite error");
    CHECK(ngx_test_log_calls == 1 && ngx_test_log_level == NGX_LOG_ERR
              && ngx_test_log_errno == 0 && ngx_test_log == &log_token,
          "warm schedule failure must emit one request-scoped error log");
    CHECK(ngx_test_log_format != NULL
              && strcmp(ngx_test_log_format, log_format) == 0,
          "warm schedule error log must retain its exact operator message");
    reset_observations();
}

static void
test_warm_disabled_error(void)
{
    static const char body[] =
        "{\"error\":\"warm url_file: disabled (cache_turbo_warm_dir not "
        "set)\",\"complete\":false}\n";
    static const char log_format[] =
        "cache_turbo: warm url_file refused: cache_turbo_warm_dir is not set";
    ngx_connection_t   connection;
    ngx_http_request_t request;
    ngx_int_t          rc;
    int                log_token;

    memset(&connection, 0, sizeof(connection));
    memset(&request, 0, sizeof(request));
    connection.log = &log_token;
    request.connection = &connection;
    reset_observations();

    rc = ngx_http_cache_turbo_warm_file_disabled_error(&request);
    CHECK(rc == NGX_DONE,
          "warm disabled helper must propagate the JSON callback result");
    CHECK(ngx_test_send_json_calls == 1
              && ngx_test_send_json_request == &request,
          "warm url_file without cache_turbo_warm_dir must send one response");
    CHECK(ngx_test_send_json_status == NGX_HTTP_FORBIDDEN,
          "warm url_file without cache_turbo_warm_dir must use HTTP 403");
    CHECK(ngx_test_send_json_body.len == sizeof(body) - 1
              && memcmp(ngx_test_send_json_body.data, body,
                        sizeof(body) - 1) == 0,
          "warm disabled response body must retain its exact JSON contract");
    CHECK(ngx_test_log_calls == 1 && ngx_test_log_level == NGX_LOG_ERR
              && ngx_test_log_errno == 0 && ngx_test_log == &log_token,
          "warm disabled refusal must emit one request-scoped error log");
    CHECK(ngx_test_log_format != NULL
              && strcmp(ngx_test_log_format, log_format) == 0,
          "warm disabled error log must retain its exact operator message");
    reset_observations();
}

static void
init_mc_get(ngx_http_cache_turbo_mc_op_t *op,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_ctx_t *ctx,
    ngx_http_request_t *r)
{
    memset(op, 0, sizeof(*op));
    memset(clcf, 0, sizeof(*clcf));
    memset(ctx, 0, sizeof(*ctx));
    clcf->redis_connect_backoff = 731;
    op->clcf = clcf;
    op->ctx = ctx;
    op->request = r;
    op->unconnected = 1;
}

static void
check_mc_get_completion(ngx_http_cache_turbo_mc_op_t *op,
    ngx_http_cache_turbo_ctx_t *ctx, ngx_http_request_t *r, const char *where)
{
    CHECK(ngx_test_mc_arm_calls == 1
              && ngx_test_mc_arm_addr == &op->clcf->redis_addr
              && ngx_test_mc_arm_delay == 731,
          where);
    CHECK(op->unconnected == 0,
          "memcached terminal classification must consume unconnected");
    CHECK(ctx->l2_result == NGX_ERROR && ctx->l2_done == 1,
          "memcached failed GET must publish exact error completion state");
    CHECK(ngx_test_mc_done_calls == 1 && ngx_test_mc_done_op == op,
          "memcached failed GET must tear down exactly once");
    CHECK(ngx_test_phase_calls == 1 && ngx_test_posted_calls == 1
              && ngx_test_finalize_calls == 1
              && ngx_test_finalize_request == r
              && ngx_test_finalize_rc == NGX_DONE,
          "memcached failed GET must resume and release its parked request once");
    CHECK(ngx_test_unpark_calls == 1
              && strcmp(ngx_test_resume_seq, "URFP") == 0,
          "memcached failed GET must unpark, resume, finalize, then run posted");
}

static void
test_memcached_compositions(void)
{
    ngx_http_cache_turbo_loc_conf_t clcf;
    ngx_http_cache_turbo_ctx_t      ctx;
    ngx_http_cache_turbo_mc_op_t    op;
    ngx_http_request_t              request;
    ngx_connection_t                connection;
    ngx_pool_t                      pool;
    ngx_event_t                     read, write;
    ngx_buf_t                       send;
    u_char                          byte = 'x';

    init_request(&request, &connection, &pool, &read, &write);
    init_mc_get(&op, &clcf, &ctx, &request);
    reset_observations();
    ngx_http_cache_turbo_mc_op_fail(&op);
    check_mc_get_completion(&op, &ctx, &request,
        "memcached op_fail -> real get_finish must arm exactly once");

    init_mc_get(&op, &clcf, &ctx, &request);
    connection.data = &op;
    write.timedout = 1;
    reset_observations();
    ngx_http_cache_turbo_mc_write(&write);
    check_mc_get_completion(&op, &ctx, &request,
        "memcached write timeout composition must arm exactly once");

    init_mc_get(&op, &clcf, &ctx, &request);
    op.request = NULL;
    send.pos = &byte;
    send.last = &byte + 1;
    op.send = &send;
    connection.data = &op;
    connection.send = send_error;
    write.timedout = 0;
    reset_observations();
    ngx_http_cache_turbo_mc_write(&write);
    CHECK(ngx_test_mc_arm_calls == 1 && op.unconnected == 0,
          "memcached send-error composition must arm once and consume state");
    CHECK(ngx_test_mc_done_calls == 1 && ngx_test_phase_calls == 0,
          "memcached fire-and-forget send error must only tear down its op");

    init_mc_get(&op, &clcf, &ctx, &request);
    reset_observations();
    ngx_http_cache_turbo_mc_get_finish(&op, NGX_ERROR, NULL, 0);
    check_mc_get_completion(&op, &ctx, &request,
        "direct memcached read failure must still own one backoff arm");
    reset_observations();
}

static void
test_memcached_drain_ownership(void)
{
    static const u_char reply[] = "STORED\r\n";
    ngx_http_cache_turbo_loc_conf_t clcf;
    ngx_http_cache_turbo_ctx_t      ctx;
    ngx_http_cache_turbo_mc_op_t    op;
    ngx_http_request_t              request;
    ngx_connection_t                connection;
    ngx_pool_t                      pool;
    ngx_event_t                     read, write;

    init_request(&request, &connection, &pool, &read, &write);
    init_mc_get(&op, &clcf, &ctx, &request);
    op.request = NULL;
    connection.data = &op;
    connection.recv = scripted_recv;
    reset_observations();
    test_recv_result = 0;
    ngx_http_cache_turbo_mc_read_drain(&read);
    CHECK(ngx_test_mc_arm_calls == 1 && op.unconnected == 0,
          "memcached drain zero-byte failure must arm once and consume state");
    CHECK(ngx_test_mc_done_calls == 1 && op.clean == 0,
          "memcached drain zero-byte failure must close through op_done unclean");

    init_mc_get(&op, &clcf, &ctx, &request);
    op.request = NULL;
    op.is_store = 1;                        /* STORED acks a SET only */
    connection.data = &op;
    connection.recv = scripted_recv;
    reset_observations();
    test_recv_data = reply;
    test_recv_len = sizeof(reply) - 1;
    test_recv_result = (ssize_t) (sizeof(reply) - 1);
    ngx_http_cache_turbo_mc_read_drain(&read);
    CHECK(ngx_test_mc_arm_calls == 0 && ngx_test_mc_clear_calls == 1
              && op.unconnected == 0,
          "memcached drain first reply byte must clear, never arm, backoff state");
    CHECK(op.clean == 1 && ngx_test_mc_done_calls == 1,
          "memcached complete first reply must remain poolable and tear down once");
    reset_observations();
}

static void
test_memcached_marker_launch(void)
{
    static const struct {
        int enabled, no_op, backoff, alloc_at, no_command;
        ngx_int_t launch_rc, expected;
        time_t ttl;
    } cases[] = {
        {0, 0, 0, 0, 0, NGX_OK, NGX_DECLINED, 60},
        {1, 0, 0, 0, 0, NGX_OK, NGX_DECLINED, 0},
        {1, 1, 0, 0, 0, NGX_OK, NGX_ERROR, 60},
        {1, 0, 1, 0, 0, NGX_OK, NGX_ERROR, 60},
        {1, 0, 0, 1, 0, NGX_OK, NGX_ERROR, 60},
        {1, 0, 0, 2, 0, NGX_OK, NGX_ERROR, 60},
        {1, 0, 0, 3, 0, NGX_OK, NGX_ERROR, 60},
        {1, 0, 0, 0, 1, NGX_OK, NGX_ERROR, 60},
        {1, 0, 0, 0, 0, NGX_ERROR, NGX_ERROR, 60},
        {1, 0, 0, 0, 0, NGX_OK, NGX_OK, 60},
        {1, 0, 0, 0, 0, NGX_OK, NGX_OK, 31 * 86400},
    };
    u_char key[32] = {1}, blob[NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + 2] = {0};
    ngx_http_cache_turbo_loc_conf_t clcf = {0};

    clcf.redis_connect_backoff = 100;
    clcf.redis_prefix = (ngx_str_t) {3, (u_char *) "ct:"};
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        reset_observations();
        clcf.redis_enable = cases[i].enabled;
        ngx_test_mc_op_create_fails = cases[i].no_op;
        ngx_test_set_armed = cases[i].backoff;
        ngx_test_pnalloc_fail_at = cases[i].alloc_at;
        ngx_test_temp_buf_fails = cases[i].no_command;
        ngx_test_set_dispatch_result = cases[i].launch_rc;
        ngx_test_set_dispatches = 0;

        ngx_int_t rc = ngx_http_cache_turbo_memcached_set_marker(&clcf, key,
                                    blob, cases[i].ttl);
        CHECK(rc == cases[i].expected, "marker launch must report the admission or launch result");
        CHECK(ngx_test_destroy_pool_calls == (rc == NGX_ERROR && !cases[i].no_op),
              "marker launch must destroy exactly the abandoned operation pool");
        CHECK(ngx_test_set_dispatches == (rc == NGX_OK || cases[i].launch_rc == NGX_ERROR),
              "marker launch must dispatch only after all prerequisites pass");
        if (rc == NGX_OK) {
            time_t expiry = cases[i].ttl + (cases[i].ttl > 30 * 86400 ? ngx_time() : 0);
            CHECK(ngx_test_mc_get_op.exptime == expiry && !ngx_test_mc_get_op.is_store,
                  "marker launch must preserve retention and start with a read");
            CHECK(ngx_test_mc_get_op.send->pos[0] == 'g', "marker launch must ask for a CAS field");
        }
    }
    reset_observations();
}

static void
test_memcached_marker_order(void)
{
    ngx_http_cache_turbo_mc_op_t op = {0};
    u_char outgoing[] = {7, CR, LF};
    u_char value[NGX_HTTP_CACHE_TURBO_L2ENV_LEN + NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + 2] = {0};

    op.marker = (ngx_str_t) {sizeof(outgoing), outgoing};
    ngx_http_cache_turbo_l2env_write(value, op.key_hash);
    value[sizeof(value) - 1] = 8;
    ngx_test_blob_result = NGX_OK;
    ngx_test_marker_header = (ngx_http_cache_turbo_blob_hdr_t) {0, 2};
    CHECK(ngx_http_cache_turbo_mc_marker_newer(&op, value, sizeof(value)),
          "a newer resident marker must be kept");
    value[sizeof(value) - 1] = 7;
    CHECK(!ngx_http_cache_turbo_mc_marker_newer(&op, value, sizeof(value)),
          "the same generation may be refreshed");
    value[sizeof(value) - 1] = 8;
    CHECK(!ngx_http_cache_turbo_mc_marker_newer(&op, value, sizeof(value) - 1),
          "an ordinary short value cannot carry a marker generation");
    op.key_hash[0] = 1;
    CHECK(!ngx_http_cache_turbo_mc_marker_newer(&op, value, sizeof(value)),
          "a value bound to another key cannot carry this key's generation");
    op.key_hash[0] = 0;
    ngx_test_blob_result = NGX_ERROR;
    CHECK(!ngx_http_cache_turbo_mc_marker_newer(&op, value, sizeof(value)),
          "validation failure must reject the marker classification");
    ngx_test_blob_result = NGX_OK;
    ngx_test_marker_header.headers_len = 1;
    CHECK(!ngx_http_cache_turbo_mc_marker_newer(&op, value, sizeof(value)),
          "a cache object carrying headers is not a marker");
    ngx_test_marker_header = (ngx_http_cache_turbo_blob_hdr_t) {0, 1};
    CHECK(!ngx_http_cache_turbo_mc_marker_newer(&op, value, sizeof(value)),
          "a marker must have both payload fields");
    CHECK(ngx_http_cache_turbo_marker_gen_newer(1, 255)
          && ngx_http_cache_turbo_marker_gen_newer(128, 1)
          && !ngx_http_cache_turbo_marker_gen_newer(129, 1)
          && ngx_http_cache_turbo_marker_gen_newer(1, 0)
          && !ngx_http_cache_turbo_marker_gen_newer(0, 1),
          "generation ordering must keep the wrap, half-range and initial-generation rules");
}

static void
test_memcached_marker_token(void)
{
    static const char *fields[] = {" 17", " 18446744073709551615", "", " ",
                                   " 100000000000000000000", " x", " /"};
    ngx_http_cache_turbo_mc_op_t op = {0};
    u_char header[64];

    op.rbuf = header;
    op.key.len = 1;
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        int length = snprintf((char *) header, sizeof(header), "VALUE k 0 2%s\r\n", fields[i]);
        ngx_str_t token = {0};
        CHECK(length > 0 && (size_t) length < sizeof(header), "test header must fit");
        ngx_int_t rc = ngx_http_cache_turbo_mc_cas_token(&op, header + length, &token);
        CHECK(rc == (i < 2 ? NGX_OK : NGX_ERROR), "CAS field must be a nonempty bounded decimal");
        if (rc == NGX_OK) {
            CHECK(token.len == strlen(fields[i] + 1)
                  && memcmp(token.data, fields[i] + 1, token.len) == 0,
                  "CAS field must point to the exact digits in the reply");
        }
    }
}

static ssize_t
marker_write_pending(ngx_connection_t *c, u_char *buf, size_t size)
{
    (void) c; (void) buf; (void) size;
    return NGX_AGAIN;
}

static void
test_memcached_marker_reader(void)
{
    static const struct {
        ngx_int_t result;
        ssize_t recv;
        int timeout, alloc_fail, has_token;
        u_char generation, command;
        unsigned done, clean, prior_reason, reason;
    } cases[] = {
        {NGX_OK, NGX_AGAIN, 0, 0, 1, 7, 0, 0, 0, 0, 0},
        {NGX_OK, NGX_ERROR, 0, 0, 1, 7, 0, 1, 0, 0, NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER},
        {NGX_OK, 1, 1, 0, 1, 7, 0, 1, 0, 0, NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT},
        {NGX_OK, 1, 1, 0, 1, 7, 0, 1, 0, NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER,
                                             NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER},
        {NGX_AGAIN, 1, 0, 0, 1, 7, 0, 0, 0, 0, 0},
        {NGX_ERROR, 1, 0, 0, 1, 7, 0, 1, 0, 0, NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL},
        {NGX_ERROR, 1, 0, 0, 1, 7, 0, 1, 0, NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER,
                                                NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER},
        {NGX_OK, 1, 0, 0, 0, 7, 0, 1, 0, 0, NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL},
        {NGX_OK, 1, 0, 0, 1, 8, 0, 1, 1, 0, 0},
        {NGX_OK, 1, 0, 0, 1, 7, 'c', 0, 0, 0, 0},
        {NGX_DECLINED, 1, 0, 0, 1, 7, 'a', 0, 0, 0, 0},
        {NGX_DECLINED, 1, 0, 1, 1, 7, 0, 1, 0, 0, NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        ngx_http_cache_turbo_mc_op_t op = {0};
        ngx_connection_t c = {0};
        ngx_event_t read = {0}, write = {0};
        ngx_pool_t pool = {0};
        ngx_test_marker_log_t log = {cases[i].prior_reason ? NGX_LOG_ERR : NGX_LOG_INFO};
        u_char reply[192] = {0}, buffer[192];
        u_char marker[] = {7, CR, LF};
        size_t value_len = NGX_HTTP_CACHE_TURBO_L2ENV_LEN
                           + NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + 2;
        const char *token = cases[i].has_token ? " 17" : "";
        int header_len = snprintf((char *) reply, sizeof(reply), "VALUE k 0 %zu%s\r\n",
                                  value_len, token);
        if (header_len <= 0 || (size_t) header_len + value_len > sizeof(reply)) {
            CHECK(0, "marker read fixture must fit the buffer");
            return;
        }
        ngx_http_cache_turbo_l2env_write(reply + header_len, op.key_hash);
        reply[(size_t) header_len + value_len - 1] = cases[i].generation;

        reset_observations();
        op.peer.connection = &c;
        op.pool = &pool;
        op.rbuf = buffer;
        op.rcap = sizeof(buffer);
        op.key = (ngx_str_t) {1, (u_char *) "k"};
        op.marker = (ngx_str_t) {sizeof(marker), marker};
        op.timeout = cases[i].command == 'c' ? 100 : 0;
        op.reason = cases[i].prior_reason;
        c.data = &op;
        c.log = &log;
        c.read = &read;
        c.write = &write;
        c.recv = scripted_recv_once;
        c.send = marker_write_pending;
        read.data = write.data = &c;
        read.timedout = cases[i].timeout;
        read.timer_set = op.timeout != 0;
        ngx_test_temp_buf_fails = cases[i].alloc_fail;
        ngx_test_mc_parse_result = cases[i].result;
        ngx_test_mc_value_offset = (size_t) header_len;
        ngx_test_blob_result = NGX_OK;
        ngx_test_marker_header = (ngx_http_cache_turbo_blob_hdr_t) {0, 2};
        test_recv_data = reply;
        test_recv_len = (size_t) header_len + value_len;
        test_recv_result = cases[i].recv > 0 ? (ssize_t) test_recv_len : cases[i].recv;

        ngx_http_cache_turbo_mc_read_marker(&read);
        CHECK(ngx_test_mc_done_calls == cases[i].done && op.clean == cases[i].clean
              && op.reason == cases[i].reason,
              "marker reader must retain, await or terminate with the expected event state");
        if (cases[i].alloc_fail) {
            CHECK(!op.is_store, "marker allocation failure must not count as an issued store");
        }
        if (cases[i].timeout) {
            CHECK(ngx_test_log_calls == (log.log_level >= NGX_LOG_INFO),
                  "marker timeout must respect the connection's log threshold");
        }
        if (cases[i].command == 0) {
            CHECK(op.send == NULL, "marker reader must not queue a write for this outcome");
        } else {
            CHECK(op.send && op.send->pos[0] == cases[i].command && op.is_store,
                  "marker reader must queue the correct conditional command");
            CHECK(read.handler == ngx_http_cache_turbo_mc_read_drain
                  && ngx_test_del_timer_calls == (op.timeout != 0)
                  && ngx_test_add_timer_calls == (op.timeout != 0),
                  "marker writer must transfer the deadline and install its completion handler");
        }
        ngx_test_mc_done_op = NULL;
    }
    reset_observations();
}

static void
test_memcached_marker_ack(void)
{
    enum { DELETE, SET, ADD, CAS };
    static const struct {
        const char *reply;
        int cmd;
        unsigned clean, reason;
    } cases[] = {
        {"STORED\r\n", CAS, 1, NGX_HTTP_CACHE_TURBO_L2_REASON_NONE},
        {"NOT_STORED\r\n", ADD, 1, NGX_HTTP_CACHE_TURBO_L2_REASON_NONE},
        {"NOT_STORED\r\n", CAS, 0, NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER},
        {"NOT_FOUND\r\n", CAS, 1, NGX_HTTP_CACHE_TURBO_L2_REASON_NONE},
        {"NOT_FOUND\r\n", DELETE, 1, NGX_HTTP_CACHE_TURBO_L2_REASON_NONE},
        {"NOT_FOUND\r\n", SET, 0, NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER},
        {"EXISTS\r\n", CAS, 1, NGX_HTTP_CACHE_TURBO_L2_REASON_NONE},
        {"EXISTS\r\n", ADD, 0, NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER},
        {"ERROR\r\n", CAS, 0, NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER},
        /* In-memory tokens with the same initial byte and length as an ack. */
        {"NOT_CACHED\r\n", ADD, 0, NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL},
        {"NOT_READY\r\n", CAS, 0, NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL},
        {"EXPIRE\r\n", CAS, 0, NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        reset_observations();
        ngx_http_cache_turbo_mc_op_t op = {0};
        ngx_connection_t conn = { .data = &op, .recv = scripted_recv_once };
        ngx_event_t read = { .data = &conn };

        op.is_store = cases[i].cmd != DELETE;
        op.is_add = cases[i].cmd == ADD;
        op.is_cas = cases[i].cmd == CAS;
        test_recv_data = (const u_char *) cases[i].reply;
        test_recv_len = strlen(cases[i].reply);
        test_recv_result = (ssize_t) test_recv_len;
        ngx_http_cache_turbo_mc_read_drain(&read);
        CHECK(ngx_test_mc_done_calls == 1 && op.clean == cases[i].clean,
              "each status must complete exactly once and only matching commands can reuse the connection");
        CHECK(op.reason == cases[i].reason,
              "conditional losses, unsupported statuses and unrecognized words have distinct outcomes");
    }
    reset_observations();
}

static void
init_redis(ngx_http_cache_turbo_redis_op_t *op,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_ctx_t *ctx,
    ngx_http_request_t *r, ngx_pool_t *pool)
{
    memset(op, 0, sizeof(*op));
    memset(clcf, 0, sizeof(*clcf));
    memset(ctx, 0, sizeof(*ctx));
    clcf->redis_connect_backoff = 907;
    op->clcf = clcf;
    op->ctx = ctx;
    op->request = r;
    op->pool = pool;
    op->rpool = pool;
    op->unconnected = 1;
}

static void
check_redis_resume(ngx_http_cache_turbo_redis_op_t *op,
    ngx_http_request_t *r, const char *where)
{
    CHECK(ngx_test_redis_arm_calls == 1
              && ngx_test_redis_arm_addr == &op->clcf->redis_addr
              && ngx_test_redis_arm_delay == 907,
          where);
    CHECK(op->unconnected == 0,
          "Redis terminal classification must consume unconnected");
    CHECK(ngx_test_redis_done_calls == 1 && ngx_test_redis_done_op == op,
          "Redis terminal request must tear down exactly once");
    CHECK(ngx_test_phase_calls == 1 && ngx_test_posted_calls == 1
              && ngx_test_finalize_calls == 1
              && ngx_test_finalize_request == r
              && ngx_test_finalize_rc == NGX_DONE,
          "Redis terminal request must resume and release its park once");
    CHECK(ngx_test_unpark_calls == 1
              && strcmp(ngx_test_resume_seq, "URFP") == 0,
          "Redis terminal request must unpark, resume, finalize, then run posted");
}

static void
test_redis_get_and_lock_compositions(void)
{
    ngx_http_cache_turbo_loc_conf_t clcf;
    ngx_http_cache_turbo_ctx_t      ctx;
    ngx_http_cache_turbo_redis_op_t op;
    ngx_http_request_t              request;
    ngx_connection_t                connection;
    ngx_pool_t                      pool;
    ngx_event_t                     read, write;

    init_request(&request, &connection, &pool, &read, &write);
    init_redis(&op, &clcf, &ctx, &request, &pool);
    reset_observations();
    ngx_http_cache_turbo_redis_op_fail(&op);
    CHECK(ctx.l2_result == NGX_ERROR && ctx.l2_done == 1,
          "Redis op_fail GET must publish NGX_ERROR, not a negative miss");
    check_redis_resume(&op, &request,
        "Redis op_fail -> real get_finish must arm exactly once");

    init_redis(&op, &clcf, &ctx, &request, &pool);
    op.is_lock = 1;
    reset_observations();
    ngx_http_cache_turbo_redis_op_fail(&op);
    CHECK(ctx.lock_result == NGX_ERROR && ctx.lock_done == 1,
          "Redis op_fail lock must publish exact transport-failure state");
    check_redis_resume(&op, &request,
        "Redis op_fail -> real lock_finish must arm exactly once");

    init_redis(&op, &clcf, &ctx, &request, &pool);
    reset_observations();
    ngx_http_cache_turbo_redis_get_finish(&op, NGX_ERROR, NULL, 0);
    check_redis_resume(&op, &request,
        "direct Redis GET read failure must still arm exactly once");
    reset_observations();
}

static void
test_redis_sscan_zero_byte(void)
{
    ngx_http_cache_turbo_loc_conf_t clcf;
    ngx_http_cache_turbo_ctx_t      ctx;
    ngx_http_cache_turbo_redis_op_t op;
    ngx_http_request_t              request;
    ngx_connection_t                connection;
    ngx_pool_t                      pool;
    ngx_event_t                     read, write;

    init_request(&request, &connection, &pool, &read, &write);
    init_redis(&op, &clcf, &ctx, &request, &pool);
    op.members_cb = members_callback;
    op.members_data = (void *) (uintptr_t) 0x51;
    connection.data = &op;
    reset_observations();
    ngx_http_cache_turbo_redis_read_sscan(&read);

    CHECK(ngx_test_redis_arm_calls == 1 && op.unconnected == 0,
          "Redis SSCAN zero-byte fill failure must arm exactly once");
    CHECK(ngx_test_members_calls == 1 && ngx_test_members == NULL
              && ngx_test_nmembers == 0 && ngx_test_walk == NULL,
          "Redis SSCAN zero-byte failure must run its callback as empty");
    CHECK(ngx_test_redis_done_calls == 1 && ngx_test_phase_calls == 0
              && ngx_test_posted_calls == 1 && ngx_test_finalize_calls == 1
              && ngx_test_finalize_rc == ngx_test_members_result,
          "Redis SSCAN failure must tear down and finalize exactly once");
    CHECK(strcmp(ngx_test_resume_seq, "FP") == 0,
          "Redis SSCAN failure must finalize before running posted requests");

    init_redis(&op, &clcf, &ctx, &request, &pool);
    op.members_cb = members_callback;
    op.members_data = (void *) (uintptr_t) 0x51;
    reset_observations();
    ngx_http_cache_turbo_redis_op_fail(&op);
    CHECK(ngx_test_redis_arm_calls == 1,
          "Redis op_fail -> real walk finish must not double-arm");
    CHECK(ngx_test_members_calls == 1 && ngx_test_redis_done_calls == 1,
          "Redis op_fail must retain walk callback and cleanup");
    reset_observations();
}

static void
test_redis_sscan_requires_exact_frame(void)
{
    static u_char reply[] = "*0\r\nJUNK";
    ngx_http_cache_turbo_loc_conf_t clcf;
    ngx_http_cache_turbo_ctx_t      ctx;
    ngx_http_cache_turbo_redis_op_t op;
    ngx_http_request_t              request;
    ngx_connection_t                connection;
    ngx_pool_t                      pool;
    ngx_event_t                     read, write;

    init_request(&request, &connection, &pool, &read, &write);
    init_redis(&op, &clcf, &ctx, &request, &pool);
    op.members_cb = members_callback;
    op.members_data = (void *) (uintptr_t) 0x51;
    op.rbuf = reply;
    op.rlen = sizeof(reply) - 1;
    connection.data = &op;
    reset_observations();
    ngx_test_redis_fill_result = NGX_OK;
    ngx_test_redis_frame_scan_result = NGX_OK;
    ngx_test_redis_frame_scan_next = 4; /* complete *0 frame, then junk */
    ngx_test_redis_parse_array_result = NGX_OK;

    ngx_http_cache_turbo_redis_read_sscan(&read);

    CHECK(ngx_test_redis_parse_array_calls == 0,
          "SSCAN must reject trailing RESP bytes before parsing");
    CHECK(ngx_test_members_calls == 1 && ngx_test_members == NULL
              && ngx_test_nmembers == 0,
          "SSCAN trailing bytes must complete as a failed enumeration");

    init_redis(&op, &clcf, &ctx, &request, &pool);
    op.members_cb = members_callback;
    op.members_data = (void *) (uintptr_t) 0x51;
    op.rbuf = reply;
    op.rlen = 4;
    connection.data = &op;
    reset_observations();
    ngx_test_redis_fill_result = NGX_OK;
    ngx_test_redis_frame_scan_result = NGX_OK;
    ngx_test_redis_frame_scan_next = 4;
    ngx_test_redis_parse_array_result = NGX_OK;

    ngx_http_cache_turbo_redis_read_sscan(&read);

    CHECK(ngx_test_redis_parse_array_calls == 1,
          "SSCAN must still parse an exactly consumed RESP frame");
    /* The stub yields cursor "0", so completion -- not the rotate path -- is
     * the branch taken. Without this a reader that parsed the page and never
     * ran its terminal callback would pass. */
    CHECK(ngx_test_members_calls == 1,
          "SSCAN must complete the walk exactly once on a cursor-0 page");
}

static void
test_redis_drain_ownership(void)
{
    static const u_char reply[] = "+OK\r\n";
    ngx_http_cache_turbo_loc_conf_t clcf;
    ngx_http_cache_turbo_ctx_t      ctx;
    ngx_http_cache_turbo_redis_op_t op;
    ngx_http_request_t              request;
    ngx_connection_t                connection;
    ngx_pool_t                      pool;
    ngx_event_t                     read, write;

    init_request(&request, &connection, &pool, &read, &write);
    init_redis(&op, &clcf, &ctx, &request, &pool);
    op.request = NULL;
    connection.data = &op;
    connection.recv = scripted_recv;
    reset_observations();
    test_recv_result = 0;
    ngx_http_cache_turbo_redis_read_drain(&read);
    CHECK(ngx_test_redis_arm_calls == 1 && op.unconnected == 0,
          "Redis drain zero-byte failure must arm once and consume state");
    CHECK(ngx_test_redis_done_calls == 1 && op.clean == 0,
          "Redis drain zero-byte failure must close through op_done unclean");

    init_redis(&op, &clcf, &ctx, &request, &pool);
    op.request = NULL;
    connection.data = &op;
    connection.recv = scripted_recv;
    reset_observations();
    test_recv_data = reply;
    test_recv_len = sizeof(reply) - 1;
    test_recv_result = (ssize_t) (sizeof(reply) - 1);
    ngx_http_cache_turbo_redis_read_drain(&read);
    CHECK(ngx_test_redis_arm_calls == 0 && ngx_test_redis_clear_calls == 1
              && op.unconnected == 0,
          "Redis drain first reply byte must clear, never arm, backoff state");
    CHECK(op.clean == 1 && ngx_test_redis_done_calls == 1,
          "Redis complete first reply must remain poolable and tear down once");
    reset_observations();
}

/*
 * TODO-UNLINK-REPLY-WINDOW: a page callback that SUSPENDS the walk, exactly as
 * the real tag-purge page delivery does before launching its awaited UNLINK.
 * It parks the walk and returns NGX_AGAIN without launching anything, which is
 * the state read_sscan must handle: disarmed connection, walk left parked for a
 * completion that arrives later.
 */
static void (*sus_done)(void *, ngx_int_t);
static void  *sus_done_data;
static ngx_int_t  sus_suspend_rc;

/* CT-SCANDEL-TERMINATE-LEAK: a page callback that only counts. The SCAN-del
 * registration assertions never let the walk reach a page, and the SSCAN
 * suspending callback would drag walk_suspend's state into a test about
 * scan_del's entry path. */
static ngx_int_t
counting_members_callback(ngx_http_request_t *r, void *data,
    ngx_str_t *members, ngx_uint_t nmembers,
    const ngx_http_cache_turbo_redis_walk_t *walk)
{
    (void) r; (void) data; (void) members; (void) nmembers; (void) walk;

    ngx_test_members_calls++;

    return NGX_OK;
}


static ngx_int_t
suspending_members_callback(ngx_http_request_t *r, void *data,
    ngx_str_t *members, ngx_uint_t nmembers,
    const ngx_http_cache_turbo_redis_walk_t *walk)
{
    (void) r;
    (void) data;
    (void) members;
    (void) nmembers;
    (void) walk;

    ngx_test_members_calls++;

    sus_suspend_rc = ngx_http_cache_turbo_redis_walk_suspend(&sus_done,
                                                             &sus_done_data);
    if (sus_suspend_rc != NGX_OK) {
        return NGX_ERROR;
    }

    return NGX_AGAIN;
}


/*
 * GRIND-C7: the suspended walk's read event must really be BACK ON THE POLLER
 * when the walk resumes.
 *
 * The defect this covers: read_sscan's suspension calls walk_disarm_conn,
 * which clears rev->active but leaves rev->ready alone -- and `ready` is still
 * set from the page reply that caused the suspension, because read_sscan
 * consumed that reply to completion without the recv loop ever hitting EAGAIN
 * and nothing in the module clears `ready` itself. sscan_advance then re-armed
 * with a bare ngx_handle_read_event(c->read, 0), whose comment claimed
 * re-adding was idempotent. It is not: nginx's ngx_handle_read_event calls
 * ngx_add_event only when `!active && !ready`, so active == 0 with a stale
 * ready == 1 made it return NGX_OK having registered NOTHING. The resumed walk
 * wrote its next SSCAN page with its read event off the poller, the reply was
 * never noticed, and the purge stalled until the read timer expired -- a
 * silent failure on every multi-page tag purge that had to UNLINK a page.
 *
 * ⚠ WHY THE ORACLE IS A COUNTER, NOT `active`. The shim's ngx_handle_read_event
 * is ported verbatim from nginx's own gate, and ngx_test_add_event_calls is
 * incremented only by a genuine ngx_add_event. `active` alone cannot
 * discriminate on the synchronous path, where the event was never removed and
 * is trivially still 1. The count separates "genuinely (re-)registered" from
 * "was already there" and from "silently registered nothing", which is exactly
 * the distinction the bug lived in.
 *
 * Four exits, because the re-arm has to be right on all of them:
 *   (a) resume with a STALE ready == 1  -- must still register (the defect)
 *   (b) resume with ready == 0          -- must register
 *   (c) the synchronous, never-disarmed path -- must NOT double-register
 *   (d) the detached / no-resume path   -- must not register at all
 */
static void
test_redis_sscan_resume_rearms_read_event(void)
{
    static u_char                    reply[] = "*2\r\n";

    ngx_http_cache_turbo_loc_conf_t  clcf;
    ngx_http_cache_turbo_ctx_t       ctx;
    ngx_http_cache_turbo_redis_op_t  op;
    ngx_http_request_t               request;
    ngx_connection_t                 connection;
    ngx_pool_t                       pool;
    ngx_event_t                      read, write;
    ngx_str_t                        one_member;

    one_member.data = (u_char *) "m";
    one_member.len = 1;

    /* ---- EXIT (a): a real suspension, then a resume with STALE ready ----
     *
     * Driven end to end rather than by hand-setting op fields: read_sscan is
     * what performs the disarm, so only the real path produces the exact
     * (active == 0, ready == 1) state the defect needs. */
    init_request(&request, &connection, &pool, &read, &write);
    init_redis(&op, &clcf, &ctx, &request, &pool);
    op.members_cb = suspending_members_callback;
    op.members_data = (void *) (uintptr_t) 0x51;
    op.is_scan = 1;
    op.peer.connection = &connection;
    op.rbuf = reply;
    op.rlen = sizeof(reply) - 1;
    connection.data = &op;
    reset_observations();

    ngx_test_redis_fill_result = NGX_OK;
    ngx_test_redis_frame_scan_result = NGX_OK;
    ngx_test_redis_frame_scan_next = (ngx_int_t) (sizeof(reply) - 1);
    ngx_test_redis_parse_array_result = NGX_OK;
    ngx_test_redis_parse_cursor = "17";
    ngx_test_redis_parse_members = &one_member;
    ngx_test_redis_parse_nmembers = 1;

    sus_done = NULL;
    sus_done_data = NULL;
    sus_suspend_rc = NGX_ERROR;
    /* Let the page rotation succeed, so sscan_advance reaches its re-arm
     * instead of bailing into walk_finish. */
    ngx_test_rotation_ok = 1;

    /* The state redis_write leaves behind after sending a page, PLUS the
     * readiness the just-consumed reply left set. That combination is the
     * entire bug. */
    read.timer_set = 1;
    read.active = 1;
    read.ready = 1;

    ngx_http_cache_turbo_redis_read_sscan(&read);

    CHECK(op.suspended == 1,
          "the page callback must have suspended the walk");
    CHECK(op.scan_pages == 1,
          "a page counts once it is read, before its UNLINK is answered");
    CHECK(read.active == 0,
          "the suspension must have taken the read event off the poller");
    CHECK(read.ready == 1,
          "walk_disarm_conn must leave `ready` alone: it is precisely the "
          "stale bit the resumer has to clear, and a disarm that cleared it "
          "would make this whole control vacuous");
    CHECK(ngx_test_add_event_calls == 0,
          "nothing may have re-registered the event while the walk is parked");

    /* Resume the parked walk with a successful page verdict: sscan_advance
     * rotates in the next page and must put the read event back. */
    op.sscan_key.len = 1;          /* a tag walk has a set key */
    ngx_http_cache_turbo_redis_sscan_resume(&op, NGX_OK);

    /* THE assertion this test exists for. */
    CHECK(ngx_test_add_event_calls == 1,
          "a resumed walk must genuinely RE-REGISTER its read event: the "
          "suspension cleared `active` but left `ready` set from the consumed "
          "reply, and ngx_handle_read_event only adds when !active && !ready, "
          "so without clearing `ready` first it registers NOTHING and the next "
          "page's reply is never noticed -- the purge stalls until timeout");
    CHECK(read.active == 1,
          "the resumed walk's read event must be back on the poller");
    CHECK(op.scan_pages == 1,
          "the resume must not count the same page again");
    CHECK(ngx_test_rotation_calls == 1,
          "the resume must actually have advanced to the next page: a re-arm "
          "assertion on a walk that never advanced would prove nothing");

    /* ---- EXIT (b): resume with ready already 0 -- must register too ---- */
    init_request(&request, &connection, &pool, &read, &write);
    init_redis(&op, &clcf, &ctx, &request, &pool);
    op.members_cb = suspending_members_callback;
    op.members_data = (void *) (uintptr_t) 0x51;
    op.is_scan = 1;
    op.peer.connection = &connection;
    op.rbuf = reply;
    op.rlen = sizeof(reply) - 1;
    connection.data = &op;
    reset_observations();
    ngx_test_redis_fill_result = NGX_OK;
    ngx_test_redis_frame_scan_result = NGX_OK;
    ngx_test_redis_frame_scan_next = (ngx_int_t) (sizeof(reply) - 1);
    ngx_test_redis_parse_array_result = NGX_OK;
    ngx_test_redis_parse_cursor = "17";
    ngx_test_redis_parse_members = &one_member;
    ngx_test_redis_parse_nmembers = 1;
    sus_done = NULL;
    sus_done_data = NULL;
    sus_suspend_rc = NGX_ERROR;
    ngx_test_rotation_ok = 1;
    read.timer_set = 1;
    read.active = 1;
    read.ready = 0;              /* the recv loop DID hit EAGAIN this time */

    ngx_http_cache_turbo_redis_read_sscan(&read);
    CHECK(op.suspended == 1 && read.active == 0,
          "the ready == 0 case must suspend and disarm exactly as the other");

    op.sscan_key.len = 1;          /* a tag walk has a set key */
    ngx_http_cache_turbo_redis_sscan_resume(&op, NGX_OK);

    CHECK(ngx_test_add_event_calls == 1,
          "a resume must re-register the read event when `ready` was already "
          "clear as well: the fix must not have traded one stale-state bug "
          "for its mirror image");
    CHECK(read.active == 1,
          "the ready == 0 resume must also leave the event on the poller");

    /* ---- EXIT (c): the SYNCHRONOUS path must not DOUBLE-register --------
     *
     * sscan_advance is also reached straight from read_sscan for a page whose
     * callback did NOT suspend. There the event was never removed -- active is
     * still 1 -- so ngx_handle_read_event's gate is false and nothing may be
     * added. A fix that re-registered unconditionally (a bare ngx_add_event
     * with no `!active` test) would leak a duplicate registration here, which
     * epoll rejects with EEXIST. */
    init_request(&request, &connection, &pool, &read, &write);
    init_redis(&op, &clcf, &ctx, &request, &pool);
    op.members_cb = members_callback;
    op.members_data = (void *) (uintptr_t) 0x51;
    op.is_scan = 1;
    op.peer.connection = &connection;
    op.rbuf = reply;
    op.rlen = sizeof(reply) - 1;
    connection.data = &op;
    reset_observations();
    ngx_test_redis_fill_result = NGX_OK;
    ngx_test_redis_frame_scan_result = NGX_OK;
    ngx_test_redis_frame_scan_next = (ngx_int_t) (sizeof(reply) - 1);
    ngx_test_redis_parse_array_result = NGX_OK;
    ngx_test_redis_parse_cursor = "17";
    ngx_test_redis_parse_members = &one_member;
    ngx_test_redis_parse_nmembers = 1;
    ngx_test_members_result = NGX_OK;   /* handled inline: no suspension */
    ngx_test_rotation_ok = 1;
    read.timer_set = 1;
    read.active = 1;
    read.ready = 1;

    ngx_http_cache_turbo_redis_read_sscan(&read);

    CHECK(op.suspended == 0,
          "the synchronous page must not have suspended the walk");
    CHECK(op.scan_pages == 1 && ngx_test_rotation_calls == 1,
          "the synchronous page must still have advanced: an assertion about "
          "not double-registering is vacuous on a path that never ran");
    CHECK(ngx_test_add_event_calls == 0,
          "the synchronous path must NOT re-register: its read event was never "
          "removed, so a second ngx_add_event on the same descriptor is the "
          "EEXIST epoll refuses");
    CHECK(read.active == 1,
          "the synchronous path must leave its read event registered");

    /* ---- EXIT (d): the DETACHED walk's resume must register NOTHING -----
     *
     * walk_detach's suspended arm disarms and defers; its resume tears the
     * walk down through op_done and never reaches sscan_advance. Re-arming a
     * connection that is being closed would put a freed event back on the
     * poller. */
    init_request(&request, &connection, &pool, &read, &write);
    init_redis(&op, &clcf, &ctx, &request, &pool);
    op.is_scan = 1;
    op.peer.connection = &connection;
    connection.data = &op;
    reset_observations();

    op.detached = 1;
    op.request = NULL;
    op.members_cb = NULL;
    op.members_data = NULL;
    op.suspended = 1;
    op.resume_doomed = 0;
    op.resume_cursor.data = op.resume_cursor_buf;
    op.resume_cursor.len = 2;
    op.resume_cursor_buf[0] = '1';
    op.resume_cursor_buf[1] = '7';
    read.active = 0;
    read.ready = 1;

    op.sscan_key.len = 1;          /* a tag walk has a set key */
    ngx_http_cache_turbo_redis_sscan_resume(&op, NGX_OK);

    CHECK(ngx_test_redis_done_calls == 1,
          "a detached walk's resume must tear the walk down");
    CHECK(ngx_test_add_event_calls == 0,
          "a DETACHED walk's resume must not re-register a read event: the "
          "connection is being closed, so putting its event back on the poller "
          "arms a wakeup on a freed connection");
    CHECK(ngx_test_rotation_calls == 0,
          "a detached walk's resume must not enter sscan_advance at all");
    reset_observations();
    sus_done_data = NULL;
}


/*
 * TODO-UNLINK-REPLY-WINDOW: the SSCAN connection must be DISARMED while its
 * walk is parked awaiting a page's UNLINK reply.
 *
 * This is the deterministic negative control for that fix, and it needs no
 * Redis. redis_write arms ngx_add_timer(c->read, redis_timeout) when it
 * finishes sending a page; if that timer and the read event survive the park,
 * they fire on their own schedule and re-enter read_sscan, whose walk_finish
 * destroys op->pool (the op lives in it) and finalizes the parked request --
 * while the UNLINK is still in flight on a separate connection holding both.
 *
 * The black-box hold test cannot go red against that, because its fault hook
 * (ngx_msleep) blocks the worker and the loop never runs during the park. Here
 * the assertion is direct: after read_sscan takes the NGX_AGAIN path, the read
 * event must be off the poller and its timer gone.
 *
 * A NON-terminal cursor is essential: a last page ("0") never suspends, so a
 * test left on the stub's default would assert this of a walk that completed
 * and pass against the un-disarmed code too.
 */
static void
test_redis_sscan_suspension_disarms_connection(void)
{
    static u_char                    reply[] = "*2\r\n";

    ngx_http_cache_turbo_loc_conf_t  clcf;
    ngx_http_cache_turbo_ctx_t       ctx;
    ngx_http_cache_turbo_redis_op_t  op;
    ngx_http_request_t               request;
    ngx_connection_t                 connection;
    ngx_pool_t                       pool;
    ngx_event_t                      read, write;
    ngx_str_t                        one_member;
    char                             oversized_cursor[
                                         sizeof(op.resume_cursor_buf) + 2];

    one_member.data = (u_char *) "m";
    one_member.len = 1;

    /* One byte longer than the inline resume buffer can hold. */
    memset(oversized_cursor, '7', sizeof(oversized_cursor) - 1);
    oversized_cursor[sizeof(oversized_cursor) - 1] = '\0';

    init_request(&request, &connection, &pool, &read, &write);
    init_redis(&op, &clcf, &ctx, &request, &pool);
    op.members_cb = suspending_members_callback;
    op.members_data = (void *) (uintptr_t) 0x51;
    op.rbuf = reply;
    op.rlen = sizeof(reply) - 1;
    connection.data = &op;
    reset_observations();

    ngx_test_redis_fill_result = NGX_OK;
    ngx_test_redis_frame_scan_result = NGX_OK;
    ngx_test_redis_frame_scan_next = (ngx_int_t) (sizeof(reply) - 1);
    ngx_test_redis_parse_array_result = NGX_OK;
    /* Non-terminal page with one member: the ONLY shape that reaches the
     * suspension branch. */
    ngx_test_redis_parse_cursor = "17";
    ngx_test_redis_parse_members = &one_member;
    ngx_test_redis_parse_nmembers = 1;

    sus_done = NULL;
    sus_done_data = NULL;
    sus_suspend_rc = NGX_ERROR;

    /* The state redis_write leaves behind after sending a page. */
    read.timer_set = 1;
    read.active = 1;

    ngx_http_cache_turbo_redis_read_sscan(&read);

    CHECK(ngx_test_members_calls == 1,
          "a non-terminal SSCAN page with members must reach the callback");
    CHECK(sus_suspend_rc == NGX_OK,
          "a page delivery must be able to suspend its own walk");
    CHECK(op.suspended == 1,
          "a callback that returned NGX_AGAIN must leave the walk suspended");

    /* THE assertions. Both go red against a suspension that does not disarm. */
    CHECK(read.timer_set == 0,
          "the SSCAN read TIMER must be deleted across the suspension: left "
          "armed it fires during the park and tears the walk down under the "
          "in-flight UNLINK");
    CHECK(read.active == 0,
          "the SSCAN read EVENT must be off the poller across the suspension: "
          "left registered, a peer close during the park re-enters read_sscan "
          "and tears the walk down under the in-flight UNLINK");

    /* The walk must be PARKED, not finished: no terminal callback, no teardown. */
    CHECK(ngx_test_redis_done_calls == 0,
          "a suspended walk must not be torn down while its UNLINK is pending");

    /* And the cursor really was saved for the resume, rather than left
     * pointing into the reply buffer the rotation frees. */
    CHECK(op.resume_cursor.len == 2
              && op.resume_cursor.data == op.resume_cursor_buf
              && memcmp(op.resume_cursor_buf, "17", 2) == 0,
          "the next page's cursor must be COPIED into the op's own inline "
          "buffer, which outlives the suspension");

    /* CRITICAL (round 3): the OVERSIZED-CURSOR exit must be disarmed too.
     *
     * This is the case two human review rounds and the original control all
     * missed. That path rejects the page and returns without advancing, and it
     * used to do so BEFORE the disarm ran -- leaving the read timer armed and
     * the read event registered with the page's UNLINK already in flight, which
     * is exactly the use-after-free its own comment explains it is avoiding by
     * not calling walk_finish. A control that only covers the HAPPY suspension
     * cannot see that: the assertions must be made on every exit from the
     * block, not on the one the fix happened to be written for.
     *
     * A cursor of sizeof(resume_cursor_buf) + 1 bytes cannot come from Redis
     * (cursors are decimal u64 text), so this models the desynchronised or
     * hostile reply the rejection exists for. */
    init_redis(&op, &clcf, &ctx, &request, &pool);
    op.members_cb = suspending_members_callback;
    op.members_data = (void *) (uintptr_t) 0x51;
    op.rbuf = reply;
    op.rlen = sizeof(reply) - 1;
    connection.data = &op;
    reset_observations();
    ngx_test_redis_fill_result = NGX_OK;
    ngx_test_redis_frame_scan_result = NGX_OK;
    ngx_test_redis_frame_scan_next = (ngx_int_t) (sizeof(reply) - 1);
    ngx_test_redis_parse_array_result = NGX_OK;
    ngx_test_redis_parse_cursor = oversized_cursor;
    ngx_test_redis_parse_members = &one_member;
    ngx_test_redis_parse_nmembers = 1;
    read.timer_set = 1;
    read.active = 1;

    ngx_http_cache_turbo_redis_read_sscan(&read);

    CHECK(op.resume_doomed == 1,
          "an SSCAN cursor too long for the resume buffer must be REJECTED, "
          "not truncated into a different valid-looking cursor");
    CHECK(op.suspended == 1,
          "the rejected page must stay SUSPENDED: its UNLINK is in flight and "
          "holds the op, so only the resume may tear the walk down");

    /* THE assertions this case exists for -- identical to the happy path's,
     * because the hazard is identical. */
    CHECK(read.timer_set == 0,
          "the OVERSIZED-CURSOR exit must delete the read timer too: it "
          "returns with the UNLINK in flight, so a timer left armed fires into "
          "read_sscan and tears the walk down under the pending completion");
    CHECK(read.active == 0,
          "the OVERSIZED-CURSOR exit must take the read event off the poller "
          "too: left registered, a peer close re-enters read_sscan and tears "
          "the walk down under the pending completion");
    CHECK(ngx_test_redis_done_calls == 0,
          "a doomed suspension must not tear the walk down inline");

    /* NIT-E: the arm taken when the connection CANNOT be disarmed. The UNLINK
     * is already in flight and cannot be recalled, so the walk must stay
     * SUSPENDED and merely record the doom -- tearing it down here would free
     * the op the pending completion still holds, which is the very hazard the
     * disarm exists to avoid. */
    init_redis(&op, &clcf, &ctx, &request, &pool);
    op.members_cb = suspending_members_callback;
    op.members_data = (void *) (uintptr_t) 0x51;
    op.rbuf = reply;
    op.rlen = sizeof(reply) - 1;
    connection.data = &op;
    reset_observations();
    ngx_test_redis_fill_result = NGX_OK;
    ngx_test_redis_frame_scan_result = NGX_OK;
    ngx_test_redis_frame_scan_next = (ngx_int_t) (sizeof(reply) - 1);
    ngx_test_redis_parse_array_result = NGX_OK;
    ngx_test_redis_parse_cursor = "17";
    ngx_test_redis_parse_members = &one_member;
    ngx_test_redis_parse_nmembers = 1;
    ngx_test_del_event_result = NGX_ERROR;
    read.timer_set = 1;
    read.active = 1;

    ngx_http_cache_turbo_redis_read_sscan(&read);

    CHECK(op.resume_doomed == 1,
          "a suspension that cannot disarm the connection must record the doom "
          "for the resume to act on");
    CHECK(op.suspended == 1,
          "a doomed suspension must stay SUSPENDED: the UNLINK is in flight "
          "and holds the op, so only the resume may tear the walk down");
    CHECK(ngx_test_redis_done_calls == 0,
          "a doomed suspension must not tear the walk down inline");

    /* Restore the stubs for every later test. */
    ngx_test_del_event_result = NGX_OK;
    ngx_test_redis_parse_cursor = NULL;
    ngx_test_redis_parse_members = NULL;
    ngx_test_redis_parse_nmembers = 0;
    sus_done_data = NULL;
}


/*
 * TODO-UNLINK-REPLY-WINDOW / GRIND-C7: a SUSPENDED walk re-entered by a stray
 * event must be INERT.
 *
 * The suspension disarms the connection so no event can arrive at all -- but
 * ngx_del_event can REFUSE, and two callers tolerate that: read_sscan's own
 * disarm-failure arm (which falls through to `doomed:`) and walk_detach's
 * suspended arm (which discards the disarm result entirely). Both therefore
 * return with the read event still registered on the poller while the page's
 * UNLINK is in flight holding this op as its completion data.
 *
 * A peer close or a stray readable event then re-enters read_sscan. Without an
 * entry guard every error exit below reaches walk_finish, which destroys
 * op->pool -- the pool `op` itself is allocated from -- while that pending
 * completion still holds it. The completion then fires against freed memory:
 * a use-after-free from the event loop, exactly what the `doomed:` label's own
 * comment exists to prevent. The `doomed:` block used to assert "Both callers
 * reach here with the connection ALREADY disarmed", which is FALSE on the
 * disarm-failure arm -- the one path where the disarm provably did not happen.
 *
 * The guard's exits, each asserted below:
 *
 *   (a) a read event on a suspended walk returns without touching the op --
 *       no walk_finish (no terminal callback), no op_done, no re-arm, and the
 *       reply buffer the resume still needs left un-rotated;
 *   (b) rev->timedout on a suspended walk likewise never finishes the walk;
 *       the flag is CONSUMED (so the event is not redelivered as a timeout
 *       forever) and the doom recorded for the resume to act on;
 *   (c) an UNSUSPENDED walk still takes the normal path -- the negative
 *       control against an over-broad guard that would park every walk;
 *   (d) the disarm-failure arm reaches `doomed:` with the op INTACT, and the
 *       later resume still tears it down exactly once.
 *
 * ⚠ The discriminating observable for (a) and (b) is ngx_test_members_calls,
 * not ngx_test_redis_done_calls alone: walk_finish calls the terminal callback
 * before op_done, and the terminal callback is what a stray event must never
 * reach. Asserting only on op_done would still be satisfied by paths that
 * reach it another way.
 */
static void
test_redis_sscan_suspended_walk_ignores_stray_events(void)
{
    static u_char                    reply[] = "*2\r\n";

    ngx_http_cache_turbo_loc_conf_t  clcf;
    ngx_http_cache_turbo_ctx_t       ctx;
    ngx_http_cache_turbo_redis_op_t  op;
    ngx_http_request_t               request;
    ngx_connection_t                 connection;
    ngx_pool_t                       pool;
    ngx_event_t                      read, write;
    ngx_str_t                        one_member;

    one_member.data = (u_char *) "m";
    one_member.len = 1;

    init_request(&request, &connection, &pool, &read, &write);

    /* ---- (a) a READ event on a suspended walk must touch nothing. ----
     *
     * The op is set up exactly as the suspension left it: parked, with a saved
     * resume cursor and its reply buffer still holding the page. Every stub
     * that read_sscan would consult on the normal path is left at its
     * reset_observations default (fill/frame_scan/parse all NGX_ERROR), so if
     * the guard is absent the very first thing the function does after the
     * timeout check is fall into the fill-failure walk_finish. That makes the
     * mutant unambiguous rather than dependent on parse shape. */
    init_redis(&op, &clcf, &ctx, &request, &pool);
    op.members_cb = members_callback;
    op.members_data = (void *) (uintptr_t) 0x51;
    op.rbuf = reply;
    op.rlen = sizeof(reply) - 1;
    op.is_scan = 1;
    connection.data = &op;
    reset_observations();

    op.suspended = 1;
    op.resume_cursor.data = op.resume_cursor_buf;
    op.resume_cursor.len = 2;
    ngx_memcpy(op.resume_cursor_buf, "17", 2);

    read.timedout = 0;
    read.timer_set = 0;
    read.active = 1;                   /* the disarm refused: still registered */

    ngx_http_cache_turbo_redis_read_sscan(&read);

    CHECK(ngx_test_members_calls == 0,
          "a READ event on a SUSPENDED walk must not reach walk_finish: its "
          "terminal callback would report the walk over while the page's "
          "UNLINK is still in flight holding the op");
    CHECK(ngx_test_redis_done_calls == 0,
          "a READ event on a SUSPENDED walk must not reach op_done: it "
          "destroys op->pool, which the op itself lives in, under the pending "
          "UNLINK completion -- a use-after-free from the event loop");
    CHECK(op.suspended == 1,
          "a stray READ event must leave the walk SUSPENDED: sscan_resume is "
          "the sole driver of a parked walk");
    CHECK(op.resume_doomed == 0,
          "a stray READ event is not itself a failure and must not doom an "
          "otherwise healthy suspended walk");
    CHECK(ngx_test_add_timer_calls == 0 && ngx_test_del_timer_calls == 0,
          "a stray READ event must not re-arm or otherwise touch the "
          "suspended connection's read timer");
    CHECK(op.rbuf == reply && op.rlen == sizeof(reply) - 1,
          "a stray READ event must not consume or rotate the suspended walk's "
          "reply buffer: the resume's framing depends on it");
    CHECK(op.resume_cursor.len == 2
              && op.resume_cursor.data == op.resume_cursor_buf,
          "a stray READ event must leave the saved resume cursor intact");

    /* ---- (b) rev->timedout on a suspended walk. ----
     *
     * The timer should have been deleted at suspension, so a timeout here
     * means the disarm refused and the stale deadline fired. It must NOT tear
     * the walk down -- but it must not be silently dropped either: the flag is
     * consumed so the event is not redelivered as a timeout forever, and the
     * doom is recorded so the resume abandons the walk rather than advancing
     * it onto a connection whose read deadline has already expired. */
    init_redis(&op, &clcf, &ctx, &request, &pool);
    op.members_cb = members_callback;
    op.members_data = (void *) (uintptr_t) 0x51;
    op.rbuf = reply;
    op.rlen = sizeof(reply) - 1;
    op.is_scan = 1;
    connection.data = &op;
    reset_observations();

    op.suspended = 1;
    read.timedout = 1;
    read.timer_set = 0;
    read.active = 1;

    ngx_http_cache_turbo_redis_read_sscan(&read);

    CHECK(ngx_test_members_calls == 0,
          "a TIMEOUT on a SUSPENDED walk must not reach walk_finish: the "
          "timeout arm's own walk_finish is the exact use-after-free the "
          "suspension disarm was written to prevent");
    CHECK(ngx_test_redis_done_calls == 0,
          "a TIMEOUT on a SUSPENDED walk must not reach op_done while the "
          "page's UNLINK still holds the op");
    CHECK(op.suspended == 1,
          "a TIMEOUT must leave the walk SUSPENDED: only the resume may tear "
          "a parked walk down");
    CHECK(read.timedout == 0,
          "a TIMEOUT on a SUSPENDED walk must CONSUME the flag, or the event "
          "is redelivered as a timeout for the whole suspension");
    CHECK(op.resume_doomed == 1,
          "a TIMEOUT on a SUSPENDED walk must record the doom: the read "
          "deadline expired, so the resume must abandon the walk rather than "
          "advance it");
    CHECK(op.scan_status == NGX_ERROR,
          "a timed-out suspended walk must never report a COMPLETE purge");

    /* ---- (c) NEGATIVE CONTROL: an UNSUSPENDED walk still takes the normal
     * path. A guard that parked every walk, not just suspended ones, would
     * strand every SSCAN in the worker while passing (a) and (b). ---- */
    init_redis(&op, &clcf, &ctx, &request, &pool);
    op.members_cb = members_callback;
    op.members_data = (void *) (uintptr_t) 0x51;
    op.rbuf = reply;
    op.rlen = sizeof(reply) - 1;
    op.is_scan = 1;
    connection.data = &op;
    reset_observations();

    op.suspended = 0;
    read.timedout = 0;
    read.timer_set = 0;
    read.active = 1;

    /* fill fails -> the normal path's first walk_finish. */
    ngx_test_redis_fill_result = NGX_ERROR;

    ngx_http_cache_turbo_redis_read_sscan(&read);

    CHECK(ngx_test_members_calls == 1,
          "an UNSUSPENDED walk must still reach walk_finish's TERMINAL "
          "callback: the guard covers parked walks only");
    CHECK(ngx_test_redis_done_calls == 1,
          "an UNSUSPENDED walk must still reach op_done exactly once");

    /* ---- (d) the disarm-FAILURE arm: `doomed:` with the op intact, and the
     * resume still tearing it down exactly once. ----
     *
     * This is the arm whose `doomed:` comment used to claim the connection was
     * "ALREADY disarmed". It is not: ngx_del_event refused, so the read event
     * is still registered -- which is why (a) and (b) above have to hold. */
    init_redis(&op, &clcf, &ctx, &request, &pool);
    op.members_cb = suspending_members_callback;
    op.members_data = (void *) (uintptr_t) 0x51;
    op.rbuf = reply;
    op.rlen = sizeof(reply) - 1;
    op.is_scan = 1;
    connection.data = &op;
    reset_observations();

    ngx_test_redis_fill_result = NGX_OK;
    ngx_test_redis_frame_scan_result = NGX_OK;
    ngx_test_redis_frame_scan_next = (ngx_int_t) (sizeof(reply) - 1);
    ngx_test_redis_parse_array_result = NGX_OK;
    ngx_test_redis_parse_cursor = "17";
    ngx_test_redis_parse_members = &one_member;
    ngx_test_redis_parse_nmembers = 1;

    sus_done = NULL;
    sus_done_data = NULL;
    sus_suspend_rc = NGX_ERROR;

    ngx_test_del_event_result = NGX_ERROR;    /* the disarm REFUSES */
    read.timedout = 0;
    read.timer_set = 1;
    read.active = 1;

    ngx_http_cache_turbo_redis_read_sscan(&read);

    CHECK(op.resume_doomed == 1 && op.suspended == 1,
          "the disarm-FAILURE arm must reach `doomed:`: parked, doomed, and "
          "waiting for the resume");
    CHECK(ngx_test_redis_done_calls == 0,
          "the disarm-FAILURE arm must leave the op INTACT: its UNLINK is "
          "already in flight and cannot be recalled");
    CHECK(read.active == 1,
          "the disarm-FAILURE arm leaves the read event REGISTERED -- this is "
          "the false invariant the `doomed:` comment used to assert, and the "
          "reason read_sscan needs a `suspended` entry guard at all");

    /* A stray event arriving on that still-registered read event must be inert
     * on THIS op, in exactly the state the failed disarm left it. */
    ngx_test_members_calls = 0;
    ngx_test_redis_done_calls = 0;
    read.timedout = 0;

    ngx_http_cache_turbo_redis_read_sscan(&read);

    CHECK(ngx_test_members_calls == 0 && ngx_test_redis_done_calls == 0,
          "a stray event on the UNDISARMABLE suspended connection must not "
          "tear the walk down: this is the concrete use-after-free the guard "
          "closes");

    /* And the resume -- the sole driver -- still finishes it exactly once. */
    ngx_test_del_event_result = NGX_OK;
    ngx_test_members_calls = 0;
    ngx_test_redis_done_calls = 0;

    op.sscan_key.len = 1;          /* a tag walk has a set key */
    ngx_http_cache_turbo_redis_sscan_resume(&op, NGX_ERROR);

    CHECK(op.suspended == 0,
          "the resume must clear `suspended`: the UNLINK has landed and "
          "nothing holds the op any more");
    CHECK(ngx_test_redis_done_calls == 1,
          "the doomed walk must be torn down EXACTLY once, by the resume");
    CHECK(ngx_test_members_calls == 1,
          "the resume's teardown must run the TERMINAL callback so the purge "
          "is reported INCOMPLETE rather than silently dropped");

    /* Restore the stubs for every later test. */
    ngx_test_del_event_result = NGX_OK;
    ngx_test_redis_parse_cursor = NULL;
    ngx_test_redis_parse_members = NULL;
    ngx_test_redis_parse_nmembers = 0;
    read.timedout = 0;
    reset_observations();
}


/*
 * TODO-UNLINK-REPLY-WINDOW / BLOCKER-A: the awaited page's completion must be
 * NEUTRALIZED when the request dies under it.
 *
 * The tagpurge lives in r->pool. The walk parks the request with
 * r->main->count++, which keeps a NORMALLY completing request alive -- but a
 * TERMINATE (worker graceful shutdown, client abort) does not honour that
 * refcount, so r->pool can be destroyed while the page's UNLINK is still in
 * flight on its own connection holding the tagpurge as completion data.
 *
 * The protocol that closes it: the completion is handed a TOKEN allocated from
 * the UNLINK op's own pool -- destroyed by op_done strictly after the completion
 * runs, so reading it is always safe -- and a cleanup on r->pool clears the
 * token's `alive` bit during teardown, before the memory goes. The completion
 * reads `alive` FIRST and, when clear, touches nothing that lived in r->pool.
 *
 * ⚠ SCOPE -- and the NAME says so. This asserts the token PROTOCOL only, using
 * test-local stand-ins (test_await_gone / test_await_completion); it does NOT
 * exercise the production completion. An earlier name,
 * `test_redis_await_token_survives_request_teardown`, read as though it did.
 * The production wiring is covered by the black-box runtime tests, and the walk
 * op's own request-teardown path now has direct unit coverage in
 * test_redis_walk_detach_on_request_teardown below.
 * ngx_http_cache_turbo_tag_purge_page_unlinked lives in purge.c, which this
 * shim does not extract; reaching it would need the real tagpurge_t, whose
 * fields this shim would have to redeclare by hand -- and a hand-copied struct
 * that drifts from the real one is precisely the divergence these shims exist
 * to rule out. What is pinned here is that clearing `alive` before the
 * completion runs is observable to it, and that the ordering works both ways.
 */
typedef struct {
    void      *tp;
    void      *cln;
    void      *page_pool;
    unsigned   alive:1;
} test_await_t;

static ngx_uint_t  test_await_touched_tp;
static ngx_uint_t  test_await_freed_pool;

static void
test_await_gone(void *data)
{
    test_await_t  *aw = data;

    aw->alive = 0;
    aw->tp = NULL;
}

static void
test_await_completion(void *data)
{
    test_await_t  *aw = data;

    if (!aw->alive) {
        if (aw->page_pool) {
            test_await_freed_pool++;
            aw->page_pool = NULL;
        }
        return;
    }

    test_await_touched_tp++;
    aw->alive = 0;
    if (aw->page_pool) {
        test_await_freed_pool++;
        aw->page_pool = NULL;
    }
}

static void
test_await_token_protocol_only(void)
{
    test_await_t  aw;
    int           tp_object = 0;
    int           pool_object = 0;

    /* --- request dies FIRST, completion arrives after --- */
    aw.tp = &tp_object;
    aw.cln = NULL;
    aw.page_pool = &pool_object;
    aw.alive = 1;
    test_await_touched_tp = 0;
    test_await_freed_pool = 0;

    test_await_gone(&aw);                 /* r->pool cleanup runs */
    test_await_completion(&aw);           /* UNLINK reply lands after */

    CHECK(test_await_touched_tp == 0,
          "a completion arriving after the request died must NOT dereference "
          "the tagpurge: it lives in the freed r->pool");
    CHECK(aw.tp == NULL,
          "the cleanup must drop the tagpurge pointer, not merely flag it");
    CHECK(test_await_freed_pool == 1,
          "the page scratch is a standalone pool the request teardown does not "
          "own, so the neutralized completion must still release it -- exactly "
          "once");

    /* --- completion arrives FIRST, request teardown after --- */
    aw.tp = &tp_object;
    aw.cln = NULL;
    aw.page_pool = &pool_object;
    aw.alive = 1;
    test_await_touched_tp = 0;
    test_await_freed_pool = 0;

    test_await_completion(&aw);           /* normal ordering */
    test_await_gone(&aw);                 /* request finalizes afterwards */

    CHECK(test_await_touched_tp == 1,
          "a completion on a LIVE request must settle the page normally");
    CHECK(test_await_freed_pool == 1,
          "the page scratch must be released exactly once on this ordering too");
}


/*
 * CT-SSCAN-TERMINATE-LEAK: the walk op must survive its request being
 * TERMINATED, and must release everything it owns when it does.
 *
 * redis_sscan builds the walk op from its OWN ngx_create_pool (not a child of
 * r->pool), sets op->request = r and parks the request with r->main->count++.
 * ngx_http_terminate_handler does NOT honour that park -- it forces r->count = 1
 * and frees the request regardless -- so before this fix the walk was left in
 * one of two wrong states:
 *
 *   (1) NOT suspended: the read timeout fired and walk_finish called
 *       cb(r, ...) + ngx_http_finalize_request(r, rc) on the freed request. A
 *       use-after-free.
 *   (2) SUSPENDED (after the disarm landed): the read timer was deleted and the
 *       read event taken off the poller, removing the last two wakeups that
 *       could drive the op to walk_finish -> op_done. The op pool, the Redis
 *       connection, its fd and the zone's varidx_inflight account leaked for
 *       the worker's lifetime, and op->request dangled.
 *
 * Both are closed by ONE r->pool cleanup, walk_detach, and one `detached` flag
 * every terminal path consults. That flag is a GUARD WITH FOUR EXITS, and each
 * is asserted separately below -- covering only the primary path is not
 * coverage of the guard.
 *
 * ⚠ op_done is STUBBED in this shim (it counts calls), so "reached op_done
 * exactly once" is what is observable here and what is asserted. That the real
 * op_done releases the pool, the connection/fd and varidx_inflight is its own
 * contract, already covered by its existing call sites; what this test pins is
 * that the detached walk REACHES it, exactly once, on every exit -- which is
 * precisely what was missing.
 */
static void
test_redis_walk_detach_on_request_teardown(void)
{
    ngx_http_cache_turbo_loc_conf_t  clcf;
    ngx_http_cache_turbo_ctx_t       ctx;
    ngx_http_cache_turbo_redis_op_t  op;
    ngx_http_request_t               request;
    ngx_connection_t                 connection;
    ngx_pool_t                       pool;
    ngx_event_t                      read, write;
    ngx_pool_cleanup_t               cln;

    /* ---- EXIT 1: an UNSUSPENDED walk is torn down INLINE ---------------- */

    init_request(&request, &connection, &pool, &read, &write);
    init_redis(&op, &clcf, &ctx, &request, &pool);
    op.members_cb = suspending_members_callback;
    op.members_data = (void *) (uintptr_t) 0x51;
    op.is_scan = 1;
    op.peer.connection = &connection;
    connection.data = &op;
    cln.handler = ngx_http_cache_turbo_redis_walk_detach;
    cln.data = &op;
    op.req_cln = &cln;
    reset_observations();

    /* The state redis_write leaves behind: a live read timer and a registered
     * read event on the walk's own connection. */
    read.timer_set = 1;
    read.active = 1;

    ngx_http_cache_turbo_redis_walk_detach(&op);

    CHECK(op.detached == 1,
          "the request-teardown cleanup must MARK the walk detached: that flag "
          "is what every terminal path consults to skip the callback and the "
          "finalize");
    CHECK(op.request == NULL,
          "the request-teardown cleanup must CLEAR op->request: the request is "
          "about to be freed, and every walk terminal reads this pointer");
    CHECK(op.members_cb == NULL && op.members_data == NULL,
          "the page callback and its data live in the freed r->pool, so both "
          "must be dropped, not merely flagged");
    CHECK(op.scan_status != NGX_OK,
          "a detached walk can never have completed its purge, so it must "
          "never report the tag as fully purged");

    /* Nothing else holds the op, so the teardown is IMMEDIATE -- this is what
     * releases the op pool, the Redis connection, its fd and the zone's
     * varidx_inflight account. */
    CHECK(ngx_test_redis_done_calls == 1,
          "an UNSUSPENDED detached walk must reach op_done exactly once and "
          "inline: nothing else holds the op, so deferring here is the leak "
          "this fix exists to close");

    /* And it must never reach the request. */
    CHECK(ngx_test_members_calls == 0,
          "a detached walk must NEVER call the page callback: its data lives "
          "in the freed r->pool");
    CHECK(ngx_test_finalize_calls == 0,
          "a detached walk must NEVER finalize a request: the request that "
          "parked it has already been freed");

    /* The connection must be quiet before op_done closes it: a timer still
     * armed on a closed connection's read event is a use-after-free of its
     * own. */
    CHECK(ngx_test_redis_done_timer_set == 0,
          "the detach must delete the walk's read TIMER before op_done closes "
          "the connection");
    CHECK(ngx_test_redis_done_active == 0,
          "the detach must take the walk's read EVENT off the poller before "
          "op_done closes the connection");

    /* The cleanup is running, so nginx has already removed the record: the op
     * must not keep a pointer op_done would later dereference. */
    CHECK(op.req_cln == NULL,
          "the running cleanup must drop its own record from the op, so a "
          "later op_done cannot neutralize a record nginx already released");

    /* Idempotence: a second run (a duplicated cleanup, a re-entry) must not
     * double-free by reaching op_done twice. */
    ngx_http_cache_turbo_redis_walk_detach(&op);
    CHECK(ngx_test_redis_done_calls == 1,
          "the detach must be idempotent: a second invocation must NOT reach "
          "op_done again, which would double-destroy the op pool");

    /* ---- EXIT 2: a SUSPENDED walk DEFERS its teardown ------------------- */
    /*
     * The ordering hazard. A page's UNLINK is in flight on a DIFFERENT
     * connection and holds this op as its completion data through
     * tp->page_resume_data. Destroying op->pool here would leave that pending
     * completion pointing at freed memory -- strictly worse than the leak. So
     * this arm records the doom and tears down NOTHING; sscan_resume, which is
     * guaranteed to run, does it at the first moment nothing references the op.
     */
    init_request(&request, &connection, &pool, &read, &write);
    init_redis(&op, &clcf, &ctx, &request, &pool);
    op.members_cb = suspending_members_callback;
    op.members_data = (void *) (uintptr_t) 0x51;
    op.is_scan = 1;
    op.peer.connection = &connection;
    connection.data = &op;
    cln.handler = ngx_http_cache_turbo_redis_walk_detach;
    cln.data = &op;
    op.req_cln = &cln;
    op.suspended = 1;                    /* a page's UNLINK is in flight */
    reset_observations();
    read.timer_set = 1;
    read.active = 1;

    ngx_http_cache_turbo_redis_walk_detach(&op);

    CHECK(op.detached == 1,
          "a suspended walk must be marked detached too: the request is gone "
          "either way");
    CHECK(op.request == NULL,
          "a suspended walk's op->request must be cleared as well -- the "
          "pending completion's resume runs long after the request is freed");
    CHECK(ngx_test_redis_done_calls == 0,
          "a SUSPENDED detached walk must NOT be torn down inline: the page's "
          "UNLINK still holds the op through page_resume_data, and freeing it "
          "here is a use-after-free strictly worse than the leak");
    CHECK(op.suspended == 1,
          "the detach must leave the walk SUSPENDED, so the guaranteed resume "
          "is not dropped as a resume for an unsuspended walk");
    CHECK(op.resume_doomed == 1,
          "the detach must record the doom for the resume to act on");

    /* ---- EXIT 3: the deferred teardown actually happens at the resume --- */

    op.sscan_key.len = 1;          /* a tag walk has a set key */
    ngx_http_cache_turbo_redis_sscan_resume(&op, NGX_OK);

    CHECK(ngx_test_redis_done_calls == 1,
          "the resume of a DETACHED walk must reach op_done exactly once: this "
          "is the deferred teardown, and skipping it is the leak");
    CHECK(ngx_test_members_calls == 0,
          "the resume of a detached walk must not call the page callback");
    CHECK(ngx_test_finalize_calls == 0,
          "the resume of a detached walk must not finalize a request: there "
          "is none");
    CHECK(op.suspended == 0,
          "the resume must clear the suspension it consumed");

    /* ---- EXIT 3b: the resume's detached arm must not DEPEND on the doom ---
     *
     * The case above cannot discriminate on its own, and saying so matters.
     * walk_detach sets resume_doomed, so with the detached arm compiled out the
     * resume falls through to walk_finish -- whose OWN detached guard reaches
     * op_done once anyway. Identical observables: vacuous.
     *
     * The observable unique to the resume's detached arm is what it does for a
     * detached walk that is NOT doomed. That state is built by hand here:
     * walk_detach dooms every suspended walk it detaches, so today's code does
     * not produce it. It models a walk detached through any future path that
     * does not set resume_doomed. Without the detached arm,
     * rc == NGX_OK and resume_doomed == 0 route this straight into
     * sscan_advance, which issues ANOTHER SSCAN page on a connection that is
     * being torn down, for a request that no longer exists -- and never reaches
     * op_done at all. That is the leak, back in full. */
    init_request(&request, &connection, &pool, &read, &write);
    init_redis(&op, &clcf, &ctx, &request, &pool);
    op.members_cb = suspending_members_callback;
    op.members_data = (void *) (uintptr_t) 0x51;
    op.is_scan = 1;
    op.peer.connection = &connection;
    connection.data = &op;
    reset_observations();

    /* The post-detach state, with the doom deliberately absent. */
    op.detached = 1;
    op.request = NULL;
    op.members_cb = NULL;
    op.members_data = NULL;
    op.suspended = 1;
    op.resume_doomed = 0;
    op.resume_cursor.data = op.resume_cursor_buf;
    op.resume_cursor.len = 2;
    op.resume_cursor_buf[0] = '1';
    op.resume_cursor_buf[1] = '7';

    op.sscan_key.len = 1;          /* a tag walk has a set key */
    ngx_http_cache_turbo_redis_sscan_resume(&op, NGX_OK);

    CHECK(ngx_test_redis_done_calls == 1,
          "a DETACHED walk's resume must reach op_done even when it is not "
          "doomed: the detached check has to precede the rc/doom check, or an "
          "undoomed detached walk advances to another page instead of being "
          "torn down and leaks its pool, connection and fd");
    /* THE discriminating assertion. op_done alone cannot separate the two: an
     * advance that fails to build its next page falls into walk_finish, whose
     * detached guard reaches op_done once anyway -- identical count, vacuous.
     * Only sscan_advance rotates the page pool here, so the rotation count is
     * the one observable that says whether the walk ADVANCED at all. */
    CHECK(ngx_test_rotation_calls == 0,
          "a DETACHED walk's resume must NOT enter sscan_advance: it rotates "
          "the page pool and tries to issue another SSCAN on a connection being "
          "torn down, for a request that no longer exists");
    CHECK(ngx_test_finalize_calls == 0,
          "an undoomed detached resume must still not finalize a request");

    /* ---- EXIT 4: walk_finish, reached by any other terminal path -------- */
    /*
     * read_sscan's timeout, a malformed reply, a peer close, op_fail: every
     * remaining terminal path in the file routes through walk_finish. Its
     * detached guard is the ONE edit that makes "a detached walk never calls
     * the callback and never finalizes" total.
     */
    init_request(&request, &connection, &pool, &read, &write);
    init_redis(&op, &clcf, &ctx, &request, &pool);
    op.members_cb = suspending_members_callback;
    op.members_data = (void *) (uintptr_t) 0x51;
    op.is_scan = 1;
    op.peer.connection = &connection;
    connection.data = &op;
    reset_observations();
    read.timer_set = 1;
    read.active = 1;

    /* The state the cleanup leaves behind, reached now by a LATER wakeup.
     *
     * ⚠ members_cb is deliberately left SET here, even though walk_detach also
     * clears it. Two reasons, and both matter:
     *   - it makes the mutant OBSERVABLE. With the guard compiled out,
     *     walk_finish calls cb(r, ...) and the assertion below counts it and
     *     reports; with members_cb NULLed the mutant would segfault on the
     *     call instead, and a crash is not a named assertion going red.
     *   - it is the STRONGER contract. `detached` alone must be sufficient to
     *     stop walk_finish -- the guard must not be relying on members_cb
     *     having been cleared as well, or a future path that sets detached
     *     without clearing the callback silently reopens the hole.
     *
     * op.request likewise stays pointing at the live stack request rather than
     * being NULLed as walk_detach leaves it. Same reason: `detached` must be
     * sufficient ON ITS OWN, and a mutant that runs off a NULL r crashes
     * inside walk_finish before any assertion can be reported -- a segfault is
     * not a named test going red. Keeping r live lets the mutated walk_finish
     * complete, so the callback call and the finalize are both COUNTED and the
     * assertions below name exactly what went wrong. */
    op.detached = 1;

    ngx_http_cache_turbo_redis_walk_finish(&op, NULL, 0);

    CHECK(ngx_test_members_calls == 0,
          "walk_finish on a DETACHED walk must not call the page callback: it "
          "was cleared with the request, and calling through it is the "
          "use-after-free this guard exists to prevent");
    CHECK(ngx_test_finalize_calls == 0,
          "walk_finish on a DETACHED walk must not finalize: op->request is "
          "NULL and the request memory is already gone");
    CHECK(ngx_test_redis_done_calls == 1,
          "walk_finish on a detached walk must STILL reach op_done exactly "
          "once -- skipping the callback must not also skip the teardown, or "
          "the guard trades the use-after-free back for the leak");
    CHECK(read.timer_set == 0 && read.active == 0,
          "walk_finish's detached arm must disarm the connection before "
          "op_done closes it");
    reset_observations();
}


/*
 * CT-SSCAN-TERMINATE-LEAK (round 3): the deferred teardown must ACTUALLY RUN
 * when the request is terminated.
 *
 * This is the seam the earlier revision left open, and it is worth stating
 * precisely because the code read as though it were closed:
 *
 *   - redis.c's walk_detach, on a SUSPENDED walk, deliberately tears down
 *     NOTHING. It cannot: the page's UNLINK is in flight on a DIFFERENT
 *     connection and holds the walk op as its completion data, so destroying
 *     op->pool there is a use-after-free strictly worse than the leak. It
 *     records the doom and defers the whole teardown to the walk's
 *     continuation.
 *   - purge.c's await_gone, ALSO registered on r->pool, clears the token's
 *     `alive` bit.
 *   - the UNLINK's completion then arrives and takes its `!alive` arm.
 *
 * The old `!alive` arm destroyed the page scratch and RETURNED. It never
 * reached the continuation -- correctly refusing to read the freed tagpurge
 * that held tp->page_resume, but thereby never reaching op_done either. So the
 * teardown walk_detach deferred simply never happened, and the walk op's pool,
 * its Redis connection, its fd and the zone's varidx_inflight account leaked
 * for the worker's lifetime: exactly the failure mode this whole change exists
 * to close, surviving inside the fix for it.
 *
 * "del_many_cb fires its completion exactly once from every terminal path" is
 * true, and was cited as the guarantee that the resume runs. It is a guarantee
 * about the COMPLETION, not about the RESUME: the completion's request-is-gone
 * arm was a dead end.
 *
 * The closure: the continuation is MIRRORED into the await token at suspension
 * time, alongside the page scratch and for the same reason -- the token lives
 * in the UNLINK op's own pool, which outlives r->pool, so the `!alive` arm can
 * still reach it. Ownership follows the page_pool discipline exactly: whichever
 * arm runs consumes the pointer and NULLs it, and `alive` makes the two arms
 * mutually exclusive.
 *
 * Every exit is enumerated and asserted below, including the two that must NOT
 * change:
 *
 *   EXIT A  terminated + suspended: the completion runs the mirrored
 *           continuation and the detached walk reaches op_done EXACTLY ONCE,
 *           without touching the request, walk_finish's callback or finalize
 *   EXIT B  the cleanup-add FAILURE path: no continuation is mirrored, because
 *           that arm unsuspends the walk and hands the error back
 *           synchronously -- a mirror there would be a second teardown
 *   EXIT C  NEGATIVE CONTROL, the still-LIVE completion: unchanged. It settles
 *           the page and consumes tp->page_resume, and must NOT also fire the
 *           token's mirror
 *   EXIT D  NEGATIVE CONTROL, ordering: completion first, teardown after. The
 *           deregistered cleanup must not fire a second continuation
 */
static ngx_uint_t  test_ct_resume_calls;
static void       *test_ct_resume_data;
static ngx_int_t   test_ct_resume_rc;

static void
test_ct_recording_resume(void *opaque, ngx_int_t rc)
{
    test_ct_resume_calls++;
    test_ct_resume_data = opaque;
    test_ct_resume_rc = rc;
}

static void
test_ct_reset(void)
{
    test_ct_resume_calls = 0;
    test_ct_resume_data = NULL;
    test_ct_resume_rc = 12345;
    ngx_test_page_settle_calls = 0;
    ngx_test_page_settle_result = NGX_OK;
    ngx_test_destroy_pool_calls = 0;
    ngx_test_last_destroyed_pool = NULL;
}

static void
test_redis_terminated_await_runs_deferred_teardown(void)
{
    ngx_http_cache_turbo_tagpurge_t        tp;
    ngx_http_cache_turbo_tagpurge_await_t  aw;
    ngx_pool_cleanup_t                     cln;
    ngx_pool_t                             page_pool;

    /* ---- EXIT A: terminated request, suspended walk ------------------- */
    /*
     * The state purge.c leaves at suspension: the token mirrors the page
     * scratch AND the walk's continuation. Then the request is terminated and
     * BOTH r->pool cleanups run -- walk_detach (redis.c, covered above) and
     * await_gone (extracted here) -- and the UNLINK reply lands afterwards.
     */
    test_ct_reset();
    memset(&tp, 0, sizeof(tp));
    memset(&aw, 0, sizeof(aw));

    tp.page_pool = &page_pool;
    tp.page_resume = test_ct_recording_resume;
    tp.page_resume_data = (void *) (uintptr_t) 0xA11;
    tp.page_await = &aw;

    cln.handler = ngx_http_cache_turbo_tag_purge_await_gone;
    cln.data = &aw;

    aw.tp = &tp;
    aw.cln = &cln;
    aw.page_pool = &page_pool;
    aw.resume = tp.page_resume;
    aw.resume_data = tp.page_resume_data;
    aw.alive = 1;

    /* The request's teardown. */
    ngx_http_cache_turbo_tag_purge_await_gone(&aw);

    CHECK(aw.alive == 0,
          "the r->pool cleanup must clear the token's liveness bit before the "
          "tagpurge memory is released");
    CHECK(aw.tp == NULL,
          "the r->pool cleanup must drop the tagpurge pointer, not merely flag "
          "it");
    CHECK(aw.resume == test_ct_recording_resume,
          "the r->pool cleanup must NOT drop the mirrored continuation: it is "
          "the ONLY remaining route to the detached walk's deferred op_done, "
          "and it points at the walk op, which does not live in r->pool");
    CHECK(test_ct_resume_calls == 0,
          "the cleanup itself must not run the continuation: the UNLINK is "
          "still in flight and still holds the walk op");

    /* The UNLINK reply, arriving on a request that no longer exists. */
    ngx_http_cache_turbo_tag_purge_page_unlinked(&aw, NGX_OK);

    /* THE assertion this round exists for. A count, not a boolean: 0 is the
     * leak that shipped, 2 is a double teardown that destroys the op pool
     * twice, and only 1 is correct. Nothing else on this path calls it. */
    CHECK(test_ct_resume_calls == 1,
          "a completion arriving on a TERMINATED request must run the walk's "
          "mirrored continuation EXACTLY ONCE: walk_detach's suspended arm "
          "tore down nothing and deferred the whole teardown to it, so 0 leaks "
          "the op pool, the Redis connection, its fd and the zone's "
          "varidx_inflight account for the worker's lifetime");
    CHECK(test_ct_resume_data == (void *) (uintptr_t) 0xA11,
          "the continuation must be handed the WALK OP it was mirrored with, "
          "not the token: sscan_resume dereferences it as the op");
    CHECK(test_ct_resume_rc != NGX_OK,
          "no page was settled and the walk can never complete this purge, so "
          "the continuation must not be told the page succeeded");
    CHECK(ngx_test_page_settle_calls == 0,
          "the completion must NOT settle the page on a terminated request: "
          "the tagpurge, the tag key and the member array all died with "
          "r->pool");
    CHECK(ngx_test_destroy_pool_calls == 1
              && ngx_test_last_destroyed_pool == &page_pool,
          "the page scratch is a standalone pool the request teardown does not "
          "own, so the completion must still release it -- exactly once");
    CHECK(aw.page_pool == NULL,
          "the completion must consume the page-scratch mirror, so a second "
          "invocation cannot double-destroy it");
    CHECK(aw.resume == NULL && aw.resume_data == NULL,
          "the completion must CONSUME the continuation mirror under the same "
          "one-owner discipline as page_pool: leaving it set is a second "
          "op_done waiting to happen");

    /* Idempotence, the direct check: a duplicated completion must find both
     * mirrors already consumed and do nothing. */
    ngx_http_cache_turbo_tag_purge_page_unlinked(&aw, NGX_OK);
    CHECK(test_ct_resume_calls == 1,
          "a second completion must not run the continuation again: op_done "
          "twice double-destroys the walk op's pool");
    CHECK(ngx_test_destroy_pool_calls == 1,
          "a second completion must not destroy the page scratch again");

    /* ---- EXIT B: the ngx_pool_cleanup_add FAILURE path ---------------- */
    /*
     * purge.c cannot register the cleanup, so it leaves the token DEAD up
     * front, unsuspends the walk by hand and returns NGX_ERROR as the page
     * callback's verdict. read_sscan drives the walk to its own terminal from
     * there, which reaches op_done on its own -- so this arm must NOT mirror
     * the continuation. If it did, the later !alive completion would call
     * op_done a SECOND time on an op already destroyed.
     *
     * The token's remaining job on this path is exactly the page scratch, and
     * this asserts both halves.
     */
    test_ct_reset();
    memset(&aw, 0, sizeof(aw));

    /* The state that arm leaves behind, verbatim. */
    aw.alive = 0;
    aw.page_pool = &page_pool;
    aw.resume = NULL;
    aw.resume_data = NULL;

    ngx_http_cache_turbo_tag_purge_page_unlinked(&aw, NGX_OK);

    CHECK(test_ct_resume_calls == 0,
          "the cleanup-add failure path unsuspends the walk and hands the "
          "error back synchronously, so its walk reaches op_done through its "
          "own terminal: running a mirrored continuation here would be a "
          "SECOND teardown of an op already destroyed");
    CHECK(ngx_test_destroy_pool_calls == 1
              && ngx_test_last_destroyed_pool == &page_pool,
          "the cleanup-add failure path still hands the page scratch to the "
          "completion, which must release it exactly once");
    CHECK(ngx_test_page_settle_calls == 0,
          "a dead token must never settle the page, however it came to be "
          "dead");

    /* ---- EXIT C: NEGATIVE CONTROL, the still-LIVE completion ---------- */
    /*
     * The normal path, unchanged. This is the control against an over-broad
     * change: a completion that ran the token's mirror unconditionally would
     * fire the continuation TWICE here (once from the mirror, once from
     * tp->page_resume) and destroy the op pool twice. The live arm must
     * consume tp->page_resume and NULL the mirror without running it.
     */
    test_ct_reset();
    memset(&tp, 0, sizeof(tp));
    memset(&aw, 0, sizeof(aw));

    tp.page_pool = &page_pool;
    tp.page_resume = test_ct_recording_resume;
    tp.page_resume_data = (void *) (uintptr_t) 0xB22;
    tp.page_await = &aw;

    cln.handler = ngx_http_cache_turbo_tag_purge_await_gone;
    cln.data = &aw;

    aw.tp = &tp;
    aw.cln = &cln;
    aw.page_pool = &page_pool;
    aw.resume = tp.page_resume;
    aw.resume_data = tp.page_resume_data;
    aw.alive = 1;

    ngx_test_page_settle_result = NGX_OK;

    ngx_http_cache_turbo_tag_purge_page_unlinked(&aw, NGX_OK);

    CHECK(ngx_test_page_settle_calls == 1,
          "a completion on a LIVE request must settle the page: this is the "
          "path the whole suspension exists to reach");
    CHECK(test_ct_resume_calls == 1,
          "the LIVE path must resume the walk exactly once -- through "
          "tp->page_resume, not additionally through the token's mirror");
    CHECK(test_ct_resume_data == (void *) (uintptr_t) 0xB22
              && test_ct_resume_rc == NGX_OK,
          "the live resume carries the SETTLED page's verdict, not the "
          "terminated path's abandon");
    CHECK(aw.resume == NULL && aw.resume_data == NULL,
          "the live arm must consume the token's mirror too: the two arms are "
          "mutually exclusive and exactly one teardown may survive");
    CHECK(aw.page_pool == NULL,
          "the live arm hands the page scratch to settle() through the "
          "tagpurge, so it must drop the token's mirror first");
    CHECK(cln.handler == NULL && aw.cln == NULL,
          "the live completion must deregister the r->pool cleanup on its way "
          "out: it now owns the teardown, and leaving the handler armed would "
          "clear `alive` on a token whose op pool is about to be destroyed");
    CHECK(tp.page_await == NULL,
          "the settled page must be unregistered from the tagpurge");

    /* ---- EXIT D: NEGATIVE CONTROL, completion FIRST, teardown after --- */
    /*
     * The other ordering. The live completion above deregistered the cleanup,
     * so the request's later teardown finds nothing to run. This is verified
     * by actually driving the cleanup slot the way ngx_destroy_pool does --
     * `if (handler) handler(data)` -- rather than by assuming it.
     *
     * `alive` is re-raised first purely as a tripwire. EXIT C's live arm
     * cleared it on its way out, so a handler that DID still run would be
     * invisible; with the bit raised, ngx_http_cache_turbo_tag_purge_await_gone
     * clearing it is the observable that proves the deregistration happened.
     * The op pool `aw` lives in is destroyed by the continuation EXIT C already
     * ran, so a surviving handler would be writing through a dangling token --
     * exactly the use-after-free the deregistration exists to prevent.
     */
    aw.alive = 1;

    if (cln.handler != NULL) {
        cln.handler(cln.data);
    }

    CHECK(aw.alive == 1,
          "the live completion must have DEREGISTERED the r->pool cleanup: a "
          "handler still armed here writes `alive` through a token whose op "
          "pool the completion's continuation already destroyed");
    CHECK(test_ct_resume_calls == 1,
          "a request finalizing AFTER its completion must not produce a second "
          "continuation: the completion deregistered the cleanup");
}


/*
 * CT-SCANDEL-TERMINATE-LEAK: the SCAN-del keyspace walk must register the same
 * request-teardown detach the SSCAN walk does.
 *
 * scan_del builds its walk op from its OWN ngx_create_pool (not a child of
 * r->pool), sets op->request = r and parks the request with r->main->count++.
 * ngx_http_terminate_handler does NOT honour that park -- it forces r->count = 1
 * and frees the request regardless. Before this fix scan_del registered no
 * r->pool cleanup at all, so op->request dangled at freed memory and the walk's
 * remaining wakeups drove walk_finish into cb(r, ...) plus
 * ngx_http_finalize_request(r, rc) on the freed request: a use-after-free, the
 * same defect arm PR #493 closed for SSCAN.
 *
 * This walk has NO leak arm. It has no per-page awaited sub-operation, so it
 * never suspends, and walk_detach's unsuspended arm tears it down inline --
 * the only state a SCAN-del walk can be detached in. That is asserted below
 * too, because a future change that made this walk suspend would silently
 * inherit the SSCAN walk's deferral obligation.
 *
 * scan_del is EXTRACTED from production, not modelled: a hand-written
 * "does it register a cleanup?" assertion would pass forever regardless of
 * what src/ngx_http_cache_turbo_redis.c actually does.
 *
 * The registration is a guard with three exits and each is asserted on a value
 * ONLY that exit writes:
 *
 *   A: the success path         -> a record exists, carrying walk_detach and
 *                                  the op, mirrored into op->req_cln, and the
 *                                  request is parked.
 *   B: cleanup_add returns NULL -> NGX_ERROR, the request is NOT parked, and
 *                                  the launch is never attempted.
 *   C: the launch fails         -> NGX_ERROR, the record is NEUTRALIZED and
 *                                  op->req_cln cleared, and no park.
 */
static void
test_redis_scan_del_registers_walk_detach(void)
{
    ngx_int_t                         rc;
    ngx_http_cache_turbo_loc_conf_t   clcf;
    ngx_http_cache_turbo_ctx_t        ctx;
    ngx_http_cache_turbo_redis_op_t   op;
    ngx_http_request_t                request;
    ngx_connection_t                  connection;
    ngx_pool_t                        pool;
    ngx_event_t                       read, write;

    /* ---- EXIT A: the SUCCESS path registers the detach ----------------- */

    init_request(&request, &connection, &pool, &read, &write);
    init_redis(&op, &clcf, &ctx, &request, &pool);
    reset_observations();

    /* scan_del's own preconditions: L2 on, and a NON-EMPTY key prefix (an
     * empty one is refused before any of this, as SCAN MATCH * over a shared
     * keyspace). */
    clcf.redis_enable = 1;
    ngx_str_set(&clcf.redis_prefix, "ct:");

    /* Let the per-page pool, its reply buffer and the SCAN command all
     * succeed, so the walk reaches the registration rather than bailing in one
     * of the allocation arms above it. */
    ngx_test_rotation_ok = 1;
    ngx_test_launch_result = NGX_OK;

    rc = ngx_http_cache_turbo_redis_scan_del(&request, &clcf,
             counting_members_callback, (void *) (uintptr_t) 0x5c);

    CHECK(rc == NGX_DONE,
          "a launched SCAN-del walk must return NGX_DONE: it has parked the "
          "request and owns its completion");

    /* THE assertion this item exists for. ngx_test_cleanup_count is written by
     * nothing but a real ngx_pool_cleanup_add call, so it cannot be satisfied
     * by the unpatched scan_del, which called it zero times. */
    CHECK(ngx_test_cleanup_count == 1,
          "scan_del must register EXACTLY ONE r->pool cleanup: the walk op is "
          "built from its own pool and the r->main->count++ park does not "
          "survive a TERMINATE, so without it op->request dangles at freed "
          "memory");
    CHECK(ngx_test_cleanups[0].handler
              == ngx_http_cache_turbo_redis_walk_detach,
          "the registered record must carry walk_detach: a record with any "
          "other handler does not clear op->request, and one with a NULL "
          "handler is skipped by nginx entirely");
    CHECK(ngx_test_cleanups[0].data == &ngx_test_scan_op,
          "the record must carry THIS walk's op: the handler's whole job is "
          "to detach that op from the request being freed");
    CHECK(ngx_test_scan_op.req_cln == &ngx_test_cleanups[0],
          "the op must mirror its own record, so op_done can neutralize the "
          "cleanup on every path that destroys the op");
    CHECK(ngx_test_scan_op.request == &request,
          "the walk must still hold its request on the success path: the "
          "detach is armed, not fired");
    CHECK(request.main->count == 2,
          "a launched walk must PARK the request exactly once (1 -> 2): the "
          "walk owns the finalize its completion issues");

    /* The SCAN-del walk has no awaited sub-operation, so it can only ever be
     * detached UNSUSPENDED -- the arm walk_detach tears down inline. A change
     * that made this walk suspend would inherit the SSCAN walk's deferred
     * teardown obligation, and this pins that it has not happened yet. */
    CHECK(ngx_test_scan_op.suspended == 0,
          "a freshly launched SCAN-del walk must NOT be suspended: this walk "
          "has no per-page awaited sub-operation, so walk_detach's inline "
          "teardown arm is the only one it can reach");

    /* ---- EXIT B: ngx_pool_cleanup_add FAILS ---------------------------- */

    /* Re-init ALL the fixtures, not just the request: scan_del reads clcf, and
     * carrying EXIT A's copy forward would surface a future clcf dependency as
     * "EXIT A leaked into EXIT B" rather than as the real change. */
    init_request(&request, &connection, &pool, &read, &write);
    init_redis(&op, &clcf, &ctx, &request, &pool);
    reset_observations();
    clcf.redis_enable = 1;
    ngx_str_set(&clcf.redis_prefix, "ct:");
    ngx_test_rotation_ok = 1;
    ngx_test_launch_result = NGX_OK;
    ngx_test_cleanup_add_fails = 1;

    rc = ngx_http_cache_turbo_redis_scan_del(&request, &clcf,
             counting_members_callback, (void *) (uintptr_t) 0x5c);

    CHECK(rc == NGX_ERROR,
          "a cleanup slot that cannot be allocated must be FATAL to the walk: "
          "proceeding would reinstate exactly the use-after-free this closes");
    /* ngx_test_launch_calls is written only by the launch stub, so it
     * discriminates 'refused before launching' from 'launched then unwound' --
     * both of which return NGX_ERROR. */
    CHECK(ngx_test_launch_calls == 0,
          "the walk must be refused BEFORE the launch: a launched op with no "
          "detach registered is the very state this fix forbids");
    CHECK(request.main->count == 1,
          "a refused walk must NOT park the request: nothing will ever issue "
          "the matching finalize");
    CHECK(ngx_test_destroy_pool_calls == 2,
          "the refused walk must release BOTH its pools -- the per-page pool "
          "and the op pool -- not just the one it allocated last");

    /* ---- EXIT C: the LAUNCH fails after the record is registered -------- */

    init_request(&request, &connection, &pool, &read, &write);
    init_redis(&op, &clcf, &ctx, &request, &pool);
    reset_observations();
    clcf.redis_enable = 1;
    ngx_str_set(&clcf.redis_prefix, "ct:");
    ngx_test_rotation_ok = 1;
    ngx_test_launch_result = NGX_ERROR;

    rc = ngx_http_cache_turbo_redis_scan_del(&request, &clcf,
             counting_members_callback, (void *) (uintptr_t) 0x5c);

    CHECK(rc == NGX_ERROR,
          "a walk whose launch failed must report failure to its caller");
    CHECK(ngx_test_cleanup_count == 1,
          "the record WAS registered before the launch: registering after it "
          "would leave a failed launch's op_fail -> walk_finish path running "
          "with no detach armed");
    /* cln->handler is the discriminating value: nginx runs a record whose
     * handler is non-NULL and skips one whose handler is NULL. This op's pool
     * is destroyed below, so a surviving handler is a use-after-free at the
     * request's own teardown -- a NULL here is the ONLY safe state, and only
     * the cancel arm writes it. */
    CHECK(ngx_test_cleanups[0].handler == NULL,
          "a failed launch must NEUTRALIZE the record it registered: the op "
          "pool is destroyed on this path, so a record left armed would run "
          "walk_detach against freed memory at the request's teardown");
    CHECK(ngx_test_scan_op.req_cln == NULL,
          "the op must drop its mirror too, so nothing can reuse a record "
          "this path has already disarmed");
    CHECK(request.main->count == 1,
          "a failed launch must NOT leave the request parked: no completion "
          "will ever run to release it");
    CHECK(ngx_test_destroy_pool_calls == 2,
          "the unwound walk must release BOTH its pools");
    reset_observations();
    memset(&ngx_test_scan_op, 0, sizeof(ngx_test_scan_op));
}

/*
 * GET-WRONG-KEY: the L2 key-binding envelope. Both real get_finish twins must
 * hand downstream ONLY the CTB5 bytes of a value bound to the digest the GET
 * asked for, and must route everything else -- another key's digest, a bad
 * magic, a value too short to carry an envelope, an envelope with no payload
 * -- down the existing invalid-blob path: NGX_OK, no blob, no allocation.
 */
#define TEST_L2ENV_PAYLOAD      "CTB5blob"
#define TEST_L2ENV_PAYLOAD_LEN  (sizeof(TEST_L2ENV_PAYLOAD) - 1)

typedef struct {
    const char  *name;
    const char  *magic;     /* 4 bytes */
    size_t       len;       /* value length handed to get_finish */
    int          flip;      /* digest byte to corrupt, or -1 */
    int          bound;     /* 1: must yield the stripped payload */
} test_l2env_case_t;

static const test_l2env_case_t  test_l2env_cases[] = {
    { "bound", "CTK1",
      NGX_HTTP_CACHE_TURBO_L2ENV_LEN + TEST_L2ENV_PAYLOAD_LEN, -1, 1 },
    { "digest-first-byte", "CTK1",
      NGX_HTTP_CACHE_TURBO_L2ENV_LEN + TEST_L2ENV_PAYLOAD_LEN, 0, 0 },
    { "digest-last-byte", "CTK1",
      NGX_HTTP_CACHE_TURBO_L2ENV_LEN + TEST_L2ENV_PAYLOAD_LEN, 31, 0 },
    { "bad-magic", "CTK2",
      NGX_HTTP_CACHE_TURBO_L2ENV_LEN + TEST_L2ENV_PAYLOAD_LEN, -1, 0 },
    { "short-35", "CTK1", NGX_HTTP_CACHE_TURBO_L2ENV_LEN - 1, -1, 0 },
    { "envelope-only-36", "CTK1", NGX_HTTP_CACHE_TURBO_L2ENV_LEN, -1, 0 },
};

static void
test_l2env_hash(u_char hash[32])
{
    size_t  i;

    for (i = 0; i < 32; i++) {
        hash[i] = (u_char) (0xa0 + i);
    }
}

/* Lay out the FULL envelope + payload in buf whatever c->len says, so a
 * length check that is skipped reads bytes that would otherwise match. */
static void
test_l2env_value(u_char *buf, const u_char hash[32],
    const test_l2env_case_t *c)
{
    memcpy(buf, c->magic, NGX_HTTP_CACHE_TURBO_L2ENV_MAGIC_LEN);
    memcpy(buf + NGX_HTTP_CACHE_TURBO_L2ENV_MAGIC_LEN, hash, 32);
    if (c->flip >= 0) {
        buf[NGX_HTTP_CACHE_TURBO_L2ENV_MAGIC_LEN + c->flip] ^= 0x01;
    }
    memcpy(buf + NGX_HTTP_CACHE_TURBO_L2ENV_LEN, TEST_L2ENV_PAYLOAD,
           TEST_L2ENV_PAYLOAD_LEN);
}

static void
check_l2env_outcome(const char *backend, const test_l2env_case_t *c,
    ngx_http_cache_turbo_ctx_t *ctx, ngx_uint_t arm_calls,
    ngx_uint_t done_calls)
{
    char  msg[192];
    int   n;

    if (c->bound) {
        n = snprintf(msg, sizeof(msg), "%s GET %s: a key-bound envelope must "
                     "yield exactly the stripped CTB5 bytes", backend, c->name);
        CHECK(n > 0 && ctx->l2_result == NGX_OK && ctx->l2_done == 1
                  && ctx->l2_blob != NULL
                  && ctx->l2_blob_len == TEST_L2ENV_PAYLOAD_LEN
                  && memcmp(ctx->l2_blob, TEST_L2ENV_PAYLOAD,
                            TEST_L2ENV_PAYLOAD_LEN) == 0,
              msg);
        n = snprintf(msg, sizeof(msg), "%s GET %s: only the stripped bytes "
                     "may be copied (pnalloc == len - L2ENV_LEN)", backend,
                     c->name);
        CHECK(n > 0 && ngx_test_pnalloc_used
                  == c->len - NGX_HTTP_CACHE_TURBO_L2ENV_LEN,
              msg);
    } else {
        n = snprintf(msg, sizeof(msg), "%s GET %s: a rejected L2 value must "
                     "take the invalid-blob path", backend, c->name);
        CHECK(n > 0 && ctx->l2_result == NGX_OK && ctx->l2_done == 1
                  && ctx->l2_blob == NULL && ctx->l2_blob_len == 0,
              msg);
        n = snprintf(msg, sizeof(msg), "%s GET %s: a rejected L2 value must "
                     "not allocate", backend, c->name);
        CHECK(n > 0 && ngx_test_pnalloc_used == 0, msg);
    }

    n = snprintf(msg, sizeof(msg), "%s GET %s: an answered GET must resume "
                 "once and arm no backoff", backend, c->name);
    CHECK(n > 0 && arm_calls == 0 && done_calls == 1
              && ngx_test_phase_calls == 1 && ngx_test_finalize_calls == 1,
          msg);
}

static void
test_l2env_strip_direct(void)
{
    u_char       hash[32], buf[NGX_HTTP_CACHE_TURBO_L2ENV_LEN + 16];
    u_char      *value;
    size_t       len;
    ngx_int_t    rc;

    test_l2env_hash(hash);
    test_l2env_value(buf, hash, &test_l2env_cases[0]);

    value = buf;
    len = NGX_HTTP_CACHE_TURBO_L2ENV_LEN + TEST_L2ENV_PAYLOAD_LEN;
    rc = ngx_http_cache_turbo_l2env_strip(hash, &value, &len);
    CHECK(rc == NGX_OK && value == buf + NGX_HTTP_CACHE_TURBO_L2ENV_LEN
              && len == TEST_L2ENV_PAYLOAD_LEN,
          "l2env_strip must advance a key-bound value past its 36 bytes");

    /* The bytes after the envelope still match, so only the length gate can
     * refuse this: an envelope with no payload is not an object. */
    value = buf;
    len = NGX_HTTP_CACHE_TURBO_L2ENV_LEN;
    rc = ngx_http_cache_turbo_l2env_strip(hash, &value, &len);
    CHECK(rc != NGX_OK && value == buf
              && len == NGX_HTTP_CACHE_TURBO_L2ENV_LEN,
          "an envelope with no payload must be refused by l2env_strip, "
          "leaving value and len untouched");

    value = buf;
    len = NGX_HTTP_CACHE_TURBO_L2ENV_LEN - 1;
    rc = ngx_http_cache_turbo_l2env_strip(hash, &value, &len);
    CHECK(rc != NGX_OK && value == buf
              && len == NGX_HTTP_CACHE_TURBO_L2ENV_LEN - 1,
          "a value shorter than the envelope must be refused by l2env_strip");
}

static void
test_l2env_get_finish(void)
{
    ngx_http_cache_turbo_loc_conf_t clcf;
    ngx_http_cache_turbo_ctx_t      ctx;
    ngx_http_cache_turbo_mc_op_t    mc;
    ngx_http_cache_turbo_redis_op_t redis;
    ngx_http_request_t              request;
    ngx_connection_t                connection;
    ngx_pool_t                      pool;
    ngx_event_t                     read, write;
    u_char                          hash[32];
    u_char                          buf[NGX_HTTP_CACHE_TURBO_L2ENV_LEN + 16];
    size_t                          i;

    test_l2env_hash(hash);

    for (i = 0; i < sizeof(test_l2env_cases) / sizeof(test_l2env_cases[0]);
         i++)
    {
        const test_l2env_case_t  *c = &test_l2env_cases[i];

        init_request(&request, &connection, &pool, &read, &write);
        init_mc_get(&mc, &clcf, &ctx, &request);
        memcpy(mc.key_hash, hash, sizeof(mc.key_hash));
        test_l2env_value(buf, hash, c);
        reset_observations();
        ngx_http_cache_turbo_mc_get_finish(&mc, NGX_OK, buf, c->len);
        check_l2env_outcome("memcached", c, &ctx, ngx_test_mc_arm_calls,
                            ngx_test_mc_done_calls);

        init_request(&request, &connection, &pool, &read, &write);
        init_redis(&redis, &clcf, &ctx, &request, &pool);
        memcpy(redis.key_hash, hash, sizeof(redis.key_hash));
        test_l2env_value(buf, hash, c);
        reset_observations();
        ngx_http_cache_turbo_redis_get_finish(&redis, NGX_OK, buf, c->len);
        check_l2env_outcome("redis", c, &ctx, ngx_test_redis_arm_calls,
                            ngx_test_redis_done_calls);
    }
}


/*
 * CT-STATS-VHOST-BACKEND: every L2 terminal path lands in EXACTLY ONE counter
 * of the issuing vhost's backend block, chosen by the reason the driver tagged.
 * The bodies under test are the real sliced drivers plus the real sliced
 * l2_account helpers; the shim's op_done stubs call l2_account first, as the
 * shipped op_done does. Counter layout of the oracle below:
 *   { connect, timeout, protocol, auth_tls, backoff, other }
 */
typedef struct {
    ngx_uint_t  connect, timeout, protocol, auth_tls, backoff, other;
    ngx_uint_t  log_transport;
} test_l2_want_t;

static ngx_uint_t
test_l2_total(const ngx_http_cache_turbo_vhost_backend_t *b)
{
    return (ngx_uint_t) (b->connect + b->timeout + b->protocol + b->auth_tls
                         + b->backoff + b->other);
}

static void
check_l2_backend(const ngx_http_cache_turbo_vhost_backend_t *b,
    test_l2_want_t w, const char *where)
{
    if (b->connect != w.connect || b->timeout != w.timeout
        || b->protocol != w.protocol || b->auth_tls != w.auth_tls
        || b->backoff != w.backoff || b->other != w.other)
    {
        (void) fprintf(stderr,
                       "    %s: got connect=%lu timeout=%lu protocol=%lu "
                       "auth_tls=%lu backoff=%lu other=%lu\n", where,
                       (unsigned long) b->connect, (unsigned long) b->timeout,
                       (unsigned long) b->protocol,
                       (unsigned long) b->auth_tls,
                       (unsigned long) b->backoff, (unsigned long) b->other);
        CHECK(0, where);
    }
}

#define L2_NONE      ((test_l2_want_t) {0})
#define L2_CONNECT   ((test_l2_want_t) {.connect = 1})
#define L2_TIMEOUT   ((test_l2_want_t) {.timeout = 1})
#define L2_PROTOCOL  ((test_l2_want_t) {.protocol = 1})
#define L2_AUTH_TLS  ((test_l2_want_t) {.auth_tls = 1})
#define L2_BACKOFF   ((test_l2_want_t) {.backoff = 1})
#define L2_OTHER     ((test_l2_want_t) {.other = 1})
#define L2_INCOMPLETE ((test_l2_want_t) {.other = 1, .log_transport = 1})

/* Both slots start zeroed; `mine` is the op's slot, `other` must never move. */
typedef struct {
    ngx_http_cache_turbo_vhost_slot_t  mine;
    ngx_http_cache_turbo_vhost_slot_t  other;
} test_l2_slots_t;

/* CT-STATS-REACHABILITY-LOG: l2_account hands every accounted op that has a
 * slot to vhost_reach exactly once, on the op's own slot and backend, with
 * the reason it counted, except that an incomplete reply logs transport.
 * An op that counted no failure hands over NONE or nothing. */
static ngx_uint_t
test_l2_reason_of(test_l2_want_t w)
{
    return w.connect ? NGX_HTTP_CACHE_TURBO_L2_REASON_CONNECT
           : w.timeout ? NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT
           : w.protocol ? NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL
           : w.auth_tls ? NGX_HTTP_CACHE_TURBO_L2_REASON_AUTH_TLS
           : w.backoff ? NGX_HTTP_CACHE_TURBO_L2_REASON_BACKOFF
           : w.other ? NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER
           : NGX_HTTP_CACHE_TURBO_L2_REASON_NONE;
}

static void
check_l2_reach(test_l2_slots_t *sl, ngx_uint_t backend, test_l2_want_t want,
    const char *where)
{
    ngx_uint_t  reason = want.log_transport ? NGX_HTTP_CACHE_TURBO_REACH_TRANSPORT
                                            : test_l2_reason_of(want);

    if (reason != NGX_HTTP_CACHE_TURBO_L2_REASON_NONE) {
        CHECK(ngx_test_reach_calls == 1 && ngx_test_reach_slot == &sl->mine
                  && ngx_test_reach_backend == backend
                  && ngx_test_reach_reason == reason,
              where);
        return;
    }

    CHECK(ngx_test_reach_calls == 0
              || (ngx_test_reach_calls == 1
                  && ngx_test_reach_slot == &sl->mine
                  && ngx_test_reach_backend == backend
                  && ngx_test_reach_reason
                     == NGX_HTTP_CACHE_TURBO_L2_REASON_NONE),
          where);
}

/* One memcached case: the op's own slot must show `want` on the memcached
 * backend, nothing on its redis backend, and the sibling slot nothing at all. */
static void
check_mc_slots(test_l2_slots_t *sl, test_l2_want_t want, const char *where)
{
    check_l2_reach(sl, NGX_HTTP_CACHE_TURBO_REACH_MEMCACHED, want, where);
    check_l2_backend(&sl->mine.memcached, want, where);
    check_l2_backend(&sl->mine.redis, L2_NONE,
                     "memcached op must never move the redis backend");
    CHECK(test_l2_total(&sl->other.memcached) == 0
              && test_l2_total(&sl->other.redis) == 0,
          "another vhost's backend counters must never move");
    CHECK(sl->mine.memcached.auth_tls == 0,
          "memcached has no AUTH or TLS: auth_tls must stay 0");
}

static void
check_redis_slots(test_l2_slots_t *sl, test_l2_want_t want, const char *where)
{
    check_l2_reach(sl, NGX_HTTP_CACHE_TURBO_REACH_REDIS, want, where);
    check_l2_backend(&sl->mine.redis, want, where);
    check_l2_backend(&sl->mine.memcached, L2_NONE,
                     "Redis op must never move the memcached backend");
    CHECK(test_l2_total(&sl->other.memcached) == 0
              && test_l2_total(&sl->other.redis) == 0,
          "another vhost's backend counters must never move");
}

static void
test_l2_backend_memcached(void)
{
    static const u_char stored[] = "STORED\r\n";
    static const u_char trailing[] = "STORED\r\nX";
    static const u_char bare_lf[] = "STORED\n";
    static const u_char client_error[] = "CLIENT_ERROR bad data chunk\r\n";
    static const u_char not_stored[] = "NOT_STORED\r\n";
    static const u_char unknown_line[] = "!bad\r\n";
    static const u_char stored_x[] = "STOREDX\r\n";
    static const u_char deleted[] = "DELETED\r\n";
    static const u_char not_found[] = "NOT_FOUND\r\n";
    ngx_http_cache_turbo_loc_conf_t clcf;
    ngx_http_cache_turbo_ctx_t      ctx;
    ngx_http_cache_turbo_mc_op_t    op;
    ngx_http_request_t              request;
    ngx_connection_t                connection;
    ngx_pool_t                      pool;
    ngx_event_t                     read, write;
    test_l2_slots_t                 sl;

    init_request(&request, &connection, &pool, &read, &write);

#define MC_CASE_BEGIN(has_request)                                           \
    memset(&sl, 0, sizeof(sl));                                              \
    init_mc_get(&op, &clcf, &ctx, &request);                                 \
    op.vhost = &sl.mine;                                                     \
    if (!(has_request)) { op.request = NULL; }                               \
    connection.data = &op;                                                   \
    connection.recv = scripted_recv;                                         \
    read.timedout = 0;                                                       \
    write.timedout = 0;                                                      \
    reset_observations()

    /* connect: a terminal failure before any reply byte of a fresh connect. */
    MC_CASE_BEGIN(1);
    ngx_http_cache_turbo_mc_op_fail(&op);
    check_mc_slots(&sl, L2_CONNECT, "memcached unconnected failure -> connect");
    CHECK(ngx_test_mc_done_calls == 1, "memcached failure must end once");

    /* timeout, including a CONNECT timeout: the timer beats the connect tag. */
    MC_CASE_BEGIN(1);
    write.timedout = 1;
    ngx_http_cache_turbo_mc_write(&write);
    check_mc_slots(&sl, L2_TIMEOUT,
        "memcached connect/write timeout (unconnected) -> timeout, not connect");

    MC_CASE_BEGIN(0);
    read.timedout = 1;
    ngx_http_cache_turbo_mc_read_drain(&read);
    check_mc_slots(&sl, L2_TIMEOUT,
        "memcached read timeout on an unconnected op -> timeout");
    read.timedout = 0;

    /* protocol: recv[] overflow, bare LF, bytes past the ack line. */
    MC_CASE_BEGIN(0);
    op.unconnected = 0;
    op.recv_len = sizeof(op.recv);
    ngx_http_cache_turbo_mc_read_drain(&read);
    check_mc_slots(&sl, L2_PROTOCOL, "memcached recv overflow -> protocol");

    MC_CASE_BEGIN(0);
    test_recv_data = bare_lf;
    test_recv_len = sizeof(bare_lf) - 1;
    test_recv_result = (ssize_t) test_recv_len;
    ngx_http_cache_turbo_mc_read_drain(&read);
    check_mc_slots(&sl, L2_PROTOCOL, "memcached bare LF framing -> protocol");

    MC_CASE_BEGIN(0);
    test_recv_data = trailing;
    test_recv_len = sizeof(trailing) - 1;
    test_recv_result = (ssize_t) test_recv_len;
    ngx_http_cache_turbo_mc_read_drain(&read);
    check_mc_slots(&sl, L2_PROTOCOL,
                   "memcached bytes past the ack line -> protocol");

    /* other: CLIENT_ERROR to a SET is a framed error reply. */
    MC_CASE_BEGIN(0);
    op.is_store = 1;
    test_recv_data = client_error;
    test_recv_len = sizeof(client_error) - 1;
    test_recv_result = (ssize_t) test_recv_len;
    ngx_http_cache_turbo_mc_read_drain(&read);
    check_mc_slots(&sl, L2_OTHER, "memcached CLIENT_ERROR on SET -> other");
    CHECK(op.clean == 0 && ngx_test_mc_done_calls == 1,
          "memcached CLIENT_ERROR must end once, unpooled");

    /* other: a framed failure status is an error reply, as on a GET. */
    MC_CASE_BEGIN(0);
    op.is_store = 1;
    test_recv_data = not_stored;
    test_recv_len = sizeof(not_stored) - 1;
    test_recv_result = (ssize_t) test_recv_len;
    ngx_http_cache_turbo_mc_read_drain(&read);
    check_mc_slots(&sl, L2_OTHER, "memcached NOT_STORED on SET -> other");
    CHECK(op.clean == 0, "memcached NOT_STORED must stay unpooled");

    /* other: NOT_FOUND answers a DELETE only; to a SET it is an error line. */
    MC_CASE_BEGIN(0);
    op.is_store = 1;
    test_recv_data = not_found;
    test_recv_len = sizeof(not_found) - 1;
    test_recv_result = (ssize_t) test_recv_len;
    ngx_http_cache_turbo_mc_read_drain(&read);
    check_mc_slots(&sl, L2_OTHER, "memcached NOT_FOUND on SET -> other");
    CHECK(op.clean == 0 && ngx_test_mc_done_calls == 1,
          "memcached NOT_FOUND on SET must end once, unpooled");

    MC_CASE_BEGIN(0);
    op.is_store = 0;
    test_recv_data = not_found;
    test_recv_len = sizeof(not_found) - 1;
    test_recv_result = (ssize_t) test_recv_len;
    ngx_http_cache_turbo_mc_read_drain(&read);
    check_mc_slots(&sl, L2_NONE, "memcached NOT_FOUND on DELETE counts nothing");
    CHECK(op.clean == 1 && ngx_test_mc_done_calls == 1,
          "memcached NOT_FOUND on DELETE must stay poolable");

    /* other: an exact ack word that answers the other op is a complete
     * status line, never an ack: DELETED to a SET, STORED to a DELETE. */
    MC_CASE_BEGIN(0);
    op.is_store = 1;
    test_recv_data = deleted;
    test_recv_len = sizeof(deleted) - 1;
    test_recv_result = (ssize_t) test_recv_len;
    ngx_http_cache_turbo_mc_read_drain(&read);
    check_mc_slots(&sl, L2_OTHER, "memcached DELETED on SET -> other");
    CHECK(op.clean == 0 && ngx_test_mc_done_calls == 1,
          "memcached DELETED on SET must end once, unpooled");

    MC_CASE_BEGIN(0);
    op.is_store = 0;
    test_recv_data = stored;
    test_recv_len = sizeof(stored) - 1;
    test_recv_result = (ssize_t) test_recv_len;
    ngx_http_cache_turbo_mc_read_drain(&read);
    check_mc_slots(&sl, L2_OTHER, "memcached STORED on DELETE -> other");
    CHECK(op.clean == 0 && ngx_test_mc_done_calls == 1,
          "memcached STORED on DELETE must end once, unpooled");

    /* protocol: an unknown CRLF line is not a reply the driver knows, the
     * same rule as a GET. */
    MC_CASE_BEGIN(0);
    test_recv_data = unknown_line;
    test_recv_len = sizeof(unknown_line) - 1;
    test_recv_result = (ssize_t) test_recv_len;
    ngx_http_cache_turbo_mc_read_drain(&read);
    check_mc_slots(&sl, L2_PROTOCOL, "memcached unknown SET reply line -> protocol");
    CHECK(op.clean == 0 && ngx_test_mc_done_calls == 1,
          "memcached unknown reply must end once, unpooled");

    /* protocol: an ack word with a suffix is not the ack line. */
    MC_CASE_BEGIN(0);
    test_recv_data = stored_x;
    test_recv_len = sizeof(stored_x) - 1;
    test_recv_result = (ssize_t) test_recv_len;
    ngx_http_cache_turbo_mc_read_drain(&read);
    check_mc_slots(&sl, L2_PROTOCOL, "memcached STOREDX ack prefix -> protocol");
    CHECK(op.clean == 0 && ngx_test_mc_done_calls == 1,
          "memcached STOREDX must end once, unpooled");

    /* other: a failure on a connection that already proved itself. */
    MC_CASE_BEGIN(1);
    op.unconnected = 0;
    ngx_http_cache_turbo_mc_op_fail(&op);
    check_mc_slots(&sl, L2_OTHER, "memcached connected failure -> other");

    MC_CASE_BEGIN(0);
    op.unconnected = 0;
    test_recv_result = 0;
    ngx_http_cache_turbo_mc_read_drain(&read);
    check_mc_slots(&sl, L2_OTHER, "memcached reused connection EOF before a reply");

    MC_CASE_BEGIN(0);
    op.unconnected = 0;
    op.recv[0] = 'S';
    op.recv_len = 1;
    test_recv_result = 0;
    ngx_http_cache_turbo_mc_read_drain(&read);
    check_mc_slots(&sl, L2_INCOMPLETE, "memcached partial ack EOF -> log-only transport");

    MC_CASE_BEGIN(0);
    op.unconnected = 0;
    op.recv[0] = 'S';
    op.recv_len = 1;
    test_recv_result = NGX_AGAIN;
    ngx_test_handle_read_result = NGX_ERROR;
    ngx_http_cache_turbo_mc_read_drain(&read);
    check_mc_slots(&sl, L2_OTHER, "memcached partial ack but local rearm failure -> other");

    MC_CASE_BEGIN(0);
    test_recv_result = 0;
    ngx_http_cache_turbo_mc_read_drain(&read);
    check_mc_slots(&sl, L2_CONNECT,
                   "memcached peer close before any byte -> connect");

    /* a good ack for its own op counts nothing anywhere. */
    MC_CASE_BEGIN(0);
    op.is_store = 1;
    test_recv_data = stored;
    test_recv_len = sizeof(stored) - 1;
    test_recv_result = (ssize_t) test_recv_len;
    ngx_http_cache_turbo_mc_read_drain(&read);
    check_mc_slots(&sl, L2_NONE, "memcached STORED on SET must count nothing");
    CHECK(op.clean == 1 && ngx_test_mc_done_calls == 1,
          "memcached STORED on SET must stay poolable");
    CHECK(ngx_test_reach_calls == 1
              && ngx_test_reach_reason == NGX_HTTP_CACHE_TURBO_L2_REASON_NONE
              && ngx_test_reach_proven == 1,
          "memcached clean STORED must prove the peer reachable");

    /* an unframed end with no failure tag proves nothing. */
    MC_CASE_BEGIN(0);
    op.clean = 0;
    ngx_http_cache_turbo_mc_l2_account(&op);
    CHECK(ngx_test_reach_calls == 1
              && ngx_test_reach_reason == NGX_HTTP_CACHE_TURBO_L2_REASON_NONE
              && ngx_test_reach_proven == 0,
          "memcached unclean NONE must not prove the peer reachable");

    MC_CASE_BEGIN(0);
    op.is_store = 0;
    test_recv_data = deleted;
    test_recv_len = sizeof(deleted) - 1;
    test_recv_result = (ssize_t) test_recv_len;
    ngx_http_cache_turbo_mc_read_drain(&read);
    check_mc_slots(&sl, L2_NONE, "memcached DELETED on DELETE must count nothing");
    CHECK(op.clean == 1 && ngx_test_mc_done_calls == 1,
          "memcached DELETED on DELETE must stay poolable");

    /* a successful GET completion counts nothing. */
    MC_CASE_BEGIN(1);
    {
        static u_char  blob[] = "x";

        op.unconnected = 0;
        memset(op.key_hash, 0, sizeof(op.key_hash));
        ngx_http_cache_turbo_mc_get_finish(&op, NGX_DECLINED, blob, 0);
    }
    check_mc_slots(&sl, L2_NONE, "memcached GET miss must count nothing");

    /* backoff: mc_connect tags BACKOFF and accounts before its NGX_ERROR
     * return; the issuer then destroys the pool without reaching op_done. */
    MC_CASE_BEGIN(0);
    ngx_http_cache_turbo_l2_reason(&op, NGX_HTTP_CACHE_TURBO_L2_REASON_BACKOFF);
    ngx_http_cache_turbo_mc_l2_account(&op);
    check_mc_slots(&sl, L2_BACKOFF, "memcached backoff skip -> backoff");
    /* ... and even if op_done DID run afterwards, nothing counts twice. */
    ngx_http_cache_turbo_mc_op_done(&op);
    check_mc_slots(&sl, L2_BACKOFF,
                   "memcached launch-failure then op_done must count once");
    ngx_http_cache_turbo_mc_l2_account(&op);
    check_mc_slots(&sl, L2_BACKOFF,
                   "memcached accounted guard must make a third call a no-op");

    /* exactly one count per op even when a failure is reported twice. */
    MC_CASE_BEGIN(0);
    op.unconnected = 0;
    ngx_http_cache_turbo_l2_reason(&op, NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER);
    ngx_http_cache_turbo_mc_op_done(&op);
    ngx_http_cache_turbo_mc_op_done(&op);
    check_mc_slots(&sl, L2_OTHER,
                   "memcached op_done twice must count the op once");

    /* first-wins: the earliest tag stands over a later generic fallback. */
    MC_CASE_BEGIN(1);
    ngx_http_cache_turbo_l2_reason(&op, NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL);
    ngx_http_cache_turbo_mc_op_fail(&op);
    check_mc_slots(&sl, L2_PROTOCOL,
                   "memcached first reason must win over the op_fail fallback");

    /* no count without a vhost slot. */
    MC_CASE_BEGIN(1);
    op.vhost = NULL;
    ngx_http_cache_turbo_mc_op_fail(&op);
    check_mc_slots(&sl, L2_NONE, "memcached op without a vhost slot counts nothing");
    CHECK(ngx_test_mc_done_calls == 1 && op.accounted == 1,
          "memcached op without a slot must still end once and latch");
    /* CT-STATS-OUTCOMES-L2: a failed SET reaches the zone helper exactly once
     * with the op's reason, even when l2_account runs twice. */
    MC_CASE_BEGIN(0);
    op.is_store = 1;
    op.unconnected = 0;
    ngx_http_cache_turbo_l2_reason(&op, NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT);
    ngx_http_cache_turbo_mc_l2_account(&op);
    ngx_http_cache_turbo_mc_l2_account(&op);
    CHECK(ngx_test_l2_store_failed_calls == 1
              && ngx_test_l2_store_failed_reason
                 == NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT,
          "memcached SET failure must reach the zone once with the op reason");
    ngx_http_cache_turbo_mc_op_done(&op);
    CHECK(ngx_test_l2_store_failed_calls == 1,
          "memcached SET failure then op_done must still count once");

    /* a non-store (DEL / tag / GET) failure never reaches the zone. */
    MC_CASE_BEGIN(0);
    op.unconnected = 0;
    ngx_http_cache_turbo_l2_reason(&op, NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER);
    ngx_http_cache_turbo_mc_l2_account(&op);
    CHECK(ngx_test_l2_store_failed_calls == 0,
          "memcached non-store failure must not reach the zone");

    /* a backoff-skipped SET reaches the zone once, tagged BACKOFF. */
    MC_CASE_BEGIN(0);
    op.is_store = 1;
    ngx_http_cache_turbo_l2_reason(&op, NGX_HTTP_CACHE_TURBO_L2_REASON_BACKOFF);
    ngx_http_cache_turbo_mc_l2_account(&op);
    ngx_http_cache_turbo_mc_l2_account(&op);
    CHECK(ngx_test_l2_store_failed_calls == 1
              && ngx_test_l2_store_failed_reason
                 == NGX_HTTP_CACHE_TURBO_L2_REASON_BACKOFF,
          "memcached backoff SET must reach the zone once with reason BACKOFF");
#undef MC_CASE_BEGIN
    reset_observations();
}

static void
test_l2_backend_redis(void)
{
    static const u_char ok_reply[] = "+OK\r\n";
    static const u_char err_reply[] = "-ERR wrong number of arguments\r\n";
    static const u_char err_bare_lf[] = "-ERR a\nb\r\n";
    ngx_http_cache_turbo_loc_conf_t clcf;
    ngx_http_cache_turbo_ctx_t      ctx;
    ngx_http_cache_turbo_redis_op_t op;
    ngx_http_request_t              request;
    ngx_connection_t                connection;
    ngx_pool_t                      pool;
    ngx_event_t                     read, write;
    test_l2_slots_t                 sl;

    init_request(&request, &connection, &pool, &read, &write);

#define REDIS_CASE_BEGIN(has_request)                                        \
    memset(&sl, 0, sizeof(sl));                                              \
    init_redis(&op, &clcf, &ctx, &request, &pool);                           \
    op.vhost = &sl.mine;                                                     \
    if (!(has_request)) { op.request = NULL; }                               \
    connection.data = &op;                                                   \
    connection.recv = scripted_recv;                                         \
    read.timedout = 0;                                                       \
    write.timedout = 0;                                                      \
    reset_observations()

    /* connect, on a GET (parked request), a lock and a fire-and-forget op. */
    REDIS_CASE_BEGIN(1);
    ngx_http_cache_turbo_redis_op_fail(&op);
    check_redis_slots(&sl, L2_CONNECT, "Redis unconnected GET failure -> connect");
    CHECK(ngx_test_redis_done_calls == 1, "Redis GET failure must end once");
    CHECK(ctx.l2_result == NGX_ERROR, "Redis GET failure must publish an error");

    REDIS_CASE_BEGIN(1);
    op.is_lock = 1;
    ngx_http_cache_turbo_redis_op_fail(&op);
    check_redis_slots(&sl, L2_CONNECT, "Redis unconnected lock failure -> connect");

    REDIS_CASE_BEGIN(0);
    test_recv_result = 0;
    ngx_http_cache_turbo_redis_read_drain(&read);
    check_redis_slots(&sl, L2_CONNECT,
                      "Redis drain close before any byte -> connect");

    /* timeout, including the connect timeout. */
    REDIS_CASE_BEGIN(0);
    read.timedout = 1;
    ngx_http_cache_turbo_redis_read_drain(&read);
    check_redis_slots(&sl, L2_TIMEOUT,
                      "Redis drain read timeout (unconnected) -> timeout");
    read.timedout = 0;

    /* protocol: frame refusal and recv[] overflow. */
    REDIS_CASE_BEGIN(0);
    test_recv_data = ok_reply;
    test_recv_len = sizeof(ok_reply) - 1;
    test_recv_result = (ssize_t) test_recv_len;
    ngx_test_redis_frame_result = NGX_DECLINED;
    ngx_http_cache_turbo_redis_read_drain(&read);
    check_redis_slots(&sl, L2_PROTOCOL, "Redis frame refusal -> protocol");

    REDIS_CASE_BEGIN(0);
    op.unconnected = 0;
    op.recv_len = sizeof(op.recv);
    ngx_http_cache_turbo_redis_read_drain(&read);
    check_redis_slots(&sl, L2_PROTOCOL, "Redis recv overflow -> protocol");

    /* other: a framed -ERR reply is a command error, not a protocol one. */
    REDIS_CASE_BEGIN(0);
    test_recv_data = err_reply;
    test_recv_len = sizeof(err_reply) - 1;
    test_recv_result = (ssize_t) test_recv_len;
    ngx_http_cache_turbo_redis_read_drain(&read);
    check_redis_slots(&sl, L2_OTHER, "Redis framed -ERR -> other");
    CHECK(op.drain_failed == 1, "Redis framed -ERR must mark the drain failed");
    CHECK(op.clean == 1, "Redis framed -ERR must stay poolable");

    /* protocol: frame() finds the CRLF past a bare LF, but the error line
     * is malformed, so it is neither OTHER nor poolable. */
    REDIS_CASE_BEGIN(0);
    test_recv_data = err_bare_lf;
    test_recv_len = sizeof(err_bare_lf) - 1;
    test_recv_result = (ssize_t) test_recv_len;
    ngx_http_cache_turbo_redis_read_drain(&read);
    check_redis_slots(&sl, L2_PROTOCOL,
                      "Redis drain error line with a bare LF -> protocol");
    CHECK(op.clean == 0 && ngx_test_redis_done_calls == 1,
          "Redis drain bare-LF error line must end once, unpooled");

    /* protocol at once: frame() still waits (NGX_AGAIN, as the real framer
     * answers for these bytes), but the error line already ended badly, so
     * the drain refuses it instead of waiting out the read timeout. */
    {
        static const char *const bad_end[] = {
            "-ERR bad\n", "-ERR bad\rX", "-ERR a\rb\r\n"
        };
        ngx_uint_t  i;

        for (i = 0; i < sizeof(bad_end) / sizeof(bad_end[0]); i++) {
            REDIS_CASE_BEGIN(0);
            connection.recv = scripted_recv_once;
            test_recv_data = (const u_char *) bad_end[i];
            test_recv_len = strlen(bad_end[i]);
            test_recv_result = (ssize_t) test_recv_len;
            ngx_test_redis_frame_result = NGX_AGAIN;
            ngx_http_cache_turbo_redis_read_drain(&read);
            check_redis_slots(&sl, L2_PROTOCOL,
                "Redis drain error line with a bad ending -> protocol now");
            CHECK(op.clean == 0 && ngx_test_redis_done_calls == 1,
                  "Redis drain bad-ending error line must end once, unpooled");
        }
    }

    /* pending: a line that ends on its CR waits for the LF, then counts as
     * one framed -ERR (other, poolable). */
    REDIS_CASE_BEGIN(0);
    connection.recv = scripted_recv_once;
    test_recv_data = (const u_char *) "-ERR bad\r";
    test_recv_len = sizeof("-ERR bad\r") - 1;
    test_recv_result = (ssize_t) test_recv_len;
    ngx_test_redis_frame_result = NGX_AGAIN;
    ngx_http_cache_turbo_redis_read_drain(&read);
    CHECK(ngx_test_redis_done_calls == 0 && op.reason == 0,
          "Redis drain -ERR ending on its CR must wait for more bytes");
    test_recv_data = (const u_char *) "\n";
    test_recv_len = 1;
    test_recv_result = 1;
    ngx_test_redis_frame_result = NGX_OK;
    ngx_http_cache_turbo_redis_read_drain(&read);
    check_redis_slots(&sl, L2_OTHER,
                      "Redis drain -ERR completed by its LF -> other");
    CHECK(op.clean == 1 && ngx_test_redis_done_calls == 1,
          "Redis drain split -ERR must end once, poolable");

    REDIS_CASE_BEGIN(1);
    op.unconnected = 0;
    ngx_http_cache_turbo_redis_op_fail(&op);
    check_redis_slots(&sl, L2_OTHER, "Redis connected GET failure -> other");

    REDIS_CASE_BEGIN(0);
    op.unconnected = 0;
    test_recv_result = 0;
    ngx_http_cache_turbo_redis_read_drain(&read);
    check_redis_slots(&sl, L2_OTHER, "Redis reused connection EOF before a reply");

    REDIS_CASE_BEGIN(0);
    op.unconnected = 0;
    op.recv[0] = '+';
    op.recv_len = 1;
    test_recv_result = NGX_ERROR;
    ngx_http_cache_turbo_redis_read_drain(&read);
    check_redis_slots(&sl, L2_INCOMPLETE, "Redis partial ack read error -> log-only transport");

    REDIS_CASE_BEGIN(0);
    op.unconnected = 0;
    op.recv[0] = '+';
    op.recv_len = 1;
    test_recv_result = NGX_AGAIN;
    ngx_test_handle_read_result = NGX_ERROR;
    ngx_http_cache_turbo_redis_read_drain(&read);
    check_redis_slots(&sl, L2_OTHER, "Redis partial ack but local rearm failure -> other");

    /* a good +OK counts nothing. */
    REDIS_CASE_BEGIN(0);
    test_recv_data = ok_reply;
    test_recv_len = sizeof(ok_reply) - 1;
    test_recv_result = (ssize_t) test_recv_len;
    ngx_http_cache_turbo_redis_read_drain(&read);
    check_redis_slots(&sl, L2_NONE, "Redis +OK must count nothing");
    CHECK(op.clean == 1, "Redis +OK must stay poolable");
    CHECK(ngx_test_reach_calls == 1
              && ngx_test_reach_reason == NGX_HTTP_CACHE_TURBO_L2_REASON_NONE
              && ngx_test_reach_proven == 1,
          "Redis clean +OK must prove the peer reachable");

    /* an unframed end with no failure tag proves nothing. */
    REDIS_CASE_BEGIN(0);
    op.clean = 0;
    ngx_http_cache_turbo_redis_l2_account(&op);
    CHECK(ngx_test_reach_calls == 1
              && ngx_test_reach_reason == NGX_HTTP_CACHE_TURBO_L2_REASON_NONE
              && ngx_test_reach_proven == 0,
          "Redis unclean NONE must not prove the peer reachable");

    /* SCAN and SSCAN use the same cursor-zero terminal status. They do not
     * mark their connection poolable even when the walk reached that cursor. */
    REDIS_CASE_BEGIN(0);
    op.is_scan = 1;
    op.scan_status = NGX_OK;
    ngx_http_cache_turbo_redis_op_done(&op);
    ngx_http_cache_turbo_redis_l2_account(&op);
    CHECK(ngx_test_reach_calls == 1
              && ngx_test_reach_reason == NGX_HTTP_CACHE_TURBO_L2_REASON_NONE
              && ngx_test_reach_proven == 1,
          "Redis cursor-zero walk must prove the peer reachable exactly once");
    CHECK(op.clean == 0 && ngx_test_l2_store_failed_calls == 0,
          "completed Redis walk must not change pooling or SET accounting");
    check_redis_slots(&sl, L2_NONE, "completed Redis walk must not count a failure");

    REDIS_CASE_BEGIN(0);
    op.is_scan = 1;
    op.scan_status = NGX_ERROR;
    ngx_http_cache_turbo_redis_op_done(&op);
    CHECK(ngx_test_reach_calls == 1 && ngx_test_reach_proven == 0,
          "Redis walk without a terminal cursor must not prove reachability");
    check_redis_slots(&sl, L2_NONE, "incomplete untagged Redis walk must not count a failure");

    REDIS_CASE_BEGIN(0);
    op.is_scan = 1;
    op.scan_status = NGX_ABORT;
    ngx_http_cache_turbo_l2_reason(&op, NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT);
    ngx_http_cache_turbo_redis_op_done(&op);
    CHECK(ngx_test_reach_calls == 1 && ngx_test_reach_proven == 0
              && ngx_test_reach_reason == NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT,
          "aborted Redis walk must keep its failure and not prove reachability");
    check_redis_slots(&sl, L2_TIMEOUT, "aborted Redis walk must still count its reason");

    REDIS_CASE_BEGIN(0);
    op.is_scan = 1;
    op.scan_status = NGX_OK;
    op.detached = 1;
    ngx_http_cache_turbo_redis_op_done(&op);
    CHECK(ngx_test_reach_calls == 0,
          "detached Redis walk must not vote even with a success status");
    check_redis_slots(&sl, L2_NONE, "detached Redis walk must not count a failure");

    /* auth_tls: read_preamble / tls_handshake_done tag it (they are fuzz- and
     * integration-covered, not sliced here); the terminal fallbacks must not
     * overwrite it. */
    REDIS_CASE_BEGIN(1);
    ngx_http_cache_turbo_l2_reason(&op, NGX_HTTP_CACHE_TURBO_L2_REASON_AUTH_TLS);
    ngx_http_cache_turbo_redis_op_fail(&op);
    check_redis_slots(&sl, L2_AUTH_TLS,
                      "Redis AUTH/TLS tag must win over connect and other");

    /* backoff: redis_launch tags BACKOFF and accounts before NGX_ERROR. */
    REDIS_CASE_BEGIN(0);
    ngx_http_cache_turbo_l2_reason(&op, NGX_HTTP_CACHE_TURBO_L2_REASON_BACKOFF);
    ngx_http_cache_turbo_redis_l2_account(&op);
    check_redis_slots(&sl, L2_BACKOFF, "Redis backoff skip -> backoff");
    ngx_http_cache_turbo_redis_op_done(&op);
    check_redis_slots(&sl, L2_BACKOFF,
                      "Redis launch-failure then op_done must count once");
    ngx_http_cache_turbo_redis_l2_account(&op);
    check_redis_slots(&sl, L2_BACKOFF,
                      "Redis accounted guard must make a third call a no-op");

    REDIS_CASE_BEGIN(0);
    op.unconnected = 0;
    ngx_http_cache_turbo_l2_reason(&op, NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER);
    ngx_http_cache_turbo_redis_op_done(&op);
    ngx_http_cache_turbo_redis_op_done(&op);
    check_redis_slots(&sl, L2_OTHER,
                      "Redis op_done twice must count the op once");

    /* first-wins: a timer expiry stays a timeout. */
    REDIS_CASE_BEGIN(1);
    ngx_http_cache_turbo_l2_reason(&op, NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT);
    ngx_http_cache_turbo_redis_op_fail(&op);
    check_redis_slots(&sl, L2_TIMEOUT,
                      "Redis first reason must win over the op_fail fallback");

    /* no count without a vhost slot. */
    REDIS_CASE_BEGIN(1);
    op.vhost = NULL;
    ngx_http_cache_turbo_redis_op_fail(&op);
    check_redis_slots(&sl, L2_NONE, "Redis op without a vhost slot counts nothing");
    CHECK(ngx_test_redis_done_calls == 1 && op.accounted == 1,
          "Redis op without a slot must still end once and latch");
    /* CT-STATS-OUTCOMES-L2: a failed SET reaches the zone helper exactly once
     * with the op's reason, even when l2_account runs twice. */
    REDIS_CASE_BEGIN(0);
    op.is_store = 1;
    op.unconnected = 0;
    ngx_http_cache_turbo_l2_reason(&op, NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT);
    ngx_http_cache_turbo_redis_l2_account(&op);
    ngx_http_cache_turbo_redis_l2_account(&op);
    CHECK(ngx_test_l2_store_failed_calls == 1
              && ngx_test_l2_store_failed_reason
                 == NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT,
          "Redis SET failure must reach the zone once with the op reason");
    ngx_http_cache_turbo_redis_op_done(&op);
    CHECK(ngx_test_l2_store_failed_calls == 1,
          "Redis SET failure then op_done must still count once");

    /* a non-store (DEL / tag / GET) failure never reaches the zone. */
    REDIS_CASE_BEGIN(0);
    op.unconnected = 0;
    ngx_http_cache_turbo_l2_reason(&op, NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER);
    ngx_http_cache_turbo_redis_l2_account(&op);
    CHECK(ngx_test_l2_store_failed_calls == 0,
          "Redis non-store failure must not reach the zone");

    /* a backoff-skipped SET reaches the zone once, tagged BACKOFF. */
    REDIS_CASE_BEGIN(0);
    op.is_store = 1;
    ngx_http_cache_turbo_l2_reason(&op, NGX_HTTP_CACHE_TURBO_L2_REASON_BACKOFF);
    ngx_http_cache_turbo_redis_l2_account(&op);
    ngx_http_cache_turbo_redis_l2_account(&op);
    CHECK(ngx_test_l2_store_failed_calls == 1
              && ngx_test_l2_store_failed_reason
                 == NGX_HTTP_CACHE_TURBO_L2_REASON_BACKOFF,
          "Redis backoff SET must reach the zone once with reason BACKOFF");
#undef REDIS_CASE_BEGIN
    reset_observations();
}


/* CT-STATS-OUTCOMES: a refused memcached reply (GET or SET/DELETE) is OTHER
 * only when it is exactly one framed ERROR / CLIENT_ERROR / SERVER_ERROR line
 * or failure status (NOT_STORED, EXISTS, NOT_FOUND); every other refusal
 * (malformed or unknown line, bytes past the line) stays PROTOCOL. */
static void
test_mc_error_reason(void)
{
    static const struct {
        const char  *reply;
        ngx_uint_t   want;
        const char  *msg;
    } cases[] = {
        { "SERVER_ERROR out of memory\r\n", NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER,
          "memcached GET SERVER_ERROR line -> other" },
        { "CLIENT_ERROR bad command line format\r\n",
          NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER,
          "memcached GET CLIENT_ERROR line -> other" },
        { "ERROR\r\n", NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER,
          "memcached GET bare ERROR line -> other" },
        { "SERVER_ERROR\r\n", NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER,
          "memcached GET SERVER_ERROR without text -> other" },
        { "!bad\r\n", NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "memcached GET unknown line -> protocol" },
        { "ERRORS\r\n", NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "memcached GET ERROR prefix word -> protocol" },
        { "SERVER_ERRORX\r\n", NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "memcached GET SERVER_ERROR prefix word -> protocol" },
        { "VALUE k 0 1\r\nxx\r\nEND\r\n",
          NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "memcached GET malformed VALUE frame -> protocol" },
        { "SERVER_ERROR busy\r\nEND\r\n",
          NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "memcached GET error line with trailing bytes -> protocol" },
        { "SERVER_ERROR busy\rX", NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "memcached GET CR without LF -> protocol" },
        { "SERVER_ERROR a\nb\r\n", NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "memcached bare LF inside an error line -> protocol" },
        { "SERVER_ERROR x\n\r\n", NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "memcached bare LF just before the CR -> protocol" },
        { "NOT_STORED\r\n", NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER,
          "memcached NOT_STORED status -> other" },
        { "EXISTS\r\n", NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER,
          "memcached EXISTS status -> other" },
        { "NOT_FOUND\r\n", NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER,
          "memcached NOT_FOUND status -> other" },
        { "NOT_STOREDX\r\n", NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "memcached NOT_STORED prefix word -> protocol" },
        { "EXISTS now\r\n", NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "memcached EXISTS with text -> protocol" },
        { "STORED\r\n", NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "memcached success status where refused -> protocol" },
        { "NOT_STORED\r\nX", NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "memcached status with trailing bytes -> protocol" },
        { "", NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "memcached empty reply -> protocol" },
        { "ERROR\n", NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "memcached GET error line ended by a bare LF -> protocol" },
        { "END\r\nX", NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "memcached GET miss with trailing bytes -> protocol" },
    };
    ngx_uint_t  i;
    u_char      buf[64];
    size_t      len;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        len = strlen(cases[i].reply);
        memcpy(buf, cases[i].reply, len);
        CHECK(ngx_http_cache_turbo_mc_error_reason(buf, len)
              == cases[i].want, cases[i].msg);
    }
}


/* CT-STATS-OUTCOMES: a refused Redis reply is OTHER only when it is exactly
 * one complete RESP error line; an error line with bytes behind it, a partial
 * error line or any other refused reply stays PROTOCOL. */
static void
test_redis_error_reason(void)
{
    static const struct {
        const char  *reply;
        ngx_uint_t   want;
        const char  *msg;
    } cases[] = {
        { "-ERR boom\r\n", NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER,
          "Redis single error line -> other" },
        { "-\r\n", NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER,
          "Redis empty error line -> other" },
        { "-ERR boom\r\nJUNK", NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "Redis error line with trailing bytes -> protocol" },
        { "-ERR boom\r\n-ERR again\r\n",
          NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "Redis two error lines -> protocol" },
        { "-ERR boom", NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "Redis partial error line -> protocol" },
        { "-ERR boom\r", NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "Redis error line cut at CR -> protocol" },
        { "-ERR a\rb\r\n", NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "Redis CR without LF inside an error line -> protocol" },
        { "-ERR a\nb\r\n", NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "Redis bare LF inside an error line -> protocol" },
        { "-\n\r\n", NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "Redis bare LF just before the CR -> protocol" },
        { "!bad\r\n", NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "Redis unknown type byte -> protocol" },
        { "*0\r\nJUNK", NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "Redis array with trailing bytes -> protocol" },
        { "", NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "Redis empty reply -> protocol" },
    };
    ngx_uint_t  i;
    u_char      buf[64];
    size_t      len;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        len = strlen(cases[i].reply);
        memcpy(buf, cases[i].reply, len);
        CHECK(ngx_http_cache_turbo_redis_error_reason(buf, len)
              == cases[i].want, cases[i].msg);
    }
}


/* CT-STATS-OUTCOMES: read_sscan's framing refusal tags OTHER for a cleanly
 * framed single error reply and PROTOCOL when bytes follow it. */
static void
test_redis_sscan_error_reason(void)
{
    static u_char err_only[] = "-ERR boom\r\n";
    static u_char err_junk[] = "-ERR boom\r\nJUNK";
    static u_char err_bare_lf[] = "-ERR a\nb\r\n";
    static const struct {
        u_char      *reply;
        size_t       len;
        ngx_uint_t   want;
        const char  *msg;
    } cases[] = {
        { err_only, sizeof(err_only) - 1, NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER,
          "SSCAN single error reply -> other" },
        { err_junk, sizeof(err_junk) - 1,
          NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "SSCAN error reply with trailing bytes -> protocol" },
        { err_bare_lf, sizeof(err_bare_lf) - 1,
          NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
          "SSCAN error line with a bare LF inside -> protocol" },
    };
    ngx_http_cache_turbo_loc_conf_t clcf;
    ngx_http_cache_turbo_ctx_t      ctx;
    ngx_http_cache_turbo_redis_op_t op;
    ngx_http_request_t              request;
    ngx_connection_t                connection;
    ngx_pool_t                      pool;
    ngx_event_t                     read, write;
    ngx_uint_t                      i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        init_request(&request, &connection, &pool, &read, &write);
        init_redis(&op, &clcf, &ctx, &request, &pool);
        op.members_cb = members_callback;
        op.members_data = (void *) (uintptr_t) 0x51;
        op.rbuf = cases[i].reply;
        op.rlen = cases[i].len;
        connection.data = &op;
        reset_observations();
        ngx_test_redis_fill_result = NGX_OK;
        ngx_test_redis_frame_scan_result = NGX_DECLINED;
        ngx_test_redis_frame_scan_next = 0;

        ngx_http_cache_turbo_redis_read_sscan(&read);

        CHECK(op.reason == cases[i].want, cases[i].msg);
        CHECK(ngx_test_redis_parse_array_calls == 0
                  && ngx_test_members_calls == 1,
              "SSCAN refused reply must complete as a failed enumeration");
    }
    reset_observations();
}


/* CT-STATS-OUTCOMES: a suspended SSCAN walk whose read timer fires tags
 * TIMEOUT and waits for its UNLINK. If the request then ends, walk_detach
 * defers the teardown to sscan_resume, whose op_done must count nothing: a
 * detached op is not the vhost's failure. The attached twin (same timer, no
 * detach) still counts the timeout through walk_finish. */
static void
test_redis_detached_walk_counts_nothing(void)
{
    static u_char                    reply[] = "*2\r\n";
    ngx_http_cache_turbo_loc_conf_t  clcf;
    ngx_http_cache_turbo_ctx_t       ctx;
    ngx_http_cache_turbo_redis_op_t  op;
    ngx_http_request_t               request;
    ngx_connection_t                 connection;
    ngx_pool_t                       pool;
    ngx_event_t                      read, write;
    test_l2_slots_t                  sl;
    unsigned                         detach;

    for (detach = 0; detach < 2; detach++) {
        init_request(&request, &connection, &pool, &read, &write);
        init_redis(&op, &clcf, &ctx, &request, &pool);
        memset(&sl, 0, sizeof(sl));
        op.vhost = &sl.mine;
        op.unconnected = 0;
        op.members_cb = members_callback;
        op.members_data = (void *) (uintptr_t) 0x51;
        op.rbuf = reply;
        op.rlen = sizeof(reply) - 1;
        op.peer.connection = &connection;
        connection.data = &op;
        reset_observations();

        op.suspended = 1;
        read.timedout = 1;
        ngx_http_cache_turbo_redis_read_sscan(&read);
        CHECK(op.reason == NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT
                  && op.resume_doomed == 1 && ngx_test_redis_done_calls == 0,
              "suspended SSCAN timer must tag TIMEOUT and wait for resume");

        if (detach) {
            ngx_http_cache_turbo_redis_walk_detach(&op);
            CHECK(op.detached == 1 && ngx_test_redis_done_calls == 0,
                  "detaching a suspended walk must defer its teardown");
        }

        op.sscan_key.len = 1;          /* a tag walk has a set key */
        ngx_http_cache_turbo_redis_sscan_resume(&op, NGX_OK);
        CHECK(ngx_test_redis_done_calls == 1 && op.accounted == 1,
              "the resumed walk must end once and latch its accounting");

        if (detach) {
            check_redis_slots(&sl, L2_NONE,
                              "detached SSCAN walk with a TIMEOUT tag must "
                              "count nothing");
            CHECK(ngx_test_members_calls == 0,
                  "a detached walk must never call its page callback");
        } else {
            check_redis_slots(&sl, L2_TIMEOUT,
                              "attached SSCAN walk timeout must count once");
        }
    }
    reset_observations();
}


/* CT-STATS-OUTCOMES-L2 (PA8-F1): which ctx bit each exit of the REAL GET
 * launchers sets. The access phase counts l2_launch_failed in zone
 * l2_lookup_errors and l2_backoff_skipped in l2_backoff_skips, so a due GET
 * that could not be launched for a local allocation failure must set
 * l2_launch_failed, exactly like a synchronous connect error, and a driver
 * that is not enabled must set neither (no lookup was due). */
enum {
    GL_NOT_ENABLED = 0,
    GL_OP_CREATE,
    GL_BUFFERS,
    GL_ENCODE,
    GL_ATTACH,
    GL_LAUNCH_BACKOFF,
    GL_LAUNCH_OTHER,
    GL_LAUNCHED,
    GL_LEGS
};

static const char *const  test_get_launch_leg_names[GL_LEGS] = {
    "not enabled", "op create", "reply/key buffers",
    "command encode/buffer", "request cleanup attach", "launch backoff",
    "launch other failure", "launched"
};

static void
test_get_launch_arm(unsigned leg, ngx_http_cache_turbo_loc_conf_t *clcf,
    int memcached)
{
    clcf->redis_enable = leg != GL_NOT_ENABLED;

    switch (leg) {
    case GL_OP_CREATE:
        if (memcached) {
            ngx_test_mc_op_create_fails = 1;
        } else {
            ngx_test_op_create_fails = 1;
        }
        break;
    case GL_BUFFERS:
        ngx_test_pnalloc_fails = 1;
        break;
    case GL_ENCODE:
        if (memcached) {
            ngx_test_temp_buf_fails = 1;
        } else {
            ngx_test_encode_fails = 1;
        }
        break;
    case GL_ATTACH:
        ngx_test_cleanup_add_fails = 1;
        break;
    case GL_LAUNCH_BACKOFF:
    case GL_LAUNCH_OTHER:
        if (memcached) {
            ngx_test_mc_connect_result = NGX_DECLINED;
            ngx_test_mc_connect_reason = leg == GL_LAUNCH_BACKOFF
                ? NGX_HTTP_CACHE_TURBO_L2_REASON_BACKOFF
                : NGX_HTTP_CACHE_TURBO_L2_REASON_CONNECT;
        } else {
            ngx_test_launch_result = NGX_DECLINED;
            ngx_test_launch_reason = leg == GL_LAUNCH_BACKOFF
                ? NGX_HTTP_CACHE_TURBO_L2_REASON_BACKOFF
                : NGX_HTTP_CACHE_TURBO_L2_REASON_CONNECT;
        }
        break;
    default:
        break;
    }
}

static void
test_l2_get_launch_outcomes(void)
{
    int                               memcached, before;
    unsigned                          leg;
    ngx_int_t                         rc;
    ngx_uint_t                        launches;
    ngx_http_cache_turbo_loc_conf_t   clcf;
    ngx_http_cache_turbo_ctx_t        ctx;
    ngx_http_request_t                request;
    ngx_connection_t                  connection;
    ngx_pool_t                        pool;
    ngx_event_t                       read, write;
    char                              where[160];

    for (memcached = 0; memcached < 2; memcached++) {
        for (leg = 0; leg < GL_LEGS; leg++) {
            init_request(&request, &connection, &pool, &read, &write);
            memset(&clcf, 0, sizeof(clcf));
            memset(&ctx, 0, sizeof(ctx));
            ngx_str_set(&clcf.redis_prefix, "ct:");
            clcf.max_size = 64;
            reset_observations();
            test_get_launch_arm(leg, &clcf, memcached);
            before = failures;

            rc = memcached
                ? ngx_http_cache_turbo_memcached_get(&request, &clcf, &ctx)
                : ngx_http_cache_turbo_redis_get(&request, &clcf, &ctx);
            launches = memcached ? ngx_test_mc_connect_calls
                                 : ngx_test_launch_calls;

            (void) snprintf(where, sizeof(where), "%s GET launcher, %s",
                            memcached ? "memcached" : "Redis",
                            test_get_launch_leg_names[leg]);

            if (leg == GL_LAUNCHED) {
                CHECK(rc == NGX_AGAIN && launches == 1,
                      "a launched GET must park the request with NGX_AGAIN");
                CHECK(request.count == 2
                          && request.write_event_handler
                             == ngx_http_cache_turbo_parked_handler,
                      "a launched GET must hold a reference and park");
            } else {
                CHECK(rc == NGX_DECLINED,
                      "every GET that is not launched must decline");
                CHECK(request.count == 1
                          && request.write_event_handler == NULL,
                      "a declined GET must not park the request");
                CHECK(launches == (ngx_uint_t) (leg >= GL_LAUNCH_BACKOFF),
                      "only a launch-stage decline may reach the launch");
            }

            if (leg == GL_NOT_ENABLED || leg == GL_LAUNCHED) {
                CHECK(ctx.l2_launch_failed == 0
                          && ctx.l2_backoff_skipped == 0,
                      "a GET that was launched, or not due because its "
                      "driver is not enabled, must set neither "
                      "l2_launch_failed nor l2_backoff_skipped");
            } else if (leg == GL_LAUNCH_BACKOFF) {
                CHECK(ctx.l2_backoff_skipped == 1
                          && ctx.l2_launch_failed == 0,
                      "a backoff-skipped GET must set l2_backoff_skipped "
                      "only");
            } else {
                CHECK(ctx.l2_launch_failed == 1
                          && ctx.l2_backoff_skipped == 0,
                      "a due GET that could not be launched must set "
                      "l2_launch_failed only");
            }

            if (failures != before) {
                (void) fprintf(stderr, "  at: %s\n", where);
            }
        }
    }
    reset_observations();
}


static void
test_set_backoff_order(void)
{
    ngx_http_cache_turbo_loc_conf_t clcf;
    ngx_http_cache_turbo_vhost_slot_t vhost;
    struct {
        ngx_int_t (*set)(ngx_http_request_t *, ngx_http_cache_turbo_loc_conf_t *,
                         u_char *, u_char *, size_t, time_t, time_t,
                         const ngx_http_cache_turbo_l2_store_ack_t *);
        ngx_atomic_t *vhost_backoff;
        ngx_atomic_t *driver_skips;
    } cases[] = {
        { ngx_http_cache_turbo_redis_set, &vhost.redis.backoff,
          &ngx_http_cache_turbo_redis_test_backoff_skips },
        { ngx_http_cache_turbo_memcached_set, &vhost.memcached.backoff,
          &ngx_http_cache_turbo_mc_test_backoff_skips }
    };
    u_char key[32] = {0}, blob[8] = {0};
    u_char version[20] = "CTV1";
    ngx_http_cache_turbo_l2_store_ack_t receipt = {
        .clcf = &clcf, .version = { sizeof(version), version },
    };
    ngx_int_t rc;
    int mc;

    ngx_http_cache_turbo_mc_op_t no_config = {0};
    ngx_addr_t addr = {0};

    CHECK(ngx_http_cache_turbo_mc_check_backoff(&no_config, &addr) == NGX_OK,
          "memcached operation without config must not claim backoff");
    for (mc = 0; mc < 2; mc++) {
        reset_observations();
        memset(&clcf, 0, sizeof(clcf));
        memset(&vhost, 0, sizeof(vhost));
        ngx_test_set_vhost = &vhost;
        ngx_http_cache_turbo_redis_test_backoff_skips = 0;
        ngx_http_cache_turbo_mc_test_backoff_skips = 0;
        clcf.redis_enable = 1;
        clcf.redis_connect_backoff = 100;
        ngx_str_set(&clcf.redis_prefix, "ct:");
        ngx_test_set_armed = 1;
        ngx_test_set_dispatches = 0;
        ngx_test_set_dispatch_result = NGX_OK;
        ngx_test_pnalloc_fails = 1;
        rc = cases[mc].set(NULL, &clcf, key, blob, sizeof(blob), 1, 1, &receipt);
        ngx_test_pnalloc_fails = 0;
        CHECK(rc == NGX_ERROR && ngx_test_pnalloc_used == 0
              && ngx_test_temp_buf_calls == 0 && ngx_test_set_dispatches == 0,
              "armed SET must skip payload allocation and dispatch");
        CHECK(ngx_test_l2_store_failed_calls == 1
              && ngx_test_l2_store_failed_reason == NGX_HTTP_CACHE_TURBO_L2_REASON_BACKOFF
              && ngx_test_destroy_pool_calls == 1,
              "armed SET must account backoff once and release its pool");
        CHECK(*cases[mc].vhost_backoff == 1
              && *cases[mc].driver_skips == 1,
              "armed SET must count one driver and vhost backoff");
        ngx_test_set_armed = 0;
        rc = cases[mc].set(NULL, &clcf, key, blob, sizeof(blob), 1, 1, NULL);
        CHECK(rc == NGX_OK
              && (ngx_test_pnalloc_used != 0 || ngx_test_temp_buf_calls == 1)
              && ngx_test_set_dispatches == 1,
              "inactive SET must build its payload and dispatch");
        ngx_test_set_armed = 1;
        clcf.redis_connect_backoff = 0;
        ngx_test_set_dispatch_result = NGX_ERROR;
        rc = cases[mc].set(NULL, &clcf, key, blob, sizeof(blob), 1, 1, NULL);
        CHECK(rc == NGX_ERROR && ngx_test_set_dispatches == 2
              && ngx_test_destroy_pool_calls == 2,
              "zero backoff must dispatch and failed launch must free pool");
        ngx_test_set_vhost = NULL;
    }
}

static void
test_redis_set_wire(void)
{
    static const char head[] =
        "*5\r\n$3\r\nSET\r\n$67\r\nct:"
        "ab000000000000000000000000000000000000000000000000000000000000cd";
    static const char tail[] = "\r\n$2\r\nPX\r\n$5\r\n17000\r\n";
    static const struct {
        const char *header;
        const char *data;
        size_t      len;
    } cases[] = {
        { "\r\n$44\r\nCTK1", "CTB5\0\r\n\xff", 8 },
        { "\r\n$41\r\nCTK1", "CTB5\0", 5 },
        { "\r\n$36\r\nCTK1", "", 0 }
    };
    ngx_http_cache_turbo_loc_conf_t clcf = {0};
    u_char key[32], blob[8], expected[160], *p;
    ngx_buf_t *send;
    size_t i;
    ngx_int_t rc;

    clcf.redis_enable = 1;
    ngx_str_set(&clcf.redis_prefix, "ct:");
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        reset_observations();
        ngx_test_set_dispatches = 0;
        ngx_test_set_dispatch_result = NGX_OK;
        memset(key, 0, sizeof(key));
        key[0] = 0xab;
        key[31] = 0xcd;
        memcpy(blob, cases[i].data, cases[i].len);

        p = ngx_cpymem(expected, head, sizeof(head) - 1);
        p = ngx_cpymem(p, cases[i].header, strlen(cases[i].header));
        p = ngx_cpymem(p, key, sizeof(key));
        p = ngx_cpymem(p, blob, cases[i].len);
        p = ngx_cpymem(p, tail, sizeof(tail) - 1);

        rc = ngx_http_cache_turbo_redis_set(NULL, &clcf, key, blob,
                                          cases[i].len, 3, 17, NULL);
        memset(key, 0xff, sizeof(key));
        memset(blob, 0xff, sizeof(blob));
        send = ngx_test_scan_op.send;
        CHECK(rc == NGX_OK && ngx_test_set_dispatches == 1
              && ngx_test_temp_buf_calls == 1 && ngx_test_pnalloc_used == 0,
              "Redis SET must dispatch using only its owned command buffer");
        CHECK(send != NULL && send->last - send->pos == p - expected
              && memcmp(send->pos, expected, (size_t) (p - expected)) == 0,
              "Redis SET must retain exact binary RESP bytes after inputs change");
    }
    memset(&ngx_test_scan_op, 0, sizeof(ngx_test_scan_op));
}

static void
test_redis_set_frame_errors(void)
{
    static const struct {
        size_t prefix_len;
        size_t blob_len;
        time_t ttl;
        int    op_fails;
        int    frame_fails;
        ngx_int_t result;
        unsigned destroys;
    } cases[] = {
        { 3, 1, 0, 0, 0, NGX_DECLINED, 0 },
        { 3, 1, 1, 1, 0, NGX_ERROR, 0 },
        { SIZE_MAX, 1, 1, 0, 0, NGX_ERROR, 1 },
        { 3, SIZE_MAX, 1, 0, 0, NGX_ERROR, 1 },
        { 3, 1, 1, 0, 1, NGX_ERROR, 1 }
    };
    ngx_http_cache_turbo_loc_conf_t clcf = {0};
    u_char key[32] = {0}, blob[] = {0};
    size_t i;
    ngx_int_t rc;

    clcf.redis_prefix.data = (u_char *) "ct:";
    rc = ngx_http_cache_turbo_redis_set(NULL, &clcf, key, blob, 1, 1, 1, NULL);
    CHECK(rc == NGX_DECLINED, "disabled Redis must decline SET");
    clcf.redis_enable = 1;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        reset_observations();
        ngx_test_set_dispatches = 0;
        ngx_test_op_create_fails = cases[i].op_fails;
        ngx_test_temp_buf_fails = cases[i].frame_fails;
        clcf.redis_prefix.len = cases[i].prefix_len;
        rc = ngx_http_cache_turbo_redis_set(NULL, &clcf, key, blob,
                                          cases[i].blob_len, 1, cases[i].ttl, NULL);
        CHECK(rc == cases[i].result && ngx_test_set_dispatches == 0
              && ngx_test_destroy_pool_calls == cases[i].destroys
              && ngx_test_temp_buf_calls == (size_t) cases[i].frame_fails,
              "Redis SET must reject invalid sizes and clean up allocation failures");
    }

    reset_observations();
    if (sizeof(time_t) >= sizeof(int64_t)) {
        rc = ngx_http_cache_turbo_redis_set(NULL, &clcf, key, blob, 1, 1,
                                          (time_t) (INT64_MAX / 1000 + 1), NULL);
        CHECK(rc == NGX_ERROR && ngx_test_set_dispatches == 0
              && ngx_test_destroy_pool_calls == 1 && ngx_test_temp_buf_calls == 0,
              "Redis SET must reject a TTL outside the signed millisecond range");
    }
}

static void
start_growth_fixture(void)
{
    reset_observations();
    ngx_test_track_growth = 1;
    ngx_test_growth_allocs = 0;
    ngx_test_growth_frees = 0;
    ngx_test_growth_live_bytes = 0;
}

static void
finish_growth_fixture(void)
{
    size_t  i;

    for (i = 0; i < sizeof(ngx_test_growth_allocations)
                    / sizeof(ngx_test_growth_allocations[0]); i++) {
        free(ngx_test_growth_allocations[i].data);
        ngx_test_growth_allocations[i].data = NULL;
    }
    ngx_test_growth_allocs = 0;
    ngx_test_track_growth = 0;
}

static void
script_fragment(const u_char *reply, size_t offset, size_t length)
{
    test_recv_data = reply + offset;
    test_recv_len = length;
    test_recv_result = (ssize_t) length;
}

static void
test_P3_redis_release_growth_buffers(ngx_uint_t scan)
{
    static const u_char get_reply[] = "$16\r\n0123456789abcdef\r\n";
    static const u_char scan_reply[] = "*2\r\n$1\r\n0\r\n*1\r\n$3\r\nkey\r\n";
    const u_char *reply = scan ? scan_reply : get_reply;
    const size_t  len = scan ? sizeof(scan_reply) - 1 : sizeof(get_reply) - 1;
    ngx_pool_t  pool = {0}, page = {0};
    ngx_http_cache_turbo_redis_op_t op = {
        .pool = &pool, .rpool = scan ? &page : &pool,
        .rcap = 8, .reply_max = len, .is_scan = scan
    };
    ngx_connection_t  c = { .recv = scripted_recv };
    ngx_event_t       rev = { .data = &c };
    u_char           *initial;

    start_growth_fixture();
    initial = ngx_pnalloc(op.rpool, op.rcap);
    CHECK(initial != NULL, "Redis growth fixture needs an initial buffer");
    if (initial == NULL) {
        finish_growth_fixture();
        return;
    }
    op.rbuf = initial;

    script_fragment(reply, 0, 3);
    CHECK(ngx_http_cache_turbo_redis_fill(&op, &rev) == NGX_OK,
          "Redis must receive the first fragment");
    script_fragment(reply, 3, 5);
    CHECK(ngx_http_cache_turbo_redis_fill(&op, &rev) == NGX_OK,
          "Redis must fill the initial buffer without replacing it");

    test_recv_result = NGX_AGAIN;
    ngx_test_pnalloc_fails = 1;
    CHECK(ngx_http_cache_turbo_redis_fill(&op, &rev) == NGX_ERROR
          && op.reason == NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER
          && op.rbuf == initial && op.rcap == 8 && op.rlen == 8
          && memcmp(op.rbuf, reply, 8) == 0
          && ngx_test_growth_allocs == 1 && ngx_test_growth_frees == 0,
          "Redis allocation failure must retain the full original buffer");
    ngx_test_pnalloc_fails = 0;
    op.reason = 0;
    op.frame_off = scan ? 4 : 0;

    script_fragment(reply, 8, 8);
    CHECK(ngx_http_cache_turbo_redis_fill(&op, &rev) == NGX_OK
          && op.rlen == 16 && op.rcap == 16 && memcmp(op.rbuf, reply, 16) == 0,
          "Redis first growth must preserve all accumulated bytes");
    CHECK(ngx_test_growth_allocs == 2 && ngx_test_growth_frees == 1
          && ngx_test_growth_live_bytes == 16,
          "Redis first growth must release the old buffer through its owner");

    script_fragment(reply, 16, len - 16);
    CHECK(ngx_http_cache_turbo_redis_fill(&op, &rev) == NGX_OK
          && op.rlen == len && op.rcap == len && memcmp(op.rbuf, reply, len) == 0,
          "Redis capped growth must preserve the complete reply");
    CHECK(ngx_test_growth_allocs == 3 && ngx_test_growth_frees == 2
          && ngx_test_growth_live_bytes == len,
          "Redis capped growth must leave only the current buffer live");
    CHECK(op.pool == &pool && op.rpool == (scan ? &page : &pool)
          && op.frame_off == (scan ? 4U : 0U)
          && ngx_test_destroy_pool_calls == 0,
          "Redis growth must preserve the page owner and framing offset");

    test_recv_result = NGX_AGAIN;
    CHECK(ngx_http_cache_turbo_redis_fill(&op, &rev) == NGX_ERROR
          && op.reason == NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL
          && op.rlen == len && memcmp(op.rbuf, reply, len) == 0
          && ngx_test_growth_allocs == 3 && ngx_test_growth_frees == 2,
          "Redis must stop at the reply cap with the current buffer live");
    finish_growth_fixture();
}

static void
test_P3_memcached_release_growth_buffers(void)
{
    static const char header[] = "VALUE cache 0 1048575\r\n";
    static const char tail[] = "\r\nEND\r\n";
    static u_char reply[sizeof(header) - 1 + 1048575 + sizeof(tail) - 1];
    const size_t  first = NGX_HTTP_CACHE_TURBO_MC_MAX_REPLY / 3;
    ngx_pool_t  pool = {0};
    ngx_http_cache_turbo_mc_op_t op = { .pool = &pool, .rcap = first };
    ngx_connection_t  c = { .recv = scripted_recv };
    ngx_event_t       rev = { .data = &c };
    u_char           *initial;
    size_t            i;

    memcpy(reply, header, sizeof(header) - 1);
    for (i = sizeof(header) - 1; i < sizeof(reply) - sizeof(tail) + 1; i++) {
        reply[i] = (u_char) (i % 251);
    }
    memcpy(reply + sizeof(reply) - sizeof(tail) + 1, tail, sizeof(tail) - 1);

    start_growth_fixture();
    initial = ngx_pnalloc(op.pool, op.rcap);
    CHECK(initial != NULL, "Memcached growth fixture needs an initial buffer");
    if (initial == NULL) {
        finish_growth_fixture();
        return;
    }
    op.rbuf = initial;

    script_fragment(reply, 0, sizeof(header) - 2);
    CHECK(ngx_http_cache_turbo_mc_fill(&op, &rev) == NGX_OK,
          "Memcached must receive the first fragment");
    script_fragment(reply, sizeof(header) - 2, first - (sizeof(header) - 2));
    CHECK(ngx_http_cache_turbo_mc_fill(&op, &rev) == NGX_OK,
          "Memcached must fill the initial buffer without replacing it");

    test_recv_result = NGX_AGAIN;
    ngx_test_pnalloc_fails = 1;
    CHECK(ngx_http_cache_turbo_mc_fill(&op, &rev) == NGX_ERROR
          && op.reason == NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER
          && op.rbuf == initial && op.rcap == first && op.rlen == first
          && memcmp(op.rbuf, reply, first) == 0
          && ngx_test_growth_allocs == 1 && ngx_test_growth_frees == 0,
          "Memcached allocation failure must retain the full original buffer");
    ngx_test_pnalloc_fails = 0;
    op.reason = 0;

    script_fragment(reply, first, first);
    CHECK(ngx_http_cache_turbo_mc_fill(&op, &rev) == NGX_OK
          && op.rlen == 2 * first && op.rcap == op.rlen
          && memcmp(op.rbuf, reply, op.rlen) == 0,
          "Memcached first growth must preserve all accumulated bytes");
    CHECK(ngx_test_growth_allocs == 2 && ngx_test_growth_frees == 1
          && ngx_test_growth_live_bytes == 2 * first,
          "Memcached first growth must release the old buffer through its owner");

    script_fragment(reply, 2 * first, sizeof(reply) - 2 * first);
    CHECK(ngx_http_cache_turbo_mc_fill(&op, &rev) == NGX_OK
          && op.rlen == sizeof(reply)
          && op.rcap == NGX_HTTP_CACHE_TURBO_MC_MAX_REPLY
          && memcmp(op.rbuf, reply, sizeof(reply)) == 0,
          "Memcached capped growth must preserve the complete reply");
    CHECK(ngx_test_growth_allocs == 3 && ngx_test_growth_frees == 2
          && ngx_test_growth_live_bytes == op.rcap,
          "Memcached capped growth must leave only the current buffer live");

    /* Exercise the fill cap guard at exact capacity. */
    op.rlen = op.rcap;
    test_recv_result = NGX_AGAIN;
    CHECK(ngx_http_cache_turbo_mc_fill(&op, &rev) == NGX_ERROR
          && op.reason == NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL
          && op.rlen == op.rcap && memcmp(op.rbuf, reply, sizeof(reply)) == 0
          && ngx_test_growth_allocs == 3 && ngx_test_growth_frees == 2,
          "Memcached must stop at the reply cap with the current buffer live");
    finish_growth_fixture();
}

int
main(int argc, char **argv)
{
    test_memcached_marker_launch();
    test_memcached_marker_order();
    test_memcached_marker_token();
    test_memcached_marker_reader();
    test_memcached_marker_ack();
    if (argc == 2 && strcmp(argv[1], "--marker") == 0) {
        (void) fprintf(stderr, "memcached marker: %d failures\n", failures);
        return failures ? 1 : 0;
    }

    test_warm_prerequisite_error();
    test_warm_schedule_error();
    test_warm_disabled_error();
    test_memcached_compositions();
    test_memcached_drain_ownership();
    test_redis_get_and_lock_compositions();
    test_redis_sscan_zero_byte();
    test_redis_sscan_requires_exact_frame();
    test_redis_drain_ownership();
    test_redis_sscan_suspension_disarms_connection();
    test_redis_sscan_resume_rearms_read_event();
    test_redis_sscan_suspended_walk_ignores_stray_events();
    test_await_token_protocol_only();
    test_redis_walk_detach_on_request_teardown();
    test_redis_scan_del_registers_walk_detach();
    test_redis_terminated_await_runs_deferred_teardown();
    test_l2env_strip_direct();
    test_l2env_get_finish();
    test_l2_backend_memcached();
    test_mc_error_reason();
    test_redis_error_reason();
    test_redis_sscan_error_reason();
    test_l2_backend_redis();
    test_redis_detached_walk_counts_nothing();
    test_l2_get_launch_outcomes();
    test_set_backoff_order();
    test_redis_set_wire();
    test_redis_set_frame_errors();
    test_P3_redis_release_growth_buffers(0);
    test_P3_redis_release_growth_buffers(1);
    test_P3_memcached_release_growth_buffers();

    (void) fprintf(stderr, "terminal error compositions: %d failures\n",
                   failures);
    return failures ? 1 : 0;
}
