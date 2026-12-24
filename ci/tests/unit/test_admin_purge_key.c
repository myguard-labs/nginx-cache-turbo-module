/* Admin ?key=: a digest or key-escape failure must stop before either cache tier
 * sees bytes, the digest must cover the escaped key text, and the reply must
 * follow what L2 answered. */
#include "ngx_shim_admin_purge_key.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include "generated_admin_purge_key.inc"
#pragma GCC diagnostic pop

int ngx_test_digest_fail;
int ngx_test_escape_fail;
ngx_str_t ngx_test_escaped;
ngx_pool_t *ngx_test_escape_pool;
ngx_uint_t ngx_test_errors;
static int failures;
static int l1_calls;
static int l2_calls;
static u_char l1_key[32];
static u_char l2_key[32];
static ngx_int_t wait_rc;
static ngx_int_t error_rc;
static ngx_http_cache_turbo_l2_del_reply_pt parked_reply;
static void *parked_data;

#define CHECK(cond, msg)                                                     \
    do {                                                                     \
        if (!(cond)) {                                                       \
            (void) fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, msg); \
            failures++;                                                      \
        }                                                                    \
    } while (0)

static ngx_int_t
test_purge_key(ngx_http_cache_turbo_zone_t *z, u_char *key_hash, uint32_t hash)
{
    (void) z;
    (void) hash;
    memcpy(l1_key, key_hash, sizeof(l1_key));
    l1_calls++;
    return 7;
}

ngx_int_t
ngx_http_cache_turbo_l2_del_wait(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, u_char *key_hash,
    ngx_http_cache_turbo_l2_del_reply_pt reply, void *data)
{
    (void) r;
    (void) clcf;
    memcpy(l2_key, key_hash, sizeof(l2_key));
    l2_calls++;
    if (wait_rc == NGX_DONE) {
        parked_reply = reply;
        parked_data = data;
    }
    return wait_rc;
}

ngx_int_t
ngx_http_cache_turbo_l2_del_error(ngx_http_request_t *r, ngx_int_t rc)
{
    ngx_str_t  body = { 6, (u_char *) "error\n" };

    error_rc = rc;
    return ngx_http_cache_turbo_send_json(r, NGX_HTTP_SERVICE_UNAVAILABLE,
                                          &body);
}

typedef struct {
    ngx_cache_turbo_l1_backend_t     l1;
    ngx_cache_turbo_backend_t        l2;
    ngx_http_cache_turbo_loc_conf_t  clcf;
    ngx_http_cache_turbo_zone_t      zone;
    ngx_http_request_t               request;
    ngx_connection_t                 connection;
    ngx_pool_t                       pool;
} fixture_t;

static void
reset(fixture_t *f)
{
    memset(f, 0, sizeof(*f));
    f->l1.purge_key = test_purge_key;
    f->clcf.l1 = &f->l1;
    f->clcf.backend = &f->l2;
    f->request.pool = &f->pool;
    f->request.main = &f->request;
    f->request.count = 1;
    f->request.connection = &f->connection;
    f->request.audit = 99;
    l1_calls = 0;
    l2_calls = 0;
    ngx_test_errors = 0;
    wait_rc = NGX_OK;
    error_rc = NGX_OK;
    parked_reply = NULL;
    parked_data = NULL;
}

static ngx_int_t
run(fixture_t *f)
{
    ngx_str_t  key = { 9, (u_char *) "admin-key" };

    return ngx_http_cache_turbo_admin_purge_key(&f->request, &f->clcf,
                                                &f->zone, &key);
}

static int
replied_purged(const ngx_http_request_t *r)
{
    static const char  body[] = "{\"purged\":7}\n";

    return r->sends == 1 && r->status == NGX_HTTP_OK
           && r->body_len == sizeof(body) - 1
           && memcmp(r->body, body, sizeof(body) - 1) == 0;
}

static void
check_untouched(fixture_t *f, ngx_int_t rc, const char *name)
{
    CHECK(rc == NGX_HTTP_INTERNAL_SERVER_ERROR && f->request.sends == 0, name);
    CHECK(l1_calls == 0, "a failed preflight must not purge L1");
    CHECK(l2_calls == 0, "a failed preflight must not delete from L2");
    CHECK(f->request.audit == 99,
          "a failed preflight must not publish a purge count");
}

int
main(void)
{
    static const u_char expected[] =
        "admin-keyadmin-keyadmin-keyadmin";
    /* static: ngx_test_escape_pool points into it */
    static fixture_t  f;
    ngx_int_t  rc;

    _Static_assert(sizeof(expected) - 1 == sizeof(l1_key),
                   "admin digest fixture must remain exactly 32 bytes");

    reset(&f);
    ngx_test_digest_fail = 1;
    rc = run(&f);
    check_untouched(&f, rc, "digest failure must become an admin 500");
    ngx_test_digest_fail = 0;

    reset(&f);
    ngx_test_escape_fail = 1;
    rc = run(&f);
    check_untouched(&f, rc, "escape failure must become an admin 500");
    ngx_test_escape_fail = 0;

    reset(&f);
    f.pool.fail_alloc = 1;
    rc = run(&f);
    check_untouched(&f, rc, "no memory for the count must become an admin 500");

    /* L2 off: answered at once, after both tiers were asked. */
    reset(&f);
    rc = run(&f);
    CHECK(rc == NGX_OK && replied_purged(&f.request),
          "a purge with L2 off must answer 200 with the L1 count");
    CHECK(l1_calls == 1 && l2_calls == 1,
          "admin purge must reach both cache tiers once");
    CHECK(memcmp(l1_key, expected, sizeof(l1_key)) == 0,
          "admin purge must deliver exact digest bytes to L1");
    CHECK(memcmp(l2_key, expected, sizeof(l2_key)) == 0,
          "admin purge must deliver exact digest bytes to L2");
    CHECK(f.request.audit == 7 && f.request.count == 1,
          "a purge that did not park must count and take no reference");
    CHECK(ngx_test_escape_pool == &f.pool,
          "admin purge must escape the key from the request pool");

    reset(&f);
    ngx_test_escaped.len = 8;
    ngx_test_escaped.data = (u_char *) "ESCAPED-";
    rc = run(&f);
    CHECK(rc == NGX_OK && l1_calls == 1 && l2_calls == 1,
          "purge of an escaped key must reach both cache tiers once");
    CHECK(memcmp(l1_key, "ESCAPED-ESCAPED-ESCAPED-ESCAPED-",
                 sizeof(l1_key)) == 0,
          "admin purge must hash the escaped text for L1");
    CHECK(memcmp(l2_key, l1_key, sizeof(l2_key)) == 0,
          "admin purge must hash the escaped text for L2");
    ngx_test_escaped.data = NULL;

    reset(&f);
    wait_rc = NGX_DECLINED;
    rc = run(&f);
    CHECK(rc == NGX_OK && f.request.sends == 1
              && f.request.status == NGX_HTTP_SERVICE_UNAVAILABLE
              && error_rc == NGX_DECLINED && ngx_test_errors == 1,
          "an unsent L2 delete must answer 503 and be logged");
    CHECK(l1_calls == 1 && f.request.audit == 7 && f.request.count == 1,
          "an unsent L2 delete must still leave L1 purged and counted");

    /* Parked: no reply yet, one reference for the caller's finalize. */
    reset(&f);
    wait_rc = NGX_DONE;
    rc = run(&f);
    CHECK(rc == NGX_DONE && f.request.sends == 0 && f.request.count == 2
              && f.request.audit == 7,
          "a sent L2 delete must park the request and take a reference");
    CHECK(parked_reply != NULL, "a parked purge must hand over its reply");
    if (parked_reply == NULL) {
        return 1;
    }
    rc = parked_reply(&f.request, parked_data, NGX_OK);
    CHECK(rc == NGX_OK && replied_purged(&f.request) && ngx_test_errors == 0,
          "a confirmed L2 delete must answer 200 with the L1 count");

    reset(&f);
    wait_rc = NGX_DONE;
    (void) run(&f);
    if (parked_reply == NULL) {
        return 1;
    }
    rc = parked_reply(&f.request, parked_data, NGX_ERROR);
    CHECK(rc == NGX_OK && f.request.sends == 1
              && f.request.status == NGX_HTTP_SERVICE_UNAVAILABLE
              && error_rc == NGX_ERROR && ngx_test_errors == 1,
          "a refused L2 delete must answer 503 and be logged");

    reset(&f);
    f.pool.fail_alloc = 2;
    rc = run(&f);
    CHECK(rc == NGX_HTTP_INTERNAL_SERVER_ERROR && f.request.sends == 0,
          "no memory for the reply must become an admin 500");

    reset(&f);
    f.clcf.backend = NULL;
    rc = run(&f);
    CHECK(rc == NGX_OK && replied_purged(&f.request) && l1_calls == 1
              && l2_calls == 0,
          "no L2 configured must purge L1 and succeed");

    (void) fprintf(stderr, "admin purge digest: %d failures\n", failures);
    return failures ? 1 : 0;
}
