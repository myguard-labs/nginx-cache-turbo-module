/* Digest or key-escape failure must stop admin ?key= before either cache tier
 * sees bytes, and the digest must cover the escaped key text. */
#include "ngx_shim_admin_purge_key.h"

#include <stdio.h>

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include "generated_admin_purge_key.inc"
#pragma GCC diagnostic pop

int ngx_test_digest_fail;
int ngx_test_escape_fail;
ngx_str_t ngx_test_escaped;
ngx_pool_t *ngx_test_escape_pool;
static int failures;
static int l1_calls;
static int l2_calls;
static u_char l1_key[32];
static u_char l2_key[32];
static ngx_int_t ngx_test_del_rc = NGX_OK;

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

static ngx_int_t
test_del(ngx_http_cache_turbo_loc_conf_t *clcf, u_char *key_hash)
{
    (void) clcf;
    memcpy(l2_key, key_hash, sizeof(l2_key));
    l2_calls++;
    return ngx_test_del_rc;
}

int
main(void)
{
    static const u_char expected[] =
        "admin-keyadmin-keyadmin-keyadmin";
    ngx_cache_turbo_l1_backend_t  l1;
    ngx_cache_turbo_backend_t     l2;
    ngx_http_cache_turbo_loc_conf_t clcf;
    ngx_http_cache_turbo_zone_t   zone;
    ngx_http_request_t            request;
    ngx_pool_t                    pool;
    ngx_str_t                     key = { 9, (u_char *) "admin-key" };
    ngx_uint_t                    purged = 99;
    ngx_int_t                     rc;

    _Static_assert(sizeof(expected) - 1 == sizeof(l1_key),
                   "admin digest fixture must remain exactly 32 bytes");

    /* The extracted helper receives these objects exactly as production does.
     * Keep every reachable byte deterministic: future helper/backend fields
     * must start disabled rather than inheriting stack poison, and sanitizer
     * runs must exercise the successful path without an uninitialised read. */
    memset(&l1, 0, sizeof(l1));
    memset(&l2, 0, sizeof(l2));
    memset(&clcf, 0, sizeof(clcf));
    memset(&zone, 0, sizeof(zone));
    memset(&request, 0, sizeof(request));
    memset(&pool, 0, sizeof(pool));
    request.pool = &pool;
    l1.purge_key = test_purge_key;
    l2.del = test_del;
    clcf.l1 = &l1;
    clcf.backend = &l2;

    ngx_test_digest_fail = 1;
    rc = ngx_http_cache_turbo_admin_purge_key(&request, &clcf, &zone, &key,
                                               &purged);
    CHECK(rc == NGX_HTTP_INTERNAL_SERVER_ERROR,
          "digest failure must become an admin 500");
    CHECK(l1_calls == 0, "digest failure must not purge L1 with invalid bytes");
    CHECK(l2_calls == 0, "digest failure must not delete L2 with invalid bytes");
    CHECK(purged == 99, "digest failure must not publish a purge count");

    ngx_test_digest_fail = 0;
    rc = ngx_http_cache_turbo_admin_purge_key(&request, &clcf, &zone, &key,
                                               &purged);
    CHECK(rc == NGX_OK, "successful admin digest must preserve the old status");
    CHECK(l1_calls == 1 && l2_calls == 1,
          "successful admin purge must still reach both cache tiers once");
    CHECK(memcmp(l1_key, expected, sizeof(l1_key)) == 0,
          "successful admin purge must deliver exact digest bytes to L1");
    CHECK(memcmp(l2_key, expected, sizeof(l2_key)) == 0,
          "successful admin purge must deliver exact digest bytes to L2");
    CHECK(memcmp(l1_key, l2_key, sizeof(l1_key)) == 0,
          "successful admin purge must use identical bytes for both tiers");
    CHECK(purged == 7, "successful admin purge count must stay compatible");
    CHECK(ngx_test_escape_pool == &pool,
          "admin purge must escape the key from the request pool");

    l1_calls = 0;
    l2_calls = 0;
    purged = 99;
    ngx_test_escape_fail = 1;
    rc = ngx_http_cache_turbo_admin_purge_key(&request, &clcf, &zone, &key,
                                               &purged);
    CHECK(rc == NGX_HTTP_INTERNAL_SERVER_ERROR,
          "escape failure must become an admin 500");
    CHECK(l1_calls == 0, "escape failure must not purge L1");
    CHECK(l2_calls == 0, "escape failure must not delete L2");
    CHECK(purged == 99, "escape failure must not publish a purge count");

    ngx_test_escape_fail = 0;
    ngx_test_escaped.len = 8;
    ngx_test_escaped.data = (u_char *) "ESCAPED-";
    rc = ngx_http_cache_turbo_admin_purge_key(&request, &clcf, &zone, &key,
                                               &purged);
    CHECK(rc == NGX_OK, "purge of an escaped key must succeed");
    CHECK(l1_calls == 1 && l2_calls == 1,
          "purge of an escaped key must reach both cache tiers once");
    CHECK(memcmp(l1_key, "ESCAPED-ESCAPED-ESCAPED-ESCAPED-",
                 sizeof(l1_key)) == 0,
          "admin purge must hash the escaped text for L1");
    CHECK(memcmp(l2_key, l1_key, sizeof(l2_key)) == 0,
          "admin purge must hash the escaped text for L2");

    ngx_test_del_rc = NGX_ERROR;
    l1_calls = 0;
    l2_calls = 0;
    purged = 99;
    rc = ngx_http_cache_turbo_admin_purge_key(&request, &clcf, &zone, &key,
                                               &purged);
    CHECK(rc == NGX_DECLINED, "an unsent L2 delete must be reported");
    CHECK(l1_calls == 1 && l2_calls == 1 && purged == 7,
          "an unsent L2 delete must still leave L1 purged and counted");

    clcf.backend = NULL;
    l1_calls = 0;
    l2_calls = 0;
    rc = ngx_http_cache_turbo_admin_purge_key(&request, &clcf, &zone, &key,
                                               &purged);
    CHECK(rc == NGX_OK && l1_calls == 1 && l2_calls == 0,
          "no L2 configured must purge L1 and succeed");

    (void) fprintf(stderr, "admin purge digest: %d failures\n", failures);
    return failures ? 1 : 0;
}
