/* L2 marker rules: self-heal is best-effort once the request key is resolved,
 * a consumed answer is dropped, and only a marker counts as one. */
#include "ngx_shim_access_marker_resolve.h"

#include <stdio.h>

#include "generated_access_marker_resolve.inc"

ngx_int_t   ngx_test_variant_hash_result;
ngx_int_t   ngx_test_marker_store_result;
ngx_uint_t  ngx_test_variant_hash_calls;
ngx_uint_t  ngx_test_marker_store_calls;
ngx_uint_t  ngx_test_warning_calls;
ngx_uint_t  ngx_test_debug_calls;
ngx_uint_t  ngx_test_warning_level;
ngx_int_t   ngx_test_store_bits;
ngx_uint_t  ngx_test_store_local_only;
ngx_uint_t  ngx_test_store_gen;
time_t      ngx_test_store_ttl;
time_t      ngx_test_store_retain_ttl;

static int failures;

#define CHECK(cond, msg)                                                     \
    do {                                                                     \
        if (!(cond)) {                                                       \
            (void) fprintf(stderr, "FAIL %s:%d: %s\n",                      \
                           __FILE__, __LINE__, msg);                         \
            failures++;                                                      \
        }                                                                    \
    } while (0)

static void
reset_faults(void)
{
    ngx_test_variant_hash_result = NGX_OK;
    ngx_test_marker_store_result = NGX_OK;
    ngx_test_variant_hash_calls = 0;
    ngx_test_marker_store_calls = 0;
    ngx_test_warning_calls = 0;
    ngx_test_debug_calls = 0;
    ngx_test_warning_level = 0;
    ngx_test_store_bits = 0;
    ngx_test_store_local_only = 0;
    ngx_test_store_gen = 0;
    ngx_test_store_ttl = 0;
    ngx_test_store_retain_ttl = 0;
}

static void
test_answer_drop(void)
{
    ngx_http_cache_turbo_ctx_t  ctx;
    u_char                      blob[1];

    memset(&ctx, 0, sizeof(ctx));
    ctx.l2_done = 1;
    ctx.l2_result = NGX_ERROR;
    ctx.l2_blob = blob;
    ctx.l2_blob_len = sizeof(blob);
    ngx_http_cache_turbo_marker_answer_drop(&ctx);
    CHECK(ctx.l2_done == 0 && ctx.l2_result == 0 && ctx.l2_blob == NULL
              && ctx.l2_blob_len == 0,
          "a consumed marker answer must leave nothing for the object GET");
    CHECK(ctx.l2_neg_force == 0,
          "a request that does not wait must keep the negative memo");

    ctx.l2_done = 1;
    ctx.waiting = 1;
    ngx_http_cache_turbo_marker_answer_drop(&ctx);
    CHECK(ctx.l2_done == 0 && ctx.l2_neg_force == 1,
          "a cold-wait waiter must be told to launch the object GET");
}

static void
test_is_marker(void)
{
    static const struct {
        ngx_http_cache_turbo_blob_hdr_t  bh;    /* hlen, blen, status, sie, fl */
        u_char                           bits;
        ngx_uint_t                       want;
        const char                      *msg;
    } cases[] = {
        { { 0, 2, 200, 0, 0 }, 0x01, 1, "the lowest axis is a marker" },
        { { 0, 2, 200, 0, 0 }, 0x0F, 1, "all four axes are a marker" },
        { { 0, 2, 200, 0, 0 }, 0x00, 0, "no axis is not a marker" },
        { { 0, 2, 200, 0, 0 }, 0x10, 0, "an unknown axis is not a marker" },
        { { 0, 2, 200, 0, 0 }, 0x11, 0, "a known and an unknown axis" },
        { { 0, 2, 200, 0, 0 }, 'O', 0, "a two-byte text page" },
        { { 9, 2, 200, 0, 0 }, 0x01, 0, "a page with a header" },
        { { 0, 1, 200, 0, 0 }, 0x01, 0, "a one-byte body" },
        { { 0, 3, 200, 0, 0 }, 0x01, 0, "a three-byte body" },
        { { 0, 2, 404, 0, 0 }, 0x01, 0, "another status" },
        { { 0, 2, 200, 1, 0 }, 0x01, 0, "a serve-on-error window" },
        { { 0, 2, 200, 0, 1 }, 0x01, 0, "a flag" },
    };
    u_char      blob[NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + 2];
    ngx_uint_t  i;

    memset(blob, 0xFF, sizeof(blob));
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        blob[NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE] = cases[i].bits;
        CHECK((ngx_http_cache_turbo_blob_is_marker(&cases[i].bh, blob) != 0)
                  == (cases[i].want != 0), cases[i].msg);
    }
}

int
main(void)
{
    static u_char base[] = "https://example.test/asset.css";
    static u_char uri[] = "/asset.css";
    ngx_connection_t                 connection = { NULL };
    ngx_http_request_t               request = {
        &connection, { sizeof(uri) - 1, uri }
    };
    ngx_http_cache_turbo_loc_conf_t  clcf;
    ngx_http_cache_turbo_zone_t      zone;
    ngx_http_cache_turbo_ctx_t       ctx;
    uint32_t                         hash, expected_hash;
    u_char                           expected_key[32], key_before_failure[32];
    ngx_uint_t                       i;
    ngx_int_t                        rc;

    memset(&ctx, 0, sizeof(ctx));
    ctx.cache_key.data = base;
    ctx.cache_key.len = sizeof(base) - 1;
    for (i = 0; i < 32; i++) {
        expected_key[i] = (u_char) (0x40 + i);
    }
    expected_hash = ngx_crc32_short(expected_key, sizeof(expected_key));

    reset_faults();
    ngx_test_marker_store_result = NGX_ERROR;
    hash = 0;
    rc = ngx_http_cache_turbo_access_l2_marker_resolve(&request, &clcf, &ctx,
                                                        &zone, &hash, 5, 9,
                                                        -3, 120);
    CHECK(rc == NGX_OK,
          "marker self-heal failure must not fail a resolved L2 request");
    CHECK(ngx_test_variant_hash_calls == 1 && ngx_test_marker_store_calls == 1,
          "self-heal failure must occur after one successful key resolution");
    CHECK(memcmp(ctx.key_hash, expected_key, sizeof(expected_key)) == 0
              && hash == expected_hash,
          "self-heal failure must preserve the resolved variant key bytes");
    CHECK(ctx.vary_gen == 9 && ctx.vary_marker_l2_bits == 5
              && ctx.vary_marker_l2_gen == 9,
          "self-heal failure must preserve the resolved marker state");
    CHECK(ngx_test_store_bits == 5 && ngx_test_store_gen == 9
              && ngx_test_store_ttl == 1
              && ngx_test_store_retain_ttl == 120,
          "best-effort self-heal must preserve marker arguments and TTL floor");
    CHECK(ngx_test_warning_calls == 1
              && ngx_test_warning_level == NGX_LOG_WARN,
          "marker self-heal failure must emit one warning");
    CHECK(ngx_test_debug_calls == 0,
          "failed marker self-heal must not claim success in the debug log");

    reset_faults();
    rc = ngx_http_cache_turbo_access_l2_marker_resolve(&request, &clcf, &ctx,
                                                        &zone, &hash, 3, 7,
                                                        20, 80);
    CHECK(rc == NGX_OK && ngx_test_marker_store_calls == 1,
          "successful marker resolution must retain the ordinary path");
    CHECK(ngx_test_store_local_only == 1,
          "a marker recovered from L2 must only be stored in L1");
    CHECK(ngx_test_store_bits == 3 && ngx_test_store_gen == 7
              && ngx_test_store_ttl == 20
              && ngx_test_store_retain_ttl == 80,
          "successful self-heal must forward bits, generation and both TTLs");
    CHECK(ngx_test_warning_calls == 0 && ngx_test_debug_calls == 1,
          "successful self-heal must emit only its success debug log");

    /* A local PURGE outran the L2 marker: the store is refused with
     * NGX_ABORT. The request still resolves, and it is no failure to warn
     * about. */
    reset_faults();
    ngx_test_marker_store_result = NGX_ABORT;
    rc = ngx_http_cache_turbo_access_l2_marker_resolve(&request, &clcf, &ctx,
                                                        &zone, &hash, 5, 9,
                                                        20, 80);
    CHECK(rc == NGX_OK && ngx_test_marker_store_calls == 1,
          "a marker refused by a purge must not fail the resolved request");
    CHECK(ngx_test_warning_calls == 0,
          "a marker refused by a purge must not warn");
    CHECK(ngx_test_debug_calls == 1,
          "a marker refused by a purge must emit one debug line");

    /* Negative control: only the post-resolution replication failure is
     * best-effort. A variant-key digest failure still rejects the request and
     * must not attempt marker replication with invalid key state. */
    reset_faults();
    ngx_test_variant_hash_result = NGX_ERROR;
    memset(ctx.key_hash, 0xC3, sizeof(ctx.key_hash));
    memcpy(key_before_failure, ctx.key_hash, sizeof(key_before_failure));
    hash = 0xdecafbadU;
    rc = ngx_http_cache_turbo_access_l2_marker_resolve(&request, &clcf, &ctx,
                                                        &zone, &hash, 1, 2,
                                                        10, 40);
    CHECK(rc == NGX_ERROR,
          "variant-key digest failure must remain fail-closed");
    CHECK(ngx_test_marker_store_calls == 0 && ngx_test_warning_calls == 0,
          "variant-key failure must stop before marker self-heal");
    CHECK(memcmp(ctx.key_hash, key_before_failure,
                 sizeof(key_before_failure)) == 0
              && hash == 0xdecafbadU,
          "variant-key failure must not publish key bytes or hash");

    test_answer_drop();
    test_is_marker();

    (void) fprintf(stderr, "access marker resolve policy: %d failures\n",
                   failures);
    return failures ? 1 : 0;
}
