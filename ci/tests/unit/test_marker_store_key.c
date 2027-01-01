/* L1 marker persistence is mandatory; L2 write-through is ordered after it. */
#include <stdio.h>

#include "ngx_shim_marker_store_key.h"
#include "generated_marker_store_key.inc"

static int         failures;
static ngx_int_t   l2_result;
static ngx_uint_t  guarded_l2_calls;
ngx_int_t          ngx_test_shm_result;
ngx_uint_t         ngx_test_shm_calls;
ngx_uint_t         ngx_test_shm_guard;
ngx_uint_t         ngx_test_l2_calls;
u_char             ngx_test_shm_key[32];
u_char             ngx_test_l2_key[32];
u_char             ngx_test_shm_blob[NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + 2];
u_char             ngx_test_l2_blob[NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + 2];
time_t             ngx_test_shm_ttl;
time_t             ngx_test_shm_retain_ttl;
ngx_http_cache_turbo_vhost_slot_t *ngx_test_shm_vhost;

#define CHECK(cond, msg)                                                     \
    do {                                                                     \
        if (!(cond)) {                                                       \
            (void) fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__,   \
                           msg);                                             \
            failures++;                                                      \
        }                                                                    \
    } while (0)

static ngx_int_t
test_l2_set(ngx_http_request_t *r, ngx_http_cache_turbo_loc_conf_t *clcf,
    u_char key[32], u_char *blob, size_t blob_len, time_t ttl,
    time_t retain_ttl, const ngx_http_cache_turbo_l2_store_ack_t *ack)
{
    (void) r;
    CHECK(ack == NULL, "variant marker must remain separate from ordinary publication tracking");
    (void) clcf;
    CHECK(blob_len == sizeof(ngx_test_l2_blob),
          "L2 marker wire length must remain byte-compatible");
    CHECK(ngx_test_shm_calls == 1,
          "L2 marker SET must follow the L1 write");
    ngx_test_l2_calls++;
    memcpy(ngx_test_l2_key, key, sizeof(ngx_test_l2_key));
    if (blob_len == sizeof(ngx_test_l2_blob)) {
        memcpy(ngx_test_l2_blob, blob, blob_len);
    }
    CHECK(ttl == 37 && retain_ttl == 91,
          "L2 marker TTLs must remain unchanged");
    return l2_result;
}

ngx_cache_turbo_backend_t ngx_http_cache_turbo_memcached_backend = {
    test_l2_set
};

ngx_int_t
ngx_http_cache_turbo_memcached_set_marker(ngx_http_cache_turbo_loc_conf_t *clcf,
    u_char *key, u_char *blob, time_t retain_ttl)
{
    guarded_l2_calls++;
    return test_l2_set(NULL, clcf, key, blob, sizeof(ngx_test_l2_blob), 37,
                       retain_ttl, NULL);
}

static void
reset_case(void)
{
    ngx_test_shm_result = NGX_OK;
    l2_result = NGX_OK;
    ngx_test_shm_calls = 0;
    ngx_test_shm_guard = 99;
    ngx_test_l2_calls = 0;
    guarded_l2_calls = 0;
    memset(ngx_test_shm_key, 0, sizeof(ngx_test_shm_key));
    memset(ngx_test_l2_key, 0, sizeof(ngx_test_l2_key));
    memset(ngx_test_shm_blob, 0, sizeof(ngx_test_shm_blob));
    memset(ngx_test_l2_blob, 0, sizeof(ngx_test_l2_blob));
    ngx_test_shm_ttl = 0;
    ngx_test_shm_retain_ttl = 0;
}

int
main(void)
{
    ngx_cache_turbo_backend_t          backend = { test_l2_set };
    ngx_http_cache_turbo_vhost_slot_t  slot;
    ngx_http_cache_turbo_loc_conf_t    clcf = { &backend, &slot };
    ngx_http_cache_turbo_zone_t        zone;
    ngx_http_request_t                 request;
    u_char                             marker_key[32];
    ngx_str_t                          base = { sizeof(marker_key), marker_key };
    ngx_uint_t                         i;
    ngx_int_t                          rc;

    for (i = 0; i < 32; i++) {
        marker_key[i] = (u_char) (0x80 + i);
    }

    reset_case();
    ngx_test_shm_result = NGX_ERROR;
    rc = ngx_http_cache_turbo_marker_store_key(&request, &clcf, &zone,
                                                marker_key, 0x35, 0x4a,
                                                37, 91, 0);
    CHECK(rc == NGX_ERROR,
          "failed mandatory L1 marker store must propagate NGX_ERROR");
    CHECK(ngx_test_shm_calls == 1,
          "failed L1 marker store must be attempted exactly once");
    CHECK(ngx_test_l2_calls == 0,
          "failed L1 marker store must stop before L2 write-through");

    reset_case();
    rc = ngx_http_cache_turbo_marker_store_key(&request, &clcf, &zone,
                                                marker_key, 0x35, 0x4a,
                                                37, 91, 0);
    CHECK(rc == NGX_OK, "successful marker persistence must remain NGX_OK");
    CHECK(ngx_test_shm_calls == 1 && ngx_test_l2_calls == 1,
          "successful marker persistence must reach both tiers once");
    CHECK(ngx_test_shm_vhost == &slot,
          "marker store must attribute its node to the bound vhost slot");
    CHECK(memcmp(ngx_test_shm_key, marker_key, 32) == 0
          && memcmp(ngx_test_l2_key, marker_key, 32) == 0,
          "successful marker key bytes must remain unchanged in both tiers");
    CHECK(memcmp(ngx_test_shm_blob, ngx_test_l2_blob,
                 sizeof(ngx_test_shm_blob)) == 0,
          "successful L1/L2 marker blobs must remain byte-identical");
    {
        ngx_http_cache_turbo_blob_hdr_t  marker_header;

        memcpy(&marker_header, ngx_test_shm_blob, sizeof(marker_header));
        CHECK(marker_header.status == NGX_HTTP_OK,
              "successful marker header status must remain 200");
        CHECK(marker_header.body_len == 2,
              "successful marker header body length must remain two bytes");
        CHECK(marker_header.fresh_ttl == 37,
              "successful marker header fresh TTL must remain 37");
        CHECK(marker_header.stale_ttl == 91,
              "successful marker header stale TTL must remain 91");
    }
    CHECK(ngx_test_shm_blob[NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE] == 0x35
          && ngx_test_shm_blob[NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + 1] == 0x4a,
          "successful marker body bytes must remain [bits][generation]");
    CHECK(ngx_test_shm_ttl == 37 && ngx_test_shm_retain_ttl == 91,
          "successful L1 marker TTLs must remain unchanged");

    reset_case();
    l2_result = NGX_ERROR;
    rc = ngx_http_cache_turbo_marker_store_key(&request, &clcf, &zone,
                                                marker_key, 0x35, 0x4a,
                                                37, 91, 0);
    CHECK(rc == NGX_DECLINED && ngx_test_l2_calls == 1,
          "failed shared marker SET must report failure to launch");

    reset_case();
    l2_result = NGX_DECLINED;
    rc = ngx_http_cache_turbo_marker_store_key(&request, &clcf, &zone,
                                                marker_key, 0x35, 0x4a,
                                                37, 91, 0);
    CHECK(rc == NGX_DECLINED && ngx_test_l2_calls == 1,
          "declined shared marker SET must report failure to launch");

    reset_case();
    l2_result = NGX_ERROR;
    rc = ngx_http_cache_turbo_marker_store(&request, &clcf, &zone, &base,
                                            0x35, 0x4a, 37, 91);
    CHECK(rc == NGX_OK && ngx_test_shm_calls == 1 && ngx_test_l2_calls == 1,
          "ordinary marker write must remain best-effort in L2");
    CHECK(ngx_test_shm_guard == 1,
          "ordinary marker write must ask for the generation guard");

    /* A refused write (a newer PURGE generation holds the slot). */
    reset_case();
    ngx_test_shm_result = NGX_DECLINED;
    rc = ngx_http_cache_turbo_marker_store_key(&request, &clcf, &zone,
                                                marker_key, 0x35, 0x4a,
                                                37, 91, 1);
    CHECK(rc == NGX_ABORT && ngx_test_shm_calls == 1 && ngx_test_shm_guard == 1,
          "refused marker store must report NGX_ABORT");
    CHECK(ngx_test_l2_calls == 0,
          "refused marker store must send no L2 SET");

    reset_case();
    ngx_test_shm_result = NGX_DECLINED;
    rc = ngx_http_cache_turbo_marker_store(&request, &clcf, &zone, &base,
                                            0x35, 0x4a, 37, 91);
    CHECK(rc == NGX_ABORT && ngx_test_l2_calls == 0 && ngx_test_shm_guard == 1,
          "ordinary marker write must pass the refusal on, without L2 SET");

    reset_case();
    rc = ngx_http_cache_turbo_marker_store_key(&request, &clcf, &zone,
                                                marker_key, 0x35, 0x4a,
                                                37, 91, 0);
    CHECK(rc == NGX_OK && ngx_test_shm_guard == 0,
          "an unguarded marker write must forward guard 0");

    reset_case();
    ngx_test_shm_result = NGX_ERROR;
    rc = ngx_http_cache_turbo_marker_store(&request, &clcf, &zone, &base,
                                            0x35, 0x4a, 37, 91);
    CHECK(rc == NGX_ERROR && ngx_test_shm_calls == 1 && ngx_test_l2_calls == 0,
          "ordinary marker write must still report an L1 failure");

    reset_case();
    rc = ngx_http_cache_turbo_marker_store_key(NULL, &clcf, &zone,
                                                marker_key, 0x35, 0x4a,
                                                37, 91, 0);
    CHECK(rc == NGX_OK && ngx_test_shm_calls == 1 && ngx_test_l2_calls == 0,
          "a marker write without a request must stay in L1");

    reset_case();
    backend.set = NULL;
    rc = ngx_http_cache_turbo_marker_store_key(&request, &clcf, &zone,
                                                marker_key, 0x35, 0x4a,
                                                37, 91, 0);
    CHECK(rc == NGX_OK && ngx_test_shm_calls == 1 && ngx_test_l2_calls == 0,
          "a backend without SET must preserve the L1 marker write");

    reset_case();
    clcf.backend = NULL;
    rc = ngx_http_cache_turbo_marker_store_key(&request, &clcf, &zone,
                                                marker_key, 0x35, 0x4a,
                                                37, 91, 0);
    CHECK(rc == NGX_OK && ngx_test_shm_calls == 1 && ngx_test_l2_calls == 0,
          "a marker write without an L2 backend must stay in L1");

    clcf.backend = &ngx_http_cache_turbo_memcached_backend;
    reset_case();
    rc = ngx_http_cache_turbo_marker_store(&request, &clcf, &zone, &base,
                                            0x35, 0x4a, 37, 91);
    CHECK(rc == NGX_OK && ngx_test_l2_calls == 1 && guarded_l2_calls == 1,
          "an ordinary Memcached marker write must use the generation guard");
    CHECK(memcmp(ngx_test_shm_blob, ngx_test_l2_blob,
                 sizeof(ngx_test_shm_blob)) == 0,
          "the Memcached marker must keep the same wire format");

    reset_case();
    l2_result = NGX_ERROR;
    rc = ngx_http_cache_turbo_marker_store(&request, &clcf, &zone, &base,
                                            0x35, 0x4a, 37, 91);
    CHECK(rc == NGX_OK && ngx_test_l2_calls == 1 && guarded_l2_calls == 1,
          "ordinary Memcached write-through remains best-effort");

    reset_case();
    l2_result = NGX_ERROR;
    rc = ngx_http_cache_turbo_marker_store_key(&request, &clcf, &zone,
                                                marker_key, 0x35, 0x4a,
                                                37, 91, 0);
    CHECK(rc == NGX_DECLINED && ngx_test_l2_calls == 1 && guarded_l2_calls == 0,
          "Memcached PURGE must keep SET and report launch failure");

    (void) fprintf(stderr, "marker store ordering: %d failures\n", failures);
    return failures ? 1 : 0;
}
