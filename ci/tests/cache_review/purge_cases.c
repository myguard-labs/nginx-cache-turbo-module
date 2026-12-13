/* Exercise the module's actual PURGE functions and existing backend doubles. */
#define main check_preflight
#include "test_purge_digest_order.c"
#undef main

static void
expect(int condition, const char *message)
{
    if (!condition) {
        (void) fprintf(stderr, "FAIL: %s\n", message);
        failures++;
    }
}

static int
reports_failure(ngx_int_t rc, ngx_http_request_t *r)
{
    if (r->send_calls == 0) {
        return rc == NGX_HTTP_INTERNAL_SERVER_ERROR
               || rc == NGX_HTTP_SERVICE_UNAVAILABLE;
    }
    return r->send_calls == 1 && r->finalize_calls == 1
           && (r->sent_status == NGX_HTTP_SERVICE_UNAVAILABLE
               || r->sent_status == NGX_HTTP_INTERNAL_SERVER_ERROR);
}

int
main(int argc, char **argv)
{
    ngx_cache_turbo_l1_backend_t    l1 = { test_lookup, test_purge_key };
    ngx_cache_turbo_backend_t       redis = { test_del, test_purge_tag,
                                               test_tagkey };
    ngx_cache_turbo_backend_t       mc = { test_del, NULL, NULL };
    ngx_http_cache_turbo_zone_t     zone = { 0 };
    ngx_shm_zone_t                  shm_zone = { &zone };
    ngx_http_cache_turbo_loc_conf_t clcf;
    ngx_http_request_t              request;
    ngx_connection_t                connection;
    ngx_pool_t                      pool;
    ngx_int_t                       rc;

    if (argc != 2) {
        return 2;
    }
    if (check_preflight() != 0) {
        return 2;
    }
    if (strcmp(argv[1], "L1") == 0) {
        reset_case(&request, &pool, &connection, &clcf, &l1, &mc, &shm_zone);
        marker_present = 1;
        rc = ngx_http_cache_turbo_purge_request(&request, &clcf);
        expect(rc == NGX_DONE && ngx_test_marker_store_calls == 1,
              "warm peer must advance its generation");
        reset_case(&request, &pool, &connection, &clcf, &l1, &mc, &shm_zone);
        rc = ngx_http_cache_turbo_purge_request(&request, &clcf);
        expect(l2_del_calls >= 1 && l1_lookup_calls == 1,
              "cold peer must attempt base deletion and marker resolution");
        /* This double has no shared read operation. It cannot prove the
         * generation absent, so a plain success must be impossible. */
        expect(reports_failure(rc, &request) || ngx_test_marker_store_calls == 1,
              "cold peer acknowledged a base-only purge");
    } else if (strcmp(argv[1], "L2") == 0) {
        reset_case(&request, &pool, &connection, &clcf, &l1, &redis, &shm_zone);
        l2_purge_tag_result = NGX_ERROR;
        rc = ngx_http_cache_turbo_purge_request(&request, &clcf);
        expect(l2_del_calls == 2 && l2_purge_tag_calls == 1,
              "failure must occur after both deletes and a walk attempt");
        expect(reports_failure(rc, &request),
              "failed walk launch must report incomplete purge");
    } else {
        return 2;
    }
    return failures ? 1 : 0;
}
