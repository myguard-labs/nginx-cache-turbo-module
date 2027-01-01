/* A failed marker write may roll back A, but must never delete replacement B. */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "ngx_shim_marker_rollback.h"
#include "generated_marker_rollback.inc"

static int         failures;
ngx_int_t          ngx_test_store_rc;
ngx_uint_t         ngx_test_store_stored;
u_char            *ngx_test_store_data;
unsigned           ngx_test_store_calls;
ngx_int_t          ngx_test_varidx_rc;
ngx_uint_t         ngx_test_tags;
unsigned           ngx_test_tag_index_calls, ngx_test_tag_index_releases;
u_char            *ngx_test_tag_index_data;
unsigned           ngx_test_varidx_calls;
u_char             ngx_test_variant_key[32];
unsigned           ngx_test_release_calls;
u_char            *ngx_test_released_data;
unsigned           ngx_test_warning_calls;
ngx_int_t          ngx_test_warning_level;
const char        *ngx_test_warning_format;
static u_char       blob_a[1];
static u_char       blob_b[1];
static u_char       variant_key[32];
static unsigned     l2_set_calls;
static pthread_barrier_t marker_failed;
static pthread_barrier_t replacement_done;

#define CHECK(cond, msg)                                                     \
    do {                                                                     \
        if (!(cond)) {                                                       \
            (void) fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__,             \
                           __LINE__, msg);                                   \
            failures++;                                                      \
        }                                                                    \
    } while (0)

static ngx_int_t
test_l2_set(ngx_http_request_t *request, ngx_http_cache_turbo_loc_conf_t *clcf,
    u_char *key, u_char *blob, size_t len, time_t ttl, time_t retain,
    const ngx_http_cache_turbo_l2_store_ack_t *ack)
{
    (void) request;
    (void) ttl;
    (void) retain;
    l2_set_calls++;
    CHECK(memcmp(key, variant_key, sizeof(variant_key)) == 0,
          "the ordinary L2 store must use the final variant key");
    CHECK(ack != NULL && ack->clcf == clcf
          && memcmp(ack->key, key, sizeof(ack->key)) == 0
          && ack->version.data != NULL
          && ack->version.len == NGX_HTTP_CACHE_TURBO_PUBLICATION_LEN
          && len >= ack->version.len
          && memcmp(ack->version.data, NGX_HTTP_CACHE_TURBO_PUBLICATION_MAGIC,
                    sizeof(NGX_HTTP_CACHE_TURBO_PUBLICATION_MAGIC) - 1) == 0
          && memcmp(blob + len - ack->version.len, ack->version.data,
                    ack->version.len) == 0,
          "the ordinary L2 acknowledgement must identify the stored publication");
    return NGX_OK;
}

typedef struct {
    ngx_http_request_t              *request;
    ngx_http_cache_turbo_loc_conf_t *clcf;
    ngx_http_cache_turbo_zone_t     *zone;
} race_ctx_t;

static void
hang_watchdog(int signo)
{
    static const char message[] =
        "HANG: marker rollback barrier or zone mutex did not complete\n";

    (void) signo;
    (void) write(STDERR_FILENO, message, sizeof(message) - 1);
    _Exit(2);
}

static void
require_zero(int rc, const char *message)
{
    if (rc != 0) {
        (void) fprintf(stderr, "FAIL: %s (rc=%d)\n", message, rc);
        exit(2);
    }
}

static void
wait_barrier(pthread_barrier_t *barrier)
{
    int rc = pthread_barrier_wait(barrier);

    if (rc != 0 && rc != PTHREAD_BARRIER_SERIAL_THREAD) {
        (void) fprintf(stderr, "barrier wait failed: %d\n", rc);
        abort();
    }
}

static void *
request_a_rollback(void *data)
{
    race_ctx_t *ctx = data;

    /* A has observed its marker failure.  Hold it before rollback until B has
     * installed a replacement under the same variant key. */
    wait_barrier(&marker_failed);
    wait_barrier(&replacement_done);
    ngx_http_cache_turbo_body_filter_rollback_store(ctx->request, ctx->clcf,
        ctx->zone, variant_key, 0x12345678, blob_a);
    return NULL;
}

static void *
request_b_replace(void *data)
{
    race_ctx_t *ctx = data;

    wait_barrier(&marker_failed);
    ngx_shmtx_lock(ngx_http_cache_turbo_zone_mutex(ctx->zone));
    ctx->zone->node.data = blob_b;
    ngx_shmtx_unlock(ngx_http_cache_turbo_zone_mutex(ctx->zone));
    wait_barrier(&replacement_done);
    return NULL;
}

static void
reset_zone(ngx_http_cache_turbo_zone_t *zone, u_char *data)
{
    zone->present = 1;
    zone->drops = 0;
    memcpy(zone->node.key, variant_key, sizeof(variant_key));
    zone->node.data = data;
    ngx_test_release_calls = 0;
    ngx_test_released_data = NULL;
    ngx_test_warning_calls = 0;
    ngx_test_warning_level = 0;
    ngx_test_warning_format = NULL;
}

/* CT-STATS-OUTCOMES-STORE-REFRESH: the production store tail counts `stores`
 * once per stored object -- not for Vary markers, refused, failed or
 * rolled-back stores, and not again on a repeated last-buffer pass. */
static void
store_tail_scenario(ngx_http_cache_turbo_zone_t *zone,
    ngx_http_cache_turbo_shctx_t *sh,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_ctx_t *ctx,
    ngx_int_t store_rc, ngx_uint_t stored, ngx_uint_t auto_vary,
    ngx_int_t varidx_rc)
{
    reset_zone(zone, blob_a);
    sh->stores = 0;
    memset(ctx, 0, sizeof(*ctx));
    memcpy(ctx->key_hash, variant_key, 32);
    ctx->vary_bits = auto_vary ? 1 : 0;
    clcf->auto_vary = auto_vary;
    ngx_test_store_rc = store_rc;
    ngx_test_store_stored = stored;
    ngx_test_store_data = auto_vary ? blob_a : NULL;
    ngx_test_store_calls = 0;
    ngx_test_varidx_rc = varidx_rc;
    ngx_test_varidx_calls = 0;
    ngx_test_tag_index_calls = 0;
    l2_set_calls = 0;
}

static void
test_store_tail_stores(ngx_http_request_t *request,
    ngx_cache_turbo_l1_backend_t *l1)
{
    ngx_http_cache_turbo_zone_t       zone;
    ngx_http_cache_turbo_shctx_t      sh;
    ngx_shm_zone_t                    shm_zone;
    ngx_http_cache_turbo_loc_conf_t   clcf;
    ngx_http_cache_turbo_ctx_t        ctx;
    ngx_int_t                         rc;
    ngx_http_cache_turbo_backend_t    backend = { .set = test_l2_set };

    memset(&zone, 0, sizeof(zone));
    memset(&clcf, 0, sizeof(clcf));
    require_zero(pthread_mutex_init(&zone.mutex, NULL),
                 "store tail zone mutex must initialise");
    zone.sh = &sh;
    shm_zone.data = &zone;
    clcf.shm_zone = &shm_zone;
    clcf.l1 = l1;
    memcpy(ngx_test_variant_key, variant_key, 32);

    /* stored object: +1, and a warm subrequest marks its refresh successful */
    store_tail_scenario(&zone, &sh, &clcf, &ctx, NGX_OK, 1, 0, NGX_OK);
    ctx.warm = 1;
    rc = ngx_http_cache_turbo_body_filter_store_tail(request, &clcf, &ctx);
    CHECK(rc == NGX_OK && ngx_test_store_calls == 1,
          "stored response must run the L1 store once");
    CHECK(sh.stores == 1, "a stored object must count stores exactly once");
    CHECK(ctx.refresh_outcome == 1,
          "a warm subrequest that stored must mark its refresh successful");

    /* repeated last-buffer pass on the same ctx: latch keeps it at one */
    rc = ngx_http_cache_turbo_body_filter_store_tail(request, &clcf, &ctx);
    CHECK(rc == NGX_OK && ngx_test_store_calls == 2,
          "the repeated pass must still reach the L1 store");
    CHECK(sh.stores == 1,
          "a second last-buffer call on the same ctx must not count again");

    /* a warm 5xx that negative caching stored counts as a store, but the
     * refresh itself failed: no success mark */
    store_tail_scenario(&zone, &sh, &clcf, &ctx, NGX_OK, 1, 0, NGX_OK);
    ctx.warm = 1;
    ctx.capture_status = 503;
    rc = ngx_http_cache_turbo_body_filter_store_tail(request, &clcf, &ctx);
    CHECK(rc == NGX_OK && sh.stores == 1,
          "a stored warm 5xx must count stores exactly once");
    CHECK(ctx.refresh_outcome == 0,
          "a stored warm 5xx must not mark its refresh successful");

    /* boundary: the highest non-5xx status stored by a warm is a success */
    store_tail_scenario(&zone, &sh, &clcf, &ctx, NGX_OK, 1, 0, NGX_OK);
    ctx.warm = 1;
    ctx.capture_status = 499;
    rc = ngx_http_cache_turbo_body_filter_store_tail(request, &clcf, &ctx);
    CHECK(rc == NGX_OK && sh.stores == 1 && ctx.refresh_outcome == 1,
          "a stored warm status below 500 must mark its refresh successful");

    /* a non-warm request never marks a refresh outcome */
    store_tail_scenario(&zone, &sh, &clcf, &ctx, NGX_OK, 1, 0, NGX_OK);
    rc = ngx_http_cache_turbo_body_filter_store_tail(request, &clcf, &ctx);
    CHECK(rc == NGX_OK && sh.stores == 1 && ctx.refresh_outcome == 0,
          "a non-warm store counts stores but sets no refresh outcome");

    /* failed L1 store (NGX_OK, stored == 0) */
    store_tail_scenario(&zone, &sh, &clcf, &ctx, NGX_OK, 0, 0, NGX_OK);
    ctx.warm = 1;
    rc = ngx_http_cache_turbo_body_filter_store_tail(request, &clcf, &ctx);
    CHECK(rc == NGX_OK && ngx_test_store_calls == 1,
          "a failed store still delegates the response");
    CHECK(sh.stores == 0, "a failed store must not count stores");
    CHECK(ctx.refresh_outcome == 0,
          "a failed warm store must not mark its refresh successful");

    /* store_if() refusal (NGX_DECLINED) */
    store_tail_scenario(&zone, &sh, &clcf, &ctx, NGX_DECLINED, 0, 0,
                        NGX_OK);
    rc = ngx_http_cache_turbo_body_filter_store_tail(request, &clcf, &ctx);
    CHECK(rc == NGX_DECLINED && sh.stores == 0,
          "a refused overwrite must not count stores");

    /* auto-Vary: object stored plus its marker -> exactly one count */
    clcf.backend = &backend;
    clcf.redis_enable = 1;
    store_tail_scenario(&zone, &sh, &clcf, &ctx, NGX_OK, 1, 1, NGX_OK);
    ctx.key_hash[0] ^= 1;
    ngx_test_release_calls = 0;
    rc = ngx_http_cache_turbo_body_filter_store_tail(request, &clcf, &ctx);
    CHECK(rc == NGX_OK && ngx_test_varidx_calls == 1,
          "an auto-Vary store must also write its marker and index");
    CHECK(sh.stores == 1,
          "the Vary marker store must not add a second stores count");
    CHECK(zone.present && zone.drops == 0 && ngx_test_release_calls == 1,
          "a committed auto-Vary store keeps its entry and drops the pin");
    CHECK(l2_set_calls == 1, "a committed variant must be published to L2");

    /* auto-Vary marker/index failure: rolled back, so unchanged */
    store_tail_scenario(&zone, &sh, &clcf, &ctx, NGX_OK, 1, 1,
                        NGX_ERROR);
    ctx.warm = 1;
    rc = ngx_http_cache_turbo_body_filter_store_tail(request, &clcf, &ctx);
    CHECK(rc == NGX_DECLINED && ngx_test_varidx_calls == 1,
          "a marker failure must decline the store");
    CHECK(!zone.present && zone.drops == 1,
          "the marker failure must roll back the stored variant");
    CHECK(sh.stores == 0, "a rolled-back store must not count stores");
    CHECK(l2_set_calls == 0, "a rolled-back variant must not be published to L2");
    CHECK(ctx.refresh_outcome == 0,
          "a rolled-back warm store must not mark its refresh successful");

    /* A tagged page keeps its pin until its tags are recorded, with and
     * without auto-Vary, and drops it once. */
    ngx_test_tags = 1;
    store_tail_scenario(&zone, &sh, &clcf, &ctx, NGX_OK, 1, 0, NGX_OK);
    ngx_test_store_data = blob_a;
    rc = ngx_http_cache_turbo_body_filter_store_tail(request, &clcf, &ctx);
    CHECK(rc == NGX_OK && ngx_test_tag_index_calls == 1
          && ngx_test_tag_index_data == blob_a
          && ngx_test_tag_index_releases == 0,
          "the tag index write must get the pinned blob");
    CHECK(ngx_test_release_calls == 1 && ngx_test_released_data == blob_a,
          "a tagged store must release its pin exactly once");
    store_tail_scenario(&zone, &sh, &clcf, &ctx, NGX_OK, 1, 1, NGX_OK);
    rc = ngx_http_cache_turbo_body_filter_store_tail(request, &clcf, &ctx);
    CHECK(rc == NGX_OK && ngx_test_tag_index_calls == 1
          && ngx_test_tag_index_data == blob_a
          && ngx_test_tag_index_releases == 0 && ngx_test_release_calls == 1,
          "a tagged auto-Vary store must keep its pin for the tag index");
    store_tail_scenario(&zone, &sh, &clcf, &ctx, NGX_OK, 1, 1, NGX_ERROR);
    rc = ngx_http_cache_turbo_body_filter_store_tail(request, &clcf, &ctx);
    CHECK(rc == NGX_DECLINED && ngx_test_tag_index_calls == 0
          && ngx_test_release_calls == 1,
          "a rolled-back tagged store must write no tag index");
    store_tail_scenario(&zone, &sh, &clcf, &ctx, NGX_OK, 0, 0, NGX_OK);
    rc = ngx_http_cache_turbo_body_filter_store_tail(request, &clcf, &ctx);
    CHECK(rc == NGX_OK && ngx_test_tag_index_calls == 1
          && ngx_test_tag_index_data == NULL && ngx_test_release_calls == 0,
          "a failed tagged store has no pin to use or release");
    ngx_test_tags = 0;

    /* auto-Vary store lost to a PURGE (NGX_ABORT): the same removal and pin
     * release as the rollback, but no warning */
    store_tail_scenario(&zone, &sh, &clcf, &ctx, NGX_OK, 1, 1,
                        NGX_ABORT);
    ctx.warm = 1;
    rc = ngx_http_cache_turbo_body_filter_store_tail(request, &clcf, &ctx);
    CHECK(rc == NGX_DECLINED && ngx_test_varidx_calls == 1,
          "a store lost to a purge must be declined");
    CHECK(!zone.present && zone.drops == 1,
          "a store lost to a purge must remove the stored variant");
    CHECK(ngx_test_release_calls == 1 && ngx_test_released_data == blob_a,
          "a store lost to a purge must release its token exactly once");
    CHECK(ngx_test_warning_calls == 0,
          "a store lost to a purge must not warn");
    CHECK(sh.stores == 0 && ctx.refresh_outcome == 0,
          "a store lost to a purge must count neither store nor refresh");
    CHECK(l2_set_calls == 0, "a purged variant must not be published to L2");

    (void) pthread_mutex_destroy(&zone.mutex);
}

int
main(void)
{
    ngx_cache_turbo_l1_backend_t       l1;
    ngx_http_cache_turbo_loc_conf_t    clcf;
    ngx_http_cache_turbo_zone_t        zone;
    ngx_http_request_t                 request;
    ngx_connection_t                   connection;
    race_ctx_t                         race;
    pthread_t                          thread_a;
    pthread_t                          thread_b;
    unsigned                           i;

    for (i = 0; i < sizeof(variant_key); i++) {
        variant_key[i] = (u_char) (0x40 + i);
    }

    require_zero(pthread_mutex_init(&zone.mutex, NULL),
                 "zone mutex must initialise");
    l1.purge_if_blob = ngx_http_cache_turbo_shm_purge_if_blob;
    clcf.l1 = &l1;
    memset(&request, 0, sizeof(request));
    memset(&connection, 0, sizeof(connection));
    request.connection = &connection;
    request.uri.data = (u_char *) "/asset.css";
    request.uri.len = sizeof("/asset.css") - 1;
    race.request = &request;
    race.clcf = &clcf;
    race.zone = &zone;

    reset_zone(&zone, blob_a);
    require_zero(pthread_barrier_init(&marker_failed, NULL, 2),
                 "marker-failed barrier must initialise");
    require_zero(pthread_barrier_init(&replacement_done, NULL, 2),
                 "replacement-done barrier must initialise");
    (void) signal(SIGALRM, hang_watchdog);
    (void) alarm(5);
    require_zero(pthread_create(&thread_a, NULL, request_a_rollback, &race),
                 "request A thread must start");
    require_zero(pthread_create(&thread_b, NULL, request_b_replace, &race),
                 "request B thread must start");
    require_zero(pthread_join(thread_a, NULL),
                 "request A thread must complete");
    require_zero(pthread_join(thread_b, NULL),
                 "request B thread must complete");
    (void) alarm(0);

    CHECK(zone.present && zone.node.data == blob_b,
          "concurrent replacement B must survive A's rollback");
    CHECK(zone.drops == 0,
          "A's stale token must not delete B's replacement node");
    CHECK(ngx_test_release_calls == 1 && ngx_test_released_data == blob_a,
          "A's pinned blob token must be released exactly once");
    CHECK(ngx_test_warning_calls == 0,
          "replacement-preserving rollback must not claim it deleted A");

    (void) pthread_barrier_destroy(&marker_failed);
    (void) pthread_barrier_destroy(&replacement_done);

    reset_zone(&zone, blob_a);
    ngx_http_cache_turbo_body_filter_rollback_store(&request, &clcf, &zone,
                                                     variant_key, 0x12345678,
                                                     blob_a);
    CHECK(!zone.present && zone.drops == 1,
          "isolated failed marker store must remove A's unsafe variant");
    CHECK(ngx_test_release_calls == 1 && ngx_test_released_data == blob_a,
          "isolated rollback must release A's pinned token exactly once");
    CHECK(ngx_test_warning_calls == 1
              && ngx_test_warning_level == NGX_LOG_WARN,
          "successful unsafe-variant rollback must emit exactly one warning");
    CHECK(ngx_test_warning_format != NULL
              && strstr(ngx_test_warning_format,
                        "removed unsafe auto-vary variant") != NULL,
          "rollback warning must identify removal of the unsafe variant");

    reset_zone(&zone, blob_b);
    ngx_http_cache_turbo_body_filter_rollback_store(&request, &clcf, &zone,
                                                     variant_key, 0x12345678,
                                                     NULL);
    CHECK(zone.present && zone.node.data == blob_b && zone.drops == 0,
          "a failed L1 store with no token must not purge an existing entry");
    CHECK(ngx_test_release_calls == 0,
          "a missing store token must not be released");
    CHECK(ngx_test_warning_calls == 0,
          "a rollback that deletes nothing must not emit a removal warning");

    test_store_tail_stores(&request, &l1);

    (void) pthread_mutex_destroy(&zone.mutex);
    (void) fprintf(stderr, "marker rollback race: %d failures\n", failures);
    return failures ? 1 : 0;
}
