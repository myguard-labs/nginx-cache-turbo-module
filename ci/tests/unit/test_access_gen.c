/* A failed marker digest on a lookup-less path must fail the request closed
 * (or, for a warm, log and keep the generation), never store silently. */
#include "ngx_shim_access_gen.h"

#include <stdio.h>

#include "generated_access_gen.inc"

static int failures;

#define CHECK(cond, msg)                                                     \
    do {                                                                     \
        if (!(cond)) {                                                       \
            (void) fprintf(stderr, "FAIL %s:%d: %s\n",                       \
                           __FILE__, __LINE__, msg);                         \
            failures++;                                                      \
        }                                                                    \
    } while (0)

static ngx_http_cache_turbo_node_t *
lookup(ngx_http_cache_turbo_zone_t *z, u_char *key, uint32_t hash)
{
    static ngx_http_cache_turbo_node_t  node;

    (void) z;
    (void) key;
    (void) hash;
    return &node;
}

static ngx_connection_t                 connection;
static ngx_http_cache_turbo_shctx_t     sh;
static ngx_http_cache_turbo_zone_t      zone = { &sh, 0 };
static ngx_shm_zone_t                   shm_zone = { &zone };
static ngx_http_cache_turbo_l1_t        l1 = { lookup };
static ngx_http_cache_turbo_slot_t      slot;
static ngx_http_cache_turbo_binding_t   binding = { &slot };
static ngx_http_cache_turbo_loc_conf_t  clcf;
static ngx_http_cache_turbo_ctx_t       ctx;
static ngx_http_request_t               request;

static void
reset(void)
{
    memset(&t, 0, sizeof(t));
    memset(&sh, 0, sizeof(sh));
    memset(&slot, 0, sizeof(slot));
    memset(&clcf, 0, sizeof(clcf));
    memset(&ctx, 0, sizeof(ctx));
    memset(&request, 0, sizeof(request));
    sh.markers = 1;
    clcf.shm_zone = &shm_zone;
    clcf.l1 = &l1;
    clcf.vhost_binding = &binding;
    clcf.auto_vary = 1;
    request.connection = &connection;
    request.module_ctx = &ctx;
    ctx.vary_gen = 4;
    ctx.vary_gen_lookup = 1;
}

typedef enum { PATH_BYPASS_STALE, PATH_REVALIDATE, PATH_PREDICATE } path_t;

static ngx_int_t
prologue(path_t path, ngx_int_t hash_result)
{
    static int                    predicate;
    ngx_http_cache_turbo_ctx_t   *ctxp;
    ngx_http_cache_turbo_zone_t  *zp;
    uint32_t                      hash;

    reset();
    t.marker_hash = hash_result;
    t.marker_live = 1;
    if (path == PATH_BYPASS_STALE) {
        t.bypass_stale = 1;
    } else if (path == PATH_REVALIDATE) {
        t.revalidate = 1;
    } else {
        clcf.bypass = &predicate;
        t.predicates = NGX_DECLINED;
    }

    return ngx_http_cache_turbo_access_prologue(&request, &clcf, &ctxp, &zp,
                                                &hash);
}

static void
test_prologue(path_t path, const char *name)
{
    int  before = failures;

    CHECK(prologue(path, NGX_ERROR) == NGX_ERROR,
          "digest failure fails the request");
    CHECK(t.hash_calls == 1, "digest was attempted");
    CHECK(sh.misses == 0 && sh.bypasses == 0 && slot.misses == 0,
          "a failed request is not counted as a miss or bypass");
    CHECK(ctx.vary_gen == 4, "digest failure keeps the generation");
    CHECK(t.locks == 0, "digest failure takes no zone lock");

    CHECK(prologue(path, NGX_OK) == NGX_DECLINED, "success goes to origin");
    CHECK(ctx.vary_gen == 9 && sh.misses == 1 && slot.misses == 1,
          "success adopts the live generation and counts a miss");
    CHECK(t.locks == 1 && t.unlocks == 1, "lock is balanced");

    if (failures != before) {
        (void) fprintf(stderr, "  path: %s\n", name);
    }
}

static void
warm(ngx_int_t key_result, ngx_int_t hash_result)
{
    reset();
    t.build_key = key_result;
    t.marker_hash = hash_result;
    t.marker_live = 1;
    ngx_http_cache_turbo_access_warm_gen(&request, &clcf);
}

static void
test_warm(void)
{
    warm(NGX_OK, NGX_ERROR);
    CHECK(t.warnings == 1 && t.warning_level == NGX_LOG_WARN
          && strstr(t.warning_fmt, "no purge generation") != NULL,
          "warm: digest failure warns");
    CHECK(ctx.vary_gen == 4, "warm: digest failure keeps the generation");

    warm(NGX_ERROR, NGX_OK);
    CHECK(t.warnings == 1 && t.hash_calls == 0,
          "warm: key failure warns without a digest");

    warm(NGX_OK, NGX_OK);
    CHECK(t.warnings == 0 && ctx.vary_gen == 9, "warm: success is quiet");

    reset();
    sh.markers = 0;
    t.marker_hash = NGX_ERROR;
    ngx_http_cache_turbo_access_warm_gen(&request, &clcf);
    CHECK(t.warnings == 0 && t.hash_calls == 0 && ctx.vary_gen == 4,
          "warm: no markers, no digest");
}

int
main(void)
{
    test_prologue(PATH_BYPASS_STALE, "bypass-stale");
    test_prologue(PATH_REVALIDATE, "request revalidate");
    test_prologue(PATH_PREDICATE, "bypass predicate");
    test_warm();

    if (failures) {
        (void) fprintf(stderr, "%d access generation checks FAILED\n",
                       failures);
        return 1;
    }
    (void) printf("ok: purge generation digest failures\n");
    return 0;
}
